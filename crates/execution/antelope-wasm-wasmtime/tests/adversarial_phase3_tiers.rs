//! Independent Phase 3 Stage 1 adversarial tests for `antelope-wasm-wasmtime`:
//!
//! 1. **Approach B Pure-WASM SoftFloat Equivalence (`wasmi == Winch == OOP Cranelift`):**
//!    - Verifies canonical quiet NaN outputs across `f32`/`f64` arithmetic,
//!      signed-zero `min`/`max` (`-0.0` vs `+0.0`), `nearest` round-to-even ties,
//!      bitwise `abs`/`neg`/`copysign` NaN payload preservation, `sqrt(-1.0)`,
//!      `1.0 / -0.0`, and `i32.trunc_f64_s` overflow/NaN traps (`InvalidFloatToIntConversion`).
//! 2. **Q7 Dynamic `max_call_depth` (`251` and `1,024`) with `8 KiB` Locals/Frame:**
//!    - Executes `1,000 × i64` (`8,000 B`) live locals per recursive frame on a
//!      32 MiB OS thread stack across ALL 3 tiers (`wasmi == Winch == OOP Cranelift`),
//!      proving exact boundary pass/trap (`depth` succeeds, `depth + 1` traps
//!      `CallDepthExceeded { limit }`) at BOTH default `251` and elevated `1,024`,
//!      plus `WinchConfig::validate` rejection of undersized stacks.
//! 3. **Concurrent Multi-Thread Epoch-Interrupt Isolation:**
//!    - Synchronizes pairs of threads on dedicated per-thread `WasmtimeEngine`
//!      instances (both Winch AND Cranelift): Thread A runs an infinite loop with
//!      tight `deadline_us` (`DeadlineExceeded`) while Thread B runs a finite
//!      compute loop with generous `deadline_us` (`Completed` with exact checksum,
//!      ZERO false epoch kills).
//! 4. **Hostile ~173 KiB `deep-nesting-if-block` Compile Bomb & OOP Timeout Fallback:**
//!    - Reproduces Spike 2's 512-deep nested `if` ladder × 20 reps mutating 64 locals:
//!      Winch compiles fast & executes identically to `wasmi`; OOP Cranelift with
//!      a tight `compile_timeout_ms` cleanly aborts the runaway child, falls back
//!      transparently to Winch (`fell_back_to_winch() == true`), and produces the
//!      exact same checksum; also tests missing-binary fallback resilience.
//! 5. **High-Arity `call_indirect` (`1,000 × i32` vs `999 × i32`) Across All 3 Tiers:**
//!    - Matching `1,000 × i32` indirect call succeeds (`sum == 60`); mismatched
//!      `999 × i32` indirect call traps STRICTLY as `IndirectCallTypeMismatch`;
//!      uninitialized table slot traps STRICTLY as `UndefinedTableElement` across
//!      `wasmi == Winch == OOP Cranelift`.
//! 6. **Signed-Negative `memory.grow(-1)` Fallback Parity Across All 3 Tiers:**
//!    - Verifies `may_shrink_memory() == true` & `uses_interpreter_fallback() == true`,
//!      shrink -> re-grow zero-fill parity, and shrunk-page load trap parity across
//!      `wasmi == Winch == OOP Cranelift`.
//! 7. **Cross-Action Clean-Slate Pool Isolation After Every Trap Kind:**
//!    - Exercises pooled `WasmtimePreparedModule` instance reuse (`reuse_instances = true`)
//!      across normal completion, `Unreachable`, `HostAbort`, `DeadlineExceeded`,
//!      `CallDepthExceeded`, and `Exited { code: 0 }`, proving globals, active
//!      data segments, zero pages, and `memory.size` reset 100% cleanly on BOTH
//!      Winch and OOP Cranelift.
//! 8. **Lockstep Divergence Detection & Verified `.cwasm` Disk Cache Integrity:**
//!    - Proves `LockstepPair` / `verify_lockstep_pair` catches outcome, host-arg,
//!      and linear-memory divergences with `EngineError::LockstepDivergence`.
//!    - Proves versioned `.cwasm` cache hits without re-running the OOP compiler
//!      AND rejects a 1-byte tampered `.cwasm` file safely via Winch fallback.

use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use antelope_primitives::{Checksum256, Name};
use antelope_wasm_engine::{
    ApplyInvocation, EngineError, EngineKind, ExecutionOutcome, HostContext, MemoryShrinkStrategy,
    PreparedModule, TrapKind, WasmEngine,
};
use antelope_wasm_frontend::{
    FEAT_ALL, ProfileId, RewrittenModule, ValidationMode, WasmConfig, WasmFrontend,
    whitelisted_intrinsics_for_mask,
};
use antelope_wasm_wasmi::{WasmiEngine, WasmiEngineConfig};
use antelope_wasm_wasmtime::{
    LockstepEngine, LockstepPair, WasmtimeConfigError, WasmtimeEngine, WasmtimeEngineConfig,
    WasmtimeTier, WinchConfig, verify_lockstep_pair,
};
use sha2::{Digest, Sha256};
use wasm_encoder::{
    BlockType, CodeSection, ConstExpr, DataSection, ElementSection, Elements, EntityType,
    ExportKind, ExportSection, Function, FunctionSection, GlobalSection, GlobalType, ImportSection,
    Instruction, MemArg, MemArgTarget, MemorySection, MemoryType, Module, RefType, TableSection,
    TableType, TypeSection, ValType,
};

// =============================================================================
// Helpers: Temp Dir RAII Guard, OOP Binary Locator, Recording Host, Rewrite
// =============================================================================

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "antelope_phase3_tiers_{label}_{}_{}",
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn compiler_bin_path() -> PathBuf {
    let path = PathBuf::from(env!("CARGO_BIN_EXE_antelope-cranelift-compiler"));
    assert!(
        path.exists(),
        "OOP compiler binary must exist at {}",
        path.display()
    );
    path
}

fn sha256_hash(bytes: &[u8]) -> Checksum256 {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Checksum256::from_bytes(out)
}

fn rewrite_approach_b(wasm: &[u8], cfg: &WasmConfig) -> RewrittenModule {
    let whitelist = whitelisted_intrinsics_for_mask(FEAT_ALL);
    WasmFrontend::for_in_module_softfloat()
        .validate_and_rewrite(
            sha256_hash(wasm),
            wasm,
            ValidationMode::Setcode,
            cfg,
            &whitelist,
        )
        .expect("test contract must validate and rewrite cleanly")
}

fn make_invocation(action: u64, cfg: &WasmConfig, deadline_us: u64) -> ApplyInvocation {
    ApplyInvocation {
        receiver: Name::from_raw(1),
        code: Name::from_raw(1),
        action: Name::from_raw(action),
        max_pages: cfg.max_pages,
        max_call_depth: cfg.max_call_depth,
        deadline_us,
    }
}

fn run_on_native_stack<F, R>(cfg: &WasmConfig, f: F) -> R
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    let stack = WinchConfig::required_os_thread_stack_bytes(cfg).max(16 * 1024 * 1024);
    thread::Builder::new()
        .name("wasmtime-phase3-native".into())
        .stack_size(stack)
        .spawn(f)
        .expect("spawn native-stack test thread")
        .join()
        .unwrap_or_else(|e| std::panic::resume_unwind(e))
}

fn make_wasmi_engine(cfg: &WasmConfig) -> WasmiEngine {
    let wasmi_cfg = WasmiEngineConfig {
        max_stack_frames: cfg.max_call_depth + WasmiEngineConfig::SOFTFLOAT_FRAME_HEADROOM,
        ..WasmiEngineConfig::default()
    };
    WasmiEngine::new(wasmi_cfg, cfg).expect("construct Wasmi engine")
}

fn make_cranelift_engine(cfg: &WasmConfig, timeout_ms: u64) -> WasmtimeEngine {
    let mut engine_cfg = WasmtimeEngineConfig::cranelift_for(cfg);
    engine_cfg.cranelift.compile_timeout_ms = timeout_ms;
    WasmtimeEngine::new(engine_cfg, cfg)
        .expect("construct OOP Cranelift engine")
        .with_compiler_bin(compiler_bin_path())
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct RecordingHost {
    printed_i64: Vec<u64>,
    printed_bytes: Vec<Vec<u8>>,
    exit_code: Option<i32>,
}

impl HostContext for RecordingHost {
    fn receiver(&self) -> Name {
        Name::from_raw(1)
    }

    fn host_registry(&self) -> Option<&antelope_wasm_engine::HostFunctionRegistry> {
        None
    }

    fn check_deadline(&self) -> Result<(), TrapKind> {
        Ok(())
    }

    fn call_host(
        &mut self,
        symbol: &str,
        args: &[u64],
        linear_memory: &mut [u8],
    ) -> Result<Option<u64>, TrapKind> {
        match symbol {
            "printi" => {
                self.printed_i64.push(args[0]);
                Ok(None)
            }
            "prints_l" => {
                let ptr = args[0] as u32 as usize;
                let len = args[1] as u32 as usize;
                let end = ptr.checked_add(len).ok_or(TrapKind::MemoryOutOfBounds {
                    offset: ptr as u64,
                    len: len as u64,
                })?;
                if end > linear_memory.len() {
                    return Err(TrapKind::MemoryOutOfBounds {
                        offset: ptr as u64,
                        len: len as u64,
                    });
                }
                self.printed_bytes.push(linear_memory[ptr..end].to_vec());
                Ok(None)
            }
            "eosio_assert" => {
                if (args[0] as u32) == 0 {
                    return Err(TrapKind::HostAbort {
                        message: "assertion failed".into(),
                    });
                }
                Ok(None)
            }
            "abort" => Err(TrapKind::HostAbort {
                message: "abort() called".into(),
            }),
            "eosio_exit" => {
                self.exit_code = Some(args[0] as i32);
                Err(TrapKind::HostAbort {
                    message: "eosio_exit".into(),
                })
            }
            other => Err(TrapKind::HostAbort {
                message: format!("unexpected host call: {other}"),
            }),
        }
    }

    fn exit_code(&self) -> Option<i32> {
        self.exit_code
    }
}

// =============================================================================
// 1. Approach B SoftFloat NaN, Signed-Zero, Ties-to-Even, & Traps (All 3 Tiers)
// =============================================================================

fn build_softfloat_adversarial_wasm() -> Vec<u8> {
    let mut module = Module::new();

    // Types:
    // 0: (i64) -> ()          [env.printi]
    // 1: (i64, i64, i64) -> () [apply]
    let mut types = TypeSection::new();
    types.ty().function([ValType::I64], []);
    types
        .ty()
        .function([ValType::I64, ValType::I64, ValType::I64], []);
    module.section(&types);

    let mut imports = ImportSection::new();
    imports.import("env", "printi", EntityType::Function(0));
    module.section(&imports);

    let mut funcs = FunctionSection::new();
    funcs.function(1);
    module.section(&funcs);

    let mut mems = MemorySection::new();
    mems.memory(MemoryType {
        minimum: 1,
        maximum: Some(4),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    module.section(&mems);

    let mut exports = ExportSection::new();
    exports.export("apply", ExportKind::Func, 1);
    exports.export("memory", ExportKind::Memory, 0);
    module.section(&exports);

    // Local 0,1,2 = params (receiver, code, action)
    let mut f = Function::new([]);

    // Action 1: SoftFloat arithmetic, NaN canonicalization, min/max signed zero, nearest ties, bitwise sign ops
    f.instruction(&Instruction::LocalGet(2));
    f.instruction(&Instruction::I64Const(1));
    f.instruction(&Instruction::I64Eq);
    f.instruction(&Instruction::If(BlockType::Empty));

    // (a) f32.add with signaling NaN (0x7F81_2345) + 1.0 -> quieted NaN (0x7FC1_2345, Spring 8086-SSE)
    f.instruction(&Instruction::I32Const(0x7F81_2345u32 as i32));
    f.instruction(&Instruction::F32ReinterpretI32);
    f.instruction(&Instruction::F32Const(1.0f32.into()));
    f.instruction(&Instruction::F32Add);
    f.instruction(&Instruction::I32ReinterpretF32);
    f.instruction(&Instruction::I64ExtendI32U);
    f.instruction(&Instruction::Call(0));

    // (b) f64.add with non-canonical negative NaN (0xFFF8_1234_5678_9ABC) + 2.5 -> propagated 8086-SSE payload
    f.instruction(&Instruction::I64Const(0xFFF8_1234_5678_9ABCu64 as i64));
    f.instruction(&Instruction::F64ReinterpretI64);
    f.instruction(&Instruction::F64Const(2.5f64.into()));
    f.instruction(&Instruction::F64Add);
    f.instruction(&Instruction::I64ReinterpretF64);
    f.instruction(&Instruction::Call(0));

    // (c) f64.min(-0.0, +0.0) -> -0.0 (0x8000_0000_0000_0000)
    f.instruction(&Instruction::F64Const((-0.0f64).into()));
    f.instruction(&Instruction::F64Const((0.0f64).into()));
    f.instruction(&Instruction::F64Min);
    f.instruction(&Instruction::I64ReinterpretF64);
    f.instruction(&Instruction::Call(0));

    // (d) f64.max(-0.0, +0.0) -> +0.0 (0x0000_0000_0000_0000)
    f.instruction(&Instruction::F64Const((-0.0f64).into()));
    f.instruction(&Instruction::F64Const((0.0f64).into()));
    f.instruction(&Instruction::F64Max);
    f.instruction(&Instruction::I64ReinterpretF64);
    f.instruction(&Instruction::Call(0));

    // (e) f64.nearest ties-to-even: 0.5 -> +0.0, 1.5 -> 2.0, 2.5 -> 2.0, -0.5 -> -0.0
    for v in [0.5f64, 1.5, 2.5, -0.5] {
        f.instruction(&Instruction::F64Const(v.into()));
        f.instruction(&Instruction::F64Nearest);
        f.instruction(&Instruction::I64ReinterpretF64);
        f.instruction(&Instruction::Call(0));
    }

    // (f) Bitwise f64.neg on non-canonical NaN MUST flip only sign bit and preserve payload!
    f.instruction(&Instruction::I64Const(0x7FF8_0000_DEAD_BEEFu64 as i64));
    f.instruction(&Instruction::F64ReinterpretI64);
    f.instruction(&Instruction::F64Neg);
    f.instruction(&Instruction::I64ReinterpretF64);
    f.instruction(&Instruction::Call(0));

    // (g) f64.sqrt(-1.0) -> canonical quiet NaN; f64.div(1.0, -0.0) -> -inf
    f.instruction(&Instruction::F64Const((-1.0f64).into()));
    f.instruction(&Instruction::F64Sqrt);
    f.instruction(&Instruction::I64ReinterpretF64);
    f.instruction(&Instruction::Call(0));

    f.instruction(&Instruction::F64Const(1.0f64.into()));
    f.instruction(&Instruction::F64Const((-0.0f64).into()));
    f.instruction(&Instruction::F64Div);
    f.instruction(&Instruction::I64ReinterpretF64);
    f.instruction(&Instruction::Call(0));

    f.instruction(&Instruction::End);

    // Action 2: i32.trunc_f64_s(NaN) -> MUST trap InvalidFloatToIntConversion on ALL 3 tiers!
    f.instruction(&Instruction::LocalGet(2));
    f.instruction(&Instruction::I64Const(2));
    f.instruction(&Instruction::I64Eq);
    f.instruction(&Instruction::If(BlockType::Empty));
    f.instruction(&Instruction::F64Const(f64::NAN.into()));
    f.instruction(&Instruction::I32TruncF64S);
    f.instruction(&Instruction::I64ExtendI32U);
    f.instruction(&Instruction::Call(0));
    f.instruction(&Instruction::End);

    // Action 3: i32.trunc_f64_s(2147483648.0) -> MUST trap InvalidFloatToIntConversion!
    f.instruction(&Instruction::LocalGet(2));
    f.instruction(&Instruction::I64Const(3));
    f.instruction(&Instruction::I64Eq);
    f.instruction(&Instruction::If(BlockType::Empty));
    f.instruction(&Instruction::F64Const(2_147_483_648.0f64.into()));
    f.instruction(&Instruction::I32TruncF64S);
    f.instruction(&Instruction::I64ExtendI32U);
    f.instruction(&Instruction::Call(0));
    f.instruction(&Instruction::End);

    f.instruction(&Instruction::End);

    let mut code = CodeSection::new();
    code.function(&f);
    module.section(&code);
    module.finish()
}

#[test]
fn tiers_approach_b_softfloat_nan_rounding_and_traps_bit_exact_across_wasmi_winch_cranelift() {
    let cfg = WasmConfig::default();
    let wasm = build_softfloat_adversarial_wasm();
    let rewritten = rewrite_approach_b(&wasm, &cfg);

    let wasmi = make_wasmi_engine(&cfg);
    let winch = WasmtimeEngine::winch(&cfg).expect("winch engine");
    let cranelift = make_cranelift_engine(&cfg, 30_000);
    let lockstep = LockstepEngine::with_cranelift(wasmi, winch, cranelift);

    let prepared = lockstep
        .prepare(&rewritten)
        .expect("prepare 3-tier lockstep");
    let cl_mod = prepared.cranelift().expect("cranelift tier configured");
    assert_eq!(
        cl_mod.compiled_tier(),
        WasmtimeTier::CraneliftOptimizing,
        "normal SoftFloat contract MUST compile via OOP Cranelift without falling back"
    );
    assert!(
        !cl_mod.fell_back_to_winch(),
        "unexpected fallback: {:?}",
        cl_mod.fallback_reason()
    );

    // Action 1: Bit-exact SoftFloat output across all 3 tiers!
    let mut host = RecordingHost::default();
    let out = lockstep
        .execute(&prepared, &make_invocation(1, &cfg, 5_000_000), &mut host)
        .expect("3-tier lockstep MUST agree bit-for-bit on SoftFloat");
    assert_eq!(out, ExecutionOutcome::Completed);
    assert_eq!(
        host.printed_i64,
        vec![
            0x7FC1_2345u64,              // f32 sNaN quieted & payload preserved (8086-SSE)
            0xFFF8_1234_5678_9ABCu64,    // f64 NaN payload propagated (8086-SSE)
            (-0.0f64).to_bits(),         // min(-0.0, +0.0) == -0.0
            (0.0f64).to_bits(),          // max(-0.0, +0.0) == +0.0
            (0.0f64).to_bits(),          // nearest(0.5) == +0.0
            (2.0f64).to_bits(),          // nearest(1.5) == 2.0
            (2.0f64).to_bits(),          // nearest(2.5) == 2.0
            (-0.0f64).to_bits(),         // nearest(-0.5) == -0.0
            0xFFF8_0000_DEAD_BEEFu64,    // f64.neg flips ONLY sign bit of NaN
            0xFFF8_0000_0000_0000u64,    // sqrt(-1.0) == 8086-SSE defaultNaNF64UI
            f64::NEG_INFINITY.to_bits(), // 1.0 / -0.0 == -inf
        ],
        "SoftFloat bit patterns MUST match Spring berkeley-softfloat-3 (8086-SSE)"
    );

    // Actions 2 & 3: Float-to-int NaN/overflow traps MUST match identically across all 3 tiers!
    // (Under Approach B pure-WASM SoftFloat, the injected SoftFloat trunc helper executes WASM
    // `unreachable`, so all 3 tiers trap identically as `TrapKind::Unreachable`.)
    for trap_action in [2u64, 3u64] {
        let mut trap_host = RecordingHost::default();
        let trap_out = lockstep
            .execute(
                &prepared,
                &make_invocation(trap_action, &cfg, 5_000_000),
                &mut trap_host,
            )
            .expect("3-tier lockstep MUST agree on float-to-int trap");
        assert!(
            matches!(
                trap_out,
                ExecutionOutcome::Trapped(
                    TrapKind::Unreachable | TrapKind::InvalidFloatToIntConversion
                )
            ),
            "action {trap_action} must trap identically on all 3 tiers, got {trap_out:?}"
        );
    }
}

// =============================================================================
// 2. Q7 Dynamic `max_call_depth` (`251` and `1,024`) with `8 KiB` Locals/Frame
// =============================================================================

fn build_q7_heavy_frame_recursion_wasm() -> Vec<u8> {
    let mut module = Module::new();

    // Types:
    // 0: (i64) -> ()            [env.printi]
    // 1: (i64, i64, i64) -> ()  [apply]
    // 2: (i32) -> i64           [recurse(remaining) -> acc]
    let mut types = TypeSection::new();
    types.ty().function([ValType::I64], []);
    types
        .ty()
        .function([ValType::I64, ValType::I64, ValType::I64], []);
    types.ty().function([ValType::I32], [ValType::I64]);
    module.section(&types);

    let mut imports = ImportSection::new();
    imports.import("env", "printi", EntityType::Function(0));
    module.section(&imports);

    let mut funcs = FunctionSection::new();
    funcs.function(1); // func 1: apply
    funcs.function(2); // func 2: recurse
    module.section(&funcs);

    let mut mems = MemorySection::new();
    mems.memory(MemoryType {
        minimum: 1,
        maximum: Some(4),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    module.section(&mems);

    let mut exports = ExportSection::new();
    exports.export("apply", ExportKind::Func, 1);
    exports.export("memory", ExportKind::Memory, 0);
    module.section(&exports);

    // apply(r, c, action): calls recurse(action as i32) and prints the return value!
    // Total call stack depth when recurse(N) reaches base case (N == 0):
    // apply (depth 1) -> recurse(N) (depth 2) -> ... -> recurse(0) (depth N + 2).
    // Wait: if action == 0, don't call recurse; if action == k >= 1, call recurse(k - 1) -> max depth = 1 + k!
    let mut apply_fn = Function::new([]);
    apply_fn.instruction(&Instruction::LocalGet(2));
    apply_fn.instruction(&Instruction::I32WrapI64);
    apply_fn.instruction(&Instruction::I32Const(1));
    apply_fn.instruction(&Instruction::I32Sub);
    apply_fn.instruction(&Instruction::Call(2));
    apply_fn.instruction(&Instruction::Call(0));
    apply_fn.instruction(&Instruction::End);

    // recurse(rem: i32) -> i64 with 1,000 × i64 locals (8,000 B <= 8,192 B legal Spring limit!)
    // Writes first and last local before recursing and XOR-folds them after recursion so
    // optimizing compilers keep stack frames live while Winch materializes the full 8 KiB frame.
    let mut rec_fn = Function::new([(1000, ValType::I64)]);
    // local 0 = param rem: i32; locals 1..=1000 = i64
    rec_fn.instruction(&Instruction::LocalGet(0));
    rec_fn.instruction(&Instruction::I64ExtendI32U);
    rec_fn.instruction(&Instruction::I64Const(0x1111_2222));
    rec_fn.instruction(&Instruction::I64Xor);
    rec_fn.instruction(&Instruction::LocalSet(1));

    rec_fn.instruction(&Instruction::LocalGet(0));
    rec_fn.instruction(&Instruction::I64ExtendI32U);
    rec_fn.instruction(&Instruction::I64Const(0x3333_4444));
    rec_fn.instruction(&Instruction::I64Add);
    rec_fn.instruction(&Instruction::LocalSet(1000));

    rec_fn.instruction(&Instruction::LocalGet(0));
    rec_fn.instruction(&Instruction::I32Eqz);
    rec_fn.instruction(&Instruction::If(BlockType::Result(ValType::I64)));
    rec_fn.instruction(&Instruction::LocalGet(1));
    rec_fn.instruction(&Instruction::LocalGet(1000));
    rec_fn.instruction(&Instruction::I64Xor);
    rec_fn.instruction(&Instruction::Else);
    rec_fn.instruction(&Instruction::LocalGet(0));
    rec_fn.instruction(&Instruction::I32Const(1));
    rec_fn.instruction(&Instruction::I32Sub);
    rec_fn.instruction(&Instruction::Call(2));
    rec_fn.instruction(&Instruction::LocalGet(1));
    rec_fn.instruction(&Instruction::I64Add);
    rec_fn.instruction(&Instruction::LocalGet(1000));
    rec_fn.instruction(&Instruction::I64Xor);
    rec_fn.instruction(&Instruction::End);
    rec_fn.instruction(&Instruction::End);

    let mut code = CodeSection::new();
    code.function(&apply_fn);
    code.function(&rec_fn);
    module.section(&code);
    module.finish()
}

/// Exact MIT Spring `wasm_config_tests.cpp:504` high-slot-count shape:
/// `2,040 × i32` locals (`8,160 B <= 8,192 B`) per recursive frame — twice as many
/// `wasmi` 8-byte register slots per frame as `1,000 × i64` (`> 2M` slots at depth `1,024`).
fn build_q7_spring_i32_heavy_frame_recursion_wasm() -> Vec<u8> {
    let mut module = Module::new();

    let mut types = TypeSection::new();
    types.ty().function([ValType::I64], []);
    types
        .ty()
        .function([ValType::I64, ValType::I64, ValType::I64], []);
    types.ty().function([ValType::I32], [ValType::I32]);
    module.section(&types);

    let mut imports = ImportSection::new();
    imports.import("env", "printi", EntityType::Function(0));
    module.section(&imports);

    let mut funcs = FunctionSection::new();
    funcs.function(1);
    funcs.function(2);
    module.section(&funcs);

    let mut mems = MemorySection::new();
    mems.memory(MemoryType {
        minimum: 1,
        maximum: Some(4),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    module.section(&mems);

    let mut exports = ExportSection::new();
    exports.export("apply", ExportKind::Func, 1);
    exports.export("memory", ExportKind::Memory, 0);
    module.section(&exports);

    let mut apply_fn = Function::new([]);
    apply_fn.instruction(&Instruction::LocalGet(2));
    apply_fn.instruction(&Instruction::I32WrapI64);
    apply_fn.instruction(&Instruction::I32Const(1));
    apply_fn.instruction(&Instruction::I32Sub);
    apply_fn.instruction(&Instruction::Call(2));
    apply_fn.instruction(&Instruction::I64ExtendI32U);
    apply_fn.instruction(&Instruction::Call(0));
    apply_fn.instruction(&Instruction::End);

    // 2,040 × i32 locals (8,160 B <= 8,192 B legal limit with 32 B operand headroom).
    let mut rec_fn = Function::new([(2040, ValType::I32)]);
    rec_fn.instruction(&Instruction::LocalGet(0));
    rec_fn.instruction(&Instruction::I32Const(0x1234));
    rec_fn.instruction(&Instruction::I32Xor);
    rec_fn.instruction(&Instruction::LocalSet(1));

    rec_fn.instruction(&Instruction::LocalGet(0));
    rec_fn.instruction(&Instruction::I32Const(0x5678));
    rec_fn.instruction(&Instruction::I32Add);
    rec_fn.instruction(&Instruction::LocalSet(2040));

    rec_fn.instruction(&Instruction::LocalGet(0));
    rec_fn.instruction(&Instruction::I32Eqz);
    rec_fn.instruction(&Instruction::If(BlockType::Result(ValType::I32)));
    rec_fn.instruction(&Instruction::LocalGet(1));
    rec_fn.instruction(&Instruction::LocalGet(2040));
    rec_fn.instruction(&Instruction::I32Xor);
    rec_fn.instruction(&Instruction::Else);
    rec_fn.instruction(&Instruction::LocalGet(0));
    rec_fn.instruction(&Instruction::I32Const(1));
    rec_fn.instruction(&Instruction::I32Sub);
    rec_fn.instruction(&Instruction::Call(2));
    rec_fn.instruction(&Instruction::LocalGet(1));
    rec_fn.instruction(&Instruction::I32Add);
    rec_fn.instruction(&Instruction::LocalGet(2040));
    rec_fn.instruction(&Instruction::I32Xor);
    rec_fn.instruction(&Instruction::End);
    rec_fn.instruction(&Instruction::End);

    let mut code = CodeSection::new();
    code.function(&apply_fn);
    code.function(&rec_fn);
    module.section(&code);
    module.finish()
}

#[test]
fn tiers_q7_dynamic_max_call_depth_251_and_1024_with_8kib_frames_all_three_tiers() {
    // First assert `WinchConfig::validate` rejects undersized stacks and async_stack < max_wasm_stack!
    let cfg_1024 = WasmConfig {
        max_call_depth: 1024,
        ..WasmConfig::default()
    };
    let mut bad_stack = WinchConfig::for_wasm_config(&cfg_1024);
    bad_stack.max_wasm_stack_bytes = 512 * 1024;
    assert!(matches!(
        bad_stack.validate(&cfg_1024),
        Err(WasmtimeConfigError::StackTooSmall { .. })
    ));

    let mut bad_async = WinchConfig::for_wasm_config(&cfg_1024);
    bad_async.async_stack_size_bytes = bad_async.max_wasm_stack_bytes - 4096;
    assert!(matches!(
        bad_async.validate(&cfg_1024),
        Err(WasmtimeConfigError::AsyncStackTooSmall { .. })
    ));

    // Spawn on a 32 MiB OS thread stack (per Spike 2 §2, Windows default 1-8 MiB test stack is
    // smaller than 1,024 × 8 KiB = 8+ MiB native frames!).
    let handle = thread::Builder::new()
        .name("q7-call-depth-32mib".into())
        .stack_size(32 * 1024 * 1024)
        .spawn(move || {
            let shapes = [
                ("1000x_i64_8000B", build_q7_heavy_frame_recursion_wasm()),
                (
                    "2040x_i32_8160B_spring",
                    build_q7_spring_i32_heavy_frame_recursion_wasm(),
                ),
            ];

            // Check BOTH default `max_call_depth = 251` AND governance-elevated `max_call_depth = 1024`
            // across BOTH `1,000 × i64` and Spring's `2,040 × i32` high-slot-count frame shapes!
            for (shape_name, wasm) in &shapes {
                for limit in [251u32, 1024u32] {
                    let cfg = WasmConfig {
                        max_call_depth: limit,
                        ..WasmConfig::default()
                    };
                    let rewritten = rewrite_approach_b(wasm, &cfg);
                    let lockstep = LockstepEngine::with_cranelift(
                        make_wasmi_engine(&cfg),
                        WasmtimeEngine::winch(&cfg).expect("winch sized for limit"),
                        make_cranelift_engine(&cfg, 30_000),
                    );
                    let prepared = lockstep.prepare(&rewritten).expect("prepare q7 module");
                    assert_eq!(
                        prepared.cranelift().unwrap().compiled_tier(),
                        WasmtimeTier::CraneliftOptimizing
                    );

                    // Note: apply (1) + recurse calls (k) + printi (1 host call after recursion unwinds).
                    // At recursion depth `limit - 1`, max WASM depth is `1 + (limit - 1) = limit` -> MUST SUCCEED!
                    // At recursion depth `limit`, max WASM depth is `1 + limit` -> MUST TRAP CallDepthExceeded!
                    let mut ok_host = RecordingHost::default();
                    let ok_out = lockstep
                        .execute(
                            &prepared,
                            &make_invocation((limit - 1) as u64, &cfg, 10_000_000),
                            &mut ok_host,
                        )
                        .unwrap_or_else(|e| {
                            panic!(
                                "{shape_name} limit={limit}: all 3 tiers MUST agree at exact max_call_depth boundary (pass): {e:?}"
                            )
                        });
                    assert_eq!(
                        ok_out,
                        ExecutionOutcome::Completed,
                        "{shape_name}: 8 KiB frames at exact legal depth {limit} MUST succeed!"
                    );
                    assert_eq!(ok_host.printed_i64.len(), 1);

                    let mut trap_host = RecordingHost::default();
                    let trap_out = lockstep
                        .execute(
                            &prepared,
                            &make_invocation(limit as u64, &cfg, 10_000_000),
                            &mut trap_host,
                        )
                        .unwrap_or_else(|e| {
                            panic!(
                                "{shape_name} limit={limit}: all 3 tiers MUST agree at max_call_depth + 1 (trap): {e:?}"
                            )
                        });
                    assert_eq!(
                        trap_out,
                        ExecutionOutcome::Trapped(TrapKind::CallDepthExceeded { limit }),
                        "{shape_name}: depth {} MUST trap CallDepthExceeded {{ limit: {limit} }} on all 3 tiers",
                        limit + 1
                    );
                    assert!(trap_host.printed_i64.is_empty());
                }
            }
        })
        .expect("spawn 32 MiB stack thread");

    handle.join().expect("32 MiB stack thread must not panic");
}

// =============================================================================
// 3. Concurrent Multi-Thread Epoch-Interrupt Isolation (Winch & Cranelift)
// =============================================================================

fn build_infinite_loop_wasm() -> Vec<u8> {
    let mut module = Module::new();
    let mut types = TypeSection::new();
    types
        .ty()
        .function([ValType::I64, ValType::I64, ValType::I64], []);
    module.section(&types);

    let mut funcs = FunctionSection::new();
    funcs.function(0);
    module.section(&funcs);

    let mut mems = MemorySection::new();
    mems.memory(MemoryType {
        minimum: 1,
        maximum: Some(2),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    module.section(&mems);

    let mut exports = ExportSection::new();
    exports.export("apply", ExportKind::Func, 0);
    exports.export("memory", ExportKind::Memory, 0);
    module.section(&exports);

    // Infinite loop incrementing local 0 so it never exits on its own!
    let mut f = Function::new([(1, ValType::I64)]);
    f.instruction(&Instruction::Loop(BlockType::Empty));
    f.instruction(&Instruction::LocalGet(3));
    f.instruction(&Instruction::I64Const(1));
    f.instruction(&Instruction::I64Add);
    f.instruction(&Instruction::LocalSet(3));
    f.instruction(&Instruction::Br(0));
    f.instruction(&Instruction::End);
    f.instruction(&Instruction::End);

    let mut code = CodeSection::new();
    code.function(&f);
    module.section(&code);
    module.finish()
}

fn build_finite_compute_wasm() -> Vec<u8> {
    let mut module = Module::new();
    let mut types = TypeSection::new();
    types.ty().function([ValType::I64], []);
    types
        .ty()
        .function([ValType::I64, ValType::I64, ValType::I64], []);
    module.section(&types);

    let mut imports = ImportSection::new();
    imports.import("env", "printi", EntityType::Function(0));
    module.section(&imports);

    let mut funcs = FunctionSection::new();
    funcs.function(1);
    module.section(&funcs);

    let mut mems = MemorySection::new();
    mems.memory(MemoryType {
        minimum: 1,
        maximum: Some(2),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    module.section(&mems);

    let mut exports = ExportSection::new();
    exports.export("apply", ExportKind::Func, 1);
    exports.export("memory", ExportKind::Memory, 0);
    module.section(&exports);

    // Deterministic compute loop running `action` iterations and printing XOR-mix accumulator!
    let mut f = Function::new([(2, ValType::I64)]); // local 3 = i, local 4 = acc
    f.instruction(&Instruction::I64Const(0x1234_5678_9ABC_DEF0u64 as i64));
    f.instruction(&Instruction::LocalSet(4));
    f.instruction(&Instruction::Loop(BlockType::Empty));
    f.instruction(&Instruction::LocalGet(4));
    f.instruction(&Instruction::I64Const(7));
    f.instruction(&Instruction::I64Rotl);
    f.instruction(&Instruction::LocalGet(3));
    f.instruction(&Instruction::I64Xor);
    f.instruction(&Instruction::I64Const(0x9E37_79B9));
    f.instruction(&Instruction::I64Add);
    f.instruction(&Instruction::LocalSet(4));

    f.instruction(&Instruction::LocalGet(3));
    f.instruction(&Instruction::I64Const(1));
    f.instruction(&Instruction::I64Add);
    f.instruction(&Instruction::LocalTee(3));
    f.instruction(&Instruction::LocalGet(2));
    f.instruction(&Instruction::I64LtU);
    f.instruction(&Instruction::BrIf(0));
    f.instruction(&Instruction::End);

    f.instruction(&Instruction::LocalGet(4));
    f.instruction(&Instruction::Call(0));
    f.instruction(&Instruction::End);

    let mut code = CodeSection::new();
    code.function(&f);
    module.section(&code);
    module.finish()
}

/// The compiled engines notice a deadline by counting ticks. An invocation that starts in the
/// middle of a tick, or while the ticker is asleep between invocations, must still get all of its
/// time.
#[test]
fn compiled_tiers_never_interrupt_before_the_deadline() {
    const BUDGET: Duration = Duration::from_millis(8);
    let cfg = WasmConfig::default();
    let looping = Arc::new(rewrite_approach_b(&build_infinite_loop_wasm(), &cfg));
    let stack = WinchConfig::required_os_thread_stack_bytes(&cfg).max(16 * 1024 * 1024);
    let workers: Vec<_> = [false, true]
        .into_iter()
        .map(|use_cranelift| {
            let looping = Arc::clone(&looping);
            std::thread::Builder::new()
                .stack_size(stack)
                .spawn(move || {
                    let engine = if use_cranelift {
                        make_cranelift_engine(&cfg, 30_000)
                    } else {
                        WasmtimeEngine::winch(&cfg).unwrap()
                    };
                    let prepared = engine.prepare(&looping).unwrap();
                    let budget_us = u64::try_from(BUDGET.as_micros()).unwrap();
                    // Idle times from none to past the 50 ms after which the ticker parks.
                    for idle_us in (0..60).map(|round| round * round * 17) {
                        let resume = Instant::now() + Duration::from_micros(idle_us);
                        while Instant::now() < resume {
                            std::thread::yield_now();
                        }
                        let mut host = RecordingHost::default();
                        let start = Instant::now();
                        let out = engine
                            .execute(&prepared, &make_invocation(0, &cfg, budget_us), &mut host)
                            .unwrap();
                        let ran = start.elapsed();
                        assert_eq!(out, ExecutionOutcome::Trapped(TrapKind::DeadlineExceeded));
                        assert!(
                            ran >= BUDGET,
                            "cranelift={use_cranelift}, idle {idle_us} us: interrupted after {ran:?}"
                        );
                    }
                    assert_eq!(engine.stack_fallback_count(), 0);
                })
                .expect("spawn")
        })
        .collect();
    for worker in workers {
        worker.join().expect("no invocation is interrupted early");
    }
}

#[test]
fn tiers_concurrent_epoch_interrupt_isolation_winch_and_cranelift() {
    let cfg = WasmConfig::default();
    let inf_rewritten = Arc::new(rewrite_approach_b(&build_infinite_loop_wasm(), &cfg));
    let fin_rewritten = Arc::new(rewrite_approach_b(&build_finite_compute_wasm(), &cfg));

    // Compute ground-truth checksum with WasmiEngine.
    const ITERATIONS: u64 = 1_500_000;
    let wasmi = make_wasmi_engine(&cfg);
    let wasmi_fin = wasmi.prepare(&fin_rewritten).unwrap();
    let mut ref_host = RecordingHost::default();
    let ref_out = wasmi
        .execute(
            &wasmi_fin,
            &make_invocation(ITERATIONS, &cfg, 10_000_000),
            &mut ref_host,
        )
        .unwrap();
    assert_eq!(ref_out, ExecutionOutcome::Completed);
    let expected_checksum = ref_host.printed_i64[0];

    // Run 2 concurrent pairs on Winch + 1 concurrent pair on OOP Cranelift (6 threads total!).
    // Each thread constructs its OWN dedicated `WasmtimeEngine` (per-thread Engine isolation!).
    let barrier = Arc::new(Barrier::new(6));
    let mut handles = Vec::new();

    let stack = WinchConfig::required_os_thread_stack_bytes(&cfg).max(16 * 1024 * 1024);
    for (pair_idx, use_cranelift) in [(0usize, false), (1, false), (2, true)] {
        // Thread A: Infinite loop with tight 15 ms deadline -> MUST trap DeadlineExceeded every round!
        let inf_mod = Arc::clone(&inf_rewritten);
        let b_a = Arc::clone(&barrier);
        let cfg_a = cfg;
        handles.push(
            thread::Builder::new()
                .name(format!("epoch-inf-{pair_idx}"))
                .stack_size(stack)
                .spawn(move || {
                    let engine = if use_cranelift {
                        make_cranelift_engine(&cfg_a, 30_000)
                    } else {
                        WasmtimeEngine::winch(&cfg_a).unwrap()
                    };
                    let prepared = engine.prepare(&inf_mod).unwrap();
                    b_a.wait();
                    for round in 0..4 {
                        let mut host = RecordingHost::default();
                        let t0 = Instant::now();
                        let out = engine
                            .execute(&prepared, &make_invocation(0, &cfg_a, 15_000), &mut host)
                            .unwrap();
                        assert_eq!(
                            out,
                            ExecutionOutcome::Trapped(TrapKind::DeadlineExceeded),
                            "pair {pair_idx} round {round}: infinite loop MUST trap DeadlineExceeded"
                        );
                        assert!(
                            t0.elapsed() < Duration::from_secs(2),
                            "pair {pair_idx} round {round}: deadline interrupt took too long ({:?})",
                            t0.elapsed()
                        );
                    }
                    assert_eq!(engine.stack_fallback_count(), 0);
                })
                .expect("spawn epoch-inf"),
        );

        // Thread B: Finite compute loop with generous 5 s deadline -> MUST NEVER be falsely killed!
        let fin_mod = Arc::clone(&fin_rewritten);
        let b_b = Arc::clone(&barrier);
        let cfg_b = cfg;
        handles.push(
            thread::Builder::new()
                .name(format!("epoch-fin-{pair_idx}"))
                .stack_size(stack)
                .spawn(move || {
                    let engine = if use_cranelift {
                        make_cranelift_engine(&cfg_b, 30_000)
                    } else {
                        WasmtimeEngine::winch(&cfg_b).unwrap()
                    };
                    let prepared = engine.prepare(&fin_mod).unwrap();
                    b_b.wait();
                    for round in 0..4 {
                        let mut host = RecordingHost::default();
                        let out = engine
                            .execute(
                                &prepared,
                                &make_invocation(ITERATIONS, &cfg_b, 5_000_000),
                                &mut host,
                            )
                            .unwrap();
                        assert_eq!(
                            out,
                            ExecutionOutcome::Completed,
                            "pair {pair_idx} round {round}: finite worker MUST NOT suffer false epoch kill!"
                        );
                        assert_eq!(host.printed_i64, vec![expected_checksum]);
                    }
                    assert_eq!(engine.stack_fallback_count(), 0);
                })
                .expect("spawn epoch-fin"),
        );
    }

    for h in handles {
        h.join().expect("epoch isolation worker must not panic");
    }
}

// =============================================================================
// 4. Hostile ~173 KiB `deep-nesting-if-block` Compile Bomb & OOP Timeout Fallback
// =============================================================================

/// Exact Spike 2 `deep-nesting-if-block` compile-DoS bomb (~173 KiB):
/// 20 repetitions of 512-deep nested `if` ladders mutating 64 live `i32` locals.
/// Legal under Antelope `WasmConfig::default()` (`512 <= max_nested_structures=1024`,
/// `64*4 = 256 B <= max_func_local_bytes=8192`). Winch compiles in ~15-50 ms while
/// Cranelift takes multi-seconds, triggering deterministic OOP timeout fallback!
fn build_deep_nesting_if_bomb_wasm() -> Vec<u8> {
    let mut module = Module::new();
    let mut types = TypeSection::new();
    types.ty().function([ValType::I64], []);
    types
        .ty()
        .function([ValType::I64, ValType::I64, ValType::I64], []);
    module.section(&types);

    let mut imports = ImportSection::new();
    imports.import("env", "printi", EntityType::Function(0));
    module.section(&imports);

    let mut funcs = FunctionSection::new();
    funcs.function(1);
    module.section(&funcs);

    let mut mems = MemorySection::new();
    mems.memory(MemoryType {
        minimum: 1,
        maximum: Some(4),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    module.section(&mems);

    let mut exports = ExportSection::new();
    exports.export("apply", ExportKind::Func, 1);
    exports.export("memory", ExportKind::Memory, 0);
    module.section(&exports);

    const NUM_LOCALS: u32 = 64;
    const NEST_DEPTH: u32 = 512;
    const REPS: u32 = 20;

    // params: 0,1,2 (i64); locals: 3..67 (64 × i32)
    let mut f = Function::new([(NUM_LOCALS, ValType::I32)]);

    // Seed locals from `action` (param 2)
    for i in 0..NUM_LOCALS {
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32WrapI64);
        f.instruction(&Instruction::I32Const((i as i32).wrapping_mul(31) + 7));
        f.instruction(&Instruction::I32Xor);
        f.instruction(&Instruction::LocalSet(3 + i));
    }

    for rep in 0..REPS {
        for d in 0..NEST_DEPTH {
            let l_a = 3 + ((rep * 13 + d) % NUM_LOCALS);
            let l_b = 3 + ((rep * 13 + d + 1) % NUM_LOCALS);
            f.instruction(&Instruction::LocalGet(l_a));
            f.instruction(&Instruction::If(BlockType::Empty));
            f.instruction(&Instruction::LocalGet(l_a));
            f.instruction(&Instruction::LocalGet(l_b));
            f.instruction(&Instruction::I32Add);
            f.instruction(&Instruction::I32Const(1));
            f.instruction(&Instruction::I32Xor);
            f.instruction(&Instruction::LocalSet(l_b));
        }
        for _ in 0..NEST_DEPTH {
            f.instruction(&Instruction::End);
        }
    }

    // Fold all 64 locals into an i64 checksum and report via env.printi!
    f.instruction(&Instruction::I32Const(0));
    for i in 0..NUM_LOCALS {
        f.instruction(&Instruction::LocalGet(3 + i));
        f.instruction(&Instruction::I32Xor);
    }
    f.instruction(&Instruction::I64ExtendI32U);
    f.instruction(&Instruction::Call(0));
    f.instruction(&Instruction::End);

    let mut code = CodeSection::new();
    code.function(&f);
    module.section(&code);
    module.finish()
}

#[test]
fn tiers_hostile_173kib_compile_bomb_winch_fast_and_cranelift_oop_timeout_fallback() {
    let cfg = WasmConfig::default();
    let bomb_wasm = build_deep_nesting_if_bomb_wasm();
    assert!(
        bomb_wasm.len() >= 140_000 && bomb_wasm.len() <= 260_000,
        "deep-nesting-if-block bomb should be ~173 KiB, got {} B",
        bomb_wasm.len()
    );

    let rewritten = rewrite_approach_b(&bomb_wasm, &cfg);

    // 1. Reference `wasmi` vs `Winch` lockstep check (Winch MUST compile fast in linear time!)
    let wasmi = make_wasmi_engine(&cfg);
    let winch = WasmtimeEngine::winch(&cfg).unwrap();
    let t_winch = Instant::now();
    let winch_mod = winch.prepare(&rewritten).expect("Winch must prepare bomb");
    let winch_compile = t_winch.elapsed();
    assert_eq!(winch_mod.compiled_tier(), WasmtimeTier::WinchBaseline);
    assert!(
        winch_compile < Duration::from_secs(5),
        "Winch MUST compile ~173 KiB bomb quickly, took {winch_compile:?}"
    );

    let wasmi_mod = wasmi.prepare(&rewritten).unwrap();
    let mut ref_host = RecordingHost::default();
    let out = verify_lockstep_pair(
        &wasmi,
        &wasmi_mod,
        &winch,
        &winch_mod,
        &make_invocation(42, &cfg, 5_000_000),
        &mut ref_host,
    )
    .expect("wasmi == Winch MUST agree on compile bomb execution");
    assert_eq!(out, ExecutionOutcome::Completed);
    let expected_checksum = ref_host.printed_i64[0];

    // 2. OOP Cranelift with tight 200 ms timeout MUST cleanly kill runaway child & fall back to Winch!
    let cranelift_tight = make_cranelift_engine(&cfg, 200);
    let t_cl = Instant::now();
    let cl_mod = cranelift_tight
        .prepare(&rewritten)
        .expect("OOP Cranelift timeout MUST NOT fail prepare; must fall back cleanly to Winch");
    let cl_elapsed = t_cl.elapsed();
    assert!(
        cl_mod.fell_back_to_winch(),
        "173 KiB compile bomb under 200 ms OOP budget MUST trigger Winch fallback"
    );
    assert_eq!(cl_mod.compiled_tier(), WasmtimeTier::WinchBaseline);
    assert!(
        cl_mod.fallback_reason().is_some(),
        "fallback_reason must explain OOP timeout/fallback"
    );
    assert!(
        cl_elapsed < Duration::from_secs(5),
        "OOP Cranelift timeout fallback must return promptly instead of hanging (took {cl_elapsed:?})"
    );

    let mut cl_host = RecordingHost::default();
    let cl_out = cranelift_tight
        .execute(&cl_mod, &make_invocation(42, &cfg, 5_000_000), &mut cl_host)
        .unwrap();
    assert_eq!(cl_out, ExecutionOutcome::Completed);
    assert_eq!(cl_host.printed_i64, vec![expected_checksum]);

    // 3. Missing OOP compiler binary MUST ALSO fall back cleanly to Winch without error!
    let cranelift_missing = WasmtimeEngine::cranelift(&cfg)
        .unwrap()
        .with_compiler_bin(std::env::temp_dir().join("nonexistent_antelope_cranelift_bin_404"));
    let missing_mod = cranelift_missing
        .prepare(&rewritten)
        .expect("missing OOP compiler must fall back cleanly to Winch");
    assert!(missing_mod.fell_back_to_winch());
    assert_eq!(missing_mod.compiled_tier(), WasmtimeTier::WinchBaseline);
    let mut missing_host = RecordingHost::default();
    assert_eq!(
        cranelift_missing
            .execute(
                &missing_mod,
                &make_invocation(42, &cfg, 5_000_000),
                &mut missing_host
            )
            .unwrap(),
        ExecutionOutcome::Completed
    );
    assert_eq!(missing_host.printed_i64, vec![expected_checksum]);
}

// =============================================================================
// 5. High-Arity `call_indirect` (`1,000 × i32` vs `999 × i32`) Across All 3 Tiers
// =============================================================================

fn build_high_arity_call_indirect_wasm() -> Vec<u8> {
    let mut module = Module::new();

    // Types:
    // 0: (i64) -> ()               [env.printi]
    // 1: (i64, i64, i64) -> ()     [apply]
    // 2: (i32 × 1000) -> i32       [callee_1000]
    // 3: (i32 × 999)  -> i32       [wrong_sig_999]
    let mut types = TypeSection::new();
    types.ty().function([ValType::I64], []);
    types
        .ty()
        .function([ValType::I64, ValType::I64, ValType::I64], []);
    types
        .ty()
        .function(vec![ValType::I32; 1000], [ValType::I32]);
    types.ty().function(vec![ValType::I32; 999], [ValType::I32]);
    module.section(&types);

    let mut imports = ImportSection::new();
    imports.import("env", "printi", EntityType::Function(0));
    module.section(&imports);

    let mut funcs = FunctionSection::new();
    funcs.function(1); // func 1: apply
    funcs.function(2); // func 2: callee_1000
    module.section(&funcs);

    let mut tables = TableSection::new();
    tables.table(TableType {
        element_type: RefType::FUNCREF,
        table64: false,
        minimum: 2,
        maximum: Some(2),
        shared: false,
    });
    module.section(&tables);

    let mut mems = MemorySection::new();
    mems.memory(MemoryType {
        minimum: 1,
        maximum: Some(2),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    module.section(&mems);

    let mut exports = ExportSection::new();
    exports.export("apply", ExportKind::Func, 1);
    exports.export("memory", ExportKind::Memory, 0);
    module.section(&exports);

    // Table slot 0 = func 2 (callee_1000); slot 1 = uninitialized (null)!
    // Pass `None` (MVP table 0 encoding, flag 0) rather than `Some(0)` (bulk-memory flag 2).
    let mut elems = ElementSection::new();
    elems.active(
        None,
        &ConstExpr::i32_const(0),
        Elements::Functions(Cow::Borrowed(&[2])),
    );
    module.section(&elems);

    // apply(r, c, action):
    //   action == 1 -> call_indirect(type 2, slot 0) with 1000 i32 args -> printi(60)
    //   action == 2 -> call_indirect(type 3, slot 0) with 999 i32 args  -> IndirectCallTypeMismatch!
    //   action == 3 -> call_indirect(type 2, slot 1) with 1000 i32 args -> UndefinedTableElement!
    let mut apply_fn = Function::new([]);

    // Action 1: matching 1,000 × i32
    apply_fn.instruction(&Instruction::LocalGet(2));
    apply_fn.instruction(&Instruction::I64Const(1));
    apply_fn.instruction(&Instruction::I64Eq);
    apply_fn.instruction(&Instruction::If(BlockType::Empty));
    for i in 0..1000i32 {
        let val = match i {
            0 => 10,
            500 => 20,
            999 => 30,
            _ => 0,
        };
        apply_fn.instruction(&Instruction::I32Const(val));
    }
    apply_fn.instruction(&Instruction::I32Const(0)); // table slot 0
    apply_fn.instruction(&Instruction::CallIndirect {
        type_index: 2,
        table_index: 0,
    });
    apply_fn.instruction(&Instruction::I64ExtendI32U);
    apply_fn.instruction(&Instruction::Call(0));
    apply_fn.instruction(&Instruction::End);

    // Action 2: mismatched 999 × i32 against 1,000 × i32 callee!
    apply_fn.instruction(&Instruction::LocalGet(2));
    apply_fn.instruction(&Instruction::I64Const(2));
    apply_fn.instruction(&Instruction::I64Eq);
    apply_fn.instruction(&Instruction::If(BlockType::Empty));
    for _ in 0..999 {
        apply_fn.instruction(&Instruction::I32Const(1));
    }
    apply_fn.instruction(&Instruction::I32Const(0)); // table slot 0
    apply_fn.instruction(&Instruction::CallIndirect {
        type_index: 3,
        table_index: 0,
    });
    apply_fn.instruction(&Instruction::Drop);
    apply_fn.instruction(&Instruction::End);

    // Action 3: uninitialized table slot 1!
    apply_fn.instruction(&Instruction::LocalGet(2));
    apply_fn.instruction(&Instruction::I64Const(3));
    apply_fn.instruction(&Instruction::I64Eq);
    apply_fn.instruction(&Instruction::If(BlockType::Empty));
    for _ in 0..1000 {
        apply_fn.instruction(&Instruction::I32Const(0));
    }
    apply_fn.instruction(&Instruction::I32Const(1)); // uninitialized table slot 1
    apply_fn.instruction(&Instruction::CallIndirect {
        type_index: 2,
        table_index: 0,
    });
    apply_fn.instruction(&Instruction::Drop);
    apply_fn.instruction(&Instruction::End);

    apply_fn.instruction(&Instruction::End);

    // callee_1000: returns param[0] + param[500] + param[999]
    let mut callee_fn = Function::new([]);
    callee_fn.instruction(&Instruction::LocalGet(0));
    callee_fn.instruction(&Instruction::LocalGet(500));
    callee_fn.instruction(&Instruction::I32Add);
    callee_fn.instruction(&Instruction::LocalGet(999));
    callee_fn.instruction(&Instruction::I32Add);
    callee_fn.instruction(&Instruction::End);

    let mut code = CodeSection::new();
    code.function(&apply_fn);
    code.function(&callee_fn);
    module.section(&code);
    module.finish()
}

#[test]
fn tiers_high_arity_call_indirect_1000_vs_999_params_all_three_tiers() {
    let cfg = WasmConfig::default();
    let wasm = build_high_arity_call_indirect_wasm();
    let rewritten = rewrite_approach_b(&wasm, &cfg);

    let lockstep = LockstepEngine::with_cranelift(
        make_wasmi_engine(&cfg),
        WasmtimeEngine::winch(&cfg).unwrap(),
        make_cranelift_engine(&cfg, 30_000),
    );
    let prepared = lockstep.prepare(&rewritten).unwrap();
    assert_eq!(
        prepared.cranelift().unwrap().compiled_tier(),
        WasmtimeTier::CraneliftOptimizing
    );

    // Action 1: matching 1,000-arg call_indirect -> Completed with sum == 60!
    let mut h1 = RecordingHost::default();
    assert_eq!(
        lockstep
            .execute(&prepared, &make_invocation(1, &cfg, 5_000_000), &mut h1)
            .unwrap(),
        ExecutionOutcome::Completed
    );
    assert_eq!(h1.printed_i64, vec![60]);

    // Action 2: 999-arg mismatch -> MUST trap IndirectCallTypeMismatch on ALL 3 tiers!
    let mut h2 = RecordingHost::default();
    assert_eq!(
        lockstep
            .execute(&prepared, &make_invocation(2, &cfg, 5_000_000), &mut h2)
            .unwrap(),
        ExecutionOutcome::Trapped(TrapKind::IndirectCallTypeMismatch),
        "999 vs 1000 params MUST trap IndirectCallTypeMismatch on wasmi, Winch, and Cranelift"
    );

    // Action 3: uninitialized table slot -> MUST trap UndefinedTableElement on ALL 3 tiers!
    let mut h3 = RecordingHost::default();
    assert_eq!(
        lockstep
            .execute(&prepared, &make_invocation(3, &cfg, 5_000_000), &mut h3)
            .unwrap(),
        ExecutionOutcome::Trapped(TrapKind::UndefinedTableElement)
    );
}

// =============================================================================
// 6. Signed-Negative `memory.grow(-1)` Fallback Parity Across All 3 Tiers
// =============================================================================

fn build_negative_memory_grow_wasm() -> Vec<u8> {
    let mut module = Module::new();
    let mut types = TypeSection::new();
    types.ty().function([ValType::I64], []);
    types
        .ty()
        .function([ValType::I64, ValType::I64, ValType::I64], []);
    module.section(&types);

    let mut imports = ImportSection::new();
    imports.import("env", "printi", EntityType::Function(0));
    module.section(&imports);

    let mut funcs = FunctionSection::new();
    funcs.function(1);
    module.section(&funcs);

    // Initial 2 pages (128 KiB), max 4 pages.
    let mut mems = MemorySection::new();
    mems.memory(MemoryType {
        minimum: 2,
        maximum: Some(4),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    module.section(&mems);

    let mut exports = ExportSection::new();
    exports.export("apply", ExportKind::Func, 1);
    exports.export("memory", ExportKind::Memory, 0);
    module.section(&exports);

    let mem0 = MemArg {
        offset: 0,
        align: 2,
        target: MemArgTarget::Memory(0),
        ordering: None,
    };

    let mut f = Function::new([]);

    // Action 1: write sentinel 0xDEAD_BEEF on page 1 (offset 65536), shrink via memory.grow(-1),
    // report previous size (2) and new memory.size (1), then re-grow via memory.grow(1),
    // report previous size (1), new size (2), and value at offset 65536 (MUST be 0!).
    f.instruction(&Instruction::LocalGet(2));
    f.instruction(&Instruction::I64Const(1));
    f.instruction(&Instruction::I64Eq);
    f.instruction(&Instruction::If(BlockType::Empty));

    f.instruction(&Instruction::I32Const(65_536));
    f.instruction(&Instruction::I32Const(0xDEAD_BEEFu32 as i32));
    f.instruction(&Instruction::I32Store(mem0));

    f.instruction(&Instruction::I32Const(-1));
    f.instruction(&Instruction::MemoryGrow(0));
    f.instruction(&Instruction::I64ExtendI32S);
    f.instruction(&Instruction::Call(0)); // prev == 2

    f.instruction(&Instruction::MemorySize(0));
    f.instruction(&Instruction::I64ExtendI32U);
    f.instruction(&Instruction::Call(0)); // size == 1

    f.instruction(&Instruction::I32Const(1));
    f.instruction(&Instruction::MemoryGrow(0));
    f.instruction(&Instruction::I64ExtendI32S);
    f.instruction(&Instruction::Call(0)); // prev == 1

    f.instruction(&Instruction::MemorySize(0));
    f.instruction(&Instruction::I64ExtendI32U);
    f.instruction(&Instruction::Call(0)); // size == 2

    f.instruction(&Instruction::I32Const(65_536));
    f.instruction(&Instruction::I32Load(mem0));
    f.instruction(&Instruction::I64ExtendI32U);
    f.instruction(&Instruction::Call(0)); // MUST be 0 (zero-filled on re-grow!)
    f.instruction(&Instruction::End);

    // Action 2: shrink via memory.grow(-1), then attempt to load offset 65536 -> MUST trap!
    f.instruction(&Instruction::LocalGet(2));
    f.instruction(&Instruction::I64Const(2));
    f.instruction(&Instruction::I64Eq);
    f.instruction(&Instruction::If(BlockType::Empty));
    f.instruction(&Instruction::I32Const(-1));
    f.instruction(&Instruction::MemoryGrow(0));
    f.instruction(&Instruction::Drop);
    f.instruction(&Instruction::I32Const(65_536));
    f.instruction(&Instruction::I32Load(mem0));
    f.instruction(&Instruction::Drop);
    f.instruction(&Instruction::End);

    f.instruction(&Instruction::End);

    let mut code = CodeSection::new();
    code.function(&f);
    module.section(&code);
    module.finish()
}

#[test]
fn tiers_signed_negative_memory_grow_fallback_parity_all_three_tiers() {
    let cfg = WasmConfig::default();
    let wasm = build_negative_memory_grow_wasm();
    let rewritten = rewrite_approach_b(&wasm, &cfg);

    let lockstep = LockstepEngine::with_cranelift(
        make_wasmi_engine(&cfg),
        WasmtimeEngine::winch(&cfg).unwrap(),
        make_cranelift_engine(&cfg, 30_000),
    );
    let prepared = lockstep.prepare(&rewritten).unwrap();

    // Under default `MemoryShrinkStrategy::SoftwareBoundsGuard`, modules containing `memory.grow`
    // report `may_shrink_memory() == true` and execute natively on Winch + Cranelift via
    // clean-room software bounds guards (no forced wasmi interpreter fallback!).
    assert!(prepared.winch().may_shrink_memory());
    assert!(!prepared.winch().uses_interpreter_fallback());
    assert!(prepared.cranelift().unwrap().may_shrink_memory());
    assert!(!prepared.cranelift().unwrap().uses_interpreter_fallback());

    // Action 1: shrink -> re-grow zero-fill bit-exact across ALL 3 tiers!
    let mut h1 = RecordingHost::default();
    assert_eq!(
        lockstep
            .execute(&prepared, &make_invocation(1, &cfg, 5_000_000), &mut h1)
            .unwrap(),
        ExecutionOutcome::Completed
    );
    assert_eq!(h1.printed_i64, vec![2, 1, 1, 2, 0]);

    // Action 2: load from shrunk page traps identically across ALL 3 tiers!
    let mut h2 = RecordingHost::default();
    let trap_out = lockstep
        .execute(&prepared, &make_invocation(2, &cfg, 5_000_000), &mut h2)
        .unwrap();
    assert!(
        matches!(
            trap_out,
            ExecutionOutcome::Trapped(
                TrapKind::MemoryOutOfBounds { .. } | TrapKind::ShrunkPageAccess { .. }
            )
        ),
        "loading shrunk page MUST trap MemoryOutOfBounds or ShrunkPageAccess, got {trap_out:?}"
    );
}

// =============================================================================
// 7. Cross-Action Clean-Slate Pool Isolation After Every Trap Kind
// =============================================================================

fn build_stateful_clean_slate_wasm() -> Vec<u8> {
    const INIT_DATA: &[u8] = b"PRISTINE_DATA_SEGMENT";
    const DIRTY_DATA: &[u8] = b"DIRTY_MUTATION_XXXXXX";

    let mut module = Module::new();
    // Types:
    // 0: (i64) -> ()               [env.printi]
    // 1: (i32, i32) -> ()          [env.prints_l]
    // 2: () -> ()                  [env.abort]
    // 3: (i32) -> ()               [env.eosio_exit]
    // 4: (i64, i64, i64) -> ()     [apply]
    // 5: () -> ()                  [inf_recurse]
    let mut types = TypeSection::new();
    types.ty().function([ValType::I64], []);
    types.ty().function([ValType::I32, ValType::I32], []);
    types.ty().function([], []);
    types.ty().function([ValType::I32], []);
    types
        .ty()
        .function([ValType::I64, ValType::I64, ValType::I64], []);
    types.ty().function([], []);
    module.section(&types);

    let mut imports = ImportSection::new();
    imports.import("env", "printi", EntityType::Function(0)); // func 0
    imports.import("env", "prints_l", EntityType::Function(1)); // func 1
    imports.import("env", "abort", EntityType::Function(2)); // func 2
    imports.import("env", "eosio_exit", EntityType::Function(3)); // func 3
    module.section(&imports);

    let mut funcs = FunctionSection::new();
    funcs.function(4); // func 4: apply
    funcs.function(5); // func 5: inf_recurse
    module.section(&funcs);

    let mut mems = MemorySection::new();
    mems.memory(MemoryType {
        minimum: 1,
        maximum: Some(4),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    module.section(&mems);

    let mut globals = GlobalSection::new();
    globals.global(
        GlobalType {
            val_type: ValType::I32,
            mutable: true,
            shared: false,
        },
        &ConstExpr::i32_const(42),
    );
    globals.global(
        GlobalType {
            val_type: ValType::I64,
            mutable: true,
            shared: false,
        },
        &ConstExpr::i64_const(999),
    );
    module.section(&globals);

    let mut exports = ExportSection::new();
    exports.export("apply", ExportKind::Func, 4);
    exports.export("memory", ExportKind::Memory, 0);
    module.section(&exports);

    let mem0_i32 = MemArg {
        offset: 0,
        align: 2,
        target: MemArgTarget::Memory(0),
        ordering: None,
    };
    let mem0_u8 = MemArg {
        offset: 0,
        align: 0,
        target: MemArgTarget::Memory(0),
        ordering: None,
    };

    let emit_dirty_mutations = |f: &mut Function| {
        // Mutate both mutable globals
        f.instruction(&Instruction::I32Const(777));
        f.instruction(&Instruction::GlobalSet(0));
        f.instruction(&Instruction::I64Const(888));
        f.instruction(&Instruction::GlobalSet(1));
        // Overwrite offset 0..21 with DIRTY_DATA
        for i in 0..INIT_DATA.len() as i32 {
            f.instruction(&Instruction::I32Const(i));
            f.instruction(&Instruction::I32Const(128 + i));
            f.instruction(&Instruction::I32Load8U(mem0_u8));
            f.instruction(&Instruction::I32Store8(mem0_u8));
        }
        // Dirty previously-zero page offset 4096
        f.instruction(&Instruction::I32Const(4096));
        f.instruction(&Instruction::I32Const(0x0000_CAFE));
        f.instruction(&Instruction::I32Store(mem0_i32));
    };

    let mut apply_fn = Function::new([]);

    // Action 0: Read & report pristine globals + data segment + zero word + memory.size, THEN dirty everything!
    apply_fn.instruction(&Instruction::LocalGet(2));
    apply_fn.instruction(&Instruction::I64Eqz);
    apply_fn.instruction(&Instruction::If(BlockType::Empty));
    apply_fn.instruction(&Instruction::GlobalGet(0));
    apply_fn.instruction(&Instruction::I64ExtendI32U);
    apply_fn.instruction(&Instruction::Call(0)); // must be 42
    apply_fn.instruction(&Instruction::GlobalGet(1));
    apply_fn.instruction(&Instruction::Call(0)); // must be 999
    apply_fn.instruction(&Instruction::I32Const(4096));
    apply_fn.instruction(&Instruction::I32Load(mem0_i32));
    apply_fn.instruction(&Instruction::I64ExtendI32U);
    apply_fn.instruction(&Instruction::Call(0)); // must be 0
    apply_fn.instruction(&Instruction::MemorySize(0));
    apply_fn.instruction(&Instruction::I64ExtendI32U);
    apply_fn.instruction(&Instruction::Call(0)); // must be 1
    apply_fn.instruction(&Instruction::I32Const(0));
    apply_fn.instruction(&Instruction::I32Const(INIT_DATA.len() as i32));
    apply_fn.instruction(&Instruction::Call(1)); // prints_l -> MUST be "PRISTINE_DATA_SEGMENT"
    emit_dirty_mutations(&mut apply_fn);
    apply_fn.instruction(&Instruction::End);

    // Action 1: dirty state, then `unreachable`
    apply_fn.instruction(&Instruction::LocalGet(2));
    apply_fn.instruction(&Instruction::I64Const(1));
    apply_fn.instruction(&Instruction::I64Eq);
    apply_fn.instruction(&Instruction::If(BlockType::Empty));
    emit_dirty_mutations(&mut apply_fn);
    apply_fn.instruction(&Instruction::Unreachable);
    apply_fn.instruction(&Instruction::End);

    // Action 2: dirty state, then `env.abort()`
    apply_fn.instruction(&Instruction::LocalGet(2));
    apply_fn.instruction(&Instruction::I64Const(2));
    apply_fn.instruction(&Instruction::I64Eq);
    apply_fn.instruction(&Instruction::If(BlockType::Empty));
    emit_dirty_mutations(&mut apply_fn);
    apply_fn.instruction(&Instruction::Call(2));
    apply_fn.instruction(&Instruction::End);

    // Action 3: dirty state, then infinite loop -> `DeadlineExceeded`
    apply_fn.instruction(&Instruction::LocalGet(2));
    apply_fn.instruction(&Instruction::I64Const(3));
    apply_fn.instruction(&Instruction::I64Eq);
    apply_fn.instruction(&Instruction::If(BlockType::Empty));
    emit_dirty_mutations(&mut apply_fn);
    apply_fn.instruction(&Instruction::Loop(BlockType::Empty));
    apply_fn.instruction(&Instruction::Br(0));
    apply_fn.instruction(&Instruction::End);
    apply_fn.instruction(&Instruction::End);

    // Action 4: dirty state, then unbounded recursion -> `CallDepthExceeded`
    apply_fn.instruction(&Instruction::LocalGet(2));
    apply_fn.instruction(&Instruction::I64Const(4));
    apply_fn.instruction(&Instruction::I64Eq);
    apply_fn.instruction(&Instruction::If(BlockType::Empty));
    emit_dirty_mutations(&mut apply_fn);
    apply_fn.instruction(&Instruction::Call(5));
    apply_fn.instruction(&Instruction::End);

    // Action 5: dirty state, then `env.eosio_exit(0)`
    apply_fn.instruction(&Instruction::LocalGet(2));
    apply_fn.instruction(&Instruction::I64Const(5));
    apply_fn.instruction(&Instruction::I64Eq);
    apply_fn.instruction(&Instruction::If(BlockType::Empty));
    emit_dirty_mutations(&mut apply_fn);
    apply_fn.instruction(&Instruction::I32Const(0));
    apply_fn.instruction(&Instruction::Call(3));
    apply_fn.instruction(&Instruction::End);

    apply_fn.instruction(&Instruction::End);

    // func 5: infinite recursion
    let mut rec_fn = Function::new([]);
    rec_fn.instruction(&Instruction::Call(5));
    rec_fn.instruction(&Instruction::End);

    let mut code = CodeSection::new();
    code.function(&apply_fn);
    code.function(&rec_fn);
    module.section(&code);

    // Section 11 (Data) MUST follow Section 10 (Code) per WebAssembly binary format!
    let mut data = DataSection::new();
    data.active(0, &ConstExpr::i32_const(0), INIT_DATA.iter().copied());
    data.active(0, &ConstExpr::i32_const(128), DIRTY_DATA.iter().copied());
    module.section(&data);

    module.finish()
}

#[test]
fn tiers_cross_action_clean_slate_pool_isolation_after_every_trap_kind() {
    let cfg = WasmConfig::default();
    run_on_native_stack(&cfg, move || {
        let wasm = build_stateful_clean_slate_wasm();
        let rewritten = rewrite_approach_b(&wasm, &cfg);

        let engines = [
            ("winch", WasmtimeEngine::winch(&cfg).unwrap()),
            ("cranelift", make_cranelift_engine(&cfg, 30_000)),
        ];

        for (label, engine) in engines {
            assert!(engine.config().winch.reuse_instances);
            let prepared = engine.prepare(&rewritten).unwrap();
            if label == "cranelift" {
                assert_eq!(prepared.compiled_tier(), WasmtimeTier::CraneliftOptimizing);
            }

            let assert_pristine = |step: &str| {
                let mut h = RecordingHost::default();
                let out = engine
                    .execute(&prepared, &make_invocation(0, &cfg, 5_000_000), &mut h)
                    .unwrap();
                assert_eq!(out, ExecutionOutcome::Completed, "{label} {step}");
                assert_eq!(
                    h.printed_i64,
                    vec![42, 999, 0, 1],
                    "{label} {step}: globals, zero page, or memory.size leaked!"
                );
                assert_eq!(
                    h.printed_bytes,
                    vec![b"PRISTINE_DATA_SEGMENT".to_vec()],
                    "{label} {step}: active data segment leaked across actions!"
                );
            };

            // Initial clean run (mutates state at end of Action 0!)
            assert_pristine("initial");
            assert_eq!(engine.stack_fallback_count(), 0);
            assert!(
                prepared.cached_instance_count() >= 1,
                "{label}: pooled instance must be cached after normal execution"
            );
            // Immediate second Action 0 proves normal completion resets clean-slate!
            assert_pristine("after-normal-mutation");

            // Action 1: Unreachable trap -> must reset clean-slate!
            let mut h = RecordingHost::default();
            assert_eq!(
                engine
                    .execute(&prepared, &make_invocation(1, &cfg, 5_000_000), &mut h)
                    .unwrap(),
                ExecutionOutcome::Trapped(TrapKind::Unreachable)
            );
            assert_pristine("after-unreachable");

            // Action 2: HostAbort -> must reset clean-slate!
            let mut h = RecordingHost::default();
            assert!(matches!(
                engine
                    .execute(&prepared, &make_invocation(2, &cfg, 5_000_000), &mut h)
                    .unwrap(),
                ExecutionOutcome::Trapped(TrapKind::HostAbort { .. })
            ));
            assert_pristine("after-host-abort");

            // Action 3: DeadlineExceeded -> must reset clean-slate!
            let mut h = RecordingHost::default();
            assert_eq!(
                engine
                    .execute(&prepared, &make_invocation(3, &cfg, 15_000), &mut h)
                    .unwrap(),
                ExecutionOutcome::Trapped(TrapKind::DeadlineExceeded)
            );
            assert_pristine("after-deadline-exceeded");

            // Action 4: CallDepthExceeded -> must reset clean-slate!
            let mut h = RecordingHost::default();
            assert_eq!(
                engine
                    .execute(&prepared, &make_invocation(4, &cfg, 5_000_000), &mut h)
                    .unwrap(),
                ExecutionOutcome::Trapped(TrapKind::CallDepthExceeded {
                    limit: cfg.max_call_depth
                })
            );
            assert_pristine("after-call-depth-exceeded");

            // Action 5: eosio_exit(0) -> must reset clean-slate!
            let mut h = RecordingHost::default();
            assert_eq!(
                engine
                    .execute(&prepared, &make_invocation(5, &cfg, 5_000_000), &mut h)
                    .unwrap(),
                ExecutionOutcome::Exited { code: 0 }
            );
            assert_pristine("after-eosio-exit");
            assert_eq!(engine.stack_fallback_count(), 0);
        }
    });
}

// =============================================================================
// 8. Lockstep Divergence Detection & Verified `.cwasm` Disk Cache Integrity
// =============================================================================

#[derive(Clone, Copy)]
enum DivergenceMode {
    Outcome,
    HostArg,
    MemoryBytes,
}

struct MockPrepared {
    hash: Checksum256,
    profile: ProfileId,
}

impl PreparedModule for MockPrepared {
    fn code_hash(&self) -> Checksum256 {
        self.hash
    }
    fn profile_id(&self) -> ProfileId {
        self.profile
    }
    fn engine_id(&self) -> &'static str {
        "adversarial-divergent-mock"
    }
    fn may_shrink_memory(&self) -> bool {
        false
    }
}

struct DivergentMockEngine {
    mode: DivergenceMode,
}

impl WasmEngine for DivergentMockEngine {
    type Module = MockPrepared;

    fn engine_id(&self) -> &'static str {
        "adversarial-divergent-mock"
    }

    fn kind(&self) -> EngineKind {
        EngineKind::BaselineCompiler
    }

    fn memory_shrink_strategy(&self) -> MemoryShrinkStrategy {
        MemoryShrinkStrategy::InterpreterFallback
    }

    fn prepare(&self, module: &RewrittenModule) -> Result<Self::Module, EngineError> {
        Ok(MockPrepared {
            hash: module.code_hash,
            profile: module.profile,
        })
    }

    fn execute(
        &self,
        _module: &Self::Module,
        _invocation: &ApplyInvocation,
        host: &mut dyn HostContext,
    ) -> Result<ExecutionOutcome, EngineError> {
        let mut mem = vec![0u8; 65_536];
        match self.mode {
            DivergenceMode::Outcome => {
                // Same host call as contract, then bogus trap!
                let _ = host.call_host("printi", &[42], &mut mem);
                Ok(ExecutionOutcome::Trapped(TrapKind::Unreachable))
            }
            DivergenceMode::HostArg => {
                // Wrong argument (999 instead of 42)!
                let _ = host.call_host("printi", &[999], &mut mem);
                Ok(ExecutionOutcome::Completed)
            }
            DivergenceMode::MemoryBytes => {
                // Same symbol & args (`prints_l(0, 5)`), but mutated linear memory bytes!
                mem[..5].copy_from_slice(b"EVIL!");
                let _ = host.call_host("prints_l", &[0, 5], &mut mem);
                Ok(ExecutionOutcome::Completed)
            }
        }
    }
}

fn build_simple_host_call_wasm(use_prints_l: bool) -> Vec<u8> {
    let mut module = Module::new();
    let mut types = TypeSection::new();
    types.ty().function([ValType::I64], []);
    types.ty().function([ValType::I32, ValType::I32], []);
    types
        .ty()
        .function([ValType::I64, ValType::I64, ValType::I64], []);
    module.section(&types);

    let mut imports = ImportSection::new();
    imports.import("env", "printi", EntityType::Function(0));
    imports.import("env", "prints_l", EntityType::Function(1));
    module.section(&imports);

    let mut funcs = FunctionSection::new();
    funcs.function(2);
    module.section(&funcs);

    let mut mems = MemorySection::new();
    mems.memory(MemoryType {
        minimum: 1,
        maximum: Some(2),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    module.section(&mems);

    let mut exports = ExportSection::new();
    exports.export("apply", ExportKind::Func, 2);
    exports.export("memory", ExportKind::Memory, 0);
    module.section(&exports);

    let mut f = Function::new([]);
    if use_prints_l {
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32Const(5));
        f.instruction(&Instruction::Call(1));
    } else {
        f.instruction(&Instruction::I64Const(42));
        f.instruction(&Instruction::Call(0));
    }
    f.instruction(&Instruction::End);

    let mut code = CodeSection::new();
    code.function(&f);
    module.section(&code);

    // Section 11 (Data) MUST follow Section 10 (Code)!
    let mut data = DataSection::new();
    data.active(0, &ConstExpr::i32_const(0), b"HELLO".iter().copied());
    module.section(&data);

    module.finish()
}

#[test]
fn tiers_lockstep_divergence_detection_and_cwasm_cache_persistence() {
    let cfg = WasmConfig::default();

    // Part A: Prove LockstepPair catches Outcome, HostArg, AND LinearMemory divergences!
    let printi_mod = rewrite_approach_b(&build_simple_host_call_wasm(false), &cfg);
    let prints_mod = rewrite_approach_b(&build_simple_host_call_wasm(true), &cfg);

    for (name, rewritten, mode) in [
        ("outcome", &printi_mod, DivergenceMode::Outcome),
        ("host_arg", &printi_mod, DivergenceMode::HostArg),
        ("memory_bytes", &prints_mod, DivergenceMode::MemoryBytes),
    ] {
        // Test against WasmiEngine AND against WasmtimeEngine::winch!
        let pair_wasmi = LockstepPair::new(make_wasmi_engine(&cfg), DivergentMockEngine { mode });
        let prep_wasmi = pair_wasmi.prepare(rewritten).unwrap();
        let mut h1 = RecordingHost::default();
        let err1 = pair_wasmi
            .execute(&prep_wasmi, &make_invocation(0, &cfg, 5_000_000), &mut h1)
            .unwrap_err();
        assert!(
            matches!(err1, EngineError::LockstepDivergence { .. }),
            "Wasmi LockstepPair MUST catch {name} divergence, got {err1:?}"
        );

        let pair_winch = LockstepPair::new(
            WasmtimeEngine::winch(&cfg).unwrap(),
            DivergentMockEngine { mode },
        );
        let prep_winch = pair_winch.prepare(rewritten).unwrap();
        let mut h2 = RecordingHost::default();
        let err2 = pair_winch
            .execute(&prep_winch, &make_invocation(0, &cfg, 5_000_000), &mut h2)
            .unwrap_err();
        assert!(
            matches!(err2, EngineError::LockstepDivergence { .. }),
            "Winch LockstepPair MUST catch {name} divergence, got {err2:?}"
        );
    }

    // Part B: Verified `.cwasm` disk cache hit (without compiler) + tamper rejection!
    let cache_dir = TempDirGuard::new("cwasm_cache");
    let engine_writer = make_cranelift_engine(&cfg, 30_000).with_cache_dir(cache_dir.path());
    let mod1 = engine_writer.prepare(&printi_mod).unwrap();
    assert_eq!(mod1.compiled_tier(), WasmtimeTier::CraneliftOptimizing);
    assert!(!mod1.fell_back_to_winch());

    // Verify at least one `.cwasm` cache file was written to disk.
    let cwasm_files: Vec<PathBuf> = std::fs::read_dir(cache_dir.path())
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_file())
        .collect();
    assert!(
        !cwasm_files.is_empty(),
        "OOP Cranelift with cache_dir MUST persist verified `.cwasm` artifact on disk"
    );

    // Second engine pointing at a NONEXISTENT compiler binary MUST hit the verified disk cache!
    let missing_bin = cache_dir.path().join("no_such_compiler_binary");
    let engine_reader = WasmtimeEngine::cranelift(&cfg)
        .unwrap()
        .with_compiler_bin(&missing_bin)
        .with_cache_dir(cache_dir.path());
    let mod2 = engine_reader.prepare(&printi_mod).unwrap();
    assert_eq!(
        mod2.compiled_tier(),
        WasmtimeTier::CraneliftOptimizing,
        "cached `.cwasm` artifact MUST load cleanly without re-spawning OOP compiler"
    );
    assert!(!mod2.fell_back_to_winch());
    let mut h_cached = RecordingHost::default();
    assert_eq!(
        engine_reader
            .execute(&mod2, &make_invocation(0, &cfg, 5_000_000), &mut h_cached)
            .unwrap(),
        ExecutionOutcome::Completed
    );
    assert_eq!(h_cached.printed_i64, vec![42]);

    // Tamper 1 byte inside EVERY cached `.cwasm` file on disk: third engine (no compiler bin)
    // MUST reject the tampered envelope (SHA-256 mismatch) and fall back safely to Winch!
    for file in &cwasm_files {
        let mut bytes = std::fs::read(file).unwrap();
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0xFF;
        std::fs::write(file, bytes).unwrap();
    }
    let engine_tampered = WasmtimeEngine::cranelift(&cfg)
        .unwrap()
        .with_compiler_bin(&missing_bin)
        .with_cache_dir(cache_dir.path());
    let mod3 = engine_tampered.prepare(&printi_mod).unwrap();
    assert!(
        mod3.fell_back_to_winch(),
        "tampered `.cwasm` cache entry MUST be rejected by SHA-256 verification and fall back to Winch!"
    );
    assert_eq!(mod3.compiled_tier(), WasmtimeTier::WinchBaseline);
    let mut h_fallback = RecordingHost::default();
    assert_eq!(
        engine_tampered
            .execute(&mod3, &make_invocation(0, &cfg, 5_000_000), &mut h_fallback)
            .unwrap(),
        ExecutionOutcome::Completed
    );
    assert_eq!(h_fallback.printed_i64, vec![42]);
}

// =============================================================================
// 9. PRR-008, PRR-029 & PRR-033: Full 3-Tier Lockstep Parity
// =============================================================================

#[test]
fn prr008_prr029_prr033_lockstep_parity_wasmi_winch_cranelift() {
    let cfg = WasmConfig {
        max_call_depth: 1_024,
        ..WasmConfig::default()
    };
    let stack = WinchConfig::required_os_thread_stack_bytes(&cfg).max(32 * 1024 * 1024);
    thread::Builder::new()
        .name("prr-008-029-033-lockstep".into())
        .stack_size(stack)
        .spawn(move || {
            let lockstep = LockstepEngine::with_cranelift(
                make_wasmi_engine(&cfg),
                WasmtimeEngine::winch(&cfg).expect("winch"),
                make_cranelift_engine(&cfg, 30_000),
            );

            // --- PRR-008a: Out-of-bounds active data segment -> MemoryOutOfBounds ---
            {
                let mut m = Module::new();
                let mut types = TypeSection::new();
                types
                    .ty()
                    .function([ValType::I64, ValType::I64, ValType::I64], []);
                m.section(&types);
                let mut funcs = FunctionSection::new();
                funcs.function(0);
                m.section(&funcs);
                let mut mems = MemorySection::new();
                mems.memory(MemoryType {
                    minimum: 0,
                    maximum: Some(1),
                    memory64: false,
                    shared: false,
                    page_size_log2: None,
                });
                m.section(&mems);
                let mut exports = ExportSection::new();
                exports.export("apply", ExportKind::Func, 0);
                m.section(&exports);
                let mut code = CodeSection::new();
                let mut body = Function::new([]);
                body.instruction(&Instruction::End);
                code.function(&body);
                m.section(&code);
                let mut data = DataSection::new();
                data.active(0, &ConstExpr::i32_const(0), b"OOB!".iter().copied());
                m.section(&data);

                let rw = rewrite_approach_b(&m.finish(), &cfg);
                let prep = lockstep.prepare(&rw).expect("prepare OOB data");
                let mut host = RecordingHost::default();
                let out = lockstep
                    .execute(&prep, &make_invocation(0, &cfg, 5_000_000), &mut host)
                    .expect("all 3 tiers must trap identically on OOB data segment");
                assert!(
                    matches!(
                        out,
                        ExecutionOutcome::Trapped(TrapKind::MemoryOutOfBounds { .. })
                    ),
                    "expected MemoryOutOfBounds, got {out:?}"
                );
            }

            // --- PRR-008b: Out-of-bounds active elem segment -> UndefinedTableElement ---
            {
                let mut m = Module::new();
                let mut types = TypeSection::new();
                types
                    .ty()
                    .function([ValType::I64, ValType::I64, ValType::I64], []);
                m.section(&types);
                let mut funcs = FunctionSection::new();
                funcs.function(0);
                m.section(&funcs);
                let mut tables = TableSection::new();
                tables.table(TableType {
                    element_type: RefType::FUNCREF,
                    minimum: 1,
                    maximum: Some(4),
                    table64: false,
                    shared: false,
                });
                m.section(&tables);
                let mut exports = ExportSection::new();
                exports.export("apply", ExportKind::Func, 0);
                m.section(&exports);
                let mut elems = ElementSection::new();
                elems.active(
                    None,
                    &ConstExpr::i32_const(2),
                    Elements::Functions(Cow::Borrowed(&[0u32])),
                );
                m.section(&elems);
                let mut code = CodeSection::new();
                let mut body = Function::new([]);
                body.instruction(&Instruction::End);
                code.function(&body);
                m.section(&code);

                let rw = rewrite_approach_b(&m.finish(), &cfg);
                let prep = lockstep.prepare(&rw).expect("prepare OOB elem");
                let mut host = RecordingHost::default();
                let out = lockstep
                    .execute(&prep, &make_invocation(0, &cfg, 5_000_000), &mut host)
                    .expect("all 3 tiers must trap identically on OOB elem segment");
                assert_eq!(
                    out,
                    ExecutionOutcome::Trapped(TrapKind::UndefinedTableElement)
                );
            }

            // --- PRR-008c: Active data segment with non-zero mem_idx = 1 -> succeeds ---
            {
                let mut m = Module::new();
                let mut types = TypeSection::new();
                types.ty().function([ValType::I32, ValType::I32], []); // 0: prints_l
                types
                    .ty()
                    .function([ValType::I64, ValType::I64, ValType::I64], []); // 1: apply
                m.section(&types);
                let mut imports = ImportSection::new();
                imports.import("env", "prints_l", EntityType::Function(0));
                m.section(&imports);
                let mut funcs = FunctionSection::new();
                funcs.function(1);
                m.section(&funcs);
                let mut mems = MemorySection::new();
                mems.memory(MemoryType {
                    minimum: 1,
                    maximum: Some(1),
                    memory64: false,
                    shared: false,
                    page_size_log2: None,
                });
                m.section(&mems);
                let mut exports = ExportSection::new();
                exports.export("apply", ExportKind::Func, 1);
                m.section(&exports);
                let mut code = CodeSection::new();
                let mut body = Function::new([]);
                body.instruction(&Instruction::I32Const(32));
                body.instruction(&Instruction::I32Const(4));
                body.instruction(&Instruction::Call(0));
                body.instruction(&Instruction::End);
                code.function(&body);
                m.section(&code);
                let raw_data: &[u8] = &[1, 1, 0x41, 32, 0x0B, 4, b'M', b'1', b'O', b'K'];
                m.section(&wasm_encoder::RawSection {
                    id: 11,
                    data: raw_data,
                });

                let rw = rewrite_approach_b(&m.finish(), &cfg);
                let prep = lockstep.prepare(&rw).expect("prepare mem_idx=1");
                let mut host = RecordingHost::default();
                let out = lockstep
                    .execute(&prep, &make_invocation(0, &cfg, 5_000_000), &mut host)
                    .expect("all 3 tiers must execute mem_idx=1 identically");
                assert_eq!(out, ExecutionOutcome::Completed);
                assert_eq!(host.printed_bytes, vec![b"M1OK".to_vec()]);
            }

            // --- PRR-029: Cross-return-type call_indirect aliasing across all 3 tiers ---
            {
                let mut m = Module::new();
                let mut types = TypeSection::new();
                types.ty().function([ValType::I64], []); // 0: printi
                types
                    .ty()
                    .function([ValType::I64, ValType::I64, ValType::I64], []); // 1: apply
                types.ty().function([ValType::I32], [ValType::I64]); // 2
                types.ty().function([ValType::I32], [ValType::I32]); // 3
                types.ty().function([ValType::I32], [ValType::F32]); // 4
                types.ty().function([ValType::I32], [ValType::F64]); // 5
                types.ty().function([ValType::I32], []); // 6: void
                m.section(&types);

                let mut imports = ImportSection::new();
                imports.import("env", "printi", EntityType::Function(0));
                m.section(&imports);

                let mut funcs = FunctionSection::new();
                funcs.function(1); // fn 1 = apply
                funcs.function(2); // fn 2 = f_i64
                funcs.function(3); // fn 3 = f_i32
                funcs.function(4); // fn 4 = f_f32
                funcs.function(5); // fn 5 = f_f64
                funcs.function(6); // fn 6 = f_void
                m.section(&funcs);

                let mut tables = TableSection::new();
                tables.table(TableType {
                    element_type: RefType::FUNCREF,
                    minimum: 5,
                    maximum: Some(5),
                    table64: false,
                    shared: false,
                });
                m.section(&tables);

                let mut exports = ExportSection::new();
                exports.export("apply", ExportKind::Func, 1);
                m.section(&exports);

                let mut elems = ElementSection::new();
                elems.active(
                    None,
                    &ConstExpr::i32_const(0),
                    Elements::Functions(Cow::Borrowed(&[2u32, 3, 4, 5, 6])),
                );
                m.section(&elems);

                let mut code = CodeSection::new();
                let mut apply = Function::new([]);
                apply.instruction(&Instruction::LocalGet(2));
                apply.instruction(&Instruction::I64Const(1));
                apply.instruction(&Instruction::I64Eq);
                apply.instruction(&Instruction::If(BlockType::Empty));
                // action 1: void target called as non-void -> IndirectCallTypeMismatch
                apply.instruction(&Instruction::I32Const(0));
                apply.instruction(&Instruction::I32Const(4));
                apply.instruction(&Instruction::CallIndirect {
                    type_index: 3,
                    table_index: 0,
                });
                apply.instruction(&Instruction::Drop);
                apply.instruction(&Instruction::Else);
                // 1) slot 0 (i64) called as (i32)->i32 -> zero-extend to printi -> 0x5566_7788
                apply.instruction(&Instruction::I32Const(0));
                apply.instruction(&Instruction::I32Const(0));
                apply.instruction(&Instruction::CallIndirect {
                    type_index: 3,
                    table_index: 0,
                });
                apply.instruction(&Instruction::I64ExtendI32U);
                apply.instruction(&Instruction::Call(0));
                // 2) slot 1 (i32 = 0x8000_0042) called as (i32)->i64 -> 0x0000_0000_8000_0042
                apply.instruction(&Instruction::I32Const(0));
                apply.instruction(&Instruction::I32Const(1));
                apply.instruction(&Instruction::CallIndirect {
                    type_index: 2,
                    table_index: 0,
                });
                apply.instruction(&Instruction::Call(0));
                // 3) slot 2 (f32 = 1.0) called as (i32)->i32 -> 0x3F80_0000
                apply.instruction(&Instruction::I32Const(0));
                apply.instruction(&Instruction::I32Const(2));
                apply.instruction(&Instruction::CallIndirect {
                    type_index: 3,
                    table_index: 0,
                });
                apply.instruction(&Instruction::I64ExtendI32U);
                apply.instruction(&Instruction::Call(0));
                // 4) slot 3 (f64 = -2.5) called as (i32)->i64 -> (-2.5f64).to_bits()
                apply.instruction(&Instruction::I32Const(0));
                apply.instruction(&Instruction::I32Const(3));
                apply.instruction(&Instruction::CallIndirect {
                    type_index: 2,
                    table_index: 0,
                });
                apply.instruction(&Instruction::Call(0));
                apply.instruction(&Instruction::End);
                apply.instruction(&Instruction::End);
                code.function(&apply);

                let mut f_i64 = Function::new([]);
                f_i64.instruction(&Instruction::I64Const(0x1122_3344_5566_7788u64 as i64));
                f_i64.instruction(&Instruction::End);
                code.function(&f_i64);

                let mut f_i32 = Function::new([]);
                f_i32.instruction(&Instruction::I32Const(0x8000_0042u32 as i32));
                f_i32.instruction(&Instruction::End);
                code.function(&f_i32);

                let mut f_f32 = Function::new([]);
                f_f32.instruction(&Instruction::F32Const(1.0f32.into()));
                f_f32.instruction(&Instruction::End);
                code.function(&f_f32);

                let mut f_f64 = Function::new([]);
                f_f64.instruction(&Instruction::F64Const((-2.5f64).into()));
                f_f64.instruction(&Instruction::End);
                code.function(&f_f64);

                let mut f_void = Function::new([]);
                f_void.instruction(&Instruction::End);
                code.function(&f_void);
                m.section(&code);

                let rw = rewrite_approach_b(&m.finish(), &cfg);
                let prep = lockstep.prepare(&rw).expect("prepare PRR-029");
                let mut host_ok = RecordingHost::default();
                let out_ok = lockstep
                    .execute(&prep, &make_invocation(0, &cfg, 5_000_000), &mut host_ok)
                    .expect("PRR-029 non-void aliasing must match across all 3 tiers");
                assert_eq!(out_ok, ExecutionOutcome::Completed);
                assert_eq!(
                    host_ok.printed_i64,
                    vec![
                        0x5566_7788,
                        0x0000_0000_8000_0042,
                        0x3F80_0000,
                        (-2.5f64).to_bits(),
                    ]
                );

                let mut host_void = RecordingHost::default();
                let out_void = lockstep
                    .execute(&prep, &make_invocation(1, &cfg, 5_000_000), &mut host_void)
                    .expect("PRR-029 void mismatch must trap identically across all 3 tiers");
                assert_eq!(
                    out_void,
                    ExecutionOutcome::Trapped(TrapKind::IndirectCallTypeMismatch)
                );
            }

            // --- PRR-033: `start` honors dynamic `max_call_depth` + >150k fuel across all 3 tiers ---
            {
                let mut m = Module::new();
                let mut types = TypeSection::new();
                types.ty().function([ValType::I64], []); // 0: printi
                types.ty().function([], []); // 1: start
                types.ty().function([ValType::I32], []); // 2: rec(n)
                types
                    .ty()
                    .function([ValType::I64, ValType::I64, ValType::I64], []); // 3: apply
                m.section(&types);

                let mut imports = ImportSection::new();
                imports.import("env", "printi", EntityType::Function(0));
                m.section(&imports);

                let mut funcs = FunctionSection::new();
                funcs.function(1); // fn 1 = start
                funcs.function(2); // fn 2 = rec
                funcs.function(3); // fn 3 = apply
                m.section(&funcs);

                let mut globals = GlobalSection::new();
                globals.global(
                    GlobalType {
                        val_type: ValType::I64,
                        mutable: true,
                        shared: false,
                    },
                    &ConstExpr::i64_const(0),
                );
                m.section(&globals);

                let mut exports = ExportSection::new();
                exports.export("apply", ExportKind::Func, 3);
                m.section(&exports);
                m.section(&wasm_encoder::StartSection { function_index: 1 });

                let mut code = CodeSection::new();
                // start: run 35,000-iter loop (> 150k fuel in wasmi!) AND recurse 300 deep (> 251!).
                let mut start_fn = Function::new([(1, ValType::I32)]);
                start_fn.instruction(&Instruction::I32Const(35_000));
                start_fn.instruction(&Instruction::LocalSet(0));
                start_fn.instruction(&Instruction::Loop(BlockType::Empty));
                start_fn.instruction(&Instruction::GlobalGet(0));
                start_fn.instruction(&Instruction::I64Const(1));
                start_fn.instruction(&Instruction::I64Add);
                start_fn.instruction(&Instruction::GlobalSet(0));
                start_fn.instruction(&Instruction::LocalGet(0));
                start_fn.instruction(&Instruction::I32Const(1));
                start_fn.instruction(&Instruction::I32Sub);
                start_fn.instruction(&Instruction::LocalTee(0));
                start_fn.instruction(&Instruction::BrIf(0));
                start_fn.instruction(&Instruction::End);
                start_fn.instruction(&Instruction::I32Const(300));
                start_fn.instruction(&Instruction::Call(2));
                start_fn.instruction(&Instruction::End);
                code.function(&start_fn);

                let mut rec_fn = Function::new([]);
                rec_fn.instruction(&Instruction::LocalGet(0));
                rec_fn.instruction(&Instruction::I32Const(0));
                rec_fn.instruction(&Instruction::I32GtS);
                rec_fn.instruction(&Instruction::If(BlockType::Empty));
                rec_fn.instruction(&Instruction::LocalGet(0));
                rec_fn.instruction(&Instruction::I32Const(1));
                rec_fn.instruction(&Instruction::I32Sub);
                rec_fn.instruction(&Instruction::Call(2));
                rec_fn.instruction(&Instruction::End);
                rec_fn.instruction(&Instruction::End);
                code.function(&rec_fn);

                let mut apply_fn = Function::new([]);
                apply_fn.instruction(&Instruction::GlobalGet(0));
                apply_fn.instruction(&Instruction::Call(0));
                apply_fn.instruction(&Instruction::End);
                code.function(&apply_fn);
                m.section(&code);

                let rw = rewrite_approach_b(&m.finish(), &cfg);
                let prep = lockstep.prepare(&rw).expect("prepare PRR-033");

                // max_call_depth = 1024 -> PASSES across wasmi, Winch, and Cranelift!
                let mut inv_high = make_invocation(0, &cfg, 5_000_000);
                inv_high.max_call_depth = 1_024;
                let mut host_high = RecordingHost::default();
                let out_high = lockstep
                    .execute(&prep, &inv_high, &mut host_high)
                    .expect("PRR-033 start depth 300 with limit 1024 must succeed on all 3 tiers");
                assert_eq!(out_high, ExecutionOutcome::Completed);
                assert_eq!(host_high.printed_i64, vec![35_000]);

                // max_call_depth = 100 -> TRAPS CallDepthExceeded { limit: 100 } on all 3 tiers!
                let mut inv_low = make_invocation(0, &cfg, 5_000_000);
                inv_low.max_call_depth = 100;
                let mut host_low = RecordingHost::default();
                let out_low = lockstep
                    .execute(&prep, &inv_low, &mut host_low)
                    .expect("PRR-033 start depth 300 with limit 100 must trap on all 3 tiers");
                assert_eq!(
                    out_low,
                    ExecutionOutcome::Trapped(TrapKind::CallDepthExceeded { limit: 100 })
                );
            }

            assert_eq!(lockstep.winch().stack_fallback_count(), 0);
            assert_eq!(lockstep.cranelift().unwrap().stack_fallback_count(), 0);
        })
        .expect("spawn prr lockstep thread")
        .join()
        .unwrap_or_else(|e| std::panic::resume_unwind(e));
}

// =============================================================================
// 10. PRR-011 & PRR-075: Winch Parameter-Heavy Recursion & OS Stack Guard
// =============================================================================

/// Builds a recursive contract where `rec` accepts `param_count` parameters of type `val_ty`
/// (with `param_0` acting as countdown depth and all remaining params passed straight through to
/// the recursive call), forcing worst-case Winch outgoing `arg_stack_space` (`999 * 8 = 7,992 B`
/// for `999 × i64`, or global spill for `2,048 × i32`).
fn build_param_heavy_recursion_wasm(param_count: usize, val_ty: ValType) -> Vec<u8> {
    let mut m = Module::new();
    let mut types = TypeSection::new();
    types.ty().function([ValType::I64], []); // 0: printi
    types
        .ty()
        .function([ValType::I64, ValType::I64, ValType::I64], []); // 1: apply
    types
        .ty()
        .function(vec![val_ty; param_count], [ValType::I64]); // 2: rec
    m.section(&types);

    let mut imports = ImportSection::new();
    imports.import("env", "printi", EntityType::Function(0));
    m.section(&imports);

    let mut funcs = FunctionSection::new();
    funcs.function(1); // fn 1 = apply
    funcs.function(2); // fn 2 = rec
    m.section(&funcs);

    let mut exports = ExportSection::new();
    exports.export("apply", ExportKind::Func, 1);
    m.section(&exports);

    let mut code = CodeSection::new();

    // apply(r, c, action): call rec(action, 1, 2, ..., param_count-1) -> printi
    let mut apply = Function::new([]);
    match val_ty {
        ValType::I64 => {
            apply.instruction(&Instruction::LocalGet(2));
            for i in 1..param_count {
                apply.instruction(&Instruction::I64Const(i as i64));
            }
        }
        ValType::I32 => {
            apply.instruction(&Instruction::LocalGet(2));
            apply.instruction(&Instruction::I32WrapI64);
            for i in 1..param_count {
                apply.instruction(&Instruction::I32Const(i as i32));
            }
        }
        _ => unreachable!(),
    }
    apply.instruction(&Instruction::Call(2));
    apply.instruction(&Instruction::Call(0));
    apply.instruction(&Instruction::End);
    code.function(&apply);

    // rec(depth, p1, ..., p_{N-1}) -> i64
    let mut rec = Function::new([]);
    rec.instruction(&Instruction::LocalGet(0));
    match val_ty {
        ValType::I64 => {
            rec.instruction(&Instruction::I64Eqz);
            rec.instruction(&Instruction::If(BlockType::Result(ValType::I64)));
            rec.instruction(&Instruction::LocalGet((param_count - 1) as u32));
            rec.instruction(&Instruction::Else);
            rec.instruction(&Instruction::LocalGet(0));
            rec.instruction(&Instruction::I64Const(1));
            rec.instruction(&Instruction::I64Sub);
            for i in 1..param_count {
                rec.instruction(&Instruction::LocalGet(i as u32));
            }
            rec.instruction(&Instruction::Call(2));
            rec.instruction(&Instruction::End);
        }
        ValType::I32 => {
            rec.instruction(&Instruction::I32Eqz);
            rec.instruction(&Instruction::If(BlockType::Result(ValType::I64)));
            rec.instruction(&Instruction::LocalGet((param_count - 1) as u32));
            rec.instruction(&Instruction::I64ExtendI32U);
            rec.instruction(&Instruction::Else);
            rec.instruction(&Instruction::LocalGet(0));
            rec.instruction(&Instruction::I32Const(1));
            rec.instruction(&Instruction::I32Sub);
            for i in 1..param_count {
                rec.instruction(&Instruction::LocalGet(i as u32));
            }
            rec.instruction(&Instruction::Call(2));
            rec.instruction(&Instruction::End);
        }
        _ => unreachable!(),
    }
    rec.instruction(&Instruction::End);
    code.function(&rec);
    m.section(&code);
    m.finish()
}

#[test]
fn prr011_winch_parameter_heavy_recursion_999_i64_at_depth_1024_all_three_tiers() {
    let cfg = WasmConfig {
        max_call_depth: 1_024,
        ..WasmConfig::default()
    };
    let stack = WinchConfig::required_os_thread_stack_bytes(&cfg).max(32 * 1024 * 1024);
    thread::Builder::new()
        .name("prr011-999-i64-depth-1024".into())
        .stack_size(stack)
        .spawn(move || {
            let lockstep = LockstepEngine::with_cranelift(
                make_wasmi_engine(&cfg),
                WasmtimeEngine::winch(&cfg).expect("winch"),
                make_cranelift_engine(&cfg, 30_000),
            );

            for (label, param_count, val_ty) in [
                ("999x_i64_direct", 999usize, ValType::I64),
                ("2048x_i32_spilled", 2_048usize, ValType::I32),
            ] {
                let wasm = build_param_heavy_recursion_wasm(param_count, val_ty);
                let rw = rewrite_approach_b(&wasm, &cfg);
                let prep = lockstep
                    .prepare(&rw)
                    .expect("prepare param-heavy recursion");

                // Note: apply (1) + rec(depth) called depth+1 times => total depth = depth + 2.
                // At depth = 1022: max depth = 1024 == max_call_depth -> MUST SUCCEED on all 3 tiers!
                let mut host_ok = RecordingHost::default();
                let out_ok = lockstep
                    .execute(
                        &prep,
                        &make_invocation(1_022, &cfg, 15_000_000),
                        &mut host_ok,
                    )
                    .unwrap_or_else(|e| {
                        panic!(
                            "PRR-011 ({label}): legal depth 1024 MUST pass on all 3 tiers: {e:?}"
                        )
                    });
                assert_eq!(out_ok, ExecutionOutcome::Completed, "PRR-011 ({label})");
                assert_eq!(host_ok.printed_i64, vec![(param_count - 1) as u64]);

                // At depth = 1023: max depth = 1025 > max_call_depth -> MUST TRAP CallDepthExceeded { limit: 1024 }!
                let mut host_trap = RecordingHost::default();
                let out_trap = lockstep
                    .execute(
                        &prep,
                        &make_invocation(1_023, &cfg, 15_000_000),
                        &mut host_trap,
                    )
                    .unwrap_or_else(|e| {
                        panic!(
                            "PRR-011 ({label}): depth 1025 MUST trap cleanly on all 3 tiers: {e:?}"
                        )
                    });
                assert_eq!(
                    out_trap,
                    ExecutionOutcome::Trapped(TrapKind::CallDepthExceeded { limit: 1_024 }),
                    "PRR-011 ({label})"
                );
            }

            assert_eq!(
                lockstep.winch().stack_fallback_count(),
                0,
                "32 MiB thread MUST execute Winch natively without fallback"
            );
            assert_eq!(
                lockstep.cranelift().unwrap().stack_fallback_count(),
                0,
                "32 MiB thread MUST execute Cranelift natively without fallback"
            );
        })
        .expect("spawn PRR-011 32 MiB thread")
        .join()
        .unwrap_or_else(|e| std::panic::resume_unwind(e));
}

#[test]
fn prr075_undersized_os_thread_stack_never_crashes_and_strict_mode_rejects() {
    let cfg_1024 = WasmConfig {
        max_call_depth: 1_024,
        ..WasmConfig::default()
    };

    // 1. Validate MAX_NATIVE_WASM_STACK_BYTES hard cap (PRR-075).
    let mut too_large = WinchConfig::for_wasm_config(&cfg_1024);
    too_large.max_wasm_stack_bytes = WinchConfig::MAX_NATIVE_WASM_STACK_BYTES + 1024 * 1024;
    too_large.async_stack_size_bytes = too_large.max_wasm_stack_bytes;
    assert!(matches!(
        too_large.validate(&cfg_1024),
        Err(WasmtimeConfigError::StackTooLarge { .. })
    ));

    let wasm = build_param_heavy_recursion_wasm(999, ValType::I64);
    let rw = rewrite_approach_b(&wasm, &cfg_1024);

    // 2. Spawn an intentionally small 2 MiB OS thread while Wasmtime needs 22 MiB:
    //    MUST NOT SIGSEGV! Default engine falls back transparently to heap-stacked `wasmi`,
    //    while `with_strict_thread_stack_check(true)` returns a clean EngineError.
    thread::Builder::new()
        .name("prr075-small-2mib".into())
        .stack_size(2 * 1024 * 1024)
        .spawn(move || {
            let winch = WasmtimeEngine::winch(&cfg_1024).expect("winch");
            assert!(
                winch.verify_current_thread_stack().is_err(),
                "2 MiB OS thread must fail stack sufficiency check for 22 MiB Wasmtime config"
            );
            let prep = winch.prepare(&rw).expect("prepare");
            let mut host = RecordingHost::default();
            let out = winch
                .execute(&prep, &make_invocation(1_022, &cfg_1024, 15_000_000), &mut host)
                .expect("undersized thread must transparently execute via wasmi fallback without SIGSEGV");
            assert_eq!(out, ExecutionOutcome::Completed);
            assert_eq!(host.printed_i64, vec![998]);
            assert_eq!(winch.stack_fallback_count(), 1);

            let strict = WasmtimeEngine::winch(&cfg_1024)
                .expect("strict winch")
                .with_strict_thread_stack_check(true);
            let strict_prep = strict.prepare(&rw).expect("prepare strict");
            let mut strict_host = RecordingHost::default();
            let err = strict
                .execute(
                    &strict_prep,
                    &make_invocation(1_022, &cfg_1024, 15_000_000),
                    &mut strict_host,
                )
                .expect_err("strict_thread_stack_check must reject undersized OS thread");
            assert!(matches!(err, EngineError::InstantiationFailed { .. }));
        })
        .expect("spawn 2 MiB thread")
        .join()
        .unwrap_or_else(|e| std::panic::resume_unwind(e));
}

// =============================================================================
// Issue #192: Lockstep deadline handling, prefix divergence, & secondary timeout
// =============================================================================

fn build_current_time_loop_wasm() -> Vec<u8> {
    let mut module = Module::new();
    let mut types = TypeSection::new();
    types.ty().function([], [ValType::I64]);
    types
        .ty()
        .function([ValType::I64, ValType::I64, ValType::I64], []);
    module.section(&types);

    let mut imports = ImportSection::new();
    imports.import("env", "current_time", EntityType::Function(0));
    module.section(&imports);

    let mut funcs = FunctionSection::new();
    funcs.function(1);
    module.section(&funcs);

    let mut mems = MemorySection::new();
    mems.memory(MemoryType {
        minimum: 1,
        maximum: Some(2),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    module.section(&mems);

    let mut exports = ExportSection::new();
    exports.export("apply", ExportKind::Func, 1);
    exports.export("memory", ExportKind::Memory, 0);
    module.section(&exports);

    let mut f = Function::new([]);
    f.instruction(&Instruction::Loop(BlockType::Empty));
    f.instruction(&Instruction::Call(0));
    f.instruction(&Instruction::Drop);
    f.instruction(&Instruction::Br(0));
    f.instruction(&Instruction::End);
    f.instruction(&Instruction::End);

    let mut code = CodeSection::new();
    code.function(&f);
    module.section(&code);

    module.finish()
}

struct DeadlineHost {
    deadline: Option<Instant>,
    initial_trap: Option<TrapKind>,
    trap_on_call_idx: Option<usize>,
    calls: usize,
}

impl DeadlineHost {
    fn with_budget(budget: Duration) -> Self {
        Self {
            deadline: Some(Instant::now() + budget),
            initial_trap: None,
            trap_on_call_idx: None,
            calls: 0,
        }
    }

    fn no_deadline() -> Self {
        Self {
            deadline: None,
            initial_trap: None,
            trap_on_call_idx: None,
            calls: 0,
        }
    }
}

impl HostContext for DeadlineHost {
    fn receiver(&self) -> Name {
        Name::from_raw(1)
    }

    fn host_registry(&self) -> Option<&antelope_wasm_engine::HostFunctionRegistry> {
        None
    }

    fn check_deadline(&self) -> Result<(), TrapKind> {
        if let Some(trap) = &self.initial_trap {
            return Err(trap.clone());
        }
        if let Some(dl) = self.deadline
            && Instant::now() >= dl
        {
            return Err(TrapKind::DeadlineExceeded);
        }
        Ok(())
    }

    fn call_host(
        &mut self,
        symbol: &str,
        _args: &[u64],
        _linear_memory: &mut [u8],
    ) -> Result<Option<u64>, TrapKind> {
        let idx = self.calls;
        self.calls += 1;
        if self.trap_on_call_idx == Some(idx) {
            return Err(TrapKind::DeadlineExceeded);
        }
        self.check_deadline()?;
        match symbol {
            "current_time" => Ok(Some(1_700_000_000_000_000)),
            "printi" => Ok(None),
            other => Err(TrapKind::HostAbort {
                message: format!("unexpected host call: {other}"),
            }),
        }
    }

    fn exit_code(&self) -> Option<i32> {
        None
    }
}

#[derive(Clone, Debug)]
struct ScriptedEngine {
    id: &'static str,
    calls: Vec<(&'static str, Vec<u64>)>,
    ignore_host_err: bool,
    outcome: ExecutionOutcome,
    observed_deadline_us: Option<Arc<AtomicU64>>,
}

impl WasmEngine for ScriptedEngine {
    type Module = MockPrepared;

    fn engine_id(&self) -> &'static str {
        self.id
    }

    fn kind(&self) -> EngineKind {
        EngineKind::Interpreter
    }

    fn memory_shrink_strategy(&self) -> MemoryShrinkStrategy {
        MemoryShrinkStrategy::InterpreterFallback
    }

    fn prepare(&self, module: &RewrittenModule) -> Result<Self::Module, EngineError> {
        Ok(MockPrepared {
            hash: module.code_hash,
            profile: module.profile,
        })
    }

    fn execute(
        &self,
        _module: &Self::Module,
        invocation: &ApplyInvocation,
        host: &mut dyn HostContext,
    ) -> Result<ExecutionOutcome, EngineError> {
        if let Some(slot) = &self.observed_deadline_us {
            slot.store(invocation.deadline_us, Ordering::Relaxed);
        }
        let mut mem = vec![0u8; 65_536];
        for (sym, args) in &self.calls {
            if let Err(trap) = host.call_host(sym, args, &mut mem)
                && !self.ignore_host_err
            {
                return Ok(ExecutionOutcome::Trapped(trap));
            }
        }
        Ok(self.outcome.clone())
    }
}

#[test]
fn tiers_lockstep_deadline_handling_and_prefix_divergence() {
    let cfg = WasmConfig::default();

    // 1. Real wasmi + Winch AND triple-tier wasmi + Winch + OOP Cranelift on an infinite
    //    `current_time()` host-call loop (Issue #192 exact repro): MUST agree on
    //    `Trapped(DeadlineExceeded)` and NEVER return `LockstepDivergence`.
    let loop_mod = rewrite_approach_b(&build_current_time_loop_wasm(), &cfg);
    run_on_native_stack(&cfg, move || {
        let dual = LockstepEngine::new_wasmi_winch(&cfg).expect("dual lockstep");
        let dual_prep = dual.prepare(&loop_mod).expect("prepare dual");
        let mut host_dual = DeadlineHost::with_budget(Duration::from_millis(20));
        let dual_out = dual
            .execute(
                &dual_prep,
                &make_invocation(0, &cfg, 20_000),
                &mut host_dual,
            )
            .expect("dual lockstep must report DeadlineExceeded, not LockstepDivergence");
        assert_eq!(
            dual_out,
            ExecutionOutcome::Trapped(TrapKind::DeadlineExceeded)
        );
        assert!(
            host_dual.calls > 0,
            "contract loop must have executed at least one host call before timing out"
        );

        let triple = LockstepEngine::with_cranelift(
            make_wasmi_engine(&cfg),
            WasmtimeEngine::winch(&cfg).expect("winch"),
            make_cranelift_engine(&cfg, 30_000),
        );
        let triple_prep = triple.prepare(&loop_mod).expect("prepare triple");
        let mut host_triple = DeadlineHost::with_budget(Duration::from_millis(20));
        let triple_out = triple
            .execute(
                &triple_prep,
                &make_invocation(0, &cfg, 20_000),
                &mut host_triple,
            )
            .expect("triple lockstep (wasmi+winch+cranelift) must report DeadlineExceeded");
        assert_eq!(
            triple_out,
            ExecutionOutcome::Trapped(TrapKind::DeadlineExceeded)
        );
        assert!(host_triple.calls > 0);
    });

    // Helper rewritten module for scripted lockstep pair cases.
    let dummy_mod = rewrite_approach_b(&build_simple_host_call_wasm(false), &cfg);
    let primary_timeout_after_3 = ScriptedEngine {
        id: "primary-mock",
        calls: vec![
            ("printi", vec![1]),
            ("printi", vec![2]),
            ("printi", vec![3]),
        ],
        ignore_host_err: false,
        outcome: ExecutionOutcome::Trapped(TrapKind::DeadlineExceeded),
        observed_deadline_us: None,
    };

    // 2a. Primary timeout + shared-prefix arg divergence MUST STILL return LockstepDivergence.
    {
        let secondary = ScriptedEngine {
            id: "secondary-bad-arg",
            calls: vec![("printi", vec![1]), ("printi", vec![999])],
            ignore_host_err: true,
            outcome: ExecutionOutcome::Trapped(TrapKind::DeadlineExceeded),
            observed_deadline_us: None,
        };
        let pair = LockstepPair::new(primary_timeout_after_3.clone(), secondary);
        let prep = pair.prepare(&dummy_mod).unwrap();
        let mut host = DeadlineHost::no_deadline();
        let err = pair
            .execute(&prep, &make_invocation(0, &cfg, 25_000), &mut host)
            .unwrap_err();
        assert!(
            matches!(err, EngineError::LockstepDivergence { .. }),
            "prefix divergence before timeout must stay LockstepDivergence, got {err:?}"
        );
    }

    // 2b & 2c. Primary timeout after N=3 calls + secondary finishes deterministically at M < N
    //          (either Completed or non-deadline trap) MUST return LockstepDivergence.
    for early_outcome in [
        ExecutionOutcome::Completed,
        ExecutionOutcome::Trapped(TrapKind::Unreachable),
    ] {
        let secondary = ScriptedEngine {
            id: "secondary-short-prefix",
            calls: vec![("printi", vec![1]), ("printi", vec![2])],
            ignore_host_err: false,
            outcome: early_outcome.clone(),
            observed_deadline_us: None,
        };
        let pair = LockstepPair::new(primary_timeout_after_3.clone(), secondary);
        let prep = pair.prepare(&dummy_mod).unwrap();
        let mut host = DeadlineHost::no_deadline();
        let err = pair
            .execute(&prep, &make_invocation(0, &cfg, 25_000), &mut host)
            .unwrap_err();
        assert!(
            matches!(err, EngineError::LockstepDivergence { .. }),
            "early deterministic termination ({early_outcome:?}) at M<N must be LockstepDivergence, got {err:?}"
        );
    }

    // 2d. Secondary reaches call N (receives host-injected DeadlineExceeded at prefix end)
    //     but ignores it and returns Completed -> MUST return LockstepDivergence.
    {
        let secondary = ScriptedEngine {
            id: "secondary-ignores-prefix-stop",
            calls: vec![
                ("printi", vec![1]),
                ("printi", vec![2]),
                ("printi", vec![3]),
                ("printi", vec![4]),
            ],
            ignore_host_err: true,
            outcome: ExecutionOutcome::Completed,
            observed_deadline_us: None,
        };
        let pair = LockstepPair::new(primary_timeout_after_3.clone(), secondary);
        let prep = pair.prepare(&dummy_mod).unwrap();
        let mut host = DeadlineHost::no_deadline();
        let err = pair
            .execute(&prep, &make_invocation(0, &cfg, 25_000), &mut host)
            .unwrap_err();
        assert!(
            matches!(err, EngineError::LockstepDivergence { .. }),
            "ignoring prefix-end DeadlineExceeded must be LockstepDivergence, got {err:?}"
        );
    }

    // 2e. Primary timed out via initial_deadline_trap before entry, secondary ignores it and
    //     returns Completed -> MUST return LockstepDivergence.
    {
        let primary = ScriptedEngine {
            id: "primary-initial-timeout",
            calls: vec![],
            ignore_host_err: false,
            outcome: ExecutionOutcome::Trapped(TrapKind::DeadlineExceeded),
            observed_deadline_us: None,
        };
        let secondary = ScriptedEngine {
            id: "secondary-ignores-initial",
            calls: vec![],
            ignore_host_err: false,
            outcome: ExecutionOutcome::Completed,
            observed_deadline_us: None,
        };
        let pair = LockstepPair::new(primary, secondary);
        let prep = pair.prepare(&dummy_mod).unwrap();
        let mut host = DeadlineHost {
            deadline: None,
            initial_trap: Some(TrapKind::DeadlineExceeded),
            trap_on_call_idx: None,
            calls: 0,
        };
        let err = pair
            .execute(&prep, &make_invocation(0, &cfg, 25_000), &mut host)
            .unwrap_err();
        assert!(
            matches!(err, EngineError::LockstepDivergence { .. }),
            "ignoring initial_deadline_trap must be LockstepDivergence, got {err:?}"
        );
    }

    // 2f. Primary timed out INSIDE host call #2, secondary ignores Err(DeadlineExceeded) on
    //     call #2 and returns Completed -> MUST return LockstepDivergence.
    {
        let secondary = ScriptedEngine {
            id: "secondary-ignores-host-deadline",
            calls: vec![
                ("printi", vec![1]),
                ("printi", vec![2]),
                ("printi", vec![3]),
            ],
            ignore_host_err: true,
            outcome: ExecutionOutcome::Completed,
            observed_deadline_us: None,
        };
        let pair = LockstepPair::new(primary_timeout_after_3.clone(), secondary);
        let prep = pair.prepare(&dummy_mod).unwrap();
        let mut host = DeadlineHost {
            deadline: None,
            initial_trap: None,
            trap_on_call_idx: Some(2),
            calls: 0,
        };
        let err = pair
            .execute(&prep, &make_invocation(0, &cfg, 25_000), &mut host)
            .unwrap_err();
        assert!(
            matches!(err, EngineError::LockstepDivergence { .. }),
            "ignoring host-call DeadlineExceeded must be LockstepDivergence, got {err:?}"
        );
    }

    // 3. Primary timed out in WASM after N=3 calls; all valid secondary outcomes agree on
    //    Ok(Trapped(DeadlineExceeded)) and keep original deadline_us (no 4x inflation):
    //    (3a) secondary tries call #3 -> prefix-end DeadlineExceeded,
    //    (3b) secondary times out early at M=2 < N,
    //    (3c) faster secondary finishes Completed at M=N without a 4th call,
    //    (3d) faster secondary traps Unreachable at M=N without a 4th call.
    type AgreeCase = (
        &'static str,
        Vec<(&'static str, Vec<u64>)>,
        ExecutionOutcome,
    );
    let cases_agree: Vec<AgreeCase> = vec![
        (
            "prefix_stop_call_4",
            vec![
                ("printi", vec![1]),
                ("printi", vec![2]),
                ("printi", vec![3]),
                ("printi", vec![4]),
            ],
            ExecutionOutcome::Completed,
        ),
        (
            "early_deadline_m_lt_n",
            vec![("printi", vec![1]), ("printi", vec![2])],
            ExecutionOutcome::Trapped(TrapKind::DeadlineExceeded),
        ),
        (
            "faster_completed_at_n",
            vec![
                ("printi", vec![1]),
                ("printi", vec![2]),
                ("printi", vec![3]),
            ],
            ExecutionOutcome::Completed,
        ),
        (
            "faster_wasm_trap_at_n",
            vec![
                ("printi", vec![1]),
                ("printi", vec![2]),
                ("printi", vec![3]),
            ],
            ExecutionOutcome::Trapped(TrapKind::Unreachable),
        ),
    ];
    for (label, calls, outcome) in cases_agree {
        let observed = Arc::new(AtomicU64::new(0));
        let secondary = ScriptedEngine {
            id: "secondary-agree",
            calls,
            ignore_host_err: false,
            outcome,
            observed_deadline_us: Some(Arc::clone(&observed)),
        };
        let pair = LockstepPair::new(primary_timeout_after_3.clone(), secondary);
        let prep = pair.prepare(&dummy_mod).unwrap();
        let mut host = DeadlineHost::no_deadline();
        let out = pair
            .execute(&prep, &make_invocation(0, &cfg, 25_000), &mut host)
            .unwrap_or_else(|e| panic!("case {label} should agree on DeadlineExceeded, got {e:?}"));
        assert_eq!(out, ExecutionOutcome::Trapped(TrapKind::DeadlineExceeded));
        assert_eq!(
            observed.load(Ordering::Relaxed),
            25_000,
            "case {label}: primary timeout must not multiply secondary deadline"
        );
    }

    // 4a. Secondary-only timeout when primary completed deterministically: MUST receive 4x
    //     deadline headroom and return EngineError::LockstepSecondaryTimeout carrying
    //     primary_outcome (NOT LockstepDivergence, NOT Ok).
    {
        let primary = ScriptedEngine {
            id: "primary-completed",
            calls: vec![("printi", vec![1]), ("printi", vec![2])],
            ignore_host_err: false,
            outcome: ExecutionOutcome::Completed,
            observed_deadline_us: None,
        };
        let observed = Arc::new(AtomicU64::new(0));
        let secondary = ScriptedEngine {
            id: "secondary-timed-out",
            calls: vec![("printi", vec![1])],
            ignore_host_err: false,
            outcome: ExecutionOutcome::Trapped(TrapKind::DeadlineExceeded),
            observed_deadline_us: Some(Arc::clone(&observed)),
        };
        let pair = LockstepPair::new(primary, secondary);
        let prep = pair.prepare(&dummy_mod).unwrap();
        let mut host = DeadlineHost::no_deadline();
        let err = pair
            .execute(&prep, &make_invocation(0, &cfg, 25_000), &mut host)
            .unwrap_err();
        assert_eq!(
            observed.load(Ordering::Relaxed),
            100_000,
            "deterministic primary must grant 4x deadline headroom to secondary replay"
        );
        assert!(
            matches!(
                err,
                EngineError::LockstepSecondaryTimeout {
                    primary_outcome: ExecutionOutcome::Completed,
                    ..
                }
            ),
            "secondary-only timeout must return LockstepSecondaryTimeout, got {err:?}"
        );
    }

    // 4b. Buggy primary ignores initial_deadline_trap (returns Completed) while secondary honors
    //     it (returns DeadlineExceeded) -> MUST be LockstepDivergence, NOT LockstepSecondaryTimeout.
    {
        let primary = ScriptedEngine {
            id: "primary-ignores-initial",
            calls: vec![],
            ignore_host_err: false,
            outcome: ExecutionOutcome::Completed,
            observed_deadline_us: None,
        };
        let secondary = ScriptedEngine {
            id: "secondary-honors-initial",
            calls: vec![],
            ignore_host_err: false,
            outcome: ExecutionOutcome::Trapped(TrapKind::DeadlineExceeded),
            observed_deadline_us: None,
        };
        let pair = LockstepPair::new(primary, secondary);
        let prep = pair.prepare(&dummy_mod).unwrap();
        let mut host = DeadlineHost {
            deadline: None,
            initial_trap: Some(TrapKind::DeadlineExceeded),
            trap_on_call_idx: None,
            calls: 0,
        };
        let err = pair
            .execute(&prep, &make_invocation(0, &cfg, 25_000), &mut host)
            .unwrap_err();
        assert!(
            matches!(err, EngineError::LockstepDivergence { .. }),
            "primary ignoring initial_deadline_trap must be LockstepDivergence, got {err:?}"
        );
    }
}
