//! Comprehensive unit and adversarial tests for live non-blocking Winch -> background
//! out-of-process Cranelift hot-contract tiering (`WasmtimeTier::Tiered`).
//!
//! Covers:
//! 1. Configuration validation (`tiered_default`, `tiered_for`, `TIERED_ENGINE_ID`, invalid OOP settings).
//! 2. Instant Winch readiness (`< 15 ms` cold prepare) -> background OOP Cranelift promotion ->
//!    bit-exact `wasmi == Winch == promoted Cranelift` lockstep equivalence + clean-slate pool reuse.
//! 3. Hostile ~173 KiB nested-block compile bomb with tight `compile_timeout_ms`: executes immediately
//!    on Winch without stalling, times out cleanly in background, increments `fallbacks`, and stays
//!    permanently on Winch with bit-exact output.
//! 4. Verified `.aclr` disk cache hit on fresh `WasmtimeEngine::tiered().with_cache_dir(...)`
//!    promotes immediately on first `prepare()` without queueing or spawning the compiler, and
//!    rejects 1-byte tampered `.aclr` artifacts safely.
//! 5. Missing compiler binary fails gracefully to Winch without crashing or failing `execute()`.
//! 6. Bounded compile queue (`sync_channel(8)`) drops overflow bursts immediately without blocking
//!    or accumulating memory.
//! 7. `may_shrink_memory` contracts route to `wasmi` interpreter fallback without queueing Cranelift.
//! 8. Epoch wall-clock deadline interruption holds both pre-promotion (Winch) and post-promotion (Cranelift).
//! 9. Clean worker thread & child-process shutdown on `Drop`, even mid-compile with long timeout.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use antelope_primitives::{Checksum256, Name};
use antelope_wasm_engine::{
    ApplyInvocation, EngineKind, ExecutionOutcome, HostContext, MemoryShrinkStrategy,
    PreparedModule, TrapKind, WasmEngine,
};
use antelope_wasm_frontend::{
    FEAT_ALL, RewrittenModule, ValidationMode, WasmConfig, WasmFrontend,
    whitelisted_intrinsics_for_mask,
};
use antelope_wasm_wasmi::{WasmiEngine, WasmiEngineConfig};
use antelope_wasm_wasmtime::{
    TIERED_ENGINE_ID, TieredCompileStats, WasmtimeConfigError, WasmtimeEngine,
    WasmtimeEngineConfig, WasmtimeTier, WinchConfig, verify_lockstep_pair,
};
use sha2::{Digest, Sha256};
use wasm_encoder::{
    BlockType, CodeSection, ConstExpr, DataSection, EntityType, ExportKind, ExportSection,
    Function, FunctionSection, GlobalSection, GlobalType, ImportSection, Instruction, MemArg,
    MemArgTarget, MemorySection, MemoryType, Module, TypeSection, ValType,
};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "antelope_tiered_test_{label}_{}_{}",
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
        .name("wasmtime-tiered-native".into())
        .stack_size(stack)
        .spawn(f)
        .expect("spawn native-stack tiered test thread")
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

fn mem_arg(offset: u64, align: u32) -> MemArg {
    MemArg {
        offset,
        align,
        target: MemArgTarget::Memory(0),
        ordering: None,
    }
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
            other => Err(TrapKind::HostAbort {
                message: format!("unexpected host call: {other}"),
            }),
        }
    }

    fn exit_code(&self) -> Option<i32> {
        self.exit_code
    }
}

/// Polls `cond` with 2 ms sleep intervals up to `timeout`, returning `true` if met.
fn wait_until(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if cond() {
            return true;
        }
        thread::sleep(Duration::from_millis(2));
    }
    cond()
}

/// Builds a contract that exercises SoftFloat determinism (canonical NaN, signed zero, arithmetic),
/// mutable globals, active data segments, linear-memory writes, and optional trapping on `action == 99`.
fn build_stateful_softfloat_contract(seed: u64) -> Vec<u8> {
    let mut module = Module::new();

    let mut types = TypeSection::new();
    types.ty().function([ValType::I64], []); // 0: env.printi
    types.ty().function([ValType::I32, ValType::I32], []); // 1: env.prints_l
    types
        .ty()
        .function([ValType::I64, ValType::I64, ValType::I64], []); // 2: apply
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

    let mut globals = GlobalSection::new();
    globals.global(
        GlobalType {
            val_type: ValType::I64,
            mutable: true,
            shared: false,
        },
        &ConstExpr::i64_const(0x1234_0000_i64.wrapping_add(seed as i64)),
    );
    module.section(&globals);

    let mut exports = ExportSection::new();
    exports.export("apply", ExportKind::Func, 2);
    exports.export("memory", ExportKind::Memory, 0);
    module.section(&exports);

    let mut f = Function::new([]);
    // Emit pristine global0 + active data word at mem[16..24] so pool reuse resets are proven.
    f.instruction(&Instruction::GlobalGet(0));
    f.instruction(&Instruction::Call(0));
    f.instruction(&Instruction::I32Const(16));
    f.instruction(&Instruction::I64Load(mem_arg(0, 3)));
    f.instruction(&Instruction::Call(0));

    // Dirty global0 and active data segment.
    f.instruction(&Instruction::GlobalGet(0));
    f.instruction(&Instruction::I64Const(0x5555));
    f.instruction(&Instruction::I64Add);
    f.instruction(&Instruction::GlobalSet(0));
    f.instruction(&Instruction::I32Const(16));
    f.instruction(&Instruction::I64Const(0xDEAD_BEEF_CAFE_BABEu64 as i64));
    f.instruction(&Instruction::I64Store(mem_arg(0, 3)));

    // If action == 99, trap AFTER mutating globals and memory!
    f.instruction(&Instruction::LocalGet(2));
    f.instruction(&Instruction::I64Const(99));
    f.instruction(&Instruction::I64Eq);
    f.instruction(&Instruction::If(BlockType::Empty));
    f.instruction(&Instruction::Unreachable);
    f.instruction(&Instruction::End);

    // Deterministic SoftFloat compute: ((1.5 + seed_f64) * 2.25) / 3.0 + min(-0.0, +0.0)
    f.instruction(&Instruction::I32Const(64));
    f.instruction(&Instruction::F64Const((1.5 + (seed as f64)).into()));
    f.instruction(&Instruction::F64Const(2.25_f64.into()));
    f.instruction(&Instruction::F64Mul);
    f.instruction(&Instruction::F64Const(3.0_f64.into()));
    f.instruction(&Instruction::F64Div);
    f.instruction(&Instruction::F64Store(mem_arg(0, 3)));

    f.instruction(&Instruction::I32Const(72));
    f.instruction(&Instruction::F64Const((-0.0_f64).into()));
    f.instruction(&Instruction::F64Const(0.0_f64.into()));
    f.instruction(&Instruction::F64Min);
    f.instruction(&Instruction::F64Store(mem_arg(0, 3)));

    // Canonical quiet NaN propagation
    f.instruction(&Instruction::I32Const(80));
    f.instruction(&Instruction::I64Const(0x7FF8_0000_0000_1234u64 as i64));
    f.instruction(&Instruction::F64ReinterpretI64);
    f.instruction(&Instruction::F64Const(1.0_f64.into()));
    f.instruction(&Instruction::F64Add);
    f.instruction(&Instruction::F64Store(mem_arg(0, 3)));

    // Emit 24 computed SoftFloat bytes via prints_l (also triggers full-memory SHA-256 in lockstep!).
    f.instruction(&Instruction::I32Const(64));
    f.instruction(&Instruction::I32Const(24));
    f.instruction(&Instruction::Call(1));
    f.instruction(&Instruction::End);

    let mut code = CodeSection::new();
    code.function(&f);
    module.section(&code);

    let mut data = DataSection::new();
    let tag = 0x1122_3344_5566_7700u64 ^ seed;
    data.active(0, &ConstExpr::i32_const(16), tag.to_le_bytes());
    module.section(&data);

    module.finish()
}

/// Builds a tiny unique contract (distinct `code_hash` & `rewritten_sha256` per `seed`).
fn build_small_unique_contract(seed: u64) -> Vec<u8> {
    let mut module = Module::new();
    let mut types = TypeSection::new();
    types.ty().function([ValType::I64], []); // 0: env.printi
    types
        .ty()
        .function([ValType::I64, ValType::I64, ValType::I64], []); // 1: apply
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
        maximum: Some(1),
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
    f.instruction(&Instruction::LocalGet(2));
    f.instruction(&Instruction::I64Const(seed as i64));
    f.instruction(&Instruction::I64Xor);
    f.instruction(&Instruction::Call(0));
    f.instruction(&Instruction::End);

    let mut code = CodeSection::new();
    code.function(&f);
    module.section(&code);
    module.finish()
}

/// Builds Spike 2's hostile ~173 KiB `deep-nesting-if-block` Cranelift compile-time DoS bomb
/// (512 nested `if` levels x 20 repetitions mutating 64 locals + printing deterministic checksum).
fn build_nested_block_bomb_173kib() -> Vec<u8> {
    let mut module = Module::new();
    let mut types = TypeSection::new();
    types.ty().function([ValType::I64], []); // 0: env.printi
    types
        .ty()
        .function([ValType::I64, ValType::I64, ValType::I64], []); // 1: apply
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

    let mut f = Function::new([(64, ValType::I64)]);
    for rep in 0..20usize {
        for d in 0..512usize {
            let local_idx = 3 + ((d + rep) as u32 % 64);
            f.instruction(&Instruction::LocalGet(2));
            f.instruction(&Instruction::I64Const(d as i64));
            f.instruction(&Instruction::I64Xor);
            f.instruction(&Instruction::I64Eqz);
            f.instruction(&Instruction::If(BlockType::Empty));
            f.instruction(&Instruction::LocalGet(local_idx));
            f.instruction(&Instruction::I64Const((rep + d + 1) as i64));
            f.instruction(&Instruction::I64Add);
            f.instruction(&Instruction::LocalSet(local_idx));
        }
        for _ in 0..512usize {
            f.instruction(&Instruction::End);
        }
    }

    // Fold all 64 locals and emit checksum via printi.
    f.instruction(&Instruction::LocalGet(3));
    for idx in 4..67u32 {
        f.instruction(&Instruction::LocalGet(idx));
        f.instruction(&Instruction::I64Xor);
    }
    f.instruction(&Instruction::Call(0));
    f.instruction(&Instruction::End);

    let mut code = CodeSection::new();
    code.function(&f);
    module.section(&code);
    let wasm = module.finish();
    assert!(
        wasm.len() > 150_000,
        "bomb contract must be ~173 KiB, got {} bytes",
        wasm.len()
    );
    wasm
}

// =============================================================================
// 1. Configuration Validation & Metadata
// =============================================================================

#[test]
fn tiered_config_validation_and_engine_metadata() {
    let cfg = WasmConfig::default();

    let tiered = WasmtimeEngine::tiered(&cfg).expect("tiered engine");
    assert_eq!(tiered.engine_id(), TIERED_ENGINE_ID);
    assert_eq!(TIERED_ENGINE_ID, "wasmtime-tiered-51+");
    assert_eq!(tiered.kind(), EngineKind::OptimizingCompiler);
    assert_eq!(tiered.config().tier, WasmtimeTier::Tiered);
    assert_eq!(
        tiered.memory_shrink_strategy(),
        MemoryShrinkStrategy::SoftwareBoundsGuard
    );
    assert_eq!(tiered.tiered_stats(), TieredCompileStats::default());

    let default_cfg = WasmtimeEngineConfig::tiered_default();
    assert_eq!(default_cfg.tier, WasmtimeTier::Tiered);
    assert!(default_cfg.validate(&cfg).is_ok());

    // Tiered mode MUST enforce all OOP Cranelift safety invariants!
    let mut in_proc = WasmtimeEngineConfig::tiered_for(&cfg);
    in_proc.cranelift.out_of_process_compiler = false;
    assert_eq!(
        in_proc.validate(&cfg),
        Err(WasmtimeConfigError::CraneliftMustBeOutOfProcess)
    );

    let mut zero_timeout = WasmtimeEngineConfig::tiered_for(&cfg);
    zero_timeout.cranelift.compile_timeout_ms = 0;
    assert_eq!(
        zero_timeout.validate(&cfg),
        Err(WasmtimeConfigError::ZeroCompileTimeout)
    );

    let mut no_fallback = WasmtimeEngineConfig::tiered_for(&cfg);
    no_fallback.cranelift.fallback_to_winch_on_failure = false;
    assert_eq!(
        no_fallback.validate(&cfg),
        Err(WasmtimeConfigError::CraneliftFallbackRequired)
    );

    let mut unversioned_cache = WasmtimeEngineConfig::tiered_for(&cfg);
    unversioned_cache
        .cranelift
        .cache_key_includes_engine_version = false;
    assert_eq!(
        unversioned_cache.validate(&cfg),
        Err(WasmtimeConfigError::VersionedCacheKeyRequired)
    );

    // Non-tiered engines report zeroed TieredCompileStats.
    let winch = WasmtimeEngine::winch(&cfg).expect("winch");
    assert_eq!(winch.tiered_stats(), TieredCompileStats::default());
}

// =============================================================================
// 2. Cold Winch Readiness -> Background Cranelift Promotion -> Bit-Exact Parity
// =============================================================================

#[test]
fn tiered_cold_winch_readiness_and_background_cranelift_promotion_bit_exact() {
    let cfg = WasmConfig::default();
    run_on_native_stack(&cfg, move || {
        let wasm = build_stateful_softfloat_contract(7);
        let rewritten = rewrite_approach_b(&wasm, &cfg);

        let wasmi = make_wasmi_engine(&cfg);
        let winch = WasmtimeEngine::winch(&cfg).expect("winch engine");
        let wasmi_mod = wasmi.prepare(&rewritten).expect("wasmi prepare");
        let t_winch = Instant::now();
        let winch_mod = winch.prepare(&rewritten).expect("winch prepare");
        let winch_elapsed = t_winch.elapsed();

        let mut tiered_cfg = WasmtimeEngineConfig::tiered_for(&cfg);
        tiered_cfg.cranelift.compile_timeout_ms = 30_000;
        let tiered = WasmtimeEngine::new(tiered_cfg, &cfg)
            .expect("tiered engine")
            .with_compiler_bin(compiler_bin_path());

        // Cold prepare MUST compile immediately on Winch without waiting for OOP Cranelift!
        // In release builds Winch compiles this ~40 KiB SoftFloat contract in < 15 ms; under
        // unoptimized debug builds (`opt-level = 0`), bound relative to Winch baseline latency.
        let t0 = Instant::now();
        let prepared = tiered.prepare(&rewritten).expect("tiered prepare");
        let prepare_elapsed = t0.elapsed();
        let max_prepare = if cfg!(debug_assertions) {
            winch_elapsed
                .saturating_mul(4)
                .max(Duration::from_millis(100))
        } else {
            Duration::from_millis(15)
        };
        assert!(
            prepare_elapsed < max_prepare,
            "cold tiered prepare() MUST return immediately via Winch (limit={max_prepare:?}, winch={winch_elapsed:?}), took {prepare_elapsed:?}"
        );
        assert_eq!(prepared.engine_id(), TIERED_ENGINE_ID);
        assert!(!prepared.is_cranelift_promoted());
        assert!(prepared.has_live_winch_backend());
        assert_eq!(prepared.compiled_tier(), WasmtimeTier::WinchBaseline);
        assert!(!prepared.fell_back_to_winch());
        assert_eq!(tiered.tiered_stats().queued, 1);

        // Clone handle BEFORE promotion to prove promotion propagates transparently across clones.
        let prepared_clone = prepared.clone();

        // Execute immediately while running on Winch: MUST match `wasmi` & `Winch` bit-for-bit!
        let inv_ok = make_invocation(1, &cfg, 5_000_000);
        let mut host_pre = RecordingHost::default();
        let out_pre = verify_lockstep_pair(
            &wasmi,
            &wasmi_mod,
            &tiered,
            &prepared,
            &inv_ok,
            &mut host_pre,
        )
        .expect("pre-promotion Winch execution must match wasmi bit-for-bit");
        assert_eq!(out_pre, ExecutionOutcome::Completed);
        assert_eq!(tiered.stack_fallback_count(), 0);
        assert_eq!(host_pre.printed_i64.len(), 2);
        assert_eq!(host_pre.printed_bytes.len(), 1);
        assert_eq!(host_pre.printed_bytes[0].len(), 24);

        // Wait for background OOP Cranelift worker to finish promoting and recording telemetry.
        assert!(
            wait_until(Duration::from_secs(20), || {
                prepared.is_cranelift_promoted() && tiered.tiered_stats().promoted >= 1
            }),
            "background OOP Cranelift promotion did not complete in time; stats={:?}, fallback={:?}",
            tiered.tiered_stats(),
            prepared.fallback_reason()
        );

        assert!(prepared.is_cranelift_promoted());
        assert!(
            !prepared.has_live_winch_backend(),
            "promoted Tiered module must release superseded Winch CompiledBackend immediately"
        );
        assert!(
            !prepared_clone.has_live_winch_backend(),
            "cloned Tiered module must observe released Winch CompiledBackend immediately"
        );
        assert!(
            prepared_clone.is_cranelift_promoted(),
            "cloned WasmtimePreparedModule handle MUST observe background promotion immediately"
        );
        assert_eq!(prepared.compiled_tier(), WasmtimeTier::CraneliftOptimizing);
        assert!(!prepared.fell_back_to_winch());
        assert!(prepared.fallback_reason().is_none());
        assert_eq!(
            tiered.tiered_stats(),
            TieredCompileStats {
                queued: 1,
                promoted: 1,
                fallbacks: 0,
                cache_hits: 0,
            }
        );

        // Post-promotion execution MUST run on Cranelift with bit-exact output & linear memory
        // matching BOTH `wasmi` AND `Winch`!
        let mut host_post_wasmi = RecordingHost::default();
        let out_post_wasmi = verify_lockstep_pair(
            &wasmi,
            &wasmi_mod,
            &tiered,
            &prepared,
            &inv_ok,
            &mut host_post_wasmi,
        )
        .expect("promoted Cranelift execution must match wasmi bit-for-bit");
        assert_eq!(out_post_wasmi, ExecutionOutcome::Completed);
        assert_eq!(host_post_wasmi, host_pre);
        assert_eq!(tiered.stack_fallback_count(), 0);
        assert_eq!(
            prepared.cached_instance_count(),
            1,
            "promoted Cranelift backend must maintain its own reusable Store pool"
        );

        let mut host_post_winch = RecordingHost::default();
        let out_post_winch = verify_lockstep_pair(
            &winch,
            &winch_mod,
            &tiered,
            &prepared_clone,
            &inv_ok,
            &mut host_post_winch,
        )
        .expect("promoted Cranelift execution must match Winch bit-for-bit");
        assert_eq!(out_post_winch, ExecutionOutcome::Completed);
        assert_eq!(host_post_winch, host_pre);
        assert_eq!(winch.stack_fallback_count(), 0);

        // Dirty globals + memory and trap on promoted Cranelift, then verify next pooled execution
        // still observes pristine clean-slate globals and active data segments!
        let inv_trap = make_invocation(99, &cfg, 5_000_000);
        let mut host_trap = RecordingHost::default();
        let out_trap = verify_lockstep_pair(
            &wasmi,
            &wasmi_mod,
            &tiered,
            &prepared,
            &inv_trap,
            &mut host_trap,
        )
        .expect("promoted Cranelift trap must match wasmi bit-for-bit");
        assert_eq!(out_trap, ExecutionOutcome::Trapped(TrapKind::Unreachable));
        assert_eq!(prepared.cached_instance_count(), 1);

        let mut host_after_trap = RecordingHost::default();
        let out_after_trap = verify_lockstep_pair(
            &wasmi,
            &wasmi_mod,
            &tiered,
            &prepared,
            &inv_ok,
            &mut host_after_trap,
        )
        .expect("promoted Cranelift pooled reuse after trap must reset globals & memory cleanly");
        assert_eq!(out_after_trap, ExecutionOutcome::Completed);
        assert_eq!(host_after_trap, host_pre);

        // Re-preparing the same contract on the same engine hits in-memory Cranelift cache immediately!
        let prep_again = tiered.prepare(&rewritten).expect("prepare cache hit");
        assert!(prep_again.is_cranelift_promoted());
        assert_eq!(
            prep_again.compiled_tier(),
            WasmtimeTier::CraneliftOptimizing
        );
        assert_eq!(
            tiered.tiered_stats(),
            TieredCompileStats {
                queued: 1,
                promoted: 1,
                fallbacks: 0,
                cache_hits: 1,
            }
        );
    });
}

// =============================================================================
// 3. Hostile ~173 KiB Nested-Block Compile Bomb Timeout Fallback
// =============================================================================

#[test]
fn tiered_compile_bomb_173kib_runs_on_winch_and_times_out_cleanly_in_background() {
    let cfg = WasmConfig::default();
    let bomb_wasm = build_nested_block_bomb_173kib();
    let bomb_rw = rewrite_approach_b(&bomb_wasm, &cfg);

    let wasmi = make_wasmi_engine(&cfg);
    let wasmi_mod = wasmi.prepare(&bomb_rw).expect("wasmi prepare bomb");

    let mut tiered_cfg = WasmtimeEngineConfig::tiered_for(&cfg);
    tiered_cfg.cranelift.compile_timeout_ms = 5;
    let tiered = WasmtimeEngine::new(tiered_cfg, &cfg)
        .expect("tiered tight engine")
        .with_compiler_bin(compiler_bin_path());

    // Even a hostile 173 KiB nested-block bomb prepares quickly via Winch without waiting for
    // Cranelift (which stalls for >15s). Allow 1.5s so unoptimized debug Winch builds do not
    // flake under parallel workspace test load on shared 2-core CI runners.
    let t0 = Instant::now();
    let prep_bomb = tiered
        .prepare(&bomb_rw)
        .expect("tiered prepare must never fail on compile bomb");
    let prepare_elapsed = t0.elapsed();
    assert!(
        prepare_elapsed < Duration::from_millis(1500),
        "tiered bomb prepare() must not stall on Cranelift, took {prepare_elapsed:?}"
    );
    assert!(!prep_bomb.is_cranelift_promoted());

    // Immediate execution on Winch succeeds bit-exact with wasmi.
    let inv = make_invocation(42, &cfg, 5_000_000);
    let mut host_before = RecordingHost::default();
    let out_before = verify_lockstep_pair(
        &wasmi,
        &wasmi_mod,
        &tiered,
        &prep_bomb,
        &inv,
        &mut host_before,
    )
    .expect("bomb immediate Winch execution must match wasmi");
    assert_eq!(out_before, ExecutionOutcome::Completed);
    assert_eq!(host_before.printed_i64.len(), 1);

    // Background worker hits hard 5 ms timeout, kills/reaps child, increments `fallbacks`.
    assert!(
        wait_until(Duration::from_secs(10), || {
            tiered.tiered_stats().fallbacks >= 1
        }),
        "expected compile bomb to time out in background; stats={:?}",
        tiered.tiered_stats()
    );
    assert_eq!(
        tiered.tiered_stats(),
        TieredCompileStats {
            queued: 1,
            promoted: 0,
            fallbacks: 1,
            cache_hits: 0,
        }
    );
    assert!(!prep_bomb.is_cranelift_promoted());
    assert_eq!(prep_bomb.compiled_tier(), WasmtimeTier::WinchBaseline);
    assert!(prep_bomb.fell_back_to_winch());
    assert!(
        prep_bomb
            .fallback_reason()
            .is_some_and(|r| r.contains("timeout")),
        "expected timeout fallback reason, got {:?}",
        prep_bomb.fallback_reason()
    );

    // Subsequent executions continue smoothly on Winch with ZERO error!
    let mut host_after = RecordingHost::default();
    let out_after = verify_lockstep_pair(
        &wasmi,
        &wasmi_mod,
        &tiered,
        &prep_bomb,
        &inv,
        &mut host_after,
    )
    .expect("post-timeout bomb execution must remain bit-exact on Winch");
    assert_eq!(out_after, ExecutionOutcome::Completed);
    assert_eq!(host_after, host_before);
}

// =============================================================================
// 4. Verified `.aclr` Disk Cache Hit & 1-Byte Tamper Rejection
// =============================================================================

#[test]
fn tiered_verified_aclr_disk_cache_hit_promotes_immediately_and_rejects_tamper() {
    let cfg = WasmConfig::default();
    let cache_dir = TempDirGuard::new("aclr_cache");
    let wasm = build_stateful_softfloat_contract(42);
    let rewritten = rewrite_approach_b(&wasm, &cfg);

    let wasmi = make_wasmi_engine(&cfg);
    let wasmi_mod = wasmi.prepare(&rewritten).expect("wasmi prepare");
    let inv = make_invocation(1, &cfg, 5_000_000);

    // Step 1: Cold tiered engine populates verified `.aclr` disk cache in background.
    let mut tiered_cfg = WasmtimeEngineConfig::tiered_for(&cfg);
    tiered_cfg.cranelift.compile_timeout_ms = 30_000;
    let cold_engine = WasmtimeEngine::new(tiered_cfg, &cfg)
        .expect("cold tiered engine")
        .with_compiler_bin(compiler_bin_path())
        .with_cache_dir(cache_dir.path());

    let prep_cold = cold_engine.prepare(&rewritten).expect("cold prepare");
    assert!(
        wait_until(Duration::from_secs(20), || {
            prep_cold.is_cranelift_promoted()
        }),
        "cold engine must promote and persist `.aclr` cache; stats={:?}",
        cold_engine.tiered_stats()
    );
    drop(cold_engine);

    let aclr_files: Vec<PathBuf> = std::fs::read_dir(cache_dir.path())
        .expect("read cache dir")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("aclr"))
        .collect();
    assert_eq!(
        aclr_files.len(),
        1,
        "expected exactly one persisted `.aclr` cache file, found {aclr_files:?}"
    );

    // Step 2: Fresh tiered engine with BOGUS compiler binary path MUST promote immediately on
    // first `prepare()` from the verified `.aclr` file without queueing or spawning the compiler!
    let warm_engine = WasmtimeEngine::tiered(&cfg)
        .expect("warm tiered engine")
        .with_compiler_bin("/nonexistent/must-never-be-spawned")
        .with_cache_dir(cache_dir.path());

    let prep_warm = warm_engine
        .prepare(&rewritten)
        .expect("warm prepare from verified disk cache");
    assert!(
        prep_warm.is_cranelift_promoted(),
        "verified `.aclr` disk cache hit must promote immediately on first prepare()"
    );
    assert_eq!(prep_warm.compiled_tier(), WasmtimeTier::CraneliftOptimizing);
    assert!(!prep_warm.fell_back_to_winch());
    assert_eq!(
        warm_engine.tiered_stats(),
        TieredCompileStats {
            queued: 0,
            promoted: 0,
            fallbacks: 0,
            cache_hits: 1,
        }
    );

    let mut host_warm = RecordingHost::default();
    let out_warm = verify_lockstep_pair(
        &wasmi,
        &wasmi_mod,
        &warm_engine,
        &prep_warm,
        &inv,
        &mut host_warm,
    )
    .expect("disk-cached Cranelift execution must match wasmi bit-for-bit");
    assert_eq!(out_warm, ExecutionOutcome::Completed);

    // Step 3: Flip 1 byte in the `.aclr` file payload -> SHA-256 verification MUST reject it,
    // fall through to immediate Winch execution, and safely record fallback on bogus compiler path.
    let mut raw = std::fs::read(&aclr_files[0]).expect("read .aclr");
    let last_idx = raw.len() - 1;
    raw[last_idx] ^= 0x01;
    std::fs::write(&aclr_files[0], &raw).expect("write tampered .aclr");

    let tampered_engine = WasmtimeEngine::tiered(&cfg)
        .expect("tampered tiered engine")
        .with_compiler_bin("/nonexistent/must-fail-cleanly")
        .with_cache_dir(cache_dir.path());

    let prep_tampered = tampered_engine
        .prepare(&rewritten)
        .expect("tampered .aclr must reject cache and fall back to Winch");
    assert!(!prep_tampered.is_cranelift_promoted());
    assert_eq!(tampered_engine.tiered_stats().cache_hits, 0);
    assert!(
        wait_until(Duration::from_secs(5), || {
            tampered_engine.tiered_stats().fallbacks == 1
        }),
        "expected fallback on bogus compiler after tampered cache rejection"
    );
    assert!(!prep_tampered.is_cranelift_promoted());
    assert!(prep_tampered.fell_back_to_winch());

    let mut host_tampered = RecordingHost::default();
    let out_tampered = verify_lockstep_pair(
        &wasmi,
        &wasmi_mod,
        &tampered_engine,
        &prep_tampered,
        &inv,
        &mut host_tampered,
    )
    .expect("tampered cache fallback must still execute bit-exact on Winch");
    assert_eq!(out_tampered, ExecutionOutcome::Completed);
    assert_eq!(host_tampered, host_warm);
}

// =============================================================================
// 5. Missing Compiler Binary Graceful Fallback
// =============================================================================

#[test]
fn tiered_missing_compiler_binary_fails_gracefully_to_winch() {
    let cfg = WasmConfig::default();
    let wasm = build_small_unique_contract(12345);
    let rewritten = rewrite_approach_b(&wasm, &cfg);

    let wasmi = make_wasmi_engine(&cfg);
    let wasmi_mod = wasmi.prepare(&rewritten).expect("wasmi prepare");

    let tiered = WasmtimeEngine::tiered(&cfg)
        .expect("tiered engine")
        .with_compiler_bin("/nonexistent/path/antelope-cranelift-compiler");

    let prepared = tiered
        .prepare(&rewritten)
        .expect("missing compiler binary must never fail prepare()");
    assert!(!prepared.is_cranelift_promoted());
    assert_eq!(prepared.compiled_tier(), WasmtimeTier::WinchBaseline);

    // Immediate execution succeeds.
    let inv = make_invocation(77, &cfg, 5_000_000);
    let mut host1 = RecordingHost::default();
    let out1 = verify_lockstep_pair(&wasmi, &wasmi_mod, &tiered, &prepared, &inv, &mut host1)
        .expect("immediate Winch execution must succeed");
    assert_eq!(out1, ExecutionOutcome::Completed);
    assert_eq!(host1.printed_i64, vec![77 ^ 12345]);

    // Wait for background worker to fail gracefully.
    assert!(
        wait_until(Duration::from_secs(5), || {
            tiered.tiered_stats().fallbacks == 1
        }),
        "expected missing compiler binary fallback; stats={:?}",
        tiered.tiered_stats()
    );
    assert_eq!(
        tiered.tiered_stats(),
        TieredCompileStats {
            queued: 1,
            promoted: 0,
            fallbacks: 1,
            cache_hits: 0,
        }
    );
    assert!(!prepared.is_cranelift_promoted());
    assert_eq!(prepared.compiled_tier(), WasmtimeTier::WinchBaseline);
    assert!(prepared.fell_back_to_winch());
    assert!(
        prepared
            .fallback_reason()
            .is_some_and(|r| r.contains("does not exist")),
        "expected missing binary diagnostic, got {:?}",
        prepared.fallback_reason()
    );

    // Subsequent executions continue working cleanly on Winch.
    let mut host2 = RecordingHost::default();
    let out2 = verify_lockstep_pair(&wasmi, &wasmi_mod, &tiered, &prepared, &inv, &mut host2)
        .expect("post-fallback Winch execution must succeed");
    assert_eq!(out2, ExecutionOutcome::Completed);
    assert_eq!(host2, host1);
}

// =============================================================================
// 6. Bounded Queue Saturation Drops Overflow Without Blocking or OOM
// =============================================================================

#[test]
fn tiered_bounded_queue_drops_overflow_cleanly_under_deploy_burst() {
    let cfg = WasmConfig::default();
    let bomb_rw = rewrite_approach_b(&build_nested_block_bomb_173kib(), &cfg);
    let burst_rws: Vec<RewrittenModule> = (1..=24u64)
        .map(|seed| rewrite_approach_b(&build_small_unique_contract(seed), &cfg))
        .collect();

    let mut tiered_cfg = WasmtimeEngineConfig::tiered_for(&cfg);
    // Keep the single background worker occupied on the bomb long enough for all 24 burst
    // prepares to hit the bounded capacity-8 queue (Drop cancels the in-flight bomb promptly).
    tiered_cfg.cranelift.compile_timeout_ms = 1_500;
    let tiered = WasmtimeEngine::new(tiered_cfg, &cfg)
        .expect("tiered engine")
        .with_compiler_bin(compiler_bin_path());

    // Job 0 occupies the single worker thread.
    let _bomb_mod = tiered.prepare(&bomb_rw).expect("prepare bomb");
    // Give the worker thread a brief moment to pop job 0 and enter compilation.
    thread::sleep(Duration::from_millis(15));

    // Burst 24 distinct contracts synchronously — MUST NEVER block on full queue!
    let t0 = Instant::now();
    let mut prepared_mods = Vec::with_capacity(burst_rws.len());
    for rw in &burst_rws {
        prepared_mods.push(tiered.prepare(rw).expect("burst prepare must never fail"));
    }
    let burst_elapsed = t0.elapsed();
    let max_burst = if cfg!(debug_assertions) {
        Duration::from_millis(1_500)
    } else {
        Duration::from_millis(200)
    };
    assert!(
        burst_elapsed < max_burst,
        "24 burst prepares must stay non-blocking via Winch + try_send (limit={max_burst:?}), took {burst_elapsed:?}"
    );

    let stats = tiered.tiered_stats();
    assert!(
        stats.queued <= 9,
        "bounded capacity-8 queue + 1 in-flight must strictly cap queued jobs while worker is busy, got {stats:?}"
    );
    assert!(
        stats.fallbacks >= 15,
        "overflow jobs beyond capacity 8 must be dropped immediately into fallbacks, got {stats:?}"
    );

    // Every single prepared module (queued OR overflow-dropped) MUST execute cleanly!
    let inv = make_invocation(10, &cfg, 5_000_000);
    for (i, prep) in prepared_mods.iter().enumerate() {
        let mut host = RecordingHost::default();
        let out = tiered
            .execute(prep, &inv, &mut host)
            .expect("burst module execute");
        assert_eq!(out, ExecutionOutcome::Completed);
        assert_eq!(host.printed_i64, vec![10 ^ ((i + 1) as u64)]);
    }
}

// =============================================================================
// 7. `may_shrink_memory` Routes to Interpreter Fallback Without Queueing Cranelift
// =============================================================================

#[test]
fn tiered_may_shrink_memory_routes_to_interpreter_fallback_without_queueing() {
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
        minimum: 2,
        maximum: Some(4),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    module.section(&mems);
    let mut exports = ExportSection::new();
    exports.export("apply", ExportKind::Func, 0);
    exports.export("memory", ExportKind::Memory, 0);
    module.section(&exports);
    let mut code = CodeSection::new();
    let mut body = Function::new([]);
    body.instruction(&Instruction::I32Const(-1));
    body.instruction(&Instruction::MemoryGrow(0));
    body.instruction(&Instruction::Drop);
    body.instruction(&Instruction::I32Const(65_536));
    body.instruction(&Instruction::I32Load(mem_arg(0, 2)));
    body.instruction(&Instruction::Drop);
    body.instruction(&Instruction::End);
    code.function(&body);
    module.section(&code);

    let cfg = WasmConfig::default();
    let rewritten = rewrite_approach_b(&module.finish(), &cfg);
    assert!(rewritten.may_shrink_memory);

    // 1. Under default `SoftwareBoundsGuard`, `memory.grow` contracts execute natively on Winch,
    //    promote to Cranelift in the background, and still enforce exact `ShrunkPageAccess`!
    let mut native_cfg = WasmtimeEngineConfig::tiered_for(&cfg);
    native_cfg.cranelift.compile_timeout_ms = 30_000;
    let tiered_native = WasmtimeEngine::new(native_cfg, &cfg)
        .expect("tiered native engine")
        .with_compiler_bin(compiler_bin_path());
    let prepared_native = tiered_native
        .prepare(&rewritten)
        .expect("prepare shrink module natively");
    assert!(!prepared_native.uses_interpreter_fallback());
    assert!(
        wait_until(Duration::from_secs(20), || {
            prepared_native.is_cranelift_promoted()
        }),
        "SoftwareBoundsGuard memory.grow modules should promote to Cranelift cleanly"
    );
    let inv = make_invocation(1, &cfg, 5_000_000);
    let mut host_native = RecordingHost::default();
    assert_eq!(
        tiered_native
            .execute(&prepared_native, &inv, &mut host_native)
            .expect("execute promoted shrink module"),
        ExecutionOutcome::Trapped(TrapKind::ShrunkPageAccess { page: 1 })
    );

    // 2. Under opt-in `InterpreterFallback`, `may_shrink_memory` modules still bypass Winch/Cranelift
    //    and enqueue zero background compile jobs.
    let mut fb_cfg = WasmtimeEngineConfig::tiered_for(&cfg);
    fb_cfg.winch.memory_shrink_strategy = MemoryShrinkStrategy::InterpreterFallback;
    let tiered = WasmtimeEngine::new(fb_cfg, &cfg)
        .expect("tiered fallback engine")
        .with_compiler_bin(compiler_bin_path());
    let prepared = tiered.prepare(&rewritten).expect("prepare shrink module");

    assert!(prepared.uses_interpreter_fallback());
    assert!(!prepared.is_cranelift_promoted());
    assert_eq!(
        tiered.tiered_stats(),
        TieredCompileStats::default(),
        "InterpreterFallback memory.grow contracts MUST NOT enqueue background Cranelift jobs"
    );

    let mut host = RecordingHost::default();
    let out = tiered
        .execute(&prepared, &inv, &mut host)
        .expect("execute shrink module");
    assert_eq!(
        out,
        ExecutionOutcome::Trapped(TrapKind::ShrunkPageAccess { page: 1 })
    );
}

// =============================================================================
// 8. Epoch Deadline Interruption Pre-Promotion (Winch) & Post-Promotion (Cranelift)
// =============================================================================

#[test]
fn tiered_epoch_deadline_interruption_works_before_and_after_promotion() {
    let cfg = WasmConfig::default();
    run_on_native_stack(&cfg, move || {
        let mut module = Module::new();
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
        let mut body = Function::new([]);
        body.instruction(&Instruction::Loop(BlockType::Empty));
        body.instruction(&Instruction::Br(0));
        body.instruction(&Instruction::End);
        body.instruction(&Instruction::End);
        code.function(&body);
        module.section(&code);

        let rewritten = rewrite_approach_b(&module.finish(), &cfg);

        let mut tiered_cfg = WasmtimeEngineConfig::tiered_for(&cfg);
        tiered_cfg.cranelift.compile_timeout_ms = 30_000;
        let tiered = WasmtimeEngine::new(tiered_cfg, &cfg)
            .expect("tiered engine")
            .with_compiler_bin(compiler_bin_path());
        let prepared = tiered.prepare(&rewritten).expect("prepare infinite loop");

        // Pre-promotion (Winch) deadline interruption:
        let tight_inv = make_invocation(1, &cfg, 10_000); // 10 ms
        let mut host1 = RecordingHost::default();
        let out1 = tiered
            .execute(&prepared, &tight_inv, &mut host1)
            .expect("winch epoch interrupt");
        assert_eq!(out1, ExecutionOutcome::Trapped(TrapKind::DeadlineExceeded));
        assert_eq!(tiered.stack_fallback_count(), 0);

        // Wait for background Cranelift promotion:
        assert!(
            wait_until(Duration::from_secs(20), || prepared.is_cranelift_promoted()),
            "infinite-loop module must promote to Cranelift"
        );

        // Post-promotion (Cranelift) deadline interruption:
        let mut host2 = RecordingHost::default();
        let t0 = Instant::now();
        let out2 = tiered
            .execute(&prepared, &tight_inv, &mut host2)
            .expect("cranelift epoch interrupt");
        assert_eq!(out2, ExecutionOutcome::Trapped(TrapKind::DeadlineExceeded));
        assert_eq!(tiered.stack_fallback_count(), 0);
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "promoted Cranelift epoch interrupt must fire promptly, took {:?}",
            t0.elapsed()
        );
    });
}

// =============================================================================
// 9. Clean Worker Thread & Child-Process Shutdown on Drop (Even Mid-Compile)
// =============================================================================

#[test]
fn tiered_drop_shuts_down_worker_and_cancels_inflight_compile_promptly() {
    let cfg = WasmConfig::default();
    let bomb_rw = rewrite_approach_b(&build_nested_block_bomb_173kib(), &cfg);

    // Repeated create + drop cycles must never leak or hang.
    for _ in 0..8 {
        let engine = WasmtimeEngine::tiered(&cfg).expect("tiered engine");
        drop(engine);
    }

    // Drop an engine while a slow compile bomb with a huge 30 s timeout is actively running:
    // Drop MUST signal cancellation, kill/reap the child process, and join promptly!
    let mut long_cfg = WasmtimeEngineConfig::tiered_for(&cfg);
    long_cfg.cranelift.compile_timeout_ms = 30_000;
    let engine = WasmtimeEngine::new(long_cfg, &cfg)
        .expect("long-timeout tiered engine")
        .with_compiler_bin(compiler_bin_path());
    let _prep = engine.prepare(&bomb_rw).expect("prepare bomb");
    thread::sleep(Duration::from_millis(15));

    let t0 = Instant::now();
    drop(engine);
    let drop_elapsed = t0.elapsed();
    assert!(
        drop_elapsed < Duration::from_secs(3),
        "TieredCompilerWorker::drop MUST cancel in-flight OOP compile promptly (not wait 30s), took {drop_elapsed:?}"
    );
}

// =============================================================================
// 10. Pooling Eviction Over 32 Contracts on Promoted Cranelift & Lean Winch
// =============================================================================

#[test]
fn tiered_and_cranelift_evict_pooling_slots_across_more_than_32_contracts() {
    let cfg = WasmConfig::default();
    run_on_native_stack(&cfg, move || {
        let cache_dir = TempDirGuard::new("pool_evict_36");
        let count = 36usize;

        let rws: Vec<RewrittenModule> = (0..count)
            .map(|i| rewrite_approach_b(&build_small_unique_contract(10_000 + i as u64), &cfg))
            .collect();

        // Compile 36 distinct tiny contracts (> 32 pool slots) via OOP Cranelift with `.aclr` cache,
        // then load all 36 immediately onto `WasmtimeEngine::tiered` via verified `.aclr` hits so
        // ALL 36 run on Cranelift's 32-slot x 1 MiB pool and force idle slot eviction!
        let mut cl_cfg = WasmtimeEngineConfig::cranelift_for(&cfg);
        cl_cfg.cranelift.compile_timeout_ms = 30_000;
        let cl_engine = WasmtimeEngine::new(cl_cfg, &cfg)
            .expect("cranelift engine")
            .with_compiler_bin(compiler_bin_path())
            .with_cache_dir(cache_dir.path());

        for rw in &rws {
            let p = cl_engine.prepare(rw).expect("prepare cranelift contract");
            assert_eq!(p.compiled_tier(), WasmtimeTier::CraneliftOptimizing);
        }
        drop(cl_engine);

        let tiered = WasmtimeEngine::tiered(&cfg)
            .expect("tiered engine")
            .with_compiler_bin("/nonexistent/must-use-aclr-cache")
            .with_cache_dir(cache_dir.path());

        let prepared: Vec<_> = rws
            .iter()
            .map(|rw| {
                let p = tiered.prepare(rw).expect("tiered prepare from .aclr");
                assert!(p.is_cranelift_promoted());
                assert!(!p.has_live_winch_backend());
                p
            })
            .collect();
        assert_eq!(tiered.tiered_stats().cache_hits, count as u64);

        let inv = make_invocation(55, &cfg, 5_000_000);
        for _round in 0..2 {
            for (i, prep) in prepared.iter().enumerate() {
                let mut host = RecordingHost::default();
                let out = tiered
                    .execute(prep, &inv, &mut host)
                    .expect("execute >32 pooled Cranelift contracts");
                assert_eq!(out, ExecutionOutcome::Completed);
                assert_eq!(host.printed_i64, vec![55 ^ (10_000 + i as u64)]);
            }
        }
        assert_eq!(tiered.stack_fallback_count(), 0);
    });
}

// =============================================================================
// 11. PRR-038 & PRR-076: Negative Compile-Bomb Cache & Bounded OOP Cache LRU
// =============================================================================

#[test]
fn prr038_prr076_negative_cache_blocks_repeat_compile_bomb_stalls_and_caps_oop_cache() {
    let cfg = WasmConfig::default();
    let bomb_rw = rewrite_approach_b(&build_nested_block_bomb_173kib(), &cfg);

    // Part A: `WasmtimeTier::CraneliftOptimizing` negative-caches the timed-out compile bomb so
    // subsequent `prepare()` calls return immediately without re-spawning or stalling!
    {
        let mut cl_cfg = WasmtimeEngineConfig::cranelift_for(&cfg);
        cl_cfg.cranelift.compile_timeout_ms = 80;
        let cl = WasmtimeEngine::new(cl_cfg, &cfg)
            .expect("cranelift engine")
            .with_compiler_bin(compiler_bin_path());

        let first = cl.prepare(&bomb_rw).expect("first bomb prepare falls back");
        assert!(first.fell_back_to_winch());
        assert_eq!(first.compiled_tier(), WasmtimeTier::WinchBaseline);
        let st1 = cl.oop_cache_stats();
        assert_eq!(st1.negative_entries, 1);
        assert_eq!(st1.negative_hits, 0);

        let t_second = Instant::now();
        let second = cl
            .prepare(&bomb_rw)
            .expect("second bomb prepare hits negative cache");
        let second_elapsed = t_second.elapsed();
        assert!(second.fell_back_to_winch());
        assert_eq!(second.compiled_tier(), WasmtimeTier::WinchBaseline);
        let st2 = cl.oop_cache_stats();
        assert_eq!(st2.negative_entries, 1);
        assert_eq!(st2.negative_hits, 1);
        // Note: Winch compilation of the 173 KiB bomb still runs, so allow generous debug margin
        // while verifying `negative_hits == 1` proved the OOP compiler child was NOT re-spawned.
        assert!(
            second_elapsed < Duration::from_secs(2),
            "second bomb prepare unexpectedly stalled: {second_elapsed:?}"
        );
    }

    // Part B: `WasmtimeTier::Tiered` checks the negative cache before queueing a background job.
    {
        let mut tiered_cfg = WasmtimeEngineConfig::tiered_for(&cfg);
        tiered_cfg.cranelift.compile_timeout_ms = 20;
        let tiered = WasmtimeEngine::new(tiered_cfg, &cfg)
            .expect("tiered engine")
            .with_compiler_bin(compiler_bin_path());

        let _p1 = tiered.prepare(&bomb_rw).expect("first tiered bomb");
        assert_eq!(tiered.tiered_stats().queued, 1);
        assert!(
            wait_until(Duration::from_secs(10), || {
                tiered.tiered_stats().fallbacks >= 1
                    && tiered.oop_cache_stats().negative_entries >= 1
            }),
            "expected first bomb timeout to populate negative cache; stats={:?}, cache={:?}",
            tiered.tiered_stats(),
            tiered.oop_cache_stats()
        );

        // Second prepare of the exact same bomb MUST NOT enqueue another background job!
        let p2 = tiered.prepare(&bomb_rw).expect("second tiered bomb");
        assert!(p2.fell_back_to_winch());
        assert_eq!(p2.compiled_tier(), WasmtimeTier::WinchBaseline);
        assert_eq!(
            tiered.tiered_stats().queued,
            1,
            "PRR-038: negative-cached bomb must NOT re-enqueue background OOP compile"
        );
        assert_eq!(tiered.tiered_stats().fallbacks, 2);
        assert_eq!(tiered.oop_cache_stats().negative_hits, 1);
    }

    // Part C: `with_oop_cache_limits` enforces hard LRU eviction cap (PRR-076).
    {
        let mut cl_cfg = WasmtimeEngineConfig::cranelift_for(&cfg);
        cl_cfg.cranelift.compile_timeout_ms = 30_000;
        let cl = WasmtimeEngine::new(cl_cfg, &cfg)
            .expect("bounded cranelift")
            .with_compiler_bin(compiler_bin_path())
            .with_oop_cache_limits(2, 64 * 1024 * 1024, 4);

        for i in 0..4u64 {
            let rw = rewrite_approach_b(&build_small_unique_contract(50_000 + i), &cfg);
            let prep = cl.prepare(&rw).expect("prepare small contract");
            assert_eq!(prep.compiled_tier(), WasmtimeTier::CraneliftOptimizing);
        }
        let st = cl.oop_cache_stats();
        assert_eq!(
            st.modules, 2,
            "PRR-076: OOP Cranelift cache must never exceed configured max_modules=2"
        );
        assert!(
            st.evictions >= 2,
            "PRR-076: inserting 4 modules into 2-slot cache must record >= 2 evictions, got {st:?}"
        );
    }
}
