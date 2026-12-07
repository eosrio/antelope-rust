//! Phase 3 Stage 1 compiled-tier CPU-profile benchmark suite comparing:
//! 1. **`wasmi 2.0.5`** (reference interpreter with reusable `Store` pool)
//! 2. **`Wasmtime Winch 51.0.0`** (single-pass baseline JIT, reusable `Store` pool, Approach B SoftFloat)
//! 3. **`Wasmtime OOP Cranelift 51.0.0`** (out-of-process `.cwasm` optimizing compiler with `Inlining::Yes`)
//! 4. Reference bare-metal `AntelopeIO/spring` (`eos-vm-oc`, `eos-vm-jit`, `eos-vm` interpreter)
//!    from `docs/research/phase0-cpu-profile-targets.md`
//!
//! Build the OOP Cranelift compiler worker first, then run in release mode:
//! ```text
//! cargo build --release -p antelope-wasm-wasmtime --bin antelope-cranelift-compiler
//! cargo run --release -p antelope-wasm-wasmtime --example bench_compiled_tiers
//! ```

use core::str::FromStr;
use std::time::Instant;

use antelope_crypto::sign_k1_compact;
use antelope_host::{DbSecondaryKey, HostBackend, HostRuntime, InMemoryHostBackend};
use antelope_primitives::{Checksum256, FcEncode, FcWriter, Name, WireSignature};
use antelope_wasm_engine::{ApplyInvocation, ExecutionOutcome, WasmEngine};
use antelope_wasm_frontend::{
    FEAT_ALL, RewrittenModule, SoftFloatPlacement, ValidationMode, WasmConfig, WasmFrontend,
    whitelisted_intrinsics_for_mask,
};
use antelope_wasm_wasmi::{WasmiEngine, WasmiEngineConfig};
use antelope_wasm_wasmtime::{WasmtimeEngine, WasmtimeEngineConfig, WasmtimeTier};
use sha2::{Digest, Sha256};
use wasm_encoder::{
    BlockType, CodeSection, ConstExpr, DataSection, EntityType, ExportKind, ExportSection,
    Function, FunctionSection, ImportSection, Instruction, MemArg, MemArgTarget, MemorySection,
    MemoryType, Module as EncModule, TypeSection, ValType as EncValType,
};

fn mem_arg(offset: u64, align: u32) -> MemArg {
    MemArg {
        offset,
        align,
        target: MemArgTarget::Memory(0),
        ordering: None,
    }
}

fn sha256_hash(bytes: &[u8]) -> Checksum256 {
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    Checksum256(digest)
}

fn make_invocation(receiver: Name, action: Name) -> ApplyInvocation {
    ApplyInvocation {
        receiver,
        code: receiver,
        action,
        max_pages: WasmConfig::SPRING_DEFAULT.max_pages,
        max_call_depth: WasmConfig::SPRING_DEFAULT.max_call_depth,
        deadline_us: 30_000_000,
    }
}

fn rewrite_contract(wasm: &[u8], placement: SoftFloatPlacement) -> RewrittenModule {
    let frontend = WasmFrontend::new(placement);
    let wl = whitelisted_intrinsics_for_mask(FEAT_ALL);
    frontend
        .validate_and_rewrite(
            sha256_hash(wasm),
            wasm,
            ValidationMode::Setcode,
            &WasmConfig::SPRING_DEFAULT,
            &wl,
        )
        .expect("validate and rewrite benchmark contract")
}

// -----------------------------------------------------------------------------
// 12 Benchmark Contract Builders (exact parity with `bench_cpu_profile.rs`)
// -----------------------------------------------------------------------------

fn build_noop_wasm() -> Vec<u8> {
    let mut m = EncModule::new();
    let mut types = TypeSection::new();
    types
        .ty()
        .function([EncValType::I64, EncValType::I64, EncValType::I64], []);
    m.section(&types);
    let mut funcs = FunctionSection::new();
    funcs.function(0);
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
    exports.export("apply", ExportKind::Func, 0);
    exports.export("memory", ExportKind::Memory, 0);
    m.section(&exports);
    let mut code = CodeSection::new();
    let mut body = Function::new([]);
    body.instruction(&Instruction::End);
    code.function(&body);
    m.section(&code);
    m.finish()
}

fn build_noop_50_imports_wasm() -> Vec<u8> {
    let mut m = EncModule::new();
    let mut types = TypeSection::new();
    types.ty().function([], [EncValType::I64]); // 0
    types.ty().function([], [EncValType::I32]); // 1
    types
        .ty()
        .function([EncValType::I32, EncValType::I32], [EncValType::I32]); // 2
    types.ty().function([EncValType::I32, EncValType::I32], []); // 3
    types
        .ty()
        .function([EncValType::I64, EncValType::I64, EncValType::I64], []); // 4: apply
    types.ty().function([EncValType::I64], []); // 5
    types.ty().function([EncValType::I32], []); // 6
    types
        .ty()
        .function([EncValType::I32, EncValType::I32, EncValType::I32], []); // 7
    types.ty().function(
        [EncValType::I32, EncValType::I32, EncValType::I32],
        [EncValType::I32],
    ); // 8
    types.ty().function(
        [
            EncValType::I64,
            EncValType::I64,
            EncValType::I64,
            EncValType::I64,
        ],
        [EncValType::I32],
    ); // 9
    types.ty().function(
        [
            EncValType::I64,
            EncValType::I64,
            EncValType::I64,
            EncValType::I64,
            EncValType::I32,
            EncValType::I32,
        ],
        [EncValType::I32],
    ); // 10
    types.ty().function(
        [
            EncValType::I32,
            EncValType::I64,
            EncValType::I32,
            EncValType::I32,
        ],
        [],
    ); // 11
    types.ty().function([EncValType::I64], [EncValType::I32]); // 12
    m.section(&types);

    let env_list: [(&str, u32); 50] = [
        ("current_time", 0),
        ("publication_time", 0),
        ("current_receiver", 0),
        ("action_data_size", 1),
        ("tapos_block_num", 1),
        ("tapos_block_prefix", 1),
        ("expiration", 1),
        ("transaction_size", 1),
        ("get_block_num", 1),
        ("read_action_data", 2),
        ("read_transaction", 2),
        ("get_active_producers", 2),
        ("prints_l", 3),
        ("eosio_assert", 3),
        ("send_inline", 3),
        ("send_context_free_inline", 3),
        ("set_action_return_value", 3),
        ("require_auth", 5),
        ("require_recipient", 5),
        ("printn", 5),
        ("printi", 5),
        ("printui", 5),
        ("eosio_exit", 6),
        ("prints", 6),
        ("db_remove_i64", 6),
        ("db_idx64_remove", 6),
        ("db_idx128_remove", 6),
        ("db_idx256_remove", 6),
        ("db_idx_double_remove", 6),
        ("db_idx_long_double_remove", 6),
        ("sha256", 7),
        ("assert_sha256", 7),
        ("sha1", 7),
        ("assert_sha1", 7),
        ("sha512", 7),
        ("assert_sha512", 7),
        ("ripemd160", 7),
        ("assert_ripemd160", 7),
        ("db_get_i64", 8),
        ("memcpy", 8),
        ("memmove", 8),
        ("memset", 8),
        ("memcmp", 8),
        ("db_find_i64", 9),
        ("db_lowerbound_i64", 9),
        ("db_upperbound_i64", 9),
        ("db_store_i64", 10),
        ("db_update_i64", 11),
        ("is_account", 12),
        ("has_auth", 12),
    ];

    let mut imports = ImportSection::new();
    for (name, ty_idx) in env_list {
        imports.import("env", name, EntityType::Function(ty_idx));
    }
    m.section(&imports);

    let mut funcs = FunctionSection::new();
    funcs.function(4);
    m.section(&funcs);

    let mut mems = MemorySection::new();
    mems.memory(MemoryType {
        minimum: 2,
        maximum: Some(4),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    m.section(&mems);

    let mut exports = ExportSection::new();
    exports.export("apply", ExportKind::Func, 50);
    exports.export("memory", ExportKind::Memory, 0);
    m.section(&exports);

    let mut code = CodeSection::new();
    let mut body = Function::new([]);
    body.instruction(&Instruction::End);
    code.function(&body);
    m.section(&code);

    let active_data = vec![0x3Cu8; 16_384];
    let mut data = DataSection::new();
    data.active(0, &ConstExpr::i32_const(1024), active_data);
    m.section(&data);
    m.finish()
}

fn build_db_ins_wasm() -> Vec<u8> {
    let mut m = EncModule::new();
    let mut types = TypeSection::new();
    types.ty().function(
        [
            EncValType::I64,
            EncValType::I64,
            EncValType::I64,
            EncValType::I64,
            EncValType::I32,
            EncValType::I32,
        ],
        [EncValType::I32],
    );
    types
        .ty()
        .function([EncValType::I64, EncValType::I64, EncValType::I64], []);
    m.section(&types);

    let mut imports = ImportSection::new();
    imports.import("env", "db_store_i64", EntityType::Function(0));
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
    exports.export("memory", ExportKind::Memory, 0);
    m.section(&exports);

    let mut code = CodeSection::new();
    let mut body = Function::new([(1, EncValType::I64)]);
    body.instruction(&Instruction::I64Const(0));
    body.instruction(&Instruction::LocalSet(3));
    body.instruction(&Instruction::Loop(BlockType::Empty));
    body.instruction(&Instruction::LocalGet(0));
    body.instruction(&Instruction::I64Const(1));
    body.instruction(&Instruction::LocalGet(0));
    body.instruction(&Instruction::LocalGet(3));
    body.instruction(&Instruction::I32Const(256));
    body.instruction(&Instruction::I32Const(100));
    body.instruction(&Instruction::Call(0));
    body.instruction(&Instruction::Drop);
    body.instruction(&Instruction::LocalGet(3));
    body.instruction(&Instruction::I64Const(1));
    body.instruction(&Instruction::I64Add);
    body.instruction(&Instruction::LocalTee(3));
    body.instruction(&Instruction::I64Const(20));
    body.instruction(&Instruction::I64LtU);
    body.instruction(&Instruction::BrIf(0));
    body.instruction(&Instruction::End);
    body.instruction(&Instruction::End);
    code.function(&body);
    m.section(&code);

    let payload = vec![0x5Au8; 100];
    let mut data = DataSection::new();
    data.active(0, &ConstExpr::i32_const(256), payload);
    m.section(&data);
    m.finish()
}

fn build_db_get_wasm() -> Vec<u8> {
    let mut m = EncModule::new();
    let mut types = TypeSection::new();
    types.ty().function(
        [
            EncValType::I64,
            EncValType::I64,
            EncValType::I64,
            EncValType::I64,
        ],
        [EncValType::I32],
    );
    types.ty().function(
        [EncValType::I32, EncValType::I32, EncValType::I32],
        [EncValType::I32],
    );
    types
        .ty()
        .function([EncValType::I64, EncValType::I64, EncValType::I64], []);
    m.section(&types);

    let mut imports = ImportSection::new();
    imports.import("env", "db_find_i64", EntityType::Function(0));
    imports.import("env", "db_get_i64", EntityType::Function(1));
    m.section(&imports);

    let mut funcs = FunctionSection::new();
    funcs.function(2);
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
    exports.export("apply", ExportKind::Func, 2);
    exports.export("memory", ExportKind::Memory, 0);
    m.section(&exports);

    let mut code = CodeSection::new();
    let mut body = Function::new([(1, EncValType::I64), (2, EncValType::I32)]);
    body.instruction(&Instruction::I64Const(0));
    body.instruction(&Instruction::LocalSet(3));
    body.instruction(&Instruction::I32Const(0));
    body.instruction(&Instruction::LocalSet(5));
    body.instruction(&Instruction::Loop(BlockType::Empty));
    body.instruction(&Instruction::LocalGet(0));
    body.instruction(&Instruction::LocalGet(0));
    body.instruction(&Instruction::I64Const(1));
    body.instruction(&Instruction::LocalGet(3));
    body.instruction(&Instruction::I64Const(3));
    body.instruction(&Instruction::I64Mul);
    body.instruction(&Instruction::I64Const(200));
    body.instruction(&Instruction::I64RemU);
    body.instruction(&Instruction::Call(0));
    body.instruction(&Instruction::LocalSet(4));
    body.instruction(&Instruction::LocalGet(4));
    body.instruction(&Instruction::I32Const(256));
    body.instruction(&Instruction::I32Const(100));
    body.instruction(&Instruction::Call(1));
    body.instruction(&Instruction::LocalGet(5));
    body.instruction(&Instruction::I32Add);
    body.instruction(&Instruction::LocalSet(5));
    body.instruction(&Instruction::LocalGet(3));
    body.instruction(&Instruction::I64Const(1));
    body.instruction(&Instruction::I64Add);
    body.instruction(&Instruction::LocalTee(3));
    body.instruction(&Instruction::I64Const(50));
    body.instruction(&Instruction::I64LtU);
    body.instruction(&Instruction::BrIf(0));
    body.instruction(&Instruction::End);
    body.instruction(&Instruction::I32Const(0));
    body.instruction(&Instruction::LocalGet(5));
    body.instruction(&Instruction::I32Store(mem_arg(0, 2)));
    body.instruction(&Instruction::End);
    code.function(&body);
    m.section(&code);
    m.finish()
}

fn build_db_iget_wasm() -> Vec<u8> {
    let mut m = EncModule::new();
    let mut types = TypeSection::new();
    types.ty().function(
        [
            EncValType::I64,
            EncValType::I64,
            EncValType::I64,
            EncValType::I32,
            EncValType::I32,
        ],
        [EncValType::I32],
    );
    types
        .ty()
        .function([EncValType::I32, EncValType::I32], [EncValType::I32]);
    types
        .ty()
        .function([EncValType::I64, EncValType::I64, EncValType::I64], []);
    m.section(&types);

    let mut imports = ImportSection::new();
    imports.import("env", "db_idx64_lowerbound", EntityType::Function(0));
    imports.import("env", "db_idx64_next", EntityType::Function(1));
    m.section(&imports);

    let mut funcs = FunctionSection::new();
    funcs.function(2);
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
    exports.export("apply", ExportKind::Func, 2);
    exports.export("memory", ExportKind::Memory, 0);
    m.section(&exports);

    let mut code = CodeSection::new();
    let mut body = Function::new([(1, EncValType::I64), (1, EncValType::I32)]);
    body.instruction(&Instruction::I64Const(0));
    body.instruction(&Instruction::LocalSet(3));
    body.instruction(&Instruction::Loop(BlockType::Empty));
    body.instruction(&Instruction::I32Const(64));
    body.instruction(&Instruction::LocalGet(3));
    body.instruction(&Instruction::I64Const(50));
    body.instruction(&Instruction::I64Mul);
    body.instruction(&Instruction::I64Store(mem_arg(0, 3)));
    body.instruction(&Instruction::LocalGet(0));
    body.instruction(&Instruction::LocalGet(0));
    body.instruction(&Instruction::I64Const(1));
    body.instruction(&Instruction::I32Const(64));
    body.instruction(&Instruction::I32Const(80));
    body.instruction(&Instruction::Call(0));
    body.instruction(&Instruction::LocalSet(4));
    for _ in 0..3 {
        body.instruction(&Instruction::LocalGet(4));
        body.instruction(&Instruction::I32Const(80));
        body.instruction(&Instruction::Call(1));
        body.instruction(&Instruction::LocalSet(4));
    }
    body.instruction(&Instruction::LocalGet(3));
    body.instruction(&Instruction::I64Const(1));
    body.instruction(&Instruction::I64Add);
    body.instruction(&Instruction::LocalTee(3));
    body.instruction(&Instruction::I64Const(20));
    body.instruction(&Instruction::I64LtU);
    body.instruction(&Instruction::BrIf(0));
    body.instruction(&Instruction::End);
    body.instruction(&Instruction::End);
    code.function(&body);
    m.section(&code);
    m.finish()
}

fn build_sha256_wasm() -> Vec<u8> {
    let mut m = EncModule::new();
    let mut types = TypeSection::new();
    types
        .ty()
        .function([EncValType::I32, EncValType::I32, EncValType::I32], []);
    types
        .ty()
        .function([EncValType::I64, EncValType::I64, EncValType::I64], []);
    m.section(&types);

    let mut imports = ImportSection::new();
    imports.import("env", "sha256", EntityType::Function(0));
    m.section(&imports);

    let mut funcs = FunctionSection::new();
    funcs.function(1);
    m.section(&funcs);

    let mut mems = MemorySection::new();
    mems.memory(MemoryType {
        minimum: 2,
        maximum: Some(2),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    m.section(&mems);

    let mut exports = ExportSection::new();
    exports.export("apply", ExportKind::Func, 1);
    exports.export("memory", ExportKind::Memory, 0);
    m.section(&exports);

    let mut code = CodeSection::new();
    let mut body = Function::new([]);
    for chunk in 0..4i32 {
        body.instruction(&Instruction::I32Const(4096 + chunk * 16_384));
        body.instruction(&Instruction::I32Const(16_384));
        body.instruction(&Instruction::I32Const(64 + chunk * 32));
        body.instruction(&Instruction::Call(0));
    }
    body.instruction(&Instruction::End);
    code.function(&body);
    m.section(&code);
    m.finish()
}

fn build_recover_wasm() -> Vec<u8> {
    let priv_key = [0x11u8; 32];
    let digest_bytes: [u8; 32] = Sha256::digest(b"antelope-rust-bench-recover").into();
    let digest = Checksum256(digest_bytes);
    let compact_sig = sign_k1_compact(&priv_key, &digest).expect("sign K1");
    let mut w = FcWriter::new();
    WireSignature::K1(compact_sig)
        .fc_encode(&mut w)
        .expect("encode K1 wire signature");
    let packed_sig = w.into_bytes();
    let sig_len = packed_sig.len() as i32;

    let mut m = EncModule::new();
    let mut types = TypeSection::new();
    types.ty().function(
        [
            EncValType::I32,
            EncValType::I32,
            EncValType::I32,
            EncValType::I32,
            EncValType::I32,
        ],
        [EncValType::I32],
    );
    types
        .ty()
        .function([EncValType::I64, EncValType::I64, EncValType::I64], []);
    m.section(&types);

    let mut imports = ImportSection::new();
    imports.import("env", "recover_key", EntityType::Function(0));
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
    exports.export("memory", ExportKind::Memory, 0);
    m.section(&exports);

    let mut code = CodeSection::new();
    let mut body = Function::new([]);
    for _ in 0..5 {
        body.instruction(&Instruction::I32Const(64));
        body.instruction(&Instruction::I32Const(128));
        body.instruction(&Instruction::I32Const(sig_len));
        body.instruction(&Instruction::I32Const(256));
        body.instruction(&Instruction::I32Const(64));
        body.instruction(&Instruction::Call(0));
        body.instruction(&Instruction::Drop);
    }
    body.instruction(&Instruction::End);
    code.function(&body);
    m.section(&code);

    let mut data = DataSection::new();
    data.active(0, &ConstExpr::i32_const(64), digest_bytes);
    data.active(0, &ConstExpr::i32_const(128), packed_sig);
    m.section(&data);
    m.finish()
}

fn build_cpu_wasm() -> Vec<u8> {
    let mut m = EncModule::new();
    let mut types = TypeSection::new();
    types
        .ty()
        .function([EncValType::I64, EncValType::I64, EncValType::I64], []);
    m.section(&types);
    let mut funcs = FunctionSection::new();
    funcs.function(0);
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
    exports.export("apply", ExportKind::Func, 0);
    exports.export("memory", ExportKind::Memory, 0);
    m.section(&exports);

    let mut code = CodeSection::new();
    let mut body = Function::new([(2, EncValType::I64), (1, EncValType::I32)]);
    body.instruction(&Instruction::I64Const(0x9E37_79B9_7F4A_7C15u64 as i64));
    body.instruction(&Instruction::LocalSet(3));
    body.instruction(&Instruction::I64Const(0));
    body.instruction(&Instruction::LocalSet(4));
    body.instruction(&Instruction::I32Const(200_000));
    body.instruction(&Instruction::LocalSet(5));
    body.instruction(&Instruction::Loop(BlockType::Empty));
    body.instruction(&Instruction::LocalGet(3));
    body.instruction(&Instruction::LocalGet(3));
    body.instruction(&Instruction::I64Const(13));
    body.instruction(&Instruction::I64Shl);
    body.instruction(&Instruction::I64Xor);
    body.instruction(&Instruction::LocalTee(3));
    body.instruction(&Instruction::LocalGet(3));
    body.instruction(&Instruction::I64Const(7));
    body.instruction(&Instruction::I64ShrU);
    body.instruction(&Instruction::I64Xor);
    body.instruction(&Instruction::LocalTee(3));
    body.instruction(&Instruction::LocalGet(3));
    body.instruction(&Instruction::I64Const(17));
    body.instruction(&Instruction::I64Shl);
    body.instruction(&Instruction::I64Xor);
    body.instruction(&Instruction::LocalTee(3));
    body.instruction(&Instruction::LocalGet(4));
    body.instruction(&Instruction::I64Add);
    body.instruction(&Instruction::LocalSet(4));
    body.instruction(&Instruction::LocalGet(5));
    body.instruction(&Instruction::I32Const(1));
    body.instruction(&Instruction::I32Sub);
    body.instruction(&Instruction::LocalTee(5));
    body.instruction(&Instruction::BrIf(0));
    body.instruction(&Instruction::End);
    body.instruction(&Instruction::I32Const(0));
    body.instruction(&Instruction::LocalGet(4));
    body.instruction(&Instruction::I64Store(mem_arg(0, 3)));
    body.instruction(&Instruction::End);
    code.function(&body);
    m.section(&code);
    m.finish()
}

fn build_mem_host_wasm() -> Vec<u8> {
    let mut m = EncModule::new();
    let mut types = TypeSection::new();
    types.ty().function(
        [EncValType::I32, EncValType::I32, EncValType::I32],
        [EncValType::I32],
    );
    types.ty().function(
        [EncValType::I32, EncValType::I32, EncValType::I32],
        [EncValType::I32],
    );
    types
        .ty()
        .function([EncValType::I64, EncValType::I64, EncValType::I64], []);
    m.section(&types);

    let mut imports = ImportSection::new();
    imports.import("env", "memset", EntityType::Function(0));
    imports.import("env", "memcpy", EntityType::Function(1));
    m.section(&imports);

    let mut funcs = FunctionSection::new();
    funcs.function(2);
    m.section(&funcs);

    let mut mems = MemorySection::new();
    mems.memory(MemoryType {
        minimum: 3,
        maximum: Some(3),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    m.section(&mems);

    let mut exports = ExportSection::new();
    exports.export("apply", ExportKind::Func, 2);
    exports.export("memory", ExportKind::Memory, 0);
    m.section(&exports);

    let mut code = CodeSection::new();
    let mut body = Function::new([(1, EncValType::I32)]);
    body.instruction(&Instruction::I32Const(0));
    body.instruction(&Instruction::LocalSet(3));
    body.instruction(&Instruction::Loop(BlockType::Empty));
    body.instruction(&Instruction::I32Const(4096));
    body.instruction(&Instruction::LocalGet(3));
    body.instruction(&Instruction::I32Const(0xA5));
    body.instruction(&Instruction::I32Add);
    body.instruction(&Instruction::I32Const(65_536));
    body.instruction(&Instruction::Call(0));
    body.instruction(&Instruction::Drop);
    body.instruction(&Instruction::I32Const(4096 + 65_536));
    body.instruction(&Instruction::I32Const(4096));
    body.instruction(&Instruction::I32Const(65_536));
    body.instruction(&Instruction::Call(1));
    body.instruction(&Instruction::Drop);
    body.instruction(&Instruction::LocalGet(3));
    body.instruction(&Instruction::I32Const(1));
    body.instruction(&Instruction::I32Add);
    body.instruction(&Instruction::LocalTee(3));
    body.instruction(&Instruction::I32Const(8));
    body.instruction(&Instruction::I32LtU);
    body.instruction(&Instruction::BrIf(0));
    body.instruction(&Instruction::End);
    body.instruction(&Instruction::End);
    code.function(&body);
    m.section(&code);
    m.finish()
}

fn build_mem_wasm_loop() -> Vec<u8> {
    let mut m = EncModule::new();
    let mut types = TypeSection::new();
    types
        .ty()
        .function([EncValType::I64, EncValType::I64, EncValType::I64], []);
    m.section(&types);
    let mut funcs = FunctionSection::new();
    funcs.function(0);
    m.section(&funcs);
    let mut mems = MemorySection::new();
    mems.memory(MemoryType {
        minimum: 2,
        maximum: Some(2),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    m.section(&mems);
    let mut exports = ExportSection::new();
    exports.export("apply", ExportKind::Func, 0);
    exports.export("memory", ExportKind::Memory, 0);
    m.section(&exports);

    let mut code = CodeSection::new();
    let mut body = Function::new([(2, EncValType::I32)]);
    body.instruction(&Instruction::I32Const(0));
    body.instruction(&Instruction::LocalSet(3));
    body.instruction(&Instruction::Loop(BlockType::Empty));
    body.instruction(&Instruction::I32Const(0));
    body.instruction(&Instruction::LocalSet(4));
    body.instruction(&Instruction::Loop(BlockType::Empty));
    body.instruction(&Instruction::LocalGet(4));
    body.instruction(&Instruction::I64Const(0xA5A5_A5A5_A5A5_A5A5u64 as i64));
    body.instruction(&Instruction::I64Store(mem_arg(0, 3)));
    body.instruction(&Instruction::LocalGet(4));
    body.instruction(&Instruction::I32Const(8));
    body.instruction(&Instruction::I32Add);
    body.instruction(&Instruction::LocalTee(4));
    body.instruction(&Instruction::I32Const(65_536));
    body.instruction(&Instruction::I32LtU);
    body.instruction(&Instruction::BrIf(0));
    body.instruction(&Instruction::End);
    body.instruction(&Instruction::I32Const(0));
    body.instruction(&Instruction::LocalSet(4));
    body.instruction(&Instruction::Loop(BlockType::Empty));
    body.instruction(&Instruction::LocalGet(4));
    body.instruction(&Instruction::I32Const(65_536));
    body.instruction(&Instruction::I32Add);
    body.instruction(&Instruction::LocalGet(4));
    body.instruction(&Instruction::I64Load(mem_arg(0, 3)));
    body.instruction(&Instruction::I64Store(mem_arg(0, 3)));
    body.instruction(&Instruction::LocalGet(4));
    body.instruction(&Instruction::I32Const(8));
    body.instruction(&Instruction::I32Add);
    body.instruction(&Instruction::LocalTee(4));
    body.instruction(&Instruction::I32Const(65_536));
    body.instruction(&Instruction::I32LtU);
    body.instruction(&Instruction::BrIf(0));
    body.instruction(&Instruction::End);
    body.instruction(&Instruction::LocalGet(3));
    body.instruction(&Instruction::I32Const(1));
    body.instruction(&Instruction::I32Add);
    body.instruction(&Instruction::LocalTee(3));
    body.instruction(&Instruction::I32Const(8));
    body.instruction(&Instruction::I32LtU);
    body.instruction(&Instruction::BrIf(0));
    body.instruction(&Instruction::End);
    body.instruction(&Instruction::End);
    code.function(&body);
    m.section(&code);
    m.finish()
}

fn build_fpu_wasm() -> Vec<u8> {
    let mut m = EncModule::new();
    let mut types = TypeSection::new();
    types
        .ty()
        .function([EncValType::I64, EncValType::I64, EncValType::I64], []);
    m.section(&types);
    let mut funcs = FunctionSection::new();
    funcs.function(0);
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
    exports.export("apply", ExportKind::Func, 0);
    exports.export("memory", ExportKind::Memory, 0);
    m.section(&exports);

    let mut code = CodeSection::new();
    let mut body = Function::new([(2, EncValType::F64), (1, EncValType::I32)]);
    body.instruction(&Instruction::F64Const(1.234_567_89_f64.into()));
    body.instruction(&Instruction::LocalSet(3));
    body.instruction(&Instruction::F64Const(0.0_f64.into()));
    body.instruction(&Instruction::LocalSet(4));
    body.instruction(&Instruction::I32Const(20_000));
    body.instruction(&Instruction::LocalSet(5));
    body.instruction(&Instruction::Loop(BlockType::Empty));
    body.instruction(&Instruction::LocalGet(3));
    body.instruction(&Instruction::F64Const(1.000_001_f64.into()));
    body.instruction(&Instruction::F64Mul);
    body.instruction(&Instruction::F64Const(0.123_456_f64.into()));
    body.instruction(&Instruction::F64Add);
    body.instruction(&Instruction::F64Const(1.000_000_5_f64.into()));
    body.instruction(&Instruction::F64Div);
    body.instruction(&Instruction::LocalTee(3));
    body.instruction(&Instruction::LocalGet(4));
    body.instruction(&Instruction::F64Sub);
    body.instruction(&Instruction::LocalSet(4));
    body.instruction(&Instruction::LocalGet(5));
    body.instruction(&Instruction::I32Const(1));
    body.instruction(&Instruction::I32Sub);
    body.instruction(&Instruction::LocalTee(5));
    body.instruction(&Instruction::BrIf(0));
    body.instruction(&Instruction::End);
    body.instruction(&Instruction::I32Const(0));
    body.instruction(&Instruction::LocalGet(4));
    body.instruction(&Instruction::F64Store(mem_arg(0, 3)));
    body.instruction(&Instruction::End);
    code.function(&body);
    m.section(&code);
    m.finish()
}

fn seeded_primary_backend(alice: Name) -> InMemoryHostBackend {
    let mut b = InMemoryHostBackend::new(alice);
    let table = Name::from_raw(1);
    let payload = [0x42u8; 100];
    for id in 0..200u64 {
        b.db_store_i64(alice, table, alice, id, &payload)
            .expect("seed primary row");
    }
    b
}

fn seeded_secondary_backend(alice: Name) -> InMemoryHostBackend {
    let mut b = seeded_primary_backend(alice);
    let table = Name::from_raw(1);
    for id in 0..200u64 {
        b.db_sec_store(alice, table, alice, id, DbSecondaryKey::Idx64(id * 5))
            .expect("seed secondary idx64 row");
    }
    b
}

struct BenchSpec<'a> {
    name: &'static str,
    wasm: &'a [u8],
    wasmi_placement: SoftFloatPlacement,
    compiled_placement: SoftFloatPlacement,
    warmup: usize,
    samples: usize,
    inner_iters: usize,
    fresh_backend_each_iter: bool,
    spring_oc_us: f64,
    spring_jit_us: f64,
    spring_interp_us: f64,
}

struct BenchRow {
    name: &'static str,
    wasmi_us: f64,
    winch_us: f64,
    cranelift_us: f64,
    cranelift_tier: WasmtimeTier,
    spring_oc_us: f64,
    spring_jit_us: f64,
    spring_interp_us: f64,
}

fn bench_median_us<F>(warmup: usize, samples: usize, inner_iters: usize, mut run: F) -> f64
where
    F: FnMut(),
{
    for _ in 0..warmup {
        run();
    }
    let mut timings = Vec::with_capacity(samples);
    for _ in 0..samples {
        let t0 = Instant::now();
        for _ in 0..inner_iters {
            run();
        }
        let elapsed_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
        timings.push(elapsed_us / (inner_iters as f64));
    }
    timings.sort_by(|a, b| a.total_cmp(b));
    timings[timings.len() / 2]
}

fn run_bench<B>(
    spec: &BenchSpec<'_>,
    wasmi: &WasmiEngine,
    winch: &WasmtimeEngine,
    cranelift: &WasmtimeEngine,
    inv: &ApplyInvocation,
    make_backend: B,
) -> BenchRow
where
    B: Fn() -> InMemoryHostBackend,
{
    let rw_wasmi = rewrite_contract(spec.wasm, spec.wasmi_placement);
    let rw_compiled = rewrite_contract(spec.wasm, spec.compiled_placement);

    let prep_wasmi = wasmi.prepare(&rw_wasmi).expect("prepare wasmi");
    let prep_winch = winch.prepare(&rw_compiled).expect("prepare winch");
    let prep_cl = cranelift.prepare(&rw_compiled).expect("prepare cranelift");

    assert_eq!(prep_winch.compiled_tier(), WasmtimeTier::WinchBaseline);
    if prep_cl.fell_back_to_winch() {
        eprintln!(
            "WARNING: `{}` Cranelift fell back to Winch: {:?}",
            spec.name,
            prep_cl.fallback_reason()
        );
    }

    let run_engine = |exec: &mut dyn FnMut(&mut HostRuntime<InMemoryHostBackend>)| -> f64 {
        if spec.fresh_backend_each_iter {
            bench_median_us(spec.warmup, spec.samples, spec.inner_iters, || {
                let mut rt = HostRuntime::new(make_backend());
                exec(&mut rt);
            })
        } else {
            let mut rt = HostRuntime::new(make_backend());
            bench_median_us(spec.warmup, spec.samples, spec.inner_iters, || {
                exec(&mut rt);
            })
        }
    };

    let wasmi_us = run_engine(&mut |rt| {
        let out = wasmi.execute(&prep_wasmi, inv, rt).expect("wasmi exec");
        assert_eq!(out, ExecutionOutcome::Completed, "{} (wasmi)", spec.name);
    });
    let winch_us = run_engine(&mut |rt| {
        let out = winch.execute(&prep_winch, inv, rt).expect("winch exec");
        assert_eq!(out, ExecutionOutcome::Completed, "{} (winch)", spec.name);
    });
    let cranelift_us = run_engine(&mut |rt| {
        let out = cranelift
            .execute(&prep_cl, inv, rt)
            .expect("cranelift exec");
        assert_eq!(
            out,
            ExecutionOutcome::Completed,
            "{} (cranelift)",
            spec.name
        );
    });

    BenchRow {
        name: spec.name,
        wasmi_us,
        winch_us,
        cranelift_us,
        cranelift_tier: prep_cl.compiled_tier(),
        spring_oc_us: spec.spring_oc_us,
        spring_jit_us: spec.spring_jit_us,
        spring_interp_us: spec.spring_interp_us,
    }
}

fn main() {
    let wasm_cfg = WasmConfig::SPRING_DEFAULT;
    let wasmi = WasmiEngine::new(WasmiEngineConfig::default(), &wasm_cfg).expect("wasmi");
    let winch = WasmtimeEngine::winch(&wasm_cfg).expect("winch");
    let mut cl_cfg = WasmtimeEngineConfig::cranelift_for(&wasm_cfg);
    cl_cfg.cranelift.compile_timeout_ms = 10_000;
    let cranelift = WasmtimeEngine::new(cl_cfg, &wasm_cfg).expect("cranelift");

    let alice = Name::from_str("alice").unwrap();
    let act = Name::from_str("bench").unwrap();
    let inv = make_invocation(alice, act);

    let noop_wasm = build_noop_wasm();
    let noop_50_wasm = build_noop_50_imports_wasm();
    let db_ins_wasm = build_db_ins_wasm();
    let db_get_wasm = build_db_get_wasm();
    let db_iget_wasm = build_db_iget_wasm();
    let sha256_wasm = build_sha256_wasm();
    let recover_wasm = build_recover_wasm();
    let cpu_wasm = build_cpu_wasm();
    let mem_host_wasm = build_mem_host_wasm();
    let mem_loop_wasm = build_mem_wasm_loop();
    let fpu_wasm = build_fpu_wasm();

    let rows = vec![
        run_bench(
            &BenchSpec {
                name: "noop",
                wasm: &noop_wasm,
                wasmi_placement: SoftFloatPlacement::HostCalls,
                compiled_placement: SoftFloatPlacement::InModulePureWasm,
                warmup: 50,
                samples: 15,
                inner_iters: 500,
                fresh_backend_each_iter: false,
                spring_oc_us: 38.3,
                spring_jit_us: 34.4,
                spring_interp_us: 57.4,
            },
            &wasmi,
            &winch,
            &cranelift,
            &inv,
            || InMemoryHostBackend::new(alice),
        ),
        run_bench(
            &BenchSpec {
                name: "noop (50 imports)",
                wasm: &noop_50_wasm,
                wasmi_placement: SoftFloatPlacement::HostCalls,
                compiled_placement: SoftFloatPlacement::InModulePureWasm,
                warmup: 30,
                samples: 15,
                inner_iters: 200,
                fresh_backend_each_iter: false,
                spring_oc_us: 38.3,
                spring_jit_us: 34.4,
                spring_interp_us: 57.4,
            },
            &wasmi,
            &winch,
            &cranelift,
            &inv,
            || InMemoryHostBackend::new(alice),
        ),
        run_bench(
            &BenchSpec {
                name: "db-ins",
                wasm: &db_ins_wasm,
                wasmi_placement: SoftFloatPlacement::HostCalls,
                compiled_placement: SoftFloatPlacement::InModulePureWasm,
                warmup: 20,
                samples: 15,
                inner_iters: 100,
                fresh_backend_each_iter: true,
                spring_oc_us: 46.0,
                spring_jit_us: 68.2,
                spring_interp_us: 277.6,
            },
            &wasmi,
            &winch,
            &cranelift,
            &inv,
            || InMemoryHostBackend::new(alice),
        ),
        run_bench(
            &BenchSpec {
                name: "db-get",
                wasm: &db_get_wasm,
                wasmi_placement: SoftFloatPlacement::HostCalls,
                compiled_placement: SoftFloatPlacement::InModulePureWasm,
                warmup: 20,
                samples: 15,
                inner_iters: 100,
                fresh_backend_each_iter: false,
                spring_oc_us: 36.6,
                spring_jit_us: 95.7,
                spring_interp_us: 623.9,
            },
            &wasmi,
            &winch,
            &cranelift,
            &inv,
            || seeded_primary_backend(alice),
        ),
        run_bench(
            &BenchSpec {
                name: "db-iget",
                wasm: &db_iget_wasm,
                wasmi_placement: SoftFloatPlacement::HostCalls,
                compiled_placement: SoftFloatPlacement::InModulePureWasm,
                warmup: 20,
                samples: 15,
                inner_iters: 100,
                fresh_backend_each_iter: false,
                spring_oc_us: 51.8,
                spring_jit_us: 113.8,
                spring_interp_us: 552.4,
            },
            &wasmi,
            &winch,
            &cranelift,
            &inv,
            || seeded_secondary_backend(alice),
        ),
        run_bench(
            &BenchSpec {
                name: "sha256",
                wasm: &sha256_wasm,
                wasmi_placement: SoftFloatPlacement::HostCalls,
                compiled_placement: SoftFloatPlacement::InModulePureWasm,
                warmup: 20,
                samples: 15,
                inner_iters: 100,
                fresh_backend_each_iter: false,
                spring_oc_us: 158.8,
                spring_jit_us: 236.4,
                spring_interp_us: 1_183.5,
            },
            &wasmi,
            &winch,
            &cranelift,
            &inv,
            || InMemoryHostBackend::new(alice),
        ),
        run_bench(
            &BenchSpec {
                name: "recover",
                wasm: &recover_wasm,
                wasmi_placement: SoftFloatPlacement::HostCalls,
                compiled_placement: SoftFloatPlacement::InModulePureWasm,
                warmup: 5,
                samples: 15,
                inner_iters: 10,
                fresh_backend_each_iter: false,
                spring_oc_us: 183.3,
                spring_jit_us: 223.3,
                spring_interp_us: 324.4,
            },
            &wasmi,
            &winch,
            &cranelift,
            &inv,
            || InMemoryHostBackend::new(alice),
        ),
        run_bench(
            &BenchSpec {
                name: "cpu",
                wasm: &cpu_wasm,
                wasmi_placement: SoftFloatPlacement::HostCalls,
                compiled_placement: SoftFloatPlacement::InModulePureWasm,
                warmup: 5,
                samples: 15,
                inner_iters: 10,
                fresh_backend_each_iter: false,
                spring_oc_us: 298.0,
                spring_jit_us: 2_192.5,
                spring_interp_us: 12_491.4,
            },
            &wasmi,
            &winch,
            &cranelift,
            &inv,
            || InMemoryHostBackend::new(alice),
        ),
        run_bench(
            &BenchSpec {
                name: "mem (host)",
                wasm: &mem_host_wasm,
                wasmi_placement: SoftFloatPlacement::HostCalls,
                compiled_placement: SoftFloatPlacement::InModulePureWasm,
                warmup: 20,
                samples: 15,
                inner_iters: 100,
                fresh_backend_each_iter: false,
                spring_oc_us: 185.6,
                spring_jit_us: 779.0,
                spring_interp_us: 8_355.9,
            },
            &wasmi,
            &winch,
            &cranelift,
            &inv,
            || InMemoryHostBackend::new(alice),
        ),
        run_bench(
            &BenchSpec {
                name: "mem (wasm)",
                wasm: &mem_loop_wasm,
                wasmi_placement: SoftFloatPlacement::HostCalls,
                compiled_placement: SoftFloatPlacement::InModulePureWasm,
                warmup: 5,
                samples: 15,
                inner_iters: 10,
                fresh_backend_each_iter: false,
                spring_oc_us: 185.6,
                spring_jit_us: 779.0,
                spring_interp_us: 8_355.9,
            },
            &wasmi,
            &winch,
            &cranelift,
            &inv,
            || InMemoryHostBackend::new(alice),
        ),
        run_bench(
            &BenchSpec {
                name: "fpu (Approach A)",
                wasm: &fpu_wasm,
                wasmi_placement: SoftFloatPlacement::HostCalls,
                compiled_placement: SoftFloatPlacement::HostCalls,
                warmup: 3,
                samples: 11,
                inner_iters: 3,
                fresh_backend_each_iter: false,
                spring_oc_us: 3_740.4,
                spring_jit_us: 14_425.9,
                spring_interp_us: 121_704.6,
            },
            &wasmi,
            &winch,
            &cranelift,
            &inv,
            || InMemoryHostBackend::new(alice),
        ),
        run_bench(
            &BenchSpec {
                name: "fpu (Approach B)",
                wasm: &fpu_wasm,
                wasmi_placement: SoftFloatPlacement::InModulePureWasm,
                compiled_placement: SoftFloatPlacement::InModulePureWasm,
                warmup: 3,
                samples: 11,
                inner_iters: 3,
                fresh_backend_each_iter: false,
                spring_oc_us: 3_740.4,
                spring_jit_us: 14_425.9,
                spring_interp_us: 121_704.6,
            },
            &wasmi,
            &winch,
            &cranelift,
            &inv,
            || InMemoryHostBackend::new(alice),
        ),
    ];

    println!(
        "antelope-wasm-wasmtime Phase 3 Compiled-Tier Benchmark (median us/action, release build)"
    );
    println!(
        "{:<18} | {:>10} | {:>10} | {:>10} | {:>6} | {:>9} | {:>10} | {:>10} | {:>12} | {:>8}",
        "Workload",
        "wasmi(us)",
        "Winch(us)",
        "CL-OOP(us)",
        "Tier",
        "CL/wasmi",
        "Spring OC",
        "Spring JIT",
        "Spring Int",
        "CL/OC"
    );
    println!("{}", "-".repeat(126));
    for r in &rows {
        let tier_tag = match r.cranelift_tier {
            WasmtimeTier::CraneliftOptimizing => "CL",
            WasmtimeTier::WinchBaseline => "WINCH*",
            WasmtimeTier::Tiered => "TIERED",
        };
        let vs_wasmi = r.wasmi_us / r.cranelift_us;
        let vs_oc = r.cranelift_us / r.spring_oc_us;
        println!(
            "{:<18} | {:>10.1} | {:>10.1} | {:>10.1} | {:>6} | {:>8.1}x | {:>10.1} | {:>10.1} | {:>12.1} | {:>7.2}x",
            r.name,
            r.wasmi_us,
            r.winch_us,
            r.cranelift_us,
            tier_tag,
            vs_wasmi,
            r.spring_oc_us,
            r.spring_jit_us,
            r.spring_interp_us,
            vs_oc
        );
    }

    // -------------------------------------------------------------------------
    // Cold Compilation Latency & Compile-Time DoS Bomb Fallback
    // -------------------------------------------------------------------------
    let bomb_wasm = build_nested_block_bomb_wasm(512, 20);
    let rw_noop50 = rewrite_contract(&noop_50_wasm, SoftFloatPlacement::InModulePureWasm);
    let rw_fpu_b = rewrite_contract(&fpu_wasm, SoftFloatPlacement::InModulePureWasm);
    let rw_bomb = rewrite_contract(&bomb_wasm, SoftFloatPlacement::InModulePureWasm);

    let measure_cold_ms = |label: &str, rw: &RewrittenModule, timeout_ms: u64| {
        let t_wasmi = Instant::now();
        let _ = wasmi.prepare(rw).expect("wasmi prepare");
        let wasmi_ms = t_wasmi.elapsed().as_secs_f64() * 1_000.0;

        let t_winch = Instant::now();
        let _ = winch.prepare(rw).expect("winch prepare");
        let winch_ms = t_winch.elapsed().as_secs_f64() * 1_000.0;

        let mut fresh_cl_cfg = WasmtimeEngineConfig::cranelift_for(&wasm_cfg);
        fresh_cl_cfg.cranelift.compile_timeout_ms = timeout_ms;
        let fresh_cl = WasmtimeEngine::new(fresh_cl_cfg, &wasm_cfg).expect("fresh cl");
        let t_cl = Instant::now();
        let prep_cl = fresh_cl.prepare(rw).expect("cl prepare");
        let cl_ms = t_cl.elapsed().as_secs_f64() * 1_000.0;
        let status = if prep_cl.fell_back_to_winch() {
            "FALLBACK->WINCH"
        } else {
            "CRANELIFT-OOP"
        };
        println!(
            "{:<24} | {:>8} B | {:>9.2} | {:>9.2} | {:>10.2} | {}",
            label,
            rw.wasm_bytes.len(),
            wasmi_ms,
            winch_ms,
            cl_ms,
            status
        );
    };

    println!();
    println!(
        "Cold Prepare / Compilation Latency (ms, uncached, incl. OOP process spawn + SHA-256):"
    );
    println!(
        "{:<24} | {:>10} | {:>9} | {:>9} | {:>10} | CL Outcome",
        "Module", "Rewritten", "wasmi(ms)", "Winch(ms)", "CL-OOP(ms)"
    );
    println!("{}", "-".repeat(88));
    measure_cold_ms("noop (50 imports)", &rw_noop50, 10_000);
    measure_cold_ms("fpu (Approach B)", &rw_fpu_b, 10_000);
    measure_cold_ms("nested-block-bomb (50ms)", &rw_bomb, 50);
}

fn build_nested_block_bomb_wasm(depth: usize, repetitions: usize) -> Vec<u8> {
    let mut m = EncModule::new();
    let mut types = TypeSection::new();
    types
        .ty()
        .function([EncValType::I64, EncValType::I64, EncValType::I64], []);
    m.section(&types);
    let mut funcs = FunctionSection::new();
    funcs.function(0);
    m.section(&funcs);
    let mut exports = ExportSection::new();
    exports.export("apply", ExportKind::Func, 0);
    m.section(&exports);
    let mut code = CodeSection::new();
    let mut func = Function::new([(64, EncValType::I64)]);
    for rep in 0..repetitions {
        for d in 0..depth {
            let l = 3 + ((d + rep) as u32 % 64);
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
    code.function(&func);
    m.section(&code);
    m.finish()
}
