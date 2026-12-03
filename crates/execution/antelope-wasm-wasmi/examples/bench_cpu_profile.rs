//! CPU-profile micro-benchmark suite for `antelope-wasm-wasmi` comparing:
//! 1. **Before** (`reuse_instances = false`: fresh `wasmi::Store` + `Linker` + linear memory per action)
//! 2. **After** (`reuse_instances = true`: pooled `wasmi::Store` + fast clean-slate memory/global reset)
//! 3. Reference bare-metal `AntelopeIO/spring` baselines from `docs/research/phase0-cpu-profile-targets.md`
//!
//! Run in release mode for reproducible timings:
//! ```text
//! cargo run --release -p antelope-wasm-wasmi --example bench_cpu_profile
//! ```

use core::str::FromStr;
use std::time::Instant;

use antelope_crypto::sign_k1_compact;
use antelope_host::{DbSecondaryKey, HostBackend, HostRuntime, InMemoryHostBackend};
use antelope_primitives::{Checksum256, FcEncode, FcWriter, Name, WireSignature};
use antelope_wasm_engine::{ApplyInvocation, ExecutionOutcome, WasmEngine};
use antelope_wasm_frontend::{
    FEAT_ALL, SoftFloatPlacement, ValidationMode, WasmConfig, WasmFrontend,
    whitelisted_intrinsics_for_mask,
};
use antelope_wasm_wasmi::{WasmiEngine, WasmiEngineConfig, WasmiPreparedModule};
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

fn prepare_contract(
    engine: &WasmiEngine,
    wasm: &[u8],
    placement: SoftFloatPlacement,
) -> WasmiPreparedModule {
    let frontend = WasmFrontend::new(placement);
    let wl = whitelisted_intrinsics_for_mask(FEAT_ALL);
    let rewritten = frontend
        .validate_and_rewrite(
            sha256_hash(wasm),
            wasm,
            ValidationMode::Setcode,
            &WasmConfig::SPRING_DEFAULT,
            &wl,
        )
        .expect("validate and rewrite benchmark contract");
    engine
        .prepare(&rewritten)
        .expect("prepare benchmark contract")
}

// -----------------------------------------------------------------------------
// Benchmark Contract Builders (strict W3C WebAssembly 1.0 MVP)
// -----------------------------------------------------------------------------

/// 1. `noop`: empty `apply(i64, i64, i64)` with 1-page linear memory (64 KiB).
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

/// 1b. `noop (50 imports)`: realistic production-contract shape (50 `env.*` imports,
/// 2 pages of linear memory, 16 KiB active data segment, empty `apply`).
fn build_noop_50_imports_wasm() -> Vec<u8> {
    let mut m = EncModule::new();
    let mut types = TypeSection::new();
    // 0: () -> i64 (matches current_time, tapos_block_num, etc.)
    types.ty().function([], [EncValType::I64]);
    // 1: () -> i32
    types.ty().function([], [EncValType::I32]);
    // 2: (i32, i32) -> i32
    types
        .ty()
        .function([EncValType::I32, EncValType::I32], [EncValType::I32]);
    // 3: (i32, i32) -> ()
    types.ty().function([EncValType::I32, EncValType::I32], []);
    // 4: (i64, i64, i64) -> () [apply]
    types
        .ty()
        .function([EncValType::I64, EncValType::I64, EncValType::I64], []);
    // 5: (i64) -> ()
    types.ty().function([EncValType::I64], []);
    // 6: (i32) -> ()
    types.ty().function([EncValType::I32], []);
    // 7: (i32, i32, i32) -> ()
    types
        .ty()
        .function([EncValType::I32, EncValType::I32, EncValType::I32], []);
    // 8: (i32, i32, i32) -> i32
    types.ty().function(
        [EncValType::I32, EncValType::I32, EncValType::I32],
        [EncValType::I32],
    );
    // 9: (i64, i64, i64, i64) -> i32
    types.ty().function(
        [
            EncValType::I64,
            EncValType::I64,
            EncValType::I64,
            EncValType::I64,
        ],
        [EncValType::I32],
    );
    // 10: (i64, i64, i64, i64, i32, i32) -> i32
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
    // 11: (i32, i64, i32, i32) -> ()
    types.ty().function(
        [
            EncValType::I32,
            EncValType::I64,
            EncValType::I32,
            EncValType::I32,
        ],
        [],
    );
    // 12: (i64) -> i32
    types.ty().function([EncValType::I64], [EncValType::I32]);
    // 13: (i64, i64) -> ()
    types.ty().function([EncValType::I64, EncValType::I64], []);
    // 14: (i64, i64) -> i32
    types
        .ty()
        .function([EncValType::I64, EncValType::I64], [EncValType::I32]);
    // 15: (i64, i64, i64) -> i32
    types.ty().function(
        [EncValType::I64, EncValType::I64, EncValType::I64],
        [EncValType::I32],
    );
    // 16: () -> ()
    types.ty().function([], []);
    m.section(&types);

    // 50 genuine Antelope genesis/feature `env.*` imports mirroring a typical CDT contract.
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
    funcs.function(4); // fn 50 = apply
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

/// 2. `db-ins`: 20 primary-key row inserts (100 B payload each) via `env.db_store_i64`.
fn build_db_ins_wasm() -> Vec<u8> {
    let mut m = EncModule::new();
    let mut types = TypeSection::new();
    // 0: db_store_i64(scope: i64, table: i64, payer: i64, id: i64, data: i32, len: i32) -> i32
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
    // 1: apply(i64, i64, i64) -> ()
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

    // local 3 = loop counter i (i64, 0..20)
    let mut code = CodeSection::new();
    let mut body = Function::new([(1, EncValType::I64)]);
    body.instruction(&Instruction::I64Const(0));
    body.instruction(&Instruction::LocalSet(3));
    body.instruction(&Instruction::Loop(BlockType::Empty));
    // db_store_i64(scope=receiver, table=1, payer=receiver, id=i, ptr=256, len=100)
    body.instruction(&Instruction::LocalGet(0));
    body.instruction(&Instruction::I64Const(1));
    body.instruction(&Instruction::LocalGet(0));
    body.instruction(&Instruction::LocalGet(3));
    body.instruction(&Instruction::I32Const(256));
    body.instruction(&Instruction::I32Const(100));
    body.instruction(&Instruction::Call(0));
    body.instruction(&Instruction::Drop);
    // i += 1; if i < 20 br 0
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

/// 3. `db-get`: 50 primary-key lookups (`db_find_i64` + `db_get_i64`) across a 200-row table.
fn build_db_get_wasm() -> Vec<u8> {
    let mut m = EncModule::new();
    let mut types = TypeSection::new();
    // 0: db_find_i64(code: i64, scope: i64, table: i64, id: i64) -> i32
    types.ty().function(
        [
            EncValType::I64,
            EncValType::I64,
            EncValType::I64,
            EncValType::I64,
        ],
        [EncValType::I32],
    );
    // 1: db_get_i64(itr: i32, data: i32, len: i32) -> i32
    types.ty().function(
        [EncValType::I32, EncValType::I32, EncValType::I32],
        [EncValType::I32],
    );
    // 2: apply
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

    // local 3 = i (i64), local 4 = itr (i32), local 5 = acc (i32)
    let mut code = CodeSection::new();
    let mut body = Function::new([(1, EncValType::I64), (2, EncValType::I32)]);
    body.instruction(&Instruction::I64Const(0));
    body.instruction(&Instruction::LocalSet(3));
    body.instruction(&Instruction::I32Const(0));
    body.instruction(&Instruction::LocalSet(5));
    body.instruction(&Instruction::Loop(BlockType::Empty));
    // itr = db_find_i64(code=receiver, scope=receiver, table=1, id=(i * 3) % 200)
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
    // acc += db_get_i64(itr, 256, 100)
    body.instruction(&Instruction::LocalGet(4));
    body.instruction(&Instruction::I32Const(256));
    body.instruction(&Instruction::I32Const(100));
    body.instruction(&Instruction::Call(1));
    body.instruction(&Instruction::LocalGet(5));
    body.instruction(&Instruction::I32Add);
    body.instruction(&Instruction::LocalSet(5));
    // i += 1; if i < 50 br 0
    body.instruction(&Instruction::LocalGet(3));
    body.instruction(&Instruction::I64Const(1));
    body.instruction(&Instruction::I64Add);
    body.instruction(&Instruction::LocalTee(3));
    body.instruction(&Instruction::I64Const(50));
    body.instruction(&Instruction::I64LtU);
    body.instruction(&Instruction::BrIf(0));
    body.instruction(&Instruction::End);
    // Store acc so nothing is dead
    body.instruction(&Instruction::I32Const(0));
    body.instruction(&Instruction::LocalGet(5));
    body.instruction(&Instruction::I32Store(mem_arg(0, 2)));
    body.instruction(&Instruction::End);
    code.function(&body);
    m.section(&code);
    m.finish()
}

/// 4. `db-iget`: 80 secondary-index lookups + range scan (`20 × (lowerbound + 3 × next)`).
fn build_db_iget_wasm() -> Vec<u8> {
    let mut m = EncModule::new();
    let mut types = TypeSection::new();
    // 0: db_idx64_lowerbound(code: i64, scope: i64, table: i64, sec_ptr: i32, pk_ptr: i32) -> i32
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
    // 1: db_idx64_next(itr: i32, pk_ptr: i32) -> i32
    types
        .ty()
        .function([EncValType::I32, EncValType::I32], [EncValType::I32]);
    // 2: apply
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

    // local 3 = i (i64, 0..20), local 4 = itr (i32)
    let mut code = CodeSection::new();
    let mut body = Function::new([(1, EncValType::I64), (1, EncValType::I32)]);
    body.instruction(&Instruction::I64Const(0));
    body.instruction(&Instruction::LocalSet(3));
    body.instruction(&Instruction::Loop(BlockType::Empty));
    // mem[64..72] = target secondary key = i * 50
    body.instruction(&Instruction::I32Const(64));
    body.instruction(&Instruction::LocalGet(3));
    body.instruction(&Instruction::I64Const(50));
    body.instruction(&Instruction::I64Mul);
    body.instruction(&Instruction::I64Store(mem_arg(0, 3)));
    // itr = db_idx64_lowerbound(receiver, receiver, table=1, sec_ptr=64, pk_ptr=80)
    body.instruction(&Instruction::LocalGet(0));
    body.instruction(&Instruction::LocalGet(0));
    body.instruction(&Instruction::I64Const(1));
    body.instruction(&Instruction::I32Const(64));
    body.instruction(&Instruction::I32Const(80));
    body.instruction(&Instruction::Call(0));
    body.instruction(&Instruction::LocalSet(4));
    // 3 range-scan steps via db_idx64_next -> 20 * (1 + 3) = 80 secondary index ops
    for _ in 0..3 {
        body.instruction(&Instruction::LocalGet(4));
        body.instruction(&Instruction::I32Const(80));
        body.instruction(&Instruction::Call(1));
        body.instruction(&Instruction::LocalSet(4));
    }
    // i += 1; if i < 20 br 0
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

/// 5. `sha256`: host `env.sha256` of 16 KiB × 4 = 64 KiB total.
fn build_sha256_wasm() -> Vec<u8> {
    let mut m = EncModule::new();
    let mut types = TypeSection::new();
    // 0: sha256(data: i32, len: i32, out: i32) -> ()
    types
        .ty()
        .function([EncValType::I32, EncValType::I32, EncValType::I32], []);
    // 1: apply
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

    // 2 pages (128 KiB): [0..4096) scratch/output, [4096..69632) four 16 KiB chunks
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

/// 6. `recover`: 5× host `env.recover_key` on a real secp256k1 K1 signature.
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
    // 0: recover_key(digest: i32, sig: i32, siglen: i32, pub: i32, publen: i32) -> i32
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
    // 1: apply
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

/// 7. `cpu`: pure WASM integer xorshift64 loop (200,000 rounds).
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

    // local 3 = x (i64), local 4 = acc (i64), local 5 = i (i32)
    let mut code = CodeSection::new();
    let mut body = Function::new([(2, EncValType::I64), (1, EncValType::I32)]);
    body.instruction(&Instruction::I64Const(0x9E37_79B9_7F4A_7C15u64 as i64));
    body.instruction(&Instruction::LocalSet(3));
    body.instruction(&Instruction::I64Const(0));
    body.instruction(&Instruction::LocalSet(4));
    body.instruction(&Instruction::I32Const(200_000));
    body.instruction(&Instruction::LocalSet(5));
    body.instruction(&Instruction::Loop(BlockType::Empty));
    // x ^= x << 13
    body.instruction(&Instruction::LocalGet(3));
    body.instruction(&Instruction::LocalGet(3));
    body.instruction(&Instruction::I64Const(13));
    body.instruction(&Instruction::I64Shl);
    body.instruction(&Instruction::I64Xor);
    body.instruction(&Instruction::LocalTee(3));
    // x ^= x >> 7
    body.instruction(&Instruction::LocalGet(3));
    body.instruction(&Instruction::I64Const(7));
    body.instruction(&Instruction::I64ShrU);
    body.instruction(&Instruction::I64Xor);
    body.instruction(&Instruction::LocalTee(3));
    // x ^= x << 17
    body.instruction(&Instruction::LocalGet(3));
    body.instruction(&Instruction::I64Const(17));
    body.instruction(&Instruction::I64Shl);
    body.instruction(&Instruction::I64Xor);
    body.instruction(&Instruction::LocalTee(3));
    // acc += x
    body.instruction(&Instruction::LocalGet(4));
    body.instruction(&Instruction::I64Add);
    body.instruction(&Instruction::LocalSet(4));
    // i -= 1; br_if 0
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

/// 8a. `mem` (host `env.memset` + `env.memcpy` 64 KiB × 8 = 512 KiB set + 512 KiB copy).
fn build_mem_host_wasm() -> Vec<u8> {
    let mut m = EncModule::new();
    let mut types = TypeSection::new();
    // 0: memset(dst: i32, c: i32, len: i32) -> i32
    types.ty().function(
        [EncValType::I32, EncValType::I32, EncValType::I32],
        [EncValType::I32],
    );
    // 1: memcpy(dst: i32, src: i32, len: i32) -> i32
    types.ty().function(
        [EncValType::I32, EncValType::I32, EncValType::I32],
        [EncValType::I32],
    );
    // 2: apply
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

    // 3 pages (192 KiB): src=[4096..69632), dst=[69632..135168) (non-null pointers)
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
    let mut body = Function::new([(1, EncValType::I32)]); // local 3 = i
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

/// 8b. `mem-wasm`: pure-WASM `i64` store + load/store copy of 64 KiB × 8 (no host calls).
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

    // local 3 = outer (0..8), local 4 = off (0..65536 step 8)
    let mut code = CodeSection::new();
    let mut body = Function::new([(2, EncValType::I32)]);
    body.instruction(&Instruction::I32Const(0));
    body.instruction(&Instruction::LocalSet(3));
    body.instruction(&Instruction::Loop(BlockType::Empty));
    // Fill 64 KiB (8192 × i64)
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
    // Copy 64 KiB (8192 × i64)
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
    // outer += 1; if outer < 8 br 0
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

/// 9. `fpu`: 20,000 rounds of double-precision SoftFloat math (`mul`, `add`, `div`, `sub`).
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

    // local 3 = x (f64), local 4 = acc (f64), local 5 = i (i32)
    let mut code = CodeSection::new();
    let mut body = Function::new([(2, EncValType::F64), (1, EncValType::I32)]);
    body.instruction(&Instruction::F64Const(1.234_567_89_f64.into()));
    body.instruction(&Instruction::LocalSet(3));
    body.instruction(&Instruction::F64Const(0.0_f64.into()));
    body.instruction(&Instruction::LocalSet(4));
    body.instruction(&Instruction::I32Const(20_000));
    body.instruction(&Instruction::LocalSet(5));
    body.instruction(&Instruction::Loop(BlockType::Empty));
    // x = ((x * 1.000001) + 0.123456) / 1.0000005
    body.instruction(&Instruction::LocalGet(3));
    body.instruction(&Instruction::F64Const(1.000_001_f64.into()));
    body.instruction(&Instruction::F64Mul);
    body.instruction(&Instruction::F64Const(0.123_456_f64.into()));
    body.instruction(&Instruction::F64Add);
    body.instruction(&Instruction::F64Const(1.000_000_5_f64.into()));
    body.instruction(&Instruction::F64Div);
    body.instruction(&Instruction::LocalTee(3));
    // acc = acc - x
    body.instruction(&Instruction::LocalGet(4));
    body.instruction(&Instruction::F64Sub);
    body.instruction(&Instruction::LocalSet(4));
    // i -= 1; br_if 0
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

// -----------------------------------------------------------------------------
// Seeded Backend Helpers & Timing Harness
// -----------------------------------------------------------------------------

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
    placement: SoftFloatPlacement,
    warmup: usize,
    samples: usize,
    inner_iters: usize,
    spring_oc_us: f64,
    spring_jit_us: f64,
    spring_interp_us: f64,
}

struct BenchResult {
    name: &'static str,
    before_us: f64,
    after_us: f64,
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

fn run_pair<B>(
    spec: &BenchSpec<'_>,
    engine_before: &WasmiEngine,
    engine_after: &WasmiEngine,
    inv: &ApplyInvocation,
    mut make_backend: B,
) -> BenchResult
where
    B: FnMut() -> InMemoryHostBackend,
{
    let prep_before = prepare_contract(engine_before, spec.wasm, spec.placement);
    let prep_after = prepare_contract(engine_after, spec.wasm, spec.placement);

    let before_us = bench_median_us(spec.warmup, spec.samples, spec.inner_iters, || {
        let mut rt = HostRuntime::new(make_backend());
        let out = engine_before
            .execute(&prep_before, inv, &mut rt)
            .expect("execute before");
        assert_eq!(out, ExecutionOutcome::Completed, "{} (before)", spec.name);
    });

    let after_us = bench_median_us(spec.warmup, spec.samples, spec.inner_iters, || {
        let mut rt = HostRuntime::new(make_backend());
        let out = engine_after
            .execute(&prep_after, inv, &mut rt)
            .expect("execute after");
        assert_eq!(out, ExecutionOutcome::Completed, "{} (after)", spec.name);
    });

    BenchResult {
        name: spec.name,
        before_us,
        after_us,
        spring_oc_us: spec.spring_oc_us,
        spring_jit_us: spec.spring_jit_us,
        spring_interp_us: spec.spring_interp_us,
    }
}

fn run_pair_reusing_backend<B>(
    spec: &BenchSpec<'_>,
    engine_before: &WasmiEngine,
    engine_after: &WasmiEngine,
    inv: &ApplyInvocation,
    backend_seed: B,
) -> BenchResult
where
    B: Fn() -> InMemoryHostBackend,
{
    let prep_before = prepare_contract(engine_before, spec.wasm, spec.placement);
    let prep_after = prepare_contract(engine_after, spec.wasm, spec.placement);

    let mut rt_before = HostRuntime::new(backend_seed());
    let before_us = bench_median_us(spec.warmup, spec.samples, spec.inner_iters, || {
        let out = engine_before
            .execute(&prep_before, inv, &mut rt_before)
            .expect("execute before");
        assert_eq!(out, ExecutionOutcome::Completed, "{} (before)", spec.name);
    });

    let mut rt_after = HostRuntime::new(backend_seed());
    let after_us = bench_median_us(spec.warmup, spec.samples, spec.inner_iters, || {
        let out = engine_after
            .execute(&prep_after, inv, &mut rt_after)
            .expect("execute after");
        assert_eq!(out, ExecutionOutcome::Completed, "{} (after)", spec.name);
    });

    BenchResult {
        name: spec.name,
        before_us,
        after_us,
        spring_oc_us: spec.spring_oc_us,
        spring_jit_us: spec.spring_jit_us,
        spring_interp_us: spec.spring_interp_us,
    }
}

fn main() {
    let wasm_cfg = WasmConfig::SPRING_DEFAULT;
    let engine_before = WasmiEngine::new(
        WasmiEngineConfig {
            reuse_instances: false,
            ..WasmiEngineConfig::default()
        },
        &wasm_cfg,
    )
    .expect("create engine_before");
    let engine_after = WasmiEngine::new(
        WasmiEngineConfig {
            reuse_instances: true,
            ..WasmiEngineConfig::default()
        },
        &wasm_cfg,
    )
    .expect("create engine_after");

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

    let results = vec![
        run_pair_reusing_backend(
            &BenchSpec {
                name: "noop",
                wasm: &noop_wasm,
                placement: SoftFloatPlacement::HostCalls,
                warmup: 50,
                samples: 15,
                inner_iters: 200,
                spring_oc_us: 38.3,
                spring_jit_us: 34.4,
                spring_interp_us: 57.4,
            },
            &engine_before,
            &engine_after,
            &inv,
            || InMemoryHostBackend::new(alice),
        ),
        run_pair_reusing_backend(
            &BenchSpec {
                name: "noop (50 imports)",
                wasm: &noop_50_wasm,
                placement: SoftFloatPlacement::HostCalls,
                warmup: 30,
                samples: 15,
                inner_iters: 100,
                spring_oc_us: 38.3,
                spring_jit_us: 34.4,
                spring_interp_us: 57.4,
            },
            &engine_before,
            &engine_after,
            &inv,
            || InMemoryHostBackend::new(alice),
        ),
        run_pair(
            &BenchSpec {
                name: "db-ins",
                wasm: &db_ins_wasm,
                placement: SoftFloatPlacement::HostCalls,
                warmup: 20,
                samples: 15,
                inner_iters: 50,
                spring_oc_us: 46.0,
                spring_jit_us: 68.2,
                spring_interp_us: 277.6,
            },
            &engine_before,
            &engine_after,
            &inv,
            || InMemoryHostBackend::new(alice),
        ),
        run_pair_reusing_backend(
            &BenchSpec {
                name: "db-get",
                wasm: &db_get_wasm,
                placement: SoftFloatPlacement::HostCalls,
                warmup: 20,
                samples: 15,
                inner_iters: 50,
                spring_oc_us: 36.6,
                spring_jit_us: 95.7,
                spring_interp_us: 623.9,
            },
            &engine_before,
            &engine_after,
            &inv,
            || seeded_primary_backend(alice),
        ),
        run_pair_reusing_backend(
            &BenchSpec {
                name: "db-iget",
                wasm: &db_iget_wasm,
                placement: SoftFloatPlacement::HostCalls,
                warmup: 20,
                samples: 15,
                inner_iters: 50,
                spring_oc_us: 51.8,
                spring_jit_us: 113.8,
                spring_interp_us: 552.4,
            },
            &engine_before,
            &engine_after,
            &inv,
            || seeded_secondary_backend(alice),
        ),
        run_pair_reusing_backend(
            &BenchSpec {
                name: "sha256",
                wasm: &sha256_wasm,
                placement: SoftFloatPlacement::HostCalls,
                warmup: 20,
                samples: 15,
                inner_iters: 50,
                spring_oc_us: 158.8,
                spring_jit_us: 236.4,
                spring_interp_us: 1_183.5,
            },
            &engine_before,
            &engine_after,
            &inv,
            || InMemoryHostBackend::new(alice),
        ),
        run_pair_reusing_backend(
            &BenchSpec {
                name: "recover",
                wasm: &recover_wasm,
                placement: SoftFloatPlacement::HostCalls,
                warmup: 5,
                samples: 15,
                inner_iters: 10,
                spring_oc_us: 183.3,
                spring_jit_us: 223.3,
                spring_interp_us: 324.4,
            },
            &engine_before,
            &engine_after,
            &inv,
            || InMemoryHostBackend::new(alice),
        ),
        run_pair_reusing_backend(
            &BenchSpec {
                name: "cpu",
                wasm: &cpu_wasm,
                placement: SoftFloatPlacement::HostCalls,
                warmup: 5,
                samples: 11,
                inner_iters: 3,
                spring_oc_us: 298.0,
                spring_jit_us: 2_192.5,
                spring_interp_us: 12_491.4,
            },
            &engine_before,
            &engine_after,
            &inv,
            || InMemoryHostBackend::new(alice),
        ),
        run_pair_reusing_backend(
            &BenchSpec {
                name: "mem (host)",
                wasm: &mem_host_wasm,
                placement: SoftFloatPlacement::HostCalls,
                warmup: 20,
                samples: 15,
                inner_iters: 50,
                spring_oc_us: 185.6,
                spring_jit_us: 779.0,
                spring_interp_us: 8_355.9,
            },
            &engine_before,
            &engine_after,
            &inv,
            || InMemoryHostBackend::new(alice),
        ),
        run_pair_reusing_backend(
            &BenchSpec {
                name: "mem (wasm)",
                wasm: &mem_loop_wasm,
                placement: SoftFloatPlacement::HostCalls,
                warmup: 5,
                samples: 11,
                inner_iters: 3,
                spring_oc_us: 185.6,
                spring_jit_us: 779.0,
                spring_interp_us: 8_355.9,
            },
            &engine_before,
            &engine_after,
            &inv,
            || InMemoryHostBackend::new(alice),
        ),
        run_pair_reusing_backend(
            &BenchSpec {
                name: "fpu (Approach A)",
                wasm: &fpu_wasm,
                placement: SoftFloatPlacement::HostCalls,
                warmup: 3,
                samples: 9,
                inner_iters: 2,
                spring_oc_us: 3_740.4,
                spring_jit_us: 14_425.9,
                spring_interp_us: 121_704.6,
            },
            &engine_before,
            &engine_after,
            &inv,
            || InMemoryHostBackend::new(alice),
        ),
        run_pair_reusing_backend(
            &BenchSpec {
                name: "fpu (Approach B)",
                wasm: &fpu_wasm,
                placement: SoftFloatPlacement::InModulePureWasm,
                warmup: 2,
                samples: 7,
                inner_iters: 1,
                spring_oc_us: 3_740.4,
                spring_jit_us: 14_425.9,
                spring_interp_us: 121_704.6,
            },
            &engine_before,
            &engine_after,
            &inv,
            || InMemoryHostBackend::new(alice),
        ),
    ];

    println!("antelope-wasm-wasmi CPU-Profile Benchmark (median us/action, release build)");
    println!(
        "{:<18} | {:>10} | {:>10} | {:>8} | {:>10} | {:>10} | {:>12} | {:>12}",
        "Workload",
        "Before(us)",
        "After(us)",
        "Speedup",
        "Spring OC",
        "Spring JIT",
        "Spring Int",
        "After/Int"
    );
    println!("{}", "-".repeat(107));
    for r in &results {
        let speedup = r.before_us / r.after_us;
        let ratio_int = r.after_us / r.spring_interp_us;
        println!(
            "{:<18} | {:>10.1} | {:>10.1} | {:>7.2}x | {:>10.1} | {:>10.1} | {:>12.1} | {:>11.2}x",
            r.name,
            r.before_us,
            r.after_us,
            speedup,
            r.spring_oc_us,
            r.spring_jit_us,
            r.spring_interp_us,
            ratio_int
        );
    }
}
