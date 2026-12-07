//! Negative WebAssembly validation corpus for `eosio::setcode` differential checks.
//!
//! Each generated module violates a specific Antelope / WebAssembly 1.0 MVP validation rule
//! and MUST be rejected by both our Rust node's `antelope-wasm-frontend` AND Spring `v1.2.2`.

use wasm_encoder::{
    CodeSection, ConstExpr, EntityType, ExportKind, ExportSection, Function, FunctionSection,
    GlobalSection, GlobalType, ImportSection, Instruction, MemorySection, MemoryType, Module,
    TypeSection, ValType,
};

/// One negative WASM validation test case.
pub struct InvalidWasmCase {
    pub name: &'static str,
    pub description: &'static str,
    pub wasm: Vec<u8>,
}

/// Generates all 6 invalid-WASM test modules.
#[must_use]
pub fn build_invalid_wasm_corpus() -> Vec<InvalidWasmCase> {
    vec![
        InvalidWasmCase {
            name: "non_mvp_sign_ext",
            description: "Uses post-MVP i32.extend8_s opcode (0xC0)",
            wasm: build_sign_ext_wasm(),
        },
        InvalidWasmCase {
            name: "non_mvp_bulk_memory",
            description: "Uses post-MVP memory.fill opcode (0xFC 0x0B)",
            wasm: build_bulk_memory_wasm(),
        },
        InvalidWasmCase {
            name: "exceeds_mutable_global_bytes",
            description: "Declares 129 mutable i64 globals (1032 B > 1024 B Spring max_mutable_global_bytes)",
            wasm: build_excess_mut_globals_wasm(),
        },
        InvalidWasmCase {
            name: "missing_apply_export",
            description: "Valid MVP module with no exported apply function",
            wasm: build_missing_apply_wasm(),
        },
        InvalidWasmCase {
            name: "wrong_apply_signature",
            description: "Exports apply with (i32, i32, i32) -> () instead of (i64, i64, i64) -> ()",
            wasm: build_wrong_apply_sig_wasm(),
        },
        InvalidWasmCase {
            name: "unknown_env_intrinsic",
            description: "Imports non-whitelisted env.not_a_real_intrinsic",
            wasm: build_unknown_import_wasm(),
        },
    ]
}

fn minimal_apply_module(body: Function) -> Vec<u8> {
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
        minimum: 1,
        maximum: Some(1),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    m.section(&mems);
    let mut exports = ExportSection::new();
    exports.export("memory", ExportKind::Memory, 0);
    exports.export("apply", ExportKind::Func, 0);
    m.section(&exports);
    let mut code = CodeSection::new();
    code.function(&body);
    m.section(&code);
    m.finish()
}

fn build_sign_ext_wasm() -> Vec<u8> {
    let mut f = Function::new([]);
    f.instruction(&Instruction::I32Const(42));
    f.instruction(&Instruction::I32Extend8S);
    f.instruction(&Instruction::Drop);
    f.instruction(&Instruction::End);
    minimal_apply_module(f)
}

fn build_bulk_memory_wasm() -> Vec<u8> {
    let mut f = Function::new([]);
    f.instruction(&Instruction::I32Const(0));
    f.instruction(&Instruction::I32Const(0xAA));
    f.instruction(&Instruction::I32Const(16));
    f.instruction(&Instruction::MemoryFill(0));
    f.instruction(&Instruction::End);
    minimal_apply_module(f)
}

fn build_excess_mut_globals_wasm() -> Vec<u8> {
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
        minimum: 1,
        maximum: Some(1),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    m.section(&mems);
    let mut globals = GlobalSection::new();
    // 129 * 8 = 1032 bytes > 1024 bytes Spring `max_mutable_global_bytes`
    for _ in 0..129 {
        globals.global(
            GlobalType {
                val_type: ValType::I64,
                mutable: true,
                shared: false,
            },
            &ConstExpr::i64_const(1),
        );
    }
    m.section(&globals);
    let mut exports = ExportSection::new();
    exports.export("memory", ExportKind::Memory, 0);
    exports.export("apply", ExportKind::Func, 0);
    m.section(&exports);
    let mut f = Function::new([]);
    f.instruction(&Instruction::End);
    let mut code = CodeSection::new();
    code.function(&f);
    m.section(&code);
    m.finish()
}

fn build_missing_apply_wasm() -> Vec<u8> {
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
        minimum: 1,
        maximum: Some(1),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    m.section(&mems);
    let mut exports = ExportSection::new();
    exports.export("memory", ExportKind::Memory, 0);
    exports.export("not_apply", ExportKind::Func, 0);
    m.section(&exports);
    let mut f = Function::new([]);
    f.instruction(&Instruction::End);
    let mut code = CodeSection::new();
    code.function(&f);
    m.section(&code);
    m.finish()
}

fn build_wrong_apply_sig_wasm() -> Vec<u8> {
    let mut m = Module::new();
    let mut types = TypeSection::new();
    types
        .ty()
        .function([ValType::I32, ValType::I32, ValType::I32], []);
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
    exports.export("memory", ExportKind::Memory, 0);
    exports.export("apply", ExportKind::Func, 0);
    m.section(&exports);
    let mut f = Function::new([]);
    f.instruction(&Instruction::End);
    let mut code = CodeSection::new();
    code.function(&f);
    m.section(&code);
    m.finish()
}

fn build_unknown_import_wasm() -> Vec<u8> {
    let mut m = Module::new();
    let mut types = TypeSection::new();
    types.ty().function([], []); // 0
    types
        .ty()
        .function([ValType::I64, ValType::I64, ValType::I64], []); // 1
    m.section(&types);
    let mut imports = ImportSection::new();
    imports.import("env", "not_a_real_intrinsic", EntityType::Function(0));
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
    exports.export("memory", ExportKind::Memory, 0);
    exports.export("apply", ExportKind::Func, 1);
    m.section(&exports);
    let mut f = Function::new([]);
    f.instruction(&Instruction::Call(0));
    f.instruction(&Instruction::End);
    let mut code = CodeSection::new();
    code.function(&f);
    m.section(&code);
    m.finish()
}
