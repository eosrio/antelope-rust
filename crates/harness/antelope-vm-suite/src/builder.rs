//! Pure-Rust WebAssembly 1.0 MVP contract builder (`wasm-encoder`).
//!
//! Every `env.*` host import signature is derived automatically from
//! `antelope_wasm_frontend::signatures::lookup_host_signature`, guaranteeing
//! 1:1 ABI alignment with Antelope Spring `v1.2.2`.

use std::collections::HashMap;
use std::str::FromStr;

use antelope_primitives::Name;
use antelope_wasm_frontend::signatures::{WasmValType, lookup_host_signature};
use wasm_encoder::{
    CodeSection, ConstExpr, DataSection, ElementSection, Elements, EntityType, ExportKind,
    ExportSection, Function, FunctionSection, GlobalSection, GlobalType, ImportSection,
    Instruction, MemArg, MemArgTarget, MemorySection, MemoryType, Module, RefType, TableSection,
    TableType, TypeSection, ValType,
};

/// Default base offset for static data segments (leaves `0x0000..0x0400` as null guard).
pub const DATA_BASE: u32 = 0x0400;
/// General scratch buffer for inputs/outputs (`0x4000..0x5FFF`, 8 KiB).
pub const SCRATCH_WORK: i32 = 0x4000;
/// Secondary scratch buffer (`0x5000..0x5FFF`, 4 KiB).
pub const SCRATCH_AUX: i32 = 0x5000;
/// Streaming result accumulator buffer hashed into `set_action_return_value` (`0x6000..0xDFFF`, 32 KiB).
pub const SCRATCH_OUT: i32 = 0x6000;
/// Final 32-byte SHA-256 digest output slot (`0xE000..0xE01F`).
pub const HASH_OUT: i32 = 0xE000;
/// Action argument read buffer (`0xE100..0xEFFF`).
pub const ACTION_DATA_BUF: i32 = 0xE100;

/// Returns a standard WebAssembly 1.0 MVP `MemArg` targeting memory 0.
#[inline]
#[must_use]
pub const fn mem_arg(offset: u64, align: u32) -> MemArg {
    MemArg {
        offset,
        align,
        target: MemArgTarget::Memory(0),
        ordering: None,
    }
}

/// Converts an `antelope-wasm-frontend` MVP value type into a `wasm_encoder::ValType`.
#[inline]
#[must_use]
pub const fn enc_val_type(ty: WasmValType) -> ValType {
    match ty {
        WasmValType::I32 => ValType::I32,
        WasmValType::I64 => ValType::I64,
        WasmValType::F32 => ValType::F32,
        WasmValType::F64 => ValType::F64,
    }
}

/// Pure-Rust WebAssembly 1.0 MVP module builder tailored for Antelope smart contracts.
pub struct AntelopeWasmBuilder {
    types: Vec<(Vec<ValType>, Vec<ValType>)>,
    type_map: HashMap<(Vec<ValType>, Vec<ValType>), u32>,
    imports: Vec<(String, String, u32)>,
    import_map: HashMap<String, u32>,
    imports_frozen: bool,
    funcs: Vec<(u32, Function)>,
    globals: Vec<(ValType, bool, ConstExpr)>,
    table_funcs: Vec<u32>,
    data_chunks: Vec<(u32, Vec<u8>)>,
    next_data_offset: u32,
    mem_min_pages: u64,
    mem_max_pages: Option<u64>,
    apply_func_idx: Option<u32>,
}

impl AntelopeWasmBuilder {
    /// Creates a new builder with `1` initial page (`64 KiB`) and max `16` pages (`1 MiB`).
    #[must_use]
    pub fn new() -> Self {
        Self {
            types: Vec::new(),
            type_map: HashMap::new(),
            imports: Vec::new(),
            import_map: HashMap::new(),
            imports_frozen: false,
            funcs: Vec::new(),
            globals: Vec::new(),
            table_funcs: Vec::new(),
            data_chunks: Vec::new(),
            next_data_offset: DATA_BASE,
            mem_min_pages: 1,
            mem_max_pages: Some(16),
            apply_func_idx: None,
        }
    }

    /// Registers (or reuses) a function signature in the type section.
    pub fn intern_type(&mut self, params: &[ValType], results: &[ValType]) -> u32 {
        let key = (params.to_vec(), results.to_vec());
        if let Some(&idx) = self.type_map.get(&key) {
            return idx;
        }
        let idx = self.types.len() as u32;
        self.types.push(key.clone());
        self.type_map.insert(key, idx);
        idx
    }

    /// Imports an official Spring `env.<name>` host intrinsic using its canonical signature.
    ///
    /// Panics if `freeze_imports()` was already called or `name` is not a registered Spring intrinsic.
    pub fn import_env(&mut self, name: &str) -> u32 {
        if let Some(&idx) = self.import_map.get(name) {
            return idx;
        }
        assert!(
            !self.imports_frozen,
            "cannot import env.{name} after freeze_imports()"
        );
        let sig = lookup_host_signature("env", name)
            .unwrap_or_else(|| panic!("unknown Antelope env intrinsic: {name}"));
        let params: Vec<ValType> = sig.params.iter().copied().map(enc_val_type).collect();
        let results: Vec<ValType> = sig.results.iter().copied().map(enc_val_type).collect();
        let ty_idx = self.intern_type(&params, &results);
        let fn_idx = self.imports.len() as u32;
        self.imports
            .push(("env".to_owned(), name.to_owned(), ty_idx));
        self.import_map.insert(name.to_owned(), fn_idx);
        fn_idx
    }

    /// Looks up a previously imported `env.<name>` function index.
    #[must_use]
    pub fn env_fn(&self, name: &str) -> u32 {
        *self
            .import_map
            .get(name)
            .unwrap_or_else(|| panic!("env.{name} was not imported"))
    }

    /// Locks the import section so subsequent `add_func` calls have stable final function indices.
    pub fn freeze_imports(&mut self) {
        self.imports_frozen = true;
    }

    /// Returns the number of imported functions.
    #[must_use]
    pub fn import_count(&self) -> u32 {
        self.imports.len() as u32
    }

    /// Adds a global definition and returns its global index.
    pub fn add_global(&mut self, ty: ValType, mutable: bool, init: ConstExpr) -> u32 {
        let idx = self.globals.len() as u32;
        self.globals.push((ty, mutable, init));
        idx
    }

    /// Allocates 8-byte aligned static data in linear memory and returns `(ptr, len)`.
    pub fn add_data(&mut self, bytes: &[u8]) -> (i32, i32) {
        // Align to 8 bytes so i64/f64/u128 reads are naturally aligned too.
        let aligned = (self.next_data_offset + 7) & !7;
        assert!(
            aligned.saturating_add(bytes.len() as u32) < SCRATCH_WORK as u32,
            "static data overflowed SCRATCH_WORK boundary"
        );
        self.data_chunks.push((aligned, bytes.to_vec()));
        self.next_data_offset = aligned + (bytes.len() as u32);
        (aligned as i32, bytes.len() as i32)
    }

    /// Allocates a NUL-terminated C string in static data and returns its pointer.
    pub fn add_cstr(&mut self, s: &str) -> i32 {
        let mut bytes = s.as_bytes().to_vec();
        bytes.push(0);
        self.add_data(&bytes).0
    }

    /// Reserves a defined function index (useful for recursive functions or forward table refs)
    /// and returns `(fn_idx, slot_idx)`. Fill the body via `set_func_body(slot_idx, body)`.
    pub fn reserve_func(&mut self, params: &[ValType], results: &[ValType]) -> (u32, usize) {
        assert!(
            self.imports_frozen,
            "call freeze_imports() before adding functions"
        );
        let ty_idx = self.intern_type(params, results);
        let slot_idx = self.funcs.len();
        let fn_idx = self.imports.len() as u32 + slot_idx as u32;
        self.funcs.push((ty_idx, Function::new([])));
        (fn_idx, slot_idx)
    }

    /// Replaces the body of a reserved function slot.
    pub fn set_func_body(&mut self, slot_idx: usize, body: Function) {
        self.funcs[slot_idx].1 = body;
    }

    /// Adds a defined function with its complete body and returns its WASM function index.
    pub fn add_func(&mut self, params: &[ValType], results: &[ValType], body: Function) -> u32 {
        let (fn_idx, slot) = self.reserve_func(params, results);
        self.set_func_body(slot, body);
        fn_idx
    }

    /// Sets the `apply(i64, i64, i64)` entry point function index.
    pub fn set_apply(&mut self, fn_idx: u32) {
        self.apply_func_idx = Some(fn_idx);
    }

    /// Registers functions into the `funcref` table (for `call_indirect`) starting at index `0`.
    pub fn set_table_funcs(&mut self, fn_indices: &[u32]) {
        self.table_funcs = fn_indices.to_vec();
    }

    /// Encodes the complete WebAssembly 1.0 MVP binary.
    #[must_use]
    pub fn finish(self) -> Vec<u8> {
        let mut module = Module::new();

        // 1. Type section
        let mut types = TypeSection::new();
        for (params, results) in &self.types {
            types
                .ty()
                .function(params.iter().copied(), results.iter().copied());
        }
        module.section(&types);

        // 2. Import section
        if !self.imports.is_empty() {
            let mut imports = ImportSection::new();
            for (mod_name, field_name, ty_idx) in &self.imports {
                imports.import(mod_name, field_name, EntityType::Function(*ty_idx));
            }
            module.section(&imports);
        }

        // 3. Function section
        let mut func_sec = FunctionSection::new();
        for (ty_idx, _) in &self.funcs {
            func_sec.function(*ty_idx);
        }
        module.section(&func_sec);

        // 4. Table section (optional, for call_indirect)
        if !self.table_funcs.is_empty() {
            let mut tables = TableSection::new();
            let count = self.table_funcs.len() as u64;
            tables.table(TableType {
                element_type: RefType::FUNCREF,
                minimum: count,
                maximum: Some(count),
                table64: false,
                shared: false,
            });
            module.section(&tables);
        }

        // 5. Memory section
        let mut mems = MemorySection::new();
        mems.memory(MemoryType {
            minimum: self.mem_min_pages,
            maximum: self.mem_max_pages,
            memory64: false,
            shared: false,
            page_size_log2: None,
        });
        module.section(&mems);

        // 6. Global section (non-exported, MVP-safe)
        if !self.globals.is_empty() {
            let mut globals = GlobalSection::new();
            for (ty, mutable, init) in &self.globals {
                globals.global(
                    GlobalType {
                        val_type: *ty,
                        mutable: *mutable,
                        shared: false,
                    },
                    init,
                );
            }
            module.section(&globals);
        }

        // 7. Export section: `memory` + `apply`
        let mut exports = ExportSection::new();
        exports.export("memory", ExportKind::Memory, 0);
        let apply_idx = self
            .apply_func_idx
            .expect("apply function index must be set before finish()");
        exports.export("apply", ExportKind::Func, apply_idx);
        module.section(&exports);

        // 8. Element section (optional)
        if !self.table_funcs.is_empty() {
            let mut elems = ElementSection::new();
            elems.active(
                None,
                &ConstExpr::i32_const(0),
                Elements::Functions(std::borrow::Cow::Borrowed(&self.table_funcs)),
            );
            module.section(&elems);
        }

        // 9. Code section
        let mut code = CodeSection::new();
        for (_, body) in &self.funcs {
            code.function(body);
        }
        module.section(&code);

        // 10. Data section
        if !self.data_chunks.is_empty() {
            let mut data = DataSection::new();
            for (offset, bytes) in &self.data_chunks {
                data.active(
                    0,
                    &ConstExpr::i32_const(*offset as i32),
                    bytes.iter().copied(),
                );
            }
            module.section(&data);
        }

        module.finish()
    }
}

impl Default for AntelopeWasmBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Converts a compile-time-known Antelope account/action name string to `i64` for WASM constants.
#[inline]
#[must_use]
pub fn name_i64(s: &str) -> i64 {
    Name::from_str(s)
        .unwrap_or_else(|e| panic!("invalid Antelope name '{s}': {e}"))
        .as_u64() as i64
}

/// Emits instructions to initialize an output accumulator cursor local to `SCRATCH_OUT`.
pub fn emit_init_cursor(f: &mut Function, cursor_local: u32) {
    f.instruction(&Instruction::I32Const(SCRATCH_OUT));
    f.instruction(&Instruction::LocalSet(cursor_local));
}

/// Appends the `i32` currently on top of the stack (via `tmp_i32_local`) to `*cursor` and advances `cursor += 4`.
pub fn emit_push_i32(f: &mut Function, cursor_local: u32, tmp_i32: u32) {
    f.instruction(&Instruction::LocalSet(tmp_i32));
    f.instruction(&Instruction::LocalGet(cursor_local));
    f.instruction(&Instruction::LocalGet(tmp_i32));
    f.instruction(&Instruction::I32Store(mem_arg(0, 0)));
    f.instruction(&Instruction::LocalGet(cursor_local));
    f.instruction(&Instruction::I32Const(4));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::LocalSet(cursor_local));
}

/// Appends the `i64` currently on top of the stack (via `tmp_i64_local`) to `*cursor` and advances `cursor += 8`.
pub fn emit_push_i64(f: &mut Function, cursor_local: u32, tmp_i64: u32) {
    f.instruction(&Instruction::LocalSet(tmp_i64));
    f.instruction(&Instruction::LocalGet(cursor_local));
    f.instruction(&Instruction::LocalGet(tmp_i64));
    f.instruction(&Instruction::I64Store(mem_arg(0, 0)));
    f.instruction(&Instruction::LocalGet(cursor_local));
    f.instruction(&Instruction::I32Const(8));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::LocalSet(cursor_local));
}

/// Appends raw `f32` bits (exact IEEE-754 bit pattern) currently on top of the stack.
pub fn emit_push_f32_bits(f: &mut Function, cursor_local: u32, tmp_i32: u32) {
    f.instruction(&Instruction::I32ReinterpretF32);
    emit_push_i32(f, cursor_local, tmp_i32);
}

/// Appends raw `f64` bits (exact IEEE-754 bit pattern) currently on top of the stack.
pub fn emit_push_f64_bits(f: &mut Function, cursor_local: u32, tmp_i64: u32) {
    f.instruction(&Instruction::I64ReinterpretF64);
    emit_push_i64(f, cursor_local, tmp_i64);
}

/// Copies `len` bytes from `src_ptr` into `*cursor` using `env.memcpy` and advances `cursor += len`.
pub fn emit_push_mem(f: &mut Function, cursor_local: u32, src_ptr: i32, len: i32, memcpy_fn: u32) {
    f.instruction(&Instruction::LocalGet(cursor_local));
    f.instruction(&Instruction::I32Const(src_ptr));
    f.instruction(&Instruction::I32Const(len));
    f.instruction(&Instruction::Call(memcpy_fn));
    f.instruction(&Instruction::Drop);
    f.instruction(&Instruction::LocalGet(cursor_local));
    f.instruction(&Instruction::I32Const(len));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::LocalSet(cursor_local));
}

/// Hashes `[SCRATCH_OUT .. cursor)` with `env.sha256` into `HASH_OUT` and publishes the 32-byte
/// digest via `env.set_action_return_value(HASH_OUT, 32)`.
pub fn emit_finalize_hash_return(
    f: &mut Function,
    cursor_local: u32,
    sha256_fn: u32,
    set_ret_fn: u32,
) {
    f.instruction(&Instruction::I32Const(SCRATCH_OUT));
    f.instruction(&Instruction::LocalGet(cursor_local));
    f.instruction(&Instruction::I32Const(SCRATCH_OUT));
    f.instruction(&Instruction::I32Sub);
    f.instruction(&Instruction::I32Const(HASH_OUT));
    f.instruction(&Instruction::Call(sha256_fn));

    f.instruction(&Instruction::I32Const(HASH_OUT));
    f.instruction(&Instruction::I32Const(32));
    f.instruction(&Instruction::Call(set_ret_fn));
}

/// Upserts a 40-byte proof row `(key: u64, digest: [u8; 32])` into primary table `results`
/// (scope = `self_acct`, payer = `self_acct`), cleaning any pre-existing row idempotently.
///
/// Expects the 32-byte digest to already be sitting at `HASH_OUT`.
/// Writes `[key (8 bytes) || digest (32 bytes)]` at `HASH_OUT - 8` (`0xDFF8..0xE01F`).
#[allow(clippy::too_many_arguments)]
pub fn emit_upsert_result_row(
    f: &mut Function,
    self_acct_local: u32,
    itr_local: u32,
    row_key: u64,
    db_find_fn: u32,
    db_update_fn: u32,
    db_store_fn: u32,
) {
    let row_ptr = HASH_OUT - 8;
    let tbl = name_i64("results");
    // Write 8-byte key immediately before HASH_OUT so [row_ptr..row_ptr+40] = key || digest.
    f.instruction(&Instruction::I32Const(row_ptr));
    f.instruction(&Instruction::I64Const(row_key as i64));
    f.instruction(&Instruction::I64Store(mem_arg(0, 0)));

    // itr = db_find_i64(self, self, "results", row_key)
    f.instruction(&Instruction::LocalGet(self_acct_local));
    f.instruction(&Instruction::LocalGet(self_acct_local));
    f.instruction(&Instruction::I64Const(tbl));
    f.instruction(&Instruction::I64Const(row_key as i64));
    f.instruction(&Instruction::Call(db_find_fn));
    f.instruction(&Instruction::LocalSet(itr_local));

    // if itr >= 0 { db_update_i64(itr, self, row_ptr, 40) } else { db_store_i64(...) }
    f.instruction(&Instruction::LocalGet(itr_local));
    f.instruction(&Instruction::I32Const(0));
    f.instruction(&Instruction::I32GeS);
    f.instruction(&Instruction::If(wasm_encoder::BlockType::Empty));
    f.instruction(&Instruction::LocalGet(itr_local));
    f.instruction(&Instruction::LocalGet(self_acct_local));
    f.instruction(&Instruction::I32Const(row_ptr));
    f.instruction(&Instruction::I32Const(40));
    f.instruction(&Instruction::Call(db_update_fn));
    f.instruction(&Instruction::Else);
    f.instruction(&Instruction::LocalGet(self_acct_local));
    f.instruction(&Instruction::I64Const(tbl));
    f.instruction(&Instruction::LocalGet(self_acct_local));
    f.instruction(&Instruction::I64Const(row_key as i64));
    f.instruction(&Instruction::I32Const(row_ptr));
    f.instruction(&Instruction::I32Const(40));
    f.instruction(&Instruction::Call(db_store_fn));
    f.instruction(&Instruction::Drop);
    f.instruction(&Instruction::End);
}
