//! Real WebAssembly 1.0 MVP (+ `mutable-global`) bytecode rewriter for Phase 0 Spike 3.
//!
//! Implements both SoftFloat placement strategies from Q5 plus Q7 dynamic call-depth
//! instrumentation:
//! - **Approach A (`SoftFloatPlacement::HostCalls`)**: rewrites every WASM floating-point
//!   operator into a call to an imported `eosio_injection._eosio_*` host function.
//! - **Approach B (`SoftFloatPlacement::InModulePureWasm`)**: inlines the 6 pure bitwise
//!   sign ops (`abs`/`neg`/`copysign`) directly as integer bit-twiddling instructions, and
//!   appends demand-driven pure-WASM functions extracted from the compiled `antelope-softfloat`
//!   `wasm32-unknown-unknown` library directly into the contract module (zero host imports).
//! - **Q7 Dynamic Call-Depth (`inject_call_depth`)**: appends mutable `$depth_cur` / `$depth_max`
//!   globals and instruments every contract function + every `env.*` host call while
//!   strictly exempting injected SoftFloat helpers (both Approach A imports and Approach B
//!   internal helpers).
//!
//! Every emitted module is validated with `wasmparser::Validator` under
//! `WasmFeatures::MVP | WasmFeatures::MUTABLE_GLOBAL`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::OnceLock;

use antelope_softfloat::{INJECTED_MODULE_NAME, SoftFloatOp};
use antelope_wasm_frontend::SoftFloatPlacement;
use anyhow::{Context, Result, anyhow, bail};
use serde::Serialize;
use wasm_encoder::reencode::{Reencode, RoundtripReencoder};
use wasm_encoder::{
    BlockType, CodeSection, ConstExpr, DataSection, ElementSection, ExportKind, ExportSection,
    Function, FunctionSection, GlobalSection, GlobalType, ImportSection, Instruction,
    MemorySection, Module, TableSection, TypeSection, ValType,
};
use wasmparser::{
    BinaryReader, ExternalKind, FunctionBody, Operator, Parser, Payload, TypeRef, Validator,
    WasmFeatures,
};

/// Standalone strict-MVP WebAssembly 1.0 binary built from `crates/foundations/antelope-softfloat`
/// by `build.rs` (`wasm32-unknown-unknown`, `-C target-cpu=mvp`, `-C opt-level=3`).
pub const EMBEDDED_SOFTFLOAT_WASM: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/antelope_softfloat.wasm"));

/// Exported helper injected when `inject_call_depth` is enabled so harnesses can tune
/// `max_call_depth` dynamically without recompiling.
pub const SET_MAX_DEPTH_EXPORT: &str = "__antelope_set_max_depth";

/// Rewriter configuration.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct RewriteOptions {
    /// Approach A (`HostCalls`) vs. Approach B (`InModulePureWasm`).
    pub placement: SoftFloatPlacement,
    /// Whether to instrument contract functions and `env.*` imports with dynamic Q7 call-depth checks.
    pub inject_call_depth: bool,
    /// Initial value for `$depth_max` (Spring default is `251` = `max_call_depth + 1`).
    pub default_max_call_depth: u32,
}

impl RewriteOptions {
    /// Default options for a given placement with Q7 call-depth enabled at Spring's default `251`.
    pub const fn new(placement: SoftFloatPlacement, inject_call_depth: bool) -> Self {
        Self {
            placement,
            inject_call_depth,
            default_max_call_depth: 251,
        }
    }
}

/// Quantitative summary of a single module rewrite.
#[derive(Debug, Clone, Default, Serialize)]
pub struct RewriteStats {
    pub original_bytes: usize,
    pub rewritten_bytes: usize,
    pub float_ops_rewritten: usize,
    pub float_ops_inlined_bitwise: usize,
    pub softfloat_imports_added: usize,
    pub softfloat_functions_injected: usize,
    pub unique_softfloat_ops_used: usize,
    pub contract_functions_instrumented: usize,
    pub host_call_guards_inserted: usize,
    pub f128_imports_observed: usize,
}

/// Output of [`rewrite_module`].
#[derive(Debug, Clone)]
pub struct RewriteOutput {
    pub wasm: Vec<u8>,
    pub stats: RewriteStats,
}

/// Parsed representation of the embedded `antelope_softfloat.wasm` pure-integer library.
#[derive(Debug)]
pub struct SoftFloatWasmLib {
    pub total_bytes: usize,
    pub types: Vec<(Vec<ValType>, Vec<ValType>)>,
    pub func_type_indices: Vec<u32>,
    pub func_bodies: Vec<&'static [u8]>,
    pub op_exports: HashMap<SoftFloatOp, u32>,
    /// Direct internal `Call` targets from each library function `idx`.
    pub direct_callees: Vec<Vec<u32>>,
}

static SOFTFLOAT_LIB: OnceLock<SoftFloatWasmLib> = OnceLock::new();

impl SoftFloatWasmLib {
    /// Returns the parsed, validated singleton embedded `antelope_softfloat.wasm` library.
    pub fn global() -> Result<&'static Self> {
        if let Some(lib) = SOFTFLOAT_LIB.get() {
            return Ok(lib);
        }
        let parsed = Self::parse(EMBEDDED_SOFTFLOAT_WASM)?;
        let _ = SOFTFLOAT_LIB.set(parsed);
        Ok(SOFTFLOAT_LIB.get().expect("just initialized"))
    }

    /// Parses and audits `antelope_softfloat.wasm`, asserting:
    /// - valid WebAssembly 1.0 MVP (+ mutable-global),
    /// - zero imports,
    /// - all 58 `SoftFloatOp::ALL` symbols exported,
    /// - every reachable function body uses strictly pure integer WASM ops (zero memory ops,
    ///   zero global accesses, zero indirect calls, zero floating-point ops).
    fn parse(bytes: &'static [u8]) -> Result<Self> {
        let features = WasmFeatures::MVP | WasmFeatures::MUTABLE_GLOBAL;
        Validator::new_with_features(features)
            .validate_all(bytes)
            .context("embedded antelope_softfloat.wasm failed strict MVP validation")?;

        let mut types = Vec::new();
        let mut func_type_indices = Vec::new();
        let mut func_bodies = Vec::new();
        let mut op_exports = HashMap::new();
        let mut reenc = RoundtripReencoder;

        for payload in Parser::new(0).parse_all(bytes) {
            match payload.context("parsing embedded antelope_softfloat.wasm")? {
                Payload::TypeSection(reader) => {
                    for rec_group in reader {
                        let rec_group = rec_group?;
                        for sub_ty in rec_group.into_types() {
                            match sub_ty.composite_type.inner {
                                wasmparser::CompositeInnerType::Func(func_ty) => {
                                    let params = func_ty
                                        .params()
                                        .iter()
                                        .map(|&t| reenc.val_type(t))
                                        .collect::<std::result::Result<Vec<_>, _>>()
                                        .map_err(|e| anyhow!("{e}"))?;
                                    let results = func_ty
                                        .results()
                                        .iter()
                                        .map(|&t| reenc.val_type(t))
                                        .collect::<std::result::Result<Vec<_>, _>>()
                                        .map_err(|e| anyhow!("{e}"))?;
                                    types.push((params, results));
                                }
                                _ => bail!("unexpected non-func type in antelope_softfloat.wasm"),
                            }
                        }
                    }
                }
                Payload::ImportSection(reader) => {
                    if reader.count() > 0 {
                        bail!("antelope_softfloat.wasm must have zero imports");
                    }
                }
                Payload::FunctionSection(reader) => {
                    for ty_idx in reader {
                        func_type_indices.push(ty_idx?);
                    }
                }
                Payload::ExportSection(reader) => {
                    for export in reader {
                        let export = export?;
                        if export.kind == ExternalKind::Func
                            && let Some(op) = SoftFloatOp::from_symbol_name(export.name)
                        {
                            op_exports.insert(op, export.index);
                        }
                    }
                }
                Payload::CodeSectionEntry(body) => {
                    let range = body.range();
                    func_bodies.push(&bytes[(range.start as usize)..(range.end as usize)]);
                }
                _ => {}
            }
        }

        for &op in &SoftFloatOp::ALL {
            if !op_exports.contains_key(&op) {
                bail!(
                    "embedded antelope_softfloat.wasm is missing required export `{}`",
                    op.symbol_name()
                );
            }
        }
        if func_type_indices.len() != func_bodies.len() {
            bail!(
                "antelope_softfloat.wasm function count mismatch ({} vs {})",
                func_type_indices.len(),
                func_bodies.len()
            );
        }

        // Audit every reachable exported SoftFloat function body and collect internal call edges.
        let mut direct_callees = vec![Vec::new(); func_bodies.len()];
        let mut audited = BTreeSet::new();
        let mut stack: Vec<(u32, SoftFloatOp)> =
            op_exports.iter().map(|(&op, &idx)| (idx, op)).collect();
        while let Some((fn_idx, root_op)) = stack.pop() {
            if !audited.insert(fn_idx) {
                continue;
            }
            let raw = func_bodies[fn_idx as usize];
            let body = FunctionBody::new(BinaryReader::new(raw, 0));
            let mut ops = body.get_operators_reader()?;
            let mut callees = Vec::new();
            while !ops.eof() {
                let op = ops.read()?;
                if let Some(sf_op) = operator_to_softfloat(&op) {
                    bail!(
                        "antelope_softfloat.wasm function #{fn_idx} (from {root_op:?}) illegally contains float op {sf_op:?}"
                    );
                }
                match op {
                    Operator::Call { function_index } => {
                        callees.push(function_index);
                        stack.push((function_index, root_op));
                    }
                    Operator::CallIndirect { .. }
                    | Operator::GlobalGet { .. }
                    | Operator::GlobalSet { .. }
                    | Operator::MemorySize { .. }
                    | Operator::MemoryGrow { .. }
                    | Operator::I32Load { .. }
                    | Operator::I64Load { .. }
                    | Operator::F32Load { .. }
                    | Operator::F64Load { .. }
                    | Operator::I32Load8S { .. }
                    | Operator::I32Load8U { .. }
                    | Operator::I32Load16S { .. }
                    | Operator::I32Load16U { .. }
                    | Operator::I64Load8S { .. }
                    | Operator::I64Load8U { .. }
                    | Operator::I64Load16S { .. }
                    | Operator::I64Load16U { .. }
                    | Operator::I64Load32S { .. }
                    | Operator::I64Load32U { .. }
                    | Operator::I32Store { .. }
                    | Operator::I64Store { .. }
                    | Operator::F32Store { .. }
                    | Operator::F64Store { .. }
                    | Operator::I32Store8 { .. }
                    | Operator::I32Store16 { .. }
                    | Operator::I64Store8 { .. }
                    | Operator::I64Store16 { .. }
                    | Operator::I64Store32 { .. } => {
                        bail!(
                            "antelope_softfloat.wasm function #{fn_idx} (reachable from {root_op:?}) is not pure-register/zero-memory: saw {op:?}"
                        );
                    }
                    _ => {}
                }
            }
            direct_callees[fn_idx as usize] = callees;
        }

        Ok(Self {
            total_bytes: bytes.len(),
            types,
            func_type_indices,
            func_bodies,
            op_exports,
            direct_callees,
        })
    }
}

/// Maps a WebAssembly 1.0 MVP floating-point operator to its corresponding [`SoftFloatOp`].
pub fn operator_to_softfloat(op: &Operator<'_>) -> Option<SoftFloatOp> {
    match op {
        Operator::F32Add => Some(SoftFloatOp::F32Add),
        Operator::F32Sub => Some(SoftFloatOp::F32Sub),
        Operator::F32Div => Some(SoftFloatOp::F32Div),
        Operator::F32Mul => Some(SoftFloatOp::F32Mul),
        Operator::F32Min => Some(SoftFloatOp::F32Min),
        Operator::F32Max => Some(SoftFloatOp::F32Max),
        Operator::F32Copysign => Some(SoftFloatOp::F32Copysign),
        Operator::F32Abs => Some(SoftFloatOp::F32Abs),
        Operator::F32Neg => Some(SoftFloatOp::F32Neg),
        Operator::F32Sqrt => Some(SoftFloatOp::F32Sqrt),
        Operator::F32Ceil => Some(SoftFloatOp::F32Ceil),
        Operator::F32Floor => Some(SoftFloatOp::F32Floor),
        Operator::F32Trunc => Some(SoftFloatOp::F32Trunc),
        Operator::F32Nearest => Some(SoftFloatOp::F32Nearest),
        Operator::F32Eq => Some(SoftFloatOp::F32Eq),
        Operator::F32Ne => Some(SoftFloatOp::F32Ne),
        Operator::F32Lt => Some(SoftFloatOp::F32Lt),
        Operator::F32Le => Some(SoftFloatOp::F32Le),
        Operator::F32Gt => Some(SoftFloatOp::F32Gt),
        Operator::F32Ge => Some(SoftFloatOp::F32Ge),
        Operator::F64Add => Some(SoftFloatOp::F64Add),
        Operator::F64Sub => Some(SoftFloatOp::F64Sub),
        Operator::F64Div => Some(SoftFloatOp::F64Div),
        Operator::F64Mul => Some(SoftFloatOp::F64Mul),
        Operator::F64Min => Some(SoftFloatOp::F64Min),
        Operator::F64Max => Some(SoftFloatOp::F64Max),
        Operator::F64Copysign => Some(SoftFloatOp::F64Copysign),
        Operator::F64Abs => Some(SoftFloatOp::F64Abs),
        Operator::F64Neg => Some(SoftFloatOp::F64Neg),
        Operator::F64Sqrt => Some(SoftFloatOp::F64Sqrt),
        Operator::F64Ceil => Some(SoftFloatOp::F64Ceil),
        Operator::F64Floor => Some(SoftFloatOp::F64Floor),
        Operator::F64Trunc => Some(SoftFloatOp::F64Trunc),
        Operator::F64Nearest => Some(SoftFloatOp::F64Nearest),
        Operator::F64Eq => Some(SoftFloatOp::F64Eq),
        Operator::F64Ne => Some(SoftFloatOp::F64Ne),
        Operator::F64Lt => Some(SoftFloatOp::F64Lt),
        Operator::F64Le => Some(SoftFloatOp::F64Le),
        Operator::F64Gt => Some(SoftFloatOp::F64Gt),
        Operator::F64Ge => Some(SoftFloatOp::F64Ge),
        Operator::F64PromoteF32 => Some(SoftFloatOp::F32Promote),
        Operator::F32DemoteF64 => Some(SoftFloatOp::F64Demote),
        Operator::I32TruncF32S => Some(SoftFloatOp::F32TruncI32S),
        Operator::I32TruncF64S => Some(SoftFloatOp::F64TruncI32S),
        Operator::I32TruncF32U => Some(SoftFloatOp::F32TruncI32U),
        Operator::I32TruncF64U => Some(SoftFloatOp::F64TruncI32U),
        Operator::I64TruncF32S => Some(SoftFloatOp::F32TruncI64S),
        Operator::I64TruncF64S => Some(SoftFloatOp::F64TruncI64S),
        Operator::I64TruncF32U => Some(SoftFloatOp::F32TruncI64U),
        Operator::I64TruncF64U => Some(SoftFloatOp::F64TruncI64U),
        Operator::F32ConvertI32S => Some(SoftFloatOp::I32ToF32),
        Operator::F32ConvertI64S => Some(SoftFloatOp::I64ToF32),
        Operator::F32ConvertI32U => Some(SoftFloatOp::Ui32ToF32),
        Operator::F32ConvertI64U => Some(SoftFloatOp::Ui64ToF32),
        Operator::F64ConvertI32S => Some(SoftFloatOp::I32ToF64),
        Operator::F64ConvertI64S => Some(SoftFloatOp::I64ToF64),
        Operator::F64ConvertI32U => Some(SoftFloatOp::Ui32ToF64),
        Operator::F64ConvertI64U => Some(SoftFloatOp::Ui64ToF64),
        _ => None,
    }
}

/// Returns the WebAssembly operand/result types `(params, results)` of a [`SoftFloatOp`]
/// matching the exact stack types of the original WASM float operator.
pub const fn op_wasm_signature(op: SoftFloatOp) -> (&'static [ValType], &'static [ValType]) {
    use ValType::{F32, F64, I32, I64};
    match op {
        SoftFloatOp::F32Add
        | SoftFloatOp::F32Sub
        | SoftFloatOp::F32Div
        | SoftFloatOp::F32Mul
        | SoftFloatOp::F32Min
        | SoftFloatOp::F32Max
        | SoftFloatOp::F32Copysign => (&[F32, F32], &[F32]),
        SoftFloatOp::F32Abs
        | SoftFloatOp::F32Neg
        | SoftFloatOp::F32Sqrt
        | SoftFloatOp::F32Ceil
        | SoftFloatOp::F32Floor
        | SoftFloatOp::F32Trunc
        | SoftFloatOp::F32Nearest => (&[F32], &[F32]),
        SoftFloatOp::F32Eq
        | SoftFloatOp::F32Ne
        | SoftFloatOp::F32Lt
        | SoftFloatOp::F32Le
        | SoftFloatOp::F32Gt
        | SoftFloatOp::F32Ge => (&[F32, F32], &[I32]),

        SoftFloatOp::F64Add
        | SoftFloatOp::F64Sub
        | SoftFloatOp::F64Div
        | SoftFloatOp::F64Mul
        | SoftFloatOp::F64Min
        | SoftFloatOp::F64Max
        | SoftFloatOp::F64Copysign => (&[F64, F64], &[F64]),
        SoftFloatOp::F64Abs
        | SoftFloatOp::F64Neg
        | SoftFloatOp::F64Sqrt
        | SoftFloatOp::F64Ceil
        | SoftFloatOp::F64Floor
        | SoftFloatOp::F64Trunc
        | SoftFloatOp::F64Nearest => (&[F64], &[F64]),
        SoftFloatOp::F64Eq
        | SoftFloatOp::F64Ne
        | SoftFloatOp::F64Lt
        | SoftFloatOp::F64Le
        | SoftFloatOp::F64Gt
        | SoftFloatOp::F64Ge => (&[F64, F64], &[I32]),

        SoftFloatOp::F32Promote => (&[F32], &[F64]),
        SoftFloatOp::F64Demote => (&[F64], &[F32]),
        SoftFloatOp::F32TruncI32S | SoftFloatOp::F32TruncI32U => (&[F32], &[I32]),
        SoftFloatOp::F64TruncI32S | SoftFloatOp::F64TruncI32U => (&[F64], &[I32]),
        SoftFloatOp::F32TruncI64S | SoftFloatOp::F32TruncI64U => (&[F32], &[I64]),
        SoftFloatOp::F64TruncI64S | SoftFloatOp::F64TruncI64U => (&[F64], &[I64]),
        SoftFloatOp::I32ToF32 | SoftFloatOp::Ui32ToF32 => (&[I32], &[F32]),
        SoftFloatOp::I64ToF32 | SoftFloatOp::Ui64ToF32 => (&[I64], &[F32]),
        SoftFloatOp::I32ToF64 | SoftFloatOp::Ui32ToF64 => (&[I32], &[F64]),
        SoftFloatOp::I64ToF64 | SoftFloatOp::Ui64ToF64 => (&[I64], &[F64]),
    }
}

fn is_f128_builtin_import(module: &str, name: &str) -> bool {
    module == "env"
        && matches!(
            name,
            "__addtf3"
                | "__subtf3"
                | "__multf3"
                | "__divtf3"
                | "__negtf2"
                | "__eqtf2"
                | "__netf2"
                | "__lttf2"
                | "__letf2"
                | "__gttf2"
                | "__getf2"
                | "__unordtf2"
                | "__extendsftf2"
                | "__extenddftf2"
                | "__trunctfsf2"
                | "__trunctfdf2"
                | "__fixtfsi"
                | "__fixtfdi"
                | "__fixtfti"
                | "__fixunstfsi"
                | "__fixunstfdi"
                | "__fixunstfti"
                | "__floatsitf"
                | "__floatditf"
                | "__floatunsitf"
                | "__floatunditf"
        )
}

/// Custom `Reencode` adapter that remaps defined function indices by `+added_imports`.
struct FuncIndexRemapper {
    orig_imported_funcs: u32,
    added_imports: u32,
}

impl FuncIndexRemapper {
    fn remap(&self, idx: u32) -> u32 {
        if idx < self.orig_imported_funcs {
            idx
        } else {
            idx + self.added_imports
        }
    }
}

impl Reencode for FuncIndexRemapper {
    type Error = std::convert::Infallible;

    fn function_index(
        &mut self,
        func: u32,
    ) -> std::result::Result<u32, wasm_encoder::reencode::Error<Self::Error>> {
        Ok(self.remap(func))
    }
}

/// Helper that tracks existing `(params, results)` types and interns any newly needed signatures.
struct TypePool {
    section: TypeSection,
    signatures: Vec<(Vec<ValType>, Vec<ValType>)>,
    index_by_sig: HashMap<(Vec<ValType>, Vec<ValType>), u32>,
}

impl TypePool {
    fn new() -> Self {
        Self {
            section: TypeSection::new(),
            signatures: Vec::new(),
            index_by_sig: HashMap::new(),
        }
    }

    fn push_existing(&mut self, params: Vec<ValType>, results: Vec<ValType>) {
        let idx = self.signatures.len() as u32;
        self.section
            .ty()
            .function(params.iter().copied(), results.iter().copied());
        self.index_by_sig
            .entry((params.clone(), results.clone()))
            .or_insert(idx);
        self.signatures.push((params, results));
    }

    fn intern(&mut self, params: &[ValType], results: &[ValType]) -> u32 {
        let key = (params.to_vec(), results.to_vec());
        if let Some(&idx) = self.index_by_sig.get(&key) {
            return idx;
        }
        let idx = self.signatures.len() as u32;
        self.section
            .ty()
            .function(params.iter().copied(), results.iter().copied());
        self.index_by_sig.insert(key.clone(), idx);
        self.signatures.push(key);
        idx
    }
}

/// Rewrites a WebAssembly 1.0 MVP (+ `mutable-global`) module according to `options`
/// and validates the resulting binary with `wasmparser::Validator`.
pub fn rewrite_module(wasm: &[u8], options: RewriteOptions) -> Result<RewriteOutput> {
    let lib = SoftFloatWasmLib::global()?;
    let features = WasmFeatures::MVP | WasmFeatures::MUTABLE_GLOBAL;
    Validator::new_with_features(features)
        .validate_all(wasm)
        .context("input WASM failed MVP + mutable-global validation before rewrite")?;

    // =========================================================================
    // Pass 1: Collect section metadata, imports, defined functions, and used float ops
    // =========================================================================
    let mut type_pool = TypePool::new();
    let mut orig_imported_funcs = 0u32;
    let mut env_imported_func_indices: BTreeSet<u32> = BTreeSet::new();
    let mut orig_imported_globals = 0u32;
    let mut orig_defined_globals = 0u32;
    let mut defined_func_type_indices: Vec<u32> = Vec::new();
    let mut body_ranges: Vec<std::ops::Range<usize>> = Vec::new();
    let mut used_ops_ordered: Vec<SoftFloatOp> = Vec::new();
    let mut used_ops_set: BTreeSet<u8> = BTreeSet::new();
    let mut f128_imports_observed = 0usize;

    let mut has_imports = false;
    let mut has_tables = false;
    let mut has_memories = false;
    let mut has_globals = false;
    let mut has_exports = false;
    let mut start_func: Option<u32> = None;
    let mut has_elements = false;
    let mut has_data = false;

    let mut roundtrip = RoundtripReencoder;

    for payload in Parser::new(0).parse_all(wasm) {
        match payload.context("pass-1 parsing WASM module")? {
            Payload::TypeSection(reader) => {
                for rec_group in reader {
                    let rec_group = rec_group?;
                    for sub_ty in rec_group.into_types() {
                        match sub_ty.composite_type.inner {
                            wasmparser::CompositeInnerType::Func(func_ty) => {
                                let params = func_ty
                                    .params()
                                    .iter()
                                    .map(|&t| roundtrip.val_type(t))
                                    .collect::<std::result::Result<Vec<_>, _>>()
                                    .map_err(|e| anyhow!("{e}"))?;
                                let results = func_ty
                                    .results()
                                    .iter()
                                    .map(|&t| roundtrip.val_type(t))
                                    .collect::<std::result::Result<Vec<_>, _>>()
                                    .map_err(|e| anyhow!("{e}"))?;
                                type_pool.push_existing(params, results);
                            }
                            _ => bail!("non-function type not supported in MVP module"),
                        }
                    }
                }
            }
            Payload::ImportSection(reader) => {
                has_imports = true;
                for import in reader.into_imports() {
                    let import = import?;
                    match import.ty {
                        TypeRef::Func(_) | TypeRef::FuncExact(_) => {
                            let fn_idx = orig_imported_funcs;
                            orig_imported_funcs += 1;
                            if import.module == "env" {
                                env_imported_func_indices.insert(fn_idx);
                            }
                            if is_f128_builtin_import(import.module, import.name) {
                                f128_imports_observed += 1;
                            }
                        }
                        TypeRef::Global(_) => {
                            orig_imported_globals += 1;
                        }
                        _ => {}
                    }
                }
            }
            Payload::FunctionSection(reader) => {
                for ty_idx in reader {
                    defined_func_type_indices.push(ty_idx?);
                }
            }
            Payload::TableSection(_) => has_tables = true,
            Payload::MemorySection(_) => has_memories = true,
            Payload::GlobalSection(reader) => {
                has_globals = true;
                orig_defined_globals = reader.count();
            }
            Payload::ExportSection(_) => has_exports = true,
            Payload::StartSection { func, .. } => start_func = Some(func),
            Payload::ElementSection(_) => has_elements = true,
            Payload::CodeSectionEntry(body) => {
                let range = body.range();
                body_ranges.push((range.start as usize)..(range.end as usize));
                let mut ops = body.get_operators_reader()?;
                while !ops.eof() {
                    let op = ops.read()?;
                    if let Some(sf_op) = operator_to_softfloat(&op) {
                        let disc = SoftFloatOp::ALL
                            .iter()
                            .position(|&x| x == sf_op)
                            .expect("op in ALL") as u8;
                        if used_ops_set.insert(disc) {
                            used_ops_ordered.push(sf_op);
                        }
                    }
                }
            }
            Payload::DataSection(_) => has_data = true,
            _ => {}
        }
    }

    if defined_func_type_indices.len() != body_ranges.len() {
        bail!("WASM function section and code section length mismatch");
    }

    // =========================================================================
    // Plan Approach A imports vs. Approach B injected functions + Q7 globals
    // =========================================================================
    let mut stats = RewriteStats {
        original_bytes: wasm.len(),
        unique_softfloat_ops_used: used_ops_ordered.len(),
        f128_imports_observed,
        ..RewriteStats::default()
    };

    let mut op_target_func: HashMap<SoftFloatOp, u32> = HashMap::new();
    let mut added_imports_list: Vec<(SoftFloatOp, u32)> = Vec::new();
    let mut injected_adapted_ops: Vec<(SoftFloatOp, u32, u32)> = Vec::new(); // (op, lib_fn_idx, module_type_idx)
    let mut injected_raw_lib_funcs: Vec<(u32, u32)> = Vec::new(); // (lib_fn_idx, module_type_idx)
    let mut raw_lib_to_module_func: BTreeMap<u32, u32> = BTreeMap::new();

    match options.placement {
        SoftFloatPlacement::HostCalls => {
            for &op in &used_ops_ordered {
                let (params, results) = op_wasm_signature(op);
                let ty_idx = type_pool.intern(params, results);
                let new_fn_idx = orig_imported_funcs + (added_imports_list.len() as u32);
                op_target_func.insert(op, new_fn_idx);
                added_imports_list.push((op, ty_idx));
            }
            stats.softfloat_imports_added = added_imports_list.len();
        }
        SoftFloatPlacement::InModulePureWasm => {
            // Collect non-inline ops used by the contract
            let non_inline_ops: Vec<SoftFloatOp> = used_ops_ordered
                .iter()
                .copied()
                .filter(|op| !op.is_inline_bitwise())
                .collect();

            // Discover all transitive internal callees referenced by any non-inline SoftFloat op.
            let mut raw_needed: BTreeSet<u32> = BTreeSet::new();
            let mut dfs_stack: Vec<u32> = Vec::new();
            for &op in &non_inline_ops {
                let lib_fn = lib.op_exports[&op];
                for &callee in &lib.direct_callees[lib_fn as usize] {
                    if raw_needed.insert(callee) {
                        dfs_stack.push(callee);
                    }
                }
            }
            while let Some(curr) = dfs_stack.pop() {
                for &callee in &lib.direct_callees[curr as usize] {
                    if raw_needed.insert(callee) {
                        dfs_stack.push(callee);
                    }
                }
            }

            let base_injected_fn_idx =
                orig_imported_funcs + (defined_func_type_indices.len() as u32);

            // First place all raw internal helper functions (keeping raw integer signatures).
            for lib_fn in raw_needed {
                let (ref params, ref results) =
                    lib.types[lib.func_type_indices[lib_fn as usize] as usize];
                let ty_idx = type_pool.intern(params, results);
                let mod_fn_idx = base_injected_fn_idx + (injected_raw_lib_funcs.len() as u32);
                raw_lib_to_module_func.insert(lib_fn, mod_fn_idx);
                injected_raw_lib_funcs.push((lib_fn, ty_idx));
            }

            // Next place adapted top-level SoftFloat entrypoints matching exact WASM float op signatures.
            for &op in &non_inline_ops {
                let lib_fn = lib.op_exports[&op];
                let (params, results) = op_wasm_signature(op);
                let ty_idx = type_pool.intern(params, results);
                let mod_fn_idx = base_injected_fn_idx
                    + (injected_raw_lib_funcs.len() as u32)
                    + (injected_adapted_ops.len() as u32);
                op_target_func.insert(op, mod_fn_idx);
                injected_adapted_ops.push((op, lib_fn, ty_idx));
            }
            stats.softfloat_functions_injected =
                injected_raw_lib_funcs.len() + injected_adapted_ops.len();
        }
    }

    let added_imports = added_imports_list.len() as u32;
    let mut remapper = FuncIndexRemapper {
        orig_imported_funcs,
        added_imports,
    };

    // Q7 call-depth globals & setter function plan
    let depth_cur_global = orig_imported_globals + orig_defined_globals;
    let depth_max_global = depth_cur_global + 1;
    let set_max_depth_fn_idx = if options.inject_call_depth {
        let total_defined_before_setter = (defined_func_type_indices.len() as u32)
            + (injected_raw_lib_funcs.len() as u32)
            + (injected_adapted_ops.len() as u32);
        Some(orig_imported_funcs + added_imports + total_defined_before_setter)
    } else {
        None
    };
    let set_max_depth_ty_idx = if options.inject_call_depth {
        Some(type_pool.intern(&[ValType::I32], &[]))
    } else {
        None
    };

    // =========================================================================
    // Pass 2: Build every canonical WASM section
    // =========================================================================
    let mut import_section = ImportSection::new();
    let mut table_section = TableSection::new();
    let mut memory_section = MemorySection::new();
    let mut global_section = GlobalSection::new();
    let mut export_section = ExportSection::new();
    let mut element_section = ElementSection::new();
    let mut data_section = DataSection::new();

    for payload in Parser::new(0).parse_all(wasm) {
        match payload.context("pass-2 reencoding WASM sections")? {
            Payload::ImportSection(reader) => {
                remapper
                    .parse_import_section(&mut import_section, reader)
                    .map_err(|e| anyhow!("reencoding import section: {e}"))?;
            }
            Payload::TableSection(reader) => {
                remapper
                    .parse_table_section(&mut table_section, reader)
                    .map_err(|e| anyhow!("reencoding table section: {e}"))?;
            }
            Payload::MemorySection(reader) => {
                remapper
                    .parse_memory_section(&mut memory_section, reader)
                    .map_err(|e| anyhow!("reencoding memory section: {e}"))?;
            }
            Payload::GlobalSection(reader) => {
                remapper
                    .parse_global_section(&mut global_section, reader)
                    .map_err(|e| anyhow!("reencoding global section: {e}"))?;
            }
            Payload::ExportSection(reader) => {
                remapper
                    .parse_export_section(&mut export_section, reader)
                    .map_err(|e| anyhow!("reencoding export section: {e}"))?;
            }
            Payload::ElementSection(reader) => {
                remapper
                    .parse_element_section(&mut element_section, reader)
                    .map_err(|e| anyhow!("reencoding element section: {e}"))?;
            }
            Payload::DataSection(reader) => {
                remapper
                    .parse_data_section(&mut data_section, reader)
                    .map_err(|e| anyhow!("reencoding data section: {e}"))?;
            }
            _ => {}
        }
    }

    // Append Approach A `eosio_injection.*` imports
    for &(op, ty_idx) in &added_imports_list {
        import_section.import(
            INJECTED_MODULE_NAME,
            op.symbol_name(),
            wasm_encoder::EntityType::Function(ty_idx),
        );
    }

    // Append Q7 mutable globals + export setter
    if let Some(setter_fn) = set_max_depth_fn_idx {
        global_section.global(
            GlobalType {
                val_type: ValType::I32,
                mutable: true,
                shared: false,
            },
            &ConstExpr::i32_const(0),
        );
        global_section.global(
            GlobalType {
                val_type: ValType::I32,
                mutable: true,
                shared: false,
            },
            &ConstExpr::i32_const(options.default_max_call_depth as i32),
        );
        export_section.export(SET_MAX_DEPTH_EXPORT, ExportKind::Func, setter_fn);
    }

    // Function Section
    let mut function_section = FunctionSection::new();
    for &ty_idx in &defined_func_type_indices {
        function_section.function(ty_idx);
    }
    for &(_, ty_idx) in &injected_raw_lib_funcs {
        function_section.function(ty_idx);
    }
    for &(_, _, ty_idx) in &injected_adapted_ops {
        function_section.function(ty_idx);
    }
    if let Some(ty_idx) = set_max_depth_ty_idx {
        function_section.function(ty_idx);
    }

    // Code Section: rewrite original contract functions
    let mut code_section = CodeSection::new();
    for (def_idx, range) in body_ranges.iter().enumerate() {
        let ty_idx = defined_func_type_indices[def_idx];
        let (ref params, ref results) = type_pool.signatures[ty_idx as usize];
        let raw_body = &wasm[range.start..range.end];
        let rewritten_fn = rewrite_contract_function(
            raw_body,
            params.len() as u32,
            results.first().copied(),
            options,
            &op_target_func,
            &env_imported_func_indices,
            depth_cur_global,
            depth_max_global,
            &mut remapper,
            &mut stats,
        )
        .with_context(|| format!("rewriting contract defined function #{def_idx}"))?;
        code_section.function(&rewritten_fn);
        if options.inject_call_depth {
            stats.contract_functions_instrumented += 1;
        }
    }

    // Append raw internal SoftFloat helper bodies (Approach B)
    for &(lib_fn_idx, _) in &injected_raw_lib_funcs {
        let raw_fn = emit_raw_lib_function(lib, lib_fn_idx, &raw_lib_to_module_func)
            .with_context(|| format!("emitting raw SoftFloat helper #{lib_fn_idx}"))?;
        code_section.function(&raw_fn);
    }

    // Append adapted top-level SoftFloat bodies (Approach B)
    for &(op, lib_fn_idx, _) in &injected_adapted_ops {
        let adapted_fn =
            emit_adapted_softfloat_function(lib, op, lib_fn_idx, &raw_lib_to_module_func)
                .with_context(|| format!("emitting adapted SoftFloat op {op:?}"))?;
        code_section.function(&adapted_fn);
    }

    // Append Q7 `__antelope_set_max_depth(new_max: i32)` setter body
    if options.inject_call_depth {
        let mut setter = Function::new([]);
        setter.instruction(&Instruction::LocalGet(0));
        setter.instruction(&Instruction::GlobalSet(depth_max_global));
        setter.instruction(&Instruction::End);
        code_section.function(&setter);
    }

    // =========================================================================
    // Assemble canonical WebAssembly 1.0 module
    // =========================================================================
    let mut module = Module::new();
    if !type_pool.signatures.is_empty() {
        module.section(&type_pool.section);
    }
    if has_imports || !added_imports_list.is_empty() {
        module.section(&import_section);
    }
    if !function_section.is_empty() {
        module.section(&function_section);
    }
    if has_tables {
        module.section(&table_section);
    }
    if has_memories {
        module.section(&memory_section);
    }
    if has_globals || options.inject_call_depth {
        module.section(&global_section);
    }
    if has_exports || options.inject_call_depth {
        module.section(&export_section);
    }
    if let Some(orig_start) = start_func {
        module.section(&wasm_encoder::StartSection {
            function_index: remapper.remap(orig_start),
        });
    }
    if has_elements {
        module.section(&element_section);
    }
    if !code_section.is_empty() {
        module.section(&code_section);
    }
    if has_data {
        module.section(&data_section);
    }

    let rewritten_wasm = module.finish();
    Validator::new_with_features(features)
        .validate_all(&rewritten_wasm)
        .context("rewritten WASM module failed strict MVP + mutable-global validation")?;

    stats.rewritten_bytes = rewritten_wasm.len();
    Ok(RewriteOutput {
        wasm: rewritten_wasm,
        stats,
    })
}

/// Rewrites a single contract function body for Approach A or B plus optional Q7 call-depth.
#[allow(clippy::too_many_arguments)]
fn rewrite_contract_function(
    raw_body: &[u8],
    num_params: u32,
    result_type: Option<ValType>,
    options: RewriteOptions,
    op_target_func: &HashMap<SoftFloatOp, u32>,
    env_imported_func_indices: &BTreeSet<u32>,
    depth_cur_global: u32,
    depth_max_global: u32,
    remapper: &mut FuncIndexRemapper,
    stats: &mut RewriteStats,
) -> Result<Function> {
    let body = FunctionBody::new(BinaryReader::new(raw_body, 0));

    // Read original locals
    let mut locals: Vec<(u32, ValType)> = Vec::new();
    let mut total_locals = num_params;
    for local in body.get_locals_reader()? {
        let (count, ty) = local?;
        let enc_ty = remapper
            .val_type(ty)
            .map_err(|e| anyhow!("local val type: {e}"))?;
        locals.push((count, enc_ty));
        total_locals += count;
    }

    // Pre-scan for inline copysign scratch locals needed in Approach B
    let mut need_tmp_i32 = false;
    let mut need_tmp_i64 = false;
    if options.placement == SoftFloatPlacement::InModulePureWasm {
        let mut scan = body.get_operators_reader()?;
        while !scan.eof() {
            match scan.read()? {
                Operator::F32Copysign => need_tmp_i32 = true,
                Operator::F64Copysign => need_tmp_i64 = true,
                _ => {}
            }
        }
    }

    let tmp_i32_local = if need_tmp_i32 {
        let idx = total_locals;
        locals.push((1, ValType::I32));
        total_locals += 1;
        Some(idx)
    } else {
        None
    };
    let tmp_i64_local = if need_tmp_i64 {
        let idx = total_locals;
        locals.push((1, ValType::I64));
        Some(idx)
    } else {
        None
    };

    let mut func = Function::new(locals);

    // Q7 call-depth prologue + outer wrapper block so `br`/`br_if`/`br_table` to function depth
    // always runs the decrement epilogue.
    if options.inject_call_depth {
        func.instruction(&Instruction::GlobalGet(depth_cur_global));
        func.instruction(&Instruction::I32Const(1));
        func.instruction(&Instruction::I32Add);
        func.instruction(&Instruction::GlobalSet(depth_cur_global));
        func.instruction(&Instruction::GlobalGet(depth_cur_global));
        func.instruction(&Instruction::GlobalGet(depth_max_global));
        func.instruction(&Instruction::I32GtU);
        func.instruction(&Instruction::If(BlockType::Empty));
        func.instruction(&Instruction::Unreachable);
        func.instruction(&Instruction::End);

        let block_ty = match result_type {
            Some(vt) => BlockType::Result(vt),
            None => BlockType::Empty,
        };
        func.instruction(&Instruction::Block(block_ty));
    }

    let mut ops = body.get_operators_reader()?;
    let mut block_depth: u32 = 0;

    while !ops.eof() {
        let op = ops.read()?;

        // Check float operator lowering
        if let Some(sf_op) = operator_to_softfloat(&op) {
            stats.float_ops_rewritten += 1;
            if options.placement == SoftFloatPlacement::InModulePureWasm
                && sf_op.is_inline_bitwise()
            {
                stats.float_ops_inlined_bitwise += 1;
                emit_inline_bitwise_op(&mut func, sf_op, tmp_i32_local, tmp_i64_local);
            } else {
                let target = op_target_func[&sf_op];
                // SoftFloat calls are intentionally EXEMPT from Q7 call-depth checks.
                func.instruction(&Instruction::Call(target));
            }
            continue;
        }

        match &op {
            Operator::Block { .. } | Operator::Loop { .. } | Operator::If { .. } => {
                block_depth += 1;
                let inst = remapper
                    .instruction(op)
                    .map_err(|e| anyhow!("reencode block/loop/if: {e}"))?;
                func.instruction(&inst);
            }
            Operator::End => {
                if block_depth == 0 {
                    // Top-level function End
                    if options.inject_call_depth {
                        // Close our wrapper block, decrement `$depth_cur`, then emit function End
                        func.instruction(&Instruction::End);
                        emit_depth_decrement(&mut func, depth_cur_global);
                    }
                    func.instruction(&Instruction::End);
                } else {
                    block_depth -= 1;
                    func.instruction(&Instruction::End);
                }
            }
            Operator::Return => {
                if options.inject_call_depth {
                    emit_depth_decrement(&mut func, depth_cur_global);
                }
                func.instruction(&Instruction::Return);
            }
            Operator::Call { function_index } => {
                let orig_target = *function_index;
                if options.inject_call_depth && env_imported_func_indices.contains(&orig_target) {
                    // Pre-call Q7 depth guard for `env.*` host imports (matches Spring eos-vm)
                    func.instruction(&Instruction::GlobalGet(depth_cur_global));
                    func.instruction(&Instruction::GlobalGet(depth_max_global));
                    func.instruction(&Instruction::I32GeU);
                    func.instruction(&Instruction::If(BlockType::Empty));
                    func.instruction(&Instruction::Unreachable);
                    func.instruction(&Instruction::End);
                    stats.host_call_guards_inserted += 1;
                }
                func.instruction(&Instruction::Call(remapper.remap(orig_target)));
            }
            _ => {
                let inst = remapper
                    .instruction(op)
                    .map_err(|e| anyhow!("reencode instruction: {e}"))?;
                func.instruction(&inst);
            }
        }
    }

    Ok(func)
}

fn emit_depth_decrement(func: &mut Function, depth_cur_global: u32) {
    func.instruction(&Instruction::GlobalGet(depth_cur_global));
    func.instruction(&Instruction::I32Const(1));
    func.instruction(&Instruction::I32Sub);
    func.instruction(&Instruction::GlobalSet(depth_cur_global));
}

fn emit_inline_bitwise_op(
    func: &mut Function,
    op: SoftFloatOp,
    tmp_i32_local: Option<u32>,
    tmp_i64_local: Option<u32>,
) {
    match op {
        SoftFloatOp::F32Abs => {
            func.instruction(&Instruction::I32ReinterpretF32);
            func.instruction(&Instruction::I32Const(0x7FFF_FFFF));
            func.instruction(&Instruction::I32And);
            func.instruction(&Instruction::F32ReinterpretI32);
        }
        SoftFloatOp::F32Neg => {
            func.instruction(&Instruction::I32ReinterpretF32);
            func.instruction(&Instruction::I32Const(i32::MIN));
            func.instruction(&Instruction::I32Xor);
            func.instruction(&Instruction::F32ReinterpretI32);
        }
        SoftFloatOp::F32Copysign => {
            let tmp = tmp_i32_local.expect("tmp_i32_local allocated for F32Copysign");
            func.instruction(&Instruction::I32ReinterpretF32);
            func.instruction(&Instruction::I32Const(i32::MIN));
            func.instruction(&Instruction::I32And);
            func.instruction(&Instruction::LocalSet(tmp));
            func.instruction(&Instruction::I32ReinterpretF32);
            func.instruction(&Instruction::I32Const(0x7FFF_FFFF));
            func.instruction(&Instruction::I32And);
            func.instruction(&Instruction::LocalGet(tmp));
            func.instruction(&Instruction::I32Or);
            func.instruction(&Instruction::F32ReinterpretI32);
        }
        SoftFloatOp::F64Abs => {
            func.instruction(&Instruction::I64ReinterpretF64);
            func.instruction(&Instruction::I64Const(0x7FFF_FFFF_FFFF_FFFF));
            func.instruction(&Instruction::I64And);
            func.instruction(&Instruction::F64ReinterpretI64);
        }
        SoftFloatOp::F64Neg => {
            func.instruction(&Instruction::I64ReinterpretF64);
            func.instruction(&Instruction::I64Const(i64::MIN));
            func.instruction(&Instruction::I64Xor);
            func.instruction(&Instruction::F64ReinterpretI64);
        }
        SoftFloatOp::F64Copysign => {
            let tmp = tmp_i64_local.expect("tmp_i64_local allocated for F64Copysign");
            func.instruction(&Instruction::I64ReinterpretF64);
            func.instruction(&Instruction::I64Const(i64::MIN));
            func.instruction(&Instruction::I64And);
            func.instruction(&Instruction::LocalSet(tmp));
            func.instruction(&Instruction::I64ReinterpretF64);
            func.instruction(&Instruction::I64Const(0x7FFF_FFFF_FFFF_FFFF));
            func.instruction(&Instruction::I64And);
            func.instruction(&Instruction::LocalGet(tmp));
            func.instruction(&Instruction::I64Or);
            func.instruction(&Instruction::F64ReinterpretI64);
        }
        other => unreachable!("emit_inline_bitwise_op called for non-inline op {other:?}"),
    }
}

/// Emits an internal helper function from `antelope_softfloat.wasm` verbatim (raw integer types),
/// remapping internal `Call` targets via `raw_lib_to_module_func`.
fn emit_raw_lib_function(
    lib: &SoftFloatWasmLib,
    lib_fn_idx: u32,
    raw_lib_to_module_func: &BTreeMap<u32, u32>,
) -> Result<Function> {
    let body = FunctionBody::new(BinaryReader::new(lib.func_bodies[lib_fn_idx as usize], 0));
    let mut roundtrip = RoundtripReencoder;

    let mut locals = Vec::new();
    for local in body.get_locals_reader()? {
        let (count, ty) = local?;
        locals.push((count, roundtrip.val_type(ty).map_err(|e| anyhow!("{e}"))?));
    }
    let mut func = Function::new(locals);
    let mut ops = body.get_operators_reader()?;
    while !ops.eof() {
        let op = ops.read()?;
        match op {
            Operator::Call { function_index } => {
                let target = raw_lib_to_module_func
                    .get(&function_index)
                    .copied()
                    .ok_or_else(|| {
                        anyhow!("missing remapped raw SoftFloat helper #{function_index}")
                    })?;
                func.instruction(&Instruction::Call(target));
            }
            other => {
                let inst = roundtrip
                    .instruction(other)
                    .map_err(|e| anyhow!("reencode raw lib op: {e}"))?;
                func.instruction(&inst);
            }
        }
    }
    Ok(func)
}

/// Emits a top-level SoftFloat function adapted in-place from raw integer ABI (`u32`/`u64`)
/// to the exact WebAssembly operator signature (`f32`/`f64`/`i32`/`i64`) with ZERO extra call frames.
fn emit_adapted_softfloat_function(
    lib: &SoftFloatWasmLib,
    op: SoftFloatOp,
    lib_fn_idx: u32,
    raw_lib_to_module_func: &BTreeMap<u32, u32>,
) -> Result<Function> {
    let (op_params, op_results) = op_wasm_signature(op);
    let (ref raw_params, ref raw_results) =
        lib.types[lib.func_type_indices[lib_fn_idx as usize] as usize];
    if op_params.len() != raw_params.len() || op_results.len() != raw_results.len() {
        bail!(
            "arity mismatch adapting {op:?}: op=({},{}) vs lib=({},{})",
            op_params.len(),
            op_results.len(),
            raw_params.len(),
            raw_results.len()
        );
    }

    let body = FunctionBody::new(BinaryReader::new(lib.func_bodies[lib_fn_idx as usize], 0));
    let mut roundtrip = RoundtripReencoder;

    // Allocate shadow integer locals for any `f32`/`f64` parameter so the raw integer body
    // reads bit-identical integer locals without shifting parameter types.
    let num_params = op_params.len() as u32;
    let mut param_local_map = Vec::with_capacity(op_params.len());
    let mut shadow_locals: Vec<(u32, ValType)> = Vec::new();
    let mut next_shadow = num_params;

    for (i, &p_ty) in op_params.iter().enumerate() {
        match p_ty {
            ValType::F32 => {
                shadow_locals.push((1, ValType::I32));
                param_local_map.push(next_shadow);
                next_shadow += 1;
            }
            ValType::F64 => {
                shadow_locals.push((1, ValType::I64));
                param_local_map.push(next_shadow);
                next_shadow += 1;
            }
            ValType::I32 | ValType::I64 => {
                param_local_map.push(i as u32);
            }
            other => bail!("unexpected SoftFloat param type {other:?}"),
        }
    }
    let num_shadow = next_shadow - num_params;

    let mut all_locals = shadow_locals;
    for local in body.get_locals_reader()? {
        let (count, ty) = local?;
        all_locals.push((count, roundtrip.val_type(ty).map_err(|e| anyhow!("{e}"))?));
    }

    let map_local = |orig: u32| -> u32 {
        if orig < num_params {
            param_local_map[orig as usize]
        } else {
            orig + num_shadow
        }
    };

    let mut func = Function::new(all_locals);

    // Prologue: bit-cast incoming `f32`/`f64` parameters into shadow `i32`/`i64` locals
    for (i, &p_ty) in op_params.iter().enumerate() {
        match p_ty {
            ValType::F32 => {
                func.instruction(&Instruction::LocalGet(i as u32));
                func.instruction(&Instruction::I32ReinterpretF32);
                func.instruction(&Instruction::LocalSet(param_local_map[i]));
            }
            ValType::F64 => {
                func.instruction(&Instruction::LocalGet(i as u32));
                func.instruction(&Instruction::I64ReinterpretF64);
                func.instruction(&Instruction::LocalSet(param_local_map[i]));
            }
            _ => {}
        }
    }

    // If result is `F32` or `F64`, wrap the raw body in a typed `block (result i32/i64)` so
    // both fallthrough AND any `br` to the function's outer label pass through the final reinterpret.
    let res_reinterpret = match op_results[0] {
        ValType::F32 => Some((
            BlockType::Result(ValType::I32),
            Instruction::F32ReinterpretI32,
        )),
        ValType::F64 => Some((
            BlockType::Result(ValType::I64),
            Instruction::F64ReinterpretI64,
        )),
        _ => None,
    };

    if let Some((block_ty, _)) = &res_reinterpret {
        func.instruction(&Instruction::Block(*block_ty));
    }

    let mut ops = body.get_operators_reader()?;
    let mut block_depth: u32 = 0;

    while !ops.eof() {
        let op_inst = ops.read()?;
        match op_inst {
            Operator::LocalGet { local_index } => {
                func.instruction(&Instruction::LocalGet(map_local(local_index)));
            }
            Operator::LocalSet { local_index } => {
                func.instruction(&Instruction::LocalSet(map_local(local_index)));
            }
            Operator::LocalTee { local_index } => {
                func.instruction(&Instruction::LocalTee(map_local(local_index)));
            }
            Operator::Call { function_index } => {
                let target = raw_lib_to_module_func
                    .get(&function_index)
                    .copied()
                    .ok_or_else(|| {
                        anyhow!("missing remapped raw SoftFloat helper #{function_index}")
                    })?;
                func.instruction(&Instruction::Call(target));
            }
            Operator::Block { .. } | Operator::Loop { .. } | Operator::If { .. } => {
                block_depth += 1;
                let inst = roundtrip
                    .instruction(op_inst)
                    .map_err(|e| anyhow!("reencode adapted lib block: {e}"))?;
                func.instruction(&inst);
            }
            Operator::End => {
                if block_depth == 0 {
                    if let Some((_, ref reinterp)) = res_reinterpret {
                        func.instruction(&Instruction::End);
                        func.instruction(reinterp);
                    }
                    func.instruction(&Instruction::End);
                } else {
                    block_depth -= 1;
                    func.instruction(&Instruction::End);
                }
            }
            Operator::Return => {
                if let Some((_, ref reinterp)) = res_reinterpret {
                    func.instruction(reinterp);
                }
                func.instruction(&Instruction::Return);
            }
            other => {
                let inst = roundtrip
                    .instruction(other)
                    .map_err(|e| anyhow!("reencode adapted lib op: {e}"))?;
                func.instruction(&inst);
            }
        }
    }

    Ok(func)
}
