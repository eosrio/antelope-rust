//! WebAssembly module census analyzer built on `wasmparser` + [`crate::relaxations`].
//!
//! Produces exact counts for:
//! - Execution-time parser relaxations & strict MVP vs. `mutable-global` validation (Q8)
//! - Floating-point opcode density across all categories + 128-bit SoftFloat builtins (Q5)
//! - `memory.grow` static non-negative / static negative / dynamic operand analysis
//! - Observed `wasm_config` maximums and non-standard `env.*` host imports

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};
use wasmparser::{
    BinaryReaderError, ExternalKind, Operator, Parser, Payload, TypeRef, ValType, Validator,
    WasmFeatures,
};

use crate::intrinsics::{is_softfloat_128_builtin, is_spring_standard_intrinsic};
use crate::relaxations::scan_raw_relaxations;

/// Counts of deployed contracts relying on Spring's `eos-vm` parser relaxations.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParserRelaxationCounts {
    /// Unique modules using `allow_u32_limit_flags` (enabled in `apply_options`, disabled at `setcode`).
    pub allow_u32_limit_flags: u64,
    /// Unique modules using `allow_empty_local_set` (enabled in `apply_options`, disabled at `setcode`).
    pub allow_empty_local_set: u64,
    /// Unique modules using `allow_zero_block_type` (enabled in `apply_options`, disabled at `setcode`).
    pub allow_zero_block_type: u64,
    /// Legacy audit counter: `allow_code_after_function_end` (`false` in both modes post-CWL2).
    pub allow_code_after_function_end: u64,
    /// Unique modules valid under strict WebAssembly 1.0 MVP (`WasmFeatures::empty()`, mutable-global OFF).
    pub strict_mvp_valid: u64,
    /// Unique modules valid under MVP + `mutable-global` (`WasmFeatures::MUTABLE_GLOBAL`).
    pub mvp_plus_mutable_global_valid: u64,
    /// Unique modules that fail MVP + `mutable-global` even BEFORE normalization.
    pub failed_mvp_plus_mutable_global: u64,
    /// Unique modules that failed MVP + `mutable-global` originally, but pass AFTER normalizing relaxations.
    pub fixed_by_relaxation_normalization: u64,
    /// Unique modules containing any post-MVP WebAssembly opcode (sign-ext, bulk-memory, SIMD, etc.).
    pub modules_with_post_mvp_opcodes: u64,
    /// Histogram of post-MVP opcode names encountered across all modules.
    pub post_mvp_opcode_histogram: BTreeMap<String, u64>,
    /// Sample of modules failing strict MVP+mutable-global validation (up to 25).
    pub validation_failure_samples: Vec<ValidationFailureSample>,
    /// Up to 25 sample `code_hash (accounts)` entries per triggered relaxation kind.
    #[serde(default)]
    pub relaxation_samples: BTreeMap<String, Vec<String>>,
}

/// Detail record for a module that failed `wasmparser` MVP+`mutable-global` validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationFailureSample {
    /// Hex-encoded SHA-256 `code_hash`.
    pub code_hash: String,
    /// Sample of account names referencing this code hash.
    pub accounts: Vec<String>,
    /// Exact `wasmparser` validation error message.
    pub error: String,
    /// Whether our relaxation normalizer resolved the error.
    pub fixed_by_normalization: bool,
}

/// Floating-point opcode density across all deployed contracts (informs Spike 3 SoftFloat strategy).
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct FloatOpcodeDensity {
    /// Number of unique modules containing at least one SoftFloat-relevant `f32`/`f64` operator
    /// (sign-bit, min/max/rounding, or arith/cmp/conv).
    pub contracts_using_floats: u64,
    /// Number of unique modules containing any float instruction at all (incl. const/reinterpret/mem).
    pub contracts_using_any_float_op: u64,
    /// Total decoded WASM instructions across all unique modules.
    pub total_instructions: u64,
    /// Total `f32.*` computational/conversion instructions (58 SoftFloat-op subset: 20 f32 + f32 convs).
    pub f32_opcodes: u64,
    /// Total `f64.*` computational/conversion instructions (58 SoftFloat-op subset: 20 f64 + f64 convs).
    pub f64_opcodes: u64,
    /// Ratio `(f32_opcodes + f64_opcodes) / total_instructions` (`0.0` when empty).
    pub float_opcode_ratio: f64,
    /// Category (a): sign-bit ops (`f32`/`f64` `abs`, `neg`, `copysign` — 6 ops, inlineable as bitwise integer ops).
    pub sign_bit_ops: u64,
    /// Category (b): `min`/`max`/rounding (`ceil`, `floor`, `trunc`, `nearest` — 12 Antelope unquieted-sNaN ops).
    pub min_max_rounding_ops: u64,
    /// Category (c): arithmetic, sqrt, comparisons, and int/float conversions (40 ops).
    pub arith_cmp_conv_ops: u64,
    /// Category (d): float linear memory loads/stores (`f32.load`, `f64.load`, `f32.store`, `f64.store`).
    pub float_mem_ops: u64,
    /// Non-SoftFloat bit-level ops (`f32.const`, `f64.const`, `*.reinterpret_*`).
    pub float_const_reinterpret_ops: u64,
    /// Unique modules importing at least one 128-bit / float compiler builtin (`__addtf3`, etc.).
    pub contracts_importing_softfloat_128: u64,
    /// Per-builtin count of unique modules importing each `env.__*` float/f128 builtin.
    pub softfloat_128_imports_by_contract: BTreeMap<String, u64>,
    /// Per-builtin static `call` site count across all unique modules.
    pub softfloat_128_static_calls: BTreeMap<String, u64>,
    /// Top 15 unique modules ranked by SoftFloat opcode count (`sign_bit + min_max_rounding + arith_cmp_conv`).
    pub top_15_by_float_count: Vec<FloatContractRank>,
    /// Top 15 unique modules ranked by SoftFloat opcode ratio (among modules with >= 100 total instructions, or all if none).
    pub top_15_by_float_ratio: Vec<FloatContractRank>,
}

/// Summary row for a single contract in the float-heaviest rankings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FloatContractRank {
    /// Hex-encoded `code_hash`.
    pub code_hash: String,
    /// Up to 5 account names running this `code_hash`.
    pub accounts: Vec<String>,
    /// Active reference count (`code_ref_count` from `code_object`).
    pub code_ref_count: u64,
    /// Total WASM module size in bytes.
    pub module_bytes: u64,
    /// Total decoded instructions in the module.
    pub total_instructions: u64,
    /// Total SoftFloat-rewritable ops (`sign_bit + min_max_rounding + arith_cmp_conv`).
    pub softfloat_ops: u64,
    /// Sign-bit ops count.
    pub sign_bit_ops: u64,
    /// `min`/`max`/rounding ops count.
    pub min_max_rounding_ops: u64,
    /// Arithmetic/comparison/conversion ops count.
    pub arith_cmp_conv_ops: u64,
    /// Float memory load/store ops count.
    pub float_mem_ops: u64,
    /// `softfloat_ops / total_instructions`.
    pub float_ratio: f64,
    /// Number of 128-bit SoftFloat builtins imported by this contract.
    pub softfloat_128_imports: u64,
}

/// Detailed capture of a single `memory.grow` site inside a contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryGrowSite {
    /// Hex-encoded `code_hash`.
    pub code_hash: String,
    /// Up to 5 account names referencing this code.
    pub accounts: Vec<String>,
    /// Defined function index within the module (0-based among defined functions).
    pub defined_func_index: u32,
    /// Constant `i32` operand if immediately preceded by `i32.const`.
    pub const_delta: Option<i32>,
    /// Up to 6 operators immediately preceding `memory.grow` (oldest -> newest).
    pub preceding_ops: Vec<String>,
}

/// Static analysis of `memory.grow` instructions (Antelope treats delta as signed `i32`,
/// where negative deltas shrink linear memory and zero re-grown pages).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryGrowStats {
    /// Unique modules containing at least one `memory.grow` instruction.
    pub contracts_with_memory_grow: u64,
    /// Total `memory.grow` sites across all unique modules.
    pub total_sites: u64,
    /// `memory.grow` sites preceded by a constant `i32.const >= 0`.
    pub static_non_negative_sites: u64,
    /// `memory.grow` sites preceded by a constant `i32.const < 0` (explicit shrink).
    pub static_negative_sites: u64,
    /// `memory.grow` sites whose delta is computed dynamically (non-constant).
    pub dynamic_delta_sites: u64,
    /// Histogram of `const >= 0` values seen immediately before `memory.grow`.
    pub const_non_negative_histogram: BTreeMap<i32, u64>,
    /// Histogram of the immediately preceding opcode name for `dynamic_delta_sites`.
    pub dynamic_preceding_op_histogram: BTreeMap<String, u64>,
    /// ALL `static_negative_sites` captured in full (never truncated unless > 200).
    pub negative_sites: Vec<MemoryGrowSite>,
    /// Representative sample of `dynamic_delta_sites` (up to 30, prioritizing distinct contracts/patterns).
    pub dynamic_site_samples: Vec<MemoryGrowSite>,
}

/// Observed maximums across all scanned contracts against Spring's `wasm_config` limits.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmConfigObservedMax {
    /// Largest module byte length (Spring default `max_module_bytes = 20_971_520`).
    pub max_module_bytes: u64,
    /// `code_hash` of the largest module.
    pub max_module_bytes_hash: String,
    /// Largest single function body size in bytes (Spring default `max_code_bytes = 20_971_520`).
    pub max_code_bytes: u64,
    /// `code_hash` of the module with the largest single function body.
    pub max_code_bytes_hash: String,
    /// Largest declared non-parameter local byte count in one function (Spring default `max_func_local_bytes = 8_192`, though Spring also adds peak operand stack bytes).
    pub max_func_local_bytes: u64,
    /// Largest local byte count including function parameters (informational).
    pub max_func_local_bytes_incl_params: u64,
    /// Largest number of declared non-parameter locals in a single function.
    pub max_func_locals_count: u64,
    /// `code_hash` of the module with the largest `max_func_local_bytes`.
    pub max_func_local_bytes_hash: String,
    /// Largest total mutable global bytes in a module (Spring default `max_mutable_global_bytes = 1_024`).
    pub max_mutable_global_bytes: u64,
    /// Largest table element count (initial) in a module (Spring default `max_table_elements = 1_024`).
    pub max_table_elements: u64,
    /// Largest declared maximum table element count (when table specifies a maximum).
    pub max_table_declared_max_elements: u64,
    /// Largest element count in any single section (Spring default `max_section_elements = 8_192`).
    pub max_section_elements: u64,
    /// Largest `offset + len` across active data segments with constant `i32.const` offset (Spring default `max_linear_memory_init = 65_536`).
    pub max_linear_memory_init: u64,
    /// Deepest structured control nesting (`block`/`loop`/`if` + 1 for function body; Spring default `max_nested_structures = 1_024`).
    pub max_nested_structures: u64,
    /// Longest import or export symbol name in bytes (Spring default `max_symbol_bytes = 8_192`).
    pub max_symbol_bytes: u64,
    /// Largest initial memory pages (Spring default `max_pages = 528`).
    pub max_initial_memory_pages: u64,
    /// Largest declared maximum memory pages (when memory specifies a maximum).
    pub max_declared_max_memory_pages: u64,
}

/// Host import audit against Spring's 197 standard `env.*` intrinsics.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostImportAudit {
    /// Total distinct `module.name` function imports observed across all contracts.
    pub distinct_imports_observed: u64,
    /// Count of unique modules importing each `env.<name>` standard intrinsic.
    pub standard_env_imports: BTreeMap<String, u64>,
    /// Any imported function with `module != "env"` or `name` NOT in Spring's 197 standard `env.*` list,
    /// mapped to the count of unique modules importing it.
    pub non_standard_imports: BTreeMap<String, u64>,
    /// Sample contracts importing non-standard intrinsics (up to 25).
    pub non_standard_import_samples: Vec<NonStandardImportSample>,
}

/// Record of a contract importing one or more non-standard host functions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NonStandardImportSample {
    /// Hex-encoded `code_hash`.
    pub code_hash: String,
    /// Up to 5 account names referencing this code.
    pub accounts: Vec<String>,
    /// Non-standard `module.name` imports in this contract.
    pub imports: Vec<String>,
}

/// Input metadata for one unique WASM module to analyze.
#[derive(Debug, Clone)]
pub struct ModuleInput<'a> {
    /// Hex-encoded SHA-256 `code_hash`.
    pub code_hash: String,
    /// Account names known to deploy this `(code_hash, vm_type, vm_version)`.
    pub accounts: Vec<String>,
    /// Spring `code_object.code_ref_count`.
    pub code_ref_count: u64,
    /// Spring `code_object.first_block_used`.
    pub first_block_used: u32,
    /// Spring `code_object.vm_type`.
    pub vm_type: u8,
    /// Spring `code_object.vm_version`.
    pub vm_version: u8,
    /// Raw WASM binary bytes.
    pub wasm: &'a [u8],
}

/// Stateful accumulator aggregating per-module analysis across an entire snapshot or directory.
#[derive(Debug, Default)]
pub struct CensusAccumulator {
    pub total_contracts: u64,
    pub total_code_ref_count: u64,
    pub unique_code_hashes: BTreeSet<String>,
    pub vm_type_version_histogram: BTreeMap<String, u64>,
    pub parser_relaxations: ParserRelaxationCounts,
    pub exported_mutable_globals: u64,
    pub exported_mutable_global_samples: Vec<String>,
    pub float_opcode_density: FloatOpcodeDensity,
    pub memory_grow: MemoryGrowStats,
    pub wasm_config_observed_max: WasmConfigObservedMax,
    pub host_imports: HostImportAudit,
    pub parse_errors: u64,
    float_ranks: Vec<FloatContractRank>,
    dynamic_grow_seen_patterns: BTreeSet<(String, String)>,
    dynamic_grow_samples_per_op: BTreeMap<String, usize>,
}

impl CensusAccumulator {
    /// Analyzes a single deployed WASM module and folds all metrics into the accumulator.
    pub fn analyze_module(&mut self, input: &ModuleInput<'_>) {
        self.total_contracts += 1;
        self.total_code_ref_count = self
            .total_code_ref_count
            .saturating_add(input.code_ref_count);
        self.unique_code_hashes.insert(input.code_hash.clone());
        *self
            .vm_type_version_histogram
            .entry(format!("({},{})", input.vm_type, input.vm_version))
            .or_insert(0) += 1;

        let sample_accounts: Vec<String> = input.accounts.iter().take(5).cloned().collect();
        let module_bytes = input.wasm.len() as u64;
        if module_bytes > self.wasm_config_observed_max.max_module_bytes {
            self.wasm_config_observed_max.max_module_bytes = module_bytes;
            self.wasm_config_observed_max.max_module_bytes_hash = input.code_hash.clone();
        }

        // 1. Raw byte-level relaxation scan + optional MVP normalization.
        let relax = scan_raw_relaxations(input.wasm);
        let sample_tag = || {
            let accts = if sample_accounts.is_empty() {
                "-".to_owned()
            } else {
                sample_accounts.join(",")
            };
            format!("{} ({accts})", input.code_hash)
        };
        if relax.allow_u32_limits_flags {
            self.parser_relaxations.allow_u32_limit_flags += 1;
            let entry = self
                .parser_relaxations
                .relaxation_samples
                .entry("allow_u32_limit_flags".to_owned())
                .or_default();
            if entry.len() < 25 {
                entry.push(sample_tag());
            }
        }
        if relax.allow_invalid_empty_local_set {
            self.parser_relaxations.allow_empty_local_set += 1;
            let entry = self
                .parser_relaxations
                .relaxation_samples
                .entry("allow_empty_local_set".to_owned())
                .or_default();
            if entry.len() < 25 {
                entry.push(sample_tag());
            }
        }
        if relax.allow_zero_blocktype {
            self.parser_relaxations.allow_zero_block_type += 1;
            let entry = self
                .parser_relaxations
                .relaxation_samples
                .entry("allow_zero_block_type".to_owned())
                .or_default();
            if entry.len() < 25 {
                entry.push(sample_tag());
            }
        }
        if relax.allow_code_after_function_end {
            self.parser_relaxations.allow_code_after_function_end += 1;
            let entry = self
                .parser_relaxations
                .relaxation_samples
                .entry("allow_code_after_function_end".to_owned())
                .or_default();
            if entry.len() < 25 {
                entry.push(sample_tag());
            }
        }

        // 2. Strict MVP (`WasmFeatures::MVP`, mutable-global OFF) vs.
        //    WASM1 (`WasmFeatures::WASM1` = MVP + `mutable-global`) on ORIGINAL bytes.
        let strict_ok = Validator::new_with_features(WasmFeatures::MVP)
            .validate_all(input.wasm)
            .is_ok();
        if strict_ok {
            self.parser_relaxations.strict_mvp_valid += 1;
        }

        let mut_global_res =
            Validator::new_with_features(WasmFeatures::WASM1).validate_all(input.wasm);
        match mut_global_res {
            Ok(_) => {
                self.parser_relaxations.mvp_plus_mutable_global_valid += 1;
            }
            Err(err) => {
                self.parser_relaxations.failed_mvp_plus_mutable_global += 1;
                let fixed = relax.normalized_wasm.as_deref().is_some_and(|norm| {
                    Validator::new_with_features(WasmFeatures::WASM1)
                        .validate_all(norm)
                        .is_ok()
                });
                if fixed {
                    self.parser_relaxations.fixed_by_relaxation_normalization += 1;
                }
                if self.parser_relaxations.validation_failure_samples.len() < 25 {
                    self.parser_relaxations.validation_failure_samples.push(
                        ValidationFailureSample {
                            code_hash: input.code_hash.clone(),
                            accounts: sample_accounts.clone(),
                            error: err.to_string(),
                            fixed_by_normalization: fixed,
                        },
                    );
                }
            }
        }

        // 3. Parse full structure & operators (use normalized bytes if raw had relaxations).
        let bytes_to_parse = relax.normalized_wasm.as_deref().unwrap_or(input.wasm);
        if let Err(_err) = self.parse_module_body(
            bytes_to_parse,
            &input.code_hash,
            &sample_accounts,
            input.code_ref_count,
            module_bytes,
        ) {
            self.parse_errors += 1;
        }
    }

    fn parse_module_body(
        &mut self,
        wasm: &[u8],
        code_hash: &str,
        sample_accounts: &[String],
        code_ref_count: u64,
        module_bytes: u64,
    ) -> Result<(), BinaryReaderError> {
        let mut type_param_bytes: Vec<u64> = Vec::new();
        let mut func_type_indices: Vec<u32> = Vec::new();
        let mut imported_func_names: Vec<(String, String)> = Vec::new();
        let mut global_mutability: Vec<bool> = Vec::new();
        let mut module_mutable_global_bytes: u64 = 0;
        let mut module_exported_mut_global = false;

        let mut module_std_imports: BTreeSet<String> = BTreeSet::new();
        let mut module_non_std_imports: BTreeSet<String> = BTreeSet::new();
        let mut module_sf128_imports: BTreeSet<String> = BTreeSet::new();

        let mut mod_total_instructions: u64 = 0;
        let mut mod_sign_bit_ops: u64 = 0;
        let mut mod_min_max_rounding_ops: u64 = 0;
        let mut mod_arith_cmp_conv_ops: u64 = 0;
        let mut mod_float_mem_ops: u64 = 0;
        let mut mod_const_reinterpret_ops: u64 = 0;
        let mut mod_f32_ops: u64 = 0;
        let mut mod_f64_ops: u64 = 0;
        let mut mod_has_memory_grow = false;
        let mut mod_has_post_mvp_op = false;

        let mut defined_func_idx: u32 = 0;

        for payload in Parser::new(0).parse_all(wasm) {
            match payload? {
                Payload::TypeSection(reader) => {
                    let count = u64::from(reader.count());
                    self.update_max_section_elements(count);
                    for group in reader {
                        for sub_ty in group?.into_types() {
                            if let wasmparser::CompositeInnerType::Func(func_ty) =
                                sub_ty.composite_type.inner
                            {
                                let pbytes: u64 = func_ty
                                    .params()
                                    .iter()
                                    .map(|vt| valtype_size_bytes(*vt))
                                    .sum();
                                type_param_bytes.push(pbytes);
                            } else {
                                type_param_bytes.push(0);
                            }
                        }
                    }
                }
                Payload::ImportSection(reader) => {
                    let count = u64::from(reader.count());
                    self.update_max_section_elements(count);
                    for import in reader.into_imports() {
                        let import = import?;
                        self.update_max_symbol_bytes(import.module.len() as u64);
                        self.update_max_symbol_bytes(import.name.len() as u64);
                        match import.ty {
                            TypeRef::Func(_) => {
                                imported_func_names
                                    .push((import.module.to_owned(), import.name.to_owned()));
                                if is_spring_standard_intrinsic(import.module, import.name) {
                                    module_std_imports.insert(import.name.to_owned());
                                    if is_softfloat_128_builtin(import.module, import.name) {
                                        module_sf128_imports.insert(import.name.to_owned());
                                    }
                                } else {
                                    module_non_std_imports
                                        .insert(format!("{}.{}", import.module, import.name));
                                }
                            }
                            TypeRef::Global(gt) => {
                                global_mutability.push(gt.mutable);
                                if gt.mutable {
                                    module_mutable_global_bytes +=
                                        valtype_size_bytes(gt.content_type);
                                }
                            }
                            TypeRef::Table(tt) => {
                                self.update_max_table(tt.initial, tt.maximum);
                            }
                            TypeRef::Memory(mt) => {
                                self.update_max_memory(mt.initial, mt.maximum);
                            }
                            _ => {}
                        }
                    }
                }
                Payload::FunctionSection(reader) => {
                    let count = u64::from(reader.count());
                    self.update_max_section_elements(count);
                    for type_idx in reader {
                        func_type_indices.push(type_idx?);
                    }
                }
                Payload::TableSection(reader) => {
                    let count = u64::from(reader.count());
                    self.update_max_section_elements(count);
                    for table in reader {
                        let table = table?;
                        self.update_max_table(table.ty.initial, table.ty.maximum);
                    }
                }
                Payload::MemorySection(reader) => {
                    let count = u64::from(reader.count());
                    self.update_max_section_elements(count);
                    for mem in reader {
                        let mem = mem?;
                        self.update_max_memory(mem.initial, mem.maximum);
                    }
                }
                Payload::GlobalSection(reader) => {
                    let count = u64::from(reader.count());
                    self.update_max_section_elements(count);
                    for global in reader {
                        let global = global?;
                        global_mutability.push(global.ty.mutable);
                        if global.ty.mutable {
                            module_mutable_global_bytes +=
                                valtype_size_bytes(global.ty.content_type);
                        }
                    }
                }
                Payload::ExportSection(reader) => {
                    let count = u64::from(reader.count());
                    self.update_max_section_elements(count);
                    for export in reader {
                        let export = export?;
                        self.update_max_symbol_bytes(export.name.len() as u64);
                        if export.kind == ExternalKind::Global
                            && global_mutability
                                .get(export.index as usize)
                                .copied()
                                .unwrap_or(false)
                        {
                            module_exported_mut_global = true;
                        }
                    }
                }
                Payload::ElementSection(reader) => {
                    let count = u64::from(reader.count());
                    self.update_max_section_elements(count);
                }
                Payload::DataSection(reader) => {
                    let count = u64::from(reader.count());
                    self.update_max_section_elements(count);
                    for data in reader {
                        let data = data?;
                        if let wasmparser::DataKind::Active { offset_expr, .. } = data.kind {
                            let mut ops = offset_expr.get_operators_reader();
                            if let Ok(Operator::I32Const { value }) = ops.read() {
                                let end =
                                    u64::from(value as u32).saturating_add(data.data.len() as u64);
                                if end > self.wasm_config_observed_max.max_linear_memory_init {
                                    self.wasm_config_observed_max.max_linear_memory_init = end;
                                }
                            }
                        }
                    }
                }
                Payload::CodeSectionStart { count, .. } => {
                    self.update_max_section_elements(u64::from(count));
                }
                Payload::CodeSectionEntry(body) => {
                    let range = body.range();
                    let body_len = range.end - range.start;
                    if body_len > self.wasm_config_observed_max.max_code_bytes {
                        self.wasm_config_observed_max.max_code_bytes = body_len;
                        self.wasm_config_observed_max.max_code_bytes_hash = code_hash.to_owned();
                    }

                    let mut local_count: u64 = 0;
                    let mut local_bytes: u64 = 0;
                    for local in body.get_locals_reader()? {
                        let (n, vt) = local?;
                        local_count = local_count.saturating_add(u64::from(n));
                        local_bytes =
                            local_bytes.saturating_add(u64::from(n) * valtype_size_bytes(vt));
                    }
                    let param_bytes = func_type_indices
                        .get(defined_func_idx as usize)
                        .and_then(|&ti| type_param_bytes.get(ti as usize))
                        .copied()
                        .unwrap_or(0);
                    let total_local_bytes = local_bytes.saturating_add(param_bytes);

                    if local_bytes > self.wasm_config_observed_max.max_func_local_bytes {
                        self.wasm_config_observed_max.max_func_local_bytes = local_bytes;
                        self.wasm_config_observed_max.max_func_local_bytes_hash =
                            code_hash.to_owned();
                    }
                    if total_local_bytes
                        > self
                            .wasm_config_observed_max
                            .max_func_local_bytes_incl_params
                    {
                        self.wasm_config_observed_max
                            .max_func_local_bytes_incl_params = total_local_bytes;
                    }
                    if local_count > self.wasm_config_observed_max.max_func_locals_count {
                        self.wasm_config_observed_max.max_func_locals_count = local_count;
                    }

                    // Walk every operator in this function body.
                    let mut nesting: u64 = 1;
                    let mut max_nesting: u64 = 1;
                    let mut recent_ops: VecDeque<String> = VecDeque::with_capacity(6);
                    let mut prev_i32_const: Option<i32> = None;
                    let mut prev_op_tag: Option<String> = None;

                    let mut ops = body.get_operators_reader()?;
                    while !ops.eof() {
                        let op = ops.read()?;
                        mod_total_instructions += 1;

                        match &op {
                            Operator::Block { .. }
                            | Operator::Loop { .. }
                            | Operator::If { .. } => {
                                nesting += 1;
                                if nesting > max_nesting {
                                    max_nesting = nesting;
                                }
                            }
                            Operator::End => {
                                nesting = nesting.saturating_sub(1);
                            }
                            _ => {}
                        }

                        // Classify float opcodes.
                        match classify_float_op(&op) {
                            FloatOpKind::None => {}
                            FloatOpKind::SignBit { is_f64 } => {
                                mod_sign_bit_ops += 1;
                                if is_f64 {
                                    mod_f64_ops += 1;
                                } else {
                                    mod_f32_ops += 1;
                                }
                            }
                            FloatOpKind::MinMaxRounding { is_f64 } => {
                                mod_min_max_rounding_ops += 1;
                                if is_f64 {
                                    mod_f64_ops += 1;
                                } else {
                                    mod_f32_ops += 1;
                                }
                            }
                            FloatOpKind::ArithCmpConv { is_f64 } => {
                                mod_arith_cmp_conv_ops += 1;
                                if is_f64 {
                                    mod_f64_ops += 1;
                                } else {
                                    mod_f32_ops += 1;
                                }
                            }
                            FloatOpKind::Memory => {
                                mod_float_mem_ops += 1;
                            }
                            FloatOpKind::ConstOrReinterpret => {
                                mod_const_reinterpret_ops += 1;
                            }
                        }

                        // Check static call to 128-bit SoftFloat builtins.
                        if let Operator::Call { function_index } = &op
                            && let Some((m, name)) =
                                imported_func_names.get(*function_index as usize)
                            && is_softfloat_128_builtin(m, name)
                        {
                            *self
                                .float_opcode_density
                                .softfloat_128_static_calls
                                .entry(name.clone())
                                .or_insert(0) += 1;
                        }

                        // Detect post-MVP opcodes.
                        if let Some(post_mvp_name) = classify_post_mvp_op(&op) {
                            mod_has_post_mvp_op = true;
                            *self
                                .parser_relaxations
                                .post_mvp_opcode_histogram
                                .entry(post_mvp_name.to_owned())
                                .or_insert(0) += 1;
                        }

                        // Analyze `memory.grow` sites!
                        if matches!(op, Operator::MemoryGrow { .. }) {
                            mod_has_memory_grow = true;
                            self.memory_grow.total_sites += 1;
                            let context_ops: Vec<String> = recent_ops.iter().cloned().collect();
                            match prev_i32_const {
                                Some(val) if val >= 0 => {
                                    self.memory_grow.static_non_negative_sites += 1;
                                    *self
                                        .memory_grow
                                        .const_non_negative_histogram
                                        .entry(val)
                                        .or_insert(0) += 1;
                                }
                                Some(val) => {
                                    self.memory_grow.static_negative_sites += 1;
                                    if self.memory_grow.negative_sites.len() < 200 {
                                        self.memory_grow.negative_sites.push(MemoryGrowSite {
                                            code_hash: code_hash.to_owned(),
                                            accounts: sample_accounts.to_vec(),
                                            defined_func_index: defined_func_idx,
                                            const_delta: Some(val),
                                            preceding_ops: context_ops,
                                        });
                                    }
                                }
                                None => {
                                    self.memory_grow.dynamic_delta_sites += 1;
                                    let prev_tag = prev_op_tag
                                        .clone()
                                        .unwrap_or_else(|| "<func_start>".to_owned());
                                    *self
                                        .memory_grow
                                        .dynamic_preceding_op_histogram
                                        .entry(prev_tag.clone())
                                        .or_insert(0) += 1;

                                    let op_samples = self
                                        .dynamic_grow_samples_per_op
                                        .entry(prev_tag.clone())
                                        .or_insert(0);
                                    let pattern_key = (code_hash.to_owned(), prev_tag);
                                    if *op_samples < 5
                                        && self.memory_grow.dynamic_site_samples.len() < 50
                                        && self.dynamic_grow_seen_patterns.insert(pattern_key)
                                    {
                                        *op_samples += 1;
                                        self.memory_grow.dynamic_site_samples.push(
                                            MemoryGrowSite {
                                                code_hash: code_hash.to_owned(),
                                                accounts: sample_accounts.to_vec(),
                                                defined_func_index: defined_func_idx,
                                                const_delta: None,
                                                preceding_ops: context_ops,
                                            },
                                        );
                                    }
                                }
                            }
                        }

                        // Update rolling preceding-op window.
                        prev_i32_const = match &op {
                            Operator::I32Const { value } => Some(*value),
                            _ => None,
                        };
                        let (tag, formatted) = format_op_brief(&op, &imported_func_names);
                        prev_op_tag = Some(tag);
                        if recent_ops.len() == 6 {
                            recent_ops.pop_front();
                        }
                        recent_ops.push_back(formatted);
                    }

                    if max_nesting > self.wasm_config_observed_max.max_nested_structures {
                        self.wasm_config_observed_max.max_nested_structures = max_nesting;
                    }
                    defined_func_idx = defined_func_idx.saturating_add(1);
                }
                _ => {}
            }
        }

        // Fold module-level totals into accumulator.
        if module_mutable_global_bytes > self.wasm_config_observed_max.max_mutable_global_bytes {
            self.wasm_config_observed_max.max_mutable_global_bytes = module_mutable_global_bytes;
        }
        if module_exported_mut_global {
            self.exported_mutable_globals += 1;
            if self.exported_mutable_global_samples.len() < 20 {
                let label = if let Some(first_acc) = sample_accounts.first() {
                    format!("{first_acc} ({code_hash})")
                } else {
                    code_hash.to_owned()
                };
                self.exported_mutable_global_samples.push(label);
            }
        }
        if mod_has_memory_grow {
            self.memory_grow.contracts_with_memory_grow += 1;
        }
        if mod_has_post_mvp_op {
            self.parser_relaxations.modules_with_post_mvp_opcodes += 1;
        }

        // Fold host imports.
        for name in module_std_imports {
            *self
                .host_imports
                .standard_env_imports
                .entry(name)
                .or_insert(0) += 1;
        }
        if !module_non_std_imports.is_empty() {
            for full_name in &module_non_std_imports {
                *self
                    .host_imports
                    .non_standard_imports
                    .entry(full_name.clone())
                    .or_insert(0) += 1;
            }
            if self.host_imports.non_standard_import_samples.len() < 25 {
                self.host_imports
                    .non_standard_import_samples
                    .push(NonStandardImportSample {
                        code_hash: code_hash.to_owned(),
                        accounts: sample_accounts.to_vec(),
                        imports: module_non_std_imports.into_iter().collect(),
                    });
            }
        }
        if !module_sf128_imports.is_empty() {
            self.float_opcode_density.contracts_importing_softfloat_128 += 1;
            for name in &module_sf128_imports {
                *self
                    .float_opcode_density
                    .softfloat_128_imports_by_contract
                    .entry(name.clone())
                    .or_insert(0) += 1;
            }
        }

        // Fold float stats.
        let mod_softfloat_ops =
            mod_sign_bit_ops + mod_min_max_rounding_ops + mod_arith_cmp_conv_ops;
        let mod_any_float_ops = mod_softfloat_ops + mod_float_mem_ops + mod_const_reinterpret_ops;
        self.float_opcode_density.total_instructions += mod_total_instructions;
        self.float_opcode_density.f32_opcodes += mod_f32_ops;
        self.float_opcode_density.f64_opcodes += mod_f64_ops;
        self.float_opcode_density.sign_bit_ops += mod_sign_bit_ops;
        self.float_opcode_density.min_max_rounding_ops += mod_min_max_rounding_ops;
        self.float_opcode_density.arith_cmp_conv_ops += mod_arith_cmp_conv_ops;
        self.float_opcode_density.float_mem_ops += mod_float_mem_ops;
        self.float_opcode_density.float_const_reinterpret_ops += mod_const_reinterpret_ops;

        if mod_softfloat_ops > 0 {
            self.float_opcode_density.contracts_using_floats += 1;
        }
        if mod_any_float_ops > 0 {
            self.float_opcode_density.contracts_using_any_float_op += 1;
            let ratio = if mod_total_instructions > 0 {
                mod_softfloat_ops as f64 / mod_total_instructions as f64
            } else {
                0.0
            };
            self.float_ranks.push(FloatContractRank {
                code_hash: code_hash.to_owned(),
                accounts: sample_accounts.to_vec(),
                code_ref_count,
                module_bytes,
                total_instructions: mod_total_instructions,
                softfloat_ops: mod_softfloat_ops,
                sign_bit_ops: mod_sign_bit_ops,
                min_max_rounding_ops: mod_min_max_rounding_ops,
                arith_cmp_conv_ops: mod_arith_cmp_conv_ops,
                float_mem_ops: mod_float_mem_ops,
                float_ratio: ratio,
                softfloat_128_imports: module_sf128_imports.len() as u64,
            });
        }

        Ok(())
    }

    /// Finalizes ratios, top-15 float rankings, and distinct import totals.
    pub fn finalize(&mut self) {
        let total = self.float_opcode_density.total_instructions;
        let sf = self.float_opcode_density.f32_opcodes + self.float_opcode_density.f64_opcodes;
        self.float_opcode_density.float_opcode_ratio = if total > 0 {
            sf as f64 / total as f64
        } else {
            0.0
        };

        self.host_imports.distinct_imports_observed = (self.host_imports.standard_env_imports.len()
            + self.host_imports.non_standard_imports.len())
            as u64;

        let mut by_count = self.float_ranks.clone();
        by_count.sort_by(|a, b| {
            b.softfloat_ops
                .cmp(&a.softfloat_ops)
                .then_with(|| b.total_instructions.cmp(&a.total_instructions))
                .then_with(|| a.code_hash.cmp(&b.code_hash))
        });
        by_count.truncate(15);
        self.float_opcode_density.top_15_by_float_count = by_count;

        let mut by_ratio: Vec<FloatContractRank> = self
            .float_ranks
            .iter()
            .filter(|r| r.softfloat_ops > 0 && r.total_instructions >= 100)
            .cloned()
            .collect();
        if by_ratio.is_empty() {
            by_ratio = self
                .float_ranks
                .iter()
                .filter(|r| r.softfloat_ops > 0)
                .cloned()
                .collect();
        }
        by_ratio.sort_by(|a, b| {
            b.float_ratio
                .total_cmp(&a.float_ratio)
                .then_with(|| b.softfloat_ops.cmp(&a.softfloat_ops))
                .then_with(|| a.code_hash.cmp(&b.code_hash))
        });
        by_ratio.truncate(15);
        self.float_opcode_density.top_15_by_float_ratio = by_ratio;
    }

    fn update_max_section_elements(&mut self, count: u64) {
        if count > self.wasm_config_observed_max.max_section_elements {
            self.wasm_config_observed_max.max_section_elements = count;
        }
    }

    fn update_max_symbol_bytes(&mut self, len: u64) {
        if len > self.wasm_config_observed_max.max_symbol_bytes {
            self.wasm_config_observed_max.max_symbol_bytes = len;
        }
    }

    fn update_max_table(&mut self, initial: u64, maximum: Option<u64>) {
        if initial > self.wasm_config_observed_max.max_table_elements {
            self.wasm_config_observed_max.max_table_elements = initial;
        }
        if let Some(m) = maximum
            && m > self
                .wasm_config_observed_max
                .max_table_declared_max_elements
        {
            self.wasm_config_observed_max
                .max_table_declared_max_elements = m;
        }
    }

    fn update_max_memory(&mut self, initial: u64, maximum: Option<u64>) {
        if initial > self.wasm_config_observed_max.max_initial_memory_pages {
            self.wasm_config_observed_max.max_initial_memory_pages = initial;
        }
        if let Some(m) = maximum
            && m > self.wasm_config_observed_max.max_declared_max_memory_pages
        {
            self.wasm_config_observed_max.max_declared_max_memory_pages = m;
        }
    }
}

#[inline]
const fn valtype_size_bytes(vt: ValType) -> u64 {
    match vt {
        ValType::I32 | ValType::F32 => 4,
        ValType::I64 | ValType::F64 => 8,
        ValType::V128 => 16,
        ValType::Ref(_) => 8,
    }
}

enum FloatOpKind {
    None,
    SignBit { is_f64: bool },
    MinMaxRounding { is_f64: bool },
    ArithCmpConv { is_f64: bool },
    Memory,
    ConstOrReinterpret,
}

fn classify_float_op(op: &Operator<'_>) -> FloatOpKind {
    match op {
        // Category (a): Sign-bit ops (6 ops — inlineable bitwise)
        Operator::F32Abs | Operator::F32Neg | Operator::F32Copysign => {
            FloatOpKind::SignBit { is_f64: false }
        }
        Operator::F64Abs | Operator::F64Neg | Operator::F64Copysign => {
            FloatOpKind::SignBit { is_f64: true }
        }

        // Category (b): min/max/rounding (12 ops — unquieted sNaN in Antelope softfloat.cpp)
        Operator::F32Min
        | Operator::F32Max
        | Operator::F32Ceil
        | Operator::F32Floor
        | Operator::F32Trunc
        | Operator::F32Nearest => FloatOpKind::MinMaxRounding { is_f64: false },
        Operator::F64Min
        | Operator::F64Max
        | Operator::F64Ceil
        | Operator::F64Floor
        | Operator::F64Trunc
        | Operator::F64Nearest => FloatOpKind::MinMaxRounding { is_f64: true },

        // Category (c): arithmetic, sqrt, comparisons, conversions (40 ops)
        Operator::F32Add
        | Operator::F32Sub
        | Operator::F32Mul
        | Operator::F32Div
        | Operator::F32Sqrt
        | Operator::F32Eq
        | Operator::F32Ne
        | Operator::F32Lt
        | Operator::F32Gt
        | Operator::F32Le
        | Operator::F32Ge
        | Operator::I32TruncF32S
        | Operator::I32TruncF32U
        | Operator::I64TruncF32S
        | Operator::I64TruncF32U
        | Operator::F32ConvertI32S
        | Operator::F32ConvertI32U
        | Operator::F32ConvertI64S
        | Operator::F32ConvertI64U
        | Operator::F32DemoteF64 => FloatOpKind::ArithCmpConv { is_f64: false },

        Operator::F64Add
        | Operator::F64Sub
        | Operator::F64Mul
        | Operator::F64Div
        | Operator::F64Sqrt
        | Operator::F64Eq
        | Operator::F64Ne
        | Operator::F64Lt
        | Operator::F64Gt
        | Operator::F64Le
        | Operator::F64Ge
        | Operator::I32TruncF64S
        | Operator::I32TruncF64U
        | Operator::I64TruncF64S
        | Operator::I64TruncF64U
        | Operator::F64ConvertI32S
        | Operator::F64ConvertI32U
        | Operator::F64ConvertI64S
        | Operator::F64ConvertI64U
        | Operator::F64PromoteF32 => FloatOpKind::ArithCmpConv { is_f64: true },

        // Category (d): float memory loads & stores
        Operator::F32Load { .. }
        | Operator::F64Load { .. }
        | Operator::F32Store { .. }
        | Operator::F64Store { .. } => FloatOpKind::Memory,

        // Bit-level float constants & reinterpretations (no SoftFloat call required)
        Operator::F32Const { .. }
        | Operator::F64Const { .. }
        | Operator::I32ReinterpretF32
        | Operator::I64ReinterpretF64
        | Operator::F32ReinterpretI32
        | Operator::F64ReinterpretI64 => FloatOpKind::ConstOrReinterpret,

        _ => FloatOpKind::None,
    }
}

fn classify_post_mvp_op(op: &Operator<'_>) -> Option<&'static str> {
    match op {
        Operator::I32Extend8S => Some("i32.extend8_s"),
        Operator::I32Extend16S => Some("i32.extend16_s"),
        Operator::I64Extend8S => Some("i64.extend8_s"),
        Operator::I64Extend16S => Some("i64.extend16_s"),
        Operator::I64Extend32S => Some("i64.extend32_s"),
        Operator::I32TruncSatF32S => Some("i32.trunc_sat_f32_s"),
        Operator::I32TruncSatF32U => Some("i32.trunc_sat_f32_u"),
        Operator::I32TruncSatF64S => Some("i32.trunc_sat_f64_s"),
        Operator::I32TruncSatF64U => Some("i32.trunc_sat_f64_u"),
        Operator::I64TruncSatF32S => Some("i64.trunc_sat_f32_s"),
        Operator::I64TruncSatF32U => Some("i64.trunc_sat_f32_u"),
        Operator::I64TruncSatF64S => Some("i64.trunc_sat_f64_s"),
        Operator::I64TruncSatF64U => Some("i64.trunc_sat_f64_u"),
        Operator::MemoryCopy { .. } => Some("memory.copy"),
        Operator::MemoryFill { .. } => Some("memory.fill"),
        Operator::MemoryInit { .. } => Some("memory.init"),
        Operator::DataDrop { .. } => Some("data.drop"),
        Operator::TableCopy { .. } => Some("table.copy"),
        Operator::TableInit { .. } => Some("table.init"),
        Operator::TableGrow { .. } => Some("table.grow"),
        Operator::TableSize { .. } => Some("table.size"),
        Operator::TableFill { .. } => Some("table.fill"),
        Operator::ElemDrop { .. } => Some("elem.drop"),
        Operator::ReturnCall { .. } => Some("return_call"),
        Operator::ReturnCallIndirect { .. } => Some("return_call_indirect"),
        Operator::RefNull { .. }
        | Operator::RefIsNull
        | Operator::RefFunc { .. }
        | Operator::TypedSelect { .. } => Some("reference_types"),
        _ => None,
    }
}

fn format_op_brief(op: &Operator<'_>, imported_funcs: &[(String, String)]) -> (String, String) {
    match op {
        Operator::I32Const { value } => ("i32.const".to_owned(), format!("i32.const {value}")),
        Operator::I64Const { value } => ("i64.const".to_owned(), format!("i64.const {value}")),
        Operator::LocalGet { local_index } => {
            ("local.get".to_owned(), format!("local.get {local_index}"))
        }
        Operator::LocalSet { local_index } => {
            ("local.set".to_owned(), format!("local.set {local_index}"))
        }
        Operator::LocalTee { local_index } => {
            ("local.tee".to_owned(), format!("local.tee {local_index}"))
        }
        Operator::GlobalGet { global_index } => (
            "global.get".to_owned(),
            format!("global.get {global_index}"),
        ),
        Operator::GlobalSet { global_index } => (
            "global.set".to_owned(),
            format!("global.set {global_index}"),
        ),
        Operator::I32Add => ("i32.add".to_owned(), "i32.add".to_owned()),
        Operator::I32Sub => ("i32.sub".to_owned(), "i32.sub".to_owned()),
        Operator::I32Mul => ("i32.mul".to_owned(), "i32.mul".to_owned()),
        Operator::I32DivU => ("i32.div_u".to_owned(), "i32.div_u".to_owned()),
        Operator::I32DivS => ("i32.div_s".to_owned(), "i32.div_s".to_owned()),
        Operator::I32ShrU => ("i32.shr_u".to_owned(), "i32.shr_u".to_owned()),
        Operator::I32ShrS => ("i32.shr_s".to_owned(), "i32.shr_s".to_owned()),
        Operator::I32Shl => ("i32.shl".to_owned(), "i32.shl".to_owned()),
        Operator::I32And => ("i32.and".to_owned(), "i32.and".to_owned()),
        Operator::I32Or => ("i32.or".to_owned(), "i32.or".to_owned()),
        Operator::I32WrapI64 => ("i32.wrap_i64".to_owned(), "i32.wrap_i64".to_owned()),
        Operator::I32Load { memarg } => (
            "i32.load".to_owned(),
            format!("i32.load offset={}", memarg.offset),
        ),
        Operator::I32Store { memarg } => (
            "i32.store".to_owned(),
            format!("i32.store offset={}", memarg.offset),
        ),
        Operator::MemorySize { .. } => ("memory.size".to_owned(), "memory.size".to_owned()),
        Operator::MemoryGrow { .. } => ("memory.grow".to_owned(), "memory.grow".to_owned()),
        Operator::Select => ("select".to_owned(), "select".to_owned()),
        Operator::Drop => ("drop".to_owned(), "drop".to_owned()),
        Operator::Call { function_index } => {
            if let Some((m, n)) = imported_funcs.get(*function_index as usize) {
                ("call".to_owned(), format!("call {m}.{n}"))
            } else {
                ("call".to_owned(), format!("call func[{function_index}]"))
            }
        }
        Operator::Block { .. } => ("block".to_owned(), "block".to_owned()),
        Operator::Loop { .. } => ("loop".to_owned(), "loop".to_owned()),
        Operator::If { .. } => ("if".to_owned(), "if".to_owned()),
        Operator::Else => ("else".to_owned(), "else".to_owned()),
        Operator::End => ("end".to_owned(), "end".to_owned()),
        Operator::Br { relative_depth } => ("br".to_owned(), format!("br {relative_depth}")),
        Operator::BrIf { relative_depth } => {
            ("br_if".to_owned(), format!("br_if {relative_depth}"))
        }
        other => {
            let dbg = format!("{other:?}");
            let short = dbg.split([' ', '{', '(']).next().unwrap_or("op").to_owned();
            (short.clone(), short)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analyzes_floats_memory_grow_mutable_global_and_non_standard_import() {
        // Hand-assembled minimal WASM module containing:
        // - Import 0: env.__addtf3 () -> () (128-bit SoftFloat builtin)
        // - Import 1: env.custom_chain_intrinsic () -> () (non-standard!)
        // - Memory: initial 2 pages, max 16 pages
        // - Global 0: (mut i32) = 0, exported as "g_mut" (forbid_export_mutable_globals=false)
        // - Function apply(i64, i64, i64):
        //     f32.const 1.0, f32.abs (sign-bit), f32.const 2.0, f32.min (min/max), f32.add (arith), drop
        //     i32.const 1, memory.grow, drop (static non-negative)
        //     i32.const -1, memory.grow, drop (static NEGATIVE shrink!)
        //     local.get 0, i32.wrap_i64, memory.grow, drop (dynamic operand!)
        //     call 0 (__addtf3)
        let mut wasm = Vec::new();
        wasm.extend_from_slice(b"\0asm\x01\x00\x00\x00");

        // Section 1 (Type): 2 types: 0 = ()->(), 1 = (i64,i64,i64)->()
        let type_sec = [
            0x02, // count
            0x60, 0x00, 0x00, // type 0
            0x60, 0x03, 0x7e, 0x7e, 0x7e, 0x00, // type 1
        ];
        wasm.push(1);
        wasm.push(type_sec.len() as u8);
        wasm.extend_from_slice(&type_sec);

        // Section 2 (Import): env.__addtf3 (type 0), env.custom_chain_intrinsic (type 0)
        let mut imp = vec![0x02];
        for name in ["__addtf3", "custom_chain_intrinsic"] {
            imp.push(3);
            imp.extend_from_slice(b"env");
            imp.push(name.len() as u8);
            imp.extend_from_slice(name.as_bytes());
            imp.push(0x00); // func
            imp.push(0x00); // type 0
        }
        wasm.push(2);
        wasm.push(imp.len() as u8);
        wasm.extend_from_slice(&imp);

        // Section 3 (Function): 1 defined func (idx 2) -> type 1
        wasm.extend_from_slice(&[3, 2, 1, 1]);

        // Section 5 (Memory): 1 memory, flags=1 (has max), min=2, max=16
        wasm.extend_from_slice(&[5, 4, 1, 1, 2, 16]);

        // Section 6 (Global): 1 mutable i32 = 0
        wasm.extend_from_slice(&[6, 6, 1, 0x7f, 0x01, 0x41, 0x00, 0x0b]);

        // Section 7 (Export): "apply" -> func 2, "g_mut" -> global 0
        let mut exp = vec![0x02];
        exp.push(5);
        exp.extend_from_slice(b"apply");
        exp.extend_from_slice(&[0x00, 0x02]);
        exp.push(5);
        exp.extend_from_slice(b"g_mut");
        exp.extend_from_slice(&[0x03, 0x00]);
        wasm.push(7);
        wasm.push(exp.len() as u8);
        wasm.extend_from_slice(&exp);

        // Section 10 (Code): 1 body
        let mut body = vec![0x00]; // 0 locals
        // f32.const 1.0 (0x3f800000 LE)
        body.push(0x43);
        body.extend_from_slice(&1.0f32.to_le_bytes());
        body.push(0x8b); // f32.abs
        body.push(0x43);
        body.extend_from_slice(&2.0f32.to_le_bytes());
        body.push(0x96); // f32.min
        body.push(0x43);
        body.extend_from_slice(&3.0f32.to_le_bytes());
        body.push(0x92); // f32.add
        body.push(0x1a); // drop
        // i32.const 1; memory.grow 0; drop
        body.extend_from_slice(&[0x41, 0x01, 0x40, 0x00, 0x1a]);
        // i32.const -1 (0x7f); memory.grow 0; drop
        body.extend_from_slice(&[0x41, 0x7f, 0x40, 0x00, 0x1a]);
        // local.get 0; i32.wrap_i64 (0xa7); memory.grow 0; drop
        body.extend_from_slice(&[0x20, 0x00, 0xa7, 0x40, 0x00, 0x1a]);
        // call 0 (__addtf3)
        body.extend_from_slice(&[0x10, 0x00]);
        body.push(0x0b); // end

        let mut code_sec = vec![0x01, body.len() as u8];
        code_sec.extend_from_slice(&body);
        wasm.push(10);
        wasm.push(code_sec.len() as u8);
        wasm.extend_from_slice(&code_sec);

        let mut acc = CensusAccumulator::default();
        acc.analyze_module(&ModuleInput {
            code_hash: "aa".repeat(32),
            accounts: vec!["testcontract".to_owned()],
            code_ref_count: 3,
            first_block_used: 42,
            vm_type: 0,
            vm_version: 0,
            wasm: &wasm,
        });
        acc.finalize();

        assert_eq!(acc.total_contracts, 1);
        assert_eq!(acc.total_code_ref_count, 3);
        assert_eq!(acc.parse_errors, 0);
        // Fails strict MVP (mutable-global OFF), passes MVP + mutable-global!
        assert_eq!(acc.parser_relaxations.strict_mvp_valid, 0);
        assert_eq!(acc.parser_relaxations.mvp_plus_mutable_global_valid, 1);
        assert_eq!(acc.exported_mutable_globals, 1);

        // Floats
        assert_eq!(acc.float_opcode_density.contracts_using_floats, 1);
        assert_eq!(acc.float_opcode_density.sign_bit_ops, 1);
        assert_eq!(acc.float_opcode_density.min_max_rounding_ops, 1);
        assert_eq!(acc.float_opcode_density.arith_cmp_conv_ops, 1);
        assert_eq!(acc.float_opcode_density.f32_opcodes, 3);
        assert_eq!(acc.float_opcode_density.f64_opcodes, 0);
        assert_eq!(
            acc.float_opcode_density.contracts_importing_softfloat_128,
            1
        );
        assert_eq!(
            acc.float_opcode_density
                .softfloat_128_static_calls
                .get("__addtf3"),
            Some(&1)
        );

        // memory.grow
        assert_eq!(acc.memory_grow.contracts_with_memory_grow, 1);
        assert_eq!(acc.memory_grow.total_sites, 3);
        assert_eq!(acc.memory_grow.static_non_negative_sites, 1);
        assert_eq!(acc.memory_grow.static_negative_sites, 1);
        assert_eq!(acc.memory_grow.dynamic_delta_sites, 1);
        assert_eq!(acc.memory_grow.negative_sites[0].const_delta, Some(-1));
        assert_eq!(
            acc.memory_grow
                .dynamic_preceding_op_histogram
                .get("i32.wrap_i64"),
            Some(&1)
        );

        // wasm_config & imports
        assert_eq!(acc.wasm_config_observed_max.max_initial_memory_pages, 2);
        assert_eq!(
            acc.wasm_config_observed_max.max_declared_max_memory_pages,
            16
        );
        assert_eq!(acc.wasm_config_observed_max.max_mutable_global_bytes, 4);
        assert_eq!(
            acc.host_imports
                .non_standard_imports
                .get("env.custom_chain_intrinsic"),
            Some(&1)
        );
    }
}
