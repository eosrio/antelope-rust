//! Clean-room WebAssembly 1.0 MVP module rewriter for Antelope consensus execution:
//!
//! 1. **SoftFloat lowering**: Approach A (`HostCalls` + inline 6 bitwise sign ops) and
//!    Approach B (`InModulePureWasm` demand-driven injection from embedded `antelope-softfloat`).
//! 2. **Q7 dynamic call-depth instrumentation**: counts contract WASM entries + `env.*` host
//!    calls against a per-`apply()` runtime limit global while excluding injected SoftFloat ops.
//! 3. **Signed-negative `memory.grow` / logical bounds rewriting**: rewrites `memory.grow`,
//!    `memory.size`, and loads/stores when a contract uses `memory.grow`.
//! 4. **Fork #5 collision-free internal exports**: inspects all contract exports and synthesizes
//!    guaranteed-unused export names returned via [`InternalExportNames`] on [`RewrittenModule`].
//! 5. **Fork #10 engine limit alignment**: operates directly on our clean-room MVP IR (zero
//!    `wasmparser` validator limits), spills functions with `> 999` parameters through fresh
//!    mutable globals, chunks active data segments `> 512 KiB`, and strips dead `nop`s so
//!    downstream MVP engines (`wasmi`, Wasmtime) accept every legal Antelope contract.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::OnceLock;

use antelope_primitives::Checksum256;
use antelope_softfloat::{INJECTED_MODULE_NAME, SoftFloatOp};
use serde::{Deserialize, Serialize};

use crate::profile::{FrontendError, ProfileId, ValidatedModule};
use crate::signatures::WasmValType;
use crate::validator::{
    MvpConstExpr, MvpDataSegment, MvpExport, MvpExportKind, MvpFuncBody, MvpFuncImport,
    MvpFuncType, MvpGlobal, MvpInstr, MvpMemArg, MvpModule, decode_mvp_module_unchecked_host,
    encode_mvp_module, opcode_to_softfloat,
};

/// Standalone strict-MVP WebAssembly 1.0 binary built from `crates/foundations/antelope-softfloat`
/// by `build.rs` (`wasm32-unknown-unknown`, `-C target-cpu=mvp`, `-C opt-level=3`).
pub const EMBEDDED_SOFTFLOAT_WASM: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/antelope_softfloat.wasm"));

/// Injected host import name for signed-negative-capable `memory.grow(delta: i32) -> i32`.
pub const MEMORY_GROW_IMPORT: &str = "_eosio_memory_grow";

/// Injected host import name for logical `memory.size() -> i32`.
pub const MEMORY_SIZE_IMPORT: &str = "_eosio_memory_size";

/// Maximum direct function parameters emitted to downstream MVP engines (below the
/// WebAssembly JS-API 1,000-parameter cap enforced by `wasmi` / `wasmparser`).
/// Any legal Antelope function exceeding this count transparently spills parameters
/// `999..P` through rewriter-injected mutable globals.
const MAX_DIRECT_ENGINE_PARAMS: usize = 999;

/// Maximum active data segment chunk length emitted to downstream engines (below
/// `wasmi`'s 1,000,000-byte per-segment cap).
const MAX_ENGINE_DATA_SEGMENT_BYTES: usize = 512 * 1024;

/// Guaranteed collision-free internal export names synthesized by the rewriter for
/// engine runtime hooks.
///
/// No export name is ever reserved from contract space: if a contract exports any
/// candidate name, the rewriter picks an unused disambiguated name and records it here
/// so downstream engines bind strictly to the injected handles.
#[derive(Clone, Debug, Default, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct InternalExportNames {
    /// Synthetic export aliasing linear memory `0` when the module defines a memory section.
    pub memory: Option<String>,
    /// Synthetic export for `(new_max_depth: i32) -> ()` when Q7 call-depth tracking is active.
    pub set_max_depth: Option<String>,
    /// Synthetic export for `() -> i32` reading current Q7 call depth.
    pub get_depth: Option<String>,
    /// Synthetic export for the mutable `i32` global tracking current Q7 call depth.
    pub depth_cur_global: Option<String>,
    /// Synthetic export for `(byte_len: i64) -> ()` when `memory.grow` rewriting is active.
    pub set_mem_bytes: Option<String>,
    /// Synthetic export for `() -> i32` reading the shrunk-page trap index.
    pub get_shrunk_page: Option<String>,
    /// Synthetic export for the mutable `i64` global holding logical linear memory byte length.
    pub mem_bytes_global: Option<String>,
    /// Synthetic export for `() -> ()` resetting all mutable globals (contract globals,
    /// spilled-parameter globals, Q7 call-depth globals, and memory-shrink globals) back to
    /// their exact initial constant expressions before reusing an instance across `apply()` calls.
    pub reset_globals: Option<String>,
    /// Synthetic export for `() -> i32` returning `1` when a high-arity `call_indirect`
    /// trapped due to an original pre-spilling signature mismatch (Audit #08 Fork #2).
    pub get_bad_sig: Option<String>,
}

/// Active linear-memory data segment in original application order, captured so engines
/// that reuse linear memory across `apply()` calls can restore pristine initial bytes
/// without re-instantiating the module.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct ActiveDataSegment {
    /// Unsigned byte offset into linear memory 0 (MVP `i32.const` interpreted as `u32`).
    pub offset: u32,
    /// Raw initial segment bytes.
    pub bytes: Vec<u8>,
}

/// Where rewritten SoftFloat helper functions live relative to the contract module.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum SoftFloatPlacement {
    /// **Approach B (recommended for compiled engines):** inline the 6 bitwise sign ops
    /// (`abs`/`neg`/`copysign`) directly as integer WASM instructions and inject pure-WASM
    /// SoftFloat helpers compiled from `antelope-softfloat` inside the module.
    #[default]
    InModulePureWasm,
    /// **Approach A (recommended for `wasmi` / diagnostic baseline):** inline the 6 bitwise
    /// sign ops directly as integer WASM instructions and lower the remaining 52 float
    /// opcodes to host-imported `eosio_injection.*` functions.
    HostCalls,
}

/// Consensus call-depth instrumentation rules (Reviewer Question Q7).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct CallDepthPolicy {
    /// Count every contract WASM function entry (with `apply` as frame 1).
    pub count_wasm_entries: bool,
    /// Count every `env.*` host function call against `max_call_depth`.
    pub count_env_host_calls: bool,
    /// Count injected SoftFloat helper calls (`false` in Antelope consensus).
    pub count_injected_softfloat_calls: bool,
    /// Supply `max_call_depth` dynamically on each `apply()` invocation rather than baking
    /// it into AOT artifacts.
    pub dynamic_limit_per_apply: bool,
}

impl CallDepthPolicy {
    /// Exact Antelope legacy `(0, 0)` call-depth policy (Q7).
    pub const LEGACY: Self = Self {
        count_wasm_entries: true,
        count_env_host_calls: true,
        count_injected_softfloat_calls: false,
        dynamic_limit_per_apply: true,
    };
}

impl Default for CallDepthPolicy {
    fn default() -> Self {
        Self::LEGACY
    }
}

/// Engine-ready MVP WebAssembly module emitted by a [`ModuleRewriter`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RewrittenModule {
    /// Execution profile that produced this module.
    pub profile: ProfileId,
    /// SHA-256 digest of the original contract bytecode (code cache key component).
    pub code_hash: Checksum256,
    /// Rewritten plain-MVP WebAssembly bytes ready for any conforming engine.
    pub wasm_bytes: Vec<u8>,
    /// SoftFloat lowering strategy embedded in `wasm_bytes`.
    pub softfloat_placement: SoftFloatPlacement,
    /// Call-depth accounting rules enforced by the instrumentation.
    pub call_depth_policy: CallDepthPolicy,
    /// `true` if the contract contains `memory.grow` and therefore may attempt negative shrink.
    pub may_shrink_memory: bool,
    /// Collision-free internal export names synthesized for engine runtime hooks.
    pub internal_exports: InternalExportNames,
    /// `true` if the module declares a WebAssembly `start` function (`section 8`).
    pub has_start: bool,
    /// Active linear-memory data segments in original application order.
    pub initial_data_segments: Vec<ActiveDataSegment>,
}

/// Frozen module rewriting trait transforming a [`ValidatedModule`] into an engine-neutral
/// plain-MVP [`RewrittenModule`].
pub trait ModuleRewriter: Send + Sync {
    /// Returns the SoftFloat lowering strategy configured on this rewriter.
    fn softfloat_placement(&self) -> SoftFloatPlacement;

    /// Returns the call-depth instrumentation policy configured on this rewriter.
    fn call_depth_policy(&self) -> CallDepthPolicy;

    /// Rewrites a validated contract module into plain-MVP WebAssembly.
    fn rewrite(&self, validated: &ValidatedModule) -> Result<RewrittenModule, FrontendError>;
}

/// Production Antelope `(0, 0)` MVP module rewriter supporting both SoftFloat Approach A
/// (`HostCalls`) and Approach B (`InModulePureWasm`), dynamic Q7 call-depth instrumentation,
/// signed-negative `memory.grow` rewriting, collision-free internal exports, and parameter
/// spilling for functions exceeding downstream engine parameter caps.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct AntelopeModuleRewriter {
    /// SoftFloat placement strategy (`HostCalls` or `InModulePureWasm`).
    pub placement: SoftFloatPlacement,
    /// Call-depth instrumentation policy (`CallDepthPolicy::LEGACY`).
    pub call_depth_policy: CallDepthPolicy,
    /// Default initial value for `$depth_max` before the engine sets the per-`apply()` limit.
    pub default_max_call_depth: u32,
    /// Whether to rewrite `memory.grow`/`memory.size` and loads/stores when a module uses
    /// `memory.grow`, enabling deterministic signed-negative shrink trapping on any MVP engine.
    pub rewrite_memory_grow: bool,
    /// Whether to inline the 6 bitwise sign ops (`abs`/`neg`/`copysign`) even in `HostCalls` mode.
    pub inline_bitwise_in_host_mode: bool,
}

impl AntelopeModuleRewriter {
    /// Creates a rewriter with the chosen [`SoftFloatPlacement`] and exact Antelope Q7 +
    /// signed-negative `memory.grow` instrumentation enabled.
    pub const fn new(placement: SoftFloatPlacement) -> Self {
        Self {
            placement,
            call_depth_policy: CallDepthPolicy::LEGACY,
            default_max_call_depth: crate::config::WasmConfig::SPRING_DEFAULT.max_call_depth,
            rewrite_memory_grow: true,
            inline_bitwise_in_host_mode: true,
        }
    }

    /// Creates the recommended rewriter for `wasmi` (Approach A host calls + inline 6 bitwise ops).
    pub const fn for_wasmi() -> Self {
        Self::new(SoftFloatPlacement::HostCalls)
    }

    /// Creates the recommended rewriter for compiled engines (Approach B pure-WASM injection).
    pub const fn for_in_module_softfloat() -> Self {
        Self::new(SoftFloatPlacement::InModulePureWasm)
    }
}

impl Default for AntelopeModuleRewriter {
    fn default() -> Self {
        Self::for_in_module_softfloat()
    }
}

impl ModuleRewriter for AntelopeModuleRewriter {
    fn softfloat_placement(&self) -> SoftFloatPlacement {
        self.placement
    }

    fn call_depth_policy(&self) -> CallDepthPolicy {
        self.call_depth_policy
    }

    fn rewrite(&self, validated: &ValidatedModule) -> Result<RewrittenModule, FrontendError> {
        let (wasm_bytes, internal_exports, has_start, initial_data_segments) =
            rewrite_mvp_bytes(&validated.raw_wasm, *self, validated.uses_memory_grow)?;
        Ok(RewrittenModule {
            profile: validated.profile,
            code_hash: validated.code_hash,
            wasm_bytes,
            softfloat_placement: self.placement,
            call_depth_policy: self.call_depth_policy,
            may_shrink_memory: validated.uses_memory_grow,
            internal_exports,
            has_start,
            initial_data_segments,
        })
    }
}

fn rw_err(msg: impl Into<String>) -> FrontendError {
    FrontendError::RewriteFailed { reason: msg.into() }
}

// =============================================================================
// Embedded Pure-WASM SoftFloat Library (Approach B, clean-room decoded)
// =============================================================================

#[derive(Debug)]
struct SoftFloatWasmLib {
    module: MvpModule,
    op_exports: HashMap<SoftFloatOp, u32>,
    direct_calls: Vec<Vec<u32>>,
}

static EMBEDDED_LIB_CACHE: OnceLock<Result<SoftFloatWasmLib, String>> = OnceLock::new();

impl SoftFloatWasmLib {
    fn global() -> Result<&'static Self, FrontendError> {
        EMBEDDED_LIB_CACHE
            .get_or_init(|| Self::parse(EMBEDDED_SOFTFLOAT_WASM).map_err(|e| e.to_string()))
            .as_ref()
            .map_err(|msg| rw_err(msg.clone()))
    }

    fn parse(wasm: &[u8]) -> Result<Self, FrontendError> {
        let module = decode_mvp_module_unchecked_host(wasm)?;
        if !module.imports.is_empty() {
            return Err(rw_err("embedded softfloat.wasm must have zero imports"));
        }

        let mut op_exports = HashMap::new();
        for exp in &module.exports {
            if exp.kind == MvpExportKind::Func
                && let Some(&op) = SoftFloatOp::ALL
                    .iter()
                    .find(|op| op.symbol_name() == exp.name)
            {
                op_exports.insert(op, exp.index);
            }
        }
        if op_exports.len() != SoftFloatOp::ALL.len() {
            return Err(rw_err(format!(
                "embedded softfloat.wasm exported {}/{} SoftFloat ops",
                op_exports.len(),
                SoftFloatOp::ALL.len()
            )));
        }

        let mut direct_calls = Vec::with_capacity(module.bodies.len());
        for body in &module.bodies {
            let mut callees = Vec::new();
            for instr in &body.instructions {
                if let MvpInstr::Call(idx) = *instr {
                    callees.push(idx);
                }
            }
            direct_calls.push(callees);
        }

        // Verify all functions reachable from the 58 exported SoftFloat ops are pure register
        // code (zero memory, table, or global accesses).
        let lib = Self {
            module,
            op_exports,
            direct_calls,
        };
        for fidx in lib.reachable_closure(&SoftFloatOp::ALL) {
            let body = &lib.module.bodies[fidx as usize];
            for instr in &body.instructions {
                if matches!(
                    instr,
                    MvpInstr::GlobalGet(_)
                        | MvpInstr::GlobalSet(_)
                        | MvpInstr::CallIndirect(_)
                        | MvpInstr::MemorySize
                        | MvpInstr::MemoryGrow
                        | MvpInstr::I32Load(_)
                        | MvpInstr::I64Load(_)
                        | MvpInstr::F32Load(_)
                        | MvpInstr::F64Load(_)
                        | MvpInstr::I32Load8S(_)
                        | MvpInstr::I32Load8U(_)
                        | MvpInstr::I32Load16S(_)
                        | MvpInstr::I32Load16U(_)
                        | MvpInstr::I64Load8S(_)
                        | MvpInstr::I64Load8U(_)
                        | MvpInstr::I64Load16S(_)
                        | MvpInstr::I64Load16U(_)
                        | MvpInstr::I64Load32S(_)
                        | MvpInstr::I64Load32U(_)
                        | MvpInstr::I32Store(_)
                        | MvpInstr::I64Store(_)
                        | MvpInstr::F32Store(_)
                        | MvpInstr::F64Store(_)
                        | MvpInstr::I32Store8(_)
                        | MvpInstr::I32Store16(_)
                        | MvpInstr::I64Store8(_)
                        | MvpInstr::I64Store16(_)
                        | MvpInstr::I64Store32(_)
                ) {
                    return Err(rw_err(format!(
                        "embedded softfloat function {fidx} uses forbidden stateful instruction {instr:?}"
                    )));
                }
            }
        }

        Ok(lib)
    }

    fn reachable_closure(&self, ops: &[SoftFloatOp]) -> Vec<u32> {
        let mut visited = BTreeSet::new();
        let mut stack = Vec::new();
        for &op in ops {
            let root = self.op_exports[&op];
            if visited.insert(root) {
                stack.push(root);
            }
        }
        while let Some(fidx) = stack.pop() {
            if let Some(callees) = self.direct_calls.get(fidx as usize) {
                for &callee in callees {
                    if visited.insert(callee) {
                        stack.push(callee);
                    }
                }
            }
        }
        visited.into_iter().collect()
    }
}

// =============================================================================
// Type Interning, Collision-Free Export Allocation, and Parameter Spill Plan
// =============================================================================

struct TypeInterner {
    types: Vec<MvpFuncType>,
    index_by_sig: HashMap<MvpFuncType, u32>,
}

impl TypeInterner {
    fn from_existing(existing: Vec<MvpFuncType>) -> Self {
        let mut index_by_sig = HashMap::with_capacity(existing.len());
        for (i, ty) in existing.iter().enumerate() {
            index_by_sig.entry(ty.clone()).or_insert(i as u32);
        }
        Self {
            types: existing,
            index_by_sig,
        }
    }

    fn intern(&mut self, params: Vec<WasmValType>, results: Vec<WasmValType>) -> u32 {
        let key = MvpFuncType { params, results };
        if let Some(&idx) = self.index_by_sig.get(&key) {
            return idx;
        }
        let idx = self.types.len() as u32;
        self.index_by_sig.insert(key.clone(), idx);
        self.types.push(key);
        idx
    }
}

fn allocate_fresh_export(taken: &mut BTreeSet<String>, base: &str) -> String {
    if taken.insert(base.to_owned()) {
        return base.to_owned();
    }
    let mut suffix = 0u64;
    loop {
        let candidate = format!("{base}_{suffix}");
        if taken.insert(candidate.clone()) {
            return candidate;
        }
        suffix += 1;
    }
}

/// Maps `(excess_slot_index, val_type)` -> mutable spill global index for functions
/// with `params.len() > MAX_DIRECT_ENGINE_PARAMS`.
struct ParamSpillPlan {
    /// Original (pre-narrowing) parameter lists for every original type index.
    orig_type_params: Vec<Vec<WasmValType>>,
    /// Global index allocated for `(excess_slot, val_type)`.
    spill_globals: BTreeMap<(usize, WasmValType), u32>,
}

impl ParamSpillPlan {
    fn has_spilled_types(&self) -> bool {
        !self.spill_globals.is_empty()
    }

    fn excess_params_for_type(&self, type_idx: u32) -> &[WasmValType] {
        let params = &self.orig_type_params[type_idx as usize];
        if params.len() > MAX_DIRECT_ENGINE_PARAMS {
            &params[MAX_DIRECT_ENGINE_PARAMS..]
        } else {
            &[]
        }
    }

    fn spill_global(&self, excess_slot: usize, ty: WasmValType) -> u32 {
        self.spill_globals[&(excess_slot, ty)]
    }
}

struct MemRewritePlan {
    grow_import_fn: u32,
    size_import_fn: u32,
    check_mem_fn: u32,
    mem_bytes_global: u32,
    shrunk_page_global: u32,
    set_mem_bytes_fn: u32,
    get_shrunk_page_fn: u32,
    initial_mem_bytes: i64,
}

#[derive(Copy, Clone, Debug)]
struct TableSigRun {
    start: u32,
    end_incl: u32,
    sig_id: u32,
}

struct CallIndirectSigPlan {
    check_fn: u32,
    bad_sig_global: u32,
    get_bad_sig_fn: u32,
    /// Canonical non-zero structural signature ID (`1..`) for each original `orig.types` entry.
    orig_type_canon_ids: Vec<u32>,
    /// Sorted, non-overlapping populated table-0 runs `(start..=end_incl) -> sig_id`.
    runs: Vec<TableSigRun>,
}

fn softfloat_wasm_sig(op: SoftFloatOp) -> (Vec<WasmValType>, Vec<WasmValType>) {
    use WasmValType::{F32, F64, I32, I64};
    match op {
        SoftFloatOp::F32Add
        | SoftFloatOp::F32Sub
        | SoftFloatOp::F32Mul
        | SoftFloatOp::F32Div
        | SoftFloatOp::F32Min
        | SoftFloatOp::F32Max
        | SoftFloatOp::F32Copysign => (vec![F32, F32], vec![F32]),
        SoftFloatOp::F32Abs
        | SoftFloatOp::F32Neg
        | SoftFloatOp::F32Sqrt
        | SoftFloatOp::F32Ceil
        | SoftFloatOp::F32Floor
        | SoftFloatOp::F32Trunc
        | SoftFloatOp::F32Nearest => (vec![F32], vec![F32]),
        SoftFloatOp::F32Eq
        | SoftFloatOp::F32Ne
        | SoftFloatOp::F32Lt
        | SoftFloatOp::F32Le
        | SoftFloatOp::F32Gt
        | SoftFloatOp::F32Ge => (vec![F32, F32], vec![I32]),

        SoftFloatOp::F64Add
        | SoftFloatOp::F64Sub
        | SoftFloatOp::F64Mul
        | SoftFloatOp::F64Div
        | SoftFloatOp::F64Min
        | SoftFloatOp::F64Max
        | SoftFloatOp::F64Copysign => (vec![F64, F64], vec![F64]),
        SoftFloatOp::F64Abs
        | SoftFloatOp::F64Neg
        | SoftFloatOp::F64Sqrt
        | SoftFloatOp::F64Ceil
        | SoftFloatOp::F64Floor
        | SoftFloatOp::F64Trunc
        | SoftFloatOp::F64Nearest => (vec![F64], vec![F64]),
        SoftFloatOp::F64Eq
        | SoftFloatOp::F64Ne
        | SoftFloatOp::F64Lt
        | SoftFloatOp::F64Le
        | SoftFloatOp::F64Gt
        | SoftFloatOp::F64Ge => (vec![F64, F64], vec![I32]),

        SoftFloatOp::F32Promote => (vec![F32], vec![F64]),
        SoftFloatOp::F64Demote => (vec![F64], vec![F32]),
        SoftFloatOp::F32TruncI32S | SoftFloatOp::F32TruncI32U => (vec![F32], vec![I32]),
        SoftFloatOp::F64TruncI32S | SoftFloatOp::F64TruncI32U => (vec![F64], vec![I32]),
        SoftFloatOp::F32TruncI64S | SoftFloatOp::F32TruncI64U => (vec![F32], vec![I64]),
        SoftFloatOp::F64TruncI64S | SoftFloatOp::F64TruncI64U => (vec![F64], vec![I64]),
        SoftFloatOp::I32ToF32 | SoftFloatOp::Ui32ToF32 => (vec![I32], vec![F32]),
        SoftFloatOp::I64ToF32 | SoftFloatOp::Ui64ToF32 => (vec![I64], vec![F32]),
        SoftFloatOp::I32ToF64 | SoftFloatOp::Ui32ToF64 => (vec![I32], vec![F64]),
        SoftFloatOp::I64ToF64 | SoftFloatOp::Ui64ToF64 => (vec![I64], vec![F64]),
    }
}

type RewriteOutput = (Vec<u8>, InternalExportNames, bool, Vec<ActiveDataSegment>);

fn rewrite_mvp_bytes(
    wasm: &[u8],
    options: AntelopeModuleRewriter,
    uses_memory_grow: bool,
) -> Result<RewriteOutput, FrontendError> {
    let orig = decode_mvp_module_unchecked_host(wasm)?;
    let lib = if options.placement == SoftFloatPlacement::InModulePureWasm {
        Some(SoftFloatWasmLib::global()?)
    } else {
        None
    };

    // Track every existing export name so synthesized internal exports can NEVER collide.
    let mut taken_exports: BTreeSet<String> = orig.exports.iter().map(|e| e.name.clone()).collect();
    let mut internal_exports = InternalExportNames::default();

    // Collect distinct SoftFloat ops used across all contract function bodies.
    let mut used_ops_ordered = Vec::new();
    let mut used_ops_seen = 0u64;
    for body in &orig.bodies {
        for instr in &body.instructions {
            if let MvpInstr::Numeric(op) = *instr
                && let Some(sf_op) = opcode_to_softfloat(op)
            {
                let idx = SoftFloatOp::ALL
                    .iter()
                    .position(|&x| x == sf_op)
                    .expect("op in ALL");
                if (used_ops_seen & (1u64 << idx)) == 0 {
                    used_ops_seen |= 1u64 << idx;
                    used_ops_ordered.push(sf_op);
                }
            }
        }
    }

    // Track which original function indices are `env.*` host imports (for Q7 depth guards).
    let orig_imported_funcs = orig.imports.len() as u32;
    let mut env_imported_funcs: BTreeSet<u32> = BTreeSet::new();
    for (idx, imp) in orig.imports.iter().enumerate() {
        if imp.module == "env" {
            env_imported_funcs.insert(idx as u32);
        }
    }

    // Plan parameter spilling for any function type exceeding MAX_DIRECT_ENGINE_PARAMS (Fork #10).
    let orig_type_params: Vec<Vec<WasmValType>> =
        orig.types.iter().map(|t| t.params.clone()).collect();
    let mut narrowed_types: Vec<MvpFuncType> = orig.types.clone();
    let mut needed_spill_slots: BTreeSet<(usize, WasmValType)> = BTreeSet::new();
    for ty in &mut narrowed_types {
        if ty.params.len() > MAX_DIRECT_ENGINE_PARAMS {
            for (slot, &vt) in ty.params[MAX_DIRECT_ENGINE_PARAMS..].iter().enumerate() {
                needed_spill_slots.insert((slot, vt));
            }
            ty.params.truncate(MAX_DIRECT_ENGINE_PARAMS);
        }
    }

    let mut type_pool = TypeInterner::from_existing(narrowed_types);
    let mut globals = orig.globals.clone();

    let mut spill_globals_map = BTreeMap::new();
    for (slot, vt) in needed_spill_slots {
        let g_idx = globals.len() as u32;
        globals.push(MvpGlobal {
            val_type: vt,
            mutable: true,
            init: zero_const_expr(vt),
        });
        spill_globals_map.insert((slot, vt), g_idx);
    }
    let spill_plan = ParamSpillPlan {
        orig_type_params,
        spill_globals: spill_globals_map,
    };

    // Plan added imports: SoftFloat host calls (Approach A) + memory.grow/size (if active).
    let inline_bitwise = options.placement == SoftFloatPlacement::InModulePureWasm
        || options.inline_bitwise_in_host_mode;

    let mut added_imports: Vec<MvpFuncImport> = Vec::new();
    let mut op_target_func: HashMap<SoftFloatOp, u32> = HashMap::new();

    if options.placement == SoftFloatPlacement::HostCalls {
        for &op in &used_ops_ordered {
            if inline_bitwise && op.is_inline_bitwise() {
                continue;
            }
            let (params, results) = softfloat_wasm_sig(op);
            let ty_idx = type_pool.intern(params, results);
            let fn_idx = orig_imported_funcs + added_imports.len() as u32;
            added_imports.push(MvpFuncImport {
                module: INJECTED_MODULE_NAME.to_owned(),
                field: op.symbol_name().to_owned(),
                type_idx: ty_idx,
            });
            op_target_func.insert(op, fn_idx);
        }
    }

    let rewrite_mem = options.rewrite_memory_grow && uses_memory_grow && !orig.memories.is_empty();
    let (mem_grow_import_fn, mem_size_import_fn) = if rewrite_mem {
        let grow_ty = type_pool.intern(vec![WasmValType::I32], vec![WasmValType::I32]);
        let size_ty = type_pool.intern(vec![], vec![WasmValType::I32]);
        let grow_fn = orig_imported_funcs + added_imports.len() as u32;
        added_imports.push(MvpFuncImport {
            module: INJECTED_MODULE_NAME.to_owned(),
            field: MEMORY_GROW_IMPORT.to_owned(),
            type_idx: grow_ty,
        });
        let size_fn = orig_imported_funcs + added_imports.len() as u32;
        added_imports.push(MvpFuncImport {
            module: INJECTED_MODULE_NAME.to_owned(),
            field: MEMORY_SIZE_IMPORT.to_owned(),
            type_idx: size_ty,
        });
        (Some(grow_fn), Some(size_fn))
    } else {
        (None, None)
    };

    let added_import_count = added_imports.len() as u32;
    let remap_func = |orig_idx: u32| -> u32 {
        if orig_idx < orig_imported_funcs {
            orig_idx
        } else {
            orig_idx + added_import_count
        }
    };

    // Plan defined functions placed after original contract functions.
    let mut next_def_func =
        orig_imported_funcs + added_import_count + orig.func_type_indices.len() as u32;

    // Approach B: demand-driven pure-WASM SoftFloat helper closure + adapters.
    let mut injected_raw_lib_funcs: Vec<(u32, u32)> = Vec::new(); // (lib_fn_idx, module_ty_idx)
    let mut raw_lib_to_module_func: BTreeMap<u32, u32> = BTreeMap::new();
    let mut injected_adapted_ops: Vec<(SoftFloatOp, u32, u32)> = Vec::new(); // (op, raw_mod_fn, adapter_ty)

    if let Some(lib) = lib {
        let non_bitwise: Vec<SoftFloatOp> = used_ops_ordered
            .iter()
            .copied()
            .filter(|op| !op.is_inline_bitwise())
            .collect();
        if !non_bitwise.is_empty() {
            let closure = lib.reachable_closure(&non_bitwise);
            for lib_fn in closure {
                let lib_ty_idx = lib.module.func_type_indices[lib_fn as usize];
                let lib_ty = &lib.module.types[lib_ty_idx as usize];
                let mod_ty = type_pool.intern(lib_ty.params.clone(), lib_ty.results.clone());
                let assigned = next_def_func;
                next_def_func += 1;
                raw_lib_to_module_func.insert(lib_fn, assigned);
                injected_raw_lib_funcs.push((lib_fn, mod_ty));
            }
            for &op in &non_bitwise {
                let raw_mod_fn = raw_lib_to_module_func[&lib.op_exports[&op]];
                let (params, results) = softfloat_wasm_sig(op);
                let adapter_ty = type_pool.intern(params, results);
                let assigned = next_def_func;
                next_def_func += 1;
                op_target_func.insert(op, assigned);
                injected_adapted_ops.push((op, raw_mod_fn, adapter_ty));
            }
        }
    }

    // Q7 dynamic call-depth globals & helper exports (collision-free names!).
    let inject_call_depth = options.call_depth_policy.count_wasm_entries
        || options.call_depth_policy.count_env_host_calls;
    let (depth_cur_global, depth_max_global, set_depth_spec, get_depth_spec) = if inject_call_depth
    {
        let cur_g = globals.len() as u32;
        globals.push(MvpGlobal {
            val_type: WasmValType::I32,
            mutable: true,
            init: MvpConstExpr::I32(0),
        });
        let max_g = globals.len() as u32;
        globals.push(MvpGlobal {
            val_type: WasmValType::I32,
            mutable: true,
            init: MvpConstExpr::I32(options.default_max_call_depth as i32),
        });
        let set_ty = type_pool.intern(vec![WasmValType::I32], vec![]);
        let get_ty = type_pool.intern(vec![], vec![WasmValType::I32]);
        let set_fn = next_def_func;
        next_def_func += 1;
        let get_fn = next_def_func;
        next_def_func += 1;
        (cur_g, max_g, Some((set_fn, set_ty)), Some((get_fn, get_ty)))
    } else {
        (0, 0, None, None)
    };

    // Signed-negative `memory.grow` logical-bounds plan (collision-free names!).
    let mem_plan = if let (Some(grow_fn), Some(size_fn)) = (mem_grow_import_fn, mem_size_import_fn)
    {
        let initial_pages = orig.memories[0].initial;
        let initial_mem_bytes = i64::from(initial_pages) * 65_536;
        let mem_bytes_g = globals.len() as u32;
        globals.push(MvpGlobal {
            val_type: WasmValType::I64,
            mutable: true,
            init: MvpConstExpr::I64(initial_mem_bytes),
        });
        let shrunk_page_g = globals.len() as u32;
        globals.push(MvpGlobal {
            val_type: WasmValType::I32,
            mutable: true,
            init: MvpConstExpr::I32(-1),
        });
        let check_ty = type_pool.intern(
            vec![WasmValType::I32, WasmValType::I64],
            vec![WasmValType::I32],
        );
        let set_ty = type_pool.intern(vec![WasmValType::I64], vec![]);
        let get_ty = type_pool.intern(vec![], vec![WasmValType::I32]);
        let check_fn = next_def_func;
        next_def_func += 1;
        let set_fn = next_def_func;
        next_def_func += 1;
        let get_fn = next_def_func;
        next_def_func += 1;
        Some((
            MemRewritePlan {
                grow_import_fn: grow_fn,
                size_import_fn: size_fn,
                check_mem_fn: check_fn,
                mem_bytes_global: mem_bytes_g,
                shrunk_page_global: shrunk_page_g,
                set_mem_bytes_fn: set_fn,
                get_shrunk_page_fn: get_fn,
                initial_mem_bytes,
            },
            (check_ty, set_ty, get_ty),
        ))
    } else {
        None
    };

    // High-arity `call_indirect` exact original-signature guard (Audit #08 Fork #2):
    // When parameter spilling narrows >999-param types, distinct original signatures can
    // collide in downstream engines. Emit a pure-MVP runtime check on every `call_indirect`
    // comparing the populated table slot's canonical original signature ID against the
    // requested `call_indirect` signature ID (zero overhead when no spilled types exist).
    let uses_call_indirect = orig.bodies.iter().any(|body| {
        body.instructions
            .iter()
            .any(|instr| matches!(instr, MvpInstr::CallIndirect(_)))
    });
    let call_indirect_plan =
        if spill_plan.has_spilled_types() && !orig.tables.is_empty() && uses_call_indirect {
            let mut canon_map: HashMap<MvpFuncType, u32> = HashMap::with_capacity(orig.types.len());
            let mut orig_type_canon_ids = Vec::with_capacity(orig.types.len());
            let mut next_canon_id = 1u32;
            for ty in &orig.types {
                let id = *canon_map.entry(ty.clone()).or_insert_with(|| {
                    let assigned = next_canon_id;
                    next_canon_id += 1;
                    assigned
                });
                orig_type_canon_ids.push(id);
            }

            let table_len = orig.tables[0].initial;
            let mut slot_sigs: BTreeMap<u32, u32> = BTreeMap::new();
            for elem in &orig.elements {
                let base = elem.offset as u32;
                for (i, &orig_fidx) in elem.func_indices.iter().enumerate() {
                    let Ok(offset_i) = u32::try_from(i) else {
                        break;
                    };
                    let Some(slot) = base.checked_add(offset_i) else {
                        break;
                    };
                    if slot >= table_len {
                        break;
                    }
                    let ty_idx = orig_func_type_idx(&orig, orig_fidx);
                    slot_sigs.insert(slot, orig_type_canon_ids[ty_idx as usize]);
                }
            }

            let mut runs: Vec<TableSigRun> = Vec::new();
            for (slot, sig_id) in slot_sigs {
                if let Some(last) = runs.last_mut()
                    && last.end_incl.checked_add(1) == Some(slot)
                    && last.sig_id == sig_id
                {
                    last.end_incl = slot;
                } else {
                    runs.push(TableSigRun {
                        start: slot,
                        end_incl: slot,
                        sig_id,
                    });
                }
            }

            let bad_sig_g = globals.len() as u32;
            globals.push(MvpGlobal {
                val_type: WasmValType::I32,
                mutable: true,
                init: MvpConstExpr::I32(0),
            });
            let check_ty = type_pool.intern(
                vec![WasmValType::I32, WasmValType::I32],
                vec![WasmValType::I32],
            );
            let get_ty = type_pool.intern(vec![], vec![WasmValType::I32]);
            let check_fn = next_def_func;
            next_def_func += 1;
            let get_bad_sig_fn = next_def_func;
            next_def_func += 1;
            Some((
                CallIndirectSigPlan {
                    check_fn,
                    bad_sig_global: bad_sig_g,
                    get_bad_sig_fn,
                    orig_type_canon_ids,
                    runs,
                },
                (check_ty, get_ty),
            ))
        } else {
            None
        };

    // Synthesize `reset_globals() -> ()` whenever ANY mutable global exists (contract globals,
    // Fork #10 spill globals, Q7 depth globals, memory-shrink globals, or bad-sig global) so
    // engines reusing instances across `apply()` calls reset every mutable global in one call.
    let reset_globals_spec = if globals.iter().any(|g| g.mutable) {
        let reset_ty = type_pool.intern(vec![], vec![]);
        let reset_fn = next_def_func;
        next_def_func += 1;
        Some((reset_fn, reset_ty))
    } else {
        None
    };
    let _ = next_def_func;

    // Assemble imports, function types, exports, elements, data, and rewritten bodies.
    let mut new_imports = orig.imports.clone();
    new_imports.extend(added_imports);

    let mut new_func_types = orig.func_type_indices.clone();
    for &(_, mod_ty) in &injected_raw_lib_funcs {
        new_func_types.push(mod_ty);
    }
    for &(_, _, adapter_ty) in &injected_adapted_ops {
        new_func_types.push(adapter_ty);
    }
    if let (Some((_, set_ty)), Some((_, get_ty))) = (set_depth_spec, get_depth_spec) {
        new_func_types.push(set_ty);
        new_func_types.push(get_ty);
    }
    if let Some((_, (chk_ty, set_ty, get_ty))) = &mem_plan {
        new_func_types.push(*chk_ty);
        new_func_types.push(*set_ty);
        new_func_types.push(*get_ty);
    }
    if let Some((_, (ci_chk_ty, ci_get_ty))) = &call_indirect_plan {
        new_func_types.push(*ci_chk_ty);
        new_func_types.push(*ci_get_ty);
    }
    if let Some((_, reset_ty)) = reset_globals_spec {
        new_func_types.push(reset_ty);
    }

    // Remap contract exports + synthesize guaranteed collision-free internal exports (Fork #5).
    let mut new_exports: Vec<MvpExport> = orig
        .exports
        .iter()
        .map(|e| MvpExport {
            name: e.name.clone(),
            kind: e.kind,
            index: if e.kind == MvpExportKind::Func {
                remap_func(e.index)
            } else {
                e.index
            },
        })
        .collect();

    if !orig.memories.is_empty() {
        let name = allocate_fresh_export(&mut taken_exports, "__antelope_internal_mem");
        new_exports.push(MvpExport {
            name: name.clone(),
            kind: MvpExportKind::Memory,
            index: 0,
        });
        internal_exports.memory = Some(name);
    }

    if let (Some((set_fn, _)), Some((get_fn, _))) = (set_depth_spec, get_depth_spec) {
        let set_name = allocate_fresh_export(&mut taken_exports, "__antelope_internal_set_depth");
        let get_name = allocate_fresh_export(&mut taken_exports, "__antelope_internal_get_depth");
        let cur_name = allocate_fresh_export(&mut taken_exports, "__antelope_internal_depth_cur");
        new_exports.push(MvpExport {
            name: set_name.clone(),
            kind: MvpExportKind::Func,
            index: set_fn,
        });
        new_exports.push(MvpExport {
            name: get_name.clone(),
            kind: MvpExportKind::Func,
            index: get_fn,
        });
        new_exports.push(MvpExport {
            name: cur_name.clone(),
            kind: MvpExportKind::Global,
            index: depth_cur_global,
        });
        internal_exports.set_max_depth = Some(set_name);
        internal_exports.get_depth = Some(get_name);
        internal_exports.depth_cur_global = Some(cur_name);
    }

    if let Some((ref mp, _)) = mem_plan {
        let set_name =
            allocate_fresh_export(&mut taken_exports, "__antelope_internal_set_mem_bytes");
        let get_name =
            allocate_fresh_export(&mut taken_exports, "__antelope_internal_get_shrunk_page");
        let glob_name = allocate_fresh_export(&mut taken_exports, "__antelope_internal_mem_bytes");
        new_exports.push(MvpExport {
            name: set_name.clone(),
            kind: MvpExportKind::Func,
            index: mp.set_mem_bytes_fn,
        });
        new_exports.push(MvpExport {
            name: get_name.clone(),
            kind: MvpExportKind::Func,
            index: mp.get_shrunk_page_fn,
        });
        new_exports.push(MvpExport {
            name: glob_name.clone(),
            kind: MvpExportKind::Global,
            index: mp.mem_bytes_global,
        });
        internal_exports.set_mem_bytes = Some(set_name);
        internal_exports.get_shrunk_page = Some(get_name);
        internal_exports.mem_bytes_global = Some(glob_name);
    }

    if let Some((ref ci, _)) = call_indirect_plan {
        let get_name = allocate_fresh_export(&mut taken_exports, "__antelope_internal_get_bad_sig");
        new_exports.push(MvpExport {
            name: get_name.clone(),
            kind: MvpExportKind::Func,
            index: ci.get_bad_sig_fn,
        });
        internal_exports.get_bad_sig = Some(get_name);
    }

    if let Some((reset_fn, _)) = reset_globals_spec {
        let reset_name =
            allocate_fresh_export(&mut taken_exports, "__antelope_internal_reset_globals");
        new_exports.push(MvpExport {
            name: reset_name.clone(),
            kind: MvpExportKind::Func,
            index: reset_fn,
        });
        internal_exports.reset_globals = Some(reset_name);
    }

    let has_start = orig.start.is_some();
    let new_start = orig.start.map(remap_func);

    let initial_data_segments: Vec<ActiveDataSegment> = orig
        .data
        .iter()
        .map(|seg| ActiveDataSegment {
            offset: seg.offset as u32,
            bytes: seg.bytes.clone(),
        })
        .collect();

    let new_elements = orig
        .elements
        .iter()
        .map(|el| crate::validator::MvpElemSegment {
            table_idx: el.table_idx,
            offset: el.offset,
            func_indices: el.func_indices.iter().map(|&f| remap_func(f)).collect(),
        })
        .collect();

    // Chunk active data segments > 512 KiB so downstream engines (wasmi 1 MB cap) never reject
    // legal Antelope modules with large data segments (Fork #10).
    let mut new_data = Vec::with_capacity(orig.data.len());
    for seg in &orig.data {
        if seg.bytes.len() <= MAX_ENGINE_DATA_SEGMENT_BYTES {
            new_data.push(seg.clone());
        } else {
            for (chunk_idx, chunk) in seg.bytes.chunks(MAX_ENGINE_DATA_SEGMENT_BYTES).enumerate() {
                let delta = (chunk_idx * MAX_ENGINE_DATA_SEGMENT_BYTES) as i32;
                new_data.push(MvpDataSegment {
                    memory_idx: seg.memory_idx,
                    offset: seg.offset.wrapping_add(delta),
                    bytes: chunk.to_vec(),
                });
            }
        }
    }

    // Rewrite every contract-defined function body.
    let mut new_bodies = Vec::with_capacity(new_func_types.len());
    let mem_plan_ref = mem_plan.as_ref().map(|(mp, _)| mp);
    let ci_plan_ref = call_indirect_plan.as_ref().map(|(ci, _)| ci);
    for (def_idx, orig_body) in orig.bodies.iter().enumerate() {
        let orig_ty_idx = orig.func_type_indices[def_idx];
        let body = rewrite_contract_body(
            orig_body,
            orig_ty_idx,
            &orig,
            &spill_plan,
            &remap_func,
            &env_imported_funcs,
            &op_target_func,
            inline_bitwise,
            options,
            depth_cur_global,
            depth_max_global,
            mem_plan_ref,
            ci_plan_ref,
        );
        new_bodies.push(body);
    }

    // Append raw embedded SoftFloat helper bodies (Approach B, exempt from Q7 depth counting).
    if let Some(lib) = lib {
        for &(lib_fn, _) in &injected_raw_lib_funcs {
            let orig_lib_body = &lib.module.bodies[lib_fn as usize];
            let remapped_instrs = orig_lib_body
                .instructions
                .iter()
                .map(|instr| match *instr {
                    MvpInstr::Call(callee) => MvpInstr::Call(raw_lib_to_module_func[&callee]),
                    ref other => other.clone(),
                })
                .collect();
            new_bodies.push(MvpFuncBody {
                local_runs: orig_lib_body.local_runs.clone(),
                instructions: remapped_instrs,
            });
        }
        for &(op, raw_mod_fn, _) in &injected_adapted_ops {
            new_bodies.push(build_softfloat_adapter_body(op, raw_mod_fn));
        }
    }

    // Append Q7 depth setter/getter bodies.
    if inject_call_depth {
        new_bodies.push(MvpFuncBody {
            local_runs: Vec::new(),
            instructions: vec![
                MvpInstr::LocalGet(0),
                MvpInstr::GlobalSet(depth_max_global),
                MvpInstr::I32Const(0),
                MvpInstr::GlobalSet(depth_cur_global),
                MvpInstr::End,
            ],
        });
        new_bodies.push(MvpFuncBody {
            local_runs: Vec::new(),
            instructions: vec![MvpInstr::GlobalGet(depth_cur_global), MvpInstr::End],
        });
    }

    // Append memory-shrink helper bodies.
    if let Some(mp) = mem_plan_ref {
        // check_mem(addr: i32, access_end: i64) -> i32
        new_bodies.push(MvpFuncBody {
            local_runs: vec![(1, WasmValType::I64)],
            instructions: vec![
                MvpInstr::LocalGet(0),
                MvpInstr::Numeric(0xAD), // i64.extend_i32_u
                MvpInstr::LocalGet(1),
                MvpInstr::Numeric(0x7C), // i64.add
                MvpInstr::LocalTee(2),
                MvpInstr::GlobalGet(mp.mem_bytes_global),
                MvpInstr::Numeric(0x56), // i64.gt_u
                MvpInstr::If(None),
                MvpInstr::LocalGet(2),
                MvpInstr::I64Const(1),
                MvpInstr::Numeric(0x7D), // i64.sub
                MvpInstr::I64Const(16),
                MvpInstr::Numeric(0x88), // i64.shr_u
                MvpInstr::Numeric(0xA7), // i32.wrap_i64
                MvpInstr::GlobalSet(mp.shrunk_page_global),
                MvpInstr::Unreachable,
                MvpInstr::End,
                MvpInstr::LocalGet(0),
                MvpInstr::End,
            ],
        });
        // set_mem_bytes(byte_len: i64) -> ()
        new_bodies.push(MvpFuncBody {
            local_runs: Vec::new(),
            instructions: vec![
                MvpInstr::LocalGet(0),
                MvpInstr::GlobalSet(mp.mem_bytes_global),
                MvpInstr::I32Const(-1),
                MvpInstr::GlobalSet(mp.shrunk_page_global),
                MvpInstr::End,
            ],
        });
        // get_shrunk_page() -> i32
        new_bodies.push(MvpFuncBody {
            local_runs: Vec::new(),
            instructions: vec![MvpInstr::GlobalGet(mp.shrunk_page_global), MvpInstr::End],
        });
        let _ = mp.initial_mem_bytes;
    }

    // Append high-arity `call_indirect` original-signature check helpers (exempt from Q7).
    if let Some(ci) = ci_plan_ref {
        // check_call_indirect(table_idx: i32, expected_sig: i32) -> i32
        let mut check_instrs = Vec::new();
        emit_table_sig_lookup(&mut check_instrs, &ci.runs);
        check_instrs.push(MvpInstr::LocalTee(2));
        check_instrs.push(MvpInstr::If(None));
        check_instrs.push(MvpInstr::LocalGet(2));
        check_instrs.push(MvpInstr::LocalGet(1));
        check_instrs.push(MvpInstr::Numeric(0x47)); // i32.ne
        check_instrs.push(MvpInstr::If(None));
        check_instrs.push(MvpInstr::I32Const(1));
        check_instrs.push(MvpInstr::GlobalSet(ci.bad_sig_global));
        check_instrs.push(MvpInstr::Unreachable);
        check_instrs.push(MvpInstr::End);
        check_instrs.push(MvpInstr::End);
        check_instrs.push(MvpInstr::LocalGet(0));
        check_instrs.push(MvpInstr::End);
        new_bodies.push(MvpFuncBody {
            local_runs: vec![(1, WasmValType::I32)],
            instructions: check_instrs,
        });
        // get_bad_sig() -> i32
        new_bodies.push(MvpFuncBody {
            local_runs: Vec::new(),
            instructions: vec![MvpInstr::GlobalGet(ci.bad_sig_global), MvpInstr::End],
        });
    }

    // Append `reset_globals() -> ()` helper body (exempt from Q7 depth counting).
    if reset_globals_spec.is_some() {
        let mut instrs = Vec::with_capacity(globals.len() * 2 + 1);
        for (idx, g) in globals.iter().enumerate() {
            if !g.mutable {
                continue;
            }
            match g.init {
                MvpConstExpr::I32(v) => instrs.push(MvpInstr::I32Const(v)),
                MvpConstExpr::I64(v) => instrs.push(MvpInstr::I64Const(v)),
                MvpConstExpr::F32(bits) => instrs.push(MvpInstr::F32Const(bits)),
                MvpConstExpr::F64(bits) => instrs.push(MvpInstr::F64Const(bits)),
            }
            instrs.push(MvpInstr::GlobalSet(idx as u32));
        }
        instrs.push(MvpInstr::End);
        new_bodies.push(MvpFuncBody {
            local_runs: Vec::new(),
            instructions: instrs,
        });
    }

    debug_assert_eq!(new_func_types.len(), new_bodies.len());

    let rewritten_mod = MvpModule {
        types: type_pool.types,
        imports: new_imports,
        func_type_indices: new_func_types,
        tables: orig.tables,
        memories: orig.memories,
        globals,
        exports: new_exports,
        start: new_start,
        elements: new_elements,
        bodies: new_bodies,
        data: new_data,
    };

    Ok((
        encode_mvp_module(&rewritten_mod),
        internal_exports,
        has_start,
        initial_data_segments,
    ))
}

const fn zero_const_expr(ty: WasmValType) -> MvpConstExpr {
    match ty {
        WasmValType::I32 => MvpConstExpr::I32(0),
        WasmValType::I64 => MvpConstExpr::I64(0),
        WasmValType::F32 => MvpConstExpr::F32(0),
        WasmValType::F64 => MvpConstExpr::F64(0),
    }
}

fn orig_func_type_idx(orig: &MvpModule, orig_func_idx: u32) -> u32 {
    let idx = orig_func_idx as usize;
    if idx < orig.imports.len() {
        orig.imports[idx].type_idx
    } else {
        orig.func_type_indices[idx - orig.imports.len()]
    }
}

/// Emits a balanced O(log R) binary-search pure-MVP lookup pushing the canonical
/// non-zero signature ID (`1..`) for table-0 slot `local 0` (or `0` when uninitialized / OOB).
fn emit_table_sig_lookup(out: &mut Vec<MvpInstr>, runs: &[TableSigRun]) {
    match runs {
        [] => {
            out.push(MvpInstr::I32Const(0));
        }
        [run] => {
            if run.start == run.end_incl {
                out.push(MvpInstr::LocalGet(0));
                out.push(MvpInstr::I32Const(run.start as i32));
                out.push(MvpInstr::Numeric(0x46)); // i32.eq
            } else if run.start == 0 {
                out.push(MvpInstr::LocalGet(0));
                out.push(MvpInstr::I32Const(run.end_incl as i32));
                out.push(MvpInstr::Numeric(0x4D)); // i32.le_u
            } else {
                out.push(MvpInstr::LocalGet(0));
                out.push(MvpInstr::I32Const(run.start as i32));
                out.push(MvpInstr::Numeric(0x4F)); // i32.ge_u
                out.push(MvpInstr::LocalGet(0));
                out.push(MvpInstr::I32Const(run.end_incl as i32));
                out.push(MvpInstr::Numeric(0x4D)); // i32.le_u
                out.push(MvpInstr::Numeric(0x71)); // i32.and
            }
            out.push(MvpInstr::If(Some(WasmValType::I32)));
            out.push(MvpInstr::I32Const(run.sig_id as i32));
            out.push(MvpInstr::Else);
            out.push(MvpInstr::I32Const(0));
            out.push(MvpInstr::End);
        }
        _ => {
            let mid = runs.len() / 2;
            let split = runs[mid].start;
            out.push(MvpInstr::LocalGet(0));
            out.push(MvpInstr::I32Const(split as i32));
            out.push(MvpInstr::Numeric(0x49)); // i32.lt_u
            out.push(MvpInstr::If(Some(WasmValType::I32)));
            emit_table_sig_lookup(out, &runs[..mid]);
            out.push(MvpInstr::Else);
            emit_table_sig_lookup(out, &runs[mid..]);
            out.push(MvpInstr::End);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn rewrite_contract_body(
    orig_body: &MvpFuncBody,
    orig_ty_idx: u32,
    orig_module: &MvpModule,
    spill_plan: &ParamSpillPlan,
    remap_func: &dyn Fn(u32) -> u32,
    env_imported_funcs: &BTreeSet<u32>,
    op_target_func: &HashMap<SoftFloatOp, u32>,
    inline_bitwise: bool,
    options: AntelopeModuleRewriter,
    depth_cur_global: u32,
    depth_max_global: u32,
    mem_plan: Option<&MemRewritePlan>,
    call_indirect_plan: Option<&CallIndirectSigPlan>,
) -> MvpFuncBody {
    let orig_ty = &orig_module.types[orig_ty_idx as usize];
    let result_type = orig_ty.results.first().copied();
    let spilled_params = spill_plan.excess_params_for_type(orig_ty_idx);

    // Prepend spilled parameters as the FIRST non-parameter locals so ALL original local
    // indices `0..total_locals` remain 100% invariant!
    let mut local_runs: Vec<(u32, WasmValType)> = Vec::new();
    for &vt in spilled_params {
        if let Some(last) = local_runs.last_mut()
            && last.1 == vt
        {
            last.0 += 1;
        } else {
            local_runs.push((1, vt));
        }
    }
    local_runs.extend_from_slice(&orig_body.local_runs);

    let mut total_locals = orig_ty.params.len() as u32;
    for &(cnt, _) in &orig_body.local_runs {
        total_locals += cnt;
    }

    // Pre-scan for scratch locals needed by inline copysign, memory-shrink stores, or
    // `call_indirect` with >999 params.
    let mut need_tmp_i32 = false;
    let mut need_tmp_i64 = false;
    let mut need_tmp_f32 = false;
    let mut need_tmp_f64 = false;
    for instr in &orig_body.instructions {
        match *instr {
            MvpInstr::Numeric(0x98) if inline_bitwise => need_tmp_i32 = true, // f32.copysign
            MvpInstr::Numeric(0xA6) if inline_bitwise => need_tmp_i64 = true, // f64.copysign
            MvpInstr::CallIndirect(ty_idx)
                if spill_plan.has_spilled_types()
                    && !spill_plan.excess_params_for_type(ty_idx).is_empty() =>
            {
                need_tmp_i32 = true;
            }
            ref other if mem_plan.is_some() => {
                if let Some((_, _, vty)) = store_access_spec(other) {
                    match vty {
                        WasmValType::I32 => need_tmp_i32 = true,
                        WasmValType::I64 => need_tmp_i64 = true,
                        WasmValType::F32 => need_tmp_f32 = true,
                        WasmValType::F64 => need_tmp_f64 = true,
                    }
                }
            }
            _ => {}
        }
    }

    let mut alloc_tmp = |needed: bool, ty: WasmValType| -> Option<u32> {
        if needed {
            let idx = total_locals;
            local_runs.push((1, ty));
            total_locals += 1;
            Some(idx)
        } else {
            None
        }
    };
    let tmp_i32_local = alloc_tmp(need_tmp_i32, WasmValType::I32);
    let tmp_i64_local = alloc_tmp(need_tmp_i64, WasmValType::I64);
    let tmp_f32_local = alloc_tmp(need_tmp_f32, WasmValType::F32);
    let tmp_f64_local = alloc_tmp(need_tmp_f64, WasmValType::F64);

    let mut out = Vec::with_capacity(orig_body.instructions.len() + 16);

    // Materialize spilled parameters into locals `999..P` immediately on entry (re-entrancy safe).
    for (slot, &vt) in spilled_params.iter().enumerate() {
        let g = spill_plan.spill_global(slot, vt);
        out.push(MvpInstr::GlobalGet(g));
        out.push(MvpInstr::LocalSet((MAX_DIRECT_ENGINE_PARAMS + slot) as u32));
    }

    let count_entries = options.call_depth_policy.count_wasm_entries;
    let count_host_calls = options.call_depth_policy.count_env_host_calls;

    if count_entries {
        out.push(MvpInstr::GlobalGet(depth_cur_global));
        out.push(MvpInstr::I32Const(1));
        out.push(MvpInstr::Numeric(0x6A)); // i32.add
        out.push(MvpInstr::GlobalSet(depth_cur_global));
        out.push(MvpInstr::GlobalGet(depth_cur_global));
        out.push(MvpInstr::GlobalGet(depth_max_global));
        out.push(MvpInstr::Numeric(0x4B)); // i32.gt_u
        out.push(MvpInstr::If(None));
        out.push(MvpInstr::Unreachable);
        out.push(MvpInstr::End);
        out.push(MvpInstr::Block(result_type));
    }

    let mut block_depth: u32 = 0;

    for instr in &orig_body.instructions {
        // Strip dead `nop`s (100% semantics-preserving in MVP 1.0, reduces bloated bodies).
        if matches!(instr, MvpInstr::Nop) {
            continue;
        }

        // 1. Float operator lowering (exempt from Q7 call-depth counting).
        if let MvpInstr::Numeric(op) = *instr
            && let Some(sf_op) = opcode_to_softfloat(op)
        {
            if inline_bitwise && sf_op.is_inline_bitwise() {
                emit_inline_bitwise_op(&mut out, sf_op, tmp_i32_local, tmp_i64_local);
            } else {
                out.push(MvpInstr::Call(op_target_func[&sf_op]));
            }
            continue;
        }

        // 2. Signed-negative `memory.grow` / `memory.size` and logical-bounds rewriting.
        if let Some(mp) = mem_plan {
            match *instr {
                MvpInstr::MemoryGrow => {
                    out.push(MvpInstr::Call(mp.grow_import_fn));
                    continue;
                }
                MvpInstr::MemorySize => {
                    out.push(MvpInstr::Call(mp.size_import_fn));
                    continue;
                }
                _ => {}
            }
            if let Some((offset, width)) = load_access_width(instr) {
                out.push(MvpInstr::I64Const((offset + width) as i64));
                out.push(MvpInstr::Call(mp.check_mem_fn));
                out.push(instr.clone());
                continue;
            }
            if let Some((offset, width, vty)) = store_access_spec(instr) {
                let tmp = match vty {
                    WasmValType::I32 => tmp_i32_local.expect("tmp_i32"),
                    WasmValType::I64 => tmp_i64_local.expect("tmp_i64"),
                    WasmValType::F32 => tmp_f32_local.expect("tmp_f32"),
                    WasmValType::F64 => tmp_f64_local.expect("tmp_f64"),
                };
                out.push(MvpInstr::LocalSet(tmp));
                out.push(MvpInstr::I64Const((offset + width) as i64));
                out.push(MvpInstr::Call(mp.check_mem_fn));
                out.push(MvpInstr::LocalGet(tmp));
                out.push(instr.clone());
                continue;
            }
        }

        // 3. Control flow & calls (including Q7 `env.*` guards and >999-param spilling).
        match *instr {
            MvpInstr::Block(_) | MvpInstr::Loop(_) | MvpInstr::If(_) => {
                block_depth += 1;
                out.push(instr.clone());
            }
            MvpInstr::End => {
                if block_depth == 0 {
                    if count_entries {
                        out.push(MvpInstr::End);
                        emit_depth_decrement(&mut out, depth_cur_global);
                    }
                    out.push(MvpInstr::End);
                } else {
                    block_depth -= 1;
                    out.push(MvpInstr::End);
                }
            }
            MvpInstr::Return => {
                if count_entries {
                    emit_depth_decrement(&mut out, depth_cur_global);
                }
                out.push(MvpInstr::Return);
            }
            MvpInstr::Call(orig_target) => {
                if count_host_calls && env_imported_funcs.contains(&orig_target) {
                    out.push(MvpInstr::GlobalGet(depth_cur_global));
                    out.push(MvpInstr::GlobalGet(depth_max_global));
                    out.push(MvpInstr::Numeric(0x4F)); // i32.ge_u
                    out.push(MvpInstr::If(None));
                    out.push(MvpInstr::GlobalGet(depth_max_global));
                    out.push(MvpInstr::I32Const(1));
                    out.push(MvpInstr::Numeric(0x6A)); // i32.add
                    out.push(MvpInstr::GlobalSet(depth_cur_global));
                    out.push(MvpInstr::Unreachable);
                    out.push(MvpInstr::End);
                }
                if spill_plan.has_spilled_types() {
                    let callee_ty_idx = orig_func_type_idx(orig_module, orig_target);
                    let excess = spill_plan.excess_params_for_type(callee_ty_idx);
                    for (slot, &vt) in excess.iter().enumerate().rev() {
                        out.push(MvpInstr::GlobalSet(spill_plan.spill_global(slot, vt)));
                    }
                }
                out.push(MvpInstr::Call(remap_func(orig_target)));
            }
            MvpInstr::CallIndirect(orig_ty_idx) => {
                if let Some(ci) = call_indirect_plan {
                    let expected_sig = ci.orig_type_canon_ids[orig_ty_idx as usize] as i32;
                    out.push(MvpInstr::I32Const(expected_sig));
                    out.push(MvpInstr::Call(ci.check_fn));
                }
                if spill_plan.has_spilled_types() {
                    let excess = spill_plan.excess_params_for_type(orig_ty_idx);
                    if !excess.is_empty() {
                        let tmp = tmp_i32_local.expect("tmp_i32 for call_indirect");
                        out.push(MvpInstr::LocalSet(tmp));
                        for (slot, &vt) in excess.iter().enumerate().rev() {
                            out.push(MvpInstr::GlobalSet(spill_plan.spill_global(slot, vt)));
                        }
                        out.push(MvpInstr::LocalGet(tmp));
                    }
                }
                out.push(MvpInstr::CallIndirect(orig_ty_idx));
            }
            _ => out.push(instr.clone()),
        }
    }

    MvpFuncBody {
        local_runs,
        instructions: out,
    }
}

fn emit_depth_decrement(out: &mut Vec<MvpInstr>, depth_cur_global: u32) {
    out.push(MvpInstr::GlobalGet(depth_cur_global));
    out.push(MvpInstr::I32Const(1));
    out.push(MvpInstr::Numeric(0x6B)); // i32.sub
    out.push(MvpInstr::GlobalSet(depth_cur_global));
}

fn load_access_width(instr: &MvpInstr) -> Option<(u64, u64)> {
    match *instr {
        MvpInstr::I32Load(MvpMemArg { offset, .. })
        | MvpInstr::F32Load(MvpMemArg { offset, .. }) => Some((u64::from(offset), 4)),
        MvpInstr::I64Load(MvpMemArg { offset, .. })
        | MvpInstr::F64Load(MvpMemArg { offset, .. }) => Some((u64::from(offset), 8)),
        MvpInstr::I32Load8S(MvpMemArg { offset, .. })
        | MvpInstr::I32Load8U(MvpMemArg { offset, .. })
        | MvpInstr::I64Load8S(MvpMemArg { offset, .. })
        | MvpInstr::I64Load8U(MvpMemArg { offset, .. }) => Some((u64::from(offset), 1)),
        MvpInstr::I32Load16S(MvpMemArg { offset, .. })
        | MvpInstr::I32Load16U(MvpMemArg { offset, .. })
        | MvpInstr::I64Load16S(MvpMemArg { offset, .. })
        | MvpInstr::I64Load16U(MvpMemArg { offset, .. }) => Some((u64::from(offset), 2)),
        MvpInstr::I64Load32S(MvpMemArg { offset, .. })
        | MvpInstr::I64Load32U(MvpMemArg { offset, .. }) => Some((u64::from(offset), 4)),
        _ => None,
    }
}

fn store_access_spec(instr: &MvpInstr) -> Option<(u64, u64, WasmValType)> {
    match *instr {
        MvpInstr::I32Store(MvpMemArg { offset, .. }) => {
            Some((u64::from(offset), 4, WasmValType::I32))
        }
        MvpInstr::I64Store(MvpMemArg { offset, .. }) => {
            Some((u64::from(offset), 8, WasmValType::I64))
        }
        MvpInstr::F32Store(MvpMemArg { offset, .. }) => {
            Some((u64::from(offset), 4, WasmValType::F32))
        }
        MvpInstr::F64Store(MvpMemArg { offset, .. }) => {
            Some((u64::from(offset), 8, WasmValType::F64))
        }
        MvpInstr::I32Store8(MvpMemArg { offset, .. }) => {
            Some((u64::from(offset), 1, WasmValType::I32))
        }
        MvpInstr::I32Store16(MvpMemArg { offset, .. }) => {
            Some((u64::from(offset), 2, WasmValType::I32))
        }
        MvpInstr::I64Store8(MvpMemArg { offset, .. }) => {
            Some((u64::from(offset), 1, WasmValType::I64))
        }
        MvpInstr::I64Store16(MvpMemArg { offset, .. }) => {
            Some((u64::from(offset), 2, WasmValType::I64))
        }
        MvpInstr::I64Store32(MvpMemArg { offset, .. }) => {
            Some((u64::from(offset), 4, WasmValType::I64))
        }
        _ => None,
    }
}

/// Emits pure integer bitwise instructions for the 6 IEEE-754 sign-bit operations
/// (`f32/f64.{abs,neg,copysign}`) without quieting signaling NaNs.
fn emit_inline_bitwise_op(
    out: &mut Vec<MvpInstr>,
    op: SoftFloatOp,
    tmp_i32: Option<u32>,
    tmp_i64: Option<u32>,
) {
    match op {
        SoftFloatOp::F32Abs => {
            out.push(MvpInstr::Numeric(0xBC)); // i32.reinterpret_f32
            out.push(MvpInstr::I32Const(0x7FFF_FFFF));
            out.push(MvpInstr::Numeric(0x71)); // i32.and
            out.push(MvpInstr::Numeric(0xBE)); // f32.reinterpret_i32
        }
        SoftFloatOp::F32Neg => {
            out.push(MvpInstr::Numeric(0xBC));
            out.push(MvpInstr::I32Const(0x8000_0000u32 as i32));
            out.push(MvpInstr::Numeric(0x73)); // i32.xor
            out.push(MvpInstr::Numeric(0xBE));
        }
        SoftFloatOp::F32Copysign => {
            let tmp = tmp_i32.expect("tmp_i32");
            out.push(MvpInstr::Numeric(0xBC));
            out.push(MvpInstr::I32Const(0x8000_0000u32 as i32));
            out.push(MvpInstr::Numeric(0x71));
            out.push(MvpInstr::LocalSet(tmp));
            out.push(MvpInstr::Numeric(0xBC));
            out.push(MvpInstr::I32Const(0x7FFF_FFFF));
            out.push(MvpInstr::Numeric(0x71));
            out.push(MvpInstr::LocalGet(tmp));
            out.push(MvpInstr::Numeric(0x72)); // i32.or
            out.push(MvpInstr::Numeric(0xBE));
        }
        SoftFloatOp::F64Abs => {
            out.push(MvpInstr::Numeric(0xBD)); // i64.reinterpret_f64
            out.push(MvpInstr::I64Const(0x7FFF_FFFF_FFFF_FFFF));
            out.push(MvpInstr::Numeric(0x83)); // i64.and
            out.push(MvpInstr::Numeric(0xBF)); // f64.reinterpret_i64
        }
        SoftFloatOp::F64Neg => {
            out.push(MvpInstr::Numeric(0xBD));
            out.push(MvpInstr::I64Const(0x8000_0000_0000_0000u64 as i64));
            out.push(MvpInstr::Numeric(0x85)); // i64.xor
            out.push(MvpInstr::Numeric(0xBF));
        }
        SoftFloatOp::F64Copysign => {
            let tmp = tmp_i64.expect("tmp_i64");
            out.push(MvpInstr::Numeric(0xBD));
            out.push(MvpInstr::I64Const(0x8000_0000_0000_0000u64 as i64));
            out.push(MvpInstr::Numeric(0x83));
            out.push(MvpInstr::LocalSet(tmp));
            out.push(MvpInstr::Numeric(0xBD));
            out.push(MvpInstr::I64Const(0x7FFF_FFFF_FFFF_FFFF));
            out.push(MvpInstr::Numeric(0x83));
            out.push(MvpInstr::LocalGet(tmp));
            out.push(MvpInstr::Numeric(0x84)); // i64.or
            out.push(MvpInstr::Numeric(0xBF));
        }
        _ => unreachable!("non-bitwise op passed to emit_inline_bitwise_op"),
    }
}

/// Builds the thin `f32`/`f64` <-> bit-integer adapter calling an embedded pure-WASM
/// `antelope-softfloat` helper (Approach B).
fn build_softfloat_adapter_body(op: SoftFloatOp, raw_fn: u32) -> MvpFuncBody {
    let (params, results) = softfloat_wasm_sig(op);
    let mut out = Vec::new();
    for (idx, &p) in params.iter().enumerate() {
        out.push(MvpInstr::LocalGet(idx as u32));
        match p {
            WasmValType::F32 => out.push(MvpInstr::Numeric(0xBC)), // i32.reinterpret_f32
            WasmValType::F64 => out.push(MvpInstr::Numeric(0xBD)), // i64.reinterpret_f64
            WasmValType::I32 | WasmValType::I64 => {}
        }
    }
    out.push(MvpInstr::Call(raw_fn));
    if let Some(&r) = results.first() {
        match r {
            WasmValType::F32 => out.push(MvpInstr::Numeric(0xBE)), // f32.reinterpret_i32
            WasmValType::F64 => out.push(MvpInstr::Numeric(0xBF)), // f64.reinterpret_i64
            WasmValType::I32 | WasmValType::I64 => {}
        }
    }
    out.push(MvpInstr::End);
    MvpFuncBody {
        local_runs: Vec::new(),
        instructions: out,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_softfloat_placement_is_in_module_pure_wasm() {
        assert_eq!(
            SoftFloatPlacement::default(),
            SoftFloatPlacement::InModulePureWasm
        );
    }

    #[test]
    fn legacy_call_depth_policy_encodes_q7_invariants() {
        let policy = CallDepthPolicy::default();
        assert!(policy.count_wasm_entries);
        assert!(policy.count_env_host_calls);
        assert!(!policy.count_injected_softfloat_calls);
        assert!(policy.dynamic_limit_per_apply);
    }

    #[test]
    fn embedded_softfloat_wasm_parses_all_58_exports() {
        let lib = SoftFloatWasmLib::global().expect("embedded softfloat wasm parses cleanly");
        assert_eq!(lib.op_exports.len(), 58);
        assert!(EMBEDDED_SOFTFLOAT_WASM.len() > 4_000);
    }
}
