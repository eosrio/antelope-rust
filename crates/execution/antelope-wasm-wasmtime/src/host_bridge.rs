//! Wasmtime runtime execution engine internals:
//! - Statically typed `Linker::func_wrap` host bindings for hot Antelope `env.*` signatures
//!   (minimizing host-call boundary overhead per `phase0-cpu-profile-targets.md` §3) with
//!   generic `Linker::func_new` fallback for rare arities/types.
//! - Reusable pooled `wasmtime::Store` + `Instance` + `Memory` with clean-slate resets
//!   (`mem.fill(0)`, active `initial_data_segments` replay, `reset_globals()`, dynamic
//!   `set_max_depth()`, discard on positive `memory.grow`, fresh instantiation on `start`).
//! - Dynamic per-invocation `max_pages` enforcement via [`ResourceLimiter`].
//! - Exact consensus trap normalization matching `WasmiEngine` 1-for-1 (Q7 `CallDepthExceeded`,
//!   `eosio_exit`, Fork #2 `IndirectCallTypeMismatch`, epoch `DeadlineExceeded`).

use std::sync::Arc;
use std::time::Instant;

use antelope_wasm_engine::{
    ApplyInvocation, EngineError, ExecutionOutcome, HostContext, IntrinsicId, TrapKind,
};
use antelope_wasm_frontend::InternalExportNames;
use wasmtime::{
    Caller, Engine, Error as WasmtimeError, Extern, FuncType, Global, Instance, InstancePre,
    Linker, Memory, Module, ModuleExport, PoolConcurrencyLimitError, ResourceLimiter, Store, Trap,
    TypedFunc, UpdateDeadline, Val, ValType,
};

use crate::epoch::{EpochDriver, EpochGuard, ticks_left};
use crate::scoped_host::{HasScopedHostSlot, ScopedHostSlot, with_scoped_host};
use crate::softfloat_host::{InjectedWasmtimeState, register_injected_import};

pub(crate) const WASM_PAGE_BYTES: usize = 65_536;
const SETUP_EPOCH_TICKS: u64 = 10_000;
const MAX_INLINE_HOST_ARGS: usize = 16;
/// Maximum backing linear-memory pages (`64 * 64 KiB = 4 MiB`) kept in the reusable
/// `CachedInstance` pool after positive `memory.grow` (CDT `sbrk` / `std::vector` heap growth).
/// Instances that stay within this cap are recycled with zero `mmap`/`munmap`/instantiation cost
/// while resetting logical page bounds (`logical_pages` & `$mem_bytes`) back to `init_pages`.
const MAX_REUSABLE_BACKING_PAGES: u32 = 64;

#[derive(Clone, Debug)]
pub(crate) struct PreparedDataSegment {
    pub offset: usize,
    pub bytes: Box<[u8]>,
}

#[derive(Clone, Debug)]
pub(crate) struct EnvImportMeta {
    pub name: String,
    pub func_ty: FuncType,
    pub host_fn_id: u16,
}

/// Dynamic linear-memory page ceiling enforced by Wasmtime's `Store::limiter` on every
/// raw `memory.grow` instruction.
#[derive(Default)]
struct DynamicMemoryLimiter {
    max_memory_bytes: usize,
}

impl ResourceLimiter for DynamicMemoryLimiter {
    fn memory_growing(
        &mut self,
        _current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        let cap = maximum.map_or(self.max_memory_bytes, |m| m.min(self.max_memory_bytes));
        Ok(desired <= cap)
    }

    fn table_growing(
        &mut self,
        _current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        let cap = maximum.unwrap_or(10_000);
        Ok(desired <= cap)
    }
}

pub(crate) struct CachedStoreState {
    pub max_pages: u32,
    pub declared_max_pages: Option<u32>,
    pub max_call_depth: u32,
    pub count_env_host_calls: bool,
    pub logical_pages: u32,
    pub high_water_pages: u32,
    pub internal_exports: Arc<InternalExportNames>,
    pub cached_memory: Option<Memory>,
    pub cached_depth_cur: Option<Global>,
    pub cached_depth_max: Option<Global>,
    pub cached_mem_bytes: Option<Global>,
    pub recorded_trap: Option<TrapKind>,
    pub exited_code: Option<i32>,
    pub host_slot: ScopedHostSlot,
    /// When the running invocation must end, if it is held to the clock.
    deadline: Option<Instant>,
    limiter: DynamicMemoryLimiter,
}

impl HasScopedHostSlot for CachedStoreState {
    #[inline]
    fn host_slot_mut(&mut self) -> &mut ScopedHostSlot {
        &mut self.host_slot
    }
}

impl InjectedWasmtimeState for CachedStoreState {
    fn record_trap(&mut self, trap: TrapKind) {
        if self.recorded_trap.is_none() {
            self.recorded_trap = Some(trap);
        }
    }

    fn max_pages(&self) -> u32 {
        self.max_pages
    }

    fn declared_max_pages(&self) -> Option<u32> {
        self.declared_max_pages
    }

    fn logical_pages(&self) -> u32 {
        self.logical_pages
    }

    fn set_logical_pages(&mut self, pages: u32) {
        self.logical_pages = pages;
    }

    fn bump_high_water_pages(&mut self, pages: u32) {
        if pages > self.high_water_pages {
            self.high_water_pages = pages;
        }
    }

    fn cached_memory(&self) -> Option<Memory> {
        self.cached_memory
    }

    fn set_cached_memory(&mut self, mem: Memory) {
        self.cached_memory = Some(mem);
    }

    fn cached_mem_bytes_global(&self) -> Option<Global> {
        self.cached_mem_bytes
    }

    fn set_cached_mem_bytes_global(&mut self, glob: Global) {
        self.cached_mem_bytes = Some(glob);
    }

    fn memory_export_name(&self) -> Option<&str> {
        self.internal_exports.memory.as_deref()
    }

    fn mem_bytes_global_name(&self) -> Option<&str> {
        self.internal_exports.mem_bytes_global.as_deref()
    }
}

#[derive(Clone)]
pub(crate) struct PreResolvedExports {
    pub apply: Option<ModuleExport>,
    pub start: Option<ModuleExport>,
    pub memory: Option<ModuleExport>,
    pub depth_cur_global: Option<ModuleExport>,
    pub depth_max_global: Option<ModuleExport>,
    pub mem_bytes_global: Option<ModuleExport>,
    pub set_max_depth: Option<ModuleExport>,
    pub get_depth: Option<ModuleExport>,
    pub get_shrunk_page: Option<ModuleExport>,
    pub get_bad_sig: Option<ModuleExport>,
    pub reset_globals: Option<ModuleExport>,
}

impl PreResolvedExports {
    pub(crate) fn from_module(module: &Module, internal_exports: &InternalExportNames) -> Self {
        Self {
            apply: module.get_export_index("apply"),
            start: internal_exports
                .start
                .as_deref()
                .and_then(|n| module.get_export_index(n)),
            memory: internal_exports
                .memory
                .as_deref()
                .and_then(|n| module.get_export_index(n)),
            depth_cur_global: internal_exports
                .depth_cur_global
                .as_deref()
                .and_then(|n| module.get_export_index(n)),
            depth_max_global: internal_exports
                .depth_max_global
                .as_deref()
                .and_then(|n| module.get_export_index(n)),
            mem_bytes_global: internal_exports
                .mem_bytes_global
                .as_deref()
                .and_then(|n| module.get_export_index(n)),
            set_max_depth: internal_exports
                .set_max_depth
                .as_deref()
                .and_then(|n| module.get_export_index(n)),
            get_depth: internal_exports
                .get_depth
                .as_deref()
                .and_then(|n| module.get_export_index(n)),
            get_shrunk_page: internal_exports
                .get_shrunk_page
                .as_deref()
                .and_then(|n| module.get_export_index(n)),
            get_bad_sig: internal_exports
                .get_bad_sig
                .as_deref()
                .and_then(|n| module.get_export_index(n)),
            reset_globals: internal_exports
                .reset_globals
                .as_deref()
                .and_then(|n| module.get_export_index(n)),
        }
    }
}

pub(crate) struct CachedInstance {
    pub store: Store<CachedStoreState>,
    pub instance: Instance,
    pub exports: PreResolvedExports,
    pub memory: Option<Memory>,
    pub apply_fn: TypedFunc<(i64, i64, i64), ()>,
    pub start_fn: Option<TypedFunc<(), ()>>,
    pub set_max_depth_fn: Option<TypedFunc<i32, ()>>,
    pub reset_globals_fn: Option<TypedFunc<(), ()>>,
    pub reset_globals_resolved: bool,
    pub set_max_depth_resolved: bool,
    pub applied_max_call_depth: Option<u32>,
    pub dirty: bool,
}

impl CachedInstance {
    /// Returns `true` iff this instance is safe to return to the reusable pool:
    /// - Its scoped host slot is guaranteed empty.
    /// - If backing linear memory grew past `init_pages`, either the contract uses
    ///   software-guarded `$mem_bytes` bounds (`may_shrink_memory == true` -> `mem_bytes_global`
    ///   enforces exact `init_pages` bounds on reuse!) AND backing pages `<= MAX_REUSABLE_BACKING_PAGES`
    ///   (4 MiB RSS cap), OR backing pages still equal `init_pages`.
    #[inline]
    pub(crate) fn is_reusable(
        &self,
        declared_initial_pages: Option<u32>,
        may_shrink_memory: bool,
    ) -> bool {
        if !self.store.data().host_slot.is_empty() {
            return false;
        }
        if let Some(mem) = self.memory {
            let backing_pages = mem.size(&self.store) as u32;
            let init_pages = declared_initial_pages.unwrap_or(0);
            if backing_pages != init_pages {
                let has_software_mem_bounds =
                    may_shrink_memory && self.store.data().cached_mem_bytes.is_some();
                if !has_software_mem_bounds || backing_pages > MAX_REUSABLE_BACKING_PAGES {
                    return false;
                }
            }
        }
        true
    }
}

pub(crate) enum InstantiateOutcome {
    Ready(Box<CachedInstance>),
    Trapped(ExecutionOutcome),
    PoolExhausted(String),
}

/// Checks Q7 call-depth budget for `env.*` host calls when any `env.*` import lives in the
/// indirect call table (direct `call env.*` calls are already guarded inline by the rewriter).
#[inline]
fn check_q7_env_depth(caller: &mut Caller<'_, CachedStoreState>) -> Result<(), WasmtimeError> {
    if caller.data().count_env_host_calls {
        let depth_global = caller.data().cached_depth_cur.or_else(|| {
            let name = caller.data().internal_exports.depth_cur_global.clone()?;
            let g = caller.get_export(&name).and_then(Extern::into_global)?;
            caller.data_mut().cached_depth_cur = Some(g);
            Some(g)
        });
        if let Some(g) = depth_global
            && let Some(cur) = g.get(&mut *caller).i32()
        {
            let limit = caller.data().max_call_depth;
            if (cur as u32) >= limit {
                caller
                    .data_mut()
                    .record_trap(TrapKind::CallDepthExceeded { limit });
                return Err(WasmtimeError::from(Trap::UnreachableCodeReached));
            }
        }
    }
    Ok(())
}

/// Returns the cached linear-memory handle for the executing instance (resolving lazily once
/// during `start` functions before post-instantiation caching runs).
#[inline]
fn resolve_cached_memory(caller: &mut Caller<'_, CachedStoreState>) -> Option<Memory> {
    caller.data().cached_memory.or_else(|| {
        let mem_name = caller.data().internal_exports.memory.clone()?;
        let resolved = caller.get_export(&mem_name).and_then(Extern::into_memory);
        if let Some(m) = resolved {
            caller.data_mut().cached_memory = Some(m);
        }
        resolved
    })
}

/// Pure-arithmetic byte-span check matching `antelope_host::GuardPageSemantics::validate_span`
/// with `elem_size = 1` on a declared linear memory of `mem_len` bytes.
#[inline(always)]
fn validate_byte_span(
    mem_len: u32,
    ptr: u32,
    len: u32,
) -> Result<core::ops::Range<usize>, TrapKind> {
    let end = u64::from(ptr) + u64::from(len);
    if end > u64::from(mem_len) {
        return Err(TrapKind::MemoryOutOfBounds {
            offset: u64::from(ptr),
            len: u64::from(len),
        });
    }
    Ok((ptr as usize)..(end as usize))
}

#[inline]
fn record_inline_trap(caller: &mut Caller<'_, CachedStoreState>, trap: TrapKind) -> WasmtimeError {
    caller.data_mut().record_trap(trap);
    WasmtimeError::from(Trap::UnreachableCodeReached)
}

/// Longest memory builtin call (bytes) that runs without its own deadline check.
const INLINE_MEM_DEADLINE_FREE_LEN: u32 = 4096;

#[derive(Copy, Clone)]
enum InlineMemBuiltin {
    Memcpy,
    Memmove,
    Memset,
    Memcmp,
}

/// Ultra-fast inline execution for Spring's 4 pure memory builtins (`memcpy`, `memmove`,
/// `memset`, `memcmp`) right at the Wasmtime `func_wrap` boundary, skipping `ScopedHostSlot`
/// reentrancy wrapping, `dyn HostContext` vtable dispatch, and `HostRuntime` lookup while
/// preserving 100% verbatim Spring guard-page bounds, aliasing, deadline, and Q7 depth checks.
///
/// Automatically delegates to `dispatch_env_call` during lockstep recording/replay so every
/// call is recorded and SHA-256 verified against `wasmi`.
#[inline]
fn dispatch_inline_mem_builtin(
    caller: &mut Caller<'_, CachedStoreState>,
    op: InlineMemBuiltin,
    intrinsic_id: u16,
    sym: &str,
    a0: i32,
    a1: i32,
    a2: i32,
) -> wasmtime::Result<i32> {
    if crate::lockstep::in_lockstep() {
        let args = [
            u64::from(a0 as u32),
            u64::from(a1 as u32),
            u64::from(a2 as u32),
        ];
        return dispatch_env_call(caller, intrinsic_id, sym, &args).map(|r| r.unwrap_or(0) as i32);
    }

    check_q7_env_depth(caller)?;

    // A clock read costs more than a short copy, and contracts make thousands of them per block.
    // Epoch interruption already bounds the contract at every loop back-edge and function entry,
    // so only a call long enough to matter on its own reads the clock here.
    let len = a2 as u32;
    let deadline = if len <= INLINE_MEM_DEADLINE_FREE_LEN {
        caller.data().host_slot.is_callable().then_some(Ok(()))
    } else {
        caller.data().host_slot.check_deadline_if_active()
    };
    match deadline {
        Some(Ok(())) => {}
        Some(Err(trap)) => return Err(record_inline_trap(caller, trap)),
        None => {
            let args = [
                u64::from(a0 as u32),
                u64::from(a1 as u32),
                u64::from(a2 as u32),
            ];
            return dispatch_env_call(caller, intrinsic_id, sym, &args)
                .map(|r| r.unwrap_or(0) as i32);
        }
    }

    let Some(mem) = resolve_cached_memory(caller) else {
        return Err(record_inline_trap(
            caller,
            TrapKind::MemoryOutOfBounds { offset: 0, len: 0 },
        ));
    };

    let (mem_bytes, state) = mem.data_and_store_mut(&mut *caller);
    let logical_len = (state.logical_pages as usize)
        .saturating_mul(WASM_PAGE_BYTES)
        .min(mem_bytes.len());
    let mem_len = u32::try_from(logical_len).unwrap_or(u32::MAX);
    let slice = &mut mem_bytes[..logical_len];

    let res: Result<i32, TrapKind> = match op {
        InlineMemBuiltin::Memcpy => {
            let dst = a0 as u32;
            let src = a1 as u32;
            let len = a2 as u32;
            validate_byte_span(mem_len, dst, len).and_then(|dst_r| {
                let src_r = validate_byte_span(mem_len, src, len)?;
                // Consensus quirk (`common.hpp:68-73`): extra 1-byte dst check even when len == 0.
                let _ = validate_byte_span(mem_len, dst, 1)?;
                if dst.abs_diff(src) < len {
                    return Err(TrapKind::HostAbort {
                        message: format!(
                            "memcpy can only accept non-aliasing pointers (dst={dst}, src={src}, len={len})"
                        ),
                    });
                }
                if !src_r.is_empty() {
                    slice.copy_within(src_r, dst_r.start);
                }
                Ok(a0)
            })
        }
        InlineMemBuiltin::Memmove => {
            let dst = a0 as u32;
            let src = a1 as u32;
            let len = a2 as u32;
            validate_byte_span(mem_len, dst, len).and_then(|dst_r| {
                let src_r = validate_byte_span(mem_len, src, len)?;
                // Consensus quirk (`common.hpp:68-73`): extra 1-byte dst check even when len == 0.
                let _ = validate_byte_span(mem_len, dst, 1)?;
                if !src_r.is_empty() {
                    slice.copy_within(src_r, dst_r.start);
                }
                Ok(a0)
            })
        }
        InlineMemBuiltin::Memset => {
            let dst = a0 as u32;
            let val = a1 as u8;
            let len = a2 as u32;
            validate_byte_span(mem_len, dst, len).and_then(|dst_r| {
                // Consensus quirk (`common.hpp:81-85`): extra 1-byte dst check even when len == 0.
                let _ = validate_byte_span(mem_len, dst, 1)?;
                slice[dst_r].fill(val);
                Ok(a0)
            })
        }
        InlineMemBuiltin::Memcmp => {
            let lhs = a0 as u32;
            let rhs = a1 as u32;
            let len = a2 as u32;
            validate_byte_span(mem_len, lhs, len).and_then(|lhs_r| {
                // `memcmp` (`common.hpp:75-79`) does NOT perform the extra 1-byte check.
                let rhs_r = validate_byte_span(mem_len, rhs, len)?;
                let cmp = match slice[lhs_r].cmp(&slice[rhs_r]) {
                    core::cmp::Ordering::Less => -1,
                    core::cmp::Ordering::Equal => 0,
                    core::cmp::Ordering::Greater => 1,
                };
                Ok(cmp)
            })
        }
    };

    match res {
        Ok(ret) => Ok(ret),
        Err(trap) => Err(record_inline_trap(caller, trap)),
    }
}

/// Core shared env-call dispatch invoked by both statically typed `Linker::func_wrap`
/// trampolines and the generic `Linker::func_new` fallback.
#[inline]
fn dispatch_env_call(
    caller: &mut Caller<'_, CachedStoreState>,
    intrinsic_id: u16,
    symbol: &str,
    args: &[u64],
) -> Result<Option<u64>, WasmtimeError> {
    check_q7_env_depth(caller)?;

    let mem = resolve_cached_memory(caller);

    let outcome = if let Some(mem) = mem {
        // Wasmtime's `Memory::data_and_store_mut` returns disjoint `(&mut [u8], &mut T)`.
        let (mem_bytes, state) = mem.data_and_store_mut(&mut *caller);
        let logical_len = (state.logical_pages as usize)
            .saturating_mul(WASM_PAGE_BYTES)
            .min(mem_bytes.len());
        state.host_slot.call_host_id(
            intrinsic_id,
            symbol,
            args,
            Some(&mut mem_bytes[..logical_len]),
        )
    } else {
        caller
            .data_mut()
            .host_slot
            .call_host_id(intrinsic_id, symbol, args, None)
    };

    match outcome {
        Ok(ret) => Ok(ret),
        Err(trap) => {
            let exit_code = caller.data().host_slot.exit_code();
            if let Some(code) = exit_code {
                caller.data_mut().exited_code = Some(code);
            } else {
                caller.data_mut().record_trap(trap);
            }
            Err(WasmtimeError::from(Trap::UnreachableCodeReached))
        }
    }
}

/// Registers an `env.<name>` host import using a statically typed `Linker::func_wrap`
/// trampoline for all hot Antelope signatures, falling back to `Linker::func_new` for
/// rare high-arity or float-typed signatures.
#[inline(never)]
pub(crate) fn register_env_import(
    linker: &mut Linker<CachedStoreState>,
    name: &str,
    func_ty: &FuncType,
    host_fn_id: u16,
) -> Result<(), EngineError> {
    let params: Vec<ValType> = func_ty.params().collect();
    let results: Vec<ValType> = func_ty.results().collect();

    let sym: Arc<str> = Arc::from(name);
    let intrinsic_id = host_fn_id;
    let map_err = |err: WasmtimeError| EngineError::InstantiationFailed {
        reason: format!("failed to link `env.{name}`: {err}"),
    };

    use ValType::{F32, F64, I32, I64};

    // Ultra-fast direct inline bindings for Spring's 4 pure memory builtins (`memcpy`, `memmove`,
    // `memset`, `memcmp`) when linked with their canonical core ID and `(i32, i32, i32) -> i32`
    // signature.
    if matches!(
        (params.as_slice(), results.as_slice()),
        ([I32, I32, I32], [I32])
    ) {
        let inline_op = match IntrinsicId::from_u16(intrinsic_id) {
            Some(IntrinsicId::Memcpy) => Some(InlineMemBuiltin::Memcpy),
            Some(IntrinsicId::Memmove) => Some(InlineMemBuiltin::Memmove),
            Some(IntrinsicId::Memset) => Some(InlineMemBuiltin::Memset),
            Some(IntrinsicId::Memcmp) => Some(InlineMemBuiltin::Memcmp),
            _ => None,
        };
        if let Some(op) = inline_op {
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i32,
                          a1: i32,
                          a2: i32|
                          -> wasmtime::Result<i32> {
                        dispatch_inline_mem_builtin(&mut caller, op, intrinsic_id, &sym, a0, a1, a2)
                    },
                )
                .map_err(map_err)?;
            return Ok(());
        }
    }

    match (params.as_slice(), results.as_slice()) {
        // 0 params
        ([], []) => {
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>| -> wasmtime::Result<()> {
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &[]).map(|_| ())
                    },
                )
                .map_err(map_err)?;
        }
        ([], [I32]) => {
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>| -> wasmtime::Result<i32> {
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &[])
                            .map(|r| r.unwrap_or(0) as i32)
                    },
                )
                .map_err(map_err)?;
        }
        ([], [I64]) => {
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>| -> wasmtime::Result<i64> {
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &[])
                            .map(|r| r.unwrap_or(0) as i64)
                    },
                )
                .map_err(map_err)?;
        }

        // 1 param
        ([I32], []) => {
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i32|
                          -> wasmtime::Result<()> {
                        let args = [u64::from(a0 as u32)];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args).map(|_| ())
                    },
                )
                .map_err(map_err)?;
        }
        ([I32], [I32]) => {
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i32|
                          -> wasmtime::Result<i32> {
                        let args = [u64::from(a0 as u32)];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args)
                            .map(|r| r.unwrap_or(0) as i32)
                    },
                )
                .map_err(map_err)?;
        }
        ([I64], []) => {
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i64|
                          -> wasmtime::Result<()> {
                        let args = [a0 as u64];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args).map(|_| ())
                    },
                )
                .map_err(map_err)?;
        }
        ([I64], [I32]) => {
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i64|
                          -> wasmtime::Result<i32> {
                        let args = [a0 as u64];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args)
                            .map(|r| r.unwrap_or(0) as i32)
                    },
                )
                .map_err(map_err)?;
        }
        ([I64], [I64]) => {
            // `get_account_creation_time`
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i64|
                          -> wasmtime::Result<i64> {
                        let args = [a0 as u64];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args)
                            .map(|r| r.unwrap_or(0) as i64)
                    },
                )
                .map_err(map_err)?;
        }
        ([I32], [F64]) => {
            // `__floatsidf`
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i32|
                          -> wasmtime::Result<f64> {
                        let args = [u64::from(a0 as u32)];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args)
                            .map(|r| f64::from_bits(r.unwrap_or(0)))
                    },
                )
                .map_err(map_err)?;
        }
        ([F32], []) => {
            // `printsf`
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: f32|
                          -> wasmtime::Result<()> {
                        let args = [u64::from(a0.to_bits())];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args).map(|_| ())
                    },
                )
                .map_err(map_err)?;
        }
        ([F64], []) => {
            // `printdf`
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: f64|
                          -> wasmtime::Result<()> {
                        let args = [a0.to_bits()];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args).map(|_| ())
                    },
                )
                .map_err(map_err)?;
        }

        // 2 params
        ([I32, I32], []) => {
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i32,
                          a1: i32|
                          -> wasmtime::Result<()> {
                        let args = [u64::from(a0 as u32), u64::from(a1 as u32)];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args).map(|_| ())
                    },
                )
                .map_err(map_err)?;
        }
        ([I32, I32], [I32]) => {
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i32,
                          a1: i32|
                          -> wasmtime::Result<i32> {
                        let args = [u64::from(a0 as u32), u64::from(a1 as u32)];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args)
                            .map(|r| r.unwrap_or(0) as i32)
                    },
                )
                .map_err(map_err)?;
        }
        ([I32, I64], []) => {
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i32,
                          a1: i64|
                          -> wasmtime::Result<()> {
                        let args = [u64::from(a0 as u32), a1 as u64];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args).map(|_| ())
                    },
                )
                .map_err(map_err)?;
        }
        ([I64, I64], []) => {
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i64,
                          a1: i64|
                          -> wasmtime::Result<()> {
                        let args = [a0 as u64, a1 as u64];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args).map(|_| ())
                    },
                )
                .map_err(map_err)?;
        }
        ([I64, I64], [I32]) => {
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i64,
                          a1: i64|
                          -> wasmtime::Result<i32> {
                        let args = [a0 as u64, a1 as u64];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args)
                            .map(|r| r.unwrap_or(0) as i32)
                    },
                )
                .map_err(map_err)?;
        }
        ([I32, I32], [I64]) => {
            // `set_proposed_producers`
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i32,
                          a1: i32|
                          -> wasmtime::Result<i64> {
                        let args = [u64::from(a0 as u32), u64::from(a1 as u32)];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args)
                            .map(|r| r.unwrap_or(0) as i64)
                    },
                )
                .map_err(map_err)?;
        }
        ([I64, I32], []) => {
            // `set_privileged`
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i64,
                          a1: i32|
                          -> wasmtime::Result<()> {
                        let args = [a0 as u64, u64::from(a1 as u32)];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args).map(|_| ())
                    },
                )
                .map_err(map_err)?;
        }
        ([I64, I64], [I64]) => {
            // `get_permission_last_used`, `__fixtfdi`, `__fixunstfdi`
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i64,
                          a1: i64|
                          -> wasmtime::Result<i64> {
                        let args = [a0 as u64, a1 as u64];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args)
                            .map(|r| r.unwrap_or(0) as i64)
                    },
                )
                .map_err(map_err)?;
        }
        ([I64, I64], [F64]) => {
            // `__trunctfdf2`, `__floattidf`, `__floatuntidf`
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i64,
                          a1: i64|
                          -> wasmtime::Result<f64> {
                        let args = [a0 as u64, a1 as u64];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args)
                            .map(|r| f64::from_bits(r.unwrap_or(0)))
                    },
                )
                .map_err(map_err)?;
        }
        ([I64, I64], [F32]) => {
            // `__trunctfsf2`
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i64,
                          a1: i64|
                          -> wasmtime::Result<f32> {
                        let args = [a0 as u64, a1 as u64];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args)
                            .map(|r| f32::from_bits(r.unwrap_or(0) as u32))
                    },
                )
                .map_err(map_err)?;
        }
        ([I32, F32], []) => {
            // `__extendsftf2`, `__fixsfti`, `__fixunssfti`
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i32,
                          a1: f32|
                          -> wasmtime::Result<()> {
                        let args = [u64::from(a0 as u32), u64::from(a1.to_bits())];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args).map(|_| ())
                    },
                )
                .map_err(map_err)?;
        }
        ([I32, F64], []) => {
            // `__extenddftf2`, `__fixdfti`, `__fixunsdfti`
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i32,
                          a1: f64|
                          -> wasmtime::Result<()> {
                        let args = [u64::from(a0 as u32), a1.to_bits()];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args).map(|_| ())
                    },
                )
                .map_err(map_err)?;
        }

        // 3 params (sha256, db_get_i64, memcpy, memset, memmove, memcmp, db_end_i64, eosio_assert_message)
        ([I32, I32, I32], []) => {
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i32,
                          a1: i32,
                          a2: i32|
                          -> wasmtime::Result<()> {
                        let args = [
                            u64::from(a0 as u32),
                            u64::from(a1 as u32),
                            u64::from(a2 as u32),
                        ];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args).map(|_| ())
                    },
                )
                .map_err(map_err)?;
        }
        ([I32, I32, I32], [I32]) => {
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i32,
                          a1: i32,
                          a2: i32|
                          -> wasmtime::Result<i32> {
                        let args = [
                            u64::from(a0 as u32),
                            u64::from(a1 as u32),
                            u64::from(a2 as u32),
                        ];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args)
                            .map(|r| r.unwrap_or(0) as i32)
                    },
                )
                .map_err(map_err)?;
        }
        ([I64, I64, I64], [I32]) => {
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i64,
                          a1: i64,
                          a2: i64|
                          -> wasmtime::Result<i32> {
                        let args = [a0 as u64, a1 as u64, a2 as u64];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args)
                            .map(|r| r.unwrap_or(0) as i32)
                    },
                )
                .map_err(map_err)?;
        }
        ([I32, I64, I32], []) => {
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i32,
                          a1: i64,
                          a2: i32|
                          -> wasmtime::Result<()> {
                        let args = [u64::from(a0 as u32), a1 as u64, u64::from(a2 as u32)];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args).map(|_| ())
                    },
                )
                .map_err(map_err)?;
        }
        ([I32, I64, I64], []) => {
            // `__negtf2`, `__fixtfti`, `__fixunstfti`
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i32,
                          a1: i64,
                          a2: i64|
                          -> wasmtime::Result<()> {
                        let args = [u64::from(a0 as u32), a1 as u64, a2 as u64];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args).map(|_| ())
                    },
                )
                .map_err(map_err)?;
        }
        ([I64, I32, I32], []) => {
            // `set_finalizers`
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i64,
                          a1: i32,
                          a2: i32|
                          -> wasmtime::Result<()> {
                        let args = [a0 as u64, u64::from(a1 as u32), u64::from(a2 as u32)];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args).map(|_| ())
                    },
                )
                .map_err(map_err)?;
        }
        ([I64, I32, I32], [I64]) => {
            // `set_proposed_producers_ex`
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i64,
                          a1: i32,
                          a2: i32|
                          -> wasmtime::Result<i64> {
                        let args = [a0 as u64, u64::from(a1 as u32), u64::from(a2 as u32)];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args)
                            .map(|r| r.unwrap_or(0) as i64)
                    },
                )
                .map_err(map_err)?;
        }

        // 4 params (db_find_i64, db_lowerbound_i64, db_upperbound_i64, db_update_i64, sha3)
        ([I64, I64, I64, I64], [I32]) => {
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i64,
                          a1: i64,
                          a2: i64,
                          a3: i64|
                          -> wasmtime::Result<i32> {
                        let args = [a0 as u64, a1 as u64, a2 as u64, a3 as u64];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args)
                            .map(|r| r.unwrap_or(0) as i32)
                    },
                )
                .map_err(map_err)?;
        }
        ([I32, I64, I32, I32], []) => {
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i32,
                          a1: i64,
                          a2: i32,
                          a3: i32|
                          -> wasmtime::Result<()> {
                        let args = [
                            u64::from(a0 as u32),
                            a1 as u64,
                            u64::from(a2 as u32),
                            u64::from(a3 as u32),
                        ];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args).map(|_| ())
                    },
                )
                .map_err(map_err)?;
        }
        ([I32, I32, I32, I32], [I32]) => {
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i32,
                          a1: i32,
                          a2: i32,
                          a3: i32|
                          -> wasmtime::Result<i32> {
                        let args = [
                            u64::from(a0 as u32),
                            u64::from(a1 as u32),
                            u64::from(a2 as u32),
                            u64::from(a3 as u32),
                        ];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args)
                            .map(|r| r.unwrap_or(0) as i32)
                    },
                )
                .map_err(map_err)?;
        }
        ([I32, I32, I32, I32], []) => {
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i32,
                          a1: i32,
                          a2: i32,
                          a3: i32|
                          -> wasmtime::Result<()> {
                        let args = [
                            u64::from(a0 as u32),
                            u64::from(a1 as u32),
                            u64::from(a2 as u32),
                            u64::from(a3 as u32),
                        ];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args).map(|_| ())
                    },
                )
                .map_err(map_err)?;
        }
        ([I32, I64, I64, I32], []) => {
            // `__ashlti3`, `__ashrti3`, `__lshlti3`, `__lshrti3`
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i32,
                          a1: i64,
                          a2: i64,
                          a3: i32|
                          -> wasmtime::Result<()> {
                        let args = [
                            u64::from(a0 as u32),
                            a1 as u64,
                            a2 as u64,
                            u64::from(a3 as u32),
                        ];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args).map(|_| ())
                    },
                )
                .map_err(map_err)?;
        }
        ([I64, I64, I64, I64], []) => {
            // `set_resource_limits`
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i64,
                          a1: i64,
                          a2: i64,
                          a3: i64|
                          -> wasmtime::Result<()> {
                        let args = [a0 as u64, a1 as u64, a2 as u64, a3 as u64];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args).map(|_| ())
                    },
                )
                .map_err(map_err)?;
        }
        ([I64, I32, I32, I32], []) => {
            // `get_resource_limits`
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i64,
                          a1: i32,
                          a2: i32,
                          a3: i32|
                          -> wasmtime::Result<()> {
                        let args = [
                            a0 as u64,
                            u64::from(a1 as u32),
                            u64::from(a2 as u32),
                            u64::from(a3 as u32),
                        ];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args).map(|_| ())
                    },
                )
                .map_err(map_err)?;
        }
        ([I64, I32, I32, I32], [I32]) => {
            // `get_code_hash`
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i64,
                          a1: i32,
                          a2: i32,
                          a3: i32|
                          -> wasmtime::Result<i32> {
                        let args = [
                            a0 as u64,
                            u64::from(a1 as u32),
                            u64::from(a2 as u32),
                            u64::from(a3 as u32),
                        ];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args)
                            .map(|r| r.unwrap_or(0) as i32)
                    },
                )
                .map_err(map_err)?;
        }

        // 5 params (recover_key, db_idx*_lowerbound/upperbound/find_secondary/find_primary/store, i128 builtins)
        ([I32, I32, I32, I32, I32], [I32]) => {
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i32,
                          a1: i32,
                          a2: i32,
                          a3: i32,
                          a4: i32|
                          -> wasmtime::Result<i32> {
                        let args = [
                            u64::from(a0 as u32),
                            u64::from(a1 as u32),
                            u64::from(a2 as u32),
                            u64::from(a3 as u32),
                            u64::from(a4 as u32),
                        ];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args)
                            .map(|r| r.unwrap_or(0) as i32)
                    },
                )
                .map_err(map_err)?;
        }
        ([I32, I32, I32, I32, I32], []) => {
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i32,
                          a1: i32,
                          a2: i32,
                          a3: i32,
                          a4: i32|
                          -> wasmtime::Result<()> {
                        let args = [
                            u64::from(a0 as u32),
                            u64::from(a1 as u32),
                            u64::from(a2 as u32),
                            u64::from(a3 as u32),
                            u64::from(a4 as u32),
                        ];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args).map(|_| ())
                    },
                )
                .map_err(map_err)?;
        }
        ([I64, I64, I64, I32, I32], [I32]) => {
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i64,
                          a1: i64,
                          a2: i64,
                          a3: i32,
                          a4: i32|
                          -> wasmtime::Result<i32> {
                        let args = [
                            a0 as u64,
                            a1 as u64,
                            a2 as u64,
                            u64::from(a3 as u32),
                            u64::from(a4 as u32),
                        ];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args)
                            .map(|r| r.unwrap_or(0) as i32)
                    },
                )
                .map_err(map_err)?;
        }
        ([I64, I64, I64, I64, I32], [I32]) => {
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i64,
                          a1: i64,
                          a2: i64,
                          a3: i64,
                          a4: i32|
                          -> wasmtime::Result<i32> {
                        let args = [
                            a0 as u64,
                            a1 as u64,
                            a2 as u64,
                            a3 as u64,
                            u64::from(a4 as u32),
                        ];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args)
                            .map(|r| r.unwrap_or(0) as i32)
                    },
                )
                .map_err(map_err)?;
        }
        ([I64, I64, I64, I32, I64], [I32]) => {
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i64,
                          a1: i64,
                          a2: i64,
                          a3: i32,
                          a4: i64|
                          -> wasmtime::Result<i32> {
                        let args = [
                            a0 as u64,
                            a1 as u64,
                            a2 as u64,
                            u64::from(a3 as u32),
                            a4 as u64,
                        ];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args)
                            .map(|r| r.unwrap_or(0) as i32)
                    },
                )
                .map_err(map_err)?;
        }
        ([I32, I64, I64, I64, I64], []) => {
            // `__multi3`, `__divti3`, `__udivti3`, `__modti3`, `__umodti3`, `__addtf3`, `__subtf3`, `__multf3`, `__divtf3`
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i32,
                          a1: i64,
                          a2: i64,
                          a3: i64,
                          a4: i64|
                          -> wasmtime::Result<()> {
                        let args = [
                            u64::from(a0 as u32),
                            a1 as u64,
                            a2 as u64,
                            a3 as u64,
                            a4 as u64,
                        ];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args).map(|_| ())
                    },
                )
                .map_err(map_err)?;
        }
        ([I32, I64, I32, I32, I32], []) => {
            // `send_deferred`
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i32,
                          a1: i64,
                          a2: i32,
                          a3: i32,
                          a4: i32|
                          -> wasmtime::Result<()> {
                        let args = [
                            u64::from(a0 as u32),
                            a1 as u64,
                            u64::from(a2 as u32),
                            u64::from(a3 as u32),
                            u64::from(a4 as u32),
                        ];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args).map(|_| ())
                    },
                )
                .map_err(map_err)?;
        }

        // 6 params (db_store_i64, db_idx256_*, alt_bn128_add/mul, mod_exp)
        ([I64, I64, I64, I64, I32, I32], [I32]) => {
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i64,
                          a1: i64,
                          a2: i64,
                          a3: i64,
                          a4: i32,
                          a5: i32|
                          -> wasmtime::Result<i32> {
                        let args = [
                            a0 as u64,
                            a1 as u64,
                            a2 as u64,
                            a3 as u64,
                            u64::from(a4 as u32),
                            u64::from(a5 as u32),
                        ];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args)
                            .map(|r| r.unwrap_or(0) as i32)
                    },
                )
                .map_err(map_err)?;
        }
        ([I64, I64, I64, I32, I32, I32], [I32]) => {
            // `db_idx256_find_secondary`, `db_idx256_lowerbound`, `db_idx256_upperbound`
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i64,
                          a1: i64,
                          a2: i64,
                          a3: i32,
                          a4: i32,
                          a5: i32|
                          -> wasmtime::Result<i32> {
                        let args = [
                            a0 as u64,
                            a1 as u64,
                            a2 as u64,
                            u64::from(a3 as u32),
                            u64::from(a4 as u32),
                            u64::from(a5 as u32),
                        ];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args)
                            .map(|r| r.unwrap_or(0) as i32)
                    },
                )
                .map_err(map_err)?;
        }
        ([I64, I64, I64, I32, I32, I64], [I32]) => {
            // `db_idx256_find_primary`
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i64,
                          a1: i64,
                          a2: i64,
                          a3: i32,
                          a4: i32,
                          a5: i64|
                          -> wasmtime::Result<i32> {
                        let args = [
                            a0 as u64,
                            a1 as u64,
                            a2 as u64,
                            u64::from(a3 as u32),
                            u64::from(a4 as u32),
                            a5 as u64,
                        ];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args)
                            .map(|r| r.unwrap_or(0) as i32)
                    },
                )
                .map_err(map_err)?;
        }
        ([I32, I32, I32, I32, I32, I32], [I32]) => {
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i32,
                          a1: i32,
                          a2: i32,
                          a3: i32,
                          a4: i32,
                          a5: i32|
                          -> wasmtime::Result<i32> {
                        let args = [
                            u64::from(a0 as u32),
                            u64::from(a1 as u32),
                            u64::from(a2 as u32),
                            u64::from(a3 as u32),
                            u64::from(a4 as u32),
                            u64::from(a5 as u32),
                        ];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args)
                            .map(|r| r.unwrap_or(0) as i32)
                    },
                )
                .map_err(map_err)?;
        }

        // 7+ params (`check_permission_authorization`, `bls_*`, `mod_exp`, `blake2_f`)
        ([I64, I64, I32, I32, I32, I32, I64], [I32]) => {
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i64,
                          a1: i64,
                          a2: i32,
                          a3: i32,
                          a4: i32,
                          a5: i32,
                          a6: i64|
                          -> wasmtime::Result<i32> {
                        let args = [
                            a0 as u64,
                            a1 as u64,
                            u64::from(a2 as u32),
                            u64::from(a3 as u32),
                            u64::from(a4 as u32),
                            u64::from(a5 as u32),
                            a6 as u64,
                        ];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args)
                            .map(|r| r.unwrap_or(0) as i32)
                    },
                )
                .map_err(map_err)?;
        }
        ([I32, I32, I32, I32, I32, I32, I32], [I32]) => {
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i32,
                          a1: i32,
                          a2: i32,
                          a3: i32,
                          a4: i32,
                          a5: i32,
                          a6: i32|
                          -> wasmtime::Result<i32> {
                        let args = [
                            u64::from(a0 as u32),
                            u64::from(a1 as u32),
                            u64::from(a2 as u32),
                            u64::from(a3 as u32),
                            u64::from(a4 as u32),
                            u64::from(a5 as u32),
                            u64::from(a6 as u32),
                        ];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args)
                            .map(|r| r.unwrap_or(0) as i32)
                    },
                )
                .map_err(map_err)?;
        }
        ([I32, I32, I32, I32, I32, I32, I32, I32], [I32]) => {
            // `mod_exp`
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i32,
                          a1: i32,
                          a2: i32,
                          a3: i32,
                          a4: i32,
                          a5: i32,
                          a6: i32,
                          a7: i32|
                          -> wasmtime::Result<i32> {
                        let args = [
                            u64::from(a0 as u32),
                            u64::from(a1 as u32),
                            u64::from(a2 as u32),
                            u64::from(a3 as u32),
                            u64::from(a4 as u32),
                            u64::from(a5 as u32),
                            u64::from(a6 as u32),
                            u64::from(a7 as u32),
                        ];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args)
                            .map(|r| r.unwrap_or(0) as i32)
                    },
                )
                .map_err(map_err)?;
        }
        ([I32, I32, I32, I32, I32, I32, I32, I32, I32, I32, I32, I32], [I32]) => {
            // `blake2_f`
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>,
                          a0: i32,
                          a1: i32,
                          a2: i32,
                          a3: i32,
                          a4: i32,
                          a5: i32,
                          a6: i32,
                          a7: i32,
                          a8: i32,
                          a9: i32,
                          a10: i32,
                          a11: i32|
                          -> wasmtime::Result<i32> {
                        let args = [
                            u64::from(a0 as u32),
                            u64::from(a1 as u32),
                            u64::from(a2 as u32),
                            u64::from(a3 as u32),
                            u64::from(a4 as u32),
                            u64::from(a5 as u32),
                            u64::from(a6 as u32),
                            u64::from(a7 as u32),
                            u64::from(a8 as u32),
                            u64::from(a9 as u32),
                            u64::from(a10 as u32),
                            u64::from(a11 as u32),
                        ];
                        dispatch_env_call(&mut caller, intrinsic_id, &sym, &args)
                            .map(|r| r.unwrap_or(0) as i32)
                    },
                )
                .map_err(map_err)?;
        }

        // Generic fallback for rare high-arity or float-parameter host intrinsics
        // (e.g., `blake2_f` 12 params, `bls_*` 7–10 params, `printsf`/`printdf`).
        _ => {
            let result_ty = results.first().cloned();
            linker
                .func_new(
                    "env",
                    name,
                    func_ty.clone(),
                    move |mut caller: Caller<'_, CachedStoreState>,
                          raw_params: &[Val],
                          raw_results: &mut [Val]|
                          -> wasmtime::Result<()> {
                        let ret = if raw_params.len() <= MAX_INLINE_HOST_ARGS {
                            let mut buf = [0u64; MAX_INLINE_HOST_ARGS];
                            for (i, val) in raw_params.iter().enumerate() {
                                buf[i] = val_to_u64(val)?;
                            }
                            dispatch_env_call(
                                &mut caller,
                                intrinsic_id,
                                &sym,
                                &buf[..raw_params.len()],
                            )?
                        } else {
                            let mut vec = Vec::with_capacity(raw_params.len());
                            for val in raw_params {
                                vec.push(val_to_u64(val)?);
                            }
                            dispatch_env_call(&mut caller, intrinsic_id, &sym, &vec)?
                        };

                        if let Some(ref res_ty) = result_ty
                            && let Some(slot) = raw_results.first_mut()
                        {
                            *slot = u64_to_val(ret.unwrap_or(0), res_ty)?;
                        }
                        Ok(())
                    },
                )
                .map_err(map_err)?;
        }
    }

    Ok(())
}

/// Builds a reusable pre-linked `Linker<CachedStoreState>` for a module's exact imports.
pub(crate) fn build_module_linker(
    engine: &Engine,
    env_imports: &[EnvImportMeta],
    injected_imports: &[String],
) -> Result<Linker<CachedStoreState>, EngineError> {
    let mut linker: Linker<CachedStoreState> = Linker::new(engine);
    for env in env_imports {
        register_env_import(&mut linker, &env.name, &env.func_ty, env.host_fn_id)?;
    }
    for name in injected_imports {
        register_injected_import(&mut linker, name)?;
    }
    Ok(linker)
}

/// Starts the deadline of an invocation on `store`. It ends when the guard is dropped.
fn arm_deadline<'a>(
    store: &mut Store<CachedStoreState>,
    epoch_driver: &'a EpochDriver,
    deadline_us: u64,
) -> EpochGuard<'a> {
    let (guard, ticks, deadline) = epoch_driver.arm(deadline_us);
    store.data_mut().deadline = deadline;
    store.set_epoch_deadline(ticks);
    guard
}

/// Instantiates a fresh [`CachedInstance`] using pre-resolved `instance_pre` and `exports`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn instantiate_fresh(
    engine: &Engine,
    epoch_driver: &EpochDriver,
    instance_pre: &InstancePre<CachedStoreState>,
    exports: &PreResolvedExports,
    internal_exports: &Arc<InternalExportNames>,
    declared_initial_pages: Option<u32>,
    declared_max_pages: Option<u32>,
    count_env_host_calls: bool,
    has_start: bool,
    invocation: &ApplyInvocation,
    host: &mut dyn HostContext,
) -> Result<InstantiateOutcome, EngineError> {
    let max_memory_bytes = (invocation.max_pages as usize).saturating_mul(WASM_PAGE_BYTES);
    let init_pages = declared_initial_pages.unwrap_or(0);
    let state = CachedStoreState {
        max_pages: invocation.max_pages,
        declared_max_pages,
        max_call_depth: invocation.max_call_depth,
        count_env_host_calls,
        logical_pages: init_pages,
        high_water_pages: init_pages,
        internal_exports: Arc::clone(internal_exports),
        cached_memory: None,
        cached_depth_cur: None,
        cached_depth_max: None,
        cached_mem_bytes: None,
        recorded_trap: None,
        exited_code: None,
        host_slot: ScopedHostSlot::default(),
        deadline: None,
        limiter: DynamicMemoryLimiter { max_memory_bytes },
    };

    let mut store = Store::new(engine, state);
    store.limiter(|s| &mut s.limiter);
    store.epoch_deadline_callback(|state| {
        Ok(match state.data().deadline.and_then(ticks_left) {
            Some(ticks) => UpdateDeadline::Continue(ticks),
            None => UpdateDeadline::Interrupt,
        })
    });

    // Rewritten modules expose their start function as `exports.start` (PRR-033) and strip
    // `section 8` so instantiation only initializes memory/tables/elems/data, while `start`
    // runs inside `execute_on_instance` AFTER dynamic `max_call_depth` is configured. Keep the
    // legacy scoped-host instantiation path only for unrewritten modules with raw `section 8`.
    let instance_res = if has_start && exports.start.is_none() {
        let _epoch_guard = arm_deadline(&mut store, epoch_driver, invocation.deadline_us);
        with_scoped_host(&mut store, host, |s| instance_pre.instantiate(s))
    } else {
        store.set_epoch_deadline(SETUP_EPOCH_TICKS);
        instance_pre.instantiate(&mut store)
    };

    let instance = match instance_res {
        Ok(inst) => inst,
        Err(err) => {
            if let Some(code) = store.data().exited_code.or_else(|| host.exit_code()) {
                return Ok(InstantiateOutcome::Trapped(ExecutionOutcome::Exited {
                    code,
                }));
            }
            if let Some(trap) = store.data_mut().recorded_trap.take() {
                return Ok(InstantiateOutcome::Trapped(ExecutionOutcome::Trapped(trap)));
            }
            if let Some(trap) = err
                .downcast_ref::<Trap>()
                .or_else(|| err.chain().find_map(|cause| cause.downcast_ref::<Trap>()))
            {
                return Ok(InstantiateOutcome::Trapped(ExecutionOutcome::Trapped(
                    map_wasmtime_trap(*trap, invocation.max_call_depth),
                )));
            }
            if err.downcast_ref::<PoolConcurrencyLimitError>().is_some()
                || err
                    .chain()
                    .any(|cause| cause.is::<PoolConcurrencyLimitError>())
            {
                return Ok(InstantiateOutcome::PoolExhausted(format!(
                    "wasmtime pooling allocator concurrency limit reached: {err}"
                )));
            }
            // PRR-008: Deferred out-of-bounds active data/element segments may fail instantiation
            // with a descriptive error rather than a raw `Trap`; normalize them to deterministic
            // consensus traps matching `WasmiEngine` and `eos-vm::execution_context::reset`.
            let err_msg = err.to_string();
            if err_msg.contains("data segment does not fit") {
                return Ok(InstantiateOutcome::Trapped(ExecutionOutcome::Trapped(
                    TrapKind::MemoryOutOfBounds { offset: 0, len: 0 },
                )));
            }
            if err_msg.contains("element segment does not fit")
                || err_msg.contains("elements segment does not fit")
            {
                return Ok(InstantiateOutcome::Trapped(ExecutionOutcome::Trapped(
                    TrapKind::UndefinedTableElement,
                )));
            }
            return Err(EngineError::InstantiationFailed {
                reason: format!("wasmtime instantiation failed: {err}"),
            });
        }
    };

    let memory = exports
        .memory
        .as_ref()
        .and_then(|idx| instance.get_module_export(&mut store, idx))
        .and_then(Extern::into_memory);
    let depth_cur_global = if count_env_host_calls {
        exports
            .depth_cur_global
            .as_ref()
            .and_then(|idx| instance.get_module_export(&mut store, idx))
            .and_then(Extern::into_global)
    } else {
        None
    };
    let depth_max_global = exports
        .depth_max_global
        .as_ref()
        .and_then(|idx| instance.get_module_export(&mut store, idx))
        .and_then(Extern::into_global);
    let mem_bytes_global = exports
        .mem_bytes_global
        .as_ref()
        .and_then(|idx| instance.get_module_export(&mut store, idx))
        .and_then(Extern::into_global);

    {
        let data = store.data_mut();
        data.cached_memory = memory;
        data.cached_depth_cur = depth_cur_global;
        data.cached_depth_max = depth_max_global;
        data.cached_mem_bytes = mem_bytes_global;
    }

    let apply_fn = exports
        .apply
        .as_ref()
        .and_then(|idx| instance.get_module_export(&mut store, idx))
        .and_then(Extern::into_func)
        .ok_or_else(|| EngineError::InstantiationFailed {
            reason: "missing `apply(i64, i64, i64) -> ()` export".to_owned(),
        })?
        .typed::<(i64, i64, i64), ()>(&store)
        .map_err(|err| EngineError::InstantiationFailed {
            reason: format!("ill-typed `apply(i64, i64, i64) -> ()`: {err}"),
        })?;

    let start_fn = match exports.start.as_ref() {
        Some(idx) => Some(
            instance
                .get_module_export(&mut store, idx)
                .and_then(Extern::into_func)
                .ok_or_else(|| EngineError::InstantiationFailed {
                    reason: "missing internal `start() -> ()` export".to_owned(),
                })?
                .typed::<(), ()>(&store)
                .map_err(|err| EngineError::InstantiationFailed {
                    reason: format!("ill-typed internal `start() -> ()`: {err}"),
                })?,
        ),
        None => None,
    };

    Ok(InstantiateOutcome::Ready(Box::new(CachedInstance {
        store,
        instance,
        exports: exports.clone(),
        memory,
        apply_fn,
        start_fn,
        set_max_depth_fn: None,
        reset_globals_fn: None,
        reset_globals_resolved: false,
        set_max_depth_resolved: false,
        applied_max_call_depth: None,
        dirty: false,
    })))
}

/// Resets `inst` (when dirty), applies dynamic `max_call_depth` & `max_pages`, arms the
/// isolated per-engine epoch deadline, runs `apply(receiver, code, action)`, and normalizes
/// all traps identically to `WasmiEngine`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_on_instance(
    inst: &mut CachedInstance,
    epoch_driver: &EpochDriver,
    declared_initial_pages: Option<u32>,
    initial_data: &[PreparedDataSegment],
    may_shrink_memory: bool,
    invocation: &ApplyInvocation,
    host: &mut dyn HostContext,
) -> Result<ExecutionOutcome, EngineError> {
    let init_pages = declared_initial_pages.unwrap_or(0);
    let max_memory_bytes = (invocation.max_pages as usize).saturating_mul(WASM_PAGE_BYTES);

    let prev_high_water_pages = {
        let state = inst.store.data_mut();
        let prev_hw = state.high_water_pages.max(init_pages);
        state.max_pages = invocation.max_pages;
        state.max_call_depth = invocation.max_call_depth;
        state.logical_pages = init_pages;
        state.high_water_pages = init_pages;
        state.recorded_trap = None;
        state.exited_code = None;
        state.limiter.max_memory_bytes = max_memory_bytes;
        prev_hw
    };

    if inst.dirty {
        // 1. Clean-slate linear memory reset: zero ONLY pages actually touched during the
        //    previous invocation (`0..prev_high_water_pages * 64 KiB`), then replay active
        //    data segments in original WebAssembly instantiation order.
        if let Some(mem) = inst.memory {
            let dirty_bytes = (prev_high_water_pages as usize).saturating_mul(WASM_PAGE_BYTES);
            let data = mem.data_mut(&mut inst.store);
            let zero_end = dirty_bytes.min(data.len());
            data[..zero_end].fill(0);
            for seg in initial_data {
                if let Some(end) = seg.offset.checked_add(seg.bytes.len())
                    && end <= data.len()
                {
                    data[seg.offset..end].copy_from_slice(&seg.bytes);
                }
            }
        }

        // 2. Restore ALL mutable globals (contract globals, Fork #10 spill globals, Q7 depth
        //    globals, bad-sig flag, and memory-shrink globals). Lazily resolve `reset_globals_fn`
        //    on first reuse so 1-shot discarded instances pay zero lookup cost.
        if !inst.reset_globals_resolved {
            inst.reset_globals_fn = inst
                .exports
                .reset_globals
                .as_ref()
                .and_then(|idx| inst.instance.get_module_export(&mut inst.store, idx))
                .and_then(Extern::into_func)
                .and_then(|f| f.typed::<(), ()>(&inst.store).ok());
            inst.reset_globals_resolved = true;
        }
        if let Some(ref reset_fn) = inst.reset_globals_fn {
            inst.store.set_epoch_deadline(SETUP_EPOCH_TICKS);
            reset_fn
                .call(&mut inst.store, ())
                .map_err(|err| EngineError::InstantiationFailed {
                    reason: format!("failed to reset mutable globals: {err}"),
                })?;
        } else if let Some(mem_bytes_glob) = inst.store.data().cached_mem_bytes {
            let init_bytes = i64::from(init_pages) * (WASM_PAGE_BYTES as i64);
            let _ = mem_bytes_glob.set(&mut inst.store, Val::I64(init_bytes));
        }
    }

    // Mark dirty BEFORE entering contract bytecode so even an early trap triggers full
    // clean-slate reset on the next action.
    let was_dirty = inst.dirty;
    inst.dirty = true;

    // 3. Apply dynamic `max_call_depth` per invocation (Q7) — skipped when unchanged!
    //    `reset_globals_fn` already resets `depth_cur_global` to 0 while leaving `depth_max_global`
    //    intact, so we only update `depth_max_global` on first call or limit change (0 ns hot path!).
    if inst.applied_max_call_depth != Some(invocation.max_call_depth) {
        if let Some(depth_max_glob) = inst.store.data().cached_depth_max {
            depth_max_glob
                .set(&mut inst.store, Val::I32(invocation.max_call_depth as i32))
                .map_err(|err| EngineError::InstantiationFailed {
                    reason: format!("failed to initialize dynamic max_call_depth global: {err}"),
                })?;
            if was_dirty && inst.reset_globals_fn.is_none() {
                let depth_cur_glob = inst.store.data().cached_depth_cur.or_else(|| {
                    let g = inst
                        .exports
                        .depth_cur_global
                        .as_ref()
                        .and_then(|idx| inst.instance.get_module_export(&mut inst.store, idx))
                        .and_then(Extern::into_global);
                    inst.store.data_mut().cached_depth_cur = g;
                    g
                });
                if let Some(depth_cur_glob) = depth_cur_glob {
                    let _ = depth_cur_glob.set(&mut inst.store, Val::I32(0));
                }
            }
            inst.applied_max_call_depth = Some(invocation.max_call_depth);
        } else {
            if !inst.set_max_depth_resolved {
                inst.set_max_depth_fn = inst
                    .exports
                    .set_max_depth
                    .as_ref()
                    .and_then(|idx| inst.instance.get_module_export(&mut inst.store, idx))
                    .and_then(Extern::into_func)
                    .and_then(|f| f.typed::<i32, ()>(&inst.store).ok());
                inst.set_max_depth_resolved = true;
            }
            if let Some(ref set_depth_fn) = inst.set_max_depth_fn {
                inst.store.set_epoch_deadline(SETUP_EPOCH_TICKS);
                set_depth_fn
                    .call(&mut inst.store, invocation.max_call_depth as i32)
                    .map_err(|err| EngineError::InstantiationFailed {
                        reason: format!("failed to initialize dynamic max_call_depth: {err}"),
                    })?;
                inst.applied_max_call_depth = Some(invocation.max_call_depth);
            }
        }
    }

    let params = (
        invocation.receiver.as_u64() as i64,
        invocation.code.as_u64() as i64,
        invocation.action.as_u64() as i64,
    );

    let _epoch_guard = arm_deadline(&mut inst.store, epoch_driver, invocation.deadline_us);

    // PRR-033: Run rewritten `start` export (if any) AFTER dynamic `max_call_depth` has been
    // installed above and under the SAME armed epoch deadline as `apply`.
    let start_fn = &inst.start_fn;
    let apply_fn = &inst.apply_fn;
    let call_res = with_scoped_host(&mut inst.store, host, |s| {
        if let Some(start) = start_fn {
            start.call(&mut *s, ())?;
        }
        apply_fn.call(s, params)
    });

    match call_res {
        Ok(()) => Ok(ExecutionOutcome::Completed),
        Err(err) => classify_execution_trap(inst, &err, invocation, may_shrink_memory, host),
    }
}

fn classify_execution_trap(
    inst: &mut CachedInstance,
    err: &WasmtimeError,
    invocation: &ApplyInvocation,
    may_shrink_memory: bool,
    host: &dyn HostContext,
) -> Result<ExecutionOutcome, EngineError> {
    // 1. Clean early exit via `env.eosio_exit(code)` takes highest precedence.
    if let Some(code) = inst.store.data().exited_code.or_else(|| host.exit_code()) {
        return Ok(ExecutionOutcome::Exited { code });
    }

    // 2. Structured trap captured by a host callback, Q7 env depth guard, or SoftFloat trunc.
    if let Some(trap) = inst.store.data_mut().recorded_trap.take() {
        return Ok(ExecutionOutcome::Trapped(trap));
    }

    // 3. Asynchronous epoch interruption deadline timeout.
    if err.downcast_ref::<Trap>() == Some(&Trap::Interrupt) {
        return Ok(ExecutionOutcome::Trapped(TrapKind::DeadlineExceeded));
    }

    // 4. Q7 instrumented call-depth overflow (`$depth_cur > max_call_depth`).
    if let Some(ref idx) = inst.exports.get_depth
        && let Some(get_depth) = inst
            .instance
            .get_module_export(&mut inst.store, idx)
            .and_then(Extern::into_func)
            .and_then(|f| f.typed::<(), i32>(&inst.store).ok())
    {
        inst.store.set_epoch_deadline(SETUP_EPOCH_TICKS);
        if let Ok(depth) = get_depth.call(&mut inst.store, ())
            && (depth as u32) > invocation.max_call_depth
        {
            return Ok(ExecutionOutcome::Trapped(TrapKind::CallDepthExceeded {
                limit: invocation.max_call_depth,
            }));
        }
    }

    // 5. Shrunk-page vs never-allocated logical bounds trap from `memory.grow` rewriting.
    if may_shrink_memory
        && let Some(ref idx) = inst.exports.get_shrunk_page
        && let Some(get_page) = inst
            .instance
            .get_module_export(&mut inst.store, idx)
            .and_then(Extern::into_func)
            .and_then(|f| f.typed::<(), i32>(&inst.store).ok())
    {
        inst.store.set_epoch_deadline(SETUP_EPOCH_TICKS);
        if let Ok(page_i32) = get_page.call(&mut inst.store, ())
            && page_i32 >= 0
        {
            let page = page_i32 as u32;
            let logical_pages = inst.store.data().logical_pages;
            let backing_pages = inst
                .memory
                .map_or(logical_pages, |m| m.size(&inst.store) as u32);
            if page >= logical_pages && page < backing_pages {
                return Ok(ExecutionOutcome::Trapped(TrapKind::ShrunkPageAccess {
                    page,
                }));
            }
            return Ok(ExecutionOutcome::Trapped(TrapKind::MemoryOutOfBounds {
                offset: u64::from(page) * (WASM_PAGE_BYTES as u64),
                len: 1,
            }));
        }
    }

    // 6. High-arity `call_indirect` pre-spilling signature mismatch (Audit #08 Fork #2).
    if let Some(ref idx) = inst.exports.get_bad_sig
        && let Some(get_bad_sig) = inst
            .instance
            .get_module_export(&mut inst.store, idx)
            .and_then(Extern::into_func)
            .and_then(|f| f.typed::<(), i32>(&inst.store).ok())
    {
        inst.store.set_epoch_deadline(SETUP_EPOCH_TICKS);
        if let Ok(flag) = get_bad_sig.call(&mut inst.store, ())
            && flag != 0
        {
            return Ok(ExecutionOutcome::Trapped(
                TrapKind::IndirectCallTypeMismatch,
            ));
        }
    }

    // 7. Standard WebAssembly trap code mapping.
    // PRR-011 defense-in-depth: if Q7 depth instrumentation is active (`exports.get_depth` is
    // present) and step 4 confirmed `$depth_cur <= invocation.max_call_depth`, a native
    // `Trap::StackOverflow` indicates an undersized native stack rather than a legal consensus
    // call-depth violation; surface it as an engine fault instead of silently diverging!
    if let Some(trap) = err.downcast_ref::<Trap>() {
        if *trap == Trap::StackOverflow && inst.exports.get_depth.is_some() {
            return Err(EngineError::InstantiationFailed {
                reason: format!(
                    "native WASM stack exhausted before Q7 max_call_depth ({}) was reached; ensure max_wasm_stack_bytes and host thread stack are sized via WinchConfig::for_wasm_config / required_os_thread_stack_bytes",
                    invocation.max_call_depth
                ),
            });
        }
        return Ok(ExecutionOutcome::Trapped(map_wasmtime_trap(
            *trap,
            invocation.max_call_depth,
        )));
    }

    Ok(ExecutionOutcome::Trapped(TrapKind::Other {
        detail: err.to_string(),
    }))
}

fn map_wasmtime_trap(trap: Trap, max_call_depth: u32) -> TrapKind {
    match trap {
        Trap::UnreachableCodeReached => TrapKind::Unreachable,
        Trap::MemoryOutOfBounds => TrapKind::MemoryOutOfBounds { offset: 0, len: 0 },
        Trap::IntegerDivisionByZero => TrapKind::IntegerDivisionByZero,
        Trap::IntegerOverflow => TrapKind::IntegerOverflow,
        Trap::BadConversionToInteger => TrapKind::InvalidFloatToIntConversion,
        Trap::IndirectCallToNull | Trap::TableOutOfBounds => TrapKind::UndefinedTableElement,
        Trap::BadSignature => TrapKind::IndirectCallTypeMismatch,
        Trap::Interrupt | Trap::OutOfFuel => TrapKind::DeadlineExceeded,
        Trap::StackOverflow => TrapKind::CallDepthExceeded {
            limit: max_call_depth,
        },
        other => TrapKind::Other {
            detail: format!("{other:?}"),
        },
    }
}

fn val_to_u64(val: &Val) -> wasmtime::Result<u64> {
    match *val {
        Val::I32(v) => Ok(u64::from(v as u32)),
        Val::I64(v) => Ok(v as u64),
        Val::F32(bits) => Ok(u64::from(bits)),
        Val::F64(bits) => Ok(bits),
        _ => Err(WasmtimeError::from(Trap::BadSignature)),
    }
}

fn u64_to_val(bits: u64, ty: &ValType) -> wasmtime::Result<Val> {
    match ty {
        ValType::I32 => Ok(Val::I32(bits as i32)),
        ValType::I64 => Ok(Val::I64(bits as i64)),
        ValType::F32 => Ok(Val::F32(bits as u32)),
        ValType::F64 => Ok(Val::F64(bits)),
        _ => Err(WasmtimeError::from(Trap::BadSignature)),
    }
}
