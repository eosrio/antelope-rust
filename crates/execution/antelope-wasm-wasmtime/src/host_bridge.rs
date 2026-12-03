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

use antelope_wasm_engine::{ApplyInvocation, EngineError, ExecutionOutcome, HostContext, TrapKind};
use antelope_wasm_frontend::InternalExportNames;
use wasmtime::{
    Caller, Engine, Error as WasmtimeError, Extern, FuncType, Global, Linker, Memory, Module,
    ResourceLimiter, Store, Trap, TypedFunc, Val, ValType,
};

use crate::epoch::EpochDriver;
use crate::scoped_host::{HasScopedHostSlot, ScopedHostSlot, with_scoped_host};
use crate::softfloat_host::{InjectedWasmtimeState, register_injected_import};

pub(crate) const WASM_PAGE_BYTES: usize = 65_536;
const SETUP_EPOCH_TICKS: u64 = 10_000;
const MAX_INLINE_HOST_ARGS: usize = 16;

#[derive(Clone, Debug)]
pub(crate) struct PreparedDataSegment {
    pub offset: usize,
    pub bytes: Box<[u8]>,
}

#[derive(Clone, Debug)]
pub(crate) struct EnvImportMeta {
    pub name: String,
    pub func_ty: FuncType,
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
    pub internal_exports: Arc<InternalExportNames>,
    pub cached_memory: Option<Memory>,
    pub cached_depth_cur: Option<Global>,
    pub cached_mem_bytes: Option<Global>,
    pub recorded_trap: Option<TrapKind>,
    pub exited_code: Option<i32>,
    pub host_slot: ScopedHostSlot,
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

pub(crate) struct CachedInstance {
    pub store: Store<CachedStoreState>,
    pub memory: Option<Memory>,
    pub apply_fn: TypedFunc<(i64, i64, i64), ()>,
    pub set_max_depth_fn: Option<TypedFunc<i32, ()>>,
    pub get_depth_fn: Option<TypedFunc<(), i32>>,
    pub get_shrunk_page_fn: Option<TypedFunc<(), i32>>,
    pub get_bad_sig_fn: Option<TypedFunc<(), i32>>,
    pub reset_globals_fn: Option<TypedFunc<(), ()>>,
    pub dirty: bool,
}

impl CachedInstance {
    /// Returns `true` iff this instance's backing memory has not grown past its initial
    /// page count and its scoped host slot is guaranteed empty (safe to return to pool).
    #[inline]
    pub(crate) fn is_reusable(&self, declared_initial_pages: Option<u32>) -> bool {
        if !self.store.data().host_slot.is_empty() {
            return false;
        }
        if let Some(mem) = self.memory {
            let init_pages = declared_initial_pages.unwrap_or(0);
            if (mem.size(&self.store) as u32) != init_pages {
                return false;
            }
        }
        true
    }
}

pub(crate) enum InstantiateOutcome {
    Ready(Box<CachedInstance>),
    Trapped(ExecutionOutcome),
}

/// Core shared env-call dispatch invoked by both statically typed `Linker::func_wrap`
/// trampolines and the generic `Linker::func_new` fallback.
#[inline]
fn dispatch_env_call(
    caller: &mut Caller<'_, CachedStoreState>,
    symbol: &str,
    args: &[u64],
) -> Result<Option<u64>, WasmtimeError> {
    // Q7 call-depth check for `env.*` host calls (catches both direct calls and
    // `call_indirect` targeting an `env.*` import without double-counting).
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

    let mem = caller.data().cached_memory.or_else(|| {
        let mem_name = caller.data().internal_exports.memory.clone()?;
        let resolved = caller.get_export(&mem_name).and_then(Extern::into_memory);
        if let Some(m) = resolved {
            caller.data_mut().cached_memory = Some(m);
        }
        resolved
    });

    let outcome = if let Some(mem) = mem {
        // Wasmtime's `Memory::data_and_store_mut` returns disjoint `(&mut [u8], &mut T)`.
        let (mem_bytes, state) = mem.data_and_store_mut(&mut *caller);
        let logical_len = (state.logical_pages as usize)
            .saturating_mul(WASM_PAGE_BYTES)
            .min(mem_bytes.len());
        state
            .host_slot
            .call_host_with_memory(symbol, args, Some(&mut mem_bytes[..logical_len]))
    } else {
        caller
            .data_mut()
            .host_slot
            .call_host_with_memory(symbol, args, None)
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
) -> Result<(), EngineError> {
    let params: Vec<ValType> = func_ty.params().collect();
    let results: Vec<ValType> = func_ty.results().collect();

    let sym: Arc<str> = Arc::from(name);
    let map_err = |err: WasmtimeError| EngineError::InstantiationFailed {
        reason: format!("failed to link `env.{name}`: {err}"),
    };

    use ValType::{I32, I64};

    match (params.as_slice(), results.as_slice()) {
        // 0 params
        ([], []) => {
            linker
                .func_wrap(
                    "env",
                    name,
                    move |mut caller: Caller<'_, CachedStoreState>| -> wasmtime::Result<()> {
                        dispatch_env_call(&mut caller, &sym, &[]).map(|_| ())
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
                        dispatch_env_call(&mut caller, &sym, &[]).map(|r| r.unwrap_or(0) as i32)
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
                        dispatch_env_call(&mut caller, &sym, &[]).map(|r| r.unwrap_or(0) as i64)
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
                        dispatch_env_call(&mut caller, &sym, &args).map(|_| ())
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
                        dispatch_env_call(&mut caller, &sym, &args).map(|r| r.unwrap_or(0) as i32)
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
                        dispatch_env_call(&mut caller, &sym, &args).map(|_| ())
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
                        dispatch_env_call(&mut caller, &sym, &args).map(|r| r.unwrap_or(0) as i32)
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
                        dispatch_env_call(&mut caller, &sym, &args).map(|_| ())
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
                        dispatch_env_call(&mut caller, &sym, &args).map(|r| r.unwrap_or(0) as i32)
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
                        dispatch_env_call(&mut caller, &sym, &args).map(|_| ())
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
                        dispatch_env_call(&mut caller, &sym, &args).map(|_| ())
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
                        dispatch_env_call(&mut caller, &sym, &args).map(|r| r.unwrap_or(0) as i32)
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
                        dispatch_env_call(&mut caller, &sym, &args).map(|_| ())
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
                        dispatch_env_call(&mut caller, &sym, &args).map(|r| r.unwrap_or(0) as i32)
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
                        dispatch_env_call(&mut caller, &sym, &args).map(|r| r.unwrap_or(0) as i32)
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
                        dispatch_env_call(&mut caller, &sym, &args).map(|_| ())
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
                        dispatch_env_call(&mut caller, &sym, &args).map(|r| r.unwrap_or(0) as i32)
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
                        dispatch_env_call(&mut caller, &sym, &args).map(|_| ())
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
                        dispatch_env_call(&mut caller, &sym, &args).map(|r| r.unwrap_or(0) as i32)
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
                        dispatch_env_call(&mut caller, &sym, &args).map(|_| ())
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
                        dispatch_env_call(&mut caller, &sym, &args).map(|r| r.unwrap_or(0) as i32)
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
                        dispatch_env_call(&mut caller, &sym, &args).map(|_| ())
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
                        dispatch_env_call(&mut caller, &sym, &args).map(|r| r.unwrap_or(0) as i32)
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
                        dispatch_env_call(&mut caller, &sym, &args).map(|r| r.unwrap_or(0) as i32)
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
                        dispatch_env_call(&mut caller, &sym, &args).map(|r| r.unwrap_or(0) as i32)
                    },
                )
                .map_err(map_err)?;
        }
        ([I32, I64, I64, I64, I64], []) => {
            // `__multi3`, `__divti3`, `__udivti3`, `__modti3`, `__umodti3`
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
                        dispatch_env_call(&mut caller, &sym, &args).map(|_| ())
                    },
                )
                .map_err(map_err)?;
        }

        // 6 params (db_store_i64, alt_bn128_add/mul, mod_exp)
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
                        dispatch_env_call(&mut caller, &sym, &args).map(|r| r.unwrap_or(0) as i32)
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
                        dispatch_env_call(&mut caller, &sym, &args).map(|r| r.unwrap_or(0) as i32)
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
                            dispatch_env_call(&mut caller, &sym, &buf[..raw_params.len()])?
                        } else {
                            let mut vec = Vec::with_capacity(raw_params.len());
                            for val in raw_params {
                                vec.push(val_to_u64(val)?);
                            }
                            dispatch_env_call(&mut caller, &sym, &vec)?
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
        register_env_import(&mut linker, &env.name, &env.func_ty)?;
    }
    for name in injected_imports {
        register_injected_import(&mut linker, name)?;
    }
    Ok(linker)
}

/// Instantiates a fresh [`CachedInstance`] using `linker` and `compiled_module`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn instantiate_fresh(
    engine: &Engine,
    epoch_driver: &EpochDriver,
    compiled_module: &Module,
    linker: &Linker<CachedStoreState>,
    internal_exports: &Arc<InternalExportNames>,
    declared_initial_pages: Option<u32>,
    declared_max_pages: Option<u32>,
    count_env_host_calls: bool,
    has_start: bool,
    invocation: &ApplyInvocation,
    host: &mut dyn HostContext,
) -> Result<InstantiateOutcome, EngineError> {
    let max_memory_bytes = (invocation.max_pages as usize).saturating_mul(WASM_PAGE_BYTES);
    let state = CachedStoreState {
        max_pages: invocation.max_pages,
        declared_max_pages,
        max_call_depth: invocation.max_call_depth,
        count_env_host_calls,
        logical_pages: declared_initial_pages.unwrap_or(0),
        internal_exports: Arc::clone(internal_exports),
        cached_memory: None,
        cached_depth_cur: None,
        cached_mem_bytes: None,
        recorded_trap: None,
        exited_code: None,
        host_slot: ScopedHostSlot::default(),
        limiter: DynamicMemoryLimiter { max_memory_bytes },
    };

    let mut store = Store::new(engine, state);
    store.limiter(|s| &mut s.limiter);
    store.epoch_deadline_trap();

    let instance_res = if has_start {
        let (_epoch_guard, ticks) = epoch_driver.arm(invocation.deadline_us);
        store.set_epoch_deadline(ticks);
        with_scoped_host(&mut store, host, |s| linker.instantiate(s, compiled_module))
    } else {
        store.set_epoch_deadline(SETUP_EPOCH_TICKS);
        linker.instantiate(&mut store, compiled_module)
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
            if let Some(trap) = err.downcast_ref::<Trap>() {
                return Ok(InstantiateOutcome::Trapped(ExecutionOutcome::Trapped(
                    map_wasmtime_trap(*trap, invocation.max_call_depth),
                )));
            }
            return Err(EngineError::InstantiationFailed {
                reason: format!("wasmtime instantiation failed: {err}"),
            });
        }
    };

    let memory = internal_exports
        .memory
        .as_deref()
        .and_then(|name| instance.get_memory(&mut store, name));
    let depth_cur_global = internal_exports
        .depth_cur_global
        .as_deref()
        .and_then(|name| instance.get_global(&mut store, name));
    let mem_bytes_global = internal_exports
        .mem_bytes_global
        .as_deref()
        .and_then(|name| instance.get_global(&mut store, name));

    {
        let data = store.data_mut();
        data.cached_memory = memory;
        data.cached_depth_cur = depth_cur_global;
        data.cached_mem_bytes = mem_bytes_global;
    }

    let apply_fn = instance
        .get_typed_func::<(i64, i64, i64), ()>(&mut store, "apply")
        .map_err(|err| EngineError::InstantiationFailed {
            reason: format!("missing or ill-typed `apply(i64, i64, i64) -> ()`: {err}"),
        })?;
    let set_max_depth_fn = internal_exports
        .set_max_depth
        .as_deref()
        .and_then(|name| instance.get_typed_func::<i32, ()>(&mut store, name).ok());
    let get_depth_fn = internal_exports
        .get_depth
        .as_deref()
        .and_then(|name| instance.get_typed_func::<(), i32>(&mut store, name).ok());
    let get_shrunk_page_fn = internal_exports
        .get_shrunk_page
        .as_deref()
        .and_then(|name| instance.get_typed_func::<(), i32>(&mut store, name).ok());
    let get_bad_sig_fn = internal_exports
        .get_bad_sig
        .as_deref()
        .and_then(|name| instance.get_typed_func::<(), i32>(&mut store, name).ok());
    let reset_globals_fn = internal_exports
        .reset_globals
        .as_deref()
        .and_then(|name| instance.get_typed_func::<(), ()>(&mut store, name).ok());

    Ok(InstantiateOutcome::Ready(Box::new(CachedInstance {
        store,
        memory,
        apply_fn,
        set_max_depth_fn,
        get_depth_fn,
        get_shrunk_page_fn,
        get_bad_sig_fn,
        reset_globals_fn,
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

    {
        let state = inst.store.data_mut();
        state.max_pages = invocation.max_pages;
        state.max_call_depth = invocation.max_call_depth;
        state.logical_pages = init_pages;
        state.recorded_trap = None;
        state.exited_code = None;
        state.limiter.max_memory_bytes = max_memory_bytes;
    }

    if inst.dirty {
        // 1. Clean-slate linear memory reset: zero initial pages and replay active data segments
        //    in original WebAssembly instantiation order.
        if let Some(mem) = inst.memory {
            let data = mem.data_mut(&mut inst.store);
            data.fill(0);
            for seg in initial_data {
                if let Some(end) = seg.offset.checked_add(seg.bytes.len())
                    && end <= data.len()
                {
                    data[seg.offset..end].copy_from_slice(&seg.bytes);
                }
            }
        }

        // 2. Restore ALL mutable globals (contract globals, Fork #10 spill globals, Q7 depth
        //    globals, bad-sig flag, and memory-shrink globals).
        if let Some(ref reset_fn) = inst.reset_globals_fn {
            inst.store.set_epoch_deadline(SETUP_EPOCH_TICKS);
            reset_fn
                .call(&mut inst.store, ())
                .map_err(|err| EngineError::InstantiationFailed {
                    reason: format!("failed to reset mutable globals: {err}"),
                })?;
        }
    }

    // Mark dirty BEFORE entering contract bytecode so even an early trap triggers full
    // clean-slate reset on the next action.
    inst.dirty = true;

    // 3. Apply dynamic `max_call_depth` per invocation (Q7).
    if let Some(ref set_depth_fn) = inst.set_max_depth_fn {
        inst.store.set_epoch_deadline(SETUP_EPOCH_TICKS);
        set_depth_fn
            .call(&mut inst.store, invocation.max_call_depth as i32)
            .map_err(|err| EngineError::InstantiationFailed {
                reason: format!("failed to initialize dynamic max_call_depth: {err}"),
            })?;
    }

    let params = (
        invocation.receiver.as_u64() as i64,
        invocation.code.as_u64() as i64,
        invocation.action.as_u64() as i64,
    );

    let (_epoch_guard, ticks) = epoch_driver.arm(invocation.deadline_us);
    inst.store.set_epoch_deadline(ticks);

    let call_res = with_scoped_host(&mut inst.store, host, |s| inst.apply_fn.call(s, params));

    match call_res {
        Ok(()) => Ok(ExecutionOutcome::Completed),
        Err(err) => Ok(classify_execution_trap(
            inst,
            &err,
            invocation,
            may_shrink_memory,
            host,
        )),
    }
}

fn classify_execution_trap(
    inst: &mut CachedInstance,
    err: &WasmtimeError,
    invocation: &ApplyInvocation,
    may_shrink_memory: bool,
    host: &dyn HostContext,
) -> ExecutionOutcome {
    // 1. Clean early exit via `env.eosio_exit(code)` takes highest precedence.
    if let Some(code) = inst.store.data().exited_code.or_else(|| host.exit_code()) {
        return ExecutionOutcome::Exited { code };
    }

    // 2. Structured trap captured by a host callback, Q7 env depth guard, or SoftFloat trunc.
    if let Some(trap) = inst.store.data_mut().recorded_trap.take() {
        return ExecutionOutcome::Trapped(trap);
    }

    // 3. Asynchronous epoch interruption deadline timeout.
    if err.downcast_ref::<Trap>() == Some(&Trap::Interrupt) {
        return ExecutionOutcome::Trapped(TrapKind::DeadlineExceeded);
    }

    // 4. Q7 instrumented call-depth overflow (`$depth_cur > max_call_depth`).
    if let Some(ref get_depth) = inst.get_depth_fn {
        inst.store.set_epoch_deadline(SETUP_EPOCH_TICKS);
        if let Ok(depth) = get_depth.call(&mut inst.store, ())
            && (depth as u32) > invocation.max_call_depth
        {
            return ExecutionOutcome::Trapped(TrapKind::CallDepthExceeded {
                limit: invocation.max_call_depth,
            });
        }
    }

    // 5. Shrunk-page vs never-allocated logical bounds trap from `memory.grow` rewriting.
    if may_shrink_memory && let Some(ref get_page) = inst.get_shrunk_page_fn {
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
                return ExecutionOutcome::Trapped(TrapKind::ShrunkPageAccess { page });
            }
            return ExecutionOutcome::Trapped(TrapKind::MemoryOutOfBounds {
                offset: u64::from(page) * (WASM_PAGE_BYTES as u64),
                len: 1,
            });
        }
    }

    // 6. High-arity `call_indirect` pre-spilling signature mismatch (Audit #08 Fork #2).
    if let Some(ref get_bad_sig) = inst.get_bad_sig_fn {
        inst.store.set_epoch_deadline(SETUP_EPOCH_TICKS);
        if let Ok(flag) = get_bad_sig.call(&mut inst.store, ())
            && flag != 0
        {
            return ExecutionOutcome::Trapped(TrapKind::IndirectCallTypeMismatch);
        }
    }

    // 7. Standard WebAssembly trap code mapping.
    if let Some(trap) = err.downcast_ref::<Trap>() {
        return ExecutionOutcome::Trapped(map_wasmtime_trap(*trap, invocation.max_call_depth));
    }

    ExecutionOutcome::Trapped(TrapKind::Other {
        detail: err.to_string(),
    })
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
