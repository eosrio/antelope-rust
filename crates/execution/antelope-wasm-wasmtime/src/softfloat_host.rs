//! Wasmtime host callback registration for `eosio_injection.*` imports
//! (Approach A SoftFloat ops and signed-negative `memory.grow` / `memory.size` hooks).
//!
//! While Winch and Cranelift default to Approach B (`SoftFloatPlacement::InModulePureWasm`,
//! zero float host calls), supporting `eosio_injection.*` imports ensures Wasmtime can also
//! execute Approach A rewritten modules (for lockstep verification against `WasmFrontend::for_wasmi()`
//! and Approach A vs. Approach B compiled-tier benchmarks) with 100% bit-exact parity.

use antelope_softfloat::{
    F32Bits, F64Bits, INJECTED_MODULE_NAME, f32_abs, f32_add, f32_ceil, f32_copysign, f32_div,
    f32_eq, f32_floor, f32_ge, f32_gt, f32_le, f32_lt, f32_max, f32_min, f32_mul, f32_ne,
    f32_nearest, f32_neg, f32_promote, f32_sqrt, f32_sub, f32_to_i32_s, f32_to_i32_u, f32_to_i64_s,
    f32_to_i64_u, f32_trunc, f64_abs, f64_add, f64_ceil, f64_copysign, f64_demote, f64_div, f64_eq,
    f64_floor, f64_ge, f64_gt, f64_le, f64_lt, f64_max, f64_min, f64_mul, f64_ne, f64_nearest,
    f64_neg, f64_sqrt, f64_sub, f64_to_i32_s, f64_to_i32_u, f64_to_i64_s, f64_to_i64_u, f64_trunc,
    i32_to_f32, i32_to_f64, i64_to_f32, i64_to_f64, ui32_to_f32, ui32_to_f64, ui64_to_f32,
    ui64_to_f64,
};
use antelope_wasm_engine::{EngineError, TrapKind};
use antelope_wasm_frontend::{MEMORY_GROW_IMPORT, MEMORY_SIZE_IMPORT};
use wasmtime::{Caller, Error as WasmtimeError, Global, Linker, Memory, Trap, Val};

const WASM_PAGE_BYTES: usize = 65_536;

/// Minimal store state interface required by `eosio_injection.*` callbacks in Wasmtime.
pub(crate) trait InjectedWasmtimeState: 'static {
    fn record_trap(&mut self, trap: TrapKind);
    fn max_pages(&self) -> u32;
    fn declared_max_pages(&self) -> Option<u32>;
    fn logical_pages(&self) -> u32;
    fn set_logical_pages(&mut self, pages: u32);
    fn bump_high_water_pages(&mut self, pages: u32);
    fn cached_memory(&self) -> Option<Memory>;
    fn set_cached_memory(&mut self, mem: Memory);
    fn cached_mem_bytes_global(&self) -> Option<Global>;
    fn set_cached_mem_bytes_global(&mut self, glob: Global);
    fn memory_export_name(&self) -> Option<&str>;
    fn mem_bytes_global_name(&self) -> Option<&str>;
}

fn map_linker_err(name: &str, err: WasmtimeError) -> EngineError {
    EngineError::InstantiationFailed {
        reason: format!("failed to link `{INJECTED_MODULE_NAME}.{name}`: {err}"),
    }
}

fn find_memory<T: InjectedWasmtimeState>(caller: &mut Caller<'_, T>) -> Option<Memory> {
    if let Some(mem) = caller.data().cached_memory() {
        return Some(mem);
    }
    let export_name = caller.data().memory_export_name()?.to_owned();
    let mem = caller
        .get_export(&export_name)
        .and_then(wasmtime::Extern::into_memory)?;
    caller.data_mut().set_cached_memory(mem);
    Some(mem)
}

/// Registers a single requested `eosio_injection.<name>` import on `linker`.
#[inline(never)]
pub(crate) fn register_injected_import<T: InjectedWasmtimeState>(
    linker: &mut Linker<T>,
    name: &str,
) -> Result<(), EngineError> {
    let m = INJECTED_MODULE_NAME;
    match name {
        MEMORY_GROW_IMPORT => register_memory_grow(linker),
        MEMORY_SIZE_IMPORT => register_memory_size(linker),

        // 20 f32 ops
        "_eosio_f32_add" => {
            linker
                .func_wrap(m, name, |a: f32, b: f32| {
                    f32::from_bits(f32_add(F32Bits(a.to_bits()), F32Bits(b.to_bits())).0)
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f32_sub" => {
            linker
                .func_wrap(m, name, |a: f32, b: f32| {
                    f32::from_bits(f32_sub(F32Bits(a.to_bits()), F32Bits(b.to_bits())).0)
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f32_mul" => {
            linker
                .func_wrap(m, name, |a: f32, b: f32| {
                    f32::from_bits(f32_mul(F32Bits(a.to_bits()), F32Bits(b.to_bits())).0)
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f32_div" => {
            linker
                .func_wrap(m, name, |a: f32, b: f32| {
                    f32::from_bits(f32_div(F32Bits(a.to_bits()), F32Bits(b.to_bits())).0)
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f32_min" => {
            linker
                .func_wrap(m, name, |a: f32, b: f32| {
                    f32::from_bits(f32_min(F32Bits(a.to_bits()), F32Bits(b.to_bits())).0)
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f32_max" => {
            linker
                .func_wrap(m, name, |a: f32, b: f32| {
                    f32::from_bits(f32_max(F32Bits(a.to_bits()), F32Bits(b.to_bits())).0)
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f32_copysign" => {
            linker
                .func_wrap(m, name, |a: f32, b: f32| {
                    f32::from_bits(f32_copysign(F32Bits(a.to_bits()), F32Bits(b.to_bits())).0)
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f32_abs" => {
            linker
                .func_wrap(m, name, |a: f32| {
                    f32::from_bits(f32_abs(F32Bits(a.to_bits())).0)
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f32_neg" => {
            linker
                .func_wrap(m, name, |a: f32| {
                    f32::from_bits(f32_neg(F32Bits(a.to_bits())).0)
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f32_sqrt" => {
            linker
                .func_wrap(m, name, |a: f32| {
                    f32::from_bits(f32_sqrt(F32Bits(a.to_bits())).0)
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f32_ceil" => {
            linker
                .func_wrap(m, name, |a: f32| {
                    f32::from_bits(f32_ceil(F32Bits(a.to_bits())).0)
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f32_floor" => {
            linker
                .func_wrap(m, name, |a: f32| {
                    f32::from_bits(f32_floor(F32Bits(a.to_bits())).0)
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f32_trunc" => {
            linker
                .func_wrap(m, name, |a: f32| {
                    f32::from_bits(f32_trunc(F32Bits(a.to_bits())).0)
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f32_nearest" => {
            linker
                .func_wrap(m, name, |a: f32| {
                    f32::from_bits(f32_nearest(F32Bits(a.to_bits())).0)
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f32_eq" => {
            linker
                .func_wrap(m, name, |a: f32, b: f32| -> i32 {
                    i32::from(f32_eq(F32Bits(a.to_bits()), F32Bits(b.to_bits())))
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f32_ne" => {
            linker
                .func_wrap(m, name, |a: f32, b: f32| -> i32 {
                    i32::from(f32_ne(F32Bits(a.to_bits()), F32Bits(b.to_bits())))
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f32_lt" => {
            linker
                .func_wrap(m, name, |a: f32, b: f32| -> i32 {
                    i32::from(f32_lt(F32Bits(a.to_bits()), F32Bits(b.to_bits())))
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f32_le" => {
            linker
                .func_wrap(m, name, |a: f32, b: f32| -> i32 {
                    i32::from(f32_le(F32Bits(a.to_bits()), F32Bits(b.to_bits())))
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f32_gt" => {
            linker
                .func_wrap(m, name, |a: f32, b: f32| -> i32 {
                    i32::from(f32_gt(F32Bits(a.to_bits()), F32Bits(b.to_bits())))
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f32_ge" => {
            linker
                .func_wrap(m, name, |a: f32, b: f32| -> i32 {
                    i32::from(f32_ge(F32Bits(a.to_bits()), F32Bits(b.to_bits())))
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }

        _ => register_f64_and_conv(linker, name),
    }
}

#[inline(never)]
fn register_f64_and_conv<T: InjectedWasmtimeState>(
    linker: &mut Linker<T>,
    name: &str,
) -> Result<(), EngineError> {
    let m = INJECTED_MODULE_NAME;
    match name {
        "_eosio_f64_add" => {
            linker
                .func_wrap(m, name, |a: f64, b: f64| {
                    f64::from_bits(f64_add(F64Bits(a.to_bits()), F64Bits(b.to_bits())).0)
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f64_sub" => {
            linker
                .func_wrap(m, name, |a: f64, b: f64| {
                    f64::from_bits(f64_sub(F64Bits(a.to_bits()), F64Bits(b.to_bits())).0)
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f64_mul" => {
            linker
                .func_wrap(m, name, |a: f64, b: f64| {
                    f64::from_bits(f64_mul(F64Bits(a.to_bits()), F64Bits(b.to_bits())).0)
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f64_div" => {
            linker
                .func_wrap(m, name, |a: f64, b: f64| {
                    f64::from_bits(f64_div(F64Bits(a.to_bits()), F64Bits(b.to_bits())).0)
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f64_min" => {
            linker
                .func_wrap(m, name, |a: f64, b: f64| {
                    f64::from_bits(f64_min(F64Bits(a.to_bits()), F64Bits(b.to_bits())).0)
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f64_max" => {
            linker
                .func_wrap(m, name, |a: f64, b: f64| {
                    f64::from_bits(f64_max(F64Bits(a.to_bits()), F64Bits(b.to_bits())).0)
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f64_copysign" => {
            linker
                .func_wrap(m, name, |a: f64, b: f64| {
                    f64::from_bits(f64_copysign(F64Bits(a.to_bits()), F64Bits(b.to_bits())).0)
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f64_abs" => {
            linker
                .func_wrap(m, name, |a: f64| {
                    f64::from_bits(f64_abs(F64Bits(a.to_bits())).0)
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f64_neg" => {
            linker
                .func_wrap(m, name, |a: f64| {
                    f64::from_bits(f64_neg(F64Bits(a.to_bits())).0)
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f64_sqrt" => {
            linker
                .func_wrap(m, name, |a: f64| {
                    f64::from_bits(f64_sqrt(F64Bits(a.to_bits())).0)
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f64_ceil" => {
            linker
                .func_wrap(m, name, |a: f64| {
                    f64::from_bits(f64_ceil(F64Bits(a.to_bits())).0)
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f64_floor" => {
            linker
                .func_wrap(m, name, |a: f64| {
                    f64::from_bits(f64_floor(F64Bits(a.to_bits())).0)
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f64_trunc" => {
            linker
                .func_wrap(m, name, |a: f64| {
                    f64::from_bits(f64_trunc(F64Bits(a.to_bits())).0)
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f64_nearest" => {
            linker
                .func_wrap(m, name, |a: f64| {
                    f64::from_bits(f64_nearest(F64Bits(a.to_bits())).0)
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f64_eq" => {
            linker
                .func_wrap(m, name, |a: f64, b: f64| -> i32 {
                    i32::from(f64_eq(F64Bits(a.to_bits()), F64Bits(b.to_bits())))
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f64_ne" => {
            linker
                .func_wrap(m, name, |a: f64, b: f64| -> i32 {
                    i32::from(f64_ne(F64Bits(a.to_bits()), F64Bits(b.to_bits())))
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f64_lt" => {
            linker
                .func_wrap(m, name, |a: f64, b: f64| -> i32 {
                    i32::from(f64_lt(F64Bits(a.to_bits()), F64Bits(b.to_bits())))
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f64_le" => {
            linker
                .func_wrap(m, name, |a: f64, b: f64| -> i32 {
                    i32::from(f64_le(F64Bits(a.to_bits()), F64Bits(b.to_bits())))
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f64_gt" => {
            linker
                .func_wrap(m, name, |a: f64, b: f64| -> i32 {
                    i32::from(f64_gt(F64Bits(a.to_bits()), F64Bits(b.to_bits())))
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f64_ge" => {
            linker
                .func_wrap(m, name, |a: f64, b: f64| -> i32 {
                    i32::from(f64_ge(F64Bits(a.to_bits()), F64Bits(b.to_bits())))
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }

        // 18 conversions
        "_eosio_f32_promote" => {
            linker
                .func_wrap(m, name, |a: f32| {
                    f64::from_bits(f32_promote(F32Bits(a.to_bits())).0)
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f64_demote" => {
            linker
                .func_wrap(m, name, |a: f64| {
                    f32::from_bits(f64_demote(F64Bits(a.to_bits())).0)
                })
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f32_trunc_i32s" => {
            linker
                .func_wrap(
                    m,
                    name,
                    |mut caller: Caller<'_, T>, a: f32| -> Result<i32, WasmtimeError> {
                        f32_to_i32_s(F32Bits(a.to_bits())).ok_or_else(|| {
                            caller
                                .data_mut()
                                .record_trap(TrapKind::InvalidFloatToIntConversion);
                            WasmtimeError::from(Trap::BadConversionToInteger)
                        })
                    },
                )
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f64_trunc_i32s" => {
            linker
                .func_wrap(
                    m,
                    name,
                    |mut caller: Caller<'_, T>, a: f64| -> Result<i32, WasmtimeError> {
                        f64_to_i32_s(F64Bits(a.to_bits())).ok_or_else(|| {
                            caller
                                .data_mut()
                                .record_trap(TrapKind::InvalidFloatToIntConversion);
                            WasmtimeError::from(Trap::BadConversionToInteger)
                        })
                    },
                )
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f32_trunc_i32u" => {
            linker
                .func_wrap(
                    m,
                    name,
                    |mut caller: Caller<'_, T>, a: f32| -> Result<u32, WasmtimeError> {
                        f32_to_i32_u(F32Bits(a.to_bits())).ok_or_else(|| {
                            caller
                                .data_mut()
                                .record_trap(TrapKind::InvalidFloatToIntConversion);
                            WasmtimeError::from(Trap::BadConversionToInteger)
                        })
                    },
                )
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f64_trunc_i32u" => {
            linker
                .func_wrap(
                    m,
                    name,
                    |mut caller: Caller<'_, T>, a: f64| -> Result<u32, WasmtimeError> {
                        f64_to_i32_u(F64Bits(a.to_bits())).ok_or_else(|| {
                            caller
                                .data_mut()
                                .record_trap(TrapKind::InvalidFloatToIntConversion);
                            WasmtimeError::from(Trap::BadConversionToInteger)
                        })
                    },
                )
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f32_trunc_i64s" => {
            linker
                .func_wrap(
                    m,
                    name,
                    |mut caller: Caller<'_, T>, a: f32| -> Result<i64, WasmtimeError> {
                        f32_to_i64_s(F32Bits(a.to_bits())).ok_or_else(|| {
                            caller
                                .data_mut()
                                .record_trap(TrapKind::InvalidFloatToIntConversion);
                            WasmtimeError::from(Trap::BadConversionToInteger)
                        })
                    },
                )
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f64_trunc_i64s" => {
            linker
                .func_wrap(
                    m,
                    name,
                    |mut caller: Caller<'_, T>, a: f64| -> Result<i64, WasmtimeError> {
                        f64_to_i64_s(F64Bits(a.to_bits())).ok_or_else(|| {
                            caller
                                .data_mut()
                                .record_trap(TrapKind::InvalidFloatToIntConversion);
                            WasmtimeError::from(Trap::BadConversionToInteger)
                        })
                    },
                )
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f32_trunc_i64u" => {
            linker
                .func_wrap(
                    m,
                    name,
                    |mut caller: Caller<'_, T>, a: f32| -> Result<u64, WasmtimeError> {
                        f32_to_i64_u(F32Bits(a.to_bits())).ok_or_else(|| {
                            caller
                                .data_mut()
                                .record_trap(TrapKind::InvalidFloatToIntConversion);
                            WasmtimeError::from(Trap::BadConversionToInteger)
                        })
                    },
                )
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_f64_trunc_i64u" => {
            linker
                .func_wrap(
                    m,
                    name,
                    |mut caller: Caller<'_, T>, a: f64| -> Result<u64, WasmtimeError> {
                        f64_to_i64_u(F64Bits(a.to_bits())).ok_or_else(|| {
                            caller
                                .data_mut()
                                .record_trap(TrapKind::InvalidFloatToIntConversion);
                            WasmtimeError::from(Trap::BadConversionToInteger)
                        })
                    },
                )
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_i32_to_f32" => {
            linker
                .func_wrap(m, name, |a: i32| f32::from_bits(i32_to_f32(a).0))
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_i64_to_f32" => {
            linker
                .func_wrap(m, name, |a: i64| f32::from_bits(i64_to_f32(a).0))
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_ui32_to_f32" => {
            linker
                .func_wrap(m, name, |a: u32| f32::from_bits(ui32_to_f32(a).0))
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_ui64_to_f32" => {
            linker
                .func_wrap(m, name, |a: u64| f32::from_bits(ui64_to_f32(a).0))
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_i32_to_f64" => {
            linker
                .func_wrap(m, name, |a: i32| f64::from_bits(i32_to_f64(a).0))
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_i64_to_f64" => {
            linker
                .func_wrap(m, name, |a: i64| f64::from_bits(i64_to_f64(a).0))
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_ui32_to_f64" => {
            linker
                .func_wrap(m, name, |a: u32| f64::from_bits(ui32_to_f64(a).0))
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        "_eosio_ui64_to_f64" => {
            linker
                .func_wrap(m, name, |a: u64| f64::from_bits(ui64_to_f64(a).0))
                .map_err(|e| map_linker_err(name, e))?;
            Ok(())
        }
        other => Err(EngineError::InstantiationFailed {
            reason: format!("unknown injected import `{INJECTED_MODULE_NAME}.{other}`"),
        }),
    }
}

#[inline(never)]
fn register_memory_grow<T: InjectedWasmtimeState>(
    linker: &mut Linker<T>,
) -> Result<(), EngineError> {
    linker
        .func_wrap(
            INJECTED_MODULE_NAME,
            MEMORY_GROW_IMPORT,
            |mut caller: Caller<'_, T>, delta: i32| -> Result<i32, WasmtimeError> {
                let Some(mem) = find_memory(&mut caller) else {
                    return Ok(-1);
                };
                let old_pages = caller.data().logical_pages();
                let effective_max = caller
                    .data()
                    .max_pages()
                    .min(caller.data().declared_max_pages().unwrap_or(u32::MAX));

                let new_pages = if delta >= 0 {
                    let Some(target) = old_pages.checked_add(delta as u32) else {
                        return Ok(-1);
                    };
                    if target > effective_max {
                        return Ok(-1);
                    }
                    let backing_pages = mem.size(&caller) as u32;
                    if target > backing_pages {
                        let extra = u64::from(target - backing_pages);
                        if mem.grow(&mut caller, extra).is_err() {
                            return Ok(-1);
                        }
                    }
                    // Newly grown pages `[backing_pages, target)` returned by `mem.grow` are
                    // guaranteed zero-initialized by WebAssembly/Wasmtime; only zero previously
                    // committed backing pages `[old_pages, target.min(backing_pages))` that were
                    // shrunk and are now being re-exposed.
                    let reused_end_pages = target.min(backing_pages);
                    if reused_end_pages > old_pages {
                        let start = (old_pages as usize).saturating_mul(WASM_PAGE_BYTES);
                        let end = (reused_end_pages as usize).saturating_mul(WASM_PAGE_BYTES);
                        let data = mem.data_mut(&mut caller);
                        if end <= data.len() {
                            data[start..end].fill(0);
                        }
                    }
                    target
                } else {
                    let shrink = delta.unsigned_abs();
                    if shrink > old_pages {
                        return Ok(-1);
                    }
                    // When compiled without per-load/store software bounds checks (native hardware
                    // guard pages mode), an actual shrink (`0 < shrink <= old_pages`) cannot trap
                    // accesses to released backing pages without software checks. Signal a clean
                    // rollback & retry through the full software-bounds tier!
                    let has_software_mem_bounds = caller.data().cached_mem_bytes_global().is_some()
                        || caller.data().mem_bytes_global_name().is_some();
                    if !has_software_mem_bounds {
                        caller
                            .data_mut()
                            .record_trap(TrapKind::NegativeMemoryGrowFallback);
                        return Err(WasmtimeError::from(Trap::UnreachableCodeReached));
                    }
                    let target = old_pages - shrink;
                    let start = (target as usize).saturating_mul(WASM_PAGE_BYTES);
                    let end = (old_pages as usize).saturating_mul(WASM_PAGE_BYTES);
                    let data = mem.data_mut(&mut caller);
                    if end <= data.len() {
                        data[start..end].fill(0);
                    }
                    target
                };

                caller.data_mut().set_logical_pages(new_pages);
                caller.data_mut().bump_high_water_pages(new_pages);
                let mem_bytes_global = caller.data().cached_mem_bytes_global().or_else(|| {
                    let glob_name = caller.data().mem_bytes_global_name()?.to_owned();
                    let g = caller
                        .get_export(&glob_name)
                        .and_then(wasmtime::Extern::into_global)?;
                    caller.data_mut().set_cached_mem_bytes_global(g);
                    Some(g)
                });
                if let Some(mem_bytes_global) = mem_bytes_global {
                    let new_bytes = i64::from(new_pages) * (WASM_PAGE_BYTES as i64);
                    let _ = mem_bytes_global.set(&mut caller, Val::I64(new_bytes));
                }
                Ok(old_pages as i32)
            },
        )
        .map_err(|e| map_linker_err(MEMORY_GROW_IMPORT, e))?;
    Ok(())
}

#[inline(never)]
fn register_memory_size<T: InjectedWasmtimeState>(
    linker: &mut Linker<T>,
) -> Result<(), EngineError> {
    linker
        .func_wrap(
            INJECTED_MODULE_NAME,
            MEMORY_SIZE_IMPORT,
            |caller: Caller<'_, T>| -> i32 { caller.data().logical_pages() as i32 },
        )
        .map_err(|e| map_linker_err(MEMORY_SIZE_IMPORT, e))?;
    Ok(())
}
