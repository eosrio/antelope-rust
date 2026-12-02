//! Unified 3-engine WebAssembly execution & compilation harness for Phase 0 Spike 3.
//!
//! Wires:
//! - **`wasmi 2.0.5`** (`CompilationMode::Eager`, strict MVP + `mutable-global`)
//! - **`Wasmtime 51.0.0 Winch`** (`Strategy::Winch`, `signals_based_traps(true)`, `table_lazy_init(false)`)
//! - **`Wasmtime 51.0.0 Cranelift`** (`Strategy::Cranelift`, `OptLevel::Speed`, `compiler_inlining(Inlining::Yes)`)
//!
//! Registers all 58 `eosio_injection._eosio_*` SoftFloat host callbacks plus Antelope's
//! 128-bit `env.__addtf3` / `env.__multf3` linear-memory ABI builtins and `env.host_noop`.

use std::time::Instant;

use antelope_softfloat::{
    F32Bits, F64Bits, F128Bits, INJECTED_MODULE_NAME, f32_abs, f32_add, f32_ceil, f32_copysign,
    f32_div, f32_eq, f32_floor, f32_ge, f32_gt, f32_le, f32_lt, f32_max, f32_min, f32_mul, f32_ne,
    f32_nearest, f32_neg, f32_promote, f32_sqrt, f32_sub, f32_to_i32_s, f32_to_i32_u, f32_to_i64_s,
    f32_to_i64_u, f32_trunc, f64_abs, f64_add, f64_ceil, f64_copysign, f64_demote, f64_div, f64_eq,
    f64_floor, f64_ge, f64_gt, f64_le, f64_lt, f64_max, f64_min, f64_mul, f64_ne, f64_nearest,
    f64_neg, f64_sqrt, f64_sub, f64_to_i32_s, f64_to_i32_u, f64_to_i64_s, f64_to_i64_u, f64_trunc,
    f128_add, f128_mul, i32_to_f32, i32_to_f64, i64_to_f32, i64_to_f64, ui32_to_f32, ui32_to_f64,
    ui64_to_f32, ui64_to_f64,
};
use anyhow::{Context, Result, anyhow};
use serde::Serialize;

use crate::rewriter::SET_MAX_DEPTH_EXPORT;

/// WebAssembly execution engine under test.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum EngineKind {
    Wasmi,
    Winch,
    Cranelift,
}

impl EngineKind {
    /// All three engines evaluated by Spike 3.
    pub const ALL: [Self; 3] = [Self::Wasmi, Self::Winch, Self::Cranelift];

    /// Human-readable engine label including exact crate version.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Wasmi => "wasmi 2.0.5 (eager)",
            Self::Winch => "Wasmtime 51.0.0 (Winch)",
            Self::Cranelift => "Wasmtime 51.0.0 (Cranelift OptLevel::Speed + Inlining)",
        }
    }

    /// Short identifier for JSON & tables.
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Wasmi => "wasmi",
            Self::Winch => "winch",
            Self::Cranelift => "cranelift",
        }
    }
}

/// Builds a strict Antelope MVP + `mutable-global` `wasmi::Engine`.
pub fn build_wasmi_engine() -> wasmi::Engine {
    let mut cfg = wasmi::Config::default();
    cfg.compilation_mode(wasmi::CompilationMode::Eager);
    cfg.wasm_mutable_global(true);
    cfg.wasm_multi_value(false);
    cfg.wasm_multi_memory(false);
    cfg.wasm_bulk_memory(false);
    cfg.wasm_reference_types(false);
    cfg.wasm_tail_call(false);
    cfg.wasm_extended_const(false);
    cfg.wasm_sign_extension(false);
    cfg.wasm_saturating_float_to_int(false);
    cfg.wasm_custom_page_sizes(false);
    cfg.wasm_wide_arithmetic(false);
    cfg.floats(true);
    wasmi::Engine::new(&cfg)
}

/// Builds a `wasmtime::Engine` configured for either `Winch` or `Cranelift` (`OptLevel::Speed` + `Inlining::Yes`).
pub fn build_wasmtime_engine(kind: EngineKind) -> Result<wasmtime::Engine> {
    let mut cfg = wasmtime::Config::new();
    match kind {
        EngineKind::Winch => {
            cfg.strategy(wasmtime::Strategy::Winch);
            cfg.signals_based_traps(true);
            cfg.table_lazy_init(true);
        }
        EngineKind::Cranelift => {
            cfg.strategy(wasmtime::Strategy::Cranelift);
            cfg.cranelift_opt_level(wasmtime::OptLevel::Speed);
            cfg.compiler_inlining(wasmtime::Inlining::Yes);
        }
        EngineKind::Wasmi => unreachable!("build_wasmtime_engine called with Wasmi"),
    }
    wasmtime::Engine::new(&cfg).map_err(|e| anyhow!("building Wasmtime {kind:?} engine: {e}"))
}

/// Registers all 58 `eosio_injection.*` SoftFloat host callbacks + `env.__addtf3`, `env.__multf3`, `env.host_noop`
/// into a `wasmi::Linker<()>`. Split across `#[inline(never)]` helpers to keep debug-mode stack frames small.
fn register_wasmi_host_funcs(linker: &mut wasmi::Linker<()>) -> Result<()> {
    register_wasmi_f32(linker)?;
    register_wasmi_f64(linker)?;
    register_wasmi_conv_and_env(linker)
}

#[inline(never)]
fn register_wasmi_f32(linker: &mut wasmi::Linker<()>) -> Result<()> {
    let m = INJECTED_MODULE_NAME;

    // 20 f32 ops
    linker.func_wrap(m, "_eosio_f32_add", |a: f32, b: f32| {
        f32::from_bits(f32_add(F32Bits(a.to_bits()), F32Bits(b.to_bits())).0)
    })?;
    linker.func_wrap(m, "_eosio_f32_sub", |a: f32, b: f32| {
        f32::from_bits(f32_sub(F32Bits(a.to_bits()), F32Bits(b.to_bits())).0)
    })?;
    linker.func_wrap(m, "_eosio_f32_div", |a: f32, b: f32| {
        f32::from_bits(f32_div(F32Bits(a.to_bits()), F32Bits(b.to_bits())).0)
    })?;
    linker.func_wrap(m, "_eosio_f32_mul", |a: f32, b: f32| {
        f32::from_bits(f32_mul(F32Bits(a.to_bits()), F32Bits(b.to_bits())).0)
    })?;
    linker.func_wrap(m, "_eosio_f32_min", |a: f32, b: f32| {
        f32::from_bits(f32_min(F32Bits(a.to_bits()), F32Bits(b.to_bits())).0)
    })?;
    linker.func_wrap(m, "_eosio_f32_max", |a: f32, b: f32| {
        f32::from_bits(f32_max(F32Bits(a.to_bits()), F32Bits(b.to_bits())).0)
    })?;
    linker.func_wrap(m, "_eosio_f32_copysign", |a: f32, b: f32| {
        f32::from_bits(f32_copysign(F32Bits(a.to_bits()), F32Bits(b.to_bits())).0)
    })?;
    linker.func_wrap(m, "_eosio_f32_abs", |a: f32| {
        f32::from_bits(f32_abs(F32Bits(a.to_bits())).0)
    })?;
    linker.func_wrap(m, "_eosio_f32_neg", |a: f32| {
        f32::from_bits(f32_neg(F32Bits(a.to_bits())).0)
    })?;
    linker.func_wrap(m, "_eosio_f32_sqrt", |a: f32| {
        f32::from_bits(f32_sqrt(F32Bits(a.to_bits())).0)
    })?;
    linker.func_wrap(m, "_eosio_f32_ceil", |a: f32| {
        f32::from_bits(f32_ceil(F32Bits(a.to_bits())).0)
    })?;
    linker.func_wrap(m, "_eosio_f32_floor", |a: f32| {
        f32::from_bits(f32_floor(F32Bits(a.to_bits())).0)
    })?;
    linker.func_wrap(m, "_eosio_f32_trunc", |a: f32| {
        f32::from_bits(f32_trunc(F32Bits(a.to_bits())).0)
    })?;
    linker.func_wrap(m, "_eosio_f32_nearest", |a: f32| {
        f32::from_bits(f32_nearest(F32Bits(a.to_bits())).0)
    })?;
    linker.func_wrap(m, "_eosio_f32_eq", |a: f32, b: f32| -> i32 {
        f32_eq(F32Bits(a.to_bits()), F32Bits(b.to_bits())) as i32
    })?;
    linker.func_wrap(m, "_eosio_f32_ne", |a: f32, b: f32| -> i32 {
        f32_ne(F32Bits(a.to_bits()), F32Bits(b.to_bits())) as i32
    })?;
    linker.func_wrap(m, "_eosio_f32_lt", |a: f32, b: f32| -> i32 {
        f32_lt(F32Bits(a.to_bits()), F32Bits(b.to_bits())) as i32
    })?;
    linker.func_wrap(m, "_eosio_f32_le", |a: f32, b: f32| -> i32 {
        f32_le(F32Bits(a.to_bits()), F32Bits(b.to_bits())) as i32
    })?;
    linker.func_wrap(m, "_eosio_f32_gt", |a: f32, b: f32| -> i32 {
        f32_gt(F32Bits(a.to_bits()), F32Bits(b.to_bits())) as i32
    })?;
    linker.func_wrap(m, "_eosio_f32_ge", |a: f32, b: f32| -> i32 {
        f32_ge(F32Bits(a.to_bits()), F32Bits(b.to_bits())) as i32
    })?;
    Ok(())
}

#[inline(never)]
fn register_wasmi_f64(linker: &mut wasmi::Linker<()>) -> Result<()> {
    let m = INJECTED_MODULE_NAME;

    // 20 f64 ops
    linker.func_wrap(m, "_eosio_f64_add", |a: f64, b: f64| {
        f64::from_bits(f64_add(F64Bits(a.to_bits()), F64Bits(b.to_bits())).0)
    })?;
    linker.func_wrap(m, "_eosio_f64_sub", |a: f64, b: f64| {
        f64::from_bits(f64_sub(F64Bits(a.to_bits()), F64Bits(b.to_bits())).0)
    })?;
    linker.func_wrap(m, "_eosio_f64_div", |a: f64, b: f64| {
        f64::from_bits(f64_div(F64Bits(a.to_bits()), F64Bits(b.to_bits())).0)
    })?;
    linker.func_wrap(m, "_eosio_f64_mul", |a: f64, b: f64| {
        f64::from_bits(f64_mul(F64Bits(a.to_bits()), F64Bits(b.to_bits())).0)
    })?;
    linker.func_wrap(m, "_eosio_f64_min", |a: f64, b: f64| {
        f64::from_bits(f64_min(F64Bits(a.to_bits()), F64Bits(b.to_bits())).0)
    })?;
    linker.func_wrap(m, "_eosio_f64_max", |a: f64, b: f64| {
        f64::from_bits(f64_max(F64Bits(a.to_bits()), F64Bits(b.to_bits())).0)
    })?;
    linker.func_wrap(m, "_eosio_f64_copysign", |a: f64, b: f64| {
        f64::from_bits(f64_copysign(F64Bits(a.to_bits()), F64Bits(b.to_bits())).0)
    })?;
    linker.func_wrap(m, "_eosio_f64_abs", |a: f64| {
        f64::from_bits(f64_abs(F64Bits(a.to_bits())).0)
    })?;
    linker.func_wrap(m, "_eosio_f64_neg", |a: f64| {
        f64::from_bits(f64_neg(F64Bits(a.to_bits())).0)
    })?;
    linker.func_wrap(m, "_eosio_f64_sqrt", |a: f64| {
        f64::from_bits(f64_sqrt(F64Bits(a.to_bits())).0)
    })?;
    linker.func_wrap(m, "_eosio_f64_ceil", |a: f64| {
        f64::from_bits(f64_ceil(F64Bits(a.to_bits())).0)
    })?;
    linker.func_wrap(m, "_eosio_f64_floor", |a: f64| {
        f64::from_bits(f64_floor(F64Bits(a.to_bits())).0)
    })?;
    linker.func_wrap(m, "_eosio_f64_trunc", |a: f64| {
        f64::from_bits(f64_trunc(F64Bits(a.to_bits())).0)
    })?;
    linker.func_wrap(m, "_eosio_f64_nearest", |a: f64| {
        f64::from_bits(f64_nearest(F64Bits(a.to_bits())).0)
    })?;
    linker.func_wrap(m, "_eosio_f64_eq", |a: f64, b: f64| -> i32 {
        f64_eq(F64Bits(a.to_bits()), F64Bits(b.to_bits())) as i32
    })?;
    linker.func_wrap(m, "_eosio_f64_ne", |a: f64, b: f64| -> i32 {
        f64_ne(F64Bits(a.to_bits()), F64Bits(b.to_bits())) as i32
    })?;
    linker.func_wrap(m, "_eosio_f64_lt", |a: f64, b: f64| -> i32 {
        f64_lt(F64Bits(a.to_bits()), F64Bits(b.to_bits())) as i32
    })?;
    linker.func_wrap(m, "_eosio_f64_le", |a: f64, b: f64| -> i32 {
        f64_le(F64Bits(a.to_bits()), F64Bits(b.to_bits())) as i32
    })?;
    linker.func_wrap(m, "_eosio_f64_gt", |a: f64, b: f64| -> i32 {
        f64_gt(F64Bits(a.to_bits()), F64Bits(b.to_bits())) as i32
    })?;
    linker.func_wrap(m, "_eosio_f64_ge", |a: f64, b: f64| -> i32 {
        f64_ge(F64Bits(a.to_bits()), F64Bits(b.to_bits())) as i32
    })?;
    Ok(())
}

#[inline(never)]
fn register_wasmi_conv_and_env(linker: &mut wasmi::Linker<()>) -> Result<()> {
    let m = INJECTED_MODULE_NAME;
    let trap = || wasmi::Error::from(wasmi::TrapCode::UnreachableCodeReached);

    // 18 conversions
    linker.func_wrap(m, "_eosio_f32_promote", |a: f32| {
        f64::from_bits(f32_promote(F32Bits(a.to_bits())).0)
    })?;
    linker.func_wrap(m, "_eosio_f64_demote", |a: f64| {
        f32::from_bits(f64_demote(F64Bits(a.to_bits())).0)
    })?;
    linker.func_wrap(
        m,
        "_eosio_f32_trunc_i32s",
        move |a: f32| -> std::result::Result<i32, wasmi::Error> {
            f32_to_i32_s(F32Bits(a.to_bits())).ok_or_else(trap)
        },
    )?;
    linker.func_wrap(
        m,
        "_eosio_f64_trunc_i32s",
        move |a: f64| -> std::result::Result<i32, wasmi::Error> {
            f64_to_i32_s(F64Bits(a.to_bits())).ok_or_else(trap)
        },
    )?;
    linker.func_wrap(
        m,
        "_eosio_f32_trunc_i32u",
        move |a: f32| -> std::result::Result<u32, wasmi::Error> {
            f32_to_i32_u(F32Bits(a.to_bits())).ok_or_else(trap)
        },
    )?;
    linker.func_wrap(
        m,
        "_eosio_f64_trunc_i32u",
        move |a: f64| -> std::result::Result<u32, wasmi::Error> {
            f64_to_i32_u(F64Bits(a.to_bits())).ok_or_else(trap)
        },
    )?;
    linker.func_wrap(
        m,
        "_eosio_f32_trunc_i64s",
        move |a: f32| -> std::result::Result<i64, wasmi::Error> {
            f32_to_i64_s(F32Bits(a.to_bits())).ok_or_else(trap)
        },
    )?;
    linker.func_wrap(
        m,
        "_eosio_f64_trunc_i64s",
        move |a: f64| -> std::result::Result<i64, wasmi::Error> {
            f64_to_i64_s(F64Bits(a.to_bits())).ok_or_else(trap)
        },
    )?;
    linker.func_wrap(
        m,
        "_eosio_f32_trunc_i64u",
        move |a: f32| -> std::result::Result<u64, wasmi::Error> {
            f32_to_i64_u(F32Bits(a.to_bits())).ok_or_else(trap)
        },
    )?;
    linker.func_wrap(
        m,
        "_eosio_f64_trunc_i64u",
        move |a: f64| -> std::result::Result<u64, wasmi::Error> {
            f64_to_i64_u(F64Bits(a.to_bits())).ok_or_else(trap)
        },
    )?;
    linker.func_wrap(m, "_eosio_i32_to_f32", |a: i32| {
        f32::from_bits(i32_to_f32(a).0)
    })?;
    linker.func_wrap(m, "_eosio_i64_to_f32", |a: i64| {
        f32::from_bits(i64_to_f32(a).0)
    })?;
    linker.func_wrap(m, "_eosio_ui32_to_f32", |a: u32| {
        f32::from_bits(ui32_to_f32(a).0)
    })?;
    linker.func_wrap(m, "_eosio_ui64_to_f32", |a: u64| {
        f32::from_bits(ui64_to_f32(a).0)
    })?;
    linker.func_wrap(m, "_eosio_i32_to_f64", |a: i32| {
        f64::from_bits(i32_to_f64(a).0)
    })?;
    linker.func_wrap(m, "_eosio_i64_to_f64", |a: i64| {
        f64::from_bits(i64_to_f64(a).0)
    })?;
    linker.func_wrap(m, "_eosio_ui32_to_f64", |a: u32| {
        f64::from_bits(ui32_to_f64(a).0)
    })?;
    linker.func_wrap(m, "_eosio_ui64_to_f64", |a: u64| {
        f64::from_bits(ui64_to_f64(a).0)
    })?;

    // Antelope 128-bit `long double` builtins (linear-memory pointer ABI) + `env.host_noop`
    linker.func_wrap(
        "env",
        "__addtf3",
        move |mut caller: wasmi::Caller<'_, ()>,
              ret_ptr: i32,
              la: i64,
              ha: i64,
              lb: i64,
              hb: i64|
              -> std::result::Result<(), wasmi::Error> {
            let res = f128_add(
                F128Bits::from_lo_hi(la as u64, ha as u64),
                F128Bits::from_lo_hi(lb as u64, hb as u64),
            );
            let mem = caller
                .get_export("memory")
                .and_then(|e| e.into_memory())
                .ok_or_else(trap)?;
            let mut buf = [0u8; 16];
            buf[..8].copy_from_slice(&res.lo().to_le_bytes());
            buf[8..].copy_from_slice(&res.hi().to_le_bytes());
            mem.write(&mut caller, ret_ptr as usize, &buf)
                .map_err(|_| trap())
        },
    )?;
    linker.func_wrap(
        "env",
        "__multf3",
        move |mut caller: wasmi::Caller<'_, ()>,
              ret_ptr: i32,
              la: i64,
              ha: i64,
              lb: i64,
              hb: i64|
              -> std::result::Result<(), wasmi::Error> {
            let res = f128_mul(
                F128Bits::from_lo_hi(la as u64, ha as u64),
                F128Bits::from_lo_hi(lb as u64, hb as u64),
            );
            let mem = caller
                .get_export("memory")
                .and_then(|e| e.into_memory())
                .ok_or_else(trap)?;
            let mut buf = [0u8; 16];
            buf[..8].copy_from_slice(&res.lo().to_le_bytes());
            buf[8..].copy_from_slice(&res.hi().to_le_bytes());
            mem.write(&mut caller, ret_ptr as usize, &buf)
                .map_err(|_| trap())
        },
    )?;
    linker.func_wrap("env", "host_noop", |x: i32| -> i32 { x.wrapping_add(1) })?;

    Ok(())
}

/// Registers all 58 `eosio_injection.*` SoftFloat host callbacks + `env.__addtf3`, `env.__multf3`, `env.host_noop`
/// into a `wasmtime::Linker<()>`. Split across `#[inline(never)]` helpers to keep debug-mode stack frames small.
fn register_wasmtime_host_funcs(linker: &mut wasmtime::Linker<()>) -> Result<()> {
    register_wasmtime_f32(linker)?;
    register_wasmtime_f64(linker)?;
    register_wasmtime_conv_and_env(linker)
}

#[inline(never)]
fn register_wasmtime_f32(linker: &mut wasmtime::Linker<()>) -> Result<()> {
    let m = INJECTED_MODULE_NAME;
    let wt_err = |e: wasmtime::Error| anyhow!("{e}");

    // 20 f32 ops
    linker
        .func_wrap(m, "_eosio_f32_add", |a: f32, b: f32| {
            f32::from_bits(f32_add(F32Bits(a.to_bits()), F32Bits(b.to_bits())).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f32_sub", |a: f32, b: f32| {
            f32::from_bits(f32_sub(F32Bits(a.to_bits()), F32Bits(b.to_bits())).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f32_div", |a: f32, b: f32| {
            f32::from_bits(f32_div(F32Bits(a.to_bits()), F32Bits(b.to_bits())).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f32_mul", |a: f32, b: f32| {
            f32::from_bits(f32_mul(F32Bits(a.to_bits()), F32Bits(b.to_bits())).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f32_min", |a: f32, b: f32| {
            f32::from_bits(f32_min(F32Bits(a.to_bits()), F32Bits(b.to_bits())).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f32_max", |a: f32, b: f32| {
            f32::from_bits(f32_max(F32Bits(a.to_bits()), F32Bits(b.to_bits())).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f32_copysign", |a: f32, b: f32| {
            f32::from_bits(f32_copysign(F32Bits(a.to_bits()), F32Bits(b.to_bits())).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f32_abs", |a: f32| {
            f32::from_bits(f32_abs(F32Bits(a.to_bits())).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f32_neg", |a: f32| {
            f32::from_bits(f32_neg(F32Bits(a.to_bits())).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f32_sqrt", |a: f32| {
            f32::from_bits(f32_sqrt(F32Bits(a.to_bits())).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f32_ceil", |a: f32| {
            f32::from_bits(f32_ceil(F32Bits(a.to_bits())).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f32_floor", |a: f32| {
            f32::from_bits(f32_floor(F32Bits(a.to_bits())).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f32_trunc", |a: f32| {
            f32::from_bits(f32_trunc(F32Bits(a.to_bits())).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f32_nearest", |a: f32| {
            f32::from_bits(f32_nearest(F32Bits(a.to_bits())).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f32_eq", |a: f32, b: f32| -> i32 {
            f32_eq(F32Bits(a.to_bits()), F32Bits(b.to_bits())) as i32
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f32_ne", |a: f32, b: f32| -> i32 {
            f32_ne(F32Bits(a.to_bits()), F32Bits(b.to_bits())) as i32
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f32_lt", |a: f32, b: f32| -> i32 {
            f32_lt(F32Bits(a.to_bits()), F32Bits(b.to_bits())) as i32
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f32_le", |a: f32, b: f32| -> i32 {
            f32_le(F32Bits(a.to_bits()), F32Bits(b.to_bits())) as i32
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f32_gt", |a: f32, b: f32| -> i32 {
            f32_gt(F32Bits(a.to_bits()), F32Bits(b.to_bits())) as i32
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f32_ge", |a: f32, b: f32| -> i32 {
            f32_ge(F32Bits(a.to_bits()), F32Bits(b.to_bits())) as i32
        })
        .map_err(wt_err)?;
    Ok(())
}

#[inline(never)]
fn register_wasmtime_f64(linker: &mut wasmtime::Linker<()>) -> Result<()> {
    let m = INJECTED_MODULE_NAME;
    let wt_err = |e: wasmtime::Error| anyhow!("{e}");

    // 20 f64 ops
    linker
        .func_wrap(m, "_eosio_f64_add", |a: f64, b: f64| {
            f64::from_bits(f64_add(F64Bits(a.to_bits()), F64Bits(b.to_bits())).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f64_sub", |a: f64, b: f64| {
            f64::from_bits(f64_sub(F64Bits(a.to_bits()), F64Bits(b.to_bits())).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f64_div", |a: f64, b: f64| {
            f64::from_bits(f64_div(F64Bits(a.to_bits()), F64Bits(b.to_bits())).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f64_mul", |a: f64, b: f64| {
            f64::from_bits(f64_mul(F64Bits(a.to_bits()), F64Bits(b.to_bits())).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f64_min", |a: f64, b: f64| {
            f64::from_bits(f64_min(F64Bits(a.to_bits()), F64Bits(b.to_bits())).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f64_max", |a: f64, b: f64| {
            f64::from_bits(f64_max(F64Bits(a.to_bits()), F64Bits(b.to_bits())).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f64_copysign", |a: f64, b: f64| {
            f64::from_bits(f64_copysign(F64Bits(a.to_bits()), F64Bits(b.to_bits())).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f64_abs", |a: f64| {
            f64::from_bits(f64_abs(F64Bits(a.to_bits())).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f64_neg", |a: f64| {
            f64::from_bits(f64_neg(F64Bits(a.to_bits())).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f64_sqrt", |a: f64| {
            f64::from_bits(f64_sqrt(F64Bits(a.to_bits())).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f64_ceil", |a: f64| {
            f64::from_bits(f64_ceil(F64Bits(a.to_bits())).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f64_floor", |a: f64| {
            f64::from_bits(f64_floor(F64Bits(a.to_bits())).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f64_trunc", |a: f64| {
            f64::from_bits(f64_trunc(F64Bits(a.to_bits())).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f64_nearest", |a: f64| {
            f64::from_bits(f64_nearest(F64Bits(a.to_bits())).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f64_eq", |a: f64, b: f64| -> i32 {
            f64_eq(F64Bits(a.to_bits()), F64Bits(b.to_bits())) as i32
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f64_ne", |a: f64, b: f64| -> i32 {
            f64_ne(F64Bits(a.to_bits()), F64Bits(b.to_bits())) as i32
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f64_lt", |a: f64, b: f64| -> i32 {
            f64_lt(F64Bits(a.to_bits()), F64Bits(b.to_bits())) as i32
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f64_le", |a: f64, b: f64| -> i32 {
            f64_le(F64Bits(a.to_bits()), F64Bits(b.to_bits())) as i32
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f64_gt", |a: f64, b: f64| -> i32 {
            f64_gt(F64Bits(a.to_bits()), F64Bits(b.to_bits())) as i32
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f64_ge", |a: f64, b: f64| -> i32 {
            f64_ge(F64Bits(a.to_bits()), F64Bits(b.to_bits())) as i32
        })
        .map_err(wt_err)?;
    Ok(())
}

#[inline(never)]
fn register_wasmtime_conv_and_env(linker: &mut wasmtime::Linker<()>) -> Result<()> {
    let m = INJECTED_MODULE_NAME;
    let trap = || wasmtime::Error::from(wasmtime::Trap::UnreachableCodeReached);
    let wt_err = |e: wasmtime::Error| anyhow!("{e}");

    // 18 conversions
    linker
        .func_wrap(m, "_eosio_f32_promote", |a: f32| {
            f64::from_bits(f32_promote(F32Bits(a.to_bits())).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_f64_demote", |a: f64| {
            f32::from_bits(f64_demote(F64Bits(a.to_bits())).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(
            m,
            "_eosio_f32_trunc_i32s",
            move |a: f32| -> wasmtime::Result<i32> {
                f32_to_i32_s(F32Bits(a.to_bits())).ok_or_else(trap)
            },
        )
        .map_err(wt_err)?;
    linker
        .func_wrap(
            m,
            "_eosio_f64_trunc_i32s",
            move |a: f64| -> wasmtime::Result<i32> {
                f64_to_i32_s(F64Bits(a.to_bits())).ok_or_else(trap)
            },
        )
        .map_err(wt_err)?;
    linker
        .func_wrap(
            m,
            "_eosio_f32_trunc_i32u",
            move |a: f32| -> wasmtime::Result<u32> {
                f32_to_i32_u(F32Bits(a.to_bits())).ok_or_else(trap)
            },
        )
        .map_err(wt_err)?;
    linker
        .func_wrap(
            m,
            "_eosio_f64_trunc_i32u",
            move |a: f64| -> wasmtime::Result<u32> {
                f64_to_i32_u(F64Bits(a.to_bits())).ok_or_else(trap)
            },
        )
        .map_err(wt_err)?;
    linker
        .func_wrap(
            m,
            "_eosio_f32_trunc_i64s",
            move |a: f32| -> wasmtime::Result<i64> {
                f32_to_i64_s(F32Bits(a.to_bits())).ok_or_else(trap)
            },
        )
        .map_err(wt_err)?;
    linker
        .func_wrap(
            m,
            "_eosio_f64_trunc_i64s",
            move |a: f64| -> wasmtime::Result<i64> {
                f64_to_i64_s(F64Bits(a.to_bits())).ok_or_else(trap)
            },
        )
        .map_err(wt_err)?;
    linker
        .func_wrap(
            m,
            "_eosio_f32_trunc_i64u",
            move |a: f32| -> wasmtime::Result<u64> {
                f32_to_i64_u(F32Bits(a.to_bits())).ok_or_else(trap)
            },
        )
        .map_err(wt_err)?;
    linker
        .func_wrap(
            m,
            "_eosio_f64_trunc_i64u",
            move |a: f64| -> wasmtime::Result<u64> {
                f64_to_i64_u(F64Bits(a.to_bits())).ok_or_else(trap)
            },
        )
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_i32_to_f32", |a: i32| {
            f32::from_bits(i32_to_f32(a).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_i64_to_f32", |a: i64| {
            f32::from_bits(i64_to_f32(a).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_ui32_to_f32", |a: u32| {
            f32::from_bits(ui32_to_f32(a).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_ui64_to_f32", |a: u64| {
            f32::from_bits(ui64_to_f32(a).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_i32_to_f64", |a: i32| {
            f64::from_bits(i32_to_f64(a).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_i64_to_f64", |a: i64| {
            f64::from_bits(i64_to_f64(a).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_ui32_to_f64", |a: u32| {
            f64::from_bits(ui32_to_f64(a).0)
        })
        .map_err(wt_err)?;
    linker
        .func_wrap(m, "_eosio_ui64_to_f64", |a: u64| {
            f64::from_bits(ui64_to_f64(a).0)
        })
        .map_err(wt_err)?;

    // Antelope 128-bit `long double` builtins (linear-memory pointer ABI) + `env.host_noop`
    linker
        .func_wrap(
            "env",
            "__addtf3",
            move |mut caller: wasmtime::Caller<'_, ()>,
                  ret_ptr: i32,
                  la: i64,
                  ha: i64,
                  lb: i64,
                  hb: i64|
                  -> wasmtime::Result<()> {
                let res = f128_add(
                    F128Bits::from_lo_hi(la as u64, ha as u64),
                    F128Bits::from_lo_hi(lb as u64, hb as u64),
                );
                let mem = caller
                    .get_export("memory")
                    .and_then(|e| e.into_memory())
                    .ok_or_else(trap)?;
                let mut buf = [0u8; 16];
                buf[..8].copy_from_slice(&res.lo().to_le_bytes());
                buf[8..].copy_from_slice(&res.hi().to_le_bytes());
                mem.write(&mut caller, ret_ptr as usize, &buf)
                    .map_err(|_| trap())
            },
        )
        .map_err(wt_err)?;
    linker
        .func_wrap(
            "env",
            "__multf3",
            move |mut caller: wasmtime::Caller<'_, ()>,
                  ret_ptr: i32,
                  la: i64,
                  ha: i64,
                  lb: i64,
                  hb: i64|
                  -> wasmtime::Result<()> {
                let res = f128_mul(
                    F128Bits::from_lo_hi(la as u64, ha as u64),
                    F128Bits::from_lo_hi(lb as u64, hb as u64),
                );
                let mem = caller
                    .get_export("memory")
                    .and_then(|e| e.into_memory())
                    .ok_or_else(trap)?;
                let mut buf = [0u8; 16];
                buf[..8].copy_from_slice(&res.lo().to_le_bytes());
                buf[8..].copy_from_slice(&res.hi().to_le_bytes());
                mem.write(&mut caller, ret_ptr as usize, &buf)
                    .map_err(|_| trap())
            },
        )
        .map_err(wt_err)?;
    linker
        .func_wrap("env", "host_noop", |x: i32| -> i32 { x.wrapping_add(1) })
        .map_err(wt_err)?;

    Ok(())
}

/// Live instantiated WASM module backed by one of the 3 Spike 3 engines.
pub enum LoadedInstance {
    Wasmi {
        store: Box<wasmi::Store<()>>,
        instance: wasmi::Instance,
    },
    Wasmtime {
        store: wasmtime::Store<()>,
        instance: wasmtime::Instance,
    },
}

impl LoadedInstance {
    /// Compiles and instantiates `wasm` on `kind`, returning `(instance, compile_ms)`.
    pub fn instantiate(kind: EngineKind, wasm: &[u8]) -> Result<(Self, f64)> {
        match kind {
            EngineKind::Wasmi => {
                let engine = build_wasmi_engine();
                let t0 = Instant::now();
                let module =
                    wasmi::Module::new(&engine, wasm).context("compiling module in wasmi 2.0.5")?;
                let compile_ms = t0.elapsed().as_secs_f64() * 1_000.0;

                let mut store = wasmi::Store::new(&engine, ());
                let mut linker = wasmi::Linker::<()>::new(&engine);
                register_wasmi_host_funcs(&mut linker)?;
                let instance = linker
                    .instantiate_and_start(&mut store, &module)
                    .context("instantiating module in wasmi 2.0.5")?;
                Ok((
                    Self::Wasmi {
                        store: Box::new(store),
                        instance,
                    },
                    compile_ms,
                ))
            }
            EngineKind::Winch | EngineKind::Cranelift => {
                let engine = build_wasmtime_engine(kind)?;
                let t0 = Instant::now();
                let module = wasmtime::Module::new(&engine, wasm)
                    .map_err(|e| anyhow!("compiling module in {kind:?}: {e}"))?;
                let compile_ms = t0.elapsed().as_secs_f64() * 1_000.0;

                let mut store = wasmtime::Store::new(&engine, ());
                let mut linker = wasmtime::Linker::<()>::new(&engine);
                register_wasmtime_host_funcs(&mut linker)?;
                let instance = linker
                    .instantiate(&mut store, &module)
                    .map_err(|e| anyhow!("instantiating module in {kind:?}: {e}"))?;
                Ok((Self::Wasmtime { store, instance }, compile_ms))
            }
        }
    }

    /// Calls an exported `(i32) -> i64` function.
    pub fn call_i32_to_i64(&mut self, export: &str, arg0: i32) -> Result<i64> {
        match self {
            Self::Wasmi { store, instance } => {
                let f = instance
                    .get_typed_func::<i32, i64>(&**store, export)
                    .with_context(|| format!("wasmi export `{export}`"))?;
                f.call(&mut **store, arg0)
                    .with_context(|| format!("wasmi call `{export}`"))
            }
            Self::Wasmtime { store, instance } => {
                let f = instance
                    .get_typed_func::<i32, i64>(&mut *store, export)
                    .map_err(|e| anyhow!("wasmtime export `{export}`: {e}"))?;
                f.call(&mut *store, arg0)
                    .map_err(|e| anyhow!("wasmtime call `{export}`: {e}"))
            }
        }
    }

    /// Calls an exported `(i32, i32) -> i64` function.
    pub fn call_i32_i32_to_i64(&mut self, export: &str, a: i32, b: i32) -> Result<i64> {
        match self {
            Self::Wasmi { store, instance } => {
                let f = instance
                    .get_typed_func::<(i32, i32), i64>(&**store, export)
                    .with_context(|| format!("wasmi export `{export}`"))?;
                f.call(&mut **store, (a, b))
                    .with_context(|| format!("wasmi call `{export}`"))
            }
            Self::Wasmtime { store, instance } => {
                let f = instance
                    .get_typed_func::<(i32, i32), i64>(&mut *store, export)
                    .map_err(|e| anyhow!("wasmtime export `{export}`: {e}"))?;
                f.call(&mut *store, (a, b))
                    .map_err(|e| anyhow!("wasmtime call `{export}`: {e}"))
            }
        }
    }

    /// Calls an exported `(i64, i64, i32) -> i64` function (used by per-op micro-bench loops).
    pub fn call_i64_i64_i32_to_i64(&mut self, export: &str, a: i64, b: i64, n: i32) -> Result<i64> {
        match self {
            Self::Wasmi { store, instance } => {
                let f = instance
                    .get_typed_func::<(i64, i64, i32), i64>(&**store, export)
                    .with_context(|| format!("wasmi export `{export}`"))?;
                f.call(&mut **store, (a, b, n))
                    .with_context(|| format!("wasmi call `{export}`"))
            }
            Self::Wasmtime { store, instance } => {
                let f = instance
                    .get_typed_func::<(i64, i64, i32), i64>(&mut *store, export)
                    .map_err(|e| anyhow!("wasmtime export `{export}`: {e}"))?;
                f.call(&mut *store, (a, b, n))
                    .map_err(|e| anyhow!("wasmtime call `{export}`: {e}"))
            }
        }
    }

    /// Calls the injected `__antelope_set_max_depth(new_max: i32)` setter when Q7 call-depth is enabled.
    pub fn set_max_call_depth(&mut self, max_depth: i32) -> Result<()> {
        match self {
            Self::Wasmi { store, instance } => {
                let f = instance
                    .get_typed_func::<i32, ()>(&**store, SET_MAX_DEPTH_EXPORT)
                    .context("wasmi __antelope_set_max_depth")?;
                f.call(&mut **store, max_depth)
                    .context("wasmi call __antelope_set_max_depth")
            }
            Self::Wasmtime { store, instance } => {
                let f = instance
                    .get_typed_func::<i32, ()>(&mut *store, SET_MAX_DEPTH_EXPORT)
                    .map_err(|e| anyhow!("wasmtime __antelope_set_max_depth: {e}"))?;
                f.call(&mut *store, max_depth)
                    .map_err(|e| anyhow!("wasmtime call __antelope_set_max_depth: {e}"))
            }
        }
    }
}

/// Measures median of `samples` cold module compilation times (in milliseconds) without instantiating.
pub fn measure_compile_ms(kind: EngineKind, wasm: &[u8], samples: usize) -> Result<f64> {
    let n = samples.max(1);
    let mut times = Vec::with_capacity(n);
    match kind {
        EngineKind::Wasmi => {
            let engine = build_wasmi_engine();
            for _ in 0..n {
                let t0 = Instant::now();
                let _ = wasmi::Module::new(&engine, wasm)
                    .context("compiling contract in wasmi 2.0.5")?;
                times.push(t0.elapsed().as_secs_f64() * 1_000.0);
            }
        }
        EngineKind::Winch | EngineKind::Cranelift => {
            let engine = build_wasmtime_engine(kind)?;
            for _ in 0..n {
                let t0 = Instant::now();
                let _ = wasmtime::Module::new(&engine, wasm)
                    .map_err(|e| anyhow!("compiling contract in {kind:?}: {e}"))?;
                times.push(t0.elapsed().as_secs_f64() * 1_000.0);
            }
        }
    }
    times.sort_by(|a, b| a.total_cmp(b));
    Ok(times[times.len() / 2])
}
