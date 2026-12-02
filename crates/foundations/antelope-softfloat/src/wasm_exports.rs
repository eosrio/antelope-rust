// Exported WASM wrappers for Berkeley SoftFloat Release 3e (`8086-SSE`, BSD-3-Clause)
// and Antelope Spring `softfloat.cpp` (MIT) semantics; see `src/lib.rs` for full notices.

//! `extern "C"` WASM symbol exports for standalone `wasm32-unknown-unknown`
//! Approach B in-module SoftFloat injection (`--features wasm-exports`).
//!
//! Exports all 58 `eosio_injection.*` operations using raw `u32`/`u64`/`i32`/`i64`
//! integer parameters and return values so WebAssembly runtimes and host ABIs
//! can never quiet signaling NaNs.

// SAFETY: `#[unsafe(no_mangle)]` is required by Rust 2024 solely to give these
// pure-Rust functions stable `_eosio_*` WASM export names when compiled as a
// `wasm32-unknown-unknown` `cdylib`. Every body executes 100% safe integer Rust.
#![allow(unsafe_code)]

use crate::{
    F32Bits, F64Bits, f32_abs, f32_add, f32_ceil, f32_copysign, f32_div, f32_eq, f32_floor, f32_ge,
    f32_gt, f32_le, f32_lt, f32_max, f32_min, f32_mul, f32_ne, f32_nearest, f32_neg, f32_promote,
    f32_sqrt, f32_sub, f32_to_i32_s, f32_to_i32_u, f32_to_i64_s, f32_to_i64_u, f32_trunc, f64_abs,
    f64_add, f64_ceil, f64_copysign, f64_demote, f64_div, f64_eq, f64_floor, f64_ge, f64_gt,
    f64_le, f64_lt, f64_max, f64_min, f64_mul, f64_ne, f64_nearest, f64_neg, f64_sqrt, f64_sub,
    f64_to_i32_s, f64_to_i32_u, f64_to_i64_s, f64_to_i64_u, f64_trunc, i32_to_f32, i32_to_f64,
    i64_to_f32, i64_to_f64, ui32_to_f32, ui32_to_f64, ui64_to_f32, ui64_to_f64,
};

#[cfg(all(target_arch = "wasm32", not(test)))]
#[panic_handler]
fn wasm_panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    core::arch::wasm32::unreachable()
}

#[inline(always)]
fn trap_unreachable() -> ! {
    #[cfg(target_arch = "wasm32")]
    {
        core::arch::wasm32::unreachable()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        panic!("antelope-softfloat trunc overflow or NaN")
    }
}

// ============================================================================
// 20 f32 exports
// ============================================================================

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f32_add(a: u32, b: u32) -> u32 {
    f32_add(F32Bits(a), F32Bits(b)).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f32_sub(a: u32, b: u32) -> u32 {
    f32_sub(F32Bits(a), F32Bits(b)).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f32_div(a: u32, b: u32) -> u32 {
    f32_div(F32Bits(a), F32Bits(b)).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f32_mul(a: u32, b: u32) -> u32 {
    f32_mul(F32Bits(a), F32Bits(b)).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f32_min(a: u32, b: u32) -> u32 {
    f32_min(F32Bits(a), F32Bits(b)).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f32_max(a: u32, b: u32) -> u32 {
    f32_max(F32Bits(a), F32Bits(b)).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f32_copysign(a: u32, b: u32) -> u32 {
    f32_copysign(F32Bits(a), F32Bits(b)).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f32_abs(a: u32) -> u32 {
    f32_abs(F32Bits(a)).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f32_neg(a: u32) -> u32 {
    f32_neg(F32Bits(a)).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f32_sqrt(a: u32) -> u32 {
    f32_sqrt(F32Bits(a)).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f32_ceil(a: u32) -> u32 {
    f32_ceil(F32Bits(a)).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f32_floor(a: u32) -> u32 {
    f32_floor(F32Bits(a)).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f32_trunc(a: u32) -> u32 {
    f32_trunc(F32Bits(a)).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f32_nearest(a: u32) -> u32 {
    f32_nearest(F32Bits(a)).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f32_eq(a: u32, b: u32) -> i32 {
    f32_eq(F32Bits(a), F32Bits(b)) as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f32_ne(a: u32, b: u32) -> i32 {
    f32_ne(F32Bits(a), F32Bits(b)) as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f32_lt(a: u32, b: u32) -> i32 {
    f32_lt(F32Bits(a), F32Bits(b)) as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f32_le(a: u32, b: u32) -> i32 {
    f32_le(F32Bits(a), F32Bits(b)) as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f32_gt(a: u32, b: u32) -> i32 {
    f32_gt(F32Bits(a), F32Bits(b)) as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f32_ge(a: u32, b: u32) -> i32 {
    f32_ge(F32Bits(a), F32Bits(b)) as i32
}

// ============================================================================
// 20 f64 exports
// ============================================================================

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f64_add(a: u64, b: u64) -> u64 {
    f64_add(F64Bits(a), F64Bits(b)).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f64_sub(a: u64, b: u64) -> u64 {
    f64_sub(F64Bits(a), F64Bits(b)).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f64_div(a: u64, b: u64) -> u64 {
    f64_div(F64Bits(a), F64Bits(b)).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f64_mul(a: u64, b: u64) -> u64 {
    f64_mul(F64Bits(a), F64Bits(b)).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f64_min(a: u64, b: u64) -> u64 {
    f64_min(F64Bits(a), F64Bits(b)).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f64_max(a: u64, b: u64) -> u64 {
    f64_max(F64Bits(a), F64Bits(b)).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f64_copysign(a: u64, b: u64) -> u64 {
    f64_copysign(F64Bits(a), F64Bits(b)).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f64_abs(a: u64) -> u64 {
    f64_abs(F64Bits(a)).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f64_neg(a: u64) -> u64 {
    f64_neg(F64Bits(a)).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f64_sqrt(a: u64) -> u64 {
    f64_sqrt(F64Bits(a)).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f64_ceil(a: u64) -> u64 {
    f64_ceil(F64Bits(a)).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f64_floor(a: u64) -> u64 {
    f64_floor(F64Bits(a)).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f64_trunc(a: u64) -> u64 {
    f64_trunc(F64Bits(a)).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f64_nearest(a: u64) -> u64 {
    f64_nearest(F64Bits(a)).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f64_eq(a: u64, b: u64) -> i32 {
    f64_eq(F64Bits(a), F64Bits(b)) as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f64_ne(a: u64, b: u64) -> i32 {
    f64_ne(F64Bits(a), F64Bits(b)) as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f64_lt(a: u64, b: u64) -> i32 {
    f64_lt(F64Bits(a), F64Bits(b)) as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f64_le(a: u64, b: u64) -> i32 {
    f64_le(F64Bits(a), F64Bits(b)) as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f64_gt(a: u64, b: u64) -> i32 {
    f64_gt(F64Bits(a), F64Bits(b)) as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f64_ge(a: u64, b: u64) -> i32 {
    f64_ge(F64Bits(a), F64Bits(b)) as i32
}

// ============================================================================
// 18 conversion exports
// ============================================================================

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f32_promote(a: u32) -> u64 {
    f32_promote(F32Bits(a)).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f64_demote(a: u64) -> u32 {
    f64_demote(F64Bits(a)).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f32_trunc_i32s(a: u32) -> i32 {
    match f32_to_i32_s(F32Bits(a)) {
        Some(v) => v,
        None => trap_unreachable(),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f64_trunc_i32s(a: u64) -> i32 {
    match f64_to_i32_s(F64Bits(a)) {
        Some(v) => v,
        None => trap_unreachable(),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f32_trunc_i32u(a: u32) -> u32 {
    match f32_to_i32_u(F32Bits(a)) {
        Some(v) => v,
        None => trap_unreachable(),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f64_trunc_i32u(a: u64) -> u32 {
    match f64_to_i32_u(F64Bits(a)) {
        Some(v) => v,
        None => trap_unreachable(),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f32_trunc_i64s(a: u32) -> i64 {
    match f32_to_i64_s(F32Bits(a)) {
        Some(v) => v,
        None => trap_unreachable(),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f64_trunc_i64s(a: u64) -> i64 {
    match f64_to_i64_s(F64Bits(a)) {
        Some(v) => v,
        None => trap_unreachable(),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f32_trunc_i64u(a: u32) -> u64 {
    match f32_to_i64_u(F32Bits(a)) {
        Some(v) => v,
        None => trap_unreachable(),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_f64_trunc_i64u(a: u64) -> u64 {
    match f64_to_i64_u(F64Bits(a)) {
        Some(v) => v,
        None => trap_unreachable(),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_i32_to_f32(a: i32) -> u32 {
    i32_to_f32(a).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_i64_to_f32(a: i64) -> u32 {
    i64_to_f32(a).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_ui32_to_f32(a: u32) -> u32 {
    ui32_to_f32(a).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_ui64_to_f32(a: u64) -> u32 {
    ui64_to_f32(a).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_i32_to_f64(a: i32) -> u64 {
    i32_to_f64(a).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_i64_to_f64(a: i64) -> u64 {
    i64_to_f64(a).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_ui32_to_f64(a: u32) -> u64 {
    ui32_to_f64(a).0
}

#[unsafe(no_mangle)]
pub extern "C" fn _eosio_ui64_to_f64(a: u64) -> u64 {
    ui64_to_f64(a).0
}
