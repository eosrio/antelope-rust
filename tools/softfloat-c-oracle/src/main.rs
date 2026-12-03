//! Standalone differential oracle verifying `antelope-softfloat` bit-for-bit against:
//! 1. Real C `AntelopeIO/berkeley-softfloat-3` (`8086-SSE`, BSD-3-Clause) across ALL 92
//!    Antelope SoftFloat operations (58 WASM float ops + 34 `env.*` float/`f128` builtins).
//! 2. Real Berkeley TestFloat (`testfloat_gen -rnear_even -tininessafter`) edge-case vector
//!    streams across 45 IEEE-754 `f32`/`f64`/`f128` test suites.
//!
//! Strictly test-only and outside the root Cargo workspace (`tools/softfloat-c-oracle`).

use std::env;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use antelope_softfloat::{
    F32Bits, F64Bits, F128Bits, f32_abs, f32_add, f32_ceil, f32_copysign, f32_div, f32_eq,
    f32_floor, f32_ge, f32_gt, f32_le, f32_lt, f32_max, f32_min, f32_mul, f32_ne, f32_nearest,
    f32_neg, f32_promote, f32_sqrt, f32_sub, f32_to_f128, f32_to_i32_s, f32_to_i32_u, f32_to_i64_s,
    f32_to_i64_u, f32_to_i128, f32_to_ui128, f32_trunc, f64_abs, f64_add, f64_ceil, f64_copysign,
    f64_demote, f64_div, f64_eq, f64_floor, f64_ge, f64_gt, f64_le, f64_lt, f64_max, f64_min,
    f64_mul, f64_ne, f64_nearest, f64_neg, f64_sqrt, f64_sub, f64_to_f128, f64_to_i32_s,
    f64_to_i32_u, f64_to_i64_s, f64_to_i64_u, f64_to_i128, f64_to_ui128, f64_trunc, f128_add,
    f128_cmptf2, f128_div, f128_eq, f128_eqtf2, f128_getf2, f128_gttf2, f128_le, f128_letf2,
    f128_lt, f128_lttf2, f128_mul, f128_neg, f128_netf2, f128_sub, f128_to_f32, f128_to_f64,
    f128_to_i32, f128_to_i64, f128_to_i128, f128_to_ui32, f128_to_ui64, f128_to_ui128,
    f128_unordtf2, i32_to_f32, i32_to_f64, i32_to_f128, i64_to_f32, i64_to_f64, i64_to_f128,
    i128_to_f64, ui32_to_f32, ui32_to_f64, ui32_to_f128, ui64_to_f32, ui64_to_f64, ui64_to_f128,
    ui128_to_f64,
};

unsafe extern "C" {
    fn sf_oracle_init();

    // 20 f32 ops
    fn sf_f32_add(a: u32, b: u32) -> u32;
    fn sf_f32_sub(a: u32, b: u32) -> u32;
    fn sf_f32_mul(a: u32, b: u32) -> u32;
    fn sf_f32_div(a: u32, b: u32) -> u32;
    fn sf_f32_min(a: u32, b: u32) -> u32;
    fn sf_f32_max(a: u32, b: u32) -> u32;
    fn sf_f32_copysign(a: u32, b: u32) -> u32;
    fn sf_f32_abs(a: u32) -> u32;
    fn sf_f32_neg(a: u32) -> u32;
    fn sf_f32_sqrt(a: u32) -> u32;
    fn sf_f32_ceil(a: u32) -> u32;
    fn sf_f32_floor(a: u32) -> u32;
    fn sf_f32_trunc(a: u32) -> u32;
    fn sf_f32_nearest(a: u32) -> u32;
    fn sf_f32_eq(a: u32, b: u32) -> u32;
    fn sf_f32_ne(a: u32, b: u32) -> u32;
    fn sf_f32_lt(a: u32, b: u32) -> u32;
    fn sf_f32_le(a: u32, b: u32) -> u32;
    fn sf_f32_gt(a: u32, b: u32) -> u32;
    fn sf_f32_ge(a: u32, b: u32) -> u32;

    // 20 f64 ops
    fn sf_f64_add(a: u64, b: u64) -> u64;
    fn sf_f64_sub(a: u64, b: u64) -> u64;
    fn sf_f64_mul(a: u64, b: u64) -> u64;
    fn sf_f64_div(a: u64, b: u64) -> u64;
    fn sf_f64_min(a: u64, b: u64) -> u64;
    fn sf_f64_max(a: u64, b: u64) -> u64;
    fn sf_f64_copysign(a: u64, b: u64) -> u64;
    fn sf_f64_abs(a: u64) -> u64;
    fn sf_f64_neg(a: u64) -> u64;
    fn sf_f64_sqrt(a: u64) -> u64;
    fn sf_f64_ceil(a: u64) -> u64;
    fn sf_f64_floor(a: u64) -> u64;
    fn sf_f64_trunc(a: u64) -> u64;
    fn sf_f64_nearest(a: u64) -> u64;
    fn sf_f64_eq(a: u64, b: u64) -> u32;
    fn sf_f64_ne(a: u64, b: u64) -> u32;
    fn sf_f64_lt(a: u64, b: u64) -> u32;
    fn sf_f64_le(a: u64, b: u64) -> u32;
    fn sf_f64_gt(a: u64, b: u64) -> u32;
    fn sf_f64_ge(a: u64, b: u64) -> u32;

    // 18 conversions
    fn sf_f32_promote(a: u32) -> u64;
    fn sf_f64_demote(a: u64) -> u32;
    fn sf_f32_trunc_i32s(a: u32, out: *mut i32) -> u32;
    fn sf_f64_trunc_i32s(a: u64, out: *mut i32) -> u32;
    fn sf_f32_trunc_i32u(a: u32, out: *mut u32) -> u32;
    fn sf_f64_trunc_i32u(a: u64, out: *mut u32) -> u32;
    fn sf_f32_trunc_i64s(a: u32, out: *mut i64) -> u32;
    fn sf_f64_trunc_i64s(a: u64, out: *mut i64) -> u32;
    fn sf_f32_trunc_i64u(a: u32, out: *mut u64) -> u32;
    fn sf_f64_trunc_i64u(a: u64, out: *mut u64) -> u32;
    fn sf_i32_to_f32(a: i32) -> u32;
    fn sf_i64_to_f32(a: i64) -> u32;
    fn sf_ui32_to_f32(a: u32) -> u32;
    fn sf_ui64_to_f32(a: u64) -> u32;
    fn sf_i32_to_f64(a: i32) -> u64;
    fn sf_i64_to_f64(a: i64) -> u64;
    fn sf_ui32_to_f64(a: u32) -> u64;
    fn sf_ui64_to_f64(a: u64) -> u64;

    // 34 env.* f128 / compiler-rt float builtins
    fn sf_f128_add(la: u64, ha: u64, lb: u64, hb: u64, lo: *mut u64, hi: *mut u64);
    fn sf_f128_sub(la: u64, ha: u64, lb: u64, hb: u64, lo: *mut u64, hi: *mut u64);
    fn sf_f128_mul(la: u64, ha: u64, lb: u64, hb: u64, lo: *mut u64, hi: *mut u64);
    fn sf_f128_div(la: u64, ha: u64, lb: u64, hb: u64, lo: *mut u64, hi: *mut u64);
    fn sf_f128_neg(la: u64, ha: u64, lo: *mut u64, hi: *mut u64);
    fn sf_f32_to_f128(a: u32, lo: *mut u64, hi: *mut u64);
    fn sf_f64_to_f128(a: u64, lo: *mut u64, hi: *mut u64);
    fn sf_f128_to_f64(lo: u64, hi: u64) -> u64;
    fn sf_f128_to_f32(lo: u64, hi: u64) -> u32;
    fn sf_f128_to_i32(lo: u64, hi: u64) -> i32;
    fn sf_f128_to_i64(lo: u64, hi: u64) -> i64;
    fn sf_f128_to_ui32(lo: u64, hi: u64) -> u32;
    fn sf_f128_to_ui64(lo: u64, hi: u64) -> u64;
    fn sf_i32_to_f128(a: i32, lo: *mut u64, hi: *mut u64);
    fn sf_i64_to_f128(a: i64, lo: *mut u64, hi: *mut u64);
    fn sf_ui32_to_f128(a: u32, lo: *mut u64, hi: *mut u64);
    fn sf_ui64_to_f128(a: u64, lo: *mut u64, hi: *mut u64);
    fn sf_f128_eq(la: u64, ha: u64, lb: u64, hb: u64) -> u32;
    fn sf_f128_le(la: u64, ha: u64, lb: u64, hb: u64) -> u32;
    fn sf_f128_lt(la: u64, ha: u64, lb: u64, hb: u64) -> u32;
    fn sf_cmptf2(la: u64, ha: u64, lb: u64, hb: u64) -> i32;
    fn sf_eqtf2(la: u64, ha: u64, lb: u64, hb: u64) -> i32;
    fn sf_netf2(la: u64, ha: u64, lb: u64, hb: u64) -> i32;
    fn sf_getf2(la: u64, ha: u64, lb: u64, hb: u64) -> i32;
    fn sf_gttf2(la: u64, ha: u64, lb: u64, hb: u64) -> i32;
    fn sf_letf2(la: u64, ha: u64, lb: u64, hb: u64) -> i32;
    fn sf_lttf2(la: u64, ha: u64, lb: u64, hb: u64) -> i32;
    fn sf_unordtf2(la: u64, ha: u64, lb: u64, hb: u64) -> i32;
    fn sf_fixtfti(lo: u64, hi: u64, out_lo: *mut u64, out_hi: *mut u64);
    fn sf_fixunstfti(lo: u64, hi: u64, out_lo: *mut u64, out_hi: *mut u64);
    fn sf_fixsfti(a: u32, out_lo: *mut u64, out_hi: *mut u64);
    fn sf_fixunssfti(a: u32, out_lo: *mut u64, out_hi: *mut u64);
    fn sf_fixdfti(a: u64, out_lo: *mut u64, out_hi: *mut u64);
    fn sf_fixunsdfti(a: u64, out_lo: *mut u64, out_hi: *mut u64);
    fn sf_floattidf(lo: u64, hi: u64) -> u64;
    fn sf_floatuntidf(lo: u64, hi: u64) -> u64;
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

fn c_f128_bin(
    f: unsafe extern "C" fn(u64, u64, u64, u64, *mut u64, *mut u64),
    a: F128Bits,
    b: F128Bits,
) -> F128Bits {
    let (mut lo, mut hi) = (0u64, 0u64);
    unsafe { f(a.lo(), a.hi(), b.lo(), b.hi(), &mut lo, &mut hi) };
    F128Bits([lo, hi])
}

fn c_u128_out(f: unsafe extern "C" fn(u64, u64, *mut u64, *mut u64), a: F128Bits) -> u128 {
    let (mut lo, mut hi) = (0u64, 0u64);
    unsafe { f(a.lo(), a.hi(), &mut lo, &mut hi) };
    u128::from(lo) | (u128::from(hi) << 64)
}

fn parse_f128_hex(s: &str) -> F128Bits {
    assert_eq!(s.len(), 32, "expected 32 hex chars for f128, got {s}");
    let hi = u64::from_str_radix(&s[0..16], 16).expect("f128 hi hex");
    let lo = u64::from_str_radix(&s[16..32], 16).expect("f128 lo hex");
    F128Bits([lo, hi])
}

fn run_stage1_all_92_ops() -> u64 {
    let mut checks = 0u64;
    let mut rng = Rng(0xA17E_109E_50F7_F10Au64);

    let f32_edge: Vec<u32> = vec![
        0x0000_0000,
        0x8000_0000,
        0x0000_0001,
        0x8000_0001,
        0x007F_FFFF,
        0x807F_FFFF,
        0x0080_0000,
        0x8080_0000,
        0x3E80_0000,
        0x3F00_0000,
        0xBF00_0000,
        0x3F80_0000,
        0xBF80_0000,
        0x3F7F_FFFF,
        0xBF7F_FFFF,
        0x3FC0_0000,
        0xBFC0_0000,
        0x4000_0000,
        0xC000_0000,
        0x4020_0000,
        0xC020_0000,
        0x4040_0000,
        0x4B00_0000,
        0xCB00_0000,
        0x4B00_0001,
        0x4B7F_FFFF,
        0x4F00_0000,
        0xCF00_0000,
        0x4EFF_FFFF,
        0xCFFF_FFFF,
        0x4F80_0000,
        0x4F7F_FFFF,
        0x5F00_0000,
        0xDF00_0000,
        0x5F80_0000,
        0x7F7F_FFFF,
        0xFF7F_FFFF,
        0x7F80_0000,
        0xFF80_0000,
        0x7FC0_0000,
        0xFFC0_0000,
        0x7FC1_2345,
        0xFFC5_4321,
        0x7F80_0001,
        0xFF80_0001,
        0x7FBF_FFFF,
        0xFFBF_FFFF,
    ];
    let mut f32_vals = f32_edge;
    for _ in 0..80 {
        f32_vals.push(rng.next() as u32);
    }

    // All 20 f32 ops
    for &a in &f32_vals {
        let fa = F32Bits(a);
        unsafe {
            assert_eq!(f32_abs(fa).0, sf_f32_abs(a), "f32_abs({a:#010x})");
            assert_eq!(f32_neg(fa).0, sf_f32_neg(a), "f32_neg({a:#010x})");
            assert_eq!(f32_sqrt(fa).0, sf_f32_sqrt(a), "f32_sqrt({a:#010x})");
            assert_eq!(f32_ceil(fa).0, sf_f32_ceil(a), "f32_ceil({a:#010x})");
            assert_eq!(f32_floor(fa).0, sf_f32_floor(a), "f32_floor({a:#010x})");
            assert_eq!(f32_trunc(fa).0, sf_f32_trunc(a), "f32_trunc({a:#010x})");
            assert_eq!(
                f32_nearest(fa).0,
                sf_f32_nearest(a),
                "f32_nearest({a:#010x})"
            );
            assert_eq!(
                f32_promote(fa).0,
                sf_f32_promote(a),
                "f32_promote({a:#010x})"
            );

            // Truncating conversions
            let mut ci32 = 0i32;
            let ok = sf_f32_trunc_i32s(a, &mut ci32) != 0;
            assert_eq!(
                f32_to_i32_s(fa),
                ok.then_some(ci32),
                "f32_to_i32_s({a:#010x})"
            );
            let mut cu32 = 0u32;
            let ok = sf_f32_trunc_i32u(a, &mut cu32) != 0;
            assert_eq!(
                f32_to_i32_u(fa),
                ok.then_some(cu32),
                "f32_to_i32_u({a:#010x})"
            );
            let mut ci64 = 0i64;
            let ok = sf_f32_trunc_i64s(a, &mut ci64) != 0;
            assert_eq!(
                f32_to_i64_s(fa),
                ok.then_some(ci64),
                "f32_to_i64_s({a:#010x})"
            );
            let mut cu64 = 0u64;
            let ok = sf_f32_trunc_i64u(a, &mut cu64) != 0;
            assert_eq!(
                f32_to_i64_u(fa),
                ok.then_some(cu64),
                "f32_to_i64_u({a:#010x})"
            );

            // f32 -> f128 & i128/u128 builtins
            let (mut lo, mut hi) = (0u64, 0u64);
            sf_f32_to_f128(a, &mut lo, &mut hi);
            assert_eq!(
                f32_to_f128(fa),
                F128Bits([lo, hi]),
                "f32_to_f128({a:#010x})"
            );
            sf_fixsfti(a, &mut lo, &mut hi);
            let c_i128 = (u128::from(lo) | (u128::from(hi) << 64)) as i128;
            assert_eq!(f32_to_i128(fa), c_i128, "f32_to_i128({a:#010x})");
            sf_fixunssfti(a, &mut lo, &mut hi);
            let c_u128 = u128::from(lo) | (u128::from(hi) << 64);
            assert_eq!(f32_to_ui128(fa), c_u128, "f32_to_ui128({a:#010x})");
        }
        checks += 15;
        for &b in &f32_vals {
            let fb = F32Bits(b);
            unsafe {
                assert_eq!(
                    f32_add(fa, fb).0,
                    sf_f32_add(a, b),
                    "f32_add({a:#010x}, {b:#010x})"
                );
                assert_eq!(
                    f32_sub(fa, fb).0,
                    sf_f32_sub(a, b),
                    "f32_sub({a:#010x}, {b:#010x})"
                );
                assert_eq!(
                    f32_mul(fa, fb).0,
                    sf_f32_mul(a, b),
                    "f32_mul({a:#010x}, {b:#010x})"
                );
                assert_eq!(
                    f32_div(fa, fb).0,
                    sf_f32_div(a, b),
                    "f32_div({a:#010x}, {b:#010x})"
                );
                assert_eq!(
                    f32_min(fa, fb).0,
                    sf_f32_min(a, b),
                    "f32_min({a:#010x}, {b:#010x})"
                );
                assert_eq!(
                    f32_max(fa, fb).0,
                    sf_f32_max(a, b),
                    "f32_max({a:#010x}, {b:#010x})"
                );
                assert_eq!(
                    f32_copysign(fa, fb).0,
                    sf_f32_copysign(a, b),
                    "f32_copysign"
                );
                assert_eq!(u32::from(f32_eq(fa, fb)), sf_f32_eq(a, b), "f32_eq");
                assert_eq!(u32::from(f32_ne(fa, fb)), sf_f32_ne(a, b), "f32_ne");
                assert_eq!(u32::from(f32_lt(fa, fb)), sf_f32_lt(a, b), "f32_lt");
                assert_eq!(u32::from(f32_le(fa, fb)), sf_f32_le(a, b), "f32_le");
                assert_eq!(u32::from(f32_gt(fa, fb)), sf_f32_gt(a, b), "f32_gt");
                assert_eq!(u32::from(f32_ge(fa, fb)), sf_f32_ge(a, b), "f32_ge");
            }
            checks += 13;
        }
    }

    let f64_edge: Vec<u64> = vec![
        0x0000_0000_0000_0000,
        0x8000_0000_0000_0000,
        0x0000_0000_0000_0001,
        0x8000_0000_0000_0001,
        0x000F_FFFF_FFFF_FFFF,
        0x800F_FFFF_FFFF_FFFF,
        0x0010_0000_0000_0000,
        0x8010_0000_0000_0000,
        0x3FD0_0000_0000_0000,
        0x3FE0_0000_0000_0000,
        0xBFE0_0000_0000_0000,
        0x3FEF_FFFF_FFFF_FFFF,
        0xBFEF_FFFF_FFFF_FFFF,
        0x3FF0_0000_0000_0000,
        0xBFF0_0000_0000_0000,
        0x3FF8_0000_0000_0000,
        0xBFF8_0000_0000_0000,
        0x4000_0000_0000_0000,
        0xC000_0000_0000_0000,
        0x4004_0000_0000_0000,
        0xC004_0000_0000_0000,
        0x41E0_0000_0000_0000,
        0xC1E0_0000_0000_0000,
        0x41DF_FFFF_FFFF_FFFF,
        0x41F0_0000_0000_0000,
        0x4330_0000_0000_0000,
        0xC330_0000_0000_0000,
        0x4330_0000_0000_0001,
        0x43E0_0000_0000_0000,
        0xC3E0_0000_0000_0000,
        0x43F0_0000_0000_0000,
        0x47E0_0000_0000_0000,
        0xC7E0_0000_0000_0000,
        0x47F0_0000_0000_0000,
        0x7FEF_FFFF_FFFF_FFFF,
        0xFFEF_FFFF_FFFF_FFFF,
        0x7FF0_0000_0000_0000,
        0xFFF0_0000_0000_0000,
        0x7FF8_0000_0000_0000,
        0xFFF8_0000_0000_0000,
        0x7FF8_1234_5678_9ABC,
        0xFFF8_CBA9_8765_4321,
        0x7FF0_0000_0000_0001,
        0xFFF0_0000_0000_0001,
        0x7FF7_FFFF_FFFF_FFFF,
        0xFFF7_FFFF_FFFF_FFFF,
    ];
    let mut f64_vals = f64_edge;
    for _ in 0..80 {
        f64_vals.push(rng.next());
    }

    // All 20 f64 ops + conversions + builtins
    for &a in &f64_vals {
        let fa = F64Bits(a);
        unsafe {
            assert_eq!(f64_abs(fa).0, sf_f64_abs(a), "f64_abs({a:#018x})");
            assert_eq!(f64_neg(fa).0, sf_f64_neg(a), "f64_neg({a:#018x})");
            assert_eq!(f64_sqrt(fa).0, sf_f64_sqrt(a), "f64_sqrt({a:#018x})");
            assert_eq!(f64_ceil(fa).0, sf_f64_ceil(a), "f64_ceil({a:#018x})");
            assert_eq!(f64_floor(fa).0, sf_f64_floor(a), "f64_floor({a:#018x})");
            assert_eq!(f64_trunc(fa).0, sf_f64_trunc(a), "f64_trunc({a:#018x})");
            assert_eq!(
                f64_nearest(fa).0,
                sf_f64_nearest(a),
                "f64_nearest({a:#018x})"
            );
            assert_eq!(f64_demote(fa).0, sf_f64_demote(a), "f64_demote({a:#018x})");

            let mut ci32 = 0i32;
            let ok = sf_f64_trunc_i32s(a, &mut ci32) != 0;
            assert_eq!(
                f64_to_i32_s(fa),
                ok.then_some(ci32),
                "f64_to_i32_s({a:#018x})"
            );
            let mut cu32 = 0u32;
            let ok = sf_f64_trunc_i32u(a, &mut cu32) != 0;
            assert_eq!(
                f64_to_i32_u(fa),
                ok.then_some(cu32),
                "f64_to_i32_u({a:#018x})"
            );
            let mut ci64 = 0i64;
            let ok = sf_f64_trunc_i64s(a, &mut ci64) != 0;
            assert_eq!(
                f64_to_i64_s(fa),
                ok.then_some(ci64),
                "f64_to_i64_s({a:#018x})"
            );
            let mut cu64 = 0u64;
            let ok = sf_f64_trunc_i64u(a, &mut cu64) != 0;
            assert_eq!(
                f64_to_i64_u(fa),
                ok.then_some(cu64),
                "f64_to_i64_u({a:#018x})"
            );

            let (mut lo, mut hi) = (0u64, 0u64);
            sf_f64_to_f128(a, &mut lo, &mut hi);
            assert_eq!(
                f64_to_f128(fa),
                F128Bits([lo, hi]),
                "f64_to_f128({a:#018x})"
            );
            sf_fixdfti(a, &mut lo, &mut hi);
            let c_i128 = (u128::from(lo) | (u128::from(hi) << 64)) as i128;
            assert_eq!(f64_to_i128(fa), c_i128, "f64_to_i128({a:#018x})");
            sf_fixunsdfti(a, &mut lo, &mut hi);
            let c_u128 = u128::from(lo) | (u128::from(hi) << 64);
            assert_eq!(f64_to_ui128(fa), c_u128, "f64_to_ui128({a:#018x})");
        }
        checks += 15;
        for &b in &f64_vals {
            let fb = F64Bits(b);
            unsafe {
                assert_eq!(
                    f64_add(fa, fb).0,
                    sf_f64_add(a, b),
                    "f64_add({a:#018x}, {b:#018x})"
                );
                assert_eq!(
                    f64_sub(fa, fb).0,
                    sf_f64_sub(a, b),
                    "f64_sub({a:#018x}, {b:#018x})"
                );
                assert_eq!(
                    f64_mul(fa, fb).0,
                    sf_f64_mul(a, b),
                    "f64_mul({a:#018x}, {b:#018x})"
                );
                assert_eq!(
                    f64_div(fa, fb).0,
                    sf_f64_div(a, b),
                    "f64_div({a:#018x}, {b:#018x})"
                );
                assert_eq!(
                    f64_min(fa, fb).0,
                    sf_f64_min(a, b),
                    "f64_min({a:#018x}, {b:#018x})"
                );
                assert_eq!(
                    f64_max(fa, fb).0,
                    sf_f64_max(a, b),
                    "f64_max({a:#018x}, {b:#018x})"
                );
                assert_eq!(
                    f64_copysign(fa, fb).0,
                    sf_f64_copysign(a, b),
                    "f64_copysign"
                );
                assert_eq!(u32::from(f64_eq(fa, fb)), sf_f64_eq(a, b), "f64_eq");
                assert_eq!(u32::from(f64_ne(fa, fb)), sf_f64_ne(a, b), "f64_ne");
                assert_eq!(u32::from(f64_lt(fa, fb)), sf_f64_lt(a, b), "f64_lt");
                assert_eq!(u32::from(f64_le(fa, fb)), sf_f64_le(a, b), "f64_le");
                assert_eq!(u32::from(f64_gt(fa, fb)), sf_f64_gt(a, b), "f64_gt");
                assert_eq!(u32::from(f64_ge(fa, fb)), sf_f64_ge(a, b), "f64_ge");
            }
            checks += 13;
        }
    }

    // Integer -> float conversions (i32, u32, i64, u64, i128, u128)
    let mut i32_vals = vec![
        i32::MIN,
        i32::MIN + 1,
        -1,
        0,
        1,
        0x00FF_FFFF,
        0x0100_0001,
        i32::MAX - 1,
        i32::MAX,
    ];
    let mut u32_vals = vec![
        0u32,
        1,
        0x00FF_FFFF,
        0x0100_0001,
        0x7FFF_FFFF,
        0x8000_0000,
        u32::MAX - 1,
        u32::MAX,
    ];
    let mut i64_vals = vec![
        i64::MIN,
        i64::MIN + 1,
        -(1i64 << 53) - 1,
        -(1i64 << 53),
        -1,
        0,
        1,
        (1i64 << 53) - 1,
        1i64 << 53,
        (1i64 << 53) + 1,
        (1i64 << 53) + 3,
        i64::MAX - 1,
        i64::MAX,
    ];
    let mut u64_vals = vec![
        0u64,
        1,
        (1u64 << 53) - 1,
        1u64 << 53,
        (1u64 << 53) + 1,
        (1u64 << 53) + 3,
        (1u64 << 63) - 1,
        1u64 << 63,
        (1u64 << 63) + 1,
        u64::MAX - 1,
        u64::MAX,
    ];
    for _ in 0..500 {
        i32_vals.push(rng.next() as i32);
        u32_vals.push(rng.next() as u32);
        i64_vals.push(rng.next() as i64);
        u64_vals.push(rng.next());
    }
    for &v in &i32_vals {
        unsafe {
            assert_eq!(i32_to_f32(v).0, sf_i32_to_f32(v));
            assert_eq!(i32_to_f64(v).0, sf_i32_to_f64(v));
            let (mut lo, mut hi) = (0u64, 0u64);
            sf_i32_to_f128(v, &mut lo, &mut hi);
            assert_eq!(i32_to_f128(v), F128Bits([lo, hi]));
        }
        checks += 3;
    }
    for &v in &u32_vals {
        unsafe {
            assert_eq!(ui32_to_f32(v).0, sf_ui32_to_f32(v));
            assert_eq!(ui32_to_f64(v).0, sf_ui32_to_f64(v));
            let (mut lo, mut hi) = (0u64, 0u64);
            sf_ui32_to_f128(v, &mut lo, &mut hi);
            assert_eq!(ui32_to_f128(v), F128Bits([lo, hi]));
        }
        checks += 3;
    }
    for &v in &i64_vals {
        unsafe {
            assert_eq!(i64_to_f32(v).0, sf_i64_to_f32(v));
            assert_eq!(i64_to_f64(v).0, sf_i64_to_f64(v));
            let (mut lo, mut hi) = (0u64, 0u64);
            sf_i64_to_f128(v, &mut lo, &mut hi);
            assert_eq!(i64_to_f128(v), F128Bits([lo, hi]));
        }
        checks += 3;
    }
    for &v in &u64_vals {
        unsafe {
            assert_eq!(ui64_to_f32(v).0, sf_ui64_to_f32(v));
            assert_eq!(ui64_to_f64(v).0, sf_ui64_to_f64(v));
            let (mut lo, mut hi) = (0u64, 0u64);
            sf_ui64_to_f128(v, &mut lo, &mut hi);
            assert_eq!(ui64_to_f128(v), F128Bits([lo, hi]));
        }
        checks += 3;
    }

    let mut u128_vals: Vec<u128> = vec![
        0,
        1,
        2,
        (1u128 << 53) - 1,
        1u128 << 53,
        (1u128 << 53) + 1,
        (1u128 << 54) + 1,
        (1u128 << 55) + 1,
        (1u128 << 55) + 3,
        (1u128 << 64) - 1,
        1u128 << 64,
        (1u128 << 127) - 1,
        1u128 << 127,
        (1u128 << 127) + 1,
        u128::MAX - 1,
        u128::MAX,
    ];
    for _ in 0..1000 {
        let lo = rng.next();
        let hi = rng.next();
        let shift = (rng.next() % 128) as u32;
        u128_vals.push((u128::from(lo) | (u128::from(hi) << 64)) >> shift);
    }
    for &v in &u128_vals {
        let lo = v as u64;
        let hi = (v >> 64) as u64;
        unsafe {
            assert_eq!(
                i128_to_f64(v as i128).0,
                sf_floattidf(lo, hi),
                "i128_to_f64({v:#034x})"
            );
            assert_eq!(
                ui128_to_f64(v).0,
                sf_floatuntidf(lo, hi),
                "ui128_to_f64({v:#034x})"
            );
        }
        checks += 2;
    }

    // All f128 ops (arithmetic, conversions, comparisons)
    let mut f128_vals: Vec<F128Bits> = vec![
        F128Bits([0, 0]),
        F128Bits([0, 0x8000_0000_0000_0000]),
        F128Bits([1, 0]),
        F128Bits([1, 0x8000_0000_0000_0000]),
        F128Bits([u64::MAX, 0x0000_FFFF_FFFF_FFFF]),
        F128Bits([0, 0x0001_0000_0000_0000]),
        F128Bits([0, 0x3FFF_0000_0000_0000]),        // 1.0
        F128Bits([0, 0xBFFF_0000_0000_0000]),        // -1.0
        F128Bits([0, 0x3FFE_0000_0000_0000]),        // 0.5
        F128Bits([0, 0xBFFE_0000_0000_0000]),        // -0.5
        F128Bits([0, 0x4000_0000_0000_0000]),        // 2.0
        F128Bits([0, 0x401E_0000_0000_0000]),        // 2^31
        F128Bits([0, 0xC01E_0000_0000_0000]),        // -2^31
        F128Bits([0, 0x403E_0000_0000_0000]),        // 2^63
        F128Bits([0, 0xC03E_0000_0000_0000]),        // -2^63
        F128Bits([0, 0x407E_0000_0000_0000]),        // 2^127
        F128Bits([0, 0xC07E_0000_0000_0000]),        // -2^127
        F128Bits([0, 0x407F_0000_0000_0000]),        // 2^128
        F128Bits([0, 0xC07F_0000_0000_0000]),        // -2^128
        F128Bits([u64::MAX, 0x7FFE_FFFF_FFFF_FFFF]), // max finite
        F128Bits([0, 0x7FFF_0000_0000_0000]),        // +inf
        F128Bits([0, 0xFFFF_0000_0000_0000]),        // -inf
        F128Bits([0, 0x7FFF_8000_0000_0000]),        // +qNaN
        F128Bits([0, 0xFFFF_8000_0000_0000]),        // DEFAULT_NAN
        F128Bits([0x1234, 0x7FFF_8000_0000_5678]),   // qNaN payload
        F128Bits([1, 0x7FFF_0000_0000_0000]),        // +sNaN
        F128Bits([1, 0xFFFF_0000_0000_0000]),        // -sNaN
    ];
    for _ in 0..60 {
        f128_vals.push(F128Bits([rng.next(), rng.next()]));
    }

    for &a in &f128_vals {
        unsafe {
            let (mut lo, mut hi) = (0u64, 0u64);
            sf_f128_neg(a.lo(), a.hi(), &mut lo, &mut hi);
            assert_eq!(f128_neg(a), F128Bits([lo, hi]), "f128_neg({a:?})");
            assert_eq!(
                f128_to_f64(a).0,
                sf_f128_to_f64(a.lo(), a.hi()),
                "f128_to_f64({a:?})"
            );
            assert_eq!(
                f128_to_f32(a).0,
                sf_f128_to_f32(a.lo(), a.hi()),
                "f128_to_f32({a:?})"
            );
            assert_eq!(
                f128_to_i32(a),
                sf_f128_to_i32(a.lo(), a.hi()),
                "f128_to_i32({a:?})"
            );
            assert_eq!(
                f128_to_i64(a),
                sf_f128_to_i64(a.lo(), a.hi()),
                "f128_to_i64({a:?})"
            );
            assert_eq!(
                f128_to_ui32(a),
                sf_f128_to_ui32(a.lo(), a.hi()),
                "f128_to_ui32({a:?})"
            );
            assert_eq!(
                f128_to_ui64(a),
                sf_f128_to_ui64(a.lo(), a.hi()),
                "f128_to_ui64({a:?})"
            );
            assert_eq!(
                f128_to_i128(a),
                c_u128_out(sf_fixtfti, a) as i128,
                "f128_to_i128({a:?})"
            );
            assert_eq!(
                f128_to_ui128(a),
                c_u128_out(sf_fixunstfti, a),
                "f128_to_ui128({a:?})"
            );
        }
        checks += 9;
        for &b in &f128_vals {
            assert_eq!(
                f128_add(a, b),
                c_f128_bin(sf_f128_add, a, b),
                "f128_add({a:?}, {b:?})"
            );
            assert_eq!(
                f128_sub(a, b),
                c_f128_bin(sf_f128_sub, a, b),
                "f128_sub({a:?}, {b:?})"
            );
            assert_eq!(
                f128_mul(a, b),
                c_f128_bin(sf_f128_mul, a, b),
                "f128_mul({a:?}, {b:?})"
            );
            assert_eq!(
                f128_div(a, b),
                c_f128_bin(sf_f128_div, a, b),
                "f128_div({a:?}, {b:?})"
            );
            unsafe {
                assert_eq!(
                    u32::from(f128_eq(a, b)),
                    sf_f128_eq(a.lo(), a.hi(), b.lo(), b.hi())
                );
                assert_eq!(
                    u32::from(f128_le(a, b)),
                    sf_f128_le(a.lo(), a.hi(), b.lo(), b.hi())
                );
                assert_eq!(
                    u32::from(f128_lt(a, b)),
                    sf_f128_lt(a.lo(), a.hi(), b.lo(), b.hi())
                );
                assert_eq!(f128_cmptf2(a, b), sf_cmptf2(a.lo(), a.hi(), b.lo(), b.hi()));
                assert_eq!(f128_eqtf2(a, b), sf_eqtf2(a.lo(), a.hi(), b.lo(), b.hi()));
                assert_eq!(f128_netf2(a, b), sf_netf2(a.lo(), a.hi(), b.lo(), b.hi()));
                assert_eq!(f128_getf2(a, b), sf_getf2(a.lo(), a.hi(), b.lo(), b.hi()));
                assert_eq!(f128_gttf2(a, b), sf_gttf2(a.lo(), a.hi(), b.lo(), b.hi()));
                assert_eq!(f128_letf2(a, b), sf_letf2(a.lo(), a.hi(), b.lo(), b.hi()));
                assert_eq!(f128_lttf2(a, b), sf_lttf2(a.lo(), a.hi(), b.lo(), b.hi()));
                assert_eq!(
                    f128_unordtf2(a, b),
                    sf_unordtf2(a.lo(), a.hi(), b.lo(), b.hi())
                );
            }
            checks += 15;
        }
    }

    checks
}

fn stream_testfloat(bin: &PathBuf, op: &str, mut verify_line: impl FnMut(&[&str])) -> u64 {
    let mut child = Command::new(bin)
        .args(["-rnear_even", "-tininessafter", op])
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap_or_else(|e| panic!("failed to spawn {} for {op}: {e}", bin.display()));
    let stdout = child.stdout.take().expect("piped stdout");
    let reader = BufReader::new(stdout);
    let mut count = 0u64;
    for line in reader.lines() {
        let line = line.expect("read testfloat_gen line");
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        verify_line(&cols);
        count += 1;
    }
    let status = child.wait().expect("wait testfloat_gen");
    assert!(status.success(), "testfloat_gen failed for {op}: {status}");
    assert!(count > 0, "testfloat_gen emitted 0 vectors for {op}");
    count
}

#[derive(Default)]
struct Stage2Stats {
    suites: usize,
    /// Total vectors bit-compared against pinned BSD-3 `berkeley-softfloat-3` (`8086-SSE`),
    /// including 100% of NaN payloads and invalid float-to-int sentinels.
    c_softfloat_checked: u64,
    /// Vectors additionally bit-compared against Berkeley TestFloat's target-independent
    /// `slowfloat` reference (all non-NaN float results, all comparisons, all int->float
    /// conversions, and all non-invalid `f128->int` conversions).
    slowfloat_non_nan_checked: u64,
    /// Float-result vectors where `slowfloat` emits a target-independent generic NaN payload;
    /// verified `is_nan()` in Rust and bit-exact against C `berkeley-softfloat-3` (`8086-SSE`),
    /// not payload-compared against `slowfloat`.
    slowfloat_nan_skipped_as_generic: u64,
    /// `f128 -> int` vectors raising IEEE `invalid` (NaN/out-of-range), where `slowfloat`
    /// emits target-independent sentinels; verified bit-exact against C `8086-SSE`.
    slowfloat_invalid_int_skipped: u64,
}

fn run_stage2_berkeley_testfloat(bin: &PathBuf) -> Stage2Stats {
    let mut stats = Stage2Stats::default();

    macro_rules! tf_f32_bin {
        ($op:literal, $rust_fn:ident, $c_fn:ident) => {
            stats.c_softfloat_checked += stream_testfloat(bin, $op, |cols| {
                let a = u32::from_str_radix(cols[0], 16).unwrap();
                let b = u32::from_str_radix(cols[1], 16).unwrap();
                let tf_z = u32::from_str_radix(cols[2], 16).unwrap();
                let r = $rust_fn(F32Bits(a), F32Bits(b)).0;
                let c = unsafe { $c_fn(a, b) };
                assert_eq!(
                    r, c,
                    "TestFloat {} C-vs-Rust mismatch on ({a:#010x}, {b:#010x})",
                    $op
                );
                if !F32Bits(tf_z).is_nan() {
                    assert_eq!(
                        r, tf_z,
                        "TestFloat {} slowfloat mismatch on ({a:#010x}, {b:#010x})",
                        $op
                    );
                    stats.slowfloat_non_nan_checked += 1;
                } else {
                    assert!(
                        F32Bits(r).is_nan(),
                        "TestFloat {} expected NaN on ({a:#010x}, {b:#010x}), got {r:#010x}",
                        $op
                    );
                    stats.slowfloat_nan_skipped_as_generic += 1;
                }
            });
            stats.suites += 1;
        };
    }

    macro_rules! tf_f64_bin {
        ($op:literal, $rust_fn:ident, $c_fn:ident) => {
            stats.c_softfloat_checked += stream_testfloat(bin, $op, |cols| {
                let a = u64::from_str_radix(cols[0], 16).unwrap();
                let b = u64::from_str_radix(cols[1], 16).unwrap();
                let tf_z = u64::from_str_radix(cols[2], 16).unwrap();
                let r = $rust_fn(F64Bits(a), F64Bits(b)).0;
                let c = unsafe { $c_fn(a, b) };
                assert_eq!(
                    r, c,
                    "TestFloat {} C-vs-Rust mismatch on ({a:#018x}, {b:#018x})",
                    $op
                );
                if !F64Bits(tf_z).is_nan() {
                    assert_eq!(
                        r, tf_z,
                        "TestFloat {} slowfloat mismatch on ({a:#018x}, {b:#018x})",
                        $op
                    );
                    stats.slowfloat_non_nan_checked += 1;
                } else {
                    assert!(
                        F64Bits(r).is_nan(),
                        "TestFloat {} expected NaN on ({a:#018x}, {b:#018x}), got {r:#018x}",
                        $op
                    );
                    stats.slowfloat_nan_skipped_as_generic += 1;
                }
            });
            stats.suites += 1;
        };
    }

    macro_rules! tf_f128_bin {
        ($op:literal, $rust_fn:ident, $c_fn:ident) => {
            stats.c_softfloat_checked += stream_testfloat(bin, $op, |cols| {
                let a = parse_f128_hex(cols[0]);
                let b = parse_f128_hex(cols[1]);
                let tf_z = parse_f128_hex(cols[2]);
                let r = $rust_fn(a, b);
                let c = c_f128_bin($c_fn, a, b);
                assert_eq!(
                    r, c,
                    "TestFloat {} C-vs-Rust mismatch on ({a:?}, {b:?})",
                    $op
                );
                if !tf_z.is_nan() {
                    assert_eq!(
                        r, tf_z,
                        "TestFloat {} slowfloat mismatch on ({a:?}, {b:?})",
                        $op
                    );
                    stats.slowfloat_non_nan_checked += 1;
                } else {
                    assert!(
                        r.is_nan(),
                        "TestFloat {} expected NaN on ({a:?}, {b:?}), got {r:?}",
                        $op
                    );
                    stats.slowfloat_nan_skipped_as_generic += 1;
                }
            });
            stats.suites += 1;
        };
    }

    // f32 binary arithmetic + comparisons
    tf_f32_bin!("f32_add", f32_add, sf_f32_add);
    tf_f32_bin!("f32_sub", f32_sub, sf_f32_sub);
    tf_f32_bin!("f32_mul", f32_mul, sf_f32_mul);
    tf_f32_bin!("f32_div", f32_div, sf_f32_div);

    // f64 binary arithmetic
    tf_f64_bin!("f64_add", f64_add, sf_f64_add);
    tf_f64_bin!("f64_sub", f64_sub, sf_f64_sub);
    tf_f64_bin!("f64_mul", f64_mul, sf_f64_mul);
    tf_f64_bin!("f64_div", f64_div, sf_f64_div);

    // f128 binary arithmetic
    tf_f128_bin!("f128_add", f128_add, sf_f128_add);
    tf_f128_bin!("f128_sub", f128_sub, sf_f128_sub);
    tf_f128_bin!("f128_mul", f128_mul, sf_f128_mul);
    tf_f128_bin!("f128_div", f128_div, sf_f128_div);

    // Comparisons across f32, f64, f128
    for op in ["f32_eq", "f32_le", "f32_lt"] {
        stats.c_softfloat_checked += stream_testfloat(bin, op, |cols| {
            let a = u32::from_str_radix(cols[0], 16).unwrap();
            let b = u32::from_str_radix(cols[1], 16).unwrap();
            let tf_z = u32::from_str_radix(cols[2], 16).unwrap();
            let (r, c) = unsafe {
                match op {
                    "f32_eq" => (u32::from(f32_eq(F32Bits(a), F32Bits(b))), sf_f32_eq(a, b)),
                    "f32_le" => (u32::from(f32_le(F32Bits(a), F32Bits(b))), sf_f32_le(a, b)),
                    _ => (u32::from(f32_lt(F32Bits(a), F32Bits(b))), sf_f32_lt(a, b)),
                }
            };
            assert_eq!(r, c, "TestFloat {op} C-vs-Rust mismatch");
            assert_eq!(r, tf_z, "TestFloat {op} slowfloat mismatch");
            stats.slowfloat_non_nan_checked += 1;
        });
        stats.suites += 1;
    }
    for op in ["f64_eq", "f64_le", "f64_lt"] {
        stats.c_softfloat_checked += stream_testfloat(bin, op, |cols| {
            let a = u64::from_str_radix(cols[0], 16).unwrap();
            let b = u64::from_str_radix(cols[1], 16).unwrap();
            let tf_z = u32::from_str_radix(cols[2], 16).unwrap();
            let (r, c) = unsafe {
                match op {
                    "f64_eq" => (u32::from(f64_eq(F64Bits(a), F64Bits(b))), sf_f64_eq(a, b)),
                    "f64_le" => (u32::from(f64_le(F64Bits(a), F64Bits(b))), sf_f64_le(a, b)),
                    _ => (u32::from(f64_lt(F64Bits(a), F64Bits(b))), sf_f64_lt(a, b)),
                }
            };
            assert_eq!(r, c, "TestFloat {op} C-vs-Rust mismatch");
            assert_eq!(r, tf_z, "TestFloat {op} slowfloat mismatch");
            stats.slowfloat_non_nan_checked += 1;
        });
        stats.suites += 1;
    }
    for op in ["f128_eq", "f128_le", "f128_lt"] {
        stats.c_softfloat_checked += stream_testfloat(bin, op, |cols| {
            let a = parse_f128_hex(cols[0]);
            let b = parse_f128_hex(cols[1]);
            let tf_z = u32::from_str_radix(cols[2], 16).unwrap();
            let (r, c) = unsafe {
                match op {
                    "f128_eq" => (
                        u32::from(f128_eq(a, b)),
                        sf_f128_eq(a.lo(), a.hi(), b.lo(), b.hi()),
                    ),
                    "f128_le" => (
                        u32::from(f128_le(a, b)),
                        sf_f128_le(a.lo(), a.hi(), b.lo(), b.hi()),
                    ),
                    _ => (
                        u32::from(f128_lt(a, b)),
                        sf_f128_lt(a.lo(), a.hi(), b.lo(), b.hi()),
                    ),
                }
            };
            assert_eq!(r, c, "TestFloat {op} C-vs-Rust mismatch");
            assert_eq!(r, tf_z, "TestFloat {op} slowfloat mismatch");
            stats.slowfloat_non_nan_checked += 1;
        });
        stats.suites += 1;
    }

    // Unary sqrt + float/float conversions + int/float conversions
    stats.c_softfloat_checked += stream_testfloat(bin, "f32_sqrt", |cols| {
        let a = u32::from_str_radix(cols[0], 16).unwrap();
        let tf_z = u32::from_str_radix(cols[1], 16).unwrap();
        let r = f32_sqrt(F32Bits(a)).0;
        let c = unsafe { sf_f32_sqrt(a) };
        assert_eq!(r, c, "f32_sqrt({a:#010x})");
        if !F32Bits(tf_z).is_nan() {
            assert_eq!(r, tf_z);
            stats.slowfloat_non_nan_checked += 1;
        } else {
            assert!(F32Bits(r).is_nan());
            stats.slowfloat_nan_skipped_as_generic += 1;
        }
    });
    stats.suites += 1;

    stats.c_softfloat_checked += stream_testfloat(bin, "f64_sqrt", |cols| {
        let a = u64::from_str_radix(cols[0], 16).unwrap();
        let tf_z = u64::from_str_radix(cols[1], 16).unwrap();
        let r = f64_sqrt(F64Bits(a)).0;
        let c = unsafe { sf_f64_sqrt(a) };
        assert_eq!(r, c, "f64_sqrt({a:#018x})");
        if !F64Bits(tf_z).is_nan() {
            assert_eq!(r, tf_z);
            stats.slowfloat_non_nan_checked += 1;
        } else {
            assert!(F64Bits(r).is_nan());
            stats.slowfloat_nan_skipped_as_generic += 1;
        }
    });
    stats.suites += 1;

    stats.c_softfloat_checked += stream_testfloat(bin, "f32_to_f64", |cols| {
        let a = u32::from_str_radix(cols[0], 16).unwrap();
        let tf_z = u64::from_str_radix(cols[1], 16).unwrap();
        let r = f32_promote(F32Bits(a)).0;
        let c = unsafe { sf_f32_promote(a) };
        assert_eq!(r, c, "f32_to_f64({a:#010x})");
        if !F64Bits(tf_z).is_nan() {
            assert_eq!(r, tf_z);
            stats.slowfloat_non_nan_checked += 1;
        } else {
            assert!(F64Bits(r).is_nan());
            stats.slowfloat_nan_skipped_as_generic += 1;
        }
    });
    stats.suites += 1;

    stats.c_softfloat_checked += stream_testfloat(bin, "f64_to_f32", |cols| {
        let a = u64::from_str_radix(cols[0], 16).unwrap();
        let tf_z = u32::from_str_radix(cols[1], 16).unwrap();
        let r = f64_demote(F64Bits(a)).0;
        let c = unsafe { sf_f64_demote(a) };
        assert_eq!(r, c, "f64_to_f32({a:#018x})");
        if !F32Bits(tf_z).is_nan() {
            assert_eq!(r, tf_z);
            stats.slowfloat_non_nan_checked += 1;
        } else {
            assert!(F32Bits(r).is_nan());
            stats.slowfloat_nan_skipped_as_generic += 1;
        }
    });
    stats.suites += 1;

    stats.c_softfloat_checked += stream_testfloat(bin, "f32_to_f128", |cols| {
        let a = u32::from_str_radix(cols[0], 16).unwrap();
        let tf_z = parse_f128_hex(cols[1]);
        let r = f32_to_f128(F32Bits(a));
        let (mut lo, mut hi) = (0u64, 0u64);
        unsafe { sf_f32_to_f128(a, &mut lo, &mut hi) };
        assert_eq!(r, F128Bits([lo, hi]), "f32_to_f128({a:#010x})");
        if !tf_z.is_nan() {
            assert_eq!(r, tf_z);
            stats.slowfloat_non_nan_checked += 1;
        } else {
            assert!(r.is_nan());
            stats.slowfloat_nan_skipped_as_generic += 1;
        }
    });
    stats.suites += 1;

    stats.c_softfloat_checked += stream_testfloat(bin, "f64_to_f128", |cols| {
        let a = u64::from_str_radix(cols[0], 16).unwrap();
        let tf_z = parse_f128_hex(cols[1]);
        let r = f64_to_f128(F64Bits(a));
        let (mut lo, mut hi) = (0u64, 0u64);
        unsafe { sf_f64_to_f128(a, &mut lo, &mut hi) };
        assert_eq!(r, F128Bits([lo, hi]), "f64_to_f128({a:#018x})");
        if !tf_z.is_nan() {
            assert_eq!(r, tf_z);
            stats.slowfloat_non_nan_checked += 1;
        } else {
            assert!(r.is_nan());
            stats.slowfloat_nan_skipped_as_generic += 1;
        }
    });
    stats.suites += 1;

    stats.c_softfloat_checked += stream_testfloat(bin, "f128_to_f32", |cols| {
        let a = parse_f128_hex(cols[0]);
        let tf_z = u32::from_str_radix(cols[1], 16).unwrap();
        let r = f128_to_f32(a).0;
        let c = unsafe { sf_f128_to_f32(a.lo(), a.hi()) };
        assert_eq!(r, c, "f128_to_f32({a:?})");
        if !F32Bits(tf_z).is_nan() {
            assert_eq!(r, tf_z);
            stats.slowfloat_non_nan_checked += 1;
        } else {
            assert!(F32Bits(r).is_nan());
            stats.slowfloat_nan_skipped_as_generic += 1;
        }
    });
    stats.suites += 1;

    stats.c_softfloat_checked += stream_testfloat(bin, "f128_to_f64", |cols| {
        let a = parse_f128_hex(cols[0]);
        let tf_z = u64::from_str_radix(cols[1], 16).unwrap();
        let r = f128_to_f64(a).0;
        let c = unsafe { sf_f128_to_f64(a.lo(), a.hi()) };
        assert_eq!(r, c, "f128_to_f64({a:?})");
        if !F64Bits(tf_z).is_nan() {
            assert_eq!(r, tf_z);
            stats.slowfloat_non_nan_checked += 1;
        } else {
            assert!(F64Bits(r).is_nan());
            stats.slowfloat_nan_skipped_as_generic += 1;
        }
    });
    stats.suites += 1;

    // f128 -> i32/u32/i64/u64 (round_near_even, exact = false, matching compiler_builtins.cpp)
    // TestFloat col[2] bit 0x10 is IEEE invalid (NaN/out-of-range -> target-specific sentinel).
    stats.c_softfloat_checked += stream_testfloat(bin, "f128_to_i32", |cols| {
        let a = parse_f128_hex(cols[0]);
        let tf_z = u32::from_str_radix(cols[1], 16).unwrap() as i32;
        let flags = u8::from_str_radix(cols[2], 16).unwrap();
        let r = f128_to_i32(a);
        let c = unsafe { sf_f128_to_i32(a.lo(), a.hi()) };
        assert_eq!(r, c, "f128_to_i32({a:?})");
        if (flags & 0x10) == 0 {
            assert_eq!(r, tf_z, "f128_to_i32 slowfloat mismatch on ({a:?})");
            stats.slowfloat_non_nan_checked += 1;
        } else {
            stats.slowfloat_invalid_int_skipped += 1;
        }
    });
    stats.suites += 1;
    stats.c_softfloat_checked += stream_testfloat(bin, "f128_to_ui32", |cols| {
        let a = parse_f128_hex(cols[0]);
        let tf_z = u32::from_str_radix(cols[1], 16).unwrap();
        let flags = u8::from_str_radix(cols[2], 16).unwrap();
        let r = f128_to_ui32(a);
        let c = unsafe { sf_f128_to_ui32(a.lo(), a.hi()) };
        assert_eq!(r, c, "f128_to_ui32({a:?})");
        if (flags & 0x10) == 0 {
            assert_eq!(r, tf_z, "f128_to_ui32 slowfloat mismatch on ({a:?})");
            stats.slowfloat_non_nan_checked += 1;
        } else {
            stats.slowfloat_invalid_int_skipped += 1;
        }
    });
    stats.suites += 1;
    stats.c_softfloat_checked += stream_testfloat(bin, "f128_to_i64", |cols| {
        let a = parse_f128_hex(cols[0]);
        let tf_z = u64::from_str_radix(cols[1], 16).unwrap() as i64;
        let flags = u8::from_str_radix(cols[2], 16).unwrap();
        let r = f128_to_i64(a);
        let c = unsafe { sf_f128_to_i64(a.lo(), a.hi()) };
        assert_eq!(r, c, "f128_to_i64({a:?})");
        if (flags & 0x10) == 0 {
            assert_eq!(r, tf_z, "f128_to_i64 slowfloat mismatch on ({a:?})");
            stats.slowfloat_non_nan_checked += 1;
        } else {
            stats.slowfloat_invalid_int_skipped += 1;
        }
    });
    stats.suites += 1;
    stats.c_softfloat_checked += stream_testfloat(bin, "f128_to_ui64", |cols| {
        let a = parse_f128_hex(cols[0]);
        let tf_z = u64::from_str_radix(cols[1], 16).unwrap();
        let flags = u8::from_str_radix(cols[2], 16).unwrap();
        let r = f128_to_ui64(a);
        let c = unsafe { sf_f128_to_ui64(a.lo(), a.hi()) };
        assert_eq!(r, c, "f128_to_ui64({a:?})");
        if (flags & 0x10) == 0 {
            assert_eq!(r, tf_z, "f128_to_ui64 slowfloat mismatch on ({a:?})");
            stats.slowfloat_non_nan_checked += 1;
        } else {
            stats.slowfloat_invalid_int_skipped += 1;
        }
    });
    stats.suites += 1;

    // Integer -> f32 / f64 / f128
    for op in [
        "i32_to_f32",
        "ui32_to_f32",
        "i64_to_f32",
        "ui64_to_f32",
        "i32_to_f64",
        "ui32_to_f64",
        "i64_to_f64",
        "ui64_to_f64",
        "i32_to_f128",
        "ui32_to_f128",
        "i64_to_f128",
        "ui64_to_f128",
    ] {
        stats.c_softfloat_checked += stream_testfloat(bin, op, |cols| unsafe {
            match op {
                "i32_to_f32" => {
                    let a = u32::from_str_radix(cols[0], 16).unwrap() as i32;
                    let z = u32::from_str_radix(cols[1], 16).unwrap();
                    assert_eq!(i32_to_f32(a).0, sf_i32_to_f32(a));
                    assert_eq!(i32_to_f32(a).0, z);
                }
                "ui32_to_f32" => {
                    let a = u32::from_str_radix(cols[0], 16).unwrap();
                    let z = u32::from_str_radix(cols[1], 16).unwrap();
                    assert_eq!(ui32_to_f32(a).0, sf_ui32_to_f32(a));
                    assert_eq!(ui32_to_f32(a).0, z);
                }
                "i64_to_f32" => {
                    let a = u64::from_str_radix(cols[0], 16).unwrap() as i64;
                    let z = u32::from_str_radix(cols[1], 16).unwrap();
                    assert_eq!(i64_to_f32(a).0, sf_i64_to_f32(a));
                    assert_eq!(i64_to_f32(a).0, z);
                }
                "ui64_to_f32" => {
                    let a = u64::from_str_radix(cols[0], 16).unwrap();
                    let z = u32::from_str_radix(cols[1], 16).unwrap();
                    assert_eq!(ui64_to_f32(a).0, sf_ui64_to_f32(a));
                    assert_eq!(ui64_to_f32(a).0, z);
                }
                "i32_to_f64" => {
                    let a = u32::from_str_radix(cols[0], 16).unwrap() as i32;
                    let z = u64::from_str_radix(cols[1], 16).unwrap();
                    assert_eq!(i32_to_f64(a).0, sf_i32_to_f64(a));
                    assert_eq!(i32_to_f64(a).0, z);
                }
                "ui32_to_f64" => {
                    let a = u32::from_str_radix(cols[0], 16).unwrap();
                    let z = u64::from_str_radix(cols[1], 16).unwrap();
                    assert_eq!(ui32_to_f64(a).0, sf_ui32_to_f64(a));
                    assert_eq!(ui32_to_f64(a).0, z);
                }
                "i64_to_f64" => {
                    let a = u64::from_str_radix(cols[0], 16).unwrap() as i64;
                    let z = u64::from_str_radix(cols[1], 16).unwrap();
                    assert_eq!(i64_to_f64(a).0, sf_i64_to_f64(a));
                    assert_eq!(i64_to_f64(a).0, z);
                }
                "ui64_to_f64" => {
                    let a = u64::from_str_radix(cols[0], 16).unwrap();
                    let z = u64::from_str_radix(cols[1], 16).unwrap();
                    assert_eq!(ui64_to_f64(a).0, sf_ui64_to_f64(a));
                    assert_eq!(ui64_to_f64(a).0, z);
                }
                "i32_to_f128" => {
                    let a = u32::from_str_radix(cols[0], 16).unwrap() as i32;
                    let z = parse_f128_hex(cols[1]);
                    let (mut lo, mut hi) = (0u64, 0u64);
                    sf_i32_to_f128(a, &mut lo, &mut hi);
                    assert_eq!(i32_to_f128(a), F128Bits([lo, hi]));
                    assert_eq!(i32_to_f128(a), z);
                }
                "ui32_to_f128" => {
                    let a = u32::from_str_radix(cols[0], 16).unwrap();
                    let z = parse_f128_hex(cols[1]);
                    let (mut lo, mut hi) = (0u64, 0u64);
                    sf_ui32_to_f128(a, &mut lo, &mut hi);
                    assert_eq!(ui32_to_f128(a), F128Bits([lo, hi]));
                    assert_eq!(ui32_to_f128(a), z);
                }
                "i64_to_f128" => {
                    let a = u64::from_str_radix(cols[0], 16).unwrap() as i64;
                    let z = parse_f128_hex(cols[1]);
                    let (mut lo, mut hi) = (0u64, 0u64);
                    sf_i64_to_f128(a, &mut lo, &mut hi);
                    assert_eq!(i64_to_f128(a), F128Bits([lo, hi]));
                    assert_eq!(i64_to_f128(a), z);
                }
                _ => {
                    let a = u64::from_str_radix(cols[0], 16).unwrap();
                    let z = parse_f128_hex(cols[1]);
                    let (mut lo, mut hi) = (0u64, 0u64);
                    sf_ui64_to_f128(a, &mut lo, &mut hi);
                    assert_eq!(ui64_to_f128(a), F128Bits([lo, hi]));
                    assert_eq!(ui64_to_f128(a), z);
                }
            }
            stats.slowfloat_non_nan_checked += 1;
        });
        stats.suites += 1;
    }

    assert_eq!(
        stats.c_softfloat_checked,
        stats.slowfloat_non_nan_checked
            + stats.slowfloat_nan_skipped_as_generic
            + stats.slowfloat_invalid_int_skipped,
        "Stage 2 accounting invariant violated"
    );

    stats
}

fn main() {
    unsafe { sf_oracle_init() };

    let tf_bin = PathBuf::from(env::var("TESTFLOAT_GEN_BIN").expect(
        "TESTFLOAT_GEN_BIN must point to built Berkeley TestFloat `testfloat_gen` binary (fail-closed)",
    ));
    assert!(
        tf_bin.is_file(),
        "TESTFLOAT_GEN_BIN does not exist at {}",
        tf_bin.display()
    );

    let stage1_checks = run_stage1_all_92_ops();
    println!(
        "Stage 1 PASSED: all 92 Antelope SoftFloat ops (58 WASM + 34 builtins) verified bit-for-bit against C berkeley-softfloat-3 (8086-SSE) across {stage1_checks} checks (0 divergences)."
    );

    let s2 = run_stage2_berkeley_testfloat(&tf_bin);
    println!(
        "Stage 2 PASSED: Berkeley TestFloat (`testfloat_gen -rnear_even -tininessafter`) verified across {} suites (0 divergences):\n  \
         - c_softfloat_checked={} (100% bit-for-bit vs pinned BSD-3 berkeley-softfloat-3 8086-SSE, including all NaN payloads and invalid sentinels)\n  \
         - slowfloat_non_nan_checked={} (bit-for-bit vs independent TestFloat slowfloat reference)\n  \
         - slowfloat_nan_skipped_as_generic={} (verified is_nan() in Rust + bit-exact vs C 8086-SSE; slowfloat emits target-independent generic NaNs)\n  \
         - slowfloat_invalid_int_skipped={} (f128->int invalid/overflow sentinels verified bit-exact vs C 8086-SSE)",
        s2.suites,
        s2.c_softfloat_checked,
        s2.slowfloat_non_nan_checked,
        s2.slowfloat_nan_skipped_as_generic,
        s2.slowfloat_invalid_int_skipped,
    );
}
