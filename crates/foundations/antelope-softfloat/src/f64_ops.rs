// Algorithms and reciprocal approximation tables derived from Berkeley SoftFloat Release 3e (8086-SSE):
// Copyright 2011, 2012, 2013, 2014, 2015, 2016, 2017, 2018 The Regents of the
// University of California. All rights reserved.
// Licensed under the BSD-3-Clause License (see crate root `src/lib.rs` and
// `THIRD_PARTY_NOTICES.md` for full license text and disclaimer).

//! Bit-exact software-only `f64` operations matching Berkeley SoftFloat 3e (`8086-SSE`)
//! and Antelope's `libraries/chain/webassembly/softfloat.cpp`.
//!
//! Implemented strictly with scalar `u64` integer arithmetic (zero host `f64` CPU
//! instructions and zero `u128` compiler-builtin stack spills), so every exported
//! function compiles on `wasm32-unknown-unknown` to a pure-register, zero-memory,
//! zero-global MVP WebAssembly leaf function for Approach B in-module injection.

use crate::f32_ops::round_pack_f32;
use crate::{F32Bits, F64Bits, shift_right_even_sticky_u64, shift_right_jam_u64};

const F64_ONE: F64Bits = F64Bits(0x3FF0_0000_0000_0000);
const F64_NEG_ONE: F64Bits = F64Bits(0xBFF0_0000_0000_0000);
const F64_POS_2_31: F64Bits = F64Bits(0x41E0_0000_0000_0000);
const F64_NEG_2_31: F64Bits = F64Bits(0xC1E0_0000_0000_0000);
const F64_POS_2_32: F64Bits = F64Bits(0x41F0_0000_0000_0000);
const F64_POS_2_63: F64Bits = F64Bits(0x43E0_0000_0000_0000);
const F64_NEG_2_63: F64Bits = F64Bits(0xC3E0_0000_0000_0000);
const F64_POS_2_64: F64Bits = F64Bits(0x43F0_0000_0000_0000);

/// Pure-`u64` widening 64×64 -> 128-bit unsigned multiply returned as `(hi, lo)`.
/// Avoids `u128` `__multi3` / stack-pointer spills on `wasm32-unknown-unknown`.
#[inline(always)]
const fn mul_u64_wide(a: u64, b: u64) -> (u64, u64) {
    let a_lo = a & 0xFFFF_FFFF;
    let a_hi = a >> 32;
    let b_lo = b & 0xFFFF_FFFF;
    let b_hi = b >> 32;

    let ll = a_lo * b_lo;
    let lh = a_lo * b_hi;
    let hl = a_hi * b_lo;
    let hh = a_hi * b_hi;

    let mid1 = (ll >> 32) + (lh & 0xFFFF_FFFF) + (hl & 0xFFFF_FFFF);
    let lo = (ll & 0xFFFF_FFFF) | (mid1 << 32);
    let hi = hh + (lh >> 32) + (hl >> 32) + (mid1 >> 32);
    (hi, lo)
}

/// Unpacks a non-zero finite `F64Bits` into `(unbiased_exp, sig63)` where bit 62
/// (`0x4000_0000_0000_0000`) is the implicit leading 1 and bits `9..=0` are zero.
#[inline(always)]
const fn unpack_norm_f64(a: F64Bits) -> (i32, u64) {
    let exp = a.exponent() as i32;
    let frac = a.fraction();
    if exp == 0 {
        let shift = frac.leading_zeros() - 11; // 52-bit frac -> MSB at bit 51 => lz==12 => shift==1
        let norm_frac = frac << shift;
        (-1022 - (shift as i32), norm_frac << 10)
    } else {
        (exp - 1023, ((1u64 << 52) | frac) << 10)
    }
}

/// Rounds and packs `(sign, unbiased_exp, sig63)` under `round_near_even` and
/// `afterRounding` tininess detection (`8086-SSE`).
///
/// Invariant: exact magnitude is `sig63 * 2^(unbiased_exp - 62)` with sticky bit in bit 0,
/// and `sig63` is normalized to `[1 << 62, 1 << 63)` (or `0`).
#[inline(always)]
pub(crate) const fn round_pack_f64(sign: bool, unbiased_exp: i32, mut sig63: u64) -> F64Bits {
    let sign_mask = (sign as u64) << 63;
    if sig63 == 0 {
        return F64Bits(sign_mask);
    }

    let mut biased_exp = unbiased_exp + 1023;
    if biased_exp <= 0 {
        let shift = (1 - biased_exp) as u32;
        sig63 = shift_right_jam_u64(sig63, shift);
        let round_bits = sig63 & 0x3FF;
        let mant = sig63 >> 10;
        let inc = (round_bits > 0x200 || (round_bits == 0x200 && (mant & 1) != 0)) as u64;
        let rounded = mant + inc;
        if rounded >= (1u64 << 52) {
            return F64Bits(sign_mask | (1u64 << 52));
        }
        return F64Bits(sign_mask | rounded);
    }

    let round_bits = sig63 & 0x3FF;
    let mant = sig63 >> 10;
    let inc = (round_bits > 0x200 || (round_bits == 0x200 && (mant & 1) != 0)) as u64;
    let mut rounded = mant + inc;
    if rounded >= (1u64 << 53) {
        rounded >>= 1;
        biased_exp += 1;
    }
    if biased_exp >= 0x7FF {
        return F64Bits(sign_mask | 0x7FF0_0000_0000_0000);
    }
    F64Bits(sign_mask | ((biased_exp as u64) << 52) | (rounded & 0x000F_FFFF_FFFF_FFFF))
}

#[inline]
const fn add_mags_f64(a: F64Bits, b: F64Bits, sign: bool) -> F64Bits {
    if a.is_infinite() || b.is_infinite() {
        return F64Bits(((sign as u64) << 63) | 0x7FF0_0000_0000_0000);
    }
    if a.is_zero() {
        if b.is_zero() {
            return F64Bits((sign as u64) << 63);
        }
        return F64Bits(((sign as u64) << 63) | (b.0 & 0x7FFF_FFFF_FFFF_FFFF));
    }
    if b.is_zero() {
        return F64Bits(((sign as u64) << 63) | (a.0 & 0x7FFF_FFFF_FFFF_FFFF));
    }

    let (exp_a, sig_a) = unpack_norm_f64(a);
    let (exp_b, sig_b) = unpack_norm_f64(b);
    let (mut exp, big, small, diff) = if exp_a >= exp_b {
        (exp_a, sig_a, sig_b, (exp_a - exp_b) as u32)
    } else {
        (exp_b, sig_b, sig_a, (exp_b - exp_a) as u32)
    };

    let (small_even, dropped) = shift_right_even_sticky_u64(small, diff);
    // Both big < 2^63 and (small_even + dropped) < 2^63, so sum fits in u64 without overflow.
    let sum = big + small_even + (dropped as u64);
    let sig63 = if sum >= (1u64 << 63) {
        exp += 1;
        (sum >> 1) | (sum & 1)
    } else {
        sum
    };
    round_pack_f64(sign, exp, sig63)
}

#[inline]
const fn sub_mags_f64(a: F64Bits, b: F64Bits, sign_a: bool) -> F64Bits {
    if a.is_infinite() {
        if b.is_infinite() {
            return F64Bits::DEFAULT_NAN;
        }
        return F64Bits(((sign_a as u64) << 63) | 0x7FF0_0000_0000_0000);
    }
    if b.is_infinite() {
        return F64Bits((((!sign_a) as u64) << 63) | 0x7FF0_0000_0000_0000);
    }

    let abs_a = a.0 & 0x7FFF_FFFF_FFFF_FFFF;
    let abs_b = b.0 & 0x7FFF_FFFF_FFFF_FFFF;
    if abs_a == abs_b {
        return F64Bits::POS_ZERO;
    }
    if abs_a == 0 {
        return F64Bits((((!sign_a) as u64) << 63) | abs_b);
    }
    if abs_b == 0 {
        return F64Bits(((sign_a as u64) << 63) | abs_a);
    }

    let (res_sign, big_bits, small_bits) = if abs_a > abs_b {
        (sign_a, a, b)
    } else {
        (!sign_a, b, a)
    };

    let (mut exp, sig_big) = unpack_norm_f64(big_bits);
    let (exp_small, sig_small) = unpack_norm_f64(small_bits);
    let diff = (exp - exp_small) as u32;

    let (small_even, dropped) = shift_right_even_sticky_u64(sig_small, diff);
    let mut rem = sig_big - small_even - (dropped as u64);
    let norm = rem.leading_zeros() - 1;
    if norm > 0 {
        rem <<= norm;
        exp -= norm as i32;
    }
    round_pack_f64(res_sign, exp, rem)
}

/// Software-only `_eosio_f64_add` matching SoftFloat 3e `8086-SSE`.
#[inline]
pub const fn f64_add(a: F64Bits, b: F64Bits) -> F64Bits {
    if a.is_nan() || b.is_nan() {
        return propagate_nan_f64(a, b);
    }
    let sign_a = a.sign_bit();
    let sign_b = b.sign_bit();
    if sign_a == sign_b {
        add_mags_f64(a, b, sign_a)
    } else {
        sub_mags_f64(a, b, sign_a)
    }
}

/// Software-only `_eosio_f64_sub` matching SoftFloat 3e `8086-SSE`
/// (preserves NaN sign bit without negating `b`).
#[inline]
pub const fn f64_sub(a: F64Bits, b: F64Bits) -> F64Bits {
    if a.is_nan() || b.is_nan() {
        return propagate_nan_f64(a, b);
    }
    let sign_a = a.sign_bit();
    let sign_b = b.sign_bit();
    if sign_a == sign_b {
        sub_mags_f64(a, b, sign_a)
    } else {
        add_mags_f64(a, b, sign_a)
    }
}

/// Software-only `_eosio_f64_mul` matching SoftFloat 3e `8086-SSE`.
#[inline]
pub const fn f64_mul(a: F64Bits, b: F64Bits) -> F64Bits {
    if a.is_nan() || b.is_nan() {
        return propagate_nan_f64(a, b);
    }
    let sign = a.sign_bit() ^ b.sign_bit();
    if a.is_infinite() || b.is_infinite() {
        if a.is_zero() || b.is_zero() {
            return F64Bits::DEFAULT_NAN;
        }
        return F64Bits(((sign as u64) << 63) | 0x7FF0_0000_0000_0000);
    }
    if a.is_zero() || b.is_zero() {
        return F64Bits((sign as u64) << 63);
    }

    let (exp_a, sig_a63) = unpack_norm_f64(a);
    let (exp_b, sig_b63) = unpack_norm_f64(b);
    let sig_a = sig_a63 >> 10; // 53-bit [1<<52, 1<<53)
    let sig_b = sig_b63 >> 10;
    let mut exp = exp_a + exp_b;
    // Exact 106-bit product in [1<<104, 1<<106): bit 105 is bit 41 of `hi`, bit 104 is bit 40 of `hi`.
    let (hi, lo) = mul_u64_wide(sig_a, sig_b);
    let sig63 = if hi >= (1u64 << 41) {
        exp += 1;
        let top = (hi << 21) | (lo >> 43);
        let sticky = ((lo << 21) != 0) as u64;
        top | sticky
    } else {
        let top = (hi << 22) | (lo >> 42);
        let sticky = ((lo << 22) != 0) as u64;
        top | sticky
    };
    round_pack_f64(sign, exp, sig63)
}

/// Branchless, zero-memory lookup of a 16-entry `u16` table bit-packed into four `u64` words.
///
/// Avoids linear-memory `.rodata` loads when compiled to `wasm32-unknown-unknown`, keeping
/// `antelope_softfloat.wasm` strictly pure-register and zero-memory.
#[inline(always)]
const fn lut16_u16(index: u32, w0: u64, w1: u64, w2: u64, w3: u64) -> u32 {
    let lo = if (index & 4) == 0 { w0 } else { w1 };
    let hi = if (index & 4) == 0 { w2 } else { w3 };
    let word = if (index & 8) == 0 { lo } else { hi };
    ((word >> ((index & 3) * 16)) & 0xFFFF) as u32
}

/// Berkeley SoftFloat 3e `softfloat_approxRecip32_1`: computes a 32-bit reciprocal estimate
/// of a normalized 32-bit unsigned integer `a` (`0x8000_0000 <= a`) with zero memory loads.
#[inline(always)]
pub(crate) const fn approx_recip32_1(a: u32) -> u32 {
    let index = (a >> 27) & 0xF;
    let eps = (a >> 11) & 0xFFFF;
    let k0 = lut16_u16(
        index,
        0xD76F_E363_F0BE_FFC4,
        0xB201_BA16_C2F0_CCAD,
        0x97A6_9D7A_A3C6_AA97,
        0x8417_887E_8D32_923C,
    );
    let k1 = lut16_u16(
        index,
        0xAC77_BFA1_D62C_F0F1,
        0x76BA_8185_8DDB_9C0A,
        0x56B1_5D5C_64D4_6D3B,
        0x4211_4679_4B55_50B6,
    );
    let r0 = k0.wrapping_sub((k1.wrapping_mul(eps)) >> 20) & 0xFFFF;
    let sigma0 = !(((r0 as u64).wrapping_mul(a as u64) >> 7) as u32);
    let mut r = ((r0 as u64) << 16).wrapping_add(((r0 as u64).wrapping_mul(sigma0 as u64)) >> 24);
    let sqr_sigma0 = ((sigma0 as u64).wrapping_mul(sigma0 as u64) >> 32) as u32;
    r = r.wrapping_add((((r as u32) as u64).wrapping_mul(sqr_sigma0 as u64)) >> 48);
    r as u32
}

/// Berkeley SoftFloat 3e `softfloat_approxRecipSqrt32_1`: computes a 32-bit reciprocal
/// square-root estimate of `(odd_exp_a, a)` with zero memory loads.
#[inline(always)]
pub(crate) const fn approx_recip_sqrt32_1(odd_exp_a: u32, a: u32) -> u32 {
    let index = ((a >> 27) & 0xE) + odd_exp_a;
    let eps = (a >> 12) & 0xFFFF;
    let k0 = lut16_u16(
        index,
        0xF11C_AA7D_FFAB_B4C9,
        0xDA29_9A43_E4C7_A1C5,
        0xC8B7_8DED_D0E5_93B5,
        0xBAE1_8424_C16D_88C6,
    );
    let k1 = lut16_u16(
        index,
        0xC62D_8C21_EA42_A5A5,
        0x94B6_6928_AA7F_788F,
        0x74E2_52A6_8335_5CC7,
        0x5EFD_432B_68FE_4A3E,
    );
    let r0 = k0.wrapping_sub((k1.wrapping_mul(eps)) >> 20) & 0xFFFF;
    let mut e_sqr_r0 = (r0 as u64).wrapping_mul(r0 as u64);
    if odd_exp_a == 0 {
        e_sqr_r0 <<= 1;
    }
    let sigma0 = !((((e_sqr_r0 as u32) as u64).wrapping_mul(a as u64) >> 23) as u32);
    let mut r = ((r0 as u64) << 16).wrapping_add(((r0 as u64).wrapping_mul(sigma0 as u64)) >> 25);
    let sqr_sigma0 = ((sigma0 as u64).wrapping_mul(sigma0 as u64) >> 32) as u32;
    let term = (r >> 1)
        .wrapping_add(r >> 3)
        .wrapping_sub((r0 as u64) << 14) as u32;
    r = r.wrapping_add(((term as u64).wrapping_mul(sqr_sigma0 as u64)) >> 48);
    if (r & 0x8000_0000) == 0 {
        r = 0x8000_0000;
    }
    r as u32
}

/// Software-only `_eosio_f64_div` matching SoftFloat 3e `8086-SSE` (`f64_div.c`).
///
/// Uses Berkeley SoftFloat 3e's loop-free `approxRecip32_1` estimate + 2-stage
/// 64-bit refinement (zero loops, zero `u128`, zero linear-memory loads).
#[inline]
pub const fn f64_div(a: F64Bits, b: F64Bits) -> F64Bits {
    if a.is_nan() || b.is_nan() {
        return propagate_nan_f64(a, b);
    }
    let sign = a.sign_bit() ^ b.sign_bit();
    if a.is_infinite() {
        if b.is_infinite() {
            return F64Bits::DEFAULT_NAN;
        }
        return F64Bits(((sign as u64) << 63) | 0x7FF0_0000_0000_0000);
    }
    if b.is_infinite() {
        return F64Bits((sign as u64) << 63);
    }
    if b.is_zero() {
        if a.is_zero() {
            return F64Bits::DEFAULT_NAN;
        }
        return F64Bits(((sign as u64) << 63) | 0x7FF0_0000_0000_0000);
    }
    if a.is_zero() {
        return F64Bits((sign as u64) << 63);
    }

    let (exp_a, sig_a63) = unpack_norm_f64(a);
    let (exp_b, sig_b63) = unpack_norm_f64(b);
    let mut sig_a = sig_a63 >> 10; // [1<<52, 1<<53)
    let mut sig_b = sig_b63 >> 10;
    let mut exp = exp_a - exp_b;
    if sig_a < sig_b {
        exp -= 1;
        sig_a <<= 11;
    } else {
        sig_a <<= 10;
    }
    sig_b <<= 11;

    let recip32 = approx_recip32_1((sig_b >> 32) as u32).wrapping_sub(2);
    let sig32_z = ((((sig_a >> 32) as u32) as u64).wrapping_mul(recip32 as u64) >> 32) as u32;
    let mut double_term = sig32_z << 1;
    let sig_b_hi = (sig_b >> 32) as u32 as u64;
    let sig_b_lo = ((sig_b as u32) >> 4) as u64;
    let mut rem = (sig_a.wrapping_sub((double_term as u64).wrapping_mul(sig_b_hi)) << 28)
        .wrapping_sub((double_term as u64).wrapping_mul(sig_b_lo));
    let mut q = ((((rem >> 32) as u32) as u64).wrapping_mul(recip32 as u64) >> 32) as u32 + 4;
    let mut sig_z = ((sig32_z as u64) << 32).wrapping_add((q as u64) << 4);

    if (sig_z & 0x1FF) < (4 << 4) {
        q &= !7;
        sig_z &= !0x7F;
        double_term = q << 1;
        rem = (rem.wrapping_sub((double_term as u64).wrapping_mul(sig_b_hi)) << 28)
            .wrapping_sub((double_term as u64).wrapping_mul(sig_b_lo));
        if (rem & 0x8000_0000_0000_0000) != 0 {
            sig_z = sig_z.wrapping_sub(1 << 7);
        } else if rem != 0 {
            sig_z |= 1;
        }
    }
    round_pack_f64(sign, exp, sig_z)
}

/// Software-only `_eosio_f64_sqrt` matching SoftFloat 3e `8086-SSE` (`f64_sqrt.c`).
///
/// Uses Berkeley SoftFloat 3e's loop-free `approxRecipSqrt32_1` estimate + 64-bit
/// residual check (zero loops, zero `u128`, zero linear-memory loads).
#[inline]
pub const fn f64_sqrt(a: F64Bits) -> F64Bits {
    if a.is_nan() {
        return a.quieted();
    }
    if a.is_zero() {
        // Preserves -0.0 per IEEE-754.
        return a;
    }
    if a.sign_bit() {
        return F64Bits::DEFAULT_NAN;
    }
    if a.is_infinite() {
        return F64Bits::POS_INF;
    }

    let (unbiased_exp, sig_a63) = unpack_norm_f64(a);
    let mut sig_a = sig_a63 >> 10; // [1<<52, 1<<53)
    // In biased IEEE-754 coordinates (expA = unbiased_exp + 0x3FF), 1.0 has expA = 0x3FF (odd).
    let odd_exp_a = ((unbiased_exp + 0x3FF) & 1) as u32;
    let res_exp = unbiased_exp >> 1;

    let sig32_a = (sig_a >> 21) as u32;
    let recip_sqrt32 = approx_recip_sqrt32_1(odd_exp_a, sig32_a);
    let mut sig32_z = (((sig32_a as u64).wrapping_mul(recip_sqrt32 as u64)) >> 32) as u32;
    if odd_exp_a != 0 {
        sig_a <<= 8;
        sig32_z >>= 1;
    } else {
        sig_a <<= 9;
    }
    let mut rem = sig_a.wrapping_sub((sig32_z as u64).wrapping_mul(sig32_z as u64));
    let q = ((((rem >> 2) as u32) as u64).wrapping_mul(recip_sqrt32 as u64) >> 32) as u32;
    let mut sig_z = (((sig32_z as u64) << 32) | (1 << 5)).wrapping_add((q as u64) << 3);

    if (sig_z & 0x1FF) < 0x22 {
        sig_z &= !0x3F;
        let shifted_sig_z = sig_z >> 6;
        rem = (sig_a << 52).wrapping_sub(shifted_sig_z.wrapping_mul(shifted_sig_z));
        if (rem & 0x8000_0000_0000_0000) != 0 {
            sig_z = sig_z.wrapping_sub(1);
        } else if rem != 0 {
            sig_z |= 1;
        }
    }
    round_pack_f64(false, res_exp, sig_z)
}

/// Software-only `_eosio_f64_trunc_i64s` matching `softfloat.cpp:402-410`.
///
/// Returns `None` when Antelope traps (NaN, `>= 2^63`, or `< -2^63`).
#[inline]
pub const fn f64_to_i64_s(a: F64Bits) -> Option<i64> {
    if a.is_nan() || f64_ge(a, F64_POS_2_63) || f64_lt(a, F64_NEG_2_63) {
        return None;
    }
    if a.0 == F64_NEG_2_63.0 {
        return Some(i64::MIN);
    }
    let truncated = f64_trunc(a);
    if truncated.is_zero() {
        return Some(0);
    }
    let exp = (truncated.exponent() as i32) - 1023;
    if exp < 0 {
        return Some(0);
    }
    let sig = (1u64 << 52) | truncated.fraction();
    let mag = if exp <= 52 {
        sig >> ((52 - exp) as u32)
    } else {
        sig << ((exp - 52) as u32)
    };
    if truncated.sign_bit() {
        Some((mag as i64).wrapping_neg())
    } else {
        Some(mag as i64)
    }
}

/// Software-only `_eosio_i64_to_f64` matching SoftFloat 3e `i64_to_f64`.
#[inline]
pub const fn i64_to_f64(a: i64) -> F64Bits {
    if a == 0 {
        return F64Bits::POS_ZERO;
    }
    let sign = a < 0;
    let mag = a.unsigned_abs();
    u64_to_f64_signed(sign, mag)
}

#[inline]
const fn u64_to_f64_signed(sign: bool, mag: u64) -> F64Bits {
    if mag == 0 {
        return F64Bits::POS_ZERO;
    }
    let lz = mag.leading_zeros();
    let unbiased_exp = 63 - (lz as i32);
    let sig63 = if lz == 0 {
        shift_right_jam_u64(mag, 1)
    } else {
        mag << (lz - 1)
    };
    round_pack_f64(sign, unbiased_exp, sig63)
}

/// Software-only `_eosio_i32_to_f64` matching SoftFloat 3e `i32_to_f64`.
#[inline]
pub const fn i32_to_f64(a: i32) -> F64Bits {
    i64_to_f64(a as i64)
}

/// Software-only `_eosio_ui32_to_f64` matching SoftFloat 3e `ui32_to_f64`.
#[inline]
pub const fn ui32_to_f64(a: u32) -> F64Bits {
    u64_to_f64_signed(false, a as u64)
}

/// Software-only `_eosio_ui64_to_f64` matching SoftFloat 3e `ui64_to_f64`.
#[inline]
pub const fn ui64_to_f64(a: u64) -> F64Bits {
    u64_to_f64_signed(false, a)
}

/// Software-only `_eosio_f32_promote` matching SoftFloat 3e `8086-SSE` `f32_to_f64`.
#[inline]
pub const fn f32_promote(a: F32Bits) -> F64Bits {
    let sign = (a.sign_bit() as u64) << 63;
    let exp = a.exponent();
    let frac = a.fraction();
    if exp == 0xFF {
        if frac != 0 {
            return F64Bits(sign | 0x7FF8_0000_0000_0000 | ((frac as u64) << 29));
        }
        return F64Bits(sign | 0x7FF0_0000_0000_0000);
    }
    if exp == 0 {
        if frac == 0 {
            return F64Bits(sign);
        }
        let shift = frac.leading_zeros() - 8;
        let norm_frac = ((frac << shift) & 0x007F_FFFF) as u64;
        let biased_exp = (1023 - 126 - (shift as i32)) as u64;
        return F64Bits(sign | (biased_exp << 52) | (norm_frac << 29));
    }
    let biased_exp = ((exp as u64) + (1023 - 127)) << 52;
    F64Bits(sign | biased_exp | ((frac as u64) << 29))
}

/// Software-only `_eosio_f64_demote` matching SoftFloat 3e `8086-SSE` `f64_to_f32`.
#[inline]
pub const fn f64_demote(a: F64Bits) -> F32Bits {
    let sign = a.sign_bit();
    let sign_u32 = (sign as u32) << 31;
    let exp = a.exponent();
    let frac = a.fraction();
    if exp == 0x7FF {
        if frac != 0 {
            return F32Bits(sign_u32 | 0x7FC0_0000 | ((frac >> 29) as u32));
        }
        return F32Bits(sign_u32 | 0x7F80_0000);
    }
    if a.is_zero() {
        return F32Bits(sign_u32);
    }
    let (unbiased_exp, sig63) = unpack_norm_f64(a);
    let sig31 = shift_right_jam_u64(sig63, 32) as u32;
    round_pack_f32(sign, unbiased_exp, sig31)
}

/// Software-only `_eosio_f64_trunc_i32s` matching `softfloat.cpp:370-377`.
///
/// Returns `None` when Antelope traps (NaN, `>= 2^31`, or `< -2^31`).
#[inline]
pub const fn f64_to_i32_s(a: F64Bits) -> Option<i32> {
    if a.is_nan() || f64_ge(a, F64_POS_2_31) || f64_lt(a, F64_NEG_2_31) {
        return None;
    }
    match f64_to_i64_s(a) {
        Some(v) => Some(v as i32),
        None => None,
    }
}

/// Software-only `_eosio_f64_trunc_i32u` matching `softfloat.cpp:386-393`.
///
/// Returns `None` when Antelope traps (NaN, `>= 2^32`, or `<= -1.0`).
#[inline]
pub const fn f64_to_i32_u(a: F64Bits) -> Option<u32> {
    if a.is_nan() || f64_ge(a, F64_POS_2_32) || f64_le(a, F64_NEG_ONE) {
        return None;
    }
    match f64_to_i64_s(a) {
        Some(v) => Some(v as u32),
        None => None,
    }
}

/// Software-only `_eosio_f64_trunc_i64u` matching `softfloat.cpp:419-426`.
///
/// Returns `None` when Antelope traps (NaN, `>= 2^64`, or `<= -1.0`).
#[inline]
pub const fn f64_to_i64_u(a: F64Bits) -> Option<u64> {
    if a.is_nan() || f64_ge(a, F64_POS_2_64) || f64_le(a, F64_NEG_ONE) {
        return None;
    }
    let truncated = f64_trunc(a);
    if truncated.is_zero() {
        return Some(0);
    }
    let exp = (truncated.exponent() as i32) - 1023;
    if exp < 0 {
        return Some(0);
    }
    let sig = (1u64 << 52) | truncated.fraction();
    if exp <= 52 {
        Some(sig >> ((52 - exp) as u32))
    } else {
        Some(sig << ((exp - 52) as u32))
    }
}

/// Software-only `_eosio_f32_trunc_i32s` matching `softfloat.cpp:361-369`.
#[inline]
pub const fn f32_to_i32_s(a: F32Bits) -> Option<i32> {
    f64_to_i32_s(f32_promote(a))
}

/// Software-only `_eosio_f32_trunc_i32u` matching `softfloat.cpp:378-385`.
#[inline]
pub const fn f32_to_i32_u(a: F32Bits) -> Option<u32> {
    f64_to_i32_u(f32_promote(a))
}

/// Software-only `_eosio_f32_trunc_i64s` matching `softfloat.cpp:394-401`.
#[inline]
pub const fn f32_to_i64_s(a: F32Bits) -> Option<i64> {
    f64_to_i64_s(f32_promote(a))
}

/// Software-only `_eosio_f32_trunc_i64u` matching `softfloat.cpp:411-418`.
#[inline]
pub const fn f32_to_i64_u(a: F32Bits) -> Option<u64> {
    f64_to_i64_u(f32_promote(a))
}

/// SoftFloat `8086-SSE` NaN propagation (`s_propagateNaNF64UI.c`).
///
/// Sets the quiet bit (`0x0008_0000_0000_0000`) and prefers the first operand when both
/// operands are NaN. Falls back to [`F64Bits::DEFAULT_NAN`] if neither is NaN.
#[inline]
pub const fn propagate_nan_f64(a: F64Bits, b: F64Bits) -> F64Bits {
    if a.is_nan() {
        a.quieted()
    } else if b.is_nan() {
        b.quieted()
    } else {
        F64Bits::DEFAULT_NAN
    }
}

/// Bitwise `_eosio_f64_abs`: clears sign bit without quieting signaling NaNs.
#[inline]
pub const fn f64_abs(a: F64Bits) -> F64Bits {
    F64Bits(a.0 & 0x7FFF_FFFF_FFFF_FFFF)
}

/// Bitwise `_eosio_f64_neg`: flips sign bit without quieting signaling NaNs.
#[inline]
pub const fn f64_neg(a: F64Bits) -> F64Bits {
    F64Bits(a.0 ^ 0x8000_0000_0000_0000)
}

/// Bitwise `_eosio_f64_copysign`: copies sign bit of `b` onto `a` without quieting signaling NaNs.
#[inline]
pub const fn f64_copysign(a: F64Bits, b: F64Bits) -> F64Bits {
    F64Bits((a.0 & 0x7FFF_FFFF_FFFF_FFFF) | (b.0 & 0x8000_0000_0000_0000))
}

/// Exact `_eosio_f64_eq`: returns `false` if either operand is NaN; `+0.0 == -0.0`.
#[inline]
pub const fn f64_eq(a: F64Bits, b: F64Bits) -> bool {
    if a.is_nan() || b.is_nan() {
        return false;
    }
    a.0 == b.0 || (a.is_zero() && b.is_zero())
}

/// Exact `_eosio_f64_ne`: logical negation of [`f64_eq`].
#[inline]
pub const fn f64_ne(a: F64Bits, b: F64Bits) -> bool {
    !f64_eq(a, b)
}

/// Exact `_eosio_f64_lt`: IEEE-754 ordered less-than (returns `false` on any NaN).
#[inline]
pub const fn f64_lt(a: F64Bits, b: F64Bits) -> bool {
    if a.is_nan() || b.is_nan() {
        return false;
    }
    if a.sign_bit() != b.sign_bit() {
        return a.sign_bit() && ((a.0 | b.0) & 0x7FFF_FFFF_FFFF_FFFF) != 0;
    }
    if a.sign_bit() { a.0 > b.0 } else { a.0 < b.0 }
}

/// Exact `_eosio_f64_le`: IEEE-754 ordered less-than-or-equal (returns `false` on any NaN).
#[inline]
pub const fn f64_le(a: F64Bits, b: F64Bits) -> bool {
    if a.is_nan() || b.is_nan() {
        return false;
    }
    if a.sign_bit() != b.sign_bit() {
        return a.sign_bit() || ((a.0 | b.0) & 0x7FFF_FFFF_FFFF_FFFF) == 0;
    }
    if a.sign_bit() { a.0 >= b.0 } else { a.0 <= b.0 }
}

/// Exact `_eosio_f64_gt`: IEEE-754 ordered greater-than (returns `false` on any NaN).
#[inline]
pub const fn f64_gt(a: F64Bits, b: F64Bits) -> bool {
    if a.is_nan() || b.is_nan() {
        return false;
    }
    !f64_le(a, b)
}

/// Exact `_eosio_f64_ge`: IEEE-754 ordered greater-than-or-equal (returns `false` on any NaN).
#[inline]
pub const fn f64_ge(a: F64Bits, b: F64Bits) -> bool {
    if a.is_nan() || b.is_nan() {
        return false;
    }
    !f64_lt(a, b)
}

/// Exact Antelope `_eosio_f64_min` (`softfloat.cpp:202-212`).
///
/// Preserves signaling NaN payloads unquieted, prefers the first NaN operand,
/// and orders `-0.0` before `+0.0`.
#[inline]
pub const fn f64_min(a: F64Bits, b: F64Bits) -> F64Bits {
    if a.is_nan() {
        return a;
    }
    if b.is_nan() {
        return b;
    }
    if a.sign_bit() != b.sign_bit() {
        return if a.sign_bit() { a } else { b };
    }
    if f64_lt(a, b) { a } else { b }
}

/// Exact Antelope `_eosio_f64_max` (`softfloat.cpp:213-223`).
///
/// Preserves signaling NaN payloads unquieted, prefers the first NaN operand,
/// and orders `+0.0` above `-0.0`.
#[inline]
pub const fn f64_max(a: F64Bits, b: F64Bits) -> F64Bits {
    if a.is_nan() {
        return a;
    }
    if b.is_nan() {
        return b;
    }
    if a.sign_bit() != b.sign_bit() {
        return if a.sign_bit() { b } else { a };
    }
    if f64_lt(a, b) { b } else { a }
}

/// Exact Antelope `_eosio_f64_ceil` (`softfloat.cpp:251-273`).
///
/// Pure integer bit-masking implementation (zero software add/sub calls);
/// preserves signaling NaN payloads unquieted because `e >= 52` returns `a` immediately.
#[inline]
pub const fn f64_ceil(a: F64Bits) -> F64Bits {
    let e = ((a.0 >> 52) & 0x7FF) as i32 - 0x3FF;
    if e >= 52 {
        return a;
    }
    if e >= 0 {
        let m = 0x000F_FFFF_FFFF_FFFFu64 >> (e as u32);
        if (a.0 & m) == 0 {
            return a;
        }
        let mut v = a.0;
        if (v >> 63) == 0 {
            v = v.wrapping_add(m);
        }
        return F64Bits(v & !m);
    }
    if (a.0 >> 63) != 0 {
        F64Bits::NEG_ZERO
    } else if (a.0 << 1) != 0 {
        F64_ONE
    } else {
        a
    }
}

/// Exact Antelope `_eosio_f64_floor` (`softfloat.cpp:274-298`).
///
/// Pure integer bit-masking implementation (zero software add/sub calls);
/// preserves signaling NaN payloads unquieted because `e >= 52` returns `a` immediately.
#[inline]
pub const fn f64_floor(a: F64Bits) -> F64Bits {
    let e = ((a.0 >> 52) & 0x7FF) as i32 - 0x3FF;
    if e >= 52 {
        return a;
    }
    if e >= 0 {
        let m = 0x000F_FFFF_FFFF_FFFFu64 >> (e as u32);
        if (a.0 & m) == 0 {
            return a;
        }
        let mut v = a.0;
        if (v >> 63) != 0 {
            v = v.wrapping_add(m);
        }
        return F64Bits(v & !m);
    }
    if (a.0 >> 63) == 0 {
        F64Bits::POS_ZERO
    } else if (a.0 << 1) != 0 {
        F64_NEG_ONE
    } else {
        a
    }
}

/// Exact Antelope `_eosio_f64_trunc` (`softfloat.cpp:299-312`).
///
/// Preserves signaling NaN payloads unquieted because `e >= 64` returns `a` immediately.
#[inline]
pub const fn f64_trunc(a: F64Bits) -> F64Bits {
    let e = ((a.0 >> 52) & 0x7FF) as i32 - 0x3FF + 12;
    if e >= 52 + 12 {
        return a;
    }
    let shift = if e < 12 { 1u32 } else { e as u32 };
    let m = u64::MAX >> shift;
    if (a.0 & m) == 0 {
        return a;
    }
    F64Bits(a.0 & !m)
}

/// Exact Antelope `_eosio_f64_nearest` (`softfloat.cpp:314-328`).
///
/// Pure bit-level round-to-nearest-even (zero software add/sub calls);
/// preserves signaling NaN payloads unquieted because `e >= 0x3FF + 52` returns `a` immediately.
#[inline]
pub const fn f64_nearest(a: F64Bits) -> F64Bits {
    let e = ((a.0 >> 52) & 0x7FF) as u32;
    if e >= 0x3FF + 52 {
        return a;
    }
    let sign_mask = a.0 & 0x8000_0000_0000_0000;
    if e < 0x3FE {
        return F64Bits(sign_mask);
    }
    if e == 0x3FE {
        return if a.fraction() == 0 {
            F64Bits(sign_mask)
        } else {
            F64Bits(sign_mask | 0x3FF0_0000_0000_0000)
        };
    }
    let shift = (0x3FF + 52) - e;
    let half = 1u64 << (shift - 1);
    let frac_mask = (1u64 << shift) - 1;
    let frac = a.0 & frac_mask;
    let mut res = a.0 & !frac_mask;
    if frac > half || (frac == half && ((res >> shift) & 1) != 0) {
        res = res.wrapping_add(1u64 << shift);
    }
    F64Bits(res)
}

#[cfg(test)]
mod tests {
    use super::*;

    const POS_ONE: F64Bits = F64Bits(0x3FF0_0000_0000_0000);
    const NEG_ONE: F64Bits = F64Bits(0xBFF0_0000_0000_0000);
    const POS_HALF: F64Bits = F64Bits(0x3FE0_0000_0000_0000);
    const NEG_HALF: F64Bits = F64Bits(0xBFE0_0000_0000_0000);
    const POS_ONE_HALF: F64Bits = F64Bits(0x3FF8_0000_0000_0000);
    const NEG_ONE_HALF: F64Bits = F64Bits(0xBFF8_0000_0000_0000);
    const POS_TWO: F64Bits = F64Bits(0x4000_0000_0000_0000);
    const NEG_TWO: F64Bits = F64Bits(0xC000_0000_0000_0000);

    // Signaling NaNs (quiet bit 0x0008_0000_0000_0000 is 0, fraction nonzero)
    const POS_SNAN_A: F64Bits = F64Bits(0x7FF0_0000_0000_0001);
    const NEG_SNAN_B: F64Bits = F64Bits(0xFFF0_0000_0000_0042);
    // Quiet NaNs
    const POS_QNAN_A: F64Bits = F64Bits(0x7FF8_0000_0000_1234);
    const NEG_QNAN_B: F64Bits = F64Bits(0xFFF8_0000_0000_5678);

    fn next_rng(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }

    fn gen_tricky_f64(state: &mut u64) -> u64 {
        let r = next_rng(state);
        let r2 = next_rng(state);
        match r & 0xF {
            0 => r2,
            1 => {
                let sign = ((r >> 4) & 1) << 63;
                let frac = (r2 & 0x000F_FFFF_FFFF_FFFF).max(1);
                sign | frac
            }
            2 => {
                let sign = ((r >> 4) & 1) << 63;
                let exp = ((r >> 5) & 3) << 52;
                let frac = r2 & 0x000F_FFFF_FFFF_FFFF;
                sign | exp | frac
            }
            3 => {
                let sign = ((r >> 4) & 1) << 63;
                let exp = (2044 + ((r >> 5) % 3)) << 52;
                let frac = r2 & 0x000F_FFFF_FFFF_FFFF;
                sign | exp | frac
            }
            4 => {
                let sign = ((r >> 4) & 1) << 63;
                let exp = (1020 + ((r >> 5) % 12)) << 52;
                let frac = r2 & 0x000F_FFFF_FFFF_FFFF;
                sign | exp | frac
            }
            5 => {
                let sign = ((r >> 4) & 1) << 63;
                let exp = (1022 + ((r >> 5) % 55)) << 52;
                let frac = (r2 & 0xF) << 48;
                sign | exp | frac
            }
            _ => r2,
        }
    }

    #[test]
    fn bitwise_sign_ops_preserve_snan_payloads() {
        assert!(POS_SNAN_A.is_signaling_nan());
        assert!(NEG_SNAN_B.is_signaling_nan());

        assert_eq!(f64_abs(NEG_SNAN_B), F64Bits(0x7FF0_0000_0000_0042));
        assert!(f64_abs(NEG_SNAN_B).is_signaling_nan());
        assert_eq!(f64_abs(F64Bits::NEG_ZERO), F64Bits::POS_ZERO);

        assert_eq!(f64_neg(POS_SNAN_A), F64Bits(0xFFF0_0000_0000_0001));
        assert!(f64_neg(POS_SNAN_A).is_signaling_nan());
        assert_eq!(f64_neg(F64Bits::POS_ZERO), F64Bits::NEG_ZERO);

        assert_eq!(
            f64_copysign(POS_SNAN_A, NEG_ONE),
            F64Bits(0xFFF0_0000_0000_0001)
        );
        assert!(f64_copysign(POS_SNAN_A, NEG_ONE).is_signaling_nan());
        assert_eq!(f64_copysign(POS_ONE, F64Bits::NEG_ZERO), NEG_ONE);
    }

    #[test]
    fn min_max_preserve_unquieted_snan_and_first_nan_precedence() {
        assert_eq!(f64_min(POS_SNAN_A, POS_ONE), POS_SNAN_A);
        assert!(f64_min(POS_SNAN_A, POS_ONE).is_signaling_nan());
        assert_eq!(f64_min(POS_ONE, NEG_SNAN_B), NEG_SNAN_B);
        assert!(f64_min(POS_ONE, NEG_SNAN_B).is_signaling_nan());

        assert_eq!(f64_max(POS_SNAN_A, POS_ONE), POS_SNAN_A);
        assert!(f64_max(POS_SNAN_A, POS_ONE).is_signaling_nan());
        assert_eq!(f64_max(POS_ONE, NEG_SNAN_B), NEG_SNAN_B);
        assert!(f64_max(POS_ONE, NEG_SNAN_B).is_signaling_nan());

        assert_eq!(f64_min(POS_SNAN_A, NEG_QNAN_B), POS_SNAN_A);
        assert_eq!(f64_min(NEG_QNAN_B, POS_SNAN_A), NEG_QNAN_B);
        assert_eq!(f64_max(POS_QNAN_A, NEG_SNAN_B), POS_QNAN_A);
        assert_eq!(f64_max(NEG_SNAN_B, POS_QNAN_A), NEG_SNAN_B);
    }

    #[test]
    fn min_max_signed_zero_and_ordering() {
        assert_eq!(
            f64_min(F64Bits::NEG_ZERO, F64Bits::POS_ZERO),
            F64Bits::NEG_ZERO
        );
        assert_eq!(
            f64_min(F64Bits::POS_ZERO, F64Bits::NEG_ZERO),
            F64Bits::NEG_ZERO
        );
        assert_eq!(
            f64_max(F64Bits::NEG_ZERO, F64Bits::POS_ZERO),
            F64Bits::POS_ZERO
        );
        assert_eq!(
            f64_max(F64Bits::POS_ZERO, F64Bits::NEG_ZERO),
            F64Bits::POS_ZERO
        );

        assert_eq!(f64_min(NEG_TWO, NEG_ONE), NEG_TWO);
        assert_eq!(f64_max(NEG_TWO, NEG_ONE), NEG_ONE);
        assert_eq!(f64_min(POS_ONE, POS_TWO), POS_ONE);
        assert_eq!(f64_max(POS_ONE, POS_TWO), POS_TWO);
        assert_eq!(f64_min(F64Bits::NEG_INF, NEG_TWO), F64Bits::NEG_INF);
        assert_eq!(f64_max(F64Bits::POS_INF, POS_TWO), F64Bits::POS_INF);

        let neg_sub = F64Bits(0x8000_0000_0000_0001);
        let pos_sub = F64Bits(0x0000_0000_0000_0001);
        assert_eq!(f64_min(neg_sub, F64Bits::NEG_ZERO), neg_sub);
        assert_eq!(f64_max(neg_sub, F64Bits::NEG_ZERO), F64Bits::NEG_ZERO);
        assert_eq!(f64_min(pos_sub, F64Bits::POS_ZERO), F64Bits::POS_ZERO);
        assert_eq!(f64_max(pos_sub, F64Bits::POS_ZERO), pos_sub);
    }

    #[test]
    fn propagate_nan_quiets_snan_and_prefers_first_operand() {
        assert_eq!(
            propagate_nan_f64(POS_SNAN_A, POS_ONE),
            F64Bits(0x7FF8_0000_0000_0001)
        );
        assert!(propagate_nan_f64(POS_SNAN_A, POS_ONE).is_quiet_nan());

        assert_eq!(
            propagate_nan_f64(POS_ONE, NEG_SNAN_B),
            F64Bits(0xFFF8_0000_0000_0042)
        );
        assert_eq!(
            propagate_nan_f64(POS_SNAN_A, NEG_QNAN_B),
            F64Bits(0x7FF8_0000_0000_0001)
        );
        assert_eq!(propagate_nan_f64(NEG_QNAN_B, POS_SNAN_A), NEG_QNAN_B);
        assert_eq!(propagate_nan_f64(POS_ONE, NEG_ONE), F64Bits::DEFAULT_NAN);
    }

    #[test]
    fn rounding_wrappers_preserve_unquieted_snan_and_ties_to_even() {
        assert_eq!(f64_ceil(POS_HALF), POS_ONE);
        assert_eq!(f64_ceil(NEG_HALF), F64Bits::NEG_ZERO);
        assert_eq!(f64_ceil(POS_ONE_HALF), POS_TWO);
        assert_eq!(f64_ceil(NEG_ONE_HALF), NEG_ONE);
        assert_eq!(f64_ceil(POS_SNAN_A), POS_SNAN_A);
        assert!(f64_ceil(POS_SNAN_A).is_signaling_nan());

        assert_eq!(f64_floor(POS_HALF), F64Bits::POS_ZERO);
        assert_eq!(f64_floor(NEG_HALF), NEG_ONE);
        assert_eq!(f64_floor(POS_ONE_HALF), POS_ONE);
        assert_eq!(f64_floor(NEG_ONE_HALF), NEG_TWO);
        assert_eq!(f64_floor(NEG_SNAN_B), NEG_SNAN_B);
        assert!(f64_floor(NEG_SNAN_B).is_signaling_nan());

        assert_eq!(f64_trunc(POS_HALF), F64Bits::POS_ZERO);
        assert_eq!(f64_trunc(NEG_HALF), F64Bits::NEG_ZERO);
        assert_eq!(f64_trunc(POS_ONE_HALF), POS_ONE);
        assert_eq!(f64_trunc(NEG_ONE_HALF), NEG_ONE);
        assert_eq!(f64_trunc(POS_SNAN_A), POS_SNAN_A);
        assert!(f64_trunc(POS_SNAN_A).is_signaling_nan());

        assert_eq!(f64_nearest(POS_HALF), F64Bits::POS_ZERO);
        assert_eq!(f64_nearest(NEG_HALF), F64Bits::NEG_ZERO);
        assert_eq!(f64_nearest(POS_ONE_HALF), POS_TWO);
        assert_eq!(f64_nearest(NEG_ONE_HALF), NEG_TWO);
        assert_eq!(f64_nearest(F64Bits(0x4004_0000_0000_0000)), POS_TWO);
        assert_eq!(f64_nearest(POS_SNAN_A), POS_SNAN_A);
        assert!(f64_nearest(POS_SNAN_A).is_signaling_nan());
    }

    #[test]
    fn f64_int_conversions_and_trap_bounds() {
        assert_eq!(f64_to_i64_s(F64Bits::POS_ZERO), Some(0));
        assert_eq!(f64_to_i64_s(F64Bits::NEG_ZERO), Some(0));
        assert_eq!(f64_to_i64_s(POS_ONE_HALF), Some(1));
        assert_eq!(f64_to_i64_s(NEG_ONE_HALF), Some(-1));
        assert_eq!(f64_to_i64_s(F64_NEG_2_63), Some(i64::MIN));
        assert_eq!(f64_to_i64_s(F64_POS_2_63), None);
        assert_eq!(f64_to_i64_s(F64Bits::POS_INF), None);
        assert_eq!(f64_to_i64_s(F64Bits::NEG_INF), None);
        assert_eq!(f64_to_i64_s(POS_SNAN_A), None);
        let max_valid = F64Bits(0x43DF_FFFF_FFFF_FFFF);
        assert_eq!(f64_to_i64_s(max_valid), Some(i64::MAX - 1023));

        assert_eq!(i64_to_f64(0), F64Bits::POS_ZERO);
        assert_eq!(i64_to_f64(1), POS_ONE);
        assert_eq!(i64_to_f64(-1), NEG_ONE);
        assert_eq!(i64_to_f64(i64::MIN), F64_NEG_2_63);
        assert_eq!(i64_to_f64(i64::MAX), F64_POS_2_63);
    }

    #[test]
    fn f64_special_and_nan_rules_match_8086_sse() {
        assert_eq!(
            f64_add(F64Bits::POS_INF, F64Bits::NEG_INF),
            F64Bits::DEFAULT_NAN
        );
        assert_eq!(
            f64_sub(F64Bits::POS_INF, F64Bits::POS_INF),
            F64Bits::DEFAULT_NAN
        );
        assert_eq!(
            f64_mul(F64Bits::POS_ZERO, F64Bits::POS_INF),
            F64Bits::DEFAULT_NAN
        );
        assert_eq!(
            f64_div(F64Bits::POS_ZERO, F64Bits::NEG_ZERO),
            F64Bits::DEFAULT_NAN
        );
        assert_eq!(f64_sqrt(NEG_ONE), F64Bits::DEFAULT_NAN);
        assert_eq!(f64_sqrt(F64Bits::NEG_INF), F64Bits::DEFAULT_NAN);
        assert_eq!(f64_sqrt(F64Bits::NEG_ZERO), F64Bits::NEG_ZERO);
        assert_eq!(f64_sqrt(F64Bits::POS_INF), F64Bits::POS_INF);
        assert_eq!(f64_sqrt(POS_SNAN_A), POS_SNAN_A.quieted());
        assert_eq!(f64_sub(POS_ONE, POS_QNAN_A), POS_QNAN_A);
        assert_eq!(f64_sub(POS_ONE, POS_SNAN_A), POS_SNAN_A.quieted());
    }

    #[test]
    fn f64_ops_match_ieee754_across_120k_random_vectors() {
        let mut rng = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..120_000 {
            let a_bits = gen_tricky_f64(&mut rng);
            let b_bits = gen_tricky_f64(&mut rng);
            let a = F64Bits(a_bits);
            let b = F64Bits(b_bits);
            let af = f64::from_bits(a_bits);
            let bf = f64::from_bits(b_bits);

            let got = f64_add(a, b);
            let exp = af + bf;
            if exp.is_nan() {
                assert!(got.is_quiet_nan());
            } else {
                assert_eq!(
                    got.to_bits(),
                    exp.to_bits(),
                    "f64_add mismatch: a={a_bits:#018x} b={b_bits:#018x}"
                );
            }

            let got = f64_sub(a, b);
            let exp = af - bf;
            if exp.is_nan() {
                assert!(got.is_quiet_nan());
            } else {
                assert_eq!(
                    got.to_bits(),
                    exp.to_bits(),
                    "f64_sub mismatch: a={a_bits:#018x} b={b_bits:#018x}"
                );
            }

            let got = f64_mul(a, b);
            let exp = af * bf;
            if exp.is_nan() {
                assert!(got.is_quiet_nan());
            } else {
                assert_eq!(
                    got.to_bits(),
                    exp.to_bits(),
                    "f64_mul mismatch: a={a_bits:#018x} b={b_bits:#018x}"
                );
            }

            let got = f64_div(a, b);
            let exp = af / bf;
            if exp.is_nan() {
                assert!(got.is_quiet_nan());
            } else {
                assert_eq!(
                    got.to_bits(),
                    exp.to_bits(),
                    "f64_div mismatch: a={a_bits:#018x} b={b_bits:#018x}"
                );
            }

            let sq_got = f64_sqrt(a);
            let sq_exp = af.sqrt();
            if sq_exp.is_nan() {
                assert!(sq_got.is_quiet_nan());
            } else {
                assert_eq!(
                    sq_got.to_bits(),
                    sq_exp.to_bits(),
                    "f64_sqrt mismatch: a={a_bits:#018x}"
                );
            }

            if !a.is_nan() {
                assert_eq!(f64_ceil(a).to_bits(), af.ceil().to_bits());
                assert_eq!(f64_floor(a).to_bits(), af.floor().to_bits());
                assert_eq!(f64_trunc(a).to_bits(), af.trunc().to_bits());
                assert_eq!(f64_nearest(a).to_bits(), af.round_ties_even().to_bits());
            }

            let iv = a_bits as i64;
            assert_eq!(i64_to_f64(iv).to_bits(), (iv as f64).to_bits());
            assert_eq!(ui64_to_f64(a_bits).to_bits(), (a_bits as f64).to_bits());
            assert_eq!(
                i32_to_f64(a_bits as i32).to_bits(),
                ((a_bits as i32) as f64).to_bits()
            );
            assert_eq!(
                ui32_to_f64(a_bits as u32).to_bits(),
                ((a_bits as u32) as f64).to_bits()
            );

            let dem = f64_demote(a);
            let dem_exp = af as f32;
            if dem_exp.is_nan() {
                assert!(dem.is_quiet_nan());
            } else {
                assert_eq!(
                    dem.to_bits(),
                    dem_exp.to_bits(),
                    "f64_demote mismatch: a={a_bits:#018x}"
                );
            }

            let f32_a = F32Bits(a_bits as u32);
            let prom = f32_promote(f32_a);
            let prom_exp = f32::from_bits(f32_a.0) as f64;
            if prom_exp.is_nan() {
                assert!(prom.is_quiet_nan());
            } else {
                assert_eq!(
                    prom.to_bits(),
                    prom_exp.to_bits(),
                    "f32_promote mismatch: a={:#010x}",
                    f32_a.0
                );
            }

            assert_eq!(f64_eq(a, b), af == bf);
            assert_eq!(f64_lt(a, b), af < bf);
            assert_eq!(f64_le(a, b), af <= bf);
        }
    }

    #[test]
    fn promote_demote_nan_payloads_and_trunc_boundaries() {
        // 8086-SSE promote/demote NaN payload preservation + quieting
        let f32_snan = F32Bits(0x7F80_0015);
        assert_eq!(f32_promote(f32_snan), F64Bits(0x7FF8_0002_A000_0000));
        assert_eq!(
            f64_demote(F64Bits(0xFFF0_0002_A000_0001)),
            F32Bits(0xFFC0_0015)
        );
        // Antelope softfloat.cpp exact truncation boundaries
        assert_eq!(f64_to_i32_s(F64_NEG_2_31), Some(i32::MIN));
        assert_eq!(f64_to_i32_s(F64_POS_2_31), None);
        assert_eq!(f64_to_i32_s(F64Bits(0xC1E0_0000_0000_0001)), None);
        assert_eq!(f64_to_i32_u(F64_NEG_ONE), None);
        assert_eq!(f64_to_i32_u(NEG_HALF), Some(0));
        assert_eq!(f64_to_i32_u(F64_POS_2_32), None);
        assert_eq!(f64_to_i32_u(F64Bits(0x41EF_FFFF_FFE0_0000)), Some(u32::MAX));
        assert_eq!(f64_to_i64_u(F64_NEG_ONE), None);
        assert_eq!(f64_to_i64_u(NEG_HALF), Some(0));
        assert_eq!(f64_to_i64_u(F64_POS_2_64), None);
        assert_eq!(
            f64_to_i64_u(F64Bits(0x43EF_FFFF_FFFF_FFFF)),
            Some(u64::MAX - 2047)
        );
        assert_eq!(f32_to_i32_s(F32Bits(0xCF00_0000)), Some(i32::MIN));
        assert_eq!(f32_to_i32_u(F32Bits(0xBF80_0000)), None);
        assert_eq!(f32_to_i64_s(F32Bits(0xDF00_0000)), Some(i64::MIN));
        assert_eq!(f32_to_i64_u(F32Bits(0xBF00_0000)), Some(0));
    }

    #[test]
    fn f64_ceil_floor_nearest_all_exponents_and_ties() {
        for sign in [0u64, 0x8000_0000_0000_0000u64] {
            for exp in 0u64..=0x7FF {
                for frac in [
                    0u64,
                    1,
                    2,
                    0x0007_FFFF_FFFF_FFFF,
                    0x0008_0000_0000_0000,
                    0x0008_0000_0000_0001,
                    0x000F_FFFF_FFFF_FFFE,
                    0x000F_FFFF_FFFF_FFFF,
                ] {
                    let bits = sign | (exp << 52) | frac;
                    let a = F64Bits(bits);
                    let af = f64::from_bits(bits);
                    if a.is_nan() {
                        assert_eq!(f64_ceil(a), a, "f64_ceil NaN {bits:#018x}");
                        assert_eq!(f64_floor(a), a, "f64_floor NaN {bits:#018x}");
                        assert_eq!(f64_nearest(a), a, "f64_nearest NaN {bits:#018x}");
                    } else {
                        assert_eq!(
                            f64_ceil(a).to_bits(),
                            af.ceil().to_bits(),
                            "f64_ceil {bits:#018x}"
                        );
                        assert_eq!(
                            f64_floor(a).to_bits(),
                            af.floor().to_bits(),
                            "f64_floor {bits:#018x}"
                        );
                        assert_eq!(
                            f64_nearest(a).to_bits(),
                            af.round_ties_even().to_bits(),
                            "f64_nearest {bits:#018x}"
                        );
                    }
                }
            }
        }
        // Specific tie-to-even values across small and large integer magnitudes.
        for v in [
            0.0f64,
            -0.0,
            0.5,
            -0.5,
            1.5,
            -1.5,
            2.5,
            -2.5,
            3.5,
            -3.5,
            4503599627370495.5, // 2^52 - 0.5
            -4503599627370495.5,
            2251799813685247.5, // 2^51 - 0.5
            2251799813685248.5, // 2^51 + 0.5
        ] {
            let a = F64Bits(v.to_bits());
            assert_eq!(f64_ceil(a).to_bits(), v.ceil().to_bits());
            assert_eq!(f64_floor(a).to_bits(), v.floor().to_bits());
            assert_eq!(f64_nearest(a).to_bits(), v.round_ties_even().to_bits());
        }
    }
}
