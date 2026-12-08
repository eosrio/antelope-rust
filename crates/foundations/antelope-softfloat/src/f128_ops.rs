// Algorithms derived from Berkeley SoftFloat Release 3e (8086-SSE) and LLVM compiler-rt:
//
// Berkeley SoftFloat Release 3e (BSD-3-Clause):
// Copyright 2011, 2012, 2013, 2014, 2015, 2016, 2017, 2018 The Regents of the
// University of California. All rights reserved.
// (See crate root `src/lib.rs` and `THIRD_PARTY_NOTICES.md` for full BSD-3-Clause text.)
//
// LLVM compiler-rt (Apache-2.0 WITH LLVM-exception):
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

//! Bit-exact software-only IEEE-754 binary128 (`f128`) operations matching
//! Berkeley SoftFloat 3e (`8086-SSE`: `DEFAULT_NAN_F128 = [0, 0xFFFF_8000_0000_0000]`,
//! `round_near_even`, first-NaN payload propagation, `afterRounding` tininess).
//!
//! Spike 1 (`bytecode-census`) revealed that **54.2% of deployed contracts**
//! (`77.1%` on `telos-testnet`) import 128-bit `env.__*tf*` SoftFloat builtins,
//! led by `__multf3` and `__addtf3`.

use crate::f32_ops::round_pack_f32;
use crate::f64_ops::{approx_recip32_1, round_pack_f64};
use crate::{
    F32Bits, F64Bits, F128Bits, shift_right_even_sticky_u128, shift_right_jam_u64,
    shift_right_jam_u128,
};

const F128_EXP_BIAS: i32 = 16_383;
const F128_EXP_MAX: i32 = 0x7FFF;
const F128_FRAC_MASK: u128 = (1u128 << 112) - 1;
const F128_IMPLICIT_ONE: u128 = 1u128 << 112;
const F128_SIGN_MASK: u128 = 1u128 << 127;
const F128_ABS_MASK: u128 = !F128_SIGN_MASK;

/// SoftFloat `8086-SSE` NaN propagation for binary128 (`s_propagateNaNF128M.c`).
///
/// Sets the quiet bit (`0x0000_8000_0000_0000` in the high word) and prefers the
/// first NaN operand. Falls back to [`F128Bits::DEFAULT_NAN`] if neither is NaN.
#[inline]
pub const fn propagate_nan_f128(a: F128Bits, b: F128Bits) -> F128Bits {
    if a.is_nan() {
        a.quieted()
    } else if b.is_nan() {
        b.quieted()
    } else {
        F128Bits::DEFAULT_NAN
    }
}

/// Exact `f128_eq`: returns `false` if either operand is NaN; `+0.0 == -0.0`.
#[inline]
pub const fn f128_eq(a: F128Bits, b: F128Bits) -> bool {
    if a.is_nan() || b.is_nan() {
        return false;
    }
    (a.0[0] == b.0[0] && a.0[1] == b.0[1]) || (a.is_zero() && b.is_zero())
}

/// Exact `f128_ne`: logical negation of [`f128_eq`].
#[inline]
pub const fn f128_ne(a: F128Bits, b: F128Bits) -> bool {
    !f128_eq(a, b)
}

/// Exact `f128_lt`: IEEE-754 ordered less-than for binary128 (returns `false` on any NaN).
#[inline]
pub const fn f128_lt(a: F128Bits, b: F128Bits) -> bool {
    if a.is_nan() || b.is_nan() {
        return false;
    }
    let ua = a.to_u128();
    let ub = b.to_u128();
    if a.sign_bit() != b.sign_bit() {
        return a.sign_bit() && ((ua | ub) & F128_ABS_MASK) != 0;
    }
    if a.sign_bit() { ua > ub } else { ua < ub }
}

/// Exact `f128_le`: IEEE-754 ordered less-than-or-equal for binary128 (returns `false` on any NaN).
#[inline]
pub const fn f128_le(a: F128Bits, b: F128Bits) -> bool {
    if a.is_nan() || b.is_nan() {
        return false;
    }
    let ua = a.to_u128();
    let ub = b.to_u128();
    if a.sign_bit() != b.sign_bit() {
        return a.sign_bit() || ((ua | ub) & F128_ABS_MASK) == 0;
    }
    if a.sign_bit() { ua >= ub } else { ua <= ub }
}

/// Unpacks a non-zero finite `F128Bits` into `(unbiased_exp, sig127)` where bit 126
/// (`1 << 126`) is the implicit leading 1 and bits `13..=0` are zero.
#[inline(always)]
const fn unpack_norm_f128(a: F128Bits) -> (i32, u128) {
    let exp = a.exponent() as i32;
    let frac = a.fraction();
    if exp == 0 {
        let shift = frac.leading_zeros() - 15; // 112-bit frac -> MSB at bit 111 => lz==16 => shift==1
        let norm_frac = frac << shift;
        (1 - F128_EXP_BIAS - (shift as i32), norm_frac << 14)
    } else {
        (exp - F128_EXP_BIAS, (F128_IMPLICIT_ONE | frac) << 14)
    }
}

/// Rounds and packs `(sign, unbiased_exp, sig127)` under `round_near_even` and
/// `afterRounding` tininess detection (`8086-SSE`).
///
/// Invariant: exact magnitude is `sig127 * 2^(unbiased_exp - 126)` with sticky bit in bit 0,
/// and `sig127` is normalized to `[1 << 126, 1 << 127)` (or `0`).
#[inline(always)]
const fn round_pack_f128(sign: bool, unbiased_exp: i32, mut sig127: u128) -> F128Bits {
    let sign_mask = if sign { F128_SIGN_MASK } else { 0 };
    if sig127 == 0 {
        return F128Bits::from_u128(sign_mask);
    }

    let mut biased_exp = unbiased_exp + F128_EXP_BIAS;
    if biased_exp <= 0 {
        let shift = (1 - biased_exp) as u32;
        sig127 = shift_right_jam_u128(sig127, shift);
        let round_bits = sig127 & 0x3FFF;
        let mant = sig127 >> 14;
        let inc = (round_bits > 0x2000 || (round_bits == 0x2000 && (mant & 1) != 0)) as u128;
        let rounded = mant + inc;
        if rounded >= F128_IMPLICIT_ONE {
            return F128Bits::from_u128(sign_mask | (1u128 << 112));
        }
        return F128Bits::from_u128(sign_mask | rounded);
    }

    let round_bits = sig127 & 0x3FFF;
    let mant = sig127 >> 14;
    let inc = (round_bits > 0x2000 || (round_bits == 0x2000 && (mant & 1) != 0)) as u128;
    let mut rounded = mant + inc;
    if rounded >= (1u128 << 113) {
        rounded >>= 1;
        biased_exp += 1;
    }
    if biased_exp >= F128_EXP_MAX {
        return F128Bits::from_u128(sign_mask | ((F128_EXP_MAX as u128) << 112));
    }
    F128Bits::from_u128(sign_mask | ((biased_exp as u128) << 112) | (rounded & F128_FRAC_MASK))
}

#[inline]
const fn add_mags_f128(a: F128Bits, b: F128Bits, sign: bool) -> F128Bits {
    let sign_mask = if sign { F128_SIGN_MASK } else { 0 };
    if a.is_infinite() || b.is_infinite() {
        return F128Bits::from_u128(sign_mask | ((F128_EXP_MAX as u128) << 112));
    }
    if a.is_zero() {
        if b.is_zero() {
            return F128Bits::from_u128(sign_mask);
        }
        return F128Bits::from_u128(sign_mask | (b.to_u128() & F128_ABS_MASK));
    }
    if b.is_zero() {
        return F128Bits::from_u128(sign_mask | (a.to_u128() & F128_ABS_MASK));
    }

    let (exp_a, sig_a) = unpack_norm_f128(a);
    let (exp_b, sig_b) = unpack_norm_f128(b);
    let (mut exp, big, small, diff) = if exp_a >= exp_b {
        (exp_a, sig_a, sig_b, (exp_a - exp_b) as u32)
    } else {
        (exp_b, sig_b, sig_a, (exp_b - exp_a) as u32)
    };

    let (small_even, dropped) = shift_right_even_sticky_u128(small, diff);
    // big < 2^127 and small_even + dropped < 2^127, so sum < 2^128 fits in u128 without overflow!
    let sum = big + small_even + (dropped as u128);
    let sig127 = if sum >= (1u128 << 127) {
        exp += 1;
        (sum >> 1) | (sum & 1)
    } else {
        sum
    };
    round_pack_f128(sign, exp, sig127)
}

#[inline]
const fn sub_mags_f128(a: F128Bits, b: F128Bits, sign_a: bool) -> F128Bits {
    let sign_a_mask = if sign_a { F128_SIGN_MASK } else { 0 };
    let sign_b_mask = if sign_a { 0 } else { F128_SIGN_MASK };
    if a.is_infinite() {
        if b.is_infinite() {
            return F128Bits::DEFAULT_NAN;
        }
        return F128Bits::from_u128(sign_a_mask | ((F128_EXP_MAX as u128) << 112));
    }
    if b.is_infinite() {
        return F128Bits::from_u128(sign_b_mask | ((F128_EXP_MAX as u128) << 112));
    }

    let abs_a = a.to_u128() & F128_ABS_MASK;
    let abs_b = b.to_u128() & F128_ABS_MASK;
    if abs_a == abs_b {
        return F128Bits::POS_ZERO;
    }
    if abs_a == 0 {
        return F128Bits::from_u128(sign_b_mask | abs_b);
    }
    if abs_b == 0 {
        return F128Bits::from_u128(sign_a_mask | abs_a);
    }

    let (res_sign, big_bits, small_bits) = if abs_a > abs_b {
        (sign_a, a, b)
    } else {
        (!sign_a, b, a)
    };

    let (mut exp, sig_big) = unpack_norm_f128(big_bits);
    let (exp_small, sig_small) = unpack_norm_f128(small_bits);
    let diff = (exp - exp_small) as u32;

    let (small_even, dropped) = shift_right_even_sticky_u128(sig_small, diff);
    let mut rem = sig_big - small_even - (dropped as u128);
    let norm = rem.leading_zeros() - 1;
    if norm > 0 {
        rem <<= norm;
        exp -= norm as i32;
    }
    round_pack_f128(res_sign, exp, rem)
}

/// Software-only `f128_add` (`__addtf3`) matching SoftFloat 3e `8086-SSE`.
#[inline]
pub const fn f128_add(a: F128Bits, b: F128Bits) -> F128Bits {
    if a.is_nan() || b.is_nan() {
        return propagate_nan_f128(a, b);
    }
    let sign_a = a.sign_bit();
    let sign_b = b.sign_bit();
    if sign_a == sign_b {
        add_mags_f128(a, b, sign_a)
    } else {
        sub_mags_f128(a, b, sign_a)
    }
}

/// Software-only `f128_sub` (`__subtf3`) matching SoftFloat 3e `8086-SSE`.
#[inline]
pub const fn f128_sub(a: F128Bits, b: F128Bits) -> F128Bits {
    if a.is_nan() || b.is_nan() {
        return propagate_nan_f128(a, b);
    }
    let sign_a = a.sign_bit();
    let sign_b = b.sign_bit();
    if sign_a == sign_b {
        sub_mags_f128(a, b, sign_a)
    } else {
        add_mags_f128(a, b, sign_a)
    }
}

/// Exact widening 128×128 -> 256-bit unsigned product returned as `(hi128, lo128)`.
#[inline(always)]
const fn mul_u128_wide(a: u128, b: u128) -> (u128, u128) {
    let a_lo = a as u64 as u128;
    let a_hi = (a >> 64) as u64 as u128;
    let b_lo = b as u64 as u128;
    let b_hi = (b >> 64) as u64 as u128;

    let ll = a_lo * b_lo;
    let lh = a_lo * b_hi;
    let hl = a_hi * b_lo;
    let hh = a_hi * b_hi;

    let mid1 = (ll >> 64) + (lh as u64 as u128) + (hl as u64 as u128);
    let lo = (ll as u64 as u128) | ((mid1 as u64 as u128) << 64);
    let hi = hh + (lh >> 64) + (hl >> 64) + (mid1 >> 64);
    (hi, lo)
}

/// Software-only `f128_mul` (`__multf3`) matching SoftFloat 3e `8086-SSE`.
#[inline]
pub const fn f128_mul(a: F128Bits, b: F128Bits) -> F128Bits {
    let exp_a_raw = a.exponent();
    let exp_b_raw = b.exponent();
    let sign = a.sign_bit() ^ b.sign_bit();
    let (exp_a, sig_a, exp_b, sig_b) =
        if exp_a_raw.wrapping_sub(1) < 0x7FFE && exp_b_raw.wrapping_sub(1) < 0x7FFE {
            (
                (exp_a_raw as i32) - F128_EXP_BIAS,
                F128_IMPLICIT_ONE | a.fraction(),
                (exp_b_raw as i32) - F128_EXP_BIAS,
                F128_IMPLICIT_ONE | b.fraction(),
            )
        } else {
            if a.is_nan() || b.is_nan() {
                return propagate_nan_f128(a, b);
            }
            let sign_mask = if sign { F128_SIGN_MASK } else { 0 };
            if a.is_infinite() || b.is_infinite() {
                if a.is_zero() || b.is_zero() {
                    return F128Bits::DEFAULT_NAN;
                }
                return F128Bits::from_u128(sign_mask | ((F128_EXP_MAX as u128) << 112));
            }
            if a.is_zero() || b.is_zero() {
                return F128Bits::from_u128(sign_mask);
            }
            let (ea, sa127) = unpack_norm_f128(a);
            let (eb, sb127) = unpack_norm_f128(b);
            (ea, sa127 >> 14, eb, sb127 >> 14)
        };
    let mut exp = exp_a + exp_b;

    // Exact 226-bit product in [1<<224, 1<<226):
    // bit 225 is bit 97 of `hi`, bit 224 is bit 96 of `hi`.
    let (hi, lo) = mul_u128_wide(sig_a, sig_b);
    let sig127 = if hi >= (1u128 << 97) {
        // Shift right by 225 - 126 = 99 bits -> take hi << 29 | lo >> 99, sticky from lo << 29
        exp += 1;
        let top = (hi << 29) | (lo >> 99);
        let sticky = ((lo << 29) != 0) as u128;
        top | sticky
    } else {
        // Shift right by 224 - 126 = 98 bits -> take hi << 30 | lo >> 98, sticky from lo << 30
        let top = (hi << 30) | (lo >> 98);
        let sticky = ((lo << 30) != 0) as u128;
        top | sticky
    };
    round_pack_f128(sign, exp, sig127)
}

/// Exact wrapping `u128 * u32` using one 64×64->128 widening multiply and one 64×64->64 multiply.
#[inline(always)]
const fn mul_u128_by_u32(a: u128, q: u32) -> u128 {
    let q64 = q as u64;
    let lo = (a as u64 as u128) * (q64 as u128);
    let hi = ((a >> 64) as u64).wrapping_mul(q64);
    lo.wrapping_add((hi as u128) << 64)
}

/// Software-only `f128_div` (`__divtf3`) matching Berkeley SoftFloat 3e `8086-SSE` (`f128_div.c`).
///
/// Uses the unrolled four-limb 29-bit reciprocal-estimate division algorithm (`approx_recip32_1`)
/// with zero linear-memory loads and zero host floating-point instructions.
#[inline]
pub const fn f128_div(a: F128Bits, b: F128Bits) -> F128Bits {
    let exp_a_raw = a.exponent();
    let exp_b_raw = b.exponent();
    let sign = a.sign_bit() ^ b.sign_bit();
    let (exp_a, sig_a, exp_b, sig_b) =
        if exp_a_raw.wrapping_sub(1) < 0x7FFE && exp_b_raw.wrapping_sub(1) < 0x7FFE {
            (
                (exp_a_raw as i32) - F128_EXP_BIAS,
                F128_IMPLICIT_ONE | a.fraction(),
                (exp_b_raw as i32) - F128_EXP_BIAS,
                F128_IMPLICIT_ONE | b.fraction(),
            )
        } else {
            if a.is_nan() || b.is_nan() {
                return propagate_nan_f128(a, b);
            }
            let sign_mask = if sign { F128_SIGN_MASK } else { 0 };
            if a.is_infinite() {
                if b.is_infinite() {
                    return F128Bits::DEFAULT_NAN;
                }
                return F128Bits::from_u128(sign_mask | ((F128_EXP_MAX as u128) << 112));
            }
            if b.is_infinite() {
                return F128Bits::from_u128(sign_mask);
            }
            if b.is_zero() {
                if a.is_zero() {
                    return F128Bits::DEFAULT_NAN;
                }
                return F128Bits::from_u128(sign_mask | ((F128_EXP_MAX as u128) << 112));
            }
            if a.is_zero() {
                return F128Bits::from_u128(sign_mask);
            }
            let (ea, sa127) = unpack_norm_f128(a);
            let (eb, sb127) = unpack_norm_f128(b);
            (ea, sa127 >> 14, eb, sb127 >> 14)
        };
    let mut exp = exp_a - exp_b;

    let mut rem = sig_a;
    if sig_a < sig_b {
        exp -= 1;
        rem = sig_a << 1;
    }

    let recip32 = approx_recip32_1((sig_b >> 81) as u32) as u64;

    // Unrolled 3 full 29-bit quotient limbs (q2, q1, q0) + final limb q:
    let mut q2 = ((((rem >> 83) as u32 as u64).wrapping_mul(recip32)).wrapping_add(0x8000_0000)
        >> 32) as u32;
    rem = rem
        .wrapping_shl(29)
        .wrapping_sub(mul_u128_by_u32(sig_b, q2));
    if (rem as i128) < 0 {
        q2 = q2.wrapping_sub(1);
        rem = rem.wrapping_add(sig_b);
    }

    let mut q1 = ((((rem >> 83) as u32 as u64).wrapping_mul(recip32)).wrapping_add(0x8000_0000)
        >> 32) as u32;
    rem = rem
        .wrapping_shl(29)
        .wrapping_sub(mul_u128_by_u32(sig_b, q1));
    if (rem as i128) < 0 {
        q1 = q1.wrapping_sub(1);
        rem = rem.wrapping_add(sig_b);
    }

    let mut q0 = ((((rem >> 83) as u32 as u64).wrapping_mul(recip32)).wrapping_add(0x8000_0000)
        >> 32) as u32;
    rem = rem
        .wrapping_shl(29)
        .wrapping_sub(mul_u128_by_u32(sig_b, q0));
    if (rem as i128) < 0 {
        q0 = q0.wrapping_sub(1);
        rem = rem.wrapping_add(sig_b);
    }

    let mut q = ((((rem >> 83) as u32 as u64).wrapping_mul(recip32)).wrapping_add(0x8000_0000)
        >> 32) as u32;

    if (q.wrapping_add(1) & 7) < 2 {
        rem = rem.wrapping_shl(29).wrapping_sub(mul_u128_by_u32(sig_b, q));
        if (rem as i128) < 0 {
            q = q.wrapping_sub(1);
            rem = rem.wrapping_add(sig_b);
        } else if sig_b <= rem {
            q = q.wrapping_add(1);
            rem = rem.wrapping_sub(sig_b);
        }
        if rem != 0 {
            q |= 1;
        }
    }

    // Reconstruct 113-bit significand + 4 extra bits shifted left by 14 into sig127 format:
    //   q2 at bit 83 + 14 = 97
    //   q1 at bit 54 + 14 = 68
    //   q0 at bit 25 + 14 = 39
    //   q  at bit (25 - 29) + 14 = 10  (bits 28..4 at 38..14, bits 3..0 at 13..10)
    let sig127 = ((q2 as u128) << 97)
        .wrapping_add((q1 as u128) << 68)
        .wrapping_add((q0 as u128) << 39)
        .wrapping_add((q as u128) << 10);
    round_pack_f128(sign, exp, sig127)
}

/// Bitwise `f128_neg` (`__negtf2`): flips the sign bit without quieting signaling NaNs.
#[inline]
pub const fn f128_neg(a: F128Bits) -> F128Bits {
    a.neg()
}

/// Software-only `f32_to_f128` (`__extendsftf2`) matching SoftFloat 3e `8086-SSE`.
#[inline]
pub const fn f32_to_f128(a: F32Bits) -> F128Bits {
    let sign = (a.sign_bit() as u64) << 63;
    let exp = a.exponent();
    let frac = a.fraction();
    if exp == 0xFF {
        if frac != 0 {
            // 8086-SSE commonNaN: sign | 0x7FFF_8000_0000_0000 | (frac << 25)
            return F128Bits::from_lo_hi(0, sign | 0x7FFF_8000_0000_0000 | ((frac as u64) << 25));
        }
        return F128Bits::from_lo_hi(0, sign | 0x7FFF_0000_0000_0000);
    }
    if exp == 0 {
        if frac == 0 {
            return F128Bits::from_lo_hi(0, sign);
        }
        let shift = frac.leading_zeros() - 8;
        let norm_frac = ((frac << shift) & 0x007F_FFFF) as u64;
        let f128_exp = (0x3F81i32 - (shift as i32)) as u64;
        return F128Bits::from_lo_hi(0, sign | (f128_exp << 48) | (norm_frac << 25));
    }
    let f128_exp = (exp as u64) + 0x3F80;
    F128Bits::from_lo_hi(0, sign | (f128_exp << 48) | ((frac as u64) << 25))
}

/// Software-only `f64_to_f128` (`__extenddftf2`) matching SoftFloat 3e `8086-SSE`.
#[inline]
pub const fn f64_to_f128(a: F64Bits) -> F128Bits {
    let sign = (a.sign_bit() as u64) << 63;
    let exp = a.exponent();
    let frac = a.fraction();
    if exp == 0x7FF {
        if frac != 0 {
            // 8086-SSE commonNaN: v64 = frac >> 4 | sign | 0x7FFF_8000..., v0 = frac << 60
            return F128Bits::from_lo_hi(frac << 60, sign | 0x7FFF_8000_0000_0000 | (frac >> 4));
        }
        return F128Bits::from_lo_hi(0, sign | 0x7FFF_0000_0000_0000);
    }
    if exp == 0 {
        if frac == 0 {
            return F128Bits::from_lo_hi(0, sign);
        }
        let shift = frac.leading_zeros() - 11;
        let norm_frac = (frac << shift) & 0x000F_FFFF_FFFF_FFFF;
        let f128_exp = (0x3C01i32 - (shift as i32)) as u64;
        return F128Bits::from_lo_hi(norm_frac << 60, sign | (f128_exp << 48) | (norm_frac >> 4));
    }
    let f128_exp = exp + 0x3C00;
    F128Bits::from_lo_hi(frac << 60, sign | (f128_exp << 48) | (frac >> 4))
}

/// Software-only `f128_to_f64` (`__trunctfdf2`) matching SoftFloat 3e `8086-SSE`.
#[inline]
pub const fn f128_to_f64(a: F128Bits) -> F64Bits {
    let sign = a.sign_bit();
    let sign_u64 = (sign as u64) << 63;
    let exp = a.exponent() as i32;
    let frac64 = a.hi() & 0x0000_FFFF_FFFF_FFFF;
    let frac0 = a.lo();
    if exp == F128_EXP_MAX {
        if (frac64 | frac0) != 0 {
            return F64Bits(sign_u64 | 0x7FF8_0000_0000_0000 | (frac64 << 4) | (frac0 >> 60));
        }
        return F64Bits(sign_u64 | 0x7FF0_0000_0000_0000);
    }
    if exp == 0 && (frac64 | frac0) == 0 {
        return F64Bits(sign_u64);
    }
    let top = (frac64 << 14) | (frac0 >> 50);
    let sticky = ((frac0 << 14) != 0) as u64;
    let sig63 = (1u64 << 62) | top | sticky;
    round_pack_f64(sign, exp - F128_EXP_BIAS, sig63)
}

/// Software-only `f128_to_f32` (`__trunctfsf2`) matching SoftFloat 3e `8086-SSE`.
#[inline]
pub const fn f128_to_f32(a: F128Bits) -> F32Bits {
    let sign = a.sign_bit();
    let sign_u32 = (sign as u32) << 31;
    let exp = a.exponent() as i32;
    let frac64 = a.hi() & 0x0000_FFFF_FFFF_FFFF;
    let frac0 = a.lo();
    if exp == F128_EXP_MAX {
        if (frac64 | frac0) != 0 {
            return F32Bits(sign_u32 | 0x7FC0_0000 | ((frac64 >> 25) as u32));
        }
        return F32Bits(sign_u32 | 0x7F80_0000);
    }
    if exp == 0 && (frac64 | frac0) == 0 {
        return F32Bits(sign_u32);
    }
    let frac64_jam = frac64 | ((frac0 != 0) as u64);
    let frac32 = shift_right_jam_u64(frac64_jam, 18) as u32;
    let sig31 = (1u32 << 30) | frac32;
    round_pack_f32(sign, exp - F128_EXP_BIAS, sig31)
}

/// Helper matching SoftFloat 3e `softfloat_shiftRightJam64Extra`.
#[inline]
const fn shift_right_jam_u64_extra(a: u64, extra: u64, dist: u32) -> (u64, u64) {
    let (v, mut out_extra) = if dist < 64 {
        (a >> dist, a << (64 - dist))
    } else {
        (0, if dist == 64 { a } else { (a != 0) as u64 })
    };
    out_extra |= (extra != 0) as u64;
    (v, out_extra)
}

/// Software-only `f128_to_i32` (`__fixtfsi`) matching Spring `compiler_builtins.cpp:167-170`.
///
/// NOTE: Spring calls SoftFloat's `f128_to_i32(f, 0, false)` with rounding mode `0`
/// (`softfloat_round_near_even`, NOT truncation) and returns the `8086-SSE` invalid
/// sentinel (`i32::MIN`) on overflow or NaN without trapping.
#[inline]
pub const fn f128_to_i32(a: F128Bits) -> i32 {
    let sign = a.sign_bit();
    let exp = a.exponent() as i32;
    let mut sig64 = a.hi() & 0x0000_FFFF_FFFF_FFFF;
    let sig0 = a.lo();
    if exp == F128_EXP_MAX && (sig64 | sig0) != 0 {
        return i32::MIN;
    }
    if exp != 0 {
        sig64 |= 1u64 << 48;
    }
    sig64 |= (sig0 != 0) as u64;
    let shift_dist = 0x4023 - exp;
    if shift_dist > 0 {
        sig64 = shift_right_jam_u64(sig64, shift_dist as u32);
    }
    let round_bits = sig64 & 0xFFF;
    sig64 = sig64.wrapping_add(0x800);
    if (sig64 & 0xFFFF_F000_0000_0000) != 0 {
        return i32::MIN;
    }
    let mut sig32 = (sig64 >> 12) as u32;
    if round_bits == 0x800 {
        sig32 &= !1u32;
    }
    let z = if sign {
        sig32.wrapping_neg() as i32
    } else {
        sig32 as i32
    };
    if z != 0 && ((z < 0) ^ sign) {
        return i32::MIN;
    }
    z
}

/// Software-only `f128_to_ui32` (`__fixunstfsi`) matching Spring `compiler_builtins.cpp:179-182`.
///
/// NOTE: Spring calls `f128_to_ui32(f, 0, false)` (`softfloat_round_near_even`) and returns
/// the `8086-SSE` invalid sentinel (`u32::MAX`) on overflow, negative non-zero rounded values,
/// or NaN without trapping.
#[inline]
pub const fn f128_to_ui32(a: F128Bits) -> u32 {
    let sign = a.sign_bit();
    let exp = a.exponent() as i32;
    let mut sig64 = (a.hi() & 0x0000_FFFF_FFFF_FFFF) | ((a.lo() != 0) as u64);
    if exp == F128_EXP_MAX && sig64 != 0 {
        return u32::MAX;
    }
    if exp != 0 {
        sig64 |= 1u64 << 48;
    }
    let shift_dist = 0x4023 - exp;
    if shift_dist > 0 {
        sig64 = shift_right_jam_u64(sig64, shift_dist as u32);
    }
    let round_bits = sig64 & 0xFFF;
    sig64 = sig64.wrapping_add(0x800);
    if (sig64 & 0xFFFF_F000_0000_0000) != 0 {
        return u32::MAX;
    }
    let mut z = (sig64 >> 12) as u32;
    if round_bits == 0x800 {
        z &= !1u32;
    }
    if sign && z != 0 {
        return u32::MAX;
    }
    z
}

/// Software-only `f128_to_i64` (`__fixtfdi`) matching Spring `compiler_builtins.cpp:171-174`.
///
/// NOTE: Spring calls `f128_to_i64(f, 0, false)` (`softfloat_round_near_even`) and returns
/// the `8086-SSE` invalid sentinel (`i64::MIN`) on overflow or NaN without trapping.
#[inline]
pub const fn f128_to_i64(a: F128Bits) -> i64 {
    let sign = a.sign_bit();
    let exp = a.exponent() as i32;
    let mut sig64 = a.hi() & 0x0000_FFFF_FFFF_FFFF;
    let mut sig0 = a.lo();
    let shift_dist = 0x402F - exp;
    if shift_dist <= 0 {
        if shift_dist < -15 {
            return i64::MIN;
        }
        sig64 |= 1u64 << 48;
        if shift_dist < 0 {
            let lshift = (-shift_dist) as u32;
            sig64 = (sig64 << lshift) | (sig0 >> (64 - lshift));
            sig0 <<= lshift;
        }
    } else {
        if exp != 0 {
            sig64 |= 1u64 << 48;
        }
        let (v, extra) = shift_right_jam_u64_extra(sig64, sig0, shift_dist as u32);
        sig64 = v;
        sig0 = extra;
    }
    if sig0 >= 0x8000_0000_0000_0000 {
        sig64 = sig64.wrapping_add(1);
        if sig64 == 0 {
            return i64::MIN;
        }
        if sig0 == 0x8000_0000_0000_0000 {
            sig64 &= !1u64;
        }
    }
    let z = if sign {
        sig64.wrapping_neg() as i64
    } else {
        sig64 as i64
    };
    if z != 0 && ((z < 0) ^ sign) {
        return i64::MIN;
    }
    z
}

/// Software-only `f128_to_ui64` (`__fixunstfdi`) matching Spring `compiler_builtins.cpp:183-186`.
///
/// NOTE: Spring calls `f128_to_ui64(f, 0, false)` (`softfloat_round_near_even`) and returns
/// the `8086-SSE` invalid sentinel (`u64::MAX`) on overflow, negative non-zero rounded values,
/// or NaN without trapping.
#[inline]
pub const fn f128_to_ui64(a: F128Bits) -> u64 {
    let sign = a.sign_bit();
    let exp = a.exponent() as i32;
    let mut sig64 = a.hi() & 0x0000_FFFF_FFFF_FFFF;
    let mut sig0 = a.lo();
    let shift_dist = 0x402F - exp;
    if shift_dist <= 0 {
        if shift_dist < -15 {
            return u64::MAX;
        }
        sig64 |= 1u64 << 48;
        if shift_dist < 0 {
            let lshift = (-shift_dist) as u32;
            sig64 = (sig64 << lshift) | (sig0 >> (64 - lshift));
            sig0 <<= lshift;
        }
    } else {
        if exp != 0 {
            sig64 |= 1u64 << 48;
        }
        let (v, extra) = shift_right_jam_u64_extra(sig64, sig0, shift_dist as u32);
        sig64 = v;
        sig0 = extra;
    }
    if sig0 >= 0x8000_0000_0000_0000 {
        sig64 = sig64.wrapping_add(1);
        if sig64 == 0 {
            return u64::MAX;
        }
        if sig0 == 0x8000_0000_0000_0000 {
            sig64 &= !1u64;
        }
    }
    if sign && sig64 != 0 {
        return u64::MAX;
    }
    sig64
}

/// Shared bit-exact implementation matching Spring's `libraries/builtins/fix{s,d,t}fti.c`.
///
/// Preserves Spring's exact vendored `compiler-rt` boundary condition `(unsigned)exponent >= 128`
/// (including two's-complement wrapping at `exponent == 127` and sign-dependent saturation on NaN).
#[inline]
const fn fix_fp_to_i128(
    is_neg: bool,
    biased_exp: u32,
    frac: u128,
    exp_bias: i32,
    sig_bits: u32,
) -> i128 {
    let sign: i128 = if is_neg { -1 } else { 1 };
    let exponent = (biased_exp as i32) - exp_bias;
    if exponent < 0 {
        return 0;
    }
    if (exponent as u32) >= 128 {
        return if sign == 1 { i128::MAX } else { i128::MIN };
    }
    let significand = frac | (1u128 << sig_bits);
    let exp_u = exponent as u32;
    let mag = if exp_u < sig_bits {
        significand >> (sig_bits - exp_u)
    } else {
        significand << (exp_u - sig_bits)
    };
    sign.wrapping_mul(mag as i128)
}

/// Shared bit-exact implementation matching Spring's `libraries/builtins/fixuns{s,d,t}fti.c`.
#[inline]
const fn fixuns_fp_to_u128(
    is_neg: bool,
    biased_exp: u32,
    frac: u128,
    exp_bias: i32,
    sig_bits: u32,
) -> u128 {
    let exponent = (biased_exp as i32) - exp_bias;
    if is_neg || exponent < 0 {
        return 0;
    }
    if (exponent as u32) >= 128 {
        return u128::MAX;
    }
    let significand = frac | (1u128 << sig_bits);
    let exp_u = exponent as u32;
    if exp_u < sig_bits {
        significand >> (sig_bits - exp_u)
    } else {
        significand << (exp_u - sig_bits)
    }
}

/// Software-only `f128_to_i128` (`__fixtfti`) matching Spring `libraries/builtins/fixtfti.c`.
#[inline]
pub const fn f128_to_i128(a: F128Bits) -> i128 {
    fix_fp_to_i128(a.sign_bit(), a.exponent(), a.fraction(), F128_EXP_BIAS, 112)
}

/// Software-only `f128_to_ui128` (`__fixunstfti`) matching Spring `libraries/builtins/fixunstfti.c`.
#[inline]
pub const fn f128_to_ui128(a: F128Bits) -> u128 {
    fixuns_fp_to_u128(a.sign_bit(), a.exponent(), a.fraction(), F128_EXP_BIAS, 112)
}

/// Software-only `f32_to_i128` (`__fixsfti`) matching Spring `libraries/builtins/fixsfti.c`.
#[inline]
pub const fn f32_to_i128(a: F32Bits) -> i128 {
    fix_fp_to_i128(a.sign_bit(), a.exponent(), a.fraction() as u128, 127, 23)
}

/// Software-only `f64_to_i128` (`__fixdfti`) matching Spring `libraries/builtins/fixdfti.c`.
#[inline]
pub const fn f64_to_i128(a: F64Bits) -> i128 {
    fix_fp_to_i128(
        a.sign_bit(),
        a.exponent() as u32,
        a.fraction() as u128,
        1023,
        52,
    )
}

/// Software-only `f32_to_ui128` (`__fixunssfti`) matching Spring `libraries/builtins/fixunssfti.c`.
#[inline]
pub const fn f32_to_ui128(a: F32Bits) -> u128 {
    fixuns_fp_to_u128(a.sign_bit(), a.exponent(), a.fraction() as u128, 127, 23)
}

/// Software-only `f64_to_ui128` (`__fixunsdfti`) matching Spring `libraries/builtins/fixunsdfti.c`.
#[inline]
pub const fn f64_to_ui128(a: F64Bits) -> u128 {
    fixuns_fp_to_u128(
        a.sign_bit(),
        a.exponent() as u32,
        a.fraction() as u128,
        1023,
        52,
    )
}

#[inline]
const fn u64_to_f128_signed(sign: bool, mag: u64) -> F128Bits {
    if mag == 0 {
        return F128Bits::POS_ZERO;
    }
    let lz = mag.leading_zeros();
    let unbiased_exp = 63 - (lz as i32);
    let biased_exp = (unbiased_exp + F128_EXP_BIAS) as u128;
    let frac = ((mag as u128) << (49 + lz)) & F128_FRAC_MASK;
    let sign_mask = if sign { F128_SIGN_MASK } else { 0 };
    F128Bits::from_u128(sign_mask | (biased_exp << 112) | frac)
}

/// Software-only `i32_to_f128` (`__floatsitf`) matching SoftFloat 3e `i32_to_f128.c`.
#[inline]
pub const fn i32_to_f128(a: i32) -> F128Bits {
    u64_to_f128_signed(a < 0, a.unsigned_abs() as u64)
}

/// Software-only `i64_to_f128` (`__floatditf`) matching SoftFloat 3e `i64_to_f128.c`.
#[inline]
pub const fn i64_to_f128(a: i64) -> F128Bits {
    u64_to_f128_signed(a < 0, a.unsigned_abs())
}

/// Software-only `ui32_to_f128` (`__floatunsitf`) matching SoftFloat 3e `ui32_to_f128.c`.
#[inline]
pub const fn ui32_to_f128(a: u32) -> F128Bits {
    u64_to_f128_signed(false, a as u64)
}

/// Software-only `ui64_to_f128` (`__floatunditf`) matching SoftFloat 3e `ui64_to_f128.c`.
#[inline]
pub const fn ui64_to_f128(a: u64) -> F128Bits {
    u64_to_f128_signed(false, a)
}

#[inline(always)]
const fn u128_to_f64_signed(sign: bool, mag: u128) -> F64Bits {
    if mag == 0 {
        return F64Bits::POS_ZERO;
    }
    let lz = mag.leading_zeros();
    let unbiased_exp = 127 - (lz as i32);
    let sig63 = if lz <= 65 {
        shift_right_jam_u128(mag, 65 - lz) as u64
    } else {
        (mag as u64) << (lz - 65)
    };
    round_pack_f64(sign, unbiased_exp, sig63)
}

/// Software-only `i128_to_f64` (`__floattidf`) matching Spring `libraries/builtins/floattidf.c`.
#[inline]
pub const fn i128_to_f64(a: i128) -> F64Bits {
    u128_to_f64_signed(a < 0, a.unsigned_abs())
}

/// Software-only `ui128_to_f64` (`__floatuntidf`) matching Spring `libraries/builtins/floatuntidf.c`.
#[inline]
pub const fn ui128_to_f64(a: u128) -> F64Bits {
    u128_to_f64_signed(false, a)
}

/// Software-only `f128_unordtf2` (`__unordtf2`) matching `compiler_builtins.cpp:260-266`.
#[inline]
pub const fn f128_unordtf2(a: F128Bits, b: F128Bits) -> i32 {
    if a.is_nan() || b.is_nan() { 1 } else { 0 }
}

#[inline(always)]
const fn cmptf2_impl(a: F128Bits, b: F128Bits, nan_ret: i32) -> i32 {
    if a.is_nan() || b.is_nan() {
        return nan_ret;
    }
    let ua = a.to_u128();
    let ub = b.to_u128();
    if ua == ub || ((ua | ub) & F128_ABS_MASK) == 0 {
        return 0;
    }
    let sign_a = a.sign_bit();
    let lt = if sign_a != b.sign_bit() {
        sign_a
    } else if sign_a {
        ua > ub
    } else {
        ua < ub
    };
    if lt { -1 } else { 1 }
}

/// Software-only `__eqtf2` matching `compiler_builtins.cpp:239-241` (`nan => 1`).
#[inline]
pub const fn f128_eqtf2(a: F128Bits, b: F128Bits) -> i32 {
    cmptf2_impl(a, b, 1)
}

/// Software-only `__netf2` matching `compiler_builtins.cpp:242-244` (`nan => 1`).
#[inline]
pub const fn f128_netf2(a: F128Bits, b: F128Bits) -> i32 {
    cmptf2_impl(a, b, 1)
}

/// Software-only `__getf2` matching `compiler_builtins.cpp:245-247` (`nan => -1`).
#[inline]
pub const fn f128_getf2(a: F128Bits, b: F128Bits) -> i32 {
    cmptf2_impl(a, b, -1)
}

/// Software-only `__gttf2` matching `compiler_builtins.cpp:248-250` (`nan => 0`).
#[inline]
pub const fn f128_gttf2(a: F128Bits, b: F128Bits) -> i32 {
    cmptf2_impl(a, b, 0)
}

/// Software-only `__letf2` matching `compiler_builtins.cpp:251-253` (`nan => 1`).
#[inline]
pub const fn f128_letf2(a: F128Bits, b: F128Bits) -> i32 {
    cmptf2_impl(a, b, 1)
}

/// Software-only `__lttf2` matching `compiler_builtins.cpp:254-256` (`nan => 0`).
#[inline]
pub const fn f128_lttf2(a: F128Bits, b: F128Bits) -> i32 {
    cmptf2_impl(a, b, 0)
}

/// Software-only `__cmptf2` matching `compiler_builtins.cpp:257-259` (`nan => 1`).
#[inline]
pub const fn f128_cmptf2(a: F128Bits, b: F128Bits) -> i32 {
    cmptf2_impl(a, b, 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{F64Bits, f64_add, f64_mul};

    /// Exact lossless promotion of finite/infinite/zero `F64Bits` to `F128Bits` for testing.
    fn promote_f64_to_f128(a: F64Bits) -> F128Bits {
        let sign_mask = if a.sign_bit() { F128_SIGN_MASK } else { 0 };
        if a.is_zero() {
            return F128Bits::from_u128(sign_mask);
        }
        if a.is_infinite() {
            return F128Bits::from_u128(sign_mask | ((F128_EXP_MAX as u128) << 112));
        }
        let exp = a.exponent() as i32;
        let frac = a.fraction();
        let (unbiased, norm_frac) = if exp == 0 {
            let shift = frac.leading_zeros() - 11;
            (
                -1022 - (shift as i32),
                ((frac << shift) & 0x000F_FFFF_FFFF_FFFF),
            )
        } else {
            (exp - 1023, frac)
        };
        let f128_biased = (unbiased + F128_EXP_BIAS) as u128;
        let f128_frac = (norm_frac as u128) << 60;
        F128Bits::from_u128(sign_mask | (f128_biased << 112) | f128_frac)
    }

    const F128_ONE: F128Bits = F128Bits([0, 0x3FFF_0000_0000_0000]);
    const F128_TWO: F128Bits = F128Bits([0, 0x4000_0000_0000_0000]);
    const F128_THREE: F128Bits = F128Bits([0, 0x4000_8000_0000_0000]);
    const F128_SIX: F128Bits = F128Bits([0, 0x4001_8000_0000_0000]);

    #[test]
    fn f128_nan_special_and_comparison_rules_match_8086_sse() {
        let pos_snan = F128Bits::from_lo_hi(0x1234, 0x7FFF_0000_0000_0000);
        let neg_qnan = F128Bits::from_lo_hi(0x5678, 0xFFFF_8000_0000_0000);
        assert!(pos_snan.is_signaling_nan());
        assert!(neg_qnan.is_quiet_nan());

        // 8086-SSE first NaN wins and sNaN is quieted
        assert_eq!(f128_add(pos_snan, neg_qnan), pos_snan.quieted());
        assert_eq!(f128_add(neg_qnan, pos_snan), neg_qnan);
        assert_eq!(f128_mul(pos_snan, F128_ONE), pos_snan.quieted());
        assert_eq!(f128_sub(F128_ONE, pos_snan), pos_snan.quieted());

        // Invalid ops produce DEFAULT_NAN_F128
        assert_eq!(
            f128_add(F128Bits::POS_INF, F128Bits::NEG_INF),
            F128Bits::DEFAULT_NAN
        );
        assert_eq!(
            f128_mul(F128Bits::POS_ZERO, F128Bits::POS_INF),
            F128Bits::DEFAULT_NAN
        );

        // Comparisons
        assert!(f128_eq(F128Bits::POS_ZERO, F128Bits::NEG_ZERO));
        assert!(!f128_ne(F128Bits::POS_ZERO, F128Bits::NEG_ZERO));
        assert!(!f128_lt(F128Bits::NEG_ZERO, F128Bits::POS_ZERO));
        assert!(f128_le(F128Bits::POS_ZERO, F128Bits::NEG_ZERO));
        assert!(!f128_eq(pos_snan, pos_snan));
        assert!(!f128_lt(pos_snan, F128_ONE));
        assert!(f128_lt(F128_ONE, F128_TWO));
        assert!(f128_lt(F128_TWO.neg(), F128_ONE.neg()));
    }

    #[test]
    fn f128_arithmetic_exact_identities_ties_and_subnormals() {
        assert_eq!(f128_add(F128_ONE, F128_TWO), F128_THREE);
        assert_eq!(f128_mul(F128_TWO, F128_THREE), F128_SIX);
        assert_eq!(f128_add(F128_THREE, F128_THREE.neg()), F128Bits::POS_ZERO);
        assert_eq!(
            f128_add(F128Bits::NEG_ZERO, F128Bits::NEG_ZERO),
            F128Bits::NEG_ZERO
        );

        // Exact tie-to-even at bit 113:
        // 1.0 + 2^-113 => exact halfway between 1.0 (even LSB) and 1.0 + 2^-112 (odd LSB) -> 1.0
        let half_ulp = F128Bits::from_u128(((F128_EXP_BIAS - 113) as u128) << 112);
        assert_eq!(f128_add(F128_ONE, half_ulp), F128_ONE);

        // (1.0 + 2^-112) + 2^-113 => odd LSB, rounds UP to 1.0 + 2 * 2^-112
        let one_plus_ulp = F128Bits::from_lo_hi(1, 0x3FFF_0000_0000_0000);
        let one_plus_2ulp = F128Bits::from_lo_hi(2, 0x3FFF_0000_0000_0000);
        assert_eq!(f128_add(one_plus_ulp, half_ulp), one_plus_2ulp);

        // Subnormal arithmetic: min_sub + min_sub = 2 * min_sub; min_sub * 0.5 = 0.0 (tie to even)
        let min_sub = F128Bits::from_lo_hi(1, 0);
        let two_sub = F128Bits::from_lo_hi(2, 0);
        let half = F128Bits::from_lo_hi(0, 0x3FFE_0000_0000_0000);
        assert_eq!(f128_add(min_sub, min_sub), two_sub);
        assert_eq!(f128_mul(min_sub, half), F128Bits::POS_ZERO);
        assert_eq!(f128_mul(F128Bits::from_lo_hi(3, 0), half), two_sub); // 1.5 sub -> 2 sub (ties to even)

        // Subnormal rounding UP into min normal (afterRounding)
        let max_sub = F128Bits::from_lo_hi(u64::MAX, 0x0000_FFFF_FFFF_FFFF);
        let min_norm = F128Bits::from_lo_hi(0, 0x0001_0000_0000_0000);
        assert_eq!(f128_add(max_sub, min_sub), min_norm);

        // Overflow to infinity
        let max_finite = F128Bits::from_lo_hi(u64::MAX, 0x7FFE_FFFF_FFFF_FFFF);
        assert_eq!(f128_add(max_finite, max_finite), F128Bits::POS_INF);
        assert_eq!(f128_mul(max_finite, F128_TWO), F128Bits::POS_INF);
    }

    #[test]
    fn f128_exact_cross_precision_consistency_against_f64() {
        // Any product of two exact 53-bit f64 values has at most 106 significant bits,
        // which fits LOSSLESSLY inside binary128's 113-bit significand!
        let mut rng = 0xCAFE_BABE_1234_5678u64;
        for _ in 0..10_000 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let a_i = (rng as i32) as i64;
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let b_i = (rng as i32) as i64;

            // Exact integer product a_i * b_i fits in 64 bits -> exact in f128 (113 bits)
            let af64 = F64Bits((a_i as f64).to_bits());
            let bf64 = F64Bits((b_i as f64).to_bits());
            let af128 = promote_f64_to_f128(af64);
            let bf128 = promote_f64_to_f128(bf64);

            // Commutativity and exact recovery via f128_sub
            let sum_ab = f128_add(af128, bf128);
            let sum_ba = f128_add(bf128, af128);
            assert_eq!(sum_ab, sum_ba);
            assert_eq!(f128_sub(sum_ab, bf128), af128);

            // Exact f64 embedding when product fits in 53 bits (16-bit * 16-bit)
            let sa = ((a_i as i16) as f64).to_bits();
            let sb = ((b_i as i16) as f64).to_bits();
            let prod_f64 = f64_mul(F64Bits(sa), F64Bits(sb));
            let prod_f128 = f128_mul(
                promote_f64_to_f128(F64Bits(sa)),
                promote_f64_to_f128(F64Bits(sb)),
            );
            assert_eq!(prod_f128, promote_f64_to_f128(prod_f64));

            let add_f64 = f64_add(F64Bits(sa), F64Bits(sb));
            let add_f128 = f128_add(
                promote_f64_to_f128(F64Bits(sa)),
                promote_f64_to_f128(F64Bits(sb)),
            );
            assert_eq!(add_f128, promote_f64_to_f128(add_f64));
        }
    }

    #[test]
    fn f128_div_and_neg_identities_and_specials() {
        assert_eq!(f128_div(F128_SIX, F128_TWO), F128_THREE);
        assert_eq!(f128_div(F128_SIX, F128_THREE), F128_TWO);
        assert_eq!(f128_div(F128_ONE, F128_ONE), F128_ONE);
        assert_eq!(f128_div(F128_ONE, F128Bits::POS_ZERO), F128Bits::POS_INF);
        assert_eq!(f128_div(F128_ONE, F128Bits::NEG_ZERO), F128Bits::NEG_INF);
        assert_eq!(
            f128_div(F128Bits::POS_ZERO, F128Bits::POS_ZERO),
            F128Bits::DEFAULT_NAN
        );
        assert_eq!(
            f128_div(F128Bits::POS_INF, F128Bits::NEG_INF),
            F128Bits::DEFAULT_NAN
        );
        assert_eq!(f128_div(F128_ONE, F128Bits::POS_INF), F128Bits::POS_ZERO);
        assert_eq!(f128_div(F128_ONE, F128Bits::NEG_INF), F128Bits::NEG_ZERO);

        // Bitwise negation preserves signaling NaN without quieting
        let snan = F128Bits::from_lo_hi(0xDEAD, 0x7FFF_0000_0000_0000);
        assert_eq!(
            f128_neg(snan),
            F128Bits::from_lo_hi(0xDEAD, 0xFFFF_0000_0000_0000)
        );
        assert!(f128_neg(snan).is_signaling_nan());
        assert_eq!(f128_neg(F128Bits::POS_ZERO), F128Bits::NEG_ZERO);
    }

    #[test]
    fn f128_float_conversions_and_nan_payloads() {
        // Exact round-trips for finite f32 and f64 values including subnormals
        for &bits in &[
            0x0000_0000u32,
            0x8000_0000,
            0x0000_0001,
            0x007F_FFFF,
            0x0080_0000,
            0x3F80_0000,
            0xBF80_0000,
            0x7F7F_FFFF,
            0x7F80_0000,
            0xFF80_0000,
        ] {
            let f = F32Bits(bits);
            assert_eq!(f128_to_f32(f32_to_f128(f)), f);
        }
        for &bits in &[
            0x0000_0000_0000_0000u64,
            0x8000_0000_0000_0000,
            0x0000_0000_0000_0001,
            0x000F_FFFF_FFFF_FFFF,
            0x0010_0000_0000_0000,
            0x3FF0_0000_0000_0000,
            0x7FEF_FFFF_FFFF_FFFF,
            0x7FF0_0000_0000_0000,
            0xFFF0_0000_0000_0000,
        ] {
            let d = F64Bits(bits);
            assert_eq!(f128_to_f64(f64_to_f128(d)), d);
        }

        // 8086-SSE NaN payload shifting across f32 <-> f128 and f64 <-> f128
        let f32_snan = F32Bits(0x7F81_2345);
        let f128_from_f32 = f32_to_f128(f32_snan);
        assert_eq!(
            f128_from_f32,
            F128Bits::from_lo_hi(0, 0x7FFF_8000_0000_0000 | (0x01_2345u64 << 25))
        );
        assert_eq!(f128_to_f32(f128_from_f32), f32_snan.quieted());

        let f64_snan = F64Bits(0xFFF0_1234_5678_9ABC);
        let f128_from_f64 = f64_to_f128(f64_snan);
        assert_eq!(
            f128_from_f64,
            F128Bits::from_lo_hi(0xC000_0000_0000_0000, 0xFFFF_8123_4567_89AB)
        );
        assert_eq!(f128_to_f64(f128_from_f64), f64_snan.quieted());
    }

    #[test]
    fn f128_integer_conversions_and_compiler_builtin_comparisons() {
        // i32/ui32/i64/ui64 -> f128 exact round-trips
        for &v in &[0i32, 1, -1, 42, -42, i32::MAX, i32::MIN] {
            assert_eq!(f128_to_i32(i32_to_f128(v)), v);
        }
        for &v in &[0u32, 1, 42, u32::MAX] {
            assert_eq!(f128_to_ui32(ui32_to_f128(v)), v);
        }
        for &v in &[0i64, 1, -1, i64::MAX, i64::MIN] {
            assert_eq!(f128_to_i64(i64_to_f128(v)), v);
        }
        for &v in &[0u64, 1, u64::MAX] {
            assert_eq!(f128_to_ui64(ui64_to_f128(v)), v);
        }

        // Spring __fixtfsi/__fixunstfsi/__fixtfdi/__fixunstfdi use round_near_even!
        let one_half = f64_to_f128(F64Bits(1.5f64.to_bits()));
        let two_half = f64_to_f128(F64Bits(2.5f64.to_bits()));
        let neg_half = f64_to_f128(F64Bits((-0.5f64).to_bits()));
        assert_eq!(f128_to_i32(one_half), 2);
        assert_eq!(f128_to_i32(two_half), 2);
        assert_eq!(f128_to_ui32(neg_half), 0); // -0.5 rounds to even 0 -> valid 0!
        assert_eq!(f128_to_ui64(neg_half), 0);
        assert_eq!(f128_to_i32(F128Bits::DEFAULT_NAN), i32::MIN);
        assert_eq!(f128_to_ui32(F128Bits::DEFAULT_NAN), u32::MAX);
        assert_eq!(f128_to_i64(F128Bits::DEFAULT_NAN), i64::MIN);
        assert_eq!(f128_to_ui64(F128Bits::DEFAULT_NAN), u64::MAX);

        // 128-bit conversions
        assert_eq!(
            f128_to_i128(f64_to_f128(F64Bits((-42.9f64).to_bits()))),
            -42
        );
        assert_eq!(f128_to_ui128(f64_to_f128(F64Bits((-1.0f64).to_bits()))), 0);
        assert_eq!(f32_to_i128(F32Bits(123.75f32.to_bits())), 123);
        assert_eq!(f64_to_i128(F64Bits((-987.25f64).to_bits())), -987);
        assert_eq!(f32_to_ui128(F32Bits(123.75f32.to_bits())), 123);
        assert_eq!(f64_to_ui128(F64Bits(987.25f64.to_bits())), 987);
        assert_eq!(i128_to_f64(0), F64Bits::POS_ZERO);
        assert_eq!(
            i128_to_f64(i128::MIN),
            F64Bits((-2.0f64.powi(127)).to_bits())
        );
        assert_eq!(ui128_to_f64(u128::MAX), F64Bits(2.0f64.powi(128).to_bits()));

        // All 8 compiler-builtin comparisons on ordered and NaN inputs
        let nan = F128Bits::DEFAULT_NAN;
        assert_eq!(f128_unordtf2(F128_ONE, F128_TWO), 0);
        assert_eq!(f128_unordtf2(nan, F128_ONE), 1);
        assert_eq!(f128_eqtf2(F128_ONE, F128_ONE), 0);
        assert_eq!(f128_eqtf2(F128_ONE, F128_TWO), -1);
        assert_eq!(f128_eqtf2(F128_TWO, F128_ONE), 1);
        assert_eq!(f128_eqtf2(nan, F128_ONE), 1);
        assert_eq!(f128_netf2(nan, F128_ONE), 1);
        assert_eq!(f128_getf2(nan, F128_ONE), -1);
        assert_eq!(f128_gttf2(nan, F128_ONE), 0);
        assert_eq!(f128_letf2(nan, F128_ONE), 1);
        assert_eq!(f128_lttf2(nan, F128_ONE), 0);
        assert_eq!(f128_cmptf2(nan, F128_ONE), 1);
    }
}
