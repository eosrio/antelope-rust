// Algorithms derived from Berkeley SoftFloat Release 3e (8086-SSE):
// Copyright 2011, 2012, 2013, 2014, 2015, 2016, 2017, 2018 The Regents of the
// University of California. All rights reserved.
// Licensed under the BSD-3-Clause License (see crate root `src/lib.rs` and
// `THIRD_PARTY_NOTICES.md` for full license text and disclaimer).

//! Bit-exact software-only `f32` operations matching Berkeley SoftFloat 3e (`8086-SSE`)
//! and Antelope's `libraries/chain/webassembly/softfloat.cpp`.
//!
//! Zero host `f32` CPU arithmetic instructions are used anywhere in this module.

use crate::f64_ops::approx_recip_sqrt32_1;
use crate::{F32Bits, shift_right_even_sticky_u32, shift_right_jam_u32, shift_right_jam_u64};

/// Unpacks a non-zero finite `F32Bits` into `(unbiased_exp, sig31)` where bit 30
/// (`0x4000_0000`) is the implicit leading 1 and bits `6..=0` are zero.
#[inline(always)]
const fn unpack_norm_f32(a: F32Bits) -> (i32, u32) {
    let exp = a.exponent() as i32;
    let frac = a.fraction();
    if exp == 0 {
        let shift = frac.leading_zeros() - 8; // frac has 23 bits -> MSB at bit 22 => lz == 9 => shift == 1
        let norm_frac = frac << shift;
        (-126 - (shift as i32), norm_frac << 7)
    } else {
        (exp - 127, ((1u32 << 23) | frac) << 7)
    }
}

/// Rounds and packs `(sign, unbiased_exp, sig31)` under `round_near_even` and
/// `afterRounding` tininess detection (`8086-SSE`).
///
/// Invariant: exact magnitude is `sig31 * 2^(unbiased_exp - 30)` with sticky bit in bit 0,
/// and `sig31` is normalized to `[1 << 30, 1 << 31)` (or `0`).
#[inline(always)]
pub(crate) const fn round_pack_f32(sign: bool, unbiased_exp: i32, mut sig31: u32) -> F32Bits {
    let sign_mask = (sign as u32) << 31;
    if sig31 == 0 {
        return F32Bits(sign_mask);
    }

    let mut biased_exp = unbiased_exp + 127;
    if biased_exp <= 0 {
        let shift = (1 - biased_exp) as u32;
        sig31 = shift_right_jam_u32(sig31, shift);
        let round_bits = sig31 & 0x7F;
        let mant = sig31 >> 7;
        let inc = (round_bits > 0x40 || (round_bits == 0x40 && (mant & 1) != 0)) as u32;
        let rounded = mant + inc;
        if rounded >= (1u32 << 23) {
            return F32Bits(sign_mask | (1u32 << 23));
        }
        return F32Bits(sign_mask | rounded);
    }

    let round_bits = sig31 & 0x7F;
    let mant = sig31 >> 7;
    let inc = (round_bits > 0x40 || (round_bits == 0x40 && (mant & 1) != 0)) as u32;
    let mut rounded = mant + inc;
    if rounded >= (1u32 << 24) {
        rounded >>= 1;
        biased_exp += 1;
    }
    if biased_exp >= 0xFF {
        return F32Bits(sign_mask | 0x7F80_0000);
    }
    F32Bits(sign_mask | ((biased_exp as u32) << 23) | (rounded & 0x007F_FFFF))
}

#[inline]
const fn add_mags_f32(a: F32Bits, b: F32Bits, sign: bool) -> F32Bits {
    if a.is_infinite() || b.is_infinite() {
        return F32Bits(((sign as u32) << 31) | 0x7F80_0000);
    }
    if a.is_zero() {
        if b.is_zero() {
            return F32Bits((sign as u32) << 31);
        }
        return F32Bits(((sign as u32) << 31) | (b.0 & 0x7FFF_FFFF));
    }
    if b.is_zero() {
        return F32Bits(((sign as u32) << 31) | (a.0 & 0x7FFF_FFFF));
    }

    let (exp_a, sig_a) = unpack_norm_f32(a);
    let (exp_b, sig_b) = unpack_norm_f32(b);
    let (mut exp, big, small, diff) = if exp_a >= exp_b {
        (exp_a, sig_a, sig_b, (exp_a - exp_b) as u32)
    } else {
        (exp_b, sig_b, sig_a, (exp_b - exp_a) as u32)
    };

    let (small_even, dropped) = shift_right_even_sticky_u32(small, diff);
    let sum = (big as u64) + (small_even as u64) + (dropped as u64);
    let sig31 = if sum >= (1u64 << 31) {
        exp += 1;
        ((sum >> 1) as u32) | ((sum & 1) as u32)
    } else {
        sum as u32
    };
    round_pack_f32(sign, exp, sig31)
}

#[inline]
const fn sub_mags_f32(a: F32Bits, b: F32Bits, sign_a: bool) -> F32Bits {
    if a.is_infinite() {
        if b.is_infinite() {
            return F32Bits::DEFAULT_NAN;
        }
        return F32Bits(((sign_a as u32) << 31) | 0x7F80_0000);
    }
    if b.is_infinite() {
        return F32Bits((((!sign_a) as u32) << 31) | 0x7F80_0000);
    }

    let abs_a = a.0 & 0x7FFF_FFFF;
    let abs_b = b.0 & 0x7FFF_FFFF;
    if abs_a == abs_b {
        // Exact cancellation yields +0.0 under round_near_even.
        return F32Bits::POS_ZERO;
    }
    if abs_a == 0 {
        return F32Bits((((!sign_a) as u32) << 31) | abs_b);
    }
    if abs_b == 0 {
        return F32Bits(((sign_a as u32) << 31) | abs_a);
    }

    let (res_sign, big_bits, small_bits) = if abs_a > abs_b {
        (sign_a, a, b)
    } else {
        (!sign_a, b, a)
    };

    let (mut exp, sig_big) = unpack_norm_f32(big_bits);
    let (exp_small, sig_small) = unpack_norm_f32(small_bits);
    let diff = (exp - exp_small) as u32;

    let (small_even, dropped) = shift_right_even_sticky_u32(sig_small, diff);
    let mut rem = sig_big - small_even - (dropped as u32);
    let norm = rem.leading_zeros() - 1;
    if norm > 0 {
        rem <<= norm;
        exp -= norm as i32;
    }
    round_pack_f32(res_sign, exp, rem)
}

/// Software-only `_eosio_f32_add` matching SoftFloat 3e `8086-SSE`.
#[inline]
pub const fn f32_add(a: F32Bits, b: F32Bits) -> F32Bits {
    if a.is_nan() || b.is_nan() {
        return propagate_nan_f32(a, b);
    }
    let sign_a = a.sign_bit();
    let sign_b = b.sign_bit();
    if sign_a == sign_b {
        add_mags_f32(a, b, sign_a)
    } else {
        sub_mags_f32(a, b, sign_a)
    }
}

/// Software-only `_eosio_f32_sub` matching SoftFloat 3e `8086-SSE`
/// (preserves NaN sign bit without negating `b`).
#[inline]
pub const fn f32_sub(a: F32Bits, b: F32Bits) -> F32Bits {
    if a.is_nan() || b.is_nan() {
        return propagate_nan_f32(a, b);
    }
    let sign_a = a.sign_bit();
    let sign_b = b.sign_bit();
    if sign_a == sign_b {
        sub_mags_f32(a, b, sign_a)
    } else {
        add_mags_f32(a, b, sign_a)
    }
}

/// Software-only `_eosio_f32_mul` matching SoftFloat 3e `8086-SSE`.
#[inline]
pub const fn f32_mul(a: F32Bits, b: F32Bits) -> F32Bits {
    if a.is_nan() || b.is_nan() {
        return propagate_nan_f32(a, b);
    }
    let sign = a.sign_bit() ^ b.sign_bit();
    if a.is_infinite() || b.is_infinite() {
        if a.is_zero() || b.is_zero() {
            return F32Bits::DEFAULT_NAN;
        }
        return F32Bits(((sign as u32) << 31) | 0x7F80_0000);
    }
    if a.is_zero() || b.is_zero() {
        return F32Bits((sign as u32) << 31);
    }

    let (exp_a, sig_a31) = unpack_norm_f32(a);
    let (exp_b, sig_b31) = unpack_norm_f32(b);
    let sig_a = (sig_a31 >> 7) as u64; // 24-bit [1<<23, 1<<24)
    let sig_b = (sig_b31 >> 7) as u64;
    let mut exp = exp_a + exp_b;
    let prod = sig_a * sig_b; // [1<<46, 1<<48)
    let sig31 = if prod >= (1u64 << 47) {
        exp += 1;
        shift_right_jam_u64(prod, 17) as u32
    } else {
        shift_right_jam_u64(prod, 16) as u32
    };
    round_pack_f32(sign, exp, sig31)
}

/// Software-only `_eosio_f32_div` matching SoftFloat 3e `8086-SSE`.
#[inline]
pub const fn f32_div(a: F32Bits, b: F32Bits) -> F32Bits {
    if a.is_nan() || b.is_nan() {
        return propagate_nan_f32(a, b);
    }
    let sign = a.sign_bit() ^ b.sign_bit();
    if a.is_infinite() {
        if b.is_infinite() {
            return F32Bits::DEFAULT_NAN;
        }
        return F32Bits(((sign as u32) << 31) | 0x7F80_0000);
    }
    if b.is_infinite() {
        return F32Bits((sign as u32) << 31);
    }
    if b.is_zero() {
        if a.is_zero() {
            return F32Bits::DEFAULT_NAN;
        }
        return F32Bits(((sign as u32) << 31) | 0x7F80_0000);
    }
    if a.is_zero() {
        return F32Bits((sign as u32) << 31);
    }

    let (exp_a, sig_a31) = unpack_norm_f32(a);
    let (exp_b, sig_b31) = unpack_norm_f32(b);
    let mut sig_a = (sig_a31 >> 7) as u64;
    let sig_b = ((sig_b31 >> 7) as u64) | (1u64 << 23); // normalized leading 1 proves sig_b != 0 to LLVM
    let mut exp = exp_a - exp_b;
    if sig_a < sig_b {
        sig_a <<= 1;
        exp -= 1;
    }
    let num = sig_a << 30;
    let q = (num / sig_b) as u32;
    let rem = num % sig_b;
    let sig31 = q | ((rem != 0) as u32);
    round_pack_f32(sign, exp, sig31)
}

/// SoftFloat `8086-SSE` NaN propagation (`s_propagateNaNF32UI.c`).
///
/// Sets the quiet bit (`0x0040_0000`) and prefers the first operand when both
/// operands are NaN. Falls back to [`F32Bits::DEFAULT_NAN`] if neither is NaN.
#[inline]
pub const fn propagate_nan_f32(a: F32Bits, b: F32Bits) -> F32Bits {
    if a.is_nan() {
        a.quieted()
    } else if b.is_nan() {
        b.quieted()
    } else {
        F32Bits::DEFAULT_NAN
    }
}

/// Bitwise `_eosio_f32_abs`: clears sign bit without quieting signaling NaNs.
#[inline]
pub const fn f32_abs(a: F32Bits) -> F32Bits {
    F32Bits(a.0 & 0x7FFF_FFFF)
}

/// Bitwise `_eosio_f32_neg`: flips sign bit without quieting signaling NaNs.
#[inline]
pub const fn f32_neg(a: F32Bits) -> F32Bits {
    F32Bits(a.0 ^ 0x8000_0000)
}

/// Bitwise `_eosio_f32_copysign`: copies sign bit of `b` onto `a` without quieting signaling NaNs.
#[inline]
pub const fn f32_copysign(a: F32Bits, b: F32Bits) -> F32Bits {
    F32Bits((a.0 & 0x7FFF_FFFF) | (b.0 & 0x8000_0000))
}

/// Exact `_eosio_f32_eq`: returns `false` if either operand is NaN; `+0.0 == -0.0`.
#[inline]
pub const fn f32_eq(a: F32Bits, b: F32Bits) -> bool {
    if a.is_nan() || b.is_nan() {
        return false;
    }
    a.0 == b.0 || (a.is_zero() && b.is_zero())
}

/// Exact `_eosio_f32_ne`: logical negation of [`f32_eq`].
#[inline]
pub const fn f32_ne(a: F32Bits, b: F32Bits) -> bool {
    !f32_eq(a, b)
}

/// Exact `_eosio_f32_lt`: IEEE-754 ordered less-than (returns `false` on any NaN).
#[inline]
pub const fn f32_lt(a: F32Bits, b: F32Bits) -> bool {
    if a.is_nan() || b.is_nan() {
        return false;
    }
    if a.sign_bit() != b.sign_bit() {
        return a.sign_bit() && ((a.0 | b.0) & 0x7FFF_FFFF) != 0;
    }
    if a.sign_bit() { a.0 > b.0 } else { a.0 < b.0 }
}

/// Exact `_eosio_f32_le`: IEEE-754 ordered less-than-or-equal (returns `false` on any NaN).
#[inline]
pub const fn f32_le(a: F32Bits, b: F32Bits) -> bool {
    if a.is_nan() || b.is_nan() {
        return false;
    }
    if a.sign_bit() != b.sign_bit() {
        return a.sign_bit() || ((a.0 | b.0) & 0x7FFF_FFFF) == 0;
    }
    if a.sign_bit() { a.0 >= b.0 } else { a.0 <= b.0 }
}

/// Exact `_eosio_f32_gt`: IEEE-754 ordered greater-than (returns `false` on any NaN).
#[inline]
pub const fn f32_gt(a: F32Bits, b: F32Bits) -> bool {
    if a.is_nan() || b.is_nan() {
        return false;
    }
    !f32_le(a, b)
}

/// Exact `_eosio_f32_ge`: IEEE-754 ordered greater-than-or-equal (returns `false` on any NaN).
#[inline]
pub const fn f32_ge(a: F32Bits, b: F32Bits) -> bool {
    if a.is_nan() || b.is_nan() {
        return false;
    }
    !f32_lt(a, b)
}

/// Exact Antelope `_eosio_f32_min` (`softfloat.cpp:34-47`).
///
/// Preserves signaling NaNs unquieted, prefers the first NaN operand,
/// and orders `-0.0` before `+0.0`.
#[inline]
pub const fn f32_min(a: F32Bits, b: F32Bits) -> F32Bits {
    if a.is_nan() {
        return a;
    }
    if b.is_nan() {
        return b;
    }
    if a.sign_bit() != b.sign_bit() {
        return if a.sign_bit() { a } else { b };
    }
    if f32_lt(a, b) { a } else { b }
}

/// Exact Antelope `_eosio_f32_max` (`softfloat.cpp:48-61`).
///
/// Preserves signaling NaNs unquieted, prefers the first NaN operand,
/// and orders `+0.0` above `-0.0`.
#[inline]
pub const fn f32_max(a: F32Bits, b: F32Bits) -> F32Bits {
    if a.is_nan() {
        return a;
    }
    if b.is_nan() {
        return b;
    }
    if a.sign_bit() != b.sign_bit() {
        return if a.sign_bit() { b } else { a };
    }
    if f32_lt(a, b) { b } else { a }
}

/// Exact Antelope `_eosio_f32_ceil` (`softfloat.cpp:88-109`).
///
/// Preserves signaling NaN payloads unquieted because `e >= 23` returns `a` immediately.
#[inline]
pub const fn f32_ceil(a: F32Bits) -> F32Bits {
    let e = ((a.0 >> 23) & 0xFF) as i32 - 0x7F;
    if e >= 23 {
        return a;
    }
    if e >= 0 {
        let m = 0x007F_FFFFu32 >> (e as u32);
        if (a.0 & m) == 0 {
            return a;
        }
        let mut v = a.0;
        if (v >> 31) == 0 {
            v = v.wrapping_add(m);
        }
        return F32Bits(v & !m);
    }
    if (a.0 >> 31) != 0 {
        F32Bits::NEG_ZERO
    } else if (a.0 << 1) != 0 {
        F32Bits(0x3F80_0000) // +1.0f32
    } else {
        a
    }
}

/// Exact Antelope `_eosio_f32_floor` (`softfloat.cpp:110-130`).
///
/// Preserves signaling NaN payloads unquieted because `e >= 23` returns `a` immediately.
#[inline]
pub const fn f32_floor(a: F32Bits) -> F32Bits {
    let e = ((a.0 >> 23) & 0xFF) as i32 - 0x7F;
    if e >= 23 {
        return a;
    }
    if e >= 0 {
        let m = 0x007F_FFFFu32 >> (e as u32);
        if (a.0 & m) == 0 {
            return a;
        }
        let mut v = a.0;
        if (v >> 31) != 0 {
            v = v.wrapping_add(m);
        }
        return F32Bits(v & !m);
    }
    if (a.0 >> 31) == 0 {
        F32Bits::POS_ZERO
    } else if (a.0 << 1) != 0 {
        F32Bits(0xBF80_0000) // -1.0f32
    } else {
        a
    }
}

/// Exact Antelope `_eosio_f32_trunc` (`softfloat.cpp:131-144`).
///
/// Preserves signaling NaN payloads unquieted because `e >= 32` returns `a` immediately.
#[inline]
pub const fn f32_trunc(a: F32Bits) -> F32Bits {
    let e = ((a.0 >> 23) & 0xFF) as i32 - 0x7F + 9;
    if e >= 23 + 9 {
        return a;
    }
    let shift = if e < 9 { 1u32 } else { e as u32 };
    let m = u32::MAX >> shift;
    if (a.0 & m) == 0 {
        return a;
    }
    F32Bits(a.0 & !m)
}

/// Software-only `_eosio_f32_sqrt` matching SoftFloat 3e `8086-SSE` (`f32_sqrt.c`).
///
/// Uses Berkeley SoftFloat 3e's loop-free `approxRecipSqrt32_1` estimate + 32-bit
/// modular residual check (zero loops, zero linear-memory loads).
#[inline]
pub const fn f32_sqrt(a: F32Bits) -> F32Bits {
    if a.is_nan() {
        return a.quieted();
    }
    if a.is_zero() {
        return a;
    }
    if a.sign_bit() {
        return F32Bits::DEFAULT_NAN;
    }
    if a.is_infinite() {
        return F32Bits::POS_INF;
    }

    let (unbiased_exp, sig_a31) = unpack_norm_f32(a);
    // In biased IEEE-754 coordinates (expA = unbiased_exp + 0x7F), 1.0 has expA = 0x7F (odd).
    let odd_exp_a = ((unbiased_exp + 0x7F) & 1) as u32;
    let res_exp = unbiased_exp >> 1;
    let sig_a32 = sig_a31 << 1; // bit 31 = 1, bits 7..=0 = 0
    let recip_sqrt32 = approx_recip_sqrt32_1(odd_exp_a, sig_a32);
    let mut sig_z = (((sig_a32 as u64).wrapping_mul(recip_sqrt32 as u64)) >> 32) as u32;
    if odd_exp_a != 0 {
        sig_z >>= 1;
    }
    sig_z = sig_z.wrapping_add(2);
    if (sig_z & 0x3F) < 2 {
        let shifted_sig_z = sig_z >> 2;
        let neg_rem = shifted_sig_z.wrapping_mul(shifted_sig_z);
        sig_z &= !3;
        if (neg_rem & 0x8000_0000) != 0 {
            sig_z |= 1;
        } else if neg_rem != 0 {
            sig_z = sig_z.wrapping_sub(1);
        }
    }
    round_pack_f32(false, res_exp, sig_z)
}

/// Exact Antelope `_eosio_f32_nearest` (`softfloat.cpp:145-159`).
///
/// Pure bit-level round-to-nearest-even without software add/sub; preserves signaling
/// NaN payloads unquieted because `e >= 0x7F + 23` returns `a` immediately.
#[inline]
pub const fn f32_nearest(a: F32Bits) -> F32Bits {
    let e = (a.0 >> 23) & 0xFF;
    if e >= 0x7F + 23 {
        return a;
    }
    let sign_mask = a.0 & 0x8000_0000;
    if e < 0x7E {
        return F32Bits(sign_mask);
    }
    if e == 0x7E {
        return if a.fraction() == 0 {
            F32Bits(sign_mask)
        } else {
            F32Bits(sign_mask | 0x3F80_0000)
        };
    }
    let shift = (0x7F + 23) - e;
    let half = 1u32 << (shift - 1);
    let frac_mask = (1u32 << shift) - 1;
    let frac = a.0 & frac_mask;
    let mut res = a.0 & !frac_mask;
    if frac > half || (frac == half && ((res >> shift) & 1) != 0) {
        res = res.wrapping_add(1u32 << shift);
    }
    F32Bits(res)
}

#[inline(always)]
const fn u64_to_f32_signed(sign: bool, mag: u64) -> F32Bits {
    if mag == 0 {
        return F32Bits::POS_ZERO;
    }
    let lz = mag.leading_zeros();
    let unbiased_exp = 63 - (lz as i32);
    let norm64 = mag << lz;
    let sig31 = shift_right_jam_u64(norm64, 33) as u32;
    round_pack_f32(sign, unbiased_exp, sig31)
}

/// Software-only `_eosio_i32_to_f32` matching SoftFloat 3e `i32_to_f32`.
#[inline]
pub const fn i32_to_f32(a: i32) -> F32Bits {
    u64_to_f32_signed(a < 0, a.unsigned_abs() as u64)
}

/// Software-only `_eosio_ui32_to_f32` matching SoftFloat 3e `ui32_to_f32`.
#[inline]
pub const fn ui32_to_f32(a: u32) -> F32Bits {
    u64_to_f32_signed(false, a as u64)
}

/// Software-only `_eosio_i64_to_f32` matching SoftFloat 3e `i64_to_f32`.
#[inline]
pub const fn i64_to_f32(a: i64) -> F32Bits {
    u64_to_f32_signed(a < 0, a.unsigned_abs())
}

/// Software-only `_eosio_ui64_to_f32` matching SoftFloat 3e `ui64_to_f32`.
#[inline]
pub const fn ui64_to_f32(a: u64) -> F32Bits {
    u64_to_f32_signed(false, a)
}

#[cfg(test)]
mod tests {
    use super::*;

    const POS_ONE: F32Bits = F32Bits(0x3F80_0000);
    const NEG_ONE: F32Bits = F32Bits(0xBF80_0000);
    const POS_HALF: F32Bits = F32Bits(0x3F00_0000);
    const NEG_HALF: F32Bits = F32Bits(0xBF00_0000);
    const POS_ONE_HALF: F32Bits = F32Bits(0x3FC0_0000);
    const NEG_ONE_HALF: F32Bits = F32Bits(0xBFC0_0000);
    const POS_TWO: F32Bits = F32Bits(0x4000_0000);
    const NEG_TWO: F32Bits = F32Bits(0xC000_0000);

    // Signaling NaNs (quiet bit 0x0040_0000 is 0, fraction nonzero)
    const POS_SNAN_A: F32Bits = F32Bits(0x7F80_0001);
    const NEG_SNAN_B: F32Bits = F32Bits(0xFF80_0042);
    // Quiet NaNs (quiet bit 0x0040_0000 is 1)
    const POS_QNAN_A: F32Bits = F32Bits(0x7FC0_1234);
    const NEG_QNAN_B: F32Bits = F32Bits(0xFFC0_5678);

    fn next_rng(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }

    fn gen_tricky_f32(state: &mut u64) -> u32 {
        let r = next_rng(state);
        match r & 0xF {
            0 => (r >> 32) as u32,
            1 => {
                // Subnormal
                let sign = ((r >> 4) as u32 & 1) << 31;
                let frac = ((r >> 8) as u32 & 0x007F_FFFF).max(1);
                sign | frac
            }
            2 => {
                // Near normal/subnormal boundary (exp 0..3)
                let sign = ((r >> 4) as u32 & 1) << 31;
                let exp = ((r >> 5) as u32 & 3) << 23;
                let frac = (r >> 8) as u32 & 0x007F_FFFF;
                sign | exp | frac
            }
            3 => {
                // Near overflow boundary (exp 252..254)
                let sign = ((r >> 4) as u32 & 1) << 31;
                let exp = (252 + ((r >> 5) as u32 % 3)) << 23;
                let frac = (r >> 8) as u32 & 0x007F_FFFF;
                sign | exp | frac
            }
            4 => {
                // Close exponents for cancellation / tie-to-even
                let sign = ((r >> 4) as u32 & 1) << 31;
                let exp = (124 + ((r >> 5) as u32 % 8)) << 23;
                let frac = (r >> 8) as u32 & 0x007F_FFFF;
                sign | exp | frac
            }
            _ => (r >> 16) as u32,
        }
    }

    #[test]
    fn bitwise_sign_ops_preserve_snan_payloads() {
        assert!(POS_SNAN_A.is_signaling_nan());
        assert!(NEG_SNAN_B.is_signaling_nan());

        assert_eq!(f32_abs(NEG_SNAN_B), F32Bits(0x7F80_0042));
        assert!(f32_abs(NEG_SNAN_B).is_signaling_nan());
        assert_eq!(f32_abs(F32Bits::NEG_ZERO), F32Bits::POS_ZERO);

        assert_eq!(f32_neg(POS_SNAN_A), F32Bits(0xFF80_0001));
        assert!(f32_neg(POS_SNAN_A).is_signaling_nan());
        assert_eq!(f32_neg(F32Bits::POS_ZERO), F32Bits::NEG_ZERO);
        assert_eq!(f32_neg(F32Bits::NEG_ZERO), F32Bits::POS_ZERO);

        assert_eq!(f32_copysign(POS_SNAN_A, NEG_ONE), F32Bits(0xFF80_0001));
        assert!(f32_copysign(POS_SNAN_A, NEG_ONE).is_signaling_nan());
        assert_eq!(f32_copysign(NEG_SNAN_B, POS_ONE), F32Bits(0x7F80_0042));
        assert_eq!(f32_copysign(POS_ONE, F32Bits::NEG_ZERO), NEG_ONE);
    }

    #[test]
    fn min_max_preserve_unquieted_snan_and_first_nan_precedence() {
        assert_eq!(f32_min(POS_SNAN_A, POS_ONE), POS_SNAN_A);
        assert!(f32_min(POS_SNAN_A, POS_ONE).is_signaling_nan());
        assert_eq!(f32_min(POS_ONE, NEG_SNAN_B), NEG_SNAN_B);
        assert!(f32_min(POS_ONE, NEG_SNAN_B).is_signaling_nan());

        assert_eq!(f32_max(POS_SNAN_A, POS_ONE), POS_SNAN_A);
        assert!(f32_max(POS_SNAN_A, POS_ONE).is_signaling_nan());
        assert_eq!(f32_max(POS_ONE, NEG_SNAN_B), NEG_SNAN_B);
        assert!(f32_max(POS_ONE, NEG_SNAN_B).is_signaling_nan());

        assert_eq!(f32_min(POS_SNAN_A, NEG_QNAN_B), POS_SNAN_A);
        assert_eq!(f32_min(NEG_QNAN_B, POS_SNAN_A), NEG_QNAN_B);
        assert_eq!(f32_max(POS_QNAN_A, NEG_SNAN_B), POS_QNAN_A);
        assert_eq!(f32_max(NEG_SNAN_B, POS_QNAN_A), NEG_SNAN_B);
    }

    #[test]
    fn min_max_signed_zero_and_ordering() {
        assert_eq!(
            f32_min(F32Bits::NEG_ZERO, F32Bits::POS_ZERO),
            F32Bits::NEG_ZERO
        );
        assert_eq!(
            f32_min(F32Bits::POS_ZERO, F32Bits::NEG_ZERO),
            F32Bits::NEG_ZERO
        );
        assert_eq!(
            f32_max(F32Bits::NEG_ZERO, F32Bits::POS_ZERO),
            F32Bits::POS_ZERO
        );
        assert_eq!(
            f32_max(F32Bits::POS_ZERO, F32Bits::NEG_ZERO),
            F32Bits::POS_ZERO
        );

        assert_eq!(f32_min(NEG_TWO, NEG_ONE), NEG_TWO);
        assert_eq!(f32_max(NEG_TWO, NEG_ONE), NEG_ONE);
        assert_eq!(f32_min(POS_ONE, POS_TWO), POS_ONE);
        assert_eq!(f32_max(POS_ONE, POS_TWO), POS_TWO);
        assert_eq!(f32_min(F32Bits::NEG_INF, NEG_TWO), F32Bits::NEG_INF);
        assert_eq!(f32_max(F32Bits::POS_INF, POS_TWO), F32Bits::POS_INF);

        let neg_sub = F32Bits(0x8000_0001);
        let pos_sub = F32Bits(0x0000_0001);
        assert_eq!(f32_min(neg_sub, F32Bits::NEG_ZERO), neg_sub);
        assert_eq!(f32_max(neg_sub, F32Bits::NEG_ZERO), F32Bits::NEG_ZERO);
        assert_eq!(f32_min(pos_sub, F32Bits::POS_ZERO), F32Bits::POS_ZERO);
        assert_eq!(f32_max(pos_sub, F32Bits::POS_ZERO), pos_sub);
    }

    #[test]
    fn propagate_nan_quiets_snan_and_prefers_first_operand() {
        assert_eq!(propagate_nan_f32(POS_SNAN_A, POS_ONE), F32Bits(0x7FC0_0001));
        assert!(propagate_nan_f32(POS_SNAN_A, POS_ONE).is_quiet_nan());

        assert_eq!(propagate_nan_f32(POS_ONE, NEG_SNAN_B), F32Bits(0xFFC0_0042));
        assert_eq!(
            propagate_nan_f32(POS_SNAN_A, NEG_QNAN_B),
            F32Bits(0x7FC0_0001)
        );
        assert_eq!(propagate_nan_f32(NEG_QNAN_B, POS_SNAN_A), NEG_QNAN_B);
        assert_eq!(propagate_nan_f32(POS_ONE, NEG_ONE), F32Bits::DEFAULT_NAN);
    }

    #[test]
    fn f32_arith_special_and_nan_rules_match_8086_sse() {
        // Invalid operations return 8086-SSE negative default quiet NaN
        assert_eq!(
            f32_add(F32Bits::POS_INF, F32Bits::NEG_INF),
            F32Bits::DEFAULT_NAN
        );
        assert_eq!(
            f32_sub(F32Bits::POS_INF, F32Bits::POS_INF),
            F32Bits::DEFAULT_NAN
        );
        assert_eq!(
            f32_mul(F32Bits::POS_ZERO, F32Bits::POS_INF),
            F32Bits::DEFAULT_NAN
        );
        assert_eq!(
            f32_div(F32Bits::POS_ZERO, F32Bits::NEG_ZERO),
            F32Bits::DEFAULT_NAN
        );
        assert_eq!(
            f32_div(F32Bits::POS_INF, F32Bits::NEG_INF),
            F32Bits::DEFAULT_NAN
        );

        // sub does NOT flip sign bit of NaN operand b
        assert_eq!(f32_sub(POS_ONE, POS_QNAN_A), POS_QNAN_A);
        assert_eq!(f32_sub(POS_ONE, POS_SNAN_A), POS_SNAN_A.quieted());
        // First NaN wins
        assert_eq!(f32_add(POS_SNAN_A, NEG_QNAN_B), POS_SNAN_A.quieted());
        assert_eq!(f32_mul(NEG_QNAN_B, POS_SNAN_A), NEG_QNAN_B);
        assert_eq!(f32_div(POS_SNAN_A, NEG_SNAN_B), POS_SNAN_A.quieted());

        // Signed-zero addition rules
        assert_eq!(
            f32_add(F32Bits::NEG_ZERO, F32Bits::NEG_ZERO),
            F32Bits::NEG_ZERO
        );
        assert_eq!(
            f32_add(F32Bits::POS_ZERO, F32Bits::NEG_ZERO),
            F32Bits::POS_ZERO
        );
        assert_eq!(f32_add(POS_ONE, NEG_ONE), F32Bits::POS_ZERO);
    }

    #[test]
    fn f32_arith_matches_ieee754_across_100k_random_vectors() {
        let mut rng = 0xD1B5_4A32_D192_ED03u64;
        for _ in 0..100_000 {
            let a_bits = gen_tricky_f32(&mut rng);
            let b_bits = gen_tricky_f32(&mut rng);
            let a = F32Bits(a_bits);
            let b = F32Bits(b_bits);
            let af = f32::from_bits(a_bits);
            let bf = f32::from_bits(b_bits);

            let add_got = f32_add(a, b);
            let add_exp = af + bf;
            if add_exp.is_nan() {
                assert!(add_got.is_quiet_nan());
            } else {
                assert_eq!(
                    add_got.to_bits(),
                    add_exp.to_bits(),
                    "f32_add mismatch: a={a_bits:#010x} b={b_bits:#010x}"
                );
            }

            let sub_got = f32_sub(a, b);
            let sub_exp = af - bf;
            if sub_exp.is_nan() {
                assert!(sub_got.is_quiet_nan());
            } else {
                assert_eq!(
                    sub_got.to_bits(),
                    sub_exp.to_bits(),
                    "f32_sub mismatch: a={a_bits:#010x} b={b_bits:#010x}"
                );
            }

            let mul_got = f32_mul(a, b);
            let mul_exp = af * bf;
            if mul_exp.is_nan() {
                assert!(mul_got.is_quiet_nan());
            } else {
                assert_eq!(
                    mul_got.to_bits(),
                    mul_exp.to_bits(),
                    "f32_mul mismatch: a={a_bits:#010x} b={b_bits:#010x}"
                );
            }

            let div_got = f32_div(a, b);
            let div_exp = af / bf;
            if div_exp.is_nan() {
                assert!(div_got.is_quiet_nan());
            } else {
                assert_eq!(
                    div_got.to_bits(),
                    div_exp.to_bits(),
                    "f32_div mismatch: a={a_bits:#010x} b={b_bits:#010x}"
                );
            }

            let sq_got = f32_sqrt(a);
            let sq_exp = af.sqrt();
            if sq_exp.is_nan() {
                assert!(sq_got.is_quiet_nan());
            } else {
                assert_eq!(
                    sq_got.to_bits(),
                    sq_exp.to_bits(),
                    "f32_sqrt mismatch: a={a_bits:#010x}"
                );
            }

            if !a.is_nan() {
                assert_eq!(f32_nearest(a).to_bits(), af.round_ties_even().to_bits());
            }

            let iv32 = a_bits as i32;
            let uv32 = a_bits;
            let iv64 = ((a_bits as u64) << 32) | (b_bits as u64);
            assert_eq!(i32_to_f32(iv32).to_bits(), (iv32 as f32).to_bits());
            assert_eq!(ui32_to_f32(uv32).to_bits(), (uv32 as f32).to_bits());
            assert_eq!(
                i64_to_f32(iv64 as i64).to_bits(),
                ((iv64 as i64) as f32).to_bits()
            );
            assert_eq!(ui64_to_f32(iv64).to_bits(), (iv64 as f32).to_bits());
        }
    }

    #[test]
    fn f32_sqrt_nearest_and_int_edge_cases() {
        assert_eq!(f32_sqrt(F32Bits::NEG_ZERO), F32Bits::NEG_ZERO);
        assert_eq!(f32_sqrt(F32Bits::POS_INF), F32Bits::POS_INF);
        assert_eq!(f32_sqrt(NEG_ONE), F32Bits::DEFAULT_NAN);
        assert_eq!(f32_sqrt(POS_SNAN_A), POS_SNAN_A.quieted());
        assert_eq!(f32_nearest(POS_HALF), F32Bits::POS_ZERO);
        assert_eq!(f32_nearest(NEG_HALF), F32Bits::NEG_ZERO);
        assert_eq!(f32_nearest(POS_ONE_HALF), POS_TWO);
        assert_eq!(f32_nearest(NEG_ONE_HALF), NEG_TWO);
        assert_eq!(f32_nearest(POS_SNAN_A), POS_SNAN_A);
        assert_eq!(i32_to_f32(i32::MIN).to_bits(), (i32::MIN as f32).to_bits());
        assert_eq!(i64_to_f32(i64::MIN).to_bits(), (i64::MIN as f32).to_bits());
        assert_eq!(ui64_to_f32(u64::MAX).to_bits(), (u64::MAX as f32).to_bits());
    }

    #[test]
    fn rounding_wrappers_and_comparisons() {
        assert_eq!(f32_ceil(POS_HALF), POS_ONE);
        assert_eq!(f32_ceil(NEG_HALF), F32Bits::NEG_ZERO);
        assert_eq!(f32_ceil(POS_ONE_HALF), POS_TWO);
        assert_eq!(f32_ceil(NEG_ONE_HALF), NEG_ONE);
        assert_eq!(f32_ceil(POS_SNAN_A), POS_SNAN_A);

        assert_eq!(f32_floor(POS_HALF), F32Bits::POS_ZERO);
        assert_eq!(f32_floor(NEG_HALF), NEG_ONE);
        assert_eq!(f32_floor(POS_ONE_HALF), POS_ONE);
        assert_eq!(f32_floor(NEG_ONE_HALF), NEG_TWO);
        assert_eq!(f32_floor(NEG_SNAN_B), NEG_SNAN_B);

        assert_eq!(f32_trunc(POS_HALF), F32Bits::POS_ZERO);
        assert_eq!(f32_trunc(NEG_HALF), F32Bits::NEG_ZERO);
        assert_eq!(f32_trunc(POS_ONE_HALF), POS_ONE);
        assert_eq!(f32_trunc(NEG_ONE_HALF), NEG_ONE);
        assert_eq!(f32_trunc(POS_SNAN_A), POS_SNAN_A);

        assert!(f32_eq(F32Bits::POS_ZERO, F32Bits::NEG_ZERO));
        assert!(!f32_ne(F32Bits::POS_ZERO, F32Bits::NEG_ZERO));
        assert!(!f32_lt(F32Bits::NEG_ZERO, F32Bits::POS_ZERO));
        assert!(f32_le(F32Bits::POS_ZERO, F32Bits::NEG_ZERO));
        assert!(!f32_gt(POS_SNAN_A, POS_ONE));
        assert!(!f32_ge(POS_SNAN_A, POS_ONE));
        assert!(f32_ne(POS_SNAN_A, POS_SNAN_A));
    }

    #[test]
    fn f32_sqrt_and_nearest_all_exponent_and_tie_boundaries() {
        for sign in [0u32, 0x8000_0000u32] {
            for exp in 0u32..=0xFF {
                for frac in [
                    0u32,
                    1,
                    2,
                    0x0000_007F,
                    0x003F_FFFF,
                    0x0040_0000,
                    0x0040_0001,
                    0x007F_FFFE,
                    0x007F_FFFF,
                ] {
                    let bits = sign | (exp << 23) | frac;
                    let a = F32Bits(bits);
                    let af = f32::from_bits(bits);
                    let got_sqrt = f32_sqrt(a);
                    if a.is_nan() {
                        assert_eq!(got_sqrt, a.quieted(), "f32_sqrt NaN {bits:#010x}");
                    } else if a.is_zero() {
                        assert_eq!(got_sqrt, a, "f32_sqrt zero {bits:#010x}");
                    } else if a.sign_bit() {
                        assert_eq!(got_sqrt, F32Bits::DEFAULT_NAN, "f32_sqrt neg {bits:#010x}");
                    } else {
                        assert_eq!(
                            got_sqrt.to_bits(),
                            af.sqrt().to_bits(),
                            "f32_sqrt {bits:#010x}"
                        );
                    }
                    let got_near = f32_nearest(a);
                    if a.is_nan() {
                        assert_eq!(got_near, a, "f32_nearest NaN {bits:#010x}");
                    } else {
                        assert_eq!(
                            got_near.to_bits(),
                            af.round_ties_even().to_bits(),
                            "f32_nearest {bits:#010x}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    #[ignore = "exhaustive 2^32 f32 proof (~3s in --release)"]
    fn exhaustive_all_4b_f32_sqrt_and_nearest() {
        for bits in 0u32..=u32::MAX {
            let a = F32Bits(bits);
            let af = f32::from_bits(bits);
            let got_sqrt = f32_sqrt(a);
            if a.is_nan() {
                assert_eq!(got_sqrt, a.quieted(), "f32_sqrt NaN {bits:#010x}");
            } else if a.is_zero() {
                assert_eq!(got_sqrt, a, "f32_sqrt zero {bits:#010x}");
            } else if a.sign_bit() {
                assert_eq!(got_sqrt, F32Bits::DEFAULT_NAN, "f32_sqrt neg {bits:#010x}");
            } else {
                assert_eq!(
                    got_sqrt.to_bits(),
                    af.sqrt().to_bits(),
                    "f32_sqrt {bits:#010x}"
                );
            }
            let got_near = f32_nearest(a);
            if a.is_nan() {
                assert_eq!(got_near, a, "f32_nearest NaN {bits:#010x}");
            } else {
                assert_eq!(
                    got_near.to_bits(),
                    af.round_ties_even().to_bits(),
                    "f32_nearest {bits:#010x}"
                );
            }
        }
    }
}
