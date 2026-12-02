//! Bit-exact software-only IEEE-754 binary128 (`f128`) operations matching
//! Berkeley SoftFloat 3e (`8086-SSE`: `DEFAULT_NAN_F128 = [0, 0xFFFF_8000_0000_0000]`,
//! `round_near_even`, first-NaN payload propagation, `afterRounding` tininess).
//!
//! Spike 1 (`bytecode-census`) revealed that **54.2% of deployed contracts**
//! (`77.1%` on `telos-testnet`) import 128-bit `env.__*tf*` SoftFloat builtins,
//! led by `__multf3` and `__addtf3`.

use crate::{F128Bits, shift_right_even_sticky_u128, shift_right_jam_u128};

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
#[inline]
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
#[inline]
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
#[inline]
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
    if a.is_nan() || b.is_nan() {
        return propagate_nan_f128(a, b);
    }
    let sign = a.sign_bit() ^ b.sign_bit();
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

    let (exp_a, sig_a127) = unpack_norm_f128(a);
    let (exp_b, sig_b127) = unpack_norm_f128(b);
    let sig_a = sig_a127 >> 14; // 113-bit [1<<112, 1<<113)
    let sig_b = sig_b127 >> 14;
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
}
