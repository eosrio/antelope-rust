// Copyright 2011, 2012, 2013, 2014, 2015, 2016, 2017, 2018 The Regents of the
// University of California. All rights reserved.
//
// This crate is a pure-Rust translation whose floating-point algorithms,
// reciprocal tables, rounding rules, and 8086-SSE NaN propagation rules are
// derived from Berkeley SoftFloat Release 3e (BSD-3-Clause) by John R. Hauser
// and LLVM compiler-rt (Apache-2.0 WITH LLVM-exception), plus Antelope Spring
// `softfloat.cpp` / `compiler_builtins.cpp` (MIT).
//
// Berkeley SoftFloat Release 3e License (BSD-3-Clause):
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are met:
//
//  1. Redistributions of source code must retain the above copyright notice,
//     this list of conditions, and the following disclaimer.
//
//  2. Redistributions in binary form must reproduce the above copyright
//     notice, this list of conditions, and the following disclaimer in the
//     documentation and/or other materials provided with the distribution.
//
//  3. Neither the name of the University nor the names of its contributors
//     may be used to endorse or promote products derived from this software
//     without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS "AS IS", AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
// WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ARE
// DISCLAIMED. IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
// DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
// (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
// LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
// ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
// (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
// THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
//
// LLVM compiler-rt License Notice:
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

//! Pure-Rust, `#![no_std]`, zero-dependency SoftFloat 3e (`8086-SSE`) primitives
//! and Antelope-specific floating-point semantics.
//!
//! Antelope fixes Berkeley SoftFloat 3e to the `8086-SSE` specialization with
//! constant `round_near_even` rounding, `afterRounding` tininess detection, and
//! unread exception flags. Every operation is implemented purely with integer
//! arithmetic (never delegating to host `f32`/`f64` CPU instructions), allowing
//! this exact crate to compile both for native validator hosts and for
//! `wasm32-unknown-unknown` (Approach B in-module pure-WASM injection).
//!
//! Reference provenance: `AntelopeIO/spring` (`libraries/chain/webassembly/softfloat.cpp`,
//! `libraries/chain/webassembly/runtimes/eos-vm.cpp`) and
//! `AntelopeIO/berkeley-softfloat-3` (`source/8086-SSE/specialize.h`).

#![no_std]

pub mod f128_ops;
pub mod f32_ops;
pub mod f64_ops;
pub mod ops;
#[cfg(feature = "wasm-exports")]
pub mod wasm_exports;

pub use f32_ops::{
    f32_abs, f32_add, f32_ceil, f32_copysign, f32_div, f32_eq, f32_floor, f32_ge, f32_gt, f32_le,
    f32_lt, f32_max, f32_min, f32_mul, f32_ne, f32_nearest, f32_neg, f32_sqrt, f32_sub, f32_trunc,
    i32_to_f32, i64_to_f32, propagate_nan_f32, ui32_to_f32, ui64_to_f32,
};
pub use f64_ops::{
    f32_promote, f32_to_i32_s, f32_to_i32_u, f32_to_i64_s, f32_to_i64_u, f64_abs, f64_add,
    f64_ceil, f64_copysign, f64_demote, f64_div, f64_eq, f64_floor, f64_ge, f64_gt, f64_le, f64_lt,
    f64_max, f64_min, f64_mul, f64_ne, f64_nearest, f64_neg, f64_sqrt, f64_sub, f64_to_i32_s,
    f64_to_i32_u, f64_to_i64_s, f64_to_i64_u, f64_trunc, i32_to_f64, i64_to_f64, propagate_nan_f64,
    ui32_to_f64, ui64_to_f64,
};
pub use f128_ops::{
    f32_to_f128, f32_to_i128, f32_to_ui128, f64_to_f128, f64_to_i128, f64_to_ui128, f128_add,
    f128_cmptf2, f128_div, f128_eq, f128_eqtf2, f128_getf2, f128_gttf2, f128_le, f128_letf2,
    f128_lt, f128_lttf2, f128_mul, f128_ne, f128_neg, f128_netf2, f128_sub, f128_to_f32,
    f128_to_f64, f128_to_i32, f128_to_i64, f128_to_i128, f128_to_ui32, f128_to_ui64, f128_to_ui128,
    f128_unordtf2, i32_to_f128, i64_to_f128, i128_to_f64, propagate_nan_f128, ui32_to_f128,
    ui64_to_f128, ui128_to_f64,
};
pub use ops::{INJECTED_MODULE_NAME, SoftFloatOp};

/// Berkeley SoftFloat 3e `8086-SSE` default quiet NaN for IEEE-754 binary32 (`defaultNaNF32UI`).
///
/// Negative sign bit (`1`), all-ones exponent (`0xFF`), quiet bit (`1 << 22`) set, zero payload.
pub const DEFAULT_NAN_F32: u32 = 0xFFC0_0000;

/// Berkeley SoftFloat 3e `8086-SSE` default quiet NaN for IEEE-754 binary64 (`defaultNaNF64UI`).
///
/// Negative sign bit (`1`), all-ones exponent (`0x7FF`), quiet bit (`1 << 51`) set, zero payload.
pub const DEFAULT_NAN_F64: u64 = 0xFFF8_0000_0000_0000;

/// Berkeley SoftFloat 3e `8086-SSE` default quiet NaN for IEEE-754 binary128 in
/// little-endian `[low, high]` word order (`[defaultNaNF128UI0, defaultNaNF128UI64]`).
///
/// High word has negative sign bit (`1`), all-ones 15-bit exponent (`0x7FFF`),
/// and quiet bit (`1 << 47`) set.
pub const DEFAULT_NAN_F128: [u64; 2] = [0x0000_0000_0000_0000, 0xFFFF_8000_0000_0000];

/// Quiet-NaN bit mask within an IEEE-754 binary32 representation.
pub const F32_QUIET_BIT: u32 = 0x0040_0000;

/// Quiet-NaN bit mask within an IEEE-754 binary64 representation.
pub const F64_QUIET_BIT: u64 = 0x0008_0000_0000_0000;

/// Quiet-NaN bit mask within the high 64-bit word of an IEEE-754 binary128 representation.
pub const F128_HI_QUIET_BIT: u64 = 0x0000_8000_0000_0000;

/// Raw IEEE-754 binary32 bit pattern.
///
/// Using an integer newtype guarantees host CPU/ABI float instructions never
/// silently quiet signaling NaNs or canonicalize payloads across call boundaries.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Default)]
#[repr(transparent)]
pub struct F32Bits(pub u32);

impl F32Bits {
    /// Positive zero (`+0.0f32`).
    pub const POS_ZERO: Self = Self(0x0000_0000);
    /// Negative zero (`-0.0f32`).
    pub const NEG_ZERO: Self = Self(0x8000_0000);
    /// Positive infinity (`+inf`).
    pub const POS_INF: Self = Self(0x7F80_0000);
    /// Negative infinity (`-inf`).
    pub const NEG_INF: Self = Self(0xFF80_0000);
    /// SoftFloat `8086-SSE` default quiet NaN (`0xFFC0_0000`).
    pub const DEFAULT_NAN: Self = Self(DEFAULT_NAN_F32);

    /// Wraps a raw `u32` bit pattern.
    #[inline(always)]
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    /// Returns the underlying raw `u32` bit pattern.
    #[inline(always)]
    pub const fn to_bits(self) -> u32 {
        self.0
    }

    /// Returns `true` if the sign bit (bit 31) is set.
    #[inline(always)]
    pub const fn sign_bit(self) -> bool {
        (self.0 >> 31) != 0
    }

    /// Returns the raw 8-bit biased exponent field.
    #[inline(always)]
    pub const fn exponent(self) -> u32 {
        (self.0 >> 23) & 0xFF
    }

    /// Returns the raw 23-bit significand (fraction) field.
    #[inline(always)]
    pub const fn fraction(self) -> u32 {
        self.0 & 0x007F_FFFF
    }

    /// Returns `true` if this bit pattern represents `+0.0` or `-0.0`.
    #[inline(always)]
    pub const fn is_zero(self) -> bool {
        (self.0 & 0x7FFF_FFFF) == 0
    }

    /// Returns `true` if this bit pattern represents `+inf` or `-inf`.
    #[inline(always)]
    pub const fn is_infinite(self) -> bool {
        (self.0 & 0x7FFF_FFFF) == 0x7F80_0000
    }

    /// Returns `true` if this bit pattern represents any NaN (quiet or signaling).
    #[inline(always)]
    pub const fn is_nan(self) -> bool {
        (self.0 & 0x7FFF_FFFF) > 0x7F80_0000
    }

    /// Returns `true` if this bit pattern represents a signaling NaN (IEEE-754-2008 / `8086-SSE`).
    #[inline(always)]
    pub const fn is_signaling_nan(self) -> bool {
        self.is_nan() && (self.0 & F32_QUIET_BIT) == 0
    }

    /// Returns `true` if this bit pattern represents a quiet NaN.
    #[inline(always)]
    pub const fn is_quiet_nan(self) -> bool {
        self.is_nan() && (self.0 & F32_QUIET_BIT) != 0
    }

    /// Sets the `8086-SSE` quiet bit on a NaN bit pattern while preserving sign and payload.
    #[inline(always)]
    pub const fn quieted(self) -> Self {
        Self(self.0 | F32_QUIET_BIT)
    }
}

/// Raw IEEE-754 binary64 bit pattern.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Default)]
#[repr(transparent)]
pub struct F64Bits(pub u64);

impl F64Bits {
    /// Positive zero (`+0.0f64`).
    pub const POS_ZERO: Self = Self(0x0000_0000_0000_0000);
    /// Negative zero (`-0.0f64`).
    pub const NEG_ZERO: Self = Self(0x8000_0000_0000_0000);
    /// Positive infinity (`+inf`).
    pub const POS_INF: Self = Self(0x7FF0_0000_0000_0000);
    /// Negative infinity (`-inf`).
    pub const NEG_INF: Self = Self(0xFFF0_0000_0000_0000);
    /// SoftFloat `8086-SSE` default quiet NaN (`0xFFF8_0000_0000_0000`).
    pub const DEFAULT_NAN: Self = Self(DEFAULT_NAN_F64);

    /// Wraps a raw `u64` bit pattern.
    #[inline(always)]
    pub const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    /// Returns the underlying raw `u64` bit pattern.
    #[inline(always)]
    pub const fn to_bits(self) -> u64 {
        self.0
    }

    /// Returns `true` if the sign bit (bit 63) is set.
    #[inline(always)]
    pub const fn sign_bit(self) -> bool {
        (self.0 >> 63) != 0
    }

    /// Returns the raw 11-bit biased exponent field.
    #[inline(always)]
    pub const fn exponent(self) -> u64 {
        (self.0 >> 52) & 0x7FF
    }

    /// Returns the raw 52-bit significand (fraction) field.
    #[inline(always)]
    pub const fn fraction(self) -> u64 {
        self.0 & 0x000F_FFFF_FFFF_FFFF
    }

    /// Returns `true` if this bit pattern represents `+0.0` or `-0.0`.
    #[inline(always)]
    pub const fn is_zero(self) -> bool {
        (self.0 & 0x7FFF_FFFF_FFFF_FFFF) == 0
    }

    /// Returns `true` if this bit pattern represents `+inf` or `-inf`.
    #[inline(always)]
    pub const fn is_infinite(self) -> bool {
        (self.0 & 0x7FFF_FFFF_FFFF_FFFF) == 0x7FF0_0000_0000_0000
    }

    /// Returns `true` if this bit pattern represents any NaN (quiet or signaling).
    #[inline(always)]
    pub const fn is_nan(self) -> bool {
        (self.0 & 0x7FFF_FFFF_FFFF_FFFF) > 0x7FF0_0000_0000_0000
    }

    /// Returns `true` if this bit pattern represents a signaling NaN (IEEE-754-2008 / `8086-SSE`).
    #[inline(always)]
    pub const fn is_signaling_nan(self) -> bool {
        self.is_nan() && (self.0 & F64_QUIET_BIT) == 0
    }

    /// Returns `true` if this bit pattern represents a quiet NaN.
    #[inline(always)]
    pub const fn is_quiet_nan(self) -> bool {
        self.is_nan() && (self.0 & F64_QUIET_BIT) != 0
    }

    /// Sets the `8086-SSE` quiet bit on a NaN bit pattern while preserving sign and payload.
    #[inline(always)]
    pub const fn quieted(self) -> Self {
        Self(self.0 | F64_QUIET_BIT)
    }
}

/// Raw IEEE-754 binary128 bit pattern stored in little-endian `[low, high]` word order,
/// matching Berkeley SoftFloat's `struct float128_t { uint64_t v[2]; }` on little-endian targets.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Default)]
#[repr(transparent)]
pub struct F128Bits(pub [u64; 2]);

impl F128Bits {
    /// Positive zero (`+0.0f128`).
    pub const POS_ZERO: Self = Self([0, 0]);
    /// Negative zero (`-0.0f128`).
    pub const NEG_ZERO: Self = Self([0, 0x8000_0000_0000_0000]);
    /// Positive infinity (`+inf`).
    pub const POS_INF: Self = Self([0, 0x7FFF_0000_0000_0000]);
    /// Negative infinity (`-inf`).
    pub const NEG_INF: Self = Self([0, 0xFFFF_0000_0000_0000]);
    /// SoftFloat `8086-SSE` default quiet NaN (`[0, 0xFFFF_8000_0000_0000]`).
    pub const DEFAULT_NAN: Self = Self(DEFAULT_NAN_F128);

    /// Constructs a binary128 value from its `(low, high)` 64-bit words.
    #[inline(always)]
    pub const fn from_lo_hi(lo: u64, hi: u64) -> Self {
        Self([lo, hi])
    }

    /// Constructs a binary128 value from a single `u128` bit pattern.
    #[inline(always)]
    pub const fn from_u128(bits: u128) -> Self {
        Self([bits as u64, (bits >> 64) as u64])
    }

    /// Converts this binary128 bit pattern into a single `u128`.
    #[inline(always)]
    pub const fn to_u128(self) -> u128 {
        (self.0[0] as u128) | ((self.0[1] as u128) << 64)
    }

    /// Returns the lower 64 bits (`v[0]`).
    #[inline(always)]
    pub const fn lo(self) -> u64 {
        self.0[0]
    }

    /// Returns the upper 64 bits (`v[1]`, containing sign, 15-bit exponent, and upper 48 fraction bits).
    #[inline(always)]
    pub const fn hi(self) -> u64 {
        self.0[1]
    }

    /// Returns `true` if the sign bit (bit 63 of the high word) is set.
    #[inline(always)]
    pub const fn sign_bit(self) -> bool {
        (self.0[1] >> 63) != 0
    }

    /// Returns the raw 15-bit biased exponent field.
    #[inline(always)]
    pub const fn exponent(self) -> u32 {
        ((self.0[1] >> 48) & 0x7FFF) as u32
    }

    /// Returns the raw 112-bit significand (fraction) field.
    #[inline(always)]
    pub const fn fraction(self) -> u128 {
        ((self.0[1] & 0x0000_FFFF_FFFF_FFFF) as u128) << 64 | (self.0[0] as u128)
    }

    /// Returns `true` if this bit pattern represents `+0.0` or `-0.0`.
    #[inline(always)]
    pub const fn is_zero(self) -> bool {
        ((self.0[1] & 0x7FFF_FFFF_FFFF_FFFF) | self.0[0]) == 0
    }

    /// Returns `true` if this bit pattern represents `+inf` or `-inf`.
    #[inline(always)]
    pub const fn is_infinite(self) -> bool {
        (self.0[1] & 0x7FFF_FFFF_FFFF_FFFF) == 0x7FFF_0000_0000_0000 && self.0[0] == 0
    }

    /// Returns `true` if this bit pattern represents any binary128 NaN (quiet or signaling).
    #[inline(always)]
    pub const fn is_nan(self) -> bool {
        let abs_hi = self.0[1] & 0x7FFF_FFFF_FFFF_FFFF;
        abs_hi > 0x7FFF_0000_0000_0000 || (abs_hi == 0x7FFF_0000_0000_0000 && self.0[0] != 0)
    }

    /// Returns `true` if this bit pattern represents a signaling binary128 NaN.
    #[inline(always)]
    pub const fn is_signaling_nan(self) -> bool {
        self.is_nan() && (self.0[1] & F128_HI_QUIET_BIT) == 0
    }

    /// Returns `true` if this bit pattern represents a quiet binary128 NaN.
    #[inline(always)]
    pub const fn is_quiet_nan(self) -> bool {
        self.is_nan() && (self.0[1] & F128_HI_QUIET_BIT) != 0
    }

    /// Sets the `8086-SSE` quiet bit on a binary128 NaN while preserving sign and payload.
    #[inline(always)]
    pub const fn quieted(self) -> Self {
        Self([self.0[0], self.0[1] | F128_HI_QUIET_BIT])
    }

    /// Flips the sign bit (exact bitwise negation matching `__negtf2`).
    #[inline(always)]
    pub const fn neg(self) -> Self {
        Self([self.0[0], self.0[1] ^ 0x8000_0000_0000_0000])
    }
}

/// Right-shifts `a` by `dist`, OR-ing any shifted-out nonzero bits into bit 0.
#[inline(always)]
pub(crate) const fn shift_right_jam_u32(a: u32, dist: u32) -> u32 {
    if dist == 0 {
        a
    } else if dist < 32 {
        (a >> dist) | (((a << (32 - dist)) != 0) as u32)
    } else {
        (a != 0) as u32
    }
}

/// Right-shifts `a` by `dist`, OR-ing any shifted-out nonzero bits into bit 0.
#[inline(always)]
pub(crate) const fn shift_right_jam_u64(a: u64, dist: u32) -> u64 {
    if dist == 0 {
        a
    } else if dist < 64 {
        (a >> dist) | (((a << (64 - dist)) != 0) as u64)
    } else {
        (a != 0) as u64
    }
}

/// Right-shifts `a` by `dist`, OR-ing any shifted-out nonzero bits into bit 0.
#[inline(always)]
pub(crate) const fn shift_right_jam_u128(a: u128, dist: u32) -> u128 {
    if dist == 0 {
        a
    } else if dist < 128 {
        (a >> dist) | (((a << (128 - dist)) != 0) as u128)
    } else {
        (a != 0) as u128
    }
}

/// Right-shifts `a` by `dist` into bits `..=1` (keeping bit 0 strictly 0) and returns
/// `(shifted_even, dropped_nonzero)` for exact add/sub sticky-bit borrow math.
#[inline(always)]
pub(crate) const fn shift_right_even_sticky_u32(a: u32, dist: u32) -> (u32, bool) {
    if dist == 0 {
        (a & !1, (a & 1) != 0)
    } else if dist < 32 {
        let shifted = a >> dist;
        let dropped = ((a << (32 - dist)) | (shifted & 1)) != 0;
        (shifted & !1, dropped)
    } else {
        (0, a != 0)
    }
}

/// Right-shifts `a` by `dist` into bits `..=1` (keeping bit 0 strictly 0) and returns
/// `(shifted_even, dropped_nonzero)` for exact add/sub sticky-bit borrow math.
#[inline(always)]
pub(crate) const fn shift_right_even_sticky_u64(a: u64, dist: u32) -> (u64, bool) {
    if dist == 0 {
        (a & !1, (a & 1) != 0)
    } else if dist < 64 {
        let shifted = a >> dist;
        let dropped = ((a << (64 - dist)) | (shifted & 1)) != 0;
        (shifted & !1, dropped)
    } else {
        (0, a != 0)
    }
}

/// Right-shifts `a` by `dist` into bits `..=1` (keeping bit 0 strictly 0) and returns
/// `(shifted_even, dropped_nonzero)` for exact binary128 add/sub sticky-bit borrow math.
#[inline(always)]
pub(crate) const fn shift_right_even_sticky_u128(a: u128, dist: u32) -> (u128, bool) {
    if dist == 0 {
        (a & !1, (a & 1) != 0)
    } else if dist < 128 {
        let shifted = a >> dist;
        let dropped = ((a << (128 - dist)) | (shifted & 1)) != 0;
        (shifted & !1, dropped)
    } else {
        (0, a != 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_nan_constants_match_8086_sse() {
        assert_eq!(DEFAULT_NAN_F32, 0xFFC0_0000);
        assert!(F32Bits::DEFAULT_NAN.is_nan());
        assert!(F32Bits::DEFAULT_NAN.is_quiet_nan());
        assert!(!F32Bits::DEFAULT_NAN.is_signaling_nan());
        assert!(F32Bits::DEFAULT_NAN.sign_bit());

        assert_eq!(DEFAULT_NAN_F64, 0xFFF8_0000_0000_0000);
        assert!(F64Bits::DEFAULT_NAN.is_nan());
        assert!(F64Bits::DEFAULT_NAN.is_quiet_nan());
        assert!(!F64Bits::DEFAULT_NAN.is_signaling_nan());
        assert!(F64Bits::DEFAULT_NAN.sign_bit());

        assert_eq!(DEFAULT_NAN_F128, [0, 0xFFFF_8000_0000_0000]);
        assert!(F128Bits::DEFAULT_NAN.is_nan());
        assert!(F128Bits::DEFAULT_NAN.is_quiet_nan());
        assert!(!F128Bits::DEFAULT_NAN.is_signaling_nan());
        assert!(F128Bits::DEFAULT_NAN.sign_bit());
    }

    #[test]
    fn f128_nan_classification_and_negation() {
        let pos_inf = F128Bits::from_lo_hi(0, 0x7FFF_0000_0000_0000);
        assert!(!pos_inf.is_nan());
        assert!(pos_inf.is_infinite());

        let snan_lo = F128Bits::from_lo_hi(1, 0x7FFF_0000_0000_0000);
        assert!(snan_lo.is_nan());
        assert!(snan_lo.is_signaling_nan());
        assert!(!snan_lo.is_quiet_nan());

        let neg_snan = snan_lo.neg();
        assert_eq!(neg_snan.lo(), 1);
        assert_eq!(neg_snan.hi(), 0xFFFF_0000_0000_0000);
        assert!(neg_snan.is_signaling_nan());
    }
}
