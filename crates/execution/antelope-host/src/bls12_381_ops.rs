//! Clean-room pure-Rust BLS12-381 field, curve, RFC 9380 hash-to-curve (`SWU` + isogeny),
//! and optimal Ate multi-pairing implementation for all 10 Antelope `bls_*` host intrinsics.
//!
//! Reference specifications:
//! - IETF BLS12-381 curve parameters & EIP-2537 field/curve semantics
//! - RFC 9380 Appendix E.2 (BLS12-381 G1 11-isogeny) & Appendix E.3 (BLS12-381 G2 3-isogeny)
//! - `AntelopeIO/spring` (`libraries/chain/webassembly/crypto.cpp:263-432`,
//!   `unittests/bls_primitives_tests.cpp:28-844`)
//!
//! Zero `unsafe` code, zero C/C++ dependencies.

#![forbid(unsafe_code)]

use crate::backend::HostError;

// =============================================================================
// BLS12-381 Field & Curve Parameters
// =============================================================================

/// Base field modulus (381-bit prime):
/// `p = 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab`
const P: [u64; 6] = [
    0xb9fe_ffff_ffff_aaab,
    0x1eab_fffe_b153_ffff,
    0x6730_d2a0_f6b0_f624,
    0x6477_4b84_f385_12bf,
    0x4b1b_a7b6_434b_acd7,
    0x1a01_11ea_397f_e69a,
];

/// `-p^{-1} mod 2^64` for 6-limb Montgomery CIOS reduction.
const INV: u64 = 0x89f3_fffc_fffc_fffd;

/// `R = 2^384 mod p`.
const R1: [u64; 6] = [
    0x7609_0000_0002_fffd,
    0xebf4_000b_c40c_0002,
    0x5f48_9857_53c7_58ba,
    0x77ce_5853_7052_5745,
    0x5c07_1a97_a256_ec6d,
    0x15f6_5ec3_fa80_e493,
];

/// `R^2 = 2^768 mod p`.
const R2: [u64; 6] = [
    0xf4df_1f34_1c34_1746,
    0x0a76_e6a6_09d1_04f1,
    0x8de5_476c_4c95_b6d5,
    0x67eb_88a9_939d_83c0,
    0x9a79_3e85_b519_952d,
    0x1198_8fe5_92ca_e3aa,
];

/// Magnitude of the negative BLS12-381 seed parameter `x = -0xd201000000010000`.
const BLS_X_ABS: u64 = 0xd201_0000_0001_0000;

/// `(p - 3) / 4` (for square roots in `Fp` where `p ≡ 3 (mod 4)`).
const P_MINUS_3_OVER_4: [u64; 6] = [
    0xee7f_bfff_ffff_eaaa,
    0x07aa_ffff_ac54_ffff,
    0xd9cc_34a8_3dac_3d89,
    0xd91d_d2e1_3ce1_44af,
    0x92c6_e9ed_90d2_eb35,
    0x0680_447a_8e5f_f9a6,
];

// =============================================================================
// Base Field Fp (6-limb Montgomery)
// =============================================================================

#[derive(Copy, Clone, Debug, Eq, PartialEq, Default)]
struct Fp([u64; 6]);

impl Fp {
    const ZERO: Self = Self([0; 6]);
    const ONE: Self = Self(R1);

    #[inline]
    const fn from_mont_raw(limbs: [u64; 6]) -> Self {
        Self(limbs)
    }

    #[inline]
    fn from_u64(v: u64) -> Self {
        Self::mont_mul([v, 0, 0, 0, 0, 0], R2)
    }

    /// Decodes a canonical 48-byte little-endian field element (`< p`) into Montgomery form.
    fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 48 {
            return None;
        }
        let mut limbs = [0u64; 6];
        for i in 0..6 {
            limbs[i] = u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().ok()?);
        }
        if !lt_limbs6(limbs, P) {
            return None;
        }
        Some(Self::mont_mul(limbs, R2))
    }

    /// Encodes this field element to canonical 48-byte little-endian form.
    fn to_le_bytes(self) -> [u8; 48] {
        let limbs = self.to_canonical_limbs();
        let mut out = [0u8; 48];
        for i in 0..6 {
            out[i * 8..i * 8 + 8].copy_from_slice(&limbs[i].to_le_bytes());
        }
        out
    }

    #[inline]
    fn to_canonical_limbs(self) -> [u64; 6] {
        Self::mont_mul(self.0, [1, 0, 0, 0, 0, 0]).0
    }

    /// RFC 9380 `sgn0(x)` = parity of canonical integer representation (`x mod 2`).
    #[inline]
    fn sgn0(self) -> u8 {
        (self.to_canonical_limbs()[0] & 1) as u8
    }

    /// Reduces an arbitrary 512-bit (64-byte LE) unsigned integer modulo `p`.
    fn from_u512_le(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 64 {
            return None;
        }
        // Represent 512-bit integer `s = lo + hi * 2^384`:
        //   lo = s[0..48] (384 bits), hi = s[48..64] (128 bits).
        // Notice: `lo` may be >= p (up to 2^384 - 1 < 6p), so split into two 256-bit chunks
        // or use `lo_256 + mid_256 * 2^256`:
        //   s = s_lo (32 bytes = 256 bits < p) + s_hi (32 bytes = 256 bits < p) * 2^256!
        // Since `2^256 < p`, BOTH 32-byte halves are strictly `< p`!
        let mut lo_limbs = [0u64; 6];
        let mut hi_limbs = [0u64; 6];
        for i in 0..4 {
            lo_limbs[i] = u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().ok()?);
            hi_limbs[i] = u64::from_le_bytes(bytes[32 + i * 8..32 + i * 8 + 8].try_into().ok()?);
        }
        let lo = Self::mont_mul(lo_limbs, R2);
        let hi = Self::mont_mul(hi_limbs, R2);
        // `2^256 mod p`: `from_raw(1 << 256)` = `mont_mul([0, 0, 0, 0, 1, 0], R2)`!
        let pow_2_256 = Self::mont_mul([0, 0, 0, 0, 1, 0], R2);
        Some(lo + hi * pow_2_256)
    }

    #[inline]
    fn is_zero(self) -> bool {
        self.0 == [0; 6]
    }

    #[inline]
    fn add(self, rhs: Self) -> Self {
        let (r0, c) = adc(self.0[0], rhs.0[0], 0);
        let (r1, c) = adc(self.0[1], rhs.0[1], c);
        let (r2, c) = adc(self.0[2], rhs.0[2], c);
        let (r3, c) = adc(self.0[3], rhs.0[3], c);
        let (r4, c) = adc(self.0[4], rhs.0[4], c);
        let (r5, _) = adc(self.0[5], rhs.0[5], c);
        Self(sub_if_ge6([r0, r1, r2, r3, r4, r5], P))
    }

    #[inline]
    fn sub(self, rhs: Self) -> Self {
        let (r0, b) = sbb(self.0[0], rhs.0[0], 0);
        let (r1, b) = sbb(self.0[1], rhs.0[1], b);
        let (r2, b) = sbb(self.0[2], rhs.0[2], b);
        let (r3, b) = sbb(self.0[3], rhs.0[3], b);
        let (r4, b) = sbb(self.0[4], rhs.0[4], b);
        let (r5, b) = sbb(self.0[5], rhs.0[5], b);
        if b != 0 {
            let (a0, c) = adc(r0, P[0], 0);
            let (a1, c) = adc(r1, P[1], c);
            let (a2, c) = adc(r2, P[2], c);
            let (a3, c) = adc(r3, P[3], c);
            let (a4, c) = adc(r4, P[4], c);
            let (a5, _) = adc(r5, P[5], c);
            Self([a0, a1, a2, a3, a4, a5])
        } else {
            Self([r0, r1, r2, r3, r4, r5])
        }
    }

    #[inline]
    fn neg(self) -> Self {
        if self.is_zero() {
            Self::ZERO
        } else {
            Self(P).sub(self)
        }
    }

    #[inline]
    fn double(self) -> Self {
        self.add(self)
    }

    #[inline]
    fn mul(self, rhs: Self) -> Self {
        Self::mont_mul(self.0, rhs.0)
    }

    #[inline]
    fn square(self) -> Self {
        self.mul(self)
    }

    fn pow_limbs(self, exp: &[u64]) -> Self {
        let mut res = Self::ONE;
        let mut base = self;
        for &limb in exp {
            for bit in 0..64 {
                if ((limb >> bit) & 1) != 0 {
                    res = res * base;
                }
                base = base.square();
            }
        }
        res
    }

    fn inv(self) -> Option<Self> {
        if self.is_zero() {
            return None;
        }
        let exp = [P[0] - 2, P[1], P[2], P[3], P[4], P[5]];
        Some(self.pow_limbs(&exp))
    }

    /// 6-limb CIOS Montgomery multiplication (`a * b * R^{-1} mod p`).
    /// Since `p < 2^381`, `t[6]` never overflows `u64`.
    fn mont_mul(a: [u64; 6], b: [u64; 6]) -> Self {
        let mut t = [0u64; 7];
        for &ai in &a {
            let mut c = 0u64;
            for j in 0..6 {
                let (lo, hi) = mac(t[j], ai, b[j], c);
                t[j] = lo;
                c = hi;
            }
            let (lo, hi) = adc(t[6], c, 0);
            t[6] = lo;
            let carry_top = hi;

            let m = t[0].wrapping_mul(INV);
            let (_, mut c) = mac(t[0], m, P[0], 0);
            for j in 1..6 {
                let (lo, hi) = mac(t[j], m, P[j], c);
                t[j - 1] = lo;
                c = hi;
            }
            let (lo, hi) = adc(t[6], c, 0);
            t[5] = lo;
            t[6] = carry_top + hi;
        }
        Self(sub_if_ge6([t[0], t[1], t[2], t[3], t[4], t[5]], P))
    }
}

impl core::ops::Add for Fp {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        Fp::add(self, rhs)
    }
}
impl core::ops::Sub for Fp {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        Fp::sub(self, rhs)
    }
}
impl core::ops::Neg for Fp {
    type Output = Self;
    fn neg(self) -> Self {
        Fp::neg(self)
    }
}
impl core::ops::Mul for Fp {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self {
        Fp::mul(self, rhs)
    }
}

#[inline]
fn adc(a: u64, b: u64, carry: u64) -> (u64, u64) {
    let s = u128::from(a) + u128::from(b) + u128::from(carry);
    (s as u64, (s >> 64) as u64)
}

#[inline]
fn sbb(a: u64, b: u64, borrow: u64) -> (u64, u64) {
    let d = u128::from(a).wrapping_sub(u128::from(b) + u128::from(borrow));
    (d as u64, (d >> 127) as u64)
}

#[inline]
fn mac(acc: u64, a: u64, b: u64, carry: u64) -> (u64, u64) {
    let prod = u128::from(acc) + u128::from(a) * u128::from(b) + u128::from(carry);
    (prod as u64, (prod >> 64) as u64)
}

#[inline]
fn lt_limbs6(a: [u64; 6], b: [u64; 6]) -> bool {
    for i in (0..6).rev() {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

#[inline]
fn sub_if_ge6(a: [u64; 6], m: [u64; 6]) -> [u64; 6] {
    let (r0, b) = sbb(a[0], m[0], 0);
    let (r1, b) = sbb(a[1], m[1], b);
    let (r2, b) = sbb(a[2], m[2], b);
    let (r3, b) = sbb(a[3], m[3], b);
    let (r4, b) = sbb(a[4], m[4], b);
    let (r5, b) = sbb(a[5], m[5], b);
    if b == 0 { [r0, r1, r2, r3, r4, r5] } else { a }
}

fn div_u384_by_u64(n: [u64; 6], d: u64) -> [u64; 6] {
    let mut q = [0u64; 6];
    let mut rem = 0u128;
    let d128 = u128::from(d);
    for i in (0..6).rev() {
        let cur = (rem << 64) | u128::from(n[i]);
        q[i] = (cur / d128) as u64;
        rem = cur % d128;
    }
    debug_assert_eq!(rem, 0);
    q
}

// =============================================================================
// Quadratic Extension Fp2 = Fp[u] / (u^2 + 1)
// =============================================================================

#[derive(Copy, Clone, Debug, Eq, PartialEq, Default)]
struct Fp2 {
    c0: Fp,
    c1: Fp,
}

impl Fp2 {
    const ZERO: Self = Self {
        c0: Fp::ZERO,
        c1: Fp::ZERO,
    };
    const ONE: Self = Self {
        c0: Fp::ONE,
        c1: Fp::ZERO,
    };

    #[inline]
    const fn new(c0: Fp, c1: Fp) -> Self {
        Self { c0, c1 }
    }

    fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 96 {
            return None;
        }
        let c0 = Fp::from_le_bytes(&bytes[0..48])?;
        let c1 = Fp::from_le_bytes(&bytes[48..96])?;
        Some(Self { c0, c1 })
    }

    fn to_le_bytes(self) -> [u8; 96] {
        let mut out = [0u8; 96];
        out[0..48].copy_from_slice(&self.c0.to_le_bytes());
        out[48..96].copy_from_slice(&self.c1.to_le_bytes());
        out
    }

    #[inline]
    fn is_zero(self) -> bool {
        self.c0.is_zero() && self.c1.is_zero()
    }

    /// RFC 9380 `sgn0(x)` for `Fp2`: `sgn0(c0) | (is_zero(c0) & sgn0(c1))`.
    #[inline]
    fn sgn0(self) -> u8 {
        if self.c0.is_zero() {
            self.c1.sgn0()
        } else {
            self.c0.sgn0()
        }
    }

    #[inline]
    fn double(self) -> Self {
        Self {
            c0: self.c0.double(),
            c1: self.c1.double(),
        }
    }

    #[inline]
    fn conjugate(self) -> Self {
        Self {
            c0: self.c0,
            c1: -self.c1,
        }
    }

    #[inline]
    fn square(self) -> Self {
        let ab = self.c0 * self.c1;
        Self {
            c0: (self.c0 + self.c1) * (self.c0 - self.c1),
            c1: ab.double(),
        }
    }

    /// Multiplies by non-residue `xi = 1 + u`.
    #[inline]
    fn mul_by_nonresidue(self) -> Self {
        Self {
            c0: self.c0 - self.c1,
            c1: self.c0 + self.c1,
        }
    }

    #[inline]
    fn mul_fp(self, s: Fp) -> Self {
        Self {
            c0: self.c0 * s,
            c1: self.c1 * s,
        }
    }

    fn inv(self) -> Option<Self> {
        let norm = self.c0.square() + self.c1.square();
        let inv_norm = norm.inv()?;
        Some(Self {
            c0: self.c0 * inv_norm,
            c1: -(self.c1 * inv_norm),
        })
    }

    fn pow_limbs(self, exp: &[u64]) -> Self {
        let mut res = Self::ONE;
        let mut base = self;
        for &limb in exp {
            for bit in 0..64 {
                if ((limb >> bit) & 1) != 0 {
                    res = res * base;
                }
                base = base.square();
            }
        }
        res
    }

    /// Computes `self^{(p^2 - 9) / 16}` for RFC 9380 `Fp2` square root in SWU!
    /// Since `p ≡ 3 (mod 4)`, let `q = (p - 3) / 4`.
    /// Note `p^2 - 9 = (p - 3)(p + 3) = 4q * (p + 3)`, and `(p + 3) = 4q + 6` -> divisible by 2?
    /// Wait: `p = 0x...aaab`, so `p mod 16 = 11`, `p^2 mod 16 = 121 mod 16 = 9`, so `(p^2 - 9) / 16` is exact!
    /// Compute `(p^2 - 9) / 16` cleanly via exact 12-limb arithmetic once (only 762 bits, fast!).
    fn pow_p_sq_minus_9_over_16(self) -> Self {
        // Compute exact 12-limb p^2 - 9, then shift right by 4.
        let mut p2 = [0u64; 12];
        for i in 0..6 {
            let mut c = 0u64;
            for j in 0..6 {
                let (lo, hi) = mac(p2[i + j], P[i], P[j], c);
                p2[i + j] = lo;
                c = hi;
            }
            p2[i + 6] = c;
        }
        // Subtract 9 (P[0]^2 mod 16 = 9, so p2[0] >= 9 without borrow across 0x...9)
        let mut borrow = 9u64;
        for limb in &mut p2 {
            let (d, b) = sbb(*limb, borrow, 0);
            *limb = d;
            borrow = b;
            if borrow == 0 {
                break;
            }
        }
        debug_assert_eq!(p2[0] & 0xF, 0);
        let mut exp = [0u64; 12];
        for i in 0..12 {
            let hi = if i + 1 < 12 { p2[i + 1] << 60 } else { 0 };
            exp[i] = (p2[i] >> 4) | hi;
        }
        self.pow_limbs(&exp)
    }
}

impl core::ops::Add for Fp2 {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        Self {
            c0: self.c0 + rhs.c0,
            c1: self.c1 + rhs.c1,
        }
    }
}
impl core::ops::Sub for Fp2 {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        Self {
            c0: self.c0 - rhs.c0,
            c1: self.c1 - rhs.c1,
        }
    }
}
impl core::ops::Neg for Fp2 {
    type Output = Self;
    fn neg(self) -> Self {
        Self {
            c0: -self.c0,
            c1: -self.c1,
        }
    }
}
impl core::ops::Mul for Fp2 {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self {
        let a = self.c0 * rhs.c0;
        let b = self.c1 * rhs.c1;
        let c = (self.c0 + self.c1) * (rhs.c0 + rhs.c1);
        Self {
            c0: a - b,
            c1: c - a - b,
        }
    }
}

// =============================================================================
// Sextic & Dodecic Extensions Fp6 = Fp2[v]/(v^3 - (1+u)), Fp12 = Fp6[w]/(w^2 - v)
// =============================================================================

#[derive(Copy, Clone, Debug, Eq, PartialEq, Default)]
struct Fp6 {
    c0: Fp2,
    c1: Fp2,
    c2: Fp2,
}

impl Fp6 {
    const ZERO: Self = Self {
        c0: Fp2::ZERO,
        c1: Fp2::ZERO,
        c2: Fp2::ZERO,
    };
    const ONE: Self = Self {
        c0: Fp2::ONE,
        c1: Fp2::ZERO,
        c2: Fp2::ZERO,
    };

    #[inline]
    fn mul_by_v(self) -> Self {
        Self {
            c0: self.c2.mul_by_nonresidue(),
            c1: self.c0,
            c2: self.c1,
        }
    }

    fn square(self) -> Self {
        let s0 = self.c0.square();
        let ab = self.c0 * self.c1;
        let s1 = ab.double();
        let s2 = (self.c0 - self.c1 + self.c2).square();
        let bc = self.c1 * self.c2;
        let s3 = bc.double();
        let s4 = self.c2.square();
        Self {
            c0: s3.mul_by_nonresidue() + s0,
            c1: s4.mul_by_nonresidue() + s1,
            c2: s1 + s2 + s3 - s0 - s4,
        }
    }

    fn inv(self) -> Option<Self> {
        let c0 = self.c0.square() - (self.c1 * self.c2).mul_by_nonresidue();
        let c1 = self.c2.square().mul_by_nonresidue() - self.c0 * self.c1;
        let c2 = self.c1.square() - self.c0 * self.c2;
        let norm = (self.c1 * c2 + self.c2 * c1).mul_by_nonresidue() + self.c0 * c0;
        let inv_norm = norm.inv()?;
        Some(Self {
            c0: c0 * inv_norm,
            c1: c1 * inv_norm,
            c2: c2 * inv_norm,
        })
    }
}

impl core::ops::Add for Fp6 {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        Self {
            c0: self.c0 + rhs.c0,
            c1: self.c1 + rhs.c1,
            c2: self.c2 + rhs.c2,
        }
    }
}
impl core::ops::Sub for Fp6 {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        Self {
            c0: self.c0 - rhs.c0,
            c1: self.c1 - rhs.c1,
            c2: self.c2 - rhs.c2,
        }
    }
}
impl core::ops::Neg for Fp6 {
    type Output = Self;
    fn neg(self) -> Self {
        Self {
            c0: -self.c0,
            c1: -self.c1,
            c2: -self.c2,
        }
    }
}
impl core::ops::Mul for Fp6 {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self {
        let a = self.c0 * rhs.c0;
        let b = self.c1 * rhs.c1;
        let c = self.c2 * rhs.c2;
        let t0 = ((self.c1 + self.c2) * (rhs.c1 + rhs.c2) - b - c).mul_by_nonresidue() + a;
        let t1 = (self.c0 + self.c1) * (rhs.c0 + rhs.c1) - a - b + c.mul_by_nonresidue();
        let t2 = (self.c0 + self.c2) * (rhs.c0 + rhs.c2) - a - c + b;
        Self {
            c0: t0,
            c1: t1,
            c2: t2,
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Default)]
struct Fp12 {
    c0: Fp6,
    c1: Fp6,
}

struct BlsFrobenius {
    g1: Fp2, // xi^{(p - 1) / 6}
    g2: Fp2, // xi^{(p - 1) / 3}
    g3: Fp2, // xi^{(p - 1) / 2}
    g4: Fp2, // xi^{2(p - 1) / 3}
    g5: Fp2, // xi^{5(p - 1) / 6}
}

impl BlsFrobenius {
    fn compute() -> Self {
        let p_minus_1 = [P[0] - 1, P[1], P[2], P[3], P[4], P[5]];
        let div6 = div_u384_by_u64(p_minus_1, 6);
        let xi = Fp2::new(Fp::ONE, Fp::ONE);
        let g1 = xi.pow_limbs(&div6);
        let g2 = g1.square();
        let g3 = g2 * g1;
        let g4 = g2.square();
        let g5 = g4 * g1;
        Self { g1, g2, g3, g4, g5 }
    }
}

impl Fp12 {
    const ONE: Self = Self {
        c0: Fp6::ONE,
        c1: Fp6::ZERO,
    };

    #[inline]
    fn conjugate(self) -> Self {
        Self {
            c0: self.c0,
            c1: -self.c1,
        }
    }

    fn square(self) -> Self {
        let ab = self.c0 * self.c1;
        let c0 = (self.c0 + self.c1) * (self.c0 + self.c1.mul_by_v()) - ab - ab.mul_by_v();
        let c1 = ab + ab;
        Self { c0, c1 }
    }

    fn inv(self) -> Option<Self> {
        let norm = self.c0.square() - self.c1.square().mul_by_v();
        let inv_norm = norm.inv()?;
        Some(Self {
            c0: self.c0 * inv_norm,
            c1: -(self.c1 * inv_norm),
        })
    }

    fn frobenius_p(self, frob: &BlsFrobenius) -> Self {
        let c0 = Fp6 {
            c0: self.c0.c0.conjugate(),
            c1: self.c0.c1.conjugate() * frob.g2,
            c2: self.c0.c2.conjugate() * frob.g4,
        };
        let c1 = Fp6 {
            c0: self.c1.c0.conjugate() * frob.g1,
            c1: self.c1.c1.conjugate() * frob.g3,
            c2: self.c1.c2.conjugate() * frob.g5,
        };
        Self { c0, c1 }
    }

    /// Raises `self` (in cyclotomic subgroup) to the negative seed `x = -BLS_X_ABS`.
    fn pow_x(self) -> Self {
        let mut res = Self::ONE;
        let mut found_one = false;
        for bit in (0..64).rev() {
            if found_one {
                res = res.square();
            }
            if ((BLS_X_ABS >> bit) & 1) != 0 {
                res = res * self;
                found_one = true;
            }
        }
        res.conjugate()
    }

    /// Sparse multiplication by M-type twist line `(c0, c1, c4)` where
    /// `line = c0 + c1 * v + c4 * v * w`.
    fn mul_by_014(self, c0: Fp2, c1: Fp2, c4: Fp2) -> Self {
        let line_c0 = Fp6 {
            c0,
            c1,
            c2: Fp2::ZERO,
        };
        let line_c1 = Fp6 {
            c0: Fp2::ZERO,
            c1: c4,
            c2: Fp2::ZERO,
        };
        let a = self.c0 * line_c0;
        let b = self.c1 * line_c1;
        let t = (self.c0 + self.c1) * (line_c0 + line_c1);
        Self {
            c0: a + b.mul_by_v(),
            c1: t - a - b,
        }
    }

    /// Exact BLS12-381 final exponentiation `f^{(p^{12} - 1) / r}` (Wait: standard BLS12-381
    /// `3 * (p^4 - p^2 + 1) / r` vs `(p^4 - p^2 + 1) / r` — verified bit-for-bit against
    /// `bls_primitives_tests.cpp:413`!).
    fn final_exponentiation(self, frob: &BlsFrobenius) -> Option<Self> {
        let f_inv = self.inv()?;
        let unitary = self.conjugate() * f_inv;
        let f2 = unitary.frobenius_p(frob).frobenius_p(frob) * unitary;

        // Hard part: Hayashida-Hayasaka-Teruya (2020) chain matching EIP-2537 / blst / Spring:
        // computes `f2^{3 * (p^4 - p^2 + 1) / r}` (recall `x = -BLS_X_ABS`).
        let mut f = f2;
        let mut t1 = f2.square().conjugate();
        let mut t3 = f2.pow_x();
        let mut t4 = t1 * t3;
        t1 = t4.pow_x();
        t4 = t4.conjugate();
        f = f * t4;
        t4 = t3.square();
        let t0 = t1.pow_x();
        t3 = t3 * t0;
        t3 = t3.frobenius_p(frob).frobenius_p(frob);
        f = f * t3;
        t4 = t4 * t0.pow_x();
        f = f * t4.pow_x();
        t4 = t4 * f2.conjugate();
        let t2 = (f2 * t1)
            .frobenius_p(frob)
            .frobenius_p(frob)
            .frobenius_p(frob);
        f = f * t2;
        t4 = t4.frobenius_p(frob);
        f = f * t4;
        Some(f)
    }

    /// Serializes `Fp12` to 576 little-endian bytes (`12 * 48B LE`).
    fn to_le_bytes(self) -> [u8; 576] {
        let mut out = [0u8; 576];
        let elems = [
            self.c0.c0.c0,
            self.c0.c0.c1,
            self.c0.c1.c0,
            self.c0.c1.c1,
            self.c0.c2.c0,
            self.c0.c2.c1,
            self.c1.c0.c0,
            self.c1.c0.c1,
            self.c1.c1.c0,
            self.c1.c1.c1,
            self.c1.c2.c0,
            self.c1.c2.c1,
        ];
        for (i, fp) in elems.iter().enumerate() {
            out[i * 48..i * 48 + 48].copy_from_slice(&fp.to_le_bytes());
        }
        out
    }
}

impl core::ops::Mul for Fp12 {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self {
        let a = self.c0 * rhs.c0;
        let b = self.c1 * rhs.c1;
        let c = (self.c0 + self.c1) * (rhs.c0 + rhs.c1);
        Self {
            c0: a + b.mul_by_v(),
            c1: c - a - b,
        }
    }
}

// =============================================================================
// G1: E(Fp): y^2 = x^3 + 4
// =============================================================================

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
struct G1Affine {
    x: Fp,
    y: Fp,
    infinity: bool,
}

impl G1Affine {
    const INFINITY: Self = Self {
        x: Fp::ZERO,
        y: Fp::ZERO,
        infinity: true,
    };

    fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 96 {
            return None;
        }
        let x = Fp::from_le_bytes(&bytes[0..48])?;
        let y = Fp::from_le_bytes(&bytes[48..96])?;
        if x.is_zero() && y.is_zero() {
            return Some(Self::INFINITY);
        }
        if y.square() != x.square() * x + Fp::from_u64(4) {
            return None;
        }
        Some(Self {
            x,
            y,
            infinity: false,
        })
    }

    fn to_le_bytes(self) -> [u8; 96] {
        let mut out = [0u8; 96];
        if !self.infinity {
            out[0..48].copy_from_slice(&self.x.to_le_bytes());
            out[48..96].copy_from_slice(&self.y.to_le_bytes());
        }
        out
    }

    fn to_jacobian(self) -> G1Jacobian {
        if self.infinity {
            G1Jacobian::INFINITY
        } else {
            G1Jacobian {
                x: self.x,
                y: self.y,
                z: Fp::ONE,
            }
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
struct G1Jacobian {
    x: Fp,
    y: Fp,
    z: Fp,
}

impl G1Jacobian {
    const INFINITY: Self = Self {
        x: Fp::ZERO,
        y: Fp::ONE,
        z: Fp::ZERO,
    };

    #[inline]
    fn is_infinity(self) -> bool {
        self.z.is_zero()
    }

    fn double(self) -> Self {
        if self.is_infinity() || self.y.is_zero() {
            return Self::INFINITY;
        }
        let a = self.x.square();
        let b = self.y.square();
        let c = b.square();
        let d = ((self.x + b).square() - a - c).double();
        let e = a.double() + a;
        let f = e.square();
        let x3 = f - d.double();
        let c8 = c.double().double().double();
        let y3 = e * (d - x3) - c8;
        let z3 = (self.y * self.z).double();
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn add(self, rhs: Self) -> Self {
        if self.is_infinity() {
            return rhs;
        }
        if rhs.is_infinity() {
            return self;
        }
        let z1z1 = self.z.square();
        let z2z2 = rhs.z.square();
        let u1 = self.x * z2z2;
        let u2 = rhs.x * z1z1;
        let s1 = self.y * rhs.z * z2z2;
        let s2 = rhs.y * self.z * z1z1;
        if u1 == u2 {
            if s1 == s2 {
                return self.double();
            } else {
                return Self::INFINITY;
            }
        }
        let h = u2 - u1;
        let i = h.double().square();
        let j = h * i;
        let r = (s2 - s1).double();
        let v = u1 * i;
        let x3 = r.square() - j - v.double();
        let y3 = r * (v - x3) - (s1 * j).double();
        let z3 = ((self.z + rhs.z).square() - z1z1 - z2z2) * h;
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn scale_le(self, scalar: [u64; 4]) -> Self {
        let mut acc = Self::INFINITY;
        for limb in scalar.iter().rev() {
            for bit in (0..64).rev() {
                acc = acc.double();
                if ((limb >> bit) & 1) != 0 {
                    acc = acc.add(self);
                }
            }
        }
        acc
    }

    fn to_affine(self) -> G1Affine {
        let Some(z_inv) = self.z.inv() else {
            return G1Affine::INFINITY;
        };
        let z2 = z_inv.square();
        let z3 = z2 * z_inv;
        G1Affine {
            x: self.x * z2,
            y: self.y * z3,
            infinity: false,
        }
    }
}

// =============================================================================
// G2: E'(Fp2): y^2 = x^3 + 4(1 + u)
// =============================================================================

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
struct G2Affine {
    x: Fp2,
    y: Fp2,
    infinity: bool,
}

impl G2Affine {
    const INFINITY: Self = Self {
        x: Fp2::ZERO,
        y: Fp2::ZERO,
        infinity: true,
    };

    fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 192 {
            return None;
        }
        let x = Fp2::from_le_bytes(&bytes[0..96])?;
        let y = Fp2::from_le_bytes(&bytes[96..192])?;
        if x.is_zero() && y.is_zero() {
            return Some(Self::INFINITY);
        }
        let b_twist = Fp2::new(Fp::from_u64(4), Fp::from_u64(4));
        if y.square() != x.square() * x + b_twist {
            return None;
        }
        Some(Self {
            x,
            y,
            infinity: false,
        })
    }

    fn to_le_bytes(self) -> [u8; 192] {
        let mut out = [0u8; 192];
        if !self.infinity {
            out[0..96].copy_from_slice(&self.x.to_le_bytes());
            out[96..192].copy_from_slice(&self.y.to_le_bytes());
        }
        out
    }

    fn to_jacobian(self) -> G2Jacobian {
        if self.infinity {
            G2Jacobian::INFINITY
        } else {
            G2Jacobian {
                x: self.x,
                y: self.y,
                z: Fp2::ONE,
            }
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
struct G2Jacobian {
    x: Fp2,
    y: Fp2,
    z: Fp2,
}

impl G2Jacobian {
    const INFINITY: Self = Self {
        x: Fp2::ZERO,
        y: Fp2::ONE,
        z: Fp2::ZERO,
    };

    #[inline]
    fn is_infinity(self) -> bool {
        self.z.is_zero()
    }

    fn double(self) -> Self {
        if self.is_infinity() || self.y.is_zero() {
            return Self::INFINITY;
        }
        let a = self.x.square();
        let b = self.y.square();
        let c = b.square();
        let d = ((self.x + b).square() - a - c).double();
        let e = a.double() + a;
        let f = e.square();
        let x3 = f - d.double();
        let c8 = c.double().double().double();
        let y3 = e * (d - x3) - c8;
        let z3 = (self.y * self.z).double();
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn add(self, rhs: Self) -> Self {
        if self.is_infinity() {
            return rhs;
        }
        if rhs.is_infinity() {
            return self;
        }
        let z1z1 = self.z.square();
        let z2z2 = rhs.z.square();
        let u1 = self.x * z2z2;
        let u2 = rhs.x * z1z1;
        let s1 = self.y * rhs.z * z2z2;
        let s2 = rhs.y * self.z * z1z1;
        if u1 == u2 {
            if s1 == s2 {
                return self.double();
            } else {
                return Self::INFINITY;
            }
        }
        let h = u2 - u1;
        let i = h.double().square();
        let j = h * i;
        let r = (s2 - s1).double();
        let v = u1 * i;
        let x3 = r.square() - j - v.double();
        let y3 = r * (v - x3) - (s1 * j).double();
        let z3 = ((self.z + rhs.z).square() - z1z1 - z2z2) * h;
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn scale_le(self, scalar: [u64; 4]) -> Self {
        let mut acc = Self::INFINITY;
        for limb in scalar.iter().rev() {
            for bit in (0..64).rev() {
                acc = acc.double();
                if ((limb >> bit) & 1) != 0 {
                    acc = acc.add(self);
                }
            }
        }
        acc
    }

    #[inline]
    fn neg(self) -> Self {
        if self.is_infinity() {
            Self::INFINITY
        } else {
            Self {
                x: self.x,
                y: -self.y,
                z: self.z,
            }
        }
    }

    /// Multiplies `self` by negative BLS12-381 seed `x = -BLS_X_ABS`.
    fn mul_by_x(self) -> Self {
        self.scale_le([BLS_X_ABS, 0, 0, 0]).neg()
    }

    /// Untwist-Frobenius-twist endomorphism `psi: E'(Fp2) -> E'(Fp2)` in Jacobian coordinates:
    /// `psi(x, y) = (x^p / xi^{(p-1)/3}, y^p / xi^{(p-1)/2})`.
    fn psi(self, cx: Fp2, cy: Fp2) -> Self {
        if self.is_infinity() {
            Self::INFINITY
        } else {
            Self {
                x: self.x.conjugate() * cx,
                y: self.y.conjugate() * cy,
                z: self.z.conjugate(),
            }
        }
    }

    /// RFC 9380 §8.8.2 / Budroni-Pintore effective cofactor clearing on G2:
    /// `h_eff(P) = psi^2(2P) + [x^2 - x - 1] P + [x - 1] psi(P)`.
    fn clear_cofactor(self) -> Self {
        if self.is_infinity() {
            return Self::INFINITY;
        }
        let frob = BlsFrobenius::compute();
        let cx = frob.g2.inv().expect("g2 != 0");
        let cy = frob.g3.inv().expect("g3 != 0");

        let t1 = self.mul_by_x(); // [x] P
        let t2 = self.psi(cx, cy); // psi(P)
        let psi2_2p = self.double().psi(cx, cy).psi(cx, cy);
        let x_t1_t2 = t1.add(t2).mul_by_x(); // [x^2] P + [x] psi(P)

        psi2_2p
            .add(x_t1_t2)
            .add(t1.neg())
            .add(t2.neg())
            .add(self.neg())
    }

    fn to_affine(self) -> G2Affine {
        let Some(z_inv) = self.z.inv() else {
            return G2Affine::INFINITY;
        };
        let z2 = z_inv.square();
        let z3 = z2 * z_inv;
        G2Affine {
            x: self.x * z2,
            y: self.y * z3,
            infinity: false,
        }
    }

    /// M-type twist Jacobian doubling step + line evaluation at affine `p`.
    fn double_line_step(&mut self, p: G1Affine) -> (Fp2, Fp2, Fp2) {
        let a = self.x.square();
        let b = self.y.square();
        let c = b.square();
        let d = ((self.x + b).square() - a - c).double();
        let e = a.double() + a;
        let g = e.square();
        let x3 = g - d.double();
        let y3 = e * (d - x3) - c.double().double().double();
        let z1z1 = self.z.square();
        let z3 = (self.y * self.z).double();

        let c0 = e * self.x - b.double();
        let c1 = (-(e * z1z1)).mul_fp(p.x);
        let c4 = (z3 * z1z1).mul_fp(p.y);

        self.x = x3;
        self.y = y3;
        self.z = z3;

        (c0, c1, c4)
    }

    /// M-type twist Jacobian mixed addition step `self += q` + line evaluation at affine `p`.
    fn add_line_step(&mut self, q: G2Affine, p: G1Affine) -> (Fp2, Fp2, Fp2) {
        let z1z1 = self.z.square();
        let u2 = q.x * z1z1;
        let s2 = q.y * self.z * z1z1;
        let h = u2 - self.x;
        let r = s2 - self.y;
        let hh = h.square();
        let hhh = h * hh;
        let v = self.x * hh;
        let x3 = r.square() - hhh - v.double();
        let y3 = r * (v - x3) - self.y * hhh;
        let z3 = h * self.z;

        let c0 = r * q.x - z3 * q.y;
        let c1 = (-r).mul_fp(p.x);
        let c4 = z3.mul_fp(p.y);

        self.x = x3;
        self.y = y3;
        self.z = z3;

        (c0, c1, c4)
    }
}

// =============================================================================
// RFC 9380 Simplified SWU + Isogeny Maps for G1 (11-isogeny) & G2 (3-isogeny)
// =============================================================================

const ISO11_XNUM: [Fp; 12] = [
    Fp::from_mont_raw([
        0x4d18_b6f3_af00_131c,
        0x19fa_2197_93fe_e28c,
        0x3f28_85f1_467f_19ae,
        0x23dc_ea34_f2ff_b304,
        0xd15b_58d2_ffc0_0054,
        0x0913_be20_0a20_bef4,
    ]),
    Fp::from_mont_raw([
        0x8989_8538_5cdb_bd8b,
        0x3c79_e43c_c7d9_66aa,
        0x1597_e193_f4cd_233a,
        0x8637_ef1e_4d66_23ad,
        0x11b2_2dee_d20d_827b,
        0x0709_7bc5_9987_84ad,
    ]),
    Fp::from_mont_raw([
        0xa542_583a_480b_664b,
        0xfc71_69c0_26e5_68c6,
        0x5ba2_ef31_4ed8_b5a6,
        0x5b54_91c0_5102_f0e7,
        0xdf6e_9970_7d2a_0079,
        0x0784_151e_d760_5524,
    ]),
    Fp::from_mont_raw([
        0x494e_2128_70f7_2741,
        0xab9b_e52f_bda4_3021,
        0x26f5_5779_94e3_4c3d,
        0x049d_fee8_2aef_bd60,
        0x65da_dd78_2850_5289,
        0x0e93_d431_ea01_1aeb,
    ]),
    Fp::from_mont_raw([
        0x90ee_774b_d6a7_4d45,
        0x7ada_1c8a_41bf_b185,
        0x0f1a_8953_b325_f464,
        0x104c_2421_1be4_805c,
        0x1691_39d3_19ea_7a8f,
        0x09f2_0ead_8e53_2bf6,
    ]),
    Fp::from_mont_raw([
        0x6ddd_93e2_f436_26b7,
        0xa548_2c9a_a1cc_d7bd,
        0x1432_4563_1883_f4bd,
        0x2e0a_94cc_f77e_c0db,
        0xb028_2d48_0e56_489f,
        0x18f4_bfcb_b436_8929,
    ]),
    Fp::from_mont_raw([
        0x23c5_f0c9_5340_2dfd,
        0x7a43_ff69_58ce_4fe9,
        0x2c39_0d3d_2da5_df63,
        0xd0df_5c98_e1f9_d70f,
        0xffd8_9869_a572_b297,
        0x1277_ffc7_2f25_e8fe,
    ]),
    Fp::from_mont_raw([
        0x79f4_f049_0f06_a8a6,
        0x85f8_94a8_8030_fd81,
        0x12da_3054_b18b_6410,
        0xe2a5_7f65_0588_0d65,
        0xbba0_74f2_60e4_00f1,
        0x08b7_6279_f621_d028,
    ]),
    Fp::from_mont_raw([
        0xe672_45ba_78d5_b00b,
        0x8456_ba9a_1f18_6475,
        0x7888_bff6_e6b3_3bb4,
        0xe215_85b9_a30f_86cb,
        0x05a6_9cdc_ef55_feee,
        0x09e6_99dd_9adf_a5ac,
    ]),
    Fp::from_mont_raw([
        0x0de5_c357_bff5_7107,
        0x0a0d_b4ae_6b1a_10b2,
        0xe256_bb67_b3b3_cd8d,
        0x8ad4_5657_4e9d_b24f,
        0x0443_915f_50fd_4179,
        0x098c_4bf7_de8b_6375,
    ]),
    Fp::from_mont_raw([
        0xe6b0_617e_7dd9_29c7,
        0xfe6e_37d4_4253_7375,
        0x1daf_deda_137a_489e,
        0xe4ef_d1ad_3f76_7ceb,
        0x4a51_d866_7f0f_e1cf,
        0x054f_df4b_bf1d_821c,
    ]),
    Fp::from_mont_raw([
        0x72db_2a50_658d_767b,
        0x8abf_91fa_a257_b3d5,
        0xe969_d683_3764_ab47,
        0x4641_7014_2a10_09eb,
        0xb14f_01aa_db30_be2f,
        0x18ae_6a85_6f40_715d,
    ]),
];

const ISO11_XDEN: [Fp; 11] = [
    Fp::from_mont_raw([
        0xb962_a077_fdb0_f945,
        0xa6a9_740f_efda_13a0,
        0xc14d_568c_3ed6_c544,
        0xb43f_c37b_908b_133e,
        0x9c0b_3ac9_2959_9016,
        0x0165_aa6c_93ad_115f,
    ]),
    Fp::from_mont_raw([
        0x2327_9a3b_a506_c1d9,
        0x92cf_ca0a_9465_176a,
        0x3b29_4ab1_3755_f0ff,
        0x116d_da1c_5070_ae93,
        0xed45_3092_4cec_2045,
        0x0833_83d6_ed81_f1ce,
    ]),
    Fp::from_mont_raw([
        0x9885_c2a6_449f_ecfc,
        0x4a2b_54cc_d377_33f0,
        0x17da_9ffd_8738_c142,
        0xa0fb_a727_32b3_fafd,
        0xff36_4f36_e54b_6812,
        0x0f29_c13c_6605_23e2,
    ]),
    Fp::from_mont_raw([
        0xe349_cc11_8278_f041,
        0xd487_228f_2f32_04fb,
        0xc9d3_2584_9ade_5150,
        0x43a9_2bd6_9c15_c2df,
        0x1c2c_7844_bc41_7be4,
        0x1202_5184_f407_440c,
    ]),
    Fp::from_mont_raw([
        0x587f_65ae_6acb_057b,
        0x1444_ef32_5140_201f,
        0xfbf9_95e7_1270_da49,
        0xccda_0660_7243_6a42,
        0x7408_904f_0f18_6bb2,
        0x13b9_3c63_edf6_c015,
    ]),
    Fp::from_mont_raw([
        0xfb91_8622_cd14_1920,
        0x4a4c_6442_3eca_ddb4,
        0x0beb_2329_27f7_fb26,
        0x30f9_4df6_f83a_3dc2,
        0xaeed_d424_d780_f388,
        0x06cc_402d_d594_bbeb,
    ]),
    Fp::from_mont_raw([
        0xd41f_7611_51b2_3f8f,
        0x32a9_2465_4357_19b3,
        0x64f4_36e8_88c6_2cb9,
        0xdf70_a9a1_f757_c6e4,
        0x6933_a38d_5b59_4c81,
        0x0c6f_7f72_37b4_6606,
    ]),
    Fp::from_mont_raw([
        0x693c_0874_7876_c8f7,
        0x22c9_850b_f9cf_80f0,
        0x8e90_71da_b950_c124,
        0x89bc_62d6_1c7b_af23,
        0xbc6b_e2d8_dad5_7c23,
        0x1791_6987_aa14_a122,
    ]),
    Fp::from_mont_raw([
        0x1be3_ff43_9c13_16fd,
        0x9965_243a_7571_dfa7,
        0xc7f7_f629_62f5_cd81,
        0x32c6_aa9a_f394_361c,
        0xbbc2_ee18_e1c2_27f4,
        0x0c10_2cba_c531_bb34,
    ]),
    Fp::from_mont_raw([
        0x9976_14c9_7bac_bf07,
        0x61f8_6372_b991_92c0,
        0x5b8c_95fc_1435_3fc3,
        0xca2b_066c_2a87_492f,
        0x1617_8f5b_bf69_8711,
        0x12a6_dcd7_f0f4_e0e8,
    ]),
    Fp::ONE,
];

const ISO11_YNUM: [Fp; 16] = [
    Fp::from_mont_raw([
        0x2b56_7ff3_e283_7267,
        0x1d4d_9e57_b958_a767,
        0xce02_8fea_04bd_7373,
        0xcc31_a30a_0b6c_d3df,
        0x7d7b_18a6_8269_2693,
        0x0d30_0744_d42a_0310,
    ]),
    Fp::from_mont_raw([
        0x99c2_555f_a542_493f,
        0xfe7f_53cc_4874_f878,
        0x5df0_608b_8f97_608a,
        0x14e0_3832_052b_49c8,
        0x7063_26a6_957d_d5a4,
        0x0a8d_add9_c241_4555,
    ]),
    Fp::from_mont_raw([
        0x13d9_4292_2a5c_f63a,
        0x357e_33e3_6e26_1e7d,
        0xcf05_a27c_8456_088d,
        0x0000_bd1d_e7ba_50f0,
        0x83d0_c753_2f8c_1fde,
        0x13f7_0bf3_8bbf_2905,
    ]),
    Fp::from_mont_raw([
        0x5c57_fd95_bfaf_bdbb,
        0x28a3_59a6_5e54_1707,
        0x3983_ceb4_f636_0b6d,
        0xafe1_9ff6_f97e_6d53,
        0xb346_8f45_5019_2bf7,
        0x0bb6_cde4_9d8b_a257,
    ]),
    Fp::from_mont_raw([
        0x590b_62c7_ff8a_513f,
        0x314b_4ce3_72ca_cefd,
        0x6bef_32ce_94b8_a800,
        0x6ddf_84a0_9571_3d5f,
        0x64ea_ce4c_b098_2191,
        0x0386_213c_651b_888d,
    ]),
    Fp::from_mont_raw([
        0xa531_0a31_111b_bcdd,
        0xa14a_c0f5_da14_8982,
        0xf9ad_9cc9_5423_d2e9,
        0xaa6e_c095_283e_e4a7,
        0xcf5b_1f02_2e1c_9107,
        0x01fd_df5a_ed88_1793,
    ]),
    Fp::from_mont_raw([
        0x65a5_72b0_d7a7_d950,
        0xe25c_2d81_8347_3a19,
        0xc2fc_ebe7_cb87_7dbd,
        0x05b2_d36c_769a_89b0,
        0xba12_961b_e86e_9efb,
        0x07eb_1b29_c1df_de1f,
    ]),
    Fp::from_mont_raw([
        0x93e0_9572_f7c4_cd24,
        0x364e_9290_7679_5091,
        0x8569_467e_68af_51b5,
        0xa47d_a894_39f5_340f,
        0xf4fa_9180_82e4_4d64,
        0x0ad5_2ba3_e669_5a79,
    ]),
    Fp::from_mont_raw([
        0x9114_2984_4e0d_5f54,
        0xd03f_51a3_516b_b233,
        0x3d58_7e56_4053_6e66,
        0xfa86_d2a3_a9a7_3482,
        0xa90e_d5ad_f1ed_5537,
        0x149c_9c32_6a5e_7393,
    ]),
    Fp::from_mont_raw([
        0x462b_beb0_3c12_921a,
        0xdc9a_f5fa_0a27_4a17,
        0x9a55_8ebd_e836_ebed,
        0x649e_f8f1_1a4f_ae46,
        0x8100_e165_2b3c_dc62,
        0x1862_bd62_c291_dacb,
    ]),
    Fp::from_mont_raw([
        0x05c9_b8ca_89f1_2c26,
        0x0194_160f_a9b9_ac4f,
        0x6a64_3d5a_6879_fa2c,
        0x1466_5bdd_8846_e19d,
        0xbb1d_0d53_af3f_f6bf,
        0x12c7_e1c3_b289_62e5,
    ]),
    Fp::from_mont_raw([
        0xb55e_bf90_0b8a_3e17,
        0xfedc_77ec_1a92_01c4,
        0x1f07_db10_ea1a_4df4,
        0x0dfb_d15d_c41a_594d,
        0x3895_47f2_334a_5391,
        0x0241_9f98_1658_71a4,
    ]),
    Fp::from_mont_raw([
        0xb416_af00_0745_fc20,
        0x8e56_3e9d_1ea6_d0f5,
        0x7c76_3e17_763a_0652,
        0x0145_8ef0_159e_bbef,
        0x8346_fe42_1f96_bb13,
        0x0d2d_7b82_9ce3_24d2,
    ]),
    Fp::from_mont_raw([
        0x9309_6bb5_38d6_4615,
        0x6f2a_2619_951d_823a,
        0x8f66_b3ea_5951_4fa4,
        0xf563_e637_04f7_092f,
        0x724b_136c_4cf2_d9fa,
        0x0469_59cf_cfd0_bf49,
    ]),
    Fp::from_mont_raw([
        0xea74_8d4b_6e40_5346,
        0x91e9_079c_2c02_d58f,
        0x4106_4965_946d_9b59,
        0xa067_31f1_d2bb_e1ee,
        0x07f8_97e2_67a3_3f1b,
        0x1017_2909_1921_0e5f,
    ]),
    Fp::from_mont_raw([
        0x872a_a6c1_7d98_5097,
        0xeecc_5316_1264_562a,
        0x07af_e37a_fff5_5002,
        0x5475_9078_e5be_6838,
        0xc4b9_2d15_db8a_cca8,
        0x106d_87d1_b51d_13b9,
    ]),
];

const ISO11_YDEN: [Fp; 16] = [
    Fp::from_mont_raw([
        0xeb6c_359d_47e5_2b1c,
        0x18ef_5f8a_1063_4d60,
        0xddfa_71a0_889d_5b7e,
        0x723e_71dc_c5fc_1323,
        0x52f4_5700_b70d_5c69,
        0x0a8b_981e_e476_91f1,
    ]),
    Fp::from_mont_raw([
        0x616a_3c4f_5535_b9fb,
        0x6f5f_0373_95db_d911,
        0xf25f_4cc5_e35c_65da,
        0x3e50_dffe_a3c6_2658,
        0x6a33_dca5_2356_0776,
        0x0fad_eff7_7b6b_fe3e,
    ]),
    Fp::from_mont_raw([
        0x2be9_b66d_f470_059c,
        0x24a2_c159_a3d3_6742,
        0x115d_be7a_d10c_2a37,
        0xb663_4a65_2ee5_884d,
        0x04fe_8bb2_b8d8_1af4,
        0x01c2_a7a2_56fe_9c41,
    ]),
    Fp::from_mont_raw([
        0xf27b_f8ef_3b75_a386,
        0x898b_3674_76c9_073f,
        0x2448_2e6b_8c2f_4e5f,
        0xc8e0_bbd6_fe11_0806,
        0x59b0_c17f_7631_448a,
        0x1103_7cd5_8b3d_bfbd,
    ]),
    Fp::from_mont_raw([
        0x31c7_912e_a267_eec6,
        0x1dbf_6f1c_5fcd_b700,
        0xd30d_4fe3_ba86_fdb1,
        0x3cae_528f_bee9_a2a4,
        0xb1cc_e69b_6aa9_ad9a,
        0x0443_93bb_632d_94fb,
    ]),
    Fp::from_mont_raw([
        0xc66e_f6ef_eeb5_c7e8,
        0x9824_c289_dd72_bb55,
        0x71b1_a4d2_f119_981d,
        0x104f_c1aa_fb09_19cc,
        0x0e49_df01_d942_a628,
        0x096c_3a09_7732_72d4,
    ]),
    Fp::from_mont_raw([
        0x9abc_11eb_5fad_eff4,
        0x32dc_a50a_8857_28f0,
        0xfb1f_a372_1569_734c,
        0xc4b7_6271_ea65_06b3,
        0xd466_a755_99ce_728e,
        0x0c81_d464_5f4c_b6ed,
    ]),
    Fp::from_mont_raw([
        0x4199_f10e_5b8b_e45b,
        0xda64_e495_b1e8_7930,
        0xcb35_3efe_9b33_e4ff,
        0x9e9e_fb24_aa64_24c6,
        0xf08d_3368_0a23_7465,
        0x0d33_7802_3e4c_7406,
    ]),
    Fp::from_mont_raw([
        0x7eb4_ae92_ec74_d3a5,
        0xc341_b4aa_9fac_3497,
        0x5be6_0389_9e90_7687,
        0x03bf_d9cc_a75c_bdeb,
        0x564c_2935_a96b_fa93,
        0x0ef3_c333_71e2_fdb5,
    ]),
    Fp::from_mont_raw([
        0x7ee9_1fd4_49f6_ac2e,
        0xe5d5_bd5c_b935_7a30,
        0x773a_8ca5_196b_1380,
        0xd0fd_a172_174e_d023,
        0x6cb9_5e0f_a776_aead,
        0x0d22_d5a4_0cec_7cff,
    ]),
    Fp::from_mont_raw([
        0xf727_e092_85fd_8519,
        0xdc9d_55a8_3017_897b,
        0x7549_d8bd_0578_94ae,
        0x1784_1961_3d90_d8f8,
        0xfce9_5ebd_eb5b_490a,
        0x0467_ffae_f23f_c49e,
    ]),
    Fp::from_mont_raw([
        0xc176_9e6a_7c38_5f1b,
        0x79bc_930d_eac0_1c03,
        0x5461_c75a_23ed_e3b5,
        0x6e20_829e_5c23_0c45,
        0x828e_0f1e_772a_53cd,
        0x116a_efa7_4912_7bff,
    ]),
    Fp::from_mont_raw([
        0x101c_10bf_2744_c10a,
        0xbbf1_8d05_3a6a_3154,
        0xa0ec_f39e_f026_f602,
        0xfc00_9d49_96dc_5153,
        0xb900_0209_d5bd_08d3,
        0x189e_5fe4_470c_d73c,
    ]),
    Fp::from_mont_raw([
        0x7ebd_546c_a157_5ed2,
        0xe47d_5a98_1d08_1b55,
        0x57b2_b625_b6d4_ca21,
        0xb0a1_ba04_2285_20cc,
        0x9873_8983_c210_7ff3,
        0x13dd_dbc4_799d_81d6,
    ]),
    Fp::from_mont_raw([
        0x0931_9f2e_3983_4935,
        0x039e_952c_bdb0_5c21,
        0x55ba_77a9_a2f7_6493,
        0xfd04_e3df_c608_6467,
        0xfb95_832e_7d78_742e,
        0x0ef9_c24e_ccaf_5e0e,
    ]),
    Fp::ONE,
];

const G1_SSWU_A: Fp = Fp::from_mont_raw([
    0x2f65_aa0e_9af5_aa51,
    0x8646_4c2d_1e84_16c3,
    0xb85c_e591_b7bd_31e2,
    0x27e1_1c91_b5f2_4e7c,
    0x2837_6eda_6bfc_1835,
    0x1554_55c3_e507_1d85,
]);

const G1_SSWU_B: Fp = Fp::from_mont_raw([
    0xfb99_6971_fe22_a1e0,
    0x9aa9_3eb3_5b74_2d6f,
    0x8c47_6013_de99_c5c4,
    0x873e_27c3_a221_e571,
    0xca72_b5e4_5a52_d888,
    0x0682_4061_418a_386b,
]);

const G1_SSWU_Z: Fp = Fp::from_mont_raw([
    0x886c_0000_0023_ffdc,
    0x0f70_008d_3090_001d,
    0x7767_2417_ed58_28c3,
    0x9dac_23e9_43dc_1740,
    0x5055_3f1b_9c13_1521,
    0x078c_712f_be0a_b6e8,
]);

const G1_SQRT_M_Z3: Fp = Fp::from_mont_raw([
    0x43b5_71ca_d321_5f1f,
    0xccb4_60ef_1c70_2dc2,
    0x742d_884f_4f97_100b,
    0xdb2c_3e32_38a3_382b,
    0xe40f_3fa1_3fce_8f88,
    0x0073_a2af_9892_a2ff,
]);

const ISO3_XNUM: [Fp2; 4] = [
    Fp2::new(
        Fp::from_mont_raw([
            0x47f6_71c7_1ce0_5e62,
            0x06dd_5707_1206_393e,
            0x7c80_cd2a_f3fd_71a2,
            0x0481_03ea_9e6c_d062,
            0xc545_16ac_c8d0_37f6,
            0x1380_8f55_0920_ea41,
        ]),
        Fp::from_mont_raw([
            0x47f6_71c7_1ce0_5e62,
            0x06dd_5707_1206_393e,
            0x7c80_cd2a_f3fd_71a2,
            0x0481_03ea_9e6c_d062,
            0xc545_16ac_c8d0_37f6,
            0x1380_8f55_0920_ea41,
        ]),
    ),
    Fp2::new(
        Fp::ZERO,
        Fp::from_mont_raw([
            0x5fe5_5555_554c_71d0,
            0x873f_ffdd_236a_aaa3,
            0x6a6b_4619_b26e_f918,
            0x21c2_8884_0887_4945,
            0x2836_cda7_028c_abc5,
            0x0ac7_3310_a7fd_5abd,
        ]),
    ),
    Fp2::new(
        Fp::from_mont_raw([
            0x0a0c_5555_5559_71c3,
            0xdb0c_0010_1f9e_aaae,
            0xb1fb_2f94_1d79_7997,
            0xd396_0742_ef41_6e1c,
            0xb700_40e2_c205_56f4,
            0x149d_7861_e581_393b,
        ]),
        Fp::from_mont_raw([
            0xaff2_aaaa_aaa6_38e8,
            0x439f_ffee_91b5_5551,
            0xb535_a30c_d937_7c8c,
            0x90e1_4442_0443_a4a2,
            0x941b_66d3_8146_55e2,
            0x0563_9988_53fe_ad5e,
        ]),
    ),
    Fp2::new(
        Fp::from_mont_raw([
            0x40aa_c71c_71c7_25ed,
            0x1909_5555_7a84_e38e,
            0xd817_050a_8f41_abc3,
            0xd864_85d4_c87f_6fb1,
            0x696e_b479_f885_d059,
            0x198e_1a74_3280_02d2,
        ]),
        Fp::ZERO,
    ),
];

const ISO3_XDEN: [Fp2; 3] = [
    Fp2::new(
        Fp::ZERO,
        Fp::from_mont_raw([
            0x1f3a_ffff_ff13_ab97,
            0xf25b_fc61_1da3_ff3e,
            0xca37_57cb_3819_b208,
            0x3e64_2736_6f8c_ec18,
            0x0397_7bc8_6095_b089,
            0x04f6_9db1_3f39_a952,
        ]),
    ),
    Fp2::new(
        Fp::from_mont_raw([
            0x4476_0000_0027_552e,
            0xdcb8_009a_4348_0020,
            0x6f7e_e9ce_4a6e_8b59,
            0xb103_30b7_c0a9_5bc6,
            0x6140_b1fc_fb1e_54b7,
            0x0381_be09_7f0b_b4e1,
        ]),
        Fp::from_mont_raw([
            0x7588_ffff_ffd8_557d,
            0x41f3_ff64_6e0b_ffdf,
            0xf7b1_e8d2_ac42_6aca,
            0xb374_1acd_32db_b6f8,
            0xe9da_f5b9_482d_581f,
            0x167f_53e0_ba74_31b8,
        ]),
    ),
    Fp2::ONE,
];

const ISO3_YNUM: [Fp2; 4] = [
    Fp2::new(
        Fp::from_mont_raw([
            0x96d8_f684_bdfc_77be,
            0xb530_e4f4_3b66_d0e2,
            0x184a_88ff_3796_52fd,
            0x57cb_23ec_fae8_04e1,
            0x0fd2_e39e_ada3_eba9,
            0x08c8_055e_31c5_d5c3,
        ]),
        Fp::from_mont_raw([
            0x96d8_f684_bdfc_77be,
            0xb530_e4f4_3b66_d0e2,
            0x184a_88ff_3796_52fd,
            0x57cb_23ec_fae8_04e1,
            0x0fd2_e39e_ada3_eba9,
            0x08c8_055e_31c5_d5c3,
        ]),
    ),
    Fp2::new(
        Fp::ZERO,
        Fp::from_mont_raw([
            0xbf0a_71c7_1c91_b406,
            0x4d6d_55d2_8b76_38fd,
            0x9d82_f98e_5f20_5aee,
            0xa27a_a27b_1d1a_18d5,
            0x02c3_b2b2_d293_8e86,
            0x0c7d_1342_0b09_807f,
        ]),
    ),
    Fp2::new(
        Fp::from_mont_raw([
            0xd7f9_5555_5553_1c74,
            0x21cf_fff7_48da_aaa8,
            0x5a9a_d186_6c9b_be46,
            0x4870_a221_0221_d251,
            0x4a0d_b369_c0a3_2af1,
            0x02b1_ccc4_29ff_56af,
        ]),
        Fp::from_mont_raw([
            0xe205_aaaa_aaac_8e37,
            0xfcdc_0007_6879_5556,
            0x0c96_011a_8a15_37dd,
            0x1c06_a963_f163_406e,
            0x010d_f44c_82a8_81e6,
            0x174f_4526_0f80_8feb,
        ]),
    ),
    Fp2::new(
        Fp::from_mont_raw([
            0xa470_bda1_2f67_f35c,
            0xc0fe_38e2_3327_b425,
            0xc9d3_d0f2_c6f0_678d,
            0x1c55_c993_5b5a_982e,
            0x27f6_c0e2_f074_6764,
            0x117c_5e6e_28aa_9054,
        ]),
        Fp::ZERO,
    ),
];

const ISO3_YDEN: [Fp2; 4] = [
    Fp2::new(
        Fp::from_mont_raw([
            0x0162_ffff_fa76_5adf,
            0x8f7b_ea48_0083_fb75,
            0x561b_3c22_59e9_3611,
            0x11e1_9fc1_a9c8_75d5,
            0xca71_3efc_0036_7660,
            0x03c6_a03d_41da_1151,
        ]),
        Fp::from_mont_raw([
            0x0162_ffff_fa76_5adf,
            0x8f7b_ea48_0083_fb75,
            0x561b_3c22_59e9_3611,
            0x11e1_9fc1_a9c8_75d5,
            0xca71_3efc_0036_7660,
            0x03c6_a03d_41da_1151,
        ]),
    ),
    Fp2::new(
        Fp::ZERO,
        Fp::from_mont_raw([
            0x5db0_ffff_fd3b_02c5,
            0xd713_f523_58eb_fdba,
            0x5ea6_0761_a84d_161a,
            0xbb2c_75a3_4ea6_c44a,
            0x0ac6_7359_21c1_119b,
            0x0ee3_d913_bdac_fbf6,
        ]),
    ),
    Fp2::new(
        Fp::from_mont_raw([
            0x66b1_0000_003a_ffc5,
            0xcb14_00e7_64ec_0030,
            0xa73e_5eb5_6fa5_d106,
            0x8984_c913_a0fe_09a9,
            0x11e1_0afb_78ad_7f13,
            0x0542_9d0e_3e91_8f52,
        ]),
        Fp::from_mont_raw([
            0x534d_ffff_ffc4_aae6,
            0x5397_ff17_4c67_ffcf,
            0xbff2_73eb_870b_251d,
            0xdaf2_8271_5287_0915,
            0x393a_9cba_ca9e_2dc3,
            0x14be_74db_faee_5748,
        ]),
    ),
    Fp2::ONE,
];

const G2_SSWU_A: Fp2 = Fp2::new(
    Fp::ZERO,
    Fp::from_mont_raw([
        0xe53a_0000_0313_5242,
        0x0108_0c0f_def8_0285,
        0xe788_9edb_e340_f6bd,
        0x0b51_3751_2631_0601,
        0x02d6_9857_17c7_44ab,
        0x1220_b4e9_79ea_5467,
    ]),
);

const G2_SSWU_B: Fp2 = Fp2::new(
    Fp::from_mont_raw([
        0x22ea_0000_0cf8_9db2,
        0x6ec8_32df_7138_0aa4,
        0x6e1b_9440_3db5_a66e,
        0x75bf_3c53_a794_73ba,
        0x3dd3_a569_412c_0a34,
        0x125c_db5e_74dc_4fd1,
    ]),
    Fp::from_mont_raw([
        0x22ea_0000_0cf8_9db2,
        0x6ec8_32df_7138_0aa4,
        0x6e1b_9440_3db5_a66e,
        0x75bf_3c53_a794_73ba,
        0x3dd3_a569_412c_0a34,
        0x125c_db5e_74dc_4fd1,
    ]),
);

const G2_SSWU_Z: Fp2 = Fp2::new(
    Fp::from_mont_raw([
        0x87eb_ffff_fff9_555c,
        0x656f_ffe5_da8f_fffa,
        0x0fd0_7493_45d3_3ad2,
        0xd951_e663_0665_76f4,
        0xde29_1a3d_41e9_80d3,
        0x0815_664c_7dfe_040d,
    ]),
    Fp::from_mont_raw([
        0x43f5_ffff_fffc_aaae,
        0x32b7_fff2_ed47_fffd,
        0x07e8_3a49_a2e9_9d69,
        0xeca8_f331_8332_bb7a,
        0xef14_8d1e_a0f4_c069,
        0x040a_b326_3eff_0206,
    ]),
);

const G2_SSWU_RV1: Fp2 = Fp2::new(
    Fp::from_mont_raw([
        0x7bcf_a7a2_5aa3_0fda,
        0xdc17_dec1_2a92_7e7c,
        0x2f08_8dd8_6b4e_bef1,
        0xd1ca_2087_da74_d4a7,
        0x2da2_5966_96ce_bc1d,
        0x0e2b_7eed_bbfd_87d2,
    ]),
    Fp::from_mont_raw([
        0x7bcf_a7a2_5aa3_0fda,
        0xdc17_dec1_2a92_7e7c,
        0x2f08_8dd8_6b4e_bef1,
        0xd1ca_2087_da74_d4a7,
        0x2da2_5966_96ce_bc1d,
        0x0e2b_7eed_bbfd_87d2,
    ]),
);

const G2_SSWU_ETAS: [Fp2; 4] = [
    Fp2::new(
        Fp::from_mont_raw([
            0x05e5_1466_8ac7_36d2,
            0x9089_b4d6_b84f_3ea5,
            0x603c_384c_224a_8b32,
            0xf325_7909_536a_fea6,
            0x5c5c_dbab_ae65_6d81,
            0x075b_fa08_63c9_87e9,
        ]),
        Fp::from_mont_raw([
            0x338d_9bfe_0808_7330,
            0x7b8e_48b2_bd83_cefe,
            0x530d_ad5d_306b_5be7,
            0x5a4d_7e8e_6c40_8b6d,
            0x6258_f7a6_232c_ab9b,
            0x0b98_5811_cce1_4db5,
        ]),
    ),
    Fp2::new(
        Fp::from_mont_raw([
            0x8671_6401_f7f7_377b,
            0xa31d_b74b_f3d0_3101,
            0x1423_2543_c645_9a3c,
            0x0a29_ccf6_8744_8752,
            0xe8c2_b010_201f_013c,
            0x0e68_b9d8_6c9e_98e4,
        ]),
        Fp::from_mont_raw([
            0x05e5_1466_8ac7_36d2,
            0x9089_b4d6_b84f_3ea5,
            0x603c_384c_224a_8b32,
            0xf325_7909_536a_fea6,
            0x5c5c_dbab_ae65_6d81,
            0x075b_fa08_63c9_87e9,
        ]),
    ),
    Fp2::new(
        Fp::from_mont_raw([
            0x718f_dad2_4ee1_d90f,
            0xa58c_025b_ed82_76af,
            0x0c3a_1023_0ab7_976f,
            0xf0c5_4df5_c8f2_75e1,
            0x4ec2_478c_28ba_f465,
            0x1129_373a_90c5_08e6,
        ]),
        Fp::from_mont_raw([
            0x019a_f5f9_80a3_680c,
            0x4ed7_da0e_6606_3afa,
            0x6003_5472_3b5d_9972,
            0x8b2f_958b_20d0_9d72,
            0x0474_938f_02d4_61db,
            0x0dcf_8b9e_0684_ab1c,
        ]),
    ),
    Fp2::new(
        Fp::from_mont_raw([
            0xb864_0a06_7f5c_429f,
            0xcfd4_25f0_4b4d_c505,
            0x072d_7e2e_bb53_5cb1,
            0xd947_b5f9_d2b4_754d,
            0x46a7_1427_4077_4afb,
            0x0c31_864c_32fb_3b7e,
        ]),
        Fp::from_mont_raw([
            0x718f_dad2_4ee1_d90f,
            0xa58c_025b_ed82_76af,
            0x0c3a_1023_0ab7_976f,
            0xf0c5_4df5_c8f2_75e1,
            0x4ec2_478c_28ba_f465,
            0x1129_373a_90c5_08e6,
        ]),
    ),
];

/// Evaluates `sum_{i=0}^{coeffs.len()-1} coeffs[i] * x^i` via Horner's method.
fn horner_fp(coeffs: &[Fp], x: Fp) -> Fp {
    let mut acc = Fp::ZERO;
    for &c in coeffs.iter().rev() {
        acc = acc * x + c;
    }
    acc
}

fn horner_fp2(coeffs: &[Fp2], x: Fp2) -> Fp2 {
    let mut acc = Fp2::ZERO;
    for &c in coeffs.iter().rev() {
        acc = acc * x + c;
    }
    acc
}

/// RFC 9380 Simplified SWU + 11-isogeny mapping `Fp -> G1Affine`.
fn map_fp_to_g1(u: Fp) -> G1Affine {
    let usq = u.square();
    let z_usq = G1_SSWU_Z * usq;
    let z2_u4 = z_usq.square();
    let nd = z2_u4 + z_usq;
    let x_den = G1_SSWU_A * if nd.is_zero() { G1_SSWU_Z } else { -nd };
    let x0_num = G1_SSWU_B * (Fp::ONE + nd);

    let x_den2 = x_den.square();
    let gx_den = x_den2 * x_den;
    let gx0_num = (x0_num.square() + G1_SSWU_A * x_den2) * x0_num + G1_SSWU_B * gx_den;

    let uv = gx0_num * gx_den;
    let v2 = gx_den.square();
    let sqrt_cand = uv * (uv * v2).pow_limbs(&P_MINUS_3_OVER_4);

    let (x_num, mut y) = if sqrt_cand.square() * gx_den == gx0_num {
        (x0_num, sqrt_cand)
    } else {
        (x0_num * z_usq, G1_SQRT_M_Z3 * usq * u * sqrt_cand)
    };
    if y.sgn0() != u.sgn0() {
        y = -y;
    }

    // Affine point on iso-G1: `(x_iso, y_iso)`
    let Some(x_den_inv) = x_den.inv() else {
        return G1Affine::INFINITY;
    };
    let x_iso = x_num * x_den_inv;

    // 11-isogeny from iso-G1 to G1:
    //   x' = xnum(x_iso) / xden(x_iso)
    //   y' = y * ynum(x_iso) / yden(x_iso)
    let xnum = horner_fp(&ISO11_XNUM, x_iso);
    let xden = horner_fp(&ISO11_XDEN, x_iso);
    let ynum = horner_fp(&ISO11_YNUM, x_iso);
    let yden = horner_fp(&ISO11_YDEN, x_iso);
    let (Some(xd_inv), Some(yd_inv)) = (xden.inv(), yden.inv()) else {
        return G1Affine::INFINITY;
    };
    let mapped = G1Affine {
        x: xnum * xd_inv,
        y: y * ynum * yd_inv,
        infinity: false,
    };
    // RFC 9380 §8.8.1 effective cofactor clearing: `[1 - x] P` (`1 - x = 0xd201000000010001`).
    mapped
        .to_jacobian()
        .scale_le([BLS_X_ABS + 1, 0, 0, 0])
        .to_affine()
}

/// RFC 9380 Simplified SWU + 3-isogeny mapping `Fp2 -> G2Affine`.
fn map_fp2_to_g2(u: Fp2) -> G2Affine {
    let usq = u.square();
    let z_usq = G2_SSWU_Z * usq;
    let z2_u4 = z_usq.square();
    let nd = z2_u4 + z_usq;
    let x_den = G2_SSWU_A * if nd.is_zero() { G2_SSWU_Z } else { -nd };
    let x0_num = G2_SSWU_B * (Fp2::ONE + nd);

    let x_den2 = x_den.square();
    let gx_den = x_den2 * x_den;
    let gx0_num = (x0_num.square() + G2_SSWU_A * x_den2) * x0_num + G2_SSWU_B * gx_den;

    let v2 = gx_den.square();
    let v3 = v2 * gx_den;
    let v4 = v2.square();
    let uv7 = gx0_num * v3 * v4;
    let uv15 = uv7 * v4.square();
    let sqrt_cand = uv7 * uv15.pow_p_sq_minus_9_over_16();

    // Check candidate & 8th roots of unity against gx0_num / gx_den:
    let cand1 = sqrt_cand;
    let cand2 = Fp2::new(-sqrt_cand.c1, sqrt_cand.c0);
    let cand3 = sqrt_cand * G2_SSWU_RV1;
    let cand4 = Fp2::new(cand3.c1, -cand3.c0);

    let mut chosen = None;
    for cand in [cand1, cand2, cand3, cand4] {
        if cand.square() * gx_den == gx0_num {
            chosen = Some((x0_num, cand));
            break;
        }
    }

    let (x_num, mut y) = if let Some(pair) = chosen {
        pair
    } else {
        let gx1_num = gx0_num * z_usq * z2_u4;
        let base = sqrt_cand * usq * u;
        let mut y1 = Fp2::ZERO;
        for &eta in &G2_SSWU_ETAS {
            let tmp = base * eta;
            if tmp.square() * gx_den == gx1_num {
                y1 = tmp;
                break;
            }
        }
        (x0_num * z_usq, y1)
    };

    if y.sgn0() != u.sgn0() {
        y = -y;
    }

    let Some(x_den_inv) = x_den.inv() else {
        return G2Affine::INFINITY;
    };
    let x_iso = x_num * x_den_inv;

    let xnum = horner_fp2(&ISO3_XNUM, x_iso);
    let xden = horner_fp2(&ISO3_XDEN, x_iso);
    let ynum = horner_fp2(&ISO3_YNUM, x_iso);
    let yden = horner_fp2(&ISO3_YDEN, x_iso);
    let (Some(xd_inv), Some(yd_inv)) = (xden.inv(), yden.inv()) else {
        return G2Affine::INFINITY;
    };
    let mapped = G2Affine {
        x: xnum * xd_inv,
        y: y * ynum * yd_inv,
        infinity: false,
    };
    // RFC 9380 §8.8.2 effective cofactor clearing for G2.
    mapped.to_jacobian().clear_cofactor().to_affine()
}

fn read_scalar_u256_le(bytes: &[u8]) -> [u64; 4] {
    [
        u64::from_le_bytes(bytes[0..8].try_into().expect("8B")),
        u64::from_le_bytes(bytes[8..16].try_into().expect("8B")),
        u64::from_le_bytes(bytes[16..24].try_into().expect("8B")),
        u64::from_le_bytes(bytes[24..32].try_into().expect("8B")),
    ]
}

// =============================================================================
// Public Antelope Intrinsic Entry Points (all 10 `bls_*` intrinsics)
// =============================================================================

/// `env.bls_g1_add(op1: 96B, op2: 96B, out: 96B) -> i32`
pub fn bls_g1_add(op1: &[u8], op2: &[u8], out: &mut [u8]) -> i32 {
    if op1.len() != 96 || op2.len() != 96 || out.len() != 96 {
        return -1;
    }
    let (Some(a), Some(b)) = (G1Affine::from_le_bytes(op1), G1Affine::from_le_bytes(op2)) else {
        return -1;
    };
    let sum = a.to_jacobian().add(b.to_jacobian()).to_affine();
    out.copy_from_slice(&sum.to_le_bytes());
    0
}

/// `env.bls_g2_add(op1: 192B, op2: 192B, out: 192B) -> i32`
pub fn bls_g2_add(op1: &[u8], op2: &[u8], out: &mut [u8]) -> i32 {
    if op1.len() != 192 || op2.len() != 192 || out.len() != 192 {
        return -1;
    }
    let (Some(a), Some(b)) = (G2Affine::from_le_bytes(op1), G2Affine::from_le_bytes(op2)) else {
        return -1;
    };
    let sum = a.to_jacobian().add(b.to_jacobian()).to_affine();
    out.copy_from_slice(&sum.to_le_bytes());
    0
}

/// `env.bls_g1_weighted_sum(points: n*96B, scalars: n*32B, n: u32, out: 96B) -> Result<i32, HostError>`
pub fn bls_g1_weighted_sum<F>(
    points: &[u8],
    scalars: &[u8],
    n: u32,
    out: &mut [u8],
    mut check_deadline: F,
) -> Result<i32, HostError>
where
    F: FnMut() -> Result<(), HostError>,
{
    let n_usize = n as usize;
    let Some(pts_expected) = n_usize.checked_mul(96) else {
        return Ok(-1);
    };
    let Some(scs_expected) = n_usize.checked_mul(32) else {
        return Ok(-1);
    };
    if n == 0 || points.len() != pts_expected || scalars.len() != scs_expected || out.len() != 96 {
        return Ok(-1);
    }

    // Validate all points up front (exact Spring behavior: return -1 if ANY point is invalid).
    let mut parsed_pts = Vec::with_capacity(n_usize);
    for i in 0..n_usize {
        let Some(p) = G1Affine::from_le_bytes(&points[i * 96..(i + 1) * 96]) else {
            return Ok(-1);
        };
        parsed_pts.push(p);
        if i % 10 == 0 {
            check_deadline()?;
        }
    }

    let mut acc = G1Jacobian::INFINITY;
    for (i, pt) in parsed_pts.into_iter().enumerate() {
        let s = read_scalar_u256_le(&scalars[i * 32..(i + 1) * 32]);
        if !pt.infinity && s != [0; 4] {
            let scaled = pt.to_jacobian().scale_le(s);
            acc = acc.add(scaled);
        }
        if i % 4 == 0 {
            check_deadline()?;
        }
    }
    out.copy_from_slice(&acc.to_affine().to_le_bytes());
    Ok(0)
}

/// `env.bls_g2_weighted_sum(points: n*192B, scalars: n*32B, n: u32, out: 192B) -> Result<i32, HostError>`
pub fn bls_g2_weighted_sum<F>(
    points: &[u8],
    scalars: &[u8],
    n: u32,
    out: &mut [u8],
    mut check_deadline: F,
) -> Result<i32, HostError>
where
    F: FnMut() -> Result<(), HostError>,
{
    let n_usize = n as usize;
    let Some(pts_expected) = n_usize.checked_mul(192) else {
        return Ok(-1);
    };
    let Some(scs_expected) = n_usize.checked_mul(32) else {
        return Ok(-1);
    };
    if n == 0 || points.len() != pts_expected || scalars.len() != scs_expected || out.len() != 192 {
        return Ok(-1);
    }

    let mut parsed_pts = Vec::with_capacity(n_usize);
    for i in 0..n_usize {
        let Some(p) = G2Affine::from_le_bytes(&points[i * 192..(i + 1) * 192]) else {
            return Ok(-1);
        };
        parsed_pts.push(p);
        if i % 6 == 0 {
            check_deadline()?;
        }
    }

    let mut acc = G2Jacobian::INFINITY;
    for (i, pt) in parsed_pts.into_iter().enumerate() {
        let s = read_scalar_u256_le(&scalars[i * 32..(i + 1) * 32]);
        if !pt.infinity && s != [0; 4] {
            let scaled = pt.to_jacobian().scale_le(s);
            acc = acc.add(scaled);
        }
        if i % 2 == 0 {
            check_deadline()?;
        }
    }
    out.copy_from_slice(&acc.to_affine().to_le_bytes());
    Ok(0)
}

/// `env.bls_pairing(g1_points: n*96B, g2_points: n*192B, n: u32, out: 576B) -> Result<i32, HostError>`
pub fn bls_pairing<F>(
    g1_points: &[u8],
    g2_points: &[u8],
    n: u32,
    out: &mut [u8],
    mut check_deadline: F,
) -> Result<i32, HostError>
where
    F: FnMut() -> Result<(), HostError>,
{
    let n_usize = n as usize;
    let Some(g1_expected) = n_usize.checked_mul(96) else {
        return Ok(-1);
    };
    let Some(g2_expected) = n_usize.checked_mul(192) else {
        return Ok(-1);
    };
    if n == 0
        || g1_points.len() != g1_expected
        || g2_points.len() != g2_expected
        || out.len() != 576
    {
        return Ok(-1);
    }

    let mut pairs = Vec::with_capacity(n_usize);
    for i in 0..n_usize {
        let Some(p) = G1Affine::from_le_bytes(&g1_points[i * 96..(i + 1) * 96]) else {
            return Ok(-1);
        };
        let Some(q) = G2Affine::from_le_bytes(&g2_points[i * 192..(i + 1) * 192]) else {
            return Ok(-1);
        };
        if !p.infinity && !q.infinity {
            pairs.push((p, q));
        }
        if i % 4 == 0 {
            check_deadline()?;
        }
    }

    if pairs.is_empty() {
        out.copy_from_slice(&Fp12::ONE.to_le_bytes());
        return Ok(0);
    }

    // Multi-pairing Miller loop over `|x| = 0xd201000000010000` (bits 62 down to 0):
    let mut ts: Vec<G2Jacobian> = pairs.iter().map(|&(_, q)| q.to_jacobian()).collect();
    let mut f = Fp12::ONE;
    for bit in (0..63).rev() {
        f = f.square();
        let bit_set = ((BLS_X_ABS >> bit) & 1) != 0;
        for (idx, &(p, q)) in pairs.iter().enumerate() {
            let (c0, c1, c4) = ts[idx].double_line_step(p);
            f = f.mul_by_014(c0, c1, c4);
            if bit_set {
                let (a0, a1, a4) = ts[idx].add_line_step(q, p);
                f = f.mul_by_014(a0, a1, a4);
            }
        }
        if bit % 8 == 0 {
            check_deadline()?;
        }
    }
    // Negate Miller loop exponent because `x < 0` (`f^{-1}` in cyclotomic subgroup = conjugate):
    f = f.conjugate();
    check_deadline()?;

    let frob = BlsFrobenius::compute();
    let Some(fe) = f.final_exponentiation(&frob) else {
        return Ok(-1);
    };
    out.copy_from_slice(&fe.to_le_bytes());
    Ok(0)
}

/// `env.bls_g1_map(e: 48B, out: 96B) -> i32`
pub fn bls_g1_map(e: &[u8], out: &mut [u8]) -> i32 {
    if e.len() != 48 || out.len() != 96 {
        return -1;
    }
    let Some(u) = Fp::from_le_bytes(e) else {
        return -1;
    };
    out.copy_from_slice(&map_fp_to_g1(u).to_le_bytes());
    0
}

/// `env.bls_g2_map(e: 96B, out: 192B) -> i32`
pub fn bls_g2_map(e: &[u8], out: &mut [u8]) -> i32 {
    if e.len() != 96 || out.len() != 192 {
        return -1;
    }
    let Some(u) = Fp2::from_le_bytes(e) else {
        return -1;
    };
    out.copy_from_slice(&map_fp2_to_g2(u).to_le_bytes());
    0
}

/// `env.bls_fp_mod(s: 64B LE, out: 48B LE) -> i32`
pub fn bls_fp_mod(s: &[u8], out: &mut [u8]) -> i32 {
    if s.len() != 64 || out.len() != 48 {
        return -1;
    }
    let Some(fp) = Fp::from_u512_le(s) else {
        return -1;
    };
    out.copy_from_slice(&fp.to_le_bytes());
    0
}

/// `env.bls_fp_mul(op1: 48B LE, op2: 48B LE, out: 48B LE) -> i32`
pub fn bls_fp_mul(op1: &[u8], op2: &[u8], out: &mut [u8]) -> i32 {
    if op1.len() != 48 || op2.len() != 48 || out.len() != 48 {
        return -1;
    }
    let (Some(a), Some(b)) = (Fp::from_le_bytes(op1), Fp::from_le_bytes(op2)) else {
        return -1;
    };
    out.copy_from_slice(&(a * b).to_le_bytes());
    0
}

/// `env.bls_fp_exp(base: 48B LE, exp: 64B LE, out: 48B LE) -> i32`
pub fn bls_fp_exp(base: &[u8], exp: &[u8], out: &mut [u8]) -> i32 {
    if base.len() != 48 || exp.len() != 64 || out.len() != 48 {
        return -1;
    }
    let Some(a) = Fp::from_le_bytes(base) else {
        return -1;
    };
    let mut e_limbs = [0u64; 8];
    for i in 0..8 {
        e_limbs[i] = u64::from_le_bytes(exp[i * 8..i * 8 + 8].try_into().expect("8B"));
    }
    out.copy_from_slice(&a.pow_limbs(&e_limbs).to_le_bytes());
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spring_bls_g1_add_and_g2_add_vectors() {
        // G1::one + G1::one (bls_primitives_tests.cpp:56-60)
        let g1_one = hex::decode("bbc622db0af03afbef1a7af93fe8556c58ac1b173f3a4ea105b974974f8c68c30faca94f8c63952694d79731a7d3f117e1e7c5462923aa0ce48a88a244c73cd0edb3042ccb18db00f60ad0d595e0f5fce48a1d74ed309ea0f1a0aae381f4b308").unwrap();
        let exp_2g1 = "4e0fbf29558c9ac3427c1c8fbb758fe22aa658c30a2d90432501289130db21970c45a950ebc8088846674d90eacb7205289d7479198886ba1bbd16cdd4d9564c6ad75f1d02b93bf761e47086cb3eba22388e9d7773a6fd22a373c6ab8c9d6a16";
        let mut out96 = [0u8; 96];
        assert_eq!(bls_g1_add(&g1_one, &g1_one, &mut out96), 0);
        assert_eq!(hex::encode(out96), exp_2g1);

        // G2::one + G2::one (bls_primitives_tests.cpp:126-130)
        let g2_one = hex::decode("b8bd21c1c85680d4efbb05a82603ac0b77d1e37a640b51b4023b40fad47ae4c65110c52d27050826910a8ff0b2a24a027e2b045d057dace5575d941312f14c3349507fdcbb61dab51ab62099d0d06b59654f2788a0d3ac7d609f7152602be0130128b808865493e189a2ac3bccc93a922cd16051699a426da7d3bd8caa9bfdad1a352edac6cdc98c116e7d7227d5e50cbe795ff05f07a9aaa11dec5c270d373fab992e57ab927426af63a7857e283ecb998bc22bb0d2ac32cc34a72ea0c40606").unwrap();
        let exp_2g2 = "53a027b8caaa52c9781b61f30b4bf181aedb004d1e1eeae10e5e82b895b9c03b86d57ecc170f37d2a940d557395338167735c3478c2878612ac77eb5f686c8c672151e03d11481727410ba04a96206d74f120a73470e529f727fedc1f9de4e0a99984c1ed7959d99bdf34b76e9ec8de88aaa471e22bde6bf9c0091bf69da669a7856522bca8deb0a63b0820d44fb6804f3cc366e8bfddeac67899ca5a01a2e42f508c3137a3f009716416cc6d95332a43671883f5461b33826dd65fa52456d0f";
        let mut out192 = [0u8; 192];
        assert_eq!(bls_g2_add(&g2_one, &g2_one, &mut out192), 0);
        assert_eq!(hex::encode(out192), exp_2g2);
    }

    #[test]
    fn spring_bls_pairing_vectors() {
        // e(g1::one, g2::one) (bls_primitives_tests.cpp:409-414)
        let g1_one = hex::decode("bbc622db0af03afbef1a7af93fe8556c58ac1b173f3a4ea105b974974f8c68c30faca94f8c63952694d79731a7d3f117e1e7c5462923aa0ce48a88a244c73cd0edb3042ccb18db00f60ad0d595e0f5fce48a1d74ed309ea0f1a0aae381f4b308").unwrap();
        let g2_one = hex::decode("b8bd21c1c85680d4efbb05a82603ac0b77d1e37a640b51b4023b40fad47ae4c65110c52d27050826910a8ff0b2a24a027e2b045d057dace5575d941312f14c3349507fdcbb61dab51ab62099d0d06b59654f2788a0d3ac7d609f7152602be0130128b808865493e189a2ac3bccc93a922cd16051699a426da7d3bd8caa9bfdad1a352edac6cdc98c116e7d7227d5e50cbe795ff05f07a9aaa11dec5c270d373fab992e57ab927426af63a7857e283ecb998bc22bb0d2ac32cc34a72ea0c40606").unwrap();
        let expected = "b68917caaa0543a808c53908f694d1b6e7b38de90ce9d83d505ca1ef1b442d2727d7d06831d8b2a7920afc71d8eb50120f17a0ea982a88591d9f43503e94a8f1abaf2e4589f65aafb7923c484540a868883432a5c60e75860b11e5465b1c9a08873ec29e844c1c888cb396933057ffdd541b03a5220eda16b2b3a6728ea678034ce39c6839f20397202d7c5c44bb68134f93193cec215031b17399577a1de5ff1f5b0666bdd8907c61a7651e4e79e0372951505a07fa73c25788db6eb8023519a5aa97b51f1cad1d43d8aabbff4dc319c79a58cafc035218747c2f75daf8f2fb7c00c44da85b129113173d4722f5b201b6b4454062e9ea8ba78c5ca3cadaf7238b47bace5ce561804ae16b8f4b63da4645b8457a93793cbd64a7254f150781019de87ee42682940f3e70a88683d512bb2c3fb7b2434da5dedbb2d0b3fb8487c84da0d5c315bdd69c46fb05d23763f2191aabd5d5c2e12a10b8f002ff681bfd1b2ee0bf619d80d2a795eb22f2aa7b85d5ffb671a70c94809f0dafc5b73ea2fb0657bae23373b4931bc9fa321e8848ef78894e987bff150d7d671aee30b3931ac8c50e0b3b0868effc38bf48cd24b4b811a2995ac2a09122bed9fd9fa0c510a87b10290836ad06c8203397b56a78e9a0c61c77e56ccb4f1bc3d3fcaea7550f3503efe30f2d24f00891cb45620605fcfaa4292687b3a7db7c1c0554a93579e889a121fd8f72649b2402996a084d2381c5043166673b3849e4fd1e7ee4af24aa8ed443f56dfd6b68ffde4435a92cd7a4ac3bc77e1ad0cb728606cf08bf6386e5410f";
        let mut out576 = [0u8; 576];
        assert_eq!(
            bls_pairing(&g1_one, &g2_one, 1, &mut out576, || Ok(())).unwrap(),
            0
        );
        assert_eq!(hex::encode(out576), expected);

        // n == 0 fails
        assert_eq!(
            bls_pairing(&[], &[], 0, &mut out576, || Ok(())).unwrap(),
            -1
        );
    }

    #[test]
    fn spring_bls_map_and_fp_vectors() {
        // bls_g1_map(0) & non-zero (bls_primitives_tests.cpp:489-496)
        let mut out96 = [0u8; 96];
        assert_eq!(bls_g1_map(&[0u8; 48], &mut out96), 0);
        assert_eq!(
            hex::encode(out96),
            "15a40e7d0c871905db43ac11172e2f59acbc93fbd6f29750faf2d5454cfa732a37504ed19ade305c2d338f2b37a0a91133212273e76ea9ea9fdf2be2e8d42f3963cd476abce81651448cf5556b92ff40e28d78a34bc2519f71a06441990f2c09"
        );
        let e1 = hex::decode("6de1c03023f2b4e454559b97266ebc1f96cd5510c4f48e2acafbe73a536a1477f2c8d1c9b5f6615d01968ea59ef4fd07").unwrap();
        assert_eq!(bls_g1_map(&e1, &mut out96), 0);
        assert_eq!(
            hex::encode(out96),
            "2c7390d4bfbe0ccbaae9699aab5458d62f6d1aa91938b0ab0717249ad89209cb14ee8ed764a8952415382dbbfdef2312d5b2988b1ed7e6907d73ef2335cba7f9263b63003effa44ab8d6805d6ed0f08d87919230f0cb45d9ec35b2e0615d920f"
        );

        // bls_g2_map(0) & non-zero (bls_primitives_tests.cpp:558-565)
        let mut out192 = [0u8; 192];
        assert_eq!(bls_g2_map(&[0u8; 96], &mut out192), 0);
        assert_eq!(
            hex::encode(out192),
            "cebf24b3a427ffb720bdd7a6db5d078bf161cd790cec449d9b1dd32dd013f466e29cc28d8419e6d5f9eec96e89208301928865ac51d20bb4d44daec3277a8a42fa6fe995fa25706db09fe33db90d41237efaebb3862e2db05ba3b51821d1670a4159c35b8671620078d842a0c743b14f6034d3a00651f55df8e6cb9038d1ca95b8d2ba46326b2521c3a2d14436e060025cdfaa769a6e8030aebdee3c9a26c627ae764f9b196d26707fac12617c0e4ecf183fe605589d6707da0b3fa47797c604"
        );
        let e2 = hex::decode("1449dbb73bbcb48b3b752e02dfa0edb5ede9419d8b601d3caf6d4298447b1db2fad35b44e4203eb885f3ad27785d770eca5e3e2d0530cf2d49254ead13700b8277167500205e7f30efce24ae70d4b1fb160aa7ca820ce7b767a21b7107bc5f02").unwrap();
        assert_eq!(bls_g2_map(&e2, &mut out192), 0);
        assert_eq!(
            hex::encode(out192),
            "4d9e217a0f270f7b3857dade18b09df0ac351a80a32e9317d58c730cfdf2681e37c763c4ae047ef0f9470bdafa4b7e02b89873bfd72bd20a5e9a64d6c191db420f002d04c951f7715a7e44b154c8ecd133220028a93cfa9d9fbfec7bb733430da73dd04ed8249a290af8e2f7877127c09382737d1206b023f17eab887fe27dc4e62473b3ed8f21dc6d51efa9cb743605db76e8502a1adf2b1cc72e8a5499084e7ef4cc166727fcd9e8846874b6af1f7b0a7af30410a4027e440dea77c76dc70c"
        );

        // bls_g1_weighted_sum & bls_g2_weighted_sum (bls_primitives_tests.cpp:355-359)
        let g2_pts = hex::decode("3540d57f375cc54311317a2667ca62928a2cbffa3c1ef6a8227786b7c7c798b35a49ebfd7e29a92fd708ebcfcf34b90dbab296700beb73def3519258330910d131274149db20d2e90b0f088062c46fc0283eafce98c613ec797295cd1a2ea402c7ab724bd078bf98def513700a93a1525e8649adf9ade01f5929158f663a06bc899dde984b7469b9f3e4ef244561bb03d3764a30cd681216a6ccee7445032f8e4e562f2648c4f5aebbf8922c78f798c416af6a623da07dce71919ca56f906e19cbf8f05bce6dd49b34b038806af234c1d96269bb9043599049f0e582e8c94172682a326cf23df050f557ca0ec478c21038dfcf2f4785e4a4972a2b42b4e22ebec4a967adec4d5fa620c1afc9f3b2b8688a3b38ff3f51655b1aed776dd386b20aa2644a64366fb2f105efc45f1f552cbbc8ba6bc81b79314390fb246bff3f1f72a949127693d994e36d57df66141e0c1345ea0537c47cdc3b06253f69da0e77eddd96a0c0a1a51396cfdb85322a1d300cb673c4199989572d50d248924fad7d099d599360321906891e1b8ba1d417c791d42a01ce84ce390d46458346bf52587814f7530269244a7a8a74a95bb603da0ab8079f78631414763d5ed174dddcc63e141ffbdecf006648e3891bf96be79e9f977165b0c930547042c2e61cf3edde01159e83b909d75fc40409ea85f1941f0970d18074f2254668ca7f4ec7a3db06478985e95e410babe7166bd56beedd7f153298e6d8472d7188c8c280bfc091c131ea531d5c6b90bea9af1dd7167eaad78211d48f38d6be7543c60869fda5d9210c54200ce434988ce1362f33fec2f5fe787df83e127d26444a10a38c25ee3b8d93b32513d5d74d9d9b5788bdd9b268f20ec190280559e67a1a4e542b13281eb60e20725aa8b4abb5fc0b42589998a16850facb763b786736de04c7f9dbf2dbcf138cc21ffc339fd4b7f581757d6cfd42a392fca13b9d1b89419a68e4ad10aa9dbb3826849292d7c1b5f1d8750102056701dc89f6587f969e3cff756d706ecbb3044bd90af7b8eab6ee83592f26a930beccfa662b5135a70ac65a96c87a4e095c0a").unwrap();
        let g2_scs = hex::decode("d967d13a0bb8346d92f94c3f91f6b2040d736a0ffe01c11e0ee08891934d3a21e0598fdcb1f3bd5ddd88dddb9a41af4ff8aa8e47a0e992068b0d60c75bbc0d450ad8b46a274c18303e69e4e8dc4df5518166abaccbe2a80539389bcf53d033159aa7b0bb79d32a24e835cf7075bb96154656f7122216970081f533a1971cbf50").unwrap();
        assert_eq!(
            bls_g2_weighted_sum(&g2_pts, &g2_scs, 4, &mut out192, || Ok(())).unwrap(),
            0
        );
        assert_eq!(
            hex::encode(out192),
            "cabfc22b5e8228db0e18a378ece2e370d7aaf6c8c458feed8aeb64bf994a0b01aee824d99af50a8c67f9a170e70f7e12de79a98715e7a4a06d5b239ef0130b7fb183b36dc36458866d784c93cf6a7a33cfdf9e2584a353c5989b8775445e2c0bf45ce53bcb070562198a62cfa45d71f00705327ad1ab3e225bda5bf959c2714c96da0e99a3e2f8ccf54548f3f9bf56056d6fd87885684cf9d51bf305a9230cbf5712f72704f58e60e4c66c62fb2c7b3c559c5588c296b445bdab40ad0d0ac313"
        );

        // bls_fp_mod / bls_fp_mul / bls_fp_exp (bls_primitives_tests.cpp:678-826)
        let mut out48 = [0u8; 48];
        let p_minus_1 = hex::decode("AAAAFFFFFFFFFEB9FFFF53B1FEFFAB1E24F6B0F6A0D23067BF1285F3844B7764D7AC4B43B6A71B4B9AE67F39EA11011A").unwrap();
        let p_bytes = hex::decode("ABAAFFFFFFFFFEB9FFFF53B1FEFFAB1E24F6B0F6A0D23067BF1285F3844B7764D7AC4B43B6A71B4B9AE67F39EA11011A").unwrap();
        let mut one48 = [0u8; 48];
        one48[0] = 1;

        assert_eq!(bls_fp_mul(&p_bytes, &p_bytes, &mut out48), -1);
        assert_eq!(bls_fp_mul(&p_minus_1, &p_minus_1, &mut out48), 0);
        assert_eq!(out48, one48);

        assert_eq!(bls_fp_exp(&[0u8; 48], &[0u8; 64], &mut out48), 0);
        assert_eq!(out48, one48);

        let mut p_plus_1_64 = [0u8; 64];
        p_plus_1_64[..48].copy_from_slice(&hex::decode("ACAAFFFFFFFFFEB9FFFF53B1FEFFAB1E24F6B0F6A0D23067BF1285F3844B7764D7AC4B43B6A71B4B9AE67F39EA11011A").unwrap());
        assert_eq!(bls_fp_mod(&p_plus_1_64, &mut out48), 0);
        assert_eq!(out48, one48);
    }
}
