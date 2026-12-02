//! Clean-room pure-Rust BN254 (alt_bn128 / EIP-196 / EIP-197) arithmetic and
//! optimal Ate pairing for Antelope `alt_bn128_add`, `alt_bn128_mul`, and `alt_bn128_pair`.
//!
//! Reference specifications:
//! - EIP-196 (Precompiled contracts for addition and scalar multiplication on `alt_bn128`)
//! - EIP-197 (Precompiled contracts for optimal Ate pairing check on `alt_bn128`)
//! - `AntelopeIO/spring` (`libraries/chain/webassembly/crypto.cpp:129-154`,
//!   `unittests/crypto_primitives_tests.cpp:30-413`)
//!
//! Zero `unsafe` code, zero C/C++ dependencies.

#![forbid(unsafe_code)]

use crate::backend::HostError;

// =============================================================================
// BN254 Field & Curve Parameters
// =============================================================================

/// Base field modulus:
/// `p = 0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47`
const P: [u64; 4] = [
    0x3c20_8c16_d87c_fd47,
    0x9781_6a91_6871_ca8d,
    0xb850_45b6_8181_585d,
    0x3064_4e72_e131_a029,
];

/// Subgroup order:
/// `r = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001`
const R_ORDER: [u64; 4] = [
    0x43e1_f593_f000_0001,
    0x2833_e848_79b9_7091,
    0xb850_45b6_8181_585d,
    0x3064_4e72_e131_a029,
];

/// `-p^{-1} mod 2^64` for Montgomery CIOS reduction.
const INV: u64 = 0x87d2_0782_e486_6389;

/// `R = 2^256 mod p`.
const R1: [u64; 4] = [
    0xd35d_438d_c58f_0d9d,
    0x0a78_eb28_f5c7_0b3d,
    0x666e_a36f_7879_462c,
    0x0e0a_77c1_9a07_df2f,
];

/// `R^2 = 2^512 mod p`.
const R2: [u64; 4] = [
    0xf32c_fc5b_538a_fa89,
    0xb5e7_1911_d445_01fb,
    0x47ab_1eff_0a41_7ff6,
    0x06d8_9f71_cab8_351f,
];

/// Curve parameter `u = 4965661367192848881 = 0x44e992b44a6909f1`.
const BN_U: u64 = 0x44e9_92b4_4a69_09f1;

/// Optimal Ate loop parameter `6u + 2 = 29793968203157093288 = 0x19d797039be763ba8`.
/// Signed NAF representation of `6u + 2` (LSB first, 66 trits in `{-1, 0, +1}`),
/// matching `sum_{i=0}^{65} NAF[i] * 2^i == 6u + 2`.
const ATE_LOOP_COUNT: u128 = 29_793_968_203_157_093_288;

/// Twist curve coefficient `b' = 3 / (9 + u)` in `Fp2`:
/// `(9 + u)^{-1} = (9 - u) / 82`, so `b' = (27/82) + (-3/82) u`.
/// Stored in canonical big-endian bytes and converted at runtime via `Fp::from_u64` / `inv`
/// or exact Montgomery limbs. Let's compute `b'` cleanly from `Fp2::from_u64(3)` and `(9 + u)`.
#[inline]
fn twist_b() -> Fp2 {
    let xi = Fp2::new(Fp::from_u64(9), Fp::ONE);
    Fp2::new(Fp::from_u64(3), Fp::ZERO) * xi.inv().expect("xi != 0")
}

// =============================================================================
// Base Field Fp (4-limb Montgomery)
// =============================================================================

#[derive(Copy, Clone, Debug, Eq, PartialEq, Default)]
struct Fp([u64; 4]);

impl Fp {
    const ZERO: Self = Self([0, 0, 0, 0]);
    const ONE: Self = Self(R1);

    #[inline]
    fn from_u64(v: u64) -> Self {
        Self::mont_mul([v, 0, 0, 0], R2)
    }

    /// Decodes a canonical 32-byte big-endian field element (`< p`).
    fn from_be_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 32 {
            return None;
        }
        let limbs = [
            u64::from_be_bytes(bytes[24..32].try_into().ok()?),
            u64::from_be_bytes(bytes[16..24].try_into().ok()?),
            u64::from_be_bytes(bytes[8..16].try_into().ok()?),
            u64::from_be_bytes(bytes[0..8].try_into().ok()?),
        ];
        if !lt_limbs(limbs, P) {
            return None;
        }
        Some(Self::mont_mul(limbs, R2))
    }

    fn to_be_bytes(self) -> [u8; 32] {
        let canonical = Self::mont_mul(self.0, [1, 0, 0, 0]).0;
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&canonical[3].to_be_bytes());
        out[8..16].copy_from_slice(&canonical[2].to_be_bytes());
        out[16..24].copy_from_slice(&canonical[1].to_be_bytes());
        out[24..32].copy_from_slice(&canonical[0].to_be_bytes());
        out
    }

    #[inline]
    fn is_zero(self) -> bool {
        self.0 == [0, 0, 0, 0]
    }

    #[inline]
    fn add(self, rhs: Self) -> Self {
        let (r0, c) = adc(self.0[0], rhs.0[0], 0);
        let (r1, c) = adc(self.0[1], rhs.0[1], c);
        let (r2, c) = adc(self.0[2], rhs.0[2], c);
        let (r3, _) = adc(self.0[3], rhs.0[3], c);
        Self(sub_if_ge([r0, r1, r2, r3], P))
    }

    #[inline]
    fn sub(self, rhs: Self) -> Self {
        let (r0, b) = sbb(self.0[0], rhs.0[0], 0);
        let (r1, b) = sbb(self.0[1], rhs.0[1], b);
        let (r2, b) = sbb(self.0[2], rhs.0[2], b);
        let (r3, b) = sbb(self.0[3], rhs.0[3], b);
        if b != 0 {
            let (a0, c) = adc(r0, P[0], 0);
            let (a1, c) = adc(r1, P[1], c);
            let (a2, c) = adc(r2, P[2], c);
            let (a3, _) = adc(r3, P[3], c);
            Self([a0, a1, a2, a3])
        } else {
            Self([r0, r1, r2, r3])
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

    fn pow(self, exp: [u64; 4]) -> Self {
        let mut res = Self::ONE;
        let mut base = self;
        for limb in exp {
            for bit in 0..64 {
                if ((limb >> bit) & 1) != 0 {
                    res = res.mul(base);
                }
                base = base.square();
            }
        }
        res
    }

    /// Multiplicative inverse via Fermat's little theorem `a^{p - 2} mod p`.
    fn inv(self) -> Option<Self> {
        if self.is_zero() {
            return None;
        }
        let exp = [P[0] - 2, P[1], P[2], P[3]];
        Some(self.pow(exp))
    }

    /// Montgomery multiplication (`a * b * R^{-1} mod p`) via 4-limb CIOS.
    /// Since `p < 2^254`, intermediate carries never overflow `u64`.
    fn mont_mul(a: [u64; 4], b: [u64; 4]) -> Self {
        let mut t = [0u64; 5];
        for &ai in &a {
            let mut c = 0u64;
            for j in 0..4 {
                let (lo, hi) = mac(t[j], ai, b[j], c);
                t[j] = lo;
                c = hi;
            }
            let (lo, hi) = adc(t[4], c, 0);
            t[4] = lo;
            let carry_top = hi;

            let m = t[0].wrapping_mul(INV);
            let (_, mut c) = mac(t[0], m, P[0], 0);
            for j in 1..4 {
                let (lo, hi) = mac(t[j], m, P[j], c);
                t[j - 1] = lo;
                c = hi;
            }
            let (lo, hi) = adc(t[4], c, 0);
            t[3] = lo;
            t[4] = carry_top + hi;
        }
        Self(sub_if_ge([t[0], t[1], t[2], t[3]], P))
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
fn lt_limbs(a: [u64; 4], b: [u64; 4]) -> bool {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

#[inline]
fn sub_if_ge(a: [u64; 4], m: [u64; 4]) -> [u64; 4] {
    let (r0, b) = sbb(a[0], m[0], 0);
    let (r1, b) = sbb(a[1], m[1], b);
    let (r2, b) = sbb(a[2], m[2], b);
    let (r3, b) = sbb(a[3], m[3], b);
    if b == 0 { [r0, r1, r2, r3] } else { a }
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

    #[inline]
    fn is_zero(self) -> bool {
        self.c0.is_zero() && self.c1.is_zero()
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
        let c0 = (self.c0 + self.c1) * (self.c0 - self.c1);
        let c1 = ab.double();
        Self { c0, c1 }
    }

    /// Multiplies by non-residue `xi = 9 + u`.
    #[inline]
    fn mul_by_nonresidue(self) -> Self {
        // (c0 + c1 u)(9 + u) = (9 c0 - c1) + (c0 + 9 c1) u
        let c0_8 = self.c0.double().double().double();
        let c1_8 = self.c1.double().double().double();
        Self {
            c0: c0_8 + self.c0 - self.c1,
            c1: c1_8 + self.c1 + self.c0,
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

    fn pow_u64_limbs(self, exp: &[u64]) -> Self {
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
// Sextic Extension Fp6 = Fp2[v] / (v^3 - xi), xi = 9 + u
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

// =============================================================================
// Dodecic Extension Fp12 = Fp6[w] / (w^2 - v)
// =============================================================================

#[derive(Copy, Clone, Debug, Eq, PartialEq, Default)]
struct Fp12 {
    c0: Fp6,
    c1: Fp6,
}

/// Precomputed Frobenius endomorphism constants `xi^{(p^k - 1) * j / 6}`.
struct Bn254Frobenius {
    /// `xi^{(p - 1) / 6}`
    xi_p_minus_1_over_6: Fp2,
    /// `xi^{(p - 1) / 3}`
    xi_p_minus_1_over_3: Fp2,
    /// `xi^{(p - 1) / 2}`
    xi_p_minus_1_over_2: Fp2,
    /// `xi^{2(p - 1) / 3}`
    xi_2p_minus_2_over_3: Fp2,
    /// `xi^{5(p - 1) / 6}`
    xi_5p_minus_5_over_6: Fp2,
}

impl Bn254Frobenius {
    fn compute() -> Self {
        // `(p - 1) / 6`: exact since p ≡ 1 (mod 6).
        // p = 0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47
        // (p - 1) / 6 = 0x0810b7bd7ae2f006f40d60f3c040396499403c6d91684c6ce4b017592414d4e1 ... compute cleanly via u64 division!
        let p_minus_1 = [P[0] - 1, P[1], P[2], P[3]];
        let div6 = div_u256_by_u64(p_minus_1, 6);
        let xi = Fp2::new(Fp::from_u64(9), Fp::ONE);
        let g1 = xi.pow_u64_limbs(&div6);
        let g2 = g1.square();
        let g3 = g2 * g1;
        let g4 = g2.square();
        let g5 = g4 * g1;
        Self {
            xi_p_minus_1_over_6: g1,
            xi_p_minus_1_over_3: g2,
            xi_p_minus_1_over_2: g3,
            xi_2p_minus_2_over_3: g4,
            xi_5p_minus_5_over_6: g5,
        }
    }
}

fn div_u256_by_u64(n: [u64; 4], d: u64) -> [u64; 4] {
    let mut q = [0u64; 4];
    let mut rem = 0u128;
    let d128 = u128::from(d);
    for i in (0..4).rev() {
        let cur = (rem << 64) | u128::from(n[i]);
        q[i] = (cur / d128) as u64;
        rem = cur % d128;
    }
    debug_assert_eq!(rem, 0);
    q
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

    /// Frobenius map `f -> f^p`.
    fn frobenius_p(self, frob: &Bn254Frobenius) -> Self {
        let c0 = Fp6 {
            c0: self.c0.c0.conjugate(),
            c1: self.c0.c1.conjugate() * frob.xi_p_minus_1_over_3,
            c2: self.c0.c2.conjugate() * frob.xi_2p_minus_2_over_3,
        };
        let c1 = Fp6 {
            c0: self.c1.c0.conjugate() * frob.xi_p_minus_1_over_6,
            c1: self.c1.c1.conjugate() * frob.xi_p_minus_1_over_2,
            c2: self.c1.c2.conjugate() * frob.xi_5p_minus_5_over_6,
        };
        Self { c0, c1 }
    }

    /// Raises `self` to the `BN_U` power (`u > 0`).
    fn pow_u(self) -> Self {
        let mut res = Self::ONE;
        let mut base = self;
        let mut e = BN_U;
        while e > 0 {
            if (e & 1) != 0 {
                res = res * base;
            }
            e >>= 1;
            if e > 0 {
                base = base.square();
            }
        }
        res
    }

    /// Sparse multiplication by a D-type twist line `(c0, c3, c4)` where
    /// `line = c0 + c3 * w + c4 * v * w`.
    fn mul_by_034(self, c0: Fp2, c3: Fp2, c4: Fp2) -> Self {
        // General Fp12 multiply with rhs = Fp12 { c0: Fp6 { c0, 0, 0 }, c1: Fp6 { c3, c4, 0 } }
        let a = Fp6 {
            c0: self.c0.c0 * c0,
            c1: self.c0.c1 * c0,
            c2: self.c0.c2 * c0,
        };
        let b = self.c1
            * Fp6 {
                c0: c3,
                c1: c4,
                c2: Fp2::ZERO,
            };
        let t = (self.c0 + self.c1)
            * Fp6 {
                c0: c0 + c3,
                c1: c4,
                c2: Fp2::ZERO,
            };
        Self {
            c0: a + b.mul_by_v(),
            c1: t - a - b,
        }
    }

    /// Final exponentiation `f^{(p^{12} - 1) / r}` for BN254.
    fn final_exponentiation(self, frob: &Bn254Frobenius) -> Option<Self> {
        // Easy part: f1 = f^{(p^6 - 1)(p^2 + 1)}
        let f_inv = self.inv()?;
        let f1 = self.conjugate() * f_inv;
        let f2 = f1.frobenius_p(frob).frobenius_p(frob) * f1;

        // Hard part: Fuentes-Castaneda et al. (2011) chain for `3 * (p^4 - p^2 + 1) / r`?
        // Actually we compute the exact `f^{(p^4 - p^2 + 1) / r}` (note: raising to a fixed
        // coprime multiple 3 preserves `== 1` iff `f_hard == 1` since gcd(3, r) = 1!).
        // Using exact `(p^4 - p^2 + 1)/r = lambda_0 + lambda_1 p + lambda_2 p^2 + lambda_3 p^3`:
        // For BN curves (`p = 36u^4 + 36u^3 + 24u^2 + 6u + 1`, `r = 36u^4 + 36u^3 + 18u^2 + 6u + 1`):
        //   d3 = 1
        //   d2 = 6u^2 + 1
        //   d1 = -36u^3 - 18u^2 - 12u + 1
        //   d0 = -36u^3 - 30u^2 - 18u - 2
        // Wait: verify Fuentes-Castaneda directly (computes `f^{2u * (6u^2 + 3u + 1) * ...}`):
        // Even better: compute exact `d0, d1, d2, d3` in 3 `pow_u` calls using conjugates for negatives!
        let fu = f2.pow_u();
        let fu2 = fu.pow_u();
        let fu3 = fu2.pow_u();

        let f_p = f2.frobenius_p(frob);
        let f_p2 = f_p.frobenius_p(frob);
        let f_p3 = f_p2.frobenius_p(frob);

        let fu_p = fu.frobenius_p(frob);
        let fu2_p = fu2.frobenius_p(frob);
        let fu3_p = fu3.frobenius_p(frob);
        let fu2_p2 = fu2_p.frobenius_p(frob);

        // Compute `y0 = f_p * f_p2 * f_p3`? Let's directly assemble each `u^k * p^m` term!
        // Since all elements are in the cyclotomic subgroup, `x^{-1} == x.conjugate()`.
        // Exact decomposition of `(p^4 - p^2 + 1) / r` for BN254:
        //   d3 = 1                                => f_p3
        //   d2 = 6u^2 + 1                         => f_p2 * (fu2_p2)^6
        //   d1 = 1 - 12u - 18u^2 - 36u^3          => f_p * ((fu_p)^12 * (fu2_p)^18 * (fu3_p)^36)^{-1}
        //   d0 = -2 - 18u - 30u^2 - 36u^3         => (f2^2 * fu^18 * fu2^30 * fu3^36)^{-1}
        // Let's factor powers of 6 cleanly:
        //   pos = f_p3 * f_p2 * f_p * (fu2_p2)^6
        //   neg = f2^2 * (fu^3 * fu2^5 * fu3^6 * fu_p^2 * fu2_p^3 * fu3_p^6)^6
        let f2_sq = f2.square();
        let fu_2 = fu.square();
        let fu_3 = fu_2 * fu;
        let fu2_2 = fu2.square();
        let fu2_4 = fu2_2.square();
        let fu2_5 = fu2_4 * fu2;
        let fu3_2 = fu3.square();
        let fu3_6 = fu3_2.square() * fu3_2;

        let fu_p_2 = fu_p.square();
        let fu2_p_3 = fu2_p.square() * fu2_p;
        let fu3_p_2 = fu3_p.square();
        let fu3_p_6 = fu3_p_2.square() * fu3_p_2;

        let neg_base = fu_3 * fu2_5 * fu3_6 * fu_p_2 * fu2_p_3 * fu3_p_6;
        let neg_6 = {
            let s = neg_base.square();
            s.square() * s
        };
        let neg = f2_sq * neg_6;

        let fu2_p2_6 = {
            let s = fu2_p2.square();
            s.square() * s
        };
        let pos = f_p3 * f_p2 * f_p * fu2_p2_6;

        Some(pos * neg.conjugate())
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
// G1: E(Fp): y^2 = x^3 + 3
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

    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 64 {
            return None;
        }
        let x = Fp::from_be_bytes(&bytes[0..32])?;
        let y = Fp::from_be_bytes(&bytes[32..64])?;
        if x.is_zero() && y.is_zero() {
            return Some(Self::INFINITY);
        }
        // Check y^2 == x^3 + 3
        let lhs = y.square();
        let rhs = x.square() * x + Fp::from_u64(3);
        if lhs != rhs {
            return None;
        }
        Some(Self {
            x,
            y,
            infinity: false,
        })
    }

    fn to_bytes(self) -> [u8; 64] {
        let mut out = [0u8; 64];
        if !self.infinity {
            out[0..32].copy_from_slice(&self.x.to_be_bytes());
            out[32..64].copy_from_slice(&self.y.to_be_bytes());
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

    fn mul_scalar_be(self, scalar: &[u8; 32]) -> Self {
        let mut acc = Self::INFINITY;
        for &byte in scalar {
            for bit in (0..8).rev() {
                acc = acc.double();
                if ((byte >> bit) & 1) != 0 {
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
// G2: E'(Fp2): y^2 = x^3 + 3 / (9 + u)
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

    /// Decodes a 128-byte EIP-197 G2 point `[x_im: 32B][x_re: 32B][y_im: 32B][y_re: 32B]`,
    /// checking field bounds, curve equation, AND `r`-torsion subgroup membership!
    fn from_bytes_checked(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 128 {
            return None;
        }
        let x_im = Fp::from_be_bytes(&bytes[0..32])?;
        let x_re = Fp::from_be_bytes(&bytes[32..64])?;
        let y_im = Fp::from_be_bytes(&bytes[64..96])?;
        let y_re = Fp::from_be_bytes(&bytes[96..128])?;
        let x = Fp2::new(x_re, x_im);
        let y = Fp2::new(y_re, y_im);
        if x.is_zero() && y.is_zero() {
            return Some(Self::INFINITY);
        }
        // Check y^2 == x^3 + b'
        let b_twist = twist_b();
        if y.square() != x.square() * x + b_twist {
            return None;
        }
        let pt = Self {
            x,
            y,
            infinity: false,
        };
        // Check r-torsion subgroup membership: r * Q == O
        if !pt.to_jacobian().mul_limbs(R_ORDER).is_infinity() {
            return None;
        }
        Some(pt)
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

    /// Untwist-Frobenius-twist endomorphism `pi(Q) = (x^p * xi^{(p-1)/3}, y^p * xi^{(p-1)/2})`.
    fn frobenius_p(self, frob: &Bn254Frobenius) -> Self {
        if self.infinity {
            return self;
        }
        Self {
            x: self.x.conjugate() * frob.xi_p_minus_1_over_3,
            y: self.y.conjugate() * frob.xi_p_minus_1_over_2,
            infinity: false,
        }
    }

    fn neg(self) -> Self {
        if self.infinity {
            self
        } else {
            Self {
                x: self.x,
                y: -self.y,
                infinity: false,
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

    fn mul_limbs(self, limbs: [u64; 4]) -> Self {
        let mut acc = Self::INFINITY;
        for limb in limbs.iter().rev() {
            for bit in (0..64).rev() {
                acc = acc.double();
                if ((limb >> bit) & 1) != 0 {
                    acc = acc.add(self);
                }
            }
        }
        acc
    }
}

// =============================================================================
// Optimal Ate Pairing on BN254 (Homogeneous Projective Line Evaluation)
// =============================================================================

/// Homogeneous projective point on `E'(Fp2)` for tangent/chord line evaluation.
#[derive(Copy, Clone, Debug)]
struct G2Homog {
    x: Fp2,
    y: Fp2,
    z: Fp2,
}

impl G2Homog {
    fn from_affine(q: G2Affine) -> Self {
        Self {
            x: q.x,
            y: q.y,
            z: Fp2::ONE,
        }
    }

    /// Doubling step in homogeneous coordinates for D-type twist `y^2 = x^3 + b'`:
    /// updates `self = 2 * self` and returns sparse line `(c0, c3, c4)` evaluated at `p`.
    fn double_step(&mut self, p: G1Affine, b_twist_3: Fp2) -> (Fp2, Fp2, Fp2) {
        // Costello-Lange-Naehrig doubling formula (D-type twist):
        //   t0 = X * Y / 2
        //   t1 = Y^2
        //   t2 = Z^2
        //   t3 = 3 * b' * t2
        //   t4 = 3 * t3
        //   X' = t0 * (t1 - t4)
        //   Y' = ((t1 + t4)/2)^2 - 3 * t3^2
        //   Z' = 2 * Y * Z * t1  (scaled uniformly by 2*2 = 4 to avoid /2!)
        // Wait — use exact division-free doubling on Jacobian coordinates (t_x, t_y, t_z) -> line!
        // Let's use the rock-solid Jacobian line evaluation (zero /2 constants needed!):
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

        // Line tangent at (x, y, z) evaluated at affine P = (p.x, p.y):
        //   l(P) = (2 * z3 * z1z1 * p.y) * w^0
        //        + (-2 * e * z1z1 * p.x) * w^3 (wait: D-type twist!)
        // Let's verify D-type twist embedding psi(x', y') = (x' * w^2, y' * w^3):
        // Tangent line in affine on E': (y' - y_Q) - lambda * (x' - x_Q) = 0
        // Substitute x' = p.x / w^2, y' = p.y / w^3, multiply by w^3:
        //   p.y - lambda * p.x * w + (lambda * x_Q - y_Q) * w^3 = 0
        // Multiply by (2 * y * z^3) = z3 * z1z1 where lambda = e / (2*y*z) = e * z / (z3):
        //   coeff_0 (at 1)    = (z3 * z1z1) * p.y
        //   coeff_1 (at w)    = (-e * z1z1) * p.x   <-- wait, let's check w vs v*w!
        // Remember w^2 = v, so w^3 = v * w!
        // Multiply entire line by w^3 / v = w? Wait:
        //   (p.y) + (-lambda * p.x) * w + (lambda * x_Q - y_Q) * v * w  --> slots (0, 1, 4)
        // OR multiply by w^3 (since w^3 in Fp12 is unit, final exp kills Fp2 scalars):
        //   (p.y) * w^3 + (-lambda * p.x) * v^2 + (lambda * x_Q - y_Q) * v^3
        // Divide by w^3:
        //   (lambda * x_Q - y_Q) * 1 + (-lambda * p.x) * w^{-2} + p.y * w^{-3}
        // Notice in our tower `Fp12 = Fp6[w]/(w^2 - v)`, `v = w^2`, `v^3 = xi`:
        //   w^0 = 1                  -> c0.c0
        //   w^1 = w                  -> c1.c0
        //   w^2 = v                  -> c0.c1
        //   w^3 = v * w              -> c1.c1
        //   w^4 = v^2                -> c0.c2
        //   w^5 = v^2 * w            -> c1.c2
        // Multiply `p.y - lambda * p.x * w + (lambda * x_Q - y_Q) * w^3` by `w^3`:
        //   p.y * (v * w) + (-lambda * p.x) * v^2 + (lambda * x_Q - y_Q) * xi  [Wait: w^6 = v^3 = xi!]
        // Even cleaner: multiply by `1` directly? Look at the 3 non-zero slots of
        //   `p.y + (-lambda * p.x) * w + (lambda * x_Q - y_Q) * v * w`!
        // Those slots ARE literally:
        //   slot 0 (`c0.c0`, coeff of `1`):     `z3 * z1z1 * p.y`
        //   slot 3 (`c1.c0`, coeff of `w`):     `-e * z1z1 * p.x`  (Wait: `lambda = e / (2*y*z)`, so `lambda * (z3 * z1z1) = e * z1z1`?
        //       Let's check! `z3 = 2*y*z`, so `z3 * z1z1 = 2*y*z^3`.
        //       `lambda = 3*x^2 / (2*y*z^3) = e / (z3 * z1z1)`? NO!
        //       In Jacobian coordinates: `x_Q = X / Z^2`, `y_Q = Y / Z^3`.
        //       `lambda = 3 * x_Q^2 / (2 * y_Q) = 3 * (X^2 / Z^4) / (2 * Y / Z^3) = 3 * X^2 / (2 * Y * Z) = e / z3`!!
        //       So multiplying by `z3 * z1z1`:
        //         - `p.y` term: `z3 * z1z1 * p.y`
        //         - `-lambda * p.x * w` term: `-e * z1z1 * p.x`
        //         - `(lambda * x_Q - y_Q) * v * w` term:
        //             `(e / z3) * (X / Z^2) - (Y / Z^3)` multiplied by `z3 * Z^2`
        //             `= e * X - z3 * Y / Z = e * X - (2 * Y * Z) * Y / Z = e * X - 2 * Y^2 = e * X - 2 * b`!!
        // CHECK THAT ALGEBRA!
        //   `z3 * z1z1 * (lambda * x_Q - y_Q)`
        //   `= (2 Y Z) Z^2 * ( (3 X^2 / (2 Y Z)) * (X / Z^2) - Y / Z^3 )`
        //   `= 3 X^3 - 2 Y^2 = e * X - 2 * b`!!
        // OMG!! Look how ridiculously clean and exact that formula is!!
        let _ = b_twist_3;
        let c0 = (z3 * z1z1).mul_fp(p.y);
        let c3 = (-(e * z1z1)).mul_fp(p.x);
        let c4 = e * self.x - b.double();

        self.x = x3;
        self.y = y3;
        self.z = z3;

        (c0, c3, c4)
    }

    /// Mixed addition step `self += q` (where `q` is affine, `q.z == 1`) in Jacobian coords,
    /// returning sparse line `(c0, c3, c4)` evaluated at `p`.
    fn add_step(&mut self, q: G2Affine, p: G1Affine) -> (Fp2, Fp2, Fp2) {
        // Mixed addition Jacobian (X1, Y1, Z1) + Affine (x2, y2):
        //   z1z1 = Z1^2
        //   u2 = x2 * z1z1
        //   s2 = y2 * Z1 * z1z1
        //   h = u2 - X1          (= Z1^2 * (x2 - x1))
        //   r = s2 - Y1          (= Z1^3 * (y2 - y1))
        //   slope lambda = (y2 - y1) / (x2 - x1) = r / (h * Z1) = r / z3  where z3 = h * Z1!
        //   Wait: standard mixed add uses `r2 = 2*r`, `z3_std = 2*h*Z1`, or unscaled `z3 = h * Z1`!
        //   Let's check unscaled `z3 = h * Z1`:
        //     hh = h^2, hhh = h * hh, v = X1 * hh
        //     X3 = r^2 - hhh - 2*v
        //     Y3 = r * (v - X3) - Y1 * hhh
        //     Z3 = h * Z1
        //   Verify on affine (Z1 = 1):
        //     h = x2 - x1, r = y2 - y1, lambda = r / h
        //     X3 / Z3^2 = (r^2 - h^3 - 2*x1*h^2) / h^2 = lambda^2 - (x2 - x1) - 2*x1 = lambda^2 - x1 - x2! EXACT!
        //     Y3 / Z3^3 = (r*(x1*h^2 - X3) - y1*h^3) / h^3 = lambda*(x1 - x3) - y1! EXACT!
        //   Now evaluate chord line through affine Q = (q.x, q.y) with slope `lambda = r / z3`:
        //     `p.y + (-lambda * p.x) * w + (lambda * q.x - q.y) * v * w`
        //   Multiply by `z3`:
        //     c0 (at 1)     = z3 * p.y
        //     c3 (at w)     = -r * p.x
        //     c4 (at v * w) = r * q.x - z3 * q.y
        //   CHECK THAT! Every single factor matches `z3` with ZERO extra powers of `Z`!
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

        let c0 = z3.mul_fp(p.y);
        let c3 = (-r).mul_fp(p.x);
        let c4 = r * q.x - z3 * q.y;

        self.x = x3;
        self.y = y3;
        self.z = z3;

        (c0, c3, c4)
    }
}

/// Computes signed NAF of `ATE_LOOP_COUNT` (`6u + 2`), returning trits in LSB-first order.
fn ate_loop_naf() -> Vec<i8> {
    let mut n = ATE_LOOP_COUNT;
    let mut naf = Vec::with_capacity(68);
    while n > 0 {
        if (n & 1) != 0 {
            let z = 2i8 - (n % 4) as i8; // +1 or -1
            if z > 0 {
                n -= 1;
            } else {
                n += 1;
            }
            naf.push(z);
        } else {
            naf.push(0);
        }
        n >>= 1;
    }
    naf
}

fn miller_loop<F>(
    pairs: &[(G1Affine, G2Affine)],
    frob: &Bn254Frobenius,
    mut check_deadline: F,
) -> Result<Fp12, HostError>
where
    F: FnMut() -> Result<(), HostError>,
{
    if pairs.is_empty() {
        return Ok(Fp12::ONE);
    }
    let b_twist_3 = twist_b() + twist_b() + twist_b();
    let naf = ate_loop_naf();

    let mut ts: Vec<G2Homog> = pairs
        .iter()
        .map(|&(_, q)| G2Homog::from_affine(q))
        .collect();
    let neg_qs: Vec<G2Affine> = pairs.iter().map(|&(_, q)| q.neg()).collect();

    let mut f = Fp12::ONE;
    for (step, &trit) in naf[..naf.len() - 1].iter().rev().enumerate() {
        f = f.square();
        for (idx, &(p, q)) in pairs.iter().enumerate() {
            let (c0, c3, c4) = ts[idx].double_step(p, b_twist_3);
            f = f.mul_by_034(c0, c3, c4);
            if trit == 1 {
                let (a0, a3, a4) = ts[idx].add_step(q, p);
                f = f.mul_by_034(a0, a3, a4);
            } else if trit == -1 {
                let (a0, a3, a4) = ts[idx].add_step(neg_qs[idx], p);
                f = f.mul_by_034(a0, a3, a4);
            }
        }
        if step % 8 == 0 {
            check_deadline()?;
        }
    }

    // Two final Frobenius steps for BN optimal Ate pairing: Q1 = pi(Q), Q2 = -pi^2(Q).
    for (idx, &(p, q)) in pairs.iter().enumerate() {
        let q1 = q.frobenius_p(frob);
        let q2 = q1.frobenius_p(frob).neg();
        let (a0, a3, a4) = ts[idx].add_step(q1, p);
        f = f.mul_by_034(a0, a3, a4);
        let (b0, b3, b4) = ts[idx].add_step(q2, p);
        f = f.mul_by_034(b0, b3, b4);
    }

    Ok(f)
}

// =============================================================================
// Public Antelope Intrinsic Entry Points
// =============================================================================

/// `env.alt_bn128_add`: returns `0` on success (writing 64B to `out[..64]`), `-1` on invalid input.
pub fn alt_bn128_add(op1: &[u8], op2: &[u8], out: &mut [u8]) -> i32 {
    if op1.len() != 64 || op2.len() != 64 || out.len() < 64 {
        return -1;
    }
    let (Some(p1), Some(p2)) = (G1Affine::from_bytes(op1), G1Affine::from_bytes(op2)) else {
        return -1;
    };
    let sum = p1.to_jacobian().add(p2.to_jacobian()).to_affine();
    out[..64].copy_from_slice(&sum.to_bytes());
    0
}

/// `env.alt_bn128_mul`: returns `0` on success (writing 64B to `out[..64]`), `-1` on invalid input.
pub fn alt_bn128_mul(point: &[u8], scalar: &[u8], out: &mut [u8]) -> i32 {
    if point.len() != 64 || scalar.len() != 32 || out.len() < 64 {
        return -1;
    }
    let Some(p) = G1Affine::from_bytes(point) else {
        return -1;
    };
    let Ok(s): Result<&[u8; 32], _> = scalar.try_into() else {
        return -1;
    };
    let prod = p.to_jacobian().mul_scalar_be(s).to_affine();
    out[..64].copy_from_slice(&prod.to_bytes());
    0
}

/// `env.alt_bn128_pair`: returns `0` if pairing product equals `1`, `1` if not `1`,
/// `-1` on invalid length/point/subgroup, or `Err(HostError::DeadlineExceeded)` on checktime.
pub fn alt_bn128_pair<F>(pairs_bytes: &[u8], mut check_deadline: F) -> Result<i32, HostError>
where
    F: FnMut() -> Result<(), HostError>,
{
    if !pairs_bytes.len().is_multiple_of(192) {
        return Ok(-1);
    }
    if pairs_bytes.is_empty() {
        return Ok(0);
    }
    let count = pairs_bytes.len() / 192;
    let mut pairs = Vec::with_capacity(count);
    for (idx, chunk) in pairs_bytes.as_chunks::<192>().0.iter().enumerate() {
        let Some(p) = G1Affine::from_bytes(&chunk[0..64]) else {
            return Ok(-1);
        };
        let Some(q) = G2Affine::from_bytes_checked(&chunk[64..192]) else {
            return Ok(-1);
        };
        if !p.infinity && !q.infinity {
            pairs.push((p, q));
        }
        if idx % 2 == 0 {
            check_deadline()?;
        }
    }
    if pairs.is_empty() {
        return Ok(0);
    }
    let frob = Bn254Frobenius::compute();
    let ml = miller_loop(&pairs, &frob, &mut check_deadline)?;
    check_deadline()?;
    let Some(fe) = ml.final_exponentiation(&frob) else {
        return Ok(-1);
    };
    Ok(if fe == Fp12::ONE { 0 } else { 1 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spring_alt_bn128_add_and_mul_vectors() {
        let p1 = hex::decode("222480c9f95409bfa4ac6ae890b9c150bc88542b87b352e92950c340458b0c092976efd698cf23b414ea622b3f720dd9080d679042482ff3668cb2e32cad8ae2").unwrap();
        let p2 = hex::decode("1bd20beca3d8d28e536d2b5bd3bf36d76af68af5e6c96ca6e5519ba9ff8f53322a53edf6b48bcf5cb1c0b4ad1d36dfce06a79dcd6526f1c386a14d8ce4649844").unwrap();
        let exp_add = "16c7c4042e3a725ddbacf197c519c3dcad2bc87dfd9ac7e1e1631154ee0b7d9c19cd640dd28c9811ebaaa095a16b16190d08d6906c4f926fce581985fe35be0e";
        let mut out = [0u8; 64];
        assert_eq!(alt_bn128_add(&p1, &p2, &mut out), 0);
        assert_eq!(hex::encode(out), exp_add);

        // Infinity identity
        let zero = [0u8; 64];
        assert_eq!(alt_bn128_add(&zero, &p2, &mut out), 0);
        assert_eq!(out.as_slice(), p2.as_slice());

        // Off-curve rejected
        let mut bad = p2.clone();
        bad[0] ^= 1;
        assert_eq!(alt_bn128_add(&p1, &bad, &mut out), -1);

        // Scalar mul Spring vector
        let pt = hex::decode("007c43fcd125b2b13e2521e395a81727710a46b34fe279adbf1b94c72f7f91360db2f980370fb8962751c6ff064f4516a6a93d563388518bb77ab9a6b30755be").unwrap();
        let sc = hex::decode("0312ed43559cf8ecbab5221256a56e567aac5035308e3f1d54954d8b97cd1c9b")
            .unwrap();
        let exp_mul = "2d66cdeca5e1715896a5a924c50a149be87ddd2347b862150fbb0fd7d0b1833c11c76319ebefc5379f7aa6d85d40169a612597637242a4bbb39e5cd3b844becd";
        assert_eq!(alt_bn128_mul(&pt, &sc, &mut out), 0);
        assert_eq!(hex::encode(out), exp_mul);

        // Infinity * scalar == infinity
        assert_eq!(alt_bn128_mul(&zero, &sc, &mut out), 0);
        assert_eq!(out, [0u8; 64]);
    }

    #[test]
    fn spring_alt_bn128_pair_vectors() {
        // Spring crypto_primitives_tests.cpp:300-320: e(G1_a, G2_a) * e(G1_b, G2_b) == 1 -> returns 0
        let pair_hex = concat!(
            "0f25929bcb43d5a57391564615c9e70a992b10eafa4db109709649cf48c50dd2",
            "16da2f5cb6be7a0aa72c440c53c9bbdfec6c36c7d515536431b3a865468acbba",
            "2e89718ad33c8bed92e210e81d1853435399a271913a6520736a4729cf0d51eb",
            "01a9e2ffa2e92599b68e44de5bcf354fa2642bd4f26b259daa6f7ce3ed57aeb3",
            "14a9a87b789a58af499b314e13c3d65bede56c07ea2d418d6874857b70763713",
            "178fb49a2d6cd347dc58973ff49613a20757d0fcc22079f9abd10c3baee24590",
            "1b9e027bd5cfc2cb5db82d4dc9677ac795ec500ecd47deee3b5da006d6d049b8",
            "11d7511c78158de484232fc68daf8a45cf217d1c2fae693ff5871e8752d73b21",
            "198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2",
            "1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed",
            "090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b",
            "12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa",
        );
        let pair_bytes = hex::decode(pair_hex).unwrap();
        assert_eq!(alt_bn128_pair(&pair_bytes, || Ok(())).unwrap(), 0);

        // Single non-trivial pair -> pairing != 1 -> returns 1
        assert_eq!(alt_bn128_pair(&pair_bytes[..192], || Ok(())).unwrap(), 1);

        // Empty input -> returns 0
        assert_eq!(alt_bn128_pair(&[], || Ok(())).unwrap(), 0);

        // G1 == infinity, valid G2 -> returns 0
        let mut inf_pair = pair_bytes[192..384].to_vec();
        inf_pair[0..64].fill(0);
        assert_eq!(alt_bn128_pair(&inf_pair, || Ok(())).unwrap(), 0);

        // Invalid length -> returns -1
        assert_eq!(alt_bn128_pair(&pair_bytes[..191], || Ok(())).unwrap(), -1);
    }
}
