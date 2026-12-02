//! Deterministic binary fixture codec and pure-Rust executor for `softfloat_v1`.
//!
//! Each `softfloat_v1` fixture encodes `[u8 opcode]` followed by little-endian
//! raw IEEE-754 / integer bit patterns so neither the runner nor any IPC serializer
//! ever passes values through host-CPU floating-point registers or JSON numbers.
//!
//! Covers 100% of `antelope-softfloat` (**95 opcodes**):
//! - All **20** WebAssembly `f32` ops (`0x01..=0x10`, `0x30..=0x33`)
//! - All **20** WebAssembly `f64` ops (`0x11..=0x20`, `0x34..=0x37`)
//! - All **18** WebAssembly float/int conversion & truncation ops (`0x40..=0x51`;
//!   the 8 float-to-int truncations return [`OracleStatus::Trapped`] on trap)
//! - All **37** `f128` / `i128` SoftFloat & `env.*` compiler-builtin ops
//!   (`0x21..=0x2F`, `0x60..=0x75`)

use antelope_softfloat::{
    F32Bits, F64Bits, F128Bits, f32_abs, f32_add, f32_ceil, f32_copysign, f32_div, f32_eq,
    f32_floor, f32_ge, f32_gt, f32_le, f32_lt, f32_max, f32_min, f32_mul, f32_ne, f32_nearest,
    f32_neg, f32_promote, f32_sqrt, f32_sub, f32_to_f128, f32_to_i32_s, f32_to_i32_u, f32_to_i64_s,
    f32_to_i64_u, f32_to_i128, f32_to_ui128, f32_trunc, f64_abs, f64_add, f64_ceil, f64_copysign,
    f64_demote, f64_div, f64_eq, f64_floor, f64_ge, f64_gt, f64_le, f64_lt, f64_max, f64_min,
    f64_mul, f64_ne, f64_nearest, f64_neg, f64_sqrt, f64_sub, f64_to_f128, f64_to_i32_s,
    f64_to_i32_u, f64_to_i64_s, f64_to_i64_u, f64_to_i128, f64_to_ui128, f64_trunc, f128_add,
    f128_cmptf2, f128_div, f128_eq, f128_eqtf2, f128_getf2, f128_gttf2, f128_le, f128_letf2,
    f128_lt, f128_lttf2, f128_mul, f128_ne, f128_neg, f128_netf2, f128_sub, f128_to_f32,
    f128_to_f64, f128_to_i32, f128_to_i64, f128_to_i128, f128_to_ui32, f128_to_ui64, f128_to_ui128,
    f128_unordtf2, i32_to_f32, i32_to_f64, i32_to_f128, i64_to_f32, i64_to_f64, i64_to_f128,
    i128_to_f64, ui32_to_f32, ui32_to_f64, ui32_to_f128, ui64_to_f32, ui64_to_f64, ui64_to_f128,
    ui128_to_f64,
};

use crate::{
    ConformanceError, ConformanceOracle, FixtureEnvelope, HarnessKind, OracleResponse, OracleStatus,
};

/// Wire opcode tag for `softfloat_v1` binary fixtures (95 operations total).
///
/// The original 17 Phase 0 opcodes (`0x01..=0x07`, `0x11..=0x17`, `0x21..=0x23`)
/// preserve their exact wire tag values for backwards compatibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SoftFloatOpcode {
    // --- 20 WASM f32 operations ---
    /// `f32_add(a, b) -> u32`
    F32Add = 0x01,
    /// `f32_sub(a, b) -> u32`
    F32Sub = 0x02,
    /// `f32_mul(a, b) -> u32`
    F32Mul = 0x03,
    /// `f32_div(a, b) -> u32`
    F32Div = 0x04,
    /// `f32_sqrt(a) -> u32`
    F32Sqrt = 0x05,
    /// `f32_min(a, b) -> u32` (Antelope sNaN-preserving quirk)
    F32Min = 0x06,
    /// `f32_max(a, b) -> u32` (Antelope sNaN-preserving quirk)
    F32Max = 0x07,
    /// `f32_abs(a) -> u32`
    F32Abs = 0x08,
    /// `f32_neg(a) -> u32`
    F32Neg = 0x09,
    /// `f32_copysign(a, b) -> u32`
    F32Copysign = 0x0A,
    /// `f32_ceil(a) -> u32` (Antelope sNaN-preserving quirk)
    F32Ceil = 0x0B,
    /// `f32_floor(a) -> u32` (Antelope sNaN-preserving quirk)
    F32Floor = 0x0C,
    /// `f32_trunc(a) -> u32` (Antelope sNaN-preserving quirk)
    F32Trunc = 0x0D,
    /// `f32_nearest(a) -> u32` (Antelope sNaN-preserving quirk)
    F32Nearest = 0x0E,
    /// `f32_eq(a, b) -> u32` (`0` or `1`)
    F32Eq = 0x0F,
    /// `f32_ne(a, b) -> u32` (`0` or `1`)
    F32Ne = 0x10,

    // --- 20 WASM f64 operations ---
    /// `f64_add(a, b) -> u64`
    F64Add = 0x11,
    /// `f64_sub(a, b) -> u64`
    F64Sub = 0x12,
    /// `f64_mul(a, b) -> u64`
    F64Mul = 0x13,
    /// `f64_div(a, b) -> u64`
    F64Div = 0x14,
    /// `f64_sqrt(a) -> u64`
    F64Sqrt = 0x15,
    /// `f64_min(a, b) -> u64` (Antelope sNaN-preserving quirk)
    F64Min = 0x16,
    /// `f64_max(a, b) -> u64` (Antelope sNaN-preserving quirk)
    F64Max = 0x17,
    /// `f64_abs(a) -> u64`
    F64Abs = 0x18,
    /// `f64_neg(a) -> u64`
    F64Neg = 0x19,
    /// `f64_copysign(a, b) -> u64`
    F64Copysign = 0x1A,
    /// `f64_ceil(a) -> u64` (Antelope sNaN-preserving quirk)
    F64Ceil = 0x1B,
    /// `f64_floor(a) -> u64` (Antelope sNaN-preserving quirk)
    F64Floor = 0x1C,
    /// `f64_trunc(a) -> u64` (Antelope sNaN-preserving quirk)
    F64Trunc = 0x1D,
    /// `f64_nearest(a) -> u64` (Antelope sNaN-preserving quirk)
    F64Nearest = 0x1E,
    /// `f64_eq(a, b) -> u32` (`0` or `1`)
    F64Eq = 0x1F,
    /// `f64_ne(a, b) -> u32` (`0` or `1`)
    F64Ne = 0x20,

    // --- f128 core arithmetic & comparisons ---
    /// `f128_add(a, b) -> [u64; 2]` (`__addtf3`)
    F128Add = 0x21,
    /// `f128_sub(a, b) -> [u64; 2]` (`__subtf3`)
    F128Sub = 0x22,
    /// `f128_mul(a, b) -> [u64; 2]` (`__multf3`)
    F128Mul = 0x23,
    /// `f128_div(a, b) -> [u64; 2]` (`__divtf3`)
    F128Div = 0x24,
    /// `f128_neg(a) -> [u64; 2]` (`__negtf2`)
    F128Neg = 0x25,
    /// `f128_eq(a, b) -> u32` (`0` or `1`)
    F128Eq = 0x26,
    /// `f128_ne(a, b) -> u32` (`0` or `1`)
    F128Ne = 0x27,
    /// `f128_lt(a, b) -> u32` (`0` or `1`)
    F128Lt = 0x28,
    /// `f128_le(a, b) -> u32` (`0` or `1`)
    F128Le = 0x29,
    /// `f128_eqtf2(a, b) -> i32` (`__eqtf2`)
    F128Eqtf2 = 0x2A,
    /// `f128_netf2(a, b) -> i32` (`__netf2`)
    F128Netf2 = 0x2B,
    /// `f128_getf2(a, b) -> i32` (`__getf2`)
    F128Getf2 = 0x2C,
    /// `f128_gttf2(a, b) -> i32` (`__gttf2`)
    F128Gttf2 = 0x2D,
    /// `f128_letf2(a, b) -> i32` (`__letf2`)
    F128Letf2 = 0x2E,
    /// `f128_lttf2(a, b) -> i32` (`__lttf2`)
    F128Lttf2 = 0x2F,

    // --- Remaining WASM f32 / f64 ordered comparisons ---
    /// `f32_lt(a, b) -> u32` (`0` or `1`)
    F32Lt = 0x30,
    /// `f32_le(a, b) -> u32` (`0` or `1`)
    F32Le = 0x31,
    /// `f32_gt(a, b) -> u32` (`0` or `1`)
    F32Gt = 0x32,
    /// `f32_ge(a, b) -> u32` (`0` or `1`)
    F32Ge = 0x33,
    /// `f64_lt(a, b) -> u32` (`0` or `1`)
    F64Lt = 0x34,
    /// `f64_le(a, b) -> u32` (`0` or `1`)
    F64Le = 0x35,
    /// `f64_gt(a, b) -> u32` (`0` or `1`)
    F64Gt = 0x36,
    /// `f64_ge(a, b) -> u32` (`0` or `1`)
    F64Ge = 0x37,

    // --- 18 WASM conversion & truncation operations ---
    /// `f32_promote(a) -> u64`
    F32Promote = 0x40,
    /// `f64_demote(a) -> u32`
    F64Demote = 0x41,
    /// `f32_to_i32_s(a) -> i32` (traps on NaN/OOB -> `OracleStatus::Trapped`)
    F32TruncI32S = 0x42,
    /// `f64_to_i32_s(a) -> i32` (traps on NaN/OOB -> `OracleStatus::Trapped`)
    F64TruncI32S = 0x43,
    /// `f32_to_i32_u(a) -> u32` (traps on NaN/OOB -> `OracleStatus::Trapped`)
    F32TruncI32U = 0x44,
    /// `f64_to_i32_u(a) -> u32` (traps on NaN/OOB -> `OracleStatus::Trapped`)
    F64TruncI32U = 0x45,
    /// `f32_to_i64_s(a) -> i64` (traps on NaN/OOB -> `OracleStatus::Trapped`)
    F32TruncI64S = 0x46,
    /// `f64_to_i64_s(a) -> i64` (traps on NaN/OOB -> `OracleStatus::Trapped`)
    F64TruncI64S = 0x47,
    /// `f32_to_i64_u(a) -> u64` (traps on NaN/OOB -> `OracleStatus::Trapped`)
    F32TruncI64U = 0x48,
    /// `f64_to_i64_u(a) -> u64` (traps on NaN/OOB -> `OracleStatus::Trapped`)
    F64TruncI64U = 0x49,
    /// `i32_to_f32(a) -> u32`
    I32ToF32 = 0x4A,
    /// `i64_to_f32(a) -> u32`
    I64ToF32 = 0x4B,
    /// `ui32_to_f32(a) -> u32`
    Ui32ToF32 = 0x4C,
    /// `ui64_to_f32(a) -> u32`
    Ui64ToF32 = 0x4D,
    /// `i32_to_f64(a) -> u64`
    I32ToF64 = 0x4E,
    /// `i64_to_f64(a) -> u64`
    I64ToF64 = 0x4F,
    /// `ui32_to_f64(a) -> u64`
    Ui32ToF64 = 0x50,
    /// `ui64_to_f64(a) -> u64`
    Ui64ToF64 = 0x51,

    // --- Remaining f128 / i128 env.* compiler-builtin conversions & comparisons ---
    /// `f128_cmptf2(a, b) -> i32` (`__cmptf2`)
    F128Cmptf2 = 0x60,
    /// `f128_unordtf2(a, b) -> i32` (`__unordtf2`)
    F128Unordtf2 = 0x61,
    /// `f32_to_f128(a) -> [u64; 2]` (`__extendsftf2`)
    F32ToF128 = 0x62,
    /// `f64_to_f128(a) -> [u64; 2]` (`__extenddftf2`)
    F64ToF128 = 0x63,
    /// `f128_to_f32(a) -> u32` (`__trunctfsf2`)
    F128ToF32 = 0x64,
    /// `f128_to_f64(a) -> u64` (`__trunctfdf2`)
    F128ToF64 = 0x65,
    /// `i32_to_f128(a) -> [u64; 2]` (`__floatsitf`)
    I32ToF128 = 0x66,
    /// `ui32_to_f128(a) -> [u64; 2]` (`__floatunsitf`)
    Ui32ToF128 = 0x67,
    /// `i64_to_f128(a) -> [u64; 2]` (`__floatditf`)
    I64ToF128 = 0x68,
    /// `ui64_to_f128(a) -> [u64; 2]` (`__floatunditf`)
    Ui64ToF128 = 0x69,
    /// `f128_to_i32(a) -> i32` (`__fixtfsi`, round-nearest-even, non-trapping)
    F128ToI32 = 0x6A,
    /// `f128_to_ui32(a) -> u32` (`__fixunstfsi`, round-nearest-even, non-trapping)
    F128ToUi32 = 0x6B,
    /// `f128_to_i64(a) -> i64` (`__fixtfdi`, round-nearest-even, non-trapping)
    F128ToI64 = 0x6C,
    /// `f128_to_ui64(a) -> u64` (`__fixunstfdi`, round-nearest-even, non-trapping)
    F128ToUi64 = 0x6D,
    /// `f128_to_i128(a) -> i128` (`__fixtfti`)
    F128ToI128 = 0x6E,
    /// `f128_to_ui128(a) -> u128` (`__fixunstfti`)
    F128ToUi128 = 0x6F,
    /// `f32_to_i128(a) -> i128` (`__fixsfti`)
    F32ToI128 = 0x70,
    /// `f32_to_ui128(a) -> u128` (`__fixunssfti`)
    F32ToUi128 = 0x71,
    /// `f64_to_i128(a) -> i128` (`__fixdfti`)
    F64ToI128 = 0x72,
    /// `f64_to_ui128(a) -> u128` (`__fixunsdfti`)
    F64ToUi128 = 0x73,
    /// `i128_to_f64(a) -> u64` (`__floattidf`)
    I128ToF64 = 0x74,
    /// `ui128_to_f64(a) -> u64` (`__floatuntidf`)
    Ui128ToF64 = 0x75,
}

impl SoftFloatOpcode {
    /// Complete ordered list of all 95 `softfloat_v1` opcodes.
    pub const ALL: [Self; 95] = [
        Self::F32Add,
        Self::F32Sub,
        Self::F32Mul,
        Self::F32Div,
        Self::F32Sqrt,
        Self::F32Min,
        Self::F32Max,
        Self::F32Abs,
        Self::F32Neg,
        Self::F32Copysign,
        Self::F32Ceil,
        Self::F32Floor,
        Self::F32Trunc,
        Self::F32Nearest,
        Self::F32Eq,
        Self::F32Ne,
        Self::F64Add,
        Self::F64Sub,
        Self::F64Mul,
        Self::F64Div,
        Self::F64Sqrt,
        Self::F64Min,
        Self::F64Max,
        Self::F64Abs,
        Self::F64Neg,
        Self::F64Copysign,
        Self::F64Ceil,
        Self::F64Floor,
        Self::F64Trunc,
        Self::F64Nearest,
        Self::F64Eq,
        Self::F64Ne,
        Self::F128Add,
        Self::F128Sub,
        Self::F128Mul,
        Self::F128Div,
        Self::F128Neg,
        Self::F128Eq,
        Self::F128Ne,
        Self::F128Lt,
        Self::F128Le,
        Self::F128Eqtf2,
        Self::F128Netf2,
        Self::F128Getf2,
        Self::F128Gttf2,
        Self::F128Letf2,
        Self::F128Lttf2,
        Self::F32Lt,
        Self::F32Le,
        Self::F32Gt,
        Self::F32Ge,
        Self::F64Lt,
        Self::F64Le,
        Self::F64Gt,
        Self::F64Ge,
        Self::F32Promote,
        Self::F64Demote,
        Self::F32TruncI32S,
        Self::F64TruncI32S,
        Self::F32TruncI32U,
        Self::F64TruncI32U,
        Self::F32TruncI64S,
        Self::F64TruncI64S,
        Self::F32TruncI64U,
        Self::F64TruncI64U,
        Self::I32ToF32,
        Self::I64ToF32,
        Self::Ui32ToF32,
        Self::Ui64ToF32,
        Self::I32ToF64,
        Self::I64ToF64,
        Self::Ui32ToF64,
        Self::Ui64ToF64,
        Self::F128Cmptf2,
        Self::F128Unordtf2,
        Self::F32ToF128,
        Self::F64ToF128,
        Self::F128ToF32,
        Self::F128ToF64,
        Self::I32ToF128,
        Self::Ui32ToF128,
        Self::I64ToF128,
        Self::Ui64ToF128,
        Self::F128ToI32,
        Self::F128ToUi32,
        Self::F128ToI64,
        Self::F128ToUi64,
        Self::F128ToI128,
        Self::F128ToUi128,
        Self::F32ToI128,
        Self::F32ToUi128,
        Self::F64ToI128,
        Self::F64ToUi128,
        Self::I128ToF64,
        Self::Ui128ToF64,
    ];

    /// Parses a wire opcode tag byte.
    #[must_use]
    pub const fn from_byte(tag: u8) -> Option<Self> {
        match tag {
            0x01 => Some(Self::F32Add),
            0x02 => Some(Self::F32Sub),
            0x03 => Some(Self::F32Mul),
            0x04 => Some(Self::F32Div),
            0x05 => Some(Self::F32Sqrt),
            0x06 => Some(Self::F32Min),
            0x07 => Some(Self::F32Max),
            0x08 => Some(Self::F32Abs),
            0x09 => Some(Self::F32Neg),
            0x0A => Some(Self::F32Copysign),
            0x0B => Some(Self::F32Ceil),
            0x0C => Some(Self::F32Floor),
            0x0D => Some(Self::F32Trunc),
            0x0E => Some(Self::F32Nearest),
            0x0F => Some(Self::F32Eq),
            0x10 => Some(Self::F32Ne),
            0x11 => Some(Self::F64Add),
            0x12 => Some(Self::F64Sub),
            0x13 => Some(Self::F64Mul),
            0x14 => Some(Self::F64Div),
            0x15 => Some(Self::F64Sqrt),
            0x16 => Some(Self::F64Min),
            0x17 => Some(Self::F64Max),
            0x18 => Some(Self::F64Abs),
            0x19 => Some(Self::F64Neg),
            0x1A => Some(Self::F64Copysign),
            0x1B => Some(Self::F64Ceil),
            0x1C => Some(Self::F64Floor),
            0x1D => Some(Self::F64Trunc),
            0x1E => Some(Self::F64Nearest),
            0x1F => Some(Self::F64Eq),
            0x20 => Some(Self::F64Ne),
            0x21 => Some(Self::F128Add),
            0x22 => Some(Self::F128Sub),
            0x23 => Some(Self::F128Mul),
            0x24 => Some(Self::F128Div),
            0x25 => Some(Self::F128Neg),
            0x26 => Some(Self::F128Eq),
            0x27 => Some(Self::F128Ne),
            0x28 => Some(Self::F128Lt),
            0x29 => Some(Self::F128Le),
            0x2A => Some(Self::F128Eqtf2),
            0x2B => Some(Self::F128Netf2),
            0x2C => Some(Self::F128Getf2),
            0x2D => Some(Self::F128Gttf2),
            0x2E => Some(Self::F128Letf2),
            0x2F => Some(Self::F128Lttf2),
            0x30 => Some(Self::F32Lt),
            0x31 => Some(Self::F32Le),
            0x32 => Some(Self::F32Gt),
            0x33 => Some(Self::F32Ge),
            0x34 => Some(Self::F64Lt),
            0x35 => Some(Self::F64Le),
            0x36 => Some(Self::F64Gt),
            0x37 => Some(Self::F64Ge),
            0x40 => Some(Self::F32Promote),
            0x41 => Some(Self::F64Demote),
            0x42 => Some(Self::F32TruncI32S),
            0x43 => Some(Self::F64TruncI32S),
            0x44 => Some(Self::F32TruncI32U),
            0x45 => Some(Self::F64TruncI32U),
            0x46 => Some(Self::F32TruncI64S),
            0x47 => Some(Self::F64TruncI64S),
            0x48 => Some(Self::F32TruncI64U),
            0x49 => Some(Self::F64TruncI64U),
            0x4A => Some(Self::I32ToF32),
            0x4B => Some(Self::I64ToF32),
            0x4C => Some(Self::Ui32ToF32),
            0x4D => Some(Self::Ui64ToF32),
            0x4E => Some(Self::I32ToF64),
            0x4F => Some(Self::I64ToF64),
            0x50 => Some(Self::Ui32ToF64),
            0x51 => Some(Self::Ui64ToF64),
            0x60 => Some(Self::F128Cmptf2),
            0x61 => Some(Self::F128Unordtf2),
            0x62 => Some(Self::F32ToF128),
            0x63 => Some(Self::F64ToF128),
            0x64 => Some(Self::F128ToF32),
            0x65 => Some(Self::F128ToF64),
            0x66 => Some(Self::I32ToF128),
            0x67 => Some(Self::Ui32ToF128),
            0x68 => Some(Self::I64ToF128),
            0x69 => Some(Self::Ui64ToF128),
            0x6A => Some(Self::F128ToI32),
            0x6B => Some(Self::F128ToUi32),
            0x6C => Some(Self::F128ToI64),
            0x6D => Some(Self::F128ToUi64),
            0x6E => Some(Self::F128ToI128),
            0x6F => Some(Self::F128ToUi128),
            0x70 => Some(Self::F32ToI128),
            0x71 => Some(Self::F32ToUi128),
            0x72 => Some(Self::F64ToI128),
            0x73 => Some(Self::F64ToUi128),
            0x74 => Some(Self::I128ToF64),
            0x75 => Some(Self::Ui128ToF64),
            _ => None,
        }
    }
}

/// Encodes a unary 32-bit (`f32` / `i32` / `u32`) `softfloat_v1` input payload.
#[must_use]
pub fn encode_f32_unary(op: SoftFloatOpcode, a: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(5);
    out.push(op as u8);
    out.extend_from_slice(&a.to_le_bytes());
    out
}

/// Encodes a binary 32-bit (`f32`) `softfloat_v1` input payload.
#[must_use]
pub fn encode_f32_binary(op: SoftFloatOpcode, a: u32, b: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(9);
    out.push(op as u8);
    out.extend_from_slice(&a.to_le_bytes());
    out.extend_from_slice(&b.to_le_bytes());
    out
}

/// Encodes a unary 64-bit (`f64` / `i64` / `u64`) `softfloat_v1` input payload.
#[must_use]
pub fn encode_f64_unary(op: SoftFloatOpcode, a: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(9);
    out.push(op as u8);
    out.extend_from_slice(&a.to_le_bytes());
    out
}

/// Encodes a binary 64-bit (`f64`) `softfloat_v1` input payload.
#[must_use]
pub fn encode_f64_binary(op: SoftFloatOpcode, a: u64, b: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(17);
    out.push(op as u8);
    out.extend_from_slice(&a.to_le_bytes());
    out.extend_from_slice(&b.to_le_bytes());
    out
}

/// Encodes a unary 128-bit (`f128` `[lo, hi]` or `i128`/`u128`) `softfloat_v1` input payload.
#[must_use]
pub fn encode_f128_unary(op: SoftFloatOpcode, a: [u64; 2]) -> Vec<u8> {
    let mut out = Vec::with_capacity(17);
    out.push(op as u8);
    out.extend_from_slice(&a[0].to_le_bytes());
    out.extend_from_slice(&a[1].to_le_bytes());
    out
}

/// Encodes a binary `f128` `softfloat_v1` input payload (`[lo, hi]` word order).
#[must_use]
pub fn encode_f128_binary(op: SoftFloatOpcode, a: [u64; 2], b: [u64; 2]) -> Vec<u8> {
    let mut out = Vec::with_capacity(33);
    out.push(op as u8);
    out.extend_from_slice(&a[0].to_le_bytes());
    out.extend_from_slice(&a[1].to_le_bytes());
    out.extend_from_slice(&b[0].to_le_bytes());
    out.extend_from_slice(&b[1].to_le_bytes());
    out
}

/// Encodes a unary 128-bit integer (`i128`/`u128`) `softfloat_v1` input payload.
#[must_use]
pub fn encode_u128_unary(op: SoftFloatOpcode, a: u128) -> Vec<u8> {
    let mut out = Vec::with_capacity(17);
    out.push(op as u8);
    out.extend_from_slice(&a.to_le_bytes());
    out
}

fn read_u32_le(slice: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(slice.try_into().ok()?))
}

fn read_u64_le(slice: &[u8]) -> Option<u64> {
    Some(u64::from_le_bytes(slice.try_into().ok()?))
}

fn read_u128_le(slice: &[u8]) -> Option<u128> {
    Some(u128::from_le_bytes(slice.try_into().ok()?))
}

fn read_f128_le(slice: &[u8]) -> Option<F128Bits> {
    Some(F128Bits([
        read_u64_le(slice.get(0..8)?)?,
        read_u64_le(slice.get(8..16)?)?,
    ]))
}

fn f128_to_bytes(v: F128Bits) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    out.extend_from_slice(&v.lo().to_le_bytes());
    out.extend_from_slice(&v.hi().to_le_bytes());
    out
}

fn bad_len(expected: usize, actual: usize) -> (OracleStatus, Vec<u8>, Option<String>) {
    (
        OracleStatus::Rejected,
        Vec::new(),
        Some(format!("expected {expected} operand bytes, got {actual}")),
    )
}

fn trapped(msg: &'static str) -> (OracleStatus, Vec<u8>, Option<String>) {
    (OracleStatus::Trapped, Vec::new(), Some(msg.into()))
}

/// Executes a single binary `softfloat_v1` fixture payload using [`antelope_softfloat`].
///
/// - Malformed payloads or unknown opcodes deterministically return [`OracleStatus::Rejected`].
/// - Trapping WASM float-to-integer truncations return [`OracleStatus::Trapped`].
#[must_use]
pub fn execute_softfloat_v1(input: &[u8]) -> (OracleStatus, Vec<u8>, Option<String>) {
    let Some((&tag, rest)) = input.split_first() else {
        return (
            OracleStatus::Rejected,
            Vec::new(),
            Some("empty softfloat_v1 input".into()),
        );
    };
    let Some(op) = SoftFloatOpcode::from_byte(tag) else {
        return (
            OracleStatus::Rejected,
            Vec::new(),
            Some(format!("unknown softfloat_v1 opcode 0x{tag:02x}")),
        );
    };

    match op {
        // Unary 4-byte operand ops
        SoftFloatOpcode::F32Sqrt
        | SoftFloatOpcode::F32Abs
        | SoftFloatOpcode::F32Neg
        | SoftFloatOpcode::F32Ceil
        | SoftFloatOpcode::F32Floor
        | SoftFloatOpcode::F32Trunc
        | SoftFloatOpcode::F32Nearest
        | SoftFloatOpcode::F32Promote
        | SoftFloatOpcode::F32TruncI32S
        | SoftFloatOpcode::F32TruncI32U
        | SoftFloatOpcode::F32TruncI64S
        | SoftFloatOpcode::F32TruncI64U
        | SoftFloatOpcode::I32ToF32
        | SoftFloatOpcode::Ui32ToF32
        | SoftFloatOpcode::I32ToF64
        | SoftFloatOpcode::Ui32ToF64
        | SoftFloatOpcode::F32ToF128
        | SoftFloatOpcode::I32ToF128
        | SoftFloatOpcode::Ui32ToF128
        | SoftFloatOpcode::F32ToI128
        | SoftFloatOpcode::F32ToUi128 => {
            if rest.len() != 4 {
                return bad_len(4, rest.len());
            }
            let raw = read_u32_le(rest).unwrap_or(0);
            let f = F32Bits(raw);
            match op {
                SoftFloatOpcode::F32Sqrt => (
                    OracleStatus::Ok,
                    f32_sqrt(f).to_bits().to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F32Abs => (
                    OracleStatus::Ok,
                    f32_abs(f).to_bits().to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F32Neg => (
                    OracleStatus::Ok,
                    f32_neg(f).to_bits().to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F32Ceil => (
                    OracleStatus::Ok,
                    f32_ceil(f).to_bits().to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F32Floor => (
                    OracleStatus::Ok,
                    f32_floor(f).to_bits().to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F32Trunc => (
                    OracleStatus::Ok,
                    f32_trunc(f).to_bits().to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F32Nearest => (
                    OracleStatus::Ok,
                    f32_nearest(f).to_bits().to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F32Promote => (
                    OracleStatus::Ok,
                    f32_promote(f).to_bits().to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F32TruncI32S => match f32_to_i32_s(f) {
                    Some(v) => (OracleStatus::Ok, v.to_le_bytes().to_vec(), None),
                    None => trapped("f32_to_i32_s trap"),
                },
                SoftFloatOpcode::F32TruncI32U => match f32_to_i32_u(f) {
                    Some(v) => (OracleStatus::Ok, v.to_le_bytes().to_vec(), None),
                    None => trapped("f32_to_i32_u trap"),
                },
                SoftFloatOpcode::F32TruncI64S => match f32_to_i64_s(f) {
                    Some(v) => (OracleStatus::Ok, v.to_le_bytes().to_vec(), None),
                    None => trapped("f32_to_i64_s trap"),
                },
                SoftFloatOpcode::F32TruncI64U => match f32_to_i64_u(f) {
                    Some(v) => (OracleStatus::Ok, v.to_le_bytes().to_vec(), None),
                    None => trapped("f32_to_i64_u trap"),
                },
                SoftFloatOpcode::I32ToF32 => (
                    OracleStatus::Ok,
                    i32_to_f32(raw as i32).to_bits().to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::Ui32ToF32 => (
                    OracleStatus::Ok,
                    ui32_to_f32(raw).to_bits().to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::I32ToF64 => (
                    OracleStatus::Ok,
                    i32_to_f64(raw as i32).to_bits().to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::Ui32ToF64 => (
                    OracleStatus::Ok,
                    ui32_to_f64(raw).to_bits().to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F32ToF128 => {
                    (OracleStatus::Ok, f128_to_bytes(f32_to_f128(f)), None)
                }
                SoftFloatOpcode::I32ToF128 => (
                    OracleStatus::Ok,
                    f128_to_bytes(i32_to_f128(raw as i32)),
                    None,
                ),
                SoftFloatOpcode::Ui32ToF128 => {
                    (OracleStatus::Ok, f128_to_bytes(ui32_to_f128(raw)), None)
                }
                SoftFloatOpcode::F32ToI128 => (
                    OracleStatus::Ok,
                    f32_to_i128(f).to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F32ToUi128 => (
                    OracleStatus::Ok,
                    f32_to_ui128(f).to_le_bytes().to_vec(),
                    None,
                ),
                _ => unreachable!(),
            }
        }

        // Binary 4+4=8 byte operand ops (f32)
        SoftFloatOpcode::F32Add
        | SoftFloatOpcode::F32Sub
        | SoftFloatOpcode::F32Mul
        | SoftFloatOpcode::F32Div
        | SoftFloatOpcode::F32Min
        | SoftFloatOpcode::F32Max
        | SoftFloatOpcode::F32Copysign
        | SoftFloatOpcode::F32Eq
        | SoftFloatOpcode::F32Ne
        | SoftFloatOpcode::F32Lt
        | SoftFloatOpcode::F32Le
        | SoftFloatOpcode::F32Gt
        | SoftFloatOpcode::F32Ge => {
            if rest.len() != 8 {
                return bad_len(8, rest.len());
            }
            let a = F32Bits(read_u32_le(&rest[0..4]).unwrap_or(0));
            let b = F32Bits(read_u32_le(&rest[4..8]).unwrap_or(0));
            let bits = match op {
                SoftFloatOpcode::F32Add => f32_add(a, b).to_bits(),
                SoftFloatOpcode::F32Sub => f32_sub(a, b).to_bits(),
                SoftFloatOpcode::F32Mul => f32_mul(a, b).to_bits(),
                SoftFloatOpcode::F32Div => f32_div(a, b).to_bits(),
                SoftFloatOpcode::F32Min => f32_min(a, b).to_bits(),
                SoftFloatOpcode::F32Max => f32_max(a, b).to_bits(),
                SoftFloatOpcode::F32Copysign => f32_copysign(a, b).to_bits(),
                SoftFloatOpcode::F32Eq => u32::from(f32_eq(a, b)),
                SoftFloatOpcode::F32Ne => u32::from(f32_ne(a, b)),
                SoftFloatOpcode::F32Lt => u32::from(f32_lt(a, b)),
                SoftFloatOpcode::F32Le => u32::from(f32_le(a, b)),
                SoftFloatOpcode::F32Gt => u32::from(f32_gt(a, b)),
                SoftFloatOpcode::F32Ge => u32::from(f32_ge(a, b)),
                _ => unreachable!(),
            };
            (OracleStatus::Ok, bits.to_le_bytes().to_vec(), None)
        }

        // Unary 8-byte operand ops (f64 / i64 / u64)
        SoftFloatOpcode::F64Sqrt
        | SoftFloatOpcode::F64Abs
        | SoftFloatOpcode::F64Neg
        | SoftFloatOpcode::F64Ceil
        | SoftFloatOpcode::F64Floor
        | SoftFloatOpcode::F64Trunc
        | SoftFloatOpcode::F64Nearest
        | SoftFloatOpcode::F64Demote
        | SoftFloatOpcode::F64TruncI32S
        | SoftFloatOpcode::F64TruncI32U
        | SoftFloatOpcode::F64TruncI64S
        | SoftFloatOpcode::F64TruncI64U
        | SoftFloatOpcode::I64ToF32
        | SoftFloatOpcode::Ui64ToF32
        | SoftFloatOpcode::I64ToF64
        | SoftFloatOpcode::Ui64ToF64
        | SoftFloatOpcode::F64ToF128
        | SoftFloatOpcode::I64ToF128
        | SoftFloatOpcode::Ui64ToF128
        | SoftFloatOpcode::F64ToI128
        | SoftFloatOpcode::F64ToUi128 => {
            if rest.len() != 8 {
                return bad_len(8, rest.len());
            }
            let raw = read_u64_le(rest).unwrap_or(0);
            let f = F64Bits(raw);
            match op {
                SoftFloatOpcode::F64Sqrt => (
                    OracleStatus::Ok,
                    f64_sqrt(f).to_bits().to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F64Abs => (
                    OracleStatus::Ok,
                    f64_abs(f).to_bits().to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F64Neg => (
                    OracleStatus::Ok,
                    f64_neg(f).to_bits().to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F64Ceil => (
                    OracleStatus::Ok,
                    f64_ceil(f).to_bits().to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F64Floor => (
                    OracleStatus::Ok,
                    f64_floor(f).to_bits().to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F64Trunc => (
                    OracleStatus::Ok,
                    f64_trunc(f).to_bits().to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F64Nearest => (
                    OracleStatus::Ok,
                    f64_nearest(f).to_bits().to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F64Demote => (
                    OracleStatus::Ok,
                    f64_demote(f).to_bits().to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F64TruncI32S => match f64_to_i32_s(f) {
                    Some(v) => (OracleStatus::Ok, v.to_le_bytes().to_vec(), None),
                    None => trapped("f64_to_i32_s trap"),
                },
                SoftFloatOpcode::F64TruncI32U => match f64_to_i32_u(f) {
                    Some(v) => (OracleStatus::Ok, v.to_le_bytes().to_vec(), None),
                    None => trapped("f64_to_i32_u trap"),
                },
                SoftFloatOpcode::F64TruncI64S => match f64_to_i64_s(f) {
                    Some(v) => (OracleStatus::Ok, v.to_le_bytes().to_vec(), None),
                    None => trapped("f64_to_i64_s trap"),
                },
                SoftFloatOpcode::F64TruncI64U => match f64_to_i64_u(f) {
                    Some(v) => (OracleStatus::Ok, v.to_le_bytes().to_vec(), None),
                    None => trapped("f64_to_i64_u trap"),
                },
                SoftFloatOpcode::I64ToF32 => (
                    OracleStatus::Ok,
                    i64_to_f32(raw as i64).to_bits().to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::Ui64ToF32 => (
                    OracleStatus::Ok,
                    ui64_to_f32(raw).to_bits().to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::I64ToF64 => (
                    OracleStatus::Ok,
                    i64_to_f64(raw as i64).to_bits().to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::Ui64ToF64 => (
                    OracleStatus::Ok,
                    ui64_to_f64(raw).to_bits().to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F64ToF128 => {
                    (OracleStatus::Ok, f128_to_bytes(f64_to_f128(f)), None)
                }
                SoftFloatOpcode::I64ToF128 => (
                    OracleStatus::Ok,
                    f128_to_bytes(i64_to_f128(raw as i64)),
                    None,
                ),
                SoftFloatOpcode::Ui64ToF128 => {
                    (OracleStatus::Ok, f128_to_bytes(ui64_to_f128(raw)), None)
                }
                SoftFloatOpcode::F64ToI128 => (
                    OracleStatus::Ok,
                    f64_to_i128(f).to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F64ToUi128 => (
                    OracleStatus::Ok,
                    f64_to_ui128(f).to_le_bytes().to_vec(),
                    None,
                ),
                _ => unreachable!(),
            }
        }

        // Binary 8+8=16 byte operand ops (f64)
        SoftFloatOpcode::F64Add
        | SoftFloatOpcode::F64Sub
        | SoftFloatOpcode::F64Mul
        | SoftFloatOpcode::F64Div
        | SoftFloatOpcode::F64Min
        | SoftFloatOpcode::F64Max
        | SoftFloatOpcode::F64Copysign
        | SoftFloatOpcode::F64Eq
        | SoftFloatOpcode::F64Ne
        | SoftFloatOpcode::F64Lt
        | SoftFloatOpcode::F64Le
        | SoftFloatOpcode::F64Gt
        | SoftFloatOpcode::F64Ge => {
            if rest.len() != 16 {
                return bad_len(16, rest.len());
            }
            let a = F64Bits(read_u64_le(&rest[0..8]).unwrap_or(0));
            let b = F64Bits(read_u64_le(&rest[8..16]).unwrap_or(0));
            match op {
                SoftFloatOpcode::F64Add => (
                    OracleStatus::Ok,
                    f64_add(a, b).to_bits().to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F64Sub => (
                    OracleStatus::Ok,
                    f64_sub(a, b).to_bits().to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F64Mul => (
                    OracleStatus::Ok,
                    f64_mul(a, b).to_bits().to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F64Div => (
                    OracleStatus::Ok,
                    f64_div(a, b).to_bits().to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F64Min => (
                    OracleStatus::Ok,
                    f64_min(a, b).to_bits().to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F64Max => (
                    OracleStatus::Ok,
                    f64_max(a, b).to_bits().to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F64Copysign => (
                    OracleStatus::Ok,
                    f64_copysign(a, b).to_bits().to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F64Eq => (
                    OracleStatus::Ok,
                    u32::from(f64_eq(a, b)).to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F64Ne => (
                    OracleStatus::Ok,
                    u32::from(f64_ne(a, b)).to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F64Lt => (
                    OracleStatus::Ok,
                    u32::from(f64_lt(a, b)).to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F64Le => (
                    OracleStatus::Ok,
                    u32::from(f64_le(a, b)).to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F64Gt => (
                    OracleStatus::Ok,
                    u32::from(f64_gt(a, b)).to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F64Ge => (
                    OracleStatus::Ok,
                    u32::from(f64_ge(a, b)).to_le_bytes().to_vec(),
                    None,
                ),
                _ => unreachable!(),
            }
        }

        // Unary 16-byte operand ops (f128 / i128 / u128)
        SoftFloatOpcode::F128Neg
        | SoftFloatOpcode::F128ToF32
        | SoftFloatOpcode::F128ToF64
        | SoftFloatOpcode::F128ToI32
        | SoftFloatOpcode::F128ToUi32
        | SoftFloatOpcode::F128ToI64
        | SoftFloatOpcode::F128ToUi64
        | SoftFloatOpcode::F128ToI128
        | SoftFloatOpcode::F128ToUi128
        | SoftFloatOpcode::I128ToF64
        | SoftFloatOpcode::Ui128ToF64 => {
            if rest.len() != 16 {
                return bad_len(16, rest.len());
            }
            match op {
                SoftFloatOpcode::I128ToF64 => {
                    let v = read_u128_le(rest).unwrap_or(0) as i128;
                    (
                        OracleStatus::Ok,
                        i128_to_f64(v).to_bits().to_le_bytes().to_vec(),
                        None,
                    )
                }
                SoftFloatOpcode::Ui128ToF64 => {
                    let v = read_u128_le(rest).unwrap_or(0);
                    (
                        OracleStatus::Ok,
                        ui128_to_f64(v).to_bits().to_le_bytes().to_vec(),
                        None,
                    )
                }
                _ => {
                    let a = read_f128_le(rest).unwrap_or(F128Bits::POS_ZERO);
                    match op {
                        SoftFloatOpcode::F128Neg => {
                            (OracleStatus::Ok, f128_to_bytes(f128_neg(a)), None)
                        }
                        SoftFloatOpcode::F128ToF32 => (
                            OracleStatus::Ok,
                            f128_to_f32(a).to_bits().to_le_bytes().to_vec(),
                            None,
                        ),
                        SoftFloatOpcode::F128ToF64 => (
                            OracleStatus::Ok,
                            f128_to_f64(a).to_bits().to_le_bytes().to_vec(),
                            None,
                        ),
                        SoftFloatOpcode::F128ToI32 => (
                            OracleStatus::Ok,
                            f128_to_i32(a).to_le_bytes().to_vec(),
                            None,
                        ),
                        SoftFloatOpcode::F128ToUi32 => (
                            OracleStatus::Ok,
                            f128_to_ui32(a).to_le_bytes().to_vec(),
                            None,
                        ),
                        SoftFloatOpcode::F128ToI64 => (
                            OracleStatus::Ok,
                            f128_to_i64(a).to_le_bytes().to_vec(),
                            None,
                        ),
                        SoftFloatOpcode::F128ToUi64 => (
                            OracleStatus::Ok,
                            f128_to_ui64(a).to_le_bytes().to_vec(),
                            None,
                        ),
                        SoftFloatOpcode::F128ToI128 => (
                            OracleStatus::Ok,
                            f128_to_i128(a).to_le_bytes().to_vec(),
                            None,
                        ),
                        SoftFloatOpcode::F128ToUi128 => (
                            OracleStatus::Ok,
                            f128_to_ui128(a).to_le_bytes().to_vec(),
                            None,
                        ),
                        _ => unreachable!(),
                    }
                }
            }
        }

        // Binary 16+16=32 byte operand ops (f128)
        SoftFloatOpcode::F128Add
        | SoftFloatOpcode::F128Sub
        | SoftFloatOpcode::F128Mul
        | SoftFloatOpcode::F128Div
        | SoftFloatOpcode::F128Eq
        | SoftFloatOpcode::F128Ne
        | SoftFloatOpcode::F128Lt
        | SoftFloatOpcode::F128Le
        | SoftFloatOpcode::F128Eqtf2
        | SoftFloatOpcode::F128Netf2
        | SoftFloatOpcode::F128Getf2
        | SoftFloatOpcode::F128Gttf2
        | SoftFloatOpcode::F128Letf2
        | SoftFloatOpcode::F128Lttf2
        | SoftFloatOpcode::F128Cmptf2
        | SoftFloatOpcode::F128Unordtf2 => {
            if rest.len() != 32 {
                return bad_len(32, rest.len());
            }
            let a = read_f128_le(&rest[0..16]).unwrap_or(F128Bits::POS_ZERO);
            let b = read_f128_le(&rest[16..32]).unwrap_or(F128Bits::POS_ZERO);
            match op {
                SoftFloatOpcode::F128Add => (OracleStatus::Ok, f128_to_bytes(f128_add(a, b)), None),
                SoftFloatOpcode::F128Sub => (OracleStatus::Ok, f128_to_bytes(f128_sub(a, b)), None),
                SoftFloatOpcode::F128Mul => (OracleStatus::Ok, f128_to_bytes(f128_mul(a, b)), None),
                SoftFloatOpcode::F128Div => (OracleStatus::Ok, f128_to_bytes(f128_div(a, b)), None),
                SoftFloatOpcode::F128Eq => (
                    OracleStatus::Ok,
                    u32::from(f128_eq(a, b)).to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F128Ne => (
                    OracleStatus::Ok,
                    u32::from(f128_ne(a, b)).to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F128Lt => (
                    OracleStatus::Ok,
                    u32::from(f128_lt(a, b)).to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F128Le => (
                    OracleStatus::Ok,
                    u32::from(f128_le(a, b)).to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F128Eqtf2 => (
                    OracleStatus::Ok,
                    f128_eqtf2(a, b).to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F128Netf2 => (
                    OracleStatus::Ok,
                    f128_netf2(a, b).to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F128Getf2 => (
                    OracleStatus::Ok,
                    f128_getf2(a, b).to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F128Gttf2 => (
                    OracleStatus::Ok,
                    f128_gttf2(a, b).to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F128Letf2 => (
                    OracleStatus::Ok,
                    f128_letf2(a, b).to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F128Lttf2 => (
                    OracleStatus::Ok,
                    f128_lttf2(a, b).to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F128Cmptf2 => (
                    OracleStatus::Ok,
                    f128_cmptf2(a, b).to_le_bytes().to_vec(),
                    None,
                ),
                SoftFloatOpcode::F128Unordtf2 => (
                    OracleStatus::Ok,
                    f128_unordtf2(a, b).to_le_bytes().to_vec(),
                    None,
                ),
                _ => unreachable!(),
            }
        }
    }
}

/// In-process pure-Rust [`ConformanceOracle`] backing `softfloat_v1` directly via `antelope-softfloat`.
#[derive(Debug, Clone)]
pub struct RustSoftFloatOracle {
    name: String,
}

impl RustSoftFloatOracle {
    /// Creates a new in-process SoftFloat oracle with default identifier `"antelope-rust-softfloat"`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            name: "antelope-rust-softfloat".into(),
        }
    }

    /// Creates a new in-process SoftFloat oracle with a custom identifier.
    #[must_use]
    pub fn with_name(name: impl Into<String>) -> Self {
        Self { name: name.into() }
    }
}

impl Default for RustSoftFloatOracle {
    fn default() -> Self {
        Self::new()
    }
}

impl ConformanceOracle for RustSoftFloatOracle {
    fn oracle_name(&self) -> &str {
        &self.name
    }

    fn supported_harnesses(&self) -> &[HarnessKind] {
        &[HarnessKind::SoftFloatV1]
    }

    fn execute(&self, request: &FixtureEnvelope) -> Result<OracleResponse, ConformanceError> {
        if request.harness != HarnessKind::SoftFloatV1 {
            return Err(ConformanceError::UnsupportedHarness {
                oracle: self.name.clone(),
                harness: request.harness,
            });
        }
        let (status, output_bytes, diagnostic) = execute_softfloat_v1(&request.input_bytes);
        Ok(OracleResponse {
            harness: request.harness,
            fixture_id: request.fixture_id.clone(),
            status,
            output_bytes,
            diagnostic,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_95_opcodes_are_unique_and_roundtrip() {
        assert_eq!(SoftFloatOpcode::ALL.len(), 95);
        for (idx, &op) in SoftFloatOpcode::ALL.iter().enumerate() {
            assert_eq!(SoftFloatOpcode::from_byte(op as u8), Some(op));
            for &other in &SoftFloatOpcode::ALL[idx + 1..] {
                assert_ne!(op as u8, other as u8);
            }
        }
        assert_eq!(SoftFloatOpcode::from_byte(0xFF), None);
    }

    #[test]
    fn truncation_traps_and_f128_env_builtins_execute_cleanly() {
        // NaN truncation traps cleanly with OracleStatus::Trapped
        let (st, out, _) = execute_softfloat_v1(&encode_f32_unary(
            SoftFloatOpcode::F32TruncI32S,
            F32Bits::DEFAULT_NAN.to_bits(),
        ));
        assert_eq!(st, OracleStatus::Trapped);
        assert!(out.is_empty());

        // Valid f64_to_i64_u
        let (st, out, _) = execute_softfloat_v1(&encode_f64_unary(
            SoftFloatOpcode::F64TruncI64U,
            42.9_f64.to_bits(),
        ));
        assert_eq!(st, OracleStatus::Ok);
        assert_eq!(out, 42u64.to_le_bytes().to_vec());

        // f128_div(6.0, 2.0) == 3.0
        let six = [0u64, 0x4001_8000_0000_0000];
        let two = [0u64, 0x4000_0000_0000_0000];
        let three = [0u64, 0x4000_8000_0000_0000];
        let (st, out, _) =
            execute_softfloat_v1(&encode_f128_binary(SoftFloatOpcode::F128Div, six, two));
        assert_eq!(st, OracleStatus::Ok);
        assert_eq!(out, f128_to_bytes(F128Bits(three)));

        // f128_unordtf2(NaN, 2.0) == 1
        let (st, out, _) = execute_softfloat_v1(&encode_f128_binary(
            SoftFloatOpcode::F128Unordtf2,
            F128Bits::DEFAULT_NAN.0,
            two,
        ));
        assert_eq!(st, OracleStatus::Ok);
        assert_eq!(out, 1i32.to_le_bytes().to_vec());

        // i128_to_f64(-1000) == -1000.0
        let (st, out, _) = execute_softfloat_v1(&encode_u128_unary(
            SoftFloatOpcode::I128ToF64,
            (-1000i128) as u128,
        ));
        assert_eq!(st, OracleStatus::Ok);
        assert_eq!(out, (-1000.0_f64).to_bits().to_le_bytes().to_vec());
    }
}
