//! Deterministic binary fixture codec and pure-Rust executor for `softfloat_v1`.
//!
//! Each `softfloat_v1` fixture encodes `[u8 opcode]` followed by little-endian
//! raw IEEE-754 bit patterns so neither the runner nor any IPC serializer ever
//! passes values through host-CPU floating-point registers or JSON numbers.
//!
//! Supported opcodes in v1:
//! - `0x01..=0x04`: `f32_add`, `f32_sub`, `f32_mul`, `f32_div` (`[op][u32 a][u32 b]` -> `[u32]`)
//! - `0x05`: `f32_sqrt` (`[op][u32 a]` -> `[u32]`)
//! - `0x06..=0x07`: `f32_min`, `f32_max` (`[op][u32 a][u32 b]` -> `[u32]`, Antelope sNaN rules)
//! - `0x11..=0x14`: `f64_add`, `f64_sub`, `f64_mul`, `f64_div` (`[op][u64 a][u64 b]` -> `[u64]`)
//! - `0x15`: `f64_sqrt` (`[op][u64 a]` -> `[u64]`)
//! - `0x16..=0x17`: `f64_min`, `f64_max` (`[op][u64 a][u64 b]` -> `[u64]`, Antelope sNaN rules)
//! - `0x21..=0x23`: `f128_add`, `f128_sub`, `f128_mul` (`[op][u64 a_lo][u64 a_hi][u64 b_lo][u64 b_hi]` -> `[u64 lo][u64 hi]`)

use antelope_softfloat::{
    F32Bits, F64Bits, F128Bits, f32_add, f32_div, f32_max, f32_min, f32_mul, f32_sqrt, f32_sub,
    f64_add, f64_div, f64_max, f64_min, f64_mul, f64_sqrt, f64_sub, f128_add, f128_mul, f128_sub,
};

use crate::{
    ConformanceError, ConformanceOracle, FixtureEnvelope, HarnessKind, OracleResponse, OracleStatus,
};

/// Wire opcode tag for `softfloat_v1` binary fixtures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SoftFloatOpcode {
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
    /// `f128_add(a, b) -> [u64; 2]`
    F128Add = 0x21,
    /// `f128_sub(a, b) -> [u64; 2]`
    F128Sub = 0x22,
    /// `f128_mul(a, b) -> [u64; 2]`
    F128Mul = 0x23,
}

impl SoftFloatOpcode {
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
            0x11 => Some(Self::F64Add),
            0x12 => Some(Self::F64Sub),
            0x13 => Some(Self::F64Mul),
            0x14 => Some(Self::F64Div),
            0x15 => Some(Self::F64Sqrt),
            0x16 => Some(Self::F64Min),
            0x17 => Some(Self::F64Max),
            0x21 => Some(Self::F128Add),
            0x22 => Some(Self::F128Sub),
            0x23 => Some(Self::F128Mul),
            _ => None,
        }
    }
}

/// Encodes a unary `f32` `softfloat_v1` input payload.
#[must_use]
pub fn encode_f32_unary(op: SoftFloatOpcode, a: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(5);
    out.push(op as u8);
    out.extend_from_slice(&a.to_le_bytes());
    out
}

/// Encodes a binary `f32` `softfloat_v1` input payload.
#[must_use]
pub fn encode_f32_binary(op: SoftFloatOpcode, a: u32, b: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(9);
    out.push(op as u8);
    out.extend_from_slice(&a.to_le_bytes());
    out.extend_from_slice(&b.to_le_bytes());
    out
}

/// Encodes a unary `f64` `softfloat_v1` input payload.
#[must_use]
pub fn encode_f64_unary(op: SoftFloatOpcode, a: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(9);
    out.push(op as u8);
    out.extend_from_slice(&a.to_le_bytes());
    out
}

/// Encodes a binary `f64` `softfloat_v1` input payload.
#[must_use]
pub fn encode_f64_binary(op: SoftFloatOpcode, a: u64, b: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(17);
    out.push(op as u8);
    out.extend_from_slice(&a.to_le_bytes());
    out.extend_from_slice(&b.to_le_bytes());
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

fn read_u32_le(slice: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(slice.try_into().ok()?))
}

fn read_u64_le(slice: &[u8]) -> Option<u64> {
    Some(u64::from_le_bytes(slice.try_into().ok()?))
}

/// Executes a single binary `softfloat_v1` fixture payload using [`antelope_softfloat`].
///
/// Malformed payloads or unknown opcodes deterministically return [`OracleStatus::Rejected`].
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
        SoftFloatOpcode::F32Sqrt => {
            if rest.len() != 4 {
                return (
                    OracleStatus::Rejected,
                    Vec::new(),
                    Some(format!("expected 4 operand bytes, got {}", rest.len())),
                );
            }
            let a = F32Bits(read_u32_le(rest).unwrap_or(0));
            (
                OracleStatus::Ok,
                f32_sqrt(a).to_bits().to_le_bytes().to_vec(),
                None,
            )
        }
        SoftFloatOpcode::F32Add
        | SoftFloatOpcode::F32Sub
        | SoftFloatOpcode::F32Mul
        | SoftFloatOpcode::F32Div
        | SoftFloatOpcode::F32Min
        | SoftFloatOpcode::F32Max => {
            if rest.len() != 8 {
                return (
                    OracleStatus::Rejected,
                    Vec::new(),
                    Some(format!("expected 8 operand bytes, got {}", rest.len())),
                );
            }
            let a = F32Bits(read_u32_le(&rest[0..4]).unwrap_or(0));
            let b = F32Bits(read_u32_le(&rest[4..8]).unwrap_or(0));
            let res = match op {
                SoftFloatOpcode::F32Add => f32_add(a, b),
                SoftFloatOpcode::F32Sub => f32_sub(a, b),
                SoftFloatOpcode::F32Mul => f32_mul(a, b),
                SoftFloatOpcode::F32Div => f32_div(a, b),
                SoftFloatOpcode::F32Min => f32_min(a, b),
                SoftFloatOpcode::F32Max => f32_max(a, b),
                _ => unreachable!(),
            };
            (OracleStatus::Ok, res.to_bits().to_le_bytes().to_vec(), None)
        }
        SoftFloatOpcode::F64Sqrt => {
            if rest.len() != 8 {
                return (
                    OracleStatus::Rejected,
                    Vec::new(),
                    Some(format!("expected 8 operand bytes, got {}", rest.len())),
                );
            }
            let a = F64Bits(read_u64_le(rest).unwrap_or(0));
            (
                OracleStatus::Ok,
                f64_sqrt(a).to_bits().to_le_bytes().to_vec(),
                None,
            )
        }
        SoftFloatOpcode::F64Add
        | SoftFloatOpcode::F64Sub
        | SoftFloatOpcode::F64Mul
        | SoftFloatOpcode::F64Div
        | SoftFloatOpcode::F64Min
        | SoftFloatOpcode::F64Max => {
            if rest.len() != 16 {
                return (
                    OracleStatus::Rejected,
                    Vec::new(),
                    Some(format!("expected 16 operand bytes, got {}", rest.len())),
                );
            }
            let a = F64Bits(read_u64_le(&rest[0..8]).unwrap_or(0));
            let b = F64Bits(read_u64_le(&rest[8..16]).unwrap_or(0));
            let res = match op {
                SoftFloatOpcode::F64Add => f64_add(a, b),
                SoftFloatOpcode::F64Sub => f64_sub(a, b),
                SoftFloatOpcode::F64Mul => f64_mul(a, b),
                SoftFloatOpcode::F64Div => f64_div(a, b),
                SoftFloatOpcode::F64Min => f64_min(a, b),
                SoftFloatOpcode::F64Max => f64_max(a, b),
                _ => unreachable!(),
            };
            (OracleStatus::Ok, res.to_bits().to_le_bytes().to_vec(), None)
        }
        SoftFloatOpcode::F128Add | SoftFloatOpcode::F128Sub | SoftFloatOpcode::F128Mul => {
            if rest.len() != 32 {
                return (
                    OracleStatus::Rejected,
                    Vec::new(),
                    Some(format!("expected 32 operand bytes, got {}", rest.len())),
                );
            }
            let a = F128Bits([
                read_u64_le(&rest[0..8]).unwrap_or(0),
                read_u64_le(&rest[8..16]).unwrap_or(0),
            ]);
            let b = F128Bits([
                read_u64_le(&rest[16..24]).unwrap_or(0),
                read_u64_le(&rest[24..32]).unwrap_or(0),
            ]);
            let res = match op {
                SoftFloatOpcode::F128Add => f128_add(a, b),
                SoftFloatOpcode::F128Sub => f128_sub(a, b),
                SoftFloatOpcode::F128Mul => f128_mul(a, b),
                _ => unreachable!(),
            };
            let mut out = Vec::with_capacity(16);
            out.extend_from_slice(&res.lo().to_le_bytes());
            out.extend_from_slice(&res.hi().to_le_bytes());
            (OracleStatus::Ok, out, None)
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
