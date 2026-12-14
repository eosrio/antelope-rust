//! Clean-room WebAssembly 1.0 MVP binary decoder, Antelope `(0, 0)` validator,
//! and `Apply`-mode canonicalizer.
//!
//! Built directly from:
//! - W3C WebAssembly Core Specification 1.0 (§5 Binary Format and §3 Validation),
//! - MIT `AntelopeIO/spring` (`wasm_config.hpp`, `wasm_config.cpp`, `wasm_interface.cpp`,
//!   and `libraries/chain/webassembly/runtimes/eos-vm.cpp` host-profile configuration), and
//! - black-box differential verification against the out-of-process `WasmValidateV1` oracle.
//!
//! All untrusted LEB128 counts use bounded pre-allocation (`MAX_INITIAL_PREALLOC`) so
//! malformed or adversarial `Apply`-mode modules cannot trigger unbounded allocation.

use std::collections::BTreeSet;

use antelope_primitives::Checksum256;
use antelope_softfloat::SoftFloatOp;

use crate::config::{ParserRelaxations, ValidationMode, WasmConfig};
use crate::profile::{FrontendError, ProfileId, ValidatedModule};
use crate::signatures::{WasmValType, lookup_host_signature, lookup_ultra_host_signature};

const WASM_MAGIC: [u8; 4] = [0x00, 0x61, 0x73, 0x6D];
const WASM_VERSION_1: [u8; 4] = [0x01, 0x00, 0x00, 0x00];
const WASM_MAX_LINEAR_PAGES: u32 = 65_536;
const MAX_INITIAL_PREALLOC: usize = 4_096;

/// Output of validating a raw Antelope `(0, 0)` WebAssembly module.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidationOutput {
    /// Canonical W3C WebAssembly 1.0 MVP binary bytes ready for rewriting.
    pub canonical_wasm: Vec<u8>,
    /// Whether any defined function body contains a `memory.grow` instruction.
    pub uses_memory_grow: bool,
    /// Number of declared initial linear memory pages (`0` when no memory section exists).
    pub initial_memory_pages: u32,
}

/// Decoded WebAssembly 1.0 MVP function signature.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub(crate) struct MvpFuncType {
    pub params: Vec<WasmValType>,
    pub results: Vec<WasmValType>,
}

/// Decoded WebAssembly 1.0 MVP function import.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct MvpFuncImport {
    pub module: String,
    pub field: String,
    pub type_idx: u32,
}

/// Decoded WebAssembly 1.0 MVP limits (`min`, optional `max`).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) struct MvpLimits {
    pub initial: u32,
    pub maximum: Option<u32>,
}

/// Decoded WebAssembly 1.0 MVP constant initializer expression.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum MvpConstExpr {
    I32(i32),
    I64(i64),
    F32(u32),
    F64(u64),
}

/// Decoded WebAssembly 1.0 MVP global definition.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) struct MvpGlobal {
    pub val_type: WasmValType,
    pub mutable: bool,
    pub init: MvpConstExpr,
}

/// WebAssembly 1.0 MVP export kind.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum MvpExportKind {
    Func,
    Table,
    Memory,
    Global,
}

/// Decoded WebAssembly 1.0 MVP export declaration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct MvpExport {
    pub name: String,
    pub kind: MvpExportKind,
    pub index: u32,
}

/// Decoded WebAssembly 1.0 MVP active element segment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct MvpElemSegment {
    pub table_idx: u32,
    pub offset: i32,
    pub func_indices: Vec<u32>,
}

/// Decoded WebAssembly 1.0 MVP active data segment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct MvpDataSegment {
    pub memory_idx: u32,
    pub offset: i32,
    pub bytes: Vec<u8>,
}

/// Memory load/store immediate (`align_log2`, `offset`).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) struct MvpMemArg {
    pub align: u32,
    pub offset: u32,
}

/// Decoded WebAssembly 1.0 MVP instruction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum MvpInstr {
    Unreachable,
    Nop,
    Block(Option<WasmValType>),
    Loop(Option<WasmValType>),
    If(Option<WasmValType>),
    Else,
    End,
    Br(u32),
    BrIf(u32),
    BrTable {
        targets: Vec<u32>,
        default: u32,
    },
    Return,
    Call(u32),
    CallIndirect(u32),
    Drop,
    Select,
    LocalGet(u32),
    LocalSet(u32),
    LocalTee(u32),
    GlobalGet(u32),
    GlobalSet(u32),
    I32Load(MvpMemArg),
    I64Load(MvpMemArg),
    F32Load(MvpMemArg),
    F64Load(MvpMemArg),
    I32Load8S(MvpMemArg),
    I32Load8U(MvpMemArg),
    I32Load16S(MvpMemArg),
    I32Load16U(MvpMemArg),
    I64Load8S(MvpMemArg),
    I64Load8U(MvpMemArg),
    I64Load16S(MvpMemArg),
    I64Load16U(MvpMemArg),
    I64Load32S(MvpMemArg),
    I64Load32U(MvpMemArg),
    I32Store(MvpMemArg),
    I64Store(MvpMemArg),
    F32Store(MvpMemArg),
    F64Store(MvpMemArg),
    I32Store8(MvpMemArg),
    I32Store16(MvpMemArg),
    I64Store8(MvpMemArg),
    I64Store16(MvpMemArg),
    I64Store32(MvpMemArg),
    MemorySize,
    MemoryGrow,
    I32Const(i32),
    I64Const(i64),
    F32Const(u32),
    F64Const(u64),
    /// Zero-immediate numeric MVP opcode (`0x45..=0xBF`).
    Numeric(u8),
}

/// Decoded WebAssembly 1.0 MVP function body (local runs + instruction stream).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct MvpFuncBody {
    pub local_runs: Vec<(u32, WasmValType)>,
    pub instructions: Vec<MvpInstr>,
}

/// Complete decoded WebAssembly 1.0 MVP module (free of third-party validator caps).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct MvpModule {
    pub types: Vec<MvpFuncType>,
    pub imports: Vec<MvpFuncImport>,
    pub func_type_indices: Vec<u32>,
    pub tables: Vec<MvpLimits>,
    pub memories: Vec<MvpLimits>,
    pub globals: Vec<MvpGlobal>,
    pub exports: Vec<MvpExport>,
    pub start: Option<u32>,
    pub elements: Vec<MvpElemSegment>,
    pub bodies: Vec<MvpFuncBody>,
    pub data: Vec<MvpDataSegment>,
}

fn val_err(msg: impl Into<String>) -> FrontendError {
    FrontendError::ValidationFailed { reason: msg.into() }
}

const fn capped_prealloc(count: usize) -> usize {
    if count > MAX_INITIAL_PREALLOC {
        MAX_INITIAL_PREALLOC
    } else {
        count
    }
}

const fn val_type_width(ty: WasmValType) -> u32 {
    match ty {
        WasmValType::I32 | WasmValType::F32 => 4,
        WasmValType::I64 | WasmValType::F64 => 8,
    }
}

/// Spec-driven W3C §5.2 WebAssembly binary cursor with strict canonical LEB128 bounds.
struct BinaryCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> BinaryCursor<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    const fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    const fn is_eof(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn read_u8(&mut self) -> Result<u8, FrontendError> {
        let b = *self
            .data
            .get(self.pos)
            .ok_or_else(|| val_err("unexpected end of WebAssembly binary"))?;
        self.pos += 1;
        Ok(b)
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8], FrontendError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| val_err("byte slice length overflow"))?;
        if end > self.data.len() {
            return Err(val_err("unexpected end of WebAssembly binary"));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_varu32(&mut self) -> Result<u32, FrontendError> {
        let mut acc: u32 = 0;
        for step in 0..5 {
            let byte = self.read_u8()?;
            let shift = step * 7;
            if step == 4 && (byte & 0xF0) != 0 {
                return Err(val_err("u32 LEB128 integer representation too large"));
            }
            acc |= u32::from(byte & 0x7F) << shift;
            if (byte & 0x80) == 0 {
                return Ok(acc);
            }
        }
        Err(val_err("u32 LEB128 exceeded 5 bytes"))
    }

    fn read_vari32(&mut self) -> Result<i32, FrontendError> {
        let mut acc: u32 = 0;
        for step in 0..5 {
            let byte = self.read_u8()?;
            let shift = step * 7;
            if step == 4 {
                let sign_bits = byte & 0xF8;
                let neg = (byte & 0x08) != 0;
                let valid = if neg {
                    sign_bits == 0x78
                } else {
                    sign_bits == 0x00
                };
                if !valid {
                    return Err(val_err("i32 LEB128 integer representation out of range"));
                }
            }
            acc |= u32::from(byte & 0x7F) << shift;
            if (byte & 0x80) == 0 {
                if shift + 7 < 32 && (byte & 0x40) != 0 {
                    acc |= !0u32 << (shift + 7);
                }
                return Ok(acc as i32);
            }
        }
        Err(val_err("i32 LEB128 exceeded 5 bytes"))
    }

    fn read_vari64(&mut self) -> Result<i64, FrontendError> {
        let mut acc: u64 = 0;
        for step in 0..10 {
            let byte = self.read_u8()?;
            let shift = step * 7;
            if step == 9 {
                let valid = byte == 0x00 || byte == 0x7F;
                if !valid {
                    return Err(val_err("i64 LEB128 integer representation out of range"));
                }
            }
            acc |= u64::from(byte & 0x7F) << shift;
            if (byte & 0x80) == 0 {
                if shift + 7 < 64 && (byte & 0x40) != 0 {
                    acc |= !0u64 << (shift + 7);
                }
                return Ok(acc as i64);
            }
        }
        Err(val_err("i64 LEB128 exceeded 10 bytes"))
    }

    fn read_f32_bits(&mut self) -> Result<u32, FrontendError> {
        let raw = self.read_exact(4)?;
        Ok(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
    }

    fn read_f64_bits(&mut self) -> Result<u64, FrontendError> {
        let raw = self.read_exact(8)?;
        Ok(u64::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]))
    }

    fn read_val_type(&mut self) -> Result<WasmValType, FrontendError> {
        match self.read_u8()? {
            0x7F => Ok(WasmValType::I32),
            0x7E => Ok(WasmValType::I64),
            0x7D => Ok(WasmValType::F32),
            0x7C => Ok(WasmValType::F64),
            other => Err(val_err(format!("invalid MVP value type 0x{other:02x}"))),
        }
    }

    fn read_block_type(
        &mut self,
        allow_zero_blocktype: bool,
        used_relaxation: &mut bool,
    ) -> Result<Option<WasmValType>, FrontendError> {
        match self.read_u8()? {
            0x40 => Ok(None),
            0x00 if allow_zero_blocktype => {
                *used_relaxation = true;
                Ok(None)
            }
            0x7F => Ok(Some(WasmValType::I32)),
            0x7E => Ok(Some(WasmValType::I64)),
            0x7D => Ok(Some(WasmValType::F32)),
            0x7C => Ok(Some(WasmValType::F64)),
            other => Err(val_err(format!("invalid MVP block type 0x{other:02x}"))),
        }
    }

    fn read_utf8_name(&mut self, max_len: Option<u32>) -> Result<String, FrontendError> {
        let len = self.read_varu32()?;
        if let Some(limit) = max_len
            && len > limit
        {
            return Err(val_err(format!(
                "symbol byte length {len} exceeds max_symbol_bytes ({limit})"
            )));
        }
        let bytes = self.read_exact(len as usize)?;
        let s = std::str::from_utf8(bytes)
            .map_err(|_| val_err("invalid UTF-8 sequence in WebAssembly name"))?;
        Ok(s.to_owned())
    }

    fn read_limits(
        &mut self,
        allow_u32_flags: bool,
        used_relaxation: &mut bool,
    ) -> Result<MvpLimits, FrontendError> {
        let has_max = if allow_u32_flags {
            let flags = self.read_varu32()?;
            if flags > 1 {
                *used_relaxation = true;
            }
            (flags & 1) != 0
        } else {
            match self.read_u8()? {
                0x00 => false,
                0x01 => true,
                other => return Err(val_err(format!("invalid limits flag byte 0x{other:02x}"))),
            }
        };
        let initial = self.read_varu32()?;
        let maximum = if has_max {
            let max = self.read_varu32()?;
            if max < initial {
                return Err(val_err(format!(
                    "limits maximum ({max}) is smaller than initial ({initial})"
                )));
            }
            Some(max)
        } else {
            None
        };
        Ok(MvpLimits { initial, maximum })
    }

    fn read_const_init_expr(&mut self) -> Result<MvpConstExpr, FrontendError> {
        let expr = match self.read_u8()? {
            0x41 => MvpConstExpr::I32(self.read_vari32()?),
            0x42 => MvpConstExpr::I64(self.read_vari64()?),
            0x43 => MvpConstExpr::F32(self.read_f32_bits()?),
            0x44 => MvpConstExpr::F64(self.read_f64_bits()?),
            other => {
                return Err(val_err(format!(
                    "unsupported constant initializer opcode 0x{other:02x}"
                )));
            }
        };
        if self.read_u8()? != 0x0B {
            return Err(val_err("constant initializer expression missing `end`"));
        }
        Ok(expr)
    }

    fn read_memarg(&mut self, max_align_log2: u32) -> Result<MvpMemArg, FrontendError> {
        let align = self.read_varu32()?;
        if align > max_align_log2 {
            return Err(val_err(format!(
                "memory alignment exponent {align} exceeds natural alignment {max_align_log2}"
            )));
        }
        let offset = self.read_varu32()?;
        Ok(MvpMemArg { align, offset })
    }
}

/// Validates a raw Antelope `(0, 0)` WebAssembly binary under `mode` (`Setcode` vs `Apply`),
/// `config`, and `whitelisted_intrinsics`, returning a [`ValidatedModule`] with canonical
/// W3C MVP bytes and detected SoftFloat / `memory.grow` metadata.
pub fn validate_legacy_module(
    code_hash: Checksum256,
    wasm: &[u8],
    mode: ValidationMode,
    config: &WasmConfig,
    whitelisted_intrinsics: &[&str],
) -> Result<ValidatedModule, FrontendError> {
    config.validate()?;
    let relaxations = ParserRelaxations::for_mode(mode);
    let enforce_deploy_caps = mode == ValidationMode::Setcode;

    if enforce_deploy_caps && wasm.len() > config.max_module_bytes as usize {
        return Err(FrontendError::ModuleTooLarge {
            actual: wasm.len(),
            limit: config.max_module_bytes,
        });
    }

    let (decoded, uses_memory_grow, needs_canonical_reencode, used_softfloat_ops) =
        decode_and_validate_mvp(
            wasm,
            enforce_deploy_caps,
            relaxations,
            config,
            Some(whitelisted_intrinsics),
            false,
        )?;

    let canonical_wasm = if needs_canonical_reencode {
        encode_mvp_module(&decoded)
    } else {
        wasm.to_vec()
    };

    Ok(ValidatedModule {
        profile: ProfileId::LEGACY,
        code_hash,
        mode,
        raw_wasm: canonical_wasm,
        uses_memory_grow,
        used_softfloat_ops,
    })
}

/// Validates a WebAssembly 1.0 MVP contract module under the Ultra (`ProtocolProfile::UltraV1`)
/// host ABI: permits Spring's 197 intrinsics PLUS Ultra's 5 intrinsics (`get_account_ram_usage`,
/// `get_account_power_usage`, `set_tx_ranking_algorithm`, `string_to_public_key`,
/// `eosio_assert_code_name_what_message`) with exact WASM signature verification and `Setcode`
/// whitelist gating, without altering [`validate_legacy_module`] (`LegacyProfile` `(0, 0)`).
pub fn validate_ultra_module(
    code_hash: Checksum256,
    wasm: &[u8],
    mode: ValidationMode,
    config: &WasmConfig,
    whitelisted_intrinsics: &[&str],
) -> Result<ValidatedModule, FrontendError> {
    config.validate()?;
    let relaxations = ParserRelaxations::for_mode(mode);
    let enforce_deploy_caps = mode == ValidationMode::Setcode;

    if enforce_deploy_caps && wasm.len() > config.max_module_bytes as usize {
        return Err(FrontendError::ModuleTooLarge {
            actual: wasm.len(),
            limit: config.max_module_bytes,
        });
    }

    let (decoded, uses_memory_grow, needs_canonical_reencode, used_softfloat_ops) =
        decode_and_validate_mvp(
            wasm,
            enforce_deploy_caps,
            relaxations,
            config,
            Some(whitelisted_intrinsics),
            true,
        )?;

    let canonical_wasm = if needs_canonical_reencode {
        encode_mvp_module(&decoded)
    } else {
        wasm.to_vec()
    };

    Ok(ValidatedModule {
        profile: ProfileId::LEGACY,
        code_hash,
        mode,
        raw_wasm: canonical_wasm,
        uses_memory_grow,
        used_softfloat_ops,
    })
}

/// Validates a WebAssembly 1.0 MVP contract module against all W3C MVP rules, `WasmConfig`
/// limits, and `apply(i64, i64, i64) -> ()` export requirements while delegating `"env"`
/// import allowlist & signature verification to the caller (used for non-Spring profiles such
/// as `HostAbiProfile::WireSysioV1` after `validate_wire_wasm_setcode_imports` passes).
pub fn validate_module_with_external_import_check(
    profile: ProfileId,
    code_hash: Checksum256,
    wasm: &[u8],
    mode: ValidationMode,
    config: &WasmConfig,
) -> Result<ValidatedModule, FrontendError> {
    config.validate()?;
    let relaxations = ParserRelaxations::for_mode(mode);
    let enforce_deploy_caps = mode == ValidationMode::Setcode;

    if enforce_deploy_caps && wasm.len() > config.max_module_bytes as usize {
        return Err(FrontendError::ModuleTooLarge {
            actual: wasm.len(),
            limit: config.max_module_bytes,
        });
    }

    let (decoded, uses_memory_grow, needs_canonical_reencode, used_softfloat_ops) =
        decode_and_validate_mvp(wasm, enforce_deploy_caps, relaxations, config, None, false)?;

    let canonical_wasm = if needs_canonical_reencode {
        encode_mvp_module(&decoded)
    } else {
        wasm.to_vec()
    };

    Ok(ValidatedModule {
        profile,
        code_hash,
        mode,
        raw_wasm: canonical_wasm,
        uses_memory_grow,
        used_softfloat_ops,
    })
}

/// Clean-room decode of an already-canonical MVP WebAssembly module (used by `rewriter.rs`
/// for both validated contract modules and the embedded `antelope-softfloat` library, with
/// zero `wasmparser` hardcoded caps).
pub(crate) fn decode_mvp_module_unchecked_host(wasm: &[u8]) -> Result<MvpModule, FrontendError> {
    let (module, _, _, _) = decode_and_validate_mvp(
        wasm,
        false,
        ParserRelaxations::SETCODE_POST_LIMITS2,
        &WasmConfig {
            max_pages: WASM_MAX_LINEAR_PAGES,
            ..WasmConfig::SPRING_DEFAULT
        },
        None,
        false,
    )?;
    Ok(module)
}

/// Maps a WebAssembly 1.0 MVP numeric opcode byte (`0x5B..=0x66`, `0x8B..=0xA6`,
/// `0xA8..=0xBB`) to its corresponding [`SoftFloatOp`].
pub(crate) const fn opcode_to_softfloat(op: u8) -> Option<SoftFloatOp> {
    match op {
        0x5B => Some(SoftFloatOp::F32Eq),
        0x5C => Some(SoftFloatOp::F32Ne),
        0x5D => Some(SoftFloatOp::F32Lt),
        0x5E => Some(SoftFloatOp::F32Gt),
        0x5F => Some(SoftFloatOp::F32Le),
        0x60 => Some(SoftFloatOp::F32Ge),
        0x61 => Some(SoftFloatOp::F64Eq),
        0x62 => Some(SoftFloatOp::F64Ne),
        0x63 => Some(SoftFloatOp::F64Lt),
        0x64 => Some(SoftFloatOp::F64Gt),
        0x65 => Some(SoftFloatOp::F64Le),
        0x66 => Some(SoftFloatOp::F64Ge),
        0x8B => Some(SoftFloatOp::F32Abs),
        0x8C => Some(SoftFloatOp::F32Neg),
        0x8D => Some(SoftFloatOp::F32Ceil),
        0x8E => Some(SoftFloatOp::F32Floor),
        0x8F => Some(SoftFloatOp::F32Trunc),
        0x90 => Some(SoftFloatOp::F32Nearest),
        0x91 => Some(SoftFloatOp::F32Sqrt),
        0x92 => Some(SoftFloatOp::F32Add),
        0x93 => Some(SoftFloatOp::F32Sub),
        0x94 => Some(SoftFloatOp::F32Mul),
        0x95 => Some(SoftFloatOp::F32Div),
        0x96 => Some(SoftFloatOp::F32Min),
        0x97 => Some(SoftFloatOp::F32Max),
        0x98 => Some(SoftFloatOp::F32Copysign),
        0x99 => Some(SoftFloatOp::F64Abs),
        0x9A => Some(SoftFloatOp::F64Neg),
        0x9B => Some(SoftFloatOp::F64Ceil),
        0x9C => Some(SoftFloatOp::F64Floor),
        0x9D => Some(SoftFloatOp::F64Trunc),
        0x9E => Some(SoftFloatOp::F64Nearest),
        0x9F => Some(SoftFloatOp::F64Sqrt),
        0xA0 => Some(SoftFloatOp::F64Add),
        0xA1 => Some(SoftFloatOp::F64Sub),
        0xA2 => Some(SoftFloatOp::F64Mul),
        0xA3 => Some(SoftFloatOp::F64Div),
        0xA4 => Some(SoftFloatOp::F64Min),
        0xA5 => Some(SoftFloatOp::F64Max),
        0xA6 => Some(SoftFloatOp::F64Copysign),
        0xA8 => Some(SoftFloatOp::F32TruncI32S),
        0xA9 => Some(SoftFloatOp::F32TruncI32U),
        0xAA => Some(SoftFloatOp::F64TruncI32S),
        0xAB => Some(SoftFloatOp::F64TruncI32U),
        0xAE => Some(SoftFloatOp::F32TruncI64S),
        0xAF => Some(SoftFloatOp::F32TruncI64U),
        0xB0 => Some(SoftFloatOp::F64TruncI64S),
        0xB1 => Some(SoftFloatOp::F64TruncI64U),
        0xB2 => Some(SoftFloatOp::I32ToF32),
        0xB3 => Some(SoftFloatOp::Ui32ToF32),
        0xB4 => Some(SoftFloatOp::I64ToF32),
        0xB5 => Some(SoftFloatOp::Ui64ToF32),
        0xB6 => Some(SoftFloatOp::F64Demote),
        0xB7 => Some(SoftFloatOp::I32ToF64),
        0xB8 => Some(SoftFloatOp::Ui32ToF64),
        0xB9 => Some(SoftFloatOp::I64ToF64),
        0xBA => Some(SoftFloatOp::Ui64ToF64),
        0xBB => Some(SoftFloatOp::F32Promote),
        _ => None,
    }
}

fn check_section_elements(
    count: u32,
    enforce: bool,
    config: &WasmConfig,
    section: &'static str,
) -> Result<(), FrontendError> {
    if enforce && count > config.max_section_elements {
        return Err(val_err(format!(
            "{section} section element count {count} exceeds max_section_elements ({})",
            config.max_section_elements
        )));
    }
    Ok(())
}

fn decode_and_validate_mvp(
    wasm: &[u8],
    enforce_deploy_caps: bool,
    relaxations: ParserRelaxations,
    config: &WasmConfig,
    whitelisted_intrinsics: Option<&[&str]>,
    allow_ultra_signatures: bool,
) -> Result<(MvpModule, bool, bool, Vec<SoftFloatOp>), FrontendError> {
    if wasm.len() < 8 {
        return Err(FrontendError::InvalidWasmHeader);
    }
    let mut cur = BinaryCursor::new(wasm);
    if cur.read_exact(4)? != WASM_MAGIC || cur.read_exact(4)? != WASM_VERSION_1 {
        return Err(FrontendError::InvalidWasmHeader);
    }

    let whitelist_set: Option<BTreeSet<&str>> =
        whitelisted_intrinsics.map(|wl| wl.iter().copied().collect());
    let max_sym = enforce_deploy_caps.then_some(config.max_symbol_bytes);

    let mut module = MvpModule::default();
    let mut last_section_id: u8 = 0;
    let mut saw_code_section = false;
    let mut uses_memory_grow = false;
    let mut needs_canonical_reencode = false;

    while !cur.is_eof() {
        let section_id = cur.read_u8()?;
        let section_len = cur.read_varu32()? as usize;
        let payload = cur.read_exact(section_len)?;

        if section_id == 0 {
            // Custom section: validate its UTF-8 name per W3C §5.5.2.
            let mut sc = BinaryCursor::new(payload);
            let _name = sc.read_utf8_name(None)?;
            continue;
        }

        if section_id > 11 {
            return Err(val_err(format!(
                "unknown WebAssembly section id {section_id}"
            )));
        }
        if section_id <= last_section_id {
            return Err(val_err(format!(
                "out-of-order or duplicate WebAssembly section id {section_id}"
            )));
        }
        last_section_id = section_id;

        let mut sc = BinaryCursor::new(payload);
        match section_id {
            // Section 1: Type section (§5.5.4)
            1 => {
                let count = sc.read_varu32()?;
                check_section_elements(count, enforce_deploy_caps, config, "type")?;
                module.types.reserve(capped_prealloc(count as usize));
                for _ in 0..count {
                    let form = sc.read_u8()?;
                    if form != 0x60 {
                        return Err(val_err(format!("invalid function type form 0x{form:02x}")));
                    }
                    let param_count = sc.read_varu32()?;
                    if param_count as usize > sc.remaining() {
                        return Err(val_err(
                            "function type parameter count exceeds remaining section bytes",
                        ));
                    }
                    let mut params = Vec::with_capacity(capped_prealloc(param_count as usize));
                    for _ in 0..param_count {
                        params.push(sc.read_val_type()?);
                    }
                    // Match `eos-vm` `parse_func_type`: `return_count` is decoded as a single
                    // raw byte (`< 2`), NOT a multi-byte LEB128 varuint32 (PRR-032).
                    let result_count = sc.read_u8()?;
                    if result_count > 1 {
                        return Err(val_err(
                            "WebAssembly 1.0 MVP allows at most one function result",
                        ));
                    }
                    let mut results = Vec::with_capacity(result_count as usize);
                    for _ in 0..result_count {
                        results.push(sc.read_val_type()?);
                    }
                    module.types.push(MvpFuncType { params, results });
                }
            }

            // Section 2: Import section (§5.5.5)
            2 => {
                let count = sc.read_varu32()?;
                check_section_elements(count, enforce_deploy_caps, config, "import")?;
                module.imports.reserve(capped_prealloc(count as usize));
                for _ in 0..count {
                    let mod_name = sc.read_utf8_name(max_sym)?;
                    let field_name = sc.read_utf8_name(max_sym)?;
                    let kind = sc.read_u8()?;
                    if kind != 0x00 {
                        return Err(val_err(format!(
                            "non-function import kind 0x{kind:02x} is not permitted"
                        )));
                    }
                    let type_idx = sc.read_varu32()?;
                    let func_ty = module.types.get(type_idx as usize).ok_or_else(|| {
                        val_err(format!("import references out-of-bounds type {type_idx}"))
                    })?;

                    if let Some(ref wl) = whitelist_set {
                        if enforce_deploy_caps {
                            if mod_name != "env" {
                                return Err(val_err(format!(
                                    "import from forbidden module `{mod_name}.{field_name}`"
                                )));
                            }
                            if !wl.contains(field_name.as_str()) {
                                return Err(val_err(format!(
                                    "no mapping for imported function {mod_name}.{field_name}"
                                )));
                            }
                        } else if mod_name != "env" && mod_name != "eosio_injection" {
                            return Err(val_err(format!(
                                "import from forbidden module `{mod_name}.{field_name}`"
                            )));
                        }
                        let expected = lookup_host_signature(&mod_name, &field_name)
                            .or_else(|| {
                                allow_ultra_signatures
                                    .then(|| lookup_ultra_host_signature(&mod_name, &field_name))
                                    .flatten()
                            })
                            .ok_or_else(|| {
                                val_err(format!(
                                    "missing host signature for {mod_name}.{field_name}"
                                ))
                            })?;
                        if func_ty.params.as_slice() != expected.params
                            || func_ty.results.as_slice() != expected.results
                        {
                            return Err(val_err(format!(
                                "signature mismatch on imported function {mod_name}.{field_name}"
                            )));
                        }
                    }

                    module.imports.push(MvpFuncImport {
                        module: mod_name,
                        field: field_name,
                        type_idx,
                    });
                }
            }

            // Section 3: Function section (§5.5.6)
            3 => {
                let count = sc.read_varu32()?;
                check_section_elements(count, enforce_deploy_caps, config, "function")?;
                module
                    .func_type_indices
                    .reserve(capped_prealloc(count as usize));
                for _ in 0..count {
                    let ty_idx = sc.read_varu32()?;
                    if (ty_idx as usize) >= module.types.len() {
                        return Err(val_err(format!(
                            "function references out-of-bounds type {ty_idx}"
                        )));
                    }
                    module.func_type_indices.push(ty_idx);
                }
            }

            // Section 4: Table section (§5.5.7)
            4 => {
                let count = sc.read_varu32()?;
                if count > 1 {
                    return Err(val_err("WebAssembly 1.0 MVP allows at most one table"));
                }
                for _ in 0..count {
                    let elem_ty = sc.read_u8()?;
                    if elem_ty != 0x70 {
                        return Err(val_err(format!(
                            "invalid MVP table element type 0x{elem_ty:02x}"
                        )));
                    }
                    let limits = sc.read_limits(
                        relaxations.allow_u32_limits_flags,
                        &mut needs_canonical_reencode,
                    )?;
                    if enforce_deploy_caps && limits.initial > config.max_table_elements {
                        return Err(val_err(format!(
                            "table initial size {} exceeds max_table_elements ({})",
                            limits.initial, config.max_table_elements
                        )));
                    }
                    module.tables.push(limits);
                }
            }

            // Section 5: Memory section (§5.5.8)
            5 => {
                let count = sc.read_varu32()?;
                if count > 1 {
                    return Err(val_err("WebAssembly 1.0 MVP allows at most one memory"));
                }
                for _ in 0..count {
                    let limits = sc.read_limits(
                        relaxations.allow_u32_limits_flags,
                        &mut needs_canonical_reencode,
                    )?;
                    if limits.initial > WASM_MAX_LINEAR_PAGES {
                        return Err(val_err("memory initial pages exceed 65536"));
                    }
                    if let Some(max) = limits.maximum
                        && max > WASM_MAX_LINEAR_PAGES
                    {
                        return Err(val_err("memory maximum pages exceed 65536"));
                    }
                    // `max_pages` is enforced in BOTH Setcode AND Apply modes.
                    if limits.initial > config.max_pages {
                        return Err(val_err(format!(
                            "memory initial pages {} exceed max_pages ({})",
                            limits.initial, config.max_pages
                        )));
                    }
                    module.memories.push(limits);
                }
            }

            // Section 6: Global section (§5.5.9)
            6 => {
                let count = sc.read_varu32()?;
                check_section_elements(count, enforce_deploy_caps, config, "global")?;
                module.globals.reserve(capped_prealloc(count as usize));
                let mut mutable_bytes: u64 = 0;
                for _ in 0..count {
                    let val_type = sc.read_val_type()?;
                    let mut_flag = sc.read_u8()?;
                    let mutable = match mut_flag {
                        0x00 => false,
                        0x01 => true,
                        other => {
                            return Err(val_err(format!(
                                "invalid global mutability flag 0x{other:02x}"
                            )));
                        }
                    };
                    let init = sc.read_const_init_expr()?;
                    let init_ty = match init {
                        MvpConstExpr::I32(_) => WasmValType::I32,
                        MvpConstExpr::I64(_) => WasmValType::I64,
                        MvpConstExpr::F32(_) => WasmValType::F32,
                        MvpConstExpr::F64(_) => WasmValType::F64,
                    };
                    if init_ty != val_type {
                        return Err(val_err("global initializer expression type mismatch"));
                    }
                    if mutable {
                        mutable_bytes =
                            mutable_bytes.saturating_add(u64::from(val_type_width(val_type)));
                        if enforce_deploy_caps
                            && mutable_bytes > u64::from(config.max_mutable_global_bytes)
                        {
                            return Err(val_err(format!(
                                "mutable global bytes {mutable_bytes} exceed max_mutable_global_bytes ({})",
                                config.max_mutable_global_bytes
                            )));
                        }
                    }
                    module.globals.push(MvpGlobal {
                        val_type,
                        mutable,
                        init,
                    });
                }
            }

            // Section 7: Export section (§5.5.10)
            7 => {
                let count = sc.read_varu32()?;
                check_section_elements(count, enforce_deploy_caps, config, "export")?;
                module.exports.reserve(capped_prealloc(count as usize));
                let total_funcs = module.imports.len() + module.func_type_indices.len();
                let mut seen_names: BTreeSet<String> = BTreeSet::new();
                for _ in 0..count {
                    let name = sc.read_utf8_name(max_sym)?;
                    if !seen_names.insert(name.clone()) {
                        return Err(val_err(format!("duplicate export name `{name}`")));
                    }
                    let kind = match sc.read_u8()? {
                        0x00 => MvpExportKind::Func,
                        0x01 => MvpExportKind::Table,
                        0x02 => MvpExportKind::Memory,
                        0x03 => MvpExportKind::Global,
                        other => {
                            return Err(val_err(format!("invalid export kind 0x{other:02x}")));
                        }
                    };
                    let index = sc.read_varu32()?;
                    match kind {
                        MvpExportKind::Func => {
                            if (index as usize) >= total_funcs {
                                return Err(val_err("export references out-of-bounds function"));
                            }
                        }
                        MvpExportKind::Table => {
                            if (index as usize) >= module.tables.len() {
                                return Err(val_err("export references out-of-bounds table"));
                            }
                        }
                        MvpExportKind::Memory => {
                            if (index as usize) >= module.memories.len() {
                                return Err(val_err("export references out-of-bounds memory"));
                            }
                        }
                        MvpExportKind::Global => {
                            if (index as usize) >= module.globals.len() {
                                return Err(val_err("export references out-of-bounds global"));
                            }
                        }
                    }
                    module.exports.push(MvpExport { name, kind, index });
                }
            }

            // Section 8: Start section (§5.5.11)
            8 => {
                let func_idx = sc.read_varu32()?;
                let total_funcs = module.imports.len() + module.func_type_indices.len();
                if (func_idx as usize) >= total_funcs {
                    return Err(val_err("start section references out-of-bounds function"));
                }
                let ty = func_type_for_index(&module, func_idx)?;
                if !ty.params.is_empty() || !ty.results.is_empty() {
                    return Err(val_err("start function must have signature () -> ()"));
                }
                module.start = Some(func_idx);
            }

            // Section 9: Element section (§5.5.12)
            9 => {
                let count = sc.read_varu32()?;
                check_section_elements(count, enforce_deploy_caps, config, "element")?;
                module.elements.reserve(capped_prealloc(count as usize));
                let total_funcs = module.imports.len() + module.func_type_indices.len();
                for _ in 0..count {
                    let table_idx = sc.read_varu32()?;
                    if table_idx != 0 || module.tables.is_empty() {
                        return Err(val_err("element segment references non-existent table"));
                    }
                    let offset = match sc.read_const_init_expr()? {
                        MvpConstExpr::I32(v) => v,
                        _ => return Err(val_err("element segment offset must be i32")),
                    };
                    let elem_count = sc.read_varu32()?;
                    if elem_count as usize > sc.remaining() {
                        return Err(val_err(
                            "element segment count exceeds remaining section bytes",
                        ));
                    }
                    let mut func_indices = Vec::with_capacity(capped_prealloc(elem_count as usize));
                    for _ in 0..elem_count {
                        let fidx = sc.read_varu32()?;
                        if (fidx as usize) >= total_funcs {
                            return Err(val_err(
                                "element segment references out-of-bounds function",
                            ));
                        }
                        func_indices.push(fidx);
                    }
                    // Match `eos-vm` `parse_elem_segment` (PRR-008): out-of-range element
                    // segments against `table.initial` (and `max_table_elements`) are deferred
                    // from Setcode validation to instantiation (`execution_context::reset`).
                    module.elements.push(MvpElemSegment {
                        table_idx,
                        offset,
                        func_indices,
                    });
                }
            }

            // Section 10: Code section (§5.5.13)
            10 => {
                saw_code_section = true;
                let count = sc.read_varu32()?;
                if count as usize != module.func_type_indices.len() {
                    return Err(val_err(format!(
                        "code section body count ({count}) does not match function section ({})",
                        module.func_type_indices.len()
                    )));
                }
                module.bodies.reserve(capped_prealloc(count as usize));
                for (def_idx, &type_idx) in module.func_type_indices.iter().enumerate() {
                    let body_len = sc.read_varu32()? as usize;
                    if enforce_deploy_caps && body_len > config.max_code_bytes as usize {
                        return Err(val_err(format!(
                            "function {def_idx} body length {body_len} exceeds max_code_bytes ({})",
                            config.max_code_bytes
                        )));
                    }
                    let body_bytes = sc.read_exact(body_len)?;
                    let (body, body_grows, body_relaxed) = decode_and_validate_body(
                        body_bytes,
                        type_idx,
                        &module,
                        enforce_deploy_caps,
                        relaxations,
                        config,
                    )?;
                    uses_memory_grow |= body_grows;
                    needs_canonical_reencode |= body_relaxed;
                    module.bodies.push(body);
                }
            }

            // Section 11: Data section (§5.5.14)
            11 => {
                let count = sc.read_varu32()?;
                check_section_elements(count, enforce_deploy_caps, config, "data")?;
                module.data.reserve(capped_prealloc(count as usize));
                for _ in 0..count {
                    // Match `eos-vm` `parse_data_segment` (PRR-008): require a declared memory,
                    // parse and ignore `mem_idx` (always targeting memory 0 at instantiation),
                    // enforce only `max_linear_memory_init` at Setcode, and defer bounds checks
                    // against `memories[0].initial` to instantiation.
                    if module.memories.is_empty() {
                        return Err(val_err("data segment references non-existent memory"));
                    }
                    let mem_idx = sc.read_varu32()?;
                    if mem_idx != 0 {
                        needs_canonical_reencode = true;
                    }
                    let offset = match sc.read_const_init_expr()? {
                        MvpConstExpr::I32(v) => v,
                        _ => return Err(val_err("data segment offset must be i32")),
                    };
                    let seg_len = sc.read_varu32()?;
                    let end_byte = u64::from(offset as u32).saturating_add(u64::from(seg_len));
                    if enforce_deploy_caps && end_byte > u64::from(config.max_linear_memory_init) {
                        return Err(val_err(format!(
                            "data segment end {end_byte} exceeds max_linear_memory_init ({})",
                            config.max_linear_memory_init
                        )));
                    }
                    let bytes = sc.read_exact(seg_len as usize)?.to_vec();
                    module.data.push(MvpDataSegment {
                        memory_idx: 0,
                        offset,
                        bytes,
                    });
                }
            }

            _ => unreachable!(),
        }

        if !sc.is_eof() {
            return Err(val_err(format!(
                "trailing {} unread bytes at end of section {section_id}",
                sc.remaining()
            )));
        }
    }

    if !saw_code_section && !module.func_type_indices.is_empty() {
        return Err(val_err(
            "module declares functions without a matching code section",
        ));
    }

    // Antelope contract entry-point requirement when checking a contract (not internal helper lib).
    if whitelist_set.is_some() {
        let mut found_apply = false;
        for exp in &module.exports {
            if exp.name == "apply" {
                if exp.kind != MvpExportKind::Func {
                    return Err(val_err("export `apply` must be a function"));
                }
                let ty = func_type_for_index(&module, exp.index)?;
                if ty.params.as_slice() != [WasmValType::I64, WasmValType::I64, WasmValType::I64]
                    || !ty.results.is_empty()
                {
                    return Err(val_err(
                        "export `apply` must have signature (i64, i64, i64) -> ()",
                    ));
                }
                found_apply = true;
                break;
            }
        }
        if !found_apply && enforce_deploy_caps {
            return Err(val_err(
                "contract module must export `apply(i64, i64, i64) -> ()`",
            ));
        }
    }

    let mut used_sf_mask: u64 = 0;
    for body in &module.bodies {
        for instr in &body.instructions {
            if let MvpInstr::Numeric(op) = *instr
                && let Some(sf_op) = opcode_to_softfloat(op)
                && let Some(pos) = SoftFloatOp::ALL.iter().position(|&x| x == sf_op)
            {
                used_sf_mask |= 1u64 << pos;
            }
        }
    }
    let used_softfloat_ops: Vec<SoftFloatOp> = SoftFloatOp::ALL
        .iter()
        .enumerate()
        .filter(|&(i, _)| (used_sf_mask & (1u64 << i)) != 0)
        .map(|(_, &op)| op)
        .collect();

    Ok((
        module,
        uses_memory_grow,
        needs_canonical_reencode,
        used_softfloat_ops,
    ))
}

fn func_type_for_index(module: &MvpModule, func_idx: u32) -> Result<&MvpFuncType, FrontendError> {
    let idx = func_idx as usize;
    let ty_idx = if idx < module.imports.len() {
        module.imports[idx].type_idx
    } else {
        let def_idx = idx - module.imports.len();
        *module
            .func_type_indices
            .get(def_idx)
            .ok_or_else(|| val_err(format!("out-of-bounds function index {func_idx}")))?
    };
    module
        .types
        .get(ty_idx as usize)
        .ok_or_else(|| val_err(format!("out-of-bounds type index {ty_idx}")))
}

// =============================================================================
// Spec-driven W3C §3.3 Function Body Decoder & Polymorphic Type Checker
// =============================================================================

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum StackVal {
    Known(WasmValType),
    Unknown,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum StackEntry {
    Val(WasmValType),
    Any,
    UnreachableTag,
    ScopeTag,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum FrameKind {
    Function,
    Block,
    Loop,
    If,
    Else,
}

#[derive(Copy, Clone, Debug)]
struct ControlFrame {
    kind: FrameKind,
    result: Option<WasmValType>,
}

impl ControlFrame {
    const fn label_type(self) -> Option<WasmValType> {
        match self.kind {
            FrameKind::Loop => None,
            FrameKind::Function | FrameKind::Block | FrameKind::If | FrameKind::Else => self.result,
        }
    }
}

/// Exact clean-room port of `eos-vm`'s `operand_stack_type_tracker` paired with
/// `detail::max_func_local_bytes_stack_checker` (PRR-009, PRR-030, PRR-031).
///
/// Key `eos-vm` invariants reproduced verbatim:
/// - A single function-wide `unreachable_depth` counter incremented on every
///   `start_unreachable()` (`unreachable`/`br`/`br_table`/`return`) and decremented once
///   when `pop_scope()` removes a scope's `UnreachableTag`.
/// - `push_stack` / `pop_stack` are no-ops whenever `unreachable_depth != 0`.
/// - Values discarded by `start_unreachable()` (including branch arguments after `top()`)
///   are NOT subtracted from `cur_bytes`.
/// - `pop_scope(expected_result)` pushes `expected_result` as a counted `push_stack`
///   (including on the function's own terminating `end`).
/// - `frames` starts with the implicit `Function` frame (`len == 1`) and the instruction
///   loop asserts `frames.len() <= max_nested_structures` before every opcode.
struct TypeChecker {
    state: Vec<StackEntry>,
    frames: Vec<ControlFrame>,
    cur_bytes: u64,
    unreachable_depth: u32,
    max_func_local_bytes: Option<u64>,
    max_nested_structures: Option<usize>,
}

impl TypeChecker {
    fn new(
        func_result: Option<WasmValType>,
        non_param_local_bytes: u64,
        max_func_local_bytes: Option<u64>,
        max_nested_structures: Option<usize>,
    ) -> Result<Self, FrontendError> {
        if let Some(limit) = max_func_local_bytes
            && non_param_local_bytes > limit
        {
            return Err(val_err(format!(
                "function local bytes {non_param_local_bytes} exceed max_func_local_bytes ({limit})"
            )));
        }
        Ok(Self {
            state: vec![StackEntry::ScopeTag],
            frames: vec![ControlFrame {
                kind: FrameKind::Function,
                result: func_result,
            }],
            cur_bytes: non_param_local_bytes,
            unreachable_depth: 0,
            max_func_local_bytes,
            max_nested_structures,
        })
    }

    fn current_frame_mut(&mut self) -> Result<&mut ControlFrame, FrontendError> {
        self.frames
            .last_mut()
            .ok_or_else(|| val_err("control stack underflow"))
    }

    fn push_stack_bytes(&mut self, entry: StackEntry) -> Result<(), FrontendError> {
        if self.unreachable_depth == 0 {
            let size = match entry {
                StackEntry::Val(t) => u64::from(val_type_width(t)),
                StackEntry::Any | StackEntry::UnreachableTag | StackEntry::ScopeTag => 0,
            };
            self.cur_bytes = self.cur_bytes.saturating_add(size);
            if let Some(limit) = self.max_func_local_bytes
                && self.cur_bytes > limit
            {
                return Err(val_err(format!(
                    "function local + stack bytes ({}) exceed max_func_local_bytes ({limit})",
                    self.cur_bytes
                )));
            }
        }
        Ok(())
    }

    fn pop_stack_bytes(&mut self, ty: WasmValType) {
        if self.unreachable_depth == 0 {
            self.cur_bytes = self.cur_bytes.saturating_sub(u64::from(val_type_width(ty)));
        }
    }

    fn push_val(&mut self, val: StackVal) -> Result<(), FrontendError> {
        let entry = match val {
            StackVal::Known(t) => StackEntry::Val(t),
            StackVal::Unknown => StackEntry::Any,
        };
        self.state.push(entry);
        self.push_stack_bytes(entry)
    }

    fn push_known(&mut self, ty: WasmValType) -> Result<(), FrontendError> {
        self.push_val(StackVal::Known(ty))
    }

    fn pop_any(&mut self) -> Result<StackVal, FrontendError> {
        match self.state.last().copied() {
            None | Some(StackEntry::ScopeTag) => Err(val_err("operand stack underflow")),
            Some(StackEntry::UnreachableTag) => Ok(StackVal::Unknown),
            Some(StackEntry::Any) => {
                self.state.pop();
                Ok(StackVal::Unknown)
            }
            Some(StackEntry::Val(ty)) => {
                self.state.pop();
                self.pop_stack_bytes(ty);
                Ok(StackVal::Known(ty))
            }
        }
    }

    fn pop_expect(&mut self, expected: WasmValType) -> Result<WasmValType, FrontendError> {
        match self.state.last().copied() {
            None | Some(StackEntry::ScopeTag) => Err(val_err("operand stack underflow")),
            Some(StackEntry::UnreachableTag) => Ok(expected),
            Some(StackEntry::Val(actual)) if actual == expected => {
                self.pop_stack_bytes(expected);
                self.state.pop();
                Ok(expected)
            }
            Some(StackEntry::Any) => {
                self.pop_stack_bytes(expected);
                self.state.pop();
                Ok(expected)
            }
            Some(StackEntry::Val(actual)) => Err(val_err(format!(
                "operand type mismatch: expected {expected:?}, got {actual:?}"
            ))),
        }
    }

    fn pop_optional(&mut self, expected: Option<WasmValType>) -> Result<(), FrontendError> {
        if let Some(ty) = expected {
            self.pop_expect(ty)?;
        }
        Ok(())
    }

    fn push_optional(&mut self, ty: Option<WasmValType>) -> Result<(), FrontendError> {
        if let Some(t) = ty {
            self.push_known(t)?;
        }
        Ok(())
    }

    fn top_optional(&mut self, expected: Option<WasmValType>) -> Result<(), FrontendError> {
        if let Some(ty) = expected {
            self.pop_expect(ty)?;
            self.push_known(ty)?;
        }
        Ok(())
    }

    fn start_unreachable(&mut self) {
        while let Some(&top) = self.state.last() {
            if top == StackEntry::ScopeTag {
                break;
            }
            self.state.pop();
        }
        self.unreachable_depth = self.unreachable_depth.saturating_add(1);
        self.state.push(StackEntry::UnreachableTag);
    }

    fn push_scope(&mut self) {
        self.state.push(StackEntry::ScopeTag);
    }

    fn pop_scope(&mut self, expected_result: Option<WasmValType>) -> Result<(), FrontendError> {
        self.pop_optional(expected_result)?;
        if self.state.is_empty() {
            return Err(val_err("unexpected end of block"));
        }
        if self.state.last() == Some(&StackEntry::UnreachableTag) {
            self.unreachable_depth = self.unreachable_depth.saturating_sub(1);
            self.state.pop();
        }
        if self.state.last() != Some(&StackEntry::ScopeTag) {
            return Err(val_err("unexpected leftover values at end of block"));
        }
        self.state.pop();
        self.push_optional(expected_result)?;
        Ok(())
    }

    fn push_frame(&mut self, kind: FrameKind, result: Option<WasmValType>) {
        self.frames.push(ControlFrame { kind, result });
        self.push_scope();
    }

    fn label_frame(&self, depth: u32) -> Result<ControlFrame, FrontendError> {
        let d = depth as usize;
        if d >= self.frames.len() {
            return Err(val_err(format!(
                "branch target depth {depth} out of bounds"
            )));
        }
        Ok(self.frames[self.frames.len() - 1 - d])
    }

    fn check_unop(&mut self, ty: WasmValType) -> Result<(), FrontendError> {
        self.pop_expect(ty)?;
        self.push_known(ty)
    }

    fn check_binop(&mut self, ty: WasmValType) -> Result<(), FrontendError> {
        self.pop_expect(ty)?;
        self.pop_expect(ty)?;
        self.push_known(ty)
    }

    fn check_testop(&mut self, ty: WasmValType) -> Result<(), FrontendError> {
        self.pop_expect(ty)?;
        self.push_known(WasmValType::I32)
    }

    fn check_relop(&mut self, ty: WasmValType) -> Result<(), FrontendError> {
        self.pop_expect(ty)?;
        self.pop_expect(ty)?;
        self.push_known(WasmValType::I32)
    }

    fn check_cvtop(&mut self, from: WasmValType, to: WasmValType) -> Result<(), FrontendError> {
        self.pop_expect(from)?;
        self.push_known(to)
    }
}

/// Run-length local type lookup matching `eos-vm` `local_types_t` (`O(runs)` memory,
/// `O(log runs)` lookup, safe against large `count` values without materializing a flat Vec).
struct LocalTypeTable<'a> {
    params: &'a [WasmValType],
    boundaries: Vec<u32>,
    run_types: Vec<WasmValType>,
}

impl<'a> LocalTypeTable<'a> {
    fn new(params: &'a [WasmValType], run_cap: usize) -> Result<Self, FrontendError> {
        let param_len =
            u32::try_from(params.len()).map_err(|_| val_err("too many function parameters"))?;
        let mut boundaries = Vec::with_capacity(run_cap.saturating_add(1));
        boundaries.push(param_len);
        Ok(Self {
            params,
            boundaries,
            run_types: Vec::with_capacity(run_cap),
        })
    }

    fn push_run(&mut self, count: u32, val_type: WasmValType) -> Result<(), FrontendError> {
        let prev = *self.boundaries.last().expect("at least param boundary");
        let next = prev
            .checked_add(count)
            .ok_or_else(|| val_err("function local count exceeds u32::MAX"))?;
        self.boundaries.push(next);
        self.run_types.push(val_type);
        Ok(())
    }

    fn get(&self, local_idx: u32) -> Result<WasmValType, FrontendError> {
        let total = *self.boundaries.last().expect("at least param boundary");
        if local_idx >= total {
            return Err(val_err("local index out of bounds"));
        }
        let pos = self.boundaries.partition_point(|&b| b <= local_idx);
        if pos == 0 {
            Ok(self.params[local_idx as usize])
        } else {
            Ok(self.run_types[pos - 1])
        }
    }
}

fn decode_val_type_byte(raw: u8) -> Option<WasmValType> {
    match raw {
        0x7F => Some(WasmValType::I32),
        0x7E => Some(WasmValType::I64),
        0x7D => Some(WasmValType::F32),
        0x7C => Some(WasmValType::F64),
        _ => None,
    }
}

fn decode_and_validate_body(
    body_bytes: &[u8],
    type_idx: u32,
    module: &MvpModule,
    enforce_deploy_caps: bool,
    relaxations: ParserRelaxations,
    config: &WasmConfig,
) -> Result<(MvpFuncBody, bool, bool), FrontendError> {
    let mut cur = BinaryCursor::new(body_bytes);
    let func_ty = &module.types[type_idx as usize];

    // 1. Decode local declarations (§5.5.13).
    let run_count = cur.read_varu32()?;
    if (run_count as usize).saturating_mul(2) > cur.remaining() {
        return Err(val_err(
            "local declaration count exceeds remaining function body bytes",
        ));
    }
    let prealloc = capped_prealloc(run_count as usize);
    let mut local_runs = Vec::with_capacity(prealloc);
    let mut all_locals = LocalTypeTable::new(&func_ty.params, prealloc)?;

    let mut non_param_local_bytes: u64 = 0;
    let mut used_relaxation = false;
    for _ in 0..run_count {
        let count = cur.read_varu32()?;
        let raw_ty = cur.read_u8()?;
        let parsed_ty = decode_val_type_byte(raw_ty);
        if count == 0 {
            // Match `eos-vm` `parse_function_body` (PRR-007):
            // - `(0, valid_valtype)` is valid in BOTH strict Setcode and Apply modes.
            // - `(0, invalid_byte)` is accepted ONLY when `allow_invalid_empty_local_set` is on.
            if parsed_ty.is_some() {
                continue;
            }
            if relaxations.allow_invalid_empty_local_set {
                used_relaxation = true;
                continue;
            }
            return Err(val_err(format!("invalid MVP value type 0x{raw_ty:02x}")));
        }
        let val_type =
            parsed_ty.ok_or_else(|| val_err(format!("invalid MVP value type 0x{raw_ty:02x}")))?;
        all_locals.push_run(count, val_type)?;
        let run_bytes = u64::from(count).saturating_mul(u64::from(val_type_width(val_type)));
        non_param_local_bytes = non_param_local_bytes.saturating_add(run_bytes);
        if enforce_deploy_caps && non_param_local_bytes > u64::from(config.max_func_local_bytes) {
            return Err(val_err(format!(
                "function local bytes {non_param_local_bytes} exceed max_func_local_bytes ({})",
                config.max_func_local_bytes
            )));
        }
        local_runs.push((count, val_type));
    }

    let mut tc = TypeChecker::new(
        func_ty.results.first().copied(),
        non_param_local_bytes,
        enforce_deploy_caps.then_some(u64::from(config.max_func_local_bytes)),
        enforce_deploy_caps.then_some(config.max_nested_structures as usize),
    )?;

    let total_funcs = module.imports.len() + module.func_type_indices.len();
    let has_memory = !module.memories.is_empty();
    let has_table = !module.tables.is_empty();

    let mut instructions = Vec::new();
    let mut uses_memory_grow = false;

    while !cur.is_eof() {
        // Match `eos-vm` `parse_function_body_code` loop-head nesting check (PRR-031):
        // `pc_stack` starts at size 1 (the function frame), so `pc_stack.size() <= limit`
        // accepts at most `limit - 1` nested structured blocks.
        if let Some(limit) = tc.max_nested_structures
            && tc.frames.len() > limit
        {
            return Err(val_err(format!(
                "nested control structures ({}) exceed max_nested_structures ({limit})",
                tc.frames.len()
            )));
        }

        let op = cur.read_u8()?;
        let instr = match op {
            0x00 => {
                tc.start_unreachable();
                MvpInstr::Unreachable
            }
            0x01 => MvpInstr::Nop,
            0x02 => {
                let bt =
                    cur.read_block_type(relaxations.allow_zero_blocktype, &mut used_relaxation)?;
                tc.push_frame(FrameKind::Block, bt);
                MvpInstr::Block(bt)
            }
            0x03 => {
                let bt =
                    cur.read_block_type(relaxations.allow_zero_blocktype, &mut used_relaxation)?;
                tc.push_frame(FrameKind::Loop, bt);
                MvpInstr::Loop(bt)
            }
            0x04 => {
                let bt =
                    cur.read_block_type(relaxations.allow_zero_blocktype, &mut used_relaxation)?;
                tc.pop_expect(WasmValType::I32)?;
                tc.push_frame(FrameKind::If, bt);
                MvpInstr::If(bt)
            }
            0x05 => {
                let frame = tc.current_frame_mut()?;
                if frame.kind != FrameKind::If {
                    return Err(val_err("`else` instruction without matching `if`"));
                }
                let expected = frame.result;
                frame.kind = FrameKind::Else;
                tc.pop_optional(expected)?;
                tc.pop_scope(None)?;
                tc.push_scope();
                MvpInstr::Else
            }
            0x0B => {
                let frame = tc
                    .frames
                    .pop()
                    .ok_or_else(|| val_err("control stack underflow"))?;
                if frame.kind == FrameKind::If && frame.result.is_some() {
                    return Err(val_err(
                        "`if` block with a result type requires an `else` branch",
                    ));
                }
                tc.pop_scope(frame.result)?;
                instructions.push(MvpInstr::End);
                if tc.frames.is_empty() {
                    break;
                }
                continue;
            }
            0x0C => {
                let depth = cur.read_varu32()?;
                let target = tc.label_frame(depth)?;
                tc.top_optional(target.label_type())?;
                tc.start_unreachable();
                MvpInstr::Br(depth)
            }
            0x0D => {
                let depth = cur.read_varu32()?;
                tc.pop_expect(WasmValType::I32)?;
                let target = tc.label_frame(depth)?;
                tc.top_optional(target.label_type())?;
                MvpInstr::BrIf(depth)
            }
            0x0E => {
                let target_count = cur.read_varu32()?;
                if target_count as usize > cur.remaining() {
                    return Err(val_err(
                        "br_table target count exceeds remaining body bytes",
                    ));
                }
                tc.pop_expect(WasmValType::I32)?;
                let mut targets = Vec::with_capacity(capped_prealloc(target_count as usize));
                let mut result_ty: Option<WasmValType> = None;
                for i in 0..target_count {
                    let label = cur.read_varu32()?;
                    let one_ty = tc.label_frame(label)?.label_type();
                    tc.top_optional(one_ty)?;
                    if i == 0 {
                        result_ty = one_ty;
                    } else if result_ty != one_ty {
                        return Err(val_err(
                            "br_table target label types do not match default target",
                        ));
                    }
                    targets.push(label);
                }
                let default = cur.read_varu32()?;
                let default_ty = tc.label_frame(default)?.label_type();
                tc.top_optional(default_ty)?;
                if target_count > 0 && result_ty != default_ty {
                    return Err(val_err(
                        "br_table target label types do not match default target",
                    ));
                }
                tc.start_unreachable();
                MvpInstr::BrTable { targets, default }
            }
            0x0F => {
                let ret_ty = tc.frames[0].result;
                tc.top_optional(ret_ty)?;
                tc.start_unreachable();
                MvpInstr::Return
            }
            0x10 => {
                let func_idx = cur.read_varu32()?;
                if (func_idx as usize) >= total_funcs {
                    return Err(val_err("call references out-of-bounds function"));
                }
                let callee = func_type_for_index(module, func_idx)?;
                for &p in callee.params.iter().rev() {
                    tc.pop_expect(p)?;
                }
                if let Some(&r) = callee.results.first() {
                    tc.push_known(r)?;
                }
                MvpInstr::Call(func_idx)
            }
            0x11 => {
                if !has_table {
                    return Err(val_err("call_indirect requires a declared table"));
                }
                let ty_idx = cur.read_varu32()?;
                let reserved = cur.read_u8()?;
                if reserved != 0x00 {
                    return Err(val_err("call_indirect reserved byte must be 0x00"));
                }
                let callee = module
                    .types
                    .get(ty_idx as usize)
                    .ok_or_else(|| val_err("call_indirect references out-of-bounds type"))?;
                tc.pop_expect(WasmValType::I32)?;
                for &p in callee.params.iter().rev() {
                    tc.pop_expect(p)?;
                }
                if let Some(&r) = callee.results.first() {
                    tc.push_known(r)?;
                }
                MvpInstr::CallIndirect(ty_idx)
            }
            0x1A => {
                let _ = tc.pop_any()?;
                MvpInstr::Drop
            }
            0x1B => {
                tc.pop_expect(WasmValType::I32)?;
                let v2 = tc.pop_any()?;
                let v1 = tc.pop_any()?;
                let res = match (v1, v2) {
                    (StackVal::Known(t1), StackVal::Known(t2)) if t1 == t2 => StackVal::Known(t1),
                    (StackVal::Known(t), StackVal::Unknown)
                    | (StackVal::Unknown, StackVal::Known(t)) => StackVal::Known(t),
                    (StackVal::Unknown, StackVal::Unknown) => StackVal::Unknown,
                    _ => return Err(val_err("select operand types do not match")),
                };
                tc.push_val(res)?;
                MvpInstr::Select
            }
            0x20 => {
                let idx = cur.read_varu32()?;
                let ty = all_locals.get(idx)?;
                tc.push_known(ty)?;
                MvpInstr::LocalGet(idx)
            }
            0x21 => {
                let idx = cur.read_varu32()?;
                let ty = all_locals.get(idx)?;
                tc.pop_expect(ty)?;
                MvpInstr::LocalSet(idx)
            }
            0x22 => {
                let idx = cur.read_varu32()?;
                let ty = all_locals.get(idx)?;
                tc.pop_expect(ty)?;
                tc.push_known(ty)?;
                MvpInstr::LocalTee(idx)
            }
            0x23 => {
                let idx = cur.read_varu32()?;
                let g = module
                    .globals
                    .get(idx as usize)
                    .ok_or_else(|| val_err("global.get index out of bounds"))?;
                tc.push_known(g.val_type)?;
                MvpInstr::GlobalGet(idx)
            }
            0x24 => {
                let idx = cur.read_varu32()?;
                let g = module
                    .globals
                    .get(idx as usize)
                    .ok_or_else(|| val_err("global.set index out of bounds"))?;
                if !g.mutable {
                    return Err(val_err("global.set targeting immutable global"));
                }
                tc.pop_expect(g.val_type)?;
                MvpInstr::GlobalSet(idx)
            }

            // Loads (0x28..=0x35)
            0x28..=0x35 => {
                if !has_memory {
                    return Err(val_err(
                        "memory load instruction requires a declared memory",
                    ));
                }
                let (max_align, res_ty) = match op {
                    0x28 => (2, WasmValType::I32),
                    0x29 => (3, WasmValType::I64),
                    0x2A => (2, WasmValType::F32),
                    0x2B => (3, WasmValType::F64),
                    0x2C | 0x2D => (0, WasmValType::I32),
                    0x2E | 0x2F => (1, WasmValType::I32),
                    0x30 | 0x31 => (0, WasmValType::I64),
                    0x32 | 0x33 => (1, WasmValType::I64),
                    0x34 | 0x35 => (2, WasmValType::I64),
                    _ => unreachable!(),
                };
                let memarg = cur.read_memarg(max_align)?;
                tc.pop_expect(WasmValType::I32)?;
                tc.push_known(res_ty)?;
                match op {
                    0x28 => MvpInstr::I32Load(memarg),
                    0x29 => MvpInstr::I64Load(memarg),
                    0x2A => MvpInstr::F32Load(memarg),
                    0x2B => MvpInstr::F64Load(memarg),
                    0x2C => MvpInstr::I32Load8S(memarg),
                    0x2D => MvpInstr::I32Load8U(memarg),
                    0x2E => MvpInstr::I32Load16S(memarg),
                    0x2F => MvpInstr::I32Load16U(memarg),
                    0x30 => MvpInstr::I64Load8S(memarg),
                    0x31 => MvpInstr::I64Load8U(memarg),
                    0x32 => MvpInstr::I64Load16S(memarg),
                    0x33 => MvpInstr::I64Load16U(memarg),
                    0x34 => MvpInstr::I64Load32S(memarg),
                    0x35 => MvpInstr::I64Load32U(memarg),
                    _ => unreachable!(),
                }
            }

            // Stores (0x36..=0x3E)
            0x36..=0x3E => {
                if !has_memory {
                    return Err(val_err(
                        "memory store instruction requires a declared memory",
                    ));
                }
                let (max_align, val_ty) = match op {
                    0x36 => (2, WasmValType::I32),
                    0x37 => (3, WasmValType::I64),
                    0x38 => (2, WasmValType::F32),
                    0x39 => (3, WasmValType::F64),
                    0x3A => (0, WasmValType::I32),
                    0x3B => (1, WasmValType::I32),
                    0x3C => (0, WasmValType::I64),
                    0x3D => (1, WasmValType::I64),
                    0x3E => (2, WasmValType::I64),
                    _ => unreachable!(),
                };
                let memarg = cur.read_memarg(max_align)?;
                tc.pop_expect(val_ty)?;
                tc.pop_expect(WasmValType::I32)?;
                match op {
                    0x36 => MvpInstr::I32Store(memarg),
                    0x37 => MvpInstr::I64Store(memarg),
                    0x38 => MvpInstr::F32Store(memarg),
                    0x39 => MvpInstr::F64Store(memarg),
                    0x3A => MvpInstr::I32Store8(memarg),
                    0x3B => MvpInstr::I32Store16(memarg),
                    0x3C => MvpInstr::I64Store8(memarg),
                    0x3D => MvpInstr::I64Store16(memarg),
                    0x3E => MvpInstr::I64Store32(memarg),
                    _ => unreachable!(),
                }
            }

            0x3F => {
                if !has_memory {
                    return Err(val_err("memory.size requires a declared memory"));
                }
                let reserved = cur.read_u8()?;
                if reserved != 0x00 {
                    return Err(val_err("memory.size reserved byte must be 0x00"));
                }
                tc.push_known(WasmValType::I32)?;
                MvpInstr::MemorySize
            }
            0x40 => {
                if !has_memory {
                    return Err(val_err("memory.grow requires a declared memory"));
                }
                let reserved = cur.read_u8()?;
                if reserved != 0x00 {
                    return Err(val_err("memory.grow reserved byte must be 0x00"));
                }
                uses_memory_grow = true;
                tc.pop_expect(WasmValType::I32)?;
                tc.push_known(WasmValType::I32)?;
                MvpInstr::MemoryGrow
            }

            // Constants (0x41..=0x44)
            0x41 => {
                let v = cur.read_vari32()?;
                tc.push_known(WasmValType::I32)?;
                MvpInstr::I32Const(v)
            }
            0x42 => {
                let v = cur.read_vari64()?;
                tc.push_known(WasmValType::I64)?;
                MvpInstr::I64Const(v)
            }
            0x43 => {
                let v = cur.read_f32_bits()?;
                tc.push_known(WasmValType::F32)?;
                MvpInstr::F32Const(v)
            }
            0x44 => {
                let v = cur.read_f64_bits()?;
                tc.push_known(WasmValType::F64)?;
                MvpInstr::F64Const(v)
            }

            // Numeric operations (0x45..=0xBF)
            0x45 => {
                tc.check_testop(WasmValType::I32)?;
                MvpInstr::Numeric(op)
            }
            0x46..=0x4F => {
                tc.check_relop(WasmValType::I32)?;
                MvpInstr::Numeric(op)
            }
            0x50 => {
                tc.check_testop(WasmValType::I64)?;
                MvpInstr::Numeric(op)
            }
            0x51..=0x5A => {
                tc.check_relop(WasmValType::I64)?;
                MvpInstr::Numeric(op)
            }
            0x5B..=0x60 => {
                tc.check_relop(WasmValType::F32)?;
                MvpInstr::Numeric(op)
            }
            0x61..=0x66 => {
                tc.check_relop(WasmValType::F64)?;
                MvpInstr::Numeric(op)
            }
            0x67..=0x69 => {
                tc.check_unop(WasmValType::I32)?;
                MvpInstr::Numeric(op)
            }
            0x6A..=0x78 => {
                tc.check_binop(WasmValType::I32)?;
                MvpInstr::Numeric(op)
            }
            0x79..=0x7B => {
                tc.check_unop(WasmValType::I64)?;
                MvpInstr::Numeric(op)
            }
            0x7C..=0x8A => {
                tc.check_binop(WasmValType::I64)?;
                MvpInstr::Numeric(op)
            }
            0x8B..=0x91 => {
                tc.check_unop(WasmValType::F32)?;
                MvpInstr::Numeric(op)
            }
            0x92..=0x98 => {
                tc.check_binop(WasmValType::F32)?;
                MvpInstr::Numeric(op)
            }
            0x99..=0x9F => {
                tc.check_unop(WasmValType::F64)?;
                MvpInstr::Numeric(op)
            }
            0xA0..=0xA6 => {
                tc.check_binop(WasmValType::F64)?;
                MvpInstr::Numeric(op)
            }
            0xA7 => {
                tc.check_cvtop(WasmValType::I64, WasmValType::I32)?;
                MvpInstr::Numeric(op)
            }
            0xA8 | 0xA9 => {
                tc.check_cvtop(WasmValType::F32, WasmValType::I32)?;
                MvpInstr::Numeric(op)
            }
            0xAA | 0xAB => {
                tc.check_cvtop(WasmValType::F64, WasmValType::I32)?;
                MvpInstr::Numeric(op)
            }
            0xAC | 0xAD => {
                tc.check_cvtop(WasmValType::I32, WasmValType::I64)?;
                MvpInstr::Numeric(op)
            }
            0xAE | 0xAF => {
                tc.check_cvtop(WasmValType::F32, WasmValType::I64)?;
                MvpInstr::Numeric(op)
            }
            0xB0 | 0xB1 => {
                tc.check_cvtop(WasmValType::F64, WasmValType::I64)?;
                MvpInstr::Numeric(op)
            }
            0xB2 | 0xB3 => {
                tc.check_cvtop(WasmValType::I32, WasmValType::F32)?;
                MvpInstr::Numeric(op)
            }
            0xB4 | 0xB5 => {
                tc.check_cvtop(WasmValType::I64, WasmValType::F32)?;
                MvpInstr::Numeric(op)
            }
            0xB6 => {
                tc.check_cvtop(WasmValType::F64, WasmValType::F32)?;
                MvpInstr::Numeric(op)
            }
            0xB7 | 0xB8 => {
                tc.check_cvtop(WasmValType::I32, WasmValType::F64)?;
                MvpInstr::Numeric(op)
            }
            0xB9 | 0xBA => {
                tc.check_cvtop(WasmValType::I64, WasmValType::F64)?;
                MvpInstr::Numeric(op)
            }
            0xBB => {
                tc.check_cvtop(WasmValType::F32, WasmValType::F64)?;
                MvpInstr::Numeric(op)
            }
            0xBC => {
                tc.check_cvtop(WasmValType::F32, WasmValType::I32)?;
                MvpInstr::Numeric(op)
            }
            0xBD => {
                tc.check_cvtop(WasmValType::F64, WasmValType::I64)?;
                MvpInstr::Numeric(op)
            }
            0xBE => {
                tc.check_cvtop(WasmValType::I32, WasmValType::F32)?;
                MvpInstr::Numeric(op)
            }
            0xBF => {
                tc.check_cvtop(WasmValType::I64, WasmValType::F64)?;
                MvpInstr::Numeric(op)
            }
            other => {
                return Err(val_err(format!(
                    "unsupported or post-MVP WebAssembly opcode 0x{other:02x}"
                )));
            }
        };
        instructions.push(instr);
    }

    if !tc.frames.is_empty() {
        return Err(val_err(
            "function body ended before closing all control frames",
        ));
    }
    if !cur.is_eof() {
        return Err(val_err("trailing bytes after function terminating `end`"));
    }

    Ok((
        MvpFuncBody {
            local_runs,
            instructions,
        },
        uses_memory_grow,
        used_relaxation,
    ))
}

// =============================================================================
// Canonical W3C WebAssembly 1.0 MVP Binary Encoder (used when Apply-mode
// relaxed bytes need canonicalization to strict MVP)
// =============================================================================

fn enc_varu32(mut v: u32, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn enc_vari32(mut v: i32, out: &mut Vec<u8>) {
    loop {
        let b = (v & 0x7F) as u8;
        v >>= 7;
        let done = (v == 0 && (b & 0x40) == 0) || (v == -1 && (b & 0x40) != 0);
        out.push(if done { b } else { b | 0x80 });
        if done {
            break;
        }
    }
}

fn enc_vari64(mut v: i64, out: &mut Vec<u8>) {
    loop {
        let b = (v & 0x7F) as u8;
        v >>= 7;
        let done = (v == 0 && (b & 0x40) == 0) || (v == -1 && (b & 0x40) != 0);
        out.push(if done { b } else { b | 0x80 });
        if done {
            break;
        }
    }
}

const fn enc_val_type(ty: WasmValType) -> u8 {
    match ty {
        WasmValType::I32 => 0x7F,
        WasmValType::I64 => 0x7E,
        WasmValType::F32 => 0x7D,
        WasmValType::F64 => 0x7C,
    }
}

const fn enc_block_type(bt: Option<WasmValType>) -> u8 {
    match bt {
        None => 0x40,
        Some(ty) => enc_val_type(ty),
    }
}

fn enc_name(s: &str, out: &mut Vec<u8>) {
    enc_varu32(s.len() as u32, out);
    out.extend_from_slice(s.as_bytes());
}

fn enc_limits(l: MvpLimits, out: &mut Vec<u8>) {
    match l.maximum {
        None => {
            out.push(0x00);
            enc_varu32(l.initial, out);
        }
        Some(max) => {
            out.push(0x01);
            enc_varu32(l.initial, out);
            enc_varu32(max, out);
        }
    }
}

fn enc_const_expr(expr: MvpConstExpr, out: &mut Vec<u8>) {
    match expr {
        MvpConstExpr::I32(v) => {
            out.push(0x41);
            enc_vari32(v, out);
        }
        MvpConstExpr::I64(v) => {
            out.push(0x42);
            enc_vari64(v, out);
        }
        MvpConstExpr::F32(bits) => {
            out.push(0x43);
            out.extend_from_slice(&bits.to_le_bytes());
        }
        MvpConstExpr::F64(bits) => {
            out.push(0x44);
            out.extend_from_slice(&bits.to_le_bytes());
        }
    }
    out.push(0x0B);
}

fn enc_section(id: u8, payload: &[u8], out: &mut Vec<u8>) {
    out.push(id);
    enc_varu32(payload.len() as u32, out);
    out.extend_from_slice(payload);
}

fn enc_memarg(ma: MvpMemArg, out: &mut Vec<u8>) {
    enc_varu32(ma.align, out);
    enc_varu32(ma.offset, out);
}

fn enc_instr(instr: &MvpInstr, out: &mut Vec<u8>) {
    match *instr {
        MvpInstr::Unreachable => out.push(0x00),
        MvpInstr::Nop => out.push(0x01),
        MvpInstr::Block(bt) => {
            out.push(0x02);
            out.push(enc_block_type(bt));
        }
        MvpInstr::Loop(bt) => {
            out.push(0x03);
            out.push(enc_block_type(bt));
        }
        MvpInstr::If(bt) => {
            out.push(0x04);
            out.push(enc_block_type(bt));
        }
        MvpInstr::Else => out.push(0x05),
        MvpInstr::End => out.push(0x0B),
        MvpInstr::Br(d) => {
            out.push(0x0C);
            enc_varu32(d, out);
        }
        MvpInstr::BrIf(d) => {
            out.push(0x0D);
            enc_varu32(d, out);
        }
        MvpInstr::BrTable {
            ref targets,
            default,
        } => {
            out.push(0x0E);
            enc_varu32(targets.len() as u32, out);
            for &t in targets {
                enc_varu32(t, out);
            }
            enc_varu32(default, out);
        }
        MvpInstr::Return => out.push(0x0F),
        MvpInstr::Call(idx) => {
            out.push(0x10);
            enc_varu32(idx, out);
        }
        MvpInstr::CallIndirect(ty) => {
            out.push(0x11);
            enc_varu32(ty, out);
            out.push(0x00);
        }
        MvpInstr::Drop => out.push(0x1A),
        MvpInstr::Select => out.push(0x1B),
        MvpInstr::LocalGet(i) => {
            out.push(0x20);
            enc_varu32(i, out);
        }
        MvpInstr::LocalSet(i) => {
            out.push(0x21);
            enc_varu32(i, out);
        }
        MvpInstr::LocalTee(i) => {
            out.push(0x22);
            enc_varu32(i, out);
        }
        MvpInstr::GlobalGet(i) => {
            out.push(0x23);
            enc_varu32(i, out);
        }
        MvpInstr::GlobalSet(i) => {
            out.push(0x24);
            enc_varu32(i, out);
        }
        MvpInstr::I32Load(ma) => {
            out.push(0x28);
            enc_memarg(ma, out);
        }
        MvpInstr::I64Load(ma) => {
            out.push(0x29);
            enc_memarg(ma, out);
        }
        MvpInstr::F32Load(ma) => {
            out.push(0x2A);
            enc_memarg(ma, out);
        }
        MvpInstr::F64Load(ma) => {
            out.push(0x2B);
            enc_memarg(ma, out);
        }
        MvpInstr::I32Load8S(ma) => {
            out.push(0x2C);
            enc_memarg(ma, out);
        }
        MvpInstr::I32Load8U(ma) => {
            out.push(0x2D);
            enc_memarg(ma, out);
        }
        MvpInstr::I32Load16S(ma) => {
            out.push(0x2E);
            enc_memarg(ma, out);
        }
        MvpInstr::I32Load16U(ma) => {
            out.push(0x2F);
            enc_memarg(ma, out);
        }
        MvpInstr::I64Load8S(ma) => {
            out.push(0x30);
            enc_memarg(ma, out);
        }
        MvpInstr::I64Load8U(ma) => {
            out.push(0x31);
            enc_memarg(ma, out);
        }
        MvpInstr::I64Load16S(ma) => {
            out.push(0x32);
            enc_memarg(ma, out);
        }
        MvpInstr::I64Load16U(ma) => {
            out.push(0x33);
            enc_memarg(ma, out);
        }
        MvpInstr::I64Load32S(ma) => {
            out.push(0x34);
            enc_memarg(ma, out);
        }
        MvpInstr::I64Load32U(ma) => {
            out.push(0x35);
            enc_memarg(ma, out);
        }
        MvpInstr::I32Store(ma) => {
            out.push(0x36);
            enc_memarg(ma, out);
        }
        MvpInstr::I64Store(ma) => {
            out.push(0x37);
            enc_memarg(ma, out);
        }
        MvpInstr::F32Store(ma) => {
            out.push(0x38);
            enc_memarg(ma, out);
        }
        MvpInstr::F64Store(ma) => {
            out.push(0x39);
            enc_memarg(ma, out);
        }
        MvpInstr::I32Store8(ma) => {
            out.push(0x3A);
            enc_memarg(ma, out);
        }
        MvpInstr::I32Store16(ma) => {
            out.push(0x3B);
            enc_memarg(ma, out);
        }
        MvpInstr::I64Store8(ma) => {
            out.push(0x3C);
            enc_memarg(ma, out);
        }
        MvpInstr::I64Store16(ma) => {
            out.push(0x3D);
            enc_memarg(ma, out);
        }
        MvpInstr::I64Store32(ma) => {
            out.push(0x3E);
            enc_memarg(ma, out);
        }
        MvpInstr::MemorySize => {
            out.push(0x3F);
            out.push(0x00);
        }
        MvpInstr::MemoryGrow => {
            out.push(0x40);
            out.push(0x00);
        }
        MvpInstr::I32Const(v) => {
            out.push(0x41);
            enc_vari32(v, out);
        }
        MvpInstr::I64Const(v) => {
            out.push(0x42);
            enc_vari64(v, out);
        }
        MvpInstr::F32Const(bits) => {
            out.push(0x43);
            out.extend_from_slice(&bits.to_le_bytes());
        }
        MvpInstr::F64Const(bits) => {
            out.push(0x44);
            out.extend_from_slice(&bits.to_le_bytes());
        }
        MvpInstr::Numeric(op) => out.push(op),
    }
}

pub(crate) fn encode_mvp_body(body: &MvpFuncBody) -> Vec<u8> {
    let mut b = Vec::with_capacity(body.instructions.len() * 2 + 8);
    enc_varu32(body.local_runs.len() as u32, &mut b);
    for &(cnt, ty) in &body.local_runs {
        enc_varu32(cnt, &mut b);
        b.push(enc_val_type(ty));
    }
    for instr in &body.instructions {
        enc_instr(instr, &mut b);
    }
    b
}

pub(crate) fn encode_mvp_module(module: &MvpModule) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&WASM_MAGIC);
    out.extend_from_slice(&WASM_VERSION_1);

    if !module.types.is_empty() {
        let mut s = Vec::new();
        enc_varu32(module.types.len() as u32, &mut s);
        for ty in &module.types {
            s.push(0x60);
            enc_varu32(ty.params.len() as u32, &mut s);
            for &p in &ty.params {
                s.push(enc_val_type(p));
            }
            enc_varu32(ty.results.len() as u32, &mut s);
            for &r in &ty.results {
                s.push(enc_val_type(r));
            }
        }
        enc_section(1, &s, &mut out);
    }

    if !module.imports.is_empty() {
        let mut s = Vec::new();
        enc_varu32(module.imports.len() as u32, &mut s);
        for imp in &module.imports {
            enc_name(&imp.module, &mut s);
            enc_name(&imp.field, &mut s);
            s.push(0x00);
            enc_varu32(imp.type_idx, &mut s);
        }
        enc_section(2, &s, &mut out);
    }

    if !module.func_type_indices.is_empty() {
        let mut s = Vec::new();
        enc_varu32(module.func_type_indices.len() as u32, &mut s);
        for &ty_idx in &module.func_type_indices {
            enc_varu32(ty_idx, &mut s);
        }
        enc_section(3, &s, &mut out);
    }

    if !module.tables.is_empty() {
        let mut s = Vec::new();
        enc_varu32(module.tables.len() as u32, &mut s);
        for &t in &module.tables {
            s.push(0x70);
            enc_limits(t, &mut s);
        }
        enc_section(4, &s, &mut out);
    }

    if !module.memories.is_empty() {
        let mut s = Vec::new();
        enc_varu32(module.memories.len() as u32, &mut s);
        for &m in &module.memories {
            enc_limits(m, &mut s);
        }
        enc_section(5, &s, &mut out);
    }

    if !module.globals.is_empty() {
        let mut s = Vec::new();
        enc_varu32(module.globals.len() as u32, &mut s);
        for g in &module.globals {
            s.push(enc_val_type(g.val_type));
            s.push(u8::from(g.mutable));
            enc_const_expr(g.init, &mut s);
        }
        enc_section(6, &s, &mut out);
    }

    if !module.exports.is_empty() {
        let mut s = Vec::new();
        enc_varu32(module.exports.len() as u32, &mut s);
        for e in &module.exports {
            enc_name(&e.name, &mut s);
            s.push(match e.kind {
                MvpExportKind::Func => 0x00,
                MvpExportKind::Table => 0x01,
                MvpExportKind::Memory => 0x02,
                MvpExportKind::Global => 0x03,
            });
            enc_varu32(e.index, &mut s);
        }
        enc_section(7, &s, &mut out);
    }

    if let Some(start) = module.start {
        let mut s = Vec::new();
        enc_varu32(start, &mut s);
        enc_section(8, &s, &mut out);
    }

    if !module.elements.is_empty() {
        let mut s = Vec::new();
        enc_varu32(module.elements.len() as u32, &mut s);
        for el in &module.elements {
            enc_varu32(el.table_idx, &mut s);
            enc_const_expr(MvpConstExpr::I32(el.offset), &mut s);
            enc_varu32(el.func_indices.len() as u32, &mut s);
            for &f in &el.func_indices {
                enc_varu32(f, &mut s);
            }
        }
        enc_section(9, &s, &mut out);
    }

    if !module.bodies.is_empty() {
        let mut s = Vec::new();
        enc_varu32(module.bodies.len() as u32, &mut s);
        for body in &module.bodies {
            let b = encode_mvp_body(body);
            enc_varu32(b.len() as u32, &mut s);
            s.extend_from_slice(&b);
        }
        enc_section(10, &s, &mut out);
    }

    if !module.data.is_empty() {
        let mut s = Vec::new();
        enc_varu32(module.data.len() as u32, &mut s);
        for seg in &module.data {
            enc_varu32(seg.memory_idx, &mut s);
            enc_const_expr(MvpConstExpr::I32(seg.offset), &mut s);
            enc_varu32(seg.bytes.len() as u32, &mut s);
            s.extend_from_slice(&seg.bytes);
        }
        enc_section(11, &s, &mut out);
    }

    out
}
