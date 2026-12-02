// Antelope injected SoftFloat operation catalog (`AntelopeIO/spring`, MIT) backed by
// Berkeley SoftFloat Release 3e (`8086-SSE`, BSD-3-Clause; see `src/lib.rs`).

//! Enumeration of all 58 Antelope injected SoftFloat operations (`eosio_injection.*`).
//!
//! Verified 1:1 against `AntelopeIO/spring` (`libraries/chain/webassembly/runtimes/eos-vm.cpp:372-429`).

/// Module name used by `eos-vm` and `eos-vm-oc` for injected SoftFloat helpers.
pub const INJECTED_MODULE_NAME: &str = "eosio_injection";

/// All 58 WebAssembly MVP floating-point operators lowered to SoftFloat by Antelope.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum SoftFloatOp {
    // 20 f32 operations (eos-vm.cpp:372-391)
    F32Add,
    F32Sub,
    F32Div,
    F32Mul,
    F32Min,
    F32Max,
    F32Copysign,
    F32Abs,
    F32Neg,
    F32Sqrt,
    F32Ceil,
    F32Floor,
    F32Trunc,
    F32Nearest,
    F32Eq,
    F32Ne,
    F32Lt,
    F32Le,
    F32Gt,
    F32Ge,

    // 20 f64 operations (eos-vm.cpp:392-411)
    F64Add,
    F64Sub,
    F64Div,
    F64Mul,
    F64Min,
    F64Max,
    F64Copysign,
    F64Abs,
    F64Neg,
    F64Sqrt,
    F64Ceil,
    F64Floor,
    F64Trunc,
    F64Nearest,
    F64Eq,
    F64Ne,
    F64Lt,
    F64Le,
    F64Gt,
    F64Ge,

    // 18 conversion operations (eos-vm.cpp:412-429)
    F32Promote,
    F64Demote,
    F32TruncI32S,
    F64TruncI32S,
    F32TruncI32U,
    F64TruncI32U,
    F32TruncI64S,
    F64TruncI64S,
    F32TruncI64U,
    F64TruncI64U,
    I32ToF32,
    I64ToF32,
    Ui32ToF32,
    Ui64ToF32,
    I32ToF64,
    I64ToF64,
    Ui32ToF64,
    Ui64ToF64,
}

impl SoftFloatOp {
    /// Complete ordered list of all 58 injected SoftFloat operations in `eos-vm.cpp` registration order.
    pub const ALL: [Self; 58] = [
        Self::F32Add,
        Self::F32Sub,
        Self::F32Div,
        Self::F32Mul,
        Self::F32Min,
        Self::F32Max,
        Self::F32Copysign,
        Self::F32Abs,
        Self::F32Neg,
        Self::F32Sqrt,
        Self::F32Ceil,
        Self::F32Floor,
        Self::F32Trunc,
        Self::F32Nearest,
        Self::F32Eq,
        Self::F32Ne,
        Self::F32Lt,
        Self::F32Le,
        Self::F32Gt,
        Self::F32Ge,
        Self::F64Add,
        Self::F64Sub,
        Self::F64Div,
        Self::F64Mul,
        Self::F64Min,
        Self::F64Max,
        Self::F64Copysign,
        Self::F64Abs,
        Self::F64Neg,
        Self::F64Sqrt,
        Self::F64Ceil,
        Self::F64Floor,
        Self::F64Trunc,
        Self::F64Nearest,
        Self::F64Eq,
        Self::F64Ne,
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
    ];

    /// Returns the exact `eosio_injection.*` function symbol registered in Spring's `eos-vm.cpp`.
    pub const fn symbol_name(self) -> &'static str {
        match self {
            Self::F32Add => "_eosio_f32_add",
            Self::F32Sub => "_eosio_f32_sub",
            Self::F32Div => "_eosio_f32_div",
            Self::F32Mul => "_eosio_f32_mul",
            Self::F32Min => "_eosio_f32_min",
            Self::F32Max => "_eosio_f32_max",
            Self::F32Copysign => "_eosio_f32_copysign",
            Self::F32Abs => "_eosio_f32_abs",
            Self::F32Neg => "_eosio_f32_neg",
            Self::F32Sqrt => "_eosio_f32_sqrt",
            Self::F32Ceil => "_eosio_f32_ceil",
            Self::F32Floor => "_eosio_f32_floor",
            Self::F32Trunc => "_eosio_f32_trunc",
            Self::F32Nearest => "_eosio_f32_nearest",
            Self::F32Eq => "_eosio_f32_eq",
            Self::F32Ne => "_eosio_f32_ne",
            Self::F32Lt => "_eosio_f32_lt",
            Self::F32Le => "_eosio_f32_le",
            Self::F32Gt => "_eosio_f32_gt",
            Self::F32Ge => "_eosio_f32_ge",
            Self::F64Add => "_eosio_f64_add",
            Self::F64Sub => "_eosio_f64_sub",
            Self::F64Div => "_eosio_f64_div",
            Self::F64Mul => "_eosio_f64_mul",
            Self::F64Min => "_eosio_f64_min",
            Self::F64Max => "_eosio_f64_max",
            Self::F64Copysign => "_eosio_f64_copysign",
            Self::F64Abs => "_eosio_f64_abs",
            Self::F64Neg => "_eosio_f64_neg",
            Self::F64Sqrt => "_eosio_f64_sqrt",
            Self::F64Ceil => "_eosio_f64_ceil",
            Self::F64Floor => "_eosio_f64_floor",
            Self::F64Trunc => "_eosio_f64_trunc",
            Self::F64Nearest => "_eosio_f64_nearest",
            Self::F64Eq => "_eosio_f64_eq",
            Self::F64Ne => "_eosio_f64_ne",
            Self::F64Lt => "_eosio_f64_lt",
            Self::F64Le => "_eosio_f64_le",
            Self::F64Gt => "_eosio_f64_gt",
            Self::F64Ge => "_eosio_f64_ge",
            Self::F32Promote => "_eosio_f32_promote",
            Self::F64Demote => "_eosio_f64_demote",
            Self::F32TruncI32S => "_eosio_f32_trunc_i32s",
            Self::F64TruncI32S => "_eosio_f64_trunc_i32s",
            Self::F32TruncI32U => "_eosio_f32_trunc_i32u",
            Self::F64TruncI32U => "_eosio_f64_trunc_i32u",
            Self::F32TruncI64S => "_eosio_f32_trunc_i64s",
            Self::F64TruncI64S => "_eosio_f64_trunc_i64s",
            Self::F32TruncI64U => "_eosio_f32_trunc_i64u",
            Self::F64TruncI64U => "_eosio_f64_trunc_i64u",
            Self::I32ToF32 => "_eosio_i32_to_f32",
            Self::I64ToF32 => "_eosio_i64_to_f32",
            Self::Ui32ToF32 => "_eosio_ui32_to_f32",
            Self::Ui64ToF32 => "_eosio_ui64_to_f32",
            Self::I32ToF64 => "_eosio_i32_to_f64",
            Self::I64ToF64 => "_eosio_i64_to_f64",
            Self::Ui32ToF64 => "_eosio_ui32_to_f64",
            Self::Ui64ToF64 => "_eosio_ui64_to_f64",
        }
    }

    /// Looks up a [`SoftFloatOp`] by its `eosio_injection.*` symbol name.
    pub fn from_symbol_name(name: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|op| op.symbol_name() == name)
    }

    /// Returns `true` for the 6 pure sign-bit operations (`abs`, `neg`, `copysign`)
    /// that can be lowered directly to inline integer bitwise WASM instructions.
    pub const fn is_inline_bitwise(self) -> bool {
        matches!(
            self,
            Self::F32Abs
                | Self::F32Neg
                | Self::F32Copysign
                | Self::F64Abs
                | Self::F64Neg
                | Self::F64Copysign
        )
    }

    /// Returns `true` for operations where Antelope's `softfloat.cpp` returns a
    /// signaling NaN operand completely unquieted (preserving the signaling bit).
    pub const fn preserves_unquieted_snan(self) -> bool {
        matches!(
            self,
            Self::F32Abs
                | Self::F32Neg
                | Self::F32Copysign
                | Self::F32Min
                | Self::F32Max
                | Self::F32Ceil
                | Self::F32Floor
                | Self::F32Trunc
                | Self::F32Nearest
                | Self::F64Abs
                | Self::F64Neg
                | Self::F64Copysign
                | Self::F64Min
                | Self::F64Max
                | Self::F64Ceil
                | Self::F64Floor
                | Self::F64Trunc
                | Self::F64Nearest
        )
    }

    /// Returns `true` for the 8 float-to-integer truncations that trap on NaN or out-of-range inputs.
    pub const fn can_trap(self) -> bool {
        matches!(
            self,
            Self::F32TruncI32S
                | Self::F64TruncI32S
                | Self::F32TruncI32U
                | Self::F64TruncI32U
                | Self::F32TruncI64S
                | Self::F64TruncI64S
                | Self::F32TruncI64U
                | Self::F64TruncI64U
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn softfloat_op_count_is_exact_58() {
        assert_eq!(SoftFloatOp::ALL.len(), 58);
    }

    #[test]
    fn all_symbol_names_unique_and_roundtrip() {
        for (i, &op) in SoftFloatOp::ALL.iter().enumerate() {
            let sym = op.symbol_name();
            assert!(sym.starts_with("_eosio_"));
            assert_eq!(SoftFloatOp::from_symbol_name(sym), Some(op));
            for &other in &SoftFloatOp::ALL[i + 1..] {
                assert_ne!(op, other);
                assert_ne!(sym, other.symbol_name());
            }
        }
        assert_eq!(SoftFloatOp::from_symbol_name("_eosio_nonexistent"), None);
    }

    #[test]
    fn operation_classification_counts() {
        let inline_count = SoftFloatOp::ALL
            .iter()
            .filter(|op| op.is_inline_bitwise())
            .count();
        let snan_unquieted_count = SoftFloatOp::ALL
            .iter()
            .filter(|op| op.preserves_unquieted_snan())
            .count();
        let trap_count = SoftFloatOp::ALL.iter().filter(|op| op.can_trap()).count();

        assert_eq!(inline_count, 6);
        assert_eq!(snan_unquieted_count, 18);
        assert_eq!(trap_count, 8);
    }
}
