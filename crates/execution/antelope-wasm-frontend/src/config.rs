//! Consensus `wasm_config` parameters and post-`CONFIGURABLE_WASM_LIMITS2`
//! deployment-vs-execution parser relaxation rules.
//!
//! Reference provenance: `AntelopeIO/spring` (`libraries/chain/include/eosio/chain/wasm_config.hpp`,
//! `libraries/chain/wasm_config.cpp`, `libraries/chain/include/eosio/chain/config.hpp`,
//! `libraries/chain/webassembly/runtimes/eos-vm.cpp:58-121`).

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors raised when validating a [`WasmConfig`] against Spring's governance minimum bounds.
#[derive(Debug, Clone, Eq, PartialEq, Error)]
pub enum WasmConfigError {
    /// A configured limit fell below Spring's consensus minimum (`wasm_config.cpp:6-15`).
    #[error("{field} cannot be less than {minimum} (got {actual})")]
    BelowMinimum {
        field: &'static str,
        minimum: u32,
        actual: u32,
    },
}

/// Consensus-governed WebAssembly resource limits stored in chain state (`wasm_config`).
///
/// All 11 fields and defaults match `AntelopeIO/spring`'s `wasm_config.hpp` and
/// `config.hpp:95-105`.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct WasmConfig {
    /// Maximum total bytes of mutable globals (`default_max_wasm_mutable_global_bytes = 1024`).
    pub max_mutable_global_bytes: u32,
    /// Maximum table element count (`default_max_wasm_table_elements = 1024`).
    pub max_table_elements: u32,
    /// Maximum elements per WASM section (`default_max_wasm_section_elements = 8192`).
    pub max_section_elements: u32,
    /// Maximum active data segment initialization bytes (`default_max_wasm_linear_memory_init = 65536`).
    pub max_linear_memory_init: u32,
    /// Maximum per-function non-parameter local bytes plus peak reachable operand stack bytes
    /// (`locals | stack`, excluding function parameters; `default_max_wasm_func_local_bytes = 8192`).
    pub max_func_local_bytes: u32,
    /// Maximum nested control-flow block depth (`default_max_wasm_nested_structures = 1024`).
    pub max_nested_structures: u32,
    /// Maximum UTF-8 byte length of any import/export symbol (`default_max_wasm_symbol_bytes = 8192`).
    pub max_symbol_bytes: u32,
    /// Maximum total raw WASM module size in bytes (`default_max_wasm_module_bytes = 20 MiB`).
    pub max_module_bytes: u32,
    /// Maximum byte length of **each individual function body** (`eos-vm:parser.hpp:575`;
    /// `default_max_wasm_code_bytes = 20 MiB`).
    pub max_code_bytes: u32,
    /// Maximum linear memory pages (64 KiB each; `default_max_wasm_pages = 528` = 33 MiB).
    pub max_pages: u32,
    /// Maximum call frame depth (`apply` = frame 1; WASM entries + `env.*` host calls count;
    /// injected SoftFloat calls excluded; `default_max_wasm_call_depth = 251`).
    pub max_call_depth: u32,
}

impl WasmConfig {
    /// Exact Spring consensus defaults (`libraries/chain/include/eosio/chain/config.hpp:95-105`).
    pub const SPRING_DEFAULT: Self = Self {
        max_mutable_global_bytes: 1_024,
        max_table_elements: 1_024,
        max_section_elements: 8_192,
        max_linear_memory_init: 65_536,
        max_func_local_bytes: 8_192,
        max_nested_structures: 1_024,
        max_symbol_bytes: 8_192,
        max_module_bytes: 20 * 1024 * 1024,
        max_code_bytes: 20 * 1024 * 1024,
        max_pages: 528,
        max_call_depth: 251,
    };

    /// Validates all 8 consensus governance minimum bounds from `wasm_config.cpp:6-15`.
    pub const fn validate(&self) -> Result<(), WasmConfigError> {
        if self.max_section_elements < 4 {
            return Err(WasmConfigError::BelowMinimum {
                field: "max_section_elements",
                minimum: 4,
                actual: self.max_section_elements,
            });
        }
        if self.max_func_local_bytes < 8 {
            return Err(WasmConfigError::BelowMinimum {
                field: "max_func_local_bytes",
                minimum: 8,
                actual: self.max_func_local_bytes,
            });
        }
        if self.max_nested_structures < 1 {
            return Err(WasmConfigError::BelowMinimum {
                field: "max_nested_structures",
                minimum: 1,
                actual: self.max_nested_structures,
            });
        }
        if self.max_symbol_bytes < 32 {
            return Err(WasmConfigError::BelowMinimum {
                field: "max_symbol_bytes",
                minimum: 32,
                actual: self.max_symbol_bytes,
            });
        }
        if self.max_module_bytes < 256 {
            return Err(WasmConfigError::BelowMinimum {
                field: "max_module_bytes",
                minimum: 256,
                actual: self.max_module_bytes,
            });
        }
        if self.max_code_bytes < 32 {
            return Err(WasmConfigError::BelowMinimum {
                field: "max_code_bytes",
                minimum: 32,
                actual: self.max_code_bytes,
            });
        }
        if self.max_pages < 1 {
            return Err(WasmConfigError::BelowMinimum {
                field: "max_pages",
                minimum: 1,
                actual: self.max_pages,
            });
        }
        if self.max_call_depth < 2 {
            return Err(WasmConfigError::BelowMinimum {
                field: "max_call_depth",
                minimum: 2,
                actual: self.max_call_depth,
            });
        }
        Ok(())
    }
}

impl Default for WasmConfig {
    fn default() -> Self {
        Self::SPRING_DEFAULT
    }
}

/// Distinguishes contract deployment validation (`setcode`) from execution-time
/// instantiation (`apply`).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum ValidationMode {
    /// Strict deployment-time validation (`setcode` post-`CONFIGURABLE_WASM_LIMITS2`):
    /// 0 of 4 legacy parser relaxations enabled.
    Setcode,
    /// Permissive execution-time validation (`apply_options`):
    /// 3 of 4 legacy parser relaxations enabled so contracts deployed prior to
    /// `CONFIGURABLE_WASM_LIMITS2` continue executing identically to `nodeos`.
    Apply,
}

/// Exact `eos-vm` parser relaxation flags for post-`CONFIGURABLE_WASM_LIMITS2` chains
/// (including all Savanna networks).
///
/// Verified against `AntelopeIO/spring` (`libraries/chain/wasm_interface.cpp:55-73`,
/// `libraries/chain/webassembly/runtimes/eos-vm.cpp:58-121`).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct ParserRelaxations {
    /// Allow trailing bytecode after a function's `end` opcode.
    /// `false` in BOTH `Setcode` and `Apply` post-`CONFIGURABLE_WASM_LIMITS2`.
    pub allow_code_after_function_end: bool,
    /// Accept arbitrary `u32` limits flags instead of strict `{0x00, 0x01}`.
    /// `false` at `Setcode`, `true` at `Apply`.
    pub allow_u32_limits_flags: bool,
    /// Accept a zero-count local entry in a function body's locals vector.
    /// `false` at `Setcode`, `true` at `Apply`.
    pub allow_invalid_empty_local_set: bool,
    /// Accept `0x00` as an empty block type alongside `0x40`.
    /// `false` at `Setcode`, `true` at `Apply`.
    pub allow_zero_blocktype: bool,
    /// Whether exporting mutable globals is rejected (strict WASM 1.0 MVP).
    /// `false` in BOTH `Setcode` and `Apply` (Antelope allows exported mutable globals).
    pub forbid_export_mutable_globals: bool,
}

impl ParserRelaxations {
    /// Strict post-`CONFIGURABLE_WASM_LIMITS2` `setcode` relaxation profile (0 of 4 relaxations).
    pub const SETCODE_POST_LIMITS2: Self = Self {
        allow_code_after_function_end: false,
        allow_u32_limits_flags: false,
        allow_invalid_empty_local_set: false,
        allow_zero_blocktype: false,
        forbid_export_mutable_globals: false,
    };

    /// Execution-time `apply_options` relaxation profile (3 of 4 relaxations).
    pub const APPLY_POST_LIMITS2: Self = Self {
        allow_code_after_function_end: false,
        allow_u32_limits_flags: true,
        allow_invalid_empty_local_set: true,
        allow_zero_blocktype: true,
        forbid_export_mutable_globals: false,
    };

    /// Returns the exact relaxation set for the given [`ValidationMode`] on a
    /// post-`CONFIGURABLE_WASM_LIMITS2` / Savanna chain.
    pub const fn for_mode(mode: ValidationMode) -> Self {
        match mode {
            ValidationMode::Setcode => Self::SETCODE_POST_LIMITS2,
            ValidationMode::Apply => Self::APPLY_POST_LIMITS2,
        }
    }

    /// Counts how many of the 4 `eos-vm` legacy parser relaxations are enabled.
    pub const fn enabled_relaxation_count(&self) -> usize {
        (self.allow_code_after_function_end as usize)
            + (self.allow_u32_limits_flags as usize)
            + (self.allow_invalid_empty_local_set as usize)
            + (self.allow_zero_blocktype as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spring_default_wasm_config_matches_all_11_limits() {
        let cfg = WasmConfig::default();
        assert_eq!(cfg.max_mutable_global_bytes, 1_024);
        assert_eq!(cfg.max_table_elements, 1_024);
        assert_eq!(cfg.max_section_elements, 8_192);
        assert_eq!(cfg.max_linear_memory_init, 65_536);
        assert_eq!(cfg.max_func_local_bytes, 8_192);
        assert_eq!(cfg.max_nested_structures, 1_024);
        assert_eq!(cfg.max_symbol_bytes, 8_192);
        assert_eq!(cfg.max_module_bytes, 20 * 1024 * 1024);
        assert_eq!(cfg.max_code_bytes, 20 * 1024 * 1024);
        assert_eq!(cfg.max_pages, 528);
        assert_eq!(cfg.max_call_depth, 251);
        assert_eq!(cfg.validate(), Ok(()));
    }

    #[test]
    fn wasm_config_validate_enforces_all_8_minimums() {
        type Mutator = fn(&mut WasmConfig);
        let cases: [(&str, Mutator); 8] = [
            ("max_section_elements", |c| c.max_section_elements = 3),
            ("max_func_local_bytes", |c| c.max_func_local_bytes = 7),
            ("max_nested_structures", |c| c.max_nested_structures = 0),
            ("max_symbol_bytes", |c| c.max_symbol_bytes = 31),
            ("max_module_bytes", |c| c.max_module_bytes = 255),
            ("max_code_bytes", |c| c.max_code_bytes = 31),
            ("max_pages", |c| c.max_pages = 0),
            ("max_call_depth", |c| c.max_call_depth = 1),
        ];

        for (expected_field, mutate) in cases {
            let mut cfg = WasmConfig::default();
            mutate(&mut cfg);
            match cfg.validate() {
                Err(WasmConfigError::BelowMinimum { field, .. }) => {
                    assert_eq!(field, expected_field);
                }
                Ok(()) => panic!("expected validation error for {expected_field}"),
            }
        }
    }

    #[test]
    fn post_limits2_setcode_vs_apply_relaxation_asymmetry() {
        let setcode = ParserRelaxations::for_mode(ValidationMode::Setcode);
        let apply = ParserRelaxations::for_mode(ValidationMode::Apply);

        // Setcode has 0 of 4 relaxations enabled
        assert_eq!(setcode.enabled_relaxation_count(), 0);
        assert!(!setcode.allow_code_after_function_end);
        assert!(!setcode.allow_u32_limits_flags);
        assert!(!setcode.allow_invalid_empty_local_set);
        assert!(!setcode.allow_zero_blocktype);
        assert!(!setcode.forbid_export_mutable_globals);

        // Apply has 3 of 4 relaxations enabled
        assert_eq!(apply.enabled_relaxation_count(), 3);
        assert!(!apply.allow_code_after_function_end);
        assert!(apply.allow_u32_limits_flags);
        assert!(apply.allow_invalid_empty_local_set);
        assert!(apply.allow_zero_blocktype);
        assert!(!apply.forbid_export_mutable_globals);

        // Both disallow trailing code after function end and both allow exported mutable globals
        assert_eq!(
            setcode.allow_code_after_function_end,
            apply.allow_code_after_function_end
        );
        assert_eq!(
            setcode.forbid_export_mutable_globals,
            apply.forbid_export_mutable_globals
        );
    }
}
