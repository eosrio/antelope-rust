//! Execution profile identifiers (`vm_type`, `vm_version`), validation trait,
//! and unified [`WasmFrontend`] entry point.

use core::fmt;

use antelope_primitives::Checksum256;
use antelope_softfloat::SoftFloatOp;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::{ParserRelaxations, ValidationMode, WasmConfig, WasmConfigError};
use crate::rewriter::{
    AntelopeModuleRewriter, CallDepthPolicy, ModuleRewriter, RewrittenModule, SoftFloatPlacement,
};
use crate::validator::validate_legacy_module;

/// Consensus execution profile identifier carried on `setcode` and `code_object`.
///
/// All current Antelope chains run exclusively with [`ProfileId::LEGACY`] (`(0, 0)`).
/// Future execution profiles (e.g., deterministic hardware floats or post-MVP features)
/// are introduced as distinct `(vm_type, vm_version)` pairs activated by protocol feature.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub struct ProfileId {
    /// Virtual machine family identifier (`0` = Antelope WebAssembly).
    pub vm_type: u8,
    /// Execution profile version within the VM family (`0` = legacy SoftFloat MVP profile).
    pub vm_version: u8,
}

impl ProfileId {
    /// Legacy Antelope execution profile `(vm_type = 0, vm_version = 0)`.
    pub const LEGACY: Self = Self {
        vm_type: 0,
        vm_version: 0,
    };

    /// Creates a new profile identifier from `(vm_type, vm_version)`.
    pub const fn new(vm_type: u8, vm_version: u8) -> Self {
        Self {
            vm_type,
            vm_version,
        }
    }

    /// Returns `true` if this is the legacy `(0, 0)` profile.
    pub const fn is_legacy(self) -> bool {
        self.vm_type == 0 && self.vm_version == 0
    }
}

impl Default for ProfileId {
    fn default() -> Self {
        Self::LEGACY
    }
}

impl fmt::Display for ProfileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "({}, {})", self.vm_type, self.vm_version)
    }
}

/// Errors produced by the WASM front-end validator or rewriter.
#[derive(Debug, Clone, Eq, PartialEq, Error)]
pub enum FrontendError {
    /// Consensus `wasm_config` failed its governance bounds check.
    #[error("invalid wasm_config: {0}")]
    InvalidConfig(#[from] WasmConfigError),
    /// The requested execution profile is not enabled or supported.
    #[error("unsupported execution profile {0}")]
    UnsupportedProfile(ProfileId),
    /// Module exceeds `wasm_config.max_module_bytes`.
    #[error("module byte length {actual} exceeds limit {limit}")]
    ModuleTooLarge { actual: usize, limit: u32 },
    /// Binary header does not begin with the WebAssembly 1.0 magic and version (`\\0asm\\x01\\0\\0\\0`).
    #[error("invalid WebAssembly binary magic or version header")]
    InvalidWasmHeader,
    /// Module violates an Antelope validation rule.
    #[error("WASM validation failed: {reason}")]
    ValidationFailed { reason: String },
    /// Module rewriting failed.
    #[error("WASM rewrite failed: {reason}")]
    RewriteFailed { reason: String },
}

/// Output of front-end consensus validation before engine-neutral module rewriting.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatedModule {
    /// Consensus profile under which the module was validated.
    pub profile: ProfileId,
    /// SHA-256 digest of the raw contract bytecode.
    pub code_hash: Checksum256,
    /// Validation mode (`Setcode` vs. `Apply`) applied.
    pub mode: ValidationMode,
    /// Canonical MVP WebAssembly binary bytes (with any `Apply`-mode legacy relaxations
    /// normalized into standard MVP encodings).
    pub raw_wasm: Vec<u8>,
    /// Whether the module contains any `memory.grow` instruction (relevant to shrink handling).
    pub uses_memory_grow: bool,
    /// Distinct SoftFloat operations referenced in the module body.
    pub used_softfloat_ops: Vec<SoftFloatOp>,
}

/// Frozen front-end consensus profile trait.
///
/// An execution profile owns all consensus-visible module acceptance rules,
/// parser relaxations, and call-depth semantics, isolating them from concrete
/// execution engines.
pub trait ExecutionProfile: Send + Sync {
    /// Returns the consensus `(vm_type, vm_version)` identifier of this profile.
    fn profile_id(&self) -> ProfileId;

    /// Returns the exact parser relaxations active for `mode`.
    fn parser_relaxations(&self, mode: ValidationMode) -> ParserRelaxations;

    /// Returns the call-depth counting policy for this profile.
    fn call_depth_policy(&self) -> CallDepthPolicy;

    /// Validates raw contract WASM under `mode`, `config`, and the active `env.*`
    /// intrinsic whitelist.
    fn validate(
        &self,
        code_hash: Checksum256,
        wasm: &[u8],
        mode: ValidationMode,
        config: &WasmConfig,
        whitelisted_intrinsics: &[&str],
    ) -> Result<ValidatedModule, FrontendError>;
}

/// Legacy Antelope execution profile (`ProfileId::LEGACY = (0, 0)`).
#[derive(Copy, Clone, Debug, Default)]
pub struct LegacyProfile;

impl ExecutionProfile for LegacyProfile {
    fn profile_id(&self) -> ProfileId {
        ProfileId::LEGACY
    }

    fn parser_relaxations(&self, mode: ValidationMode) -> ParserRelaxations {
        ParserRelaxations::for_mode(mode)
    }

    fn call_depth_policy(&self) -> CallDepthPolicy {
        CallDepthPolicy::LEGACY
    }

    fn validate(
        &self,
        code_hash: Checksum256,
        wasm: &[u8],
        mode: ValidationMode,
        config: &WasmConfig,
        whitelisted_intrinsics: &[&str],
    ) -> Result<ValidatedModule, FrontendError> {
        validate_legacy_module(code_hash, wasm, mode, config, whitelisted_intrinsics)
    }
}

/// Ergonomic façade combining [`LegacyProfile`] validation with [`AntelopeModuleRewriter`].
#[derive(Copy, Clone, Debug)]
pub struct WasmFrontend {
    profile: LegacyProfile,
    rewriter: AntelopeModuleRewriter,
}

impl WasmFrontend {
    /// Constructs a [`WasmFrontend`] using the chosen [`SoftFloatPlacement`].
    pub const fn new(placement: SoftFloatPlacement) -> Self {
        Self {
            profile: LegacyProfile,
            rewriter: AntelopeModuleRewriter::new(placement),
        }
    }

    /// Constructs the recommended frontend configuration for `wasmi` (Approach A: host calls +
    /// inline 6 bitwise sign ops, Q7 call-depth, and `memory.grow` shrink support).
    pub const fn for_wasmi() -> Self {
        Self::new(SoftFloatPlacement::HostCalls)
    }

    /// Constructs the recommended frontend configuration for compiled engines (Approach B:
    /// in-module pure-WASM SoftFloat + inline 6 bitwise sign ops, Q7 call-depth).
    pub const fn for_in_module_softfloat() -> Self {
        Self::new(SoftFloatPlacement::InModulePureWasm)
    }

    /// Returns the active [`LegacyProfile`].
    pub const fn profile(&self) -> &LegacyProfile {
        &self.profile
    }

    /// Returns the active [`AntelopeModuleRewriter`].
    pub const fn rewriter(&self) -> &AntelopeModuleRewriter {
        &self.rewriter
    }

    /// Validates raw contract WASM under `mode`, `config`, and `whitelisted_intrinsics`.
    pub fn validate(
        &self,
        code_hash: Checksum256,
        wasm: &[u8],
        mode: ValidationMode,
        config: &WasmConfig,
        whitelisted_intrinsics: &[&str],
    ) -> Result<ValidatedModule, FrontendError> {
        self.profile
            .validate(code_hash, wasm, mode, config, whitelisted_intrinsics)
    }

    /// Rewrites an already-validated module into engine-ready MVP WebAssembly.
    pub fn rewrite(&self, validated: &ValidatedModule) -> Result<RewrittenModule, FrontendError> {
        self.rewriter.rewrite(validated)
    }

    /// Validates and rewrites a raw contract WASM binary in one call.
    pub fn validate_and_rewrite(
        &self,
        code_hash: Checksum256,
        wasm: &[u8],
        mode: ValidationMode,
        config: &WasmConfig,
        whitelisted_intrinsics: &[&str],
    ) -> Result<RewrittenModule, FrontendError> {
        let validated = self.validate(code_hash, wasm, mode, config, whitelisted_intrinsics)?;
        self.rewrite(&validated)
    }
}

impl Default for WasmFrontend {
    fn default() -> Self {
        Self::for_wasmi()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_profile_id_is_zero_zero() {
        assert_eq!(ProfileId::LEGACY, ProfileId::new(0, 0));
        assert!(ProfileId::LEGACY.is_legacy());
        assert_eq!(ProfileId::default(), ProfileId::LEGACY);
        assert_eq!(ProfileId::LEGACY.to_string(), "(0, 0)");
        assert!(!ProfileId::new(0, 1).is_legacy());
    }

    #[test]
    fn legacy_profile_enforces_header_and_size_bounds() {
        let profile = LegacyProfile;
        let cfg = WasmConfig::default();

        assert_eq!(
            profile.validate(
                Checksum256::ZERO,
                b"not-wasm",
                ValidationMode::Setcode,
                &cfg,
                &[],
            ),
            Err(FrontendError::InvalidWasmHeader)
        );

        let mut tiny_cfg = cfg;
        tiny_cfg.max_module_bytes = 256;
        let oversized = vec![0u8; 257];
        assert_eq!(
            profile.validate(
                Checksum256::ZERO,
                &oversized,
                ValidationMode::Setcode,
                &tiny_cfg,
                &[],
            ),
            Err(FrontendError::ModuleTooLarge {
                actual: 257,
                limit: 256,
            })
        );

        let minimal = [0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00];
        let validated = profile
            .validate(
                Checksum256::ZERO,
                &minimal,
                ValidationMode::Apply,
                &cfg,
                &[],
            )
            .expect("minimal empty WASM preamble passes Apply validation");
        assert_eq!(validated.profile, ProfileId::LEGACY);
        assert_eq!(validated.mode, ValidationMode::Apply);
    }
}
