//! Execution profile identifiers (`vm_type`, `vm_version`), validation trait,
//! and unified [`WasmFrontend`] entry point.

use core::fmt;
use std::collections::BTreeSet;

use antelope_primitives::Checksum256;
use antelope_softfloat::SoftFloatOp;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::{ParserRelaxations, ValidationMode, WasmConfig, WasmConfigError};
use crate::rewriter::{
    AntelopeModuleRewriter, CallDepthPolicy, ModuleRewriter, RewrittenModule, SoftFloatPlacement,
};
use crate::signatures::{FEAT_GENESIS, HostFnSignature, WasmValType};
use crate::validator::{
    decode_mvp_module_unchecked_host, encode_mvp_module, validate_legacy_module,
};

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
    ///
    /// Strictly locked to the exact 197 upstream Spring `env.*` host intrinsics.
    pub const LEGACY: Self = Self {
        vm_type: 0,
        vm_version: 0,
    };

    /// Modern Antelope execution profile `(vm_type = 0, vm_version = 1)`.
    ///
    /// Enables post-quantum verification host intrinsics (`env.mldsa_verify`, `env.lms_verify`)
    /// when whitelisted, without perturbing Legacy Profile `(0, 0)`.
    pub const MODERN: Self = Self {
        vm_type: 0,
        vm_version: 1,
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

    /// Returns `true` if this is the modern `(0, 1)` profile.
    pub const fn is_modern(self) -> bool {
        self.vm_type == 0 && self.vm_version == 1
    }
}

/// Exact WebAssembly MVP type signatures for post-quantum `env.*` host intrinsics
/// (`mldsa_verify`, `lms_verify`).
///
/// Never included in `ENV_HOST_SIGNATURES` (exact 197 Spring intrinsics) or [`LegacyProfile`]
/// unless explicitly enabled via Modern Profile `(0, 1)` or `ChainSpec::extensions.custom_intrinsics`.
pub const PQ_ENV_HOST_SIGNATURES: [HostFnSignature; 2] = [
    HostFnSignature {
        module: "env",
        name: "mldsa_verify",
        params: &[
            WasmValType::I32,
            WasmValType::I32,
            WasmValType::I32,
            WasmValType::I32,
            WasmValType::I32,
            WasmValType::I32,
        ],
        results: &[WasmValType::I32],
        feature_bit: FEAT_GENESIS,
    },
    HostFnSignature {
        module: "env",
        name: "lms_verify",
        params: &[
            WasmValType::I32,
            WasmValType::I32,
            WasmValType::I32,
            WasmValType::I32,
            WasmValType::I32,
            WasmValType::I32,
        ],
        results: &[WasmValType::I32],
        feature_bit: FEAT_GENESIS,
    },
];

/// Looks up a CNSA 2.0 post-quantum host intrinsic signature (`env.mldsa_verify` or
/// `env.lms_verify`).
#[must_use]
pub fn lookup_pq_host_signature(module: &str, name: &str) -> Option<&'static HostFnSignature> {
    if module != "env" {
        return None;
    }
    PQ_ENV_HOST_SIGNATURES.iter().find(|sig| sig.name == name)
}

/// Returns `true` iff `name` is one of the post-quantum verification intrinsics
/// (`mldsa_verify`, `lms_verify`).
#[must_use]
pub fn is_pq_intrinsic(name: &str) -> bool {
    PQ_ENV_HOST_SIGNATURES.iter().any(|sig| sig.name == name)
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

/// Modern Antelope execution profile (`ProfileId::MODERN = (0, 1)`).
///
/// Preserves all WebAssembly 1.0 MVP validation rules and `WasmConfig` deploy caps while
/// permitting post-quantum `env.mldsa_verify` / `env.lms_verify` imports when whitelisted.
#[derive(Copy, Clone, Debug, Default)]
pub struct ModernProfile;

impl ExecutionProfile for ModernProfile {
    fn profile_id(&self) -> ProfileId {
        ProfileId::MODERN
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
        validate_module_with_pq_policy(
            ProfileId::MODERN,
            code_hash,
            wasm,
            mode,
            config,
            whitelisted_intrinsics,
            &["mldsa_verify", "lms_verify"],
        )
    }
}

fn validate_module_with_pq_policy(
    profile_id: ProfileId,
    code_hash: Checksum256,
    wasm: &[u8],
    mode: ValidationMode,
    config: &WasmConfig,
    whitelisted_intrinsics: &[&str],
    enabled_custom_intrinsics: &[&str],
) -> Result<ValidatedModule, FrontendError> {
    if !profile_id.is_legacy() && !profile_id.is_modern() {
        return Err(FrontendError::UnsupportedProfile(profile_id));
    }
    config.validate()?;
    let enforce_deploy_caps = mode == ValidationMode::Setcode;
    if enforce_deploy_caps && wasm.len() > config.max_module_bytes as usize {
        return Err(FrontendError::ModuleTooLarge {
            actual: wasm.len(),
            limit: config.max_module_bytes,
        });
    }

    let whitelist_set: BTreeSet<&str> = whitelisted_intrinsics.iter().copied().collect();
    let allowed_pq: BTreeSet<&str> = enabled_custom_intrinsics
        .iter()
        .copied()
        .filter(|name| {
            is_pq_intrinsic(name) && (!enforce_deploy_caps || whitelist_set.contains(name))
        })
        .collect();

    if allowed_pq.is_empty() {
        let mut validated =
            validate_legacy_module(code_hash, wasm, mode, config, whitelisted_intrinsics)?;
        validated.profile = profile_id;
        return Ok(validated);
    }

    // Fast path: contracts that do not reference PQ intrinsics run through the exact
    // untouched legacy validator (preserving every Apply-mode relaxation bit-for-bit).
    let legacy_err =
        match validate_legacy_module(code_hash, wasm, mode, config, whitelisted_intrinsics) {
            Ok(mut validated) => {
                validated.profile = profile_id;
                return Ok(validated);
            }
            Err(err) => err,
        };

    // Decode the canonical MVP structure to check whether the only delta from the 197
    // Spring intrinsics is an explicitly allowed PQ intrinsic import.
    let decoded = match decode_mvp_module_unchecked_host(wasm) {
        Ok(m) => m,
        Err(_) => return Err(legacy_err),
    };

    let has_pq_import = decoded
        .imports
        .iter()
        .any(|imp| imp.module == "env" && is_pq_intrinsic(&imp.field));
    if !has_pq_import {
        return Err(legacy_err);
    }

    // Because PQ imports are substituted with `env.k1_recover` below and `k1_recover` is added to
    // `surrogate_wl`, reject any original `env.k1_recover` import when it is not whitelisted.
    if enforce_deploy_caps
        && !whitelist_set.contains("k1_recover")
        && decoded
            .imports
            .iter()
            .any(|imp| imp.module == "env" && imp.field == "k1_recover")
    {
        return Err(FrontendError::ValidationFailed {
            reason: "no mapping for imported function env.k1_recover".to_owned(),
        });
    }

    let mut surrogate = decoded.clone();
    for imp in &mut surrogate.imports {
        if imp.module == "env" && is_pq_intrinsic(&imp.field) {
            if enforce_deploy_caps && (imp.field.len() as u32) > config.max_symbol_bytes {
                return Err(FrontendError::ValidationFailed {
                    reason: format!(
                        "symbol byte length {} exceeds max_symbol_bytes ({})",
                        imp.field.len(),
                        config.max_symbol_bytes
                    ),
                });
            }
            if !allowed_pq.contains(imp.field.as_str()) {
                return Err(FrontendError::ValidationFailed {
                    reason: format!("no mapping for imported function env.{}", imp.field),
                });
            }
            let expected = lookup_pq_host_signature(&imp.module, &imp.field).ok_or_else(|| {
                FrontendError::ValidationFailed {
                    reason: format!("missing PQ host signature for {}.{}", imp.module, imp.field),
                }
            })?;
            let func_ty = decoded.types.get(imp.type_idx as usize).ok_or_else(|| {
                FrontendError::ValidationFailed {
                    reason: format!("import references out-of-bounds type {}", imp.type_idx),
                }
            })?;
            if func_ty.params.as_slice() != expected.params
                || func_ty.results.as_slice() != expected.results
            {
                return Err(FrontendError::ValidationFailed {
                    reason: format!(
                        "signature mismatch on imported function {}.{}",
                        imp.module, imp.field
                    ),
                });
            }
            // Substitute with `k1_recover`, which has the identical `(i32*6) -> i32` signature
            // and shorter/equal byte length (10 bytes), so `validate_legacy_module` enforces 100%
            // of Antelope's WasmConfig limits, section bounds, and `apply` export checks verbatim.
            imp.field = "k1_recover".to_owned();
        }
    }

    let surrogate_wasm = encode_mvp_module(&surrogate);
    let mut surrogate_wl: Vec<&str> = whitelisted_intrinsics.to_vec();
    if !surrogate_wl.contains(&"k1_recover") {
        surrogate_wl.push("k1_recover");
    }
    let mut surrogate_cfg = *config;
    // Original `wasm.len()` was already checked against `config.max_module_bytes` above.
    surrogate_cfg.max_module_bytes = u32::MAX;
    let surrogate_validated = validate_legacy_module(
        code_hash,
        &surrogate_wasm,
        mode,
        &surrogate_cfg,
        &surrogate_wl,
    )?;

    Ok(ValidatedModule {
        profile: profile_id,
        code_hash,
        mode,
        raw_wasm: encode_mvp_module(&decoded),
        uses_memory_grow: surrogate_validated.uses_memory_grow,
        used_softfloat_ops: surrogate_validated.used_softfloat_ops,
    })
}

/// Ergonomic façade combining [`LegacyProfile`] / [`ModernProfile`] validation with
/// [`AntelopeModuleRewriter`].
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
    /// in-module SoftFloat + inline 6 bitwise sign ops, Q7 call-depth, full software bounds).
    pub const fn for_in_module_softfloat() -> Self {
        Self::new(SoftFloatPlacement::InModulePureWasm)
    }

    /// Constructs the high-throughput compiled-engine frontend using IEEE-754 hardware float
    /// fast-paths with exact SoftFloat NaN fallback and native hardware guard pages (rewriting
    /// `memory.grow`/`memory.size` hooks only, with zero per-load/store software bounds checks;
    /// rare negative `memory.grow` triggers transparent action rollback & software-bounds fallback).
    pub const fn for_native_compiled() -> Self {
        Self {
            profile: LegacyProfile,
            rewriter: AntelopeModuleRewriter::for_native_compiled(),
        }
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
    ///
    /// Strictly uses [`LegacyProfile`] `(0, 0)` (exact 197 Spring intrinsics).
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

    /// Validates raw contract WASM under an explicit [`ProfileId`] and optional
    /// `custom_intrinsics` allowlist (from `ChainSpec::extensions.custom_intrinsics`).
    ///
    /// - Legacy Profile `(0, 0)` with empty `custom_intrinsics` stays strictly locked to the
    ///   exact 197 Spring intrinsics (`mldsa_verify` / `lms_verify` are rejected).
    /// - Modern Profile `(0, 1)` OR explicit `custom_intrinsics` entries (`"mldsa_verify"`,
    ///   `"lms_verify"`) permit those post-quantum intrinsics with strict `(i32*6) -> i32`
    ///   signature validation.
    #[allow(clippy::too_many_arguments)]
    pub fn validate_for_profile(
        &self,
        profile_id: ProfileId,
        code_hash: Checksum256,
        wasm: &[u8],
        mode: ValidationMode,
        config: &WasmConfig,
        whitelisted_intrinsics: &[&str],
        custom_intrinsics: &[&str],
    ) -> Result<ValidatedModule, FrontendError> {
        if profile_id.is_modern() {
            let mut effective: Vec<&str> = vec!["mldsa_verify", "lms_verify"];
            for &name in custom_intrinsics {
                if !effective.contains(&name) {
                    effective.push(name);
                }
            }
            validate_module_with_pq_policy(
                profile_id,
                code_hash,
                wasm,
                mode,
                config,
                whitelisted_intrinsics,
                &effective,
            )
        } else {
            validate_module_with_pq_policy(
                profile_id,
                code_hash,
                wasm,
                mode,
                config,
                whitelisted_intrinsics,
                custom_intrinsics,
            )
        }
    }

    /// Rewrites an already-validated module into engine-ready MVP WebAssembly.
    pub fn rewrite(&self, validated: &ValidatedModule) -> Result<RewrittenModule, FrontendError> {
        self.rewriter.rewrite(validated)
    }

    /// Validates and rewrites a raw contract WASM binary in one call under Legacy Profile `(0, 0)`.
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

    /// Validates and rewrites a raw contract WASM binary under an explicit [`ProfileId`] and
    /// `custom_intrinsics` allowlist.
    #[allow(clippy::too_many_arguments)]
    pub fn validate_and_rewrite_for_profile(
        &self,
        profile_id: ProfileId,
        code_hash: Checksum256,
        wasm: &[u8],
        mode: ValidationMode,
        config: &WasmConfig,
        whitelisted_intrinsics: &[&str],
        custom_intrinsics: &[&str],
    ) -> Result<RewrittenModule, FrontendError> {
        let validated = self.validate_for_profile(
            profile_id,
            code_hash,
            wasm,
            mode,
            config,
            whitelisted_intrinsics,
            custom_intrinsics,
        )?;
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

    #[test]
    fn legacy_profile_rejects_pq_intrinsics_while_modern_and_custom_intrinsics_allow_them() {
        use crate::signatures::{FEAT_ALL, whitelisted_intrinsics_for_mask};
        use crate::validator::{
            MvpExport, MvpExportKind, MvpFuncBody, MvpFuncImport, MvpFuncType, MvpInstr, MvpModule,
        };

        let make_pq_contract = |import_name: &str, bad_sig: bool| -> Vec<u8> {
            let pq_params = if bad_sig {
                vec![WasmValType::I32; 5]
            } else {
                vec![WasmValType::I32; 6]
            };
            let m = MvpModule {
                types: vec![
                    MvpFuncType {
                        params: pq_params,
                        results: vec![WasmValType::I32],
                    },
                    MvpFuncType {
                        params: vec![WasmValType::I64, WasmValType::I64, WasmValType::I64],
                        results: Vec::new(),
                    },
                ],
                imports: vec![MvpFuncImport {
                    module: "env".to_owned(),
                    field: import_name.to_owned(),
                    type_idx: 0,
                }],
                func_type_indices: vec![1],
                exports: vec![MvpExport {
                    name: "apply".to_owned(),
                    kind: MvpExportKind::Func,
                    index: 1,
                }],
                bodies: vec![MvpFuncBody {
                    local_runs: Vec::new(),
                    instructions: vec![MvpInstr::Nop, MvpInstr::End],
                }],
                ..MvpModule::default()
            };
            encode_mvp_module(&m)
        };

        let cfg = WasmConfig::SPRING_DEFAULT;
        let spring_197 = whitelisted_intrinsics_for_mask(FEAT_ALL);
        assert_eq!(spring_197.len(), 197);

        let mut with_pq = spring_197.clone();
        with_pq.push("mldsa_verify");
        with_pq.push("lms_verify");

        let mldsa_wasm = make_pq_contract("mldsa_verify", false);
        let lms_wasm = make_pq_contract("lms_verify", false);
        let bad_sig_wasm = make_pq_contract("mldsa_verify", true);

        // 1. Legacy Profile (0, 0) strictly rejects PQ intrinsics even if listed in whitelist!
        let legacy = LegacyProfile;
        assert!(
            legacy
                .validate(
                    Checksum256::ZERO,
                    &mldsa_wasm,
                    ValidationMode::Setcode,
                    &cfg,
                    &with_pq,
                )
                .is_err()
        );
        assert!(
            legacy
                .validate(
                    Checksum256::ZERO,
                    &lms_wasm,
                    ValidationMode::Setcode,
                    &cfg,
                    &with_pq,
                )
                .is_err()
        );

        // 2. Modern Profile (0, 1) accepts mldsa_verify & lms_verify when whitelisted,
        //    and rejects when NOT whitelisted or when signature mismatches!
        let modern = ModernProfile;
        assert_eq!(modern.profile_id(), ProfileId::MODERN);
        assert!(ProfileId::MODERN.is_modern());
        let ok_mldsa = modern
            .validate(
                Checksum256::ZERO,
                &mldsa_wasm,
                ValidationMode::Setcode,
                &cfg,
                &with_pq,
            )
            .expect("modern profile accepts mldsa_verify");
        assert_eq!(ok_mldsa.profile, ProfileId::MODERN);
        let ok_lms = modern
            .validate(
                Checksum256::ZERO,
                &lms_wasm,
                ValidationMode::Setcode,
                &cfg,
                &with_pq,
            )
            .expect("modern profile accepts lms_verify");
        assert_eq!(ok_lms.profile, ProfileId::MODERN);

        // Missing from whitelist -> rejected even on Modern Profile.
        assert!(
            modern
                .validate(
                    Checksum256::ZERO,
                    &mldsa_wasm,
                    ValidationMode::Setcode,
                    &cfg,
                    &spring_197,
                )
                .is_err()
        );
        // Wrong signature (5 args instead of 6) -> rejected!
        assert!(
            modern
                .validate(
                    Checksum256::ZERO,
                    &bad_sig_wasm,
                    ValidationMode::Setcode,
                    &cfg,
                    &with_pq,
                )
                .is_err()
        );

        // 3. WasmFrontend::validate_for_profile with custom_intrinsics enables ONLY declared PQ intrinsics.
        let frontend = WasmFrontend::for_wasmi();
        // Empty custom_intrinsics on Legacy (0, 0) -> rejected.
        assert!(
            frontend
                .validate_for_profile(
                    ProfileId::LEGACY,
                    Checksum256::ZERO,
                    &mldsa_wasm,
                    ValidationMode::Setcode,
                    &cfg,
                    &with_pq,
                    &[],
                )
                .is_err()
        );
        // Declaring ["mldsa_verify"] permits mldsa_verify, still rejects lms_verify!
        frontend
            .validate_and_rewrite_for_profile(
                ProfileId::LEGACY,
                Checksum256::ZERO,
                &mldsa_wasm,
                ValidationMode::Setcode,
                &cfg,
                &with_pq,
                &["mldsa_verify"],
            )
            .expect("custom_intrinsics enables mldsa_verify and rewrites cleanly");
        assert!(
            frontend
                .validate_for_profile(
                    ProfileId::LEGACY,
                    Checksum256::ZERO,
                    &lms_wasm,
                    ValidationMode::Setcode,
                    &cfg,
                    &with_pq,
                    &["mldsa_verify"],
                )
                .is_err()
        );
    }

    #[test]
    fn pq_surrogate_does_not_bypass_k1_recover_whitelist_in_setcode() {
        use crate::validator::{
            MvpExport, MvpExportKind, MvpFuncBody, MvpFuncImport, MvpFuncType, MvpInstr, MvpModule,
        };

        let m = MvpModule {
            types: vec![
                MvpFuncType {
                    params: vec![WasmValType::I32; 6],
                    results: vec![WasmValType::I32],
                },
                MvpFuncType {
                    params: vec![WasmValType::I64, WasmValType::I64, WasmValType::I64],
                    results: vec![],
                },
            ],
            imports: vec![
                MvpFuncImport {
                    module: "env".to_owned(),
                    field: "mldsa_verify".to_owned(),
                    type_idx: 0,
                },
                MvpFuncImport {
                    module: "env".to_owned(),
                    field: "k1_recover".to_owned(),
                    type_idx: 0,
                },
            ],
            func_type_indices: vec![1],
            exports: vec![MvpExport {
                name: "apply".to_owned(),
                kind: MvpExportKind::Func,
                index: 2,
            }],
            bodies: vec![MvpFuncBody {
                local_runs: Vec::new(),
                instructions: vec![MvpInstr::Nop, MvpInstr::End],
            }],
            ..MvpModule::default()
        };
        let dual_import_wasm = encode_mvp_module(&m);
        let cfg = WasmConfig::SPRING_DEFAULT;

        // Whitelist permits ONLY `mldsa_verify` (NOT `k1_recover`) -> Setcode MUST reject!
        let modern = ModernProfile;
        let err = modern
            .validate(
                Checksum256::ZERO,
                &dual_import_wasm,
                ValidationMode::Setcode,
                &cfg,
                &["mldsa_verify"],
            )
            .expect_err("Setcode MUST NOT allow un-whitelisted env.k1_recover via PQ surrogate");
        assert!(
            err.to_string().contains("env.k1_recover"),
            "unexpected error: {err}"
        );

        // Same check through WasmFrontend::validate_for_profile with custom_intrinsics.
        let frontend = WasmFrontend::for_wasmi();
        assert!(
            frontend
                .validate_for_profile(
                    ProfileId::LEGACY,
                    Checksum256::ZERO,
                    &dual_import_wasm,
                    ValidationMode::Setcode,
                    &cfg,
                    &["mldsa_verify"],
                    &["mldsa_verify"],
                )
                .is_err()
        );

        // Explicitly whitelisting BOTH `mldsa_verify` and `k1_recover` succeeds cleanly.
        modern
            .validate(
                Checksum256::ZERO,
                &dual_import_wasm,
                ValidationMode::Setcode,
                &cfg,
                &["mldsa_verify", "k1_recover"],
            )
            .expect("both whitelisted imports accepted on Modern Profile");
    }
}
