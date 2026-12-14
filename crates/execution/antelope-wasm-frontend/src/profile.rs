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
use crate::signatures::{
    FEAT_GENESIS, HostFnSignature, RSA_SHA256_VERIFY_HOST_SIGNATURE, WasmValType,
    is_modern_crypto_intrinsic, lookup_modern_crypto_host_signature,
    lookup_modern_crypto_v2_host_signature,
};
use crate::validator::{
    decode_mvp_module_unchecked_host, encode_mvp_module, validate_legacy_module,
    validate_module_with_external_import_check, validate_ultra_module,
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
    /// and Modern Crypto V1 cross-chain verification intrinsics (`env.ed25519_verify`,
    /// `env.schnorr_bip340_verify`, `env.p256_verify`) when whitelisted, without perturbing
    /// Legacy Profile `(0, 0)`.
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
/// (`mldsa_verify`, `lms_verify`, `fndsa_verify`).
///
/// - `mldsa_verify(msg_ptr, msg_len, ctx_ptr, ctx_len, sig_ptr, sig_len, pub_ptr, pub_len) -> i32`
///   (`0` valid / `-1` invalid, raw FIPS 204 ML-DSA-44/65/87; aligned with `alcor-chain` Spring C++).
/// - `lms_verify(msg_ptr, msg_len, sig_ptr, sig_len, pk_ptr, pk_len) -> i32`
/// - `fndsa_verify(msg_ptr, msg_len, sig_ptr, sig_len, pk_ptr, pk_len) -> i32`
///
/// Never included in `ENV_HOST_SIGNATURES` (exact 197 Spring intrinsics) or [`LegacyProfile`]
/// unless explicitly enabled via Modern Profile `(0, 1)` or `ChainSpec::extensions.custom_intrinsics`.
pub const PQ_ENV_HOST_SIGNATURES: [HostFnSignature; 3] = [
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
    HostFnSignature {
        module: "env",
        name: "fndsa_verify",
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
/// permitting post-quantum (`env.mldsa_verify`, `env.lms_verify`) and Modern Crypto V1
/// cross-chain verification (`env.ed25519_verify`, `env.schnorr_bip340_verify`,
/// `env.p256_verify`) imports when whitelisted.
#[derive(Copy, Clone, Debug, Default)]
pub struct ModernProfile;

/// All extension `env.*` intrinsics eligible under [`ModernProfile`] `(0, 1)`.
const MODERN_PROFILE_EXTENSION_INTRINSICS: [&str; 6] = [
    "mldsa_verify",
    "lms_verify",
    "fndsa_verify",
    "ed25519_verify",
    "schnorr_bip340_verify",
    "p256_verify",
];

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
        validate_module_with_extension_policy(
            ProfileId::MODERN,
            code_hash,
            wasm,
            mode,
            config,
            whitelisted_intrinsics,
            &MODERN_PROFILE_EXTENSION_INTRINSICS,
        )
    }
}

fn is_allowed_extension_for_profile(profile_id: ProfileId, name: &str) -> bool {
    is_pq_intrinsic(name)
        || name == RSA_SHA256_VERIFY_HOST_SIGNATURE.name
        || lookup_modern_crypto_v2_host_signature("env", name).is_some()
        || name == "ed25519_verify"
        || (profile_id.is_modern() && is_modern_crypto_intrinsic(name))
}

fn lookup_extension_signature_for_profile(
    profile_id: ProfileId,
    module: &str,
    name: &str,
) -> Option<&'static HostFnSignature> {
    if module == RSA_SHA256_VERIFY_HOST_SIGNATURE.module
        && name == RSA_SHA256_VERIFY_HOST_SIGNATURE.name
    {
        return Some(&RSA_SHA256_VERIFY_HOST_SIGNATURE);
    }
    if let Some(sig) = lookup_pq_host_signature(module, name)
        .or_else(|| lookup_modern_crypto_v2_host_signature(module, name))
    {
        return Some(sig);
    }
    if name == "ed25519_verify" || profile_id.is_modern() {
        return lookup_modern_crypto_host_signature(module, name);
    }
    None
}

fn validate_module_with_extension_policy(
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
    let allowed_ext: BTreeSet<&str> = enabled_custom_intrinsics
        .iter()
        .copied()
        .filter(|name| {
            is_allowed_extension_for_profile(profile_id, name)
                && (!enforce_deploy_caps || whitelist_set.contains(name))
        })
        .collect();

    if allowed_ext.is_empty() {
        let mut validated =
            validate_legacy_module(code_hash, wasm, mode, config, whitelisted_intrinsics)?;
        validated.profile = profile_id;
        return Ok(validated);
    }

    // Fast path: contracts that do not reference extension intrinsics run through the exact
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
    // Spring intrinsics is an explicitly allowed extension import.
    let decoded = match decode_mvp_module_unchecked_host(wasm) {
        Ok(m) => m,
        Err(_) => return Err(legacy_err),
    };

    let has_ext_import = decoded
        .imports
        .iter()
        .any(|imp| imp.module == "env" && is_allowed_extension_for_profile(profile_id, &imp.field));
    if !has_ext_import {
        return Err(legacy_err);
    }

    let mut surrogate = decoded.clone();
    let mut used_surrogates = BTreeSet::new();
    for imp in &mut surrogate.imports {
        if imp.module == "env" && is_allowed_extension_for_profile(profile_id, &imp.field) {
            if enforce_deploy_caps && (imp.field.len() as u32) > config.max_symbol_bytes {
                return Err(FrontendError::ValidationFailed {
                    reason: format!(
                        "symbol byte length {} exceeds max_symbol_bytes ({})",
                        imp.field.len(),
                        config.max_symbol_bytes
                    ),
                });
            }
            if !allowed_ext.contains(imp.field.as_str()) {
                return Err(FrontendError::ValidationFailed {
                    reason: format!("no mapping for imported function env.{}", imp.field),
                });
            }
            let expected =
                lookup_extension_signature_for_profile(profile_id, &imp.module, &imp.field)
                    .ok_or_else(|| FrontendError::ValidationFailed {
                        reason: format!(
                            "missing extension host signature for {}.{}",
                            imp.module, imp.field
                        ),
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
            // Use a shorter Spring symbol of the same signature to retain all WasmConfig
            // bounds and apply-export checks. Only the validation copy is changed.
            let symbol = match expected.params.len() {
                4 => "get_action",
                6 => "k1_recover",
                8 => "mod_exp",
                _ => {
                    return Err(FrontendError::ValidationFailed {
                        reason: format!("unsupported extension signature for env.{}", imp.field),
                    });
                }
            };
            used_surrogates.insert(symbol);
            imp.field = symbol.to_owned();
        }
    }

    // Allowing a surrogate for validation must never authorize a real import of that
    // name. Check the original module before extending the temporary whitelist.
    let mut surrogate_wl = whitelisted_intrinsics.to_vec();
    for symbol in used_surrogates {
        if whitelist_set.contains(symbol) {
            continue;
        }
        if enforce_deploy_caps
            && decoded
                .imports
                .iter()
                .any(|imp| imp.module == "env" && imp.field == symbol)
        {
            return Err(FrontendError::ValidationFailed {
                reason: format!("no mapping for imported function env.{symbol}"),
            });
        }
        surrogate_wl.push(symbol);
    }
    let surrogate_wasm = encode_mvp_module(&surrogate);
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
    /// - `verify_rsa_sha256_sig` requires explicit per-symbol opt-in for either VM version.
    /// - Modern Crypto V2 always requires an exact entry in `custom_intrinsics`, supplied
    ///   by the chain upon activation or by explicit per-symbol configuration.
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
            let mut effective: Vec<&str> = MODERN_PROFILE_EXTENSION_INTRINSICS.to_vec();
            for &name in custom_intrinsics {
                if !effective.contains(&name) {
                    effective.push(name);
                }
            }
            validate_module_with_extension_policy(
                profile_id,
                code_hash,
                wasm,
                mode,
                config,
                whitelisted_intrinsics,
                &effective,
            )
        } else {
            validate_module_with_extension_policy(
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

    /// Validates raw contract WASM under the Ultra (`ProtocolProfile::UltraV1`) host ABI
    /// (197 Spring intrinsics + 5 Ultra intrinsics, exact signature & whitelist enforcement).
    pub fn validate_ultra(
        &self,
        profile_id: ProfileId,
        code_hash: Checksum256,
        wasm: &[u8],
        mode: ValidationMode,
        config: &WasmConfig,
        whitelisted_intrinsics: &[&str],
    ) -> Result<ValidatedModule, FrontendError> {
        if !profile_id.is_legacy() {
            return Err(FrontendError::UnsupportedProfile(profile_id));
        }
        validate_ultra_module(code_hash, wasm, mode, config, whitelisted_intrinsics)
    }

    /// Validates and rewrites a raw contract WASM binary under the Ultra (`ProtocolProfile::UltraV1`)
    /// host ABI into engine-ready MVP WebAssembly.
    pub fn validate_and_rewrite_ultra(
        &self,
        profile_id: ProfileId,
        code_hash: Checksum256,
        wasm: &[u8],
        mode: ValidationMode,
        config: &WasmConfig,
        whitelisted_intrinsics: &[&str],
    ) -> Result<RewrittenModule, FrontendError> {
        let validated = self.validate_ultra(
            profile_id,
            code_hash,
            wasm,
            mode,
            config,
            whitelisted_intrinsics,
        )?;
        self.rewrite(&validated)
    }

    /// Validates raw contract WASM against all W3C MVP rules, `WasmConfig` limits, and
    /// `apply(i64, i64, i64) -> ()` export requirements, delegating `"env"` import allowlist
    /// & signature validation to the caller (e.g. Wire `sysio` v1's 115-entry validator).
    pub fn validate_with_external_import_check(
        &self,
        profile_id: ProfileId,
        code_hash: Checksum256,
        wasm: &[u8],
        mode: ValidationMode,
        config: &WasmConfig,
    ) -> Result<ValidatedModule, FrontendError> {
        validate_module_with_external_import_check(profile_id, code_hash, wasm, mode, config)
    }

    /// Validates (with externally verified `"env"` imports) and rewrites a raw contract WASM
    /// binary into engine-ready MVP WebAssembly.
    pub fn validate_and_rewrite_with_external_import_check(
        &self,
        profile_id: ProfileId,
        code_hash: Checksum256,
        wasm: &[u8],
        mode: ValidationMode,
        config: &WasmConfig,
    ) -> Result<RewrittenModule, FrontendError> {
        let validated =
            self.validate_with_external_import_check(profile_id, code_hash, wasm, mode, config)?;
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
            let expected_arity = if import_name == "mldsa_verify" { 8 } else { 6 };
            let pq_params = if bad_sig {
                vec![WasmValType::I32; expected_arity - 1]
            } else {
                vec![WasmValType::I32; expected_arity]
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
        with_pq.push("fndsa_verify");

        let mldsa_wasm = make_pq_contract("mldsa_verify", false);
        let lms_wasm = make_pq_contract("lms_verify", false);
        let fndsa_wasm = make_pq_contract("fndsa_verify", false);
        let bad_sig_wasm = make_pq_contract("mldsa_verify", true);

        // 1. Legacy Profile (0, 0) strictly rejects PQ intrinsics even if listed in whitelist!
        let legacy = LegacyProfile;
        for wasm in [&mldsa_wasm, &lms_wasm, &fndsa_wasm] {
            assert!(
                legacy
                    .validate(
                        Checksum256::ZERO,
                        wasm,
                        ValidationMode::Setcode,
                        &cfg,
                        &with_pq,
                    )
                    .is_err()
            );
        }

        // 2. Modern Profile (0, 1) accepts mldsa_verify, lms_verify, fndsa_verify when whitelisted,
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
        let ok_fndsa = modern
            .validate(
                Checksum256::ZERO,
                &fndsa_wasm,
                ValidationMode::Setcode,
                &cfg,
                &with_pq,
            )
            .expect("modern profile accepts fndsa_verify");
        assert_eq!(ok_fndsa.profile, ProfileId::MODERN);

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
                    field: "lms_verify".to_owned(),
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

        // Whitelist permits ONLY `lms_verify` (NOT `k1_recover`) -> Setcode MUST reject!
        let modern = ModernProfile;
        let err = modern
            .validate(
                Checksum256::ZERO,
                &dual_import_wasm,
                ValidationMode::Setcode,
                &cfg,
                &["lms_verify"],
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
                    &["lms_verify"],
                    &["lms_verify"],
                )
                .is_err()
        );

        // Explicitly whitelisting BOTH `lms_verify` and `k1_recover` succeeds cleanly.
        modern
            .validate(
                Checksum256::ZERO,
                &dual_import_wasm,
                ValidationMode::Setcode,
                &cfg,
                &["lms_verify", "k1_recover"],
            )
            .expect("both whitelisted imports accepted on Modern Profile");
    }

    fn make_contract(imports: &[(&str, Vec<WasmValType>, Vec<WasmValType>)]) -> Vec<u8> {
        use crate::validator::{
            MvpExport, MvpExportKind, MvpFuncBody, MvpFuncImport, MvpFuncType, MvpInstr, MvpModule,
        };

        let mut types: Vec<MvpFuncType> = imports
            .iter()
            .map(|(_, params, results)| MvpFuncType {
                params: params.clone(),
                results: results.clone(),
            })
            .collect();
        let apply_ty_idx = types.len() as u32;
        types.push(MvpFuncType {
            params: vec![WasmValType::I64, WasmValType::I64, WasmValType::I64],
            results: Vec::new(),
        });
        let mvp_imports: Vec<MvpFuncImport> = imports
            .iter()
            .enumerate()
            .map(|(idx, (name, _, _))| MvpFuncImport {
                module: "env".to_owned(),
                field: (*name).to_owned(),
                type_idx: idx as u32,
            })
            .collect();
        let m = MvpModule {
            types,
            imports: mvp_imports,
            func_type_indices: vec![apply_ty_idx],
            exports: vec![MvpExport {
                name: "apply".to_owned(),
                kind: MvpExportKind::Func,
                index: imports.len() as u32,
            }],
            bodies: vec![MvpFuncBody {
                local_runs: Vec::new(),
                instructions: vec![MvpInstr::Nop, MvpInstr::End],
            }],
            ..MvpModule::default()
        };
        encode_mvp_module(&m)
    }

    #[test]
    fn rsa_sha256_requires_its_own_chain_opt_in_on_both_profiles() {
        use crate::signatures::{
            whitelisted_intrinsics_for_mask, whitelisted_intrinsics_for_modern_mask,
        };

        let name = "verify_rsa_sha256_sig";
        let i32s = |n| vec![WasmValType::I32; n];
        let rsa = (name, i32s(8), i32s(1));
        let wasm = make_contract(std::slice::from_ref(&rsa));
        let wrong_arity = make_contract(&[(name, i32s(7), i32s(1))]);
        let wrong_result = make_contract(&[(name, i32s(8), vec![WasmValType::I64])]);
        let mixed = make_contract(&[rsa, ("mod_exp", i32s(8), i32s(1))]);
        let legacy = whitelisted_intrinsics_for_mask(u32::MAX);
        let modern = whitelisted_intrinsics_for_modern_mask(u32::MAX);
        assert_eq!(legacy.len(), 197);
        assert!(!legacy.contains(&name));
        assert!(!modern.contains(&name));

        let frontend = WasmFrontend::for_wasmi();
        for profile in [ProfileId::LEGACY, ProfileId::MODERN] {
            assert!(lookup_extension_signature_for_profile(profile, "other", name).is_none());
            for mode in [ValidationMode::Setcode, ValidationMode::Apply] {
                let validate = |bytes: &[u8], wl: &[&str], enabled: &[&str]| {
                    frontend.validate_and_rewrite_for_profile(
                        profile,
                        Checksum256::ZERO,
                        bytes,
                        mode,
                        &WasmConfig::SPRING_DEFAULT,
                        wl,
                        enabled,
                    )
                };
                // A stored whitelist, an unrelated chain extension and the entire
                // modern table must all fail to enable RSA on their own.
                assert!(validate(&wasm, &[name], &[]).is_err());
                assert!(validate(&wasm, &[name], &["ed25519_verify", "*"]).is_err());
                assert!(validate(&wasm, &[name], &modern).is_err());
                assert!(validate(&wrong_arity, &[name], &[name]).is_err());
                assert!(validate(&wrong_result, &[name], &[name]).is_err());
                if mode == ValidationMode::Setcode {
                    assert!(validate(&wasm, &legacy, &[name]).is_err());
                    // The surrogate used for validation cannot authorize a real mod_exp.
                    let err = validate(&mixed, &[name], &[name]).unwrap_err();
                    assert!(err.to_string().contains("env.mod_exp"));
                }
                let rewritten = validate(&wasm, &[name], &[name]).unwrap();
                let module = decode_mvp_module_unchecked_host(&rewritten.wasm_bytes).unwrap();
                assert!(
                    module
                        .imports
                        .iter()
                        .any(|imp| imp.module == "env" && imp.field == name)
                );
            }
        }
    }

    #[test]
    fn modern_crypto_v2_requires_an_explicit_symbol_in_both_profiles() {
        use crate::signatures::{
            FEAT_ALL, FEAT_MODERN_CRYPTO_V2, whitelisted_intrinsics_for_mask,
            whitelisted_intrinsics_for_modern_mask,
        };

        assert_eq!(FEAT_ALL & FEAT_MODERN_CRYPTO_V2, 0);
        assert_eq!(whitelisted_intrinsics_for_mask(u32::MAX).len(), 197);
        let v2 = whitelisted_intrinsics_for_modern_mask(FEAT_MODERN_CRYPTO_V2);
        let frontend = WasmFrontend::for_wasmi();
        let cfg = WasmConfig::SPRING_DEFAULT;
        let i32s = |n| vec![WasmValType::I32; n];

        for (name, arity) in [
            ("ed25519_point_add", 6),
            ("ed25519_scalar_mult_base", 4),
            ("ed25519_weighted_sum", 6),
            ("ed25519_verify_batch", 8),
            ("secp256k1_point_add", 6),
            ("secp256k1_weighted_sum", 6),
            ("bip340_verify", 6),
        ] {
            assert!(v2.contains(&name));
            assert!(lookup_modern_crypto_v2_host_signature("other", name).is_none());
            let wasm = make_contract(&[(name, i32s(arity), i32s(1))]);
            let wrong_arity = make_contract(&[(name, i32s(arity - 1), i32s(1))]);
            let wrong_result = make_contract(&[(name, i32s(arity), vec![])]);
            for profile in [ProfileId::LEGACY, ProfileId::MODERN] {
                for mode in [ValidationMode::Setcode, ValidationMode::Apply] {
                    let validate = |bytes: &[u8], wl: &[&str], enabled: &[&str]| {
                        frontend.validate_and_rewrite_for_profile(
                            profile,
                            Checksum256::ZERO,
                            bytes,
                            mode,
                            &cfg,
                            wl,
                            enabled,
                        )
                    };
                    // Neither profile nor a stale protocol-state whitelist grants permission.
                    assert!(validate(&wasm, &v2, &[]).is_err());
                    assert!(validate(&wasm, &v2, &["ed25519_verify", "*"]).is_err());
                    if mode == ValidationMode::Setcode {
                        assert!(validate(&wasm, &[], &[name]).is_err());
                    }
                    assert!(validate(&wrong_arity, &v2, &[name]).is_err());
                    assert!(validate(&wrong_result, &v2, &[name]).is_err());
                    let rewritten = validate(&wasm, &[name], &[name])
                        .unwrap_or_else(|err| panic!("{name}: {err}"));
                    let module = decode_mvp_module_unchecked_host(&rewritten.wasm_bytes).unwrap();
                    assert!(
                        module
                            .imports
                            .iter()
                            .any(|imp| imp.module == "env" && imp.field == name)
                    );
                }
            }
        }

        // Validation borrows get_action's 4-argument signature. A real get_action
        // import must still require its own deployment permission.
        let scalar = "ed25519_scalar_mult_base";
        let dual = make_contract(&[(scalar, i32s(4), i32s(1)), ("get_action", i32s(4), i32s(1))]);
        let err = frontend
            .validate_for_profile(
                ProfileId::LEGACY,
                Checksum256::ZERO,
                &dual,
                ValidationMode::Setcode,
                &cfg,
                &[scalar],
                &[scalar],
            )
            .unwrap_err();
        assert!(err.to_string().contains("env.get_action"));
    }

    #[test]
    fn legacy_profile_rejects_modern_crypto_v1_intrinsics_while_modern_profile_accepts_them() {
        use crate::signatures::{
            FEAT_ALL, FEAT_MODERN_CRYPTO_V1, whitelisted_intrinsics_for_mask,
            whitelisted_intrinsics_for_modern_mask,
        };
        let cfg = WasmConfig::SPRING_DEFAULT;
        let legacy_197 = whitelisted_intrinsics_for_mask(FEAT_ALL);
        assert_eq!(legacy_197.len(), 197);
        let modern_200 = whitelisted_intrinsics_for_modern_mask(FEAT_ALL | FEAT_MODERN_CRYPTO_V1);
        assert_eq!(modern_200.len(), 200);

        let sig6 = vec![WasmValType::I32; 6];
        let res1 = vec![WasmValType::I32];
        let legacy = LegacyProfile;
        let modern = ModernProfile;
        let frontend = WasmFrontend::for_wasmi();

        for name in ["ed25519_verify", "schnorr_bip340_verify", "p256_verify"] {
            let wasm = make_contract(&[(name, sig6.clone(), res1.clone())]);

            // 1. Legacy Profile (0, 0) strictly REJECTS via `LegacyProfile::validate` and with
            //    empty `custom_intrinsics`. For `schnorr_bip340_verify` and `p256_verify`, even
            //    passing them in `custom_intrinsics` under Legacy (0, 0) is rejected; for
            //    `ed25519_verify`, an explicit ChainSpec `custom_intrinsics` allowlist (e.g.
            //    Alcor Testnet genesis) enables it under (0, 0) while non-Alcor specs remain locked.
            for mode in [ValidationMode::Setcode, ValidationMode::Apply] {
                assert!(
                    legacy
                        .validate(Checksum256::ZERO, &wasm, mode, &cfg, &legacy_197)
                        .is_err(),
                    "Legacy (0, 0) must reject {name} in {mode:?}"
                );
                assert!(
                    legacy
                        .validate(Checksum256::ZERO, &wasm, mode, &cfg, &modern_200)
                        .is_err(),
                    "Legacy (0, 0) must reject {name} in {mode:?} even with modern whitelist"
                );
                assert!(
                    frontend
                        .validate_for_profile(
                            ProfileId::LEGACY,
                            Checksum256::ZERO,
                            &wasm,
                            mode,
                            &cfg,
                            &modern_200,
                            &[],
                        )
                        .is_err(),
                    "Legacy (0, 0) with empty custom_intrinsics must reject {name} in {mode:?}"
                );
                let custom_res = frontend.validate_for_profile(
                    ProfileId::LEGACY,
                    Checksum256::ZERO,
                    &wasm,
                    mode,
                    &cfg,
                    &modern_200,
                    &[name],
                );
                if name == "ed25519_verify" {
                    assert!(
                        custom_res.is_ok(),
                        "Legacy (0, 0) with explicit custom_intrinsics=[\"ed25519_verify\"] must accept ed25519_verify in {mode:?}"
                    );
                } else {
                    assert!(
                        custom_res.is_err(),
                        "Legacy (0, 0) must reject ModernCryptoV1 {name} even if passed as custom_intrinsic"
                    );
                }
            }

            // 2. Modern Profile (0, 1) REJECTS in Setcode when FEAT_MODERN_CRYPTO_V1 is NOT whitelisted.
            assert!(
                modern
                    .validate(
                        Checksum256::ZERO,
                        &wasm,
                        ValidationMode::Setcode,
                        &cfg,
                        &legacy_197,
                    )
                    .is_err(),
                "Modern (0, 1) must reject un-whitelisted {name}"
            );

            // 3. Modern Profile (0, 1) ACCEPTS and rewrites cleanly when FEAT_MODERN_CRYPTO_V1 is enabled.
            let validated = modern
                .validate(
                    Checksum256::ZERO,
                    &wasm,
                    ValidationMode::Setcode,
                    &cfg,
                    &modern_200,
                )
                .unwrap_or_else(|e| panic!("Modern (0, 1) must accept {name}: {e}"));
            assert_eq!(validated.profile, ProfileId::MODERN);
            let rewritten = frontend
                .validate_and_rewrite_for_profile(
                    ProfileId::MODERN,
                    Checksum256::ZERO,
                    &wasm,
                    ValidationMode::Setcode,
                    &cfg,
                    &modern_200,
                    &[],
                )
                .expect("modern profile rewrite succeeds");
            assert_eq!(rewritten.profile, ProfileId::MODERN);
            let decoded_rewritten = decode_mvp_module_unchecked_host(&rewritten.wasm_bytes)
                .expect("rewritten MVP decodes");
            assert!(
                decoded_rewritten
                    .imports
                    .iter()
                    .any(|imp| imp.module == "env" && imp.field == name),
                "rewritten module must preserve env.{name} import"
            );

            // 4. Wrong signature (5 args instead of 6, or void return) MUST be rejected!
            let bad_params = make_contract(&[(name, vec![WasmValType::I32; 5], res1.clone())]);
            let bad_result = make_contract(&[(name, sig6.clone(), vec![])]);
            assert!(
                modern
                    .validate(
                        Checksum256::ZERO,
                        &bad_params,
                        ValidationMode::Setcode,
                        &cfg,
                        &modern_200,
                    )
                    .is_err()
            );
            assert!(
                modern
                    .validate(
                        Checksum256::ZERO,
                        &bad_result,
                        ValidationMode::Setcode,
                        &cfg,
                        &modern_200,
                    )
                    .is_err()
            );
        }

        // 5. Importing ALL 3 modern crypto intrinsics together in one contract succeeds under Modern (0, 1).
        let all_three = make_contract(&[
            ("ed25519_verify", sig6.clone(), res1.clone()),
            ("schnorr_bip340_verify", sig6.clone(), res1.clone()),
            ("p256_verify", sig6.clone(), res1.clone()),
        ]);
        let validated_all = modern
            .validate(
                Checksum256::ZERO,
                &all_three,
                ValidationMode::Setcode,
                &cfg,
                &modern_200,
            )
            .expect("modern profile accepts all 3 cross-chain crypto intrinsics together");
        assert_eq!(validated_all.profile, ProfileId::MODERN);

        // 6. Surrogate safety: importing modern crypto + k1_recover when k1_recover is NOT whitelisted MUST fail!
        let dual_with_k1 = make_contract(&[
            ("schnorr_bip340_verify", sig6.clone(), res1.clone()),
            ("k1_recover", sig6.clone(), res1.clone()),
        ]);
        let err = modern
            .validate(
                Checksum256::ZERO,
                &dual_with_k1,
                ValidationMode::Setcode,
                &cfg,
                &["schnorr_bip340_verify"],
            )
            .expect_err("surrogate must never bypass k1_recover whitelist check");
        assert!(
            err.to_string().contains("env.k1_recover"),
            "unexpected error: {err}"
        );

        // 7. 8-arg `env.mldsa_verify(msg, ctx, sig, pub) -> i32` validation, old 6-arg rejection,
        //    Legacy (0, 0) custom_intrinsics gating, and `mod_exp` surrogate safety!
        let sig8 = vec![WasmValType::I32; 8];
        let mldsa_v8 = make_contract(&[("mldsa_verify", sig8.clone(), res1.clone())]);
        let mldsa_old6 = make_contract(&[("mldsa_verify", sig6, res1.clone())]);
        let mut wl_with_mldsa = legacy_197.clone();
        wl_with_mldsa.push("mldsa_verify");

        // Legacy (0, 0) without custom_intrinsics rejects 8-arg mldsa_verify.
        assert!(
            legacy
                .validate(
                    Checksum256::ZERO,
                    &mldsa_v8,
                    ValidationMode::Setcode,
                    &cfg,
                    &wl_with_mldsa,
                )
                .is_err()
        );
        // Legacy (0, 0) WITH custom_intrinsics=["mldsa_verify"] + whitelisted accepts 8-arg,
        // rejects old 6-arg, and rejects unwhitelisted Setcode.
        assert!(
            frontend
                .validate_for_profile(
                    ProfileId::LEGACY,
                    Checksum256::ZERO,
                    &mldsa_v8,
                    ValidationMode::Setcode,
                    &cfg,
                    &wl_with_mldsa,
                    &["mldsa_verify"],
                )
                .is_ok()
        );
        assert!(
            frontend
                .validate_for_profile(
                    ProfileId::LEGACY,
                    Checksum256::ZERO,
                    &mldsa_old6,
                    ValidationMode::Setcode,
                    &cfg,
                    &wl_with_mldsa,
                    &["mldsa_verify"],
                )
                .is_err()
        );
        assert!(
            frontend
                .validate_for_profile(
                    ProfileId::LEGACY,
                    Checksum256::ZERO,
                    &mldsa_v8,
                    ValidationMode::Setcode,
                    &cfg,
                    &legacy_197,
                    &["mldsa_verify"],
                )
                .is_err()
        );
        // Surrogate safety: importing mldsa_verify + mod_exp when mod_exp is NOT whitelisted MUST fail!
        let dual_with_mod_exp = make_contract(&[
            ("mldsa_verify", sig8.clone(), res1.clone()),
            ("mod_exp", sig8, res1),
        ]);
        let err_mod = modern
            .validate(
                Checksum256::ZERO,
                &dual_with_mod_exp,
                ValidationMode::Setcode,
                &cfg,
                &["mldsa_verify"],
            )
            .expect_err("surrogate must never bypass mod_exp whitelist check");
        assert!(
            err_mod.to_string().contains("env.mod_exp"),
            "unexpected error: {err_mod}"
        );
    }
}
