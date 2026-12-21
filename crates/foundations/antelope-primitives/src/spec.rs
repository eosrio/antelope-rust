//! Data-driven chain specification loaded from `specs/*.toml`.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::Path;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{Checksum256, Name, SPRING_PROFILE_ID, TimeError, TimingSpec};

/// Maximum UTF-8 byte length of a validated protocol profile identifier.
pub const MAX_PROFILE_ID_LEN: usize = 64;

/// Error returned when parsing or validating a [`ProtocolProfile`] identifier.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProfileIdError {
    /// Profile identifier was empty.
    #[error("profile identifier must not be empty")]
    Empty,
    /// Profile identifier exceeded [`MAX_PROFILE_ID_LEN`] bytes.
    #[error("profile identifier length {len} exceeds maximum {MAX_PROFILE_ID_LEN} bytes")]
    TooLong {
        /// Observed UTF-8 byte length.
        len: usize,
    },
    /// Profile identifier violated the strict `^[a-z][a-z0-9_]*$` ASCII grammar.
    #[error(
        "invalid profile identifier '{value}': must match ^[a-z][a-z0-9_]*$ (lowercase ASCII letters, digits, and '_', starting with a lowercase ASCII letter, with no whitespace or uppercase characters)"
    )]
    InvalidFormat {
        /// Exact raw value that failed validation.
        value: String,
    },
}

/// Validates a protocol profile identifier using exact byte checks (`^[a-z][a-z0-9_]*$`,
/// length `1..=64`) with no trimming and no case folding.
pub fn validate_profile_id(raw: &str) -> Result<(), ProfileIdError> {
    if raw.is_empty() {
        return Err(ProfileIdError::Empty);
    }
    if raw.len() > MAX_PROFILE_ID_LEN {
        return Err(ProfileIdError::TooLong { len: raw.len() });
    }
    let bytes = raw.as_bytes();
    if !bytes[0].is_ascii_lowercase()
        || bytes[1..]
            .iter()
            .any(|b| !(b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_'))
    {
        return Err(ProfileIdError::InvalidFormat {
            value: raw.to_owned(),
        });
    }
    Ok(())
}

/// Error returned when loading or validating a [`ChainSpec`].
#[derive(Debug, Error)]
pub enum SpecError {
    /// Failed to read the spec file from disk.
    #[error("failed to read chain spec: {0}")]
    Io(#[from] std::io::Error),
    /// Failed to deserialize TOML into [`ChainSpec`].
    #[error("failed to parse chain spec TOML: {0}")]
    Toml(#[from] toml::de::Error),
    /// Timing specification failed validation.
    #[error("invalid timing spec: {0}")]
    Timing(#[from] TimeError),
    /// `[extensions].profile` violated the strict profile identifier grammar.
    #[error("invalid chain spec extensions.profile: {0}")]
    InvalidProfileId(#[from] ProfileIdError),
    /// `[extensions]` contained key(s) not claimed by the selected profile.
    #[error(
        "chain spec [extensions] contains unclaimed key(s) for profile '{profile}': {}",
        keys.join(", ")
    )]
    UnclaimedExtensions {
        /// Active profile identifier.
        profile: String,
        /// Unclaimed TOML key names in sorted order.
        keys: Vec<String>,
    },
    /// Required string field was empty.
    #[error("chain spec field '{field}' must not be empty")]
    EmptyField {
        /// Name of the empty field.
        field: &'static str,
    },
    /// Chain ID was all zeros.
    #[error("chain spec network.chain_id must not be all zeros")]
    ZeroChainId,
    /// System account was empty.
    #[error("chain spec identity.system_account must not be empty")]
    EmptySystemAccount,
    /// Derived system account/permission name (e.g. `<prefix>prods`) is not a valid Antelope name.
    #[error("chain spec identity.system_account_prefix produces invalid name '{name}'")]
    InvalidDerivedSystemName {
        /// Invalid derived name string.
        name: String,
    },
    /// `identity.system_account_prefix` does not match `<system_account>.` or conflicts with profile.
    #[error("chain spec identity conflicts with profile: {reason}")]
    ConflictingIdentity {
        /// Reason the identity configuration is invalid.
        reason: String,
    },
}

/// Validated protocol profile identifier selected by `[extensions].profile`.
///
/// Core reserves `"spring"` ([`SPRING_PROFILE_ID`]). Identifiers are validated strictly against
/// `^[a-z][a-z0-9_]*$` (`1..=64` bytes) with exact byte comparison (no trimming, no case folding)
/// and resolved at startup against the immutable profile registry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct ProtocolProfile(String);

impl ProtocolProfile {
    /// Returns the built-in Spring protocol profile identifier (`"spring"`).
    #[must_use]
    pub fn spring() -> Self {
        Self(SPRING_PROFILE_ID.to_owned())
    }

    /// Parses and validates a protocol profile identifier using exact byte comparison.
    pub fn parse(raw: &str) -> Result<Self, ProfileIdError> {
        validate_profile_id(raw)?;
        Ok(Self(raw.to_owned()))
    }

    /// Re-validates the stored profile identifier against the strict grammar.
    pub fn validate(&self) -> Result<(), ProfileIdError> {
        validate_profile_id(&self.0)
    }

    /// Returns the validated profile identifier string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns `true` iff this profile identifier is core's built-in `"spring"` profile.
    #[must_use]
    pub fn is_spring(&self) -> bool {
        self.0 == SPRING_PROFILE_ID
    }
}

impl Default for ProtocolProfile {
    fn default() -> Self {
        Self::spring()
    }
}

impl fmt::Display for ProtocolProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for ProtocolProfile {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for ProtocolProfile {
    type Err = ProfileIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl PartialEq<str> for ProtocolProfile {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for ProtocolProfile {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl<'de> Deserialize<'de> for ProtocolProfile {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Public network identity metadata (`[network]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkSpec {
    /// Human-readable public network identifier (e.g. `"vaulta"`, `"telos"`, `"alcor-testnet"`).
    pub name: String,
    /// 256-bit consensus chain ID.
    pub chain_id: Checksum256,
}

/// Chain account and key prefix conventions (`[identity]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentitySpec {
    /// Privileged system account name (`"eosio"`).
    pub system_account: Name,
    /// Privileged account name prefix (`"eosio."`).
    pub system_account_prefix: String,
    /// Default legacy/public key display prefix (e.g. `"EOS"`, `"PUB_"`).
    pub default_key_prefix: String,
}

impl IdentitySpec {
    /// Derives `<system_account_prefix><suffix>` as a validated Antelope [`Name`].
    pub fn derived_system_name(&self, suffix: &str) -> Result<Name, SpecError> {
        let candidate = format!("{}{suffix}", self.system_account_prefix);
        candidate
            .parse::<Name>()
            .map_err(|_| SpecError::InvalidDerivedSystemName { name: candidate })
    }

    /// Derives the active-producers virtual account (`eosio.prods`).
    pub fn prods_account(&self) -> Result<Name, SpecError> {
        self.derived_system_name("prods")
    }

    /// Derives the null system account (`eosio.null`).
    pub fn null_account(&self) -> Result<Name, SpecError> {
        self.derived_system_name("null")
    }

    /// Derives the wildcard permission name (`eosio.any`).
    pub fn any_permission(&self) -> Result<Name, SpecError> {
        self.derived_system_name("any")
    }

    /// Derives the inline-code virtual permission name (`eosio.code`).
    pub fn code_permission(&self) -> Result<Name, SpecError> {
        self.derived_system_name("code")
    }

    /// Derives the read-only-actions system account (`eosio.roa`).
    pub fn roa_account(&self) -> Result<Name, SpecError> {
        self.derived_system_name("roa")
    }

    /// Returns `true` iff `account` is this chain's configured privileged system account.
    #[must_use]
    pub const fn is_system_account(&self, account: Name) -> bool {
        account.as_u64() == self.system_account.as_u64()
    }
}

/// How `bls_g1_weighted_sum`, `bls_g2_weighted_sum` and `bls_pairing` compare their count
/// argument `n` with the lengths of their input spans (`[extensions].bls_count_size_check`).
///
/// Nodes of a chain must agree on this: the two forms give different results for a count whose
/// 32-bit product with the element size wraps. Spring multiplies in 32 bits
/// (`crypto.cpp:288`, `:323`, `:358`); forks that carry the `uint64_t` cast multiply in 64.
/// See SB-03 in `docs/SPRING-FORK-BACKPORTS.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlsCountSizeCheck {
    /// `n * element_size` in 64 bits. A count the spans cannot hold returns `-1`.
    #[default]
    CheckedU64,
    /// `n * element_size` in 32 bits, wrapping. A count that passes only because the product
    /// wrapped is then read element by element from linear memory, as Spring does: `-1` at the
    /// first invalid point, a memory access violation when a read leaves linear memory.
    WrappingU32,
}

impl BlsCountSizeCheck {
    /// `true` for the default, [`Self::CheckedU64`].
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Fork-specific protocol extensions (`[extensions]`).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct ForkExtensions {
    /// Block, transport and execution dialect selected before parsing input (defaults to `"spring"`).
    #[serde(default, skip_serializing_if = "ProtocolProfile::is_spring")]
    pub profile: ProtocolProfile,
    /// Supported key types in variant order (e.g. `["K1", "R1", "WA", "BLS"]` or with `"EM"`, `"ED"`, `"TR"`).
    #[serde(default)]
    pub key_types: Vec<String>,
    /// Optional non-standard genesis/fork host intrinsics (e.g. `verify_rsa_sha256_sig`).
    #[serde(default)]
    pub custom_intrinsics: Vec<String>,
    /// Optional non-standard protocol features (e.g. `priority_actions`, `em_ed_keys`).
    #[serde(default)]
    pub custom_features: Vec<String>,
    /// Size check the three BLS functions that take a count apply to it. Defaults to
    /// [`BlsCountSizeCheck::CheckedU64`]; set `"wrapping_u32"` only for a chain whose nodes all
    /// run the 32-bit form.
    #[serde(default, skip_serializing_if = "BlsCountSizeCheck::is_default")]
    pub bls_count_size_check: BlsCountSizeCheck,
    /// Additional profile-specific extension keys captured under `[extensions]`.
    ///
    /// Built-in `"spring"` refuses any extra key. Non-Spring profile modules must explicitly claim
    /// every key they recognize in their spec validation hook and refuse any unclaimed key.
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub profile_extensions: BTreeMap<String, toml::Value>,
}

fn canonical_key_type_alias(key_type: &str) -> Option<&'static str> {
    match key_type.to_ascii_uppercase().as_str() {
        "WA" | "WEBAUTHN" => Some("WA"),
        "MLDSA" | "ML-DSA-87" | "MLDSA87" => Some("MLDSA"),
        "MLDSA65" | "ML-DSA-65" => Some("MLDSA65"),
        "FNDSA512" | "FN-DSA-512" | "FALCON512" | "FALCON-512" => Some("FNDSA512"),
        "FNDSA1024" | "FN-DSA-1024" | "FALCON1024" | "FALCON-1024" => Some("FNDSA1024"),
        "LMS" | "HSS" => Some("LMS"),
        "TR" | "TRON" => Some("TR"),
        _ => None,
    }
}

impl ForkExtensions {
    /// Returns `true` iff `key_type` (e.g. `"K1"`, `"R1"`, `"WA"`, `"BLS"`, `"EM"`, `"ED"`,
    /// `"MLDSA"` / `"ML-DSA-87"`, `"LMS"` / `"HSS"`) is enabled by this chain specification.
    ///
    /// When `key_types` is empty (default `[extensions]`), only the 4 core Antelope key types
    /// (`K1`, `R1`, `WA`, `BLS`) are enabled; fork extensions (`EM`, `ED`) and post-quantum key
    /// types (`MLDSA` / `ML-DSA-87`, `LMS` / `HSS`) require explicit listing in
    /// `extensions.key_types` (preserving Non-Goal #2 for all existing chain specs).
    #[must_use]
    pub fn supports_key_type(&self, key_type: &str) -> bool {
        if self.key_types.is_empty() {
            matches!(
                key_type.to_ascii_uppercase().as_str(),
                "K1" | "R1" | "WA" | "WEBAUTHN" | "BLS"
            )
        } else {
            let query_alias = canonical_key_type_alias(key_type);
            self.key_types.iter().any(|k| {
                k.eq_ignore_ascii_case(key_type)
                    || matches!(
                        (query_alias, canonical_key_type_alias(k)),
                        (Some(a), Some(b)) if a == b
                    )
            })
        }
    }
}

/// Complete public consensus chain specification (`specs/*.toml`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainSpec {
    /// Network name and consensus chain ID.
    pub network: NetworkSpec,
    /// Slot interval, epoch, and round length.
    pub timing: TimingSpec,
    /// System account and prefix conventions.
    pub identity: IdentitySpec,
    /// Fork-specific key types, custom intrinsics, and protocol features.
    #[serde(default)]
    pub extensions: ForkExtensions,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawChainSpec {
    network: NetworkSpec,
    timing: TimingSpec,
    identity: IdentitySpec,
    #[serde(default)]
    extensions: RawForkExtensions,
}

#[derive(Default, Deserialize)]
struct RawForkExtensions {
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    key_types: Vec<String>,
    #[serde(default)]
    custom_intrinsics: Vec<String>,
    #[serde(default)]
    custom_features: Vec<String>,
    #[serde(default)]
    bls_count_size_check: BlsCountSizeCheck,
    #[serde(flatten)]
    profile_extensions: BTreeMap<String, toml::Value>,
}

impl ChainSpec {
    /// Parses a [`ChainSpec`] from a TOML string and validates its invariants.
    pub fn from_toml_str(input: &str) -> Result<Self, SpecError> {
        let raw: RawChainSpec = toml::from_str(input)?;
        let profile = match raw.extensions.profile {
            Some(raw_profile) => ProtocolProfile::parse(&raw_profile)?,
            None => ProtocolProfile::spring(),
        };
        let spec = Self {
            network: raw.network,
            timing: raw.timing,
            identity: raw.identity,
            extensions: ForkExtensions {
                profile,
                key_types: raw.extensions.key_types,
                custom_intrinsics: raw.extensions.custom_intrinsics,
                custom_features: raw.extensions.custom_features,
                bls_count_size_check: raw.extensions.bls_count_size_check,
                profile_extensions: raw.extensions.profile_extensions,
            },
        };
        spec.validate()?;
        Ok(spec)
    }

    /// Loads and validates a [`ChainSpec`] from a TOML file on disk.
    pub fn from_toml_file(path: impl AsRef<Path>) -> Result<Self, SpecError> {
        let raw = fs::read_to_string(path)?;
        Self::from_toml_str(&raw)
    }

    /// Returns `true` iff `key_type` (`"K1"`, `"R1"`, `"WA"`, `"BLS"`, `"EM"`, `"ED"`) is
    /// enabled under [`ForkExtensions::key_types`].
    #[must_use]
    pub fn supports_key_type(&self, key_type: &str) -> bool {
        self.extensions.supports_key_type(key_type)
    }

    /// Validates consensus-critical core spec invariants.
    pub fn validate(&self) -> Result<(), SpecError> {
        if self.network.name.trim().is_empty() {
            return Err(SpecError::EmptyField {
                field: "network.name",
            });
        }
        if self.network.chain_id.is_zero() {
            return Err(SpecError::ZeroChainId);
        }
        self.timing.validate()?;
        self.extensions.profile.validate()?;
        if self.identity.system_account.is_empty() {
            return Err(SpecError::EmptySystemAccount);
        }
        if self.identity.system_account_prefix.trim().is_empty() {
            return Err(SpecError::EmptyField {
                field: "identity.system_account_prefix",
            });
        }
        let expected_prefix = format!("{}.", self.identity.system_account);
        if self.identity.system_account_prefix != expected_prefix {
            return Err(SpecError::ConflictingIdentity {
                reason: format!(
                    "system_account_prefix '{}' must equal '{expected_prefix}'",
                    self.identity.system_account_prefix
                ),
            });
        }
        if self.extensions.profile.is_spring() {
            if self.identity.system_account.to_string() != "eosio"
                || self.identity.system_account_prefix != "eosio."
            {
                return Err(SpecError::ConflictingIdentity {
                    reason: format!(
                        "profile '{}' requires system_account='eosio' and system_account_prefix='eosio.', got '{}' / '{}'",
                        self.extensions.profile,
                        self.identity.system_account,
                        self.identity.system_account_prefix
                    ),
                });
            }
            if !self.extensions.profile_extensions.is_empty() {
                return Err(SpecError::UnclaimedExtensions {
                    profile: self.extensions.profile.as_str().to_owned(),
                    keys: self.extensions.profile_extensions.keys().cloned().collect(),
                });
            }
        }
        for suffix in ["prods", "null", "any", "code", "roa"] {
            self.identity.derived_system_name(suffix)?;
        }
        if self.identity.default_key_prefix.trim().is_empty() {
            return Err(SpecError::EmptyField {
                field: "identity.default_key_prefix",
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_inline_chain_spec() {
        let toml_src = r#"
            [network]
            name = "alcor-testnet"
            chain_id = "a23b0ec475262075fa3b99a38614e243c00275f777fce93e2d70a4f8d367e3fb"

            [timing]
            block_interval_ms = 200
            epoch_ms = 1735689600000
            blocks_per_round = 30

            [identity]
            system_account = "eosio"
            system_account_prefix = "eosio."
            default_key_prefix = "EOS"

            [extensions]
            key_types = ["K1", "R1", "WA", "EM", "ED"]
            custom_intrinsics = []
            custom_features = ["em_ed_keys", "priority_actions"]
        "#;
        let spec = ChainSpec::from_toml_str(toml_src).expect("valid spec");
        assert_eq!(spec.network.name, "alcor-testnet");
        assert_eq!(spec.timing.block_interval_ms, 200);
        assert_eq!(spec.timing.blocks_per_round, 30);
        assert_eq!(spec.identity.system_account.to_string(), "eosio");
        assert_eq!(spec.extensions.key_types.len(), 5);
    }

    fn spec_with_extensions(extensions: &str) -> Result<ChainSpec, SpecError> {
        ChainSpec::from_toml_str(&format!(
            r#"
            [network]
            name = "t"
            chain_id = "a23b0ec475262075fa3b99a38614e243c00275f777fce93e2d70a4f8d367e3fb"

            [timing]
            block_interval_ms = 500
            epoch_ms = 946684800000
            blocks_per_round = 12

            [identity]
            system_account = "eosio"
            system_account_prefix = "eosio."
            default_key_prefix = "EOS"

            [extensions]
            {extensions}
            "#
        ))
    }

    #[test]
    fn bls_count_size_check_defaults_to_checked_u64() {
        let spec = spec_with_extensions("").expect("valid spec");
        assert_eq!(
            spec.extensions.bls_count_size_check,
            BlsCountSizeCheck::CheckedU64
        );
        assert_eq!(
            ForkExtensions::default().bls_count_size_check,
            BlsCountSizeCheck::CheckedU64
        );
    }

    #[test]
    fn bls_count_size_check_is_read_from_the_spec() {
        let wrapping =
            spec_with_extensions(r#"bls_count_size_check = "wrapping_u32""#).expect("valid spec");
        assert_eq!(
            wrapping.extensions.bls_count_size_check,
            BlsCountSizeCheck::WrappingU32
        );
        // A typed key, not a profile extension: the Spring profile refuses those.
        assert!(wrapping.extensions.profile_extensions.is_empty());

        let checked =
            spec_with_extensions(r#"bls_count_size_check = "checked_u64""#).expect("valid spec");
        assert_eq!(
            checked.extensions.bls_count_size_check,
            BlsCountSizeCheck::CheckedU64
        );
    }

    #[test]
    fn bls_count_size_check_refuses_an_unknown_value() {
        for bad in [
            r#"bls_count_size_check = "wrapping""#,
            r#"bls_count_size_check = "WRAPPING_U32""#,
            r#"bls_count_size_check = """#,
            "bls_count_size_check = 32",
            "bls_count_size_check = true",
        ] {
            assert!(spec_with_extensions(bad).is_err(), "accepted: {bad}");
        }
    }

    #[test]
    fn bls_count_size_check_is_written_only_when_it_is_not_the_default() {
        let checked = spec_with_extensions("").expect("valid spec");
        let text = toml::to_string(&checked).expect("serialize");
        assert!(!text.contains("bls_count_size_check"), "{text}");

        let wrapping =
            spec_with_extensions(r#"bls_count_size_check = "wrapping_u32""#).expect("valid spec");
        let text = toml::to_string(&wrapping).expect("serialize");
        assert!(
            text.contains(r#"bls_count_size_check = "wrapping_u32""#),
            "{text}"
        );
        assert_eq!(
            ChainSpec::from_toml_str(&text).expect("round trip"),
            wrapping
        );
    }

    #[test]
    fn default_fork_extensions_exclude_pq_keys_until_explicitly_listed() {
        let default_ext = ForkExtensions::default();
        assert!(default_ext.supports_key_type("K1"));
        assert!(default_ext.supports_key_type("R1"));
        assert!(default_ext.supports_key_type("WA"));
        assert!(default_ext.supports_key_type("WEBAUTHN"));
        assert!(default_ext.supports_key_type("BLS"));
        assert!(!default_ext.supports_key_type("EM"));
        assert!(!default_ext.supports_key_type("ED"));
        assert!(!default_ext.supports_key_type("MLDSA"));
        assert!(!default_ext.supports_key_type("ML-DSA-87"));
        assert!(!default_ext.supports_key_type("LMS"));
        assert!(!default_ext.supports_key_type("HSS"));

        let pq_ext = ForkExtensions {
            key_types: vec![
                "K1".into(),
                "R1".into(),
                "WA".into(),
                "BLS".into(),
                "MLDSA".into(),
                "LMS".into(),
            ],
            ..ForkExtensions::default()
        };
        assert!(pq_ext.supports_key_type("MLDSA"));
        assert!(pq_ext.supports_key_type("ML-DSA-87"));
        assert!(pq_ext.supports_key_type("ml-dsa-87"));
        assert!(pq_ext.supports_key_type("LMS"));
        assert!(pq_ext.supports_key_type("HSS"));
        assert!(pq_ext.supports_key_type("hss"));
        assert!(!pq_ext.supports_key_type("EM"));
        assert!(!pq_ext.supports_key_type("ED"));

        // Reverse alias direction: spec lists canonical NIST/IETF names directly.
        let alias_ext = ForkExtensions {
            key_types: vec!["ML-DSA-87".into(), "HSS".into()],
            ..ForkExtensions::default()
        };
        assert!(alias_ext.supports_key_type("MLDSA"));
        assert!(alias_ext.supports_key_type("ML-DSA-87"));
        assert!(alias_ext.supports_key_type("LMS"));
        assert!(alias_ext.supports_key_type("HSS"));
        assert!(!alias_ext.supports_key_type("K1"));
    }
}
