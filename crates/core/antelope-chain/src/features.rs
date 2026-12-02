//! Spring's 23 builtin protocol features and ordered [`FeatureSet`] activation state.
//!
//! Mirrors `libraries/chain/include/eosio/chain/protocol_feature_manager.hpp` and
//! `libraries/chain/protocol_feature_manager.cpp` from `AntelopeIO/spring` (`e6a99f68b`, MIT).
//! Notice IDs `14` and `15` are reserved, and `500_000` is reserved for private forks
//! (e.g., Wire Network).

use std::collections::{BTreeMap, BTreeSet};

use antelope_primitives::Checksum256;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// First feature ID reserved for private/downstream chain forks in Spring (`protocol_feature_manager.hpp:42`).
pub const RESERVED_PRIVATE_FORK_FEATURE_ID: u32 = 500_000;

/// Error returned when activating a [`ProtocolFeature`] in a [`FeatureSet`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FeatureError {
    /// Required builtin dependency has not been activated yet.
    #[error("cannot activate {feature:?}: missing required dependency {dependency:?}")]
    MissingDependency {
        /// Feature whose activation was requested.
        feature: ProtocolFeature,
        /// Unsatisfied builtin dependency.
        dependency: ProtocolFeature,
    },
    /// Feature was already activated at an earlier or identical block height.
    #[error("protocol feature {feature:?} is already activated at block {activation_block}")]
    AlreadyActivated {
        /// Duplicate feature.
        feature: ProtocolFeature,
        /// Existing activation block number.
        activation_block: u32,
    },
}

/// Exhaustive enumeration of all 23 builtin protocol features in `AntelopeIO/spring` `main` (`e6a99f68b`).
///
/// Discriminant values match `eosio::chain::builtin_protocol_feature_t` verbatim because
/// they enter the consensus protocol feature digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u32)]
pub enum ProtocolFeature {
    /// `PREACTIVATE_FEATURE` (ID 0).
    PreactivateFeature = 0,
    /// `ONLY_LINK_TO_EXISTING_PERMISSION` (ID 1).
    OnlyLinkToExistingPermission = 1,
    /// `REPLACE_DEFERRED` (ID 2).
    ReplaceDeferred = 2,
    /// `NO_DUPLICATE_DEFERRED_ID` (ID 3; depends on `ReplaceDeferred`).
    NoDuplicateDeferredId = 3,
    /// `FIX_LINKAUTH_RESTRICTION` (ID 4).
    FixLinkauthRestriction = 4,
    /// `DISALLOW_EMPTY_PRODUCER_SCHEDULE` (ID 5).
    DisallowEmptyProducerSchedule = 5,
    /// `RESTRICT_ACTION_TO_SELF` (ID 6).
    RestrictActionToSelf = 6,
    /// `ONLY_BILL_FIRST_AUTHORIZER` (ID 7).
    OnlyBillFirstAuthorizer = 7,
    /// `FORWARD_SETCODE` (ID 8).
    ForwardSetcode = 8,
    /// `GET_SENDER` (ID 9).
    GetSender = 9,
    /// `RAM_RESTRICTIONS` (ID 10).
    RamRestrictions = 10,
    /// `WEBAUTHN_KEY` (ID 11).
    WebauthnKey = 11,
    /// `WTMSIG_BLOCK_SIGNATURES` (ID 12).
    WtmsigBlockSignatures = 12,
    /// `ACTION_RETURN_VALUE` (ID 13).
    ActionReturnValue = 13,
    // IDs 14 and 15 are reserved in Spring.
    /// `BLOCKCHAIN_PARAMETERS` (ID 16).
    BlockchainParameters = 16,
    /// `GET_CODE_HASH` (ID 17).
    GetCodeHash = 17,
    /// `CONFIGURABLE_WASM_LIMITS2` (ID 18).
    ConfigurableWasmLimits = 18,
    /// `CRYPTO_PRIMITIVES` (ID 19).
    CryptoPrimitives = 19,
    /// `GET_BLOCK_NUM` (ID 20).
    GetBlockNum = 20,
    /// `BLS_PRIMITIVES2` (ID 21).
    BlsPrimitives = 21,
    /// `DISABLE_DEFERRED_TRXS_STAGE_1` (ID 22).
    DisableDeferredTrxsStage1 = 22,
    /// `DISABLE_DEFERRED_TRXS_STAGE_2` (ID 23; depends on `DisableDeferredTrxsStage1`).
    DisableDeferredTrxsStage2 = 23,
    /// `SAVANNA` (ID 24; depends on all 21 prior features `1..=13` and `16..=23`).
    Savanna = 24,
}

/// The 21 builtin features required as direct dependencies of `SAVANNA` (`protocol_feature_manager.cpp:343-364`).
const SAVANNA_DEPS: [ProtocolFeature; 21] = [
    ProtocolFeature::OnlyLinkToExistingPermission,
    ProtocolFeature::ReplaceDeferred,
    ProtocolFeature::NoDuplicateDeferredId,
    ProtocolFeature::FixLinkauthRestriction,
    ProtocolFeature::DisallowEmptyProducerSchedule,
    ProtocolFeature::RestrictActionToSelf,
    ProtocolFeature::OnlyBillFirstAuthorizer,
    ProtocolFeature::ForwardSetcode,
    ProtocolFeature::GetSender,
    ProtocolFeature::RamRestrictions,
    ProtocolFeature::WebauthnKey,
    ProtocolFeature::WtmsigBlockSignatures,
    ProtocolFeature::ActionReturnValue,
    ProtocolFeature::BlockchainParameters,
    ProtocolFeature::GetCodeHash,
    ProtocolFeature::ConfigurableWasmLimits,
    ProtocolFeature::CryptoPrimitives,
    ProtocolFeature::GetBlockNum,
    ProtocolFeature::BlsPrimitives,
    ProtocolFeature::DisableDeferredTrxsStage1,
    ProtocolFeature::DisableDeferredTrxsStage2,
];

impl ProtocolFeature {
    /// All 23 builtin Spring protocol features in ascending numeric ID order.
    pub const ALL: [Self; 23] = [
        Self::PreactivateFeature,
        Self::OnlyLinkToExistingPermission,
        Self::ReplaceDeferred,
        Self::NoDuplicateDeferredId,
        Self::FixLinkauthRestriction,
        Self::DisallowEmptyProducerSchedule,
        Self::RestrictActionToSelf,
        Self::OnlyBillFirstAuthorizer,
        Self::ForwardSetcode,
        Self::GetSender,
        Self::RamRestrictions,
        Self::WebauthnKey,
        Self::WtmsigBlockSignatures,
        Self::ActionReturnValue,
        Self::BlockchainParameters,
        Self::GetCodeHash,
        Self::ConfigurableWasmLimits,
        Self::CryptoPrimitives,
        Self::GetBlockNum,
        Self::BlsPrimitives,
        Self::DisableDeferredTrxsStage1,
        Self::DisableDeferredTrxsStage2,
        Self::Savanna,
    ];

    /// Returns the consensus wire numeric discriminant (`builtin_protocol_feature_t`).
    #[must_use]
    pub const fn id(self) -> u32 {
        self as u32
    }

    /// Returns the exact uppercase Spring codename string (`protocol_feature_manager.cpp`).
    #[must_use]
    pub const fn codename(self) -> &'static str {
        match self {
            Self::PreactivateFeature => "PREACTIVATE_FEATURE",
            Self::OnlyLinkToExistingPermission => "ONLY_LINK_TO_EXISTING_PERMISSION",
            Self::ReplaceDeferred => "REPLACE_DEFERRED",
            Self::NoDuplicateDeferredId => "NO_DUPLICATE_DEFERRED_ID",
            Self::FixLinkauthRestriction => "FIX_LINKAUTH_RESTRICTION",
            Self::DisallowEmptyProducerSchedule => "DISALLOW_EMPTY_PRODUCER_SCHEDULE",
            Self::RestrictActionToSelf => "RESTRICT_ACTION_TO_SELF",
            Self::OnlyBillFirstAuthorizer => "ONLY_BILL_FIRST_AUTHORIZER",
            Self::ForwardSetcode => "FORWARD_SETCODE",
            Self::GetSender => "GET_SENDER",
            Self::RamRestrictions => "RAM_RESTRICTIONS",
            Self::WebauthnKey => "WEBAUTHN_KEY",
            Self::WtmsigBlockSignatures => "WTMSIG_BLOCK_SIGNATURES",
            Self::ActionReturnValue => "ACTION_RETURN_VALUE",
            Self::BlockchainParameters => "BLOCKCHAIN_PARAMETERS",
            Self::GetCodeHash => "GET_CODE_HASH",
            Self::ConfigurableWasmLimits => "CONFIGURABLE_WASM_LIMITS2",
            Self::CryptoPrimitives => "CRYPTO_PRIMITIVES",
            Self::GetBlockNum => "GET_BLOCK_NUM",
            Self::BlsPrimitives => "BLS_PRIMITIVES2",
            Self::DisableDeferredTrxsStage1 => "DISABLE_DEFERRED_TRXS_STAGE_1",
            Self::DisableDeferredTrxsStage2 => "DISABLE_DEFERRED_TRXS_STAGE_2",
            Self::Savanna => "SAVANNA",
        }
    }

    /// Parses a Spring protocol-feature codename into a [`ProtocolFeature`].
    #[must_use]
    pub fn from_codename(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|f| f.codename() == name)
    }

    /// Looks up a builtin feature by its numeric discriminant, returning `None` for
    /// reserved IDs (`14`, `15`) or unknown values.
    #[must_use]
    pub fn from_id(id: u32) -> Option<Self> {
        Self::ALL.iter().copied().find(|f| f.id() == id)
    }

    /// Returns the direct builtin dependencies enforced before activating `self`.
    #[must_use]
    pub const fn dependencies(self) -> &'static [Self] {
        match self {
            Self::NoDuplicateDeferredId => &[Self::ReplaceDeferred],
            Self::DisableDeferredTrxsStage2 => &[Self::DisableDeferredTrxsStage1],
            Self::Savanna => &SAVANNA_DEPS,
            _ => &[],
        }
    }
}

/// Active protocol feature set for a chain state at a given block height.
///
/// Code queries `FeatureSet` explicitly rather than using compile-time feature flags.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FeatureSet {
    activated: BTreeMap<ProtocolFeature, u32>,
    activated_digests: BTreeSet<Checksum256>,
    custom_features: BTreeSet<String>,
}

impl FeatureSet {
    /// Creates an empty feature set (pre-activation genesis state).
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Creates a post-Savanna feature set with all 23 builtin Spring features active
    /// as of `activation_block` (the standard baseline for v8 snapshot-forward replay).
    #[must_use]
    pub fn all_savanna_active(activation_block: u32) -> Self {
        let mut set = Self::empty();
        for feature in ProtocolFeature::ALL {
            set.activated.insert(feature, activation_block);
        }
        set
    }

    /// Activates `feature` at `block_num` after verifying all builtin dependencies are active.
    pub fn activate(
        &mut self,
        feature: ProtocolFeature,
        block_num: u32,
    ) -> Result<(), FeatureError> {
        if let Some(&existing) = self.activated.get(&feature) {
            return Err(FeatureError::AlreadyActivated {
                feature,
                activation_block: existing,
            });
        }
        for &dep in feature.dependencies() {
            if !self.is_activated(dep) {
                return Err(FeatureError::MissingDependency {
                    feature,
                    dependency: dep,
                });
            }
        }
        self.activated.insert(feature, block_num);
        Ok(())
    }

    /// Registers a chain-specific fork feature (from `ChainSpec::extensions.custom_features`).
    pub fn enable_custom_feature(&mut self, name: impl Into<String>) {
        self.custom_features.insert(name.into());
    }

    /// Returns `true` if `feature` is currently activated.
    #[must_use]
    pub fn is_activated(&self, feature: ProtocolFeature) -> bool {
        self.activated.contains_key(&feature)
    }

    /// Returns the block height at which `feature` was activated, if any.
    #[must_use]
    pub fn activation_block(&self, feature: ProtocolFeature) -> Option<u32> {
        self.activated.get(&feature).copied()
    }

    /// Returns `true` if a fork-specific custom feature name is enabled.
    #[must_use]
    pub fn has_custom_feature(&self, name: &str) -> bool {
        self.custom_features.contains(name)
    }

    /// Records an activated raw 32-byte protocol feature digest (from `block_state` /
    /// `protocol_state_object`).
    pub fn activate_digest(&mut self, digest: Checksum256) {
        self.activated_digests.insert(digest);
    }

    /// Returns `true` if `digest` is present in the activated protocol feature digest set.
    #[must_use]
    pub fn is_digest_activated(&self, digest: &Checksum256) -> bool {
        self.activated_digests.contains(digest)
    }

    /// Returns the number of activated builtin protocol features.
    #[must_use]
    pub fn activated_count(&self) -> usize {
        self.activated.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spring_has_exact_23_builtin_features_with_reserved_14_15() {
        assert_eq!(ProtocolFeature::ALL.len(), 23);
        assert_eq!(ProtocolFeature::from_id(14), None);
        assert_eq!(ProtocolFeature::from_id(15), None);
        assert_eq!(
            ProtocolFeature::from_codename("CONFIGURABLE_WASM_LIMITS2"),
            Some(ProtocolFeature::ConfigurableWasmLimits)
        );
        assert_eq!(
            ProtocolFeature::from_codename("BLS_PRIMITIVES2"),
            Some(ProtocolFeature::BlsPrimitives)
        );
        assert_eq!(
            ProtocolFeature::Savanna.dependencies().len(),
            21,
            "SAVANNA must depend on all 21 prior non-preactivate features"
        );
        for f in ProtocolFeature::ALL {
            assert_eq!(ProtocolFeature::from_id(f.id()), Some(f));
            assert_eq!(ProtocolFeature::from_codename(f.codename()), Some(f));
        }
    }

    #[test]
    fn feature_set_enforces_dependency_order() {
        let mut fs = FeatureSet::empty();
        assert_eq!(
            fs.activate(ProtocolFeature::NoDuplicateDeferredId, 10),
            Err(FeatureError::MissingDependency {
                feature: ProtocolFeature::NoDuplicateDeferredId,
                dependency: ProtocolFeature::ReplaceDeferred,
            })
        );
        assert_eq!(
            fs.activate(ProtocolFeature::Savanna, 10),
            Err(FeatureError::MissingDependency {
                feature: ProtocolFeature::Savanna,
                dependency: ProtocolFeature::OnlyLinkToExistingPermission,
            })
        );

        // Activating all 23 features in ascending ID order succeeds cleanly.
        for (idx, feature) in ProtocolFeature::ALL.into_iter().enumerate() {
            fs.activate(feature, (idx as u32) + 1)
                .expect("ordered activation");
        }
        assert_eq!(fs.activated_count(), 23);
        assert!(fs.is_activated(ProtocolFeature::Savanna));
        assert_eq!(fs.activation_block(ProtocolFeature::Savanna), Some(23));
    }

    #[test]
    fn all_savanna_active_baseline_and_custom_extensions() {
        let mut fs = FeatureSet::all_savanna_active(500_000_000);
        assert_eq!(fs.activated_count(), 23);
        assert!(fs.is_activated(ProtocolFeature::Savanna));

        fs.enable_custom_feature("priority_actions");
        assert!(fs.has_custom_feature("priority_actions"));
        assert!(!fs.has_custom_feature("unknown_ext"));
    }
}
