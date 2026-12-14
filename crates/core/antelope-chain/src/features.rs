//! Spring's 23 builtin protocol features and ordered [`FeatureSet`] activation state.
//!
//! Mirrors `libraries/chain/include/eosio/chain/protocol_feature_manager.hpp` and
//! `libraries/chain/protocol_feature_manager.cpp` from `AntelopeIO/spring` (`e6a99f68b`, MIT).
//! Notice IDs `14` and `15` are reserved, and `500_000` is reserved for private forks
//! (e.g., Wire Network).

use std::collections::{BTreeMap, BTreeSet};

use antelope_primitives::{ChainSpec, Checksum256, FcSha256Writer, ProtocolProfile};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// First feature ID reserved for private/downstream chain forks in Spring (`protocol_feature_manager.hpp:42`).
pub const RESERVED_PRIVATE_FORK_FEATURE_ID: u32 = 500_000;

/// Alcor Chain (`alcor-chain` Spring C++) private-fork protocol feature ID for `MLDSA_VERIFY`
/// (`builtin_protocol_feature_t::mldsa_verify = 500001`).
pub const ALCOR_MLDSA_VERIFY_FEATURE_ID: u32 = RESERVED_PRIVATE_FORK_FEATURE_ID + 1;

/// Opt-in registration of the private ModernCryptoV2 protocol feature.
/// This alone does not activate the intrinsics.
pub const MODERN_CRYPTO_V2_CUSTOM_FEATURE: &str = "modern_crypto_v2";

/// `ChainSpec::extensions.custom_features` gate enabling Alcor's `MLDSA_VERIFY` protocol feature.
pub const ALCOR_MLDSA_VERIFY_CUSTOM_FEATURE: &str = "alcor_mldsa_verify";

/// SHA-256 of the exact `MLDSA_VERIFY` builtin protocol feature description in `alcor-chain`.
pub const ALCOR_MLDSA_VERIFY_DESCRIPTION_DIGEST_HEX: &str =
    "ec71ac7a128e4b677e8b0c71c770833c1849bed0c7619738eb96afd39fbe82a6";

/// Computes the exact Alcor Chain `MLDSA_VERIFY` protocol feature digest
/// (`322e3f07e8951a5508ced293aa585632bee482a423c26c2ac00cf8d846e896be`), matching Spring C++
/// `builtin_protocol_feature::digest()` (`protocol_feature_manager.cpp:460-468`):
/// `SHA-256(u32_le(0) || description_digest || varuint32(0) || u32_le(500001))`.
#[must_use]
pub fn alcor_mldsa_verify_feature_digest() -> Checksum256 {
    let desc: Checksum256 = ALCOR_MLDSA_VERIFY_DESCRIPTION_DIGEST_HEX
        .parse()
        .expect("valid ALCOR_MLDSA_VERIFY description digest hex");
    let mut h = FcSha256Writer::new();
    h.write_u32(0);
    h.write_raw(desc.as_bytes());
    h.write_varuint32(0);
    h.write_u32(ALCOR_MLDSA_VERIFY_FEATURE_ID);
    h.finalize()
}

/// Spring `protocol_feature_set::recognized_t` (`protocol_feature_manager.cpp:508-522`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FeatureRecognitionStatus {
    /// Feature digest is recognized, enabled, and its earliest activation time has passed.
    Ready,
    /// Feature digest is not in the recognized protocol feature set.
    Unrecognized,
    /// Feature digest is recognized but subjectively disabled.
    Disabled,
    /// Feature digest is recognized and enabled, but `pending_block_time < earliest_allowed_activation_time`.
    TooEarly,
}

/// Error returned when validating, preactivating, or activating a [`ProtocolFeature`] in a [`FeatureSet`].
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
    /// Protocol feature digest is unrecognized (`controller.cpp:5266-5274`).
    #[error("protocol feature with digest '{0}' is unrecognized")]
    Unrecognized(Checksum256),
    /// Protocol feature digest is subjectively disabled (`controller.cpp:5275-5283`).
    #[error("protocol feature with digest '{0}' is disabled")]
    Disabled(Checksum256),
    /// Current pending block timestamp precedes `earliest_allowed_activation_time` (`controller.cpp:5284-5292`).
    #[error(
        "{now_us} is too early for the earliest allowed activation time ({earliest_time_us}) of the protocol feature with digest '{digest}'"
    )]
    TooEarly {
        /// Feature digest.
        digest: Checksum256,
        /// Pending block timestamp in microseconds.
        now_us: i64,
        /// Earliest allowed activation timestamp in microseconds.
        earliest_time_us: i64,
    },
    /// Protocol feature digest is already activated (`controller.cpp:5325-5329`).
    #[error("protocol feature with digest '{0}' is already activated")]
    DigestAlreadyActivated(Checksum256),
    /// Protocol feature digest is already pre-activated (`controller.cpp:5333-5340`).
    #[error("protocol feature with digest '{0}' is already pre-activated")]
    AlreadyPreactivated(Checksum256),
    /// Required prerequisite digest has neither been activated nor pre-activated (`controller.cpp:5351-5355`).
    #[error(
        "not all dependencies of protocol feature with digest '{digest}' have been activated or pre-activated (missing '{dependency}')"
    )]
    MissingDigestDependency {
        /// Feature being preactivated.
        digest: Checksum256,
        /// Unsatisfied dependency digest.
        dependency: Checksum256,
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
    /// `PQ_SIGNATURES` (ID `500_001`; CNSA 2.0 `ML-DSA-87` / `LMS` tx & block signatures +
    /// WASM `mldsa_verify`/`lms_verify` intrinsics; strictly gated by `ChainSpec.extensions.custom_features`).
    PqSignatures = RESERVED_PRIVATE_FORK_FEATURE_ID + 1,
    /// `PQ_SAVANNA_FINALITY` (ID `500_002`; post-quantum Savanna `PqQc` & BLS->PQ dual-policy
    /// hot-swap finality; strictly gated by `ChainSpec.extensions.custom_features`).
    PqSavannaFinality = RESERVED_PRIVATE_FORK_FEATURE_ID + 2,
    /// Private fork curve and batch-verification extension. Never part of Spring ALL.
    ModernCryptoV2 = RESERVED_PRIVATE_FORK_FEATURE_ID + 3,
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

    /// Post-quantum CNSA 2.0 protocol feature extensions (private-fork ID range `500_001..=500_002`).
    ///
    /// Strictly excluded from [`Self::ALL`] and [`FeatureSet::all_savanna_active`]; recognized
    /// and activatable ONLY when enabled via `ChainSpec::extensions.custom_features`.
    pub const PQ_FEATURES: [Self; 2] = [Self::PqSignatures, Self::PqSavannaFinality];

    /// Returns `true` iff this feature is a post-quantum extension strictly gated by `ChainSpec`.
    #[must_use]
    pub const fn is_pq_extension(self) -> bool {
        matches!(self, Self::PqSignatures | Self::PqSavannaFinality)
    }

    /// Returns the `ChainSpec::extensions.custom_features` gate name required for this feature,
    /// or `None` for standard Spring builtin features.
    #[must_use]
    pub const fn custom_feature_gate(self) -> Option<&'static str> {
        match self {
            Self::PqSignatures => Some("pq_signatures"),
            Self::PqSavannaFinality => Some("pq_savanna_finality"),
            Self::ModernCryptoV2 => Some(MODERN_CRYPTO_V2_CUSTOM_FEATURE),
            _ => None,
        }
    }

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
            Self::PqSignatures => "PQ_SIGNATURES",
            Self::PqSavannaFinality => "PQ_SAVANNA_FINALITY",
            Self::ModernCryptoV2 => "MODERN_CRYPTO_V2",
        }
    }

    fn known_features() -> impl Iterator<Item = Self> {
        Self::ALL
            .into_iter()
            .chain(Self::PQ_FEATURES)
            .chain([Self::ModernCryptoV2])
    }

    /// Parses a Spring or private-extension protocol-feature codename into a [`ProtocolFeature`].
    #[must_use]
    pub fn from_codename(name: &str) -> Option<Self> {
        Self::known_features().find(|f| f.codename() == name)
    }

    /// Looks up a builtin or private-extension feature by its numeric discriminant, returning `None`
    /// for reserved IDs (`14`, `15`) or unknown values.
    #[must_use]
    pub fn from_id(id: u32) -> Option<Self> {
        Self::known_features().find(|f| f.id() == id)
    }

    /// Returns the direct builtin dependencies enforced before activating `self`.
    #[must_use]
    pub const fn dependencies(self) -> &'static [Self] {
        match self {
            Self::NoDuplicateDeferredId => &[Self::ReplaceDeferred],
            Self::DisableDeferredTrxsStage2 => &[Self::DisableDeferredTrxsStage1],
            Self::Savanna => &SAVANNA_DEPS,
            Self::PqSignatures => &[Self::Savanna],
            Self::PqSavannaFinality => &[Self::Savanna, Self::PqSignatures],
            _ => &[],
        }
    }

    /// Spring WASM imports added when this builtin activates (zero if none).
    #[must_use]
    pub const fn wasm_mask_bit(self) -> u32 {
        use antelope_wasm_frontend::{
            FEAT_ACTION_RETURN_VALUE, FEAT_BLOCKCHAIN_PARAMETERS, FEAT_BLS_PRIMITIVES,
            FEAT_CONFIGURABLE_WASM_LIMITS, FEAT_CRYPTO_PRIMITIVES, FEAT_GET_BLOCK_NUM,
            FEAT_GET_CODE_HASH, FEAT_GET_SENDER, FEAT_PREACTIVATE, FEAT_SAVANNA,
            FEAT_WTMSIG_BLOCK_SIGNATURES,
        };
        match self {
            Self::PreactivateFeature => FEAT_PREACTIVATE,
            Self::GetSender => FEAT_GET_SENDER,
            Self::WtmsigBlockSignatures => FEAT_WTMSIG_BLOCK_SIGNATURES,
            Self::ActionReturnValue => FEAT_ACTION_RETURN_VALUE,
            Self::ConfigurableWasmLimits => FEAT_CONFIGURABLE_WASM_LIMITS,
            Self::BlockchainParameters => FEAT_BLOCKCHAIN_PARAMETERS,
            Self::GetCodeHash => FEAT_GET_CODE_HASH,
            Self::GetBlockNum => FEAT_GET_BLOCK_NUM,
            Self::CryptoPrimitives => FEAT_CRYPTO_PRIMITIVES,
            Self::BlsPrimitives => FEAT_BLS_PRIMITIVES,
            Self::Savanna => FEAT_SAVANNA,
            _ => 0,
        }
    }

    /// Returns the exact 32-byte Spring `description_digest` from
    /// `libraries/chain/protocol_feature_manager.cpp:17-366`.
    #[must_use]
    pub fn description_digest(self) -> Checksum256 {
        let hex = match self {
            Self::PreactivateFeature => {
                "64fe7df32e9b86be2b296b3f81dfd527f84e82b98e363bc97e40bc7a83733310"
            }
            Self::OnlyLinkToExistingPermission => {
                "f3c3d91c4603cde2397268bfed4e662465293aab10cd9416db0d442b8cec2949"
            }
            Self::ReplaceDeferred => {
                "9908b3f8413c8474ab2a6be149d3f4f6d0421d37886033f27d4759c47a26d944"
            }
            Self::NoDuplicateDeferredId => {
                "45967387ee92da70171efd9fefd1ca8061b5efe6f124d269cd2468b47f1575a0"
            }
            Self::FixLinkauthRestriction => {
                "a98241c83511dc86c857221b9372b4aa7cea3aaebc567a48604e1d3db3557050"
            }
            Self::DisallowEmptyProducerSchedule => {
                "2853617cec3eabd41881eb48882e6fc5e81a0db917d375057864b3befbe29acd"
            }
            Self::RestrictActionToSelf => {
                "e71b6712188391994c78d8c722c1d42c477cf091e5601b5cf1befd05721a57f3"
            }
            Self::OnlyBillFirstAuthorizer => {
                "2f1f13e291c79da5a2bbad259ed7c1f2d34f697ea460b14b565ac33b063b73e2"
            }
            Self::ForwardSetcode => {
                "898082c59f921d0042e581f00a59d5ceb8be6f1d9c7a45b6f07c0e26eaee0222"
            }
            Self::GetSender => "1eab748b95a2e6f4d7cb42065bdee5566af8efddf01a55a0a8d831b823f8828a",
            Self::RamRestrictions => {
                "1812fdb5096fd854a4958eb9d53b43219d114de0e858ce00255bd46569ad2c68"
            }
            Self::WebauthnKey => "927fdf78c51e77a899f2db938249fb1f8bb38f4e43d9c1f75b190492080cbc34",
            Self::WtmsigBlockSignatures => {
                "ab76031cad7a457f4fd5f5fca97a3f03b8a635278e0416f77dcc91eb99a48e10"
            }
            Self::ActionReturnValue => {
                "69b064c5178e2738e144ed6caa9349a3995370d78db29e494b3126ebd9111966"
            }
            Self::BlockchainParameters => {
                "70787548dcea1a2c52c913a37f74ce99e6caae79110d7ca7b859936a0075b314"
            }
            Self::GetCodeHash => "d2596697fed14a0840013647b99045022ae6a885089f35a7e78da7a43ad76ed4",
            Self::ConfigurableWasmLimits => {
                "8139e99247b87f18ef7eae99f07f00ea3adf39ed53f4d2da3f44e6aa0bfd7c62"
            }
            Self::CryptoPrimitives => {
                "68d6405cb8df3de95bd834ebb408196578500a9f818ff62ccc68f60b932f7d82"
            }
            Self::GetBlockNum => "e5d7992006e628a38c5e6c28dd55ff5e57ea682079bf41fef9b3cced0f46b491",
            Self::BlsPrimitives => {
                "c0cce5bcd8ea19a28d9e12eafda65ebe6d0e0177e280d4f20c7ad66dcd9e011b"
            }
            Self::DisableDeferredTrxsStage1 => {
                "440c3efaaab212c387ce967c574dc813851cf8332d041beb418dfaf55facd5a9"
            }
            Self::DisableDeferredTrxsStage2 => {
                "a857eeb932774c511a40efb30346ec01bfb7796916b54c3c69fe7e5fb70d5cba"
            }
            Self::Savanna => "01a8bebb4922c38293a8909668f7d00ba4a21a455c69719ad7dcc33ea1e631c0",
            // SHA-256("ANTELOPE_MODERN_CRYPTO_V2_PROTOCOL_FEATURE_V1")
            Self::ModernCryptoV2 => {
                "5b2f9e3818b30ba63ab003127763d1735f9629876a11fa71d2f61d9a6ef617aa"
            }
            // SHA-256("ANTELOPE_PQ_SIGNATURES_PROTOCOL_FEATURE_V1")
            Self::PqSignatures => {
                "f23e89463736d2193b4efe4173b90c83c8bd04e71c91cea89a212417dbd8a620"
            }
            // SHA-256("ANTELOPE_PQ_SAVANNA_FINALITY_PROTOCOL_FEATURE_V1")
            Self::PqSavannaFinality => {
                "ea407a9975bcf88a2f09ec55774c79bba744a13ad99095d2f1c872283d6e5c9d"
            }
        };
        hex.parse()
            .expect("hardcoded Spring description_digest is valid hex")
    }

    /// Computes the exact default Spring `builtin_protocol_feature::digest()`
    /// (`protocol_feature_manager.cpp:446-454`):
    /// `SHA-256(u32_le(0) || description_digest || fc::raw::pack(sorted dep_digests) || u32_le(id))`.
    #[must_use]
    pub fn default_digest(self) -> Checksum256 {
        let mut dep_digests = BTreeSet::new();
        for &dep in self.dependencies() {
            dep_digests.insert(dep.default_digest());
        }
        compute_builtin_feature_digest(&self.description_digest(), &dep_digests, self.id())
    }

    /// Looks up a Spring builtin or private-extension protocol feature by its default `feature_digest`.
    #[must_use]
    pub fn from_default_digest(digest: &Checksum256) -> Option<Self> {
        Self::known_features().find(|f| f.default_digest() == *digest)
    }

    /// Returns `true` iff Spring requires prior `preactivate_feature` before header activation
    /// (`protocol_feature_manager.cpp:28`, `protocol_feature_manager.hpp:55`).
    ///
    /// Only `PREACTIVATE_FEATURE` (`id == 0`) allows header activation without prior preactivation.
    #[must_use]
    pub const fn preactivation_required(self) -> bool {
        !matches!(self, Self::PreactivateFeature)
    }
}

/// Computes the canonical builtin protocol feature digest:
/// `SHA-256(u32_le(0) || description_digest || fc::raw::pack(sorted dep_digests) || u32_le(id))`.
#[must_use]
fn compute_builtin_feature_digest(
    description_digest: &Checksum256,
    dep_digests: &BTreeSet<Checksum256>,
    id: u32,
) -> Checksum256 {
    let mut h = FcSha256Writer::new();
    // `protocol_feature_t::builtin = 0u32` (non-reflected enum -> 4-byte LE).
    h.write_u32(0);
    h.write_raw(description_digest.as_bytes());
    h.write_varuint32(dep_digests.len() as u32);
    for dep_digest in dep_digests {
        h.write_raw(dep_digest.as_bytes());
    }
    // `builtin_protocol_feature_t` (non-reflected enum -> 4-byte LE).
    h.write_u32(id);
    h.finalize()
}

/// Exhaustive enumeration of builtin protocol features in `Wire-Network/wire-sysio`
/// (`libraries/chain/include/sysio/chain/protocol_feature_manager.hpp` and
/// `libraries/chain/protocol_feature_manager.cpp` at `6508c9e8`).
///
/// ID `500_000` (`RESERVED_PRIVATE_FORK_FEATURE_ID`) is reserved, not a third builtin;
/// future Wire fork feature IDs start at `500_001`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u32)]
pub enum WireProtocolFeature {
    /// `RESERVED_FIRST_PROTOCOL_FEATURE` (ID 0; prior preactivation optional).
    ReservedFirstProtocolFeature = 0,
    /// `RESERVED_SECOND_PROTOCOL_FEATURE` (ID 1; prior preactivation required).
    ReservedSecondProtocolFeature = 1,
}

impl WireProtocolFeature {
    /// All builtin Wire protocol features in ascending numeric ID order.
    pub const ALL: [Self; 2] = [
        Self::ReservedFirstProtocolFeature,
        Self::ReservedSecondProtocolFeature,
    ];

    /// Returns the consensus wire numeric discriminant (`sysio::chain::builtin_protocol_feature_t`).
    #[must_use]
    pub const fn id(self) -> u32 {
        self as u32
    }

    /// Returns the exact uppercase Wire codename string (`protocol_feature_manager.cpp`).
    #[must_use]
    pub const fn codename(self) -> &'static str {
        match self {
            Self::ReservedFirstProtocolFeature => "RESERVED_FIRST_PROTOCOL_FEATURE",
            Self::ReservedSecondProtocolFeature => "RESERVED_SECOND_PROTOCOL_FEATURE",
        }
    }

    /// Parses a Wire protocol-feature codename into a [`WireProtocolFeature`].
    #[must_use]
    pub fn from_codename(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.codename() == name)
    }

    /// Looks up a Wire builtin feature by its numeric discriminant, returning `None`
    /// for reserved ID `500_000` or any unknown ID.
    #[must_use]
    pub fn from_id(id: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.id() == id)
    }

    /// Returns the direct builtin dependencies enforced before activating `self`.
    #[must_use]
    pub const fn dependencies(self) -> &'static [Self] {
        &[]
    }

    /// Returns the exact 32-byte Wire `description_digest` from
    /// `Wire-Network/wire-sysio` `libraries/chain/protocol_feature_manager.cpp:14-42`.
    #[must_use]
    pub fn description_digest(self) -> Checksum256 {
        let hex = match self {
            Self::ReservedFirstProtocolFeature => {
                "7fed1e357f6973b66ea0e582ca0c1a69b3ce08e7e5780af010935007ac89e4e3"
            }
            Self::ReservedSecondProtocolFeature => {
                "0c27fcedb5c663edaf95ade037820deb8d04a1a0b828edba1de58c06f380b3d5"
            }
        };
        hex.parse()
            .expect("hardcoded Wire description_digest is valid hex")
    }

    /// Computes the exact default Wire `builtin_protocol_feature::digest()`
    /// (`protocol_feature_manager.cpp:122-130`):
    /// `SHA-256(u32_le(0) || description_digest || 00 || u32_le(id))`.
    #[must_use]
    pub fn default_digest(self) -> Checksum256 {
        let mut dep_digests = BTreeSet::new();
        for &dep in self.dependencies() {
            dep_digests.insert(dep.default_digest());
        }
        compute_builtin_feature_digest(&self.description_digest(), &dep_digests, self.id())
    }

    /// Looks up a Wire builtin protocol feature by its default `feature_digest`.
    #[must_use]
    pub fn from_default_digest(digest: &Checksum256) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|f| f.default_digest() == *digest)
    }

    /// Returns `true` iff Wire requires prior `preactivate_feature` before header activation.
    ///
    /// `RESERVED_FIRST_PROTOCOL_FEATURE` (`id == 0`) allows header activation without prior
    /// preactivation; `RESERVED_SECOND_PROTOCOL_FEATURE` (`id == 1`) requires preactivation.
    #[must_use]
    pub const fn preactivation_required(self) -> bool {
        matches!(self, Self::ReservedSecondProtocolFeature)
    }
}

/// Exhaustive enumeration of all 27 builtin protocol features in Ultra (`ProtocolProfile::UltraV1`).
///
/// - Ordinals `0..=12` match Spring verbatim.
/// - Ordinals `13..=15` and `26` are the 4 Ultra-specific protocol features.
/// - Ordinal `18` is skipped/reserved.
/// - Ordinals `16..=17`, `19..=25`, `27` are the 10 post-ordinal-12 standard Antelope features
///   shifted to Ultra ordinals (producing Ultra-specific consensus feature digests).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u32)]
pub enum UltraProtocolFeature {
    PreactivateFeature = 0,
    OnlyLinkToExistingPermission = 1,
    ReplaceDeferred = 2,
    NoDuplicateDeferredId = 3,
    FixLinkauthRestriction = 4,
    DisallowEmptyProducerSchedule = 5,
    RestrictActionToSelf = 6,
    OnlyBillFirstAuthorizer = 7,
    ForwardSetcode = 8,
    GetSender = 9,
    RamRestrictions = 10,
    WebauthnKey = 11,
    WtmsigBlockSignatures = 12,
    /// Ultra-specific (ordinal 13): idempotently whitelists `eosio_assert_code_name_what_message`.
    AssertCodeNameWhatMessage = 13,
    /// Ultra-specific (ordinal 14): single-stage deferred transaction disabling (`4050000`/`4050001`/`4050002`).
    DisableDeferred = 14,
    /// Ultra-specific (ordinal 15): enables failed-transaction billing (`eosio::billing.cfg`).
    BillFailedTransactions = 15,
    ActionReturnValue = 16,
    BlockchainParameters = 17,
    // Ordinal 18 is reserved/unused on Ultra.
    GetCodeHash = 19,
    ConfigurableWasmLimits = 20,
    CryptoPrimitives = 21,
    GetBlockNum = 22,
    BlsPrimitives = 23,
    DisableDeferredTrxsStage1 = 24,
    DisableDeferredTrxsStage2 = 25,
    /// Ultra-specific (ordinal 26): separates receipt raw CPU/NET from unified power billing.
    SeparateUsageBilling = 26,
    Savanna = 27,
}

/// The 21 standard Antelope prerequisite features required by Ultra's `SAVANNA` (ordinal 27)
/// — excludes the 4 Ultra-specific features (`13`, `14`, `15`, `26`).
const ULTRA_SAVANNA_DEPS: [UltraProtocolFeature; 21] = [
    UltraProtocolFeature::OnlyLinkToExistingPermission,
    UltraProtocolFeature::ReplaceDeferred,
    UltraProtocolFeature::NoDuplicateDeferredId,
    UltraProtocolFeature::FixLinkauthRestriction,
    UltraProtocolFeature::DisallowEmptyProducerSchedule,
    UltraProtocolFeature::RestrictActionToSelf,
    UltraProtocolFeature::OnlyBillFirstAuthorizer,
    UltraProtocolFeature::ForwardSetcode,
    UltraProtocolFeature::GetSender,
    UltraProtocolFeature::RamRestrictions,
    UltraProtocolFeature::WebauthnKey,
    UltraProtocolFeature::WtmsigBlockSignatures,
    UltraProtocolFeature::ActionReturnValue,
    UltraProtocolFeature::BlockchainParameters,
    UltraProtocolFeature::GetCodeHash,
    UltraProtocolFeature::ConfigurableWasmLimits,
    UltraProtocolFeature::CryptoPrimitives,
    UltraProtocolFeature::GetBlockNum,
    UltraProtocolFeature::BlsPrimitives,
    UltraProtocolFeature::DisableDeferredTrxsStage1,
    UltraProtocolFeature::DisableDeferredTrxsStage2,
];

impl UltraProtocolFeature {
    /// All 27 Ultra builtin protocol features in ascending numeric ordinal order.
    pub const ALL: [Self; 27] = [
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
        Self::AssertCodeNameWhatMessage,
        Self::DisableDeferred,
        Self::BillFailedTransactions,
        Self::ActionReturnValue,
        Self::BlockchainParameters,
        Self::GetCodeHash,
        Self::ConfigurableWasmLimits,
        Self::CryptoPrimitives,
        Self::GetBlockNum,
        Self::BlsPrimitives,
        Self::DisableDeferredTrxsStage1,
        Self::DisableDeferredTrxsStage2,
        Self::SeparateUsageBilling,
        Self::Savanna,
    ];

    /// Returns the Ultra consensus numeric ordinal (`0..=17`, `19..=27`; `18` is reserved).
    #[must_use]
    pub const fn id(self) -> u32 {
        self as u32
    }

    /// Returns the exact uppercase codename string for this Ultra protocol feature.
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
            Self::AssertCodeNameWhatMessage => "ASSERT_CODE_NAME_WHAT_MESSAGE",
            Self::DisableDeferred => "DISABLE_DEFERRED",
            Self::BillFailedTransactions => "BILL_FAILED_TRANSACTIONS",
            Self::ActionReturnValue => "ACTION_RETURN_VALUE",
            Self::BlockchainParameters => "BLOCKCHAIN_PARAMETERS",
            Self::GetCodeHash => "GET_CODE_HASH",
            Self::ConfigurableWasmLimits => "CONFIGURABLE_WASM_LIMITS2",
            Self::CryptoPrimitives => "CRYPTO_PRIMITIVES",
            Self::GetBlockNum => "GET_BLOCK_NUM",
            Self::BlsPrimitives => "BLS_PRIMITIVES2",
            Self::DisableDeferredTrxsStage1 => "DISABLE_DEFERRED_TRXS_STAGE_1",
            Self::DisableDeferredTrxsStage2 => "DISABLE_DEFERRED_TRXS_STAGE_2",
            Self::SeparateUsageBilling => "SEPARATE_USAGE_BILLING",
            Self::Savanna => "SAVANNA",
        }
    }

    /// Parses an Ultra protocol-feature codename into an [`UltraProtocolFeature`].
    #[must_use]
    pub fn from_codename(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.codename() == name)
    }

    /// Looks up an Ultra builtin feature by numeric ordinal (`18` returns `None`).
    #[must_use]
    pub fn from_id(id: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.id() == id)
    }

    /// Returns the direct builtin dependencies enforced before activating `self`.
    #[must_use]
    pub const fn dependencies(self) -> &'static [Self] {
        match self {
            Self::NoDuplicateDeferredId => &[Self::ReplaceDeferred],
            Self::DisableDeferredTrxsStage2 => &[Self::DisableDeferredTrxsStage1],
            Self::Savanna => &ULTRA_SAVANNA_DEPS,
            _ => &[],
        }
    }

    /// Spring WASM intrinsic mask bits added when this Ultra builtin activates (zero if none;
    /// note `AssertCodeNameWhatMessage` adds `eosio_assert_code_name_what_message` idempotently).
    #[must_use]
    pub const fn wasm_mask_bit(self) -> u32 {
        use antelope_wasm_frontend::{
            FEAT_ACTION_RETURN_VALUE, FEAT_BLOCKCHAIN_PARAMETERS, FEAT_BLS_PRIMITIVES,
            FEAT_CONFIGURABLE_WASM_LIMITS, FEAT_CRYPTO_PRIMITIVES, FEAT_GET_BLOCK_NUM,
            FEAT_GET_CODE_HASH, FEAT_GET_SENDER, FEAT_PREACTIVATE, FEAT_SAVANNA,
            FEAT_WTMSIG_BLOCK_SIGNATURES,
        };
        match self {
            Self::PreactivateFeature => FEAT_PREACTIVATE,
            Self::GetSender => FEAT_GET_SENDER,
            Self::WtmsigBlockSignatures => FEAT_WTMSIG_BLOCK_SIGNATURES,
            Self::ActionReturnValue => FEAT_ACTION_RETURN_VALUE,
            Self::ConfigurableWasmLimits => FEAT_CONFIGURABLE_WASM_LIMITS,
            Self::BlockchainParameters => FEAT_BLOCKCHAIN_PARAMETERS,
            Self::GetCodeHash => FEAT_GET_CODE_HASH,
            Self::GetBlockNum => FEAT_GET_BLOCK_NUM,
            Self::CryptoPrimitives => FEAT_CRYPTO_PRIMITIVES,
            Self::BlsPrimitives => FEAT_BLS_PRIMITIVES,
            Self::Savanna => FEAT_SAVANNA,
            _ => 0,
        }
    }

    /// Returns the exact 32-byte Ultra `description_digest` for this protocol feature.
    #[must_use]
    pub fn description_digest(self) -> Checksum256 {
        let hex = match self {
            Self::PreactivateFeature => {
                "64fe7df32e9b86be2b296b3f81dfd527f84e82b98e363bc97e40bc7a83733310"
            }
            Self::OnlyLinkToExistingPermission => {
                "f3c3d91c4603cde2397268bfed4e662465293aab10cd9416db0d442b8cec2949"
            }
            Self::ReplaceDeferred => {
                "9908b3f8413c8474ab2a6be149d3f4f6d0421d37886033f27d4759c47a26d944"
            }
            Self::NoDuplicateDeferredId => {
                "45967387ee92da70171efd9fefd1ca8061b5efe6f124d269cd2468b47f1575a0"
            }
            Self::FixLinkauthRestriction => {
                "a98241c83511dc86c857221b9372b4aa7cea3aaebc567a48604e1d3db3557050"
            }
            Self::DisallowEmptyProducerSchedule => {
                "2853617cec3eabd41881eb48882e6fc5e81a0db917d375057864b3befbe29acd"
            }
            Self::RestrictActionToSelf => {
                "e71b6712188391994c78d8c722c1d42c477cf091e5601b5cf1befd05721a57f3"
            }
            Self::OnlyBillFirstAuthorizer => {
                "2f1f13e291c79da5a2bbad259ed7c1f2d34f697ea460b14b565ac33b063b73e2"
            }
            Self::ForwardSetcode => {
                "898082c59f921d0042e581f00a59d5ceb8be6f1d9c7a45b6f07c0e26eaee0222"
            }
            Self::GetSender => "1eab748b95a2e6f4d7cb42065bdee5566af8efddf01a55a0a8d831b823f8828a",
            Self::RamRestrictions => {
                "1812fdb5096fd854a4958eb9d53b43219d114de0e858ce00255bd46569ad2c68"
            }
            Self::WebauthnKey => "927fdf78c51e77a899f2db938249fb1f8bb38f4e43d9c1f75b190492080cbc34",
            Self::WtmsigBlockSignatures => {
                "ab76031cad7a457f4fd5f5fca97a3f03b8a635278e0416f77dcc91eb99a48e10"
            }
            Self::AssertCodeNameWhatMessage => {
                "86f62fe597c7ddb18e14477bb2429eb1ee6c296a47bf8f7240aff6944166ff6c"
            }
            Self::DisableDeferred => {
                "086466d278efe08d9be42a547a2bb8e93b9f3092befbd2042683cad6d17805dd"
            }
            Self::BillFailedTransactions => {
                "f0053bba76d93f1e5434c1cf87fa45f9e3f2e0dd0074f9183a5ac8a33b601dde"
            }
            Self::ActionReturnValue => {
                "69b064c5178e2738e144ed6caa9349a3995370d78db29e494b3126ebd9111966"
            }
            Self::BlockchainParameters => {
                "70787548dcea1a2c52c913a37f74ce99e6caae79110d7ca7b859936a0075b314"
            }
            Self::GetCodeHash => "d2596697fed14a0840013647b99045022ae6a885089f35a7e78da7a43ad76ed4",
            Self::ConfigurableWasmLimits => {
                "8139e99247b87f18ef7eae99f07f00ea3adf39ed53f4d2da3f44e6aa0bfd7c62"
            }
            Self::CryptoPrimitives => {
                "68d6405cb8df3de95bd834ebb408196578500a9f818ff62ccc68f60b932f7d82"
            }
            Self::GetBlockNum => "e5d7992006e628a38c5e6c28dd55ff5e57ea682079bf41fef9b3cced0f46b491",
            Self::BlsPrimitives => {
                "c0cce5bcd8ea19a28d9e12eafda65ebe6d0e0177e280d4f20c7ad66dcd9e011b"
            }
            Self::DisableDeferredTrxsStage1 => {
                "440c3efaaab212c387ce967c574dc813851cf8332d041beb418dfaf55facd5a9"
            }
            Self::DisableDeferredTrxsStage2 => {
                "a857eeb932774c511a40efb30346ec01bfb7796916b54c3c69fe7e5fb70d5cba"
            }
            Self::SeparateUsageBilling => {
                "7b3fd53e675e5bb9b73a9249ac63d93011ed9cfa83100f455b577423c33bd04d"
            }
            Self::Savanna => "01a8bebb4922c38293a8909668f7d00ba4a21a455c69719ad7dcc33ea1e631c0",
        };
        hex.parse()
            .expect("hardcoded Ultra description_digest is valid hex")
    }

    /// Computes the exact Ultra consensus feature digest using the Ultra ordinal.
    #[must_use]
    pub fn default_digest(self) -> Checksum256 {
        let mut dep_digests = BTreeSet::new();
        for &dep in self.dependencies() {
            dep_digests.insert(dep.default_digest());
        }
        compute_builtin_feature_digest(&self.description_digest(), &dep_digests, self.id())
    }

    /// Looks up an Ultra builtin protocol feature by its default `feature_digest`.
    #[must_use]
    pub fn from_default_digest(digest: &Checksum256) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|f| f.default_digest() == *digest)
    }

    /// Returns `true` iff Ultra requires prior `preactivate_feature` before header activation.
    #[must_use]
    pub const fn preactivation_required(self) -> bool {
        !matches!(self, Self::PreactivateFeature)
    }
}

/// Custom (non-builtin) protocol feature specification registered on a [`FeatureSet`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CustomFeatureSpec {
    dependencies: Vec<Checksum256>,
    enabled: bool,
    earliest_time_us: i64,
    #[serde(default = "default_true")]
    preactivation_required: bool,
}

const fn default_true() -> bool {
    true
}

/// Active protocol feature set for a chain state at a given block height.
///
/// Code queries `FeatureSet` explicitly rather than using compile-time feature flags.
/// Runtime profile selection (`Spring` vs `WireSysioV1`) strictly partitions recognized
/// builtin protocol feature registries without aliasing or cross-profile fallback.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FeatureSet {
    #[serde(default)]
    profile: ProtocolProfile,
    activated: BTreeMap<ProtocolFeature, u32>,
    #[serde(default)]
    wire_activated: BTreeMap<WireProtocolFeature, u32>,
    #[serde(default)]
    ultra_activated: BTreeMap<UltraProtocolFeature, u32>,
    activated_digests: BTreeSet<Checksum256>,
    #[serde(default)]
    activated_digest_blocks: BTreeMap<Checksum256, u32>,
    custom_features: BTreeSet<String>,
    #[serde(default)]
    disabled_digests: BTreeSet<Checksum256>,
    #[serde(default)]
    earliest_activation_times_us: BTreeMap<Checksum256, i64>,
    #[serde(default)]
    custom_feature_specs: BTreeMap<Checksum256, CustomFeatureSpec>,
}

impl FeatureSet {
    /// Creates an empty Spring feature set (pre-activation genesis state).
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Creates an empty feature set bound to `profile` (`Spring` or `WireSysioV1`).
    #[must_use]
    pub fn for_profile(profile: ProtocolProfile) -> Self {
        Self {
            profile,
            ..Self::default()
        }
    }

    /// Creates an empty Wire (`wire_sysio_v1`) feature set with zero activated features.
    #[must_use]
    pub fn wire_empty() -> Self {
        Self::for_profile(ProtocolProfile::WireSysioV1)
    }

    /// Creates an empty Ultra (`ultra_v1`) feature set with zero activated features.
    #[must_use]
    pub fn ultra_empty() -> Self {
        Self::for_profile(ProtocolProfile::UltraV1)
    }

    /// Creates an Ultra (`ultra_v1`) feature set with all 27 builtin Ultra features active as of
    /// `activation_block`.
    #[must_use]
    pub fn all_ultra_active(activation_block: u32) -> Self {
        let mut set = Self::ultra_empty();
        for feature in UltraProtocolFeature::ALL {
            let digest = feature.default_digest();
            set.ultra_activated.insert(feature, activation_block);
            set.activated_digests.insert(digest);
            set.activated_digest_blocks.insert(digest, activation_block);
        }
        set
    }

    /// Creates a feature set configured from `spec.extensions.profile` and (on Spring)
    /// `spec.extensions.custom_features`.
    #[must_use]
    pub fn from_spec(spec: &ChainSpec) -> Self {
        let mut set = Self::for_profile(spec.extensions.profile);
        if spec.extensions.profile == ProtocolProfile::Spring {
            for custom in &spec.extensions.custom_features {
                set.enable_custom_feature(custom.clone());
            }
        }
        set
    }

    /// Returns the runtime protocol profile owning this feature registry.
    #[must_use]
    pub const fn profile(&self) -> ProtocolProfile {
        self.profile
    }

    /// Creates a post-Savanna Spring feature set with all 23 builtin Spring features active
    /// as of `activation_block` (the standard baseline for v8 snapshot-forward replay).
    #[must_use]
    pub fn all_savanna_active(activation_block: u32) -> Self {
        let mut set = Self::empty();
        for feature in ProtocolFeature::ALL {
            let digest = feature.default_digest();
            set.activated.insert(feature, activation_block);
            set.activated_digests.insert(digest);
            set.activated_digest_blocks.insert(digest, activation_block);
        }
        set
    }

    /// Activates a Spring `feature` at `block_num` after verifying profile ownership,
    /// chain-spec gating (for PQ extensions), and all builtin dependencies.
    pub fn activate(
        &mut self,
        feature: ProtocolFeature,
        block_num: u32,
    ) -> Result<(), FeatureError> {
        let digest = feature.default_digest();
        if self.profile != ProtocolProfile::Spring {
            return Err(FeatureError::Unrecognized(digest));
        }
        if let Some(gate) = feature.custom_feature_gate()
            && !self.has_custom_feature(gate)
            && !self.custom_feature_specs.contains_key(&digest)
        {
            return Err(FeatureError::Unrecognized(digest));
        }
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
        self.activated_digests.insert(digest);
        self.activated_digest_blocks.insert(digest, block_num);
        Ok(())
    }

    /// Activates a Wire builtin `feature` at `block_num` under the `WireSysioV1` profile.
    pub fn activate_wire(
        &mut self,
        feature: WireProtocolFeature,
        block_num: u32,
    ) -> Result<(), FeatureError> {
        let digest = feature.default_digest();
        if self.profile != ProtocolProfile::WireSysioV1 {
            return Err(FeatureError::Unrecognized(digest));
        }
        if self.wire_activated.contains_key(&feature) || self.activated_digests.contains(&digest) {
            return Err(FeatureError::DigestAlreadyActivated(digest));
        }
        for &dep in feature.dependencies() {
            if !self.is_wire_activated(dep) {
                return Err(FeatureError::MissingDigestDependency {
                    digest,
                    dependency: dep.default_digest(),
                });
            }
        }
        self.wire_activated.insert(feature, block_num);
        self.activated_digests.insert(digest);
        self.activated_digest_blocks.insert(digest, block_num);
        Ok(())
    }

    /// Activates an Ultra builtin `feature` at `block_num` under the `UltraV1` profile.
    pub fn activate_ultra(
        &mut self,
        feature: UltraProtocolFeature,
        block_num: u32,
    ) -> Result<(), FeatureError> {
        let digest = feature.default_digest();
        if self.profile != ProtocolProfile::UltraV1 {
            return Err(FeatureError::Unrecognized(digest));
        }
        if self.ultra_activated.contains_key(&feature) || self.activated_digests.contains(&digest) {
            return Err(FeatureError::DigestAlreadyActivated(digest));
        }
        for &dep in feature.dependencies() {
            if !self.is_ultra_activated(dep) {
                return Err(FeatureError::MissingDigestDependency {
                    digest,
                    dependency: dep.default_digest(),
                });
            }
        }
        self.ultra_activated.insert(feature, block_num);
        self.activated_digests.insert(digest);
        self.activated_digest_blocks.insert(digest, block_num);
        Ok(())
    }

    /// Registers a chain-specific fork feature (from `ChainSpec::extensions.custom_features`).
    ///
    /// When [`ALCOR_MLDSA_VERIFY_CUSTOM_FEATURE`] (`"alcor_mldsa_verify"`) is enabled on a
    /// Spring profile, this automatically registers Alcor's `MLDSA_VERIFY` custom protocol feature
    /// specification ([`alcor_mldsa_verify_feature_digest`]) so `preactivate_feature` and
    /// block-header activation recognize it with preactivation required and zero dependencies.
    pub fn enable_custom_feature(&mut self, name: impl Into<String>) {
        let name = name.into();
        if self.profile == ProtocolProfile::Spring && name == ALCOR_MLDSA_VERIFY_CUSTOM_FEATURE {
            self.register_alcor_mldsa_verify_feature();
        }
        self.custom_features.insert(name);
    }

    /// Registers Alcor Chain's `MLDSA_VERIFY` custom protocol feature spec on this [`FeatureSet`].
    pub fn register_alcor_mldsa_verify_feature(&mut self) {
        self.register_custom_feature_spec(alcor_mldsa_verify_feature_digest(), Vec::new(), true, 0);
    }

    /// Subjectively disables a protocol feature digest (`protocol_feature_subjective_restrictions::enabled = false`).
    pub fn disable_feature(&mut self, digest: Checksum256) {
        self.disabled_digests.insert(digest);
    }

    /// Sets the subjective `earliest_allowed_activation_time` (microseconds since Unix epoch)
    /// for a recognized protocol feature digest.
    pub fn set_earliest_activation_time(&mut self, digest: Checksum256, earliest_time_us: i64) {
        self.earliest_activation_times_us
            .insert(digest, earliest_time_us);
    }

    /// Registers a custom protocol feature specification (digest + prerequisite digests +
    /// subjective restrictions, with `preactivation_required = true`) for chains that define
    /// fork-specific protocol features.
    pub fn register_custom_feature_spec(
        &mut self,
        digest: Checksum256,
        dependencies: Vec<Checksum256>,
        enabled: bool,
        earliest_time_us: i64,
    ) {
        self.register_custom_feature_spec_with_preactivation(
            digest,
            dependencies,
            enabled,
            earliest_time_us,
            true,
        );
    }

    /// Registers a custom protocol feature specification with explicit `preactivation_required`.
    pub fn register_custom_feature_spec_with_preactivation(
        &mut self,
        digest: Checksum256,
        dependencies: Vec<Checksum256>,
        enabled: bool,
        earliest_time_us: i64,
        preactivation_required: bool,
    ) {
        self.custom_feature_specs.insert(
            digest,
            CustomFeatureSpec {
                dependencies,
                enabled,
                earliest_time_us,
                preactivation_required,
            },
        );
    }

    /// Returns `true` iff `digest` is known to this profile's feature registry (ignoring
    /// subjective `disabled` or `earliest_allowed_activation_time` restrictions).
    #[must_use]
    pub fn is_known_digest(&self, digest: &Checksum256) -> bool {
        if self.custom_feature_specs.contains_key(digest) {
            return true;
        }
        match self.profile {
            ProtocolProfile::Spring => {
                ProtocolFeature::from_default_digest(digest).is_some_and(|feature| {
                    feature
                        .custom_feature_gate()
                        .is_none_or(|gate| self.has_custom_feature(gate))
                })
            }
            ProtocolProfile::WireSysioV1 => {
                WireProtocolFeature::from_default_digest(digest).is_some()
            }
            ProtocolProfile::UltraV1 => UltraProtocolFeature::from_default_digest(digest).is_some(),
        }
    }

    fn dependencies_for_digest(&self, digest: &Checksum256) -> Vec<Checksum256> {
        if let Some(spec) = self.custom_feature_specs.get(digest) {
            return spec.dependencies.clone();
        }
        match self.profile {
            ProtocolProfile::Spring => ProtocolFeature::from_default_digest(digest)
                .map(|builtin| {
                    builtin
                        .dependencies()
                        .iter()
                        .map(|dep| dep.default_digest())
                        .collect()
                })
                .unwrap_or_default(),
            ProtocolProfile::WireSysioV1 => WireProtocolFeature::from_default_digest(digest)
                .map(|builtin| {
                    builtin
                        .dependencies()
                        .iter()
                        .map(|dep| dep.default_digest())
                        .collect()
                })
                .unwrap_or_default(),
            ProtocolProfile::UltraV1 => UltraProtocolFeature::from_default_digest(digest)
                .map(|builtin| {
                    builtin
                        .dependencies()
                        .iter()
                        .map(|dep| dep.default_digest())
                        .collect()
                })
                .unwrap_or_default(),
        }
    }

    /// Returns `true` iff `digest` requires prior `preactivate_feature` before header activation
    /// (`controller.cpp:3293`, Wire `controller.cpp:2214`).
    #[must_use]
    pub fn requires_preactivation(&self, digest: &Checksum256) -> bool {
        if let Some(spec) = self.custom_feature_specs.get(digest) {
            return spec.preactivation_required;
        }
        match self.profile {
            ProtocolProfile::Spring => ProtocolFeature::from_default_digest(digest)
                .is_none_or(ProtocolFeature::preactivation_required),
            ProtocolProfile::WireSysioV1 => WireProtocolFeature::from_default_digest(digest)
                .is_none_or(WireProtocolFeature::preactivation_required),
            ProtocolProfile::UltraV1 => UltraProtocolFeature::from_default_digest(digest)
                .is_none_or(UltraProtocolFeature::preactivation_required),
        }
    }

    /// Returns `true` iff non-system contracts are allowed to link actions named
    /// `updateauth`/`deleteauth`/`linkauth`/`unlinkauth`/`canceldelay` (Spring's
    /// `FIX_LINKAUTH_RESTRICTION`, baked in at genesis on `WireSysioV1`:
    /// `Wire-Network/wire-sysio@6508c9e8` `sysio_contract.cpp:361-417`).
    #[must_use]
    pub fn fix_linkauth_restriction_enabled(&self) -> bool {
        self.profile == ProtocolProfile::WireSysioV1
            || self.is_activated(ProtocolFeature::FixLinkauthRestriction)
            || self.is_ultra_activated(UltraProtocolFeature::FixLinkauthRestriction)
    }

    /// Returns `true` iff delayed/deferred transactions are disallowed (Spring's
    /// `DISABLE_DEFERRED_TRXS_STAGE_1`, baked in at genesis on `WireSysioV1`:
    /// `transaction_context.cpp:287,298` enforces `delay_sec == 0` and Wire removes
    /// `send_deferred`/`cancel_deferred`/`canceldelay`).
    #[must_use]
    pub fn disable_deferred_trxs_stage1_enabled(&self) -> bool {
        self.profile == ProtocolProfile::WireSysioV1
            || self.is_activated(ProtocolFeature::DisableDeferredTrxsStage1)
            || self.is_ultra_activated(UltraProtocolFeature::DisableDeferredTrxsStage1)
    }

    /// Returns `true` iff Ultra's single-stage `DISABLE_DEFERRED` feature (ordinal 14) is active.
    #[must_use]
    pub fn ultra_disable_deferred_enabled(&self) -> bool {
        self.is_ultra_activated(UltraProtocolFeature::DisableDeferred)
    }

    /// Returns `true` iff Ultra's `ASSERT_CODE_NAME_WHAT_MESSAGE` feature (ordinal 13) is active.
    #[must_use]
    pub fn ultra_assert_code_name_what_message_enabled(&self) -> bool {
        self.is_ultra_activated(UltraProtocolFeature::AssertCodeNameWhatMessage)
    }

    /// Returns `true` iff Ultra's `BILL_FAILED_TRANSACTIONS` feature (ordinal 15) is active.
    #[must_use]
    pub fn ultra_bill_failed_transactions_enabled(&self) -> bool {
        self.is_ultra_activated(UltraProtocolFeature::BillFailedTransactions)
    }

    /// Returns `true` iff Ultra's `SEPARATE_USAGE_BILLING` feature (ordinal 26) is active.
    #[must_use]
    pub fn ultra_separate_usage_billing_enabled(&self) -> bool {
        self.is_ultra_activated(UltraProtocolFeature::SeparateUsageBilling)
    }

    /// Returns `true` iff implicit `onblock` (and deferred generation contexts) use zeroed
    /// header expiration/TAPoS fields instead of legacy `pending_block_time`/`prev_block_id`
    /// (Spring's `NO_DUPLICATE_DEFERRED_ID`, baked in at genesis on `WireSysioV1`:
    /// `controller.cpp:955-959,3502-3515`).
    #[must_use]
    pub fn no_duplicate_deferred_id_enabled(&self) -> bool {
        self.profile == ProtocolProfile::WireSysioV1
            || self.is_activated(ProtocolFeature::NoDuplicateDeferredId)
            || self.is_ultra_activated(UltraProtocolFeature::NoDuplicateDeferredId)
    }

    /// Returns `true` iff transaction resource billing bills only the first authorizer rather
    /// than every authorizer across all actions (Spring's `ONLY_BILL_FIRST_AUTHORIZER`, baked in
    /// at genesis on `WireSysioV1`: `transaction_context.cpp:206-219,747-774,804`).
    #[must_use]
    pub fn only_bill_first_authorizer_enabled(&self) -> bool {
        self.profile == ProtocolProfile::WireSysioV1
            || self.is_activated(ProtocolFeature::OnlyBillFirstAuthorizer)
            || self.is_ultra_activated(UltraProtocolFeature::OnlyBillFirstAuthorizer)
    }

    /// Returns `true` iff `act_digest` includes `action_return_value` and the return-size
    /// parameter is enabled (Spring id 17 behind `ACTION_RETURN_VALUE`; Ultra id 18 behind Ultra
    /// `ACTION_RETURN_VALUE`; Wire id 15 from genesis).
    #[must_use]
    pub fn action_return_value_enabled(&self) -> bool {
        self.profile == ProtocolProfile::WireSysioV1
            || self.is_activated(ProtocolFeature::ActionReturnValue)
            || self.is_ultra_activated(UltraProtocolFeature::ActionReturnValue)
    }

    /// Returns `true` iff post-action `RAM_RESTRICTIONS` are enforced (unprivileged contracts
    /// cannot increase another account's RAM in notify context or without authorization; baked in
    /// at genesis on `WireSysioV1`: `apply_context.cpp:191-211`).
    #[must_use]
    pub fn ram_restrictions_enabled(&self) -> bool {
        self.profile == ProtocolProfile::WireSysioV1
            || self.is_activated(ProtocolFeature::RamRestrictions)
            || self.is_ultra_activated(UltraProtocolFeature::RamRestrictions)
    }

    /// Returns `true` iff Savanna finality is active (Spring's `SAVANNA`, Ultra's shifted
    /// `SAVANNA`, or baked in from block 1 on `WireSysioV1`).
    #[must_use]
    pub fn savanna_enabled(&self) -> bool {
        self.profile == ProtocolProfile::WireSysioV1
            || self.is_activated(ProtocolFeature::Savanna)
            || self.is_ultra_activated(UltraProtocolFeature::Savanna)
    }

    /// Returns `true` iff all-self deferred/inline action authorization checks are strictly
    /// enforced (Spring's `RESTRICT_ACTION_TO_SELF`, baked in at genesis on `WireSysioV1`).
    #[must_use]
    pub fn restrict_action_to_self_enabled(&self) -> bool {
        self.profile == ProtocolProfile::WireSysioV1
            || self.is_activated(ProtocolFeature::RestrictActionToSelf)
            || self.is_ultra_activated(UltraProtocolFeature::RestrictActionToSelf)
    }

    /// Returns `true` iff pre-`REPLACE_DEFERRED` legacy RAM-correction bug workarounds are
    /// disabled (Spring's `REPLACE_DEFERRED`, baked in at genesis on `WireSysioV1`).
    #[must_use]
    pub fn replace_deferred_enabled(&self) -> bool {
        self.profile == ProtocolProfile::WireSysioV1
            || self.is_activated(ProtocolFeature::ReplaceDeferred)
            || self.is_ultra_activated(UltraProtocolFeature::ReplaceDeferred)
    }

    /// Returns `true` iff `<system>::setcode` forwards execution to the system contract's WASM
    /// `apply()` after the native handler (Spring's `FORWARD_SETCODE`, baked in at genesis on
    /// `WireSysioV1`: `apply_context.cpp:98-117`, `controller.cpp:1053`).
    #[must_use]
    pub fn forward_setcode_enabled(&self) -> bool {
        self.profile == ProtocolProfile::WireSysioV1
            || self.is_activated(ProtocolFeature::ForwardSetcode)
            || self.is_ultra_activated(UltraProtocolFeature::ForwardSetcode)
    }

    /// Returns `true` iff `set_proposed_producers*` rejects empty producer schedules (Spring's
    /// `DISALLOW_EMPTY_PRODUCER_SCHEDULE`, baked in at genesis on `WireSysioV1`:
    /// `proposer_policy.hpp:58-59`, `webassembly/privileged.cpp:55-59`).
    #[must_use]
    pub fn disallow_empty_producer_schedule_enabled(&self) -> bool {
        self.profile == ProtocolProfile::WireSysioV1
            || self.is_activated(ProtocolFeature::DisallowEmptyProducerSchedule)
            || self.is_ultra_activated(UltraProtocolFeature::DisallowEmptyProducerSchedule)
    }

    /// Returns `true` iff configurable WASM limits (`global_property_object::wasm_configuration`)
    /// are active (Spring's `CONFIGURABLE_WASM_LIMITS2`, baked in at genesis on `WireSysioV1`:
    /// `config.hpp:90-100`, `webassembly/runtimes/sys-vm.cpp:87-111`).
    #[must_use]
    pub fn configurable_wasm_limits_enabled(&self) -> bool {
        self.profile == ProtocolProfile::WireSysioV1
            || self.is_activated(ProtocolFeature::ConfigurableWasmLimits)
            || self.is_ultra_activated(UltraProtocolFeature::ConfigurableWasmLimits)
    }

    /// Returns `true` iff `EM` and `ED` public key types are allowed in authority storage
    /// (native at genesis on `WireSysioV1`: `public_key.hpp:44-52`; opt-in via `em_ed_keys`
    /// custom feature on Spring forks).
    #[must_use]
    pub fn em_ed_keys_enabled(&self) -> bool {
        self.profile == ProtocolProfile::WireSysioV1 || self.has_custom_feature("em_ed_keys")
    }

    /// Removes `feature` (and its default digest) from the active set (useful when configuring
    /// pre-activation chain snapshots).
    pub fn deactivate(&mut self, feature: ProtocolFeature) {
        let digest = feature.default_digest();
        self.activated.remove(&feature);
        self.activated_digests.remove(&digest);
        self.activated_digest_blocks.remove(&digest);
    }

    /// Removes Ultra `feature` (and its default digest) from the active set (useful when
    /// configuring pre-activation Ultra snapshots).
    pub fn deactivate_ultra(&mut self, feature: UltraProtocolFeature) {
        let digest = feature.default_digest();
        self.ultra_activated.remove(&feature);
        self.activated_digests.remove(&digest);
        self.activated_digest_blocks.remove(&digest);
    }

    /// Mirrors Spring `controller_impl::check_protocol_features` (`controller.cpp:3692-3742`):
    /// validates every digest in a block header's `protocol_feature_activation` extension at
    /// `now_us`:
    /// - Rejects unrecognized, disabled, and too-early digests.
    /// - Rejects digests already present in `currently_activated` or `self`.
    /// - Rejects duplicate digests within `new_activations`.
    /// - Rejects missing or out-of-order dependencies (each prerequisite must already be active
    ///   OR appear strictly earlier in `new_activations`).
    pub fn validate_header_activations(
        &self,
        now_us: i64,
        currently_activated: &BTreeSet<Checksum256>,
        new_activations: &[Checksum256],
    ) -> Result<(), FeatureError> {
        self.validate_header_activations_inner(now_us, currently_activated, new_activations, true)
    }

    /// Same as [`Self::validate_header_activations`], but checks active-set membership strictly
    /// against `currently_activated` (ignoring `self`'s canonical-head activated set) so off-head
    /// competing forks can be validated strictly against their own branch parent's
    /// `activated_protocol_features` (`block_header_state.cpp:514`).
    pub fn validate_header_activations_strict_set(
        &self,
        now_us: i64,
        currently_activated: &BTreeSet<Checksum256>,
        new_activations: &[Checksum256],
    ) -> Result<(), FeatureError> {
        self.validate_header_activations_inner(now_us, currently_activated, new_activations, false)
    }

    fn validate_header_activations_inner(
        &self,
        now_us: i64,
        currently_activated: &BTreeSet<Checksum256>,
        new_activations: &[Checksum256],
        include_self_activated: bool,
    ) -> Result<(), FeatureError> {
        for (idx, digest) in new_activations.iter().enumerate() {
            match self.is_recognized(digest, now_us) {
                FeatureRecognitionStatus::Ready => {}
                FeatureRecognitionStatus::Unrecognized => {
                    return Err(FeatureError::Unrecognized(*digest));
                }
                FeatureRecognitionStatus::Disabled => {
                    return Err(FeatureError::Disabled(*digest));
                }
                FeatureRecognitionStatus::TooEarly => {
                    let earliest_time_us = self
                        .earliest_activation_times_us
                        .get(digest)
                        .copied()
                        .or_else(|| {
                            self.custom_feature_specs
                                .get(digest)
                                .map(|s| s.earliest_time_us)
                        })
                        .unwrap_or(0);
                    return Err(FeatureError::TooEarly {
                        digest: *digest,
                        now_us,
                        earliest_time_us,
                    });
                }
            }

            let is_already_active = |d: &Checksum256| -> bool {
                currently_activated.contains(d)
                    || (include_self_activated && self.is_digest_activated(d))
            };

            if is_already_active(digest) || new_activations[..idx].contains(digest) {
                return Err(FeatureError::DigestAlreadyActivated(*digest));
            }

            let dep_digests = self.dependencies_for_digest(digest);

            for dep in dep_digests {
                // Spring `controller.cpp:3728-3735`: dependency must already be activated OR
                // appear strictly BEFORE `idx` in the same block header's activation vector.
                if !is_already_active(&dep) && !new_activations[..idx].contains(&dep) {
                    return Err(FeatureError::MissingDigestDependency {
                        digest: *digest,
                        dependency: dep,
                    });
                }
            }
        }
        Ok(())
    }

    /// Mirrors `protocol_feature_set::is_recognized(digest, now)` (`protocol_feature_manager.cpp:508-522`).
    ///
    /// Strictly profile-scoped:
    /// - Under `ProtocolProfile::Spring`: recognizes Spring builtins (and spec-gated PQ/fork
    ///   extensions), rejecting Wire digests as [`FeatureRecognitionStatus::Unrecognized`].
    /// - Under `ProtocolProfile::WireSysioV1`: recognizes Wire's 2 builtins ONLY, never aliasing
    ///   or falling back to Spring digests.
    #[must_use]
    pub fn is_recognized(&self, digest: &Checksum256, now_us: i64) -> FeatureRecognitionStatus {
        let (base_enabled, base_earliest_us) =
            if let Some(spec) = self.custom_feature_specs.get(digest) {
                (spec.enabled, spec.earliest_time_us)
            } else {
                match self.profile {
                    ProtocolProfile::Spring => {
                        let Some(feature) = ProtocolFeature::from_default_digest(digest) else {
                            return FeatureRecognitionStatus::Unrecognized;
                        };
                        if let Some(gate) = feature.custom_feature_gate()
                            && !self.has_custom_feature(gate)
                        {
                            return FeatureRecognitionStatus::Unrecognized;
                        }
                        // Spring `builtin_protocol_feature_spec` defaults: `enabled = true`, `earliest = 0`.
                        (true, 0)
                    }
                    ProtocolProfile::WireSysioV1 => {
                        if WireProtocolFeature::from_default_digest(digest).is_none() {
                            return FeatureRecognitionStatus::Unrecognized;
                        }
                        // Wire `builtin_protocol_feature_spec` defaults: `enabled = true`, `earliest = 0`.
                        (true, 0)
                    }
                    ProtocolProfile::UltraV1 => {
                        if UltraProtocolFeature::from_default_digest(digest).is_none() {
                            return FeatureRecognitionStatus::Unrecognized;
                        }
                        (true, 0)
                    }
                }
            };

        if !base_enabled || self.disabled_digests.contains(digest) {
            return FeatureRecognitionStatus::Disabled;
        }
        let earliest_us = self
            .earliest_activation_times_us
            .get(digest)
            .copied()
            .unwrap_or(base_earliest_us);
        if earliest_us > now_us {
            return FeatureRecognitionStatus::TooEarly;
        }
        FeatureRecognitionStatus::Ready
    }

    /// Mirrors Spring `controller::preactivate_feature` validation (`controller.cpp:5260-5355`):
    /// - Rejects unrecognized, disabled, or too-early digests.
    /// - Rejects digests already activated in `self` or `activated_in_state`.
    /// - Rejects digests already present in `preactivated_in_state`.
    /// - Rejects digests whose prerequisite dependencies are neither activated nor pre-activated.
    pub fn validate_preactivate(
        &self,
        digest: &Checksum256,
        now_us: i64,
        activated_in_state: &[[u8; 32]],
        preactivated_in_state: &[[u8; 32]],
    ) -> Result<(), FeatureError> {
        match self.is_recognized(digest, now_us) {
            FeatureRecognitionStatus::Ready => {}
            FeatureRecognitionStatus::Unrecognized => {
                return Err(FeatureError::Unrecognized(*digest));
            }
            FeatureRecognitionStatus::Disabled => {
                return Err(FeatureError::Disabled(*digest));
            }
            FeatureRecognitionStatus::TooEarly => {
                let earliest_time_us = self
                    .earliest_activation_times_us
                    .get(digest)
                    .copied()
                    .or_else(|| {
                        self.custom_feature_specs
                            .get(digest)
                            .map(|s| s.earliest_time_us)
                    })
                    .unwrap_or(0);
                return Err(FeatureError::TooEarly {
                    digest: *digest,
                    now_us,
                    earliest_time_us,
                });
            }
        }

        let is_active = |d: &Checksum256| -> bool {
            self.is_digest_activated(d) || activated_in_state.contains(d.as_bytes())
        };

        if is_active(digest) {
            return Err(FeatureError::DigestAlreadyActivated(*digest));
        }

        if preactivated_in_state.contains(digest.as_bytes()) {
            return Err(FeatureError::AlreadyPreactivated(*digest));
        }

        let dep_digests = self.dependencies_for_digest(digest);

        for dep in dep_digests {
            if !is_active(&dep) && !preactivated_in_state.contains(dep.as_bytes()) {
                return Err(FeatureError::MissingDigestDependency {
                    digest: *digest,
                    dependency: dep,
                });
            }
        }

        Ok(())
    }

    /// Returns `true` if Spring `feature` is currently activated (always `false` under Wire).
    #[must_use]
    pub fn is_activated(&self, feature: ProtocolFeature) -> bool {
        self.profile == ProtocolProfile::Spring && self.activated.contains_key(&feature)
    }

    /// Returns the block height at which Spring `feature` was activated, if any.
    #[must_use]
    pub fn activation_block(&self, feature: ProtocolFeature) -> Option<u32> {
        (self.profile == ProtocolProfile::Spring)
            .then(|| self.activated.get(&feature).copied())
            .flatten()
    }

    /// Returns `true` if Wire builtin `feature` is currently activated (always `false` under Spring).
    #[must_use]
    pub fn is_wire_activated(&self, feature: WireProtocolFeature) -> bool {
        self.profile == ProtocolProfile::WireSysioV1 && self.wire_activated.contains_key(&feature)
    }

    /// Returns the block height at which Wire builtin `feature` was activated, if any.
    #[must_use]
    pub fn wire_activation_block(&self, feature: WireProtocolFeature) -> Option<u32> {
        (self.profile == ProtocolProfile::WireSysioV1)
            .then(|| self.wire_activated.get(&feature).copied())
            .flatten()
    }

    /// Returns `true` if Ultra builtin `feature` is currently activated (always `false` under Spring/Wire).
    #[must_use]
    pub fn is_ultra_activated(&self, feature: UltraProtocolFeature) -> bool {
        self.profile == ProtocolProfile::UltraV1 && self.ultra_activated.contains_key(&feature)
    }

    /// Returns the block height at which Ultra builtin `feature` was activated, if any.
    #[must_use]
    pub fn ultra_activation_block(&self, feature: UltraProtocolFeature) -> Option<u32> {
        (self.profile == ProtocolProfile::UltraV1)
            .then(|| self.ultra_activated.get(&feature).copied())
            .flatten()
    }

    /// Returns the recorded activation block height for `digest`, if known.
    #[must_use]
    pub fn digest_activation_block(&self, digest: &Checksum256) -> Option<u32> {
        if let Some(&bn) = self.activated_digest_blocks.get(digest) {
            return Some(bn);
        }
        match self.profile {
            ProtocolProfile::Spring => ProtocolFeature::from_default_digest(digest)
                .and_then(|builtin| self.activated.get(&builtin).copied()),
            ProtocolProfile::WireSysioV1 => WireProtocolFeature::from_default_digest(digest)
                .and_then(|builtin| self.wire_activated.get(&builtin).copied()),
            ProtocolProfile::UltraV1 => UltraProtocolFeature::from_default_digest(digest)
                .and_then(|builtin| self.ultra_activated.get(&builtin).copied()),
        }
    }

    /// Returns `true` if a fork-specific custom feature name is enabled.
    #[must_use]
    pub fn has_custom_feature(&self, name: &str) -> bool {
        self.custom_features.contains(name)
    }

    /// Returns `true` iff Alcor's `MLDSA_VERIFY` protocol feature is both gated on via
    /// `ChainSpec::extensions.custom_features` (`"alcor_mldsa_verify"`) AND activated on-chain.
    #[must_use]
    pub fn is_alcor_mldsa_verify_activated(&self) -> bool {
        self.profile == ProtocolProfile::Spring
            && self.has_custom_feature(ALCOR_MLDSA_VERIFY_CUSTOM_FEATURE)
            && self.is_digest_activated(&alcor_mldsa_verify_feature_digest())
    }

    /// Require both chain-spec registration and an activated digest, including on snapshot restore.
    #[must_use]
    pub fn is_modern_crypto_v2_activated(&self) -> bool {
        self.profile == ProtocolProfile::Spring
            && self.has_custom_feature(MODERN_CRYPTO_V2_CUSTOM_FEATURE)
            && self.is_activated(ProtocolFeature::ModernCryptoV2)
    }

    /// Returns `true` iff `PQ_SIGNATURES` is activated or enabled via `custom_features`.
    #[must_use]
    pub fn is_pq_signatures_enabled(&self) -> bool {
        self.profile == ProtocolProfile::Spring
            && (self.is_activated(ProtocolFeature::PqSignatures)
                || self.has_custom_feature("pq_signatures"))
    }

    /// Returns `true` iff `PQ_SAVANNA_FINALITY` is activated or enabled via `custom_features`.
    #[must_use]
    pub fn is_pq_savanna_finality_enabled(&self) -> bool {
        self.profile == ProtocolProfile::Spring
            && (self.is_activated(ProtocolFeature::PqSavannaFinality)
                || self.has_custom_feature("pq_savanna_finality"))
    }

    /// Records an activated raw 32-byte protocol feature digest (from `block_state` /
    /// `protocol_state_object`).
    pub fn activate_digest(&mut self, digest: Checksum256) {
        self.activated_digests.insert(digest);
    }

    /// Records an activated protocol feature digest at `block_num`, also marking the matching
    /// active-profile builtin feature active (never crossing between Spring and Wire profiles).
    pub fn activate_digest_at(&mut self, digest: Checksum256, block_num: u32) {
        self.activated_digests.insert(digest);
        self.activated_digest_blocks
            .entry(digest)
            .or_insert(block_num);
        match self.profile {
            ProtocolProfile::Spring => {
                if let Some(builtin) = ProtocolFeature::from_default_digest(&digest) {
                    self.activated.entry(builtin).or_insert(block_num);
                }
            }
            ProtocolProfile::WireSysioV1 => {
                if let Some(builtin) = WireProtocolFeature::from_default_digest(&digest) {
                    self.wire_activated.entry(builtin).or_insert(block_num);
                }
            }
            ProtocolProfile::UltraV1 => {
                if let Some(builtin) = UltraProtocolFeature::from_default_digest(&digest) {
                    self.ultra_activated.entry(builtin).or_insert(block_num);
                }
            }
        }
    }

    /// Returns `true` if `digest` is present in the activated protocol feature digest set.
    #[must_use]
    pub fn is_digest_activated(&self, digest: &Checksum256) -> bool {
        if self.activated_digests.contains(digest) {
            return true;
        }
        match self.profile {
            ProtocolProfile::Spring => ProtocolFeature::from_default_digest(digest)
                .is_some_and(|builtin| self.activated.contains_key(&builtin)),
            ProtocolProfile::WireSysioV1 => WireProtocolFeature::from_default_digest(digest)
                .is_some_and(|builtin| self.wire_activated.contains_key(&builtin)),
            ProtocolProfile::UltraV1 => UltraProtocolFeature::from_default_digest(digest)
                .is_some_and(|builtin| self.ultra_activated.contains_key(&builtin)),
        }
    }

    /// Returns the number of activated builtin protocol features for the active profile.
    #[must_use]
    pub fn activated_count(&self) -> usize {
        match self.profile {
            ProtocolProfile::Spring => self.activated.len(),
            ProtocolProfile::WireSysioV1 => self.wire_activated.len(),
            ProtocolProfile::UltraV1 => self.ultra_activated.len(),
        }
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

    #[test]
    fn spring_builtin_default_digests_and_preactivate_validation() {
        // Canonical EOSIO/Spring `PREACTIVATE_FEATURE` digest verified on EOS/Vaulta/Telos/WAX.
        assert_eq!(
            ProtocolFeature::PreactivateFeature
                .default_digest()
                .to_string(),
            "0ec7e080177b2c02b278d5088611686b49d739925a92d9bfcacd7fc6b74053bd"
        );
        // All 23 default digests are distinct and round-trip via `from_default_digest`.
        let mut seen = BTreeSet::new();
        for f in ProtocolFeature::ALL {
            let d = f.default_digest();
            assert!(seen.insert(d), "duplicate digest for {f:?}");
            assert_eq!(ProtocolFeature::from_default_digest(&d), Some(f));
        }

        let mut fs = FeatureSet::empty();
        let unknown = Checksum256::from_bytes([0xaa; 32]);
        assert_eq!(
            fs.validate_preactivate(&unknown, 100, &[], &[]),
            Err(FeatureError::Unrecognized(unknown))
        );

        let dep = ProtocolFeature::ReplaceDeferred.default_digest();
        let child = ProtocolFeature::NoDuplicateDeferredId.default_digest();
        // Missing dependency rejected.
        assert_eq!(
            fs.validate_preactivate(&child, 100, &[], &[]),
            Err(FeatureError::MissingDigestDependency {
                digest: child,
                dependency: dep,
            })
        );
        // Dependency preactivated in state satisfies prerequisite.
        fs.validate_preactivate(&child, 100, &[], &[*dep.as_bytes()])
            .expect("preactivated dependency satisfies prerequisite");
        // Duplicate preactivation rejected.
        assert_eq!(
            fs.validate_preactivate(&dep, 100, &[], &[*dep.as_bytes()]),
            Err(FeatureError::AlreadyPreactivated(dep))
        );
        // Already activated rejected.
        fs.activate(ProtocolFeature::ReplaceDeferred, 1).unwrap();
        assert_eq!(
            fs.validate_preactivate(&dep, 100, &[], &[]),
            Err(FeatureError::DigestAlreadyActivated(dep))
        );
        // Too-early and disabled subjective restrictions enforced.
        fs.set_earliest_activation_time(child, 500);
        assert_eq!(
            fs.validate_preactivate(&child, 100, &[], &[]),
            Err(FeatureError::TooEarly {
                digest: child,
                now_us: 100,
                earliest_time_us: 500,
            })
        );
        fs.validate_preactivate(&child, 500, &[], &[])
            .expect("ready at earliest_time_us");
        fs.disable_feature(child);
        assert_eq!(
            fs.validate_preactivate(&child, 500, &[], &[]),
            Err(FeatureError::Disabled(child))
        );
    }

    #[test]
    fn validate_header_activations_enforces_spring_dependency_order() {
        let fs = FeatureSet::empty();
        let dep = ProtocolFeature::ReplaceDeferred.default_digest();
        let child = ProtocolFeature::NoDuplicateDeferredId.default_digest();
        let empty = BTreeSet::new();

        // Out-of-order `[child, dep]` MUST fail (dependency has not appeared earlier in header).
        assert_eq!(
            fs.validate_header_activations(100, &empty, &[child, dep]),
            Err(FeatureError::MissingDigestDependency {
                digest: child,
                dependency: dep,
            })
        );
        // In-order `[dep, child]` MUST succeed.
        fs.validate_header_activations(100, &empty, &[dep, child])
            .expect("in-order header activations succeed");
        // Duplicate digest in same header rejected.
        assert_eq!(
            fs.validate_header_activations(100, &empty, &[dep, dep]),
            Err(FeatureError::DigestAlreadyActivated(dep))
        );
    }

    #[test]
    fn modern_crypto_v2_requires_opt_in_and_protocol_activation() {
        let feature = ProtocolFeature::ModernCryptoV2;
        let digest = feature.default_digest();
        assert_eq!(
            digest.to_string(),
            "612e2fcaefed30d702e8404a052ae2c11c373fecc9ac65384fdfa23f0d67ad8a"
        );
        assert_eq!(ProtocolFeature::from_id(500003), Some(feature));
        assert_eq!(
            ProtocolFeature::from_codename("MODERN_CRYPTO_V2"),
            Some(feature)
        );
        assert!(!ProtocolFeature::ALL.contains(&feature));
        let mut features = FeatureSet::all_savanna_active(1);
        assert_eq!(
            features.validate_preactivate(&digest, 100, &[], &[]),
            Err(FeatureError::Unrecognized(digest))
        );
        let mut restored = features.clone();
        restored.activate_digest_at(digest, 2);
        assert!(!restored.is_modern_crypto_v2_activated());
        features.enable_custom_feature(MODERN_CRYPTO_V2_CUSTOM_FEATURE);
        assert!(!features.is_modern_crypto_v2_activated());
        assert!(features.requires_preactivation(&digest));
        features
            .validate_preactivate(&digest, 100, &[], &[])
            .unwrap();
        features.activate_digest_at(digest, 2);
        assert!(features.is_modern_crypto_v2_activated());
        features.deactivate(feature);
        assert!(!features.is_modern_crypto_v2_activated());
    }

    #[test]
    fn alcor_mldsa_verify_feature_digest_matches_spring_cpp_and_is_spec_gated() {
        let digest = alcor_mldsa_verify_feature_digest();
        assert_eq!(
            digest.to_string(),
            "322e3f07e8951a5508ced293aa585632bee482a423c26c2ac00cf8d846e896be"
        );

        // Standard Spring chain (no `alcor_mldsa_verify` custom feature) MUST NOT recognize it.
        let standard = FeatureSet::all_savanna_active(1);
        assert!(!standard.is_alcor_mldsa_verify_activated());
        assert_eq!(
            standard.validate_preactivate(&digest, 100, &[], &[]),
            Err(FeatureError::Unrecognized(digest))
        );

        // Alcor chain with `alcor_mldsa_verify` recognizes it, requires preactivation,
        // and only reports activated once the digest is activated.
        let mut alcor = FeatureSet::all_savanna_active(1);
        alcor.enable_custom_feature(ALCOR_MLDSA_VERIFY_CUSTOM_FEATURE);
        assert!(!alcor.is_alcor_mldsa_verify_activated());
        assert!(alcor.requires_preactivation(&digest));
        alcor
            .validate_preactivate(&digest, 100, &[], &[])
            .expect("alcor recognizes MLDSA_VERIFY preactivation");
        alcor.activate_digest_at(digest, 2);
        assert!(alcor.is_alcor_mldsa_verify_activated());
    }
}
