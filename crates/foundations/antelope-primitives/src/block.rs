//! Phase 1 Savanna block header, quorum certificate, policy, and extension wire types.
//!
//! Every `FcEncode` / `FcDecode` layout mirrors Spring `e6a99f68b` verbatim:
//! - `libraries/chain/include/eosio/chain/block_header.hpp` & `block_header.cpp`
//! - `libraries/chain/include/eosio/chain/block.hpp`
//! - `libraries/chain/include/eosio/chain/qc.hpp`
//! - `libraries/chain/include/eosio/chain/finality_extension.hpp`
//! - `libraries/chain/include/eosio/chain/finalizer_authority.hpp`
//! - `libraries/chain/include/eosio/chain/finalizer_policy.hpp`
//! - `libraries/chain/include/eosio/chain/proposer_policy.hpp`
//! - `libraries/chain/include/eosio/chain/producer_schedule.hpp`
//! - `libraries/chain/include/eosio/chain/protocol_feature_activation.hpp`
//! - `libraries/libfc/include/fc/container/ordered_diff.hpp`
//! - `libraries/libfc/include/fc/crypto/{bls_public_key,bls_signature,public_key,signature,elliptic_webauthn}.hpp`

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use sha2::{Digest, Sha256};

use crate::bitset::DynamicBitset;
use crate::codec::{CodecError, FcDecode, FcEncode, FcReader, FcWriter};
use crate::{BlockSlot, Checksum256, Name};

/// Raw wire encoding of a Spring `fc::crypto::blslib::bls_public_key` (96-byte LE affine G1).
///
/// NOTE: Spring `bls_public_key.hpp:56-81` packs a `varuint32(96)` length prefix
/// immediately before the 96 raw bytes!
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WireBlsPublicKey(pub [u8; 96]);

impl WireBlsPublicKey {
    /// Wire byte length of an uncompressed LE affine BLS12-381 G1 point.
    pub const LEN: usize = 96;

    /// Returns the raw 96 bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 96] {
        &self.0
    }
}

impl core::fmt::Debug for WireBlsPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "WireBlsPublicKey([96 bytes; head={:02x?})]",
            &self.0[..4]
        )
    }
}

impl Serialize for WireBlsPublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for WireBlsPublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        if bytes.len() != Self::LEN {
            return Err(de::Error::invalid_length(bytes.len(), &"96 bytes"));
        }
        let mut out = [0u8; Self::LEN];
        out.copy_from_slice(&bytes);
        Ok(Self(out))
    }
}

impl FcEncode for WireBlsPublicKey {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        writer.write_varuint32(Self::LEN as u32);
        writer.write_raw(&self.0);
        Ok(())
    }
}

impl FcDecode for WireBlsPublicKey {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let len = reader.read_varuint32()? as usize;
        if len != Self::LEN {
            return Err(CodecError::InvalidFixedLength {
                kind: "WireBlsPublicKey",
                expected: Self::LEN,
                actual: len,
            });
        }
        Ok(Self(reader.read_exact_array::<96>()?))
    }
}

/// Raw wire encoding of a Spring `bls_signature` / `bls_aggregate_signature` (192-byte LE affine G2).
///
/// NOTE: Spring `bls_signature.hpp:54-137` packs a `varuint32(192)` length prefix
/// immediately before the 192 raw bytes!
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WireBlsSignature(pub [u8; 192]);

impl WireBlsSignature {
    /// Wire byte length of an uncompressed LE affine BLS12-381 G2 point.
    pub const LEN: usize = 192;

    /// Returns the raw 192 bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 192] {
        &self.0
    }
}

impl core::fmt::Debug for WireBlsSignature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "WireBlsSignature([192 bytes; head={:02x?})]",
            &self.0[..4]
        )
    }
}

impl Serialize for WireBlsSignature {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for WireBlsSignature {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        if bytes.len() != Self::LEN {
            return Err(de::Error::invalid_length(bytes.len(), &"192 bytes"));
        }
        let mut out = [0u8; Self::LEN];
        out.copy_from_slice(&bytes);
        Ok(Self(out))
    }
}

impl FcEncode for WireBlsSignature {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        writer.write_varuint32(Self::LEN as u32);
        writer.write_raw(&self.0);
        Ok(())
    }
}

impl FcDecode for WireBlsSignature {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let len = reader.read_varuint32()? as usize;
        if len != Self::LEN {
            return Err(CodecError::InvalidFixedLength {
                kind: "WireBlsSignature",
                expected: Self::LEN,
                actual: len,
            });
        }
        Ok(Self(reader.read_exact_array::<192>()?))
    }
}

/// Wire layout of `fc::crypto::webauthn::public_key` (`elliptic_webauthn.hpp:47-64`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct WireWebAuthnPublicKey {
    /// 33-byte compressed SEC1 P-256 public key.
    #[serde(with = "serde_bytes_33")]
    pub key_data: [u8; 33],
    /// `0 = USER_PRESENCE_NONE`, `1 = USER_PRESENCE_PRESENT`, `2 = USER_PRESENCE_VERIFIED`.
    pub user_verification_type: u8,
    /// Relying party identifier (non-empty UTF-8).
    pub rpid: String,
}

impl FcEncode for WireWebAuthnPublicKey {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        writer.write_raw(&self.key_data);
        writer.write_u8(self.user_verification_type);
        writer.write_str(&self.rpid)
    }
}

impl FcDecode for WireWebAuthnPublicKey {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let key_data = reader.read_exact_array::<33>()?;
        let user_verification_type = reader.read_u8()?;
        let rpid = reader.read_string()?;
        if rpid.is_empty() {
            return Err(CodecError::InvalidValue {
                reason: "webauthn pubkey must have non empty rpid",
            });
        }
        Ok(Self {
            key_data,
            user_verification_type,
            rpid,
        })
    }
}

/// Wire layout of `fc::crypto::public_key` (`std::variant<K1, R1, WebAuthn>`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum WirePublicKey {
    /// Variant index 0: 33-byte compressed secp256k1 key.
    K1(#[serde(with = "serde_bytes_33")] [u8; 33]),
    /// Variant index 1: 33-byte compressed P-256 key.
    R1(#[serde(with = "serde_bytes_33")] [u8; 33]),
    /// Variant index 2: WebAuthn public key.
    WebAuthn(WireWebAuthnPublicKey),
}

impl FcEncode for WirePublicKey {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        match self {
            Self::K1(bytes) => {
                writer.write_varuint32(0);
                writer.write_raw(bytes);
                Ok(())
            }
            Self::R1(bytes) => {
                writer.write_varuint32(1);
                writer.write_raw(bytes);
                Ok(())
            }
            Self::WebAuthn(wa) => {
                writer.write_varuint32(2);
                wa.fc_encode(writer)
            }
        }
    }
}

impl FcDecode for WirePublicKey {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        match reader.read_varuint32()? {
            0 => Ok(Self::K1(reader.read_exact_array::<33>()?)),
            1 => Ok(Self::R1(reader.read_exact_array::<33>()?)),
            2 => Ok(Self::WebAuthn(WireWebAuthnPublicKey::fc_decode(reader)?)),
            tag => Err(CodecError::InvalidVariantTag {
                kind: "WirePublicKey",
                tag,
            }),
        }
    }
}

/// Wire layout of `fc::crypto::webauthn::signature` (`elliptic_webauthn.hpp:148`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct WireWebAuthnSignature {
    /// 65-byte compact P-256 signature (`[nV, r(32), s(32)]`).
    #[serde(with = "serde_bytes_65")]
    pub compact_signature: [u8; 65],
    /// Authenticator data bytes (length-prefixed).
    pub auth_data: Vec<u8>,
    /// Client data JSON UTF-8 string (length-prefixed).
    pub client_json: String,
}

impl FcEncode for WireWebAuthnSignature {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        writer.write_raw(&self.compact_signature);
        writer.write_bytes(&self.auth_data)?;
        writer.write_str(&self.client_json)
    }
}

impl FcDecode for WireWebAuthnSignature {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let compact_signature = reader.read_exact_array::<65>()?;
        let auth_data = reader.read_bytes()?.to_vec();
        let client_json = reader.read_string()?;
        Ok(Self {
            compact_signature,
            auth_data,
            client_json,
        })
    }
}

/// Wire layout of `fc::crypto::signature` (`std::variant<K1, R1, WebAuthn>`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum WireSignature {
    /// Variant index 0: 65-byte compact secp256k1 signature.
    K1(#[serde(with = "serde_bytes_65")] [u8; 65]),
    /// Variant index 1: 65-byte compact P-256 signature.
    R1(#[serde(with = "serde_bytes_65")] [u8; 65]),
    /// Variant index 2: WebAuthn signature.
    WebAuthn(WireWebAuthnSignature),
}

impl FcEncode for WireSignature {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        match self {
            Self::K1(bytes) => {
                writer.write_varuint32(0);
                writer.write_raw(bytes);
                Ok(())
            }
            Self::R1(bytes) => {
                writer.write_varuint32(1);
                writer.write_raw(bytes);
                Ok(())
            }
            Self::WebAuthn(wa) => {
                writer.write_varuint32(2);
                wa.fc_encode(writer)
            }
        }
    }
}

impl FcDecode for WireSignature {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        match reader.read_varuint32()? {
            0 => Ok(Self::K1(reader.read_exact_array::<65>()?)),
            1 => Ok(Self::R1(reader.read_exact_array::<65>()?)),
            2 => Ok(Self::WebAuthn(WireWebAuthnSignature::fc_decode(reader)?)),
            tag => Err(CodecError::InvalidVariantTag {
                kind: "WireSignature",
                tag,
            }),
        }
    }
}

/// Weighted public key entry (`eosio::chain::key_weight`, `authority.hpp:95-108`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct KeyWeight {
    /// Public key.
    pub key: WirePublicKey,
    /// Weight (`uint16_t`).
    pub weight: u16,
}

impl FcEncode for KeyWeight {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.key.fc_encode(writer)?;
        self.weight.fc_encode(writer)
    }
}

impl FcDecode for KeyWeight {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            key: WirePublicKey::fc_decode(reader)?,
            weight: u16::fc_decode(reader)?,
        })
    }
}

/// Weighted threshold multi-sig block-signing authority (`producer_schedule.hpp:109-156`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockSigningAuthorityV0 {
    /// Required cumulative key weight.
    pub threshold: u32,
    /// Weighted signing keys.
    pub keys: Vec<KeyWeight>,
}

impl FcEncode for BlockSigningAuthorityV0 {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.threshold.fc_encode(writer)?;
        self.keys.fc_encode(writer)
    }
}

impl FcDecode for BlockSigningAuthorityV0 {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            threshold: u32::fc_decode(reader)?,
            keys: Vec::<KeyWeight>::fc_decode(reader)?,
        })
    }
}

/// Variant `eosio::chain::block_signing_authority` (`producer_schedule.hpp:158`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlockSigningAuthority {
    /// Variant index 0: `block_signing_authority_v0`.
    V0(BlockSigningAuthorityV0),
}

impl FcEncode for BlockSigningAuthority {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        match self {
            Self::V0(v0) => {
                writer.write_varuint32(0);
                v0.fc_encode(writer)
            }
        }
    }
}

impl FcDecode for BlockSigningAuthority {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        match reader.read_varuint32()? {
            0 => Ok(Self::V0(BlockSigningAuthorityV0::fc_decode(reader)?)),
            tag => Err(CodecError::InvalidVariantTag {
                kind: "BlockSigningAuthority",
                tag,
            }),
        }
    }
}

/// Producer account paired with its block signing authority (`producer_schedule.hpp:160-218`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProducerAuthority {
    /// Producer account name.
    pub producer_name: Name,
    /// Block signing authority.
    pub authority: BlockSigningAuthority,
}

impl FcEncode for ProducerAuthority {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.producer_name.fc_encode(writer)?;
        self.authority.fc_encode(writer)
    }
}

impl FcDecode for ProducerAuthority {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            producer_name: Name::fc_decode(reader)?,
            authority: BlockSigningAuthority::fc_decode(reader)?,
        })
    }
}

/// Versioned producer authority schedule (`producer_schedule.hpp:220-272`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProducerAuthoritySchedule {
    /// Sequentially incrementing schedule version.
    pub version: u32,
    /// Ordered producer authorities.
    pub producers: Vec<ProducerAuthority>,
}

impl FcEncode for ProducerAuthoritySchedule {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.version.fc_encode(writer)?;
        self.producers.fc_encode(writer)
    }
}

impl FcDecode for ProducerAuthoritySchedule {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            version: u32::fc_decode(reader)?,
            producers: Vec::<ProducerAuthority>::fc_decode(reader)?,
        })
    }
}

/// Pre-WTMSIG legacy producer key entry (`eosio::chain::legacy::producer_key`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyProducerKey {
    /// Producer account name.
    pub producer_name: Name,
    /// Block signing public key.
    pub block_signing_key: WirePublicKey,
}

impl FcEncode for LegacyProducerKey {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.producer_name.fc_encode(writer)?;
        self.block_signing_key.fc_encode(writer)
    }
}

impl FcDecode for LegacyProducerKey {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            producer_name: Name::fc_decode(reader)?,
            block_signing_key: WirePublicKey::fc_decode(reader)?,
        })
    }
}

/// Pre-WTMSIG legacy producer schedule (`eosio::chain::legacy::producer_schedule_type`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LegacyProducerSchedule {
    /// Schedule version.
    pub version: u32,
    /// Ordered legacy producer keys.
    pub producers: Vec<LegacyProducerKey>,
}

impl FcEncode for LegacyProducerSchedule {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.version.fc_encode(writer)?;
        self.producers.fc_encode(writer)
    }
}

impl FcDecode for LegacyProducerSchedule {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            version: u32::fc_decode(reader)?,
            producers: Vec::<LegacyProducerKey>::fc_decode(reader)?,
        })
    }
}

/// Consensus ordered container diff matching Spring `fc::ordered_diff<T, uint16_t>::diff_result`
/// (`libraries/libfc/include/fc/container/ordered_diff.hpp`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderedDiff<T> {
    /// Strictly monotonically increasing indices to remove from `source`.
    pub remove_indexes: Vec<u16>,
    /// Strictly monotonically increasing `(target_index, element)` pairs to insert after removals.
    pub insert_indexes: Vec<(u16, T)>,
}

impl<T> Default for OrderedDiff<T> {
    fn default() -> Self {
        Self {
            remove_indexes: Vec::new(),
            insert_indexes: Vec::new(),
        }
    }
}

impl<T: Clone + PartialEq> OrderedDiff<T> {
    /// Computes the exact Spring `fc::ordered_diff<T, uint16_t>::diff(source, target)`.
    pub fn diff(source: &[T], target: &[T]) -> Result<Self, CodecError> {
        if !source.is_empty() && source.len() - 1 > usize::from(u16::MAX) {
            return Err(CodecError::InvalidDiff {
                reason: "source length exceeds u16 index range",
            });
        }
        if !target.is_empty() && target.len() - 1 > usize::from(u16::MAX) {
            return Err(CodecError::InvalidDiff {
                reason: "target length exceeds u16 index range",
            });
        }

        let mut s = 0usize;
        let mut t = 0usize;
        let mut result = Self::default();

        while s < source.len() || t < target.len() {
            if s < source.len() && t < target.len() {
                if source[s] == target[t] {
                    s += 1;
                    t += 1;
                } else if (s + 1 == source.len() && t + 1 == target.len())
                    || (s + 1 < source.len()
                        && t + 1 < target.len()
                        && source[s + 1] == target[t + 1])
                {
                    result.remove_indexes.push(s as u16);
                    result.insert_indexes.push((t as u16, target[t].clone()));
                    s += 1;
                    t += 1;
                } else if t + 1 < target.len() && source[s] == target[t + 1] {
                    result.insert_indexes.push((t as u16, target[t].clone()));
                    t += 1;
                } else {
                    result.remove_indexes.push(s as u16);
                    s += 1;
                }
            } else if s < source.len() {
                result.remove_indexes.push(s as u16);
                s += 1;
            } else {
                result.insert_indexes.push((t as u16, target[t].clone()));
                t += 1;
            }
        }

        Ok(result)
    }

    /// Applies this diff to `source`, enforcing Spring's strict monotonicity and bounds checks
    /// (`ordered_diff.hpp:114-141`).
    pub fn apply(&self, source: &[T]) -> Result<Vec<T>, CodecError> {
        let mut out = source.to_vec();

        for (i, &raw_idx) in self.remove_indexes.iter().enumerate() {
            if i > 0 && raw_idx <= self.remove_indexes[i - 1] {
                return Err(CodecError::InvalidDiff {
                    reason: "remove_indexes not strictly monotonically increasing",
                });
            }
            let idx = usize::from(raw_idx);
            let updated_index = idx.checked_sub(i).ok_or(CodecError::InvalidDiff {
                reason: "remove_indexes underflow",
            })?;
            if updated_index >= out.len() {
                return Err(CodecError::InvalidDiff {
                    reason: "remove_indexes index out of range",
                });
            }
            out.remove(updated_index);
        }

        for (i, (raw_idx, value)) in self.insert_indexes.iter().enumerate() {
            if i > 0 && *raw_idx <= self.insert_indexes[i - 1].0 {
                return Err(CodecError::InvalidDiff {
                    reason: "insert_indexes not strictly monotonically increasing",
                });
            }
            let index = usize::from(*raw_idx);
            if index > out.len() {
                return Err(CodecError::InvalidDiff {
                    reason: "insert_indexes index out of range",
                });
            }
            out.insert(index, value.clone());
        }

        Ok(out)
    }
}

impl<T: FcEncode> FcEncode for OrderedDiff<T> {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.remove_indexes.fc_encode(writer)?;
        self.insert_indexes.fc_encode(writer)
    }
}

impl<T: FcDecode> FcDecode for OrderedDiff<T> {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            remove_indexes: Vec::<u16>::fc_decode(reader)?,
            insert_indexes: Vec::<(u16, T)>::fc_decode(reader)?,
        })
    }
}

/// Savanna finalizer authority wire type (`eosio::chain::finalizer_authority`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FinalizerAuthority {
    /// Operator-supplied UTF-8 description.
    pub description: String,
    /// Voting weight.
    pub weight: u64,
    /// 96-byte uncompressed LE affine BLS12-381 G1 public key.
    pub public_key: WireBlsPublicKey,
}

impl FcEncode for FinalizerAuthority {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.description.fc_encode(writer)?;
        self.weight.fc_encode(writer)?;
        self.public_key.fc_encode(writer)
    }
}

impl FcDecode for FinalizerAuthority {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            description: String::fc_decode(reader)?,
            weight: u64::fc_decode(reader)?,
            public_key: WireBlsPublicKey::fc_decode(reader)?,
        })
    }
}

/// Savanna finalizer policy diff (`eosio::chain::finalizer_policy_diff`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FinalizerPolicyDiff {
    /// Sequentially incrementing policy generation.
    pub generation: u32,
    /// Vote weight threshold to finalize blocks.
    pub threshold: u64,
    /// Ordered diff against the previous policy's finalizers.
    pub finalizers_diff: OrderedDiff<FinalizerAuthority>,
}

impl FcEncode for FinalizerPolicyDiff {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.generation.fc_encode(writer)?;
        self.threshold.fc_encode(writer)?;
        self.finalizers_diff.fc_encode(writer)
    }
}

impl FcDecode for FinalizerPolicyDiff {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            generation: u32::fc_decode(reader)?,
            threshold: u64::fc_decode(reader)?,
            finalizers_diff: OrderedDiff::<FinalizerAuthority>::fc_decode(reader)?,
        })
    }
}

/// Savanna finalizer policy wire type (`eosio::chain::finalizer_policy`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FinalizerPolicy {
    /// Sequentially incrementing policy generation.
    pub generation: u32,
    /// Vote weight threshold to finalize blocks.
    pub threshold: u64,
    /// Instant Finality voter set.
    pub finalizers: Vec<FinalizerAuthority>,
}

impl FinalizerPolicy {
    /// Creates a [`FinalizerPolicyDiff`] transitioning from `self` to `target`.
    pub fn create_diff(&self, target: &Self) -> Result<FinalizerPolicyDiff, CodecError> {
        Ok(FinalizerPolicyDiff {
            generation: target.generation,
            threshold: target.threshold,
            finalizers_diff: OrderedDiff::diff(&self.finalizers, &target.finalizers)?,
        })
    }

    /// Applies `diff` to `self`, yielding the updated [`FinalizerPolicy`].
    pub fn apply_diff(&self, diff: &FinalizerPolicyDiff) -> Result<Self, CodecError> {
        Ok(Self {
            generation: diff.generation,
            threshold: diff.threshold,
            finalizers: diff.finalizers_diff.apply(&self.finalizers)?,
        })
    }
}

impl FcEncode for FinalizerPolicy {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.generation.fc_encode(writer)?;
        self.threshold.fc_encode(writer)?;
        self.finalizers.fc_encode(writer)
    }
}

impl FcDecode for FinalizerPolicy {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            generation: u32::fc_decode(reader)?,
            threshold: u64::fc_decode(reader)?,
            finalizers: Vec::<FinalizerAuthority>::fc_decode(reader)?,
        })
    }
}

/// Savanna proposer policy diff (`eosio::chain::proposer_policy_diff`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProposerPolicyDiff {
    /// Sequentially incrementing version of `producer_authority_schedule`.
    pub version: u32,
    /// Block timestamp slot when schedule was proposed.
    pub proposal_time: BlockSlot,
    /// Ordered diff of producer authorities.
    pub producer_auth_diff: OrderedDiff<ProducerAuthority>,
}

impl FcEncode for ProposerPolicyDiff {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.version.fc_encode(writer)?;
        self.proposal_time.fc_encode(writer)?;
        self.producer_auth_diff.fc_encode(writer)
    }
}

impl FcDecode for ProposerPolicyDiff {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            version: u32::fc_decode(reader)?,
            proposal_time: BlockSlot::fc_decode(reader)?,
            producer_auth_diff: OrderedDiff::<ProducerAuthority>::fc_decode(reader)?,
        })
    }
}

/// Savanna proposer policy (`eosio::chain::proposer_policy`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProposerPolicy {
    /// Block timestamp slot when schedule was proposed.
    pub proposal_time: BlockSlot,
    /// Active proposer authority schedule.
    pub proposer_schedule: ProducerAuthoritySchedule,
}

impl ProposerPolicy {
    /// Creates a [`ProposerPolicyDiff`] transitioning from `self` to `target`.
    pub fn create_diff(&self, target: &Self) -> Result<ProposerPolicyDiff, CodecError> {
        Ok(ProposerPolicyDiff {
            version: target.proposer_schedule.version,
            proposal_time: target.proposal_time,
            producer_auth_diff: OrderedDiff::diff(
                &self.proposer_schedule.producers,
                &target.proposer_schedule.producers,
            )?,
        })
    }

    /// Applies `diff` to `self`, yielding the updated [`ProposerPolicy`].
    pub fn apply_diff(&self, diff: &ProposerPolicyDiff) -> Result<Self, CodecError> {
        Ok(Self {
            proposal_time: diff.proposal_time,
            proposer_schedule: ProducerAuthoritySchedule {
                version: diff.version,
                producers: diff
                    .producer_auth_diff
                    .apply(&self.proposer_schedule.producers)?,
            },
        })
    }
}

impl FcEncode for ProposerPolicy {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.proposal_time.fc_encode(writer)?;
        self.proposer_schedule.fc_encode(writer)
    }
}

impl FcDecode for ProposerPolicy {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            proposal_time: BlockSlot::fc_decode(reader)?,
            proposer_schedule: ProducerAuthoritySchedule::fc_decode(reader)?,
        })
    }
}

/// Quorum certificate claim embedded in Savanna `finality_extension` (`eosio::chain::qc_claim_t`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct QcClaim {
    /// Target block number certified by the QC.
    pub block_num: u32,
    /// `true` for a strong QC, `false` for a weak QC.
    pub is_strong_qc: bool,
}

impl FcEncode for QcClaim {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.block_num.fc_encode(writer)?;
        self.is_strong_qc.fc_encode(writer)
    }
}

impl FcDecode for QcClaim {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            block_num: u32::fc_decode(reader)?,
            is_strong_qc: bool::fc_decode(reader)?,
        })
    }
}

/// Quorum certificate signature over one finalizer policy (`eosio::chain::qc_sig_t`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QcSig {
    /// Optional bitset of finalizers casting strong votes.
    pub strong_votes: Option<DynamicBitset>,
    /// Optional bitset of finalizers casting weak votes.
    pub weak_votes: Option<DynamicBitset>,
    /// Aggregated BLS12-381 G2 signature (192 bytes LE affine, length-prefixed on wire).
    pub sig: WireBlsSignature,
}

impl QcSig {
    /// Returns `true` if this QC signature contains weak votes (`qc.hpp:70`).
    #[must_use]
    pub const fn is_weak(&self) -> bool {
        self.weak_votes.is_some()
    }

    /// Returns `true` if this QC signature is purely strong (`qc.hpp:71`).
    #[must_use]
    pub const fn is_strong(&self) -> bool {
        self.weak_votes.is_none()
    }
}

impl FcEncode for QcSig {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.strong_votes.fc_encode(writer)?;
        self.weak_votes.fc_encode(writer)?;
        self.sig.fc_encode(writer)
    }
}

impl FcDecode for QcSig {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            strong_votes: Option::<DynamicBitset>::fc_decode(reader)?,
            weak_votes: Option::<DynamicBitset>::fc_decode(reader)?,
            sig: WireBlsSignature::fc_decode(reader)?,
        })
    }
}

/// Quorum certificate (`eosio::chain::qc_t`, `qc.hpp:87-103`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Qc {
    /// Block number certified by this QC.
    pub block_num: u32,
    /// Signature under the active finalizer policy.
    pub active_policy_sig: QcSig,
    /// Optional signature under a pending finalizer policy during policy transition.
    pub pending_policy_sig: Option<QcSig>,
}

impl Qc {
    /// Returns `true` iff active and (if present) pending policy signatures are strong.
    #[must_use]
    pub fn is_strong(&self) -> bool {
        self.active_policy_sig.is_strong()
            && self
                .pending_policy_sig
                .as_ref()
                .is_none_or(QcSig::is_strong)
    }

    /// Returns `true` iff this QC is weak.
    #[must_use]
    pub fn is_weak(&self) -> bool {
        !self.is_strong()
    }

    /// Derives the [`QcClaim`] summarizing this QC.
    #[must_use]
    pub fn to_qc_claim(&self) -> QcClaim {
        QcClaim {
            block_num: self.block_num,
            is_strong_qc: self.is_strong(),
        }
    }
}

impl FcEncode for Qc {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.block_num.fc_encode(writer)?;
        self.active_policy_sig.fc_encode(writer)?;
        self.pending_policy_sig.fc_encode(writer)
    }
}

impl FcDecode for Qc {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            block_num: u32::fc_decode(reader)?,
            active_policy_sig: QcSig::fc_decode(reader)?,
            pending_policy_sig: Option::<QcSig>::fc_decode(reader)?,
        })
    }
}

/// Raw typed extension pair `(uint16_t, std::vector<char>)` (`eosio::chain::extension`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Extension {
    /// Numeric extension ID.
    pub kind: u16,
    /// `fc::raw`-packed payload bytes.
    pub data: Vec<u8>,
}

impl FcEncode for Extension {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.kind.fc_encode(writer)?;
        writer.write_bytes(&self.data)
    }
}

impl FcDecode for Extension {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let kind = u16::fc_decode(reader)?;
        let data = reader.read_bytes()?.to_vec();
        Ok(Self { kind, data })
    }
}

/// Header extension 0: protocol feature activation (`protocol_feature_activation.hpp`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProtocolFeatureActivation {
    /// Activated protocol feature digests.
    pub protocol_features: Vec<Checksum256>,
}

impl ProtocolFeatureActivation {
    /// Extension ID `0`.
    pub const EXTENSION_ID: u16 = 0;
}

impl FcEncode for ProtocolFeatureActivation {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.protocol_features.fc_encode(writer)
    }
}

impl FcDecode for ProtocolFeatureActivation {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            protocol_features: Vec::<Checksum256>::fc_decode(reader)?,
        })
    }
}

/// Header extension 1: WTMSIG producer schedule change (`producer_schedule.hpp:277`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProducerScheduleChangeExtension(pub ProducerAuthoritySchedule);

impl ProducerScheduleChangeExtension {
    /// Extension ID `1`.
    pub const EXTENSION_ID: u16 = 1;
}

impl FcEncode for ProducerScheduleChangeExtension {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.0.fc_encode(writer)
    }
}

impl FcDecode for ProducerScheduleChangeExtension {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self(ProducerAuthoritySchedule::fc_decode(reader)?))
    }
}

/// Header extension 2: Savanna finality extension (`finality_extension.hpp`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FinalityExtension {
    /// Latest QC claim referenced by this block.
    pub qc_claim: QcClaim,
    /// Optional proposed finalizer policy diff.
    pub new_finalizer_policy_diff: Option<FinalizerPolicyDiff>,
    /// Optional proposed proposer policy diff.
    pub new_proposer_policy_diff: Option<ProposerPolicyDiff>,
}

impl FinalityExtension {
    /// Extension ID `2`.
    pub const EXTENSION_ID: u16 = 2;
}

impl FcEncode for FinalityExtension {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.qc_claim.fc_encode(writer)?;
        self.new_finalizer_policy_diff.fc_encode(writer)?;
        self.new_proposer_policy_diff.fc_encode(writer)
    }
}

impl FcDecode for FinalityExtension {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            qc_claim: QcClaim::fc_decode(reader)?,
            new_finalizer_policy_diff: Option::<FinalizerPolicyDiff>::fc_decode(reader)?,
            new_proposer_policy_diff: Option::<ProposerPolicyDiff>::fc_decode(reader)?,
        })
    }
}

/// Decoded block header extension (`eosio::chain::block_header_extension`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HeaderExtension {
    /// ID 0: Protocol feature activations.
    ProtocolFeatureActivation(ProtocolFeatureActivation),
    /// ID 1: WTMSIG producer schedule change.
    ProducerScheduleChange(ProducerScheduleChangeExtension),
    /// ID 2: Savanna finality extension.
    Finality(FinalityExtension),
}

impl HeaderExtension {
    /// Returns the wire extension ID.
    #[must_use]
    pub const fn extension_id(&self) -> u16 {
        match self {
            Self::ProtocolFeatureActivation(_) => ProtocolFeatureActivation::EXTENSION_ID,
            Self::ProducerScheduleChange(_) => ProducerScheduleChangeExtension::EXTENSION_ID,
            Self::Finality(_) => FinalityExtension::EXTENSION_ID,
        }
    }

    /// Encodes this typed extension into a raw wire [`Extension`].
    pub fn to_extension(&self) -> Result<Extension, CodecError> {
        let data = match self {
            Self::ProtocolFeatureActivation(ext) => ext.to_fc_bytes()?,
            Self::ProducerScheduleChange(ext) => ext.to_fc_bytes()?,
            Self::Finality(ext) => ext.to_fc_bytes()?,
        };
        Ok(Extension {
            kind: self.extension_id(),
            data,
        })
    }

    /// Decodes a raw wire [`Extension`] into a typed [`HeaderExtension`], rejecting
    /// unsupported IDs and trailing unread bytes.
    pub fn from_extension(ext: &Extension) -> Result<Self, CodecError> {
        match ext.kind {
            ProtocolFeatureActivation::EXTENSION_ID => Ok(Self::ProtocolFeatureActivation(
                ProtocolFeatureActivation::from_fc_bytes_exact(
                    &ext.data,
                    "ProtocolFeatureActivation",
                )?,
            )),
            ProducerScheduleChangeExtension::EXTENSION_ID => Ok(Self::ProducerScheduleChange(
                ProducerScheduleChangeExtension::from_fc_bytes_exact(
                    &ext.data,
                    "ProducerScheduleChangeExtension",
                )?,
            )),
            FinalityExtension::EXTENSION_ID => Ok(Self::Finality(
                FinalityExtension::from_fc_bytes_exact(&ext.data, "FinalityExtension")?,
            )),
            _ => Err(CodecError::InvalidExtension {
                reason: "unsupported block header extension id",
            }),
        }
    }
}

/// Block extension 2: additional producer signatures (`block.hpp:55-62`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AdditionalBlockSignaturesExtension {
    /// Additional producer signatures beyond `producer_signature`.
    pub signatures: Vec<WireSignature>,
}

impl AdditionalBlockSignaturesExtension {
    /// Extension ID `2`.
    pub const EXTENSION_ID: u16 = 2;
}

impl FcEncode for AdditionalBlockSignaturesExtension {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.signatures.fc_encode(writer)
    }
}

impl FcDecode for AdditionalBlockSignaturesExtension {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            signatures: Vec::<WireSignature>::fc_decode(reader)?,
        })
    }
}

/// Block extension 3: Savanna quorum certificate (`block.hpp:64-71`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumCertificateExtension {
    /// Aggregated quorum certificate.
    pub qc: Qc,
}

impl QuorumCertificateExtension {
    /// Extension ID `3`.
    pub const EXTENSION_ID: u16 = 3;
}

impl FcEncode for QuorumCertificateExtension {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.qc.fc_encode(writer)
    }
}

impl FcDecode for QuorumCertificateExtension {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            qc: Qc::fc_decode(reader)?,
        })
    }
}

/// Decoded signed-block extension (`eosio::chain::block_extension`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlockExtension {
    /// ID 2: Additional WTMSIG block signatures.
    AdditionalBlockSignatures(AdditionalBlockSignaturesExtension),
    /// ID 3: Savanna quorum certificate (boxed to keep enum size compact).
    QuorumCertificate(Box<QuorumCertificateExtension>),
}

impl BlockExtension {
    /// Returns the wire extension ID.
    #[must_use]
    pub const fn extension_id(&self) -> u16 {
        match self {
            Self::AdditionalBlockSignatures(_) => AdditionalBlockSignaturesExtension::EXTENSION_ID,
            Self::QuorumCertificate(_) => QuorumCertificateExtension::EXTENSION_ID,
        }
    }

    /// Encodes this typed block extension into a raw wire [`Extension`].
    pub fn to_extension(&self) -> Result<Extension, CodecError> {
        let data = match self {
            Self::AdditionalBlockSignatures(ext) => ext.to_fc_bytes()?,
            Self::QuorumCertificate(ext) => ext.to_fc_bytes()?,
        };
        Ok(Extension {
            kind: self.extension_id(),
            data,
        })
    }

    /// Decodes a raw wire [`Extension`] into a typed [`BlockExtension`].
    pub fn from_extension(ext: &Extension) -> Result<Self, CodecError> {
        match ext.kind {
            AdditionalBlockSignaturesExtension::EXTENSION_ID => {
                Ok(Self::AdditionalBlockSignatures(
                    AdditionalBlockSignaturesExtension::from_fc_bytes_exact(
                        &ext.data,
                        "AdditionalBlockSignaturesExtension",
                    )?,
                ))
            }
            QuorumCertificateExtension::EXTENSION_ID => Ok(Self::QuorumCertificate(Box::new(
                QuorumCertificateExtension::from_fc_bytes_exact(
                    &ext.data,
                    "QuorumCertificateExtension",
                )?,
            ))),
            _ => Err(CodecError::InvalidExtension {
                reason: "unsupported signed block extension id",
            }),
        }
    }
}

/// Consensus block header (`eosio::chain::block_header`, `block_header.hpp:31-105`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    /// Block production slot.
    pub timestamp: BlockSlot,
    /// Block producer account name.
    pub producer: Name,
    /// Legacy confirmation count (`0` after Savanna instant finality activates).
    pub confirmed: u16,
    /// Previous block ID (`Checksum256::ZERO` for block 1).
    pub previous: Checksum256,
    /// Merkle root of transaction receipts.
    pub transaction_mroot: Checksum256,
    /// Legacy action receipt root, or Savanna finality tree root.
    pub action_mroot: Checksum256,
    /// Active producer schedule version (`PROPER_SVNN_SCHEDULE_VERSION` for Proper Savanna blocks).
    pub schedule_version: u32,
    /// Deprecated pre-WTMSIG producer schedule.
    pub new_producers: Option<LegacyProducerSchedule>,
    /// Strictly ascending typed header extensions.
    pub header_extensions: Vec<Extension>,
}

impl Default for BlockHeader {
    fn default() -> Self {
        Self {
            timestamp: BlockSlot::ZERO,
            producer: Name::EMPTY,
            confirmed: 1,
            previous: Checksum256::ZERO,
            transaction_mroot: Checksum256::ZERO,
            action_mroot: Checksum256::ZERO,
            schedule_version: 0,
            new_producers: None,
            header_extensions: Vec::new(),
        }
    }
}

impl BlockHeader {
    /// Schedule version sentinel indicating a Proper Savanna Block (`1 << 31`, `block_header.hpp:86`).
    pub const PROPER_SVNN_SCHEDULE_VERSION: u32 = 1u32 << 31;

    /// Extracts the big-endian block number embedded in bytes `0..4` of a block ID
    /// (`block_header.cpp:14-17`).
    #[must_use]
    pub const fn num_from_id(id: &Checksum256) -> u32 {
        u32::from_be_bytes([id.0[0], id.0[1], id.0[2], id.0[3]])
    }

    /// Computes this block's number as `num_from_id(previous) + 1`.
    #[must_use]
    pub const fn block_num(&self) -> u32 {
        Self::num_from_id(&self.previous).wrapping_add(1)
    }

    /// Computes `SHA-256(fc::raw::pack(header))` excluding `producer_signature`
    /// (`block_header.cpp:9-12`).
    pub fn digest(&self) -> Result<Checksum256, CodecError> {
        let packed = self.to_fc_bytes()?;
        let hash = Sha256::digest(&packed);
        let mut out = [0u8; 32];
        out.copy_from_slice(&hash);
        Ok(Checksum256(out))
    }

    /// Computes the consensus `block_id_type`: `digest()` with bytes `0..4` overwritten by
    /// `block_num().to_be_bytes()` (`block_header.cpp:19-26`).
    pub fn block_id(&self) -> Result<Checksum256, CodecError> {
        let mut id = self.digest()?;
        id.0[0..4].copy_from_slice(&self.block_num().to_be_bytes());
        Ok(id)
    }

    /// Returns `true` if `schedule_version == PROPER_SVNN_SCHEDULE_VERSION`.
    #[must_use]
    pub const fn is_proper_svnn_block(&self) -> bool {
        self.schedule_version == Self::PROPER_SVNN_SCHEDULE_VERSION
    }

    /// Returns `true` if no `finality_extension` (ID 2) is present.
    #[must_use]
    pub fn is_legacy_block(&self) -> bool {
        !self.contains_header_extension(FinalityExtension::EXTENSION_ID)
    }

    /// Returns `true` if `header_extensions` contains an entry with `extension_id`.
    #[must_use]
    pub fn contains_header_extension(&self, extension_id: u16) -> bool {
        self.header_extensions
            .iter()
            .any(|e| e.kind == extension_id)
    }

    /// Validates ascending order, uniqueness, and decoding of all `header_extensions`
    /// (`block_header.cpp:28-66`).
    pub fn validate_and_extract_header_extensions(
        &self,
    ) -> Result<Vec<HeaderExtension>, CodecError> {
        let mut out = Vec::with_capacity(self.header_extensions.len());
        let mut prev_id: Option<u16> = None;

        for ext in &self.header_extensions {
            if let Some(prev) = prev_id {
                if ext.kind < prev {
                    return Err(CodecError::InvalidExtension {
                        reason: "block header extensions are not in ascending id order",
                    });
                }
                // All 3 upstream header extensions (IDs 0, 1, 2) enforce_unique() == true.
                if ext.kind == prev {
                    return Err(CodecError::InvalidExtension {
                        reason: "duplicate unique block header extension id",
                    });
                }
            }
            out.push(HeaderExtension::from_extension(ext)?);
            prev_id = Some(ext.kind);
        }

        Ok(out)
    }

    /// Extracts and decodes the Savanna [`FinalityExtension`] (ID 2), if present.
    pub fn extract_finality_extension(&self) -> Result<Option<FinalityExtension>, CodecError> {
        for ext in &self.header_extensions {
            if ext.kind > FinalityExtension::EXTENSION_ID {
                break;
            }
            if ext.kind == FinalityExtension::EXTENSION_ID {
                return Ok(Some(FinalityExtension::from_fc_bytes_exact(
                    &ext.data,
                    "FinalityExtension",
                )?));
            }
        }
        Ok(None)
    }
}

impl FcEncode for BlockHeader {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.timestamp.fc_encode(writer)?;
        self.producer.fc_encode(writer)?;
        self.confirmed.fc_encode(writer)?;
        self.previous.fc_encode(writer)?;
        self.transaction_mroot.fc_encode(writer)?;
        self.action_mroot.fc_encode(writer)?;
        self.schedule_version.fc_encode(writer)?;
        self.new_producers.fc_encode(writer)?;
        self.header_extensions.fc_encode(writer)
    }
}

impl FcDecode for BlockHeader {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            timestamp: BlockSlot::fc_decode(reader)?,
            producer: Name::fc_decode(reader)?,
            confirmed: u16::fc_decode(reader)?,
            previous: Checksum256::fc_decode(reader)?,
            transaction_mroot: Checksum256::fc_decode(reader)?,
            action_mroot: Checksum256::fc_decode(reader)?,
            schedule_version: u32::fc_decode(reader)?,
            new_producers: Option::<LegacyProducerSchedule>::fc_decode(reader)?,
            header_extensions: Vec::<Extension>::fc_decode(reader)?,
        })
    }
}

/// Signed block header (`eosio::chain::signed_block_header`, `block_header.hpp:108-111`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedBlockHeader {
    /// Consensus block header.
    pub header: BlockHeader,
    /// Block producer signature (excluded from `header.digest()` / `header.block_id()`).
    pub producer_signature: WireSignature,
}

impl SignedBlockHeader {
    /// Delegates to [`BlockHeader::block_num`].
    #[must_use]
    pub const fn block_num(&self) -> u32 {
        self.header.block_num()
    }

    /// Delegates to [`BlockHeader::digest`] (excludes `producer_signature`).
    pub fn digest(&self) -> Result<Checksum256, CodecError> {
        self.header.digest()
    }

    /// Delegates to [`BlockHeader::block_id`] (excludes `producer_signature`).
    pub fn block_id(&self) -> Result<Checksum256, CodecError> {
        self.header.block_id()
    }
}

impl FcEncode for SignedBlockHeader {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.header.fc_encode(writer)?;
        self.producer_signature.fc_encode(writer)
    }
}

impl FcDecode for SignedBlockHeader {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            header: BlockHeader::fc_decode(reader)?,
            producer_signature: WireSignature::fc_decode(reader)?,
        })
    }
}

mod serde_bytes_33 {
    use serde::{Deserialize, Deserializer, Serializer, de};

    pub fn serialize<S: Serializer>(bytes: &[u8; 33], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 33], D::Error> {
        let v = Vec::<u8>::deserialize(d)?;
        if v.len() != 33 {
            return Err(de::Error::invalid_length(v.len(), &"33 bytes"));
        }
        let mut out = [0u8; 33];
        out.copy_from_slice(&v);
        Ok(out)
    }
}

mod serde_bytes_65 {
    use serde::{Deserialize, Deserializer, Serializer, de};

    pub fn serialize<S: Serializer>(bytes: &[u8; 65], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 65], D::Error> {
        let v = Vec::<u8>::deserialize(d)?;
        if v.len() != 65 {
            return Err(de::Error::invalid_length(v.len(), &"65 bytes"));
        }
        let mut out = [0u8; 65];
        out.copy_from_slice(&v);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use core::str::FromStr;

    use super::*;

    #[test]
    fn ordered_diff_matches_spring_doc_example_and_edge_cases() {
        // Exact example from Spring `libraries/libfc/include/fc/container/ordered_diff.hpp:18-22`.
        let source = vec!['a', 'b', 'f', 'c', 'd'];
        let target = vec!['b', 'f', 'c', 'd', 'e', 'h'];
        let diff = OrderedDiff::diff(&source, &target).expect("diff");
        assert_eq!(diff.remove_indexes, vec![0]);
        assert_eq!(diff.insert_indexes, vec![(4, 'e'), (5, 'h')]);
        assert_eq!(diff.apply(&source).expect("apply"), target);

        // Replacement in the middle and at the end.
        let s2 = vec![1u32, 2, 3, 4];
        let t2 = vec![1u32, 9, 3, 8];
        let d2 = OrderedDiff::diff(&s2, &t2).expect("diff2");
        assert_eq!(d2.apply(&s2).expect("apply2"), t2);

        // Empty -> populated -> empty.
        let d3 = OrderedDiff::diff(&[], &t2).expect("diff3");
        assert_eq!(d3.apply(&[]).expect("apply3"), t2);
        let d4 = OrderedDiff::diff(&t2, &[]).expect("diff4");
        assert_eq!(d4.apply(&t2).expect("apply4"), Vec::<u32>::new());

        // Reject non-monotonic remove_indexes & out-of-range insert_indexes.
        let bad_rem = OrderedDiff::<u32> {
            remove_indexes: vec![2, 2],
            insert_indexes: vec![],
        };
        assert!(bad_rem.apply(&s2).is_err());

        let bad_ins = OrderedDiff::<u32> {
            remove_indexes: vec![],
            insert_indexes: vec![(5, 99)],
        };
        assert!(bad_ins.apply(&s2).is_err());
    }

    #[test]
    fn block_id_overwrites_first_four_bytes_with_be_block_num() {
        // Previous block ID encodes block 480_385_479 (0x1ca2_1ec7) in bytes 0..4 BE.
        let mut prev_bytes = [0xab_u8; 32];
        prev_bytes[0..4].copy_from_slice(&480_385_479u32.to_be_bytes());
        let header = BlockHeader {
            timestamp: BlockSlot(777_000_000),
            producer: Name::from_str("eosriobrazil").expect("valid name"),
            confirmed: 0,
            previous: Checksum256(prev_bytes),
            transaction_mroot: Checksum256([0x11; 32]),
            action_mroot: Checksum256([0x22; 32]),
            schedule_version: BlockHeader::PROPER_SVNN_SCHEDULE_VERSION,
            new_producers: None,
            header_extensions: vec![],
        };

        assert_eq!(header.block_num(), 480_385_480);
        assert!(header.is_proper_svnn_block());

        let digest = header.digest().expect("digest");
        let block_id = header.block_id().expect("block_id");
        assert_eq!(BlockHeader::num_from_id(&block_id), 480_385_480);
        assert_eq!(&block_id.0[0..4], &480_385_480u32.to_be_bytes());
        assert_eq!(&block_id.0[4..32], &digest.0[4..32]);

        // SignedBlockHeader::block_id() MUST exclude producer_signature!
        let signed = SignedBlockHeader {
            header: header.clone(),
            producer_signature: WireSignature::K1([0x1f; 65]),
        };
        assert_eq!(signed.block_id().expect("signed id"), block_id);
        let wire = signed.to_fc_bytes().expect("encode signed header");
        let decoded =
            SignedBlockHeader::from_fc_bytes_exact(&wire, "SignedBlockHeader").expect("decode");
        assert_eq!(decoded, signed);
    }

    #[test]
    fn savanna_finality_extension_and_qc_wire_round_trip() {
        // Mirrors Spring `unittests/block_header_tests.cpp:68-104`
        // (`finality_extension_with_values_test`).
        let base_fin = FinalizerPolicy::default();
        let target_fin = FinalizerPolicy {
            generation: 1,
            threshold: 100,
            finalizers: vec![FinalizerAuthority {
                description: "test description".to_owned(),
                weight: 50,
                public_key: WireBlsPublicKey([0x42; 96]),
            }],
        };
        let fin_diff = base_fin.create_diff(&target_fin).expect("fin diff");
        assert_eq!(base_fin.apply_diff(&fin_diff).expect("apply"), target_fin);

        let prop_diff = ProposerPolicyDiff {
            version: 1,
            proposal_time: BlockSlot(200),
            producer_auth_diff: OrderedDiff::default(),
        };
        let finality_ext = FinalityExtension {
            qc_claim: QcClaim {
                block_num: 10,
                is_strong_qc: true,
            },
            new_finalizer_policy_diff: Some(fin_diff),
            new_proposer_policy_diff: Some(prop_diff),
        };

        // Verify BLS pubkey in FinalizerAuthority wire bytes carries Spring's `varuint32(96)` prefix.
        let fin_bytes = finality_ext.to_fc_bytes().expect("encode finality_ext");
        // qc_claim: u32(10) [4B] + bool(true) [1B] = 5B
        // opt Some(fin_diff): bool(true) [1B] + gen(1) [4B] + thresh(100) [8B]
        // remove_indexes: varuint32(0) [1B]
        // insert_indexes: varuint32(1) [1B] + idx(0u16) [2B] + desc(16 + "test description") [17B] + weight(50) [8B] + bls_pk(varuint32(96) [1B] + 96B)
        assert_eq!(&fin_bytes[0..5], &[10, 0, 0, 0, 1]);
        let bls_len_offset = 5 + 1 + 4 + 8 + 1 + 1 + 2 + (1 + 16) + 8;
        assert_eq!(fin_bytes[bls_len_offset], 96);
        assert_eq!(
            &fin_bytes[bls_len_offset + 1..bls_len_offset + 97],
            &[0x42; 96]
        );

        let raw_ext = HeaderExtension::Finality(finality_ext.clone())
            .to_extension()
            .expect("to_extension");
        assert_eq!(raw_ext.kind, FinalityExtension::EXTENSION_ID);

        let header = BlockHeader {
            schedule_version: BlockHeader::PROPER_SVNN_SCHEDULE_VERSION,
            confirmed: 0,
            header_extensions: vec![raw_ext.clone()],
            ..BlockHeader::default()
        };
        assert!(!header.is_legacy_block());
        let extracted = header
            .validate_and_extract_header_extensions()
            .expect("validate");
        assert_eq!(
            extracted,
            vec![HeaderExtension::Finality(finality_ext.clone())]
        );
        assert_eq!(
            header.extract_finality_extension().expect("extract"),
            Some(finality_ext)
        );

        // Duplicate finality_extension MUST be rejected (`finality_extension_uniqueness_test`).
        let dup_header = BlockHeader {
            header_extensions: vec![raw_ext.clone(), raw_ext],
            ..BlockHeader::default()
        };
        assert!(dup_header.validate_and_extract_header_extensions().is_err());

        // QuorumCertificateExtension wire check (including varuint32(192) = [0xc0, 0x01] BLS sig prefix).
        let mut strong = DynamicBitset::new(21);
        for i in 0..15 {
            strong.set(i, true);
        }
        let qc = Qc {
            block_num: 10,
            active_policy_sig: QcSig {
                strong_votes: Some(strong),
                weak_votes: None,
                sig: WireBlsSignature([0x77; 192]),
            },
            pending_policy_sig: None,
        };
        assert!(qc.is_strong());
        assert_eq!(
            qc.to_qc_claim(),
            QcClaim {
                block_num: 10,
                is_strong_qc: true
            }
        );
        let qc_ext = BlockExtension::QuorumCertificate(Box::new(QuorumCertificateExtension { qc }))
            .to_extension()
            .expect("encode qc ext");
        assert_eq!(qc_ext.kind, QuorumCertificateExtension::EXTENSION_ID);
        // Confirm varuint32(192) = [0xc0, 0x01] appears immediately before the 192 sig bytes:
        // block_num(4) + strong_some(1) + bitset(1 + 3) + weak_none(1) = 10
        assert_eq!(&qc_ext.data[10..12], &[0xc0, 0x01]);
        assert_eq!(&qc_ext.data[12..204], &[0x77; 192]);
        let decoded_qc_ext = BlockExtension::from_extension(&qc_ext).expect("decode qc ext");
        assert_eq!(decoded_qc_ext.extension_id(), 3);
    }
}
