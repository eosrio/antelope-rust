//! Phase 2 consensus transaction, action, receipt, signed-block, and Savanna
//! incremental Merkle wire types (`action.hpp`, `action_receipt.hpp`,
//! `transaction.{hpp,cpp}`, `block.hpp`, `trace.hpp`, `incremental_merkle.hpp`).

use std::collections::BTreeMap;
use std::io::Write;

use flate2::write::ZlibEncoder;
use flate2::{Compression, Decompress, FlushDecompress, Status};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::block::{BlockHeader, Extension, SignedBlockHeader, WireSignature};
use crate::codec::{
    CodecError, FcBytes, FcDecode, FcEncode, FcReader, FcSha256Writer, FcWriter, VarUint32,
    varuint32_encoded_len,
};
use crate::identity::SPRING_PROFILE_ID;
use crate::spec::validate_profile_id;
use crate::{BlockSlot, Checksum256, Name};

/// Maximum byte length of a profile module's receipt extension payload (`1..=1024` bytes).
pub const MAX_RECEIPT_EXTENSION_BYTES: usize = 1024;

/// Domain separation prefix hashed with the receipt extension's `(domain, payload)` field.
pub const RECEIPT_EXTENSION_FIELD_DOMAIN: &[u8] = b"antelope:receipt_ext:field:v1\0";

/// Domain separation prefix for extended Savanna action-receipt leaf digests.
///
/// Combined with `core_leaf` (32 bytes), `ext_digest` (32 bytes), and `u32_le(payload.len())`
/// (4 bytes), the outer SHA-256 input is 100 bytes — distinct from 64-byte Merkle interior nodes,
/// 96-byte unextended Spring Savanna leaves, and 97-byte `sync_call` extended action digests.
pub const RECEIPT_EXTENSION_SAVANNA_DOMAIN: &[u8] = b"antelope:receipt_ext:savanna:v1\0";

/// Domain separation prefix for extended Legacy DPoS action-receipt leaf digests.
pub const RECEIPT_EXTENSION_LEGACY_DOMAIN: &[u8] = b"antelope:receipt_ext:legacy:v1\0";

/// Maximum decompressed byte length for zlib `packed_transaction` payloads
/// (`libraries/chain/transaction.cpp:210`: 1 MiB zip-bomb guard).
pub const MAX_DECOMPRESSED_TRX_BYTES: usize = 1024 * 1024;

/// Fixed unprunable network overhead billed per `packed_transaction`
/// (`libraries/chain/include/eosio/chain/config.hpp:111`).
pub const FIXED_NET_OVERHEAD_OF_PACKED_TRX: u32 = 16;

/// Light-header protocol major version used in [`FinalityLeafNode`] (`block_header_state.hpp:13`).
pub const FINALITY_LEAF_VERSION_MAJOR: u32 = 1;

/// Light-header protocol minor version used in [`FinalityLeafNode`] (`block_header_state.hpp:14`).
pub const FINALITY_LEAF_VERSION_MINOR: u32 = 0;

/// Account + permission pair (`eosio::chain::permission_level`, `action.hpp:8-11`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct PermissionLevel {
    /// Authorizing account name.
    pub actor: Name,
    /// Permission name (e.g. `active`, `owner`, `eosio.code`).
    pub permission: Name,
}

impl PermissionLevel {
    #[inline]
    fn write_to_sha256(&self, w: &mut FcSha256Writer) {
        w.write_name(self.actor);
        w.write_name(self.permission);
    }
}

impl FcEncode for PermissionLevel {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.actor.fc_encode(writer)?;
        self.permission.fc_encode(writer)
    }
}

impl FcDecode for PermissionLevel {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            actor: Name::fc_decode(reader)?,
            permission: Name::fc_decode(reader)?,
        })
    }
}

/// Consensus action (`eosio::chain::action`, `action.hpp:56-101`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Action {
    /// Contract account implementing the action.
    pub account: Name,
    /// Action name.
    pub name: Name,
    /// Declared authorizations.
    pub authorization: Vec<PermissionLevel>,
    /// Binary action payload (`fc::raw`-encoded parameters).
    pub data: Vec<u8>,
}

impl Action {
    /// Streams canonical `fc::raw` bytes of this action into [`FcSha256Writer`] without allocating.
    pub fn write_to_sha256(&self, w: &mut FcSha256Writer) -> Result<(), CodecError> {
        w.write_name(self.account);
        w.write_name(self.name);
        let auth_len =
            u32::try_from(self.authorization.len()).map_err(|_| CodecError::ArrayTooLarge {
                len: self.authorization.len(),
            })?;
        w.write_varuint32(auth_len);
        for perm in &self.authorization {
            perm.write_to_sha256(w);
        }
        w.write_bytes(&self.data)
    }

    /// Computes the pre-`ACTION_RETURN_VALUE` legacy action digest `SHA-256(fc::raw::pack(self))`
    /// (`apply_context.cpp:139`) using zero-allocation streaming SHA-256.
    pub fn digest_legacy(&self) -> Result<Checksum256, CodecError> {
        let mut w = FcSha256Writer::new();
        self.write_to_sha256(&mut w)?;
        Ok(w.finalize())
    }

    /// Computes the post-`ACTION_RETURN_VALUE` action digest matching Spring
    /// `generate_action_digest(act, action_output)` (`action.hpp:98-101`):
    ///
    /// `SHA-256(SHA-256(fc::raw::pack(account, name, authorization)) || SHA-256(fc::raw::pack(data) || fc::raw::pack(return_value)))`.
    ///
    /// Streams directly into [`FcSha256Writer`] with zero intermediate heap allocations.
    pub fn digest(&self, return_value: &[u8]) -> Result<Checksum256, CodecError> {
        let mut base_w = FcSha256Writer::new();
        base_w.write_name(self.account);
        base_w.write_name(self.name);
        let auth_len =
            u32::try_from(self.authorization.len()).map_err(|_| CodecError::ArrayTooLarge {
                len: self.authorization.len(),
            })?;
        base_w.write_varuint32(auth_len);
        for perm in &self.authorization {
            perm.write_to_sha256(&mut base_w);
        }
        let base_hash = base_w.finalize();

        let mut payload_w = FcSha256Writer::new();
        payload_w.write_bytes(&self.data)?;
        payload_w.write_bytes(return_value)?;
        let payload_hash = payload_w.finalize();

        Ok(sha256_concat(&base_hash, &payload_hash))
    }
}

impl FcEncode for Action {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.account.fc_encode(writer)?;
        self.name.fc_encode(writer)?;
        self.authorization.fc_encode(writer)?;
        writer.write_bytes(&self.data)
    }
}

impl FcDecode for Action {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            account: Name::fc_decode(reader)?,
            name: Name::fc_decode(reader)?,
            authorization: Vec::<PermissionLevel>::fc_decode(reader)?,
            data: reader.read_bytes()?.to_vec(),
        })
    }
}

/// One length-bounded, domain-separated receipt extension field attached by a non-Spring
/// profile module to an [`ActionReceipt`].
///
/// Core fields of [`ActionReceipt`] are never removed, reordered, or rewritten; this extension
/// is strictly additive and completely absent (`None`) on built-in `"spring"` (and on any action
/// where the active profile's receipt extension hook emits no bytes).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct ActionReceiptExtension {
    /// Owning profile identifier (`validate_profile_id`, never `"spring"`), stamped by core.
    pub domain: String,
    /// Bounded opaque extension payload (`1..=MAX_RECEIPT_EXTENSION_BYTES` bytes).
    pub payload: Vec<u8>,
}

impl<'de> Deserialize<'de> for ActionReceiptExtension {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct RawActionReceiptExtension {
            domain: String,
            payload: Vec<u8>,
        }

        let raw = RawActionReceiptExtension::deserialize(deserializer)?;
        Self::new(raw.domain, raw.payload).map_err(serde::de::Error::custom)
    }
}

impl ActionReceiptExtension {
    /// Validates and constructs a domain-separated [`ActionReceiptExtension`].
    pub fn new(domain: impl Into<String>, payload: Vec<u8>) -> Result<Self, CodecError> {
        let ext = Self {
            domain: domain.into(),
            payload,
        };
        ext.validate()?;
        Ok(ext)
    }

    /// Enforces domain and byte-length bounds (`domain != "spring"`, valid profile ID grammar,
    /// `1 <= payload.len() <= MAX_RECEIPT_EXTENSION_BYTES`).
    pub fn validate(&self) -> Result<(), CodecError> {
        if self.domain == SPRING_PROFILE_ID || validate_profile_id(&self.domain).is_err() {
            return Err(CodecError::InvalidExtension {
                reason: "action receipt extension domain must be a valid non-spring profile_id",
            });
        }
        if self.payload.is_empty() {
            return Err(CodecError::InvalidExtension {
                reason: "action receipt extension payload must not be empty",
            });
        }
        if self.payload.len() > MAX_RECEIPT_EXTENSION_BYTES {
            return Err(CodecError::InvalidExtension {
                reason: "action receipt extension payload exceeds MAX_RECEIPT_EXTENSION_BYTES",
            });
        }
        Ok(())
    }

    /// Computes the canonical domain-separated SHA-256 digest of this receipt extension field:
    /// `SHA-256(RECEIPT_EXTENSION_FIELD_DOMAIN || fc_str(domain) || fc_bytes(payload))`.
    pub fn digest(&self) -> Result<Checksum256, CodecError> {
        self.validate()?;
        let mut w = FcSha256Writer::new();
        w.write_raw(RECEIPT_EXTENSION_FIELD_DOMAIN);
        w.write_str(&self.domain)?;
        w.write_bytes(&self.payload)?;
        Ok(w.finalize())
    }
}

impl FcEncode for ActionReceiptExtension {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.validate()?;
        writer.write_str(&self.domain)?;
        writer.write_bytes(&self.payload)
    }
}

impl FcDecode for ActionReceiptExtension {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let domain = reader.read_string()?;
        let payload = reader.read_bytes()?.to_vec();
        Self::new(domain, payload)
    }
}

/// Receipt emitted for every executed action/notification (`eosio::chain::action_receipt`,
/// `action_receipt.hpp:11-23` and `trace.hpp:49-91`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ActionReceipt {
    /// Account whose handler executed (differs from `action.account` on notifications).
    pub receiver: Name,
    /// Action digest (`Action::digest(return_value)` when `ACTION_RETURN_VALUE` is active).
    pub act_digest: Checksum256,
    /// Monotonic chain-wide executed action sequence number.
    pub global_sequence: u64,
    /// Monotonic per-receiver executed action sequence number.
    pub recv_sequence: u64,
    /// Per-authorizing-account sequence numbers sorted by `Name` (`flat_map<account_name, uint64_t>`).
    pub auth_sequence: BTreeMap<Name, u64>,
    /// `code_sequence` of `action.account` after executing this action.
    pub code_sequence: VarUint32,
    /// `abi_sequence` of `action.account` after executing this action.
    pub abi_sequence: VarUint32,
}

impl ActionReceipt {
    /// Computes the Savanna IBC witness hash (`action_trace::savanna_witness_hash`, `trace.hpp:50-61`):
    /// `SHA-256(fc::raw::pack(global_sequence, auth_sequence, code_sequence, abi_sequence))`.
    ///
    /// Streams directly into [`FcSha256Writer`] with zero heap allocations.
    pub fn savanna_witness_hash(&self) -> Result<Checksum256, CodecError> {
        let mut w = FcSha256Writer::new();
        w.write_u64(self.global_sequence);
        stream_auth_sequence(&self.auth_sequence, &mut w)?;
        w.write_varuint32(self.code_sequence.0);
        w.write_varuint32(self.abi_sequence.0);
        Ok(w.finalize())
    }

    /// Computes the Savanna action-receipt leaf digest (`action_trace::digest_savanna`, `trace.hpp:63-76`)
    /// hashed into Savanna's per-block `action_mroot`:
    /// `SHA-256(fc::raw::pack(receiver, recv_sequence, act_account, act_name, act_digest, savanna_witness_hash()))`.
    ///
    /// Streams directly into [`FcSha256Writer`] with zero heap allocations.
    pub fn digest_savanna(
        &self,
        act_account: Name,
        act_name: Name,
    ) -> Result<Checksum256, CodecError> {
        let witness = self.savanna_witness_hash()?;
        let mut w = FcSha256Writer::new();
        w.write_name(self.receiver);
        w.write_u64(self.recv_sequence);
        w.write_name(act_account);
        w.write_name(act_name);
        w.write_checksum(&self.act_digest);
        w.write_checksum(&witness);
        Ok(w.finalize())
    }

    /// Computes the Legacy DPoS action-receipt leaf digest (`action_trace::digest_legacy`, `trace.hpp:78-91`):
    /// `SHA-256(fc::raw::pack(self))` using zero-allocation streaming SHA-256.
    pub fn digest_legacy(&self) -> Result<Checksum256, CodecError> {
        let mut w = FcSha256Writer::new();
        w.write_name(self.receiver);
        w.write_checksum(&self.act_digest);
        w.write_u64(self.global_sequence);
        w.write_u64(self.recv_sequence);
        stream_auth_sequence(&self.auth_sequence, &mut w)?;
        w.write_varuint32(self.code_sequence.0);
        w.write_varuint32(self.abi_sequence.0);
        Ok(w.finalize())
    }

    /// Single canonical Savanna action-receipt leaf digest with an optional length-bounded,
    /// domain-separated [`ActionReceiptExtension`].
    ///
    /// - When `extension` is `None`: returns [`Self::digest_savanna`] byte-identically.
    /// - When `extension` is `Some(ext)`: commits to `core_leaf` plus `ext.digest()` under
    ///   [`RECEIPT_EXTENSION_SAVANNA_DOMAIN`] (`100`-byte outer hash input).
    #[inline]
    pub fn digest_savanna_with_extension(
        &self,
        act_account: Name,
        act_name: Name,
        extension: Option<&ActionReceiptExtension>,
    ) -> Result<Checksum256, CodecError> {
        let core_leaf = self.digest_savanna(act_account, act_name)?;
        match extension {
            None => Ok(core_leaf),
            Some(ext) => Self::extend_savanna_leaf(core_leaf, ext),
        }
    }

    #[inline(never)]
    fn extend_savanna_leaf(
        core_leaf: Checksum256,
        ext: &ActionReceiptExtension,
    ) -> Result<Checksum256, CodecError> {
        let ext_digest = ext.digest()?;
        let payload_len =
            u32::try_from(ext.payload.len()).map_err(|_| CodecError::InvalidExtension {
                reason: "action receipt extension payload exceeds MAX_RECEIPT_EXTENSION_BYTES",
            })?;
        let mut w = FcSha256Writer::new();
        w.write_raw(RECEIPT_EXTENSION_SAVANNA_DOMAIN);
        w.write_checksum(&core_leaf);
        w.write_checksum(&ext_digest);
        w.write_u32(payload_len);
        Ok(w.finalize())
    }

    /// Single canonical Legacy DPoS action-receipt leaf digest with an optional length-bounded,
    /// domain-separated [`ActionReceiptExtension`].
    ///
    /// - When `extension` is `None`: returns [`Self::digest_legacy`] byte-identically.
    /// - When `extension` is `Some(ext)`: commits to `core_leaf` plus `ext.digest()` under
    ///   [`RECEIPT_EXTENSION_LEGACY_DOMAIN`].
    #[inline]
    pub fn digest_legacy_with_extension(
        &self,
        extension: Option<&ActionReceiptExtension>,
    ) -> Result<Checksum256, CodecError> {
        let core_leaf = self.digest_legacy()?;
        match extension {
            None => Ok(core_leaf),
            Some(ext) => Self::extend_legacy_leaf(core_leaf, ext),
        }
    }

    #[inline(never)]
    fn extend_legacy_leaf(
        core_leaf: Checksum256,
        ext: &ActionReceiptExtension,
    ) -> Result<Checksum256, CodecError> {
        let ext_digest = ext.digest()?;
        let payload_len =
            u32::try_from(ext.payload.len()).map_err(|_| CodecError::InvalidExtension {
                reason: "action receipt extension payload exceeds MAX_RECEIPT_EXTENSION_BYTES",
            })?;
        let mut w = FcSha256Writer::new();
        w.write_raw(RECEIPT_EXTENSION_LEGACY_DOMAIN);
        w.write_checksum(&core_leaf);
        w.write_checksum(&ext_digest);
        w.write_u32(payload_len);
        Ok(w.finalize())
    }

    /// Single canonical `fc::raw` encoding of an [`ActionReceipt`] with an optional
    /// [`ActionReceiptExtension`]:
    /// - `None`: exact Spring [`FcEncode`] bytes (zero extra bytes).
    /// - `Some(ext)`: exact core [`FcEncode`] bytes followed immediately by `ext.fc_encode(writer)`.
    pub fn encode_with_extension(
        &self,
        extension: Option<&ActionReceiptExtension>,
        writer: &mut FcWriter,
    ) -> Result<(), CodecError> {
        self.fc_encode(writer)?;
        if let Some(ext) = extension {
            ext.fc_encode(writer)?;
        }
        Ok(())
    }

    /// Single canonical SHiP `action_receipt` variant encoding used by trace history and SHiP:
    /// - `None`: variant tag `0` (`action_receipt_v0`) + exact core fields (byte-identical to Spring).
    /// - `Some(ext)`: variant tag `1` (`action_receipt_v1`) + exact core fields + `ext`.
    pub fn encode_ship_variant(
        &self,
        extension: Option<&ActionReceiptExtension>,
        writer: &mut FcWriter,
    ) -> Result<(), CodecError> {
        match extension {
            None => {
                writer.write_varuint32(0);
                self.fc_encode(writer)
            }
            Some(ext) => {
                ext.validate()?;
                writer.write_varuint32(1);
                self.fc_encode(writer)?;
                ext.fc_encode(writer)
            }
        }
    }

    /// Decodes a SHiP `action_receipt` variant (`0` = `action_receipt_v0`, `1` = `action_receipt_v1`)
    /// written by [`Self::encode_ship_variant`].
    pub fn decode_ship_variant(
        reader: &mut FcReader<'_>,
    ) -> Result<(Self, Option<ActionReceiptExtension>), CodecError> {
        match reader.read_varuint32()? {
            0 => Ok((Self::fc_decode(reader)?, None)),
            1 => {
                let receipt = Self::fc_decode(reader)?;
                let ext = ActionReceiptExtension::fc_decode(reader)?;
                Ok((receipt, Some(ext)))
            }
            tag => Err(CodecError::InvalidVariantTag {
                kind: "action_receipt",
                tag,
            }),
        }
    }
}

fn stream_auth_sequence(
    map: &BTreeMap<Name, u64>,
    writer: &mut FcSha256Writer,
) -> Result<(), CodecError> {
    let len = u32::try_from(map.len()).map_err(|_| CodecError::ArrayTooLarge { len: map.len() })?;
    writer.write_varuint32(len);
    for (&account, &seq) in map {
        writer.write_name(account);
        writer.write_u64(seq);
    }
    Ok(())
}

fn encode_auth_sequence(
    map: &BTreeMap<Name, u64>,
    writer: &mut FcWriter,
) -> Result<(), CodecError> {
    let len = u32::try_from(map.len()).map_err(|_| CodecError::ArrayTooLarge { len: map.len() })?;
    writer.write_varuint32(len);
    for (account, seq) in map {
        account.fc_encode(writer)?;
        seq.fc_encode(writer)?;
    }
    Ok(())
}

fn decode_auth_sequence(reader: &mut FcReader<'_>) -> Result<BTreeMap<Name, u64>, CodecError> {
    let entries = Vec::<(Name, u64)>::fc_decode(reader)?;
    Ok(entries.into_iter().collect())
}

impl FcEncode for ActionReceipt {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.receiver.fc_encode(writer)?;
        self.act_digest.fc_encode(writer)?;
        self.global_sequence.fc_encode(writer)?;
        self.recv_sequence.fc_encode(writer)?;
        encode_auth_sequence(&self.auth_sequence, writer)?;
        self.code_sequence.fc_encode(writer)?;
        self.abi_sequence.fc_encode(writer)
    }
}

impl FcDecode for ActionReceipt {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            receiver: Name::fc_decode(reader)?,
            act_digest: Checksum256::fc_decode(reader)?,
            global_sequence: u64::fc_decode(reader)?,
            recv_sequence: u64::fc_decode(reader)?,
            auth_sequence: decode_auth_sequence(reader)?,
            code_sequence: VarUint32::fc_decode(reader)?,
            abi_sequence: VarUint32::fc_decode(reader)?,
        })
    }
}

/// Fixed-size transaction header (`eosio::chain::transaction_header`, `transaction.hpp:53-70`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct TransactionHeader {
    /// Unix timestamp in seconds (`fc::time_point_sec`) when this transaction expires.
    pub expiration: u32,
    /// Low 16 bits of the TaPoS reference block number (`block_num & 0xFFFF`).
    pub ref_block_num: u16,
    /// Little-endian `u32` extracted from bytes `8..12` of the TaPoS reference `block_id`
    /// (`static_cast<uint32_t>(reference_block._hash[1])`, `transaction.cpp:28`).
    pub ref_block_prefix: u32,
    /// Upper bound on billed NET usage in 8-byte words (`0` = unlimited by tx header).
    pub max_net_usage_words: VarUint32,
    /// Upper bound on billed CPU usage in milliseconds (`0` = unlimited by tx header).
    pub max_cpu_usage_ms: u8,
    /// Optional delay in seconds (`0` required after `DISABLE_DEFERRED_TRXS_STAGE_1`).
    pub delay_sec: VarUint32,
}

impl TransactionHeader {
    /// Populates `ref_block_num` and `ref_block_prefix` from `reference_block_id`
    /// matching Spring `transaction_header::set_reference_block` (`transaction.cpp:26-29`).
    pub fn set_reference_block(&mut self, reference_block_id: &Checksum256) {
        self.ref_block_num = (BlockHeader::num_from_id(reference_block_id) & 0xFFFF) as u16;
        self.ref_block_prefix = u32::from_le_bytes([
            reference_block_id.0[8],
            reference_block_id.0[9],
            reference_block_id.0[10],
            reference_block_id.0[11],
        ]);
    }

    /// Returns `true` iff `self` matches `reference_block_id` per Spring
    /// `transaction_header::verify_reference_block` (`transaction.cpp:31-34`).
    #[must_use]
    pub fn verify_reference_block(&self, reference_block_id: &Checksum256) -> bool {
        let expected_num = (BlockHeader::num_from_id(reference_block_id) & 0xFFFF) as u16;
        let expected_prefix = u32::from_le_bytes([
            reference_block_id.0[8],
            reference_block_id.0[9],
            reference_block_id.0[10],
            reference_block_id.0[11],
        ]);
        self.ref_block_num == expected_num && self.ref_block_prefix == expected_prefix
    }

    /// Enforces `transaction_header::validate()` (`transaction.cpp:36-39`).
    pub fn validate(&self) -> Result<(), CodecError> {
        if self.max_net_usage_words.0 >= u32::MAX / 8 {
            return Err(CodecError::InvalidValue {
                reason: "max_net_usage_words overflows when expanded to max net usage",
            });
        }
        Ok(())
    }

    #[inline]
    fn write_to_sha256(&self, w: &mut FcSha256Writer) {
        w.write_u32(self.expiration);
        w.write_u16(self.ref_block_num);
        w.write_u32(self.ref_block_prefix);
        w.write_varuint32(self.max_net_usage_words.0);
        w.write_u8(self.max_cpu_usage_ms);
        w.write_varuint32(self.delay_sec.0);
    }
}

impl FcEncode for TransactionHeader {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.expiration.fc_encode(writer)?;
        self.ref_block_num.fc_encode(writer)?;
        self.ref_block_prefix.fc_encode(writer)?;
        self.max_net_usage_words.fc_encode(writer)?;
        self.max_cpu_usage_ms.fc_encode(writer)?;
        self.delay_sec.fc_encode(writer)
    }
}

impl FcDecode for TransactionHeader {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            expiration: u32::fc_decode(reader)?,
            ref_block_num: u16::fc_decode(reader)?,
            ref_block_prefix: u32::fc_decode(reader)?,
            max_net_usage_words: VarUint32::fc_decode(reader)?,
            max_cpu_usage_ms: u8::fc_decode(reader)?,
            delay_sec: VarUint32::fc_decode(reader)?,
        })
    }
}

/// Unsigned consensus transaction (`eosio::chain::transaction`, `transaction.hpp:77-102`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Transaction {
    /// Fixed-size transaction header.
    pub header: TransactionHeader,
    /// Context-free actions executed prior to stateful actions.
    pub context_free_actions: Vec<Action>,
    /// Stateful actions executed in order.
    pub actions: Vec<Action>,
    /// Transaction extensions (must be empty for normal input/implicit transactions).
    pub transaction_extensions: Vec<Extension>,
}

impl Transaction {
    /// Streams canonical `fc::raw` bytes of this transaction into [`FcSha256Writer`] without allocating.
    pub fn write_to_sha256(&self, w: &mut FcSha256Writer) -> Result<(), CodecError> {
        self.header.write_to_sha256(w);
        let cfa_len = u32::try_from(self.context_free_actions.len()).map_err(|_| {
            CodecError::ArrayTooLarge {
                len: self.context_free_actions.len(),
            }
        })?;
        w.write_varuint32(cfa_len);
        for act in &self.context_free_actions {
            act.write_to_sha256(w)?;
        }
        let act_len = u32::try_from(self.actions.len()).map_err(|_| CodecError::ArrayTooLarge {
            len: self.actions.len(),
        })?;
        w.write_varuint32(act_len);
        for act in &self.actions {
            act.write_to_sha256(w)?;
        }
        let ext_len = u32::try_from(self.transaction_extensions.len()).map_err(|_| {
            CodecError::ArrayTooLarge {
                len: self.transaction_extensions.len(),
            }
        })?;
        w.write_varuint32(ext_len);
        for ext in &self.transaction_extensions {
            w.write_u16(ext.kind);
            w.write_bytes(&ext.data)?;
        }
        Ok(())
    }

    /// Computes canonical `transaction_id_type = SHA-256(fc::raw::pack(self))` (`transaction.cpp:41-45`)
    /// using zero-allocation streaming SHA-256.
    pub fn id(&self) -> Result<Checksum256, CodecError> {
        let mut w = FcSha256Writer::new();
        self.write_to_sha256(&mut w)?;
        Ok(w.finalize())
    }

    /// Computes exact Spring `transaction::sig_digest(chain_id, cfd)` (`transaction.cpp:47-57`):
    /// `SHA-256(chain_id || fc::raw::pack(self) || (cfd.is_empty() ? ZERO : SHA-256(fc::raw::pack(cfd))))`.
    ///
    /// Streams directly into [`FcSha256Writer`] with zero intermediate heap allocations.
    pub fn sig_digest(
        &self,
        chain_id: &Checksum256,
        context_free_data: &[Vec<u8>],
    ) -> Result<Checksum256, CodecError> {
        let mut w = FcSha256Writer::new();
        w.write_checksum(chain_id);
        self.write_to_sha256(&mut w)?;
        let cfd_hash = if context_free_data.is_empty() {
            Checksum256::ZERO
        } else {
            let mut cfd_w = FcSha256Writer::new();
            let len =
                u32::try_from(context_free_data.len()).map_err(|_| CodecError::ArrayTooLarge {
                    len: context_free_data.len(),
                })?;
            cfd_w.write_varuint32(len);
            for item in context_free_data {
                cfd_w.write_bytes(item)?;
            }
            cfd_w.finalize()
        };
        w.write_checksum(&cfd_hash);
        Ok(w.finalize())
    }

    /// Returns the first authorizing actor declared across `self.actions` (`transaction.hpp:93-99`).
    #[must_use]
    pub fn first_authorizer(&self) -> Option<Name> {
        for act in &self.actions {
            if let Some(auth) = act.authorization.first() {
                return Some(auth.actor);
            }
        }
        None
    }

    /// Every distinct authorizing actor of `self.actions`, sorted.
    #[must_use]
    pub fn authorizers(&self) -> Vec<Name> {
        let mut actors: Vec<Name> = self
            .actions
            .iter()
            .flat_map(|act| act.authorization.iter().map(|auth| auth.actor))
            .collect();
        actors.sort_unstable();
        actors.dedup();
        actors
    }

    /// Total count of `context_free_actions` + `actions`.
    #[must_use]
    pub fn total_actions(&self) -> usize {
        self.context_free_actions.len() + self.actions.len()
    }
}

impl FcEncode for Transaction {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.header.fc_encode(writer)?;
        self.context_free_actions.fc_encode(writer)?;
        self.actions.fc_encode(writer)?;
        self.transaction_extensions.fc_encode(writer)
    }
}

impl FcDecode for Transaction {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            header: TransactionHeader::fc_decode(reader)?,
            context_free_actions: Vec::<Action>::fc_decode(reader)?,
            actions: Vec::<Action>::fc_decode(reader)?,
            transaction_extensions: reader
                .read_vec_bounded(crate::codec::MAX_TRANSACTION_EXTENSIONS)?,
        })
    }
}

/// Signed transaction (`eosio::chain::signed_transaction`, `transaction.hpp:104-128`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SignedTransaction {
    /// Underlying unsigned transaction.
    pub transaction: Transaction,
    /// Transaction signatures over `transaction.sig_digest(chain_id, context_free_data)`.
    pub signatures: Vec<WireSignature>,
    /// Optional context-free data blobs paired with `context_free_actions`.
    pub context_free_data: Vec<Vec<u8>>,
}

impl FcEncode for SignedTransaction {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.transaction.fc_encode(writer)?;
        self.signatures.fc_encode(writer)?;
        let len =
            u32::try_from(self.context_free_data.len()).map_err(|_| CodecError::ArrayTooLarge {
                len: self.context_free_data.len(),
            })?;
        writer.write_varuint32(len);
        for item in &self.context_free_data {
            writer.write_bytes(item)?;
        }
        Ok(())
    }
}

impl FcDecode for SignedTransaction {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let transaction = Transaction::fc_decode(reader)?;
        let signatures = Vec::<WireSignature>::fc_decode(reader)?;
        let cfd_wrapped = Vec::<FcBytes>::fc_decode(reader)?;
        let context_free_data = cfd_wrapped.into_iter().map(|b| b.0).collect();
        Ok(Self {
            transaction,
            signatures,
            context_free_data,
        })
    }
}

/// Compression algorithm tag for [`PackedTransaction`] (`packed_transaction::compression_type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[repr(u8)]
pub enum CompressionType {
    /// Uncompressed raw `fc::raw` bytes (`0`).
    #[default]
    None = 0,
    /// RFC 1950 zlib-compressed `fc::raw` bytes (`1`, pure-Rust `flate2` `rust_backend`).
    Zlib = 1,
}

impl FcEncode for CompressionType {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        writer.write_u8(*self as u8);
        Ok(())
    }
}

impl FcDecode for CompressionType {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        match reader.read_u8()? {
            0 => Ok(Self::None),
            1 => Ok(Self::Zlib),
            tag => Err(CodecError::InvalidVariantTag {
                kind: "CompressionType",
                tag: u32::from(tag),
            }),
        }
    }
}

/// Wire-packed (and optionally zlib-compressed) transaction (`eosio::chain::packed_transaction`,
/// `transaction.hpp:130-206`, `transaction.cpp:139-260`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PackedTransaction {
    /// Transaction signatures.
    pub signatures: Vec<WireSignature>,
    /// Compression mode applied to `packed_trx` and `packed_context_free_data`.
    pub compression: CompressionType,
    /// Packed (and possibly zlib-compressed) `Vec<FcBytes>` context-free data.
    pub packed_context_free_data: Vec<u8>,
    /// Packed (and possibly zlib-compressed) [`Transaction`].
    pub packed_trx: Vec<u8>,
}

impl PackedTransaction {
    /// Packs a [`SignedTransaction`] with the requested [`CompressionType`].
    pub fn from_signed_transaction(
        stx: &SignedTransaction,
        compression: CompressionType,
    ) -> Result<Self, CodecError> {
        let raw_trx = stx.transaction.to_fc_bytes()?;
        let raw_cfd = if stx.context_free_data.is_empty() {
            Vec::new()
        } else {
            let mut w = FcWriter::new();
            let len = u32::try_from(stx.context_free_data.len()).map_err(|_| {
                CodecError::ArrayTooLarge {
                    len: stx.context_free_data.len(),
                }
            })?;
            w.write_varuint32(len);
            for item in &stx.context_free_data {
                w.write_bytes(item)?;
            }
            w.into_bytes()
        };

        let (packed_trx, packed_context_free_data) = match compression {
            CompressionType::None => (raw_trx, raw_cfd),
            CompressionType::Zlib => {
                let comp_trx = zlib_compress_bytes(&raw_trx)?;
                let comp_cfd = if raw_cfd.is_empty() {
                    Vec::new()
                } else {
                    zlib_compress_bytes(&raw_cfd)?
                };
                (comp_trx, comp_cfd)
            }
        };

        Ok(Self {
            signatures: stx.signatures.clone(),
            compression,
            packed_context_free_data,
            packed_trx,
        })
    }

    /// Returns the uncompressed `fc::raw` bytes of the inner [`Transaction`], enforcing
    /// Spring's 1 MiB decompression bomb guard (`MAX_DECOMPRESSED_TRX_BYTES`).
    pub fn raw_transaction_bytes(&self) -> Result<Vec<u8>, CodecError> {
        match self.compression {
            CompressionType::None => Ok(self.packed_trx.clone()),
            CompressionType::Zlib => zlib_decompress_bounded(&self.packed_trx),
        }
    }

    /// Unpacks the inner [`Transaction`] (`transaction.cpp:201-234`), ignoring any
    /// trailing bytes after the decoded transaction to match Spring `fc::raw::unpack`.
    pub fn unpack_transaction(&self) -> Result<Transaction, CodecError> {
        let raw = self.raw_transaction_bytes()?;
        Transaction::from_fc_bytes(&raw)
    }

    /// Unpacks `packed_context_free_data` (`transaction.cpp:194-229`), ignoring any
    /// trailing bytes after the decoded byte-vector list to match Spring `fc::raw::unpack`.
    pub fn unpack_context_free_data(&self) -> Result<Vec<Vec<u8>>, CodecError> {
        if self.packed_context_free_data.is_empty() {
            return Ok(Vec::new());
        }
        let raw = match self.compression {
            CompressionType::None => self.packed_context_free_data.clone(),
            CompressionType::Zlib => zlib_decompress_bounded(&self.packed_context_free_data)?,
        };
        if raw.is_empty() {
            return Ok(Vec::new());
        }
        let wrapped = Vec::<FcBytes>::from_fc_bytes(&raw)?;
        Ok(wrapped.into_iter().map(|b| b.0).collect())
    }

    /// Computes canonical transaction ID `SHA-256(fc::raw::pack(unpacked_trx))`,
    /// matching Spring `packed_transaction::local_unpack_transaction` (`transaction.cpp:345`)
    /// and `transaction::id()` (`transaction.cpp:41-45`).
    pub fn id(&self) -> Result<Checksum256, CodecError> {
        let trx = self.unpack_transaction()?;
        trx.id()
    }

    /// Computes exact Spring `packed_transaction::packed_digest()` (`transaction.cpp:163-174`):
    /// - `prunable = SHA-256(fc::raw::pack(signatures, packed_context_free_data))`
    /// - `result = SHA-256(fc::raw::pack(compression, packed_trx, prunable))`.
    ///
    /// Streams directly into [`FcSha256Writer`] with zero intermediate heap allocations.
    pub fn packed_digest(&self) -> Result<Checksum256, CodecError> {
        let mut prunable = FcSha256Writer::new();
        let sig_len =
            u32::try_from(self.signatures.len()).map_err(|_| CodecError::ArrayTooLarge {
                len: self.signatures.len(),
            })?;
        prunable.write_varuint32(sig_len);
        for sig in &self.signatures {
            sig.write_to_sha256(&mut prunable)?;
        }
        prunable.write_bytes(&self.packed_context_free_data)?;
        let prunable_hash = prunable.finalize();

        let mut enc = FcSha256Writer::new();
        enc.write_u8(self.compression as u8);
        enc.write_bytes(&self.packed_trx)?;
        enc.write_checksum(&prunable_hash);
        Ok(enc.finalize())
    }

    /// Returns unprunable byte size for NET billing (`transaction.cpp:139-144`).
    pub fn unprunable_size(&self) -> Result<u32, CodecError> {
        let total = u64::from(FIXED_NET_OVERHEAD_OF_PACKED_TRX) + (self.packed_trx.len() as u64);
        u32::try_from(total).map_err(|_| CodecError::InvalidValue {
            reason: "packed_transaction unprunable size overflow",
        })
    }

    /// Returns prunable byte size for NET billing (`transaction.cpp:146-151`) without allocating.
    pub fn prunable_size(&self) -> Result<u32, CodecError> {
        let sig_count =
            u32::try_from(self.signatures.len()).map_err(|_| CodecError::ArrayTooLarge {
                len: self.signatures.len(),
            })?;
        let mut sig_bytes = varuint32_encoded_len(sig_count) as u64;
        for sig in &self.signatures {
            sig_bytes = sig_bytes.checked_add(sig.fc_encoded_len() as u64).ok_or(
                CodecError::InvalidValue {
                    reason: "packed_transaction prunable size overflow",
                },
            )?;
        }
        let total = sig_bytes
            .checked_add(self.packed_context_free_data.len() as u64)
            .ok_or(CodecError::InvalidValue {
                reason: "packed_transaction prunable size overflow",
            })?;
        u32::try_from(total).map_err(|_| CodecError::InvalidValue {
            reason: "packed_transaction prunable size overflow",
        })
    }
}

impl FcEncode for PackedTransaction {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.signatures.fc_encode(writer)?;
        self.compression.fc_encode(writer)?;
        writer.write_bytes(&self.packed_context_free_data)?;
        writer.write_bytes(&self.packed_trx)
    }
}

impl FcDecode for PackedTransaction {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            signatures: Vec::<WireSignature>::fc_decode(reader)?,
            compression: CompressionType::fc_decode(reader)?,
            packed_context_free_data: reader.read_bytes()?.to_vec(),
            packed_trx: reader.read_bytes()?.to_vec(),
        })
    }
}

/// Execution outcome status carried in [`TransactionReceiptHeader`] (`block.hpp:14-20`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[repr(u8)]
pub enum TransactionStatus {
    /// Succeeded normally (`0`).
    #[default]
    Executed = 0,
    /// Objectively failed, error handler executed (`1`).
    SoftFail = 1,
    /// Objectively failed and error handler failed (`2`).
    HardFail = 2,
    /// Delayed/deferred for future execution (`3`).
    Delayed = 3,
    /// Expired and refunded (`4`).
    Expired = 4,
}

impl FcEncode for TransactionStatus {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        writer.write_u8(*self as u8);
        Ok(())
    }
}

impl FcDecode for TransactionStatus {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        match reader.read_u8()? {
            0 => Ok(Self::Executed),
            1 => Ok(Self::SoftFail),
            2 => Ok(Self::HardFail),
            3 => Ok(Self::Delayed),
            4 => Ok(Self::Expired),
            tag => Err(CodecError::InvalidVariantTag {
                kind: "TransactionStatus",
                tag: u32::from(tag),
            }),
        }
    }
}

/// Billed resource header on each block transaction receipt (`block.hpp:13-32`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct TransactionReceiptHeader {
    /// Transaction execution status.
    pub status: TransactionStatus,
    /// Billed CPU usage in microseconds.
    pub cpu_usage_us: u32,
    /// Billed NET usage in 8-byte words.
    pub net_usage_words: VarUint32,
}

impl FcEncode for TransactionReceiptHeader {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.status.fc_encode(writer)?;
        self.cpu_usage_us.fc_encode(writer)?;
        self.net_usage_words.fc_encode(writer)
    }
}

impl FcDecode for TransactionReceiptHeader {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            status: TransactionStatus::fc_decode(reader)?,
            cpu_usage_us: u32::fc_decode(reader)?,
            net_usage_words: VarUint32::fc_decode(reader)?,
        })
    }
}

/// Variant payload of a [`TransactionReceipt`] (`std::variant<transaction_id_type, packed_transaction>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransactionReceiptTrx {
    /// Variant index `0`: deferred/scheduled transaction ID.
    Id(Checksum256),
    /// Variant index `1`: inline packed input transaction.
    Packed(Box<PackedTransaction>),
}

impl FcEncode for TransactionReceiptTrx {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        match self {
            Self::Id(id) => {
                writer.write_varuint32(0);
                id.fc_encode(writer)
            }
            Self::Packed(pt) => {
                writer.write_varuint32(1);
                pt.fc_encode(writer)
            }
        }
    }
}

impl FcDecode for TransactionReceiptTrx {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        match reader.read_varuint32()? {
            0 => Ok(Self::Id(Checksum256::fc_decode(reader)?)),
            1 => Ok(Self::Packed(Box::new(PackedTransaction::fc_decode(
                reader,
            )?))),
            tag => Err(CodecError::InvalidVariantTag {
                kind: "TransactionReceiptTrx",
                tag,
            }),
        }
    }
}

/// Transaction receipt included in a [`SignedBlock`] (`block.hpp:34-53`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionReceipt {
    /// Status and billed CPU/NET usage.
    pub header: TransactionReceiptHeader,
    /// Either a transaction ID (scheduled/deferred) or a full [`PackedTransaction`].
    pub trx: TransactionReceiptTrx,
}

impl TransactionReceipt {
    /// Computes exact Spring `transaction_receipt::digest()` (`block.hpp:42-52`)
    /// using zero-allocation streaming SHA-256.
    ///
    /// Notice the variant tag is intentionally NOT hashed — only `status`, `cpu_usage_us`,
    /// `net_usage_words`, and the 32-byte `transaction_id` or `packed_digest()`.
    pub fn digest(&self) -> Result<Checksum256, CodecError> {
        let mut w = FcSha256Writer::new();
        w.write_u8(self.header.status as u8);
        w.write_u32(self.header.cpu_usage_us);
        w.write_varuint32(self.header.net_usage_words.0);
        match &self.trx {
            TransactionReceiptTrx::Id(id) => w.write_checksum(id),
            TransactionReceiptTrx::Packed(pt) => w.write_checksum(&pt.packed_digest()?),
        }
        Ok(w.finalize())
    }
}

impl FcEncode for TransactionReceipt {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.header.fc_encode(writer)?;
        self.trx.fc_encode(writer)
    }
}

impl FcDecode for TransactionReceipt {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            header: TransactionReceiptHeader::fc_decode(reader)?,
            trx: TransactionReceiptTrx::fc_decode(reader)?,
        })
    }
}

/// Complete Antelope signed block (`eosio::chain::signed_block`, `block.hpp:95-146`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedBlock {
    /// Signed block header.
    pub signed_header: SignedBlockHeader,
    /// Ordered transaction receipts included in this block.
    pub transactions: Vec<TransactionReceipt>,
    /// Strictly ascending typed block extensions (`AdditionalBlockSignatures`, `QuorumCertificate`).
    pub block_extensions: Vec<Extension>,
}

impl SignedBlock {
    /// Returns this block's height.
    #[must_use]
    pub const fn block_num(&self) -> u32 {
        self.signed_header.block_num()
    }

    /// Computes canonical `block_id`.
    pub fn block_id(&self) -> Result<Checksum256, CodecError> {
        self.signed_header.block_id()
    }

    /// Returns `true` iff this block is a Proper Savanna Block (`schedule_version == 1 << 31`).
    #[must_use]
    pub const fn is_proper_svnn_block(&self) -> bool {
        self.signed_header.header.is_proper_svnn_block()
    }

    /// Computes `transaction_mroot` over `self.transactions` using Savanna `bit_floor` Merkle
    /// for Proper Savanna Blocks and Legacy Merkle otherwise (`controller.cpp:4289, 4679-4685`).
    pub fn compute_transaction_mroot(&self) -> Result<Checksum256, CodecError> {
        match self.transactions.as_slice() {
            [] => return Ok(Checksum256::ZERO),
            [only] => return only.digest(),
            _ => {}
        }
        let mut digests = Vec::with_capacity(self.transactions.len());
        for receipt in &self.transactions {
            digests.push(receipt.digest()?);
        }
        if self.is_proper_svnn_block() {
            Ok(savanna_merkle_root(&digests))
        } else {
            Ok(legacy_merkle_root(&digests))
        }
    }
}

impl FcEncode for SignedBlock {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.signed_header.fc_encode(writer)?;
        self.transactions.fc_encode(writer)?;
        self.block_extensions.fc_encode(writer)
    }
}

impl FcDecode for SignedBlock {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            signed_header: SignedBlockHeader::fc_decode(reader)?,
            transactions: Vec::<TransactionReceipt>::fc_decode(reader)?,
            block_extensions: reader.read_vec_bounded(crate::codec::MAX_BLOCK_EXTENSIONS)?,
        })
    }
}

/// Savanna Finality Merkle Tree leaf (`valid_t::finality_leaf_node_t`, `block_state.hpp:32-40, 205`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FinalityLeafNode {
    /// Light-header protocol major version (`1`).
    pub major_version: u32,
    /// Light-header protocol minor version (`0`).
    pub minor_version: u32,
    /// Block number.
    pub block_num: u32,
    /// Block timestamp slot.
    pub timestamp: BlockSlot,
    /// Parent block timestamp slot (`BlockSlot::ZERO` for Savanna genesis).
    pub parent_timestamp: BlockSlot,
    /// Strong Savanna finality digest for this block.
    pub finality_digest: Checksum256,
    /// Root of the Savanna action-receipt Merkle tree executed in this block.
    pub action_mroot: Checksum256,
}

impl FinalityLeafNode {
    /// Creates a v1.0 [`FinalityLeafNode`] matching Spring `block_state::new_valid`.
    #[must_use]
    pub const fn new(
        block_num: u32,
        timestamp: BlockSlot,
        parent_timestamp: BlockSlot,
        finality_digest: Checksum256,
        action_mroot: Checksum256,
    ) -> Self {
        Self {
            major_version: FINALITY_LEAF_VERSION_MAJOR,
            minor_version: FINALITY_LEAF_VERSION_MINOR,
            block_num,
            timestamp,
            parent_timestamp,
            finality_digest,
            action_mroot,
        }
    }

    /// Computes `SHA-256(fc::raw::pack(self))` appended to `valid_t::validation_tree`
    /// using zero-allocation streaming SHA-256.
    pub fn digest(&self) -> Result<Checksum256, CodecError> {
        let mut w = FcSha256Writer::new();
        w.write_u32(self.major_version);
        w.write_u32(self.minor_version);
        w.write_u32(self.block_num);
        w.write_block_slot(self.timestamp);
        w.write_block_slot(self.parent_timestamp);
        w.write_checksum(&self.finality_digest);
        w.write_checksum(&self.action_mroot);
        Ok(w.finalize())
    }
}

impl FcEncode for FinalityLeafNode {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.major_version.fc_encode(writer)?;
        self.minor_version.fc_encode(writer)?;
        self.block_num.fc_encode(writer)?;
        self.timestamp.fc_encode(writer)?;
        self.parent_timestamp.fc_encode(writer)?;
        self.finality_digest.fc_encode(writer)?;
        self.action_mroot.fc_encode(writer)
    }
}

impl FcDecode for FinalityLeafNode {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            major_version: u32::fc_decode(reader)?,
            minor_version: u32::fc_decode(reader)?,
            block_num: u32::fc_decode(reader)?,
            timestamp: BlockSlot::fc_decode(reader)?,
            parent_timestamp: BlockSlot::fc_decode(reader)?,
            finality_digest: Checksum256::fc_decode(reader)?,
            action_mroot: Checksum256::fc_decode(reader)?,
        })
    }
}

/// Savanna balanced power-of-two incremental Merkle tree (`eosio::chain::incremental_merkle_tree`,
/// `libraries/chain/include/eosio/chain/incremental_merkle.hpp:31-97`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct IncrementalMerkleTree {
    /// Bitmask of present power-of-two subtrees (`trees.len() == mask.count_ones()`).
    pub mask: u64,
    /// Subtree roots from largest rank (`trees[0]`) to smallest rank (`trees.last()`).
    pub trees: Vec<Checksum256>,
}

impl IncrementalMerkleTree {
    /// Appends one leaf digest matching Spring `incremental_merkle_tree::append`
    /// (`incremental_merkle.hpp:33-86`) bit-for-bit.
    pub fn append(&mut self, digest: Checksum256) {
        let slot = self.trees.len();
        self.append_at(digest, slot, 0);
    }

    fn append_at(&mut self, digest: Checksum256, slot: usize, idx: u32) {
        if self.is_bit_set(idx) {
            if !self.is_bit_set(idx + 1) {
                self.trees[slot - 1] = sha256_concat(&self.trees[slot - 1], &digest);
                self.clear_bit(idx);
                self.set_bit(idx + 1);
            } else {
                let right = sha256_concat(&self.trees[slot - 1], &digest);
                let combined = sha256_concat(&self.trees[slot - 2], &right);
                self.clear_bit(idx);
                self.clear_bit(idx + 1);
                self.trees.drain((slot - 2)..slot);
                self.append_at(combined, slot - 2, idx + 2);
            }
        } else {
            self.trees.insert(slot, digest);
            self.set_bit(idx);
        }
    }

    /// Computes the current Merkle root (`incremental_merkle.hpp:39-62`).
    #[must_use]
    pub fn root(&self) -> Checksum256 {
        if self.mask == 0 || self.trees.is_empty() {
            return Checksum256::ZERO;
        }
        let mut iter = self.trees.iter().rev();
        let mut acc = *iter.next().expect("non-empty trees");
        for left in iter {
            acc = sha256_concat(left, &acc);
        }
        acc
    }

    /// Number of leaf digests appended (`self.mask`).
    #[must_use]
    pub const fn num_digests_appended(&self) -> u64 {
        self.mask
    }

    const fn is_bit_set(&self, idx: u32) -> bool {
        (self.mask & (1u64 << idx)) != 0
    }

    fn set_bit(&mut self, idx: u32) {
        self.mask |= 1u64 << idx;
    }

    fn clear_bit(&mut self, idx: u32) {
        self.mask &= !(1u64 << idx);
    }
}

impl FcEncode for IncrementalMerkleTree {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.mask.fc_encode(writer)?;
        self.trees.fc_encode(writer)
    }
}

impl FcDecode for IncrementalMerkleTree {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let mask = u64::fc_decode(reader)?;
        let trees = Vec::<Checksum256>::fc_decode(reader)?;
        if trees.len() != mask.count_ones() as usize {
            return Err(CodecError::InvalidValue {
                reason: "incremental_merkle_tree trees.len() != popcount(mask)",
            });
        }
        Ok(Self { mask, trees })
    }
}

/// Savanna `valid_t` validation-tree tracking state (`block_state.hpp:31-50`, `block_state.cpp:292-352`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SavannaValidState {
    /// Cumulative Savanna Finality Merkle Tree across all blocks since IF genesis.
    pub validation_tree: IncrementalMerkleTree,
    /// Roots of `validation_tree` for `[last_final_block_num ..= current_block_num]`.
    pub validation_mroots: Vec<Checksum256>,
}

impl SavannaValidState {
    /// Advances `valid_t` from `prev_lib` to `next_lib` by trimming finalized roots and
    /// appending `leaf_node`, matching `block_state::new_valid` (`block_state.cpp:292-326`).
    pub fn advance(
        &self,
        prev_lib: u32,
        next_lib: u32,
        leaf_node: &FinalityLeafNode,
    ) -> Result<Self, CodecError> {
        if next_lib < prev_lib {
            return Err(CodecError::InvalidValue {
                reason: "next_lib cannot regress below prev_lib in SavannaValidState::advance",
            });
        }
        let start = (next_lib - prev_lib) as usize;
        if start > self.validation_mroots.len() {
            return Err(CodecError::InvalidValue {
                reason: "LIB advancement exceeds validation_mroots length",
            });
        }
        let mut next_tree = self.validation_tree.clone();
        next_tree.append(leaf_node.digest()?);
        let mut next_mroots = self.validation_mroots[start..].to_vec();
        next_mroots.push(next_tree.root());
        Ok(Self {
            validation_tree: next_tree,
            validation_mroots: next_mroots,
        })
    }

    /// Retrieves the validation tree root for `target_block_num` in `[lib, lib + len)`
    /// (`block_state::get_validation_mroot`, `block_state.cpp:328-341`).
    #[must_use]
    pub fn get_validation_mroot(&self, lib: u32, target_block_num: u32) -> Option<Checksum256> {
        let offset = target_block_num.checked_sub(lib)? as usize;
        self.validation_mroots.get(offset).copied()
    }
}

impl FcEncode for SavannaValidState {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.validation_tree.fc_encode(writer)?;
        self.validation_mroots.fc_encode(writer)
    }
}

impl FcDecode for SavannaValidState {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            validation_tree: IncrementalMerkleTree::fc_decode(reader)?,
            validation_mroots: Vec::<Checksum256>::fc_decode(reader)?,
        })
    }
}

fn zlib_compress_bytes(input: &[u8]) -> Result<Vec<u8>, CodecError> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(input)
        .map_err(|_| CodecError::InvalidValue {
            reason: "zlib compression failed",
        })?;
    encoder.finish().map_err(|_| CodecError::InvalidValue {
        reason: "zlib compression finish failed",
    })
}

fn zlib_decompress_bounded(input: &[u8]) -> Result<Vec<u8>, CodecError> {
    // Run single-shot `FlushDecompress::Finish` on a fresh `flate2::Decompress::new(true)` so
    // `miniz_oxide` sets `TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF` (enforcing `dist <= position`
    // and rejecting back-references before output byte 0, matching C zlib's `Z_DATA_ERROR` /
    // "invalid distance too far back"), while still returning `Status::StreamEnd` and ignoring
    // trailing bytes or concatenated streams after `Z_STREAM_END` (matching Boost
    // `zlib_decompressor` + Spring `transaction.cpp:205-221`).
    let max_cap = MAX_DECOMPRESSED_TRX_BYTES + 1;
    let mut cap = input.len().saturating_mul(4).clamp(4096, max_cap);

    loop {
        let mut out = vec![0u8; cap];
        let mut decompressor = Decompress::new(true);
        match decompressor.decompress(input, &mut out, FlushDecompress::Finish) {
            Ok(Status::StreamEnd) => {
                let written = decompressor.total_out() as usize;
                if written > MAX_DECOMPRESSED_TRX_BYTES {
                    return Err(CodecError::ByteArrayTooLarge { len: written });
                }
                out.truncate(written);
                return Ok(out);
            }
            Ok(Status::BufError | Status::Ok) => {
                let written = decompressor.total_out() as usize;
                if written > MAX_DECOMPRESSED_TRX_BYTES {
                    return Err(CodecError::ByteArrayTooLarge { len: written });
                }
                // `miniz_oxide` only returns `HasMoreOutput` when the entire output buffer is
                // filled (`written == cap`); smaller `written` means truncated input. Grow and
                // retry on a fresh `Decompress` so non-wrapping mode remains active.
                if written == cap && cap < max_cap {
                    cap = cap.saturating_mul(4).min(max_cap);
                    continue;
                }
                return Err(CodecError::InvalidValue {
                    reason: "zlib decompression failed",
                });
            }
            Err(_) => {
                return Err(CodecError::InvalidValue {
                    reason: "zlib decompression failed",
                });
            }
        }
    }
}

#[cfg(test)]
fn sha256_bytes(bytes: &[u8]) -> Checksum256 {
    let d = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    Checksum256(out)
}

fn sha256_concat(left: &Checksum256, right: &Checksum256) -> Checksum256 {
    let mut hasher = Sha256::new();
    hasher.update(left.as_bytes());
    hasher.update(right.as_bytes());
    let d = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    Checksum256(out)
}

/// Computes Savanna `bit_floor` Merkle root (`libraries/chain/include/eosio/chain/merkle.hpp`).
#[must_use]
pub fn savanna_merkle_root(leaves: &[Checksum256]) -> Checksum256 {
    match leaves.len() {
        0 => Checksum256::ZERO,
        1 => leaves[0],
        n => {
            let left_len = 1usize << (usize::BITS - 1 - (n - 1).leading_zeros());
            let left = savanna_merkle_root(&leaves[..left_len]);
            let right = savanna_merkle_root(&leaves[left_len..]);
            sha256_concat(&left, &right)
        }
    }
}

fn legacy_merkle_root(leaves: &[Checksum256]) -> Checksum256 {
    if leaves.is_empty() {
        return Checksum256::ZERO;
    }
    let mut ids = leaves.to_vec();
    while ids.len() > 1 {
        if !ids.len().is_multiple_of(2)
            && let Some(&last) = ids.last()
        {
            ids.push(last);
        }
        let mut next = Vec::with_capacity(ids.len() / 2);
        for pair in ids.as_chunks::<2>().0 {
            let mut left = pair[0];
            left.0[0] &= 0x7f;
            let mut right = pair[1];
            right.0[0] |= 0x80;
            next.push(sha256_concat(&left, &right));
        }
        ids = next;
    }
    ids[0]
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use super::*;

    #[test]
    fn tapos_reference_block_extracts_low_u16_num_and_bytes_8_to_12_le() {
        let block_id: Checksum256 =
            "1b540e6b84e6ae49aba8bea00114156069ffb25725c02dcdd97eb3d958cbb750"
                .parse()
                .expect("block id");
        let mut hdr = TransactionHeader::default();
        hdr.set_reference_block(&block_id);
        assert_eq!(hdr.ref_block_num, 0x0e6b);
        assert_eq!(
            hdr.ref_block_prefix,
            u32::from_le_bytes([0xab, 0xa8, 0xbe, 0xa0])
        );
        assert!(hdr.verify_reference_block(&block_id));
    }

    #[test]
    fn packed_transaction_none_and_zlib_round_trip_and_preserve_id() {
        let act = Action {
            account: Name::from_str("eosio.token").expect("name"),
            name: Name::from_str("transfer").expect("name"),
            authorization: vec![PermissionLevel {
                actor: Name::from_str("alice").expect("name"),
                permission: Name::from_str("active").expect("name"),
            }],
            data: vec![1, 2, 3, 4, 5, 6, 7, 8],
        };
        let trx = Transaction {
            header: TransactionHeader {
                expiration: 1_764_617_413,
                ref_block_num: 0x0e6b,
                ref_block_prefix: 0xa0be_a8ab,
                max_net_usage_words: VarUint32(0),
                max_cpu_usage_ms: 0,
                delay_sec: VarUint32(0),
            },
            context_free_actions: Vec::new(),
            actions: vec![act],
            transaction_extensions: Vec::new(),
        };
        let stx = SignedTransaction {
            transaction: trx.clone(),
            signatures: vec![WireSignature::K1([0x11u8; 65])],
            context_free_data: vec![b"cfd-blob".to_vec()],
        };

        let plain = PackedTransaction::from_signed_transaction(&stx, CompressionType::None)
            .expect("pack plain");
        let zipped = PackedTransaction::from_signed_transaction(&stx, CompressionType::Zlib)
            .expect("pack zlib");

        assert_eq!(plain.id().expect("plain id"), trx.id().expect("trx id"));
        assert_eq!(zipped.id().expect("zlib id"), trx.id().expect("trx id"));
        assert_eq!(zipped.unpack_transaction().expect("unpack zlib"), trx);
        assert_eq!(
            zipped.unpack_context_free_data().expect("unpack cfd"),
            vec![b"cfd-blob".to_vec()]
        );

        let wire = zipped.to_fc_bytes().expect("wire encode");
        let decoded = PackedTransaction::from_fc_bytes_exact(&wire, "PackedTransaction")
            .expect("wire decode");
        assert_eq!(decoded, zipped);
    }

    #[test]
    fn incremental_merkle_tree_matches_batch_savanna_merkle_for_all_sizes_1_to_33() {
        let mut leaves = Vec::new();
        let mut inc = IncrementalMerkleTree::default();
        assert_eq!(inc.root(), Checksum256::ZERO);

        for i in 1u32..=33 {
            let leaf = sha256_bytes(&i.to_le_bytes());
            leaves.push(leaf);
            inc.append(leaf);
            assert_eq!(inc.num_digests_appended(), u64::from(i));
            assert_eq!(inc.trees.len(), inc.mask.count_ones() as usize);
            assert_eq!(
                inc.root(),
                savanna_merkle_root(&leaves),
                "incremental_merkle_tree diverged from calculate_merkle at n={i}"
            );
        }
    }

    #[test]
    fn action_digest_and_savanna_receipt_digest_are_deterministic() {
        let act = Action {
            account: Name::from_str("eosio.token").expect("acct"),
            name: Name::from_str("transfer").expect("act"),
            authorization: vec![PermissionLevel {
                actor: Name::from_str("alice").expect("actor"),
                permission: Name::from_str("active").expect("perm"),
            }],
            data: vec![0xaa, 0xbb, 0xcc],
        };
        let d_empty = act.digest(&[]).expect("empty rv");
        let d_rv = act.digest(&[0x01, 0x02]).expect("with rv");
        let d_legacy = act.digest_legacy().expect("legacy");
        assert_ne!(d_empty, d_rv);
        assert_ne!(d_empty, d_legacy);

        let mut auth_seq = BTreeMap::new();
        auth_seq.insert(Name::from_str("alice").expect("actor"), 42);
        let receipt = ActionReceipt {
            receiver: act.account,
            act_digest: d_empty,
            global_sequence: 1000,
            recv_sequence: 7,
            auth_sequence: auth_seq,
            code_sequence: VarUint32(1),
            abi_sequence: VarUint32(1),
        };
        let svnn = receipt
            .digest_savanna(act.account, act.name)
            .expect("savanna receipt digest");
        let legacy = receipt.digest_legacy().expect("legacy receipt digest");
        assert_ne!(svnn, legacy);
    }

    #[test]
    fn streaming_fc_sha256_writer_matches_fc_writer_bit_for_bit() {
        let act = Action {
            account: Name::from_str("eosio.token").expect("acct"),
            name: Name::from_str("transfer").expect("act"),
            authorization: vec![
                PermissionLevel {
                    actor: Name::from_str("alice").expect("actor"),
                    permission: Name::from_str("active").expect("perm"),
                },
                PermissionLevel {
                    actor: Name::from_str("bob").expect("actor2"),
                    permission: Name::from_str("custom").expect("perm2"),
                },
            ],
            data: vec![0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03],
        };
        let rv = b"return-payload";

        // Action::digest_legacy vs FcWriter
        assert_eq!(
            act.digest_legacy().expect("stream legacy"),
            sha256_bytes(&act.to_fc_bytes().expect("pack act"))
        );

        // Action::digest vs FcWriter
        let mut base_w = FcWriter::new();
        act.account.fc_encode(&mut base_w).unwrap();
        act.name.fc_encode(&mut base_w).unwrap();
        act.authorization.fc_encode(&mut base_w).unwrap();
        let mut pay_w = FcWriter::new();
        pay_w.write_bytes(&act.data).unwrap();
        pay_w.write_bytes(rv).unwrap();
        let expected_act_digest = sha256_concat(
            &sha256_bytes(&base_w.into_bytes()),
            &sha256_bytes(&pay_w.into_bytes()),
        );
        assert_eq!(act.digest(rv).expect("stream digest"), expected_act_digest);

        // ActionReceipt::{savanna_witness_hash, digest_savanna, digest_legacy} vs FcWriter
        let mut auth_seq = BTreeMap::new();
        auth_seq.insert(Name::from_str("alice").unwrap(), 100);
        auth_seq.insert(Name::from_str("bob").unwrap(), 200);
        let receipt = ActionReceipt {
            receiver: Name::from_str("charlie").unwrap(),
            act_digest: expected_act_digest,
            global_sequence: 99_999,
            recv_sequence: 42,
            auth_sequence: auth_seq,
            code_sequence: VarUint32(129),
            abi_sequence: VarUint32(3),
        };
        assert_eq!(
            receipt.digest_legacy().unwrap(),
            sha256_bytes(&receipt.to_fc_bytes().unwrap())
        );
        let mut wit_w = FcWriter::new();
        receipt.global_sequence.fc_encode(&mut wit_w).unwrap();
        encode_auth_sequence(&receipt.auth_sequence, &mut wit_w).unwrap();
        receipt.code_sequence.fc_encode(&mut wit_w).unwrap();
        receipt.abi_sequence.fc_encode(&mut wit_w).unwrap();
        let expected_witness = sha256_bytes(&wit_w.into_bytes());
        assert_eq!(receipt.savanna_witness_hash().unwrap(), expected_witness);

        let mut svnn_w = FcWriter::new();
        receipt.receiver.fc_encode(&mut svnn_w).unwrap();
        receipt.recv_sequence.fc_encode(&mut svnn_w).unwrap();
        act.account.fc_encode(&mut svnn_w).unwrap();
        act.name.fc_encode(&mut svnn_w).unwrap();
        receipt.act_digest.fc_encode(&mut svnn_w).unwrap();
        expected_witness.fc_encode(&mut svnn_w).unwrap();
        assert_eq!(
            receipt.digest_savanna(act.account, act.name).unwrap(),
            sha256_bytes(&svnn_w.into_bytes())
        );

        // Transaction::{id, sig_digest} vs FcWriter
        let trx = Transaction {
            header: TransactionHeader {
                expiration: 1_764_617_413,
                ref_block_num: 0x0e6b,
                ref_block_prefix: 0xa0be_a8ab,
                max_net_usage_words: VarUint32(512),
                max_cpu_usage_ms: 50,
                delay_sec: VarUint32(10),
            },
            context_free_actions: vec![act.clone()],
            actions: vec![act],
            transaction_extensions: vec![Extension {
                kind: 1,
                data: vec![7, 8, 9],
            }],
        };
        assert_eq!(trx.id().unwrap(), sha256_bytes(&trx.to_fc_bytes().unwrap()));

        let chain_id = Checksum256([0x44; 32]);
        let cfd = vec![b"one".to_vec(), b"two".to_vec()];
        let mut cfd_w = FcWriter::new();
        cfd_w.write_varuint32(cfd.len() as u32);
        for item in &cfd {
            cfd_w.write_bytes(item).unwrap();
        }
        let mut sig_w = FcWriter::new();
        chain_id.fc_encode(&mut sig_w).unwrap();
        trx.fc_encode(&mut sig_w).unwrap();
        sha256_bytes(&cfd_w.into_bytes())
            .fc_encode(&mut sig_w)
            .unwrap();
        assert_eq!(
            trx.sig_digest(&chain_id, &cfd).unwrap(),
            sha256_bytes(&sig_w.into_bytes())
        );

        // PackedTransaction::{packed_digest, prunable_size} & TransactionReceipt::digest
        let stx = SignedTransaction {
            transaction: trx,
            signatures: vec![
                WireSignature::K1([0x11; 65]),
                WireSignature::Em([0x22; 65]),
                WireSignature::Ed([0x33; 96]),
            ],
            context_free_data: cfd,
        };
        let packed =
            PackedTransaction::from_signed_transaction(&stx, CompressionType::Zlib).expect("pack");
        let expected_prunable = (packed.signatures.to_fc_bytes().unwrap().len()
            + packed.packed_context_free_data.len()) as u32;
        assert_eq!(packed.prunable_size().unwrap(), expected_prunable);

        let mut prun_w = FcWriter::new();
        packed.signatures.fc_encode(&mut prun_w).unwrap();
        prun_w
            .write_bytes(&packed.packed_context_free_data)
            .unwrap();
        let mut enc_w = FcWriter::new();
        packed.compression.fc_encode(&mut enc_w).unwrap();
        enc_w.write_bytes(&packed.packed_trx).unwrap();
        sha256_bytes(&prun_w.into_bytes())
            .fc_encode(&mut enc_w)
            .unwrap();
        let expected_packed_digest = sha256_bytes(&enc_w.into_bytes());
        assert_eq!(packed.packed_digest().unwrap(), expected_packed_digest);

        let tr = TransactionReceipt {
            header: TransactionReceiptHeader {
                status: TransactionStatus::Executed,
                cpu_usage_us: 250,
                net_usage_words: VarUint32(16),
            },
            trx: TransactionReceiptTrx::Packed(Box::new(packed)),
        };
        let mut tr_w = FcWriter::new();
        tr.header.fc_encode(&mut tr_w).unwrap();
        expected_packed_digest.fc_encode(&mut tr_w).unwrap();
        assert_eq!(tr.digest().unwrap(), sha256_bytes(&tr_w.into_bytes()));

        // FinalityLeafNode::digest vs FcWriter
        let leaf = FinalityLeafNode::new(
            12345,
            BlockSlot(999),
            BlockSlot(998),
            Checksum256([0xaa; 32]),
            Checksum256([0xbb; 32]),
        );
        assert_eq!(
            leaf.digest().unwrap(),
            sha256_bytes(&leaf.to_fc_bytes().unwrap())
        );
    }

    #[test]
    fn prr001_packed_transaction_and_cfd_trailing_bytes_parity() {
        let act = Action {
            account: Name::from_str("eosio.token").expect("name"),
            name: Name::from_str("transfer").expect("name"),
            authorization: vec![PermissionLevel {
                actor: Name::from_str("alice").expect("name"),
                permission: Name::from_str("active").expect("name"),
            }],
            data: vec![1, 2, 3, 4, 5, 6, 7, 8],
        };
        let trx = Transaction {
            header: TransactionHeader {
                expiration: 1_764_617_413,
                ref_block_num: 0x0e6b,
                ref_block_prefix: 0xa0be_a8ab,
                max_net_usage_words: VarUint32(0),
                max_cpu_usage_ms: 0,
                delay_sec: VarUint32(0),
            },
            context_free_actions: Vec::new(),
            actions: vec![act],
            transaction_extensions: Vec::new(),
        };
        let cfd = vec![b"cfd-one".to_vec(), b"cfd-two".to_vec()];
        let stx = SignedTransaction {
            transaction: trx.clone(),
            signatures: vec![WireSignature::K1([0x11u8; 65])],
            context_free_data: cfd.clone(),
        };

        let clean_id = sha256_bytes(&trx.to_fc_bytes().expect("canonical trx bytes"));
        assert_eq!(clean_id, trx.id().expect("trx id"));

        let trailing = [0xdeu8, 0xad, 0xbe, 0xef, 0x00, 0xff];

        for compression in [CompressionType::None, CompressionType::Zlib] {
            let clean =
                PackedTransaction::from_signed_transaction(&stx, compression).expect("pack clean");

            let mut raw_trx_with_trailing = clean.raw_transaction_bytes().expect("raw trx");
            raw_trx_with_trailing.extend_from_slice(&trailing);

            let mut raw_cfd_with_trailing = match compression {
                CompressionType::None => clean.packed_context_free_data.clone(),
                CompressionType::Zlib => {
                    zlib_decompress_bounded(&clean.packed_context_free_data).expect("raw cfd")
                }
            };
            raw_cfd_with_trailing.extend_from_slice(&trailing);

            let (dirty_packed_trx, dirty_packed_cfd) = match compression {
                CompressionType::None => (raw_trx_with_trailing, raw_cfd_with_trailing),
                CompressionType::Zlib => (
                    zlib_compress_bytes(&raw_trx_with_trailing).expect("recompress trx"),
                    zlib_compress_bytes(&raw_cfd_with_trailing).expect("recompress cfd"),
                ),
            };

            let dirty = PackedTransaction {
                signatures: clean.signatures.clone(),
                compression,
                packed_context_free_data: dirty_packed_cfd,
                packed_trx: dirty_packed_trx,
            };

            // (a) packed_trx with trailing bytes unpacks identically to clean tx.
            assert_eq!(
                dirty.unpack_transaction().expect("unpack dirty trx"),
                trx,
                "trailing bytes in packed_trx must be ignored ({compression:?})"
            );

            // (b) id() equals SHA-256(canonical repacked trx), NOT SHA-256(raw_with_trailing).
            assert_eq!(
                dirty.id().expect("dirty id"),
                clean_id,
                "PackedTransaction::id() must hash canonical repacked tx ({compression:?})"
            );
            assert_ne!(
                dirty.id().expect("dirty id"),
                sha256_bytes(&dirty.raw_transaction_bytes().expect("raw dirty")),
                "id() must not hash trailing bytes ({compression:?})"
            );

            // (c) packed_digest() still commits to raw packed_trx and raw packed_context_free_data.
            assert_ne!(
                dirty.packed_digest().expect("dirty packed_digest"),
                clean.packed_digest().expect("clean packed_digest"),
                "packed_digest() must commit to raw packed bytes ({compression:?})"
            );
            let mut prun_w = FcWriter::new();
            dirty.signatures.fc_encode(&mut prun_w).unwrap();
            prun_w.write_bytes(&dirty.packed_context_free_data).unwrap();
            let mut enc_w = FcWriter::new();
            dirty.compression.fc_encode(&mut enc_w).unwrap();
            enc_w.write_bytes(&dirty.packed_trx).unwrap();
            sha256_bytes(&prun_w.into_bytes())
                .fc_encode(&mut enc_w)
                .unwrap();
            assert_eq!(
                dirty.packed_digest().expect("dirty packed_digest"),
                sha256_bytes(&enc_w.into_bytes()),
                "packed_digest() must match Spring raw byte commitment ({compression:?})"
            );

            // NET billing sizes still use raw packed lengths.
            assert_eq!(
                dirty.unprunable_size().expect("unprunable"),
                FIXED_NET_OVERHEAD_OF_PACKED_TRX + dirty.packed_trx.len() as u32
            );

            // (d) packed_context_free_data with trailing bytes unpacks identically.
            assert_eq!(
                dirty.unpack_context_free_data().expect("unpack dirty cfd"),
                cfd,
                "trailing bytes in packed_context_free_data must be ignored ({compression:?})"
            );
        }

        // Also verify non-canonical varuint32 encoding inside packed_trx produces canonical id().
        let mut non_canonical_raw = Vec::new();
        // expiration (4B), ref_block_num (2B), ref_block_prefix (4B)
        non_canonical_raw.extend_from_slice(&trx.header.expiration.to_le_bytes());
        non_canonical_raw.extend_from_slice(&trx.header.ref_block_num.to_le_bytes());
        non_canonical_raw.extend_from_slice(&trx.header.ref_block_prefix.to_le_bytes());
        // max_net_usage_words = 0 encoded non-canonically as 2 bytes [0x80, 0x00]
        non_canonical_raw.extend_from_slice(&[0x80, 0x00]);
        // max_cpu_usage_ms = 0, delay_sec = 0 (canonical), then remainder of trx
        let canonical_raw = trx.to_fc_bytes().expect("canonical");
        non_canonical_raw.extend_from_slice(&canonical_raw[11..]);
        let non_canon_packed = PackedTransaction {
            signatures: Vec::new(),
            compression: CompressionType::None,
            packed_context_free_data: Vec::new(),
            packed_trx: non_canonical_raw,
        };
        assert_eq!(non_canon_packed.unpack_transaction().unwrap(), trx);
        assert_eq!(non_canon_packed.id().unwrap(), clean_id);
    }

    /// Minimal RFC 1951 LSB-first bit writer for crafting exact adversarial DEFLATE/zlib vectors.
    struct BitWriter {
        bytes: Vec<u8>,
        cur: u8,
        bits: u8,
    }

    impl BitWriter {
        fn new() -> Self {
            Self {
                bytes: Vec::new(),
                cur: 0,
                bits: 0,
            }
        }

        fn push_lsb(&mut self, mut val: u32, count: u8) {
            for _ in 0..count {
                self.cur |= ((val & 1) as u8) << self.bits;
                self.bits += 1;
                if self.bits == 8 {
                    self.bytes.push(self.cur);
                    self.cur = 0;
                    self.bits = 0;
                }
                val >>= 1;
            }
        }

        fn push_msb(&mut self, val: u32, count: u8) {
            for shift in (0..count).rev() {
                self.push_lsb((val >> shift) & 1, 1);
            }
        }

        fn finish(mut self) -> Vec<u8> {
            if self.bits > 0 {
                self.bytes.push(self.cur);
            }
            self.bytes
        }
    }

    fn adler32(data: &[u8]) -> u32 {
        const MOD: u32 = 65521;
        let mut s1: u32 = 1;
        let mut s2: u32 = 0;
        for &b in data {
            s1 = (s1 + u32::from(b)) % MOD;
            s2 = (s2 + s1) % MOD;
        }
        (s2 << 16) | s1
    }

    fn wrap_zlib(deflate_bytes: &[u8], expected_plain: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + deflate_bytes.len() + 4);
        out.extend_from_slice(&[0x78, 0x9c]);
        out.extend_from_slice(deflate_bytes);
        out.extend_from_slice(&adler32(expected_plain).to_be_bytes());
        out
    }

    #[test]
    fn prr034_zlib_decompress_bounded_c_zlib_and_boost_parity() {
        use std::io::Read;

        // 1a. Back-reference distance 32768 at output offset 0 (fixed Huffman BFINAL=1, BTYPE=01):
        //     litlen 257 (len=3, 7-bit code 0b0000001), dist code 29 (5-bit code 0b11101) +
        //     13 extra bits 0x1fff (dist = 24577 + 8191 = 32768), EOB 256 (7-bit code 0b0000000).
        let mut bw0 = BitWriter::new();
        bw0.push_lsb(1, 1); // BFINAL = 1
        bw0.push_lsb(1, 2); // BTYPE = 01 (fixed Huffman)
        bw0.push_msb(0b000_0001, 7); // symbol 257 -> length 3
        bw0.push_msb(0b11101, 5); // dist symbol 29 -> base 24577, 13 extra bits
        bw0.push_lsb(0x1fff, 13); // dist = 32768
        bw0.push_msb(0b000_0000, 7); // symbol 256 -> end of block
        let bad_dist_offset0 = wrap_zlib(&bw0.finish(), &[0u8; 3]);

        // Prove that streaming `flate2::read::ZlibDecoder` (wrapping dict mode) silently accepted
        // this invalid stream as 3 zero bytes — demonstrating the exact PRR-034 divergence!
        let mut streaming_out = Vec::new();
        flate2::read::ZlibDecoder::new(bad_dist_offset0.as_slice())
            .read_to_end(&mut streaming_out)
            .expect("streaming miniz_oxide wrapping mode accepts distance 32768 at offset 0");
        assert_eq!(streaming_out, vec![0u8; 3]);

        // Our non-wrapping `zlib_decompress_bounded` MUST reject it (matching C zlib Z_DATA_ERROR).
        assert!(
            zlib_decompress_bounded(&bad_dist_offset0).is_err(),
            "distance 32768 at offset 0 MUST be rejected in non-wrapping mode"
        );

        // 1b. Back-reference distance 10 at output offset 4 (after 4 literal bytes "ABCD"):
        //     fixed Huffman literals 0..=143 use 8-bit codes (0x30 + lit).
        //     dist symbol 6 -> base 9, 2 extra bits; extra=1 -> dist = 10 > pos = 4.
        let mut bw4 = BitWriter::new();
        bw4.push_lsb(1, 1); // BFINAL = 1
        bw4.push_lsb(1, 2); // BTYPE = 01
        for &lit in b"ABCD" {
            bw4.push_msb(0x30 + u32::from(lit), 8);
        }
        bw4.push_msb(0b000_0001, 7); // symbol 257 -> length 3
        bw4.push_msb(0b00110, 5); // dist symbol 6 -> base 9, 2 extra bits
        bw4.push_lsb(1, 2); // dist = 10 > 4
        bw4.push_msb(0b000_0000, 7); // EOB 256
        let bad_dist_offset4 = wrap_zlib(&bw4.finish(), &[b'A', b'B', b'C', b'D', 0, 0, 0]);
        assert!(
            zlib_decompress_bounded(&bad_dist_offset4).is_err(),
            "distance 10 at offset 4 MUST be rejected in non-wrapping mode"
        );

        // 2. Valid zlib stream with trailing garbage bytes after Z_STREAM_END MUST ACCEPT.
        let payload = b"antelope-spring-zlib-trailing-bytes-test";
        let compressed = zlib_compress_bytes(payload).expect("compress");
        let mut with_trailing_garbage = compressed.clone();
        with_trailing_garbage.extend_from_slice(&[0xff, 0xfe, 0x00, 0x01, 0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(
            zlib_decompress_bounded(&with_trailing_garbage)
                .expect("trailing garbage after Z_STREAM_END must be ignored"),
            payload
        );

        // 3. Two concatenated valid zlib streams MUST ACCEPT and return first stream only.
        let second = zlib_compress_bytes(b"second-stream-must-be-ignored").expect("compress 2");
        let mut concatenated = compressed.clone();
        concatenated.extend_from_slice(&second);
        assert_eq!(
            zlib_decompress_bounded(&concatenated)
                .expect("concatenated zlib streams must return first stream only"),
            payload
        );

        // 4a. Empty and truncated streams MUST REJECT (including Adler-32 truncation).
        assert!(zlib_decompress_bounded(&[]).is_err());
        for drop_len in 1..=compressed.len() {
            let truncated = &compressed[..compressed.len() - drop_len];
            assert!(
                zlib_decompress_bounded(truncated).is_err(),
                "truncated zlib stream (dropped {drop_len} bytes) must be rejected"
            );
        }

        // Also test truncation right at the initial 4096-byte buffer boundary.
        let exact_4k = vec![0x5au8; 4096];
        let comp_4k = zlib_compress_bytes(&exact_4k).expect("compress 4k");
        assert_eq!(zlib_decompress_bounded(&comp_4k).expect("4k ok"), exact_4k);
        assert!(
            zlib_decompress_bounded(&comp_4k[..comp_4k.len() - 1]).is_err(),
            "4k stream with truncated Adler-32 must be rejected"
        );

        // 4b. Corrupt Adler-32 MUST REJECT.
        let mut bad_adler = compressed.clone();
        let last = bad_adler.len() - 1;
        bad_adler[last] ^= 0x01;
        assert!(
            zlib_decompress_bounded(&bad_adler).is_err(),
            "corrupt Adler-32 must be rejected"
        );

        // 4c. FDICT flag set (preset dictionary) MUST REJECT even with valid FCHECK.
        // CMF = 0x78, FLG with FDICT (0x20) set and (0x78*256 + flg) % 31 == 0 -> flg = 0xbb.
        assert_eq!((0x78u16 * 256 + 0xbb) % 31, 0);
        let mut fdict_stream = vec![0x78, 0xbb, 0x00, 0x00, 0x00, 0x01]; // CMF, FLG(FDICT), DICTID
        fdict_stream.extend_from_slice(&compressed[2..]);
        assert!(
            zlib_decompress_bounded(&fdict_stream).is_err(),
            "FDICT preset-dictionary zlib stream must be rejected"
        );

        // 5. 1 MiB decompressed limit: exact 1 MiB accepted, 1 MiB + 1 and 2 MiB rejected with ByteArrayTooLarge.
        let exact_1mib = vec![0x42u8; MAX_DECOMPRESSED_TRX_BYTES];
        let comp_1mib = zlib_compress_bytes(&exact_1mib).expect("compress 1mib");
        assert_eq!(
            zlib_decompress_bounded(&comp_1mib).expect("exact 1 MiB must succeed"),
            exact_1mib
        );

        let over_by_one = vec![0x42u8; MAX_DECOMPRESSED_TRX_BYTES + 1];
        let comp_over_one = zlib_compress_bytes(&over_by_one).expect("compress 1mib+1");
        assert!(matches!(
            zlib_decompress_bounded(&comp_over_one),
            Err(CodecError::ByteArrayTooLarge { len }) if len == MAX_DECOMPRESSED_TRX_BYTES + 1
        ));

        let zip_bomb_2mib = vec![0u8; 2 * 1024 * 1024];
        let comp_2mib = zlib_compress_bytes(&zip_bomb_2mib).expect("compress 2mib");
        assert!(matches!(
            zlib_decompress_bounded(&comp_2mib),
            Err(CodecError::ByteArrayTooLarge { len }) if len == MAX_DECOMPRESSED_TRX_BYTES + 1
        ));
    }

    #[test]
    fn prr050_extension_element_caps_reject_amplification_bombs_in_o1() {
        use crate::codec::{
            MAX_BLOCK_EXTENSIONS, MAX_HEADER_EXTENSIONS, MAX_TRANSACTION_EXTENSIONS,
        };

        let make_exts = |n: usize| -> Vec<Extension> {
            (0..n)
                .map(|i| Extension {
                    kind: i as u16,
                    data: Vec::new(),
                })
                .collect()
        };

        // 1. Header extensions: MAX_HEADER_EXTENSIONS allowed, +1 and 1M rejected immediately.
        let ok_hdr = BlockHeader {
            header_extensions: make_exts(MAX_HEADER_EXTENSIONS),
            ..BlockHeader::default()
        };
        let decoded_hdr = BlockHeader::from_fc_bytes(&ok_hdr.to_fc_bytes().unwrap()).unwrap();
        assert_eq!(decoded_hdr.header_extensions.len(), MAX_HEADER_EXTENSIONS);

        let too_many_hdr = BlockHeader {
            header_extensions: make_exts(MAX_HEADER_EXTENSIONS + 1),
            ..BlockHeader::default()
        };
        assert!(matches!(
            BlockHeader::from_fc_bytes(&too_many_hdr.to_fc_bytes().unwrap()),
            Err(CodecError::ArrayTooLarge { len }) if len == MAX_HEADER_EXTENSIONS + 1
        ));

        // 2. Block extensions: MAX_BLOCK_EXTENSIONS allowed, +1 and 1M-claim bomb rejected in O(1).
        let base_sig = WireSignature::K1([0x11u8; 65]);
        let ok_blk = SignedBlock {
            signed_header: SignedBlockHeader {
                header: BlockHeader::default(),
                producer_signature: base_sig.clone(),
            },
            transactions: Vec::new(),
            block_extensions: make_exts(MAX_BLOCK_EXTENSIONS),
        };
        let decoded_blk = SignedBlock::from_fc_bytes(&ok_blk.to_fc_bytes().unwrap()).unwrap();
        assert_eq!(decoded_blk.block_extensions.len(), MAX_BLOCK_EXTENSIONS);

        let mut bomb_writer = FcWriter::new();
        SignedBlockHeader {
            header: BlockHeader::default(),
            producer_signature: base_sig,
        }
        .fc_encode(&mut bomb_writer)
        .unwrap();
        bomb_writer.write_varuint32(0); // 0 transactions
        bomb_writer.write_varuint32(1_000_000); // 1M claimed block_extensions without payload!
        assert!(matches!(
            SignedBlock::from_fc_bytes(&bomb_writer.into_bytes()),
            Err(CodecError::ArrayTooLarge { len: 1_000_000 })
        ));

        // 3. Transaction extensions: MAX_TRANSACTION_EXTENSIONS allowed, +1 rejected.
        let ok_trx = Transaction {
            header: TransactionHeader::default(),
            context_free_actions: Vec::new(),
            actions: Vec::new(),
            transaction_extensions: make_exts(MAX_TRANSACTION_EXTENSIONS),
        };
        let decoded_trx = Transaction::from_fc_bytes(&ok_trx.to_fc_bytes().unwrap()).unwrap();
        assert_eq!(
            decoded_trx.transaction_extensions.len(),
            MAX_TRANSACTION_EXTENSIONS
        );

        let too_many_trx = Transaction {
            header: TransactionHeader::default(),
            context_free_actions: Vec::new(),
            actions: Vec::new(),
            transaction_extensions: make_exts(MAX_TRANSACTION_EXTENSIONS + 1),
        };
        assert!(matches!(
            Transaction::from_fc_bytes(&too_many_trx.to_fc_bytes().unwrap()),
            Err(CodecError::ArrayTooLarge { len }) if len == MAX_TRANSACTION_EXTENSIONS + 1
        ));
    }

    #[test]
    fn zlib_empty_context_free_data_matches_spring_parity() {
        let act = Action {
            account: Name::from_str("eosio.token").expect("name"),
            name: Name::from_str("transfer").expect("name"),
            authorization: vec![PermissionLevel {
                actor: Name::from_str("alice").expect("name"),
                permission: Name::from_str("active").expect("name"),
            }],
            data: vec![1, 2, 3, 4],
        };
        let trx = Transaction {
            header: TransactionHeader {
                expiration: 1_764_617_413,
                ref_block_num: 0x0e6b,
                ref_block_prefix: 0xa0be_a8ab,
                max_net_usage_words: VarUint32(0),
                max_cpu_usage_ms: 0,
                delay_sec: VarUint32(0),
            },
            context_free_actions: Vec::new(),
            actions: vec![act],
            transaction_extensions: Vec::new(),
        };
        let raw_trx = trx.to_fc_bytes().expect("encode trx");
        let comp_trx = zlib_compress_bytes(&raw_trx).expect("compress trx");
        let sigs = vec![WireSignature::K1([0x11u8; 65])];

        // 1. Valid zlib stream of 0 uncompressed bytes (8 bytes: 78da030000000001).
        let zlib_zero_bytes = hex::decode("78da030000000001").expect("hex");
        assert_eq!(zlib_zero_bytes.len(), 8);
        let packed_zlib_zero = PackedTransaction {
            signatures: sigs.clone(),
            compression: CompressionType::Zlib,
            packed_context_free_data: zlib_zero_bytes.clone(),
            packed_trx: comp_trx.clone(),
        };
        let unpacked_zero = packed_zlib_zero
            .unpack_context_free_data()
            .expect("zlib stream of 0 bytes must unpack to empty Vec");
        assert!(unpacked_zero.is_empty());

        // 2. Valid zlib stream of 0x00 (FC-encoded empty vector<bytes>).
        let zlib_empty_vec = hex::decode("789c63000000010001").expect("hex");
        let packed_zlib_empty_vec = PackedTransaction {
            signatures: sigs.clone(),
            compression: CompressionType::Zlib,
            packed_context_free_data: zlib_empty_vec,
            packed_trx: comp_trx.clone(),
        };
        let unpacked_empty_vec = packed_zlib_empty_vec
            .unpack_context_free_data()
            .expect("zlib stream of 0x00 must unpack to empty Vec");
        assert!(unpacked_empty_vec.is_empty());

        // 3. Signing digest matches CompressionType::None with empty packed_context_free_data.
        let chain_id = Checksum256([0x55u8; 32]);
        let packed_none_empty = PackedTransaction {
            signatures: sigs.clone(),
            compression: CompressionType::None,
            packed_context_free_data: Vec::new(),
            packed_trx: raw_trx,
        };
        let unpacked_none = packed_none_empty
            .unpack_context_free_data()
            .expect("none empty cfd");
        assert!(unpacked_none.is_empty());
        assert_eq!(
            trx.sig_digest(&chain_id, &unpacked_zero)
                .expect("zlib zero sig_digest"),
            trx.sig_digest(&chain_id, &unpacked_none)
                .expect("none empty sig_digest")
        );

        // 4. packed_digest() and prunable_size() still commit to the original 8 compressed bytes,
        //    NOT to empty bytes.
        let packed_zlib_raw_empty = PackedTransaction {
            signatures: sigs.clone(),
            compression: CompressionType::Zlib,
            packed_context_free_data: Vec::new(),
            packed_trx: comp_trx.clone(),
        };
        assert_ne!(
            packed_zlib_zero.packed_digest().expect("digest 8B"),
            packed_zlib_raw_empty.packed_digest().expect("digest 0B")
        );
        let mut prun_w = FcWriter::new();
        packed_zlib_zero.signatures.fc_encode(&mut prun_w).unwrap();
        prun_w.write_bytes(&zlib_zero_bytes).unwrap();
        let mut enc_w = FcWriter::new();
        packed_zlib_zero.compression.fc_encode(&mut enc_w).unwrap();
        enc_w.write_bytes(&packed_zlib_zero.packed_trx).unwrap();
        sha256_bytes(&prun_w.into_bytes())
            .fc_encode(&mut enc_w)
            .unwrap();
        assert_eq!(
            packed_zlib_zero.packed_digest().expect("digest 8B"),
            sha256_bytes(&enc_w.into_bytes())
        );

        let expected_sig_bytes = sigs.to_fc_bytes().unwrap().len() as u32;
        assert_eq!(
            packed_zlib_zero.prunable_size().expect("prunable 8B"),
            expected_sig_bytes + 8
        );
        assert_eq!(
            packed_zlib_raw_empty.prunable_size().expect("prunable 0B"),
            expected_sig_bytes
        );

        // 5. Truncating the zlib Adler-32 checksum must still return Err.
        for bad_hex in ["78da0300000000", "78da0300"] {
            let truncated = PackedTransaction {
                signatures: sigs.clone(),
                compression: CompressionType::Zlib,
                packed_context_free_data: hex::decode(bad_hex).expect("hex"),
                packed_trx: comp_trx.clone(),
            };
            assert!(
                truncated.unpack_context_free_data().is_err(),
                "truncated zlib checksum ({bad_hex}) must return Err"
            );
        }
    }

    #[test]
    fn action_receipt_extension_deserialize_enforces_domain_and_length_bounds() {
        let valid_toml = "domain = \"test_v0\"\npayload = [1, 2, 3]\n";
        let valid: ActionReceiptExtension =
            toml::from_str(valid_toml).expect("valid extension deserializes");
        assert_eq!(valid.domain, "test_v0");
        assert_eq!(valid.payload, vec![1, 2, 3]);

        // Empty domain, "spring" domain, invalid profile id, empty payload, and oversized payload
        // must all fail at deserialize time.
        let oversized = vec!["171"; MAX_RECEIPT_EXTENSION_BYTES + 1].join(", ");
        for bad_toml in [
            "domain = \"\"\npayload = [1]\n".to_owned(),
            "domain = \"spring\"\npayload = [1]\n".to_owned(),
            "domain = \"UPPER_BAD\"\npayload = [1]\n".to_owned(),
            "domain = \"test_v0\"\npayload = []\n".to_owned(),
            format!("domain = \"test_v0\"\npayload = [{oversized}]\n"),
        ] {
            assert!(
                toml::from_str::<ActionReceiptExtension>(&bad_toml).is_err(),
                "invalid ActionReceiptExtension must fail deserialization"
            );
        }
    }
}
