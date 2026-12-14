//! Indexed WIRE v1 / BLAKE3 portable snapshot reader and writer.
//!
//! Selected strictly via [`ChainSpec`] (`ProtocolProfile::WireSysioV1`) — never inferred
//! from network names, file extensions, or fallback parsing.
//!
//! # Container Layout (`wire-sysio` `snapshot.cpp`)
//! - **Header (8 bytes):** little-endian `u32` magic `0x4552_4957` (`"WIRE"`), followed by
//!   little-endian `u32` container version `1`.
//! - **Section payloads (bytes `8..index_offset`):** contiguous FC-packed rows in canonical
//!   controller/subsystem order.
//! - **Section index (bytes `index_offset..file_size - 44`):** sorted lexically by section name;
//!   each entry is `name (NUL-terminated UTF-8) || data_offset (u64 LE) || data_size (u64 LE) ||
//!   row_count (u64 LE) || blake3_hash ([u8; 32])`.
//! - **Footer (last 44 bytes):** `num_sections (u32 LE) || root_hash ([u8; 32]) || index_offset (u64 LE)`,
//!   where `root_hash = BLAKE3(entry_0.hash || entry_1.hash || ... || entry_{n-1}.hash)` in stored
//!   index order.
//!
//! # Untrusted-Index Defenses & Trust Anchor (`specs/wire-sysio-parity.md`)
//! Because the section index metadata (`name`, `data_offset`, `data_size`, `row_count`) is NOT
//! covered by `root_hash`, and the footer `root_hash` itself is self-contained inside the file:
//! - **Integrity only, not authenticity:** verifying per-section BLAKE3 hashes and the footer
//!   `root_hash` proves internal consistency of the payload bytes, NOT that the snapshot came from
//!   a trusted source. Any node importer MUST verify an independent operator-supplied trust anchor
//!   (e.g., an expected root digest, signed manifest, or authenticated snapshot hash) before
//!   trusting or publishing snapshot state.
//! 1. Checked range bounds (`8 <= data_offset`, `data_offset + data_size <= index_offset`,
//!    `index_offset <= file_size - 44`), `num_sections <= 256`, and exact index byte consumption.
//! 2. Unique section names, strictly contiguous canonical physical payload layout
//!    (`data_offset == previous_end` and `last_end == index_offset`, rejecting overlaps,
//!    unhashed gaps, and swapped offsets even for equal-sized sections), and lexical index order.
//! 3. Strict 1-to-1 section schema allowlist: unknown, duplicate, or missing sections are rejected
//!    before any state is published.
//! 4. **Zero pre-allocation from untrusted `row_count`**: `row_count == 0` requires `data_size == 0`,
//!    `row_count > 0` requires `row_count <= data_size`, and row decoding streams strictly within
//!    a bounded subslice, requiring exact row count AND exact byte consumption (`remaining == 0`).

use std::collections::{BTreeMap, BTreeSet};

use antelope_primitives::sysio::{SysioHeader, SysioProposerPolicy, SysioPublicKey};
use antelope_primitives::{
    BlockSlot, ChainSpec, Checksum256, CodecError, FcDecode, FcEncode, FcReader, FcWriter,
    FinalizerPolicy, Name, PermissionLevel, ProtocolProfile, SavannaValidState,
};

use crate::SnapshotError;

/// Little-endian magic number for WIRE v1 binary snapshots (`b"WIRE"` = `0x4552_4957`).
pub const WIRE_SNAPSHOT_MAGIC: u32 = 0x4552_4957;

/// Container format version for WIRE v1 binary snapshots.
pub const WIRE_CONTAINER_VERSION: u32 = 1;

/// Logical `sysio::chain::chain_snapshot_header::version` for WIRE v1 snapshots.
pub const WIRE_SCHEMA_VERSION: u32 = 1;

/// Maximum number of sections permitted in a WIRE v1 snapshot index (`snapshot.cpp:513`).
pub const WIRE_MAX_SECTIONS: usize = 256;

/// Maximum length in bytes of a single NUL-terminated section name in the index.
pub const WIRE_MAX_SECTION_NAME_BYTES: usize = 256;

/// Fixed file header size (`magic: u32` + `version: u32`).
pub const WIRE_HEADER_SIZE: usize = 8;

/// Fixed file footer size (`num_sections: u32` + `root_hash: [u8; 32]` + `index_offset: u64`).
pub const WIRE_FOOTER_SIZE: usize = 44;

/// Minimum valid WIRE v1 snapshot file size in bytes.
pub const WIRE_MIN_FILE_SIZE: usize = WIRE_HEADER_SIZE + WIRE_FOOTER_SIZE;

/// Hard maximum key size for Wire KV objects (`config.hpp:121`).
pub const WIRE_MAX_KV_KEY_BYTES: usize = 1_024;

/// Hard maximum value size for Wire KV objects (`config.hpp:122`).
pub const WIRE_MAX_KV_VALUE_BYTES: usize = 1_024 * 1_024;

/// Canonical number of `block_summary_object` rows in a full Wire snapshot.
pub const WIRE_BLOCK_SUMMARY_COUNT: u64 = 65_536;

/// Runtime-selected snapshot container format, derived strictly from [`ChainSpec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotFormat {
    /// Spring v8 sequential framed portable snapshot.
    SpringV8,
    /// Wire/sysio v1 indexed BLAKE3 snapshot.
    WireV1,
}

impl SnapshotFormat {
    /// Selects the snapshot codec strictly from the runtime [`ChainSpec`] profile.
    #[must_use]
    pub const fn for_spec(spec: &ChainSpec) -> Self {
        match spec.extensions.profile {
            ProtocolProfile::Spring | ProtocolProfile::UltraV1 => Self::SpringV8,
            ProtocolProfile::WireSysioV1 => Self::WireV1,
        }
    }
}

/// Exhaustive enumeration of all Wire v1 snapshot sections in canonical physical write order
/// (`wire-sysio` `controller.cpp:1660-1697`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WireSnapshotSection {
    /// `sysio::chain::chain_snapshot_header` (singleton, version == 1)
    ChainSnapshotHeader,
    /// `sysio::chain::block_state` (singleton, `snapshot_block_state_data_v1`)
    BlockState,
    /// `sysio::chain::account_object`
    Account,
    /// `sysio::chain::account_metadata_object`
    AccountMetadata,
    /// `sysio::chain::global_property_object` (singleton)
    GlobalProperty,
    /// `sysio::chain::protocol_state_object` (singleton)
    ProtocolState,
    /// `sysio::chain::dynamic_global_property_object` (singleton)
    DynamicGlobalProperty,
    /// `sysio::chain::block_summary_object`
    BlockSummary,
    /// `sysio::chain::code_object`
    Code,
    /// `sysio::chain::transaction_dedup`
    TransactionDedup,
    /// `sysio::chain::kv_object`
    KvObject,
    /// `sysio::chain::kv_index_object`
    KvIndexObject,
    /// `sysio::chain::permission_object`
    Permission,
    /// `sysio::chain::permission_link_object`
    PermissionLink,
    /// `sysio::chain::resource_limits::resource_object`
    Resource,
    /// `sysio::chain::resource_limits::resource_pending_object`
    ResourcePending,
    /// `sysio::chain::resource_limits::resource_limits_state_object` (singleton)
    ResourceLimitsState,
    /// `sysio::chain::resource_limits::resource_limits_config_object` (singleton)
    ResourceLimitsConfig,
    /// `sysio::chain::contract_root_object` (present only when Merkle root processor is enabled)
    ContractRoot,
}

impl WireSnapshotSection {
    /// All 18 required sections in canonical physical payload write order.
    pub const REQUIRED: [Self; 18] = [
        Self::ChainSnapshotHeader,
        Self::BlockState,
        Self::Account,
        Self::AccountMetadata,
        Self::GlobalProperty,
        Self::ProtocolState,
        Self::DynamicGlobalProperty,
        Self::BlockSummary,
        Self::Code,
        Self::TransactionDedup,
        Self::KvObject,
        Self::KvIndexObject,
        Self::Permission,
        Self::PermissionLink,
        Self::Resource,
        Self::ResourcePending,
        Self::ResourceLimitsState,
        Self::ResourceLimitsConfig,
    ];

    /// All 19 sections (including optional `contract_root_object`) in canonical physical order.
    pub const ALL_WITH_CONTRACT_ROOTS: [Self; 19] = [
        Self::ChainSnapshotHeader,
        Self::BlockState,
        Self::Account,
        Self::AccountMetadata,
        Self::GlobalProperty,
        Self::ProtocolState,
        Self::DynamicGlobalProperty,
        Self::BlockSummary,
        Self::Code,
        Self::TransactionDedup,
        Self::KvObject,
        Self::KvIndexObject,
        Self::Permission,
        Self::PermissionLink,
        Self::Resource,
        Self::ResourcePending,
        Self::ResourceLimitsState,
        Self::ResourceLimitsConfig,
        Self::ContractRoot,
    ];

    /// Exact upstream section name string.
    #[must_use]
    pub const fn section_name(self) -> &'static str {
        match self {
            Self::ChainSnapshotHeader => "sysio::chain::chain_snapshot_header",
            Self::BlockState => "sysio::chain::block_state",
            Self::Account => "sysio::chain::account_object",
            Self::AccountMetadata => "sysio::chain::account_metadata_object",
            Self::GlobalProperty => "sysio::chain::global_property_object",
            Self::ProtocolState => "sysio::chain::protocol_state_object",
            Self::DynamicGlobalProperty => "sysio::chain::dynamic_global_property_object",
            Self::BlockSummary => "sysio::chain::block_summary_object",
            Self::Code => "sysio::chain::code_object",
            Self::TransactionDedup => "sysio::chain::transaction_dedup",
            Self::KvObject => "sysio::chain::kv_object",
            Self::KvIndexObject => "sysio::chain::kv_index_object",
            Self::Permission => "sysio::chain::permission_object",
            Self::PermissionLink => "sysio::chain::permission_link_object",
            Self::Resource => "sysio::chain::resource_limits::resource_object",
            Self::ResourcePending => "sysio::chain::resource_limits::resource_pending_object",
            Self::ResourceLimitsState => {
                "sysio::chain::resource_limits::resource_limits_state_object"
            }
            Self::ResourceLimitsConfig => {
                "sysio::chain::resource_limits::resource_limits_config_object"
            }
            Self::ContractRoot => "sysio::chain::contract_root_object",
        }
    }

    /// Parses an exact Wire v1 section name into its typed [`WireSnapshotSection`].
    #[must_use]
    pub fn from_section_name(name: &str) -> Option<Self> {
        Self::ALL_WITH_CONTRACT_ROOTS
            .iter()
            .copied()
            .find(|s| s.section_name() == name)
    }

    /// Canonical 0-based physical payload write order index.
    #[must_use]
    pub const fn payload_order_index(self) -> usize {
        self as usize
    }

    /// Returns `true` iff this section must contain exactly one row.
    #[must_use]
    pub const fn is_singleton(self) -> bool {
        matches!(
            self,
            Self::ChainSnapshotHeader
                | Self::BlockState
                | Self::GlobalProperty
                | Self::ProtocolState
                | Self::DynamicGlobalProperty
                | Self::ResourceLimitsState
                | Self::ResourceLimitsConfig
        )
    }
}

/// Validation controls for [`WireV1SnapshotReader`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WireV1ReadOptions {
    /// Whether `sysio::chain::contract_root_object` is expected (Merkle root processor enabled).
    /// When `false`, its presence is rejected as an unexpected section; when `true`, its absence
    /// is rejected as a missing section.
    pub expect_contract_roots: bool,
    /// Whether `block_summary_object` must contain exactly 65,536 rows (full production import gate).
    pub require_full_block_summaries: bool,
}

impl WireV1ReadOptions {
    /// Strict production import options (requires all 65,536 `block_summary_object` rows).
    #[must_use]
    pub const fn strict_import(expect_contract_roots: bool) -> Self {
        Self {
            expect_contract_roots,
            require_full_block_summaries: true,
        }
    }
}

/// Verified section index entry parsed from a WIRE v1 snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireSectionIndexEntry {
    /// Verified typed section identifier.
    pub section: WireSnapshotSection,
    /// Absolute byte offset in the snapshot file.
    pub data_offset: u64,
    /// Payload length in bytes.
    pub data_size: u64,
    /// Declared row count (validated against actual decoded rows during section reads).
    pub row_count: u64,
    /// Verified BLAKE3-256 hash of `bytes[data_offset .. data_offset + data_size]`.
    pub hash: [u8; 32],
}

/// Summary returned after fully decoding and validating every section of a WIRE v1 snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireV1SnapshotSummary {
    /// Logical schema version (`1`).
    pub schema_version: u32,
    /// Verified BLAKE3-256 root hash from the snapshot footer.
    pub root_hash: [u8; 32],
    /// Chain ID decoded from `sysio::chain::global_property_object`.
    pub chain_id: Checksum256,
    /// Head block number decoded from `sysio::chain::block_state`.
    pub head_block_num: u32,
    /// Head block ID decoded from `sysio::chain::block_state`.
    pub head_block_id: Checksum256,
    /// Number of sections verified.
    pub section_count: usize,
    /// Total logical rows decoded across all sections.
    pub total_rows: u64,
    /// Per-section decoded row counts.
    pub section_rows: BTreeMap<WireSnapshotSection, u64>,
}

// ---------------------------------------------------------------------------
// Wire v1 Typed Row Structs (matching wire-sysio FC_REFLECT byte-for-byte)
// ---------------------------------------------------------------------------

/// `sysio::chain::chain_snapshot_header`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireChainSnapshotHeader {
    pub version: u32,
}

impl FcEncode for WireChainSnapshotHeader {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.version.fc_encode(w)
    }
}

impl FcDecode for WireChainSnapshotHeader {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            version: u32::fc_decode(r)?,
        })
    }
}

/// Savanna QC link inside `finality_core`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireQcLink {
    pub source_block_num: u32,
    pub target_block_num: u32,
    pub is_strong: bool,
}

impl FcEncode for WireQcLink {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.source_block_num.fc_encode(w)?;
        self.target_block_num.fc_encode(w)?;
        self.is_strong.fc_encode(w)
    }
}

impl FcDecode for WireQcLink {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            source_block_num: u32::fc_decode(r)?,
            target_block_num: u32::fc_decode(r)?,
            is_strong: bool::fc_decode(r)?,
        })
    }
}

/// Savanna block reference inside `finality_core`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireBlockRef {
    pub block_id: Checksum256,
    pub timestamp: BlockSlot,
    pub finality_digest: Checksum256,
    pub active_finalizer_policy_generation: u32,
    pub pending_finalizer_policy_generation: u32,
}

impl FcEncode for WireBlockRef {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.block_id.fc_encode(w)?;
        self.timestamp.fc_encode(w)?;
        self.finality_digest.fc_encode(w)?;
        self.active_finalizer_policy_generation.fc_encode(w)?;
        self.pending_finalizer_policy_generation.fc_encode(w)
    }
}

impl FcDecode for WireBlockRef {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            block_id: Checksum256::fc_decode(r)?,
            timestamp: BlockSlot::fc_decode(r)?,
            finality_digest: Checksum256::fc_decode(r)?,
            active_finalizer_policy_generation: u32::fc_decode(r)?,
            pending_finalizer_policy_generation: u32::fc_decode(r)?,
        })
    }
}

/// Savanna `finality_core` embedded in `snapshot_block_state_v1`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WireFinalityCore {
    pub links: Vec<WireQcLink>,
    pub refs: Vec<WireBlockRef>,
    pub genesis_timestamp: BlockSlot,
}

impl FcEncode for WireFinalityCore {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.links.fc_encode(w)?;
        self.refs.fc_encode(w)?;
        self.genesis_timestamp.fc_encode(w)
    }
}

impl FcDecode for WireFinalityCore {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            links: Vec::<WireQcLink>::fc_decode(r)?,
            refs: Vec::<WireBlockRef>::fc_decode(r)?,
            genesis_timestamp: BlockSlot::fc_decode(r)?,
        })
    }
}

/// `sysio::chain::snapshot_detail::snapshot_block_state_data_v1` (`sysio::chain::block_state`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireBlockStateRow {
    pub block_id: Checksum256,
    pub header: SysioHeader,
    pub activated_protocol_features: Option<Vec<Checksum256>>,
    pub core: WireFinalityCore,
    pub active_finalizer_policy: Option<FinalizerPolicy>,
    pub active_proposer_policy: Option<SysioProposerPolicy>,
    pub latest_proposed_proposer_policy: Option<SysioProposerPolicy>,
    pub latest_pending_proposer_policy: Option<SysioProposerPolicy>,
    pub proposed_finalizer_policies: Vec<(u32, Option<FinalizerPolicy>)>,
    pub pending_finalizer_policy: Option<(u32, Option<FinalizerPolicy>)>,
    pub latest_qc_claim_block_active_finalizer_policy: Option<FinalizerPolicy>,
    pub finalizer_policy_generation: u32,
    pub last_pending_finalizer_policy_digest: Checksum256,
    pub last_pending_finalizer_policy_start_timestamp: BlockSlot,
    pub valid: Option<SavannaValidState>,
}

impl WireBlockStateRow {
    /// Block height extracted from `block_id` big-endian prefix.
    #[must_use]
    pub fn block_num(&self) -> u32 {
        antelope_primitives::BlockHeader::num_from_id(&self.block_id)
    }
}

impl FcEncode for WireBlockStateRow {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.block_id.fc_encode(w)?;
        self.header.fc_encode(w)?;
        self.activated_protocol_features.fc_encode(w)?;
        self.core.fc_encode(w)?;
        self.active_finalizer_policy.fc_encode(w)?;
        self.active_proposer_policy.fc_encode(w)?;
        self.latest_proposed_proposer_policy.fc_encode(w)?;
        self.latest_pending_proposer_policy.fc_encode(w)?;
        self.proposed_finalizer_policies.fc_encode(w)?;
        self.pending_finalizer_policy.fc_encode(w)?;
        self.latest_qc_claim_block_active_finalizer_policy
            .fc_encode(w)?;
        self.finalizer_policy_generation.fc_encode(w)?;
        self.last_pending_finalizer_policy_digest.fc_encode(w)?;
        self.last_pending_finalizer_policy_start_timestamp
            .fc_encode(w)?;
        self.valid.fc_encode(w)
    }
}

impl FcDecode for WireBlockStateRow {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            block_id: Checksum256::fc_decode(r)?,
            header: SysioHeader::fc_decode(r)?,
            activated_protocol_features: Option::<Vec<Checksum256>>::fc_decode(r)?,
            core: WireFinalityCore::fc_decode(r)?,
            active_finalizer_policy: Option::<FinalizerPolicy>::fc_decode(r)?,
            active_proposer_policy: Option::<SysioProposerPolicy>::fc_decode(r)?,
            latest_proposed_proposer_policy: Option::<SysioProposerPolicy>::fc_decode(r)?,
            latest_pending_proposer_policy: Option::<SysioProposerPolicy>::fc_decode(r)?,
            proposed_finalizer_policies: Vec::<(u32, Option<FinalizerPolicy>)>::fc_decode(r)?,
            pending_finalizer_policy: Option::<(u32, Option<FinalizerPolicy>)>::fc_decode(r)?,
            latest_qc_claim_block_active_finalizer_policy: Option::<FinalizerPolicy>::fc_decode(r)?,
            finalizer_policy_generation: u32::fc_decode(r)?,
            last_pending_finalizer_policy_digest: Checksum256::fc_decode(r)?,
            last_pending_finalizer_policy_start_timestamp: BlockSlot::fc_decode(r)?,
            valid: Option::<SavannaValidState>::fc_decode(r)?,
        })
    }
}

/// `sysio::chain::account_object` (`(name)(recv_sequence)(auth_sequence)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireAccountRow {
    pub name: Name,
    pub recv_sequence: u64,
    pub auth_sequence: u64,
}

impl FcEncode for WireAccountRow {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.name.fc_encode(w)?;
        self.recv_sequence.fc_encode(w)?;
        self.auth_sequence.fc_encode(w)
    }
}

impl FcDecode for WireAccountRow {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            name: Name::fc_decode(r)?,
            recv_sequence: u64::fc_decode(r)?,
            auth_sequence: u64::fc_decode(r)?,
        })
    }
}

/// `sysio::chain::account_metadata_object`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireAccountMetadataRow {
    pub name: Name,
    pub code_sequence: u64,
    pub abi_sequence: u64,
    pub code_hash: Checksum256,
    pub abi: Vec<u8>,
    pub last_code_update: i64,
    pub flags: u32,
    pub vm_type: u8,
    pub vm_version: u8,
}

impl FcEncode for WireAccountMetadataRow {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.name.fc_encode(w)?;
        self.code_sequence.fc_encode(w)?;
        self.abi_sequence.fc_encode(w)?;
        self.code_hash.fc_encode(w)?;
        w.write_bytes(&self.abi)?;
        self.last_code_update.fc_encode(w)?;
        self.flags.fc_encode(w)?;
        self.vm_type.fc_encode(w)?;
        self.vm_version.fc_encode(w)
    }
}

impl FcDecode for WireAccountMetadataRow {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            name: Name::fc_decode(r)?,
            code_sequence: u64::fc_decode(r)?,
            abi_sequence: u64::fc_decode(r)?,
            code_hash: Checksum256::fc_decode(r)?,
            abi: r.read_bytes()?.to_vec(),
            last_code_update: i64::fc_decode(r)?,
            flags: u32::fc_decode(r)?,
            vm_type: u8::fc_decode(r)?,
            vm_version: u8::fc_decode(r)?,
        })
    }
}

/// `sysio::chain::chain_config_v0` (includes the three Wire KV limits).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WireChainConfig {
    pub max_block_net_usage: u64,
    pub target_block_net_usage_pct: u32,
    pub max_transaction_net_usage: u32,
    pub net_usage_leeway: u32,
    pub context_free_discount_net_usage_num: u32,
    pub context_free_discount_net_usage_den: u32,
    pub max_block_cpu_usage: u32,
    pub target_block_cpu_usage_pct: u32,
    pub max_transaction_cpu_usage: u32,
    pub min_transaction_cpu_usage: u32,
    pub max_transaction_lifetime: u32,
    pub max_transaction_delay: u32,
    pub max_inline_action_size: u32,
    pub max_inline_action_depth: u16,
    pub max_authority_depth: u16,
    pub max_action_return_value_size: u32,
    pub max_kv_key_size: u32,
    pub max_kv_value_size: u32,
    pub max_kv_secondary_key_size: u32,
}

impl FcEncode for WireChainConfig {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.max_block_net_usage.fc_encode(w)?;
        self.target_block_net_usage_pct.fc_encode(w)?;
        self.max_transaction_net_usage.fc_encode(w)?;
        self.net_usage_leeway.fc_encode(w)?;
        self.context_free_discount_net_usage_num.fc_encode(w)?;
        self.context_free_discount_net_usage_den.fc_encode(w)?;
        self.max_block_cpu_usage.fc_encode(w)?;
        self.target_block_cpu_usage_pct.fc_encode(w)?;
        self.max_transaction_cpu_usage.fc_encode(w)?;
        self.min_transaction_cpu_usage.fc_encode(w)?;
        self.max_transaction_lifetime.fc_encode(w)?;
        self.max_transaction_delay.fc_encode(w)?;
        self.max_inline_action_size.fc_encode(w)?;
        self.max_inline_action_depth.fc_encode(w)?;
        self.max_authority_depth.fc_encode(w)?;
        self.max_action_return_value_size.fc_encode(w)?;
        self.max_kv_key_size.fc_encode(w)?;
        self.max_kv_value_size.fc_encode(w)?;
        self.max_kv_secondary_key_size.fc_encode(w)
    }
}

impl FcDecode for WireChainConfig {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            max_block_net_usage: u64::fc_decode(r)?,
            target_block_net_usage_pct: u32::fc_decode(r)?,
            max_transaction_net_usage: u32::fc_decode(r)?,
            net_usage_leeway: u32::fc_decode(r)?,
            context_free_discount_net_usage_num: u32::fc_decode(r)?,
            context_free_discount_net_usage_den: u32::fc_decode(r)?,
            max_block_cpu_usage: u32::fc_decode(r)?,
            target_block_cpu_usage_pct: u32::fc_decode(r)?,
            max_transaction_cpu_usage: u32::fc_decode(r)?,
            min_transaction_cpu_usage: u32::fc_decode(r)?,
            max_transaction_lifetime: u32::fc_decode(r)?,
            max_transaction_delay: u32::fc_decode(r)?,
            max_inline_action_size: u32::fc_decode(r)?,
            max_inline_action_depth: u16::fc_decode(r)?,
            max_authority_depth: u16::fc_decode(r)?,
            max_action_return_value_size: u32::fc_decode(r)?,
            max_kv_key_size: u32::fc_decode(r)?,
            max_kv_value_size: u32::fc_decode(r)?,
            max_kv_secondary_key_size: u32::fc_decode(r)?,
        })
    }
}

/// `sysio::chain::wasm_config`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WireWasmConfig {
    pub max_mutable_global_bytes: u32,
    pub max_table_elements: u32,
    pub max_section_elements: u32,
    pub max_linear_memory_init: u32,
    pub max_func_local_bytes: u32,
    pub max_nested_structures: u32,
    pub max_symbol_bytes: u32,
    pub max_module_bytes: u32,
    pub max_code_bytes: u32,
    pub max_pages: u32,
    pub max_call_depth: u32,
}

impl FcEncode for WireWasmConfig {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.max_mutable_global_bytes.fc_encode(w)?;
        self.max_table_elements.fc_encode(w)?;
        self.max_section_elements.fc_encode(w)?;
        self.max_linear_memory_init.fc_encode(w)?;
        self.max_func_local_bytes.fc_encode(w)?;
        self.max_nested_structures.fc_encode(w)?;
        self.max_symbol_bytes.fc_encode(w)?;
        self.max_module_bytes.fc_encode(w)?;
        self.max_code_bytes.fc_encode(w)?;
        self.max_pages.fc_encode(w)?;
        self.max_call_depth.fc_encode(w)
    }
}

impl FcDecode for WireWasmConfig {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            max_mutable_global_bytes: u32::fc_decode(r)?,
            max_table_elements: u32::fc_decode(r)?,
            max_section_elements: u32::fc_decode(r)?,
            max_linear_memory_init: u32::fc_decode(r)?,
            max_func_local_bytes: u32::fc_decode(r)?,
            max_nested_structures: u32::fc_decode(r)?,
            max_symbol_bytes: u32::fc_decode(r)?,
            max_module_bytes: u32::fc_decode(r)?,
            max_code_bytes: u32::fc_decode(r)?,
            max_pages: u32::fc_decode(r)?,
            max_call_depth: u32::fc_decode(r)?,
        })
    }
}

/// `sysio::chain::global_property_object`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WireGlobalPropertyRow {
    pub configuration: WireChainConfig,
    pub chain_id: Checksum256,
    pub wasm_configuration: WireWasmConfig,
}

impl FcEncode for WireGlobalPropertyRow {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.configuration.fc_encode(w)?;
        self.chain_id.fc_encode(w)?;
        self.wasm_configuration.fc_encode(w)
    }
}

impl FcDecode for WireGlobalPropertyRow {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            configuration: WireChainConfig::fc_decode(r)?,
            chain_id: Checksum256::fc_decode(r)?,
            wasm_configuration: WireWasmConfig::fc_decode(r)?,
        })
    }
}

/// Activated protocol feature record inside `sysio::chain::protocol_state_object`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireActivatedProtocolFeature {
    pub feature_digest: Checksum256,
    pub activation_block_num: u32,
}

impl FcEncode for WireActivatedProtocolFeature {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.feature_digest.fc_encode(w)?;
        self.activation_block_num.fc_encode(w)
    }
}

impl FcDecode for WireActivatedProtocolFeature {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            feature_digest: Checksum256::fc_decode(r)?,
            activation_block_num: u32::fc_decode(r)?,
        })
    }
}

/// `sysio::chain::protocol_state_object`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WireProtocolStateRow {
    pub activated_protocol_features: Vec<WireActivatedProtocolFeature>,
    pub preactivated_protocol_features: Vec<Checksum256>,
    pub whitelisted_intrinsics: Vec<String>,
}

impl FcEncode for WireProtocolStateRow {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.activated_protocol_features.fc_encode(w)?;
        self.preactivated_protocol_features.fc_encode(w)?;
        self.whitelisted_intrinsics.fc_encode(w)
    }
}

impl FcDecode for WireProtocolStateRow {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            activated_protocol_features: Vec::<WireActivatedProtocolFeature>::fc_decode(r)?,
            preactivated_protocol_features: Vec::<Checksum256>::fc_decode(r)?,
            whitelisted_intrinsics: Vec::<String>::fc_decode(r)?,
        })
    }
}

/// `sysio::chain::dynamic_global_property_object`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WireDynamicGlobalPropertyRow {
    pub global_action_sequence: u64,
}

impl FcEncode for WireDynamicGlobalPropertyRow {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.global_action_sequence.fc_encode(w)
    }
}

impl FcDecode for WireDynamicGlobalPropertyRow {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            global_action_sequence: u64::fc_decode(r)?,
        })
    }
}

/// `sysio::chain::block_summary_object`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WireBlockSummaryRow {
    pub block_id: Checksum256,
}

impl FcEncode for WireBlockSummaryRow {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.block_id.fc_encode(w)
    }
}

impl FcDecode for WireBlockSummaryRow {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            block_id: Checksum256::fc_decode(r)?,
        })
    }
}

/// `sysio::chain::code_object`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireCodeRow {
    pub code_hash: Checksum256,
    pub code: Vec<u8>,
    pub code_ref_count: u64,
    pub first_block_used: u32,
    pub vm_type: u8,
    pub vm_version: u8,
}

impl FcEncode for WireCodeRow {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.code_hash.fc_encode(w)?;
        w.write_bytes(&self.code)?;
        self.code_ref_count.fc_encode(w)?;
        self.first_block_used.fc_encode(w)?;
        self.vm_type.fc_encode(w)?;
        self.vm_version.fc_encode(w)
    }
}

impl FcDecode for WireCodeRow {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            code_hash: Checksum256::fc_decode(r)?,
            code: r.read_bytes()?.to_vec(),
            code_ref_count: u64::fc_decode(r)?,
            first_block_used: u32::fc_decode(r)?,
            vm_type: u8::fc_decode(r)?,
            vm_version: u8::fc_decode(r)?,
        })
    }
}

/// `sysio::chain::transaction_dedup` entry (`(trx_id, expiration)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireTransactionDedupRow {
    pub trx_id: Checksum256,
    pub expiration: u32,
}

impl FcEncode for WireTransactionDedupRow {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.trx_id.fc_encode(w)?;
        self.expiration.fc_encode(w)
    }
}

impl FcDecode for WireTransactionDedupRow {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            trx_id: Checksum256::fc_decode(r)?,
            expiration: u32::fc_decode(r)?,
        })
    }
}

/// `sysio::chain::kv_object` (`(code)(payer)(key)(value)(table_id)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireKvRow {
    pub code: Name,
    pub payer: Name,
    pub key: Vec<u8>,
    pub value: Vec<u8>,
    pub table_id: u16,
}

impl FcEncode for WireKvRow {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.code.fc_encode(w)?;
        self.payer.fc_encode(w)?;
        w.write_bytes(&self.key)?;
        w.write_bytes(&self.value)?;
        self.table_id.fc_encode(w)
    }
}

impl FcDecode for WireKvRow {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let code = Name::fc_decode(r)?;
        let payer = Name::fc_decode(r)?;
        let key = r.read_bytes()?.to_vec();
        if key.is_empty() || key.len() > WIRE_MAX_KV_KEY_BYTES {
            return Err(CodecError::InvalidValue {
                reason: "wire kv_object key must be 1..=1024 bytes",
            });
        }
        let value = r.read_bytes()?.to_vec();
        if value.len() > WIRE_MAX_KV_VALUE_BYTES {
            return Err(CodecError::InvalidValue {
                reason: "wire kv_object value exceeds 1 MiB",
            });
        }
        let table_id = u16::fc_decode(r)?;
        Ok(Self {
            code,
            payer,
            key,
            value,
            table_id,
        })
    }
}

/// `sysio::chain::kv_index_object` (`(code)(payer)(sec_key)(pri_key)(table_id)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireKvIndexRow {
    pub code: Name,
    pub payer: Name,
    pub sec_key: Vec<u8>,
    pub pri_key: Vec<u8>,
    pub table_id: u16,
}

impl FcEncode for WireKvIndexRow {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.code.fc_encode(w)?;
        self.payer.fc_encode(w)?;
        w.write_bytes(&self.sec_key)?;
        w.write_bytes(&self.pri_key)?;
        self.table_id.fc_encode(w)
    }
}

impl FcDecode for WireKvIndexRow {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let code = Name::fc_decode(r)?;
        let payer = Name::fc_decode(r)?;
        let sec_key = r.read_bytes()?.to_vec();
        if sec_key.is_empty() || sec_key.len() > WIRE_MAX_KV_KEY_BYTES {
            return Err(CodecError::InvalidValue {
                reason: "wire kv_index_object sec_key must be 1..=1024 bytes",
            });
        }
        let pri_key = r.read_bytes()?.to_vec();
        if pri_key.is_empty() || pri_key.len() > WIRE_MAX_KV_KEY_BYTES {
            return Err(CodecError::InvalidValue {
                reason: "wire kv_index_object pri_key must be 1..=1024 bytes",
            });
        }
        let table_id = u16::fc_decode(r)?;
        Ok(Self {
            code,
            payer,
            sec_key,
            pri_key,
            table_id,
        })
    }
}

/// Wire authority using [`SysioPublicKey`] (tag 5 = BLS shim, never Spring MLDSA).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WireAuthority {
    pub threshold: u32,
    pub keys: Vec<(SysioPublicKey, u16)>,
    pub accounts: Vec<(PermissionLevel, u16)>,
    pub waits: Vec<(u32, u16)>,
}

impl FcEncode for WireAuthority {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.threshold.fc_encode(w)?;
        self.keys.fc_encode(w)?;
        self.accounts.fc_encode(w)?;
        self.waits.fc_encode(w)
    }
}

impl FcDecode for WireAuthority {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            threshold: u32::fc_decode(r)?,
            keys: Vec::<(SysioPublicKey, u16)>::fc_decode(r)?,
            accounts: Vec::<(PermissionLevel, u16)>::fc_decode(r)?,
            waits: Vec::<(u32, u16)>::fc_decode(r)?,
        })
    }
}

/// `sysio::chain::permission_object` (`(parent)(owner)(name)(last_updated)(auth)` — no `last_used`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WirePermissionRow {
    pub parent: Name,
    pub owner: Name,
    pub name: Name,
    pub last_updated: i64,
    pub auth: WireAuthority,
}

impl FcEncode for WirePermissionRow {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.parent.fc_encode(w)?;
        self.owner.fc_encode(w)?;
        self.name.fc_encode(w)?;
        self.last_updated.fc_encode(w)?;
        self.auth.fc_encode(w)
    }
}

impl FcDecode for WirePermissionRow {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            parent: Name::fc_decode(r)?,
            owner: Name::fc_decode(r)?,
            name: Name::fc_decode(r)?,
            last_updated: i64::fc_decode(r)?,
            auth: WireAuthority::fc_decode(r)?,
        })
    }
}

/// `sysio::chain::permission_link_object`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WirePermissionLinkRow {
    pub account: Name,
    pub code: Name,
    pub message_type: Name,
    pub required_permission: Name,
}

impl FcEncode for WirePermissionLinkRow {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.account.fc_encode(w)?;
        self.code.fc_encode(w)?;
        self.message_type.fc_encode(w)?;
        self.required_permission.fc_encode(w)
    }
}

impl FcDecode for WirePermissionLinkRow {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            account: Name::fc_decode(r)?,
            code: Name::fc_decode(r)?,
            message_type: Name::fc_decode(r)?,
            required_permission: Name::fc_decode(r)?,
        })
    }
}

/// `sysio::chain::resource_limits::usage_accumulator`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WireUsageAccumulator {
    pub last_ordinal: u32,
    pub value_ex: u64,
    pub consumed: u64,
}

impl FcEncode for WireUsageAccumulator {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.last_ordinal.fc_encode(w)?;
        self.value_ex.fc_encode(w)?;
        self.consumed.fc_encode(w)
    }
}

impl FcDecode for WireUsageAccumulator {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            last_ordinal: u32::fc_decode(r)?,
            value_ex: u64::fc_decode(r)?,
            consumed: u64::fc_decode(r)?,
        })
    }
}

/// `sysio::chain::resource_limits::resource_object`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WireResourceRow {
    pub owner: Name,
    pub net_weight: i64,
    pub cpu_weight: i64,
    pub ram_bytes: i64,
    pub net_usage: WireUsageAccumulator,
    pub cpu_usage: WireUsageAccumulator,
    pub ram_usage: u64,
}

impl FcEncode for WireResourceRow {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.owner.fc_encode(w)?;
        self.net_weight.fc_encode(w)?;
        self.cpu_weight.fc_encode(w)?;
        self.ram_bytes.fc_encode(w)?;
        self.net_usage.fc_encode(w)?;
        self.cpu_usage.fc_encode(w)?;
        self.ram_usage.fc_encode(w)
    }
}

impl FcDecode for WireResourceRow {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            owner: Name::fc_decode(r)?,
            net_weight: i64::fc_decode(r)?,
            cpu_weight: i64::fc_decode(r)?,
            ram_bytes: i64::fc_decode(r)?,
            net_usage: WireUsageAccumulator::fc_decode(r)?,
            cpu_usage: WireUsageAccumulator::fc_decode(r)?,
            ram_usage: u64::fc_decode(r)?,
        })
    }
}

/// `sysio::chain::resource_limits::resource_pending_object`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WireResourcePendingRow {
    pub owner: Name,
    pub net_weight: i64,
    pub cpu_weight: i64,
    pub ram_bytes: i64,
}

impl FcEncode for WireResourcePendingRow {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.owner.fc_encode(w)?;
        self.net_weight.fc_encode(w)?;
        self.cpu_weight.fc_encode(w)?;
        self.ram_bytes.fc_encode(w)
    }
}

impl FcDecode for WireResourcePendingRow {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            owner: Name::fc_decode(r)?,
            net_weight: i64::fc_decode(r)?,
            cpu_weight: i64::fc_decode(r)?,
            ram_bytes: i64::fc_decode(r)?,
        })
    }
}

/// `sysio::chain::resource_limits::resource_limits_state_object`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WireResourceLimitsStateRow {
    pub average_block_net_usage: WireUsageAccumulator,
    pub average_block_cpu_usage: WireUsageAccumulator,
    pub pending_net_usage: u64,
    pub pending_cpu_usage: u64,
    pub total_net_weight: u64,
    pub total_cpu_weight: u64,
    pub total_ram_bytes: u64,
    pub virtual_net_limit: u64,
    pub virtual_cpu_limit: u64,
}

impl FcEncode for WireResourceLimitsStateRow {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.average_block_net_usage.fc_encode(w)?;
        self.average_block_cpu_usage.fc_encode(w)?;
        self.pending_net_usage.fc_encode(w)?;
        self.pending_cpu_usage.fc_encode(w)?;
        self.total_net_weight.fc_encode(w)?;
        self.total_cpu_weight.fc_encode(w)?;
        self.total_ram_bytes.fc_encode(w)?;
        self.virtual_net_limit.fc_encode(w)?;
        self.virtual_cpu_limit.fc_encode(w)
    }
}

impl FcDecode for WireResourceLimitsStateRow {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            average_block_net_usage: WireUsageAccumulator::fc_decode(r)?,
            average_block_cpu_usage: WireUsageAccumulator::fc_decode(r)?,
            pending_net_usage: u64::fc_decode(r)?,
            pending_cpu_usage: u64::fc_decode(r)?,
            total_net_weight: u64::fc_decode(r)?,
            total_cpu_weight: u64::fc_decode(r)?,
            total_ram_bytes: u64::fc_decode(r)?,
            virtual_net_limit: u64::fc_decode(r)?,
            virtual_cpu_limit: u64::fc_decode(r)?,
        })
    }
}

/// Rational number `numerator / denominator` inside `elastic_limit_parameters`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WireRatio {
    pub numerator: u64,
    pub denominator: u64,
}

impl FcEncode for WireRatio {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.numerator.fc_encode(w)?;
        self.denominator.fc_encode(w)
    }
}

impl FcDecode for WireRatio {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            numerator: u64::fc_decode(r)?,
            denominator: u64::fc_decode(r)?,
        })
    }
}

/// `sysio::chain::resource_limits::elastic_limit_parameters`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WireElasticLimitParameters {
    pub target: u64,
    pub max: u64,
    pub periods: u32,
    pub max_multiplier: u32,
    pub contract_rate: WireRatio,
    pub expand_rate: WireRatio,
}

impl FcEncode for WireElasticLimitParameters {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.target.fc_encode(w)?;
        self.max.fc_encode(w)?;
        self.periods.fc_encode(w)?;
        self.max_multiplier.fc_encode(w)?;
        self.contract_rate.fc_encode(w)?;
        self.expand_rate.fc_encode(w)
    }
}

impl FcDecode for WireElasticLimitParameters {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            target: u64::fc_decode(r)?,
            max: u64::fc_decode(r)?,
            periods: u32::fc_decode(r)?,
            max_multiplier: u32::fc_decode(r)?,
            contract_rate: WireRatio::fc_decode(r)?,
            expand_rate: WireRatio::fc_decode(r)?,
        })
    }
}

/// `sysio::chain::resource_limits::resource_limits_config_object`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WireResourceLimitsConfigRow {
    pub cpu_limit_parameters: WireElasticLimitParameters,
    pub net_limit_parameters: WireElasticLimitParameters,
    pub account_cpu_usage_average_window: u32,
    pub account_net_usage_average_window: u32,
}

impl FcEncode for WireResourceLimitsConfigRow {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.cpu_limit_parameters.fc_encode(w)?;
        self.net_limit_parameters.fc_encode(w)?;
        self.account_cpu_usage_average_window.fc_encode(w)?;
        self.account_net_usage_average_window.fc_encode(w)
    }
}

impl FcDecode for WireResourceLimitsConfigRow {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            cpu_limit_parameters: WireElasticLimitParameters::fc_decode(r)?,
            net_limit_parameters: WireElasticLimitParameters::fc_decode(r)?,
            account_cpu_usage_average_window: u32::fc_decode(r)?,
            account_net_usage_average_window: u32::fc_decode(r)?,
        })
    }
}

/// `sysio::chain::contract_root_object`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WireContractRootRow {
    pub contract: Name,
    pub root_name: Name,
    pub block_num: u32,
    pub prev_root_bn: u32,
    pub root_id: Checksum256,
    pub prev_root_id: Checksum256,
    pub merkle_root: Checksum256,
}

impl FcEncode for WireContractRootRow {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.contract.fc_encode(w)?;
        self.root_name.fc_encode(w)?;
        self.block_num.fc_encode(w)?;
        self.prev_root_bn.fc_encode(w)?;
        self.root_id.fc_encode(w)?;
        self.prev_root_id.fc_encode(w)?;
        self.merkle_root.fc_encode(w)
    }
}

impl FcDecode for WireContractRootRow {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            contract: Name::fc_decode(r)?,
            root_name: Name::fc_decode(r)?,
            block_num: u32::fc_decode(r)?,
            prev_root_bn: u32::fc_decode(r)?,
            root_id: Checksum256::fc_decode(r)?,
            prev_root_id: Checksum256::fc_decode(r)?,
            merkle_root: Checksum256::fc_decode(r)?,
        })
    }
}

// ---------------------------------------------------------------------------
// WIRE v1 Indexed Snapshot Reader
// ---------------------------------------------------------------------------

/// Verified, zero-copy indexed reader over a WIRE v1 / BLAKE3 snapshot buffer.
///
/// Constructing this reader via [`Self::open_for_spec`] or [`Self::open`] immediately validates
/// the container header, footer, index bounds, section allowlist, missing/unknown/duplicate
/// sections, non-overlapping ranges, physical payload order, per-section BLAKE3 digests, and
/// the footer BLAKE3 root hash.
#[derive(Debug)]
pub struct WireV1SnapshotReader<'a> {
    bytes: &'a [u8],
    options: WireV1ReadOptions,
    expected_chain_id: Option<Checksum256>,
    root_hash: [u8; 32],
    entries: Vec<WireSectionIndexEntry>,
    by_section: BTreeMap<WireSnapshotSection, usize>,
}

impl<'a> WireV1SnapshotReader<'a> {
    /// Opens and validates a WIRE v1 snapshot strictly gated by `spec`.
    ///
    /// Rejects non-`WireSysioV1` chain specs without inspecting snapshot bytes, and binds
    /// validation to `spec.network.chain_id`.
    pub fn open_for_spec(
        spec: &ChainSpec,
        bytes: &'a [u8],
        options: WireV1ReadOptions,
    ) -> Result<Self, SnapshotError> {
        if SnapshotFormat::for_spec(spec) != SnapshotFormat::WireV1 {
            return Err(SnapshotError::MalformedSection {
                section: "container".to_owned(),
                detail: "WIRE v1 snapshot reader requires ChainSpec profile 'wire_sysio_v1'"
                    .to_owned(),
            });
        }
        let mut reader = Self::open(bytes, options)?;
        reader.expected_chain_id = Some(spec.network.chain_id);
        Ok(reader)
    }

    /// Opens and validates a WIRE v1 snapshot container (header, footer, untrusted index,
    /// section schema set, physical payload order, per-section BLAKE3 hashes, and root hash).
    pub fn open(bytes: &'a [u8], options: WireV1ReadOptions) -> Result<Self, SnapshotError> {
        if bytes.len() < WIRE_MIN_FILE_SIZE {
            return Err(SnapshotError::MalformedSection {
                section: "container".to_owned(),
                detail: format!(
                    "WIRE v1 snapshot too small: {} bytes (minimum {})",
                    bytes.len(),
                    WIRE_MIN_FILE_SIZE
                ),
            });
        }

        // 1. Header: magic + container version.
        let magic = u32::from_le_bytes(bytes[0..4].try_into().expect("4 bytes"));
        if magic != WIRE_SNAPSHOT_MAGIC {
            return Err(SnapshotError::MalformedSection {
                section: "container".to_owned(),
                detail: format!(
                    "unexpected WIRE snapshot magic 0x{magic:08x} (expected 0x{WIRE_SNAPSHOT_MAGIC:08x})"
                ),
            });
        }
        let container_version = u32::from_le_bytes(bytes[4..8].try_into().expect("4 bytes"));
        if container_version != WIRE_CONTAINER_VERSION {
            return Err(SnapshotError::UnsupportedVersion {
                found: container_version,
                reason: "WIRE snapshot container version must be 1",
            });
        }

        // 2. Footer: num_sections (u32) + root_hash ([u8; 32]) + index_offset (u64).
        let footer_start = bytes.len() - WIRE_FOOTER_SIZE;
        let footer = &bytes[footer_start..];
        let num_sections_u32 = u32::from_le_bytes(footer[0..4].try_into().expect("4 bytes"));
        let mut root_hash = [0u8; 32];
        root_hash.copy_from_slice(&footer[4..36]);
        let index_offset_u64 = u64::from_le_bytes(footer[36..44].try_into().expect("8 bytes"));

        let num_sections = num_sections_u32 as usize;
        if num_sections > WIRE_MAX_SECTIONS {
            return Err(SnapshotError::MalformedSection {
                section: "index".to_owned(),
                detail: format!(
                    "snapshot claims {num_sections} sections (maximum {WIRE_MAX_SECTIONS})"
                ),
            });
        }

        let index_offset =
            usize::try_from(index_offset_u64).map_err(|_| SnapshotError::MalformedSection {
                section: "index".to_owned(),
                detail: format!("index_offset {index_offset_u64} overflows usize"),
            })?;
        if index_offset < WIRE_HEADER_SIZE || index_offset > footer_start {
            return Err(SnapshotError::MalformedSection {
                section: "index".to_owned(),
                detail: format!(
                    "index_offset {index_offset} out of bounds [{WIRE_HEADER_SIZE}..={footer_start}]"
                ),
            });
        }

        // 3. Parse index entries strictly within `bytes[index_offset..footer_start]`.
        let mut idx_pos = index_offset;
        let mut entries = Vec::with_capacity(num_sections);
        let mut by_section = BTreeMap::new();
        let mut prev_name: Option<String> = None;

        for entry_idx in 0..num_sections {
            let remaining = &bytes[idx_pos..footer_start];
            let nul_pos = remaining.iter().position(|&b| b == 0).ok_or_else(|| {
                SnapshotError::MalformedSection {
                    section: "index".to_owned(),
                    detail: format!("index entry {entry_idx}: section name not NUL-terminated"),
                }
            })?;
            if nul_pos == 0 || nul_pos > WIRE_MAX_SECTION_NAME_BYTES {
                return Err(SnapshotError::MalformedSection {
                    section: "index".to_owned(),
                    detail: format!(
                        "index entry {entry_idx}: invalid section name length {nul_pos}"
                    ),
                });
            }
            let name = std::str::from_utf8(&remaining[..nul_pos]).map_err(|_| {
                SnapshotError::MalformedSection {
                    section: "index".to_owned(),
                    detail: format!("index entry {entry_idx}: section name is not valid UTF-8"),
                }
            })?;

            // Enforce lexical index order (writer invariant; rejects tampered reordering).
            if let Some(prev) = &prev_name
                && name <= prev.as_str()
            {
                return Err(SnapshotError::MalformedSection {
                    section: name.to_owned(),
                    detail: format!(
                        "section index not strictly lexically sorted ('{name}' after '{prev}')"
                    ),
                });
            }
            prev_name = Some(name.to_owned());

            // Strict 1-to-1 section allowlist.
            let section = WireSnapshotSection::from_section_name(name).ok_or_else(|| {
                SnapshotError::MalformedSection {
                    section: name.to_owned(),
                    detail: format!("unknown WIRE v1 snapshot section '{name}'"),
                }
            })?;
            if section == WireSnapshotSection::ContractRoot && !options.expect_contract_roots {
                return Err(SnapshotError::MalformedSection {
                    section: name.to_owned(),
                    detail:
                        "unexpected contract_root_object section (Merkle processor not enabled)"
                            .to_owned(),
                });
            }
            if by_section.contains_key(&section) {
                return Err(SnapshotError::MalformedSection {
                    section: name.to_owned(),
                    detail: format!("duplicate snapshot section '{name}'"),
                });
            }

            // Fixed 56 bytes after NUL: data_offset(8) + data_size(8) + row_count(8) + hash(32).
            let fixed_start = nul_pos + 1;
            let fixed_end = fixed_start + 56;
            if fixed_end > remaining.len() {
                return Err(SnapshotError::MalformedSection {
                    section: name.to_owned(),
                    detail: "truncated section index entry".to_owned(),
                });
            }
            let data_offset = u64::from_le_bytes(
                remaining[fixed_start..fixed_start + 8]
                    .try_into()
                    .expect("8 bytes"),
            );
            let data_size = u64::from_le_bytes(
                remaining[fixed_start + 8..fixed_start + 16]
                    .try_into()
                    .expect("8 bytes"),
            );
            let row_count = u64::from_le_bytes(
                remaining[fixed_start + 16..fixed_start + 24]
                    .try_into()
                    .expect("8 bytes"),
            );
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&remaining[fixed_start + 24..fixed_end]);
            idx_pos += fixed_end;

            // Checked range bounds: section payload must lie within `[WIRE_HEADER_SIZE .. index_offset]`.
            let end_offset = data_offset.checked_add(data_size).ok_or_else(|| {
                SnapshotError::MalformedSection {
                    section: name.to_owned(),
                    detail: "section data_offset + data_size overflow".to_owned(),
                }
            })?;
            if data_offset < WIRE_HEADER_SIZE as u64 || end_offset > index_offset_u64 {
                return Err(SnapshotError::MalformedSection {
                    section: name.to_owned(),
                    detail: format!(
                        "section range [{data_offset}..{end_offset}) outside payload region [{WIRE_HEADER_SIZE}..{index_offset_u64})"
                    ),
                });
            }

            // Untrusted row_count guards (before any decoding or allocation!).
            if row_count == 0 && data_size != 0 {
                return Err(SnapshotError::MalformedSection {
                    section: name.to_owned(),
                    detail: format!(
                        "section has row_count 0 but {data_size} bytes of payload data"
                    ),
                });
            }
            if row_count > 0 && row_count > data_size {
                return Err(SnapshotError::MalformedSection {
                    section: name.to_owned(),
                    detail: format!(
                        "untrusted row_count {row_count} exceeds payload byte size {data_size}"
                    ),
                });
            }
            if section.is_singleton() && row_count != 1 {
                return Err(SnapshotError::MalformedSection {
                    section: name.to_owned(),
                    detail: format!("singleton section must have exactly 1 row, found {row_count}"),
                });
            }

            by_section.insert(section, entries.len());
            entries.push(WireSectionIndexEntry {
                section,
                data_offset,
                data_size,
                row_count,
                hash,
            });
        }

        if idx_pos != footer_start {
            return Err(SnapshotError::MalformedSection {
                section: "index".to_owned(),
                detail: format!(
                    "trailing unparsed bytes in section index ({} bytes)",
                    footer_start - idx_pos
                ),
            });
        }

        // 4. Reject missing required sections (and missing contract_root if expected).
        let expected_sections: &[WireSnapshotSection] = if options.expect_contract_roots {
            &WireSnapshotSection::ALL_WITH_CONTRACT_ROOTS
        } else {
            &WireSnapshotSection::REQUIRED
        };
        for &req in expected_sections {
            if !by_section.contains_key(&req) {
                return Err(SnapshotError::MissingSection(req.section_name()));
            }
        }

        // 5. Validate strictly contiguous physical payload sequence in canonical write order.
        //    Requiring `entry.data_offset == physical_cursor` for every section and
        //    `physical_cursor == index_offset_u64` at the end simultaneously proves zero
        //    overlapping data ranges, zero unhashed gaps between/after sections, and rejects
        //    swapped offsets (even for equal-sized sections!).
        let mut physical_cursor: u64 = WIRE_HEADER_SIZE as u64;
        for &sec in expected_sections {
            let entry = &entries[by_section[&sec]];
            if entry.data_offset < physical_cursor {
                return Err(SnapshotError::MalformedSection {
                    section: sec.section_name().to_owned(),
                    detail: format!(
                        "physical section offset {} precedes prior section end {} (overlap or out-of-order payload)",
                        entry.data_offset, physical_cursor
                    ),
                });
            }
            if entry.data_offset > physical_cursor {
                return Err(SnapshotError::MalformedSection {
                    section: sec.section_name().to_owned(),
                    detail: format!(
                        "unhashed gap before physical section offset {} (expected contiguous offset {})",
                        entry.data_offset, physical_cursor
                    ),
                });
            }
            physical_cursor = entry
                .data_offset
                .checked_add(entry.data_size)
                .expect("bounds already validated");
        }
        if physical_cursor != index_offset_u64 {
            return Err(SnapshotError::MalformedSection {
                section: "index".to_owned(),
                detail: format!(
                    "unhashed trailing gap between last section end {physical_cursor} and index_offset {index_offset_u64}"
                ),
            });
        }

        // 6. Verify every section's BLAKE3 digest AND the footer root hash in stored index order.
        let mut root_hasher = blake3::Hasher::new();
        for entry in &entries {
            let start = usize::try_from(entry.data_offset).expect("validated <= bytes.len()");
            let end = start + usize::try_from(entry.data_size).expect("validated <= bytes.len()");
            let computed = blake3::hash(&bytes[start..end]);
            if computed.as_bytes() != &entry.hash {
                return Err(SnapshotError::MalformedSection {
                    section: entry.section.section_name().to_owned(),
                    detail: "BLAKE3 section hash mismatch".to_owned(),
                });
            }
            root_hasher.update(&entry.hash);
        }
        let computed_root = root_hasher.finalize();
        if computed_root.as_bytes() != &root_hash {
            return Err(SnapshotError::MalformedSection {
                section: "footer".to_owned(),
                detail: "BLAKE3 root hash mismatch".to_owned(),
            });
        }

        Ok(Self {
            bytes,
            options,
            expected_chain_id: None,
            root_hash,
            entries,
            by_section,
        })
    }

    /// Verified BLAKE3-256 root hash from the snapshot footer.
    #[must_use]
    pub const fn root_hash(&self) -> [u8; 32] {
        self.root_hash
    }

    /// Verified section index entries in stored lexical order.
    #[must_use]
    pub fn index_entries(&self) -> &[WireSectionIndexEntry] {
        &self.entries
    }

    /// Looks up a verified section index entry by typed section identifier.
    #[must_use]
    pub fn section_entry(&self, section: WireSnapshotSection) -> Option<&WireSectionIndexEntry> {
        self.by_section.get(&section).map(|&idx| &self.entries[idx])
    }

    /// Streams every row of `section` decoded strictly as `T`, invoking `on_row` for each row.
    ///
    /// Never pre-allocates from `row_count`, enforces exact row count AND exact byte consumption
    /// (`remaining == 0`) within the section's bounded subslice.
    pub fn for_each_row<T: FcDecode>(
        &self,
        section: WireSnapshotSection,
        mut on_row: impl FnMut(T) -> Result<(), SnapshotError>,
    ) -> Result<u64, SnapshotError> {
        let entry = self
            .section_entry(section)
            .ok_or_else(|| SnapshotError::MissingSection(section.section_name()))?;
        let start = usize::try_from(entry.data_offset).expect("validated");
        let end = start + usize::try_from(entry.data_size).expect("validated");
        let mut r = FcReader::new(&self.bytes[start..end]);

        for row_idx in 0..entry.row_count {
            let row = T::fc_decode(&mut r).map_err(|e| SnapshotError::MalformedSection {
                section: section.section_name().to_owned(),
                detail: format!("row {row_idx} decode failed: {e}"),
            })?;
            on_row(row)?;
        }

        if r.remaining() != 0 {
            return Err(SnapshotError::MalformedSection {
                section: section.section_name().to_owned(),
                detail: format!(
                    "section not fully consumed: {} trailing unread bytes after {} rows",
                    r.remaining(),
                    entry.row_count
                ),
            });
        }
        Ok(entry.row_count)
    }

    /// Decodes a singleton section strictly as `T` (exactly 1 row, 0 trailing bytes).
    pub fn read_singleton<T: FcDecode>(
        &self,
        section: WireSnapshotSection,
    ) -> Result<T, SnapshotError> {
        let mut out = None;
        let count = self.for_each_row::<T>(section, |row| {
            if out.is_some() {
                return Err(SnapshotError::MalformedSection {
                    section: section.section_name().to_owned(),
                    detail: "singleton section yielded more than one row".to_owned(),
                });
            }
            out = Some(row);
            Ok(())
        })?;
        if count != 1 {
            return Err(SnapshotError::MalformedSection {
                section: section.section_name().to_owned(),
                detail: format!("singleton section expected 1 row, got {count}"),
            });
        }
        out.ok_or_else(|| SnapshotError::MalformedSection {
            section: section.section_name().to_owned(),
            detail: "singleton section empty".to_owned(),
        })
    }

    /// Decodes and validates EVERY section strictly by its expected Wire v1 type, enforcing
    /// schema version 1, chain ID match (when opened via `open_for_spec` or when `chain_id`
    /// is provided), no duplicate transaction dedup IDs, no preactivated protocol features,
    /// KV key/value bounds, and exact byte/row consumption across all sections.
    pub fn validate_all_sections(
        &self,
        expected_chain_id: Option<Checksum256>,
    ) -> Result<WireV1SnapshotSummary, SnapshotError> {
        let mut section_rows = BTreeMap::new();
        let mut total_rows = 0u64;

        // 1. chain_snapshot_header (version == 1)
        let hdr: WireChainSnapshotHeader =
            self.read_singleton(WireSnapshotSection::ChainSnapshotHeader)?;
        if hdr.version != WIRE_SCHEMA_VERSION {
            return Err(SnapshotError::UnsupportedVersion {
                found: hdr.version,
                reason: "WIRE v1 chain_snapshot_header version must be 1",
            });
        }
        section_rows.insert(WireSnapshotSection::ChainSnapshotHeader, 1);
        total_rows += 1;

        // 2. block_state
        let bs: WireBlockStateRow = self.read_singleton(WireSnapshotSection::BlockState)?;
        let head_block_num = bs.block_num();
        let head_block_id = bs.block_id;
        section_rows.insert(WireSnapshotSection::BlockState, 1);
        total_rows += 1;

        // 3. account_object
        let acct_rows =
            self.for_each_row::<WireAccountRow>(WireSnapshotSection::Account, |_| Ok(()))?;
        section_rows.insert(WireSnapshotSection::Account, acct_rows);
        total_rows += acct_rows;

        // 4. account_metadata_object
        let acct_meta_rows = self
            .for_each_row::<WireAccountMetadataRow>(WireSnapshotSection::AccountMetadata, |_| {
                Ok(())
            })?;
        section_rows.insert(WireSnapshotSection::AccountMetadata, acct_meta_rows);
        total_rows += acct_meta_rows;

        // 5. global_property_object (check chain_id; if both spec-bound and caller-supplied
        //    expected_chain_id are present, require them to agree rather than silently overriding).
        let gp: WireGlobalPropertyRow = self.read_singleton(WireSnapshotSection::GlobalProperty)?;
        let target_chain_id = match (self.expected_chain_id, expected_chain_id) {
            (Some(spec_id), Some(caller_id)) => {
                if spec_id != caller_id {
                    return Err(SnapshotError::MalformedSection {
                        section: WireSnapshotSection::GlobalProperty
                            .section_name()
                            .to_owned(),
                        detail: format!(
                            "caller expected_chain_id {caller_id} conflicts with ChainSpec chain_id {spec_id}"
                        ),
                    });
                }
                Some(spec_id)
            }
            (Some(spec_id), None) => Some(spec_id),
            (None, Some(caller_id)) => Some(caller_id),
            (None, None) => None,
        };
        if let Some(expected) = target_chain_id
            && gp.chain_id != expected
        {
            return Err(SnapshotError::MalformedSection {
                section: WireSnapshotSection::GlobalProperty
                    .section_name()
                    .to_owned(),
                detail: format!(
                    "snapshot chain_id {} does not match expected {}",
                    gp.chain_id, expected
                ),
            });
        }
        section_rows.insert(WireSnapshotSection::GlobalProperty, 1);
        total_rows += 1;

        // 6. protocol_state_object (no preactivated features allowed in snapshot)
        let ps: WireProtocolStateRow = self.read_singleton(WireSnapshotSection::ProtocolState)?;
        if !ps.preactivated_protocol_features.is_empty() {
            return Err(SnapshotError::MalformedSection {
                section: WireSnapshotSection::ProtocolState.section_name().to_owned(),
                detail: format!(
                    "snapshot must not contain {} preactivated protocol features",
                    ps.preactivated_protocol_features.len()
                ),
            });
        }
        section_rows.insert(WireSnapshotSection::ProtocolState, 1);
        total_rows += 1;

        // 7. dynamic_global_property_object
        let _dgp: WireDynamicGlobalPropertyRow =
            self.read_singleton(WireSnapshotSection::DynamicGlobalProperty)?;
        section_rows.insert(WireSnapshotSection::DynamicGlobalProperty, 1);
        total_rows += 1;

        // 8. block_summary_object
        let summary_rows = self
            .for_each_row::<WireBlockSummaryRow>(WireSnapshotSection::BlockSummary, |_| Ok(()))?;
        if self.options.require_full_block_summaries && summary_rows != WIRE_BLOCK_SUMMARY_COUNT {
            return Err(SnapshotError::MalformedSection {
                section: WireSnapshotSection::BlockSummary.section_name().to_owned(),
                detail: format!(
                    "expected {WIRE_BLOCK_SUMMARY_COUNT} block_summary_object rows, found {summary_rows}"
                ),
            });
        }
        section_rows.insert(WireSnapshotSection::BlockSummary, summary_rows);
        total_rows += summary_rows;

        // 9. code_object
        let code_rows = self.for_each_row::<WireCodeRow>(WireSnapshotSection::Code, |_| Ok(()))?;
        section_rows.insert(WireSnapshotSection::Code, code_rows);
        total_rows += code_rows;

        // 10. transaction_dedup (reject duplicate trx_id)
        let mut seen_trx_ids = BTreeSet::new();
        let dedup_rows = self.for_each_row::<WireTransactionDedupRow>(
            WireSnapshotSection::TransactionDedup,
            |row| {
                if !seen_trx_ids.insert(row.trx_id) {
                    return Err(SnapshotError::MalformedSection {
                        section: WireSnapshotSection::TransactionDedup
                            .section_name()
                            .to_owned(),
                        detail: format!("duplicate transaction ID {} in dedup section", row.trx_id),
                    });
                }
                Ok(())
            },
        )?;
        section_rows.insert(WireSnapshotSection::TransactionDedup, dedup_rows);
        total_rows += dedup_rows;

        // 11. kv_object
        let kv_rows = self.for_each_row::<WireKvRow>(WireSnapshotSection::KvObject, |_| Ok(()))?;
        section_rows.insert(WireSnapshotSection::KvObject, kv_rows);
        total_rows += kv_rows;

        // 12. kv_index_object
        let kv_idx_rows =
            self.for_each_row::<WireKvIndexRow>(WireSnapshotSection::KvIndexObject, |_| Ok(()))?;
        section_rows.insert(WireSnapshotSection::KvIndexObject, kv_idx_rows);
        total_rows += kv_idx_rows;

        // 13. permission_object (parent must appear before child for the same owner)
        let mut seen_perms: BTreeSet<(Name, Name)> = BTreeSet::new();
        let perm_rows =
            self.for_each_row::<WirePermissionRow>(WireSnapshotSection::Permission, |row| {
                if !row.parent.is_empty() && !seen_perms.contains(&(row.owner, row.parent)) {
                    return Err(SnapshotError::MalformedSection {
                        section: WireSnapshotSection::Permission.section_name().to_owned(),
                        detail: format!(
                            "permission {}@{} references parent '{}' before it was defined",
                            row.owner, row.name, row.parent
                        ),
                    });
                }
                if !seen_perms.insert((row.owner, row.name)) {
                    return Err(SnapshotError::MalformedSection {
                        section: WireSnapshotSection::Permission.section_name().to_owned(),
                        detail: format!("duplicate permission {}@{}", row.owner, row.name),
                    });
                }
                Ok(())
            })?;
        section_rows.insert(WireSnapshotSection::Permission, perm_rows);
        total_rows += perm_rows;

        // 14. permission_link_object
        let perm_link_rows = self
            .for_each_row::<WirePermissionLinkRow>(WireSnapshotSection::PermissionLink, |_| {
                Ok(())
            })?;
        section_rows.insert(WireSnapshotSection::PermissionLink, perm_link_rows);
        total_rows += perm_link_rows;

        // 15. resource_limits::resource_object
        let res_rows =
            self.for_each_row::<WireResourceRow>(WireSnapshotSection::Resource, |_| Ok(()))?;
        section_rows.insert(WireSnapshotSection::Resource, res_rows);
        total_rows += res_rows;

        // 16. resource_limits::resource_pending_object
        let res_pending_rows = self
            .for_each_row::<WireResourcePendingRow>(WireSnapshotSection::ResourcePending, |_| {
                Ok(())
            })?;
        section_rows.insert(WireSnapshotSection::ResourcePending, res_pending_rows);
        total_rows += res_pending_rows;

        // 17. resource_limits::resource_limits_state_object
        let _rls: WireResourceLimitsStateRow =
            self.read_singleton(WireSnapshotSection::ResourceLimitsState)?;
        section_rows.insert(WireSnapshotSection::ResourceLimitsState, 1);
        total_rows += 1;

        // 18. resource_limits::resource_limits_config_object
        let _rlc: WireResourceLimitsConfigRow =
            self.read_singleton(WireSnapshotSection::ResourceLimitsConfig)?;
        section_rows.insert(WireSnapshotSection::ResourceLimitsConfig, 1);
        total_rows += 1;

        // 19. optional contract_root_object
        if self.options.expect_contract_roots {
            let root_rows = self
                .for_each_row::<WireContractRootRow>(WireSnapshotSection::ContractRoot, |_| {
                    Ok(())
                })?;
            section_rows.insert(WireSnapshotSection::ContractRoot, root_rows);
            total_rows += root_rows;
        }

        Ok(WireV1SnapshotSummary {
            schema_version: hdr.version,
            root_hash: self.root_hash,
            chain_id: gp.chain_id,
            head_block_num,
            head_block_id,
            section_count: self.entries.len(),
            total_rows,
            section_rows,
        })
    }
}

// ---------------------------------------------------------------------------
// WIRE v1 Indexed Snapshot Writer (canonical format builder)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct PendingWireSection {
    name: String,
    data_offset: u64,
    data_size: u64,
    row_count: u64,
    hash: [u8; 32],
}

/// Canonical in-memory writer for WIRE v1 / BLAKE3 indexed snapshots.
///
/// Writes the 8-byte header, contiguous FC-packed section payloads, a lexically sorted
/// section index, and the 44-byte BLAKE3 root footer.
#[derive(Debug)]
pub struct WireV1SnapshotWriter {
    buf: Vec<u8>,
    sections: Vec<PendingWireSection>,
}

impl Default for WireV1SnapshotWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl WireV1SnapshotWriter {
    /// Starts a new WIRE v1 snapshot buffer with the 8-byte header (`WIRE` + version `1`).
    #[must_use]
    pub fn new() -> Self {
        let mut buf = Vec::with_capacity(4096);
        buf.extend_from_slice(&WIRE_SNAPSHOT_MAGIC.to_le_bytes());
        buf.extend_from_slice(&WIRE_CONTAINER_VERSION.to_le_bytes());
        Self {
            buf,
            sections: Vec::new(),
        }
    }

    /// Appends a typed section encoded with [`FcEncode`].
    pub fn write_section<T: FcEncode>(
        &mut self,
        section: WireSnapshotSection,
        rows: &[T],
    ) -> Result<(), SnapshotError> {
        let mut payload = FcWriter::new();
        for row in rows {
            row.fc_encode(&mut payload)
                .map_err(|e| SnapshotError::MalformedSection {
                    section: section.section_name().to_owned(),
                    detail: e.to_string(),
                })?;
        }
        self.write_raw_section(
            section.section_name(),
            rows.len() as u64,
            payload.as_slice(),
        );
        Ok(())
    }

    /// Appends a raw pre-encoded section payload by name (useful for negative/fuzz fixtures).
    pub fn write_raw_section(&mut self, name: &str, row_count: u64, payload: &[u8]) {
        let data_offset = self.buf.len() as u64;
        let data_size = payload.len() as u64;
        let hash = *blake3::hash(payload).as_bytes();
        self.buf.extend_from_slice(payload);
        self.sections.push(PendingWireSection {
            name: name.to_owned(),
            data_offset,
            data_size,
            row_count,
            hash,
        });
    }

    /// Finalizes the snapshot by writing the lexically sorted section index and 44-byte footer,
    /// returning `(bytes, root_hash)`.
    #[must_use]
    pub fn finish(mut self) -> (Vec<u8>, [u8; 32]) {
        let index_offset = self.buf.len() as u64;
        self.sections.sort_by(|a, b| a.name.cmp(&b.name));

        let mut root_hasher = blake3::Hasher::new();
        for sec in &self.sections {
            root_hasher.update(&sec.hash);
        }
        let root_hash = *root_hasher.finalize().as_bytes();

        for sec in &self.sections {
            self.buf.extend_from_slice(sec.name.as_bytes());
            self.buf.push(0);
            self.buf.extend_from_slice(&sec.data_offset.to_le_bytes());
            self.buf.extend_from_slice(&sec.data_size.to_le_bytes());
            self.buf.extend_from_slice(&sec.row_count.to_le_bytes());
            self.buf.extend_from_slice(&sec.hash);
        }

        let num_sections = self.sections.len() as u32;
        self.buf.extend_from_slice(&num_sections.to_le_bytes());
        self.buf.extend_from_slice(&root_hash);
        self.buf.extend_from_slice(&index_offset.to_le_bytes());

        (self.buf, root_hash)
    }
}
