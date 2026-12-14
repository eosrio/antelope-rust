//! Spring v8 portable snapshot schema, version gating, and streaming Layer 5
//! canonical logical snapshot comparator.
//!
//! Key invariants mirrored from Spring `libraries/chain/controller.cpp`:
//! - **Snapshot v7 (Spring 1.0.0) is unconditionally rejected** (`controller.cpp:2398-2402`)
//!   because it omitted `latest_qc_claim_block_active_finalizer_policy` and `block_ref`
//!   policy generations (Spring issue #694).
//! - A Spring v8 portable snapshot contains **25 standard sections** (`controller.cpp:2314-2341`),
//!   and fork deployments (such as Ultra) may append unknown sections or trailing extension bytes.
//! - Raw `integrity_hash` depends on internal chainbase `by_id` insertion order,
//!   flattened `table_id` numbering, and non-consensus `code_object::first_block_used`,
//!   so Layer 5 uses [`compare_snapshots`] / [`V8SnapshotComparator`] to verify canonical
//!   logical equivalence across all 25 sections in bounded RAM.

pub mod comparator;
pub mod digest;
pub mod stream;
pub mod wire_v1;
pub mod writer;

use antelope_primitives::{Checksum256, ProtocolProfile};
use antelope_state::ChainbaseTable;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use comparator::{
    CanonicalSnapshotSummary, CompareOptions, RowDiff, RowDiffKind, SectionDiff, SectionSummary,
    SnapshotDiffReport, TrailingBytesNotice, UnknownSectionDiff, UnknownSectionSummary,
    V8SnapshotComparator, compare_snapshots, compare_snapshots_for_profile, summarize_snapshot,
    summarize_snapshot_for_profile,
};
pub use stream::{
    OwnedSnapshotSource, SnapshotAuthority, SnapshotKeyWeight, SnapshotPermissionRow,
    SnapshotSource,
};
pub use wire_v1::{
    SnapshotFormat, WIRE_BLOCK_SUMMARY_COUNT, WIRE_CONTAINER_VERSION, WIRE_FOOTER_SIZE,
    WIRE_HEADER_SIZE, WIRE_MAX_KV_KEY_BYTES, WIRE_MAX_KV_VALUE_BYTES, WIRE_MAX_SECTIONS,
    WIRE_MIN_FILE_SIZE, WIRE_SCHEMA_VERSION, WIRE_SNAPSHOT_MAGIC, WireAccountMetadataRow,
    WireAccountRow, WireActivatedProtocolFeature, WireAuthority, WireBlockRef, WireBlockStateRow,
    WireBlockSummaryRow, WireChainConfig, WireChainSnapshotHeader, WireCodeRow,
    WireContractRootRow, WireDynamicGlobalPropertyRow, WireElasticLimitParameters,
    WireFinalityCore, WireGlobalPropertyRow, WireKvIndexRow, WireKvRow, WirePermissionLinkRow,
    WirePermissionRow, WireProtocolStateRow, WireQcLink, WireRatio, WireResourceLimitsConfigRow,
    WireResourceLimitsStateRow, WireResourcePendingRow, WireResourceRow, WireSectionIndexEntry,
    WireSnapshotSection, WireTransactionDedupRow, WireUsageAccumulator, WireV1ReadOptions,
    WireV1SnapshotReader, WireV1SnapshotSummary, WireV1SnapshotWriter, WireWasmConfig,
};
pub use writer::{
    RoundTripOptions, RoundTripReport, SectionRoundTripResult, SeekableSectionWriter,
    SeekableSnapshotWriter, SnapshotWriteSummary, SnapshotWriter, StreamingSectionWriter,
    roundtrip_snapshot, roundtrip_snapshot_to_writer,
};

/// Error returned when parsing, validating, or comparing portable snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SnapshotError {
    /// Snapshot version is rejected or unsupported (including Spring 1.0.0 v7).
    #[error("unsupported snapshot version {found}: {reason}")]
    UnsupportedVersion {
        /// Version number found in `chain_snapshot_header`.
        found: u32,
        /// Exact reason for rejection.
        reason: &'static str,
    },
    /// Required v8 section was missing from the snapshot stream.
    #[error("missing required snapshot section: {0}")]
    MissingSection(&'static str),
    /// Section payload could not be decoded.
    #[error("malformed snapshot section '{section}': {detail}")]
    MalformedSection {
        /// Section name.
        section: String,
        /// Diagnostic error detail.
        detail: String,
    },
    /// Snapshot captured mid-Savanna-transition dual-state (`bs_l` + `bs`), which is
    /// out of scope for post-Savanna v1 replay unless explicitly enabled.
    #[error("Savanna transition dual-state snapshot variant is not supported in v1")]
    TransitionDualStateUnsupported,
    /// Underlying I/O error message.
    #[error("snapshot I/O error: {0}")]
    Io(String),
}

/// Supported portable snapshot format version for snapshot-forward Savanna replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u32)]
pub enum SnapshotVersion {
    /// Spring 1.0.1+ / 1.2.x / 1.3.0-dev portable snapshot format (`version = 8`).
    V8 = 8,
}

impl SnapshotVersion {
    /// Raw numeric version constant (`8`).
    pub const CURRENT: u32 = 8;

    /// Validates a `chain_snapshot_header::version` integer.
    ///
    /// Explicitly rejects **version 7** (Spring 1.0.0 bug #694, `controller.cpp:2398-2402`),
    /// pre-Savanna legacy versions (`1..=6`), `0`, and unknown future versions (`> 8`).
    pub const fn from_u32(version: u32) -> Result<Self, SnapshotError> {
        match version {
            8 => Ok(Self::V8),
            7 => Err(SnapshotError::UnsupportedVersion {
                found: 7,
                reason: "Spring 1.0.0 snapshot v7 is rejected (missing latest_qc_claim_block_active_finalizer_policy & block_ref generations; controller.cpp:2398-2402)",
            }),
            1..=6 => Err(SnapshotError::UnsupportedVersion {
                found: version,
                reason: "pre-Savanna legacy snapshot format (v1-v6) is out of scope for v8 snapshot-forward",
            }),
            _ => Err(SnapshotError::UnsupportedVersion {
                found: version,
                reason: "unknown or future snapshot version",
            }),
        }
    }

    /// Returns the numeric snapshot version (`8`).
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self as u32
    }
}

/// Exhaustive enumeration of all 25 sections written by Spring v8
/// `controller_impl::add_to_snapshot()` (`controller.cpp:2314-2341`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SnapshotSection {
    /// `eosio::chain::chain_snapshot_header`
    ChainSnapshotHeader,
    /// `eosio::chain::block_state` (`snapshot_block_state_data_v8`, non-chainbase Savanna state)
    BlockState,

    // --- controller_index_set minus database_header_object (11) ---
    /// `eosio::chain::account_object`
    Account,
    /// `eosio::chain::account_metadata_object`
    AccountMetadata,
    /// `eosio::chain::account_ram_correction_object`
    AccountRamCorrection,
    /// `eosio::chain::global_property_object`
    GlobalProperty,
    /// `eosio::chain::protocol_state_object`
    ProtocolState,
    /// `eosio::chain::dynamic_global_property_object`
    DynamicGlobalProperty,
    /// `eosio::chain::block_summary_object`
    BlockSummary,
    /// `eosio::chain::transaction_object`
    Transaction,
    /// `eosio::chain::generated_transaction_object`
    GeneratedTransaction,
    /// `eosio::chain::table_id_object`
    TableId,
    /// `eosio::chain::code_object`
    Code,

    // --- contract_database_index_set (6) ---
    /// `eosio::chain::key_value_object`
    KeyValue,
    /// `eosio::chain::index64_object`
    Index64,
    /// `eosio::chain::index128_object`
    Index128,
    /// `eosio::chain::index256_object`
    Index256,
    /// `eosio::chain::index_double_object`
    IndexDouble,
    /// `eosio::chain::index_long_double_object`
    IndexLongDouble,

    // --- authorization_index_set minus permission_usage_object (inlined) (2) ---
    /// `eosio::chain::permission_object` (inlines `permission_usage_object::last_used`)
    Permission,
    /// `eosio::chain::permission_link_object`
    PermissionLink,

    // --- resource_index_set (4) ---
    /// `eosio::chain::resource_limits::resource_limits_object`
    ResourceLimits,
    /// `eosio::chain::resource_limits::resource_usage_object`
    ResourceUsage,
    /// `eosio::chain::resource_limits::resource_limits_state_object`
    ResourceLimitsState,
    /// `eosio::chain::resource_limits::resource_limits_config_object`
    ResourceLimitsConfig,
}

impl SnapshotSection {
    /// All 25 Spring v8 portable snapshot sections in canonical write order.
    pub const ALL: [Self; 25] = [
        Self::ChainSnapshotHeader,
        Self::BlockState,
        Self::Account,
        Self::AccountMetadata,
        Self::AccountRamCorrection,
        Self::GlobalProperty,
        Self::ProtocolState,
        Self::DynamicGlobalProperty,
        Self::BlockSummary,
        Self::Transaction,
        Self::GeneratedTransaction,
        Self::TableId,
        Self::Code,
        Self::KeyValue,
        Self::Index64,
        Self::Index128,
        Self::Index256,
        Self::IndexDouble,
        Self::IndexLongDouble,
        Self::Permission,
        Self::PermissionLink,
        Self::ResourceLimits,
        Self::ResourceUsage,
        Self::ResourceLimitsState,
        Self::ResourceLimitsConfig,
    ];

    /// Returns the exact section name string written into a Spring v8 snapshot.
    #[must_use]
    pub const fn section_name(self) -> &'static str {
        match self {
            Self::ChainSnapshotHeader => "eosio::chain::chain_snapshot_header",
            Self::BlockState => "eosio::chain::block_state",
            Self::Account => "eosio::chain::account_object",
            Self::AccountMetadata => "eosio::chain::account_metadata_object",
            Self::AccountRamCorrection => "eosio::chain::account_ram_correction_object",
            Self::GlobalProperty => "eosio::chain::global_property_object",
            Self::ProtocolState => "eosio::chain::protocol_state_object",
            Self::DynamicGlobalProperty => "eosio::chain::dynamic_global_property_object",
            Self::BlockSummary => "eosio::chain::block_summary_object",
            Self::Transaction => "eosio::chain::transaction_object",
            Self::GeneratedTransaction => "eosio::chain::generated_transaction_object",
            Self::TableId => "eosio::chain::table_id_object",
            Self::Code => "eosio::chain::code_object",
            Self::KeyValue => "eosio::chain::key_value_object",
            Self::Index64 => "eosio::chain::index64_object",
            Self::Index128 => "eosio::chain::index128_object",
            Self::Index256 => "eosio::chain::index256_object",
            Self::IndexDouble => "eosio::chain::index_double_object",
            Self::IndexLongDouble => "eosio::chain::index_long_double_object",
            Self::Permission => "eosio::chain::permission_object",
            Self::PermissionLink => "eosio::chain::permission_link_object",
            Self::ResourceLimits => "eosio::chain::resource_limits::resource_limits_object",
            Self::ResourceUsage => "eosio::chain::resource_limits::resource_usage_object",
            Self::ResourceLimitsState => {
                "eosio::chain::resource_limits::resource_limits_state_object"
            }
            Self::ResourceLimitsConfig => {
                "eosio::chain::resource_limits::resource_limits_config_object"
            }
        }
    }

    /// Parses a Spring v8 section name into a [`SnapshotSection`].
    #[must_use]
    pub fn from_section_name(name: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|section| section.section_name() == name)
    }

    /// Returns the primary [`ChainbaseTable`] backed by this section, or `None` for
    /// `ChainSnapshotHeader` and non-chainbase `BlockState`.
    #[must_use]
    pub const fn chainbase_table(self) -> Option<ChainbaseTable> {
        match self {
            Self::ChainSnapshotHeader | Self::BlockState => None,
            Self::Account => Some(ChainbaseTable::Account),
            Self::AccountMetadata => Some(ChainbaseTable::AccountMetadata),
            Self::AccountRamCorrection => Some(ChainbaseTable::AccountRamCorrection),
            Self::GlobalProperty => Some(ChainbaseTable::GlobalProperty),
            Self::ProtocolState => Some(ChainbaseTable::ProtocolState),
            Self::DynamicGlobalProperty => Some(ChainbaseTable::DynamicGlobalProperty),
            Self::BlockSummary => Some(ChainbaseTable::BlockSummary),
            Self::Transaction => Some(ChainbaseTable::Transaction),
            Self::GeneratedTransaction => Some(ChainbaseTable::GeneratedTransaction),
            Self::TableId => Some(ChainbaseTable::TableId),
            Self::Code => Some(ChainbaseTable::Code),
            Self::KeyValue => Some(ChainbaseTable::KeyValue),
            Self::Index64 => Some(ChainbaseTable::Index64),
            Self::Index128 => Some(ChainbaseTable::Index128),
            Self::Index256 => Some(ChainbaseTable::Index256),
            Self::IndexDouble => Some(ChainbaseTable::IndexDouble),
            Self::IndexLongDouble => Some(ChainbaseTable::IndexLongDouble),
            Self::Permission => Some(ChainbaseTable::Permission),
            Self::PermissionLink => Some(ChainbaseTable::PermissionLink),
            Self::ResourceLimits => Some(ChainbaseTable::ResourceLimits),
            Self::ResourceUsage => Some(ChainbaseTable::ResourceUsage),
            Self::ResourceLimitsState => Some(ChainbaseTable::ResourceLimitsState),
            Self::ResourceLimitsConfig => Some(ChainbaseTable::ResourceLimitsConfig),
        }
    }
}

/// Normalization controls for Layer 5 logical snapshot equivalence checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogicalNormalizationOptions {
    /// Sort rows by canonical domain keys rather than internal chainbase `by_id`
    /// insertion order (eliminates false failures from non-chainbase persistent layouts).
    pub normalize_by_id_order: bool,
    /// Ignore non-consensus `code_object::first_block_used` (EOS-VM-OC cache metadata).
    pub ignore_code_first_block_used: bool,
    /// Require expired `transaction_object` rows to be flushed before comparison
    /// (mirroring `clear_expired_input_transactions(time_point::maximum())`, `controller.cpp:2310`).
    pub flush_expired_transactions: bool,
}

impl Default for LogicalNormalizationOptions {
    fn default() -> Self {
        Self {
            normalize_by_id_order: true,
            ignore_code_first_block_used: true,
            flush_expired_transactions: true,
        }
    }
}

/// Decodes the consensus `chain_id` from a Spring v8 `eosio::chain::global_property_object`
/// section payload.
pub fn decode_global_property_chain_id(payload: &[u8]) -> Result<Checksum256, SnapshotError> {
    decode_global_property_chain_id_for_profile(ProtocolProfile::Spring, payload)
}

/// Decodes the consensus `chain_id` from a v8 `eosio::chain::global_property_object`
/// section payload using the profile-specific `chain_config` layout (`Spring` = 72B,
/// `UltraV1` = 73B with inline `ultra_veto_enabled`).
pub fn decode_global_property_chain_id_for_profile(
    profile: ProtocolProfile,
    payload: &[u8],
) -> Result<Checksum256, SnapshotError> {
    let mut r = hyperion_snapshot::BinReader::new(payload);
    let gp = if profile == ProtocolProfile::UltraV1 {
        antelope_state::decode_ultra_global_property_row(&mut r)
            .map(|(row, _)| row)
            .map_err(|e| SnapshotError::MalformedSection {
                section: SnapshotSection::GlobalProperty.section_name().to_owned(),
                detail: e.to_string(),
            })?
    } else {
        hyperion_snapshot::types::GlobalPropertyRow::decode(&mut r).map_err(|e| {
            SnapshotError::MalformedSection {
                section: SnapshotSection::GlobalProperty.section_name().to_owned(),
                detail: e.to_string(),
            }
        })?
    };
    Ok(Checksum256::from_bytes(gp.chain_id))
}

/// Layer 5 canonical logical snapshot comparator normalizing chainbase `by_id` order
/// and non-consensus `code_object::first_block_used` across all 25 v8 sections.
pub trait LogicalSnapshotComparator {
    /// Snapshot source descriptor (file path, in-memory buffer, or streaming handle).
    type Source;

    /// Compares `reference` (Spring v8 snapshot) against `candidate` (Rust v8 snapshot)
    /// under `options`.
    fn compare(
        &self,
        reference: &Self::Source,
        candidate: &Self::Source,
        options: LogicalNormalizationOptions,
    ) -> Result<SnapshotDiffReport, SnapshotError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_version_accepts_v8_and_rejects_v7_and_older() {
        assert_eq!(SnapshotVersion::from_u32(8), Ok(SnapshotVersion::V8));
        assert_eq!(SnapshotVersion::V8.as_u32(), 8);

        // Spring 1.0.0 v7 MUST be rejected per controller.cpp:2398-2402.
        let v7_err = SnapshotVersion::from_u32(7).expect_err("v7 must be rejected");
        assert!(matches!(
            v7_err,
            SnapshotError::UnsupportedVersion { found: 7, .. }
        ));
        assert!(v7_err.to_string().contains("v7"));

        for legacy in 0..=6u32 {
            assert!(
                matches!(
                    SnapshotVersion::from_u32(legacy),
                    Err(SnapshotError::UnsupportedVersion { found, .. }) if found == legacy
                ),
                "version {legacy} must be rejected"
            );
        }

        assert!(matches!(
            SnapshotVersion::from_u32(9),
            Err(SnapshotError::UnsupportedVersion { found: 9, .. })
        ));
    }

    #[test]
    fn all_25_v8_sections_round_trip_names() {
        assert_eq!(SnapshotSection::ALL.len(), 25);
        for section in SnapshotSection::ALL {
            let name = section.section_name();
            assert_eq!(
                SnapshotSection::from_section_name(name),
                Some(section),
                "round-trip failed for {name}"
            );
        }
        assert!(
            SnapshotSection::ChainSnapshotHeader
                .chainbase_table()
                .is_none()
        );
        assert!(SnapshotSection::BlockState.chainbase_table().is_none());
        assert_eq!(
            SnapshotSection::Permission.chainbase_table(),
            Some(ChainbaseTable::Permission)
        );
    }

    #[test]
    fn webauthn_non_utf8_rpid_roundtrips_and_empty_rpid_rejected() {
        use crate::stream::SnapshotFrameReader;
        use crate::writer::{RoundTripOptions, SnapshotWriter, roundtrip_snapshot};
        use hyperion_snapshot::BinWriter;

        let build_perm_snapshot = |rpid_bytes: &[u8]| -> Vec<u8> {
            let mut perm_raw = BinWriter::new();
            perm_raw.write_u64(0); // parent
            perm_raw.write_u64(1); // owner
            perm_raw.write_u64(2); // name
            perm_raw.write_i64(100); // last_updated
            perm_raw.write_i64(200); // last_used
            perm_raw.write_u32(1); // threshold
            perm_raw.write_varuint32(1); // keys_len
            perm_raw.write_varuint32(2); // WebAuthn variant tag
            perm_raw.write_raw(&[0x02u8; 33]); // point
            perm_raw.write_u8(1); // user_presence
            perm_raw.write_bytes(rpid_bytes); // raw rpid bytes (non-UTF-8 allowed!)
            perm_raw.write_u16(1); // weight
            perm_raw.write_varuint32(0); // accounts_len
            perm_raw.write_varuint32(0); // waits_len

            let mut snap_bytes = Vec::new();
            let mut writer = SnapshotWriter::new(&mut snap_bytes).expect("writer");
            let mut sec = writer
                .begin_streaming_section(
                    SnapshotSection::Permission.section_name(),
                    1,
                    perm_raw.as_slice().len() as u64,
                )
                .expect("begin permission");
            sec.write_permission_row_raw(perm_raw.as_slice())
                .expect("write perm");
            sec.finish().expect("finish permission");
            writer.finish().expect("finish snapshot");
            snap_bytes
        };

        // Non-UTF-8 raw rpid MUST load, compare, and byte-identically roundtrip!
        let valid_snap = build_perm_snapshot(&[0xFF, 0xFE, b'x']);
        let rt = roundtrip_snapshot(
            SnapshotSource::Bytes(&valid_snap),
            RoundTripOptions::default(),
        )
        .expect("non-UTF-8 WebAuthn rpid must roundtrip cleanly");
        assert!(rt.byte_identical);

        let cmp = compare_snapshots(
            SnapshotSource::Bytes(&valid_snap),
            SnapshotSource::Bytes(&valid_snap),
            CompareOptions::default(),
        )
        .expect("non-UTF-8 WebAuthn rpid must compare cleanly");
        assert!(
            cmp.diffs
                .iter()
                .all(|d| d.section != SnapshotSection::Permission),
            "Permission section with non-UTF-8 rpid must have 0 diffs: {:?}",
            cmp.diffs
        );
        assert!(
            cmp.lhs_summary
                .section_summaries
                .iter()
                .any(|s| s.section == SnapshotSection::Permission && s.logical_rows == 1)
        );

        // Empty rpid MUST be rejected (Spring elliptic_webauthn.cpp:276-278) in both roundtrip & comparator.
        let empty_snap = build_perm_snapshot(&[]);
        assert!(matches!(
            compare_snapshots(
                SnapshotSource::Bytes(&empty_snap),
                SnapshotSource::Bytes(&empty_snap),
                CompareOptions::default(),
            ),
            Err(SnapshotError::MalformedSection { .. })
        ));
        let mut reader =
            SnapshotFrameReader::open(SnapshotSource::Bytes(&empty_snap), false).expect("open");
        let frame = reader.next_section().expect("next").expect("perm frame");
        let mut stream = reader.section_stream(&frame);
        let err = stream
            .read_permission_row_raw()
            .expect_err("empty WebAuthn rpid must be rejected");
        assert!(matches!(err, SnapshotError::MalformedSection { .. }));
    }

    #[test]
    fn typed_read_permission_row_decodes_non_utf8_webauthn_rpid_and_fork_keys() {
        use crate::stream::SnapshotFrameReader;
        use crate::writer::SnapshotWriter;
        use antelope_primitives::{WirePublicKey, WireWebAuthnPublicKey};
        use hyperion_snapshot::BinWriter;

        let mut perm_raw = BinWriter::new();
        perm_raw.write_u64(0); // parent
        perm_raw.write_u64(10); // owner
        perm_raw.write_u64(20); // name
        perm_raw.write_i64(100); // last_updated
        perm_raw.write_i64(200); // last_used
        perm_raw.write_u32(3); // threshold
        perm_raw.write_varuint32(5); // 5 keys: K1, R1, WebAuthn(non-UTF-8), EM, ED
        // K1 (tag 0)
        perm_raw.write_varuint32(0);
        perm_raw.write_raw(&[0x02u8; 33]);
        perm_raw.write_u16(1);
        // R1 (tag 1)
        perm_raw.write_varuint32(1);
        perm_raw.write_raw(&[0x03u8; 33]);
        perm_raw.write_u16(1);
        // WebAuthn (tag 2) with raw non-UTF-8 rpid
        perm_raw.write_varuint32(2);
        perm_raw.write_raw(&[0x04u8; 33]);
        perm_raw.write_u8(2);
        perm_raw.write_bytes(&[0xFF, 0xFE, b'x']);
        perm_raw.write_u16(2);
        // EM (tag 3)
        perm_raw.write_varuint32(3);
        perm_raw.write_raw(&[0x05u8; 33]);
        perm_raw.write_u16(1);
        // ED (tag 4)
        perm_raw.write_varuint32(4);
        perm_raw.write_raw(&[0x06u8; 32]);
        perm_raw.write_u16(1);
        perm_raw.write_varuint32(0); // accounts_len
        perm_raw.write_varuint32(0); // waits_len

        let mut snap_bytes = Vec::new();
        let mut writer = SnapshotWriter::new(&mut snap_bytes).expect("writer");
        let mut sec = writer
            .begin_streaming_section(
                SnapshotSection::Permission.section_name(),
                1,
                perm_raw.as_slice().len() as u64,
            )
            .expect("begin permission");
        sec.write_permission_row_raw(perm_raw.as_slice())
            .expect("write perm");
        sec.finish().expect("finish permission");
        writer.finish().expect("finish snapshot");

        let mut reader =
            SnapshotFrameReader::open(SnapshotSource::Bytes(&snap_bytes), false).expect("open");
        let frame = reader.next_section().expect("next").expect("perm frame");
        let mut stream = reader.section_stream(&frame);
        let row = stream
            .read_permission_row()
            .expect("typed read_permission_row must decode non-UTF-8 rpid + EM/ED");
        assert_eq!(row.owner, 10);
        assert_eq!(row.name, 20);
        assert_eq!(row.last_used, 200);
        assert_eq!(row.auth.threshold, 3);
        assert_eq!(row.auth.keys.len(), 5);
        assert_eq!(row.auth.keys[0].key, WirePublicKey::K1([0x02u8; 33]));
        assert_eq!(row.auth.keys[1].key, WirePublicKey::R1([0x03u8; 33]));
        assert_eq!(
            row.auth.keys[2].key,
            WirePublicKey::WebAuthn(WireWebAuthnPublicKey {
                key_data: [0x04u8; 33],
                user_verification_type: 2,
                rpid: vec![0xFF, 0xFE, b'x'],
            })
        );
        assert_eq!(row.auth.keys[3].key, WirePublicKey::Em([0x05u8; 33]));
        assert_eq!(row.auth.keys[4].key, WirePublicKey::Ed([0x06u8; 32]));
        assert_eq!(stream.remaining(), 0);

        // Also verify empty WebAuthn rpid is rejected by typed `read_permission_row`!
        let mut empty_raw = BinWriter::new();
        empty_raw.write_u64(0);
        empty_raw.write_u64(10);
        empty_raw.write_u64(20);
        empty_raw.write_i64(100);
        empty_raw.write_i64(200);
        empty_raw.write_u32(1);
        empty_raw.write_varuint32(1);
        empty_raw.write_varuint32(2);
        empty_raw.write_raw(&[0x04u8; 33]);
        empty_raw.write_u8(1);
        empty_raw.write_bytes(&[]);
        empty_raw.write_u16(1);
        empty_raw.write_varuint32(0);
        empty_raw.write_varuint32(0);

        let mut empty_snap = Vec::new();
        let mut w2 = SnapshotWriter::new(&mut empty_snap).expect("w2");
        let mut s2 = w2
            .begin_streaming_section(
                SnapshotSection::Permission.section_name(),
                1,
                empty_raw.as_slice().len() as u64,
            )
            .expect("begin empty");
        s2.write_permission_row_raw(empty_raw.as_slice())
            .expect("write empty");
        s2.finish().expect("finish empty");
        w2.finish().expect("finish empty snap");

        let mut r2 =
            SnapshotFrameReader::open(SnapshotSource::Bytes(&empty_snap), false).expect("open2");
        let f2 = r2.next_section().expect("next2").expect("perm frame2");
        let mut st2 = r2.section_stream(&f2);
        let err = st2
            .read_permission_row()
            .expect_err("typed read_permission_row must reject empty WebAuthn rpid");
        assert!(matches!(err, SnapshotError::MalformedSection { .. }));
    }
}
