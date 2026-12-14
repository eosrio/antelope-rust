//! Streaming two-pass Layer 5 canonical logical comparator for all **25** Spring v8
//! portable snapshot sections (plus graceful handling of fork-specific unknown sections
//! and trailing extension bytes).

use std::collections::{BTreeMap, BTreeSet};

use antelope_primitives::{Checksum256, ProtocolProfile};
use hyperion_snapshot::types::{
    BlockStateDataV8, DynamicGlobalPropertyRow, GlobalPropertyRow, ProtocolStateRow,
    ResourceLimitsConfigRow, ResourceLimitsStateRow,
};
use hyperion_snapshot::{BinReader, BinWriter};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::digest::{
    NUM_BUCKETS, SectionAccumulator, compute_canonical_root_hash, first_diff_offset,
    format_logical_key, format_name, key_bucket, row_digest_streaming,
};
use crate::stream::{OwnedSnapshotSource, SectionStream, SnapshotFrameReader, SnapshotSource};
use crate::{
    LogicalNormalizationOptions, LogicalSnapshotComparator, SnapshotError, SnapshotSection,
    SnapshotVersion,
};

/// Configuration options controlling Layer 5 canonical snapshot comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompareOptions {
    /// Normalize out non-consensus chainbase `by_id` insertion order and `table_id`
    /// numbering, keying rows by consensus domain keys. Default: `true`.
    pub normalize_by_id_order: bool,
    /// Include non-consensus `code_object::first_block_used` (EOS-VM-OC cache metadata)
    /// in the comparison (`--strict-code-meta`). Default: `false`.
    pub strict_code_meta: bool,
    /// Tolerate and compare fork-specific unknown sections (e.g. Ultra's
    /// `eosio::chain::account_free_actions_object`) by raw content hash instead of failing.
    /// Default: `true`.
    pub allow_unknown_sections: bool,
    /// Tolerate and compare fork-specific trailing extension bytes on standard sections
    /// (e.g. Ultra's 1-byte `global_property_object` extension). Default: `true`.
    pub allow_trailing_bytes: bool,
    /// Require all 25 standard Spring v8 sections to be present in both snapshots,
    /// returning [`SnapshotError::MissingSection`] otherwise. Default: `false`.
    pub require_all_25_sections: bool,
    /// Reject mid-Savanna-transition dual-state snapshots carrying both `legacy` and
    /// `savanna` block state simultaneously. Default: `false`.
    pub reject_transition_dual_state: bool,
    /// Compute the raw uncompressed byte-stream `SHA-256` during Pass 1. Default: `false`.
    pub compute_raw_sha256: bool,
    /// Maximum number of individual [`RowDiff`] entries recorded per mismatched section.
    /// Default: `16`.
    pub max_diffs_per_section: usize,
    /// Maximum number of mismatched key-hash buckets (out of 256) materialized in Pass 2
    /// per mismatched section to bound memory on large cross-chain diffs. Default: `4`.
    pub max_pinpoint_buckets: usize,
}

impl Default for CompareOptions {
    fn default() -> Self {
        Self {
            normalize_by_id_order: true,
            strict_code_meta: false,
            allow_unknown_sections: true,
            allow_trailing_bytes: true,
            require_all_25_sections: false,
            reject_transition_dual_state: false,
            compute_raw_sha256: false,
            max_diffs_per_section: 16,
            max_pinpoint_buckets: 4,
        }
    }
}

impl From<LogicalNormalizationOptions> for CompareOptions {
    fn from(opts: LogicalNormalizationOptions) -> Self {
        Self {
            normalize_by_id_order: opts.normalize_by_id_order,
            strict_code_meta: !opts.ignore_code_first_block_used,
            ..Self::default()
        }
    }
}

/// Classification of an individual logical row or section discrepancy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RowDiffKind {
    /// Logical key exists only in the left-hand (reference) snapshot.
    OnlyInLhs,
    /// Logical key exists only in the right-hand (candidate) snapshot.
    OnlyInRhs,
    /// Logical key exists in both snapshots with differing canonical values.
    ValueMismatch,
    /// Same logical key appeared a different number of times in LHS vs RHS.
    DuplicateKeyCountMismatch,
    /// Fork-specific trailing extension bytes differed on this section.
    TrailingBytesMismatch,
    /// Entire standard section was present on one side and absent on the other.
    MissingSection,
}

/// Exact domain-level discrepancy within a snapshot section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RowDiff {
    /// Classification of the discrepancy.
    pub kind: RowDiffKind,
    /// Human-readable canonical logical key (e.g. `account=alice`, `eosio@active`,
    /// `table(code=eosio.token, scope=alice, table=accounts) pk=42`).
    pub logical_key: String,
    /// Concise field-level or byte-level diagnostic detail.
    pub detail: String,
    /// First byte offset where canonical encodings diverged, if applicable.
    pub first_diff_byte_offset: Option<usize>,
}

/// Per-section mismatch diagnostic produced by [`compare_snapshots`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectionDiff {
    /// Section where a discrepancy occurred.
    pub section: SnapshotSection,
    /// Logical row count in the reference (LHS) snapshot.
    pub expected_rows: u64,
    /// Logical row count in the candidate (RHS) snapshot.
    pub actual_rows: u64,
    /// First domain-level mismatch detail.
    pub first_mismatch: String,
    /// Detailed row-level mismatches (up to `max_diffs_per_section`).
    #[serde(default)]
    pub row_diffs: Vec<RowDiff>,
    /// True if trailing fork extension bytes differed for this section.
    #[serde(default)]
    pub trailing_bytes_mismatch: bool,
}

/// Summary of one recognized standard Spring v8 section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectionSummary {
    /// Recognized standard section variant.
    pub section: SnapshotSection,
    /// Canonical logical data row count (excludes chunk-framing rows on contract tables).
    pub logical_rows: u64,
    /// Raw row count declared in the snapshot section header.
    pub declared_rows: u64,
    /// Payload length in uncompressed bytes.
    pub payload_bytes: u64,
    /// Trailing fork extension bytes after canonical decode (`0` for vanilla Spring).
    pub trailing_bytes: u64,
    /// Order-independent canonical `SHA-256` commitment for this section.
    pub canonical_commitment: Checksum256,
}

/// Summary of a non-standard / fork-specific section encountered in a snapshot
/// (e.g. Ultra's `eosio::chain::account_free_actions_object`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnknownSectionSummary {
    /// Exact raw section name string.
    pub name: String,
    /// Declared row count.
    pub rows: u64,
    /// Uncompressed payload byte length.
    pub payload_len: u64,
    /// Streaming `SHA-256` digest of the raw payload bytes.
    pub sha256: Checksum256,
}

/// Discrepancy detected on a fork-specific unknown section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnknownSectionDiff {
    /// Exact raw section name string.
    pub name: String,
    /// Declared row count in LHS (`None` if absent).
    pub lhs_rows: Option<u64>,
    /// Declared row count in RHS (`None` if absent).
    pub rhs_rows: Option<u64>,
    /// Payload byte length in LHS (`None` if absent).
    pub lhs_payload_len: Option<u64>,
    /// Payload byte length in RHS (`None` if absent).
    pub rhs_payload_len: Option<u64>,
    /// Human-readable mismatch description.
    pub detail: String,
}

/// Notice recorded when a known standard section carried extra trailing fork bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrailingBytesNotice {
    /// Standard section carrying extra trailing bytes.
    pub section: SnapshotSection,
    /// Number of trailing bytes preserved and compared.
    pub trailing_bytes: u64,
    /// `SHA-256` digest of the trailing bytes.
    pub sha256: Checksum256,
}

/// Complete canonical summary of one parsed Spring v8 snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalSnapshotSummary {
    /// Validated snapshot schema version (`V8`).
    pub version: SnapshotVersion,
    /// Head block number decoded from `eosio::chain::block_state`.
    pub block_num: u32,
    /// Head block ID decoded from `eosio::chain::block_state`, if present.
    pub block_id: Option<Checksum256>,
    /// Total uncompressed bytes streamed.
    pub uncompressed_bytes: u64,
    /// Count of standard Spring v8 sections present (25 for a complete snapshot).
    pub standard_sections_present: usize,
    /// Per-section canonical summaries in canonical order.
    pub section_summaries: Vec<SectionSummary>,
    /// Fork-specific unknown sections discovered and hashed.
    pub unknown_sections: Vec<UnknownSectionSummary>,
    /// Standard sections that carried trailing fork extension bytes.
    pub trailing_byte_sections: Vec<TrailingBytesNotice>,
    /// Single 256-bit order-independent logical root commitment across all sections.
    pub canonical_root_hash: Checksum256,
}

impl Default for CanonicalSnapshotSummary {
    fn default() -> Self {
        Self {
            version: SnapshotVersion::V8,
            block_num: 0,
            block_id: None,
            uncompressed_bytes: 0,
            standard_sections_present: 0,
            section_summaries: Vec::new(),
            unknown_sections: Vec::new(),
            trailing_byte_sections: Vec::new(),
            canonical_root_hash: Checksum256::ZERO,
        }
    }
}

/// Summary report returned by a Layer 5 canonical snapshot comparison.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SnapshotDiffReport {
    /// Snapshot block number compared (from reference/LHS `block_state`).
    pub block_num: u32,
    /// Raw SHA-256 integrity hash of the reference snapshot (when `compute_raw_sha256` is enabled).
    pub reference_integrity_hash: Option<Checksum256>,
    /// Raw SHA-256 integrity hash of the candidate snapshot (when `compute_raw_sha256` is enabled).
    pub candidate_integrity_hash: Option<Checksum256>,
    /// Number of standard Spring v8 sections verified identical after normalization
    /// (including `chain_snapshot_header`).
    pub sections_matched: usize,
    /// Detailed mismatches across all 25 standard sections (empty means standard sections match).
    pub diffs: Vec<SectionDiff>,
    /// Detailed mismatches across fork-specific unknown sections (empty means all unknown sections match).
    #[serde(default)]
    pub unknown_section_diffs: Vec<UnknownSectionDiff>,
    /// Full canonical summary of the reference (LHS) snapshot.
    #[serde(default)]
    pub lhs_summary: CanonicalSnapshotSummary,
    /// Full canonical summary of the candidate (RHS) snapshot.
    #[serde(default)]
    pub rhs_summary: CanonicalSnapshotSummary,
}

impl SnapshotDiffReport {
    /// Returns `true` if all 25 required standard Spring v8 sections and any fork-specific
    /// sections matched with zero logical differences.
    #[must_use]
    pub fn is_equivalent(&self) -> bool {
        self.diffs.is_empty()
            && self.unknown_section_diffs.is_empty()
            && self.sections_matched == SnapshotSection::ALL.len()
    }
}

/// Concrete Layer 5 canonical logical snapshot comparator for Spring v8 snapshots.
#[derive(Debug, Clone, Copy, Default)]
pub struct V8SnapshotComparator {
    /// Base comparison options (overridden by [`LogicalNormalizationOptions`] when
    /// invoked through the [`LogicalSnapshotComparator`] trait).
    pub base_options: CompareOptions,
}

impl V8SnapshotComparator {
    /// Creates a new comparator with default Layer 5 options.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            base_options: CompareOptions {
                normalize_by_id_order: true,
                strict_code_meta: false,
                allow_unknown_sections: true,
                allow_trailing_bytes: true,
                require_all_25_sections: false,
                reject_transition_dual_state: false,
                compute_raw_sha256: false,
                max_diffs_per_section: 16,
                max_pinpoint_buckets: 4,
            },
        }
    }
}

impl LogicalSnapshotComparator for V8SnapshotComparator {
    type Source = OwnedSnapshotSource;

    fn compare(
        &self,
        reference: &Self::Source,
        candidate: &Self::Source,
        options: LogicalNormalizationOptions,
    ) -> Result<SnapshotDiffReport, SnapshotError> {
        let mut opts = self.base_options;
        opts.normalize_by_id_order = options.normalize_by_id_order;
        opts.strict_code_meta = !options.ignore_code_first_block_used;
        compare_snapshots(reference.as_source(), candidate.as_source(), opts)
    }
}

/// Summarizes a single Spring v8 snapshot in one bounded-RAM streaming pass.
pub fn summarize_snapshot<'a>(
    source: impl Into<SnapshotSource<'a>>,
    options: CompareOptions,
) -> Result<CanonicalSnapshotSummary, SnapshotError> {
    summarize_snapshot_for_profile(source, options, ProtocolProfile::Spring)
}

/// Summarizes a single v8 snapshot under an explicit [`ProtocolProfile`] (`Spring` or `UltraV1`).
pub fn summarize_snapshot_for_profile<'a>(
    source: impl Into<SnapshotSource<'a>>,
    options: CompareOptions,
    profile: ProtocolProfile,
) -> Result<CanonicalSnapshotSummary, SnapshotError> {
    let pass1 = run_pass1(source.into(), options, profile)?;
    Ok(pass1.summary)
}

/// Compares two Spring v8 snapshots (`lhs` reference vs `rhs` candidate) across all
/// **25** standard sections plus any fork-specific unknown sections and trailing
/// extension bytes using a bounded-RAM two-pass streaming architecture.
pub fn compare_snapshots<'a, 'b>(
    lhs: impl Into<SnapshotSource<'a>>,
    rhs: impl Into<SnapshotSource<'b>>,
    options: CompareOptions,
) -> Result<SnapshotDiffReport, SnapshotError> {
    compare_snapshots_for_profile(lhs, rhs, options, ProtocolProfile::Spring)
}

/// Compares two v8 snapshots under an explicit [`ProtocolProfile`] (`Spring` or `UltraV1`).
pub fn compare_snapshots_for_profile<'a, 'b>(
    lhs: impl Into<SnapshotSource<'a>>,
    rhs: impl Into<SnapshotSource<'b>>,
    options: CompareOptions,
    profile: ProtocolProfile,
) -> Result<SnapshotDiffReport, SnapshotError> {
    let lhs_src = lhs.into();
    let rhs_src = rhs.into();

    // Pass 1: Stream LHS completely and drop its reader/buffers before streaming RHS,
    // keeping peak memory strictly 1x instead of 2x.
    let lhs_p1 = run_pass1(lhs_src, options, profile)?;
    let rhs_p1 = run_pass1(rhs_src, options, profile)?;

    let mut sections_matched = 1usize; // ChainSnapshotHeader matched (both validated as V8)
    let mut diffs = Vec::new();
    let mut pass2_targets: BTreeMap<SnapshotSection, [bool; NUM_BUCKETS]> = BTreeMap::new();
    let mut pending_multi_diffs: Vec<(SnapshotSection, bool, u64, u64, bool)> = Vec::new();

    // Compare all 24 post-header standard sections in canonical order.
    for &section in &SnapshotSection::ALL[1..] {
        let l_acc = lhs_p1.accumulators.get(&section);
        let r_acc = rhs_p1.accumulators.get(&section);

        match (l_acc, r_acc) {
            (None, None) => {
                // Two snapshots both missing a required consensus section MUST NEVER report equal.
                diffs.push(SectionDiff {
                    section,
                    expected_rows: 0,
                    actual_rows: 0,
                    first_mismatch: format!(
                        "required consensus section '{}' missing in both reference (LHS) and candidate (RHS)",
                        section.section_name()
                    ),
                    row_diffs: vec![RowDiff {
                        kind: RowDiffKind::MissingSection,
                        logical_key: section.section_name().to_owned(),
                        detail: "required consensus section absent in both LHS and RHS".to_owned(),
                        first_diff_byte_offset: None,
                    }],
                    trailing_bytes_mismatch: false,
                });
            }
            (Some(la), None) => {
                diffs.push(SectionDiff {
                    section,
                    expected_rows: la.row_count,
                    actual_rows: 0,
                    first_mismatch: format!(
                        "section '{}' missing in candidate (RHS)",
                        section.section_name()
                    ),
                    row_diffs: vec![RowDiff {
                        kind: RowDiffKind::MissingSection,
                        logical_key: section.section_name().to_owned(),
                        detail: format!("present in LHS ({} rows) but absent in RHS", la.row_count),
                        first_diff_byte_offset: None,
                    }],
                    trailing_bytes_mismatch: false,
                });
            }
            (None, Some(ra)) => {
                diffs.push(SectionDiff {
                    section,
                    expected_rows: 0,
                    actual_rows: ra.row_count,
                    first_mismatch: format!(
                        "section '{}' missing in reference (LHS)",
                        section.section_name()
                    ),
                    row_diffs: vec![RowDiff {
                        kind: RowDiffKind::MissingSection,
                        logical_key: section.section_name().to_owned(),
                        detail: format!("absent in LHS but present in RHS ({} rows)", ra.row_count),
                        first_diff_byte_offset: None,
                    }],
                    trailing_bytes_mismatch: false,
                });
            }
            (Some(la), Some(ra)) => {
                if la.matches(ra) {
                    sections_matched += 1;
                    continue;
                }

                if is_singleton_section(section) {
                    let sdiff = diff_singleton_section(
                        section,
                        &lhs_p1.singletons,
                        &rhs_p1.singletons,
                        la,
                        ra,
                    );
                    diffs.push(sdiff);
                } else {
                    let diff_buckets = la.differing_buckets(ra);
                    let trailing_mismatch = la.trailing_bytes_differ(ra);
                    let zero_only = diff_buckets.is_empty()
                        && la.zero_rows != ra.zero_rows
                        && !trailing_mismatch;

                    if !diff_buckets.is_empty() {
                        let mut mask = [false; NUM_BUCKETS];
                        let limit = options.max_pinpoint_buckets.max(1);
                        for &b in diff_buckets.iter().take(limit) {
                            mask[b] = true;
                        }
                        pass2_targets.insert(section, mask);
                    }
                    pending_multi_diffs.push((
                        section,
                        trailing_mismatch,
                        la.row_count,
                        ra.row_count,
                        zero_only,
                    ));
                }
            }
        }
    }

    // Pass 2: Only executed when at least one multi-row section has differing buckets.
    // Scans ONLY the selected bucket subset (<= 4/256th of each mismatched table).
    if !pending_multi_diffs.is_empty() {
        let lhs_rows = if pass2_targets.is_empty() {
            BTreeMap::new()
        } else {
            run_pass2_collect(lhs_src, &pass2_targets, options)?
        };
        let rhs_rows = if pass2_targets.is_empty() {
            BTreeMap::new()
        } else {
            run_pass2_collect(rhs_src, &pass2_targets, options)?
        };

        for (section, trailing_mismatch, expected_rows, actual_rows, zero_only) in
            pending_multi_diffs
        {
            let mut row_diffs = Vec::new();
            let l_map = lhs_rows.get(&section);
            let r_map = rhs_rows.get(&section);

            if let (Some(lm), Some(rm)) = (l_map, r_map) {
                diff_bucket_maps(section, lm, rm, options, &mut row_diffs);
            }

            if zero_only
                || (row_diffs.is_empty()
                    && lhs_p1.accumulators[&section].zero_rows
                        != rhs_p1.accumulators[&section].zero_rows)
            {
                let lz = lhs_p1.accumulators[&section].zero_rows;
                let rz = rhs_p1.accumulators[&section].zero_rows;
                row_diffs.push(RowDiff {
                    kind: RowDiffKind::ValueMismatch,
                    logical_key: "zero_slots".to_owned(),
                    detail: format!("uninitialized zero-slot count mismatch: lhs={lz} vs rhs={rz}"),
                    first_diff_byte_offset: None,
                });
            }

            if trailing_mismatch {
                let la = &lhs_p1.accumulators[&section];
                let ra = &rhs_p1.accumulators[&section];
                row_diffs.push(RowDiff {
                    kind: RowDiffKind::TrailingBytesMismatch,
                    logical_key: "<trailing-extension-bytes>".to_owned(),
                    detail: format!(
                        "trailing bytes mismatch: lhs={} bytes (sha256={}) vs rhs={} bytes (sha256={})",
                        la.trailing_bytes_len,
                        la.trailing_bytes_sha256.map_or_else(|| "none".to_owned(), hex::encode),
                        ra.trailing_bytes_len,
                        ra.trailing_bytes_sha256.map_or_else(|| "none".to_owned(), hex::encode),
                    ),
                    first_diff_byte_offset: None,
                });
            }

            if row_diffs.is_empty() {
                row_diffs.push(RowDiff {
                    kind: RowDiffKind::ValueMismatch,
                    logical_key: "<section-digest>".to_owned(),
                    detail: format!(
                        "section multiset digest mismatch (lhs_rows={expected_rows}, rhs_rows={actual_rows})"
                    ),
                    first_diff_byte_offset: None,
                });
            }

            let first_mismatch = format!("{}: {}", row_diffs[0].logical_key, row_diffs[0].detail);
            diffs.push(SectionDiff {
                section,
                expected_rows,
                actual_rows,
                first_mismatch,
                row_diffs,
                trailing_bytes_mismatch: trailing_mismatch,
            });
        }
    }

    // Keep diffs sorted in canonical SnapshotSection::ALL order.
    diffs.sort_by_key(|d| d.section);

    // Compare unknown fork-specific sections by name, row count, byte length, and SHA-256.
    let unknown_section_diffs = compare_unknown_sections(
        &lhs_p1.summary.unknown_sections,
        &rhs_p1.summary.unknown_sections,
    );

    Ok(SnapshotDiffReport {
        block_num: lhs_p1.summary.block_num,
        reference_integrity_hash: lhs_p1.raw_sha256.map(Checksum256::from_bytes),
        candidate_integrity_hash: rhs_p1.raw_sha256.map(Checksum256::from_bytes),
        sections_matched,
        diffs,
        unknown_section_diffs,
        lhs_summary: lhs_p1.summary,
        rhs_summary: rhs_p1.summary,
    })
}

fn is_singleton_section(section: SnapshotSection) -> bool {
    matches!(
        section,
        SnapshotSection::ChainSnapshotHeader
            | SnapshotSection::BlockState
            | SnapshotSection::GlobalProperty
            | SnapshotSection::ProtocolState
            | SnapshotSection::DynamicGlobalProperty
            | SnapshotSection::ResourceLimitsState
            | SnapshotSection::ResourceLimitsConfig
    )
}

#[derive(Default)]
struct SingletonPayloads {
    block_state: Option<(BlockStateDataV8, Vec<u8>)>,
    global_property: Option<(GlobalPropertyRow, Option<u8>, Vec<u8>)>,
    protocol_state: Option<(ProtocolStateRow, Vec<u8>)>,
    dynamic_global_property: Option<(DynamicGlobalPropertyRow, Vec<u8>)>,
    resource_limits_state: Option<(ResourceLimitsStateRow, Vec<u8>)>,
    resource_limits_config: Option<(ResourceLimitsConfigRow, Vec<u8>)>,
}

struct Pass1State {
    accumulators: BTreeMap<SnapshotSection, SectionAccumulator>,
    singletons: SingletonPayloads,
    raw_sha256: Option<[u8; 32]>,
    summary: CanonicalSnapshotSummary,
}

fn run_pass1(
    source: SnapshotSource<'_>,
    options: CompareOptions,
    profile: ProtocolProfile,
) -> Result<Pass1State, SnapshotError> {
    let mut reader = SnapshotFrameReader::open(source, options.compute_raw_sha256)?;
    let version = reader.version();

    let mut accumulators: BTreeMap<SnapshotSection, SectionAccumulator> = BTreeMap::new();
    let mut singletons = SingletonPayloads::default();
    let mut section_meta: BTreeMap<SnapshotSection, (u64, u64)> = BTreeMap::new();
    let mut unknown_sections: Vec<UnknownSectionSummary> = Vec::new();
    let mut seen_unknown_names: BTreeSet<String> = BTreeSet::new();
    let mut trailing_byte_sections: Vec<TrailingBytesNotice> = Vec::new();
    let mut table_id_map: Vec<(u64, u64, u64)> = Vec::new();

    // Record ChainSnapshotHeader summary (already validated on open).
    let mut hdr_acc = SectionAccumulator::default();
    hdr_acc.record_row(
        SnapshotSection::ChainSnapshotHeader,
        b"singleton",
        &version.as_u32().to_le_bytes(),
    );
    accumulators.insert(SnapshotSection::ChainSnapshotHeader, hdr_acc);
    section_meta.insert(SnapshotSection::ChainSnapshotHeader, (1, 4));

    let mut block_num = 0u32;
    let mut block_id: Option<Checksum256> = None;

    while let Some(frame) = reader.next_section()? {
        match frame.kind {
            None => {
                if !options.allow_unknown_sections {
                    return Err(SnapshotError::MalformedSection {
                        section: frame.name,
                        detail: "unknown fork-specific section encountered with allow_unknown_sections=false"
                            .to_owned(),
                    });
                }
                if !seen_unknown_names.insert(frame.name.clone()) {
                    return Err(SnapshotError::MalformedSection {
                        section: frame.name,
                        detail: "duplicate unknown snapshot section".to_owned(),
                    });
                }
                let mut stream = reader.section_stream(&frame);
                let (len, digest) = stream.hash_remaining()?;
                unknown_sections.push(UnknownSectionSummary {
                    name: frame.name,
                    rows: frame.rows,
                    payload_len: len,
                    sha256: Checksum256::from_bytes(digest),
                });
            }
            Some(SnapshotSection::ChainSnapshotHeader) => {
                return Err(SnapshotError::MalformedSection {
                    section: frame.name,
                    detail: "duplicate chain_snapshot_header section".to_owned(),
                });
            }
            Some(section) if is_singleton_section(section) => {
                if accumulators.contains_key(&section) {
                    return Err(SnapshotError::MalformedSection {
                        section: frame.name,
                        detail: "duplicate snapshot section".to_owned(),
                    });
                }
                if frame.rows != 1 {
                    return Err(SnapshotError::MalformedSection {
                        section: frame.name,
                        detail: format!("singleton section expected 1 row, found {}", frame.rows),
                    });
                }
                let payload = {
                    let mut stream = reader.section_stream(&frame);
                    stream.read_singleton_payload()?
                };
                let mut acc = SectionAccumulator::default();
                let trailing_opt = decode_singleton_into(
                    section,
                    &payload,
                    &mut singletons,
                    &mut acc,
                    &mut block_num,
                    &mut block_id,
                    options,
                    profile,
                )?;
                if let Some((t_len, t_hash)) = trailing_opt {
                    acc.record_trailing_bytes(t_len, t_hash);
                    trailing_byte_sections.push(TrailingBytesNotice {
                        section,
                        trailing_bytes: t_len,
                        sha256: Checksum256::from_bytes(t_hash),
                    });
                }
                section_meta.insert(section, (frame.rows, frame.payload_len));
                accumulators.insert(section, acc);
            }
            Some(section) => {
                if accumulators.contains_key(&section) {
                    return Err(SnapshotError::MalformedSection {
                        section: frame.name,
                        detail: "duplicate snapshot section".to_owned(),
                    });
                }
                let mut stream = reader.section_stream(&frame);
                let mut acc = SectionAccumulator::default();
                let trailing_opt = stream_multi_row_section(
                    section,
                    frame.rows,
                    &mut stream,
                    &mut table_id_map,
                    options,
                    |ev| match ev {
                        RowEvent::Row { key, value } => acc.record_row(section, key, value),
                        RowEvent::CodeRow { key, digest, .. } => acc.record_digest(key, digest),
                    },
                )?;
                if let Some((t_len, t_hash)) = trailing_opt {
                    acc.record_trailing_bytes(t_len, t_hash);
                    trailing_byte_sections.push(TrailingBytesNotice {
                        section,
                        trailing_bytes: t_len,
                        sha256: Checksum256::from_bytes(t_hash),
                    });
                }
                section_meta.insert(section, (frame.rows, frame.payload_len));
                accumulators.insert(section, acc);
            }
        }
    }

    if options.require_all_25_sections {
        for &sec in &SnapshotSection::ALL {
            if !accumulators.contains_key(&sec) {
                return Err(SnapshotError::MissingSection(sec.section_name()));
            }
        }
    }

    let (uncompressed_bytes, raw_sha256) = reader.finish();

    unknown_sections.sort_by(|a, b| a.name.cmp(&b.name));
    trailing_byte_sections.sort_by_key(|n| n.section);

    let mut section_summaries = Vec::with_capacity(accumulators.len());
    let mut commitment_pairs = Vec::with_capacity(accumulators.len());
    for &sec in &SnapshotSection::ALL {
        if let Some(acc) = accumulators.get(&sec) {
            let (declared_rows, payload_bytes) = section_meta.get(&sec).copied().unwrap_or((0, 0));
            let commitment = acc.section_commitment(sec);
            commitment_pairs.push((sec, commitment));
            section_summaries.push(SectionSummary {
                section: sec,
                logical_rows: acc.row_count,
                declared_rows,
                payload_bytes,
                trailing_bytes: acc.trailing_bytes_len,
                canonical_commitment: Checksum256::from_bytes(commitment),
            });
        }
    }

    let unknown_tuples: Vec<(String, u64, u64, [u8; 32])> = unknown_sections
        .iter()
        .map(|u| (u.name.clone(), u.rows, u.payload_len, *u.sha256.as_bytes()))
        .collect();
    let root_hash =
        compute_canonical_root_hash(version.as_u32(), &commitment_pairs, &unknown_tuples);

    let summary = CanonicalSnapshotSummary {
        version,
        block_num,
        block_id,
        uncompressed_bytes,
        standard_sections_present: section_summaries.len(),
        section_summaries,
        unknown_sections,
        trailing_byte_sections,
        canonical_root_hash: Checksum256::from_bytes(root_hash),
    };

    Ok(Pass1State {
        accumulators,
        singletons,
        raw_sha256,
        summary,
    })
}

#[allow(clippy::too_many_arguments)]
fn decode_singleton_into(
    section: SnapshotSection,
    payload: &[u8],
    out: &mut SingletonPayloads,
    acc: &mut SectionAccumulator,
    block_num: &mut u32,
    block_id: &mut Option<Checksum256>,
    options: CompareOptions,
    profile: ProtocolProfile,
) -> Result<Option<(u64, [u8; 32])>, SnapshotError> {
    let mut r = BinReader::new(payload);
    let mut w = BinWriter::new();

    match section {
        SnapshotSection::BlockState => {
            let v =
                BlockStateDataV8::decode(&mut r).map_err(|e| SnapshotError::MalformedSection {
                    section: section.section_name().to_owned(),
                    detail: e.to_string(),
                })?;
            if options.reject_transition_dual_state && v.legacy.is_some() && v.savanna.is_some() {
                return Err(SnapshotError::TransitionDualStateUnsupported);
            }
            if let Some(bn) = v.block_num() {
                *block_num = bn;
            }
            if let Some(sv) = &v.savanna {
                *block_id = Some(Checksum256::from_bytes(sv.block_id));
            } else if let Some(lg) = &v.legacy {
                *block_id = Some(Checksum256::from_bytes(lg.id));
            }
            v.encode(&mut w);
            let trailing = capture_trailing_slice(section, payload, r.position(), options)?;
            let trailing_meta = trailing_digest(&trailing);
            out.block_state = Some((v, trailing));
            acc.record_row(section, b"singleton", w.as_slice());
            Ok(trailing_meta)
        }
        SnapshotSection::GlobalProperty => {
            let (v, ultra_veto) = if profile == ProtocolProfile::UltraV1 {
                let (row, veto) = antelope_state::decode_ultra_global_property_row(&mut r)
                    .map_err(|e| SnapshotError::MalformedSection {
                        section: section.section_name().to_owned(),
                        detail: e.to_string(),
                    })?;
                antelope_state::encode_ultra_global_property_row(&row, veto, &mut w).map_err(
                    |e| SnapshotError::MalformedSection {
                        section: section.section_name().to_owned(),
                        detail: e.to_string(),
                    },
                )?;
                (row, Some(veto))
            } else {
                let row = GlobalPropertyRow::decode(&mut r).map_err(|e| {
                    SnapshotError::MalformedSection {
                        section: section.section_name().to_owned(),
                        detail: e.to_string(),
                    }
                })?;
                row.encode(&mut w);
                (row, None)
            };
            let trailing = capture_trailing_slice(section, payload, r.position(), options)?;
            let trailing_meta = trailing_digest(&trailing);
            out.global_property = Some((v, ultra_veto, trailing));
            acc.record_row(section, b"singleton", w.as_slice());
            Ok(trailing_meta)
        }
        SnapshotSection::ProtocolState => {
            let v =
                ProtocolStateRow::decode(&mut r).map_err(|e| SnapshotError::MalformedSection {
                    section: section.section_name().to_owned(),
                    detail: e.to_string(),
                })?;
            v.encode(&mut w);
            let trailing = capture_trailing_slice(section, payload, r.position(), options)?;
            let trailing_meta = trailing_digest(&trailing);
            out.protocol_state = Some((v, trailing));
            acc.record_row(section, b"singleton", w.as_slice());
            Ok(trailing_meta)
        }
        SnapshotSection::DynamicGlobalProperty => {
            let v = DynamicGlobalPropertyRow::decode(&mut r).map_err(|e| {
                SnapshotError::MalformedSection {
                    section: section.section_name().to_owned(),
                    detail: e.to_string(),
                }
            })?;
            v.encode(&mut w);
            let trailing = capture_trailing_slice(section, payload, r.position(), options)?;
            let trailing_meta = trailing_digest(&trailing);
            out.dynamic_global_property = Some((v, trailing));
            acc.record_row(section, b"singleton", w.as_slice());
            Ok(trailing_meta)
        }
        SnapshotSection::ResourceLimitsState => {
            let v = ResourceLimitsStateRow::decode(&mut r).map_err(|e| {
                SnapshotError::MalformedSection {
                    section: section.section_name().to_owned(),
                    detail: e.to_string(),
                }
            })?;
            v.encode(&mut w);
            let trailing = capture_trailing_slice(section, payload, r.position(), options)?;
            let trailing_meta = trailing_digest(&trailing);
            out.resource_limits_state = Some((v, trailing));
            acc.record_row(section, b"singleton", w.as_slice());
            Ok(trailing_meta)
        }
        SnapshotSection::ResourceLimitsConfig => {
            let v = ResourceLimitsConfigRow::decode(&mut r).map_err(|e| {
                SnapshotError::MalformedSection {
                    section: section.section_name().to_owned(),
                    detail: e.to_string(),
                }
            })?;
            v.encode(&mut w);
            let trailing = capture_trailing_slice(section, payload, r.position(), options)?;
            let trailing_meta = trailing_digest(&trailing);
            out.resource_limits_config = Some((v, trailing));
            acc.record_row(section, b"singleton", w.as_slice());
            Ok(trailing_meta)
        }
        _ => unreachable!("non-singleton passed to decode_singleton_into"),
    }
}

fn capture_trailing_slice(
    section: SnapshotSection,
    payload: &[u8],
    consumed: usize,
    options: CompareOptions,
) -> Result<Vec<u8>, SnapshotError> {
    if consumed >= payload.len() {
        return Ok(Vec::new());
    }
    let rem = &payload[consumed..];
    if !options.allow_trailing_bytes {
        return Err(SnapshotError::MalformedSection {
            section: section.section_name().to_owned(),
            detail: format!("unexpected {} trailing bytes after decode", rem.len()),
        });
    }
    Ok(rem.to_vec())
}

fn trailing_digest(trailing: &[u8]) -> Option<(u64, [u8; 32])> {
    if trailing.is_empty() {
        None
    } else {
        let mut h = Sha256::new();
        h.update(trailing);
        Some((trailing.len() as u64, h.finalize().into()))
    }
}

enum RowEvent<'a> {
    Row {
        key: &'a [u8],
        value: &'a [u8],
    },
    CodeRow {
        key: &'a [u8],
        digest: [u8; 32],
        code_ref_count: u64,
        first_block_used: u32,
        code_bytes: &'a [u8],
    },
}

fn check_fixed_row_capacity(
    section: SnapshotSection,
    declared_rows: u64,
    remaining_bytes: u64,
    row_bytes: u64,
) -> Result<(), SnapshotError> {
    let max_rows = remaining_bytes / row_bytes;
    if declared_rows > max_rows {
        return Err(SnapshotError::MalformedSection {
            section: section.section_name().to_owned(),
            detail: format!(
                "declared {declared_rows} rows ({row_bytes}B each) exceeds section payload size {remaining_bytes}B"
            ),
        });
    }
    Ok(())
}

/// Single-source-of-truth streaming row decoder shared identically by Pass 1
/// (constant-memory hashing) and Pass 2 (targeted bucket collection).
fn stream_multi_row_section<F>(
    section: SnapshotSection,
    declared_rows: u64,
    stream: &mut SectionStream<'_, '_>,
    table_id_map: &mut Vec<(u64, u64, u64)>,
    options: CompareOptions,
    mut on_row: F,
) -> Result<Option<(u64, [u8; 32])>, SnapshotError>
where
    F: FnMut(RowEvent<'_>),
{
    let mut key_buf: Vec<u8> = Vec::with_capacity(48);
    let mut val_buf: Vec<u8> = Vec::with_capacity(256);
    let mut scratch: Vec<u8> = Vec::with_capacity(4096);
    let mut tmp: Vec<u8> = Vec::with_capacity(256);

    let prefix_ord = |key_buf: &mut Vec<u8>, ord: u64| {
        key_buf.clear();
        if !options.normalize_by_id_order {
            key_buf.extend_from_slice(&ord.to_be_bytes());
        }
    };

    match section {
        SnapshotSection::Account => {
            for ord in 0..declared_rows {
                let name = stream.read_u64("account.name")?;
                let creation_date = stream.read_u32("account.creation_date")?;
                stream.read_bytes_into(&mut scratch, "account.abi")?;

                prefix_ord(&mut key_buf, ord);
                key_buf.extend_from_slice(&name.to_le_bytes());

                val_buf.clear();
                val_buf.extend_from_slice(&creation_date.to_le_bytes());
                val_buf.extend_from_slice(&(scratch.len() as u32).to_le_bytes());
                val_buf.extend_from_slice(&scratch);

                on_row(RowEvent::Row {
                    key: &key_buf,
                    value: &val_buf,
                });
            }
        }
        SnapshotSection::AccountMetadata => {
            check_fixed_row_capacity(section, declared_rows, stream.remaining(), 86)?;
            for ord in 0..declared_rows {
                let raw = stream.read_array::<86>("account_metadata")?;
                prefix_ord(&mut key_buf, ord);
                key_buf.extend_from_slice(&raw[0..8]);
                on_row(RowEvent::Row {
                    key: &key_buf,
                    value: &raw[8..86],
                });
            }
        }
        SnapshotSection::AccountRamCorrection => {
            check_fixed_row_capacity(section, declared_rows, stream.remaining(), 16)?;
            for ord in 0..declared_rows {
                let raw = stream.read_array::<16>("account_ram_correction")?;
                prefix_ord(&mut key_buf, ord);
                key_buf.extend_from_slice(&raw[0..8]);
                on_row(RowEvent::Row {
                    key: &key_buf,
                    value: &raw[8..16],
                });
            }
        }
        SnapshotSection::BlockSummary => {
            if declared_rows > 65_536 {
                return Err(SnapshotError::MalformedSection {
                    section: section.section_name().to_owned(),
                    detail: format!(
                        "block_summary_object declared {declared_rows} rows (maximum TaPoS ring size is 65536)"
                    ),
                });
            }
            check_fixed_row_capacity(section, declared_rows, stream.remaining(), 32)?;
            for ord in 0..declared_rows {
                let block_id = stream.read_array::<32>("block_summary.block_id")?;
                // Spring indexes `block_summary_object` by chainbase id = row position
                // (`block_num & 0xffff`, controller.cpp:4725, 6006). Row position IS the
                // TaPoS consensus key — never discard position or collapse zero slots.
                prefix_ord(&mut key_buf, ord);
                key_buf.extend_from_slice(&(ord as u16).to_be_bytes());
                on_row(RowEvent::Row {
                    key: &key_buf,
                    value: &block_id,
                });
            }
        }
        SnapshotSection::Transaction => {
            check_fixed_row_capacity(section, declared_rows, stream.remaining(), 36)?;
            for ord in 0..declared_rows {
                let expiration = stream.read_array::<4>("transaction_object.expiration")?;
                let trx_id = stream.read_array::<32>("transaction_object.trx_id")?;
                prefix_ord(&mut key_buf, ord);
                key_buf.extend_from_slice(&trx_id);
                on_row(RowEvent::Row {
                    key: &key_buf,
                    value: &expiration,
                });
            }
        }
        SnapshotSection::GeneratedTransaction => {
            for ord in 0..declared_rows {
                let trx_id = stream.read_array::<32>("generated_transaction.trx_id")?;
                // sender(8) + sender_id(16) + payer(8) + delay_until(8) + expiration(8) + published(8) = 56 bytes
                let fixed = stream.read_array::<56>("generated_transaction.fixed")?;
                stream.read_bytes_into(&mut scratch, "generated_transaction.packed_trx")?;

                prefix_ord(&mut key_buf, ord);
                key_buf.extend_from_slice(&trx_id);

                val_buf.clear();
                val_buf.extend_from_slice(&fixed);
                val_buf.extend_from_slice(&(scratch.len() as u32).to_le_bytes());
                val_buf.extend_from_slice(&scratch);

                on_row(RowEvent::Row {
                    key: &key_buf,
                    value: &val_buf,
                });
            }
        }
        SnapshotSection::TableId => {
            check_fixed_row_capacity(section, declared_rows, stream.remaining(), 36)?;
            table_id_map.clear();
            let cap = usize::try_from(declared_rows).unwrap_or(0).min(4_096);
            table_id_map.reserve(cap);
            for ord in 0..declared_rows {
                let raw = stream.read_array::<36>("table_id")?;
                let code = u64::from_le_bytes([
                    raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
                ]);
                let scope = u64::from_le_bytes([
                    raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
                ]);
                let table = u64::from_le_bytes([
                    raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
                ]);
                table_id_map.push((code, scope, table));

                prefix_ord(&mut key_buf, ord);
                key_buf.extend_from_slice(&raw[0..24]);
                on_row(RowEvent::Row {
                    key: &key_buf,
                    value: &raw[24..36], // payer(8) + count(4)
                });
            }
        }
        SnapshotSection::Code => {
            for ord in 0..declared_rows {
                let code_hash = stream.read_array::<32>("code_object.code_hash")?;
                stream.read_bytes_into(&mut scratch, "code_object.code")?;
                let code_ref_count = stream.read_u64("code_object.code_ref_count")?;
                let first_block_used = stream.read_u32("code_object.first_block_used")?;
                let vm_type = stream.read_u8("code_object.vm_type")?;
                let vm_version = stream.read_u8("code_object.vm_version")?;

                prefix_ord(&mut key_buf, ord);
                key_buf.extend_from_slice(&code_hash);
                key_buf.push(vm_type);
                key_buf.push(vm_version);

                let meta_len: u64 = if options.strict_code_meta { 16 } else { 12 };
                let total_val_len = meta_len + scratch.len() as u64;
                let digest = row_digest_streaming(section, &key_buf, total_val_len, |h| {
                    h.update(code_ref_count.to_le_bytes());
                    if options.strict_code_meta {
                        h.update(first_block_used.to_le_bytes());
                    }
                    h.update((scratch.len() as u32).to_le_bytes());
                    h.update(&scratch);
                });

                on_row(RowEvent::CodeRow {
                    key: &key_buf,
                    digest,
                    code_ref_count,
                    first_block_used,
                    code_bytes: &scratch,
                });
            }
        }
        SnapshotSection::KeyValue => {
            let mut ord = 0u64;
            let mut declared_consumed = 0u64;
            while stream.remaining() > 0 {
                let tid = stream.read_i64("key_value.table_id")?;
                let count = stream.read_varuint32("key_value.chunk_count")?;
                if count == 0 {
                    return Err(SnapshotError::MalformedSection {
                        section: section.section_name().to_owned(),
                        detail: format!(
                            "empty contract chunk (count == 0) for table_id {tid} is invalid"
                        ),
                    });
                }
                declared_consumed = declared_consumed
                    .checked_add(2 + u64::from(count))
                    .ok_or_else(|| SnapshotError::MalformedSection {
                        section: section.section_name().to_owned(),
                        detail: "contract chunk row count overflow".to_owned(),
                    })?;
                if declared_consumed > declared_rows {
                    return Err(SnapshotError::MalformedSection {
                        section: section.section_name().to_owned(),
                        detail: format!(
                            "contract section framing+rows ({declared_consumed}) exceeds declared row_count ({declared_rows})"
                        ),
                    });
                }
                let (code, scope, table) = lookup_table_id(section, table_id_map, tid)?;
                for _ in 0..count {
                    let pk = stream.read_u64("key_value.primary_key")?;
                    let payer = stream.read_u64("key_value.payer")?;
                    stream.read_bytes_into(&mut scratch, "key_value.value")?;

                    prefix_ord(&mut key_buf, ord);
                    key_buf.extend_from_slice(&code.to_le_bytes());
                    key_buf.extend_from_slice(&scope.to_le_bytes());
                    key_buf.extend_from_slice(&table.to_le_bytes());
                    key_buf.extend_from_slice(&pk.to_le_bytes());

                    val_buf.clear();
                    val_buf.extend_from_slice(&payer.to_le_bytes());
                    val_buf.extend_from_slice(&(scratch.len() as u32).to_le_bytes());
                    val_buf.extend_from_slice(&scratch);

                    on_row(RowEvent::Row {
                        key: &key_buf,
                        value: &val_buf,
                    });
                    ord += 1;
                }
            }
            if declared_consumed != declared_rows {
                return Err(SnapshotError::MalformedSection {
                    section: section.section_name().to_owned(),
                    detail: format!(
                        "contract section declared {declared_rows} framing+data rows, but payload contained {declared_consumed}"
                    ),
                });
            }
        }
        SnapshotSection::Index64 => {
            stream_chunked_fixed_secondary::<16, _>(
                section,
                declared_rows,
                stream,
                table_id_map,
                options.normalize_by_id_order,
                &mut key_buf,
                &mut on_row,
            )?;
        }
        SnapshotSection::Index128 => {
            stream_chunked_fixed_secondary::<24, _>(
                section,
                declared_rows,
                stream,
                table_id_map,
                options.normalize_by_id_order,
                &mut key_buf,
                &mut on_row,
            )?;
        }
        SnapshotSection::Index256 => {
            stream_chunked_fixed_secondary::<40, _>(
                section,
                declared_rows,
                stream,
                table_id_map,
                options.normalize_by_id_order,
                &mut key_buf,
                &mut on_row,
            )?;
        }
        SnapshotSection::IndexDouble => {
            // payer(8) + raw IEEE-754 f64 bits(8) = 16 bytes (sign bit & NaN payload preserved verbatim!)
            stream_chunked_fixed_secondary::<16, _>(
                section,
                declared_rows,
                stream,
                table_id_map,
                options.normalize_by_id_order,
                &mut key_buf,
                &mut on_row,
            )?;
        }
        SnapshotSection::IndexLongDouble => {
            // payer(8) + raw IEEE-754 f128 bits(16) = 24 bytes (sign bit & NaN payload preserved verbatim!)
            stream_chunked_fixed_secondary::<24, _>(
                section,
                declared_rows,
                stream,
                table_id_map,
                options.normalize_by_id_order,
                &mut key_buf,
                &mut on_row,
            )?;
        }
        SnapshotSection::Permission => {
            for ord in 0..declared_rows {
                let parent = stream.read_u64("permission.parent")?;
                let owner = stream.read_u64("permission.owner")?;
                let name = stream.read_u64("permission.name")?;
                let last_updated = stream.read_i64("permission.last_updated")?;
                let last_used = stream.read_i64("permission.last_used")?;
                stream.read_authority_canonical_into(&mut scratch, &mut tmp)?;

                prefix_ord(&mut key_buf, ord);
                key_buf.extend_from_slice(&owner.to_le_bytes());
                key_buf.extend_from_slice(&name.to_le_bytes());

                val_buf.clear();
                val_buf.extend_from_slice(&parent.to_le_bytes());
                val_buf.extend_from_slice(&last_updated.to_le_bytes());
                val_buf.extend_from_slice(&last_used.to_le_bytes());
                val_buf.extend_from_slice(&scratch);

                on_row(RowEvent::Row {
                    key: &key_buf,
                    value: &val_buf,
                });
            }
        }
        SnapshotSection::PermissionLink => {
            check_fixed_row_capacity(section, declared_rows, stream.remaining(), 32)?;
            for ord in 0..declared_rows {
                let raw = stream.read_array::<32>("permission_link")?;
                prefix_ord(&mut key_buf, ord);
                key_buf.extend_from_slice(&raw[0..24]); // account(8) + code(8) + message_type(8)
                on_row(RowEvent::Row {
                    key: &key_buf,
                    value: &raw[24..32], // required_permission(8)
                });
            }
        }
        SnapshotSection::ResourceLimits => {
            check_fixed_row_capacity(section, declared_rows, stream.remaining(), 32)?;
            for ord in 0..declared_rows {
                let raw = stream.read_array::<32>("resource_limits")?;
                prefix_ord(&mut key_buf, ord);
                key_buf.extend_from_slice(&raw[0..8]); // owner(8)
                on_row(RowEvent::Row {
                    key: &key_buf,
                    value: &raw[8..32], // net_weight(8) + cpu_weight(8) + ram_bytes(8)
                });
            }
        }
        SnapshotSection::ResourceUsage => {
            check_fixed_row_capacity(section, declared_rows, stream.remaining(), 56)?;
            for ord in 0..declared_rows {
                let raw = stream.read_array::<56>("resource_usage")?;
                prefix_ord(&mut key_buf, ord);
                key_buf.extend_from_slice(&raw[0..8]); // owner(8)
                on_row(RowEvent::Row {
                    key: &key_buf,
                    value: &raw[8..56], // net_usage(20) + cpu_usage(20) + ram_usage(8)
                });
            }
        }
        _ => unreachable!("singleton section passed to stream_multi_row_section"),
    }

    if stream.remaining() > 0 {
        return Err(SnapshotError::MalformedSection {
            section: section.section_name().to_owned(),
            detail: format!(
                "unexpected {} unparsed bytes remaining after decoding {} declared rows",
                stream.remaining(),
                declared_rows
            ),
        });
    }
    Ok(None)
}

fn stream_chunked_fixed_secondary<const VAL_BYTES: usize, F>(
    section: SnapshotSection,
    declared_rows: u64,
    stream: &mut SectionStream<'_, '_>,
    table_id_map: &[(u64, u64, u64)],
    normalize_by_id_order: bool,
    key_buf: &mut Vec<u8>,
    on_row: &mut F,
) -> Result<(), SnapshotError>
where
    F: FnMut(RowEvent<'_>),
{
    let mut ord = 0u64;
    let mut declared_consumed = 0u64;
    while stream.remaining() > 0 {
        let tid = stream.read_i64("secondary_index.table_id")?;
        let count = stream.read_varuint32("secondary_index.chunk_count")?;
        if count == 0 {
            return Err(SnapshotError::MalformedSection {
                section: section.section_name().to_owned(),
                detail: format!("empty contract chunk (count == 0) for table_id {tid} is invalid"),
            });
        }
        declared_consumed = declared_consumed
            .checked_add(2 + u64::from(count))
            .ok_or_else(|| SnapshotError::MalformedSection {
                section: section.section_name().to_owned(),
                detail: "contract chunk row count overflow".to_owned(),
            })?;
        if declared_consumed > declared_rows {
            return Err(SnapshotError::MalformedSection {
                section: section.section_name().to_owned(),
                detail: format!(
                    "contract section framing+rows ({declared_consumed}) exceeds declared row_count ({declared_rows})"
                ),
            });
        }
        let (code, scope, table) = lookup_table_id(section, table_id_map, tid)?;
        for _ in 0..count {
            let pk = stream.read_u64("secondary_index.primary_key")?;
            let val = stream.read_array::<VAL_BYTES>("secondary_index.payer_and_key")?;
            key_buf.clear();
            if !normalize_by_id_order {
                key_buf.extend_from_slice(&ord.to_be_bytes());
            }
            key_buf.extend_from_slice(&code.to_le_bytes());
            key_buf.extend_from_slice(&scope.to_le_bytes());
            key_buf.extend_from_slice(&table.to_le_bytes());
            key_buf.extend_from_slice(&pk.to_le_bytes());

            on_row(RowEvent::Row {
                key: key_buf,
                value: &val,
            });
            ord += 1;
        }
    }
    if declared_consumed != declared_rows {
        return Err(SnapshotError::MalformedSection {
            section: section.section_name().to_owned(),
            detail: format!(
                "contract section declared {declared_rows} framing+data rows, but payload contained {declared_consumed}"
            ),
        });
    }
    Ok(())
}

fn lookup_table_id(
    section: SnapshotSection,
    table_id_map: &[(u64, u64, u64)],
    tid: i64,
) -> Result<(u64, u64, u64), SnapshotError> {
    let idx = usize::try_from(tid).map_err(|_| SnapshotError::MalformedSection {
        section: section.section_name().to_owned(),
        detail: format!("negative table_id {tid}"),
    })?;
    table_id_map
        .get(idx)
        .copied()
        .ok_or_else(|| SnapshotError::MalformedSection {
            section: section.section_name().to_owned(),
            detail: format!(
                "table_id {tid} out of bounds (table_id_object had {} entries; table_id_object must precede contract rows)",
                table_id_map.len()
            ),
        })
}

type BucketRowsMap = BTreeMap<Vec<u8>, Vec<Vec<u8>>>;

/// Pass 2 targeted collector: skips all matched sections at sequential I/O speed and
/// buffers ONLY rows landing in the selected mismatched buckets (`<= max_pinpoint_buckets/256`).
fn run_pass2_collect(
    source: SnapshotSource<'_>,
    targets: &BTreeMap<SnapshotSection, [bool; NUM_BUCKETS]>,
    options: CompareOptions,
) -> Result<BTreeMap<SnapshotSection, BucketRowsMap>, SnapshotError> {
    let need_table_id_map = targets.keys().any(|s| {
        matches!(
            s,
            SnapshotSection::KeyValue
                | SnapshotSection::Index64
                | SnapshotSection::Index128
                | SnapshotSection::Index256
                | SnapshotSection::IndexDouble
                | SnapshotSection::IndexLongDouble
        )
    });

    let mut reader = SnapshotFrameReader::open(source, false)?;
    let mut table_id_map: Vec<(u64, u64, u64)> = Vec::new();
    let mut out: BTreeMap<SnapshotSection, BucketRowsMap> = BTreeMap::new();
    for &sec in targets.keys() {
        out.insert(sec, BTreeMap::new());
    }

    let mut seen_standard: BTreeSet<SnapshotSection> = BTreeSet::new();
    seen_standard.insert(SnapshotSection::ChainSnapshotHeader);

    while let Some(frame) = reader.next_section()? {
        let mut stream = reader.section_stream(&frame);
        let Some(section) = frame.kind else {
            stream.skip_remaining()?;
            continue;
        };
        if !seen_standard.insert(section) {
            return Err(SnapshotError::MalformedSection {
                section: frame.name,
                detail: "duplicate snapshot section".to_owned(),
            });
        }

        let bucket_mask = targets.get(&section);
        let must_read_table_ids = section == SnapshotSection::TableId && need_table_id_map;

        if bucket_mask.is_none() && !must_read_table_ids {
            stream.skip_remaining()?;
            continue;
        }

        let Some(mask) = bucket_mask else {
            // Only populate table_id_map for downstream contract sections.
            stream_multi_row_section(
                section,
                frame.rows,
                &mut stream,
                &mut table_id_map,
                options,
                |_| {},
            )?;
            continue;
        };

        let map = out.entry(section).or_default();
        stream_multi_row_section(
            section,
            frame.rows,
            &mut stream,
            &mut table_id_map,
            options,
            |ev| match ev {
                RowEvent::Row { key, value } => {
                    if mask[key_bucket(key)] {
                        map.entry(key.to_vec()).or_default().push(value.to_vec());
                    }
                }
                RowEvent::CodeRow {
                    key,
                    code_ref_count,
                    first_block_used,
                    code_bytes,
                    ..
                } => {
                    if mask[key_bucket(key)] {
                        let mut encoded = Vec::with_capacity(16 + code_bytes.len());
                        encoded.extend_from_slice(&code_ref_count.to_le_bytes());
                        if options.strict_code_meta {
                            encoded.extend_from_slice(&first_block_used.to_le_bytes());
                        }
                        encoded.extend_from_slice(&(code_bytes.len() as u32).to_le_bytes());
                        encoded.extend_from_slice(code_bytes);
                        map.entry(key.to_vec()).or_default().push(encoded);
                    }
                }
            },
        )?;
    }

    // Canonicalize duplicate-key multisets deterministically.
    for rows in out.values_mut() {
        for vals in rows.values_mut() {
            if vals.len() > 1 {
                vals.sort();
            }
        }
    }

    Ok(out)
}

fn diff_bucket_maps(
    section: SnapshotSection,
    lhs: &BucketRowsMap,
    rhs: &BucketRowsMap,
    options: CompareOptions,
    out: &mut Vec<RowDiff>,
) {
    let max = options.max_diffs_per_section.max(1);
    let mut keys: BTreeSet<&[u8]> = BTreeSet::new();
    for k in lhs.keys() {
        keys.insert(k.as_slice());
    }
    for k in rhs.keys() {
        keys.insert(k.as_slice());
    }

    for k in keys {
        if out.len() >= max {
            break;
        }
        let l_vals = lhs.get(k);
        let r_vals = rhs.get(k);
        let key_str = format_logical_key(section, k, options.normalize_by_id_order);

        match (l_vals, r_vals) {
            (Some(lv), None) => {
                out.push(RowDiff {
                    kind: RowDiffKind::OnlyInLhs,
                    logical_key: key_str,
                    detail: format!("present only in LHS ({} row(s))", lv.len()),
                    first_diff_byte_offset: None,
                });
            }
            (None, Some(rv)) => {
                out.push(RowDiff {
                    kind: RowDiffKind::OnlyInRhs,
                    logical_key: key_str,
                    detail: format!("present only in RHS ({} row(s))", rv.len()),
                    first_diff_byte_offset: None,
                });
            }
            (Some(lv), Some(rv)) => {
                if lv == rv {
                    continue;
                }
                if lv.len() != rv.len() {
                    out.push(RowDiff {
                        kind: RowDiffKind::DuplicateKeyCountMismatch,
                        logical_key: key_str,
                        detail: format!(
                            "duplicate logical key multiplicity mismatch: lhs={} vs rhs={}",
                            lv.len(),
                            rv.len()
                        ),
                        first_diff_byte_offset: None,
                    });
                } else {
                    for (a, b) in lv.iter().zip(rv.iter()) {
                        if a != b {
                            let offset = first_diff_offset(a, b);
                            let detail = describe_row_value_diff(
                                section,
                                a,
                                b,
                                offset,
                                options.strict_code_meta,
                            );
                            out.push(RowDiff {
                                kind: RowDiffKind::ValueMismatch,
                                logical_key: key_str,
                                detail,
                                first_diff_byte_offset: offset,
                            });
                            break;
                        }
                    }
                }
            }
            (None, None) => {}
        }
    }
}

fn describe_row_value_diff(
    section: SnapshotSection,
    lhs: &[u8],
    rhs: &[u8],
    offset: Option<usize>,
    strict_code_meta: bool,
) -> String {
    let off = offset.unwrap_or(0);
    match section {
        SnapshotSection::Permission if lhs.len() >= 24 && rhs.len() >= 24 => {
            if lhs[0..8] != rhs[0..8] {
                let lp = read_u64_le(&lhs[0..8]);
                let rp = read_u64_le(&rhs[0..8]);
                format!(
                    "parent differs: lhs={} vs rhs={}",
                    format_name(lp),
                    format_name(rp)
                )
            } else if lhs[8..16] != rhs[8..16] {
                let l = read_i64_le(&lhs[8..16]);
                let r = read_i64_le(&rhs[8..16]);
                format!("last_updated differs: lhs={l} vs rhs={r}")
            } else if lhs[16..24] != rhs[16..24] {
                let l = read_i64_le(&lhs[16..24]);
                let r = read_i64_le(&rhs[16..24]);
                format!("last_used (permission_usage_object) differs: lhs={l} vs rhs={r}")
            } else {
                format!(
                    "authority differs at canonical byte offset {off} (lhs_len={} vs rhs_len={})",
                    lhs.len(),
                    rhs.len()
                )
            }
        }
        SnapshotSection::TableId if lhs.len() == 12 && rhs.len() == 12 => {
            if lhs[0..8] != rhs[0..8] {
                format!(
                    "payer differs: lhs={} vs rhs={}",
                    format_name(read_u64_le(&lhs[0..8])),
                    format_name(read_u64_le(&rhs[0..8]))
                )
            } else {
                let lc = read_u32_le(&lhs[8..12]);
                let rc = read_u32_le(&rhs[8..12]);
                format!("count differs: lhs={lc} vs rhs={rc}")
            }
        }
        SnapshotSection::Code => {
            let meta_end = if strict_code_meta { 16 } else { 12 };
            if lhs.len() >= meta_end && rhs.len() >= meta_end {
                if lhs[0..8] != rhs[0..8] {
                    format!(
                        "code_ref_count differs: lhs={} vs rhs={}",
                        read_u64_le(&lhs[0..8]),
                        read_u64_le(&rhs[0..8])
                    )
                } else if strict_code_meta && lhs[8..12] != rhs[8..12] {
                    format!(
                        "first_block_used differs: lhs={} vs rhs={}",
                        read_u32_le(&lhs[8..12]),
                        read_u32_le(&rhs[8..12])
                    )
                } else {
                    let wasm_off = off.saturating_sub(meta_end);
                    format!(
                        "WASM bytecode differs at byte offset {wasm_off} (lhs_code_len={} vs rhs_code_len={})",
                        lhs.len().saturating_sub(meta_end),
                        rhs.len().saturating_sub(meta_end)
                    )
                }
            } else {
                format!("code row differs at byte offset {off}")
            }
        }
        SnapshotSection::IndexDouble if lhs.len() == 16 && rhs.len() == 16 => {
            if lhs[0..8] != rhs[0..8] {
                format!(
                    "payer differs: lhs={} vs rhs={}",
                    format_name(read_u64_le(&lhs[0..8])),
                    format_name(read_u64_le(&rhs[0..8]))
                )
            } else {
                let lb = read_u64_le(&lhs[8..16]);
                let rb = read_u64_le(&rhs[8..16]);
                format!(
                    "secondary_key_bits (IEEE-754 f64) differs: lhs=0x{lb:016x} vs rhs=0x{rb:016x}"
                )
            }
        }
        SnapshotSection::IndexLongDouble if lhs.len() == 24 && rhs.len() == 24 => {
            if lhs[0..8] != rhs[0..8] {
                format!(
                    "payer differs: lhs={} vs rhs={}",
                    format_name(read_u64_le(&lhs[0..8])),
                    format_name(read_u64_le(&rhs[0..8]))
                )
            } else {
                format!(
                    "secondary_key_bits (IEEE-754 f128) differs: lhs=0x{} vs rhs=0x{}",
                    hex::encode(&lhs[8..24]),
                    hex::encode(&rhs[8..24])
                )
            }
        }
        SnapshotSection::AccountRamCorrection if lhs.len() == 8 && rhs.len() == 8 => {
            format!(
                "ram_correction differs: lhs={} vs rhs={}",
                read_u64_le(lhs),
                read_u64_le(rhs)
            )
        }
        SnapshotSection::Transaction if lhs.len() == 4 && rhs.len() == 4 => {
            format!(
                "expiration differs: lhs={} vs rhs={}",
                read_u32_le(lhs),
                read_u32_le(rhs)
            )
        }
        SnapshotSection::BlockSummary if lhs.len() == 32 && rhs.len() == 32 => {
            format!(
                "block_id differs at byte {off}: lhs={} vs rhs={}",
                hex::encode(lhs),
                hex::encode(rhs)
            )
        }
        SnapshotSection::KeyValue if lhs.len() >= 12 && rhs.len() >= 12 => {
            if lhs[0..8] != rhs[0..8] {
                format!(
                    "payer differs: lhs={} vs rhs={}",
                    format_name(read_u64_le(&lhs[0..8])),
                    format_name(read_u64_le(&rhs[0..8]))
                )
            } else {
                let val_off = off.saturating_sub(12);
                format!(
                    "value differs at byte offset {val_off} (lhs_len={} vs rhs_len={})",
                    lhs.len() - 12,
                    rhs.len() - 12
                )
            }
        }
        _ => format!(
            "canonical value differs at byte offset {off} (lhs_len={} vs rhs_len={})",
            lhs.len(),
            rhs.len()
        ),
    }
}

fn diff_singleton_section(
    section: SnapshotSection,
    lhs: &SingletonPayloads,
    rhs: &SingletonPayloads,
    la: &SectionAccumulator,
    ra: &SectionAccumulator,
) -> SectionDiff {
    let mut row_diffs = Vec::new();
    let trailing_mismatch = la.trailing_bytes_differ(ra);

    let (field_msg, trailing_pair) = match section {
        SnapshotSection::BlockState => {
            if let (Some((l, lt)), Some((r, rt))) = (&lhs.block_state, &rhs.block_state) {
                (
                    diff_block_state_field(l, r),
                    Some((lt.as_slice(), rt.as_slice())),
                )
            } else {
                (Some("block_state missing".to_owned()), None)
            }
        }
        SnapshotSection::GlobalProperty => {
            if let (Some((l, lv, lt)), Some((r, rv, rt))) =
                (&lhs.global_property, &rhs.global_property)
            {
                let field_diff = diff_global_property_field(l, r).or_else(|| {
                    (lv != rv)
                        .then(|| format!("ultra_veto_enabled differs: lhs={lv:?} vs rhs={rv:?}"))
                });
                (field_diff, Some((lt.as_slice(), rt.as_slice())))
            } else {
                (Some("global_property missing".to_owned()), None)
            }
        }
        SnapshotSection::ProtocolState => {
            if let (Some((l, lt)), Some((r, rt))) = (&lhs.protocol_state, &rhs.protocol_state) {
                (
                    diff_protocol_state_field(l, r),
                    Some((lt.as_slice(), rt.as_slice())),
                )
            } else {
                (Some("protocol_state missing".to_owned()), None)
            }
        }
        SnapshotSection::DynamicGlobalProperty => {
            if let (Some((l, lt)), Some((r, rt))) =
                (&lhs.dynamic_global_property, &rhs.dynamic_global_property)
            {
                let msg = (l != r).then(|| {
                    format!(
                        "global_action_sequence differs: lhs={} vs rhs={}",
                        l.global_action_sequence, r.global_action_sequence
                    )
                });
                (msg, Some((lt.as_slice(), rt.as_slice())))
            } else {
                (Some("dynamic_global_property missing".to_owned()), None)
            }
        }
        SnapshotSection::ResourceLimitsState => {
            if let (Some((l, lt)), Some((r, rt))) =
                (&lhs.resource_limits_state, &rhs.resource_limits_state)
            {
                (
                    diff_resource_limits_state_field(l, r),
                    Some((lt.as_slice(), rt.as_slice())),
                )
            } else {
                (Some("resource_limits_state missing".to_owned()), None)
            }
        }
        SnapshotSection::ResourceLimitsConfig => {
            if let (Some((l, lt)), Some((r, rt))) =
                (&lhs.resource_limits_config, &rhs.resource_limits_config)
            {
                (
                    diff_resource_limits_config_field(l, r),
                    Some((lt.as_slice(), rt.as_slice())),
                )
            } else {
                (Some("resource_limits_config missing".to_owned()), None)
            }
        }
        _ => (Some("singleton mismatch".to_owned()), None),
    };

    if let Some(detail) = field_msg {
        row_diffs.push(RowDiff {
            kind: RowDiffKind::ValueMismatch,
            logical_key: "singleton".to_owned(),
            detail,
            first_diff_byte_offset: None,
        });
    }

    if trailing_mismatch {
        let (off, detail) = if let Some((lt, rt)) = trailing_pair {
            let off = first_diff_offset(lt, rt);
            (
                off,
                format!(
                    "trailing extension bytes differ at offset {:?}: lhs=0x{} ({}B) vs rhs=0x{} ({}B)",
                    off,
                    hex::encode(lt),
                    lt.len(),
                    hex::encode(rt),
                    rt.len()
                ),
            )
        } else {
            (
                None,
                format!(
                    "trailing extension bytes differ: lhs={}B vs rhs={}B",
                    la.trailing_bytes_len, ra.trailing_bytes_len
                ),
            )
        };
        row_diffs.push(RowDiff {
            kind: RowDiffKind::TrailingBytesMismatch,
            logical_key: "<trailing-extension-bytes>".to_owned(),
            detail,
            first_diff_byte_offset: off,
        });
    }

    let first_mismatch = row_diffs.first().map_or_else(
        || "singleton value mismatch".to_owned(),
        |d| format!("{}: {}", d.logical_key, d.detail),
    );

    SectionDiff {
        section,
        expected_rows: la.row_count,
        actual_rows: ra.row_count,
        first_mismatch,
        row_diffs,
        trailing_bytes_mismatch: trailing_mismatch,
    }
}

fn diff_block_state_field(l: &BlockStateDataV8, r: &BlockStateDataV8) -> Option<String> {
    if l == r {
        return None;
    }
    if l.legacy != r.legacy {
        return Some(format!(
            "legacy block_header_state_legacy_v3 differs (lhs_present={}, rhs_present={})",
            l.legacy.is_some(),
            r.legacy.is_some()
        ));
    }
    match (&l.savanna, &r.savanna) {
        (Some(ls), Some(rs)) => {
            if ls.block_id != rs.block_id {
                Some(format!(
                    "savanna.block_id differs: lhs={} vs rhs={}",
                    hex::encode(ls.block_id),
                    hex::encode(rs.block_id)
                ))
            } else if ls.header != rs.header {
                Some("savanna.header differs".to_owned())
            } else if ls.activated_protocol_features != rs.activated_protocol_features {
                Some("savanna.activated_protocol_features differs".to_owned())
            } else if ls.core != rs.core {
                Some("savanna.core (finality_core) differs".to_owned())
            } else if ls.active_finalizer_policy != rs.active_finalizer_policy {
                Some("savanna.active_finalizer_policy differs".to_owned())
            } else if ls.active_proposer_policy != rs.active_proposer_policy {
                Some("savanna.active_proposer_policy differs".to_owned())
            } else if ls.latest_proposed_proposer_policy != rs.latest_proposed_proposer_policy {
                Some("savanna.latest_proposed_proposer_policy differs".to_owned())
            } else if ls.latest_pending_proposer_policy != rs.latest_pending_proposer_policy {
                Some("savanna.latest_pending_proposer_policy differs".to_owned())
            } else if ls.proposed_finalizer_policies != rs.proposed_finalizer_policies {
                Some("savanna.proposed_finalizer_policies differs".to_owned())
            } else if ls.pending_finalizer_policy != rs.pending_finalizer_policy {
                Some("savanna.pending_finalizer_policy differs".to_owned())
            } else if ls.latest_qc_claim_block_active_finalizer_policy
                != rs.latest_qc_claim_block_active_finalizer_policy
            {
                Some("savanna.latest_qc_claim_block_active_finalizer_policy differs".to_owned())
            } else if ls.finalizer_policy_generation != rs.finalizer_policy_generation {
                Some(format!(
                    "savanna.finalizer_policy_generation differs: lhs={} vs rhs={}",
                    ls.finalizer_policy_generation, rs.finalizer_policy_generation
                ))
            } else if ls.last_pending_finalizer_policy_digest
                != rs.last_pending_finalizer_policy_digest
            {
                Some("savanna.last_pending_finalizer_policy_digest differs".to_owned())
            } else if ls.last_pending_finalizer_policy_start_timestamp
                != rs.last_pending_finalizer_policy_start_timestamp
            {
                Some("savanna.last_pending_finalizer_policy_start_timestamp differs".to_owned())
            } else {
                Some("savanna.valid (validation_tree/mroots) differs".to_owned())
            }
        }
        (ls, rs) => Some(format!(
            "savanna presence differs (lhs={}, rhs={})",
            ls.is_some(),
            rs.is_some()
        )),
    }
}

fn diff_global_property_field(l: &GlobalPropertyRow, r: &GlobalPropertyRow) -> Option<String> {
    if l == r {
        return None;
    }
    if l.proposed_schedule_block_num != r.proposed_schedule_block_num {
        Some(format!(
            "proposed_schedule_block_num differs: lhs={:?} vs rhs={:?}",
            l.proposed_schedule_block_num, r.proposed_schedule_block_num
        ))
    } else if l.proposed_schedule != r.proposed_schedule {
        Some("proposed_schedule differs".to_owned())
    } else if l.configuration != r.configuration {
        Some("configuration (chain_config) differs".to_owned())
    } else if l.chain_id != r.chain_id {
        Some(format!(
            "chain_id differs: lhs={} vs rhs={}",
            hex::encode(l.chain_id),
            hex::encode(r.chain_id)
        ))
    } else {
        Some("wasm_configuration differs".to_owned())
    }
}

fn diff_protocol_state_field(l: &ProtocolStateRow, r: &ProtocolStateRow) -> Option<String> {
    if l == r {
        return None;
    }
    if l.activated_protocol_features != r.activated_protocol_features {
        Some(format!(
            "activated_protocol_features differs (lhs_len={} vs rhs_len={})",
            l.activated_protocol_features.len(),
            r.activated_protocol_features.len()
        ))
    } else if l.preactivated_protocol_features != r.preactivated_protocol_features {
        Some("preactivated_protocol_features differs".to_owned())
    } else if l.whitelisted_intrinsics != r.whitelisted_intrinsics {
        Some("whitelisted_intrinsics differs".to_owned())
    } else {
        Some(format!(
            "num_supported_key_types differs: lhs={} vs rhs={}",
            l.num_supported_key_types, r.num_supported_key_types
        ))
    }
}

fn diff_resource_limits_state_field(
    l: &ResourceLimitsStateRow,
    r: &ResourceLimitsStateRow,
) -> Option<String> {
    if l == r {
        return None;
    }
    if l.average_block_net_usage != r.average_block_net_usage {
        Some("average_block_net_usage differs".to_owned())
    } else if l.average_block_cpu_usage != r.average_block_cpu_usage {
        Some("average_block_cpu_usage differs".to_owned())
    } else if l.pending_net_usage != r.pending_net_usage {
        Some(format!(
            "pending_net_usage differs: lhs={} vs rhs={}",
            l.pending_net_usage, r.pending_net_usage
        ))
    } else if l.pending_cpu_usage != r.pending_cpu_usage {
        Some(format!(
            "pending_cpu_usage differs: lhs={} vs rhs={}",
            l.pending_cpu_usage, r.pending_cpu_usage
        ))
    } else if l.total_net_weight != r.total_net_weight {
        Some(format!(
            "total_net_weight differs: lhs={} vs rhs={}",
            l.total_net_weight, r.total_net_weight
        ))
    } else if l.total_cpu_weight != r.total_cpu_weight {
        Some(format!(
            "total_cpu_weight differs: lhs={} vs rhs={}",
            l.total_cpu_weight, r.total_cpu_weight
        ))
    } else if l.total_ram_bytes != r.total_ram_bytes {
        Some(format!(
            "total_ram_bytes differs: lhs={} vs rhs={}",
            l.total_ram_bytes, r.total_ram_bytes
        ))
    } else if l.virtual_net_limit != r.virtual_net_limit {
        Some(format!(
            "virtual_net_limit differs: lhs={} vs rhs={}",
            l.virtual_net_limit, r.virtual_net_limit
        ))
    } else {
        Some(format!(
            "virtual_cpu_limit differs: lhs={} vs rhs={}",
            l.virtual_cpu_limit, r.virtual_cpu_limit
        ))
    }
}

fn diff_resource_limits_config_field(
    l: &ResourceLimitsConfigRow,
    r: &ResourceLimitsConfigRow,
) -> Option<String> {
    if l == r {
        return None;
    }
    if l.cpu_limit_parameters != r.cpu_limit_parameters {
        Some("cpu_limit_parameters differs".to_owned())
    } else if l.net_limit_parameters != r.net_limit_parameters {
        Some("net_limit_parameters differs".to_owned())
    } else if l.account_cpu_usage_average_window != r.account_cpu_usage_average_window {
        Some(format!(
            "account_cpu_usage_average_window differs: lhs={} vs rhs={}",
            l.account_cpu_usage_average_window, r.account_cpu_usage_average_window
        ))
    } else {
        Some(format!(
            "account_net_usage_average_window differs: lhs={} vs rhs={}",
            l.account_net_usage_average_window, r.account_net_usage_average_window
        ))
    }
}

fn compare_unknown_sections(
    lhs: &[UnknownSectionSummary],
    rhs: &[UnknownSectionSummary],
) -> Vec<UnknownSectionDiff> {
    let l_map: BTreeMap<&str, &UnknownSectionSummary> =
        lhs.iter().map(|u| (u.name.as_str(), u)).collect();
    let r_map: BTreeMap<&str, &UnknownSectionSummary> =
        rhs.iter().map(|u| (u.name.as_str(), u)).collect();

    let mut names: BTreeSet<&str> = BTreeSet::new();
    names.extend(l_map.keys().copied());
    names.extend(r_map.keys().copied());

    let mut out = Vec::new();
    for name in names {
        match (l_map.get(name), r_map.get(name)) {
            (Some(l), None) => out.push(UnknownSectionDiff {
                name: name.to_owned(),
                lhs_rows: Some(l.rows),
                rhs_rows: None,
                lhs_payload_len: Some(l.payload_len),
                rhs_payload_len: None,
                detail: format!(
                    "unknown section present only in LHS (rows={}, bytes={}, sha256={})",
                    l.rows, l.payload_len, l.sha256
                ),
            }),
            (None, Some(r)) => out.push(UnknownSectionDiff {
                name: name.to_owned(),
                lhs_rows: None,
                rhs_rows: Some(r.rows),
                lhs_payload_len: None,
                rhs_payload_len: Some(r.payload_len),
                detail: format!(
                    "unknown section present only in RHS (rows={}, bytes={}, sha256={})",
                    r.rows, r.payload_len, r.sha256
                ),
            }),
            (Some(l), Some(r)) => {
                if l.rows != r.rows || l.payload_len != r.payload_len || l.sha256 != r.sha256 {
                    out.push(UnknownSectionDiff {
                        name: name.to_owned(),
                        lhs_rows: Some(l.rows),
                        rhs_rows: Some(r.rows),
                        lhs_payload_len: Some(l.payload_len),
                        rhs_payload_len: Some(r.payload_len),
                        detail: format!(
                            "unknown section content differs: lhs(rows={}, bytes={}, sha256={}) vs rhs(rows={}, bytes={}, sha256={})",
                            l.rows, l.payload_len, l.sha256, r.rows, r.payload_len, r.sha256
                        ),
                    });
                }
            }
            (None, None) => {}
        }
    }
    out
}

fn read_u32_le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn read_u64_le(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

fn read_i64_le(b: &[u8]) -> i64 {
    i64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}
