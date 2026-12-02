//! Phase 0 Spike 1: Deployed WASM Bytecode Census CLI.
//!
//! Streams deployed `code_object` entries from a Spring v8 portable snapshot
//! (`.bin`, `.gz`, `.zst`, passed strictly via `--snapshot <PATH>`) or standalone
//! `.wasm` file(s) (`--wasm` / `--wasm-dir`) and emits a structured JSON
//! [`CensusReport`] covering:
//! - Execution-time parser relaxations & strict MVP vs. `mutable-global` validation (Q8)
//! - Floating-point opcode density across all 4 categories + 128-bit SoftFloat builtins (Q5)
//! - `memory.grow` static non-negative / static negative / dynamic operand analysis
//! - Observed `wasm_config` maximums and non-standard `env.*` host imports

mod analyzer;
mod intrinsics;
mod relaxations;

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::Instant;

use antelope_snapshot::{SnapshotSection as ExpectedSection, SnapshotVersion as ExpectedVersion};
use anyhow::{Context, Result, bail};
use clap::Parser;
use hyperion_snapshot::reader::decode_section_payload;
use hyperion_snapshot::{SectionData, SnapshotError, SnapshotSection, SnapshotStream, WasmConfig};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use analyzer::{
    CensusAccumulator, FloatContractRank, FloatOpcodeDensity, HostImportAudit, MemoryGrowSite,
    MemoryGrowStats, ModuleInput, NonStandardImportSample, ParserRelaxationCounts,
    ValidationFailureSample, WasmConfigObservedMax,
};
use intrinsics::is_spring_standard_intrinsic;

/// Phase 0 Spike 1: Audit deployed Antelope WASM contracts from a Spring v8 portable snapshot.
#[derive(Debug, Parser)]
#[command(
    name = "bytecode-census",
    about = "Phase 0 Spike 1: Antelope WASM bytecode census"
)]
pub struct Cli {
    /// Path to a Spring v8 portable snapshot file (`.bin`, `.gz`, `.zst`).
    #[arg(long, value_name = "PATH")]
    pub snapshot: Option<PathBuf>,

    /// Path to a single standalone `.wasm` module to analyze.
    #[arg(long, value_name = "WASM_PATH")]
    pub wasm: Option<PathBuf>,

    /// Path to a directory of standalone `.wasm` files to analyze.
    #[arg(long, value_name = "DIR_PATH")]
    pub wasm_dir: Option<PathBuf>,

    /// Optional output path for the JSON census report (defaults to stdout).
    #[arg(long, value_name = "JSON_PATH")]
    pub output: Option<PathBuf>,

    /// Stop streaming the snapshot immediately after finishing `eosio::chain::code_object`.
    #[arg(long)]
    pub stop_after_code: bool,

    /// Emit an empty scaffold schema JSON without reading any input file.
    #[arg(long)]
    pub print_schema: bool,
}

/// Metadata extracted from a scanned Spring v8 portable snapshot.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotMetadata {
    /// Base filename of the snapshot (no directory path).
    pub filename: String,
    /// Compressed or raw file size in bytes.
    pub file_bytes: u64,
    /// Lowercase hex SHA-256 of the input snapshot file.
    pub file_sha256: String,
    /// Verified snapshot header version (`8` for Spring v8).
    pub snapshot_version: u32,
    /// Head block number decoded from `eosio::chain::block_state`, if present.
    pub block_num: Option<u32>,
    /// Consensus mode decoded from `eosio::chain::block_state` (`savanna`, `legacy`, `transition`).
    pub consensus_mode: Option<String>,
    /// Hex-encoded chain ID decoded from `eosio::chain::global_property_object`, if present.
    pub chain_id: Option<String>,
    /// Active on-chain `wasm_config` decoded from `eosio::chain::global_property_object`, if present.
    pub onchain_wasm_config: Option<WasmConfig>,
    /// Number of whitelisted intrinsics recorded in `protocol_state_object`.
    pub onchain_whitelisted_intrinsics_count: Option<u64>,
    /// Any on-chain whitelisted intrinsics outside Spring's 197 standard `env.*` list.
    pub onchain_non_standard_whitelisted_intrinsics: Vec<String>,
    /// Non-fatal section decoding warnings (e.g., chain-specific fork layout diffs in non-code sections).
    pub warnings: Vec<String>,
    /// Section inventory observed while streaming (`name`, `rows`, `payload_len`).
    pub sections_seen: Vec<SectionInventoryRow>,
}

/// Summary of a single section encountered in a snapshot stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectionInventoryRow {
    /// Raw section name from snapshot frame.
    pub name: String,
    /// Whether `hyperion-snapshot` recognized it as one of the 25 standard Spring v8 sections.
    pub recognized: bool,
    /// Declared row count.
    pub rows: u64,
    /// Raw payload size in bytes.
    pub payload_len: u64,
}

/// Top-level JSON report produced by Spike 1 (`bytecode-census`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CensusReport {
    /// Schema format version.
    pub schema_version: u32,
    /// Required Spring snapshot format version (`8`; v7 is rejected).
    pub expected_snapshot_version: u32,
    /// Snapshot section scanned (`eosio::chain::code_object`).
    pub target_section: String,
    /// Snapshot metadata (populated in `--snapshot` mode).
    pub snapshot_metadata: Option<SnapshotMetadata>,
    /// Total `code_object` rows (or `.wasm` files) inspected.
    pub total_contracts: u64,
    /// Unique `code_hash` modules inspected.
    pub unique_code_hashes: u64,
    /// Sum of `code_ref_count` across all scanned `code_object` rows.
    pub total_code_ref_count: u64,
    /// Histogram of `(vm_type,vm_version)` across scanned contracts.
    pub vm_type_version_histogram: BTreeMap<String, u64>,
    /// Number of modules that failed `wasmparser` body parsing even after relaxation normalization.
    pub parse_errors: u64,
    /// Counts of the 3 execution-time parser relaxations (+ legacy trailing-code audit & MVP check).
    pub parser_relaxations: ParserRelaxationCounts,
    /// Contracts exporting at least one mutable global (`forbid_export_mutable_globals = false`).
    pub exported_mutable_globals: u64,
    /// Up to 20 sample contracts exporting mutable globals.
    pub exported_mutable_global_samples: Vec<String>,
    /// Aggregate float opcode density statistics & top-15 rankings.
    pub float_opcode_density: FloatOpcodeDensity,
    /// `memory.grow` static/dynamic/negative breakdown & context samples.
    pub memory_grow: MemoryGrowStats,
    /// Maximum observed metrics across deployed contracts compared against `wasm_config`.
    pub wasm_config_observed_max: WasmConfigObservedMax,
    /// Host function import audit against Spring's 197 standard `env.*` intrinsics.
    pub host_imports: HostImportAudit,
    /// Wall-clock scan duration in milliseconds.
    pub elapsed_ms: u64,
    /// Completion status label.
    pub status: String,
}

impl CensusReport {
    /// Constructs an empty schema report.
    #[must_use]
    pub fn scaffold_empty() -> Self {
        Self {
            schema_version: 2,
            expected_snapshot_version: ExpectedVersion::V8.as_u32(),
            target_section: ExpectedSection::Code.section_name().to_owned(),
            snapshot_metadata: None,
            total_contracts: 0,
            unique_code_hashes: 0,
            total_code_ref_count: 0,
            vm_type_version_histogram: BTreeMap::new(),
            parse_errors: 0,
            parser_relaxations: ParserRelaxationCounts::default(),
            exported_mutable_globals: 0,
            exported_mutable_global_samples: Vec::new(),
            float_opcode_density: FloatOpcodeDensity::default(),
            memory_grow: MemoryGrowStats::default(),
            wasm_config_observed_max: WasmConfigObservedMax::default(),
            host_imports: HostImportAudit::default(),
            elapsed_ms: 0,
            status: "empty_schema".to_owned(),
        }
    }

    fn from_accumulator(
        mut acc: CensusAccumulator,
        snapshot_metadata: Option<SnapshotMetadata>,
        elapsed_ms: u64,
        status: &str,
    ) -> Self {
        acc.finalize();
        Self {
            schema_version: 2,
            expected_snapshot_version: ExpectedVersion::V8.as_u32(),
            target_section: ExpectedSection::Code.section_name().to_owned(),
            snapshot_metadata,
            total_contracts: acc.total_contracts,
            unique_code_hashes: acc.unique_code_hashes.len() as u64,
            total_code_ref_count: acc.total_code_ref_count,
            vm_type_version_histogram: acc.vm_type_version_histogram,
            parse_errors: acc.parse_errors,
            parser_relaxations: acc.parser_relaxations,
            exported_mutable_globals: acc.exported_mutable_globals,
            exported_mutable_global_samples: acc.exported_mutable_global_samples,
            float_opcode_density: acc.float_opcode_density,
            memory_grow: acc.memory_grow,
            wasm_config_observed_max: acc.wasm_config_observed_max,
            host_imports: acc.host_imports,
            elapsed_ms,
            status: status.to_owned(),
        }
    }
}

/// Decodes an Antelope 64-bit base32 account name into its canonical ASCII representation.
fn decode_antelope_name(raw: u64) -> String {
    const CHARMAP: &[u8; 32] = b".12345abcdefghijklmnopqrstuvwxyz";
    let mut chars = [b'.'; 13];
    let mut tmp = raw;
    for i in 0..=12 {
        let idx = if i == 0 {
            (tmp & 0x0f) as usize
        } else {
            (tmp & 0x1f) as usize
        };
        chars[12 - i] = CHARMAP[idx];
        tmp >>= if i == 0 { 4 } else { 5 };
    }
    let mut end = 13;
    while end > 0 && chars[end - 1] == b'.' {
        end -= 1;
    }
    String::from_utf8_lossy(&chars[..end]).into_owned()
}

fn hash_file_sha256(path: &Path) -> Result<(u64, String)> {
    let file = File::open(path)
        .with_context(|| format!("failed to open file for SHA-256: {}", path.display()))?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader
            .read(&mut buf)
            .with_context(|| format!("failed reading file for SHA-256: {}", path.display()))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        hasher.update(&buf[..n]);
    }
    Ok((total, hex::encode(hasher.finalize())))
}

/// Scans a Spring v8 portable snapshot file (`.bin`, `.gz`, or `.zst`) using `hyperion-snapshot`.
pub fn scan_snapshot(path: &Path, stop_after_code: bool) -> Result<CensusReport> {
    let started = Instant::now();
    let (file_bytes, file_sha256) = hash_file_sha256(path)?;
    let filename = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("snapshot")
        .to_owned();

    let mut stream = match SnapshotStream::open_path(path) {
        Ok(s) => s,
        Err(SnapshotError::UnsupportedVersion { found, reason }) => {
            bail!(
                "snapshot '{filename}' (bytes={file_bytes}, sha256={file_sha256}) has unsupported snapshot header version {found} ({reason}); Spring v8 is required"
            );
        }
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "failed to open Spring v8 snapshot '{filename}' (bytes={file_bytes}, sha256={file_sha256})"
                )
            });
        }
    };

    let mut meta = SnapshotMetadata {
        filename,
        file_bytes,
        file_sha256,
        snapshot_version: ExpectedVersion::V8.as_u32(),
        ..SnapshotMetadata::default()
    };

    let mut code_accounts: HashMap<([u8; 32], u8, u8), Vec<String>> = HashMap::new();
    let mut acc = CensusAccumulator::default();

    while let Some(header) = stream
        .next_section_header()
        .context("failed reading next snapshot section header")?
    {
        meta.sections_seen.push(SectionInventoryRow {
            name: header.name.clone(),
            recognized: header.kind.is_some(),
            rows: header.rows,
            payload_len: header.payload_len,
        });

        match header.kind {
            Some(SnapshotSection::BlockState) => {
                let raw = stream.read_section_bytes(&header)?;
                match decode_section_payload(&header, &raw) {
                    Ok(SectionData::BlockState(bs)) => {
                        meta.block_num = bs.block_num();
                        meta.consensus_mode = Some(match (&bs.savanna, &bs.legacy) {
                            (Some(_), Some(_)) => "transition".to_owned(),
                            (Some(_), None) => "savanna".to_owned(),
                            (None, Some(_)) => "legacy".to_owned(),
                            (None, None) => "empty".to_owned(),
                        });
                    }
                    Ok(_) => {}
                    Err(err) => {
                        meta.warnings
                            .push(format!("block_state decode warning (non-fatal): {err}"));
                    }
                }
            }
            Some(SnapshotSection::AccountMetadata) => {
                let raw = stream.read_section_bytes(&header)?;
                match decode_section_payload(&header, &raw) {
                    Ok(SectionData::AccountMetadata(rows)) => {
                        for row in rows {
                            if row.code_hash != [0u8; 32] {
                                let acct = decode_antelope_name(row.name);
                                let entry = code_accounts
                                    .entry((row.code_hash, row.vm_type, row.vm_version))
                                    .or_default();
                                if entry.len() < 10 {
                                    entry.push(acct);
                                }
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        meta.warnings.push(format!(
                            "account_metadata_object decode warning (non-fatal): {err}"
                        ));
                    }
                }
            }
            Some(SnapshotSection::GlobalProperty) => {
                let raw = stream.read_section_bytes(&header)?;
                match decode_section_payload(&header, &raw) {
                    Ok(SectionData::GlobalProperty(gp)) => {
                        meta.chain_id = Some(hex::encode(gp.chain_id));
                        meta.onchain_wasm_config = Some(gp.wasm_configuration);
                    }
                    Ok(_) => {}
                    Err(err) => {
                        meta.warnings.push(format!(
                            "global_property_object decode warning (non-fatal): {err}"
                        ));
                    }
                }
            }
            Some(SnapshotSection::ProtocolState) => {
                let raw = stream.read_section_bytes(&header)?;
                match decode_section_payload(&header, &raw) {
                    Ok(SectionData::ProtocolState(ps)) => {
                        meta.onchain_whitelisted_intrinsics_count =
                            Some(ps.whitelisted_intrinsics.len() as u64);
                        let mut non_std: Vec<String> = ps
                            .whitelisted_intrinsics
                            .into_iter()
                            .filter(|name| !is_spring_standard_intrinsic("env", name))
                            .collect();
                        non_std.sort();
                        meta.onchain_non_standard_whitelisted_intrinsics = non_std;
                    }
                    Ok(_) => {}
                    Err(err) => {
                        meta.warnings.push(format!(
                            "protocol_state_object decode warning (non-fatal): {err}"
                        ));
                    }
                }
            }
            Some(SnapshotSection::Code) => {
                let raw = stream.read_section_bytes(&header)?;
                match decode_section_payload(&header, &raw) {
                    Ok(SectionData::Code(rows)) => {
                        for row in rows {
                            let accounts = code_accounts
                                .get(&(row.code_hash, row.vm_type, row.vm_version))
                                .cloned()
                                .unwrap_or_default();
                            acc.analyze_module(&ModuleInput {
                                code_hash: hex::encode(row.code_hash),
                                accounts,
                                code_ref_count: row.code_ref_count,
                                first_block_used: row.first_block_used,
                                vm_type: row.vm_type,
                                vm_version: row.vm_version,
                                wasm: &row.code,
                            });
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        return Err(err).context("failed to decode eosio::chain::code_object");
                    }
                }
                if stop_after_code {
                    break;
                }
            }
            _ => {
                stream
                    .skip_section(&header)
                    .with_context(|| format!("failed skipping section '{}'", header.name))?;
            }
        }
    }

    let elapsed_ms = started.elapsed().as_millis() as u64;
    Ok(CensusReport::from_accumulator(
        acc,
        Some(meta),
        elapsed_ms,
        "completed",
    ))
}

/// Scans one or more standalone `.wasm` files from disk (used for targeted tests and local corpora).
pub fn scan_wasm_files(paths: &[PathBuf]) -> Result<CensusReport> {
    let started = Instant::now();
    let mut acc = CensusAccumulator::default();
    for path in paths {
        let wasm = fs::read(path)
            .with_context(|| format!("failed to read wasm file {}", path.display()))?;
        let digest = Sha256::digest(&wasm);
        let label = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("module")
            .to_owned();
        acc.analyze_module(&ModuleInput {
            code_hash: hex::encode(digest),
            accounts: vec![label],
            code_ref_count: 1,
            first_block_used: 0,
            vm_type: 0,
            vm_version: 0,
            wasm: &wasm,
        });
    }
    let elapsed_ms = started.elapsed().as_millis() as u64;
    Ok(CensusReport::from_accumulator(
        acc,
        None,
        elapsed_ms,
        "completed_wasm_files",
    ))
}

fn collect_wasm_dir(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir)
        .with_context(|| format!("failed to read wasm directory {}", dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("wasm") {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

fn emit_report(report: &CensusReport, output: Option<&PathBuf>) -> Result<()> {
    let json = serde_json::to_string_pretty(report).context("failed to serialize CensusReport")?;
    if let Some(path) = output {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).with_context(|| {
                format!("failed to create output directory {}", parent.display())
            })?;
        }
        fs::write(path, &json)
            .with_context(|| format!("failed to write census report to {}", path.display()))?;
    } else {
        println!("{json}");
    }
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    if cli.print_schema {
        let report = CensusReport::scaffold_empty();
        return emit_report(&report, cli.output.as_ref());
    }

    if let Some(snapshot_path) = cli.snapshot {
        if !snapshot_path.exists() {
            bail!("snapshot file does not exist: {}", snapshot_path.display());
        }
        let report = scan_snapshot(&snapshot_path, cli.stop_after_code)?;
        return emit_report(&report, cli.output.as_ref());
    }

    if let Some(wasm_path) = cli.wasm {
        if !wasm_path.exists() {
            bail!("wasm file does not exist: {}", wasm_path.display());
        }
        let report = scan_wasm_files(&[wasm_path])?;
        return emit_report(&report, cli.output.as_ref());
    }

    if let Some(wasm_dir) = cli.wasm_dir {
        if !wasm_dir.is_dir() {
            bail!("wasm directory does not exist: {}", wasm_dir.display());
        }
        let files = collect_wasm_dir(&wasm_dir)?;
        let report = scan_wasm_files(&files)?;
        return emit_report(&report, cli.output.as_ref());
    }

    bail!(
        "missing input: supply --snapshot <PATH>, --wasm <WASM_PATH>, --wasm-dir <DIR>, or --print-schema"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyperion_snapshot::{
        AccountMetadataRow, CodeRow, GlobalPropertyRow, ProtocolStateRow, SnapshotBuilder,
    };

    #[test]
    fn cli_parses_snapshot_and_output_flags() {
        let cli = Cli::try_parse_from([
            "bytecode-census",
            "--snapshot",
            "sample.bin",
            "--output",
            "report.json",
        ])
        .expect("CLI flags should parse");
        assert_eq!(cli.snapshot, Some(PathBuf::from("sample.bin")));
        assert_eq!(cli.output, Some(PathBuf::from("report.json")));
        assert!(!cli.print_schema);
    }

    #[test]
    fn antelope_name_decoding_matches_canonical_values() {
        // "eosio.token" encoded in Antelope base32: 0x5530ea033482a600
        assert_eq!(decode_antelope_name(0x5530_ea03_3482_a600), "eosio.token");
        // "eosio" = 0x5530ea0000000000
        assert_eq!(decode_antelope_name(0x5530_ea00_0000_0000), "eosio");
        assert_eq!(decode_antelope_name(0), "");
    }

    #[test]
    fn census_report_json_round_trip() {
        let mut report = CensusReport::scaffold_empty();
        report.total_contracts = 1_250;
        report.unique_code_hashes = 900;
        report.parser_relaxations.allow_u32_limit_flags = 4;
        report.exported_mutable_globals = 17;
        report.memory_grow.static_negative_sites = 1;
        report.memory_grow.dynamic_delta_sites = 42;

        let json = serde_json::to_string(&report).expect("serialize");
        let parsed: CensusReport = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, report);
        assert_eq!(parsed.expected_snapshot_version, 8);
        assert_eq!(parsed.target_section, "eosio::chain::code_object");
    }

    #[test]
    fn scans_synthetic_v8_snapshot_and_rejects_v7() {
        // Spring's verbatim `varuint_memory_flags` WASM fixture
        let relax_wasm: Vec<u8> = vec![
            0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00, 0x01, 0x07, 0x01, 0x60, 0x03, 0x7e,
            0x7e, 0x7e, 0x00, 0x03, 0x02, 0x01, 0x00, 0x04, 0x08, 0x01, 0x70, 0x80, 0x02, 0x80,
            0x80, 0x80, 0x00, 0x07, 0x09, 0x01, 0x05, b'a', b'p', b'p', b'l', b'y', 0x00, 0x00,
            0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b,
        ];
        let hash: [u8; 32] = Sha256::digest(&relax_wasm).into();

        let mut builder = SnapshotBuilder::v8();
        builder.push_section(&SectionData::AccountMetadata(vec![AccountMetadataRow {
            name: 0x5530_ea03_3482_a600, // eosio.token
            recv_sequence: 1,
            auth_sequence: 1,
            code_sequence: 1,
            abi_sequence: 1,
            code_hash: hash,
            last_code_update: 0,
            flags: 0,
            vm_type: 0,
            vm_version: 0,
        }]));
        builder.push_section(&SectionData::GlobalProperty(GlobalPropertyRow {
            chain_id: [0x11; 32],
            wasm_configuration: WasmConfig {
                max_pages: 528,
                max_call_depth: 251,
                ..WasmConfig::default()
            },
            ..GlobalPropertyRow::default()
        }));
        builder.push_section(&SectionData::ProtocolState(ProtocolStateRow {
            whitelisted_intrinsics: vec!["require_auth".to_owned(), "custom_op".to_owned()],
            ..ProtocolStateRow::default()
        }));
        builder.push_section(&SectionData::Code(vec![CodeRow {
            code_hash: hash,
            code: relax_wasm,
            code_ref_count: 2,
            first_block_used: 123,
            vm_type: 0,
            vm_version: 0,
        }]));
        let bytes = builder.finish();

        let tmp = std::env::temp_dir().join("bytecode_census_synthetic_v8.bin");
        fs::write(&tmp, &bytes).expect("write v8 snapshot");
        let report = scan_snapshot(&tmp, false).expect("scan v8 snapshot");
        let _ = fs::remove_file(&tmp);

        assert_eq!(report.total_contracts, 1);
        assert_eq!(report.unique_code_hashes, 1);
        assert_eq!(report.total_code_ref_count, 2);
        assert_eq!(report.parser_relaxations.allow_u32_limit_flags, 1);
        assert_eq!(report.parser_relaxations.failed_mvp_plus_mutable_global, 1);
        assert_eq!(
            report.parser_relaxations.fixed_by_relaxation_normalization,
            1
        );
        let meta = report.snapshot_metadata.expect("snapshot metadata present");
        assert_eq!(meta.snapshot_version, 8);
        assert_eq!(meta.chain_id.as_deref(), Some("11".repeat(32).as_str()));
        assert_eq!(
            meta.onchain_non_standard_whitelisted_intrinsics,
            vec!["custom_op".to_owned()]
        );

        // Verify v7 snapshot is rejected cleanly.
        let v7_bytes = SnapshotBuilder::with_version(7).finish();
        let tmp_v7 = std::env::temp_dir().join("bytecode_census_synthetic_v7.bin");
        fs::write(&tmp_v7, &v7_bytes).expect("write v7 snapshot");
        let err = scan_snapshot(&tmp_v7, false).expect_err("v7 must be rejected");
        let _ = fs::remove_file(&tmp_v7);
        assert!(
            err.to_string()
                .contains("unsupported snapshot header version 7"),
            "unexpected error: {err}"
        );
    }
}
