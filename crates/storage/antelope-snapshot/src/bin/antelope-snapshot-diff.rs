//! CLI binary for the Layer 5 Canonical Logical v8 Snapshot Comparator.
//!
//! Exit codes:
//! - `0`: snapshots are logically equivalent across all 25 standard sections and any fork sections.
//! - `1`: one or more logical discrepancies were detected.
//! - `2`: I/O error, malformed snapshot, or unsupported snapshot version (including Spring 1.0.0 v7).

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use antelope_snapshot::{CompareOptions, SnapshotSource, compare_snapshots};
use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "antelope-snapshot-diff",
    about = "Layer 5 canonical logical comparator for Spring v8 portable snapshots (.bin, .bin.gz, .bin.zst)"
)]
struct Cli {
    /// Reference (left-hand) Spring v8 portable snapshot path.
    #[arg(long, value_name = "PATH")]
    lhs: PathBuf,

    /// Candidate (right-hand) Spring v8 portable snapshot path.
    #[arg(long, value_name = "PATH")]
    rhs: PathBuf,

    /// Strictly compare non-consensus `code_object::first_block_used` metadata.
    #[arg(long, default_value_t = false)]
    strict_code_meta: bool,

    /// Emit the full `SnapshotDiffReport` as JSON on stdout.
    #[arg(long, default_value_t = false)]
    json: bool,

    /// Disable chainbase `by_id` row-order normalization (require identical file row order).
    #[arg(long, default_value_t = false)]
    strict_row_order: bool,

    /// Require all 25 standard Spring v8 sections to be present in both snapshots.
    #[arg(long, default_value_t = false)]
    require_all_25: bool,

    /// Also compute raw uncompressed byte-stream SHA-256 integrity hashes.
    #[arg(long, default_value_t = false)]
    raw_sha256: bool,

    /// Maximum row-level discrepancies printed per mismatched section.
    #[arg(long, default_value_t = 16)]
    max_diffs: usize,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let options = CompareOptions {
        normalize_by_id_order: !cli.strict_row_order,
        strict_code_meta: cli.strict_code_meta,
        require_all_25_sections: cli.require_all_25,
        compute_raw_sha256: cli.raw_sha256,
        max_diffs_per_section: cli.max_diffs.max(1),
        ..CompareOptions::default()
    };

    let started = Instant::now();
    let report = match compare_snapshots(
        SnapshotSource::Path(&cli.lhs),
        SnapshotSource::Path(&cli.rhs),
        options,
    ) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };
    let elapsed = started.elapsed();

    if cli.json {
        match serde_json::to_string_pretty(&report) {
            Ok(s) => println!("{s}"),
            Err(err) => {
                eprintln!("error: failed to serialize report as JSON: {err}");
                return ExitCode::from(2);
            }
        }
    } else {
        println!(
            "antelope-snapshot-diff: {} (elapsed: {:.3}s)",
            if report.is_equivalent() {
                "EQUIVALENT (0 diffs)"
            } else {
                "MISMATCH"
            },
            elapsed.as_secs_f64()
        );
        println!(
            "  LHS: version=v{} block_num={} sections={} (+{} unknown) uncompressed={} bytes root={}",
            report.lhs_summary.version.as_u32(),
            report.lhs_summary.block_num,
            report.lhs_summary.standard_sections_present,
            report.lhs_summary.unknown_sections.len(),
            report.lhs_summary.uncompressed_bytes,
            report.lhs_summary.canonical_root_hash
        );
        println!(
            "  RHS: version=v{} block_num={} sections={} (+{} unknown) uncompressed={} bytes root={}",
            report.rhs_summary.version.as_u32(),
            report.rhs_summary.block_num,
            report.rhs_summary.standard_sections_present,
            report.rhs_summary.unknown_sections.len(),
            report.rhs_summary.uncompressed_bytes,
            report.rhs_summary.canonical_root_hash
        );
        println!(
            "  Standard sections matched: {}/25 | Standard diffs: {} | Unknown section diffs: {}",
            report.sections_matched,
            report.diffs.len(),
            report.unknown_section_diffs.len()
        );

        for notice in &report.lhs_summary.trailing_byte_sections {
            println!(
                "  [notice][LHS] {}: {} trailing extension byte(s) (sha256={})",
                notice.section.section_name(),
                notice.trailing_bytes,
                notice.sha256
            );
        }
        for notice in &report.rhs_summary.trailing_byte_sections {
            println!(
                "  [notice][RHS] {}: {} trailing extension byte(s) (sha256={})",
                notice.section.section_name(),
                notice.trailing_bytes,
                notice.sha256
            );
        }
        for unk in &report.lhs_summary.unknown_sections {
            println!(
                "  [fork-section][LHS] {}: rows={} bytes={} sha256={}",
                unk.name, unk.rows, unk.payload_len, unk.sha256
            );
        }

        for diff in &report.diffs {
            println!(
                "\n  [DIFF] {} (lhs_rows={} rhs_rows={}): {}",
                diff.section.section_name(),
                diff.expected_rows,
                diff.actual_rows,
                diff.first_mismatch
            );
            for rd in &diff.row_diffs {
                println!("    - [{:?}] {}: {}", rd.kind, rd.logical_key, rd.detail);
            }
        }
        for udiff in &report.unknown_section_diffs {
            println!("\n  [DIFF][unknown] {}: {}", udiff.name, udiff.detail);
        }
    }

    if report.is_equivalent() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
