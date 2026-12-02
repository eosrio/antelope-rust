//! CLI binary for the Layer 5 Canonical Logical v8 Snapshot Comparator AND
//! Byte-Identical 25-Section Typed Round-Trip Verifier.
//!
//! Modes:
//! - Compare mode: `antelope-snapshot-diff --lhs <PATH> --rhs <PATH> [--strict-code-meta] [--json]`
//! - Round-trip mode: `antelope-snapshot-diff --roundtrip <PATH> [--output <PATH>] [--require-all-25] [--json]`
//!
//! Exit codes:
//! - `0`: snapshots are logically equivalent (compare mode) or byte-identical (round-trip mode).
//! - `1`: one or more discrepancies detected.
//! - `2`: I/O error, malformed snapshot, or unsupported snapshot version (including Spring 1.0.0 v7).

use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use antelope_snapshot::{
    CompareOptions, RoundTripOptions, SnapshotSource, compare_snapshots, roundtrip_snapshot,
    roundtrip_snapshot_to_writer,
};
use clap::Parser;
use flate2::Compression;
use flate2::write::GzEncoder;

#[derive(Debug, Parser)]
#[command(
    name = "antelope-snapshot-diff",
    about = "Layer 5 canonical logical comparator and byte-identical typed round-trip verifier for Spring v8 portable snapshots (.bin, .bin.gz, .bin.zst)"
)]
struct Cli {
    /// Reference (left-hand) Spring v8 portable snapshot path (compare mode).
    #[arg(
        long,
        value_name = "PATH",
        requires = "rhs",
        conflicts_with = "roundtrip"
    )]
    lhs: Option<PathBuf>,

    /// Candidate (right-hand) Spring v8 portable snapshot path (compare mode).
    #[arg(
        long,
        value_name = "PATH",
        requires = "lhs",
        conflicts_with = "roundtrip"
    )]
    rhs: Option<PathBuf>,

    /// Run a full typed decode -> re-encode byte-identical round-trip proof on a single Spring v8 snapshot.
    #[arg(long, value_name = "PATH", conflicts_with_all = ["lhs", "rhs"])]
    roundtrip: Option<PathBuf>,

    /// Optional output path (`.bin` or `.bin.gz`) to write the re-encoded snapshot during `--roundtrip`.
    #[arg(long, value_name = "OUT_PATH", requires = "roundtrip")]
    output: Option<PathBuf>,

    /// Strictly compare non-consensus `code_object::first_block_used` metadata (compare mode).
    #[arg(long, default_value_t = false)]
    strict_code_meta: bool,

    /// Emit the full report (`SnapshotDiffReport` or `RoundTripReport`) as JSON on stdout.
    #[arg(long, default_value_t = false)]
    json: bool,

    /// Disable chainbase `by_id` row-order normalization (compare mode).
    #[arg(long, default_value_t = false)]
    strict_row_order: bool,

    /// Require all 25 standard Spring v8 sections to be present.
    #[arg(long, default_value_t = false)]
    require_all_25: bool,

    /// Also compute raw uncompressed byte-stream SHA-256 integrity hashes (compare mode).
    #[arg(long, default_value_t = false)]
    raw_sha256: bool,

    /// Maximum row-level discrepancies printed per mismatched section (compare mode).
    #[arg(long, default_value_t = 16)]
    max_diffs: usize,
}

fn run_roundtrip(cli: &Cli, path: &Path) -> ExitCode {
    let options = RoundTripOptions {
        require_all_25_sections: cli.require_all_25,
        ..RoundTripOptions::default()
    };
    let started = Instant::now();
    let report = match &cli.output {
        None => match roundtrip_snapshot(SnapshotSource::Path(path), options) {
            Ok(r) => r,
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::from(2);
            }
        },
        Some(out_path) => {
            let file = match File::create(out_path) {
                Ok(f) => f,
                Err(err) => {
                    eprintln!("error: create '{}': {err}", out_path.display());
                    return ExitCode::from(2);
                }
            };
            let is_gz = out_path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("gz") || e.eq_ignore_ascii_case("gzip"));
            if is_gz {
                let gz = GzEncoder::new(file, Compression::fast());
                match roundtrip_snapshot_to_writer(SnapshotSource::Path(path), gz, options) {
                    Ok((gz_writer, r)) => {
                        if let Err(err) = gz_writer.finish() {
                            eprintln!("error: finalize gzip output: {err}");
                            return ExitCode::from(2);
                        }
                        r
                    }
                    Err(err) => {
                        eprintln!("error: {err}");
                        return ExitCode::from(2);
                    }
                }
            } else {
                match roundtrip_snapshot_to_writer(SnapshotSource::Path(path), file, options) {
                    Ok((_f, r)) => r,
                    Err(err) => {
                        eprintln!("error: {err}");
                        return ExitCode::from(2);
                    }
                }
            }
        }
    };
    let elapsed = started.elapsed();

    if cli.json {
        match serde_json::to_string_pretty(&report) {
            Ok(s) => println!("{s}"),
            Err(err) => {
                eprintln!("error: failed to serialize RoundTripReport as JSON: {err}");
                return ExitCode::from(2);
            }
        }
    } else {
        println!(
            "antelope-snapshot-roundtrip: {} (elapsed: {:.3}s)",
            if report.byte_identical {
                "BYTE-IDENTICAL (0 differing bytes)"
            } else {
                "MISMATCH"
            },
            elapsed.as_secs_f64()
        );
        println!(
            "  Version: v{} | Head block_num: {} | Standard sections: {}/25 (+{} unknown passthrough) | Total logical rows: {}",
            report.version.as_u32(),
            report.block_num,
            report.standard_sections_roundtripped,
            report.unknown_sections_passthrough,
            report.total_logical_rows,
        );
        println!(
            "  Input  uncompressed: {} bytes | sha256={}",
            report.input_uncompressed_bytes, report.input_uncompressed_sha256
        );
        println!(
            "  Output uncompressed: {} bytes | sha256={}",
            report.output_uncompressed_bytes, report.output_uncompressed_sha256
        );
        for sec in &report.sections {
            let tag = if sec.typed_roundtrip {
                "typed"
            } else {
                "fork-passthrough"
            };
            let trail = if sec.trailing_bytes > 0 {
                format!(" (+{}B trailing)", sec.trailing_bytes)
            } else {
                String::new()
            };
            let status = if sec.byte_identical { "OK" } else { "DIFF" };
            println!(
                "  [{status}] {:<62} [{tag:<16}] rows={:<10} bytes={:<11}{trail}",
                sec.name, sec.logical_rows, sec.payload_bytes
            );
        }
    }

    if report.byte_identical {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    if let Some(rt_path) = &cli.roundtrip {
        return run_roundtrip(&cli, rt_path);
    }

    let (Some(lhs), Some(rhs)) = (&cli.lhs, &cli.rhs) else {
        eprintln!("error: specify either --lhs <PATH> --rhs <PATH> or --roundtrip <PATH>");
        return ExitCode::from(2);
    };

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
        SnapshotSource::Path(lhs),
        SnapshotSource::Path(rhs),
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
