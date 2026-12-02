//! Phase 0 Spike 4: Antelope Chainbase-Replacement State Store Benchmark Harness.
//!
//! Compares three real backends behind one unified [`backend::StorageBackend`] trait:
//! - `mem`: in-RAM `BTreeMap` baseline (Chainbase-in-RAM ceiling)
//! - `redb`: pure-Rust `redb 5.0` copy-on-write B+tree with MVCC
//! - `mdbx`: `libmdbx 0.9` (`mdbx-sys 14.4`) mmap B+tree with MVCC
//!
//! Evaluates 5 Antelope-specific workloads:
//! 1. Multi-index read/scan latency (`primary`, `i64`, `Float64Key` with `-0.0 == +0.0`, `Key256`)
//! 2. 3-level nested undo & rollback storm (`25%` aborts, bit-exact `state_hash` verification)
//! 3. Block commit latency (`500`, `2,000`, `5,000` ops/block in `durable` and `deferred` modes vs. 200ms/500ms)
//! 4. Concurrent MVCC read-only RPC pressure (`8` concurrent reader threads + continuous writer)
//! 5. Stalled-finality reversible overlay RAM bound & disk WAL spillover (`1,000` blocks)

mod backend;
mod benches;
mod encoding;
mod overlay;

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, ValueEnum};

use backend::DurabilityMode;
use benches::{
    EngineKind, SuiteReport, detect_platform_label, emit_json_report, run_bench1_reads,
    run_bench2_undo_storm, run_bench3_commit, run_bench4_mvcc_rpc, run_bench5_finality_stall,
    verify_bench3_parity, verify_hash_parity,
};

/// Selectable storage backend filter for Spike 4 CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum BackendArg {
    All,
    Mem,
    Redb,
    Mdbx,
}

impl BackendArg {
    #[must_use]
    fn engines(self) -> Vec<EngineKind> {
        match self {
            Self::All => vec![EngineKind::Mem, EngineKind::Redb, EngineKind::Mdbx],
            Self::Mem => vec![EngineKind::Mem],
            Self::Redb => vec![EngineKind::Redb],
            Self::Mdbx => vec![EngineKind::Mdbx],
        }
    }
}

/// Selectable benchmark filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum BenchArg {
    All,
    Read,
    Undo,
    Commit,
    Mvcc,
    Stall,
}

fn parse_block_budget_ms(raw: &str) -> std::result::Result<u64, String> {
    match raw.parse::<u64>() {
        Ok(200) => Ok(200),
        Ok(500) => Ok(500),
        _ => Err("block-budget-ms must be either 200 (Alcor) or 500 (Vaulta/Telos)".to_owned()),
    }
}

/// Phase 0 Spike 4: Antelope state store benchmark (`mem` vs `redb` vs `mdbx`).
#[derive(Debug, Parser)]
#[command(
    name = "storage-bench",
    about = "Phase 0 Spike 4: Antelope state store benchmark (mem vs redb vs mdbx)"
)]
pub struct Cli {
    /// Storage backend(s) to evaluate (`all`, `mem`, `redb`, or `mdbx`).
    #[arg(long, value_enum, default_value_t = BackendArg::All)]
    pub backend: BackendArg,

    /// Which benchmark(s) to run (`all`, `read`, `undo`, `commit`, `mvcc`, or `stall`).
    #[arg(long, value_enum, default_value_t = BenchArg::All)]
    pub bench: BenchArg,

    /// Target block budget in milliseconds (`200` for Alcor, `500` for Vaulta/Telos).
    #[arg(long, default_value_t = 500, value_parser = parse_block_budget_ms)]
    pub block_budget_ms: u64,

    /// Pre-seeded row count across all 4 tables (`100,000` default; `10,000` in `--quick`).
    #[arg(long)]
    pub seed_rows: Option<u64>,

    /// Number of measured blocks per Bench 3/4 workload (`25` default; `8` in `--quick`).
    #[arg(long)]
    pub blocks: Option<usize>,

    /// Number of stalled blocks for Bench 5 (`1,000` default; `200` in `--quick`).
    #[arg(long)]
    pub stall_blocks: Option<usize>,

    /// Fast smoke/verification mode (smaller row & block counts, full parity checks).
    #[arg(long)]
    pub quick: bool,

    /// Emit structured JSON output to stdout.
    #[arg(long)]
    pub json: bool,

    /// Optional file path to write the structured JSON report.
    #[arg(long, value_name = "JSON_PATH")]
    pub output: Option<PathBuf>,
}

fn run_suite(cli: &Cli) -> Result<SuiteReport> {
    let engines = cli.backend.engines();
    let seed_rows = cli
        .seed_rows
        .unwrap_or(if cli.quick { 10_000 } else { 100_000 });
    let blocks = cli.blocks.unwrap_or(if cli.quick { 8 } else { 25 });
    let stall_blocks = cli
        .stall_blocks
        .unwrap_or(if cli.quick { 200 } else { 1_000 });

    let run_read = matches!(cli.bench, BenchArg::All | BenchArg::Read);
    let run_undo = matches!(cli.bench, BenchArg::All | BenchArg::Undo);
    let run_commit = matches!(cli.bench, BenchArg::All | BenchArg::Commit);
    let run_mvcc = matches!(cli.bench, BenchArg::All | BenchArg::Mvcc);
    let run_stall = matches!(cli.bench, BenchArg::All | BenchArg::Stall);

    let mut bench1_reads = Vec::new();
    let mut bench2_undo_storm = Vec::new();
    let mut bench3_commits = Vec::new();
    let mut bench4_mvcc_rpc = Vec::new();
    let mut bench5_finality_stall = Vec::new();

    if run_read {
        let point_iters = if cli.quick { 2_000 } else { 10_000 };
        let bound_iters = if cli.quick { 500 } else { 2_000 };
        let scan_iters = if cli.quick { 300 } else { 1_000 };
        for &eng in &engines {
            eprintln!(
                "[bench1:read] engine={} seed_rows={seed_rows}...",
                eng.as_str()
            );
            bench1_reads.push(run_bench1_reads(
                eng,
                seed_rows,
                point_iters,
                bound_iters,
                scan_iters,
            )?);
        }
    }

    if run_undo {
        let undo_blocks = if cli.quick { 5 } else { 20 };
        let txs_per_block = if cli.quick { 100 } else { 400 };
        for &eng in &engines {
            eprintln!(
                "[bench2:undo] engine={} seed_rows={seed_rows} blocks={undo_blocks} txs/blk={txs_per_block}...",
                eng.as_str()
            );
            bench2_undo_storm.push(run_bench2_undo_storm(
                eng,
                seed_rows,
                undo_blocks,
                txs_per_block,
            )?);
        }
    }

    if run_commit {
        let op_tiers: &[usize] = if cli.quick {
            &[500, 2_000]
        } else {
            &[500, 2_000, 5_000]
        };
        for &eng in &engines {
            let modes: &[DurabilityMode] = match eng {
                EngineKind::Mem => &[DurabilityMode::Deferred],
                EngineKind::Redb | EngineKind::Mdbx => {
                    &[DurabilityMode::Durable, DurabilityMode::Deferred]
                }
            };
            for &dur in modes {
                for &ops in op_tiers {
                    eprintln!(
                        "[bench3:commit] engine={} mode={} ops/blk={ops} blocks={blocks}...",
                        eng.as_str(),
                        dur.as_str()
                    );
                    bench3_commits.push(run_bench3_commit(eng, dur, seed_rows, ops, blocks)?);
                }
            }
        }
    }

    if run_mvcc {
        let mvcc_blocks = if cli.quick { 10 } else { 30 };
        let mvcc_ops = 2_000usize;
        let reader_threads = 8usize;
        for &eng in &engines {
            let modes: &[DurabilityMode] = match eng {
                EngineKind::Mem => &[DurabilityMode::Deferred],
                EngineKind::Redb | EngineKind::Mdbx => {
                    &[DurabilityMode::Deferred, DurabilityMode::Durable]
                }
            };
            for &dur in modes {
                eprintln!(
                    "[bench4:mvcc] engine={} mode={} readers={reader_threads} blocks={mvcc_blocks}...",
                    eng.as_str(),
                    dur.as_str()
                );
                bench4_mvcc_rpc.push(run_bench4_mvcc_rpc(
                    eng,
                    dur,
                    seed_rows,
                    reader_threads,
                    mvcc_blocks,
                    mvcc_ops,
                )?);
            }
        }
    }

    if run_stall {
        let stall_ops = if cli.quick { 200 } else { 500 };
        let max_ram_blocks = 64usize;
        let max_ram_bytes = 16 * 1024 * 1024usize;
        for &eng in &engines {
            eprintln!(
                "[bench5:stall] engine={} stall_blocks={stall_blocks} ops/blk={stall_ops} cap={max_ram_blocks}blk/16MiB...",
                eng.as_str()
            );
            bench5_finality_stall.push(run_bench5_finality_stall(
                eng,
                stall_blocks,
                stall_ops,
                max_ram_blocks,
                max_ram_bytes,
            )?);
        }
    }

    let b1_ok = bench1_reads
        .iter()
        .all(|r| r.signed_zero_tie_break_verified)
        && verify_hash_parity(
            &bench1_reads
                .iter()
                .map(|r| r.state_hash.as_str())
                .collect::<Vec<_>>(),
        );
    let b2_hashes: Vec<&str> = bench2_undo_storm
        .iter()
        .map(|r| r.state_hash.as_str())
        .collect();
    let bench2_all_backends_bit_exact = verify_hash_parity(&b2_hashes);
    let bench3_all_backends_bit_exact = verify_bench3_parity(&bench3_commits);
    let bench5_all_bit_exact = bench5_finality_stall
        .iter()
        .all(|r| r.bit_exact_match && r.ram_stayed_within_cap);

    let all_passed = b1_ok
        && bench2_all_backends_bit_exact
        && bench3_all_backends_bit_exact
        && bench5_all_bit_exact;

    Ok(SuiteReport {
        platform: detect_platform_label(),
        seed_rows,
        quick_mode: cli.quick,
        bench1_reads,
        bench2_undo_storm,
        bench2_all_backends_bit_exact,
        bench3_commits,
        bench3_all_backends_bit_exact,
        bench4_mvcc_rpc,
        bench5_finality_stall,
        bench5_all_bit_exact,
        all_passed,
    })
}

fn print_human_summary(report: &SuiteReport, budget_ms: u64) {
    println!(
        "=== Antelope Spike 4 Storage Bench | platform={} | seed_rows={} | budget={}ms | all_passed={} ===",
        report.platform, report.seed_rows, budget_ms, report.all_passed
    );

    if !report.bench1_reads.is_empty() {
        println!("\n[Bench 1: Multi-Index Reads & Scans (microseconds)]");
        for r in &report.bench1_reads {
            println!(
                "  {:4} | seed={:7.1}ms disk={:6.2}MiB | pt p50/p99={:5.2}/{:6.2}us | f64_lb p50/p99={:5.2}/{:6.2}us | k256_lb p50/p99={:5.2}/{:6.2}us | fwd16 p50/p99={:5.2}/{:6.2}us | rev16 p50/p99={:5.2}/{:6.2}us | -0==+0={}",
                r.backend,
                r.seed_elapsed_ms,
                (r.seeded_disk_bytes as f64) / (1024.0 * 1024.0),
                r.primary_point_us.p50,
                r.primary_point_us.p99,
                r.double_lower_bound_us.p50,
                r.double_lower_bound_us.p99,
                r.key256_lower_bound_us.p50,
                r.key256_lower_bound_us.p99,
                r.scan_forward_16_us.p50,
                r.scan_forward_16_us.p99,
                r.scan_reverse_16_us.p50,
                r.scan_reverse_16_us.p99,
                r.signed_zero_tie_break_verified,
            );
        }
    }

    if !report.bench2_undo_storm.is_empty() {
        println!(
            "\n[Bench 2: 3-Level Nested Undo Storm (25% aborts) | bit_exact_across_backends={}]",
            report.bench2_all_backends_bit_exact
        );
        for r in &report.bench2_undo_storm {
            println!(
                "  {:4} | blocks={} txs/blk={} (ok={} inner_abort={} full_abort={}) | p50={:6.2}ms p99={:6.2}ms max={:6.2}ms | rows={} hash={}",
                r.backend,
                r.blocks,
                r.txs_per_block,
                r.committed_txs,
                r.inner_aborted_txs,
                r.full_aborted_txs,
                r.block_latency_ms.p50,
                r.block_latency_ms.p99,
                r.block_latency_ms.max,
                r.final_primary_rows,
                &r.state_hash[..16],
            );
        }
    }

    if !report.bench3_commits.is_empty() {
        println!(
            "\n[Bench 3: Block Commit Latency (ms) | bit_exact_across_backends={}]",
            report.bench3_all_backends_bit_exact
        );
        for r in &report.bench3_commits {
            let wal_note = r
                .wal_fsync_ms
                .as_ref()
                .map(|w| format!(" wal_fsync p50/p99={:.2}/{:.2}ms", w.p50, w.p99))
                .unwrap_or_default();
            println!(
                "  {:4} {:8} ops={:4} (~{:5.0} kv) | p50={:6.2}ms p95={:6.2}ms p99={:6.2}ms max={:6.2}ms | sync={:5.2}ms{} | disk={:5.1}->{:5.1}MiB | <200ms={} <500ms={}",
                r.backend,
                r.durability.as_str(),
                r.ops_per_block,
                r.total_kv_ops_per_block_avg,
                r.commit_ms.p50,
                r.commit_ms.p95,
                r.commit_ms.p99,
                r.commit_ms.max,
                r.final_sync_ms,
                wal_note,
                (r.disk_bytes_before as f64) / (1024.0 * 1024.0),
                (r.disk_bytes_after as f64) / (1024.0 * 1024.0),
                r.within_200ms_p99,
                r.within_500ms_p99,
            );
        }
    }

    if !report.bench4_mvcc_rpc.is_empty() {
        println!("\n[Bench 4: Concurrent MVCC RPC Pressure (8 Readers + Single Writer)]");
        for r in &report.bench4_mvcc_rpc {
            println!(
                "  {:4} {:8} | writer p50={:6.2}ms p99={:6.2}ms max={:6.2}ms | reader50 p50={:6.3}ms p99={:6.3}ms max={:6.3}ms | scans={} ({:.0}/s)",
                r.backend,
                r.durability.as_str(),
                r.writer_commit_ms.p50,
                r.writer_commit_ms.p99,
                r.writer_commit_ms.max,
                r.reader_scan_50_ms.p50,
                r.reader_scan_50_ms.p99,
                r.reader_scan_50_ms.max,
                r.total_rpc_scans,
                r.aggregate_scans_per_sec,
            );
        }
    }

    if !report.bench5_finality_stall.is_empty() {
        println!(
            "\n[Bench 5: Stalled-Finality Reversible Overlay & WAL Spillover | all_bit_exact={}]",
            report.bench5_all_bit_exact
        );
        for r in &report.bench5_finality_stall {
            println!(
                "  {:4} | blocks={} spilled={} ram={} | peak_ram={:.2}MiB (cap={:.1}MiB ok={}) | wal={:.2}MiB | push p99={:.2}ms | replay={:.1}ms | exact={}",
                r.backend,
                r.stall_blocks,
                r.blocks_spilled_to_wal,
                r.blocks_kept_in_ram,
                (r.peak_ram_bytes as f64) / (1024.0 * 1024.0),
                (r.max_ram_bytes as f64) / (1024.0 * 1024.0),
                r.ram_stayed_within_cap,
                (r.wal_bytes_on_disk as f64) / (1024.0 * 1024.0),
                r.stall_push_ms.p99,
                r.finalization_replay_ms,
                r.bit_exact_match,
            );
        }
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let report = run_suite(&cli)?;

    if let Some(ref out_path) = cli.output {
        emit_json_report(&report, Some(out_path))?;
    }
    if cli.json {
        emit_json_report(&report, None)?;
    } else {
        print_human_summary(&report, cli.block_budget_ms);
    }

    if !report.all_passed {
        anyhow::bail!("one or more storage-bench parity/invariant checks failed");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use benches::{
        assert_bench1_parity, assert_bench4_mvcc, assert_bench5_parity, assert_three_backend_parity,
    };

    #[test]
    fn cli_parses_backend_bench_and_budget_flags() {
        let cli = Cli::try_parse_from([
            "storage-bench",
            "--backend",
            "all",
            "--bench",
            "commit",
            "--block-budget-ms",
            "200",
            "--quick",
            "--json",
        ])
        .expect("CLI flags should parse");
        assert_eq!(cli.backend, BackendArg::All);
        assert_eq!(cli.bench, BenchArg::Commit);
        assert_eq!(cli.block_budget_ms, 200);
        assert!(cli.quick);
        assert!(cli.json);
    }

    #[test]
    fn bench1_signed_zero_and_state_hash_match_across_mem_redb_mdbx() {
        assert_bench1_parity().expect("Bench 1 parity across mem, redb, mdbx");
    }

    #[test]
    fn bench2_three_level_nested_undo_is_bit_exact_across_mem_redb_mdbx() {
        assert_three_backend_parity().expect("Bench 2 nested undo parity across mem, redb, mdbx");
    }

    #[test]
    fn bench4_concurrent_mvcc_readers_succeed_across_mem_redb_mdbx() {
        assert_bench4_mvcc().expect("Bench 4 MVCC across mem, redb, mdbx");
    }

    #[test]
    fn bench5_wal_spillover_stays_bounded_and_bit_exact_across_mem_redb_mdbx() {
        assert_bench5_parity().expect("Bench 5 WAL spillover parity across mem, redb, mdbx");
    }
}
