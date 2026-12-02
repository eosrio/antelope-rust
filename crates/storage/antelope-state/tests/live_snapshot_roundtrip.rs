//! Live real-chain v8 snapshot load -> export -> `antelope-snapshot-diff` parity proofs
//! against local gitignored testnet snapshots (`ultra-testnet` and `proton-testnet`).
//!
//! When `data/snapshots/` is absent (e.g., on clean CI runners where large `.bin.zst`
//! snapshots are gitignored), the live tests gracefully report skipped without failing CI.

use std::path::{Path, PathBuf};
use std::time::Instant;

use antelope_snapshot::{CompareOptions, SnapshotSource, compare_snapshots};
use antelope_state::{
    ChainState, DurabilityMode, FinalizedBackend, ReversibleLimits, SnapshotInput,
};
use tempfile::TempDir;

fn find_local_snapshot(chain_substr: &str) -> Option<PathBuf> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
        .join("data")
        .join("snapshots");
    let entries = std::fs::read_dir(&dir).ok()?;
    for entry in entries.flatten() {
        let p = entry.path();
        if let Some(name) = p.file_name().and_then(|n| n.to_str())
            && name.contains(chain_substr)
            && name.ends_with(".bin.zst")
        {
            return Some(p);
        }
    }
    None
}

#[test]
fn live_ultra_testnet_load_export_zero_diffs_mem_and_redb() {
    let Some(snap_path) = find_local_snapshot("ultra-testnet") else {
        eprintln!("skipping live ultra-testnet test (local gitignored snapshot not present)");
        return;
    };
    let tmp = TempDir::new().unwrap();

    // 1. MemBackend round-trip proof
    let t0 = Instant::now();
    let mut mem = ChainState::new_in_memory(ReversibleLimits::default());
    let load_mem = mem
        .load_from_v8_snapshot(SnapshotInput::Path(&snap_path))
        .unwrap();
    let mem_load_s = t0.elapsed().as_secs_f64();
    assert_eq!(load_mem.version, 8);
    assert_eq!(load_mem.standard_sections_loaded, 25);
    assert_eq!(load_mem.unknown_sections_preserved, 1);
    assert_eq!(load_mem.trailing_extensions_preserved, 1);

    let mem_out = tmp.path().join("ultra_mem_export.bin");
    let t1 = Instant::now();
    let exp_mem = mem.export_to_v8_snapshot_file(&mem_out).unwrap();
    let mem_exp_s = t1.elapsed().as_secs_f64();

    let diff_mem = compare_snapshots(
        SnapshotSource::Path(&snap_path),
        SnapshotSource::Path(&mem_out),
        CompareOptions::default(),
    )
    .unwrap();
    assert!(
        diff_mem.is_equivalent(),
        "ultra-testnet MemBackend export differed: {diff_mem:#?}"
    );
    eprintln!(
        "[ultra-testnet MemBackend] rows={} load={:.3}s export={:.3}s bytes={} sha256={} diffs=0",
        load_mem.total_rows_loaded,
        mem_load_s,
        mem_exp_s,
        exp_mem.uncompressed_bytes,
        exp_mem.uncompressed_sha256
    );

    // 2. RedbBackend (redb 5.0) round-trip proof
    let db_path = tmp.path().join("ultra.redb");
    let t2 = Instant::now();
    let mut redb = ChainState::open_redb(
        &db_path,
        DurabilityMode::Deferred,
        ReversibleLimits::default(),
    )
    .unwrap();
    let load_redb = redb
        .load_from_v8_snapshot(SnapshotInput::Path(&snap_path))
        .unwrap();
    let redb_load_s = t2.elapsed().as_secs_f64();
    assert_eq!(load_redb.standard_sections_loaded, 25);

    let redb_out = tmp.path().join("ultra_redb_export.bin");
    let t3 = Instant::now();
    let exp_redb = redb.export_to_v8_snapshot_file(&redb_out).unwrap();
    let redb_exp_s = t3.elapsed().as_secs_f64();
    assert_eq!(exp_redb.uncompressed_sha256, exp_mem.uncompressed_sha256);

    let diff_redb = compare_snapshots(
        SnapshotSource::Path(&snap_path),
        SnapshotSource::Path(&redb_out),
        CompareOptions::default(),
    )
    .unwrap();
    assert!(
        diff_redb.is_equivalent(),
        "ultra-testnet RedbBackend export differed: {diff_redb:#?}"
    );
    eprintln!(
        "[ultra-testnet RedbBackend] rows={} load={:.3}s export={:.3}s db_mib={:.2} sha256={} diffs=0",
        load_redb.total_rows_loaded,
        redb_load_s,
        redb_exp_s,
        redb.backend().disk_bytes() as f64 / (1024.0 * 1024.0),
        exp_redb.uncompressed_sha256
    );
}

#[test]
fn live_proton_testnet_load_export_zero_diffs_redb() {
    if cfg!(debug_assertions) && std::env::var_os("ANTELOPE_HEAVY_LIVE_TESTS").is_none() {
        eprintln!(
            "skipping heavy 192 MiB proton-testnet debug test (runs automatically under `cargo test --release` or ANTELOPE_HEAVY_LIVE_TESTS=1)"
        );
        return;
    }
    let Some(snap_path) = find_local_snapshot("proton-testnet") else {
        eprintln!("skipping live proton-testnet test (local gitignored snapshot not present)");
        return;
    };
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("proton.redb");

    let t0 = Instant::now();
    let mut redb = ChainState::open_redb(
        &db_path,
        DurabilityMode::Deferred,
        ReversibleLimits::default(),
    )
    .unwrap();
    let load = redb
        .load_from_v8_snapshot(SnapshotInput::Path(&snap_path))
        .unwrap();
    let load_s = t0.elapsed().as_secs_f64();
    assert_eq!(load.version, 8);
    assert_eq!(load.standard_sections_loaded, 25);

    let out_bin = tmp.path().join("proton_redb_export.bin");
    let t1 = Instant::now();
    let exp = redb.export_to_v8_snapshot_file(&out_bin).unwrap();
    let exp_s = t1.elapsed().as_secs_f64();

    let diff = compare_snapshots(
        SnapshotSource::Path(&snap_path),
        SnapshotSource::Path(&out_bin),
        CompareOptions::default(),
    )
    .unwrap();
    assert!(
        diff.is_equivalent(),
        "proton-testnet RedbBackend export differed: {diff:#?}"
    );
    eprintln!(
        "[proton-testnet RedbBackend] rows={} load={:.3}s export={:.3}s bytes={} db_mib={:.2} sha256={} diffs=0",
        load.total_rows_loaded,
        load_s,
        exp_s,
        exp.uncompressed_bytes,
        redb.backend().disk_bytes() as f64 / (1024.0 * 1024.0),
        exp.uncompressed_sha256
    );
}
