//! Independent Phase 2 Stage 2 end-to-end CLI adversarial suite for `antelope-node replay`.
//!
//! Exercises the compiled `antelope-node` binary (`CARGO_BIN_EXE_antelope-node`)
//! against the offline Telos Testnet Savanna golden fixture (`#458,494,128` ->
//! `#458,494,129` -> `#458,494,130`):
//! 1. Full `mem` backend replay from `--snapshot` + JSON `--blocks-file`,
//!    exporting a Spring v8 snapshot (`--export-snapshot`), Layer 4 SHiP deltas
//!    (`--deltas-out`), and structured JSON report (`--json-report`), verifying
//!    exit 0 and exact consensus metrics + exported SHA-256.
//! 2. Full `redb` backend replay from compact binary `ABLG\x01` `--blocks-file`,
//!    cross-verifying Layer 5 (`--compare-snapshot <mem_export.bin>`) AND
//!    Layer 4 (`--verify-ship-deltas <mem_deltas.ndjson>`), asserting exit 0 and
//!    `snapshot_diffs == 0`, `delta_diffs == 0`.
//! 3. Single-bit semantic tamper test: flips **1 bit** inside `eosio.bpay`'s
//!    post-replay TLOS balance in the expected comparison snapshot (preserving
//!    100% valid v8 snapshot framing!), asserts `antelope-node replay
//!    --compare-snapshot` exits **non-zero** AND still writes `--json-report`
//!    recording `snapshot_diffs >= 1`!
//! 4. Layer 4 SHiP delta tamper test: flips 1 character in a recorded SHiP
//!    delta hex payload, asserts `--verify-ship-deltas` exits **non-zero** AND
//!    records `delta_diffs >= 1` in `--json-report`!
//! 5. Transport & input hardening: rejects plain `http://` `--snapshot` without
//!    `--allow-insecure-http`, rejects mismatched `--snapshot-sha256`, rejects
//!    mismatched `--chain-id`, and enforces `--max-blocks 1` cleanly (plus
//!    non-zero exit when comparing height `#458,494,129` against `#458,494,130`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use antelope_crypto::sha256;
use antelope_node::replay::{read_blocks_file, write_binary_blocks_file};
use serde_json::Value;

const GOLDEN_SNAP_BLOCK_NUM: u64 = 458_494_128;
const GOLDEN_BLOCK_129_NUM: u64 = 458_494_129;
const GOLDEN_BLOCK_130_NUM: u64 = 458_494_130;
const GOLDEN_CHAIN_ID: &str = "1eaa0824707c8c16bd25145493bf062aecddfeb56c736f6ba6397f3195f33c9f";
/// Post-block `#458,494,129` `eosio.bpay` TLOS balance (`33,001,975.6532 TLOS`).
const BPAY_BALANCE_AFTER_129: i64 = 330_019_756_532;

static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(1);

struct TempWorkspace {
    dir: PathBuf,
}

impl TempWorkspace {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "antelope_stage2_cli_{prefix}_{}_{}_{}",
            std::process::id(),
            nanos,
            seq
        ));
        fs::create_dir_all(&dir).expect("create temp workspace");
        Self { dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/node")
        .parent()
        .expect("crates")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn golden_paths() -> (PathBuf, PathBuf, PathBuf) {
    let root = repo_root();
    let spec = root.join("specs").join("telos-testnet.toml");
    let fixtures = root
        .join("crates")
        .join("core")
        .join("antelope-chain")
        .join("tests")
        .join("fixtures");
    let snap = fixtures.join("telos_testnet_458494128_minimal.bin.gz");
    let blocks = fixtures.join("telos_testnet_blocks_458494129_458494130.json");
    assert!(spec.is_file(), "missing spec fixture: {}", spec.display());
    assert!(
        snap.is_file(),
        "missing snapshot fixture: {}",
        snap.display()
    );
    assert!(
        blocks.is_file(),
        "missing blocks fixture: {}",
        blocks.display()
    );
    (spec, snap, blocks)
}

fn node_bin() -> &'static str {
    env!("CARGO_BIN_EXE_antelope-node")
}

fn read_json_file(path: &Path) -> Value {
    let text = fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed reading JSON report {}: {e}", path.display()));
    serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("invalid JSON in {}: {e}\ncontent:\n{text}", path.display()))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[test]
fn replay_cli_offline_golden_fixture_export_compare_json_report_and_1_byte_flip_rejection() {
    let ws = TempWorkspace::new("golden");
    let (spec_path, snap_path, blocks_json_path) = golden_paths();

    let mem_export = ws.path("post_130_mem.bin");
    let mem_deltas = ws.path("deltas_129_130.ndjson");
    let mem_report_path = ws.path("report_mem.json");

    // -------------------------------------------------------------------------
    // 1. Run `antelope-node replay` on `mem` backend with JSON golden blocks,
    //    exporting post-replay v8 snapshot + Layer 4 SHiP deltas + JSON report.
    // -------------------------------------------------------------------------
    let out_mem = Command::new(node_bin())
        .args([
            "replay",
            "--spec",
            spec_path.to_str().unwrap(),
            "--snapshot",
            snap_path.to_str().unwrap(),
            "--blocks-file",
            blocks_json_path.to_str().unwrap(),
            "--backend",
            "mem",
            "--export-snapshot",
            mem_export.to_str().unwrap(),
            "--deltas-out",
            mem_deltas.to_str().unwrap(),
            "--json-report",
            mem_report_path.to_str().unwrap(),
        ])
        .output()
        .expect("spawn antelope-node replay (mem)");

    assert!(
        out_mem.status.success(),
        "mem replay MUST exit 0, got {:?}\nstdout:\n{}\nstderr:\n{}",
        out_mem.status,
        String::from_utf8_lossy(&out_mem.stdout),
        String::from_utf8_lossy(&out_mem.stderr)
    );

    let mem_report = read_json_file(&mem_report_path);
    assert_eq!(mem_report["network"], "telos-testnet");
    assert_eq!(mem_report["chain_id"], GOLDEN_CHAIN_ID);
    assert_eq!(mem_report["backend"], "mem");
    assert_eq!(mem_report["snapshot_block_num"], GOLDEN_SNAP_BLOCK_NUM);
    assert_eq!(mem_report["blocks_replayed"], 2);
    assert_eq!(mem_report["txs_applied"], 1);
    assert!(
        mem_report["actions_executed"].as_u64().unwrap() >= 5,
        "expected >= 5 executed actions (onblock + claimrewards + transfer + 2 notifications), got {}",
        mem_report["actions_executed"]
    );
    assert_eq!(mem_report["qcs_verified"], 2);
    assert_eq!(mem_report["head_block_num"], GOLDEN_BLOCK_130_NUM);
    assert_eq!(mem_report["lib_final"], GOLDEN_SNAP_BLOCK_NUM);
    assert_eq!(mem_report["snapshot_diffs"], 0);
    assert_eq!(mem_report["delta_diffs"], 0);

    // Verify exported snapshot file exists and matches reported SHA-256 byte-for-byte!
    let exported_bytes = fs::read(&mem_export).expect("read exported mem snapshot");
    assert!(
        !exported_bytes.is_empty(),
        "exported v8 snapshot must be non-empty"
    );
    let actual_sha = sha256(&exported_bytes).to_string();
    assert_eq!(
        mem_report["exported_snapshot_sha256"].as_str(),
        Some(actual_sha.as_str()),
        "JSON report exported_snapshot_sha256 MUST match actual exported file SHA-256"
    );

    let deltas_text = fs::read_to_string(&mem_deltas).expect("read exported SHiP deltas NDJSON");
    let delta_lines: Vec<&str> = deltas_text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .collect();
    assert_eq!(
        delta_lines.len(),
        2,
        "expected 2 NDJSON SHiP delta records (blocks 458494129 and 458494130), got {}",
        delta_lines.len()
    );

    // -------------------------------------------------------------------------
    // 2. Convert golden JSON blocks to compact binary `ABLG\x01` format, replay
    //    on `redb` backend, and verify 0-diff Layer 5 `--compare-snapshot` AND
    //    0-diff Layer 4 `--verify-ship-deltas`!
    // -------------------------------------------------------------------------
    let raw_blocks = read_blocks_file(&blocks_json_path).expect("parse golden JSON blocks");
    assert_eq!(raw_blocks.len(), 2);
    let bin_blocks_path = ws.path("golden_blocks.ablg");
    write_binary_blocks_file(&bin_blocks_path, &raw_blocks).expect("write ABLG v1 blocks file");

    let redb_path = ws.path("replay_state.redb");
    let redb_export = ws.path("post_130_redb.bin");
    let redb_report_path = ws.path("report_redb.json");

    let out_redb = Command::new(node_bin())
        .args([
            "replay",
            "--spec",
            spec_path.to_str().unwrap(),
            "--snapshot",
            snap_path.to_str().unwrap(),
            "--blocks-file",
            bin_blocks_path.to_str().unwrap(),
            "--backend",
            "redb",
            "--redb-path",
            redb_path.to_str().unwrap(),
            "--export-snapshot",
            redb_export.to_str().unwrap(),
            "--compare-snapshot",
            mem_export.to_str().unwrap(),
            "--verify-ship-deltas",
            mem_deltas.to_str().unwrap(),
            "--json-report",
            redb_report_path.to_str().unwrap(),
        ])
        .output()
        .expect("spawn antelope-node replay (redb + compare + verify-deltas)");

    assert!(
        out_redb.status.success(),
        "redb replay with matching compare-snapshot + verify-ship-deltas MUST exit 0, got {:?}\nstdout:\n{}\nstderr:\n{}",
        out_redb.status,
        String::from_utf8_lossy(&out_redb.stdout),
        String::from_utf8_lossy(&out_redb.stderr)
    );
    let redb_report = read_json_file(&redb_report_path);
    assert_eq!(redb_report["backend"], "redb");
    assert_eq!(redb_report["blocks_replayed"], 2);
    assert_eq!(redb_report["head_block_num"], GOLDEN_BLOCK_130_NUM);
    assert_eq!(redb_report["snapshot_diffs"], 0);
    assert_eq!(redb_report["delta_diffs"], 0);
    assert_eq!(
        redb_report["exported_snapshot_sha256"], mem_report["exported_snapshot_sha256"],
        "MemBackend and RedbBackend post-replay snapshots MUST have identical SHA-256"
    );

    // -------------------------------------------------------------------------
    // 3. Flip 1 SINGLE BIT inside `eosio.bpay`'s post-replay TLOS balance in the
    //    expected comparison snapshot -> MUST exit NON-ZERO AND report snapshot_diffs > 0!
    // -------------------------------------------------------------------------
    let mut tampered_snap = exported_bytes.clone();
    let balance_needle = BPAY_BALANCE_AFTER_129.to_le_bytes();
    let flip_pos = find_subslice(&tampered_snap, &balance_needle)
        .expect("post-replay snapshot must contain eosio.bpay balance bytes");
    tampered_snap[flip_pos] ^= 0x01; // Flip 1 single bit (0.0001 TLOS difference, valid v8 framing!)
    let tampered_snap_path = ws.path("tampered_expected.bin");
    fs::write(&tampered_snap_path, &tampered_snap).expect("write tampered expected snapshot");

    let diff_report_path = ws.path("report_tampered_snap.json");
    let out_tampered = Command::new(node_bin())
        .args([
            "replay",
            "--spec",
            spec_path.to_str().unwrap(),
            "--snapshot",
            snap_path.to_str().unwrap(),
            "--blocks-file",
            bin_blocks_path.to_str().unwrap(),
            "--backend",
            "mem",
            "--compare-snapshot",
            tampered_snap_path.to_str().unwrap(),
            "--json-report",
            diff_report_path.to_str().unwrap(),
        ])
        .output()
        .expect("spawn antelope-node replay (1-bit tampered compare-snapshot)");

    assert!(
        !out_tampered.status.success(),
        "antelope-node replay MUST exit non-zero when 1 bit is flipped in --compare-snapshot!"
    );
    let diff_report = read_json_file(&diff_report_path);
    assert!(
        diff_report["snapshot_diffs"].as_u64().unwrap_or(0) >= 1,
        "JSON report written before non-zero exit MUST record snapshot_diffs >= 1, got: {diff_report}"
    );

    // -------------------------------------------------------------------------
    // 4. Flip 1 nibble in a recorded SHiP delta payload -> `--verify-ship-deltas`
    //    MUST exit NON-ZERO AND report delta_diffs >= 1!
    // -------------------------------------------------------------------------
    let mut parsed_first: Value = serde_json::from_str(delta_lines[0]).expect("parse delta line 0");
    // Flip 1 hex char in the emitted `ship_bytes_hex` (or first delta entry's `data_hex`).
    let mut mutated_delta = false;
    if let Some(hex_str) = parsed_first
        .get("ship_bytes_hex")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
    {
        let mut chars: Vec<char> = hex_str.chars().collect();
        let last = chars.len() - 1;
        chars[last] = if chars[last] == '0' { '1' } else { '0' };
        parsed_first["ship_bytes_hex"] = Value::String(chars.into_iter().collect());
        mutated_delta = true;
    }
    if !mutated_delta
        && let Some(first_entry) = parsed_first
            .get_mut("deltas")
            .and_then(Value::as_array_mut)
            .and_then(|arr| arr.first_mut())
        && let Some(data_hex) = first_entry
            .get("data_hex")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    {
        let mut chars: Vec<char> = data_hex.chars().collect();
        if let Some(ch) = chars.last_mut() {
            *ch = if *ch == '0' { '1' } else { '0' };
            first_entry["data_hex"] = Value::String(chars.into_iter().collect());
            mutated_delta = true;
        }
    }
    assert!(
        mutated_delta,
        "could not locate hex payload in SHiP delta NDJSON record: {}",
        delta_lines[0]
    );

    let tampered_deltas_path = ws.path("tampered_deltas.ndjson");
    let tampered_ndjson = format!(
        "{}\n{}\n",
        serde_json::to_string(&parsed_first).unwrap(),
        delta_lines[1]
    );
    fs::write(&tampered_deltas_path, tampered_ndjson).expect("write tampered deltas");

    let delta_diff_report_path = ws.path("report_tampered_deltas.json");
    let out_delta_tampered = Command::new(node_bin())
        .args([
            "replay",
            "--spec",
            spec_path.to_str().unwrap(),
            "--snapshot",
            snap_path.to_str().unwrap(),
            "--blocks-file",
            bin_blocks_path.to_str().unwrap(),
            "--backend",
            "mem",
            "--verify-ship-deltas",
            tampered_deltas_path.to_str().unwrap(),
            "--json-report",
            delta_diff_report_path.to_str().unwrap(),
        ])
        .output()
        .expect("spawn antelope-node replay (tampered verify-ship-deltas)");

    assert!(
        !out_delta_tampered.status.success(),
        "antelope-node replay MUST exit non-zero when a SHiP delta payload is tampered!"
    );
    let delta_diff_report = read_json_file(&delta_diff_report_path);
    assert!(
        delta_diff_report["delta_diffs"].as_u64().unwrap_or(0) >= 1,
        "JSON report MUST record delta_diffs >= 1, got: {delta_diff_report}"
    );
}

#[test]
fn replay_cli_rejects_insecure_http_bad_sha256_wrong_chain_id_and_enforces_max_blocks() {
    let ws = TempWorkspace::new("hardening");
    let (spec_path, snap_path, blocks_json_path) = golden_paths();

    // 1. Plain `http://` `--snapshot` MUST be rejected without `--allow-insecure-http`.
    let out_http = Command::new(node_bin())
        .args([
            "replay",
            "--spec",
            spec_path.to_str().unwrap(),
            "--snapshot",
            "http://127.0.0.1:1/snapshot.bin",
            "--blocks-file",
            blocks_json_path.to_str().unwrap(),
        ])
        .output()
        .expect("spawn replay with plain http");
    assert!(
        !out_http.status.success(),
        "plain http:// --snapshot MUST fail without --allow-insecure-http"
    );

    // 2. Wrong `--snapshot-sha256` MUST fail.
    let out_sha = Command::new(node_bin())
        .args([
            "replay",
            "--spec",
            spec_path.to_str().unwrap(),
            "--snapshot",
            snap_path.to_str().unwrap(),
            "--snapshot-sha256",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "--blocks-file",
            blocks_json_path.to_str().unwrap(),
        ])
        .output()
        .expect("spawn replay with wrong snapshot-sha256");
    assert!(
        !out_sha.status.success(),
        "mismatched --snapshot-sha256 MUST fail"
    );

    // 3. Mismatched `--chain-id` MUST fail.
    let out_cid = Command::new(node_bin())
        .args([
            "replay",
            "--spec",
            spec_path.to_str().unwrap(),
            "--chain-id",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "--snapshot",
            snap_path.to_str().unwrap(),
            "--blocks-file",
            blocks_json_path.to_str().unwrap(),
        ])
        .output()
        .expect("spawn replay with wrong chain-id");
    assert!(!out_cid.status.success(), "mismatched --chain-id MUST fail");

    // 4. `--max-blocks 1` stops cleanly at block #458,494,129, AND comparing height #458,494,129
    //    against the full #458,494,130 snapshot MUST exit non-zero!
    let snap_130 = ws.path("snap_130.bin");
    let out_full = Command::new(node_bin())
        .args([
            "replay",
            "--spec",
            spec_path.to_str().unwrap(),
            "--snapshot",
            snap_path.to_str().unwrap(),
            "--blocks-file",
            blocks_json_path.to_str().unwrap(),
            "--export-snapshot",
            snap_130.to_str().unwrap(),
        ])
        .output()
        .expect("spawn full 2-block replay");
    assert!(out_full.status.success());

    let report_129_path = ws.path("report_129.json");
    let out_129 = Command::new(node_bin())
        .args([
            "replay",
            "--spec",
            spec_path.to_str().unwrap(),
            "--snapshot",
            snap_path.to_str().unwrap(),
            "--blocks-file",
            blocks_json_path.to_str().unwrap(),
            "--max-blocks",
            "1",
            "--json-report",
            report_129_path.to_str().unwrap(),
        ])
        .output()
        .expect("spawn --max-blocks 1 replay");
    assert!(out_129.status.success());
    let rep_129 = read_json_file(&report_129_path);
    assert_eq!(rep_129["blocks_replayed"], 1);
    assert_eq!(rep_129["head_block_num"], GOLDEN_BLOCK_129_NUM);

    let out_mismatch_height = Command::new(node_bin())
        .args([
            "replay",
            "--spec",
            spec_path.to_str().unwrap(),
            "--snapshot",
            snap_path.to_str().unwrap(),
            "--blocks-file",
            blocks_json_path.to_str().unwrap(),
            "--max-blocks",
            "1",
            "--compare-snapshot",
            snap_130.to_str().unwrap(),
        ])
        .output()
        .expect("spawn height-mismatch compare-snapshot");
    assert!(
        !out_mismatch_height.status.success(),
        "comparing block #458,494,129 state against block #458,494,130 snapshot MUST exit non-zero"
    );
}
