//! End-to-end CLI check that offline bulk commands report periodic progress on `stderr`
//! while keeping `--json` `stdout` strictly machine-readable.

use std::path::Path;
use std::process::Command;
use std::str::FromStr;

use antelope_node::block_log::BlockLog;
use antelope_node::ship_server::{BlockPosition, ShipBlockRecord};
use antelope_node::ship_store::{ShipDiskStore, ShipStorageFormat};
use antelope_primitives::{
    BlockHeader, BlockSlot, Checksum256, FcEncode, Name, SignedBlock, SignedBlockHeader,
    WireSignature,
};

fn antelope_node() -> &'static str {
    env!("CARGO_BIN_EXE_antelope-node")
}

fn write_blocks(src: &Path, count: u32) {
    let mut log = BlockLog::open(src).expect("open NativeV1 blocks");
    let mut prev = {
        let mut bytes = [0x11u8; 32];
        bytes[0..4].copy_from_slice(&99u32.to_be_bytes());
        Checksum256::from_bytes(bytes)
    };
    for offset in 0..count {
        let block_num = 100 + offset;
        let sb = SignedBlock {
            signed_header: SignedBlockHeader {
                header: BlockHeader {
                    timestamp: BlockSlot::new(1000 + block_num),
                    producer: Name::from_str("proda").unwrap(),
                    confirmed: offset as u16,
                    previous: prev,
                    transaction_mroot: Checksum256::ZERO,
                    action_mroot: Checksum256::ZERO,
                    schedule_version: 1,
                    new_producers: None,
                    header_extensions: Vec::new(),
                },
                producer_signature: WireSignature::K1([0u8; 65]),
            },
            transactions: Vec::new(),
            block_extensions: Vec::new(),
        };
        let raw = sb.to_fc_bytes().expect("encode block");
        let id = sb.block_id().expect("block id");
        log.append_raw(block_num, id, &raw).expect("append block");
        prev = id;
    }
    log.sync_all().expect("sync blocks");
}

fn write_ship(src: &Path, count: u32) {
    let mut store = ShipDiskStore::open(src).expect("open NativeV1 ship");
    for offset in 0..count {
        let block_num = 10 + offset;
        let mut id_bytes = [0x33u8; 32];
        id_bytes[0..4].copy_from_slice(&block_num.to_be_bytes());
        let mut prev_bytes = [0x33u8; 32];
        prev_bytes[0..4].copy_from_slice(&(block_num - 1).to_be_bytes());
        let id = Checksum256::from_bytes(id_bytes);
        let rec = ShipBlockRecord {
            block_num,
            block_id: id,
            prev_block_id: Some(Checksum256::from_bytes(prev_bytes)),
            raw_block: Some(vec![0x11; 64]),
            traces: Some(vec![0x22; 128]),
            deltas: Some(vec![0x33; 256]),
            finality_data: Some(vec![0x44; 48]),
        };
        store
            .replace_or_append_with_lib(
                &rec,
                BlockPosition {
                    block_num,
                    block_id: id,
                },
            )
            .expect("append ship block");
    }
    store.sync_all().expect("sync ship");
}

#[test]
fn blocks_and_ship_repack_cli_report_progress_on_stderr_and_keep_json_stdout_clean() {
    let root = tempfile::tempdir().expect("create temp workspace");
    let blocks_src = root.path().join("blocks-src");
    let blocks_dst = root.path().join("blocks-dst");
    write_blocks(&blocks_src, 200);

    let output = Command::new(antelope_node())
        .args(["blocks", "repack", "--src"])
        .arg(&blocks_src)
        .arg("--dst")
        .arg(&blocks_dst)
        .args([
            "--to",
            "native-v2",
            "--from",
            "native-v1",
            "--stride",
            "0",
            "--verify",
            "--json",
        ])
        .output()
        .expect("run blocks repack");
    assert!(
        output.status.success(),
        "blocks repack failed:\nstderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let report: serde_json::Value =
        serde_json::from_str(stdout.trim()).expect("blocks repack stdout must be pure JSON");
    assert_eq!(report["blocks_processed"], 200);
    assert_eq!(report["verified_blocks"], 200);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("blocks repack:"), "stderr:\n{stderr}");
    assert!(stderr.contains("blocks verify:"), "stderr:\n{stderr}");
    assert!(stderr.contains("/200 blocks"), "stderr:\n{stderr}");
    assert!(stderr.contains("written "), "stderr:\n{stderr}");
    assert!(stderr.contains("blocks/s"), "stderr:\n{stderr}");
    assert!(stderr.contains("ETA"), "stderr:\n{stderr}");

    let ship_src = root.path().join("ship-src");
    let ship_dst = root.path().join("ship-dst");
    write_ship(&ship_src, 200);
    let output = Command::new(antelope_node())
        .args(["ship", "repack", "--src"])
        .arg(&ship_src)
        .arg("--dst")
        .arg(&ship_dst)
        .args([
            "--to",
            "native-v2",
            "--from",
            "native-v1",
            "--stride",
            "0",
            "--verify",
            "--json",
        ])
        .output()
        .expect("run ship repack");
    assert!(
        output.status.success(),
        "ship repack failed:\nstderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        ShipDiskStore::open(&ship_dst)
            .expect("reopen ship dst")
            .format(),
        ShipStorageFormat::NativeV2
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let report: serde_json::Value =
        serde_json::from_str(stdout.trim()).expect("ship repack stdout must be pure JSON");
    assert_eq!(report["blocks_processed"], 200);
    assert_eq!(report["verified_blocks"], 200);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("ship repack:"), "stderr:\n{stderr}");
    assert!(stderr.contains("ship verify:"), "stderr:\n{stderr}");
    assert!(stderr.contains("/200 blocks"), "stderr:\n{stderr}");
    assert!(stderr.contains("written "), "stderr:\n{stderr}");
}
