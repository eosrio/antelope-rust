//! Adversarial & end-to-end persistence tests for [`ShipDiskStore`] and disk-backed
//! [`ShipArchive`] / [`ShipServer`] (SHiP v1).
//!
//! Covers:
//! 1. Restart persistence across cold reopen with zero in-memory payload caching + live
//!    WebSocket `get_status_v{0,1}` / `get_blocks_v1` streaming seamlessly from disk to live tip.
//! 2. Crash recovery: torn record tails, flipped CRC-32 bytes, deleted/corrupted
//!    `ship_history.index` rebuild, torn file headers, invalid magic rejection, and on-read
//!    bit-rot detection.
//! 3. Reversible fork rewinds (both `record_block` replacement and explicit `truncate_from`),
//!    live WebSocket fork cursor rewind, post-restart fork verification, and `have_positions`
//!    fork reconciliation from the disk index.
//! 4. `finality_data_history` server/archive gating and sparse per-stream range tracking across
//!    restarts.
//! 5. `irreversible_only` gating across restart, reversible fork replacement, and live LIB
//!    advancement.
//! 6. Sliding `retain_blocks` window enforcement across RAM + disk + reopen and multi-threaded
//!    concurrent `O(1)` positioned disk reads.
//! 7. Backward-compatible per-record zlib compression (`>= 3x` shrinkage on realistic SHiP
//!    payloads, mixed legacy v1 + compressed replay over live WebSocket, decompression-bomb /
//!    corrupt-zlib / length-mismatch rejection) and crash-safe physical compaction when
//!    `retain_blocks` is exceeded.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use antelope_finality::crc32_ieee;
use antelope_node::ship_server::{
    BlockPosition, GetBlocksRequestV0, GetBlocksRequestV1, SHIP_ABI_JSON, ShipArchive,
    ShipBlockRecord, ShipRequest, ShipResult, ShipServer, ShipServerConfig, ShipWsClient,
};
use antelope_node::ship_store::{
    HYBRID_CUTOFF_FILENAME, SHIP_INDEX_FILENAME, SHIP_LOG_FILENAME, SHIP_LOG_MAGIC,
    SHIP_LOG_VERSION, ShipDiskStore, ShipDiskStoreConfig, ShipDiskStoreOptions, ShipStorageFormat,
    ShipStoreError, ShipStreamMask, detect_ship_storage_format,
};
use antelope_primitives::Checksum256;
use flate2::Compression;
use flate2::write::ZlibEncoder;

fn loopback_ephemeral() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

fn block_id(num: u32, fork_salt: u8) -> Checksum256 {
    let mut bytes = [fork_salt; 32];
    bytes[0..4].copy_from_slice(&num.to_be_bytes());
    Checksum256::from_bytes(bytes)
}

fn make_record(num: u32, fork_salt: u8, prev_salt: u8, with_finality: bool) -> ShipBlockRecord {
    ShipBlockRecord {
        block_num: num,
        block_id: block_id(num, fork_salt),
        prev_block_id: (num > 1).then(|| block_id(num - 1, prev_salt)),
        raw_block: Some(format!("signed-block-{num}-fork-{fork_salt:02x}").into_bytes()),
        traces: Some(format!("traces-{num}-fork-{fork_salt:02x}").into_bytes()),
        deltas: Some(format!("deltas-{num}-fork-{fork_salt:02x}").into_bytes()),
        finality_data: with_finality
            .then(|| format!("finality-{num}-fork-{fork_salt:02x}").into_bytes()),
    }
}

#[tokio::test]
async fn restart_persistence_zero_ram_cache_and_live_ws_streaming() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let chain_id = block_id(0, 0xCA);

    // Phase 1: Write 25 blocks with a tiny 2-block in-memory hot cache.
    {
        let disk = ShipDiskStore::open(tmp.path()).expect("open fresh disk store");
        let archive = ShipArchive::with_disk_store(chain_id, 2, true, true, true, disk);

        for bn in 100u32..=124 {
            let rec = make_record(bn, 0xA1, 0xA1, true);
            let head = BlockPosition {
                block_num: bn,
                block_id: rec.block_id,
            };
            let lib = BlockPosition {
                block_num: bn - 3,
                block_id: block_id(bn - 3, 0xA1),
            };
            archive
                .try_record_block(rec, head, lib)
                .expect("persist block");
        }

        // Only 2 blocks live in RAM, yet historical block 100 is served directly from disk!
        assert_eq!(archive.retained_len(), 2);
        assert_eq!(
            archive.get_block(100),
            Some(make_record(100, 0xA1, 0xA1, true))
        );
        archive.sync_disk().expect("sync disk");
    }

    // Phase 2: Cold restart with ZERO in-memory block payload caching (`max_in_memory_blocks = 0`).
    let reopened_disk = ShipDiskStore::open(tmp.path()).expect("reopen disk store");
    assert_eq!(reopened_disk.stats().truncated_tail_bytes, 0);
    assert!(!reopened_disk.stats().index_rebuilt);
    assert_eq!(reopened_disk.stats().total_block_count, 25);

    let archive = ShipArchive::with_disk_store(chain_id, 0, true, true, true, reopened_disk);
    assert_eq!(archive.retained_len(), 0);

    let cfg = ShipServerConfig::new(loopback_ephemeral());
    let handle = ShipServer::bind(cfg, archive.clone())
        .await
        .expect("bind ShipServer");

    let (mut client, abi) =
        ShipWsClient::connect(handle.local_addr(), Duration::from_secs(5), 4 * 1024 * 1024)
            .await
            .expect("WS connect");
    assert_eq!(abi, SHIP_ABI_JSON);

    // Verify `get_status_v0` and `get_status_v1` immediately after cold restart.
    client
        .send_request(&ShipRequest::GetStatusV0)
        .await
        .expect("send status v0");
    match client.recv_result().await.expect("recv status v0") {
        ShipResult::GetStatusV0(s0) => {
            assert_eq!(s0.head.block_num, 124);
            assert_eq!(s0.head.block_id, block_id(124, 0xA1));
            assert_eq!(s0.last_irreversible.block_num, 121);
            assert_eq!(s0.last_irreversible.block_id, block_id(121, 0xA1));
            assert_eq!(s0.chain_id, chain_id);
            assert_eq!(s0.trace_begin_block, 100);
            assert_eq!(s0.trace_end_block, 125);
            assert_eq!(s0.chain_state_begin_block, 100);
            assert_eq!(s0.chain_state_end_block, 125);
        }
        other => panic!("expected GetStatusV0, got {other:?}"),
    }

    client
        .send_request(&ShipRequest::GetStatusV1)
        .await
        .expect("send status v1");
    match client.recv_result().await.expect("recv status v1") {
        ShipResult::GetStatusV1(s1) => {
            assert_eq!(s1.base.head.block_num, 124);
            assert_eq!(s1.base.last_irreversible.block_num, 121);
            assert_eq!(s1.base.trace_begin_block, 100);
            assert_eq!(s1.base.trace_end_block, 125);
            assert_eq!(s1.base.chain_state_begin_block, 100);
            assert_eq!(s1.base.chain_state_end_block, 125);
            assert_eq!(s1.finality_data_begin_block, 100);
            assert_eq!(s1.finality_data_end_block, 125);
        }
        other => panic!("expected GetStatusV1, got {other:?}"),
    }

    // Stream all 25 disk-persisted blocks with credit-based backpressure (`max_messages_in_flight = 5`).
    client
        .send_request(&ShipRequest::GetBlocksV1(GetBlocksRequestV1 {
            base: GetBlocksRequestV0 {
                start_block_num: 100,
                end_block_num: 126,
                max_messages_in_flight: 5,
                have_positions: vec![],
                irreversible_only: false,
                fetch_block: true,
                fetch_traces: true,
                fetch_deltas: true,
            },
            fetch_finality_data: true,
        }))
        .await
        .expect("send get_blocks_v1");

    for bn in 100u32..=124 {
        let res = client.recv_result().await.expect("recv persisted block");
        let expected = make_record(bn, 0xA1, 0xA1, true);
        match res {
            ShipResult::GetBlocksV1(b) => {
                assert_eq!(
                    b.base.this_block,
                    Some(BlockPosition {
                        block_num: bn,
                        block_id: expected.block_id,
                    })
                );
                assert_eq!(
                    b.base.prev_block,
                    Some(BlockPosition {
                        block_num: bn - 1,
                        block_id: expected.prev_block_id.unwrap(),
                    })
                );
                assert_eq!(b.base.block, expected.raw_block);
                assert_eq!(b.base.traces, expected.traces);
                assert_eq!(b.base.deltas, expected.deltas);
                assert_eq!(b.finality_data, expected.finality_data);
            }
            other => panic!("expected GetBlocksV1 for block {bn}, got {other:?}"),
        }
        if (bn - 100) % 5 == 4 {
            client
                .send_request(&ShipRequest::GetBlocksAckV0 { num_messages: 5 })
                .await
                .expect("ack 5");
        }
    }

    // Seamless transition from disk replay to live tip streaming!
    let live_rec = make_record(125, 0xA1, 0xA1, true);
    archive
        .try_record_block(
            live_rec.clone(),
            BlockPosition {
                block_num: 125,
                block_id: live_rec.block_id,
            },
            BlockPosition {
                block_num: 122,
                block_id: block_id(122, 0xA1),
            },
        )
        .expect("record live block 125");
    assert_eq!(archive.retained_len(), 0, "zero-RAM cache stays empty");

    match client.recv_result().await.expect("recv live block 125") {
        ShipResult::GetBlocksV1(b) => {
            assert_eq!(b.base.this_block.unwrap().block_num, 125);
            assert_eq!(b.base.block, live_rec.raw_block);
            assert_eq!(b.base.traces, live_rec.traces);
            assert_eq!(b.base.deltas, live_rec.deltas);
            assert_eq!(b.finality_data, live_rec.finality_data);
        }
        other => panic!("expected live GetBlocksV1 block 125, got {other:?}"),
    }

    client.close().await.expect("close client");
    handle.wait_stopped().await;
}

#[tokio::test]
async fn torn_tail_recovery_corrupted_crc_and_missing_index_rebuild() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let chain_id = block_id(0, 0xCB);

    {
        let mut store = ShipDiskStore::open(tmp.path()).expect("open");
        for bn in 500u32..=509 {
            let rec = make_record(bn, 0xB1, 0xB1, true);
            store
                .append_with_lib(
                    &rec,
                    BlockPosition {
                        block_num: bn - 2,
                        block_id: block_id(bn - 2, 0xB1),
                    },
                )
                .expect("append");
        }
    }

    // 1. Append a partial 60-byte torn record to `ship_history.log` and DELETE `ship_history.index`.
    {
        let mut f = OpenOptions::new()
            .append(true)
            .open(tmp.path().join(SHIP_LOG_FILENAME))
            .unwrap();
        f.write_all(&[0xAB; 60]).unwrap();
        f.sync_all().unwrap();
        fs::remove_file(tmp.path().join(SHIP_INDEX_FILENAME)).unwrap();
    }

    {
        let recovered = ShipDiskStore::open(tmp.path()).expect("recover torn tail + missing index");
        let stats = recovered.stats();
        assert_eq!(stats.truncated_tail_bytes, 60);
        assert!(stats.index_rebuilt);
        assert_eq!(stats.total_block_count, 10);
        assert_eq!(stats.first_block_num, 500);
        assert_eq!(stats.last_block_num, 509);
        assert_eq!(recovered.head().block_num, 509);
        assert_eq!(recovered.last_irreversible().block_num, 507);

        // Verify live WS server serves recovered blocks cleanly.
        let archive = ShipArchive::with_disk_store(chain_id, 0, true, true, true, recovered);
        let handle = ShipServer::bind(ShipServerConfig::new(loopback_ephemeral()), archive)
            .await
            .expect("bind");
        let (mut client, _) =
            ShipWsClient::connect(handle.local_addr(), Duration::from_secs(5), 1024 * 1024)
                .await
                .expect("connect");
        client
            .send_request(&ShipRequest::GetStatusV1)
            .await
            .expect("status");
        match client.recv_result().await.expect("status reply") {
            ShipResult::GetStatusV1(s) => {
                assert_eq!(s.base.head.block_num, 509);
                assert_eq!(s.base.trace_begin_block, 500);
                assert_eq!(s.base.trace_end_block, 510);
                assert_eq!(s.finality_data_begin_block, 500);
                assert_eq!(s.finality_data_end_block, 510);
            }
            other => panic!("unexpected status: {other:?}"),
        }
        client.close().await.unwrap();
        handle.wait_stopped().await;
    }

    // 2. Append block 510, then flip 1 byte inside block 510's payload (CRC-32 mismatch)
    //    AND corrupt `ship_history.index`.
    let log_len_before_510 = fs::metadata(tmp.path().join(SHIP_LOG_FILENAME))
        .unwrap()
        .len();
    {
        let mut store = ShipDiskStore::open(tmp.path()).expect("reopen clean");
        assert_eq!(store.stats().truncated_tail_bytes, 0);
        assert!(!store.stats().index_rebuilt);
        store
            .append_with_lib(
                &make_record(510, 0xB1, 0xB1, true),
                BlockPosition {
                    block_num: 508,
                    block_id: block_id(508, 0xB1),
                },
            )
            .unwrap();
    }
    let log_len_after_510 = fs::metadata(tmp.path().join(SHIP_LOG_FILENAME))
        .unwrap()
        .len();
    assert!(log_len_after_510 > log_len_before_510);
    {
        let mut log_f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(tmp.path().join(SHIP_LOG_FILENAME))
            .unwrap();
        // Flip a byte inside record 510's body (well before the 4-byte CRC trailer).
        log_f.seek(SeekFrom::Start(log_len_after_510 - 10)).unwrap();
        log_f.write_all(&[0xFF]).unwrap();
        log_f.sync_all().unwrap();

        let mut idx_f = OpenOptions::new()
            .write(true)
            .open(tmp.path().join(SHIP_INDEX_FILENAME))
            .unwrap();
        idx_f.seek(SeekFrom::Start(0)).unwrap();
        idx_f.write_all(&[0x99; 40]).unwrap();
        idx_f.sync_all().unwrap();
    }

    {
        let mut recovered = ShipDiskStore::open(tmp.path()).expect("recover CRC mismatch tail");
        assert_eq!(
            recovered.stats().truncated_tail_bytes,
            log_len_after_510 - log_len_before_510
        );
        assert!(recovered.stats().index_rebuilt);
        assert_eq!(recovered.last_block_num(), Some(509));
        assert_eq!(recovered.last_irreversible().block_num, 507);

        // Appending a clean block 510 after recovery works seamlessly.
        recovered
            .append_with_lib(
                &make_record(510, 0xB2, 0xB1, true),
                BlockPosition {
                    block_num: 508,
                    block_id: block_id(508, 0xB1),
                },
            )
            .expect("append recovered 510");
        assert_eq!(
            recovered.get_block(510).unwrap(),
            Some(make_record(510, 0xB2, 0xB1, true))
        );
    }

    // 3. On-read bit-rot detection: corrupt block 502 while store is open -> `get_block` MUST error.
    {
        let store = ShipDiskStore::open(tmp.path()).expect("open for bit-rot test");
        assert_eq!(store.last_block_num(), Some(510));
        let mut log_f = OpenOptions::new()
            .write(true)
            .open(tmp.path().join(SHIP_LOG_FILENAME))
            .unwrap();
        // Corrupt inside first record (block 500, right after 16B file header + 128B record header).
        log_f.seek(SeekFrom::Start(16 + 128)).unwrap();
        log_f.write_all(&[0x00, 0xFF, 0xAA]).unwrap();
        log_f.sync_all().unwrap();

        let err = store.get_block(500);
        assert!(
            matches!(err, Err(ShipStoreError::Corrupt(_))),
            "bit-rot in payload must trigger CRC-32 Corrupt error, got {err:?}"
        );
    }

    // 4. Torn < 16-byte header on brand-new directory resets cleanly; bad magic rejects cleanly.
    let tmp_hdr = tempfile::tempdir().expect("tempdir hdr");
    fs::write(tmp_hdr.path().join(SHIP_LOG_FILENAME), [0x12u8; 7]).unwrap();
    let mut fresh = ShipDiskStore::open(tmp_hdr.path()).expect("reset torn header");
    assert_eq!(fresh.stats().truncated_tail_bytes, 7);
    assert_eq!(fresh.block_count(), 0);
    fresh.append(&make_record(1, 0x01, 0x01, false)).unwrap();
    assert_eq!(fresh.block_count(), 1);

    let tmp_bad = tempfile::tempdir().expect("tempdir bad magic");
    fs::write(tmp_bad.path().join(SHIP_LOG_FILENAME), b"NOTASHIP00000000").unwrap();
    assert!(matches!(
        ShipDiskStore::open(tmp_bad.path()),
        Err(ShipStoreError::Corrupt(_))
    ));
}

#[tokio::test]
async fn fork_rewind_persistence_have_positions_and_live_ws_cursor_rewind() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let chain_id = block_id(0, 0xCC);

    // Phase 1: Stream fork A (10..=15), trigger live fork B rewind at 13, then explicit truncate at 14.
    {
        let disk = ShipDiskStore::open(tmp.path()).expect("open");
        let archive = ShipArchive::with_disk_store(chain_id, 2, true, true, true, disk);

        for bn in 10u32..=15 {
            let rec = make_record(bn, 0x1A, 0x1A, true);
            archive
                .try_record_block(
                    rec.clone(),
                    BlockPosition {
                        block_num: bn,
                        block_id: rec.block_id,
                    },
                    BlockPosition {
                        block_num: bn.min(11),
                        block_id: block_id(bn.min(11), 0x1A),
                    },
                )
                .unwrap();
        }

        let handle = ShipServer::bind(ShipServerConfig::new(loopback_ephemeral()), archive.clone())
            .await
            .expect("bind");
        let (mut client, _) =
            ShipWsClient::connect(handle.local_addr(), Duration::from_secs(5), 1024 * 1024)
                .await
                .expect("connect");

        client
            .send_request(&ShipRequest::GetBlocksV1(GetBlocksRequestV1 {
                base: GetBlocksRequestV0 {
                    start_block_num: 10,
                    end_block_num: 30,
                    max_messages_in_flight: 32,
                    have_positions: vec![],
                    irreversible_only: false,
                    fetch_block: true,
                    fetch_traces: true,
                    fetch_deltas: true,
                },
                fetch_finality_data: true,
            }))
            .await
            .unwrap();

        for bn in 10u32..=15 {
            match client.recv_result().await.unwrap() {
                ShipResult::GetBlocksV1(b) => {
                    assert_eq!(b.base.this_block.unwrap().block_num, bn);
                    assert_eq!(b.base.this_block.unwrap().block_id, block_id(bn, 0x1A));
                }
                other => panic!("unexpected result: {other:?}"),
            }
        }

        // Live fork rewind at block 13 -> replaces 13..=15 with fork B (0x2B).
        let b13 = make_record(13, 0x2B, 0x1A, true);
        archive
            .try_record_block(
                b13.clone(),
                BlockPosition {
                    block_num: 13,
                    block_id: b13.block_id,
                },
                BlockPosition {
                    block_num: 11,
                    block_id: block_id(11, 0x1A),
                },
            )
            .expect("fork rewind 13_b");
        let b14 = make_record(14, 0x2B, 0x2B, true);
        archive
            .try_record_block(
                b14.clone(),
                BlockPosition {
                    block_num: 14,
                    block_id: b14.block_id,
                },
                BlockPosition {
                    block_num: 12,
                    block_id: block_id(12, 0x1A),
                },
            )
            .expect("append 14_b");

        match client.recv_result().await.expect("rewound 13_b") {
            ShipResult::GetBlocksV1(b) => {
                assert_eq!(b.base.this_block.unwrap().block_num, 13);
                assert_eq!(b.base.this_block.unwrap().block_id, block_id(13, 0x2B));
                assert_eq!(b.base.prev_block.unwrap().block_id, block_id(12, 0x1A));
                assert_eq!(b.base.block, b13.raw_block);
            }
            other => panic!("expected rewound 13_b, got {other:?}"),
        }
        match client.recv_result().await.expect("14_b") {
            ShipResult::GetBlocksV1(b) => {
                assert_eq!(b.base.this_block.unwrap().block_num, 14);
                assert_eq!(b.base.this_block.unwrap().block_id, block_id(14, 0x2B));
                assert_eq!(b.base.prev_block.unwrap().block_id, block_id(13, 0x2B));
            }
            other => panic!("expected 14_b, got {other:?}"),
        }

        // Explicit `truncate_from(14)` rolls back head to 13_b and LIB to 11, then replace with 14_c.
        let removed = archive
            .truncate_from(14)
            .expect("explicit truncate_from 14");
        assert_eq!(removed, 1);
        let mid_status = archive.status_v1();
        assert_eq!(mid_status.base.head.block_num, 13);
        assert_eq!(mid_status.base.head.block_id, block_id(13, 0x2B));
        assert_eq!(mid_status.base.last_irreversible.block_num, 11);

        let b14c = make_record(14, 0x3C, 0x2B, true);
        archive
            .try_record_block(
                b14c.clone(),
                BlockPosition {
                    block_num: 14,
                    block_id: b14c.block_id,
                },
                BlockPosition {
                    block_num: 13,
                    block_id: block_id(13, 0x2B),
                },
            )
            .expect("append 14_c");

        match client.recv_result().await.expect("rewound 14_c") {
            ShipResult::GetBlocksV1(b) => {
                assert_eq!(b.base.this_block.unwrap().block_num, 14);
                assert_eq!(b.base.this_block.unwrap().block_id, block_id(14, 0x3C));
                assert_eq!(b.base.block, b14c.raw_block);
            }
            other => panic!("expected 14_c, got {other:?}"),
        }

        client.close().await.unwrap();
        handle.wait_stopped().await;
    }

    // Phase 2: Cold restart verifies fork A block 15 is gone and `have_positions` reconciles from disk!
    {
        let reopened = ShipDiskStore::open(tmp.path()).expect("reopen after forks");
        assert_eq!(reopened.stats().total_block_count, 5); // 10, 11, 12, 13_b, 14_c
        assert!(reopened.get_block(15).unwrap().is_none());

        let archive = ShipArchive::with_disk_store(chain_id, 0, true, true, true, reopened);
        let status = archive.status_v1();
        assert_eq!(status.base.head.block_num, 14);
        assert_eq!(status.base.head.block_id, block_id(14, 0x3C));
        assert_eq!(status.base.last_irreversible.block_num, 13);
        assert_eq!(status.base.last_irreversible.block_id, block_id(13, 0x2B));
        assert_eq!(status.base.trace_begin_block, 10);
        assert_eq!(status.base.trace_end_block, 15);
        assert_eq!(status.finality_data_begin_block, 10);
        assert_eq!(status.finality_data_end_block, 15);

        let handle = ShipServer::bind(ShipServerConfig::new(loopback_ephemeral()), archive.clone())
            .await
            .expect("bind after restart");
        let (mut client, _) =
            ShipWsClient::connect(handle.local_addr(), Duration::from_secs(5), 1024 * 1024)
                .await
                .expect("connect");

        // Client claims it has (12, 0x1A) [matches] and (13, 0x1A) [stale fork A!], asking for start=14.
        // Server MUST reconcile against disk index and rewind start_block_num to 13!
        client
            .send_request(&ShipRequest::GetBlocksV1(GetBlocksRequestV1 {
                base: GetBlocksRequestV0 {
                    start_block_num: 14,
                    end_block_num: 15,
                    max_messages_in_flight: 10,
                    have_positions: vec![
                        BlockPosition {
                            block_num: 12,
                            block_id: block_id(12, 0x1A),
                        },
                        BlockPosition {
                            block_num: 13,
                            block_id: block_id(13, 0x1A),
                        },
                    ],
                    irreversible_only: false,
                    fetch_block: true,
                    fetch_traces: false,
                    fetch_deltas: false,
                },
                fetch_finality_data: true,
            }))
            .await
            .unwrap();

        match client.recv_result().await.expect("reconciled block 13_b") {
            ShipResult::GetBlocksV1(b) => {
                assert_eq!(b.base.this_block.unwrap().block_num, 13);
                assert_eq!(b.base.this_block.unwrap().block_id, block_id(13, 0x2B));
            }
            other => panic!("expected 13_b, got {other:?}"),
        }
        match client.recv_result().await.expect("reconciled block 14_c") {
            ShipResult::GetBlocksV1(b) => {
                assert_eq!(b.base.this_block.unwrap().block_num, 14);
                assert_eq!(b.base.this_block.unwrap().block_id, block_id(14, 0x3C));
            }
            other => panic!("expected 14_c, got {other:?}"),
        }

        // Full truncation to <= first_block_num clears cleanly and accepts a fresh chain start.
        assert_eq!(archive.truncate_from(10).unwrap(), 5);
        assert_eq!(archive.status_v1().base.trace_begin_block, 0);
        assert_eq!(archive.status_v1().base.trace_end_block, 0);
        let fresh_10 = make_record(10, 0x4D, 0x4D, true);
        archive
            .try_record_block(
                fresh_10.clone(),
                BlockPosition {
                    block_num: 10,
                    block_id: fresh_10.block_id,
                },
                BlockPosition {
                    block_num: 10,
                    block_id: fresh_10.block_id,
                },
            )
            .expect("fresh start after full truncate");

        client.close().await.unwrap();
        handle.wait_stopped().await;
    }

    let final_reopen = ShipDiskStore::open(tmp.path()).unwrap();
    assert_eq!(final_reopen.block_count(), 1);
    assert_eq!(
        final_reopen.get_block_id(10).unwrap(),
        Some(block_id(10, 0x4D))
    );
}

#[tokio::test]
async fn finality_data_history_toggle_and_sparse_ranges_across_restart() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let chain_id = block_id(0, 0xCD);

    // Blocks 20..=23 have NO finality_data; blocks 24..=27 DO have finality_data.
    {
        let mut disk = ShipDiskStore::open(tmp.path()).unwrap();
        for bn in 20u32..=27 {
            let rec = make_record(bn, 0x55, 0x55, bn >= 24);
            disk.append_with_lib(
                &rec,
                BlockPosition {
                    block_num: bn,
                    block_id: rec.block_id,
                },
            )
            .unwrap();
        }
    }

    // Case A: `finality_data_history = true` -> reports [24, 28) and serves bytes on 24..=27 only.
    {
        let disk = ShipDiskStore::open(tmp.path()).unwrap();
        let archive = ShipArchive::with_disk_store(chain_id, 0, true, true, true, disk);
        let mut cfg = ShipServerConfig::new(loopback_ephemeral());
        cfg.finality_data_history = true;
        let handle = ShipServer::bind(cfg, archive).await.unwrap();
        let (mut client, _) =
            ShipWsClient::connect(handle.local_addr(), Duration::from_secs(5), 1024 * 1024)
                .await
                .unwrap();

        client
            .send_request(&ShipRequest::GetStatusV1)
            .await
            .unwrap();
        match client.recv_result().await.unwrap() {
            ShipResult::GetStatusV1(s) => {
                assert_eq!(s.base.trace_begin_block, 20);
                assert_eq!(s.base.trace_end_block, 28);
                assert_eq!(s.base.chain_state_begin_block, 20);
                assert_eq!(s.base.chain_state_end_block, 28);
                assert_eq!(s.finality_data_begin_block, 24);
                assert_eq!(s.finality_data_end_block, 28);
            }
            other => panic!("unexpected status: {other:?}"),
        }

        client
            .send_request(&ShipRequest::GetBlocksV1(GetBlocksRequestV1 {
                base: GetBlocksRequestV0 {
                    start_block_num: 20,
                    end_block_num: 28,
                    max_messages_in_flight: 16,
                    have_positions: vec![],
                    irreversible_only: false,
                    fetch_block: true,
                    fetch_traces: false,
                    fetch_deltas: false,
                },
                fetch_finality_data: true,
            }))
            .await
            .unwrap();

        for bn in 20u32..=27 {
            match client.recv_result().await.unwrap() {
                ShipResult::GetBlocksV1(b) => {
                    assert_eq!(b.base.this_block.unwrap().block_num, bn);
                    if bn < 24 {
                        assert!(b.finality_data.is_none());
                    } else {
                        assert_eq!(
                            b.finality_data,
                            make_record(bn, 0x55, 0x55, true).finality_data
                        );
                    }
                }
                other => panic!("unexpected block: {other:?}"),
            }
        }

        client.close().await.unwrap();
        handle.wait_stopped().await;
    }

    // Case B: `finality_data_history = false` -> status reports (0, 0) and blocks omit finality_data.
    {
        let disk = ShipDiskStore::open(tmp.path()).unwrap();
        let archive = ShipArchive::with_disk_store(chain_id, 0, true, true, true, disk);
        let mut cfg = ShipServerConfig::new(loopback_ephemeral());
        cfg.finality_data_history = false;
        let handle = ShipServer::bind(cfg, archive).await.unwrap();
        let (mut client, _) =
            ShipWsClient::connect(handle.local_addr(), Duration::from_secs(5), 1024 * 1024)
                .await
                .unwrap();

        client
            .send_request(&ShipRequest::GetStatusV1)
            .await
            .unwrap();
        match client.recv_result().await.unwrap() {
            ShipResult::GetStatusV1(s) => {
                assert_eq!(s.base.trace_begin_block, 20);
                assert_eq!(s.base.trace_end_block, 28);
                assert_eq!(s.finality_data_begin_block, 0);
                assert_eq!(s.finality_data_end_block, 0);
            }
            other => panic!("unexpected status: {other:?}"),
        }

        client
            .send_request(&ShipRequest::GetBlocksV1(GetBlocksRequestV1 {
                base: GetBlocksRequestV0 {
                    start_block_num: 24,
                    end_block_num: 28,
                    max_messages_in_flight: 10,
                    have_positions: vec![],
                    irreversible_only: false,
                    fetch_block: true,
                    fetch_traces: false,
                    fetch_deltas: false,
                },
                fetch_finality_data: true,
            }))
            .await
            .unwrap();

        for bn in 24u32..=27 {
            match client.recv_result().await.unwrap() {
                ShipResult::GetBlocksV1(b) => {
                    assert_eq!(b.base.this_block.unwrap().block_num, bn);
                    assert!(
                        b.finality_data.is_none(),
                        "finality_data must be suppressed when finality_data_history=false"
                    );
                }
                other => panic!("unexpected block: {other:?}"),
            }
        }

        client.close().await.unwrap();
        handle.wait_stopped().await;
    }
}

#[tokio::test]
async fn irreversible_only_gating_across_restart_fork_and_lib_advance() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let chain_id = block_id(0, 0xCE);

    // Persist blocks 30..=36 with LIB = 32 (blocks 33..=36 are reversible).
    {
        let mut disk = ShipDiskStore::open(tmp.path()).unwrap();
        for bn in 30u32..=36 {
            let rec = make_record(bn, 0x6A, 0x6A, true);
            let lib_bn = bn.min(32);
            disk.append_with_lib(
                &rec,
                BlockPosition {
                    block_num: lib_bn,
                    block_id: block_id(lib_bn, 0x6A),
                },
            )
            .unwrap();
        }
    }

    // Reopen from disk and connect an `irreversible_only = true` subscriber.
    let disk = ShipDiskStore::open(tmp.path()).unwrap();
    let archive = ShipArchive::with_disk_store(chain_id, 0, true, true, true, disk);
    let handle = ShipServer::bind(ShipServerConfig::new(loopback_ephemeral()), archive.clone())
        .await
        .unwrap();

    let (mut client, _) =
        ShipWsClient::connect(handle.local_addr(), Duration::from_secs(5), 1024 * 1024)
            .await
            .unwrap();

    client
        .send_request(&ShipRequest::GetBlocksV1(GetBlocksRequestV1 {
            base: GetBlocksRequestV0 {
                start_block_num: 30,
                end_block_num: 50,
                max_messages_in_flight: 100,
                have_positions: vec![],
                irreversible_only: true,
                fetch_block: true,
                fetch_traces: true,
                fetch_deltas: true,
            },
            fetch_finality_data: true,
        }))
        .await
        .unwrap();

    // Must receive blocks 30, 31, 32 from disk and stop before reversible block 33!
    for bn in 30u32..=32 {
        match client.recv_result().await.unwrap() {
            ShipResult::GetBlocksV1(b) => {
                assert_eq!(b.base.this_block.unwrap().block_num, bn);
                assert_eq!(b.base.this_block.unwrap().block_id, block_id(bn, 0x6A));
            }
            other => panic!("expected block {bn}, got {other:?}"),
        }
    }
    let blocked = tokio::time::timeout(Duration::from_millis(120), client.recv_result()).await;
    assert!(
        blocked.is_err(),
        "irreversible_only client must NOT receive reversible block 33"
    );

    // Replace reversible fork 33..=36 with fork B `33_b` while LIB stays 32: client still waits.
    let b33 = make_record(33, 0x7B, 0x6A, true);
    archive
        .try_record_block(
            b33.clone(),
            BlockPosition {
                block_num: 33,
                block_id: b33.block_id,
            },
            BlockPosition {
                block_num: 32,
                block_id: block_id(32, 0x6A),
            },
        )
        .unwrap();
    let still_blocked =
        tokio::time::timeout(Duration::from_millis(120), client.recv_result()).await;
    assert!(
        still_blocked.is_err(),
        "irreversible_only client must still wait while LIB == 32"
    );

    // Now block `34_b` arrives and advances LIB to 33 (`33_b`): client receives ONLY canonical `33_b`!
    let b34 = make_record(34, 0x7B, 0x7B, true);
    archive
        .try_record_block(
            b34.clone(),
            BlockPosition {
                block_num: 34,
                block_id: b34.block_id,
            },
            BlockPosition {
                block_num: 33,
                block_id: b33.block_id,
            },
        )
        .unwrap();

    match client.recv_result().await.expect("finalized block 33_b") {
        ShipResult::GetBlocksV1(b) => {
            assert_eq!(b.base.this_block.unwrap().block_num, 33);
            assert_eq!(b.base.this_block.unwrap().block_id, block_id(33, 0x7B));
            assert_eq!(b.base.block, b33.raw_block);
            assert_eq!(b.finality_data, b33.finality_data);
        }
        other => panic!("expected finalized 33_b, got {other:?}"),
    }

    // Block 34_b is still reversible so client pauses again.
    let blocked_34 = tokio::time::timeout(Duration::from_millis(120), client.recv_result()).await;
    assert!(
        blocked_34.is_err(),
        "irreversible_only client must not receive reversible 34_b"
    );

    client.close().await.unwrap();
    handle.wait_stopped().await;
}

#[test]
fn retain_blocks_window_ram_coherence_and_concurrent_o1_disk_readers() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let chain_id = block_id(0, 0xCF);

    // Deliberately choose `max_in_memory_blocks (16) > retain_blocks (8)` to prove RAM cache
    // strictly enforces the disk retention window without leaking expired blocks.
    {
        let disk = ShipDiskStore::open_with_retention(tmp.path(), Some(8)).unwrap();
        let archive = ShipArchive::with_disk_store(chain_id, 16, true, true, true, disk);

        for bn in 1_000u32..=1_024 {
            let rec = make_record(bn, 0x88, 0x88, true);
            archive
                .try_record_block(
                    rec.clone(),
                    BlockPosition {
                        block_num: bn,
                        block_id: rec.block_id,
                    },
                    BlockPosition {
                        block_num: bn,
                        block_id: rec.block_id,
                    },
                )
                .unwrap();
        }

        // Retained window is [1017, 1025) = 8 blocks.
        assert_eq!(archive.retained_len(), 8);
        assert!(archive.get_block(1_016).is_none());
        assert_eq!(
            archive.get_block(1_017),
            Some(make_record(1_017, 0x88, 0x88, true))
        );
        assert_eq!(archive.get_block_id(1_016), Some(block_id(1_016, 0x88)));
        assert_eq!(archive.get_block_id(1_015), None);

        let st = archive.status_v1();
        assert_eq!(st.base.trace_begin_block, 1_017);
        assert_eq!(st.base.trace_end_block, 1_025);
        assert_eq!(st.base.chain_state_begin_block, 1_017);
        assert_eq!(st.base.chain_state_end_block, 1_025);
        assert_eq!(st.finality_data_begin_block, 1_017);
        assert_eq!(st.finality_data_end_block, 1_025);
    }

    // Reopen with `retain_blocks = Some(8)` and `max_in_memory_blocks = 0` and hammer
    // concurrent `O(1)` positioned disk reads across 8 OS threads!
    let reopened = ShipDiskStore::open_with_retention(tmp.path(), Some(8)).unwrap();
    let archive = ShipArchive::with_disk_store(chain_id, 0, true, true, true, reopened);
    assert_eq!(archive.retained_len(), 0);
    let stats = archive.disk_stats().expect("disk stats");
    assert_eq!(stats.begin_block_num, 1_017);
    assert_eq!(stats.end_block_num, 1_025);
    assert_eq!(stats.retained_block_count, 8);
    assert_eq!(stats.total_block_count, 25);

    let mut handles = Vec::new();
    for t in 0..8u32 {
        let a = archive.clone();
        handles.push(std::thread::spawn(move || {
            for iter in 0..64u32 {
                let bn = 1_017 + ((iter + t * 3) % 8);
                let expected = make_record(bn, 0x88, 0x88, true);
                assert_eq!(a.get_block(bn), Some(expected));
                assert_eq!(a.get_block_id(bn), Some(block_id(bn, 0x88)));
            }
            assert!(a.get_block(1_016).is_none());
            assert_eq!(a.get_block_id(1_016), Some(block_id(1_016, 0x88)));
        }));
    }
    for h in handles {
        h.join().expect("reader thread clean");
    }
}

#[test]
fn try_record_block_rejects_invalid_record_without_truncating_disk_or_ram() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let chain_id = block_id(0, 0xD1);

    let disk = ShipDiskStore::open(tmp.path()).unwrap();
    let archive = ShipArchive::with_disk_store(chain_id, 4, true, true, true, disk);

    for bn in 10u32..=12 {
        let rec = make_record(bn, 0x91, 0x91, true);
        archive
            .try_record_block(
                rec.clone(),
                BlockPosition {
                    block_num: bn,
                    block_id: rec.block_id,
                },
                BlockPosition {
                    block_num: bn - 1,
                    block_id: block_id(bn - 1, 0x91),
                },
            )
            .unwrap();
    }

    let before_stats = archive.disk_stats().expect("stats before");
    let before_status = archive.status_v1();

    // `block_num == 0` is `<= last (12)` and invalid: MUST return `Err(Corrupt)` without
    // truncating disk files or mutating RAM state!
    let bad_zero = ShipBlockRecord {
        block_num: 0,
        block_id: block_id(0, 0xFF),
        prev_block_id: None,
        raw_block: Some(vec![0xAA]),
        traces: Some(vec![0xBB]),
        deltas: Some(vec![0xCC]),
        finality_data: Some(vec![0xDD]),
    };
    let err =
        archive.try_record_block(bad_zero, BlockPosition::default(), BlockPosition::default());
    assert!(
        matches!(err, Err(ShipStoreError::Corrupt(_))),
        "block_num == 0 must fail validation with Corrupt, got {err:?}"
    );

    assert_eq!(archive.disk_stats(), Some(before_stats));
    assert_eq!(archive.status_v1(), before_status);
    assert_eq!(archive.retained_len(), 3);
    for bn in 10u32..=12 {
        assert_eq!(
            archive.get_block(bn),
            Some(make_record(bn, 0x91, 0x91, true))
        );
    }
    drop(archive);

    // Reopen from disk to prove on-disk files were completely untouched.
    let reopened = ShipDiskStore::open(tmp.path()).unwrap();
    assert_eq!(reopened.stats().total_block_count, 3);
    assert_eq!(reopened.first_block_num(), Some(10));
    assert_eq!(reopened.last_block_num(), Some(12));
    assert_eq!(reopened.head().block_id, block_id(12, 0x91));
}

#[tokio::test]
async fn burst_fork_with_lib_advance_prevents_duplicates_and_detects_divergence() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let chain_id = block_id(0, 0xD2);

    // Seed blocks 10..=12 (all finalized, LIB = 12).
    let disk = ShipDiskStore::open(tmp.path()).unwrap();
    let archive = ShipArchive::with_disk_store(chain_id, 4, true, true, true, disk);
    for bn in 10u32..=12 {
        let rec = make_record(bn, 0xA0, 0xA0, true);
        archive
            .try_record_block(
                rec.clone(),
                BlockPosition {
                    block_num: bn,
                    block_id: rec.block_id,
                },
                BlockPosition {
                    block_num: bn,
                    block_id: rec.block_id,
                },
            )
            .unwrap();
    }

    let handle = ShipServer::bind(ShipServerConfig::new(loopback_ephemeral()), archive.clone())
        .await
        .unwrap();

    // Client 1: `irreversible_only = true` starting at 10 (will park at cursor = 13).
    let (mut c_irrev, _) =
        ShipWsClient::connect(handle.local_addr(), Duration::from_secs(5), 1024 * 1024)
            .await
            .unwrap();
    c_irrev
        .send_request(&ShipRequest::GetBlocksV1(GetBlocksRequestV1 {
            base: GetBlocksRequestV0 {
                start_block_num: 10,
                end_block_num: 30,
                max_messages_in_flight: 100,
                have_positions: vec![],
                irreversible_only: true,
                fetch_block: true,
                fetch_traces: false,
                fetch_deltas: false,
            },
            fetch_finality_data: true,
        }))
        .await
        .unwrap();
    for bn in 10u32..=12 {
        match c_irrev.recv_result().await.unwrap() {
            ShipResult::GetBlocksV1(b) => assert_eq!(b.base.this_block.unwrap().block_num, bn),
            other => panic!("expected finalized {bn}, got {other:?}"),
        }
    }

    // Burst: `13A (LIB=12)` -> `13B (LIB=12, rewind)` -> `14B (LIB=13)` before session drains!
    let b13a = make_record(13, 0xAA, 0xA0, true);
    let b13b = make_record(13, 0xBB, 0xA0, true);
    let b14b = make_record(14, 0xBB, 0xBB, true);
    let lib12 = BlockPosition {
        block_num: 12,
        block_id: block_id(12, 0xA0),
    };
    archive
        .try_record_block(
            b13a.clone(),
            BlockPosition {
                block_num: 13,
                block_id: b13a.block_id,
            },
            lib12,
        )
        .unwrap();
    archive
        .try_record_block(
            b13b.clone(),
            BlockPosition {
                block_num: 13,
                block_id: b13b.block_id,
            },
            lib12,
        )
        .unwrap();
    archive
        .try_record_block(
            b14b.clone(),
            BlockPosition {
                block_num: 14,
                block_id: b14b.block_id,
            },
            BlockPosition {
                block_num: 13,
                block_id: b13b.block_id,
            },
        )
        .unwrap();

    // `irreversible_only` client MUST receive canonical finalized `13B` STRICTLY ONCE!
    match c_irrev.recv_result().await.expect("finalized 13B") {
        ShipResult::GetBlocksV1(b) => {
            assert_eq!(b.base.this_block.unwrap().block_num, 13);
            assert_eq!(b.base.this_block.unwrap().block_id, b13b.block_id);
        }
        other => panic!("expected 13B, got {other:?}"),
    }
    let no_dup = tokio::time::timeout(Duration::from_millis(150), c_irrev.recv_result()).await;
    assert!(
        no_dup.is_err(),
        "irreversible_only client MUST NOT receive duplicate 13B or reversible 14B, got {no_dup:?}"
    );

    // Client 2: `irreversible_only = false` receives reversible `14B` (`sent_reversible = {14: 14B}`).
    // Then a burst applies `15B (LIB=13)` -> `14C (LIB=13, rewind)` -> `15C (LIB=14)`!
    // Client 2 MUST detect that `14B` diverged to `14C` BEFORE pruning `14 <= LIB (14)` and
    // deliver `14C` followed by `15C` with zero duplicates!
    let (mut c_rev, _) =
        ShipWsClient::connect(handle.local_addr(), Duration::from_secs(5), 1024 * 1024)
            .await
            .unwrap();
    c_rev
        .send_request(&ShipRequest::GetBlocksV1(GetBlocksRequestV1 {
            base: GetBlocksRequestV0 {
                start_block_num: 13,
                end_block_num: 30,
                max_messages_in_flight: 100,
                have_positions: vec![],
                irreversible_only: false,
                fetch_block: true,
                fetch_traces: false,
                fetch_deltas: false,
            },
            fetch_finality_data: true,
        }))
        .await
        .unwrap();
    match c_rev.recv_result().await.unwrap() {
        ShipResult::GetBlocksV1(b) => {
            assert_eq!(b.base.this_block.unwrap().block_id, b13b.block_id)
        }
        other => panic!("expected 13B, got {other:?}"),
    }
    match c_rev.recv_result().await.unwrap() {
        ShipResult::GetBlocksV1(b) => {
            assert_eq!(b.base.this_block.unwrap().block_id, b14b.block_id)
        }
        other => panic!("expected 14B, got {other:?}"),
    }

    let b15b = make_record(15, 0xBB, 0xBB, true);
    let b14c = make_record(14, 0xCC, 0xBB, true);
    let b15c = make_record(15, 0xCC, 0xCC, true);
    let lib13 = BlockPosition {
        block_num: 13,
        block_id: b13b.block_id,
    };
    archive
        .try_record_block(
            b15b.clone(),
            BlockPosition {
                block_num: 15,
                block_id: b15b.block_id,
            },
            lib13,
        )
        .unwrap();
    archive
        .try_record_block(
            b14c.clone(),
            BlockPosition {
                block_num: 14,
                block_id: b14c.block_id,
            },
            lib13,
        )
        .unwrap();
    archive
        .try_record_block(
            b15c.clone(),
            BlockPosition {
                block_num: 15,
                block_id: b15c.block_id,
            },
            BlockPosition {
                block_num: 14,
                block_id: b14c.block_id,
            },
        )
        .unwrap();

    // Must rewind and emit `14C` first, then `15C`, with zero duplicates!
    match c_rev.recv_result().await.expect("rewound 14C") {
        ShipResult::GetBlocksV1(b) => {
            assert_eq!(b.base.this_block.unwrap().block_num, 14);
            assert_eq!(b.base.this_block.unwrap().block_id, b14c.block_id);
        }
        other => panic!("expected 14C, got {other:?}"),
    }
    match c_rev.recv_result().await.expect("canonical 15C") {
        ShipResult::GetBlocksV1(b) => {
            assert_eq!(b.base.this_block.unwrap().block_num, 15);
            assert_eq!(b.base.this_block.unwrap().block_id, b15c.block_id);
        }
        other => panic!("expected 15C, got {other:?}"),
    }
    let no_dup_rev = tokio::time::timeout(Duration::from_millis(150), c_rev.recv_result()).await;
    assert!(
        no_dup_rev.is_err(),
        "reversible client must not receive duplicate 14C or 15C, got {no_dup_rev:?}"
    );

    // And `c_irrev` must now receive finalized `14C` strictly once!
    match c_irrev.recv_result().await.expect("finalized 14C") {
        ShipResult::GetBlocksV1(b) => {
            assert_eq!(b.base.this_block.unwrap().block_num, 14);
            assert_eq!(b.base.this_block.unwrap().block_id, b14c.block_id);
        }
        other => panic!("expected finalized 14C, got {other:?}"),
    }
    let no_dup_irrev2 =
        tokio::time::timeout(Duration::from_millis(150), c_irrev.recv_result()).await;
    assert!(
        no_dup_irrev2.is_err(),
        "irreversible_only client must not receive duplicate 14C, got {no_dup_irrev2:?}"
    );

    c_irrev.close().await.unwrap();
    c_rev.close().await.unwrap();
    handle.wait_stopped().await;
}

fn make_realistic_record(
    num: u32,
    fork_salt: u8,
    with_deltas: bool,
    with_finality: bool,
) -> ShipBlockRecord {
    let mut raw_block = Vec::with_capacity(1024);
    raw_block.extend_from_slice(&num.to_le_bytes());
    raw_block.extend_from_slice(block_id(num, fork_salt).as_bytes());
    for i in 0..28u32 {
        raw_block.extend_from_slice(b"eosio.token\0transfer\0\0\0\0");
        raw_block.extend_from_slice(&(num + i).to_le_bytes());
        raw_block.extend_from_slice(&[0u8; 8]);
    }

    let mut traces = Vec::with_capacity(3072);
    for i in 0..64u32 {
        traces.extend_from_slice(b"action_trace_v1\0eosio\0onblock\0\0\0");
        traces.extend_from_slice(&num.to_le_bytes());
        traces.extend_from_slice(&i.to_le_bytes());
        traces.extend_from_slice(&[0u8; 8]);
    }

    let deltas = with_deltas.then(|| {
        let mut d = Vec::with_capacity(3072);
        for i in 0..64u32 {
            d.extend_from_slice(b"table_delta_v0\0global_property\0\0");
            d.extend_from_slice(&num.to_le_bytes());
            d.extend_from_slice(&(i % 4).to_le_bytes());
            d.extend_from_slice(&[0u8; 8]);
        }
        d
    });

    let finality_data = with_finality.then(|| {
        let mut f = Vec::with_capacity(1024);
        f.extend_from_slice(b"savanna_finality_v1\0");
        f.extend_from_slice(&num.to_le_bytes());
        for _ in 0..32 {
            f.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x00, 0x00, 0x00, 0x00]);
            f.extend_from_slice(&[0x55, 0x66, 0x77, 0x88, 0x00, 0x00, 0x00, 0x00]);
            f.extend_from_slice(&[0x00; 16]);
        }
        f
    });

    ShipBlockRecord {
        block_num: num,
        block_id: block_id(num, fork_salt),
        prev_block_id: (num > 1).then(|| block_id(num - 1, fork_salt)),
        raw_block: Some(raw_block),
        traces: Some(traces),
        deltas,
        finality_data,
    }
}

fn encode_raw_ship_record(
    block_num: u32,
    flags: u32,
    id: Checksum256,
    prev_id: Checksum256,
    lib: BlockPosition,
    header_lens: [u32; 5],
    on_disk_payload: &[u8],
) -> Vec<u8> {
    let mut rec = Vec::with_capacity(128 + on_disk_payload.len() + 4);
    rec.extend_from_slice(&block_num.to_le_bytes());
    rec.extend_from_slice(&flags.to_le_bytes());
    rec.extend_from_slice(id.as_bytes());
    rec.extend_from_slice(prev_id.as_bytes());
    rec.extend_from_slice(&lib.block_num.to_le_bytes());
    rec.extend_from_slice(lib.block_id.as_bytes());
    for len in header_lens {
        rec.extend_from_slice(&len.to_le_bytes());
    }
    assert_eq!(rec.len(), 128);
    rec.extend_from_slice(on_disk_payload);
    let crc = crc32_ieee(&rec);
    rec.extend_from_slice(&crc.to_le_bytes());
    rec
}

#[tokio::test]
async fn compressed_records_shrink_disk_and_stream_over_live_ws_with_mixed_legacy_v1() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let chain_id = block_id(0, 0xE1);

    // Seed block 200 as a legacy v1 uncompressed record (FLAG_COMPRESSED_ZLIB unset, reserved = 0).
    let legacy_200 = make_realistic_record(200, 0x3A, true, true);
    {
        let mut legacy_payload = Vec::new();
        legacy_payload.extend_from_slice(legacy_200.raw_block.as_deref().unwrap());
        legacy_payload.extend_from_slice(legacy_200.traces.as_deref().unwrap());
        legacy_payload.extend_from_slice(legacy_200.deltas.as_deref().unwrap());
        legacy_payload.extend_from_slice(legacy_200.finality_data.as_deref().unwrap());

        let legacy_flags = (1u32 << 0) | (1u32 << 1) | (1u32 << 2) | (1u32 << 3) | (1u32 << 4);
        let rec_bytes = encode_raw_ship_record(
            200,
            legacy_flags,
            legacy_200.block_id,
            legacy_200.prev_block_id.unwrap(),
            BlockPosition {
                block_num: 198,
                block_id: block_id(198, 0x3A),
            },
            [
                legacy_200.raw_block.as_ref().unwrap().len() as u32,
                legacy_200.traces.as_ref().unwrap().len() as u32,
                legacy_200.deltas.as_ref().unwrap().len() as u32,
                legacy_200.finality_data.as_ref().unwrap().len() as u32,
                0,
            ],
            &legacy_payload,
        );
        let mut log = Vec::with_capacity(16 + rec_bytes.len());
        log.extend_from_slice(&SHIP_LOG_MAGIC);
        log.extend_from_slice(&SHIP_LOG_VERSION.to_le_bytes());
        log.extend_from_slice(&200u32.to_le_bytes());
        log.extend_from_slice(&rec_bytes);
        fs::write(tmp.path().join(SHIP_LOG_FILENAME), log).unwrap();
    }

    let mut total_uncompressed = 0usize;
    {
        let disk = ShipDiskStore::open(tmp.path()).expect("open legacy v1 log");
        assert!(disk.stats().index_rebuilt);
        assert_eq!(disk.block_count(), 1);
        let archive = ShipArchive::with_disk_store(chain_id, 0, true, true, true, disk);

        for bn in 201u32..=220 {
            let rec = make_realistic_record(bn, 0x3A, true, true);
            total_uncompressed += rec.raw_block.as_ref().unwrap().len()
                + rec.traces.as_ref().unwrap().len()
                + rec.deltas.as_ref().unwrap().len()
                + rec.finality_data.as_ref().unwrap().len();
            archive
                .try_record_block(
                    rec.clone(),
                    BlockPosition {
                        block_num: bn,
                        block_id: rec.block_id,
                    },
                    BlockPosition {
                        block_num: bn - 2,
                        block_id: block_id(bn - 2, 0x3A),
                    },
                )
                .unwrap();
        }
        archive.sync_disk().unwrap();
    }

    // Verify >= 3x disk savings across the 20 compressed records (even including legacy block 200!).
    let on_disk_log_bytes = fs::metadata(tmp.path().join(SHIP_LOG_FILENAME))
        .unwrap()
        .len() as usize;
    assert!(
        total_uncompressed >= on_disk_log_bytes * 3,
        "expected >= 3x compression ratio: uncompressed={total_uncompressed}, log_bytes={on_disk_log_bytes}"
    );

    // Delete index, cold-reopen, and stream ALL 21 mixed records (legacy v1 + compressed) over WS!
    fs::remove_file(tmp.path().join(SHIP_INDEX_FILENAME)).unwrap();
    let reopened = ShipDiskStore::open(tmp.path()).expect("reopen mixed log + rebuild index");
    assert!(reopened.stats().index_rebuilt);
    assert_eq!(reopened.stats().truncated_tail_bytes, 0);
    assert_eq!(reopened.block_count(), 21);

    let archive = ShipArchive::with_disk_store(chain_id, 0, true, true, true, reopened);
    let handle = ShipServer::bind(ShipServerConfig::new(loopback_ephemeral()), archive)
        .await
        .expect("bind");
    let (mut client, _) =
        ShipWsClient::connect(handle.local_addr(), Duration::from_secs(5), 4 * 1024 * 1024)
            .await
            .expect("connect");

    client
        .send_request(&ShipRequest::GetBlocksV1(GetBlocksRequestV1 {
            base: GetBlocksRequestV0 {
                start_block_num: 200,
                end_block_num: 221,
                max_messages_in_flight: 32,
                have_positions: vec![],
                irreversible_only: false,
                fetch_block: true,
                fetch_traces: true,
                fetch_deltas: true,
            },
            fetch_finality_data: true,
        }))
        .await
        .unwrap();

    for bn in 200u32..=220 {
        let expected = make_realistic_record(bn, 0x3A, true, true);
        match client.recv_result().await.expect("recv mixed block") {
            ShipResult::GetBlocksV1(b) => {
                assert_eq!(b.base.this_block.unwrap().block_num, bn);
                assert_eq!(b.base.block, expected.raw_block);
                assert_eq!(b.base.traces, expected.traces);
                assert_eq!(b.base.deltas, expected.deltas);
                assert_eq!(b.finality_data, expected.finality_data);
            }
            other => panic!("expected GetBlocksV1 for block {bn}, got {other:?}"),
        }
    }

    client.close().await.unwrap();
    handle.wait_stopped().await;
}

#[test]
fn adversarial_decompression_bomb_and_corrupt_zlib_rejected_without_oom() {
    let comp_flags = (1u32 << 1) | (1u32 << 5); // HAS_RAW_BLOCK | COMPRESSED_ZLIB

    // 1. 8 MiB decompression bomb claiming uncompressed raw_block_len = 32.
    {
        let tmp = tempfile::tempdir().unwrap();
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(&vec![0u8; 8 * 1024 * 1024]).unwrap();
        let bomb = enc.finish().unwrap();
        assert!(bomb.len() < 64 * 1024);

        let rec = encode_raw_ship_record(
            1,
            comp_flags,
            block_id(1, 0xF1),
            Checksum256::ZERO,
            BlockPosition::default(),
            [32, 0, 0, 0, bomb.len() as u32],
            &bomb,
        );
        let mut log = Vec::with_capacity(16 + rec.len());
        log.extend_from_slice(&SHIP_LOG_MAGIC);
        log.extend_from_slice(&SHIP_LOG_VERSION.to_le_bytes());
        log.extend_from_slice(&1u32.to_le_bytes());
        log.extend_from_slice(&rec);
        fs::write(tmp.path().join(SHIP_LOG_FILENAME), log).unwrap();

        let store = ShipDiskStore::open(tmp.path()).unwrap();
        let err = store.get_block(1);
        assert!(
            matches!(err, Err(ShipStoreError::Corrupt(_))),
            "8 MiB decompression bomb must fail with Corrupt, got {err:?}"
        );
    }

    // 2. Corrupt zlib stream with valid outer CRC-32.
    {
        let tmp = tempfile::tempdir().unwrap();
        let corrupt_zlib = [0x78u8, 0x9C, 0xBA, 0xAD, 0xF0, 0x0D, 0x12, 0x34];
        let rec = encode_raw_ship_record(
            2,
            comp_flags,
            block_id(2, 0xF2),
            Checksum256::ZERO,
            BlockPosition::default(),
            [128, 0, 0, 0, corrupt_zlib.len() as u32],
            &corrupt_zlib,
        );
        let mut log = Vec::with_capacity(16 + rec.len());
        log.extend_from_slice(&SHIP_LOG_MAGIC);
        log.extend_from_slice(&SHIP_LOG_VERSION.to_le_bytes());
        log.extend_from_slice(&2u32.to_le_bytes());
        log.extend_from_slice(&rec);
        fs::write(tmp.path().join(SHIP_LOG_FILENAME), log).unwrap();

        let store = ShipDiskStore::open(tmp.path()).unwrap();
        let err = store.get_block(2);
        assert!(
            matches!(err, Err(ShipStoreError::Corrupt(_))),
            "corrupt zlib stream must fail with Corrupt, got {err:?}"
        );
    }

    // 3. Length mismatch: valid zlib stream decompresses to 40 bytes, header claims 200 bytes.
    {
        let tmp = tempfile::tempdir().unwrap();
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(&[0x77u8; 40]).unwrap();
        let short_stream = enc.finish().unwrap();

        let rec = encode_raw_ship_record(
            3,
            comp_flags,
            block_id(3, 0xF3),
            Checksum256::ZERO,
            BlockPosition::default(),
            [200, 0, 0, 0, short_stream.len() as u32],
            &short_stream,
        );
        let mut log = Vec::with_capacity(16 + rec.len());
        log.extend_from_slice(&SHIP_LOG_MAGIC);
        log.extend_from_slice(&SHIP_LOG_VERSION.to_le_bytes());
        log.extend_from_slice(&3u32.to_le_bytes());
        log.extend_from_slice(&rec);
        fs::write(tmp.path().join(SHIP_LOG_FILENAME), log).unwrap();

        let store = ShipDiskStore::open(tmp.path()).unwrap();
        let err = store.get_block(3);
        assert!(
            matches!(err, Err(ShipStoreError::Corrupt(_))),
            "short zlib output mismatch must fail with Corrupt, got {err:?}"
        );
    }
}

#[tokio::test]
async fn physical_compaction_with_retain_blocks_shrinks_disk_and_survives_ws_and_reopen() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let chain_id = block_id(0, 0xE2);

    // Use `sync_on_append: false` (production node_runtime default) + small compaction slack = 4
    // so `retain_blocks = Some(8)` physically compacts every 4 expired blocks (`block_count == 12`).
    let mut pre_compact_log_len = 0u64;
    let mut pre_compact_idx_len = 0u64;
    let mut first_post_compact_log_len = 0u64;
    let mut first_post_compact_idx_len = 0u64;

    {
        let disk = ShipDiskStore::open_with_config(
            tmp.path(),
            ShipDiskStoreConfig {
                retain_blocks: Some(8),
                sync_on_append: false,
            },
        )
        .unwrap()
        .with_compaction_slack(4);
        let archive = ShipArchive::with_disk_store(chain_id, 0, true, true, true, disk);

        for bn in 1_000u32..=1_024 {
            let rec = make_realistic_record(bn, 0x9A, bn.is_multiple_of(2), bn.is_multiple_of(3));
            archive
                .try_record_block(
                    rec.clone(),
                    BlockPosition {
                        block_num: bn,
                        block_id: rec.block_id,
                    },
                    BlockPosition {
                        block_num: bn - 1,
                        block_id: block_id(bn - 1, 0x9A),
                    },
                )
                .unwrap();

            if bn == 1_010 {
                // 11 blocks stored (< 8 + 4 = 12): right before first compaction.
                let st = archive.disk_stats().unwrap();
                assert_eq!(st.total_block_count, 11);
                assert_eq!(st.first_block_num, 1_000);
                pre_compact_log_len = fs::metadata(tmp.path().join(SHIP_LOG_FILENAME))
                    .unwrap()
                    .len();
                pre_compact_idx_len = fs::metadata(tmp.path().join(SHIP_INDEX_FILENAME))
                    .unwrap()
                    .len();
            } else if bn == 1_011 {
                // 12th block crosses threshold -> physical compaction shrinks disk files immediately!
                let st = archive.disk_stats().unwrap();
                assert_eq!(st.first_block_num, 1_004);
                assert_eq!(st.begin_block_num, 1_004);
                assert_eq!(st.total_block_count, 8);
                assert_eq!(st.retained_block_count, 8);
                first_post_compact_log_len = fs::metadata(tmp.path().join(SHIP_LOG_FILENAME))
                    .unwrap()
                    .len();
                first_post_compact_idx_len = fs::metadata(tmp.path().join(SHIP_INDEX_FILENAME))
                    .unwrap()
                    .len();
                assert_eq!(first_post_compact_log_len, st.log_bytes);
                assert_eq!(first_post_compact_idx_len, st.index_bytes);
            }
        }

        assert!(
            first_post_compact_log_len < pre_compact_log_len,
            "physical compaction must shrink ship_history.log ({first_post_compact_log_len} < {pre_compact_log_len})"
        );
        assert!(
            first_post_compact_idx_len < pre_compact_idx_len,
            "physical compaction must shrink ship_history.index ({first_post_compact_idx_len} < {pre_compact_idx_len})"
        );

        // After 25 blocks (1000..=1024), multiple compactions ran:
        // Compactions at 1011 (-> 1004..=1011), 1015 (-> 1008..=1015), 1019 (-> 1012..=1019),
        // 1023 (-> 1016..=1023), plus 1024 -> physical 1016..=1024 (9 blocks), visible 1017..=1024 (8 blocks).
        let final_stats = archive.disk_stats().unwrap();
        assert_eq!(final_stats.first_block_num, 1_016);
        assert_eq!(final_stats.begin_block_num, 1_017);
        assert_eq!(final_stats.end_block_num, 1_025);
        assert_eq!(final_stats.total_block_count, 9);
        assert_eq!(final_stats.retained_block_count, 8);

        // Concurrent multi-threaded O(1) reads directly from the compacted files.
        let mut handles = Vec::new();
        for t in 0..4u32 {
            let a = archive.clone();
            handles.push(std::thread::spawn(move || {
                for iter in 0..32u32 {
                    let bn = 1_017 + ((iter + t) % 8);
                    let expected =
                        make_realistic_record(bn, 0x9A, bn.is_multiple_of(2), bn.is_multiple_of(3));
                    assert_eq!(a.get_block(bn), Some(expected));
                }
                assert!(a.get_block(1_016).is_none());
                assert_eq!(a.get_block_id(1_016), Some(block_id(1_016, 0x9A)));
            }));
        }
        for h in handles {
            h.join().expect("reader thread ok");
        }
        archive.sync_disk().unwrap();
    }

    // Plant stale `*.compact.tmp` files and cold-reopen on Windows + stream over WebSocket.
    let stale_log = tmp.path().join("ship_history.log.compact.tmp");
    let stale_idx = tmp.path().join("ship_history.index.compact.tmp");
    fs::write(&stale_log, b"stale-tmp-log").unwrap();
    fs::write(&stale_idx, b"stale-tmp-idx").unwrap();

    let reopened = ShipDiskStore::open_with_retention(tmp.path(), Some(8)).unwrap();
    assert!(
        !stale_log.exists(),
        "reopen must clean stale log.compact.tmp"
    );
    assert!(
        !stale_idx.exists(),
        "reopen must clean stale index.compact.tmp"
    );
    assert_eq!(reopened.stats().truncated_tail_bytes, 0);
    assert!(!reopened.stats().index_rebuilt);
    assert_eq!(reopened.first_block_num(), Some(1_016));
    assert_eq!(reopened.begin_block(), 1_017);
    assert_eq!(reopened.last_block_num(), Some(1_024));
    assert_eq!(reopened.block_count(), 9);
    assert_eq!(reopened.retained_block_count(), 8);

    // Sparse ranges in [1017, 1025):
    // traces: 1017..=1024 -> (1017, 1025)
    // deltas (even): 1018, 1020, 1022, 1024 -> (1018, 1025)
    // finality_data (div3): 1017, 1020, 1023 -> (1017, 1024)
    let archive = ShipArchive::with_disk_store(chain_id, 0, true, true, true, reopened);
    let handle = ShipServer::bind(ShipServerConfig::new(loopback_ephemeral()), archive)
        .await
        .unwrap();
    let (mut client, _) =
        ShipWsClient::connect(handle.local_addr(), Duration::from_secs(5), 4 * 1024 * 1024)
            .await
            .unwrap();

    client
        .send_request(&ShipRequest::GetStatusV1)
        .await
        .unwrap();
    match client.recv_result().await.unwrap() {
        ShipResult::GetStatusV1(s) => {
            assert_eq!(s.base.head.block_num, 1_024);
            assert_eq!(s.base.last_irreversible.block_num, 1_023);
            assert_eq!(s.base.trace_begin_block, 1_017);
            assert_eq!(s.base.trace_end_block, 1_025);
            assert_eq!(s.base.chain_state_begin_block, 1_018);
            assert_eq!(s.base.chain_state_end_block, 1_025);
            assert_eq!(s.finality_data_begin_block, 1_017);
            assert_eq!(s.finality_data_end_block, 1_024);
        }
        other => panic!("unexpected status: {other:?}"),
    }

    client
        .send_request(&ShipRequest::GetBlocksV1(GetBlocksRequestV1 {
            base: GetBlocksRequestV0 {
                start_block_num: 1_017,
                end_block_num: 1_025,
                max_messages_in_flight: 16,
                have_positions: vec![BlockPosition {
                    block_num: 1_016,
                    block_id: block_id(1_016, 0x9A),
                }],
                irreversible_only: false,
                fetch_block: true,
                fetch_traces: true,
                fetch_deltas: true,
            },
            fetch_finality_data: true,
        }))
        .await
        .unwrap();

    for bn in 1_017u32..=1_024 {
        let expected = make_realistic_record(bn, 0x9A, bn.is_multiple_of(2), bn.is_multiple_of(3));
        match client.recv_result().await.expect("recv compacted block") {
            ShipResult::GetBlocksV1(b) => {
                assert_eq!(b.base.this_block.unwrap().block_num, bn);
                assert_eq!(b.base.block, expected.raw_block);
                assert_eq!(b.base.traces, expected.traces);
                assert_eq!(b.base.deltas, expected.deltas);
                assert_eq!(b.finality_data, expected.finality_data);
            }
            other => panic!("expected GetBlocksV1 {bn}, got {other:?}"),
        }
    }

    client.close().await.unwrap();
    handle.wait_stopped().await;
}

fn snapshot_tree(dir: &Path) -> BTreeMap<PathBuf, u64> {
    let mut out = BTreeMap::new();
    fn walk(root: &Path, cur: &Path, out: &mut BTreeMap<PathBuf, u64>) {
        let Ok(entries) = fs::read_dir(cur) else {
            return;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                walk(root, &p, out);
            } else if p.is_file() {
                let rel = p.strip_prefix(root).unwrap_or(&p).to_path_buf();
                let len = entry.metadata().map_or(0, |m| m.len());
                out.insert(rel, len);
            }
        }
    }
    walk(dir, dir, &mut out);
    out
}

#[tokio::test]
async fn native_v2_zstd_stride_ws_streaming_concurrent_readers_and_selective_mask() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let chain_id = block_id(0, 0xF1);

    // Phase 1: Write 48 realistic blocks with NativeV2 (frame_blocks=8, stride=16, retain=32).
    {
        let disk = ShipDiskStore::open_with_options(
            tmp.path(),
            ShipDiskStoreOptions {
                format: ShipStorageFormat::NativeV2,
                retain_blocks: Some(32),
                sync_on_append: false,
                stride: 16,
                frame_blocks: 8,
                zstd_level: 3,
                streams: ShipStreamMask::ALL,
                ..ShipDiskStoreOptions::default()
            },
        )
        .expect("open NativeV2");
        assert_eq!(disk.format(), ShipStorageFormat::NativeV2);
        let archive = ShipArchive::with_disk_store(chain_id, 0, true, true, true, disk);

        for bn in 1u32..=48 {
            let rec = make_realistic_record(bn, 0x51, true, true);
            let lib_bn = bn.saturating_sub(2).max(1);
            archive
                .try_record_block(
                    rec.clone(),
                    BlockPosition {
                        block_num: bn,
                        block_id: rec.block_id,
                    },
                    BlockPosition {
                        block_num: lib_bn,
                        block_id: block_id(lib_bn, 0x51),
                    },
                )
                .expect("record NativeV2 block");
        }
        archive.sync_disk().expect("sync NativeV2");

        // Retained window is [17, 49) = 32 blocks; segment 1..=16 was evicted in O(1)!
        let stats = archive.disk_stats().expect("stats");
        assert_eq!(stats.begin_block_num, 17);
        assert_eq!(stats.end_block_num, 49);
        assert_eq!(stats.retained_block_count, 32);
        assert!(stats.log_bytes > 0);
        assert!(stats.index_bytes > 0);
        assert!(
            !tmp.path().join("retained").join("ship-1-16.zseg").exists(),
            "expired NativeV2 segment 1..=16 must be evicted in O(1)"
        );
    }

    // Phase 2: Cold reopen via Auto detection, prove selective decompression skips deltas,
    // hammer 8 concurrent reader threads, and stream over live WebSocket with fork rewind.
    {
        let reopened =
            ShipDiskStore::open_with_retention(tmp.path(), Some(32)).expect("auto reopen NativeV2");
        assert_eq!(reopened.format(), ShipStorageFormat::NativeV2);

        reopened.reset_zstd_read_metrics();
        let filtered = reopened
            .get_block_filtered(20, ShipStreamMask::TRACES_ONLY)
            .expect("filtered read")
            .expect("block 20 present");
        let exp20 = make_realistic_record(20, 0x51, true, true);
        assert_eq!(filtered.traces, exp20.traces);
        assert!(filtered.raw_block.is_none());
        assert!(filtered.deltas.is_none());
        assert!(filtered.finality_data.is_none());
        let metrics = reopened.zstd_read_metrics().expect("zstd metrics");
        assert_eq!(metrics.trace_frames_decompressed, 1);
        assert_eq!(metrics.delta_frames_decompressed, 0);
        assert_eq!(metrics.finality_frames_decompressed, 0);
        assert_eq!(metrics.raw_frames_decompressed, 0);

        let archive = ShipArchive::with_disk_store(chain_id, 0, true, true, true, reopened);

        let mut threads = Vec::new();
        for t in 0..8u32 {
            let a = archive.clone();
            threads.push(std::thread::spawn(move || {
                for i in 0..32u32 {
                    let bn = 17 + ((i + t * 5) % 32);
                    assert_eq!(
                        a.get_block(bn),
                        Some(make_realistic_record(bn, 0x51, true, true))
                    );
                }
                assert!(a.get_block(16).is_none());
                assert_eq!(a.get_block_id(16), Some(block_id(16, 0x51)));
            }));
        }
        for h in threads {
            h.join().expect("reader thread clean");
        }

        let handle = ShipServer::bind(ShipServerConfig::new(loopback_ephemeral()), archive.clone())
            .await
            .expect("bind");
        let (mut client, _) =
            ShipWsClient::connect(handle.local_addr(), Duration::from_secs(5), 4 * 1024 * 1024)
                .await
                .expect("connect");

        client
            .send_request(&ShipRequest::GetBlocksV1(GetBlocksRequestV1 {
                base: GetBlocksRequestV0 {
                    start_block_num: 45,
                    end_block_num: 50,
                    max_messages_in_flight: 16,
                    have_positions: vec![],
                    irreversible_only: false,
                    fetch_block: true,
                    fetch_traces: true,
                    fetch_deltas: true,
                },
                fetch_finality_data: true,
            }))
            .await
            .unwrap();

        for bn in 45u32..=48 {
            match client.recv_result().await.unwrap() {
                ShipResult::GetBlocksV1(b) => {
                    assert_eq!(b.base.this_block.unwrap().block_num, bn);
                    assert_eq!(b.base.this_block.unwrap().block_id, block_id(bn, 0x51));
                }
                other => panic!("expected block {bn}, got {other:?}"),
            }
        }

        // Live fork rewind at reversible block 47 -> 47_fork!
        let mut b47_fork = make_realistic_record(47, 0x52, true, true);
        b47_fork.prev_block_id = Some(block_id(46, 0x51));
        archive
            .try_record_block(
                b47_fork.clone(),
                BlockPosition {
                    block_num: 47,
                    block_id: b47_fork.block_id,
                },
                BlockPosition {
                    block_num: 46,
                    block_id: block_id(46, 0x51),
                },
            )
            .expect("live NativeV2 fork rewind");
        match client.recv_result().await.expect("rewound 47_fork") {
            ShipResult::GetBlocksV1(b) => {
                assert_eq!(b.base.this_block.unwrap().block_num, 47);
                assert_eq!(b.base.this_block.unwrap().block_id, block_id(47, 0x52));
                assert_eq!(b.base.traces, b47_fork.traces);
            }
            other => panic!("expected rewound 47_fork, got {other:?}"),
        }

        client.close().await.unwrap();
        handle.wait_stopped().await;
    }
}

#[tokio::test]
async fn spring_format_ws_streaming_cross_stride_fork_rewind_and_reopen() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let chain_id = block_id(0, 0xF2);

    {
        let disk = ShipDiskStore::open_with_options(
            tmp.path(),
            ShipDiskStoreOptions {
                format: ShipStorageFormat::Spring,
                stride: 12,
                zlib_level: 1,
                sync_on_append: false,
                streams: ShipStreamMask::ALL,
                ..ShipDiskStoreOptions::default()
            },
        )
        .expect("open Spring");
        assert_eq!(disk.format(), ShipStorageFormat::Spring);
        let archive = ShipArchive::with_disk_store(chain_id, 0, true, true, true, disk);

        for bn in 1u32..=30 {
            let rec = make_realistic_record(bn, 0x61, true, true);
            archive
                .try_record_block(
                    rec.clone(),
                    BlockPosition {
                        block_num: bn,
                        block_id: rec.block_id,
                    },
                    BlockPosition {
                        block_num: bn.saturating_sub(2).max(1),
                        block_id: block_id(bn.saturating_sub(2).max(1), 0x61),
                    },
                )
                .expect("record Spring block");
        }

        // Cross-stride fork rewind: 13..=24 was rotated; rewinding to 22 un-rotates cleanly!
        let removed = archive.truncate_from(22).expect("cross-stride rewind");
        assert_eq!(removed, 9);
        for bn in 22u32..=26 {
            let mut rec = make_realistic_record(bn, 0x62, true, true);
            if bn == 22 {
                rec.prev_block_id = Some(block_id(21, 0x61));
            }
            archive
                .try_record_block(
                    rec.clone(),
                    BlockPosition {
                        block_num: bn,
                        block_id: rec.block_id,
                    },
                    BlockPosition {
                        block_num: 21,
                        block_id: block_id(21, 0x61),
                    },
                )
                .expect("append winning fork");
        }
        archive.sync_disk().expect("sync Spring");
    }

    // Cold reopen via Auto and stream full 1..=26 range over WebSocket.
    let reopened = ShipDiskStore::open(tmp.path()).expect("auto reopen Spring");
    assert_eq!(reopened.format(), ShipStorageFormat::Spring);
    let archive = ShipArchive::with_disk_store(chain_id, 0, true, true, true, reopened);

    let handle = ShipServer::bind(ShipServerConfig::new(loopback_ephemeral()), archive)
        .await
        .expect("bind");
    let (mut client, _) =
        ShipWsClient::connect(handle.local_addr(), Duration::from_secs(5), 4 * 1024 * 1024)
            .await
            .expect("connect");

    client
        .send_request(&ShipRequest::GetStatusV1)
        .await
        .unwrap();
    match client.recv_result().await.unwrap() {
        ShipResult::GetStatusV1(s) => {
            assert_eq!(s.base.head.block_num, 26);
            assert_eq!(s.base.head.block_id, block_id(26, 0x62));
            assert_eq!(s.base.trace_begin_block, 1);
            assert_eq!(s.base.trace_end_block, 27);
            assert_eq!(s.base.chain_state_begin_block, 1);
            assert_eq!(s.base.chain_state_end_block, 27);
            assert_eq!(s.finality_data_begin_block, 1);
            assert_eq!(s.finality_data_end_block, 27);
        }
        other => panic!("unexpected status: {other:?}"),
    }

    client
        .send_request(&ShipRequest::GetBlocksV1(GetBlocksRequestV1 {
            base: GetBlocksRequestV0 {
                start_block_num: 1,
                end_block_num: 27,
                max_messages_in_flight: 32,
                have_positions: vec![],
                irreversible_only: false,
                fetch_block: true,
                fetch_traces: true,
                fetch_deltas: true,
            },
            fetch_finality_data: true,
        }))
        .await
        .unwrap();

    for bn in 1u32..=26 {
        let salt = if bn <= 21 { 0x61 } else { 0x62 };
        let expected = make_realistic_record(bn, salt, true, true);
        match client.recv_result().await.expect("recv Spring block") {
            ShipResult::GetBlocksV1(b) => {
                assert_eq!(b.base.this_block.unwrap().block_num, bn);
                assert_eq!(b.base.this_block.unwrap().block_id, expected.block_id);
                assert!(
                    b.base.block.is_none(),
                    "Spring state-history without blocks/ lookup leaves block empty"
                );
                assert_eq!(b.base.traces, expected.traces);
                assert_eq!(b.base.deltas, expected.deltas);
                assert_eq!(b.finality_data, expected.finality_data);
            }
            other => panic!("expected GetBlocksV1 {bn}, got {other:?}"),
        }
    }

    client.close().await.unwrap();
    handle.wait_stopped().await;
}

#[tokio::test]
async fn hybrid_spring_to_native_v2_seamless_ws_streaming_and_below_cutoff_rewind_guard() {
    let spring_tmp = tempfile::tempdir().expect("spring tempdir");
    let hybrid_tmp = tempfile::tempdir().expect("hybrid tempdir");
    let chain_id = block_id(0, 0xF3);

    // 1. Seed a Spring archive with blocks 1..=30 (finality activates at block 20).
    {
        let mut spring = ShipDiskStore::open_with_options(
            spring_tmp.path(),
            ShipDiskStoreOptions {
                format: ShipStorageFormat::Spring,
                stride: 12,
                zlib_level: 1,
                sync_on_append: false,
                ..ShipDiskStoreOptions::default()
            },
        )
        .expect("seed Spring");
        for bn in 1u32..=30 {
            let rec = make_realistic_record(bn, 0x71, true, bn >= 20);
            spring.append(&rec).expect("append Spring");
        }
        spring.sync_all().expect("sync Spring");
    }
    let _ = fs::remove_file(spring_tmp.path().join(".antelope.lock"));
    let spring_before = snapshot_tree(spring_tmp.path());

    // 2. Mount Hybrid at cutoff = 24 and append blocks 25..=44 into NativeV2 Zstd tail.
    {
        let disk = ShipDiskStore::open_with_options(
            hybrid_tmp.path(),
            ShipDiskStoreOptions {
                format: ShipStorageFormat::Hybrid,
                spring_dir: Some(spring_tmp.path().to_path_buf()),
                hybrid_cutoff_block: Some(24),
                chain_id: Some(chain_id),
                stride: 16,
                frame_blocks: 8,
                sync_on_append: false,
                ..ShipDiskStoreOptions::default()
            },
        )
        .expect("open Hybrid");
        assert_eq!(disk.format(), ShipStorageFormat::Hybrid);
        assert!(hybrid_tmp.path().join(HYBRID_CUTOFF_FILENAME).is_file());

        let archive = ShipArchive::with_disk_store(chain_id, 0, true, true, true, disk);
        for bn in 25u32..=44 {
            let mut rec = make_realistic_record(bn, 0x72, true, true);
            if bn == 25 {
                rec.prev_block_id = Some(block_id(24, 0x71));
            }
            let lib_bn = (bn - 2).max(24);
            let lib_salt = if lib_bn <= 24 { 0x71 } else { 0x72 };
            archive
                .try_record_block(
                    rec.clone(),
                    BlockPosition {
                        block_num: bn,
                        block_id: rec.block_id,
                    },
                    BlockPosition {
                        block_num: lib_bn,
                        block_id: block_id(lib_bn, lib_salt),
                    },
                )
                .expect("record Hybrid tail block");
        }

        // Guard: attempting to rewind at or below cutoff (24) MUST fail cleanly without
        // mutating either side!
        assert!(matches!(
            archive.truncate_from(24),
            Err(ShipStoreError::RewindBelowCutoff {
                requested: 24,
                cutoff: 24
            })
        ));
        assert!(matches!(
            archive.truncate_from(10),
            Err(ShipStoreError::RewindBelowCutoff {
                requested: 10,
                cutoff: 24
            })
        ));
        // Links to the stored #23 (PRR-074 linkage), so only the cutoff guard refuses it.
        let mut bad_replace = make_realistic_record(24, 0x99, true, true);
        bad_replace.prev_block_id = Some(block_id(23, 0x71));
        assert!(matches!(
            archive.try_record_block(
                bad_replace.clone(),
                BlockPosition {
                    block_num: 24,
                    block_id: bad_replace.block_id,
                },
                BlockPosition {
                    block_num: 24,
                    block_id: bad_replace.block_id,
                },
            ),
            Err(ShipStoreError::RewindBelowCutoff {
                requested: 24,
                cutoff: 24
            })
        ));

        // Stream 1..=44 seamlessly across the Spring (<= 24) -> NativeV2 (> 24) boundary,
        // then transition directly into live block 45!
        let handle = ShipServer::bind(ShipServerConfig::new(loopback_ephemeral()), archive.clone())
            .await
            .expect("bind Hybrid WS");
        let (mut client, _) =
            ShipWsClient::connect(handle.local_addr(), Duration::from_secs(5), 4 * 1024 * 1024)
                .await
                .expect("connect");

        client
            .send_request(&ShipRequest::GetStatusV1)
            .await
            .unwrap();
        match client.recv_result().await.unwrap() {
            ShipResult::GetStatusV1(s) => {
                assert_eq!(s.base.head.block_num, 44);
                assert_eq!(s.base.head.block_id, block_id(44, 0x72));
                assert_eq!(s.base.trace_begin_block, 1);
                assert_eq!(s.base.trace_end_block, 45);
                assert_eq!(s.base.chain_state_begin_block, 1);
                assert_eq!(s.base.chain_state_end_block, 45);
                assert_eq!(s.finality_data_begin_block, 20);
                assert_eq!(s.finality_data_end_block, 45);
            }
            other => panic!("unexpected Hybrid status: {other:?}"),
        }

        client
            .send_request(&ShipRequest::GetBlocksV1(GetBlocksRequestV1 {
                base: GetBlocksRequestV0 {
                    start_block_num: 1,
                    end_block_num: 46,
                    max_messages_in_flight: 64,
                    have_positions: vec![],
                    irreversible_only: false,
                    fetch_block: true,
                    fetch_traces: true,
                    fetch_deltas: true,
                },
                fetch_finality_data: true,
            }))
            .await
            .unwrap();

        for bn in 1u32..=44 {
            let expected = if bn <= 24 {
                make_realistic_record(bn, 0x71, true, bn >= 20)
            } else {
                make_realistic_record(bn, 0x72, true, true)
            };
            match client.recv_result().await.expect("recv Hybrid block") {
                ShipResult::GetBlocksV1(b) => {
                    assert_eq!(b.base.this_block.unwrap().block_num, bn);
                    assert_eq!(b.base.this_block.unwrap().block_id, expected.block_id);
                    if bn <= 24 {
                        assert!(b.base.block.is_none());
                    } else {
                        assert_eq!(b.base.block, expected.raw_block);
                    }
                    assert_eq!(b.base.traces, expected.traces);
                    assert_eq!(b.base.deltas, expected.deltas);
                    assert_eq!(b.finality_data, expected.finality_data);
                }
                other => panic!("expected GetBlocksV1 {bn}, got {other:?}"),
            }
        }

        let b45 = make_realistic_record(45, 0x72, true, true);
        archive
            .try_record_block(
                b45.clone(),
                BlockPosition {
                    block_num: 45,
                    block_id: b45.block_id,
                },
                BlockPosition {
                    block_num: 43,
                    block_id: block_id(43, 0x72),
                },
            )
            .expect("record live 45");
        match client.recv_result().await.expect("recv live 45") {
            ShipResult::GetBlocksV1(b) => {
                assert_eq!(b.base.this_block.unwrap().block_num, 45);
                assert_eq!(b.base.traces, b45.traces);
            }
            other => panic!("expected live 45, got {other:?}"),
        }

        // Above-cutoff rewind succeeds cleanly.
        assert_eq!(archive.truncate_from(43).expect("rewind above cutoff"), 3);
        archive.sync_disk().expect("sync Hybrid");

        client.close().await.unwrap();
        handle.wait_stopped().await;
    }

    // Read-only Spring directory must remain byte-for-byte untouched!
    assert_eq!(snapshot_tree(spring_tmp.path()), spring_before);

    // Cold Auto reopen works seamlessly without supplying `spring_dir` again!
    let reopened = ShipDiskStore::open(hybrid_tmp.path()).expect("auto reopen Hybrid");
    assert_eq!(reopened.format(), ShipStorageFormat::Hybrid);
    assert_eq!(reopened.first_block_num(), Some(1));
    assert_eq!(reopened.last_block_num(), Some(42));
    assert_eq!(reopened.head().block_id, block_id(42, 0x72));
    assert_eq!(reopened.get_block_id(24).unwrap(), Some(block_id(24, 0x71)));
    assert_eq!(reopened.get_block_id(25).unwrap(), Some(block_id(25, 0x72)));
}

#[test]
fn format_auto_detection_and_mismatch_fail_fast_across_all_formats() {
    let v1_dir = tempfile::tempdir().unwrap();
    let v2_dir = tempfile::tempdir().unwrap();
    let sp_dir = tempfile::tempdir().unwrap();

    ShipDiskStore::open(v1_dir.path()).unwrap();
    ShipDiskStore::open_with_options(v2_dir.path(), ShipDiskStoreOptions::default()).unwrap();
    {
        let mut s = ShipDiskStore::open_with_options(
            sp_dir.path(),
            ShipDiskStoreOptions {
                format: ShipStorageFormat::Spring,
                ..ShipDiskStoreOptions::default()
            },
        )
        .unwrap();
        s.append(&make_record(1, 0x11, 0x11, true)).unwrap();
    }

    assert_eq!(
        detect_ship_storage_format(v1_dir.path()).unwrap(),
        Some(ShipStorageFormat::NativeV1)
    );
    assert_eq!(
        detect_ship_storage_format(v2_dir.path()).unwrap(),
        Some(ShipStorageFormat::NativeV2)
    );
    assert_eq!(
        detect_ship_storage_format(sp_dir.path()).unwrap(),
        Some(ShipStorageFormat::Spring)
    );

    // Opening a NativeV1 directory as NativeV2 or Spring fails fast with FormatMismatch.
    assert!(matches!(
        ShipDiskStore::open_with_options(
            v1_dir.path(),
            ShipDiskStoreOptions {
                format: ShipStorageFormat::NativeV2,
                ..ShipDiskStoreOptions::default()
            },
        ),
        Err(ShipStoreError::FormatMismatch {
            configured: ShipStorageFormat::NativeV2,
            detected: ShipStorageFormat::NativeV1,
        })
    ));
    assert!(matches!(
        ShipDiskStore::open_with_options(
            v2_dir.path(),
            ShipDiskStoreOptions {
                format: ShipStorageFormat::Spring,
                ..ShipDiskStoreOptions::default()
            },
        ),
        Err(ShipStoreError::FormatMismatch {
            configured: ShipStorageFormat::Spring,
            detected: ShipStorageFormat::NativeV2,
        })
    ));
    assert!(matches!(
        ShipDiskStore::open_with_options(
            sp_dir.path(),
            ShipDiskStoreOptions {
                format: ShipStorageFormat::NativeV1,
                ..ShipDiskStoreOptions::default()
            },
        ),
        Err(ShipStoreError::FormatMismatch {
            configured: ShipStorageFormat::NativeV1,
            detected: ShipStorageFormat::Spring,
        })
    ));
}

// =============================================================================
// PRR-082: Spring catalogs at different tips at node startup
// =============================================================================

mod prr082_node_startup {
    use super::*;
    use antelope_chain::ExecutionTier;
    use antelope_node::node_runtime::{NodeRuntime, NodeRuntimeConfig, NodeStorageConfig};
    use antelope_node::p2p::DEFAULT_MAX_FRAME_BYTES;
    use antelope_node::replay::ReplayBackendKind;
    use antelope_node::ship_store_spring::{
        SpringShipCatalogConfig, SpringShipStore, SpringShipStoreConfig,
    };
    use antelope_primitives::{ChainSpec, FcDecode, SignedBlock};

    /// Committed head of the minimal Telos testnet snapshot fixture.
    const BASE: u32 = 458_494_128;

    fn workspace_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
    }

    fn fixture() -> (ChainSpec, PathBuf, Vec<u8>) {
        let root = workspace_root();
        let spec = ChainSpec::from_toml_file(root.join("specs/telos-testnet.toml"))
            .expect("load telos-testnet spec");
        let fixtures = root.join("crates/core/antelope-chain/tests/fixtures");
        let blocks: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(fixtures.join("telos_testnet_blocks_458494129_458494130.json"))
                .expect("read golden blocks"),
        )
        .expect("parse golden blocks");
        let raw_129 = hex::decode(blocks["block_458494129_hex"].as_str().expect("hex"))
            .expect("decode block 458494129");
        (
            spec,
            fixtures.join("telos_testnet_458494128_minimal.bin.gz"),
            raw_129,
        )
    }

    fn node_config(
        spec: &ChainSpec,
        snapshot: &Path,
        data_dir: PathBuf,
        ship_dir: PathBuf,
    ) -> NodeRuntimeConfig {
        NodeRuntimeConfig {
            chain_id: spec.network.chain_id,
            spec: spec.clone(),
            allow_chain_id_override: false,
            snapshot: Some(snapshot.display().to_string()),
            genesis_json: None,
            genesis_finalizer_keys: Vec::new(),
            reset_from_snapshot: false,
            snapshot_sha256: None,
            allow_insecure_http: false,
            backend: ReplayBackendKind::Mdbx,
            data_dir,
            redb_path: None,
            mdbx_path: None,
            engine: ExecutionTier::Wasmi,
            p2p_listen: None,
            p2p_peers: Vec::new(),
            p2p_suppress_tx_gossip: false,
            p2p_tx_isolated_peers: Vec::new(),
            http_listen: None,
            ship_listen: Some(loopback_ephemeral()),
            ship_dir: Some(ship_dir),
            monitor_listen: None,
            deep_api: None,
            wormdb: None,
            state_commitment_hook: false,
            finality_data_history: true,
            ship_retain_blocks: 0,
            snapshot_dir: None,
            snapshot_interval_blocks: None,
            enable_admin_snapshot_api: false,
            io_timeout: Duration::from_secs(10),
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            sync_batch_size: 16,
            contracts_console: false,
            p2p_keepalive_interval: antelope_node::p2p_server::DEFAULT_KEEPALIVE_INTERVAL,
            p2p_max_messages_per_sec_per_peer:
                antelope_node::p2p_server::DEFAULT_MAX_MESSAGES_PER_SEC_PER_PEER,
            p2p_inbound_admission: antelope_node::p2p_admission::InboundAdmissionConfig::default(),
            vote_threads: usize::from(antelope_node::config::DEFAULT_VOTE_THREADS),
        }
    }

    /// Spring `state-history/` with `trace_history` up to `traces_tip` and
    /// `chain_state_history` up to `deltas_tip` (finality data stream not written yet).
    /// `ids` overrides the block id of specific blocks.
    fn seed_spring(
        dir: &Path,
        first: u32,
        deltas_tip: u32,
        traces_tip: u32,
        ids: &[(u32, Checksum256)],
    ) {
        let mut store = ShipDiskStore::open_with_options(
            dir,
            ShipDiskStoreOptions {
                format: ShipStorageFormat::Spring,
                streams: ShipStreamMask {
                    raw_block: false,
                    traces: true,
                    deltas: true,
                    finality_data: false,
                },
                ..ShipDiskStoreOptions::default()
            },
        )
        .expect("open Spring SHiP store");
        for bn in first..=traces_tip {
            let mut rec = make_record(bn, 0x82, 0x82, false);
            if let Some((_, id)) = ids.iter().find(|(n, _)| *n == bn) {
                rec.block_id = *id;
            }
            if bn > deltas_tip {
                rec.deltas = None;
            }
            store.append(&rec).expect("seed append");
        }
    }

    fn spring_tips(dir: &Path) -> [Option<u32>; 3] {
        let store = SpringShipStore::open_ro(
            dir,
            SpringShipStoreConfig {
                catalog: SpringShipCatalogConfig::default(),
                store_traces: true,
                store_deltas: true,
                store_finality_data: true,
            },
        )
        .expect("open Spring SHiP store read-only");
        store.catalog_tips().map(|(_, tip)| tip)
    }

    #[tokio::test]
    async fn prr082_node_startup_with_lagging_catalog() {
        let (spec, snapshot, raw_129) = fixture();
        let tmp = tempfile::tempdir().expect("tempdir");

        // 1. `chain_state_history` stops at BASE-3 while `trace_history` reached BASE+2: the
        //    deltas for BASE-2..=BASE cannot be rebuilt from committed state, so startup must
        //    refuse with every catalog tip named and leave the files alone. Before PRR-082 the
        //    node started on the highest tip and then wedged on the first append.
        let lagging_dir = tmp.path().join("ship-lagging");
        seed_spring(&lagging_dir, BASE - 8, BASE - 3, BASE + 2, &[]);
        let cfg = node_config(
            &spec,
            &snapshot,
            tmp.path().join("node-a"),
            lagging_dir.clone(),
        );
        let err = match NodeRuntime::start(cfg.clone()).await {
            Ok(_) => panic!("a Spring SHiP catalog lagging committed state must fail startup"),
            Err(err) => format!("{err:#}"),
        };
        for needle in [
            format!("trace_history={}", BASE + 2),
            format!("chain_state_history={}", BASE - 3),
            format!("#{BASE}"),
            "--delete-state-history".to_owned(),
        ] {
            assert!(err.contains(&needle), "missing {needle:?} in: {err}");
        }
        assert_eq!(
            spring_tips(&lagging_dir),
            [Some(BASE + 2), Some(BASE - 3), None],
            "a refused reconcile must not trim any catalog"
        );

        // PRR-074: `--reset-from-snapshot` keeps the SHiP history, so it still refuses;
        // `--delete-state-history` (Spring's flag) clears the archive and starts.
        let mut reset_cfg = cfg;
        reset_cfg.data_dir = tmp.path().join("node-a-reset");
        reset_cfg.reset_from_snapshot = true;
        let err = match NodeRuntime::start(reset_cfg.clone()).await {
            Ok(_) => panic!("--reset-from-snapshot must not wipe the SHiP history"),
            Err(err) => format!("{err:#}"),
        };
        assert!(err.contains("--delete-state-history"), "{err}");
        assert_eq!(
            spring_tips(&lagging_dir),
            [Some(BASE + 2), Some(BASE - 3), None],
            "a refused reset must not trim any catalog"
        );
        let reset = NodeRuntime::start_with_storage_options(
            reset_cfg,
            NodeStorageConfig {
                ship_delete_state_history: true,
                ..NodeStorageConfig::legacy_default()
            },
        )
        .await
        .expect("--delete-state-history recovers a lagging Spring catalog");
        reset.wait_stopped().await.expect("reset node shutdown");

        // 2. Every catalog holds committed state but `trace_history` is ahead: startup trims
        //    it to the common tip and the next block appends to every catalog.
        let prev_id = SignedBlock::from_fc_bytes(&raw_129)
            .expect("decode block 458494129")
            .signed_header
            .header
            .previous;
        let ahead_dir = tmp.path().join("ship-ahead");
        seed_spring(&ahead_dir, BASE - 8, BASE, BASE + 2, &[(BASE, prev_id)]);
        let node = NodeRuntime::start(node_config(
            &spec,
            &snapshot,
            tmp.path().join("node-b"),
            ahead_dir.clone(),
        ))
        .await
        .expect("catalogs ahead of committed state are trimmed on open");
        let archive = node.ship_archive().expect("ship archive");
        let st = archive.disk_stats().expect("disk stats");
        assert_eq!(st.last_block_num, BASE);
        assert_eq!(st.max_catalog_last_block_num, BASE);
        assert_eq!(archive.status_v1().base.head.block_num, BASE);

        node.apply_raw_block(raw_129)
            .await
            .expect("apply the block after the reconciled tip");
        let st = archive.disk_stats().expect("disk stats");
        assert_eq!(st.last_block_num, BASE + 1);
        assert_eq!(st.max_catalog_last_block_num, BASE + 1);
        let rec = archive.get_block(BASE + 1).expect("block after the tip");
        assert!(rec.traces.is_some_and(|t| !t.is_empty()));
        assert!(rec.deltas.is_some_and(|d| !d.is_empty()));
        assert!(rec.finality_data.is_some_and(|f| !f.is_empty()));
        node.wait_stopped().await.expect("node shutdown");
        assert_eq!(
            spring_tips(&ahead_dir),
            [Some(BASE + 1), Some(BASE + 1), Some(BASE + 1)]
        );
    }

    fn dir_sizes_and_sha256(dir: &Path) -> BTreeMap<PathBuf, (u64, [u8; 32])> {
        use sha2::{Digest, Sha256};

        fn walk(root: &Path, cur: &Path, out: &mut BTreeMap<PathBuf, (u64, [u8; 32])>) {
            let Ok(entries) = fs::read_dir(cur) else {
                return;
            };
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    walk(root, &p, out);
                } else if p.is_file() {
                    let rel = p.strip_prefix(root).unwrap_or(&p).to_path_buf();
                    if rel.to_string_lossy().contains(".lock") {
                        continue;
                    }
                    let bytes = fs::read(&p).expect("read archive file");
                    let digest: [u8; 32] = Sha256::digest(&bytes).into();
                    out.insert(rel, (bytes.len() as u64, digest));
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(dir, dir, &mut out);
        out
    }

    /// Issue #199 (Savanna end-to-end):
    /// 1. Seed a real Spring `state-history/` + `blocks/` from the Telos testnet Savanna
    ///    snapshot (#458,494,128) + real golden blocks #458,494,129 and #458,494,130.
    /// 2. Repack `Spring -> NativeV2` (zero inline `raw_block`).
    /// 3. Boot a fresh Savanna `NodeRuntime` from the older snapshot #458,494,128 over the
    ///    repacked `NativeV2` archive and `blocks/`:
    ///    - Replay skips the existing suffix without rewriting any files (exact file sizes
    ///      and SHA-256 hashes unchanged);
    ///    - Live WebSocket `get_blocks` with `fetch_block = true` serves the exact verified
    ///      signed blocks from `blocks/`;
    ///    - Missing or block-ID-mismatched `blocks/` lookup returns an error to the client,
    ///      never an empty `block`.
    /// 4. A Savanna `NativeV2` archive that kept `raw_block` and is missing one refuses with
    ///    `ShipStoreError::MissingStreams` and leaves every file untouched (never rewinds).
    #[tokio::test]
    async fn issue199_savanna_snapshot_replay_spring_repacked_native_v2_and_verified_blocks_fallback()
     {
        use std::sync::Arc;

        use antelope_node::disk_guard::DiskGuardConfig;
        use antelope_node::repack::{
            RepackFormat, RepackShipOptions, RepackVerifyMode, repack_ship,
        };
        use antelope_primitives::FcDecode;

        let (spec, snapshot, raw_129) = fixture();
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("..");
        let blocks_json: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(
                root.join("crates/core/antelope-chain/tests/fixtures/telos_testnet_blocks_458494129_458494130.json"),
            )
            .expect("read golden blocks"),
        )
        .expect("parse golden blocks");
        let raw_130 = hex::decode(blocks_json["block_458494130_hex"].as_str().expect("hex"))
            .expect("decode block 458494130");
        let block_129 = SignedBlock::from_fc_bytes(&raw_129).expect("decode 129");
        let block_130 = SignedBlock::from_fc_bytes(&raw_130).expect("decode 130");
        let id_129 = block_129.block_id().expect("id 129");
        let id_130 = block_130.block_id().expect("id 130");

        let tmp = tempfile::tempdir().expect("tempdir");

        // 1. Produce a real Spring SHiP archive + `blocks/` covering 458,494,129..=458,494,130.
        let seed_data = tmp.path().join("seed-node");
        let spring_ship = tmp.path().join("ship-spring");
        {
            let node = NodeRuntime::start_with_storage_options(
                node_config(&spec, &snapshot, seed_data.clone(), spring_ship.clone()),
                NodeStorageConfig {
                    ship_format: ShipStorageFormat::Spring,
                    ship_initial_state: antelope_node::config::ShipInitialStateMode::None,
                    ..NodeStorageConfig::default()
                },
            )
            .await
            .expect("start Spring seed node");
            node.apply_raw_block(raw_129.clone())
                .await
                .expect("apply 129");
            node.apply_raw_block(raw_130.clone())
                .await
                .expect("apply 130");
            node.ship_archive().unwrap().sync_disk().expect("sync seed");
            node.wait_stopped().await.expect("stop seed node");
        }

        // 2. Repack `Spring -> NativeV2` (zero `raw_block`, mirroring production `ship repack`).
        let repacked_v2 = tmp.path().join("ship-repacked-v2");
        repack_ship(&RepackShipOptions {
            src_dir: spring_ship.clone(),
            dst_dir: repacked_v2.clone(),
            src_format: RepackFormat::Spring,
            dst_format: RepackFormat::NativeV2,
            from_block: None,
            to_block: None,
            stride: 16,
            max_retained_files: None,
            archive_dir: None,
            zlib_level: 1,
            include_raw_block: true,
            zstd_level: 3,
            frame_blocks: 64,
            verify: RepackVerifyMode::Full,
            resume: false,
            disk_guard: DiskGuardConfig::disabled(),
        })
        .expect("repack Spring SHiP to NativeV2");
        let before_repacked = dir_sizes_and_sha256(&repacked_v2);
        assert!(!before_repacked.is_empty());

        // 3a. Boot a fresh Savanna `NodeRuntime` from the older snapshot #458,494,128 with an
        //     empty `blocks/` dir (simulating P2P sync over an existing repacked `NativeV2` SHiP
        //     archive): startup must NOT truncate #458,494,129..=#458,494,130, and applying them
        //     must skip rewriting every SHiP file.
        {
            let replay_data = tmp.path().join("replay-node-p2p");
            let replay_node = NodeRuntime::start_with_storage_options(
                node_config(&spec, &snapshot, replay_data.clone(), repacked_v2.clone()),
                NodeStorageConfig {
                    ship_format: ShipStorageFormat::Auto,
                    ..NodeStorageConfig::default()
                },
            )
            .await
            .expect("Savanna snapshot boot over Spring-repacked NativeV2 must succeed");

            assert_eq!(
                dir_sizes_and_sha256(&repacked_v2),
                before_repacked,
                "Savanna snapshot boot must not truncate existing repacked NativeV2 suffix at startup"
            );
            // Advertised SHiP head/LIB on a non-resumed snapshot boot must match this node's
            // validated head and LIB (not the unvalidated disk archive tip #BASE + 2).
            let node_boot_head = replay_node.head_state().await.expect("boot head_state");
            assert_eq!(node_boot_head.block_num, BASE);
            let ship_archive = replay_node.ship_archive().expect("ship archive").clone();
            let boot_status = ship_archive.status_v1().base;
            assert_eq!(boot_status.head.block_num, node_boot_head.block_num);
            assert_eq!(boot_status.head.block_id, node_boot_head.block_id);
            assert_eq!(
                boot_status.last_irreversible.block_num,
                node_boot_head.last_irreversible_block_num
            );
            assert_eq!(boot_status.trace_end_block, 0);

            // Live session asking for #BASE + 1..=#BASE + 2 must wait until this node validates them.
            let (mut live_ws, _) = ShipWsClient::connect(
                replay_node.ship_local_addr().expect("ship addr"),
                Duration::from_secs(5),
                8 * 1024 * 1024,
            )
            .await
            .expect("connect live SHiP ws");
            live_ws
                .send_request(&ShipRequest::GetBlocksV1(GetBlocksRequestV1 {
                    base: GetBlocksRequestV0 {
                        start_block_num: BASE + 1,
                        end_block_num: BASE + 3,
                        max_messages_in_flight: 4,
                        have_positions: vec![],
                        irreversible_only: false,
                        fetch_block: true,
                        fetch_traces: true,
                        fetch_deltas: true,
                    },
                    fetch_finality_data: true,
                }))
                .await
                .expect("send GetBlocksV1 before replay");
            assert!(
                tokio::time::timeout(Duration::from_millis(150), live_ws.recv_result())
                    .await
                    .is_err(),
                "SHiP session must not serve unvalidated disk blocks above the node's validated head"
            );

            replay_node
                .apply_raw_block(raw_129.clone())
                .await
                .expect("replay 129");
            match live_ws.recv_result().await.expect("stream validated 129") {
                ShipResult::GetBlocksV1(r) => {
                    assert_eq!(r.base.this_block.unwrap().block_num, BASE + 1);
                    assert_eq!(r.base.this_block.unwrap().block_id, id_129);
                    assert_eq!(r.base.block.as_deref(), Some(raw_129.as_slice()));
                }
                other => panic!("expected GetBlocksV1 129, got {other:?}"),
            }
            assert_eq!(ship_archive.status_v1().base.head.block_num, BASE + 1);

            replay_node
                .apply_raw_block(raw_130.clone())
                .await
                .expect("replay 130");
            match live_ws.recv_result().await.expect("stream validated 130") {
                ShipResult::GetBlocksV1(r) => {
                    assert_eq!(r.base.this_block.unwrap().block_num, BASE + 2);
                    assert_eq!(r.base.this_block.unwrap().block_id, id_130);
                    assert_eq!(r.base.block.as_deref(), Some(raw_130.as_slice()));
                }
                other => panic!("expected GetBlocksV1 130, got {other:?}"),
            }
            assert_eq!(ship_archive.status_v1().base.head.block_num, BASE + 2);
            live_ws.close().await.expect("close live ws");

            ship_archive.sync_disk().expect("sync disk");

            // Suffix must remain untouched: `raw_block` still `None`, disk files byte-identical.
            assert_eq!(
                ship_archive.get_block(BASE + 1).expect("129").raw_block,
                None
            );
            assert_eq!(
                ship_archive.get_block(BASE + 2).expect("130").raw_block,
                None
            );
            assert_eq!(
                dir_sizes_and_sha256(&repacked_v2),
                before_repacked,
                "Savanna snapshot replay over Spring-repacked NativeV2 must not rewrite any SHiP files"
            );
            drop(ship_archive);
            replay_node
                .wait_stopped()
                .await
                .expect("stop p2p replay node");
        }
        assert_eq!(
            dir_sizes_and_sha256(&repacked_v2),
            before_repacked,
            "shutdown after skipped replay must leave repacked NativeV2 files byte-identical"
        );

        // 3b. Now pre-populate `blocks/` on disk with #458,494,129 and #458,494,130 (mirroring an
        //     operator who repacked both `blocks/` and `ship/`) and boot a fresh Savanna node from
        //     snapshot #458,494,128: startup replays `blocks/`, skips rewriting `ship/`, and live
        //     WebSocket `fetch_block = true` serves the exact verified blocks directly from `blocks/`.
        {
            let blocks_replay_data = tmp.path().join("replay-node-blocks");
            {
                let mut log =
                    antelope_node::block_log::BlockLog::open(blocks_replay_data.join("blocks"))
                        .expect("open blocks log");
                log.append_raw(BASE + 1, id_129, &raw_129)
                    .expect("seed block 129 in blocks/");
                log.append_raw(BASE + 2, id_130, &raw_130)
                    .expect("seed block 130 in blocks/");
                log.sync_all().expect("sync blocks/");
            }
            let replay_node = NodeRuntime::start_with_storage_options(
                node_config(
                    &spec,
                    &snapshot,
                    blocks_replay_data.clone(),
                    repacked_v2.clone(),
                ),
                NodeStorageConfig {
                    ship_format: ShipStorageFormat::Auto,
                    ..NodeStorageConfig::default()
                },
            )
            .await
            .expect("Savanna snapshot boot with pre-populated blocks/ must succeed");
            assert_eq!(replay_node.head_state().await.unwrap().block_num, BASE + 2);
            let ship_archive = replay_node.ship_archive().expect("ship archive").clone();
            ship_archive.sync_disk().expect("sync disk");
            assert_eq!(
                ship_archive.get_block(BASE + 1).expect("129").raw_block,
                None
            );
            assert_eq!(
                ship_archive.get_block(BASE + 2).expect("130").raw_block,
                None
            );
            assert_eq!(
                dir_sizes_and_sha256(&repacked_v2),
                before_repacked,
                "Savanna startup replay from blocks/ over Spring-repacked NativeV2 must not rewrite SHiP"
            );

            // Live WebSocket `get_blocks` with `fetch_block = true` returns verified blocks from `blocks/`.
            let (mut ws, _) = ShipWsClient::connect(
                replay_node.ship_local_addr().expect("ship addr"),
                Duration::from_secs(5),
                8 * 1024 * 1024,
            )
            .await
            .expect("connect SHiP ws");
            ws.send_request(&ShipRequest::GetBlocksV1(GetBlocksRequestV1 {
                base: GetBlocksRequestV0 {
                    start_block_num: BASE + 1,
                    end_block_num: BASE + 3,
                    max_messages_in_flight: 4,
                    have_positions: vec![],
                    irreversible_only: false,
                    fetch_block: true,
                    fetch_traces: true,
                    fetch_deltas: true,
                },
                fetch_finality_data: true,
            }))
            .await
            .expect("send GetBlocksV1");
            for (expected_bn, expected_id, expected_raw) in
                [(BASE + 1, id_129, &raw_129), (BASE + 2, id_130, &raw_130)]
            {
                match ws.recv_result().await.expect("recv block from blocks/") {
                    ShipResult::GetBlocksV1(r) => {
                        assert_eq!(r.base.this_block.unwrap().block_num, expected_bn);
                        assert_eq!(r.base.this_block.unwrap().block_id, expected_id);
                        assert_eq!(
                            r.base.block.as_deref(),
                            Some(expected_raw.as_slice()),
                            "fetch_block=true must return the verified signed block from blocks/"
                        );
                        assert!(r.base.traces.as_ref().is_some_and(|v| !v.is_empty()));
                        assert!(r.base.deltas.as_ref().is_some_and(|v| !v.is_empty()));
                        assert!(r.finality_data.as_ref().is_some_and(|v| !v.is_empty()));
                    }
                    other => panic!("expected GetBlocksV1, got {other:?}"),
                }
            }
            ws.close().await.expect("close ws");
            drop(ship_archive);
            replay_node.wait_stopped().await.expect("stop replay node");
        }
        assert_eq!(
            dir_sizes_and_sha256(&repacked_v2),
            before_repacked,
            "shutdown after skipped replay must leave repacked NativeV2 files byte-identical"
        );

        // 3c. Missing or mismatched `blocks/` entry on the repacked NativeV2 archive must return
        //     `block: None` without closing the session (matching Spring `session.hpp:260`
        //     fetch-by-id), and must never serve a block with a wrong ID.
        {
            let disk = ShipDiskStore::open_with_options(
                &repacked_v2,
                ShipDiskStoreOptions {
                    format: ShipStorageFormat::Auto,
                    sync_on_append: false,
                    ..ShipDiskStoreOptions::default()
                },
            )
            .expect("reopen repacked v2");
            let archive =
                ShipArchive::with_disk_store(spec.network.chain_id, 0, true, true, true, disk);
            let server =
                ShipServer::bind(ShipServerConfig::new(loopback_ephemeral()), archive.clone())
                    .await
                    .expect("bind");

            // Missing in `blocks/` (e.g. pruned block log) -> `block: None`, session stays open.
            let (mut ws, _) =
                ShipWsClient::connect(server.local_addr(), Duration::from_secs(5), 4 * 1024 * 1024)
                    .await
                    .expect("connect");
            ws.send_request(&ShipRequest::GetBlocksV1(GetBlocksRequestV1 {
                base: GetBlocksRequestV0 {
                    start_block_num: BASE + 1,
                    end_block_num: BASE + 2,
                    max_messages_in_flight: 1,
                    have_positions: vec![],
                    irreversible_only: false,
                    fetch_block: true,
                    fetch_traces: true,
                    fetch_deltas: false,
                },
                fetch_finality_data: false,
            }))
            .await
            .expect("send missing");
            match ws.recv_result().await.expect("recv missing blocks/ entry") {
                ShipResult::GetBlocksV1(r) => {
                    assert_eq!(r.base.this_block.unwrap().block_num, BASE + 1);
                    assert_eq!(
                        r.base.block, None,
                        "missing blocks/ entry must return block: None without closing the session"
                    );
                    assert!(r.base.traces.as_ref().is_some_and(|v| !v.is_empty()));
                }
                other => panic!("expected GetBlocksV1, got {other:?}"),
            }

            // Mismatched block ID returned from `blocks/` (serving #130 when #129 requested) ->
            // `block: None` (never serve the wrong block), session stays open.
            let wrong_raw = raw_130.clone();
            archive.set_block_lookup(Some(Arc::new(move |_| Some(wrong_raw.clone()))));
            ws.send_request(&ShipRequest::GetBlocksV1(GetBlocksRequestV1 {
                base: GetBlocksRequestV0 {
                    start_block_num: BASE + 1,
                    end_block_num: BASE + 2,
                    max_messages_in_flight: 1,
                    have_positions: vec![],
                    irreversible_only: false,
                    fetch_block: true,
                    fetch_traces: true,
                    fetch_deltas: false,
                },
                fetch_finality_data: false,
            }))
            .await
            .expect("send mismatch");
            match ws
                .recv_result()
                .await
                .expect("recv mismatched blocks/ entry")
            {
                ShipResult::GetBlocksV1(r) => {
                    assert_eq!(r.base.this_block.unwrap().block_num, BASE + 1);
                    assert_eq!(
                        r.base.block, None,
                        "mismatched blocks/ ID must return block: None, never the wrong block"
                    );
                    assert!(r.base.traces.as_ref().is_some_and(|v| !v.is_empty()));
                }
                other => panic!("expected GetBlocksV1, got {other:?}"),
            }
            ws.close().await.expect("close ws");
            server.wait_stopped().await;
        }

        // 4. NativeV2 archive that KEPT `raw_block` and lost it on one block must still refuse
        //    in Savanna mode (`MissingStreams`) without rewinding or modifying any files.
        let kept_raw_dir = tmp.path().join("ship-native-kept-raw-gap");
        {
            let mut store = ShipDiskStore::open_with_options(
                &kept_raw_dir,
                ShipDiskStoreOptions {
                    format: ShipStorageFormat::NativeV2,
                    stride: 16,
                    frame_blocks: 4,
                    sync_on_append: false,
                    streams: ShipStreamMask::ALL,
                    ..ShipDiskStoreOptions::default()
                },
            )
            .expect("open native v2");
            for bn in 1u32..=10 {
                let mut rec = make_realistic_record(bn, 0x91, true, true);
                if bn == 7 {
                    rec.raw_block = None;
                }
                let pos = BlockPosition {
                    block_num: bn,
                    block_id: rec.block_id,
                };
                store
                    .replace_or_append_with_lib(&rec, pos)
                    .expect("seed block");
            }
            store.sync_all().expect("sync");
            let before_kept_gap = dir_sizes_and_sha256(&kept_raw_dir);
            assert!(!store.archive_omits_raw_block_at(7));

            let full_7 = make_realistic_record(7, 0x91, true, true);
            let err = store
                .replace_or_append_with_lib(
                    &full_7,
                    BlockPosition {
                        block_num: 7,
                        block_id: full_7.block_id,
                    },
                )
                .expect_err("NativeV2 archive that kept raw_block must refuse missing raw_block");
            assert!(
                matches!(
                    err,
                    ShipStoreError::MissingStreams {
                        block_num: 7,
                        ref missing
                    } if missing.contains("raw_block")
                ),
                "unexpected error: {err:?}"
            );
            store.sync_all().expect("sync");
            assert_eq!(store.last_block_num(), Some(10), "must not rewind suffix");
            assert_eq!(
                dir_sizes_and_sha256(&kept_raw_dir),
                before_kept_gap,
                "refused missing raw_block must leave all files untouched"
            );
        }

        // 5. Spring-repacked NativeV2 archive missing `deltas` at an existing height must fail
        //    closed (`MissingStreams`) in Savanna mode without rewinding any files.
        let repacked_delta_gap_dir = tmp.path().join("ship-repacked-delta-gap");
        {
            let mut store = ShipDiskStore::open_with_options(
                &repacked_delta_gap_dir,
                ShipDiskStoreOptions {
                    format: ShipStorageFormat::NativeV2,
                    stride: 16,
                    frame_blocks: 4,
                    sync_on_append: false,
                    streams: ShipStreamMask::SHIP_DEFAULT,
                    ..ShipDiskStoreOptions::default()
                },
            )
            .expect("open native v2");
            for bn in 1u32..=10 {
                let mut rec = make_realistic_record(bn, 0x92, true, true);
                rec.raw_block = None;
                if bn == 6 {
                    rec.deltas = None;
                }
                let pos = BlockPosition {
                    block_num: bn,
                    block_id: rec.block_id,
                };
                store
                    .replace_or_append_with_lib(&rec, pos)
                    .expect("seed block");
            }
            store.sync_all().expect("sync");
        }
        let before_repacked_delta_gap = dir_sizes_and_sha256(&repacked_delta_gap_dir);
        {
            let mut store = ShipDiskStore::open_with_options(
                &repacked_delta_gap_dir,
                ShipDiskStoreOptions {
                    format: ShipStorageFormat::Auto,
                    sync_on_append: false,
                    streams: ShipStreamMask::ALL,
                    ..ShipDiskStoreOptions::default()
                },
            )
            .expect("reopen with ALL streams");
            assert!(store.archive_omits_raw_block_at(6));
            let full_6 = make_realistic_record(6, 0x92, true, true);
            let err = store
                .replace_or_append_with_lib(
                    &full_6,
                    BlockPosition {
                        block_num: 6,
                        block_id: full_6.block_id,
                    },
                )
                .expect_err("missing deltas must fail closed even when archive omits raw_block");
            assert!(
                matches!(
                    err,
                    ShipStoreError::MissingStreams {
                        block_num: 6,
                        ref missing
                    } if missing.contains("deltas") && !missing.contains("raw_block")
                ),
                "unexpected error: {err:?}"
            );
            store.sync_all().expect("sync");
            assert_eq!(store.last_block_num(), Some(10), "must not rewind suffix");
        }
        assert_eq!(
            dir_sizes_and_sha256(&repacked_delta_gap_dir),
            before_repacked_delta_gap,
            "refused missing deltas must leave all files untouched"
        );
    }
}
