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

use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use antelope_node::ship_server::{
    BlockPosition, GetBlocksRequestV0, GetBlocksRequestV1, SHIP_ABI_JSON, ShipArchive,
    ShipBlockRecord, ShipRequest, ShipResult, ShipServer, ShipServerConfig, ShipWsClient,
};
use antelope_node::ship_store::{
    SHIP_INDEX_FILENAME, SHIP_LOG_FILENAME, ShipDiskStore, ShipStoreError,
};
use antelope_primitives::Checksum256;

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
