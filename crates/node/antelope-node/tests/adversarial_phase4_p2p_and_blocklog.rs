//! Independent Phase 4 Stage 1 adversarial tests for `antelope-node::block_log`
//! and `antelope-node::p2p_server`, derived strictly from MIT `AntelopeIO/spring`
//! `plugins/net_plugin/{protocol.hpp, net_plugin.cpp}`, `libraries/chain/block_log.cpp`,
//! and `PLAN.md` (`SB-06` 8 MiB frame cap, crash-safe block log, fork-db persistence).
//!
//! 1. **`BlockLog` Real Golden Blocks, Cold Reopen, Torn-Tail & Corrupt-Index Recovery:**
//!    - Appends real signed Telos Testnet Golden Real Blocks (`#458,494,129 -> #458,494,130`),
//!      verifies snapshot-forward `first_block_num`, `O(1)` lookup by num & ID,
//!      non-contiguous append rejection, cold reopen, torn-tail truncation recovery,
//!      deleted/truncated `blocks.index` rebuild, and multi-thread concurrent reads.
//! 2. **`ForkDbStore` Competing Fork Persistence, Pruning, & Corruption Honesty:**
//!    - Persists competing branches at identical height `#458,494,130` across cold reopen,
//!      verifies `prune_irreversible`, and proves 1-byte file corruption fails honestly.
//! 3. **Loopback TCP `P2pServer` ↔ `P2pClient` Handshake, Sync, Heartbeat, & Relay:**
//!    - Serves real signed Telos Testnet Golden Real Blocks over Spring `net_plugin`
//!      binary wire protocol (`handshake_message`, `time_message`, `sync_request_message`,
//!      `signed_block` & `vote_message` broadcast and inbound relay).
//! 4. **Adversarial P2P Rejection & Server Resilience (`SB-06` & DoS Hardening):**
//!    - Verifies `GoAwayReason::WrongChain`, `GoAwayReason::SelfConnect`, pre-handshake
//!      message rejection, `SB-06` `> 8 MiB` oversized frame header immediate rejection,
//!      zero-length frame rejection, and malformed FC payload disconnect — followed by
//!      a healthy client proving the server stays alive with zero leaked peer slots.

use std::fs::OpenOptions;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use antelope_finality::{BlsSecretKey, bls_sign_vote};
use antelope_node::block_log::{
    BlockLog, BlockLogConfig, BlockLogError, BlockLogFormat, ForkDbEntry, ForkDbStore,
    HYBRID_CUTOFF_FILENAME,
};
use antelope_node::p2p::{
    DEFAULT_MAX_FRAME_BYTES, GoAwayReason, HandshakeMessage, NetMessage, P2pClient, P2pError,
    SyncRequestMessage, TimeMessage, VoteMessage,
};
use antelope_node::p2p_server::{
    BlockProvider, ChainHeadInfo, InMemoryBlockProvider, InboundP2pEvent, P2pServer,
    P2pServerConfig,
};
use antelope_primitives::{
    Checksum256, FcDecode, FcEncode, SignedBlock as PrimSignedBlock, WireBlsPublicKey,
    WireBlsSignature,
};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

// =============================================================================
// Fixture Helpers (Telos Testnet Golden Real Blocks #458,494,129 -> #458,494,130)
// =============================================================================

const TELOS_TESTNET_CHAIN_ID_HEX: &str =
    "1eaa0824707c8c16bd25145493bf062aecddfeb56c736f6ba6397f3195f33c9f";
const GOLDEN_BLOCK_129_NUM: u32 = 458_494_129;
const GOLDEN_BLOCK_130_NUM: u32 = 458_494_130;

fn telos_chain_id() -> Checksum256 {
    let raw = hex::decode(TELOS_TESTNET_CHAIN_ID_HEX).expect("valid hex chain_id");
    Checksum256::from_bytes(raw.try_into().expect("32-byte chain_id"))
}

fn load_golden_raw_blocks() -> (Vec<u8>, Vec<u8>) {
    let json_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("core")
        .join("antelope-chain")
        .join("tests")
        .join("fixtures")
        .join("telos_testnet_blocks_458494129_458494130.json");
    let text = std::fs::read_to_string(&json_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", json_path.display()));
    let v: serde_json::Value = serde_json::from_str(&text).expect("valid golden blocks json");
    let raw_129 = hex::decode(v["block_458494129_hex"].as_str().unwrap()).unwrap();
    let raw_130 = hex::decode(v["block_458494130_hex"].as_str().unwrap()).unwrap();
    (raw_129, raw_130)
}

fn block_num_and_id(raw: &[u8]) -> (u32, Checksum256) {
    let sb = PrimSignedBlock::from_fc_bytes(raw).expect("valid fc::raw SignedBlock");
    let num = sb.signed_header.header.block_num();
    let id = sb.signed_header.header.block_id().expect("block_id");
    (num, id)
}

fn loopback_ephemeral() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

async fn write_raw_frame(stream: &mut TcpStream, payload: &[u8]) {
    let len = u32::try_from(payload.len()).expect("frame fits u32");
    stream.write_all(&len.to_le_bytes()).await.unwrap();
    stream.write_all(payload).await.unwrap();
    stream.flush().await.unwrap();
}

async fn read_raw_message_or_eof(
    stream: &mut TcpStream,
    timeout: Duration,
) -> Option<Result<NetMessage, String>> {
    let mut len_buf = [0u8; 4];
    let res = tokio::time::timeout(timeout, stream.read_exact(&mut len_buf)).await;
    match res {
        Ok(Ok(_)) => {
            let len = u32::from_le_bytes(len_buf) as usize;
            if len == 0 || len > DEFAULT_MAX_FRAME_BYTES {
                return Some(Err(format!("invalid reply frame length {len}")));
            }
            let mut payload = vec![0u8; len];
            match tokio::time::timeout(timeout, stream.read_exact(&mut payload)).await {
                Ok(Ok(_)) => Some(
                    NetMessage::decode_payload(&payload)
                        .map_err(|e| format!("codec decode error: {e}")),
                ),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Custom `BlockProvider` backed directly by a persistent `BlockLog` to prove
/// `P2pServer` serves blocks seamlessly from on-disk indexed `BlockLog` storage.
struct BlockLogProvider {
    chain_id: Checksum256,
    head: ChainHeadInfo,
    log: Arc<BlockLog>,
}

impl BlockProvider for BlockLogProvider {
    fn chain_id(&self) -> Checksum256 {
        self.chain_id
    }

    fn head_info(&self) -> ChainHeadInfo {
        self.head
    }

    fn get_raw_block_by_num(&self, block_num: u32) -> Option<Vec<u8>> {
        self.log.get_raw_block_by_num(block_num).ok().flatten()
    }

    fn get_raw_block_by_id(&self, block_id: &Checksum256) -> Option<Vec<u8>> {
        self.log.get_raw_block_by_id(block_id).ok().flatten()
    }
}

// =============================================================================
// 1. BlockLog: Append, O(1) Lookup, Cold Reopen, Torn-Tail & Corrupt-Index Heal
// =============================================================================

#[test]
fn block_log_golden_real_blocks_append_lookup_reopen_torn_tail_and_index_rebuild() {
    let (raw_129, raw_130) = load_golden_raw_blocks();
    let (num_129, id_129) = block_num_and_id(&raw_129);
    let (num_130, id_130) = block_num_and_id(&raw_130);
    assert_eq!(num_129, GOLDEN_BLOCK_129_NUM);
    assert_eq!(num_130, GOLDEN_BLOCK_130_NUM);

    let tmp = TempDir::new().unwrap();
    let log_dir = tmp.path().join("blocks");

    // 1. Open fresh log, append real signed Golden Real Blocks #458,494,129 -> #458,494,130.
    {
        let mut log = BlockLog::open(&log_dir).expect("open empty block log");
        assert_eq!(log.first_block_num(), None);
        assert_eq!(log.last_block_num(), None);
        assert_eq!(log.block_count(), 0);

        let (n1, i1) = log
            .append_signed_block(&raw_129)
            .expect("append golden block #458494129");
        assert_eq!((n1, i1), (num_129, id_129));
        assert_eq!(log.first_block_num(), Some(num_129));
        assert_eq!(log.last_block_num(), Some(num_129));
        assert_eq!(log.block_count(), 1);

        let (n2, i2) = log
            .append_signed_block(&raw_130)
            .expect("append golden block #458494130");
        assert_eq!((n2, i2), (num_130, id_130));
        assert_eq!(log.first_block_num(), Some(num_129));
        assert_eq!(log.last_block_num(), Some(num_130));
        assert_eq!(log.block_count(), 2);

        // Non-contiguous appends (duplicate or skipped height) MUST fail with NonContiguous!
        let err_dup = log
            .append_raw(num_129, id_129, &raw_129)
            .expect_err("duplicate height append must fail");
        assert!(matches!(
            err_dup,
            BlockLogError::NonContiguous {
                expected,
                actual
            } if expected == num_130 + 1 && actual == num_129
        ));
        let err_gap = log
            .append_raw(num_130 + 2, Checksum256::from_bytes([0xAA; 32]), b"gap")
            .expect_err("skipped height append must fail");
        assert!(matches!(
            err_gap,
            BlockLogError::NonContiguous {
                expected,
                actual
            } if expected == num_130 + 1 && actual == num_130 + 2
        ));

        // O(1) lookups by block_num and block_id + out-of-range miss checks.
        assert_eq!(
            log.get_raw_block_by_num(num_129).unwrap().as_deref(),
            Some(raw_129.as_slice())
        );
        assert_eq!(
            log.get_raw_block_by_num(num_130).unwrap().as_deref(),
            Some(raw_130.as_slice())
        );
        assert_eq!(
            log.get_raw_block_by_id(&id_129).unwrap().as_deref(),
            Some(raw_129.as_slice())
        );
        assert_eq!(
            log.get_raw_block_by_id(&id_130).unwrap().as_deref(),
            Some(raw_130.as_slice())
        );
        assert_eq!(log.get_block_id_by_num(num_129).unwrap(), Some(id_129));
        assert_eq!(log.get_block_id_by_num(num_130).unwrap(), Some(id_130));
        assert!(log.get_raw_block_by_num(0).unwrap().is_none());
        assert!(log.get_raw_block_by_num(num_129 - 1).unwrap().is_none());
        assert!(log.get_raw_block_by_num(num_130 + 1).unwrap().is_none());
        assert!(
            log.get_raw_block_by_id(&Checksum256::from_bytes([0xFF; 32]))
                .unwrap()
                .is_none()
        );

        let dec_129 = log.get_signed_block_by_id(&id_129).unwrap().unwrap();
        assert_eq!(dec_129.block_num(), num_129);
        assert_eq!(dec_129.transactions.len(), 1);
        assert_eq!(
            dec_129.compute_transaction_mroot().unwrap(),
            dec_129.signed_header.header.transaction_mroot
        );
    }

    // 2. Cold reopen from disk -> exact stats & byte-identical reads.
    {
        let log = BlockLog::open(&log_dir).expect("cold reopen block log");
        let stats = log.stats();
        assert_eq!(stats.first_block_num, num_129);
        assert_eq!(stats.last_block_num, num_130);
        assert_eq!(stats.block_count, 2);
        assert_eq!(stats.truncated_tail_bytes, 0);
        assert_eq!(
            log.get_raw_block_by_num(num_129).unwrap().as_deref(),
            Some(raw_129.as_slice())
        );
        assert_eq!(
            log.get_raw_block_by_id(&id_130).unwrap().as_deref(),
            Some(raw_130.as_slice())
        );
    }

    // 3. Torn-tail crash recovery: append 29 partial garbage bytes to `blocks.log`!
    let log_file_path = log_dir.join("blocks.log");
    {
        let mut f = OpenOptions::new()
            .append(true)
            .open(&log_file_path)
            .unwrap();
        f.write_all(&[0xDEu8; 29]).unwrap();
        f.sync_all().unwrap();
    }
    {
        let log = BlockLog::open(&log_dir).expect("recover torn tail on open");
        let stats = log.stats();
        assert_eq!(
            stats.truncated_tail_bytes, 29,
            "torn tail MUST be detected and truncated back to last committed record"
        );
        assert_eq!(stats.block_count, 2);
        assert_eq!(
            log.get_raw_block_by_num(num_129).unwrap().as_deref(),
            Some(raw_129.as_slice())
        );
        assert_eq!(
            log.get_raw_block_by_num(num_130).unwrap().as_deref(),
            Some(raw_130.as_slice())
        );
    }

    // 4. Deleted/corrupt `blocks.index` recovery: delete `blocks.index` -> MUST rebuild cleanly!
    let index_file_path = log_dir.join("blocks.index");
    std::fs::remove_file(&index_file_path).expect("remove blocks.index");
    let rebuilt = Arc::new(BlockLog::open(&log_dir).expect("rebuild deleted blocks.index"));
    assert_eq!(rebuilt.block_count(), 2);
    assert_eq!(
        rebuilt.get_raw_block_by_num(num_129).unwrap().as_deref(),
        Some(raw_129.as_slice())
    );
    assert_eq!(
        rebuilt.get_raw_block_by_id(&id_130).unwrap().as_deref(),
        Some(raw_130.as_slice())
    );

    // 5. Concurrent multi-thread reads on shared `Arc<BlockLog>`.
    let mut handles = Vec::new();
    for _ in 0..4 {
        let log_arc = Arc::clone(&rebuilt);
        let exp_129 = raw_129.clone();
        let exp_130 = raw_130.clone();
        handles.push(thread::spawn(move || {
            for _ in 0..25 {
                assert_eq!(
                    log_arc.get_raw_block_by_num(num_129).unwrap().unwrap(),
                    exp_129
                );
                assert_eq!(
                    log_arc.get_raw_block_by_id(&id_130).unwrap().unwrap(),
                    exp_130
                );
            }
        }));
    }
    for h in handles {
        h.join()
            .expect("concurrent BlockLog reader thread must not panic");
    }
}

// =============================================================================
// 2. ForkDbStore: Competing Forks Across Restart, LIB Pruning, Corruption Check
// =============================================================================

#[test]
fn fork_db_store_persistence_competing_forks_pruning_and_corruption_handling() {
    let (raw_129, raw_130) = load_golden_raw_blocks();
    let (num_129, id_129) = block_num_and_id(&raw_129);
    let (num_130, id_130_a) = block_num_and_id(&raw_130);
    let id_130_b = Checksum256::from_bytes([0xBB; 32]);
    let mut raw_130_b = raw_130.clone();
    raw_130_b.push(0x42); // distinct payload for competing branch B

    let tmp = TempDir::new().unwrap();
    let fork_path = tmp.path().join("fork_db.dat");

    {
        let mut store = ForkDbStore::open(&fork_path).expect("open empty ForkDbStore");
        assert!(store.is_empty());

        store
            .insert(ForkDbEntry {
                block_num: num_129,
                block_id: id_129,
                previous_id: Checksum256::from_bytes([0x12; 32]),
                raw_signed_block: raw_129.clone(),
            })
            .unwrap();
        store
            .insert(ForkDbEntry {
                block_num: num_130,
                block_id: id_130_a,
                previous_id: id_129,
                raw_signed_block: raw_130.clone(),
            })
            .unwrap();
        // Competing fork at the exact same height `#458,494,130`!
        store
            .insert(ForkDbEntry {
                block_num: num_130,
                block_id: id_130_b,
                previous_id: id_129,
                raw_signed_block: raw_130_b.clone(),
            })
            .unwrap();
        assert_eq!(store.len(), 3);
        assert_eq!(store.get_by_num(num_130).len(), 2);
        store.persist().expect("atomic persist ForkDbStore");
    }

    // Reopen cold and verify BOTH competing forks at `#458,494,130` survived restart!
    {
        let mut reopened = ForkDbStore::open(&fork_path).expect("reopen ForkDbStore");
        assert_eq!(reopened.len(), 3);
        assert_eq!(reopened.get_by_num(num_130).len(), 2);
        assert_eq!(
            reopened.get_by_id(&id_129).unwrap().raw_signed_block,
            raw_129
        );
        assert_eq!(
            reopened.get_by_id(&id_130_a).unwrap().raw_signed_block,
            raw_130
        );
        assert_eq!(
            reopened.get_by_id(&id_130_b).unwrap().raw_signed_block,
            raw_130_b
        );

        // Prune irreversible block #458,494,129 and persist.
        let pruned = reopened.prune_irreversible(num_129);
        assert_eq!(pruned, 1);
        assert_eq!(reopened.len(), 2);
        assert!(reopened.get_by_id(&id_129).is_none());
        reopened.persist().unwrap();
    }

    // Reopen after prune -> pruned entry stays gone.
    {
        let after_prune = ForkDbStore::open(&fork_path).expect("reopen pruned ForkDbStore");
        assert_eq!(after_prune.len(), 2);
        assert!(after_prune.get_by_id(&id_129).is_none());
        assert_eq!(after_prune.get_by_num(num_130).len(), 2);
    }

    // Flip 1 byte in `fork_db.dat` -> MUST fail honestly with `BlockLogError::Corrupt`!
    let mut bytes = std::fs::read(&fork_path).unwrap();
    let flip_idx = bytes.len() / 2;
    bytes[flip_idx] ^= 0xFF;
    std::fs::write(&fork_path, bytes).unwrap();
    let err = ForkDbStore::open(&fork_path).expect_err("corrupt fork_db.dat MUST be rejected");
    assert!(
        matches!(err, BlockLogError::Corrupt(_)),
        "expected BlockLogError::Corrupt, got {err:?}"
    );
}

// =============================================================================
// 3. Loopback TCP P2pServer ↔ P2pClient: Handshake, Sync, Heartbeat, Broadcast
// =============================================================================

#[tokio::test]
async fn p2p_server_loopback_handshake_sync_real_golden_blocks_and_broadcast_relay() {
    let (raw_129, raw_130) = load_golden_raw_blocks();
    let (num_129, id_129) = block_num_and_id(&raw_129);
    let (num_130, id_130) = block_num_and_id(&raw_130);
    let chain_id = telos_chain_id();

    // Serve real Golden Real Blocks directly from an on-disk indexed `BlockLog`!
    let tmp = TempDir::new().unwrap();
    let mut log = BlockLog::open(tmp.path().join("p2p_blocks")).unwrap();
    log.append_signed_block(&raw_129).unwrap();
    log.append_signed_block(&raw_130).unwrap();

    let provider: Arc<dyn BlockProvider> = Arc::new(BlockLogProvider {
        chain_id,
        head: ChainHeadInfo {
            lib_block_num: num_129 - 1,
            lib_block_id: Checksum256::from_bytes([0x11; 32]),
            head_block_num: num_130,
            head_block_id: id_130,
        },
        log: Arc::new(log),
    });

    let cfg = P2pServerConfig::for_chain(loopback_ephemeral(), chain_id);
    let (handle, mut events_rx) = P2pServer::bind(cfg, provider)
        .await
        .expect("bind loopback P2pServer");
    let addr = handle.local_addr();
    let timeout = Duration::from_secs(5);

    // Connect real `antelope-node` `P2pClient` over loopback TCP!
    let mut client = P2pClient::connect(
        &addr.to_string(),
        chain_id,
        timeout,
        DEFAULT_MAX_FRAME_BYTES,
    )
    .await
    .expect("P2pClient connect to loopback P2pServer");

    // 1. Handshake verification (Spring `net_plugin` Savanna protocol)
    let peer_hs = client
        .handshake(
            chain_id,
            num_129 - 1,
            Checksum256::default(),
            num_129 - 1,
            Checksum256::default(),
            timeout,
        )
        .await
        .expect("loopback P2P handshake must succeed");
    assert_eq!(peer_hs.chain_id, chain_id);
    assert!(
        peer_hs.protocol_version() >= 9,
        "server must advertise Savanna protocol >= 9, got {}",
        peer_hs.protocol_version()
    );
    assert_eq!(peer_hs.fork_db_head_num, num_130);
    assert_eq!(peer_hs.fork_db_head_id, id_130);
    assert_eq!(peer_hs.fork_db_root_num, num_129 - 1);

    // 2. Heartbeat `time_message` round-trip (Spring `net_plugin.cpp:1626`: ping sets `org = 0, xmt = T1`,
    //    and receiver replies with `reply.org == incoming.xmt` and non-zero `rec`/`xmt`!)
    let ping_ns = 1_700_000_000_000_000_000i64;
    client
        .send_message(
            &NetMessage::Time(TimeMessage {
                org: 0,
                rec: 0,
                xmt: ping_ns,
                dst: 0,
            }),
            timeout,
        )
        .await
        .unwrap();
    match recv_past_sync_notices(&mut client, timeout).await.unwrap() {
        NetMessage::Time(reply) => {
            assert_eq!(
                reply.org, ping_ns,
                "server must echo incoming xmt into reply.org"
            );
            assert!(reply.rec > 0 && reply.xmt > 0);
        }
        other => panic!("expected TimeMessage reply, got {other:?}"),
    }

    // 3. `sync_request_message(458494129, 458494130)` MUST stream BOTH real Golden Real Blocks!
    client
        .request_sync_blocks(num_129, num_130, timeout)
        .await
        .expect("send sync_request_message");

    let msg1 = client
        .recv_message(timeout)
        .await
        .expect("receive block #458494129");
    match msg1 {
        NetMessage::SignedBlock(blk) => {
            assert_eq!(blk.block_num(), num_129);
            assert_eq!(blk.block_id().unwrap(), id_129);
            assert_eq!(blk.transaction_count, 1);
            blk.verify_transaction_mroot()
                .expect("synced block #458494129 transaction_mroot must verify");
        }
        other => panic!("expected SignedBlock #458494129, got {other:?}"),
    }

    let msg2 = client
        .recv_message(timeout)
        .await
        .expect("receive block #458494130");
    match msg2 {
        NetMessage::SignedBlock(blk) => {
            assert_eq!(blk.block_num(), num_130);
            assert_eq!(blk.block_id().unwrap(), id_130);
            blk.verify_transaction_mroot()
                .expect("synced block #458494130 transaction_mroot must verify");
        }
        other => panic!("expected SignedBlock #458494130, got {other:?}"),
    }

    // 4. Outbound server broadcast: broadcast a SignedBlock + Vote -> client receives both!
    let sent_blk = handle.broadcast_raw_signed_block(raw_130.clone());
    assert_eq!(sent_blk, 1, "broadcast must reach the connected peer");
    match client.recv_message(timeout).await.unwrap() {
        NetMessage::SignedBlock(blk) => assert_eq!(blk.block_id().unwrap(), id_130),
        other => panic!("expected broadcasted SignedBlock, got {other:?}"),
    }

    let sk = BlsSecretKey::from_seed(&[0x22; 32]).unwrap();
    let pk = sk.public_key();
    let bls_sig = bls_sign_vote(&sk, &id_130, true).unwrap();
    let sample_vote = VoteMessage {
        block_id: id_130,
        strong: true,
        finalizer_key: WireBlsPublicKey(*pk.as_bytes()),
        sig: WireBlsSignature(*bls_sig.as_bytes()),
    };
    let sent_vote = handle.broadcast_vote(&sample_vote);
    assert_eq!(sent_vote, 1);
    match client.recv_message(timeout).await.unwrap() {
        NetMessage::Vote(v) => {
            assert_eq!(v.block_id, id_130);
            assert!(v.strong);
            assert_eq!(v.finalizer_key.0, *pk.as_bytes());
        }
        other => panic!("expected broadcasted Vote, got {other:?}"),
    }

    // 5. Inbound client relay via raw Spring `net_plugin` wire frames (`protocol.hpp:177-179`):
    //    variant 7 = `signed_block`, variant 8 = `packed_transaction`, variant 9 = `vote_message`.
    {
        let mut raw_peer = TcpStream::connect(addr).await.unwrap();
        let peer_hs_out = HandshakeMessage::new_light_client(
            chain_id,
            Checksum256::from_bytes([0x77; 32]),
            0,
            Checksum256::default(),
            0,
            Checksum256::default(),
            1,
        );
        let hs_bytes = NetMessage::Handshake(Box::new(peer_hs_out))
            .encode_payload()
            .unwrap();
        write_raw_frame(&mut raw_peer, &hs_bytes).await;
        let hs_reply = read_raw_message_or_eof(&mut raw_peer, timeout)
            .await
            .expect("peer handshake reply")
            .expect("valid handshake");
        assert!(matches!(hs_reply, NetMessage::Handshake(_)));

        // Variant 7: `signed_block` (Golden Real Block #458,494,130)
        let mut blk_frame = Vec::with_capacity(1 + raw_130.len());
        blk_frame.push(7u8);
        blk_frame.extend_from_slice(&raw_130);
        write_raw_frame(&mut raw_peer, &blk_frame).await;
        let ev1 = tokio::time::timeout(timeout, events_rx.recv())
            .await
            .expect("inbound block event timeout")
            .expect("events channel open");
        match ev1 {
            InboundP2pEvent::SignedBlock { block, .. } => {
                assert_eq!(block.block_num(), num_130);
                assert_eq!(block.block_id().unwrap(), id_130);
            }
            other => panic!("expected InboundP2pEvent::SignedBlock, got {other:?}"),
        }

        // Variant 8: `packed_transaction`
        let trx_body = [0x01u8, 0x02, 0x03, 0x04];
        let mut trx_frame = Vec::with_capacity(1 + trx_body.len());
        trx_frame.push(8u8);
        trx_frame.extend_from_slice(&trx_body);
        write_raw_frame(&mut raw_peer, &trx_frame).await;
        let ev_trx = tokio::time::timeout(timeout, events_rx.recv())
            .await
            .expect("inbound packed_transaction event timeout")
            .expect("events channel open");
        match ev_trx {
            InboundP2pEvent::PackedTransaction { raw_payload, .. } => {
                assert_eq!(raw_payload, trx_body);
            }
            other => panic!("expected InboundP2pEvent::PackedTransaction, got {other:?}"),
        }

        // Variant 9: Savanna `vote_message` (`block_id(32) || strong(1) || fc::raw(bls_public_key) || fc::raw(bls_signature)`)
        let pk_fc = sample_vote.finalizer_key.to_fc_bytes().unwrap();
        let sig_fc = sample_vote.sig.to_fc_bytes().unwrap();
        let mut vote_frame = Vec::with_capacity(1 + 32 + 1 + pk_fc.len() + sig_fc.len());
        vote_frame.push(9u8);
        vote_frame.extend_from_slice(sample_vote.block_id.as_bytes());
        vote_frame.push(u8::from(sample_vote.strong));
        vote_frame.extend_from_slice(&pk_fc);
        vote_frame.extend_from_slice(&sig_fc);
        write_raw_frame(&mut raw_peer, &vote_frame).await;
        let ev2 = tokio::time::timeout(timeout, events_rx.recv())
            .await
            .expect("inbound vote event timeout")
            .expect("events channel open");
        match ev2 {
            InboundP2pEvent::Vote { vote, .. } => {
                assert_eq!(vote.block_id, id_130);
                assert!(vote.strong);
                assert_eq!(vote.finalizer_key.0, *pk.as_bytes());
            }
            other => panic!("expected InboundP2pEvent::Vote, got {other:?}"),
        }

        // Anti-amplification invariant: `P2pServer` MUST NOT blindly re-broadcast unvalidated
        // inbound blocks/txs/votes to other connected peers before runtime validation!
        let leaked = client.recv_message(Duration::from_millis(120)).await;
        assert!(
            matches!(leaked, Err(P2pError::Timeout(_))),
            "unvalidated inbound P2P frames MUST NOT be blindly broadcast to peers, got {leaked:?}"
        );
    }

    drop(client);
    handle.shutdown();
    handle.wait_stopped().await;
}

// =============================================================================
// 4. Adversarial P2P: WrongChain, SelfConnect, SB-06 >8MiB, Malformed Frames
// =============================================================================

#[tokio::test]
async fn p2p_server_adversarial_wrong_chain_sb06_oversized_malformed_and_recovery() {
    let (raw_129, _raw_130) = load_golden_raw_blocks();
    let (num_129, id_129) = block_num_and_id(&raw_129);
    let chain_id = telos_chain_id();

    let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
    provider.insert_block(num_129, id_129, raw_129);
    provider.set_head_info(ChainHeadInfo {
        lib_block_num: num_129,
        lib_block_id: id_129,
        head_block_num: num_129,
        head_block_id: id_129,
    });

    let mut cfg = P2pServerConfig::for_chain(loopback_ephemeral(), chain_id);
    cfg.max_peers = 4;
    cfg.io_timeout = Duration::from_secs(3);
    let server_node_id = cfg.node_id;

    let (handle, _events_rx) = P2pServer::bind(cfg, provider)
        .await
        .expect("bind adversarial P2pServer");
    let addr = handle.local_addr();
    let timeout = Duration::from_secs(3);

    // Attack A: Wrong `chain_id` MUST receive `GoAwayReason::WrongChain`!
    {
        let wrong_chain = Checksum256::from_bytes([0xDE; 32]);
        let mut client = P2pClient::connect(
            &addr.to_string(),
            wrong_chain,
            timeout,
            DEFAULT_MAX_FRAME_BYTES,
        )
        .await
        .unwrap();
        let err = client
            .handshake(
                wrong_chain,
                0,
                Checksum256::default(),
                0,
                Checksum256::default(),
                timeout,
            )
            .await
            .expect_err("wrong chain_id handshake MUST be rejected");
        assert!(
            matches!(
                err,
                P2pError::GoAway {
                    reason: GoAwayReason::WrongChain,
                    ..
                }
            ),
            "expected GoAway(WrongChain), got {err:?}"
        );
    }

    // Attack B: Self-connect (`node_id == server_node_id`) MUST receive `GoAwayReason::SelfConnect`!
    {
        let mut raw_sock = TcpStream::connect(addr).await.unwrap();
        let hs = HandshakeMessage::new_light_client(
            chain_id,
            server_node_id,
            0,
            Checksum256::default(),
            0,
            Checksum256::default(),
            1,
        );
        let payload = NetMessage::Handshake(Box::new(hs))
            .encode_payload()
            .unwrap();
        write_raw_frame(&mut raw_sock, &payload).await;
        let reply = read_raw_message_or_eof(&mut raw_sock, timeout)
            .await
            .expect("server must reply with GoAway before closing")
            .expect("valid GoAway frame");
        assert!(
            matches!(
                reply,
                NetMessage::GoAway(g) if g.reason == GoAwayReason::SelfConnect
            ),
            "expected GoAway(SelfConnect), got {reply:?}"
        );
    }

    // Attack C: Pre-handshake `sync_request_message` MUST NOT serve blocks!
    {
        let mut raw_sock = TcpStream::connect(addr).await.unwrap();
        let sync_payload = NetMessage::SyncRequest(SyncRequestMessage {
            start_block: num_129,
            end_block: num_129,
        })
        .encode_payload()
        .unwrap();
        write_raw_frame(&mut raw_sock, &sync_payload).await;
        if let Some(Ok(msg)) = read_raw_message_or_eof(&mut raw_sock, timeout).await {
            assert!(
                matches!(msg, NetMessage::GoAway(_)),
                "pre-handshake SyncRequest MUST NEVER return SignedBlock, got {msg:?}"
            );
        }
    }

    // Attack D (`SB-06`): > 8 MiB oversized frame header MUST reject immediately without OOM
    // (either closing immediately or sending a `GoAway` frame and immediately closing EOF!).
    {
        let mut raw_sock = TcpStream::connect(addr).await.unwrap();
        let oversized_len: u32 = (DEFAULT_MAX_FRAME_BYTES as u32) + 1;
        raw_sock
            .write_all(&oversized_len.to_le_bytes())
            .await
            .unwrap();
        raw_sock.flush().await.unwrap();
        if let Some(res) = read_raw_message_or_eof(&mut raw_sock, timeout).await {
            let msg = res.expect("if server replies before closing, frame must be valid");
            assert!(
                matches!(msg, NetMessage::GoAway(_)),
                "SB-06 >8 MiB frame may only elicit GoAway or EOF, got {msg:?}"
            );
            // Connection MUST now close immediately without waiting for 8 MiB of body bytes!
            let mut buf = [0u8; 64];
            let eof_res = tokio::time::timeout(timeout, raw_sock.read(&mut buf)).await;
            assert!(
                matches!(eof_res, Ok(Ok(0)) | Ok(Err(_))),
                "SB-06 >8 MiB connection MUST close after GoAway, got {eof_res:?}"
            );
        }
    }

    // Attack E: Zero-length frame (`0u32`) MUST reject & close cleanly!
    {
        let mut raw_sock = TcpStream::connect(addr).await.unwrap();
        raw_sock.write_all(&0u32.to_le_bytes()).await.unwrap();
        raw_sock.flush().await.unwrap();
        if let Some(res) = read_raw_message_or_eof(&mut raw_sock, timeout).await {
            let msg = res.expect("valid GoAway on zero-length frame");
            assert!(matches!(msg, NetMessage::GoAway(_)));
            let mut buf = [0u8; 64];
            let eof_res = tokio::time::timeout(timeout, raw_sock.read(&mut buf)).await;
            assert!(matches!(eof_res, Ok(Ok(0)) | Ok(Err(_))));
        }
    }

    // Attack F: Malformed/unknown variant payload MUST disconnect without crashing server!
    {
        let mut raw_sock = TcpStream::connect(addr).await.unwrap();
        write_raw_frame(
            &mut raw_sock,
            &[0xFF, 0xFF, 0xFF, 0xFF, 0xDE, 0xAD, 0xBE, 0xEF],
        )
        .await;
        if let Some(Ok(msg)) = read_raw_message_or_eof(&mut raw_sock, timeout).await {
            assert!(
                matches!(msg, NetMessage::GoAway(_)),
                "malformed frame must only elicit GoAway or EOF, got {msg:?}"
            );
        }
    }

    // Post-attack health proof: give server a brief tick to finish dropping aborted peer tasks,
    // then prove a legitimate client still handshakes and syncs Golden Real Block #458,494,129!
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut healthy = P2pClient::connect(
        &addr.to_string(),
        chain_id,
        timeout,
        DEFAULT_MAX_FRAME_BYTES,
    )
    .await
    .expect("server MUST remain healthy after all 6 adversarial connections");
    let hs = healthy
        .handshake(
            chain_id,
            0,
            Checksum256::default(),
            0,
            Checksum256::default(),
            timeout,
        )
        .await
        .expect("healthy client handshake must succeed post-attack");
    assert_eq!(hs.chain_id, chain_id);
    assert_eq!(handle.peer_count(), 1, "zero leaked peer slots allowed");

    healthy
        .request_sync_blocks(num_129, num_129, timeout)
        .await
        .unwrap();
    match recv_past_sync_notices(&mut healthy, timeout).await.unwrap() {
        NetMessage::SignedBlock(blk) => assert_eq!(blk.block_id().unwrap(), id_129),
        other => panic!("expected Golden Real Block #458494129 post-attack, got {other:?}"),
    }

    drop(healthy);
    handle.shutdown();
    handle.wait_stopped().await;
}

// =============================================================================
// 5. Unified BlockLog Facade (NativeV2, Spring, Hybrid) with Golden Real Blocks
// =============================================================================

#[tokio::test]
async fn block_log_unified_formats_golden_blocks_and_hybrid_p2p_sync() {
    let (raw_129, raw_130) = load_golden_raw_blocks();
    let (num_129, id_129) = block_num_and_id(&raw_129);
    let (num_130, id_130) = block_num_and_id(&raw_130);
    let chain_id = telos_chain_id();

    let tmp = TempDir::new().unwrap();

    // 1. NativeV2 (`ANTBLKZ2`) roundtrip + Auto reopen + format mismatch rejection.
    let v2_dir = tmp.path().join("golden-v2");
    {
        let mut log =
            BlockLog::open_with_config(&v2_dir, BlockLogConfig::native_v2().with_frame_blocks(2))
                .expect("open NativeV2");
        assert_eq!(log.format(), BlockLogFormat::NativeV2);
        assert_eq!(
            log.append_signed_block(&raw_129).unwrap(),
            (num_129, id_129)
        );
        assert_eq!(
            log.append_signed_block(&raw_130).unwrap(),
            (num_130, id_130)
        );
        assert_eq!(log.stats().block_count, 2);
        assert!(log.stats().log_bytes > 0);
        assert!(log.stats().index_bytes > 0);
    }
    {
        let reopened = BlockLog::open(&v2_dir).expect("auto reopen NativeV2");
        assert_eq!(reopened.format(), BlockLogFormat::NativeV2);
        assert_eq!(
            reopened.get_raw_block_by_id(&id_129).unwrap().as_deref(),
            Some(raw_129.as_slice())
        );
        assert_eq!(
            reopened.get_raw_block_by_id(&id_130).unwrap().as_deref(),
            Some(raw_130.as_slice())
        );
    }
    assert!(BlockLog::open_with_config(&v2_dir, BlockLogConfig::spring()).is_err());

    // 2. Spring v3 drop-in roundtrip containing block #458,494,129 (48B chain_id preamble).
    let spring_dir = tmp.path().join("golden-spring");
    {
        let mut sp = BlockLog::open_with_config(
            &spring_dir,
            BlockLogConfig::spring().with_chain_id(chain_id),
        )
        .expect("open Spring");
        assert_eq!(sp.format(), BlockLogFormat::Spring);
        assert_eq!(sp.append_signed_block(&raw_129).unwrap(), (num_129, id_129));
    }
    let _ = std::fs::remove_file(spring_dir.join(".antelope.lock"));

    // 3. Hybrid: RO Spring `#458,494,129` + `hybrid_cutoff.toml` + RW NativeV2 `#458,494,130`,
    //    then cold-reopen via `Auto` and stream BOTH real Golden Real Blocks over loopback TCP P2P!
    let hybrid_dir = tmp.path().join("golden-hybrid");
    {
        let mut hy = BlockLog::open_with_config(
            &hybrid_dir,
            BlockLogConfig::hybrid(&spring_dir)
                .with_chain_id(chain_id)
                .with_frame_blocks(2),
        )
        .expect("open Hybrid");
        assert_eq!(hy.format(), BlockLogFormat::Hybrid);
        assert!(hybrid_dir.join(HYBRID_CUTOFF_FILENAME).is_file());
        assert_eq!(hy.first_block_num(), Some(num_129));
        assert_eq!(hy.last_block_num(), Some(num_129));
        assert_eq!(hy.append_signed_block(&raw_130).unwrap(), (num_130, id_130));
        assert_eq!(hy.first_block_num(), Some(num_129));
        assert_eq!(hy.last_block_num(), Some(num_130));
        assert_eq!(hy.block_count(), 2);
    }
    // Spring directory MUST remain strictly untouched (no `.antelope.lock`).
    assert!(!spring_dir.join(".antelope.lock").exists());

    let hybrid_reopened = Arc::new(BlockLog::open(&hybrid_dir).expect("auto reopen Hybrid"));
    assert_eq!(hybrid_reopened.format(), BlockLogFormat::Hybrid);
    assert_eq!(
        hybrid_reopened
            .get_raw_block_by_id(&id_129)
            .unwrap()
            .as_deref(),
        Some(raw_129.as_slice())
    );
    assert_eq!(
        hybrid_reopened
            .get_raw_block_by_id(&id_130)
            .unwrap()
            .as_deref(),
        Some(raw_130.as_slice())
    );

    let provider: Arc<dyn BlockProvider> = Arc::new(BlockLogProvider {
        chain_id,
        head: ChainHeadInfo {
            lib_block_num: num_129,
            lib_block_id: id_129,
            head_block_num: num_130,
            head_block_id: id_130,
        },
        log: hybrid_reopened,
    });
    let cfg = P2pServerConfig::for_chain(loopback_ephemeral(), chain_id);
    let (handle, _events_rx) = P2pServer::bind(cfg, provider)
        .await
        .expect("bind Hybrid P2pServer");
    let timeout = Duration::from_secs(5);
    let mut client = P2pClient::connect(
        &handle.local_addr().to_string(),
        chain_id,
        timeout,
        DEFAULT_MAX_FRAME_BYTES,
    )
    .await
    .unwrap();
    client
        .handshake(
            chain_id,
            num_129 - 1,
            Checksum256::default(),
            num_129 - 1,
            Checksum256::default(),
            timeout,
        )
        .await
        .unwrap();
    client
        .request_sync_blocks(num_129, num_130, timeout)
        .await
        .unwrap();
    match recv_past_sync_notices(&mut client, timeout).await.unwrap() {
        NetMessage::SignedBlock(blk) => {
            assert_eq!(blk.block_num(), num_129);
            assert_eq!(blk.block_id().unwrap(), id_129);
        }
        other => panic!("expected SignedBlock #458494129 from Hybrid Spring half, got {other:?}"),
    }
    match client.recv_message(timeout).await.unwrap() {
        NetMessage::SignedBlock(blk) => {
            assert_eq!(blk.block_num(), num_130);
            assert_eq!(blk.block_id().unwrap(), id_130);
        }
        other => panic!("expected SignedBlock #458494130 from Hybrid NativeV2 half, got {other:?}"),
    }

    drop(client);
    handle.shutdown();
    handle.wait_stopped().await;
}

/// Next message from `client`, past the `notice_message` / `request_message` a node sends right
/// after its handshake to a peer behind it (Spring `sync_manager::recv_handshake`).
async fn recv_past_sync_notices(
    client: &mut P2pClient,
    timeout: Duration,
) -> Result<NetMessage, P2pError> {
    loop {
        match client.recv_message(timeout).await? {
            NetMessage::Notice(_) | NetMessage::Request(_) => {}
            msg => return Ok(msg),
        }
    }
}
