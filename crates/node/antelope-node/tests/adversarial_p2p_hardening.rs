//! Adversarial & hardening integration tests for `antelope-node::p2p_server`:
//!
//! 1. Duplicate-peer `node_id` deduplication via shared [`PeerRegistry`] (`GoAway(Duplicate)`
//!    distinct from `SelfConnect`, preservation of original peer, clean cleanup + reconnect,
//!    concurrent handshake race, and cross-direction inbound/outbound registry dedup).
//! 2. Separate biased priority outbound queues (`consensus_tx` vs. bounded `tx_out_tx`):
//!    under heavy `packed_transaction` saturation, `SignedBlock`s, Savanna `VoteMessage`s, and
//!    `TimeMessage` keepalives arrive promptly with zero drops and preempt queued transactions.
//! 3. BP peer gossip isolation ([`PeerGossipPolicy`]): listener-wide `suppress_tx_gossip`,
//!    per-IP (`tx_isolated_peers`), CIDR (`tx_isolated_cidrs`), per-`node_id` mixed-listener
//!    isolation, and dynamic runtime policy updates deliver blocks and Savanna votes at full
//!    speed while relaying zero transactions to isolated peers.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use antelope_finality::{BlsSecretKey, bls_sign_vote};
use antelope_node::p2p::{
    DEFAULT_MAX_FRAME_BYTES, GoAwayMessage, GoAwayReason, HandshakeMessage,
    LIGHT_CLIENT_NETWORK_VERSION, NetMessage, TimeMessage, VoteMessage,
};
use antelope_node::p2p_server::{
    InMemoryBlockProvider, IpCidr, P2pServer, P2pServerConfig, PeerGossipPolicy, PeerRegistry,
};
use antelope_primitives::{
    BlockHeader, BlockSlot, Checksum256, FcEncode, Name, SignedBlock, SignedBlockHeader,
    WireBlsPublicKey, WireBlsSignature, WirePublicKey, WireSignature,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Barrier;

const IO_TIMEOUT: Duration = Duration::from_secs(3);

fn loopback_ephemeral() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

fn make_raw_signed_block(prev: Checksum256, slot: u32) -> (u32, Checksum256, Vec<u8>) {
    let sb = SignedBlock {
        signed_header: SignedBlockHeader {
            header: BlockHeader {
                timestamp: BlockSlot::new(slot),
                producer: Name::from_str("eosio").expect("valid producer name"),
                confirmed: 0,
                previous: prev,
                transaction_mroot: Checksum256::ZERO,
                action_mroot: Checksum256::ZERO,
                schedule_version: 1 << 31,
                new_producers: None,
                header_extensions: Vec::new(),
            },
            producer_signature: WireSignature::K1([0x1F; 65]),
        },
        transactions: Vec::new(),
        block_extensions: Vec::new(),
    };
    let bn = sb.block_num();
    let bid = sb.block_id().expect("block_id");
    let raw = sb.to_fc_bytes().expect("encode SignedBlock");
    (bn, bid, raw)
}

fn make_block_chain(start_num: u32, count: usize) -> Vec<(u32, Checksum256, Vec<u8>)> {
    let mut prev_bytes = [0u8; 32];
    prev_bytes[0..4].copy_from_slice(&start_num.saturating_sub(1).to_be_bytes());
    let mut prev = Checksum256::from_bytes(prev_bytes);
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let (bn, bid, raw) = make_raw_signed_block(prev, 10_000 + u32::try_from(i).unwrap());
        prev = bid;
        out.push((bn, bid, raw));
    }
    out
}

fn make_vote(block_id: Checksum256, seed_byte: u8, strong: bool) -> VoteMessage {
    let sk = BlsSecretKey::from_seed(&[seed_byte; 32]).expect("valid BLS seed");
    let pk = sk.public_key();
    let sig = bls_sign_vote(&sk, &block_id, strong).expect("BLS vote sign");
    VoteMessage {
        block_id,
        strong,
        finalizer_key: WireBlsPublicKey(*pk.as_bytes()),
        sig: WireBlsSignature(*sig.as_bytes()),
    }
}

fn make_handshake(
    chain_id: Checksum256,
    node_id: Checksum256,
    p2p_address: &str,
    generation: i16,
) -> NetMessage {
    NetMessage::Handshake(Box::new(HandshakeMessage {
        network_version: LIGHT_CLIENT_NETWORK_VERSION,
        chain_id,
        node_id,
        key: WirePublicKey::K1([0u8; 33]),
        time: 1_700_000_000_000_000_000,
        token: Checksum256::ZERO,
        sig: WireSignature::K1([0u8; 65]),
        p2p_address: p2p_address.to_owned(),
        fork_db_root_num: 0,
        fork_db_root_id: Checksum256::ZERO,
        fork_db_head_num: 0,
        fork_db_head_id: Checksum256::ZERO,
        os: "test".to_owned(),
        agent: "adversarial-p2p-hardening".to_owned(),
        generation,
    }))
}

async fn write_net_msg(stream: &mut TcpStream, msg: &NetMessage) {
    let payload = msg.encode_payload().expect("encode NetMessage");
    let len = u32::try_from(payload.len()).expect("frame fits u32");
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(&payload);
    stream.write_all(&frame).await.expect("write frame");
    stream.flush().await.expect("flush frame");
}

async fn read_net_msg(stream: &mut TcpStream, timeout: Duration) -> Option<NetMessage> {
    let mut hdr = [0u8; 4];
    match tokio::time::timeout(timeout, stream.read_exact(&mut hdr)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => return None,
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionReset => return None,
        Ok(Err(e)) => panic!("unexpected read error: {e}"),
        Err(_) => return None,
    }
    let len = u32::from_le_bytes(hdr) as usize;
    assert!(
        len > 0 && len <= DEFAULT_MAX_FRAME_BYTES,
        "invalid frame len {len}"
    );
    let mut body = vec![0u8; len];
    tokio::time::timeout(timeout, stream.read_exact(&mut body))
        .await
        .expect("frame body timeout")
        .expect("read frame body");
    Some(NetMessage::decode_payload(&body).expect("decode NetMessage"))
}

async fn connect_and_handshake(
    addr: SocketAddr,
    chain_id: Checksum256,
    node_id: Checksum256,
    p2p_address: &str,
) -> (TcpStream, NetMessage) {
    let mut stream = TcpStream::connect(addr).await.expect("TCP connect");
    let _ = stream.set_nodelay(true);
    let hs = make_handshake(chain_id, node_id, p2p_address, 1);
    write_net_msg(&mut stream, &hs).await;
    let reply = read_net_msg(&mut stream, IO_TIMEOUT)
        .await
        .expect("expected Handshake or GoAway reply");
    (stream, reply)
}

/// Waits until the server has handled everything sent before (a `time_message` ping is
/// answered in order) and asserts that it did not answer a re-handshake with its own: like
/// Spring (`sync_manager::recv_handshake`), a node only replies to a later handshake when it is
/// behind the peer's LIB, and these peers announce a root of `0`.
async fn assert_rehandshake_settled_without_reply(stream: &mut TcpStream, xmt: i64) {
    write_net_msg(
        stream,
        &NetMessage::Time(TimeMessage {
            org: 0,
            rec: 0,
            xmt,
            dst: 0,
        }),
    )
    .await;
    loop {
        match read_net_msg(stream, IO_TIMEOUT).await {
            Some(NetMessage::Time(tm)) if tm.org == xmt => return,
            Some(NetMessage::Handshake(h)) => {
                panic!("a re-handshake from a peer we are not behind was answered: {h:?}")
            }
            Some(NetMessage::GoAway(ga)) => panic!("unexpected go_away after re-handshake: {ga:?}"),
            Some(_) => {}
            None => panic!("connection lost after re-handshake"),
        }
    }
}

async fn assert_eof_closed(stream: &mut TcpStream, timeout: Duration) {
    let mut buf = [0u8; 16];
    let res = tokio::time::timeout(timeout, stream.read(&mut buf)).await;
    assert!(
        matches!(res, Ok(Ok(0)) | Ok(Err(_))),
        "expected closed TCP connection (EOF/reset), got {res:?}"
    );
}

async fn wait_for_peer_count(
    handle: &antelope_node::p2p_server::P2pServerHandle,
    expected: usize,
    timeout: Duration,
) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if handle.peer_count() == expected {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        handle.peer_count(),
        expected,
        "timed out waiting for peer_count == {expected}"
    );
}

// =============================================================================
// 1. Duplicate-Peer Deduplication (GoAway(Duplicate), Preservation, Reconnect, Race)
// =============================================================================

#[tokio::test]
async fn duplicate_node_id_receives_go_away_duplicate_preserves_first_and_allows_reconnect() {
    let chain_id = Checksum256::from_bytes([0x42; 32]);
    let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
    let mut cfg = P2pServerConfig::for_chain(loopback_ephemeral(), chain_id);
    cfg.node_id = Checksum256::from_bytes([0x01; 32]);
    cfg.max_peers = 32;
    let server_node_id = cfg.node_id;

    let (handle, _events) = P2pServer::bind(cfg, provider).await.expect("bind");
    let addr = handle.local_addr();

    // 1. Self-connect MUST remain distinct (`GoAwayReason::SelfConnect`, NOT `Duplicate`).
    {
        let (mut self_sock, reply) =
            connect_and_handshake(addr, chain_id, server_node_id, "127.0.0.1:9000 - self").await;
        assert!(
            matches!(
                reply,
                NetMessage::GoAway(GoAwayMessage {
                    reason: GoAwayReason::SelfConnect,
                    ..
                })
            ),
            "expected GoAway(SelfConnect), got {reply:?}"
        );
        assert_eof_closed(&mut self_sock, IO_TIMEOUT).await;
    }

    // 2. First connection with `node_a` succeeds cleanly.
    let node_a = Checksum256::from_bytes([0xA1; 32]);
    let (mut peer1, hs1) =
        connect_and_handshake(addr, chain_id, node_a, "127.0.0.1:9001 - peerA1").await;
    assert!(matches!(hs1, NetMessage::Handshake(_)));
    wait_for_peer_count(&handle, 1, IO_TIMEOUT).await;
    assert!(handle.is_node_connected(&node_a));

    // 3. Second simultaneous connection with identical `node_a` MUST receive `GoAway(Duplicate)`
    //    and be closed cleanly while `peer1` remains healthy.
    {
        let (mut peer2_dup, dup_reply) =
            connect_and_handshake(addr, chain_id, node_a, "127.0.0.1:9002 - peerA2").await;
        assert!(
            matches!(
                dup_reply,
                NetMessage::GoAway(GoAwayMessage {
                    reason: GoAwayReason::Duplicate,
                    ..
                })
            ),
            "duplicate node_id MUST receive GoAway(Duplicate), got {dup_reply:?}"
        );
        assert_eof_closed(&mut peer2_dup, IO_TIMEOUT).await;
    }
    assert_eq!(handle.peer_count(), 1);
    assert!(handle.is_node_connected(&node_a));
    assert_eq!(handle.stats().duplicate_rejections, 1);

    // 4. First peer stays completely healthy: re-handshake with its OWN `node_a` succeeds
    //    (not treated as duplicate; not answered, as we are not behind its LIB) and live
    //    broadcast blocks still arrive cleanly.
    let re_hs = make_handshake(chain_id, node_a, "127.0.0.1:9001 - peerA1", 2);
    write_net_msg(&mut peer1, &re_hs).await;
    assert_rehandshake_settled_without_reply(&mut peer1, 71_000_001).await;
    assert!(handle.is_node_connected(&node_a));

    let (bn10, id10, raw10) = make_block_chain(10, 1).pop().unwrap();
    assert_eq!(handle.broadcast_raw_signed_block(raw10.clone()), 1);
    let recv_blk = read_net_msg(&mut peer1, IO_TIMEOUT)
        .await
        .expect("first peer must still receive blocks");
    assert!(matches!(
        recv_blk,
        NetMessage::SignedBlock(b) if b.block_num() == bn10 && b.block_id().unwrap() == id10
    ));

    // 5. Disconnect first peer -> `node_a` is unregistered -> fresh reconnect succeeds cleanly!
    drop(peer1);
    wait_for_peer_count(&handle, 0, IO_TIMEOUT).await;
    assert!(!handle.is_node_connected(&node_a));

    let (mut peer3_reconnected, hs3) =
        connect_and_handshake(addr, chain_id, node_a, "127.0.0.1:9003 - peerA3").await;
    assert!(
        matches!(hs3, NetMessage::Handshake(_)),
        "reconnect after original disconnect must succeed, got {hs3:?}"
    );
    wait_for_peer_count(&handle, 1, IO_TIMEOUT).await;
    assert!(handle.is_node_connected(&node_a));
    assert_eq!(handle.broadcast_raw_signed_block(raw10), 1);
    let recv_blk3 = read_net_msg(&mut peer3_reconnected, IO_TIMEOUT)
        .await
        .expect("reconnected peer must receive broadcast block");
    assert!(matches!(
        recv_blk3,
        NetMessage::SignedBlock(b) if b.block_num() == bn10
    ));

    // 6. Concurrent simultaneous duplicate handshake race: 8 peers race on `node_race`;
    //    strictly 1 MUST win `Handshake` and strictly 7 MUST receive `GoAway(Duplicate)`.
    let node_race = Checksum256::from_bytes([0xD5; 32]);
    let racers = 8usize;
    let barrier = Arc::new(Barrier::new(racers));
    let mut tasks = Vec::with_capacity(racers);
    for idx in 0..racers {
        let bar = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            let mut s = TcpStream::connect(addr).await.expect("racer connect");
            let _ = s.set_nodelay(true);
            bar.wait().await;
            let hs = make_handshake(
                chain_id,
                node_race,
                &format!("127.0.0.1:{} - racer{idx}", 9100 + idx),
                1,
            );
            write_net_msg(&mut s, &hs).await;
            let reply = read_net_msg(&mut s, IO_TIMEOUT)
                .await
                .expect("racer must get Handshake or GoAway");
            match reply {
                NetMessage::Handshake(_) => (true, Some(s)),
                NetMessage::GoAway(GoAwayMessage {
                    reason: GoAwayReason::Duplicate,
                    ..
                }) => {
                    assert_eof_closed(&mut s, IO_TIMEOUT).await;
                    (false, None)
                }
                other => panic!("unexpected racer reply: {other:?}"),
            }
        }));
    }

    let mut winners = 0usize;
    let mut duplicates = 0usize;
    let mut winner_streams = Vec::new();
    for t in tasks {
        let (won, stream_opt) = t.await.expect("racer task join");
        if won {
            winners += 1;
            if let Some(s) = stream_opt {
                winner_streams.push(s);
            }
        } else {
            duplicates += 1;
        }
    }
    assert_eq!(winners, 1, "strictly one concurrent racer may succeed");
    assert_eq!(
        duplicates,
        racers - 1,
        "all other concurrent racers must get GoAway(Duplicate)"
    );
    wait_for_peer_count(&handle, 2, IO_TIMEOUT).await;
    assert!(handle.is_node_connected(&node_race));

    drop(winner_streams);
    drop(peer3_reconnected);
    handle.wait_stopped().await;
}

#[tokio::test]
async fn shared_peer_registry_deduplicates_across_inbound_outbound_and_rehandshake_hijack() {
    let chain_id = Checksum256::from_bytes([0x43; 32]);
    let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
    let registry = Arc::new(PeerRegistry::new());
    let mut cfg = P2pServerConfig::for_chain(loopback_ephemeral(), chain_id);
    // Our `node_id` is higher than every peer's below, so under Spring's duplicate tie-break
    // (PRR-048) a second connection to a node we already reach outbound is the duplicate.
    cfg.node_id = Checksum256::from_bytes([0xFF; 32]);

    let (handle, _events) = P2pServer::bind_with_registry(cfg, provider, Arc::clone(&registry))
        .await
        .expect("bind_with_registry");
    let addr = handle.local_addr();

    // Direction A: Outbound session claims `node_out` first -> inbound peer with `node_out`
    // MUST be rejected with `GoAway(Duplicate)`.
    let node_out = Checksum256::from_bytes([0xE1; 32]);
    let out_guard = handle
        .peer_registry()
        .try_register_outbound(node_out)
        .expect("outbound claim succeeds");
    assert!(handle.is_node_connected(&node_out));
    assert_eq!(handle.peer_count(), 0);

    {
        let (mut inbound_dup, reply) =
            connect_and_handshake(addr, chain_id, node_out, "127.0.0.1:9201 - dup-in").await;
        assert!(matches!(
            reply,
            NetMessage::GoAway(GoAwayMessage {
                reason: GoAwayReason::Duplicate,
                ..
            })
        ));
        assert_eof_closed(&mut inbound_dup, IO_TIMEOUT).await;
    }

    // Releasing outbound guard allows inbound peer with `node_out` to connect cleanly.
    drop(out_guard);
    assert!(!handle.is_node_connected(&node_out));

    let (mut inbound_ok, hs_ok) =
        connect_and_handshake(addr, chain_id, node_out, "127.0.0.1:9202 - ok-in").await;
    assert!(matches!(hs_ok, NetMessage::Handshake(_)));
    wait_for_peer_count(&handle, 1, IO_TIMEOUT).await;

    // Malicious re-handshake hijack: a second peer `node_b` tries to re-handshake claiming
    // `node_out` -> MUST receive `GoAway(Duplicate)` and disconnect without harming `inbound_ok`!
    let node_b = Checksum256::from_bytes([0xE2; 32]);
    let (mut peer_b, hs_b) =
        connect_and_handshake(addr, chain_id, node_b, "127.0.0.1:9203 - peer-b").await;
    assert!(matches!(hs_b, NetMessage::Handshake(_)));
    wait_for_peer_count(&handle, 2, IO_TIMEOUT).await;

    let hijack = make_handshake(chain_id, node_out, "127.0.0.1:9203 - peer-b", 2);
    write_net_msg(&mut peer_b, &hijack).await;
    let hijack_reply = read_net_msg(&mut peer_b, IO_TIMEOUT)
        .await
        .expect("hijack must elicit GoAway(Duplicate)");
    assert!(matches!(
        hijack_reply,
        NetMessage::GoAway(GoAwayMessage {
            reason: GoAwayReason::Duplicate,
            ..
        })
    ));
    assert_eof_closed(&mut peer_b, IO_TIMEOUT).await;

    wait_for_peer_count(&handle, 1, IO_TIMEOUT).await;
    assert!(handle.is_node_connected(&node_out));
    assert!(!handle.is_node_connected(&node_b));

    // Verify `inbound_ok` is still healthy after hijack attempt.
    let ping = NetMessage::Time(TimeMessage {
        org: 0,
        rec: 0,
        xmt: 77_000_000,
        dst: 0,
    });
    write_net_msg(&mut inbound_ok, &ping).await;
    let pong = read_net_msg(&mut inbound_ok, IO_TIMEOUT)
        .await
        .expect("inbound_ok pong");
    assert!(matches!(pong, NetMessage::Time(tm) if tm.org == 77_000_000));

    // Direction B (PRR-048): an inbound connection holding `node_out` never blocks the
    // configured outbound session to that node. Inbound `node_id` claims are unauthenticated,
    // so the outbound session takes over and the inbound one is evicted with `go_away(duplicate)`.
    let out_guard = handle
        .peer_registry()
        .try_register_outbound(node_out)
        .expect("configured outbound session must win over an inbound claim");
    let evicted = read_net_msg(&mut inbound_ok, IO_TIMEOUT)
        .await
        .expect("evicted inbound connection is told why");
    assert!(
        matches!(
            evicted,
            NetMessage::GoAway(GoAwayMessage {
                reason: GoAwayReason::Duplicate,
                ..
            })
        ),
        "expected GoAway(Duplicate) on eviction, got {evicted:?}"
    );
    assert_eof_closed(&mut inbound_ok, IO_TIMEOUT).await;
    wait_for_peer_count(&handle, 0, IO_TIMEOUT).await;
    assert!(handle.is_node_connected(&node_out));
    assert_eq!(handle.stats().duplicate_evictions, 1);

    drop(out_guard);
    handle.wait_stopped().await;
}

// =============================================================================
// 2. Priority Queues: Consensus (Blocks, Savanna Votes, Control) vs. Tx Flood
// =============================================================================

#[tokio::test]
async fn priority_queues_deliver_blocks_votes_and_control_promptly_under_tx_flood_saturation() {
    let chain_id = Checksum256::from_bytes([0x66; 32]);
    let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
    let mut cfg = P2pServerConfig::for_chain(loopback_ephemeral(), chain_id);
    // Bounded low-priority tx channel (32 frames) + generous consensus channel (256 frames)
    // so an adversarial packed_transaction burst saturates `tx_out_tx` completely while
    // `consensus_tx` stays completely isolated and uncontested.
    cfg.tx_outbound_queue = 32;
    cfg.consensus_outbound_queue = 256;
    cfg.io_timeout = Duration::from_secs(5);

    let (handle, _events) = P2pServer::bind(cfg, provider).await.expect("bind");
    let addr = handle.local_addr();

    let full_peer_id = Checksum256::from_bytes([0xB1; 32]);
    let (mut peer, hs) =
        connect_and_handshake(addr, chain_id, full_peer_id, "127.0.0.1:9301 - fullpeer").await;
    assert!(matches!(hs, NetMessage::Handshake(_)));
    wait_for_peer_count(&handle, 1, IO_TIMEOUT).await;

    // 1. Blast 1,500 large (8 KiB) packed transactions (~12 MiB) WITHOUT reading on the client
    //    yet, saturating both the kernel socket send buffer AND the 32-slot `tx_out_tx` channel!
    let flood_payload = vec![0xABu8; 8 * 1024];
    for _ in 0..1_500 {
        let _ = handle.broadcast_packed_transaction(flood_payload.clone());
    }
    let stats_after_flood = handle.stats();
    assert!(
        stats_after_flood.tx_frames_dropped > 0,
        "test setup must genuinely saturate tx_out_tx (expected tx_frames_dropped > 0, got {stats_after_flood:?})"
    );
    assert_eq!(stats_after_flood.consensus_frames_dropped, 0);

    // 2. While `tx_out_tx` is 100% saturated, enqueue 24 distinct SignedBlocks + 24 distinct
    //    Savanna VoteMessages (interleaved) plus a control TimeMessage ping.
    // The peer advertised head zero. Keep both bursts on the live path.
    let blocks = make_block_chain(1, 24);
    let mut expected_block_ids = HashSet::with_capacity(blocks.len());
    let mut expected_vote_ids = HashSet::with_capacity(blocks.len());

    for (idx, (_bn, bid, raw)) in blocks.iter().enumerate() {
        assert_eq!(
            handle.broadcast_raw_signed_block(raw.clone()),
            1,
            "SignedBlock #{idx} MUST enqueue with zero drops despite saturated tx queue"
        );
        expected_block_ids.insert(*bid);

        let vote = make_vote(*bid, u8::try_from(idx + 1).unwrap(), idx % 2 == 0);
        assert_eq!(
            handle.broadcast_vote(&vote),
            1,
            "Savanna Vote #{idx} MUST enqueue with zero drops despite saturated tx queue"
        );
        expected_vote_ids.insert(*bid);
    }
    assert_eq!(
        handle.stats().consensus_frames_dropped,
        0,
        "consensus queue must experience ZERO drops under heavy tx flood"
    );

    // Also send a control TimeMessage ping to prove control replies share high priority.
    let ping_ts = 123_456_789i64;
    write_net_msg(
        &mut peer,
        &NetMessage::Time(TimeMessage {
            org: 0,
            rec: 0,
            xmt: ping_ts,
            dst: 0,
        }),
    )
    .await;
    // Give the server reader task a brief tick to enqueue the TimeMessage pong onto
    // `consensus_tx` while the writer is still paused on the saturated socket buffer.
    tokio::time::sleep(Duration::from_millis(20)).await;

    // 3. Now start reading from the peer socket and measure delivery of all 24 blocks,
    //    all 24 Savanna votes, and the TimeMessage pong.
    let drain_start = Instant::now();
    let mut got_blocks = HashSet::with_capacity(blocks.len());
    let mut got_votes = HashSet::with_capacity(blocks.len());
    let mut got_pong = false;
    let mut txs_before_blocks_and_votes = 0usize;
    let mut txs_after_blocks_and_votes = 0usize;

    while got_blocks.len() < blocks.len() || got_votes.len() < blocks.len() || !got_pong {
        assert!(
            drain_start.elapsed() < Duration::from_secs(4),
            "consensus frames stalled under tx flood: blocks={}/{}, votes={}/{}, pong={got_pong}",
            got_blocks.len(),
            blocks.len(),
            got_votes.len(),
            blocks.len()
        );
        let msg = read_net_msg(&mut peer, Duration::from_secs(2))
            .await
            .expect("peer stream must remain open while draining");
        match msg {
            NetMessage::SignedBlock(blk) => {
                got_blocks.insert(blk.block_id().expect("block_id"));
            }
            NetMessage::Vote(v) => {
                got_votes.insert(v.block_id);
            }
            NetMessage::Time(tm) if tm.org == ping_ts => {
                got_pong = true;
            }
            NetMessage::PackedTransaction { .. } => {
                if got_blocks.len() == blocks.len() && got_votes.len() == blocks.len() {
                    txs_after_blocks_and_votes += 1;
                } else {
                    txs_before_blocks_and_votes += 1;
                }
            }
            other => panic!("unexpected frame during priority test: {other:?}"),
        }
    }

    assert_eq!(got_blocks, expected_block_ids);
    assert_eq!(got_votes, expected_vote_ids);
    assert!(got_pong, "TimeMessage pong must arrive promptly");

    // 4. Prove strict biased priority preemption: after ALL 24 blocks + 24 votes arrived,
    //    there MUST still be trailing buffered `PackedTransaction` frames queued behind them in
    //    `tx_out_rx` (proving consensus frames jumped ahead of the full low-priority tx queue!).
    while let Some(msg) = read_net_msg(&mut peer, Duration::from_millis(120)).await {
        match msg {
            NetMessage::PackedTransaction { .. } => txs_after_blocks_and_votes += 1,
            other => panic!("unexpected trailing frame: {other:?}"),
        }
    }
    assert!(
        txs_after_blocks_and_votes > 0,
        "expected trailing queued PackedTransactions AFTER all consensus frames (preemption proof); \
         txs_before_blocks_and_votes={txs_before_blocks_and_votes}, \
         txs_after_blocks_and_votes={txs_after_blocks_and_votes}"
    );
    assert_eq!(handle.stats().consensus_frames_dropped, 0);

    // 5. Live sustained concurrent flood: continuously blast packed transactions while
    //    interleaving 12 fresh blocks + 12 Savanna votes and actively draining on the peer.
    let live_blocks = make_block_chain(25, 12);
    let mut live_expected_blocks = HashSet::with_capacity(live_blocks.len());
    let mut live_expected_votes = HashSet::with_capacity(live_blocks.len());
    for (idx, (_bn, bid, raw)) in live_blocks.iter().enumerate() {
        for _ in 0..80 {
            let _ = handle.broadcast_packed_transaction(flood_payload.clone());
        }
        assert_eq!(handle.broadcast_raw_signed_block(raw.clone()), 1);
        live_expected_blocks.insert(*bid);
        let vote = make_vote(*bid, u8::try_from(idx + 50).unwrap(), true);
        assert_eq!(handle.broadcast_vote(&vote), 1);
        live_expected_votes.insert(*bid);
    }

    let live_start = Instant::now();
    let mut live_got_blocks = HashSet::with_capacity(live_blocks.len());
    let mut live_got_votes = HashSet::with_capacity(live_blocks.len());
    while live_got_blocks.len() < live_blocks.len() || live_got_votes.len() < live_blocks.len() {
        assert!(
            live_start.elapsed() < Duration::from_secs(4),
            "live consensus frames stalled: blocks={}/{}, votes={}/{}",
            live_got_blocks.len(),
            live_blocks.len(),
            live_got_votes.len(),
            live_blocks.len()
        );
        match read_net_msg(&mut peer, Duration::from_secs(2))
            .await
            .expect("live peer stream open")
        {
            NetMessage::SignedBlock(blk) => {
                live_got_blocks.insert(blk.block_id().expect("block_id"));
            }
            NetMessage::Vote(v) => {
                live_got_votes.insert(v.block_id);
            }
            NetMessage::PackedTransaction { .. } => {}
            other => panic!("unexpected live frame: {other:?}"),
        }
    }
    assert_eq!(live_got_blocks, live_expected_blocks);
    assert_eq!(live_got_votes, live_expected_votes);
    assert_eq!(handle.stats().consensus_frames_dropped, 0);

    drop(peer);
    handle.wait_stopped().await;
}

// =============================================================================
// 3. BP Peer Gossip Isolation (`PeerGossipPolicy`, suppress_tx_gossip, IP/CIDR/NodeId)
// =============================================================================

#[tokio::test]
async fn bp_peer_gossip_isolation_suppresses_tx_while_delivering_blocks_and_votes() {
    let chain_id = Checksum256::from_bytes([0x77; 32]);
    let blocks = make_block_chain(1, 6);

    // -------------------------------------------------------------------------
    // Case A: Listener-wide `suppress_tx_gossip = true` (private BP-only listener)
    // -------------------------------------------------------------------------
    {
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
        let mut cfg = P2pServerConfig::for_chain(loopback_ephemeral(), chain_id);
        cfg.suppress_tx_gossip = true;
        let (handle, _events) = P2pServer::bind(cfg, provider).await.expect("bind Case A");
        let addr = handle.local_addr();

        let bp_node = Checksum256::from_bytes([0xC1; 32]);
        // Deliberately advertise a full-node p2p_address WITHOUT `:blk`!
        let (mut bp_peer, hs) =
            connect_and_handshake(addr, chain_id, bp_node, "127.0.0.1:9401 - bp-full").await;
        assert!(matches!(hs, NetMessage::Handshake(_)));
        wait_for_peer_count(&handle, 1, IO_TIMEOUT).await;
        assert_eq!(
            handle.peer_gossip_policy(&bp_node),
            Some(PeerGossipPolicy::tx_isolated())
        );

        for i in 0..25u8 {
            assert_eq!(
                handle.broadcast_packed_transaction(vec![i, 1, 2, 3]),
                0,
                "tx broadcast must enqueue 0 frames on suppress_tx_gossip listener"
            );
        }
        assert_eq!(handle.stats().tx_suppressed_skips, 25);

        let (bn, bid, raw) = &blocks[0];
        let vote = make_vote(*bid, 0x31, true);
        assert_eq!(handle.broadcast_raw_signed_block(raw.clone()), 1);
        assert_eq!(handle.broadcast_vote(&vote), 1);

        let m1 = read_net_msg(&mut bp_peer, IO_TIMEOUT).await.expect("block");
        let m2 = read_net_msg(&mut bp_peer, IO_TIMEOUT).await.expect("vote");
        assert!(matches!(m1, NetMessage::SignedBlock(b) if b.block_num() == *bn));
        assert!(matches!(m2, NetMessage::Vote(v) if v.block_id == *bid && v.strong));
        assert!(
            read_net_msg(&mut bp_peer, Duration::from_millis(120))
                .await
                .is_none(),
            "suppress_tx_gossip peer MUST receive zero transactions"
        );

        drop(bp_peer);
        handle.wait_stopped().await;
    }

    // -------------------------------------------------------------------------
    // Case B: Per-IP `tx_isolated_peers` AND CIDR `tx_isolated_cidrs`
    // -------------------------------------------------------------------------
    for use_cidr in [false, true] {
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
        let mut cfg = P2pServerConfig::for_chain(loopback_ephemeral(), chain_id);
        if use_cidr {
            cfg.tx_isolated_cidrs = vec!["127.0.0.0/8".parse::<IpCidr>().expect("valid cidr")];
        } else {
            cfg.tx_isolated_peers = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
        }
        let (handle, _events) = P2pServer::bind(cfg, provider).await.expect("bind Case B");
        let addr = handle.local_addr();

        let bp_node = Checksum256::from_bytes([if use_cidr { 0xC2 } else { 0xC3 }; 32]);
        let (mut peer, hs) =
            connect_and_handshake(addr, chain_id, bp_node, "127.0.0.1:9402 - bp-ip").await;
        assert!(matches!(hs, NetMessage::Handshake(_)));
        wait_for_peer_count(&handle, 1, IO_TIMEOUT).await;

        assert_eq!(handle.broadcast_packed_transaction(vec![9, 9, 9]), 0);
        assert_eq!(handle.stats().tx_suppressed_skips, 1);

        let (bn, bid, raw) = &blocks[1];
        let vote = make_vote(*bid, 0x32, false);
        assert_eq!(handle.broadcast_raw_signed_block(raw.clone()), 1);
        assert_eq!(handle.broadcast_vote(&vote), 1);

        let m1 = read_net_msg(&mut peer, IO_TIMEOUT).await.expect("block");
        let m2 = read_net_msg(&mut peer, IO_TIMEOUT).await.expect("vote");
        assert!(matches!(m1, NetMessage::SignedBlock(b) if b.block_num() == *bn));
        assert!(matches!(m2, NetMessage::Vote(v) if v.block_id == *bid && !v.strong));
        assert!(
            read_net_msg(&mut peer, Duration::from_millis(120))
                .await
                .is_none(),
            "IP/CIDR isolated peer MUST receive zero transactions (use_cidr={use_cidr})"
        );

        drop(peer);
        handle.wait_stopped().await;
    }

    // -------------------------------------------------------------------------
    // Case C: Mixed Listener (BP-isolated `node_id` + public full peer) + dynamic policy toggle
    // -------------------------------------------------------------------------
    {
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
        let mut cfg = P2pServerConfig::for_chain(loopback_ephemeral(), chain_id);
        let bp_node_id = Checksum256::from_bytes([0xC4; 32]);
        let public_node_id = Checksum256::from_bytes([0xC5; 32]);
        // Non-matching RFC 5737 TEST-NET addresses must NOT isolate `public_node_id` on 127.0.0.1,
        // while `bp_node_id` IS explicitly isolated via `tx_isolated_node_ids`.
        cfg.tx_isolated_peers = vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))];
        cfg.tx_isolated_cidrs = vec!["198.51.100.0/24".parse::<IpCidr>().expect("valid cidr")];
        cfg.tx_isolated_node_ids = vec![bp_node_id];

        let (handle, _events) = P2pServer::bind(cfg, provider).await.expect("bind Case C");
        let addr = handle.local_addr();

        let (mut bp_peer, hs_bp) =
            connect_and_handshake(addr, chain_id, bp_node_id, "127.0.0.1:9410 - bp-peer").await;
        assert!(matches!(hs_bp, NetMessage::Handshake(_)));
        let (mut public_peer, hs_pub) = connect_and_handshake(
            addr,
            chain_id,
            public_node_id,
            "127.0.0.1:9411 - public-peer",
        )
        .await;
        assert!(matches!(hs_pub, NetMessage::Handshake(_)));
        wait_for_peer_count(&handle, 2, IO_TIMEOUT).await;

        assert_eq!(
            handle.peer_gossip_policy(&bp_node_id),
            Some(PeerGossipPolicy::tx_isolated())
        );
        assert_eq!(
            handle.peer_gossip_policy(&public_node_id),
            Some(PeerGossipPolicy::full())
        );

        // Broadcast 10 transactions, 3 blocks, and 3 votes:
        // - ONLY `public_peer` receives the 10 transactions.
        // - BOTH `bp_peer` and `public_peer` receive all 3 blocks and 3 votes.
        for i in 0..10u8 {
            assert_eq!(handle.broadcast_packed_transaction(vec![0x55, i]), 1);
        }
        for (idx, (_bn, bid, raw)) in blocks[2..5].iter().enumerate() {
            let vote = make_vote(*bid, u8::try_from(0x40 + idx).unwrap(), true);
            assert_eq!(handle.broadcast_raw_signed_block(raw.clone()), 2);
            assert_eq!(handle.broadcast_vote(&vote), 2);
        }

        // Drain BP peer: MUST get strictly 3 blocks + 3 votes and ZERO transactions!
        let mut bp_blocks = 0usize;
        let mut bp_votes = 0usize;
        for _ in 0..6 {
            match read_net_msg(&mut bp_peer, IO_TIMEOUT)
                .await
                .expect("bp consensus frame")
            {
                NetMessage::SignedBlock(_) => bp_blocks += 1,
                NetMessage::Vote(_) => bp_votes += 1,
                NetMessage::PackedTransaction { .. } => {
                    panic!("isolated BP peer MUST NEVER receive PackedTransaction")
                }
                other => panic!("unexpected frame on bp_peer: {other:?}"),
            }
        }
        assert_eq!(bp_blocks, 3);
        assert_eq!(bp_votes, 3);
        assert!(
            read_net_msg(&mut bp_peer, Duration::from_millis(120))
                .await
                .is_none(),
            "bp_peer must have zero trailing transactions"
        );

        // Drain public peer: MUST get 3 blocks + 3 votes + 10 transactions!
        let mut pub_blocks = 0usize;
        let mut pub_votes = 0usize;
        let mut pub_txs = 0usize;
        for _ in 0..16 {
            match read_net_msg(&mut public_peer, IO_TIMEOUT)
                .await
                .expect("public frame")
            {
                NetMessage::SignedBlock(_) => pub_blocks += 1,
                NetMessage::Vote(_) => pub_votes += 1,
                NetMessage::PackedTransaction { .. } => pub_txs += 1,
                other => panic!("unexpected frame on public_peer: {other:?}"),
            }
        }
        assert_eq!(pub_blocks, 3);
        assert_eq!(pub_votes, 3);
        assert_eq!(pub_txs, 10);

        // Dynamic policy update: isolate `public_peer` at runtime -> tx broadcast drops to 0,
        // while blocks still reach both peers!
        assert!(handle.set_peer_gossip_policy(&public_node_id, PeerGossipPolicy::tx_isolated()));
        assert_eq!(handle.broadcast_packed_transaction(vec![0x77, 0x88]), 0);
        let (bn5, _bid5, raw5) = &blocks[5];
        assert_eq!(handle.broadcast_raw_signed_block(raw5.clone()), 2);

        let bp_blk = read_net_msg(&mut bp_peer, IO_TIMEOUT)
            .await
            .expect("bp block");
        let pub_blk = read_net_msg(&mut public_peer, IO_TIMEOUT)
            .await
            .expect("pub block");
        assert!(matches!(bp_blk, NetMessage::SignedBlock(b) if b.block_num() == *bn5));
        assert!(matches!(pub_blk, NetMessage::SignedBlock(b) if b.block_num() == *bn5));
        assert!(
            read_net_msg(&mut public_peer, Duration::from_millis(120))
                .await
                .is_none(),
            "dynamically isolated peer must not receive tx"
        );

        // Re-enable tx gossip on `public_peer` -> tx resumes to `public_peer` ONLY!
        assert!(handle.set_peer_gossip_policy(&public_node_id, PeerGossipPolicy::full()));
        assert_eq!(handle.broadcast_packed_transaction(vec![0x99, 0xAA]), 1);
        assert!(matches!(
            read_net_msg(&mut public_peer, IO_TIMEOUT).await,
            Some(NetMessage::PackedTransaction { .. })
        ));
        assert!(
            read_net_msg(&mut bp_peer, Duration::from_millis(120))
                .await
                .is_none(),
            "bp_peer must stay isolated when public_peer re-enables tx gossip"
        );

        // Dynamic isolation must survive a routine same-node_id re-handshake (without `:blk`).
        assert!(handle.set_peer_gossip_policy(&public_node_id, PeerGossipPolicy::tx_isolated()));
        let routine_re_hs =
            make_handshake(chain_id, public_node_id, "127.0.0.1:9411 - public-peer", 2);
        write_net_msg(&mut public_peer, &routine_re_hs).await;
        assert_rehandshake_settled_without_reply(&mut public_peer, 71_000_002).await;
        assert_eq!(
            handle.peer_gossip_policy(&public_node_id),
            Some(PeerGossipPolicy::tx_isolated()),
            "routine same-node_id re-handshake must preserve dynamic isolation override"
        );

        // Re-enable tx gossip, then add `:blk` on same-node_id re-handshake -> tightens to isolated!
        assert!(handle.set_peer_gossip_policy(&public_node_id, PeerGossipPolicy::full()));
        let blk_re_hs = make_handshake(
            chain_id,
            public_node_id,
            "127.0.0.1:9411 - public-peer:blk",
            3,
        );
        write_net_msg(&mut public_peer, &blk_re_hs).await;
        assert_rehandshake_settled_without_reply(&mut public_peer, 71_000_003).await;
        assert_eq!(
            handle.peer_gossip_policy(&public_node_id),
            Some(PeerGossipPolicy::tx_isolated()),
            "adding :blk on same-node_id re-handshake must tighten suppress_tx_gossip = true"
        );
        assert_eq!(handle.broadcast_packed_transaction(vec![0xBB, 0xCC]), 0);

        // Re-handshake policy bypass guard: a peer handshaking first with a non-isolated node_id
        // and then re-handshaking into an isolated `tx_isolated_node_ids` identity MUST NOT bypass
        // `PeerGossipPolicy::tx_isolated()`!
        drop(bp_peer);
        wait_for_peer_count(&handle, 1, IO_TIMEOUT).await;
        let transient_node_id = Checksum256::from_bytes([0xC6; 32]);
        let (mut rebind_peer, hs_rebind_init) = connect_and_handshake(
            addr,
            chain_id,
            transient_node_id,
            "127.0.0.1:9412 - rebind-peer",
        )
        .await;
        assert!(matches!(hs_rebind_init, NetMessage::Handshake(_)));
        wait_for_peer_count(&handle, 2, IO_TIMEOUT).await;
        assert_eq!(
            handle.peer_gossip_policy(&transient_node_id),
            Some(PeerGossipPolicy::full())
        );

        // Re-handshake into `bp_node_id` (listed in `cfg.tx_isolated_node_ids`):
        let rebind_to_isolated =
            make_handshake(chain_id, bp_node_id, "127.0.0.1:9412 - rebind-peer", 2);
        write_net_msg(&mut rebind_peer, &rebind_to_isolated).await;
        assert_rehandshake_settled_without_reply(&mut rebind_peer, 71_000_004).await;
        assert!(!handle.is_node_connected(&transient_node_id));
        assert!(handle.is_node_connected(&bp_node_id));
        assert_eq!(
            handle.peer_gossip_policy(&bp_node_id),
            Some(PeerGossipPolicy::tx_isolated()),
            "re-handshaking into an isolated node_id MUST enforce tx_isolated policy"
        );
        assert_eq!(handle.broadcast_packed_transaction(vec![0xDD, 0xEE]), 0);
        assert_eq!(handle.broadcast_raw_signed_block(raw5.clone()), 2);
        assert!(matches!(
            read_net_msg(&mut rebind_peer, IO_TIMEOUT).await,
            Some(NetMessage::SignedBlock(b)) if b.block_num() == *bn5
        ));
        assert!(
            read_net_msg(&mut rebind_peer, Duration::from_millis(120))
                .await
                .is_none(),
            "rebound isolated peer must receive zero transactions"
        );

        drop(rebind_peer);
        drop(public_peer);
        handle.wait_stopped().await;
    }

    // -------------------------------------------------------------------------
    // Case D: IPv6 `::/0` and `::/64` in `tx_isolated_cidrs` must NOT falsely isolate IPv4 peers
    // -------------------------------------------------------------------------
    {
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
        let mut cfg = P2pServerConfig::for_chain(loopback_ephemeral(), chain_id);
        cfg.tx_isolated_cidrs = vec![
            "::/0".parse::<IpCidr>().expect("valid ::/0"),
            "::/64".parse::<IpCidr>().expect("valid ::/64"),
        ];
        let (handle, _events) = P2pServer::bind(cfg, provider).await.expect("bind Case D");
        let addr = handle.local_addr();

        let v4_node = Checksum256::from_bytes([0xC7; 32]);
        let (mut v4_peer, hs) =
            connect_and_handshake(addr, chain_id, v4_node, "127.0.0.1:9420 - v4-full").await;
        assert!(matches!(hs, NetMessage::Handshake(_)));
        wait_for_peer_count(&handle, 1, IO_TIMEOUT).await;
        assert_eq!(
            handle.peer_gossip_policy(&v4_node),
            Some(PeerGossipPolicy::full()),
            "IPv6 ::/0 and ::/64 CIDRs MUST NOT isolate native IPv4 127.0.0.1 peers"
        );
        assert_eq!(handle.broadcast_packed_transaction(vec![0x12, 0x34]), 1);
        assert!(matches!(
            read_net_msg(&mut v4_peer, IO_TIMEOUT).await,
            Some(NetMessage::PackedTransaction { .. })
        ));

        drop(v4_peer);
        handle.wait_stopped().await;
    }
}
