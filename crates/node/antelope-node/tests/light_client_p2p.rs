//! Deterministic offline loopback TCP integration tests for `antelope-node` P2P,
//! `SB-06` framing bounds, `SB-04` safety-file gating, and Spring v7 snapshot rejection.

use std::str::FromStr;
use std::time::Duration;

use antelope_node::bootstrap::{BootstrapError, load_snapshot_bootstrap_from_source};
use antelope_node::light_client::{self, LightClientConfig};
use antelope_node::p2p::{
    DEFAULT_MAX_FRAME_BYTES, GoAwayMessage, GoAwayReason, HandshakeMessage, NetMessage, P2pClient,
    P2pError, SyncRequestMessage, TimeMessage,
};
use antelope_primitives::{
    BlockHeader, BlockSlot, ChainSpec, Checksum256, Extension, FcEncode, FcWriter, Name,
    SignedBlockHeader, WireSignature,
};
use antelope_snapshot::{SnapshotError, SnapshotSource};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn read_raw_frame(sock: &mut TcpStream) -> NetMessage {
    let mut len_buf = [0u8; 4];
    sock.read_exact(&mut len_buf).await.unwrap();
    let len = u32::from_le_bytes(len_buf) as usize;
    let mut payload = vec![0u8; len];
    sock.read_exact(&mut payload).await.unwrap();
    NetMessage::decode_payload(&payload).unwrap()
}

async fn write_raw_payload(sock: &mut TcpStream, payload: &[u8]) {
    let len = u32::try_from(payload.len()).unwrap();
    sock.write_all(&len.to_le_bytes()).await.unwrap();
    sock.write_all(payload).await.unwrap();
    sock.flush().await.unwrap();
}

#[tokio::test]
async fn p2p_loopback_handshake_time_heartbeat_and_sync_block_stream() {
    let chain_id = Checksum256::from([0xAA; 32]);
    let peer_node_id = Checksum256::from([0xBB; 32]);
    let head_id = Checksum256::from([0xCC; 32]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let client_hs = read_raw_frame(&mut sock).await;
        match client_hs {
            NetMessage::Handshake(hs) => {
                assert_eq!(hs.chain_id, chain_id);
                assert!(hs.p2p_address.contains(":blk"));
                assert_eq!(hs.generation, 1);
            }
            other => panic!("expected Handshake, got {other:?}"),
        }

        // Interleave a TimeMessage before sending peer's HandshakeMessage
        let tm = NetMessage::Time(TimeMessage {
            org: 1,
            rec: 2,
            xmt: 3,
            dst: 0,
        });
        write_raw_payload(&mut sock, &tm.encode_payload().unwrap()).await;

        let peer_hs = HandshakeMessage::new_light_client(
            chain_id,
            peer_node_id,
            500,
            head_id,
            505,
            head_id,
            1,
        );
        write_raw_payload(
            &mut sock,
            &NetMessage::Handshake(Box::new(peer_hs))
                .encode_payload()
                .unwrap(),
        )
        .await;

        // Read client's TimeMessage reply and SyncRequestMessage
        let mut saw_sync = false;
        for _ in 0..4 {
            match read_raw_frame(&mut sock).await {
                NetMessage::Time(_) => continue,
                NetMessage::SyncRequest(SyncRequestMessage {
                    start_block,
                    end_block,
                }) => {
                    assert_eq!(start_block, 101);
                    assert_eq!(end_block, 101);
                    saw_sync = true;
                    break;
                }
                other => panic!("unexpected client message: {other:?}"),
            }
        }
        assert!(saw_sync);

        // Stream a synthetic SignedBlock (variant 7)
        let mut w = FcWriter::new();
        w.write_varuint32(7);
        SignedBlockHeader {
            header: BlockHeader {
                timestamp: BlockSlot::new(42),
                producer: Name::from_str("eosio").unwrap(),
                confirmed: 0,
                previous: Checksum256::from({
                    let mut b = [0u8; 32];
                    b[0..4].copy_from_slice(&100u32.to_be_bytes());
                    b
                }),
                transaction_mroot: Checksum256::ZERO,
                action_mroot: Checksum256::ZERO,
                schedule_version: 1 << 31,
                new_producers: None,
                header_extensions: vec![],
            },
            producer_signature: WireSignature::K1([0x1F; 65]),
        }
        .fc_encode(&mut w)
        .unwrap();
        w.write_varuint32(0); // 0 transactions
        vec![Extension {
            kind: 3,
            data: vec![0x01, 0x02],
        }]
        .fc_encode(&mut w)
        .unwrap();
        write_raw_payload(&mut sock, w.as_slice()).await;
    });

    let timeout = Duration::from_secs(3);
    let mut client = P2pClient::connect(
        &addr.to_string(),
        chain_id,
        timeout,
        DEFAULT_MAX_FRAME_BYTES,
    )
    .await
    .unwrap();

    let peer_hs = client
        .handshake(
            chain_id,
            100,
            Checksum256::ZERO,
            100,
            Checksum256::ZERO,
            timeout,
        )
        .await
        .unwrap();
    assert_eq!(peer_hs.fork_db_head_num, 505);

    client.request_sync_blocks(101, 101, timeout).await.unwrap();
    match client.recv_message(timeout).await.unwrap() {
        NetMessage::SignedBlock(sb) => {
            assert_eq!(sb.block_num(), 101);
            assert_eq!(sb.transaction_count, 0);
            assert_eq!(sb.block_extensions.len(), 1);
            assert_eq!(sb.block_extensions[0].kind, 3);
        }
        other => panic!("expected SignedBlock, got {other:?}"),
    }

    server.await.unwrap();
}

#[tokio::test]
async fn p2p_loopback_surfaces_go_away_and_chain_id_mismatch() {
    // 1. GoAway(Forked)
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let chain_id = Checksum256::from([0x11; 32]);
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let _ = read_raw_frame(&mut sock).await;
        let ga = NetMessage::GoAway(GoAwayMessage {
            reason: GoAwayReason::Forked,
            node_id: Checksum256::ZERO,
        });
        write_raw_payload(&mut sock, &ga.encode_payload().unwrap()).await;
    });

    let timeout = Duration::from_secs(3);
    let mut client = P2pClient::connect(&addr.to_string(), chain_id, timeout, 65_536)
        .await
        .unwrap();
    let err = client
        .handshake(
            chain_id,
            1,
            Checksum256::ZERO,
            1,
            Checksum256::ZERO,
            timeout,
        )
        .await
        .expect_err("must surface GoAway");
    assert!(matches!(
        err,
        P2pError::GoAway {
            reason: GoAwayReason::Forked,
            ..
        }
    ));
    server.await.unwrap();

    // 2. ChainIdMismatch
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let wrong_chain = Checksum256::from([0x99; 32]);
    let server2 = tokio::spawn(async move {
        let (mut sock, _) = listener2.accept().await.unwrap();
        let _ = read_raw_frame(&mut sock).await;
        let hs = HandshakeMessage::new_light_client(
            wrong_chain,
            Checksum256::from([0x55; 32]),
            1,
            Checksum256::ZERO,
            1,
            Checksum256::ZERO,
            1,
        );
        write_raw_payload(
            &mut sock,
            &NetMessage::Handshake(Box::new(hs))
                .encode_payload()
                .unwrap(),
        )
        .await;
    });

    let mut client2 = P2pClient::connect(&addr2.to_string(), chain_id, timeout, 65_536)
        .await
        .unwrap();
    let err2 = client2
        .handshake(
            chain_id,
            1,
            Checksum256::ZERO,
            1,
            Checksum256::ZERO,
            timeout,
        )
        .await
        .expect_err("must reject wrong chain_id");
    assert!(matches!(
        err2,
        P2pError::ChainIdMismatch {
            expected,
            actual
        } if expected == chain_id && actual == wrong_chain
    ));
    server2.await.unwrap();
}

#[test]
fn bootstrap_rejects_spring_v7_snapshot() {
    // Build a valid Spring portable snapshot frame via SnapshotWriter, then downgrade the
    // chain_snapshot_header version field from 8 -> 7 (Spring 1.0.0 bug #694).
    let writer = antelope_snapshot::SnapshotWriter::new(Vec::new()).unwrap();
    let (mut bytes, _) = writer.finish().unwrap();
    // Layout before the trailing 8-byte u64::MAX EOF sentinel is the 4-byte LE version u32.
    let version_offset = bytes.len() - 8 - 4;
    assert_eq!(
        u32::from_le_bytes(
            bytes[version_offset..version_offset + 4]
                .try_into()
                .unwrap()
        ),
        8
    );
    bytes[version_offset..version_offset + 4].copy_from_slice(&7u32.to_le_bytes());

    let err = load_snapshot_bootstrap_from_source(SnapshotSource::Bytes(&bytes))
        .expect_err("v7 snapshot must be explicitly rejected");
    assert!(
        matches!(
            err,
            BootstrapError::Snapshot(SnapshotError::UnsupportedVersion { found: 7, .. })
        ),
        "unexpected error: {err:?}"
    );
}

#[tokio::test]
async fn light_client_rejects_corrupt_safety_file_before_network() {
    let tmp = std::env::temp_dir().join(format!(
        "antelope-node-corrupt-safety-{}.dat",
        std::process::id()
    ));
    std::fs::write(&tmp, b"CORRUPT_SAFETY_BYTES").unwrap();

    let workspace_root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .unwrap()
        .to_path_buf();
    let spec = ChainSpec::from_toml_file(workspace_root.join("specs/vaulta.toml")).unwrap();

    let cfg = LightClientConfig {
        chain_id: spec.network.chain_id,
        spec,
        snapshot_path: None,
        snapshot_url: None,
        peer: Some("127.0.0.1:1".to_owned()),
        rpc_url: None,
        max_blocks: Some(1),
        safety_file: Some(tmp.clone()),
        json_report: None,
        timeout: Duration::from_secs(2),
        max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
        sync_batch_size: 10,
    };

    let err = light_client::run(cfg)
        .await
        .expect_err("corrupt safety.dat must be rejected");
    let _ = std::fs::remove_file(&tmp);
    assert!(
        err.to_string().contains("SB-04 safety store"),
        "unexpected error: {err}"
    );
}
