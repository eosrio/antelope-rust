//! Independent Phase 4 Stage 1 adversarial tests for `antelope-node::ship_server`
//! and `antelope-node::node_runtime`, derived strictly from MIT `AntelopeIO/spring`
//! `plugins/state_history_plugin/{session.hpp, state_history_plugin.cpp}`,
//! `libraries/state_history/{types.hpp, abi.cpp}`, RFC 6455, and `PLAN.md`.
//!
//! 1. **Independent Raw RFC 6455 WebSocket Client ↔ `ShipServer`:**
//!    - Performs raw HTTP/1.1 Upgrade handshake using RFC 6455 §1.3 official test
//!      nonce (`dGhlIHNhbXBsZSBub25jZQ==` -> `s3pPLMBiTxaQ9kYGzzhZRbK+xOo=`).
//!    - Verifies initial SHiP v1 ABI JSON text frame matches Spring `abi.cpp` types.
//!    - Verifies binary `get_status_request_v0` -> `get_status_result_v0`,
//!      `get_status_request_v1` -> `get_status_result_v1`, RFC 6455 Ping/Pong,
//!      and strict `max_messages_in_flight = 1` + `get_blocks_ack_request_v0`
//!      backpressure streaming real Golden Real Block `block`, `traces`, Spring
//!      LIFO `deltas`, and Savanna `finality_data`.
//! 2. **Adversarial RFC 6455 & SHiP Wire Hardening:**
//!    - Verifies unmasked client frame rejection (RFC 6455 §5.1), oversized
//!      frame header rejection without OOM, malformed SHiP binary payload
//!      rejection, and non-WebSocket HTTP request rejection — followed by a
//!      healthy client proving zero server crash or leaked client slots.
//! 3. **Full `NodeRuntime` E2E Loopback Integration (`Mdbx` + `Winch` + P2P + HTTP + SHiP v1 + Shadow + Snapshot):**
//!    - Boots a real `NodeRuntime` from the signed Telos Testnet v8 snapshot
//!      (`#458,494,128`), applies Golden Real Blocks `#458,494,129 -> #458,494,130`,
//!      verifies live P2P sync, live HTTP Chain API (`get_info`, `get_currency_balance`,
//!      `get_table_rows`), live SHiP v1 backpressured block/trace/delta/finality
//!      streaming, live `shadow::run_shadow` (`Mem + Wasmi`) cross-checking against
//!      `NodeRuntime` (`0` divergences + negative tamper detection!), AND atomic v8
//!      snapshot export proven `0`-diff bit-exact via `antelope_snapshot::compare_snapshots`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use antelope_chain::{ExecutionTier, SavannaChainController};
use antelope_node::node_runtime::{NodeRuntime, NodeRuntimeConfig};
use antelope_node::p2p::{DEFAULT_MAX_FRAME_BYTES, NetMessage, P2pClient, P2pError};
use antelope_node::replay::ReplayBackendKind;
use antelope_node::shadow::{
    ShadowConfig, ShadowTableCheck, cross_check_block_against_rpc,
    cross_check_currency_balance_against_rpc, cross_check_table_rows_against_rpc, run_shadow,
};
use antelope_node::ship_server::{
    BlockPosition, GetBlocksRequestV0, GetBlocksRequestV1, SHIP_ABI_JSON, ShipArchive,
    ShipBlockRecord, ShipRequest, ShipResult, ShipServer, ShipServerConfig,
    compute_websocket_accept,
};
use antelope_primitives::{
    ChainSpec, Checksum256, FcDecode, SignedBlock as PrimSignedBlock, TransactionReceiptTrx,
};
use antelope_snapshot::{CompareOptions, SnapshotSource, compare_snapshots};
use antelope_state::{ChainState, ReversibleLimits, SnapshotInput};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

// =============================================================================
// Independent Pure-Rust Raw RFC 6455 WebSocket Client (0 `unsafe`)
// =============================================================================

/// RFC 6455 §1.3 official handshake test key and expected `Sec-WebSocket-Accept`.
const RFC6455_TEST_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const RFC6455_TEST_ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

const TELOS_TESTNET_CHAIN_ID_HEX: &str =
    "1eaa0824707c8c16bd25145493bf062aecddfeb56c736f6ba6397f3195f33c9f";
const GOLDEN_BLOCK_129_NUM: u32 = 458_494_129;
const GOLDEN_BLOCK_130_NUM: u32 = 458_494_130;

struct RawWsFrame {
    fin: bool,
    opcode: u8,
    masked: bool,
    payload: Vec<u8>,
}

struct RawWsClient {
    stream: TcpStream,
    read_buf: Vec<u8>,
}

impl RawWsClient {
    async fn connect_and_handshake(addr: SocketAddr, timeout: Duration) -> (Self, String) {
        let mut stream = tokio::time::timeout(timeout, TcpStream::connect(addr))
            .await
            .expect("WS TCP connect timeout")
            .expect("WS TCP connect");
        let req = format!(
            "GET / HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {RFC6455_TEST_KEY}\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();

        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        let header_end = loop {
            let n = tokio::time::timeout(timeout, stream.read(&mut chunk))
                .await
                .expect("WS HTTP upgrade read timeout")
                .expect("WS HTTP upgrade read");
            assert!(n > 0, "server closed before completing HTTP 101 upgrade");
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            assert!(buf.len() < 16_384, "oversized HTTP 101 header");
        };

        let headers_str = String::from_utf8(buf[..header_end].to_vec()).expect("UTF-8 HTTP 101");
        let leftover = buf[header_end..].to_vec();

        // Verify RFC 6455 §4.2.2 `101 Switching Protocols` + exact `Sec-WebSocket-Accept`!
        let mut lines = headers_str.lines();
        let status_line = lines.next().expect("HTTP status line");
        assert!(
            status_line.starts_with("HTTP/1.1 101"),
            "expected HTTP/1.1 101 Switching Protocols, got {status_line:?}"
        );
        let mut found_accept = None;
        for line in lines {
            if let Some((k, v)) = line.split_once(':')
                && k.trim().eq_ignore_ascii_case("sec-websocket-accept")
            {
                found_accept = Some(v.trim().to_string());
            }
        }
        assert_eq!(
            found_accept.as_deref(),
            Some(RFC6455_TEST_ACCEPT),
            "RFC 6455 Sec-WebSocket-Accept mismatch in headers:\n{headers_str}"
        );

        let mut client = Self {
            stream,
            read_buf: leftover,
        };
        let abi_frame = client
            .read_message(timeout)
            .await
            .expect("initial SHiP ABI text frame");
        assert_eq!(
            abi_frame.opcode, 0x01,
            "initial SHiP frame MUST be RFC 6455 text (0x01)"
        );
        assert!(
            !abi_frame.masked,
            "RFC 6455 §5.1: server-to-client frames MUST NOT be masked"
        );
        let abi_text = String::from_utf8(abi_frame.payload).expect("SHiP ABI must be valid UTF-8");
        (client, abi_text)
    }

    async fn read_exact_buffered(
        &mut self,
        len: usize,
        timeout: Duration,
    ) -> Result<Vec<u8>, String> {
        while self.read_buf.len() < len {
            let mut tmp = [0u8; 4096];
            let n = tokio::time::timeout(timeout, self.stream.read(&mut tmp))
                .await
                .map_err(|_| "timeout".to_string())?
                .map_err(|e| format!("io: {e}"))?;
            if n == 0 {
                return Err("eof".to_string());
            }
            self.read_buf.extend_from_slice(&tmp[..n]);
        }
        let tail = self.read_buf.split_off(len);
        let head = std::mem::replace(&mut self.read_buf, tail);
        Ok(head)
    }

    async fn read_frame(&mut self, timeout: Duration) -> Result<RawWsFrame, String> {
        let hdr = self.read_exact_buffered(2, timeout).await?;
        let fin = (hdr[0] & 0x80) != 0;
        let opcode = hdr[0] & 0x0F;
        let masked = (hdr[1] & 0x80) != 0;
        let len7 = (hdr[1] & 0x7F) as u64;
        let payload_len = match len7 {
            0..=125 => len7,
            126 => {
                let ext = self.read_exact_buffered(2, timeout).await?;
                u64::from(u16::from_be_bytes([ext[0], ext[1]]))
            }
            127 => {
                let ext = self.read_exact_buffered(8, timeout).await?;
                u64::from_be_bytes(ext.try_into().unwrap())
            }
            _ => unreachable!(),
        } as usize;
        let mask_key = if masked {
            let k = self.read_exact_buffered(4, timeout).await?;
            Some([k[0], k[1], k[2], k[3]])
        } else {
            None
        };
        let mut payload = self.read_exact_buffered(payload_len, timeout).await?;
        if let Some(mask) = mask_key {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i & 3];
            }
        }
        Ok(RawWsFrame {
            fin,
            opcode,
            masked,
            payload,
        })
    }

    /// Reads one complete (possibly fragmented across continuation frames) RFC 6455 message.
    async fn read_message(&mut self, timeout: Duration) -> Result<RawWsFrame, String> {
        let first = self.read_frame(timeout).await?;
        if first.fin {
            return Ok(first);
        }
        let mut combined = first.payload;
        let opcode = first.opcode;
        let masked = first.masked;
        loop {
            let next = self.read_frame(timeout).await?;
            assert_eq!(
                next.opcode, 0x00,
                "continuation frame must have opcode 0x00"
            );
            combined.extend_from_slice(&next.payload);
            if next.fin {
                return Ok(RawWsFrame {
                    fin: true,
                    opcode,
                    masked,
                    payload: combined,
                });
            }
        }
    }

    async fn send_client_frame(&mut self, opcode: u8, payload: &[u8], masked: bool) {
        let mut out = Vec::with_capacity(14 + payload.len());
        out.push(0x80 | (opcode & 0x0F));
        let mask_bit = if masked { 0x80u8 } else { 0x00u8 };
        let len = payload.len();
        if len < 126 {
            out.push(mask_bit | (len as u8));
        } else if len <= u16::MAX as usize {
            out.push(mask_bit | 126);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            out.push(mask_bit | 127);
            out.extend_from_slice(&(len as u64).to_be_bytes());
        }
        if masked {
            let mask = [0x37u8, 0xFA, 0x21, 0x3D];
            out.extend_from_slice(&mask);
            for (i, &b) in payload.iter().enumerate() {
                out.push(b ^ mask[i & 3]);
            }
        } else {
            out.extend_from_slice(payload);
        }
        self.stream.write_all(&out).await.unwrap();
        self.stream.flush().await.unwrap();
    }

    async fn send_ship_request(&mut self, req: &ShipRequest) {
        let bytes = req.encode_fc().expect("encode ShipRequest");
        self.send_client_frame(0x02, &bytes, true).await;
    }

    async fn recv_ship_result(&mut self, timeout: Duration) -> Result<ShipResult, String> {
        let frame = self.read_message(timeout).await?;
        if frame.opcode != 0x02 {
            return Err(format!(
                "expected binary opcode 0x02, got 0x{:02x}",
                frame.opcode
            ));
        }
        assert!(!frame.masked, "server binary frame must not be masked");
        ShipResult::decode_fc(&frame.payload).map_err(|e| format!("decode ShipResult: {e}"))
    }
}

// =============================================================================
// Fixture Helpers
// =============================================================================

fn telos_chain_id() -> Checksum256 {
    let raw = hex::decode(TELOS_TESTNET_CHAIN_ID_HEX).unwrap();
    Checksum256::from_bytes(raw.try_into().unwrap())
}

fn telos_testnet_spec() -> ChainSpec {
    ChainSpec::from_toml_str(
        r#"
[network]
name = "telos-testnet"
chain_id = "1eaa0824707c8c16bd25145493bf062aecddfeb56c736f6ba6397f3195f33c9f"

[timing]
block_interval_ms = 500
epoch_ms = 946684800000
blocks_per_round = 12

[identity]
system_account = "eosio"
system_account_prefix = "eosio."
default_key_prefix = "EOS"

[extensions]
key_types = ["K1", "R1", "WA", "BLS"]
custom_intrinsics = []
custom_features = []
"#,
    )
    .expect("valid telos-testnet ChainSpec")
}

fn golden_fixture_paths() -> (PathBuf, Vec<u8>, Vec<u8>) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("core")
        .join("antelope-chain")
        .join("tests")
        .join("fixtures");
    let snap_gz = dir.join("telos_testnet_458494128_minimal.bin.gz");
    let blocks_json = dir.join("telos_testnet_blocks_458494129_458494130.json");
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&blocks_json).unwrap()).unwrap();
    let raw_129 = hex::decode(v["block_458494129_hex"].as_str().unwrap()).unwrap();
    let raw_130 = hex::decode(v["block_458494130_hex"].as_str().unwrap()).unwrap();
    (snap_gz, raw_129, raw_130)
}

fn block_num_and_id(raw: &[u8]) -> (u32, Checksum256) {
    let sb = PrimSignedBlock::from_fc_bytes(raw).unwrap();
    (
        sb.signed_header.header.block_num(),
        sb.signed_header.header.block_id().unwrap(),
    )
}

/// Decodes a SHiP `traces` payload with the Spring SHiP ABI and checks the PRR-059 contract:
/// onblock first, exactly one trace per block transaction, and every trace carrying Spring's
/// `partial_transaction_v0` whose signatures are the block's own.
fn assert_ship_traces_carry_spring_partials(traces: &[u8], raw_block: &[u8]) {
    let abieos = rs_abieos::Abieos::new();
    abieos
        .set_abi_json("eosio", SHIP_ABI_JSON)
        .expect("load Spring SHiP ABI");
    let json = abieos
        .bin_to_json("eosio", "transaction_trace[]", traces)
        .expect("SHiP traces must decode with the Spring SHiP ABI");
    let decoded: Value = serde_json::from_str(&json).expect("traces JSON");
    let decoded = decoded.as_array().expect("transaction_trace[]");
    let block = PrimSignedBlock::from_fc_bytes(raw_block).expect("signed block");
    assert_eq!(
        decoded.len(),
        block.transactions.len() + 1,
        "onblock trace plus one trace per block transaction"
    );

    let onblock_partial = &decoded[0][1]["partial"];
    assert_eq!(onblock_partial[0], "partial_transaction_v0", "{json}");
    assert_eq!(onblock_partial[1]["signatures"], json!([]));
    assert_eq!(onblock_partial[1]["context_free_data"], json!([]));

    let mut packed_seen = 0usize;
    for (receipt, trace) in block.transactions.iter().zip(&decoded[1..]) {
        let partial = &trace[1]["partial"];
        assert_eq!(partial[0], "partial_transaction_v0", "{json}");
        if let TransactionReceiptTrx::Packed(packed) = &receipt.trx {
            packed_seen += 1;
            let trx = packed.unpack_transaction().expect("unpack trx");
            let sigs = partial[1]["signatures"].as_array().expect("signatures");
            assert!(
                !sigs.is_empty(),
                "input transaction partial must carry signatures"
            );
            assert_eq!(sigs.len(), packed.signatures.len());
            assert_eq!(
                partial[1]["ref_block_num"].as_u64(),
                Some(u64::from(trx.header.ref_block_num))
            );
            assert_eq!(
                partial[1]["ref_block_prefix"].as_u64(),
                Some(u64::from(trx.header.ref_block_prefix))
            );
        }
    }
    assert!(
        packed_seen > 0,
        "fixture block must carry an input transaction"
    );
}

fn loopback_ephemeral() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

// =============================================================================
// 1. Raw RFC 6455 Client ↔ ShipServer: ABI, Status, Ping/Pong, & Backpressure
// =============================================================================

#[tokio::test]
async fn ship_server_rfc6455_abi_status_ping_and_strict_ack_backpressure() {
    assert_eq!(
        compute_websocket_accept(RFC6455_TEST_KEY),
        RFC6455_TEST_ACCEPT,
        "compute_websocket_accept must match RFC 6455 §1.3 official vector"
    );

    let (_snap, raw_129, raw_130) = golden_fixture_paths();
    let (num_129, id_129) = block_num_and_id(&raw_129);
    let (num_130, id_130) = block_num_and_id(&raw_130);
    assert_eq!(num_129, GOLDEN_BLOCK_129_NUM);
    assert_eq!(num_130, GOLDEN_BLOCK_130_NUM);
    let id_128 = Checksum256::from_bytes([0x12; 32]);
    let chain_id = telos_chain_id();

    let archive = ShipArchive::new(chain_id, 64, true, true, true);
    archive.set_initial_head(
        BlockPosition {
            block_num: num_129 - 1,
            block_id: id_128,
        },
        BlockPosition {
            block_num: num_129 - 1,
            block_id: id_128,
        },
    );

    let traces_129 = vec![0x01, 0xAA, 0xBB];
    let deltas_129 = vec![0x02, 0xCC, 0xDD];
    let fin_129 = vec![0x03, 0xEE, 0xFF];
    archive.record_block(
        ShipBlockRecord {
            block_num: num_129,
            block_id: id_129,
            prev_block_id: Some(id_128),
            raw_block: Some(raw_129.clone()),
            traces: Some(traces_129.clone()),
            deltas: Some(deltas_129.clone()),
            finality_data: Some(fin_129.clone()),
        },
        BlockPosition {
            block_num: num_129,
            block_id: id_129,
        },
        BlockPosition {
            block_num: num_129 - 1,
            block_id: id_128,
        },
    );

    let traces_130 = vec![0x11, 0x22];
    let deltas_130 = vec![0x33, 0x44];
    let fin_130 = vec![0x55, 0x66];
    archive.record_block(
        ShipBlockRecord {
            block_num: num_130,
            block_id: id_130,
            prev_block_id: Some(id_129),
            raw_block: Some(raw_130.clone()),
            traces: Some(traces_130.clone()),
            deltas: Some(deltas_130.clone()),
            finality_data: Some(fin_130.clone()),
        },
        BlockPosition {
            block_num: num_130,
            block_id: id_130,
        },
        BlockPosition {
            block_num: num_129 - 1,
            block_id: id_128,
        },
    );

    let mut cfg = ShipServerConfig::new(loopback_ephemeral());
    cfg.finality_data_history = true;
    let handle = ShipServer::bind(cfg, archive)
        .await
        .expect("bind loopback ShipServer");
    let addr = handle.local_addr();
    let timeout = Duration::from_secs(5);

    // Connect with our independent raw RFC 6455 client and verify HTTP 101 + ABI JSON!
    let (mut ws, abi_text) = RawWsClient::connect_and_handshake(addr, timeout).await;
    let abi_json: serde_json::Value =
        serde_json::from_str(&abi_text).expect("SHiP initial text frame MUST be valid JSON ABI");
    assert_eq!(abi_json["version"], "eosio::abi/1.1");
    let variants = abi_json["variants"].as_array().expect("SHiP ABI variants");
    let has_request_variant = variants.iter().any(|v| v["name"] == "request");
    let has_result_variant = variants.iter().any(|v| v["name"] == "result");
    assert!(has_request_variant && has_result_variant);

    // 1. Binary `get_status_request_v0` (variant byte 0x00) -> `get_status_result_v0`
    ws.send_ship_request(&ShipRequest::GetStatusV0).await;
    match ws.recv_ship_result(timeout).await.unwrap() {
        ShipResult::GetStatusV0(st) => {
            assert_eq!(st.chain_id, chain_id);
            assert_eq!(st.head.block_num, num_130);
            assert_eq!(st.head.block_id, id_130);
            assert_eq!(st.trace_begin_block, num_129);
            assert_eq!(st.trace_end_block, num_130 + 1);
            assert_eq!(st.chain_state_begin_block, num_129);
            assert_eq!(st.chain_state_end_block, num_130 + 1);
        }
        other => panic!("expected GetStatusV0, got {other:?}"),
    }

    // 2. Binary `get_status_request_v1` (variant byte 0x04) -> `get_status_result_v1`
    ws.send_ship_request(&ShipRequest::GetStatusV1).await;
    match ws.recv_ship_result(timeout).await.unwrap() {
        ShipResult::GetStatusV1(st) => {
            assert_eq!(st.base.head.block_num, num_130);
            assert_eq!(st.finality_data_begin_block, num_129);
            assert_eq!(st.finality_data_end_block, num_130 + 1);
        }
        other => panic!("expected GetStatusV1, got {other:?}"),
    }

    // 3. RFC 6455 Ping (opcode 0x09) -> Pong (opcode 0x0A) with exact payload echo!
    ws.send_client_frame(0x09, b"savanna-ping", true).await;
    let pong = ws.read_frame(timeout).await.expect("expect RFC 6455 Pong");
    assert_eq!(pong.opcode, 0x0A);
    assert!(!pong.masked);
    assert_eq!(pong.payload, b"savanna-ping");

    // 4. `get_blocks_request_v1` with `max_messages_in_flight = 1` -> strict backpressure!
    ws.send_ship_request(&ShipRequest::GetBlocksV1(GetBlocksRequestV1 {
        base: GetBlocksRequestV0 {
            start_block_num: num_129,
            end_block_num: num_130 + 1,
            max_messages_in_flight: 1,
            have_positions: Vec::new(),
            irreversible_only: false,
            fetch_block: true,
            fetch_traces: true,
            fetch_deltas: true,
        },
        fetch_finality_data: true,
    }))
    .await;

    // First credit: Block #458,494,129 arrives immediately with block + traces + deltas + finality_data!
    match ws.recv_ship_result(timeout).await.unwrap() {
        ShipResult::GetBlocksV1(r1) => {
            assert_eq!(r1.base.this_block.unwrap().block_num, num_129);
            assert_eq!(r1.base.this_block.unwrap().block_id, id_129);
            assert_eq!(r1.base.block.as_deref(), Some(raw_129.as_slice()));
            assert_eq!(r1.base.traces.as_deref(), Some(traces_129.as_slice()));
            assert_eq!(r1.base.deltas.as_deref(), Some(deltas_129.as_slice()));
            assert_eq!(r1.finality_data.as_deref(), Some(fin_129.as_slice()));
        }
        other => panic!("expected GetBlocksV1 for #458494129, got {other:?}"),
    }

    // Credits are now 0! Server MUST NOT send Block #458,494,130 until client ACKs!
    let stalled = ws.recv_ship_result(Duration::from_millis(150)).await;
    assert_eq!(
        stalled.unwrap_err(),
        "timeout",
        "max_messages_in_flight = 1 MUST halt stream until get_blocks_ack_request_v0!"
    );

    // Send `get_blocks_ack_request_v0 { num_messages: 1 }` -> Block #458,494,130 arrives immediately!
    ws.send_ship_request(&ShipRequest::GetBlocksAckV0 { num_messages: 1 })
        .await;
    match ws.recv_ship_result(timeout).await.unwrap() {
        ShipResult::GetBlocksV1(r2) => {
            assert_eq!(r2.base.this_block.unwrap().block_num, num_130);
            assert_eq!(r2.base.this_block.unwrap().block_id, id_130);
            assert_eq!(r2.base.block.as_deref(), Some(raw_130.as_slice()));
            assert_eq!(r2.base.traces.as_deref(), Some(traces_130.as_slice()));
            assert_eq!(r2.base.deltas.as_deref(), Some(deltas_130.as_slice()));
            assert_eq!(r2.finality_data.as_deref(), Some(fin_130.as_slice()));
        }
        other => panic!("expected GetBlocksV1 for #458494130 after ACK, got {other:?}"),
    }

    // Clean RFC 6455 Close frame (opcode 0x08)
    ws.send_client_frame(0x08, &1000u16.to_be_bytes(), true)
        .await;
    drop(ws);
    handle.shutdown();
    handle.wait_stopped().await;
}

// =============================================================================
// 2. Adversarial RFC 6455 / SHiP Frame Rejection & Server Resilience
// =============================================================================

#[tokio::test]
async fn ship_server_adversarial_unmasked_oversized_malformed_and_http_rejection() {
    let chain_id = telos_chain_id();
    let archive = ShipArchive::new(chain_id, 16, true, true, false);
    let mut cfg = ShipServerConfig::new(loopback_ephemeral());
    cfg.max_frame_bytes = 64 * 1024; // tight 64 KiB cap for fast oversized test
    cfg.max_clients = 4;
    cfg.io_timeout = Duration::from_secs(3);

    let handle = ShipServer::bind(cfg, archive).await.unwrap();
    let addr = handle.local_addr();
    let timeout = Duration::from_secs(3);

    // Attack A: Plain non-WebSocket HTTP request (missing Upgrade / Sec-WebSocket-Key) -> 400 / close!
    {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut buf = [0u8; 512];
        let n = tokio::time::timeout(timeout, s.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        if n > 0 {
            let resp = String::from_utf8_lossy(&buf[..n]);
            assert!(
                resp.contains("400") || resp.contains("426"),
                "non-WS HTTP request must receive 400/426, got {resp:?}"
            );
        }
    }

    // Attack B (RFC 6455 §5.1): Unmasked client frame (`MASK = 0`) MUST be rejected!
    {
        let (mut ws, _abi) = RawWsClient::connect_and_handshake(addr, timeout).await;
        ws.send_client_frame(0x02, &[0x00], false).await; // MASK = 0 violates RFC 6455 §5.1!
        let reply = ws.read_frame(timeout).await;
        match reply {
            Ok(f) => assert_eq!(
                f.opcode, 0x08,
                "unmasked client frame must receive Close (0x08) or EOF, got opcode 0x{:02x}",
                f.opcode
            ),
            Err(e) => assert!(
                e == "eof" || e.starts_with("io:"),
                "expected EOF/close on unmasked client frame, got {e}"
            ),
        }
    }

    // Attack C: Oversized frame header (`max_frame_bytes + 1`) MUST reject immediately without OOM!
    {
        let (mut ws, _abi) = RawWsClient::connect_and_handshake(addr, timeout).await;
        let too_big: u64 = (64 * 1024) + 1;
        let mut hdr = Vec::with_capacity(14);
        hdr.push(0x82); // FIN=1, opcode=binary
        hdr.push(0x80 | 127); // MASK=1, 64-bit extended length
        hdr.extend_from_slice(&too_big.to_be_bytes());
        hdr.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]); // mask key (NO body sent!)
        ws.stream.write_all(&hdr).await.unwrap();
        ws.stream.flush().await.unwrap();
        let reply = ws.read_frame(timeout).await;
        match reply {
            Ok(f) => assert_eq!(
                f.opcode, 0x08,
                "oversized WS frame must receive Close (0x08) or EOF, got 0x{:02x}",
                f.opcode
            ),
            Err(e) => assert!(
                e == "eof" || e.starts_with("io:"),
                "oversized WS frame must close immediately, got {e}"
            ),
        }
    }

    // Attack D: Malformed binary SHiP request (unknown variant 0xFE) -> clean disconnect!
    {
        let (mut ws, _abi) = RawWsClient::connect_and_handshake(addr, timeout).await;
        ws.send_client_frame(0x02, &[0xFE, 0xDE, 0xAD, 0xBE, 0xEF], true)
            .await;
        let reply = ws.read_frame(timeout).await;
        match reply {
            Ok(f) => assert_eq!(f.opcode, 0x08),
            Err(e) => assert!(e == "eof" || e.starts_with("io:")),
        }
    }

    // Post-attack health proof: legitimate client connects, gets ABI + GetStatusV0, 0 leaked slots!
    tokio::time::sleep(Duration::from_millis(50)).await;
    let (mut healthy, abi) = RawWsClient::connect_and_handshake(addr, timeout).await;
    assert!(abi.contains("eosio::abi/1.1"));
    healthy.send_ship_request(&ShipRequest::GetStatusV0).await;
    assert!(matches!(
        healthy.recv_ship_result(timeout).await.unwrap(),
        ShipResult::GetStatusV0(st) if st.chain_id == chain_id
    ));
    assert_eq!(handle.active_clients(), 1, "zero leaked WS client slots");

    drop(healthy);
    handle.shutdown();
    handle.wait_stopped().await;
}

// =============================================================================
// 3. Full NodeRuntime E2E Loopback: Mdbx + Winch + P2P + SHiP v1 + v8 Snapshot
// =============================================================================

#[tokio::test]
async fn node_runtime_e2e_mdbx_winch_p2p_ship_v1_and_zero_diff_snapshot_export() {
    let (snap_gz, raw_129, raw_130) = golden_fixture_paths();
    let (num_129, id_129) = block_num_and_id(&raw_129);
    let (num_130, id_130) = block_num_and_id(&raw_130);
    let chain_id = telos_chain_id();

    let tmp = TempDir::new().unwrap();
    let data_dir = tmp.path().join("node_data");
    let snap_dir = tmp.path().join("snapshots");

    let cfg = NodeRuntimeConfig {
        spec: telos_testnet_spec(),
        chain_id,
        allow_chain_id_override: false,
        snapshot: Some(snap_gz.to_string_lossy().into_owned()),
        genesis_json: None,
        genesis_finalizer_keys: Vec::new(),
        reset_from_snapshot: false,
        snapshot_sha256: None,
        allow_insecure_http: false,
        backend: ReplayBackendKind::Mdbx,
        data_dir: data_dir.clone(),
        redb_path: None,
        mdbx_path: Some(data_dir.join("state-mdbx")),
        engine: ExecutionTier::Winch,
        p2p_listen: Some(loopback_ephemeral()),
        p2p_peers: Vec::new(),
        p2p_suppress_tx_gossip: false,
        p2p_tx_isolated_peers: Vec::new(),
        http_listen: Some(loopback_ephemeral()),
        ship_listen: Some(loopback_ephemeral()),
        ship_dir: None,
        monitor_listen: None,
        deep_api: None,
        wormdb: None,
        state_commitment_hook: false,
        finality_data_history: true,
        ship_retain_blocks: 64,
        snapshot_dir: Some(snap_dir),
        enable_admin_snapshot_api: false,
        snapshot_interval_blocks: None,
        io_timeout: Duration::from_secs(5),
        max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
        sync_batch_size: 100,
        contracts_console: false,
        p2p_keepalive_interval: antelope_node::p2p_server::DEFAULT_KEEPALIVE_INTERVAL,
        p2p_max_messages_per_sec_per_peer:
            antelope_node::p2p_server::DEFAULT_MAX_MESSAGES_PER_SEC_PER_PEER,
        p2p_inbound_admission: antelope_node::p2p_admission::InboundAdmissionConfig::default(),
        vote_threads: usize::from(antelope_node::config::DEFAULT_VOTE_THREADS),
    };

    let runtime = NodeRuntime::start(cfg)
        .await
        .expect("start full NodeRuntime (Mdbx + Winch + P2P + HTTP + SHiP v1)");
    let p2p_addr = runtime.p2p_local_addr().expect("P2P listener bound");
    let http_addr = runtime.http_local_addr().expect("HTTP listener bound");
    let ship_addr = runtime.ship_local_addr().expect("SHiP listener bound");
    let http_base = format!("http://{http_addr}");
    let timeout = Duration::from_secs(5);

    // Apply real signed Telos Testnet Golden Real Blocks #458,494,129 -> #458,494,130!
    let out129 = runtime
        .apply_raw_block(raw_129.clone())
        .await
        .expect("apply golden block #458494129 on NodeRuntime");
    assert_eq!(out129.block_num, num_129);
    assert_eq!(out129.actions_executed, 5);

    let out130 = runtime
        .apply_raw_block(raw_130.clone())
        .await
        .expect("apply golden block #458494130 on NodeRuntime");
    assert_eq!(out130.block_num, num_130);

    let head = runtime.head_state().await.unwrap();
    assert_eq!(head.block_num, num_130);
    assert_eq!(head.block_id, id_130);

    // 1. Verify P2P Server serves BOTH real Golden Real Blocks over loopback TCP!
    {
        let mut p2p = P2pClient::connect(
            &p2p_addr.to_string(),
            chain_id,
            timeout,
            DEFAULT_MAX_FRAME_BYTES,
        )
        .await
        .unwrap();
        let hs = p2p
            .handshake(
                chain_id,
                0,
                Checksum256::default(),
                0,
                Checksum256::default(),
                timeout,
            )
            .await
            .unwrap();
        assert_eq!(hs.fork_db_head_num, num_130);
        assert_eq!(hs.fork_db_head_id, id_130);

        p2p.request_sync_blocks(num_129, num_130, timeout)
            .await
            .unwrap();
        match recv_past_sync_notices(&mut p2p, timeout).await.unwrap() {
            NetMessage::SignedBlock(b) => assert_eq!(b.block_id().unwrap(), id_129),
            other => panic!("expected P2P SignedBlock #458494129, got {other:?}"),
        }
        match p2p.recv_message(timeout).await.unwrap() {
            NetMessage::SignedBlock(b) => assert_eq!(b.block_id().unwrap(), id_130),
            other => panic!("expected P2P SignedBlock #458494130, got {other:?}"),
        }
    }

    // 2. Verify SHiP v1 Server streams real Golden Real Blocks + traces + LIFO deltas + finality_data!
    {
        let (mut ws, abi_text) = RawWsClient::connect_and_handshake(ship_addr, timeout).await;
        assert!(abi_text.contains("get_blocks_result_v1"));

        ws.send_ship_request(&ShipRequest::GetStatusV1).await;
        match ws.recv_ship_result(timeout).await.unwrap() {
            ShipResult::GetStatusV1(st) => {
                assert_eq!(st.base.chain_id, chain_id);
                assert_eq!(st.base.head.block_num, num_130);
                assert_eq!(st.base.trace_begin_block, num_129);
                assert_eq!(st.base.trace_end_block, num_130 + 1);
                assert_eq!(st.base.chain_state_begin_block, num_129);
                assert_eq!(st.base.chain_state_end_block, num_130 + 1);
                assert_eq!(st.finality_data_begin_block, num_129);
                assert_eq!(st.finality_data_end_block, num_130 + 1);
            }
            other => panic!("expected GetStatusV1 from NodeRuntime, got {other:?}"),
        }

        ws.send_ship_request(&ShipRequest::GetBlocksV1(GetBlocksRequestV1 {
            base: GetBlocksRequestV0 {
                start_block_num: num_129,
                end_block_num: num_130 + 1,
                max_messages_in_flight: 1,
                have_positions: Vec::new(),
                irreversible_only: false,
                fetch_block: true,
                fetch_traces: true,
                fetch_deltas: true,
            },
            fetch_finality_data: true,
        }))
        .await;

        // Block #458,494,129: must carry real signed block, non-empty traces, non-empty LIFO deltas, and finality_data!
        match ws.recv_ship_result(timeout).await.unwrap() {
            ShipResult::GetBlocksV1(r1) => {
                assert_eq!(r1.base.this_block.unwrap().block_num, num_129);
                assert_eq!(r1.base.this_block.unwrap().block_id, id_129);
                assert_eq!(r1.base.block.as_deref(), Some(raw_129.as_slice()));
                assert!(
                    !r1.base.traces.as_ref().expect("traces present").is_empty(),
                    "block #458494129 SHiP traces must be non-empty"
                );
                assert_ship_traces_carry_spring_partials(
                    r1.base.traces.as_deref().expect("traces present"),
                    &raw_129,
                );
                assert!(
                    !r1.base.deltas.as_ref().expect("deltas present").is_empty(),
                    "block #458494129 SHiP LIFO deltas must be non-empty"
                );
                assert!(
                    !r1.finality_data
                        .as_ref()
                        .expect("finality_data present")
                        .is_empty(),
                    "block #458494129 Savanna finality_data must be non-empty"
                );
            }
            other => panic!("expected GetBlocksV1 #458494129, got {other:?}"),
        }

        // Strict backpressure check before ACK!
        assert_eq!(
            ws.recv_ship_result(Duration::from_millis(120))
                .await
                .unwrap_err(),
            "timeout"
        );
        ws.send_ship_request(&ShipRequest::GetBlocksAckV0 { num_messages: 1 })
            .await;

        match ws.recv_ship_result(timeout).await.unwrap() {
            ShipResult::GetBlocksV1(r2) => {
                assert_eq!(r2.base.this_block.unwrap().block_num, num_130);
                assert_eq!(r2.base.this_block.unwrap().block_id, id_130);
                assert_eq!(r2.base.block.as_deref(), Some(raw_130.as_slice()));
                assert!(r2.finality_data.is_some());
            }
            other => panic!("expected GetBlocksV1 #458494130, got {other:?}"),
        }
    }

    // 3. Verify live HTTP/1.1 Chain API on the running `NodeRuntime`!
    let http_client = reqwest::Client::builder().timeout(timeout).build().unwrap();
    {
        let info: Value = http_client
            .get(format!("{http_base}/v1/chain/get_info"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(info["chain_id"], TELOS_TESTNET_CHAIN_ID_HEX);
        assert_eq!(info["head_block_num"], num_130);
        assert_eq!(info["head_block_id"], id_130.to_string());

        let bal: Value = http_client
            .post(format!("{http_base}/v1/chain/get_currency_balance"))
            .json(&json!({
                "code": "eosio.token",
                "account": "bp.alcor",
                "symbol": "TLOS"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(bal, json!(["14370.0871 TLOS"]));

        let rows: Value = http_client
            .post(format!("{http_base}/v1/chain/get_table_rows"))
            .json(&json!({
                "code": "eosio.token",
                "scope": "eosio.bpay",
                "table": "accounts",
                "json": true,
                "limit": 10
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(rows["rows"][0]["balance"], "33001975.6532 TLOS");

        // Security invariant: `POST /v1/producer/create_snapshot` MUST stay `403 Forbidden`
        // when `enable_admin_snapshot_api == false`, even when `snapshot_dir` is configured!
        let admin_snap = http_client
            .post(format!("{http_base}/v1/producer/create_snapshot"))
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(
            admin_snap.status(),
            403,
            "create_snapshot MUST return 403 when enable_admin_snapshot_api == false despite snapshot_dir"
        );
        let admin_snap_json: Value = admin_snap.json().await.unwrap();
        assert_eq!(admin_snap_json["code"], 403);
    }

    // 4. Atomic v8 Snapshot Export -> MUST be 0-diff byte-exact vs independent `Mem + Wasmi` oracle!
    let exported = runtime
        .export_snapshot_now(None)
        .await
        .expect("export post-block-#458494130 v8 snapshot");
    assert_eq!(exported.block_num, num_130);
    assert_eq!(exported.block_id, id_130);
    assert!(exported.path.exists());

    // 5. Run live `antelope_node::shadow::run_shadow` (`Mem + Wasmi`) following `NodeRuntime`'s
    //    live loopback P2P server and cross-checking against `NodeRuntime`'s live HTTP API!
    let shadow_snap_path = tmp.path().join("shadow_post_458494130.bin");
    let shadow_report_path = tmp.path().join("shadow_report.json");
    let shadow_cfg = ShadowConfig {
        spec: telos_testnet_spec(),
        chain_id,
        allow_chain_id_override: false,
        snapshot: snap_gz.to_string_lossy().into_owned(),
        snapshot_sha256: None,
        allow_insecure_http: false,
        backend: ReplayBackendKind::Mem,
        redb_path: None,
        mdbx_path: None,
        temp_dir: Some(tmp.path().to_path_buf()),
        engine: ExecutionTier::Wasmi,
        p2p_peer: p2p_addr.to_string(),
        reference_rpc: http_base.clone(),
        max_blocks: Some(2),
        end_block: Some(num_130),
        check_every_n_blocks: 1,
        check_accounts: vec!["bp.alcor".to_owned(), "eosio.bpay".to_owned()],
        check_currency_code: "eosio.token".to_owned(),
        check_currency_symbol: Some("TLOS".to_owned()),
        check_tables: vec![
            ShadowTableCheck {
                code: "eosio.token".to_owned(),
                scope: "eosio.bpay".to_owned(),
                table: "accounts".to_owned(),
                limit: 10,
            },
            ShadowTableCheck {
                code: "eosio.token".to_owned(),
                scope: "bp.alcor".to_owned(),
                table: "accounts".to_owned(),
                limit: 10,
            },
        ],
        require_tip_state_match: true,
        export_snapshot: Some(shadow_snap_path.clone()),
        json_report: Some(shadow_report_path.clone()),
        timeout,
        max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
        sync_batch_size: 100,
        max_rpc_response_bytes: None,
        contracts_console: false,
    };
    let shadow_report = run_shadow(shadow_cfg)
        .await
        .expect("shadow follower against NodeRuntime P2P + HTTP must succeed");
    assert_eq!(shadow_report.blocks_applied, 2);
    assert_eq!(shadow_report.head_block_num, num_130);
    assert_eq!(shadow_report.head_block_id, id_130.to_string());
    assert!(shadow_report.at_live_tip);
    assert!(shadow_report.block_checks >= 1);
    assert!(shadow_report.account_checks >= 2);
    assert!(shadow_report.currency_balance_checks >= 2);
    assert!(shadow_report.table_rows_checks >= 2);
    assert!(
        shadow_report.divergences.is_empty(),
        "live shadow against NodeRuntime MUST have 0 divergences: {:#?}",
        shadow_report.divergences
    );
    assert!(shadow_snap_path.exists());
    assert!(shadow_report_path.exists());

    // 6. Adversarial negative proof: tampering ANY local block/balance/table value MUST be
    //    caught as a `Some(ShadowMismatch)` by the shadow cross-checkers (not silently ignored!).
    let bad_blk_mismatch = cross_check_block_against_rpc(
        &http_client,
        &http_base,
        num_130,
        Checksum256::from_bytes([0xAA; 32]),
        Checksum256::default(),
        Checksum256::default(),
        1024 * 1024,
    )
    .await
    .unwrap();
    assert!(
        bad_blk_mismatch.is_some(),
        "tampered block ID MUST be detected by cross_check_block_against_rpc!"
    );

    let bad_bal_mismatch = cross_check_currency_balance_against_rpc(
        &http_client,
        &http_base,
        num_130,
        "eosio.token",
        "bp.alcor",
        Some("TLOS"),
        &["999999.0000 TLOS".to_owned()],
        1024 * 1024,
    )
    .await
    .unwrap();
    assert!(
        bad_bal_mismatch.is_some(),
        "tampered currency balance MUST be detected by cross_check_currency_balance_against_rpc!"
    );

    let bad_tbl_mismatch = cross_check_table_rows_against_rpc(
        &http_client,
        &http_base,
        num_130,
        &ShadowTableCheck {
            code: "eosio.token".to_owned(),
            scope: "bp.alcor".to_owned(),
            table: "accounts".to_owned(),
            limit: 10,
        },
        &["deadbeef".to_owned()],
        1024 * 1024,
    )
    .await
    .unwrap();
    assert!(
        bad_tbl_mismatch.is_some(),
        "tampered table row hex MUST be detected by cross_check_table_rows_against_rpc!"
    );

    // 7. Cross-verify BOTH exported v8 snapshots:
    //    `NodeRuntime (Mdbx + Winch)` == `Shadow (Mem + Wasmi)` == `Independent Oracle (Mem + Wasmi)`!
    let diff_vs_shadow = compare_snapshots(
        SnapshotSource::Path(&exported.path),
        SnapshotSource::Path(&shadow_snap_path),
        CompareOptions::default(),
    )
    .unwrap();
    assert!(
        diff_vs_shadow.is_equivalent(),
        "NodeRuntime (Mdbx+Winch) vs Shadow (Mem+Wasmi) snapshot diff: {diff_vs_shadow:#?}"
    );
    assert_eq!(
        shadow_report.exported_snapshot_sha256.as_deref(),
        Some(exported.uncompressed_sha256.to_string().as_str()),
        "NodeRuntime (Mdbx+Winch) and Shadow (Mem+Wasmi) v8 snapshot SHA-256 MUST match!"
    );

    // Build independent reference oracle (`MemBackend + ExecutionTier::Wasmi`).
    let mut ref_state = ChainState::new_in_memory(ReversibleLimits::default());
    ref_state
        .load_from_v8_snapshot(SnapshotInput::Path(&snap_gz))
        .unwrap();
    let mut ref_ctrl = SavannaChainController::from_chain_state_with_tier(
        telos_testnet_spec(),
        ref_state,
        ExecutionTier::Wasmi,
    )
    .unwrap();
    ref_ctrl.apply_block_detailed(&raw_129).unwrap();
    ref_ctrl.apply_block_detailed(&raw_130).unwrap();
    let block_state_bytes = ref_ctrl.encode_v8_block_state_bytes().unwrap();
    ref_ctrl
        .state_mut()
        .set_block_state_raw(block_state_bytes)
        .unwrap();
    let mut ref_snap_bytes = Vec::new();
    let ref_exp = ref_ctrl
        .state()
        .export_to_v8_snapshot_writer(&mut ref_snap_bytes)
        .unwrap();

    let diff = compare_snapshots(
        SnapshotSource::Bytes(&ref_snap_bytes),
        SnapshotSource::Path(&exported.path),
        CompareOptions::default(),
    )
    .unwrap();
    assert!(
        diff.is_equivalent(),
        "NodeRuntime exported v8 snapshot differed from Mem+Wasmi oracle: {diff:#?}"
    );
    assert_eq!(
        exported.uncompressed_sha256, ref_exp.uncompressed_sha256,
        "NodeRuntime (Mdbx+Winch) exported snapshot SHA-256 MUST equal independent Mem+Wasmi oracle!"
    );

    runtime.shutdown();
    runtime.wait_stopped().await.unwrap();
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
