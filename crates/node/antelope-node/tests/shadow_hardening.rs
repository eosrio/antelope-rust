//! End-to-end integration tests for `antelope-node shadow` hardening (Wave B — Issues #2, #3, #4, #12b):
//!
//! 1. Decoupled P2P keepalive transport: prompt `time_message` and `handshake_message` replies
//!    during a slow/retrying HTTP reference-RPC probe, plus transient HTTP 503 recovery.
//! 2. Non-fatal reference-API probe failure accounting (`probe_errors` / `skipped_checks`) and
//!    guaranteed atomic JSON report preservation even when `run_shadow` terminates on a fatal error.
//! 3. `onblock` moving-head volatile-field filtering (`eosio::producers` / `eosio::global`) when
//!    `ref_head != local_head` vs strict divergence reporting when `ref_head == local_head` or
//!    any non-volatile field differs.

use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use antelope_chain::{ExecutionTier, SavannaChainController};
use antelope_node::p2p::{
    DEFAULT_MAX_FRAME_BYTES, GoAwayMessage, GoAwayReason, HandshakeMessage, NetMessage, TimeMessage,
};
use antelope_node::replay::ReplayBackendKind;
use antelope_node::shadow::{ShadowConfig, ShadowReport, ShadowTableCheck, run_shadow};
use antelope_primitives::{ChainSpec, Checksum256, FcDecode, Name, SignedBlock as PrimSignedBlock};
use antelope_state::{ChainState, ReversibleLimits, SnapshotInput};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, oneshot};

const TELOS_TESTNET_CHAIN_ID_HEX: &str =
    "1eaa0824707c8c16bd25145493bf062aecddfeb56c736f6ba6397f3195f33c9f";

fn telos_chain_id() -> Checksum256 {
    Checksum256::from_str(TELOS_TESTNET_CHAIN_ID_HEX).unwrap()
}

fn telos_testnet_spec() -> ChainSpec {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
        .join("specs")
        .join("telos-testnet.toml");
    ChainSpec::from_toml_file(&path).expect("load specs/telos-testnet.toml")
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
    let v: Value = serde_json::from_str(&std::fs::read_to_string(&blocks_json).unwrap()).unwrap();
    let raw_129 = hex::decode(v["block_458494129_hex"].as_str().unwrap()).unwrap();
    let raw_130 = hex::decode(v["block_458494130_hex"].as_str().unwrap()).unwrap();
    (snap_gz, raw_129, raw_130)
}

fn block_meta(raw: &[u8]) -> (u32, Checksum256, Checksum256, Checksum256) {
    let sb = PrimSignedBlock::from_fc_bytes(raw).unwrap();
    let hdr = &sb.signed_header.header;
    (
        hdr.block_num(),
        hdr.block_id().unwrap(),
        hdr.transaction_mroot,
        hdr.action_mroot,
    )
}

async fn read_p2p_frame(stream: &mut TcpStream, timeout: Duration) -> NetMessage {
    let mut hdr = [0u8; 4];
    tokio::time::timeout(timeout, stream.read_exact(&mut hdr))
        .await
        .expect("read P2P header timeout")
        .expect("read P2P header");
    let len = u32::from_le_bytes(hdr) as usize;
    let mut payload = vec![0u8; len];
    tokio::time::timeout(timeout, stream.read_exact(&mut payload))
        .await
        .expect("read P2P payload timeout")
        .expect("read P2P payload");
    NetMessage::decode_payload(&payload).expect("decode P2P NetMessage")
}

async fn write_p2p_frame(stream: &mut TcpStream, msg: &NetMessage) {
    let payload = msg.encode_payload().expect("encode P2P NetMessage");
    let len = u32::try_from(payload.len()).unwrap().to_le_bytes();
    stream.write_all(&len).await.unwrap();
    stream.write_all(&payload).await.unwrap();
    stream.flush().await.unwrap();
}

async fn write_p2p_signed_block(stream: &mut TcpStream, raw_block: &[u8]) {
    let len = u32::try_from(1 + raw_block.len()).unwrap().to_le_bytes();
    stream.write_all(&len).await.unwrap();
    stream.write_all(&[7u8]).await.unwrap();
    stream.write_all(raw_block).await.unwrap();
    stream.flush().await.unwrap();
}

async fn read_http_request(stream: &mut TcpStream) -> (String, String) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut tmp).await.unwrap_or(0);
        if n == 0 {
            return (String::new(), String::new());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let content_len = head
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.eq_ignore_ascii_case("content-length") {
                v.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    while buf.len() < header_end + content_len {
        let n = stream.read(&mut tmp).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let path = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("")
        .to_owned();
    let body = String::from_utf8_lossy(&buf[header_end..buf.len().min(header_end + content_len)])
        .into_owned();
    (path, body)
}

async fn write_http_response(stream: &mut TcpStream, status: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.flush().await;
}

fn build_oracle_account_json(
    ctrl: &SavannaChainController<antelope_state::MemBackend>,
    acct: &str,
) -> Value {
    let info = ctrl
        .get_account_info(Name::from_str(acct).unwrap())
        .unwrap()
        .unwrap();
    let perms: Vec<Value> = info
        .permissions
        .iter()
        .map(|p| {
            let keys: Vec<Value> = p
                .required_auth
                .keys
                .iter()
                .map(|k| json!({ "key": "PUB_K1_placeholder", "weight": k.weight }))
                .collect();
            let accounts: Vec<Value> = p
                .required_auth
                .accounts
                .iter()
                .map(|a| {
                    json!({
                        "permission": {
                            "actor": a.permission.actor.to_string(),
                            "permission": a.permission.permission.to_string(),
                        },
                        "weight": a.weight,
                    })
                })
                .collect();
            let waits: Vec<Value> = p
                .required_auth
                .waits
                .iter()
                .map(|w| json!({ "wait_sec": w.wait_sec, "weight": w.weight }))
                .collect();
            json!({
                "perm_name": p.perm_name.to_string(),
                "parent": p.parent.to_string(),
                "required_auth": {
                    "threshold": p.required_auth.threshold,
                    "keys": keys,
                    "accounts": accounts,
                    "waits": waits,
                }
            })
        })
        .collect();
    json!({
        "account_name": acct,
        "privileged": info.privileged,
        "ram_quota": info.ram_quota,
        "ram_usage": info.ram_usage,
        "permissions": perms,
    })
}

fn load_oracle(
    snap_gz: &Path,
    blocks: &[&[u8]],
) -> SavannaChainController<antelope_state::MemBackend> {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    state
        .load_from_v8_snapshot(SnapshotInput::Path(snap_gz))
        .unwrap();
    let mut ctrl = SavannaChainController::from_chain_state_with_tier(
        telos_testnet_spec(),
        state,
        ExecutionTier::Wasmi,
    )
    .unwrap();
    for raw in blocks {
        ctrl.apply_block_with_sink(raw, None).unwrap();
    }
    ctrl
}

#[tokio::test]
async fn shadow_e2e_survives_rehandshake_time_ping_and_transient_rpc_503() {
    let (snap_gz, raw_129, raw_130) = golden_fixture_paths();
    let (num_129, id_129, tx_129, act_129) = block_meta(&raw_129);
    let (num_130, id_130, tx_130, act_130) = block_meta(&raw_130);
    let chain_id = telos_chain_id();

    let oracle_130 = load_oracle(&snap_gz, &[&raw_129, &raw_130]);
    let acct_json = build_oracle_account_json(&oracle_130, "eosio.bpay");
    let balances_130: Vec<String> = oracle_130
        .get_currency_balance(
            Name::from_str("eosio.token").unwrap(),
            Name::from_str("eosio.bpay").unwrap(),
            Some("TLOS"),
        )
        .unwrap()
        .iter()
        .map(|a| a.format_string())
        .collect();

    // Mock reference RPC: delays the 1st `get_account` by 350ms and returns HTTP 503
    // (transient error), then succeeds on the retry!
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let acct_calls = Arc::new(AtomicU64::new(0));
    let acct_calls_srv = Arc::clone(&acct_calls);
    let slow_http_entered = Arc::new(Notify::new());
    let slow_http_entered_srv = Arc::clone(&slow_http_entered);
    let acct_body = acct_json.to_string();
    let bal_body = serde_json::to_string(&balances_130).unwrap();

    let http_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = http_listener.accept().await {
            let (path, body) = read_http_request(&mut s).await;
            match path.as_str() {
                "/v1/chain/get_info" => {
                    let out = json!({
                        "chain_id": chain_id.to_string(),
                        "head_block_num": num_130,
                        "last_irreversible_block_num": num_129 - 1,
                        "server_version_string": "mock-spring"
                    })
                    .to_string();
                    write_http_response(&mut s, "200 OK", &out).await;
                }
                "/v1/chain/get_block" => {
                    let v: Value = serde_json::from_str(&body).unwrap_or_default();
                    let req_num = v["block_num_or_id"].as_str().unwrap_or("");
                    let out = if req_num == num_129.to_string() {
                        json!({
                            "id": id_129.to_string(),
                            "transaction_mroot": tx_129.to_string(),
                            "action_mroot": act_129.to_string()
                        })
                    } else {
                        json!({
                            "id": id_130.to_string(),
                            "transaction_mroot": tx_130.to_string(),
                            "action_mroot": act_130.to_string()
                        })
                    };
                    write_http_response(&mut s, "200 OK", &out.to_string()).await;
                }
                "/v1/chain/get_account" => {
                    let n = acct_calls_srv.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        slow_http_entered_srv.notify_one();
                        tokio::time::sleep(Duration::from_millis(350)).await;
                        write_http_response(
                            &mut s,
                            "503 Service Unavailable",
                            "transient overload",
                        )
                        .await;
                    } else {
                        write_http_response(&mut s, "200 OK", &acct_body).await;
                    }
                }
                "/v1/chain/get_currency_balance" => {
                    write_http_response(&mut s, "200 OK", &bal_body).await;
                }
                _ => {
                    write_http_response(&mut s, "404 Not Found", "{}").await;
                }
            }
        }
    });

    // Mock Spring P2P peer: streams block #129, then while `shadow` is blocked in the 350ms
    // `get_account` HTTP call, sends a `Time` ping + established-session `Handshake` probe and
    // verifies BOTH are answered promptly (<150ms), then delivers block #130.
    let p2p_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p2p_addr = p2p_listener.local_addr().unwrap();
    let raw_129_p2p = raw_129.clone();
    let raw_130_p2p = raw_130.clone();

    let p2p_task = tokio::spawn(async move {
        let (mut sock, _) = p2p_listener.accept().await.unwrap();
        let _ = sock.set_nodelay(true);
        let peer_node_id = Checksum256::from_bytes([0x99; 32]);

        let init = read_p2p_frame(&mut sock, Duration::from_secs(5)).await;
        assert!(matches!(init, NetMessage::Handshake(_)));
        let server_hs = HandshakeMessage::new_full_node(
            chain_id,
            peer_node_id,
            num_129 - 1,
            id_129,
            num_130,
            id_130,
            1,
        );
        write_p2p_frame(&mut sock, &NetMessage::Handshake(Box::new(server_hs))).await;

        // Expect SyncRequest for [num_129..=num_130].
        let req = read_p2p_frame(&mut sock, Duration::from_secs(5)).await;
        assert!(matches!(req, NetMessage::SyncRequest(_)));

        // Deliver block #129 so shadow enters checkpoint checks (and hits the 350ms HTTP stall).
        write_p2p_signed_block(&mut sock, &raw_129_p2p).await;

        // Wait until the slow HTTP `get_account` request is in-flight!
        slow_http_entered.notified().await;

        // Send a `time_message` ping and assert sub-150ms reply despite the 350ms HTTP delay.
        let t0 = Instant::now();
        let ping_xmt = 1_750_000_000_000_000_000_i64;
        write_p2p_frame(
            &mut sock,
            &NetMessage::Time(TimeMessage {
                org: 0,
                rec: 0,
                xmt: ping_xmt,
                dst: 0,
            }),
        )
        .await;
        let reply = read_p2p_frame(&mut sock, Duration::from_secs(2)).await;
        let time_rtt = t0.elapsed();
        match reply {
            NetMessage::Time(tm) => assert_eq!(tm.org, ping_xmt),
            other => panic!("expected Time reply during HTTP stall, got {other:?}"),
        }

        // Send Spring's established-session `handshake_message` heartbeat probe and assert prompt reply.
        let t1 = Instant::now();
        let probe_hs = HandshakeMessage::new_full_node(
            chain_id,
            peer_node_id,
            num_129 - 1,
            id_129,
            num_130,
            id_130,
            2,
        );
        write_p2p_frame(&mut sock, &NetMessage::Handshake(Box::new(probe_hs))).await;
        let hs_reply = read_p2p_frame(&mut sock, Duration::from_secs(2)).await;
        let hs_rtt = t1.elapsed();
        match hs_reply {
            NetMessage::Handshake(hs) => {
                assert!(hs.generation >= 2, "re-handshake must increment generation");
                assert_eq!(
                    hs.fork_db_head_num, num_129,
                    "re-handshake reply must advertise already-applied head #{num_129}"
                );
                assert_eq!(hs.fork_db_head_id, id_129);
            }
            other => panic!("expected Handshake reply during HTTP stall, got {other:?}"),
        }

        // Now deliver block #130 to finish the run cleanly.
        write_p2p_signed_block(&mut sock, &raw_130_p2p).await;
        // Keep socket alive briefly until shadow finishes cleanly.
        tokio::time::sleep(Duration::from_secs(2)).await;
        (time_rtt, hs_rtt)
    });

    let tmp = TempDir::new().unwrap();
    let report_path = tmp.path().join("shadow_ok_report.json");
    let cfg = ShadowConfig {
        spec: telos_testnet_spec(),
        chain_id,
        allow_chain_id_override: false,
        snapshot: snap_gz.to_string_lossy().into_owned(),
        snapshot_sha256: None,
        allow_insecure_http: false,
        backend: ReplayBackendKind::Mem,
        redb_path: None,
        mdbx_path: None,
        engine: ExecutionTier::Wasmi,
        p2p_peer: p2p_addr.to_string(),
        reference_rpc: format!("http://{http_addr}"),
        max_blocks: Some(2),
        end_block: Some(num_130),
        check_every_n_blocks: 1,
        check_accounts: vec!["eosio.bpay".to_owned()],
        check_currency_code: "eosio.token".to_owned(),
        check_currency_symbol: Some("TLOS".to_owned()),
        check_tables: Vec::new(),
        require_tip_state_match: true,
        export_snapshot: None,
        json_report: Some(report_path.clone()),
        timeout: Duration::from_secs(5),
        max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
        sync_batch_size: 100,
        max_rpc_response_bytes: None,
        contracts_console: false,
    };

    let report = run_shadow(cfg)
        .await
        .expect("shadow should recover from transient 503 and answer P2P probes");
    let (time_rtt, hs_rtt) = p2p_task.await.unwrap();
    http_task.abort();

    assert!(
        time_rtt < Duration::from_millis(150),
        "P2P time_message reply blocked behind 350ms HTTP probe: {time_rtt:?}"
    );
    assert!(
        hs_rtt < Duration::from_millis(150),
        "P2P handshake_message reply blocked behind 350ms HTTP probe: {hs_rtt:?}"
    );
    assert!(
        acct_calls.load(Ordering::SeqCst) >= 2,
        "get_account must have been retried after HTTP 503"
    );
    assert_eq!(report.blocks_applied, 2);
    assert_eq!(report.probe_errors, 0);
    assert!(report.divergences.is_empty());
    assert_eq!(report.exit_reason.as_deref(), Some("completed"));
    assert!(report_path.exists());
}

#[tokio::test]
async fn shadow_e2e_records_probe_errors_and_writes_partial_report_on_fatal_error() {
    let (snap_gz, raw_129, raw_130) = golden_fixture_paths();
    let (num_129, id_129, tx_129, act_129) = block_meta(&raw_129);
    let (num_130, id_130, _, _) = block_meta(&raw_130);
    let chain_id = telos_chain_id();

    let oracle_129 = load_oracle(&snap_gz, &[&raw_129]);
    let balances_129: Vec<String> = oracle_129
        .get_currency_balance(
            Name::from_str("eosio.token").unwrap(),
            Name::from_str("eosio.bpay").unwrap(),
            Some("TLOS"),
        )
        .unwrap()
        .iter()
        .map(|a| a.format_string())
        .collect();
    let bal_body = serde_json::to_string(&balances_129).unwrap();

    // Mock RPC: `get_account` fails with HTTP 400 (immediate probe error), while
    // `get_currency_balance` succeeds and notifies P2P peer that shadow survived the probe error!
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let (bal_checked_tx, bal_checked_rx) = oneshot::channel::<()>();
    let mut bal_checked_tx = Some(bal_checked_tx);

    let http_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = http_listener.accept().await {
            let (path, _body) = read_http_request(&mut s).await;
            match path.as_str() {
                "/v1/chain/get_info" => {
                    let out = json!({
                        "chain_id": chain_id.to_string(),
                        "head_block_num": num_130,
                        "last_irreversible_block_num": num_129 - 1,
                        "server_version_string": "mock-spring"
                    })
                    .to_string();
                    write_http_response(&mut s, "200 OK", &out).await;
                }
                "/v1/chain/get_block" => {
                    let out = json!({
                        "id": id_129.to_string(),
                        "transaction_mroot": tx_129.to_string(),
                        "action_mroot": act_129.to_string()
                    })
                    .to_string();
                    write_http_response(&mut s, "200 OK", &out).await;
                }
                "/v1/chain/get_account" => {
                    write_http_response(&mut s, "400 Bad Request", "simulated probe failure").await;
                }
                "/v1/chain/get_currency_balance" => {
                    write_http_response(&mut s, "200 OK", &bal_body).await;
                    if let Some(tx) = bal_checked_tx.take() {
                        let _ = tx.send(());
                    }
                }
                _ => write_http_response(&mut s, "404 Not Found", "{}").await,
            }
        }
    });

    // Mock P2P peer delivers block #129, waits until shadow finishes the checkpoint (proving
    // `get_account` failure did NOT crash shadow), then sends `GoAway(FatalOther)`.
    let p2p_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p2p_addr = p2p_listener.local_addr().unwrap();
    let raw_129_p2p = raw_129.clone();

    let p2p_task = tokio::spawn(async move {
        let (mut sock, _) = p2p_listener.accept().await.unwrap();
        let peer_node_id = Checksum256::from_bytes([0x88; 32]);
        let _ = read_p2p_frame(&mut sock, Duration::from_secs(5)).await;
        let hs = HandshakeMessage::new_full_node(
            chain_id,
            peer_node_id,
            num_129 - 1,
            id_129,
            num_130,
            id_130,
            1,
        );
        write_p2p_frame(&mut sock, &NetMessage::Handshake(Box::new(hs))).await;
        let _ = read_p2p_frame(&mut sock, Duration::from_secs(5)).await; // SyncRequest
        write_p2p_signed_block(&mut sock, &raw_129_p2p).await;

        // Wait until shadow completes `get_currency_balance` AFTER the failed `get_account` probe.
        bal_checked_rx.await.unwrap();

        // Trigger a fatal P2P error and verify the partial JSON report is still written!
        write_p2p_frame(
            &mut sock,
            &NetMessage::GoAway(GoAwayMessage {
                reason: GoAwayReason::FatalOther,
                node_id: peer_node_id,
            }),
        )
        .await;
    });

    let tmp = TempDir::new().unwrap();
    let report_path = tmp.path().join("partial_error_report.json");
    let cfg = ShadowConfig {
        spec: telos_testnet_spec(),
        chain_id,
        allow_chain_id_override: false,
        snapshot: snap_gz.to_string_lossy().into_owned(),
        snapshot_sha256: None,
        allow_insecure_http: false,
        backend: ReplayBackendKind::Mem,
        redb_path: None,
        mdbx_path: None,
        engine: ExecutionTier::Wasmi,
        p2p_peer: p2p_addr.to_string(),
        reference_rpc: format!("http://{http_addr}"),
        max_blocks: Some(2),
        end_block: Some(num_130),
        check_every_n_blocks: 1,
        check_accounts: vec!["eosio.bpay".to_owned()],
        check_currency_code: "eosio.token".to_owned(),
        check_currency_symbol: Some("TLOS".to_owned()),
        check_tables: Vec::new(),
        require_tip_state_match: true,
        export_snapshot: None,
        json_report: Some(report_path.clone()),
        timeout: Duration::from_secs(5),
        max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
        sync_batch_size: 100,
        max_rpc_response_bytes: None,
        contracts_console: false,
    };

    let err = run_shadow(cfg)
        .await
        .expect_err("GoAway(FatalOther) must fail run_shadow");
    assert!(err.to_string().contains("go_away"));
    p2p_task.await.unwrap();
    http_task.abort();

    // CRITICAL (Issue #3): Partial JSON report MUST exist on disk after fatal error exit!
    assert!(
        report_path.exists(),
        "partial JSON report MUST be written on fatal error exit"
    );
    let saved: ShadowReport =
        serde_json::from_str(&std::fs::read_to_string(&report_path).unwrap()).unwrap();
    assert_eq!(saved.blocks_applied, 1);
    assert_eq!(saved.head_block_num, num_129);
    assert_eq!(saved.probe_errors, 1);
    assert_eq!(saved.skipped_checks, 1);
    assert_eq!(saved.currency_balance_checks, 1);
    assert_eq!(saved.probe_error_samples.len(), 1);
    assert_eq!(saved.probe_error_samples[0].check_kind, "get_account");
    assert!(
        saved
            .exit_reason
            .as_deref()
            .unwrap_or("")
            .starts_with("error: "),
        "exit_reason must record the fatal error: {:?}",
        saved.exit_reason
    );
}

#[tokio::test]
async fn shadow_e2e_moving_head_onblock_table_vs_same_head_real_divergence() {
    let (snap_gz, raw_129, _) = golden_fixture_paths();
    let (num_129, id_129, tx_129, act_129) = block_meta(&raw_129);
    let chain_id = telos_chain_id();

    let eosio_name = Name::from_str("eosio").unwrap();
    let global_name = Name::from_str("global").unwrap();

    // Compile a minimal `eosio` ABI containing `global` (with `total_unpaid_blocks` and
    // `last_producer_schedule_update` volatile fields plus `max_ram_size` non-volatile field)
    // and augment the minimal snapshot with the `eosio` ABI + `eosio::global` row.
    let eosio_abi_json = r#"{
        "version": "eosio::abi/1.2",
        "types": [],
        "structs": [
            {
                "name": "eosio_global_state",
                "base": "",
                "fields": [
                    {"name": "max_ram_size", "type": "uint64"},
                    {"name": "total_unpaid_blocks", "type": "uint32"},
                    {"name": "last_producer_schedule_update", "type": "uint32"}
                ]
            }
        ],
        "actions": [],
        "tables": [
            {
                "name": "global",
                "index_type": "i64",
                "key_names": [],
                "key_types": [],
                "type": "eosio_global_state"
            }
        ],
        "ricardian_clauses": [],
        "variants": []
    }"#;
    let abi_bin = rs_abieos::Abieos::new()
        .abi_json_to_bin(eosio_abi_json)
        .expect("compile eosio test ABI");
    let mut handle = rs_abieos::AbiHandle::from_bin(&abi_bin).unwrap();
    let local_row_bin = handle
        .json_to_bin(
            "eosio_global_state",
            r#"{"max_ram_size":68719476736,"total_unpaid_blocks":1000,"last_producer_schedule_update":500}"#,
        )
        .unwrap();
    let volatile_ref_hex = hex::encode(
        handle
            .json_to_bin(
                "eosio_global_state",
                r#"{"max_ram_size":68719476736,"total_unpaid_blocks":1007,"last_producer_schedule_update":507}"#,
            )
            .unwrap(),
    );
    let real_diff_ref_hex = hex::encode(
        handle
            .json_to_bin(
                "eosio_global_state",
                r#"{"max_ram_size":123456789,"total_unpaid_blocks":1007,"last_producer_schedule_update":507}"#,
            )
            .unwrap(),
    );

    let snap_tmp = TempDir::new().unwrap();
    let augmented_snap = snap_tmp.path().join("augmented_eosio_global.bin");
    {
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        state
            .load_from_v8_snapshot(SnapshotInput::Path(&snap_gz))
            .unwrap();
        let mut eosio_acct = state
            .get_account(Name::from_str("eosio.bpay").unwrap().as_u64())
            .unwrap()
            .expect("minimal snapshot must contain eosio.bpay");
        eosio_acct.name = eosio_name.as_u64();
        eosio_acct.abi = abi_bin;
        state.put_account(&eosio_acct).unwrap();
        state
            .kv_store(
                eosio_name.as_u64(),
                eosio_name.as_u64(),
                global_name.as_u64(),
                eosio_name.as_u64(),
                0,
                &local_row_bin,
            )
            .unwrap();
        state.export_to_v8_snapshot_file(&augmented_snap).unwrap();
    }

    let run_case = |ref_head_num: u32, ref_row_hex: String| {
        let augmented_snap = augmented_snap.clone();
        let raw_129 = raw_129.clone();
        async move {
            let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let http_addr = http_listener.local_addr().unwrap();
            let http_task = tokio::spawn(async move {
                while let Ok((mut s, _)) = http_listener.accept().await {
                    let (path, _) = read_http_request(&mut s).await;
                    match path.as_str() {
                        "/v1/chain/get_info" => {
                            let out = json!({
                                "chain_id": chain_id.to_string(),
                                "head_block_num": ref_head_num,
                                "last_irreversible_block_num": num_129 - 1,
                                "server_version_string": "mock-spring"
                            })
                            .to_string();
                            write_http_response(&mut s, "200 OK", &out).await;
                        }
                        "/v1/chain/get_block" => {
                            let out = json!({
                                "id": id_129.to_string(),
                                "transaction_mroot": tx_129.to_string(),
                                "action_mroot": act_129.to_string()
                            })
                            .to_string();
                            write_http_response(&mut s, "200 OK", &out).await;
                        }
                        "/v1/chain/get_table_rows" => {
                            let out = json!({
                                "rows": [&ref_row_hex],
                                "more": false,
                                "next_key": ""
                            })
                            .to_string();
                            write_http_response(&mut s, "200 OK", &out).await;
                        }
                        _ => write_http_response(&mut s, "404 Not Found", "{}").await,
                    }
                }
            });

            let p2p_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let p2p_addr = p2p_listener.local_addr().unwrap();
            let raw_129_p2p = raw_129.clone();
            let p2p_task = tokio::spawn(async move {
                let (mut sock, _) = p2p_listener.accept().await.unwrap();
                let _ = read_p2p_frame(&mut sock, Duration::from_secs(5)).await;
                let hs = HandshakeMessage::new_full_node(
                    chain_id,
                    Checksum256::from_bytes([0x77; 32]),
                    num_129 - 1,
                    id_129,
                    num_129,
                    id_129,
                    1,
                );
                write_p2p_frame(&mut sock, &NetMessage::Handshake(Box::new(hs))).await;
                let _ = read_p2p_frame(&mut sock, Duration::from_secs(5)).await; // SyncRequest
                write_p2p_signed_block(&mut sock, &raw_129_p2p).await;
                tokio::time::sleep(Duration::from_secs(2)).await;
            });

            let tmp = TempDir::new().unwrap();
            let report_path = tmp.path().join("moving_head_report.json");
            let cfg = ShadowConfig {
                spec: telos_testnet_spec(),
                chain_id,
                allow_chain_id_override: false,
                snapshot: augmented_snap.to_string_lossy().into_owned(),
                snapshot_sha256: None,
                allow_insecure_http: false,
                backend: ReplayBackendKind::Mem,
                redb_path: None,
                mdbx_path: None,
                engine: ExecutionTier::Wasmi,
                p2p_peer: p2p_addr.to_string(),
                reference_rpc: format!("http://{http_addr}"),
                max_blocks: Some(1),
                end_block: Some(num_129),
                check_every_n_blocks: 1,
                check_accounts: Vec::new(),
                check_currency_code: "eosio.token".to_owned(),
                check_currency_symbol: None,
                check_tables: vec![ShadowTableCheck {
                    code: "eosio".to_owned(),
                    scope: "eosio".to_owned(),
                    table: "global".to_owned(),
                    limit: 1,
                }],
                require_tip_state_match: true,
                export_snapshot: None,
                json_report: Some(report_path.clone()),
                timeout: Duration::from_secs(5),
                max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
                sync_batch_size: 100,
                max_rpc_response_bytes: None,
                contracts_console: false,
            };

            let res = run_shadow(cfg).await;
            p2p_task.abort();
            http_task.abort();
            let saved: ShadowReport =
                serde_json::from_str(&std::fs::read_to_string(&report_path).unwrap()).unwrap();
            (res, saved)
        }
    };

    // Case A: Moving head (`ref_head = num_129 + 12`) + only `total_unpaid_blocks` changed ->
    // ZERO divergences, recorded transparently as `moving_head_skips == 1`.
    let (res_a, saved_a) = run_case(num_129 + 12, volatile_ref_hex.clone()).await;
    assert!(
        res_a.is_ok(),
        "moving-head volatile-only diff must pass: {res_a:?}"
    );
    assert_eq!(saved_a.moving_head_skips, 1);
    assert!(saved_a.divergences.is_empty());

    // Case B: Exact same head (`ref_head == num_129`) + same `total_unpaid_blocks` diff ->
    // MUST report a real divergence!
    let (res_b, saved_b) = run_case(num_129, volatile_ref_hex).await;
    assert!(
        res_b.is_err(),
        "same-head diff MUST fail as a real divergence"
    );
    assert_eq!(saved_b.moving_head_skips, 0);
    assert_eq!(saved_b.divergences.len(), 1);
    assert_eq!(saved_b.exit_reason.as_deref(), Some("diverged"));

    // Case C: Moving head (`ref_head = num_129 + 12`) + non-volatile `max_ram_size` tampered ->
    // MUST report a real divergence!
    let (res_c, saved_c) = run_case(num_129 + 12, real_diff_ref_hex).await;
    assert!(
        res_c.is_err(),
        "non-volatile diff on moving head MUST fail as a real divergence"
    );
    assert_eq!(saved_c.moving_head_skips, 0);
    assert_eq!(saved_c.divergences.len(), 1);
    assert_eq!(saved_c.exit_reason.as_deref(), Some("diverged"));
}
