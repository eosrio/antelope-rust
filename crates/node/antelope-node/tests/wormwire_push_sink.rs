//! Integration tests for native WormWire v1 (`"WW"` `0x57 0x57`) binary TCP client
//! and non-blocking async [`WormDbPushWorker`].

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use antelope_node::wormwire::{
    CMD_AUTH, CMD_DEL, CMD_EXEC, CMD_GET, CMD_PUB, CMD_SAVE, CMD_SET, CMD_STATUS,
    EXEC_EVENT_KIND_BLOCK_APPLIED, EXEC_EVENT_KIND_BLOCK_REVERTED, EXEC_EVENT_KIND_GAP,
    EXEC_EVENT_KIND_LIB_ADVANCED, EXEC_FLAG_IRREVERSIBLE, EXEC_FLAG_WORM, MAX_PERSISTED_GAPS,
    MAX_WORMWIRE_FRAME_BYTES, RESP_ERR, RESP_EVENT, RESP_NULL, RESP_OK, RESP_VALUE, SET_FLAG_NONE,
    SET_FLAG_WORM, WORMWIRE_MAGIC, WormDbActionRecord, WormDbGapMarker, WormDbGapPolicy,
    WormDbGapReason, WormDbHeadWatermark, WormDbLibWatermark, WormDbMutationRecord,
    WormDbOverflowPolicy, WormDbPubNotification, WormDbPushConfig, WormDbPushEvent, WormDbPushMode,
    WormDbPushWorker, WormDbUndoRecord, WormWireClient, WormWireClientOptions, WormWireError,
    WormWireResponse, control_event_byte_limit, decode_action_record_binary,
    decode_exec_block_applied, decode_exec_block_reverted, decode_exec_lib_advanced,
    decode_undo_record, encode_undo_record, is_contract_table_slot,
};
use antelope_primitives::Checksum256;
use antelope_state::{
    BlockWriteSet, ChainbaseTable, StorageSlot, TableMutation, encode_primary_row_key,
    encode_table_key, encode_u64_key,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;
use tokio::task::JoinHandle;

// ============================================================================
// Loopback Mock WormWire v1 Server
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct StoredEntry {
    value: Vec<u8>,
    flags: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordedExec {
    procedure: String,
    args: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordedPub {
    channel: Vec<u8>,
    message: Vec<u8>,
}

#[derive(Debug, Default)]
struct MockWormState {
    connections_accepted: usize,
    magic_verified_count: usize,
    auth_success_count: usize,
    auth_failure_count: usize,
    save_count: usize,
    kv: HashMap<Vec<u8>, StoredEntry>,
    get_history: Vec<Vec<u8>>,
    /// Set once the `drop_after_set_key_containing` connection drop happened.
    dropped_once: bool,
    /// `SET`s matching `drop_after_set_key_containing` seen so far.
    drop_set_matches: usize,
    set_history: Vec<(Vec<u8>, Vec<u8>, u8)>,
    del_history: Vec<Vec<u8>>,
    pub_history: Vec<RecordedPub>,
    exec_history: Vec<RecordedExec>,
}

#[derive(Clone)]
struct MockServerConfig {
    required_auth_token: Option<Vec<u8>>,
    auth_opcode: u8,
    enforce_worm_immutability: bool,
    status_payload: Vec<u8>,
    /// `SET` of a key containing this byte string answers `ERR` (a server-side row rejection).
    reject_set_key_containing: Option<Vec<u8>>,
    /// The first `SET` of a key containing this byte string (after `drop_after_set_skip` of
    /// them) is applied, then the connection is
    /// closed without a response (a transport failure in the middle of a pipelined burst).
    drop_after_set_key_containing: Option<Vec<u8>>,
    /// `GET` of a key containing this byte string answers `ERR`.
    reject_get_key_containing: Option<Vec<u8>>,
    /// Matching `GET`s answered normally before `reject_get_key_containing` applies.
    reject_get_skip: usize,
    /// Matching `SET`s applied normally before `drop_after_set_key_containing` drops.
    drop_after_set_skip: usize,
    /// The first `DEL` of a key containing this byte string is applied, then the connection is
    /// closed without a response (the rest of the pipelined burst is never executed).
    drop_after_del_key_containing: Option<Vec<u8>>,
}

impl Default for MockServerConfig {
    fn default() -> Self {
        Self {
            required_auth_token: None,
            auth_opcode: CMD_AUTH,
            enforce_worm_immutability: true,
            status_payload: b"wormdb-mock-v1:ok".to_vec(),
            reject_set_key_containing: None,
            drop_after_set_key_containing: None,
            reject_get_key_containing: None,
            reject_get_skip: 0,
            drop_after_set_skip: 0,
            drop_after_del_key_containing: None,
        }
    }
}

struct MockWormServer {
    addr: SocketAddr,
    state: Arc<Mutex<MockWormState>>,
    shutdown_tx: broadcast::Sender<()>,
    accept_task: JoinHandle<()>,
}

impl MockWormServer {
    async fn start(cfg: MockServerConfig) -> Self {
        Self::start_on("127.0.0.1:0".parse().unwrap(), cfg, None).await
    }

    async fn start_on(
        bind_addr: SocketAddr,
        cfg: MockServerConfig,
        shared_state: Option<Arc<Mutex<MockWormState>>>,
    ) -> Self {
        let listener = TcpListener::bind(bind_addr)
            .await
            .expect("bind loopback mock WormWire listener");
        let addr = listener.local_addr().expect("mock listener local_addr");
        let state = shared_state.unwrap_or_else(|| Arc::new(Mutex::new(MockWormState::default())));
        let (shutdown_tx, mut shutdown_rx) = broadcast::channel::<()>(16);

        let task_state = Arc::clone(&state);
        let conn_shutdown_tx = shutdown_tx.clone();
        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.recv() => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _peer)) = accepted else { break };
                        let conn_state = Arc::clone(&task_state);
                        let conn_cfg = cfg.clone();
                        let mut conn_stop = conn_shutdown_tx.subscribe();
                        tokio::spawn(async move {
                            tokio::select! {
                                biased;
                                _ = conn_stop.recv() => {}
                                _ = handle_mock_connection(stream, conn_state, conn_cfg) => {}
                            }
                        });
                    }
                }
            }
        });

        Self {
            addr,
            state,
            shutdown_tx,
            accept_task,
        }
    }

    fn endpoint(&self) -> String {
        self.addr.to_string()
    }

    async fn stop(self) {
        let _ = self.shutdown_tx.send(());
        let _ = self.accept_task.await;
    }
}

async fn write_mock_response(
    stream: &mut TcpStream,
    code: u8,
    payload: &[u8],
) -> std::io::Result<()> {
    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.push(code);
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    stream.write_all(&frame).await?;
    stream.flush().await
}

fn read_u32_be(buf: &[u8], pos: &mut usize) -> Option<u32> {
    let end = pos.checked_add(4)?;
    let slice = buf.get(*pos..end)?;
    *pos = end;
    Some(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_lp_bytes(buf: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
    let len = read_u32_be(buf, pos)? as usize;
    let end = pos.checked_add(len)?;
    let slice = buf.get(*pos..end)?;
    *pos = end;
    Some(slice.to_vec())
}

async fn handle_mock_connection(
    mut stream: TcpStream,
    state: Arc<Mutex<MockWormState>>,
    cfg: MockServerConfig,
) {
    {
        let mut guard = state.lock().unwrap();
        guard.connections_accepted += 1;
    }

    // Verify exact 2-byte `"WW"` (`0x57 0x57`) handshake magic immediately on connect.
    let mut magic = [0u8; 2];
    if stream.read_exact(&mut magic).await.is_err() {
        return;
    }
    if magic != WORMWIRE_MAGIC {
        let _ = write_mock_response(&mut stream, RESP_ERR, b"bad magic").await;
        return;
    }
    {
        let mut guard = state.lock().unwrap();
        guard.magic_verified_count += 1;
    }

    let mut authenticated = cfg.required_auth_token.is_none();

    loop {
        let mut hdr = [0u8; 5];
        if stream.read_exact(&mut hdr).await.is_err() {
            break;
        }
        let cmd = hdr[0];
        let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        if len > MAX_WORMWIRE_FRAME_BYTES {
            let _ = write_mock_response(&mut stream, RESP_ERR, b"frame too large").await;
            break;
        }
        let mut payload = vec![0u8; len];
        if len > 0 && stream.read_exact(&mut payload).await.is_err() {
            break;
        }

        if cmd == cfg.auth_opcode {
            let mut pos = 0usize;
            let Some(token) = read_lp_bytes(&payload, &mut pos) else {
                let _ = write_mock_response(&mut stream, RESP_ERR, b"malformed AUTH").await;
                continue;
            };
            if pos != payload.len() {
                let _ = write_mock_response(&mut stream, RESP_ERR, b"trailing AUTH bytes").await;
                continue;
            }
            let ok = match &cfg.required_auth_token {
                Some(expected) => expected.as_slice() == token.as_slice(),
                None => true,
            };
            if ok {
                authenticated = true;
                state.lock().unwrap().auth_success_count += 1;
                if write_mock_response(&mut stream, RESP_OK, b"AUTH_OK")
                    .await
                    .is_err()
                {
                    break;
                }
            } else {
                state.lock().unwrap().auth_failure_count += 1;
                if write_mock_response(&mut stream, RESP_ERR, b"unauthorized")
                    .await
                    .is_err()
                {
                    break;
                }
            }
            continue;
        }

        if !authenticated {
            if write_mock_response(&mut stream, RESP_ERR, b"ERR auth required")
                .await
                .is_err()
            {
                break;
            }
            continue;
        }

        match cmd {
            CMD_GET => {
                let mut pos = 0usize;
                let Some(key) = read_lp_bytes(&payload, &mut pos) else {
                    let _ = write_mock_response(&mut stream, RESP_ERR, b"malformed GET").await;
                    continue;
                };
                if pos != payload.len() {
                    let _ = write_mock_response(&mut stream, RESP_ERR, b"trailing GET bytes").await;
                    continue;
                }
                let (found, matching_gets) = {
                    let mut guard = state.lock().unwrap();
                    guard.get_history.push(key.clone());
                    let matching = cfg.reject_get_key_containing.as_ref().map_or(0, |needle| {
                        guard
                            .get_history
                            .iter()
                            .filter(|k| k.windows(needle.len()).any(|w| w == needle.as_slice()))
                            .count()
                    });
                    (guard.kv.get(&key).cloned(), matching)
                };
                if cfg
                    .reject_get_key_containing
                    .as_ref()
                    .is_some_and(|needle| key.windows(needle.len()).any(|w| w == needle.as_slice()))
                    && matching_gets > cfg.reject_get_skip
                {
                    if write_mock_response(&mut stream, RESP_ERR, b"read refused by policy")
                        .await
                        .is_err()
                    {
                        break;
                    }
                    continue;
                }
                let res = match found {
                    Some(entry) => write_mock_response(&mut stream, RESP_VALUE, &entry.value).await,
                    None => write_mock_response(&mut stream, RESP_NULL, &[]).await,
                };
                if res.is_err() {
                    break;
                }
            }
            CMD_SET => {
                if payload.is_empty() {
                    let _ = write_mock_response(&mut stream, RESP_ERR, b"malformed SET").await;
                    continue;
                }
                let flags = payload[0];
                let mut pos = 1usize;
                let Some(key) = read_lp_bytes(&payload, &mut pos) else {
                    let _ = write_mock_response(&mut stream, RESP_ERR, b"malformed SET key").await;
                    continue;
                };
                let Some(val) = read_lp_bytes(&payload, &mut pos) else {
                    let _ = write_mock_response(&mut stream, RESP_ERR, b"malformed SET val").await;
                    continue;
                };
                if pos != payload.len() {
                    let _ = write_mock_response(&mut stream, RESP_ERR, b"trailing SET bytes").await;
                    continue;
                }
                if cfg
                    .reject_set_key_containing
                    .as_ref()
                    .is_some_and(|needle| key.windows(needle.len()).any(|w| w == needle.as_slice()))
                {
                    if write_mock_response(&mut stream, RESP_ERR, b"rejected by policy")
                        .await
                        .is_err()
                    {
                        break;
                    }
                    continue;
                }
                let mut drop_now = false;
                let immutable_conflict = {
                    let mut guard = state.lock().unwrap();
                    let conflict = cfg.enforce_worm_immutability
                        && guard
                            .kv
                            .get(&key)
                            .is_some_and(|e| (e.flags & SET_FLAG_WORM) != 0);
                    if !conflict {
                        if !guard.dropped_once
                            && cfg
                                .drop_after_set_key_containing
                                .as_ref()
                                .is_some_and(|needle| {
                                    key.windows(needle.len()).any(|w| w == needle.as_slice())
                                })
                        {
                            guard.drop_set_matches += 1;
                            if guard.drop_set_matches > cfg.drop_after_set_skip {
                                guard.dropped_once = true;
                                drop_now = true;
                            }
                        }
                        guard.set_history.push((key.clone(), val.clone(), flags));
                        guard.kv.insert(key, StoredEntry { value: val, flags });
                    }
                    conflict
                };
                if drop_now {
                    break;
                }
                let res = if immutable_conflict {
                    write_mock_response(&mut stream, RESP_ERR, b"WORM key is immutable").await
                } else {
                    write_mock_response(&mut stream, RESP_OK, &[]).await
                };
                if res.is_err() {
                    break;
                }
            }
            CMD_DEL => {
                let mut pos = 0usize;
                let Some(key) = read_lp_bytes(&payload, &mut pos) else {
                    let _ = write_mock_response(&mut stream, RESP_ERR, b"malformed DEL").await;
                    continue;
                };
                if pos != payload.len() {
                    let _ = write_mock_response(&mut stream, RESP_ERR, b"trailing DEL bytes").await;
                    continue;
                }
                let mut drop_now = false;
                let (removed, worm_blocked) = {
                    let mut guard = state.lock().unwrap();
                    if cfg.enforce_worm_immutability
                        && guard
                            .kv
                            .get(&key)
                            .is_some_and(|e| (e.flags & SET_FLAG_WORM) != 0)
                    {
                        (false, true)
                    } else {
                        if !guard.dropped_once
                            && cfg
                                .drop_after_del_key_containing
                                .as_ref()
                                .is_some_and(|needle| {
                                    key.windows(needle.len()).any(|w| w == needle.as_slice())
                                })
                        {
                            guard.dropped_once = true;
                            drop_now = true;
                        }
                        guard.del_history.push(key.clone());
                        (guard.kv.remove(&key).is_some(), false)
                    }
                };
                if drop_now {
                    break;
                }
                let res = if worm_blocked {
                    write_mock_response(&mut stream, RESP_ERR, b"cannot delete WORM key").await
                } else if removed {
                    write_mock_response(&mut stream, RESP_OK, &[]).await
                } else {
                    write_mock_response(&mut stream, RESP_NULL, &[]).await
                };
                if res.is_err() {
                    break;
                }
            }
            CMD_STATUS => {
                if !payload.is_empty() {
                    let _ =
                        write_mock_response(&mut stream, RESP_ERR, b"STATUS expects empty payload")
                            .await;
                    continue;
                }
                if write_mock_response(&mut stream, RESP_VALUE, &cfg.status_payload)
                    .await
                    .is_err()
                {
                    break;
                }
            }
            CMD_PUB => {
                let mut pos = 0usize;
                let Some(channel) = read_lp_bytes(&payload, &mut pos) else {
                    let _ = write_mock_response(&mut stream, RESP_ERR, b"malformed PUB chan").await;
                    continue;
                };
                let Some(message) = read_lp_bytes(&payload, &mut pos) else {
                    let _ = write_mock_response(&mut stream, RESP_ERR, b"malformed PUB msg").await;
                    continue;
                };
                if pos != payload.len() {
                    let _ = write_mock_response(&mut stream, RESP_ERR, b"trailing PUB bytes").await;
                    continue;
                }
                state
                    .lock()
                    .unwrap()
                    .pub_history
                    .push(RecordedPub { channel, message });
                if write_mock_response(&mut stream, RESP_OK, b"1")
                    .await
                    .is_err()
                {
                    break;
                }
            }
            CMD_EXEC => {
                let mut pos = 0usize;
                let Some(proc_bytes) = read_lp_bytes(&payload, &mut pos) else {
                    let _ =
                        write_mock_response(&mut stream, RESP_ERR, b"malformed EXEC proc").await;
                    continue;
                };
                let Ok(procedure) = String::from_utf8(proc_bytes) else {
                    let _ = write_mock_response(&mut stream, RESP_ERR, b"non-UTF8 EXEC proc").await;
                    continue;
                };
                let Some(arg_count) = read_u32_be(&payload, &mut pos) else {
                    let _ =
                        write_mock_response(&mut stream, RESP_ERR, b"malformed EXEC count").await;
                    continue;
                };
                let mut args = Vec::with_capacity(arg_count as usize);
                let mut bad = false;
                for _ in 0..arg_count {
                    let Some(arg) = read_lp_bytes(&payload, &mut pos) else {
                        bad = true;
                        break;
                    };
                    args.push(arg);
                }
                if bad || pos != payload.len() {
                    let _ =
                        write_mock_response(&mut stream, RESP_ERR, b"malformed EXEC args").await;
                    continue;
                }

                let res = match procedure.as_str() {
                    "return_null" => write_mock_response(&mut stream, RESP_NULL, &[]).await,
                    "return_err" => {
                        write_mock_response(&mut stream, RESP_ERR, b"proc failed").await
                    }
                    "return_event" => {
                        write_mock_response(&mut stream, RESP_EVENT, b"evt:payload").await
                    }
                    "echo_count" => {
                        let out = format!("args={}", args.len());
                        write_mock_response(&mut stream, RESP_VALUE, out.as_bytes()).await
                    }
                    _ => {
                        state
                            .lock()
                            .unwrap()
                            .exec_history
                            .push(RecordedExec { procedure, args });
                        write_mock_response(&mut stream, RESP_OK, b"applied").await
                    }
                };
                if res.is_err() {
                    break;
                }
            }
            CMD_SAVE => {
                if !payload.is_empty() {
                    let _ =
                        write_mock_response(&mut stream, RESP_ERR, b"SAVE expects empty payload")
                            .await;
                    continue;
                }
                state.lock().unwrap().save_count += 1;
                if write_mock_response(&mut stream, RESP_OK, b"saved")
                    .await
                    .is_err()
                {
                    break;
                }
            }
            other => {
                let msg = format!("unknown cmd 0x{other:02x}");
                if write_mock_response(&mut stream, RESP_ERR, msg.as_bytes())
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
    }
}

async fn wait_until<F>(timeout: Duration, mut pred: F)
where
    F: FnMut() -> bool,
{
    let start = Instant::now();
    while !pred() {
        assert!(
            start.elapsed() < timeout,
            "timed out after {timeout:?} waiting for condition"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn id_with_byte(b: u8) -> Checksum256 {
    Checksum256::from_bytes([b; 32])
}

fn sample_action(
    global_sequence: u64,
    account: u64,
    receiver: u64,
    name: u64,
) -> WormDbActionRecord {
    WormDbActionRecord {
        global_sequence,
        recv_sequence: global_sequence + 10,
        account,
        receiver,
        name,
        authorization: vec![(0xAAAA, 0xBBBB)],
        data: vec![0xDE, 0xAD, 0xBE, 0xEF],
        return_value: vec![0x42],
        console: format!("log-{global_sequence}"),
        trx_id: id_with_byte((global_sequence & 0xFF) as u8),
    }
}

// ============================================================================
// 1. Exact WormWire v1 Binary Protocol Client Tests
// ============================================================================

#[tokio::test]
async fn wormwire_client_protocol_commands_and_all_response_codes() {
    let server = MockWormServer::start(MockServerConfig {
        required_auth_token: Some(b"test-bearer-token".to_vec()),
        ..MockServerConfig::default()
    })
    .await;

    let mut client = WormWireClient::connect(
        &server.endpoint(),
        Duration::from_secs(2),
        Duration::from_secs(2),
    )
    .await
    .expect("connect");

    assert_eq!(client.auth_opcode(), CMD_AUTH);
    assert_eq!(client.max_frame_bytes(), MAX_WORMWIRE_FRAME_BYTES);
    assert!(!client.is_poisoned());
    assert!(format!("{client:?}").contains("WormWireClient"));

    // Unauthenticated command must return ServerError without poisoning the stream.
    let err = client.status().await.expect_err("must require auth");
    assert!(matches!(err, WormWireError::ServerError(_)));
    assert!(!err.is_transport_error());
    assert!(!client.is_poisoned());

    // Wrong token fails with ServerError, stream stays usable.
    let wrong = client.auth(b"wrong-token").await.expect_err("wrong token");
    assert!(matches!(wrong, WormWireError::ServerError(_)));
    assert!(!client.is_poisoned());

    // Valid AUTH succeeds.
    client.auth(b"test-bearer-token").await.expect("valid auth");

    // STATUS returns VALUE bytes.
    let status = client.status().await.expect("status");
    assert_eq!(status, b"wormdb-mock-v1:ok");

    // GET missing returns None (0x02 NULL).
    assert_eq!(client.get(b"missing:key").await.expect("get missing"), None);

    // SET mutable (flags = 0x00), GET returns Some(VALUE), overwrite succeeds.
    client
        .set(b"mutable:k1", b"v1", false)
        .await
        .expect("set mutable");
    assert_eq!(
        client.get(b"mutable:k1").await.expect("get mutable"),
        Some(b"v1".to_vec())
    );
    client
        .set(b"mutable:k1", b"v2", false)
        .await
        .expect("overwrite mutable");
    assert_eq!(
        client.get(b"mutable:k1").await.expect("get overwritten"),
        Some(b"v2".to_vec())
    );

    // SET with WORM flag (0x01) -> overwrite and delete rejected with ERR.
    client
        .set(b"immutable:k1", b"sealed", true)
        .await
        .expect("set worm");
    let overwrite_err = client
        .set(b"immutable:k1", b"tamper", true)
        .await
        .expect_err("worm overwrite must error");
    assert!(matches!(overwrite_err, WormWireError::ServerError(_)));
    assert_eq!(
        client.get(b"immutable:k1").await.expect("get worm"),
        Some(b"sealed".to_vec())
    );
    assert!(
        client
            .del(b"immutable:k1")
            .await
            .is_err_and(|e| matches!(e, WormWireError::ServerError(_)))
    );

    // DEL existing returns true (OK), DEL missing returns false (NULL).
    assert!(client.del(b"mutable:k1").await.expect("del existing"));
    assert!(!client.del(b"mutable:k1").await.expect("del missing"));

    // PUB writes channel + message.
    let pub_ack = client
        .publish(b"events:chain", b"hello-world")
        .await
        .expect("publish");
    assert_eq!(pub_ack, b"1");

    // EXEC covers OK, VALUE, NULL, EVENT, and ERR response codes!
    let ok_resp = client
        .exec("apply_delta", &[b"a1", b"a2"])
        .await
        .expect("exec ok");
    assert_eq!(ok_resp.code(), RESP_OK);
    assert_eq!(ok_resp, WormWireResponse::Ok(b"applied".to_vec()));

    let val_resp = client
        .exec("echo_count", &[b"x", b"y", b"z"])
        .await
        .expect("exec value");
    assert_eq!(val_resp.code(), RESP_VALUE);
    assert_eq!(val_resp, WormWireResponse::Value(b"args=3".to_vec()));

    let null_resp = client.exec("return_null", &[]).await.expect("exec null");
    assert_eq!(null_resp.code(), RESP_NULL);
    assert_eq!(null_resp, WormWireResponse::Null);

    let evt_resp = client.exec("return_event", &[]).await.expect("exec event");
    assert_eq!(evt_resp.code(), RESP_EVENT);
    assert_eq!(evt_resp, WormWireResponse::Event(b"evt:payload".to_vec()));

    let err_resp = client
        .exec("return_err", &[])
        .await
        .expect_err("exec server error");
    assert!(matches!(err_resp, WormWireError::ServerError(ref m) if m == "proc failed"));

    // Raw send_raw also exposes RESP_ERR directly without converting.
    let raw_err = client.send_raw(0xEE, &[]).await.expect("raw unknown cmd");
    assert_eq!(raw_err.code(), RESP_ERR);
    assert_eq!(raw_err.kind_name(), "ERR");

    // SAVE command succeeds with empty payload.
    client.save().await.expect("save");

    // Verify exact server-observed state & flags.
    {
        let st = server.state.lock().unwrap();
        assert_eq!(st.magic_verified_count, 1);
        assert_eq!(st.auth_failure_count, 1);
        assert_eq!(st.auth_success_count, 1);
        assert_eq!(st.save_count, 1);
        assert_eq!(st.pub_history.len(), 1);
        assert_eq!(st.pub_history[0].channel, b"events:chain");
        assert_eq!(st.pub_history[0].message, b"hello-world");
        assert_eq!(st.exec_history.len(), 1);
        assert_eq!(st.exec_history[0].procedure, "apply_delta");
        assert_eq!(
            st.exec_history[0].args,
            vec![b"a1".to_vec(), b"a2".to_vec()]
        );
        assert_eq!(st.kv[b"immutable:k1".as_slice()].flags, SET_FLAG_WORM);
        assert_eq!(st.set_history[0].2, SET_FLAG_NONE);
    }

    server.stop().await;
}

#[tokio::test]
async fn wormwire_client_custom_auth_opcode_override() {
    let custom_opcode = 0x0D;
    let server = MockWormServer::start(MockServerConfig {
        required_auth_token: Some(b"custom-op-secret".to_vec()),
        auth_opcode: custom_opcode,
        ..MockServerConfig::default()
    })
    .await;

    let mut client = WormWireClient::connect_with_options(
        &server.endpoint(),
        WormWireClientOptions {
            connect_timeout: Duration::from_secs(2),
            io_timeout: Duration::from_secs(2),
            max_frame_bytes: MAX_WORMWIRE_FRAME_BYTES,
            auth_opcode: CMD_AUTH,
        },
    )
    .await
    .expect("connect");

    client.set_auth_opcode(custom_opcode);
    assert_eq!(client.auth_opcode(), custom_opcode);
    client
        .auth(b"custom-op-secret")
        .await
        .expect("custom opcode auth");
    assert_eq!(client.status().await.expect("status"), b"wormdb-mock-v1:ok");

    server.stop().await;
}

#[tokio::test]
async fn wormwire_client_rejects_oversized_frames_and_enforces_timeouts() {
    // 1. Server advertising a 16 MiB + 1 response header must be rejected BEFORE allocation.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hostile_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut magic = [0u8; 2];
        stream.read_exact(&mut magic).await.unwrap();
        assert_eq!(magic, WORMWIRE_MAGIC);
        let mut req_hdr = [0u8; 5];
        stream.read_exact(&mut req_hdr).await.unwrap();
        // Reply with a hostile 16 MiB + 1 payload length header (never sending body).
        let huge_len = (MAX_WORMWIRE_FRAME_BYTES as u32) + 1;
        let mut resp_hdr = [0u8; 5];
        resp_hdr[0] = RESP_VALUE;
        resp_hdr[1..5].copy_from_slice(&huge_len.to_be_bytes());
        stream.write_all(&resp_hdr).await.unwrap();
        stream.flush().await.unwrap();
    });

    let mut client = WormWireClient::connect(
        &addr.to_string(),
        Duration::from_secs(2),
        Duration::from_secs(2),
    )
    .await
    .expect("connect hostile");

    // Outgoing oversized payload rejected cleanly before writing (does NOT poison stream).
    let oversized_out = vec![0u8; MAX_WORMWIRE_FRAME_BYTES + 1];
    let out_err = client
        .send_raw(CMD_GET, &oversized_out)
        .await
        .expect_err("oversized outgoing must fail");
    assert!(matches!(
        out_err,
        WormWireError::FrameTooLarge {
            len,
            max
        } if len == MAX_WORMWIRE_FRAME_BYTES + 1 && max == MAX_WORMWIRE_FRAME_BYTES
    ));
    assert!(!client.is_poisoned());

    // Hostile incoming frame length > 16 MiB rejected immediately & poisons connection.
    let in_err = client
        .status()
        .await
        .expect_err("oversized incoming must fail");
    assert!(matches!(
        in_err,
        WormWireError::FrameTooLarge {
            len,
            max
        } if len == MAX_WORMWIRE_FRAME_BYTES + 1 && max == MAX_WORMWIRE_FRAME_BYTES
    ));
    assert!(in_err.is_transport_error());
    assert!(client.is_poisoned());
    assert!(matches!(
        client.status().await.expect_err("poisoned reuse"),
        WormWireError::Poisoned
    ));
    hostile_task.await.unwrap();

    // 2. Stalled peer triggers io_timeout and poisons connection.
    let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stall_addr = stall_listener.local_addr().unwrap();
    let stall_task = tokio::spawn(async move {
        let (mut stream, _) = stall_listener.accept().await.unwrap();
        let mut magic = [0u8; 2];
        let _ = stream.read_exact(&mut magic).await;
        // Hold socket open without replying.
        tokio::time::sleep(Duration::from_secs(5)).await;
    });

    let mut slow_client = WormWireClient::connect(
        &stall_addr.to_string(),
        Duration::from_secs(2),
        Duration::from_millis(80),
    )
    .await
    .expect("connect stalled");
    let timeout_err = slow_client.status().await.expect_err("must time out");
    assert!(matches!(timeout_err, WormWireError::Timeout(_)));
    assert!(timeout_err.is_transport_error());
    assert!(slow_client.is_poisoned());
    stall_task.abort();

    // 3. Unknown response code rejected and poisons connection.
    let badcode_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let badcode_addr = badcode_listener.local_addr().unwrap();
    let badcode_task = tokio::spawn(async move {
        let (mut stream, _) = badcode_listener.accept().await.unwrap();
        let mut magic = [0u8; 2];
        stream.read_exact(&mut magic).await.unwrap();
        let mut req_hdr = [0u8; 5];
        stream.read_exact(&mut req_hdr).await.unwrap();
        write_mock_response(&mut stream, 0x7F, &[]).await.unwrap();
    });
    let mut bad_client = WormWireClient::connect(
        &badcode_addr.to_string(),
        Duration::from_secs(2),
        Duration::from_secs(2),
    )
    .await
    .expect("connect badcode");
    let code_err = bad_client.status().await.expect_err("unknown code");
    assert!(matches!(code_err, WormWireError::UnknownResponseCode(0x7F)));
    assert!(bad_client.is_poisoned());
    badcode_task.await.unwrap();
}

// ============================================================================
// 2. WormDbPushWorker End-to-End: Kv, Exec, and KvAndExec Modes
// ============================================================================

#[tokio::test]
async fn push_worker_kv_mode_applied_reverted_and_lib_advanced() {
    let server = MockWormServer::start(MockServerConfig {
        required_auth_token: Some(b"kv-secret".to_vec()),
        enforce_worm_immutability: true,
        ..MockServerConfig::default()
    })
    .await;

    let cfg = WormDbPushConfig {
        endpoint: server.endpoint(),
        auth_token: Some("kv-secret".to_owned()),
        key_prefix: "chain:".to_owned(),
        mode: WormDbPushMode::Kv,
        pub_channel: Some("chain:events".to_owned()),
        ..WormDbPushConfig::default()
    };
    cfg.validate().expect("valid config");
    // PRR-079: WORM rows cannot be rolled back, so the flag is refused with reversible KV delivery.
    let worm_reversible = WormDbPushConfig {
        set_worm_flag: true,
        ..cfg.clone()
    };
    assert!(matches!(
        worm_reversible.validate(),
        Err(WormWireError::InvalidConfig(msg)) if msg.contains("irreversible_only")
    ));

    let handle = WormDbPushWorker::spawn(cfg).expect("spawn worker");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;

    // Build real antelope-state mutations via BlockWriteSet / TableMutation conversions.
    let key_upsert = encode_primary_row_key(0x1111, 0x2222, 0x3333, 42).to_vec();
    let key_delete = encode_primary_row_key(0x1111, 0x2222, 0x3333, 99).to_vec();
    let ws = BlockWriteSet {
        block_num: 100,
        block_id: id_with_byte(0xAA),
        mutations: vec![
            TableMutation::Upsert {
                table: ChainbaseTable::KeyValue,
                key: key_upsert.clone(),
                value: b"canonical-row-bytes".to_vec(),
            },
            TableMutation::Delete {
                table: ChainbaseTable::KeyValue,
                key: key_delete.clone(),
            },
        ],
    };
    let mutations = WormDbMutationRecord::from_write_set(&ws);
    let action = sample_action(7001, 0x1111, 0x1111, 0x5555);

    assert!(handle.try_enqueue(WormDbPushEvent::BlockApplied {
        block_num: 100,
        block_id: id_with_byte(0xAA),
        previous_id: id_with_byte(0x99),
        timestamp_us: 1_700_000_000_000_000,
        producer: 0xABCD,
        lib_block_num: 98,
        is_irreversible: false,
        mutations,
        actions: vec![action.clone()],
    }));

    // Fork rollback of block 100 -> head returns to 99.
    assert!(handle.try_enqueue(WormDbPushEvent::BlockReverted {
        block_num: 100,
        block_id: id_with_byte(0xAA),
        new_head_block_num: 99,
        new_head_block_id: id_with_byte(0x99),
        restore: Vec::new(),
    }));

    // LIB advances to 101 with a state commitment (`meta:head` and `meta:lib` stay mutable
    // `SET_FLAG_NONE`).
    assert!(handle.try_enqueue(WormDbPushEvent::IrreversibleAdvanced {
        lib_block_num: 99,
        lib_block_id: id_with_byte(0x99),
        state_commitment: Some(id_with_byte(0xCC)),
    }));
    assert!(handle.try_enqueue(WormDbPushEvent::IrreversibleAdvanced {
        lib_block_num: 101,
        lib_block_id: id_with_byte(0xBB),
        state_commitment: Some(id_with_byte(0xDD)),
    }));

    wait_until(Duration::from_secs(2), || {
        let s = stats.snapshot();
        s.blocks_pushed == 1 && s.reverts_pushed == 1 && s.last_pushed_block == 101
    })
    .await;

    let snap = handle.stats_snapshot();
    assert_eq!(snap.blocks_pushed, 1);
    assert_eq!(snap.mutations_pushed, 2);
    assert_eq!(snap.actions_pushed, 1);
    assert_eq!(snap.reverts_pushed, 1);
    assert_eq!(snap.events_dropped, 0);
    assert_eq!(snap.last_error_count, 0);
    assert!(snap.commands_sent >= 9);

    handle.shutdown().await;

    // Verify exact WormDB KV keys, values, flags, watermarks, and PUB notifications.
    {
        let st = server.state.lock().unwrap();
        let table_id = StorageSlot::KeyValue as u8;
        let expected_row_key = format!("chain:row:{table_id}:{}", hex::encode(&key_upsert));
        let expected_del_key = format!("chain:row:{table_id}:{}", hex::encode(&key_delete));
        let expected_act_key = "chain:action:100:7001";

        let (_, row_value, row_flags) = st
            .set_history
            .iter()
            .find(|(k, _, _)| k.as_slice() == expected_row_key.as_bytes())
            .expect("upserted row key written");
        assert_eq!(row_value, b"canonical-row-bytes");
        assert_eq!(*row_flags, SET_FLAG_NONE);
        assert!(
            st.del_history
                .contains(&expected_del_key.clone().into_bytes())
        );

        let (_, act_value, act_flags) = st
            .set_history
            .iter()
            .find(|(k, _, _)| k.as_slice() == expected_act_key.as_bytes())
            .expect("action key written");
        assert_eq!(*act_flags, SET_FLAG_NONE);
        assert_eq!(
            decode_action_record_binary(act_value).expect("decode action"),
            action
        );

        // PRR-079: reverting block 100 rolled it back. Neither row existed before it, so both
        // are deleted; its action record and its undo record are gone too.
        assert!(!st.kv.contains_key(expected_row_key.as_bytes()));
        assert!(!st.kv.contains_key(expected_del_key.as_bytes()));
        assert!(!st.kv.contains_key(expected_act_key.as_bytes()));
        assert!(!st.kv.contains_key(b"chain:undo:100".as_slice()));

        let head_entry = st
            .kv
            .get(b"chain:meta:head".as_slice())
            .expect("meta:head present");
        assert_eq!(head_entry.flags, SET_FLAG_NONE);
        let head_meta: WormDbHeadWatermark = serde_json::from_slice(&head_entry.value).unwrap();
        assert_eq!(head_meta.block_num, 99);
        assert_eq!(head_meta.block_id, id_with_byte(0x99));
        assert_eq!(head_meta.reverted_block_num, Some(100));

        let lib_entry = st
            .kv
            .get(b"chain:meta:lib".as_slice())
            .expect("meta:lib present");
        assert_eq!(lib_entry.flags, SET_FLAG_NONE);
        let lib_meta: WormDbLibWatermark = serde_json::from_slice(&lib_entry.value).unwrap();
        assert_eq!(lib_meta.lib_block_num, 101);
        assert_eq!(lib_meta.lib_block_id, id_with_byte(0xBB));
        assert_eq!(lib_meta.state_commitment, Some(id_with_byte(0xDD)));

        // Verify all 4 PUB notifications (`block_applied`, `block_reverted`, `lib_advanced` x2).
        assert_eq!(st.pub_history.len(), 4);
        assert!(st.pub_history.iter().all(|p| p.channel == b"chain:events"));
        let n0: WormDbPubNotification = serde_json::from_slice(&st.pub_history[0].message).unwrap();
        let n1: WormDbPubNotification = serde_json::from_slice(&st.pub_history[1].message).unwrap();
        let n2: WormDbPubNotification = serde_json::from_slice(&st.pub_history[2].message).unwrap();
        assert!(matches!(
            n0,
            WormDbPubNotification::BlockApplied {
                block_num: 100,
                mutations: 2,
                actions: 1,
                ..
            }
        ));
        assert!(matches!(
            n1,
            WormDbPubNotification::BlockReverted {
                block_num: 100,
                new_head_block_num: 99,
                ..
            }
        ));
        assert!(matches!(
            n2,
            WormDbPubNotification::LibAdvanced {
                lib_block_num: 99,
                ..
            }
        ));
    }

    server.stop().await;
}

#[tokio::test]
async fn push_worker_exec_and_kv_and_exec_modes() {
    // --- Mode A: Pure Exec ---
    let server = MockWormServer::start(MockServerConfig::default()).await;
    let cfg = WormDbPushConfig {
        endpoint: server.endpoint(),
        set_worm_flag: true,
        mode: WormDbPushMode::Exec {
            procedure: "antelope_apply_v1".to_owned(),
        },
        ..WormDbPushConfig::default()
    };
    let handle = WormDbPushWorker::spawn(cfg).expect("spawn exec worker");
    let stats = handle.stats();

    let mutation = WormDbMutationRecord::upsert(
        StorageSlot::KeyValue as u8,
        encode_primary_row_key(0x10, 0x20, 0x30, 1).to_vec(),
        vec![1, 2, 3, 4],
    );
    let action = sample_action(1, 0x10, 0x10, 0x90);

    assert!(handle.try_enqueue(WormDbPushEvent::BlockApplied {
        block_num: 50,
        block_id: id_with_byte(0x50),
        previous_id: id_with_byte(0x4F),
        timestamp_us: 123_456,
        producer: 0x7777,
        lib_block_num: 48,
        is_irreversible: true,
        mutations: vec![mutation.clone()],
        actions: vec![action.clone()],
    }));
    assert!(handle.try_enqueue(WormDbPushEvent::BlockReverted {
        block_num: 50,
        block_id: id_with_byte(0x50),
        new_head_block_num: 49,
        new_head_block_id: id_with_byte(0x4F),
        restore: Vec::new(),
    }));
    assert!(handle.try_enqueue(WormDbPushEvent::IrreversibleAdvanced {
        lib_block_num: 51,
        lib_block_id: id_with_byte(0x51),
        state_commitment: Some(id_with_byte(0xEE)),
    }));

    wait_until(Duration::from_secs(2), || {
        let s = stats.snapshot();
        s.blocks_pushed == 1 && s.reverts_pushed == 1 && s.last_pushed_block == 51
    })
    .await;
    handle.shutdown().await;

    {
        let st = server.state.lock().unwrap();
        // Pure Exec mode must not emit KV writes.
        assert!(st.kv.is_empty());
        assert_eq!(st.exec_history.len(), 3);

        // Call 0: BlockApplied
        let e0 = &st.exec_history[0];
        assert_eq!(e0.procedure, "antelope_apply_v1");
        assert_eq!(e0.args.len(), 4);
        assert_eq!(e0.args[0], vec![EXEC_EVENT_KIND_BLOCK_APPLIED]);
        assert_eq!(e0.args[1], 50u32.to_be_bytes().to_vec());
        assert_eq!(e0.args[2], id_with_byte(0x50).as_bytes().to_vec());
        let dec0 = decode_exec_block_applied(&e0.args[3]).expect("decode applied");
        assert_eq!(dec0.previous_id, id_with_byte(0x4F));
        assert_eq!(dec0.timestamp_us, 123_456);
        assert_eq!(dec0.producer, 0x7777);
        assert_eq!(dec0.lib_block_num, 48);
        assert_eq!(dec0.flags, EXEC_FLAG_IRREVERSIBLE | EXEC_FLAG_WORM);
        assert_eq!(dec0.mutations, vec![mutation.clone()]);
        assert_eq!(dec0.actions, vec![action.clone()]);

        // Call 1: BlockReverted
        let e1 = &st.exec_history[1];
        assert_eq!(e1.args[0], vec![EXEC_EVENT_KIND_BLOCK_REVERTED]);
        assert_eq!(e1.args[1], 50u32.to_be_bytes().to_vec());
        assert_eq!(e1.args[2], id_with_byte(0x50).as_bytes().to_vec());
        let dec1 = decode_exec_block_reverted(&e1.args[3]).expect("decode reverted");
        assert_eq!(dec1.new_head_block_num, 49);
        assert_eq!(dec1.new_head_block_id, id_with_byte(0x4F));

        // Call 2: IrreversibleAdvanced
        let e2 = &st.exec_history[2];
        assert_eq!(e2.args[0], vec![EXEC_EVENT_KIND_LIB_ADVANCED]);
        assert_eq!(e2.args[1], 51u32.to_be_bytes().to_vec());
        assert_eq!(e2.args[2], id_with_byte(0x51).as_bytes().to_vec());
        let dec2 = decode_exec_lib_advanced(&e2.args[3]).expect("decode lib");
        assert_eq!(dec2.state_commitment, Some(id_with_byte(0xEE)));
    }
    server.stop().await;

    // --- Mode B: KvAndExec ---
    let server2 = MockWormServer::start(MockServerConfig::default()).await;
    let cfg2 = WormDbPushConfig {
        endpoint: server2.endpoint(),
        mode: WormDbPushMode::KvAndExec {
            procedure: "dual_proc".to_owned(),
        },
        pub_channel: Some("dual:pub".to_owned()),
        ..WormDbPushConfig::default()
    };
    let handle2 = WormDbPushWorker::spawn(cfg2).expect("spawn dual worker");
    let stats2 = handle2.stats();
    assert!(handle2.try_enqueue(WormDbPushEvent::BlockApplied {
        block_num: 77,
        block_id: id_with_byte(0x77),
        previous_id: id_with_byte(0x76),
        timestamp_us: 999,
        producer: 1,
        lib_block_num: 75,
        is_irreversible: false,
        mutations: vec![mutation],
        actions: vec![action],
    }));

    wait_until(Duration::from_secs(2), || {
        stats2.snapshot().blocks_pushed == 1
    })
    .await;
    // Verify stats are NOT double-counted in KvAndExec mode.
    let snap2 = stats2.snapshot();
    assert_eq!(snap2.blocks_pushed, 1);
    assert_eq!(snap2.mutations_pushed, 1);
    assert_eq!(snap2.actions_pushed, 1);
    handle2.shutdown().await;

    {
        let st = server2.state.lock().unwrap();
        assert!(st.kv.contains_key(b"antelope:meta:head".as_slice()));
        assert_eq!(st.pub_history.len(), 1);
        assert_eq!(st.exec_history.len(), 1);
        assert_eq!(st.exec_history[0].procedure, "dual_proc");
    }
    server2.stop().await;
}

// ============================================================================
// 3. Auto-Reconnect + Re-AUTH Mid-Stream Without Blocking `try_enqueue`
// ============================================================================

#[tokio::test]
async fn push_worker_reconnects_and_reauths_after_midstream_server_restart() {
    let shared_state = Arc::new(Mutex::new(MockWormState::default()));
    let srv_cfg = MockServerConfig {
        required_auth_token: Some(b"reauth-token-v1".to_vec()),
        ..MockServerConfig::default()
    };
    let server1 = MockWormServer::start_on(
        "127.0.0.1:0".parse().unwrap(),
        srv_cfg.clone(),
        Some(Arc::clone(&shared_state)),
    )
    .await;
    let fixed_addr = server1.addr;

    let cfg = WormDbPushConfig {
        endpoint: fixed_addr.to_string(),
        auth_token: Some("reauth-token-v1".to_owned()),
        connect_timeout_ms: 500,
        io_timeout_ms: 500,
        initial_backoff_ms: 40,
        max_backoff_ms: 200,
        mode: WormDbPushMode::Exec {
            procedure: "ingest".to_owned(),
        },
        ..WormDbPushConfig::default()
    };

    let handle = WormDbPushWorker::spawn(cfg).expect("spawn worker");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;

    // Push block 1 before restart.
    assert!(handle.try_enqueue(WormDbPushEvent::BlockApplied {
        block_num: 1,
        block_id: id_with_byte(1),
        previous_id: Checksum256::ZERO,
        timestamp_us: 100,
        producer: 1,
        lib_block_num: 1,
        is_irreversible: true,
        mutations: vec![],
        actions: vec![],
    }));
    wait_until(Duration::from_secs(2), || {
        stats.snapshot().blocks_pushed == 1
    })
    .await;

    // Drop the mock server completely mid-stream (closing listener + active socket).
    server1.stop().await;

    // Enqueue blocks 2 and 3 while server is DOWN: `try_enqueue` must remain instant/non-blocking!
    let t0 = Instant::now();
    for num in 2u32..=3 {
        assert!(handle.try_enqueue(WormDbPushEvent::BlockApplied {
            block_num: num,
            block_id: id_with_byte(num as u8),
            previous_id: id_with_byte((num - 1) as u8),
            timestamp_us: i64::from(num) * 100,
            producer: 1,
            lib_block_num: num,
            is_irreversible: true,
            mutations: vec![],
            actions: vec![],
        }));
    }
    assert!(
        t0.elapsed() < Duration::from_millis(50),
        "try_enqueue must never block during server outage"
    );

    // Wait briefly so the worker hits disconnect/backoff, then restart server on the SAME port.
    wait_until(Duration::from_secs(3), || !stats.snapshot().connected).await;
    let server2 =
        MockWormServer::start_on(fixed_addr, srv_cfg, Some(Arc::clone(&shared_state))).await;

    // Worker must auto-reconnect, re-AUTH, and deliver blocks 2 and 3 cleanly.
    wait_until(Duration::from_secs(5), || {
        let s = stats.snapshot();
        s.connected && s.blocks_pushed == 3 && s.last_pushed_block == 3
    })
    .await;

    let snap = stats.snapshot();
    assert!(snap.reconnects >= 1, "expected at least 1 reconnect");
    assert!(
        snap.last_error_count >= 1,
        "expected recorded disconnect error"
    );
    assert_eq!(snap.events_dropped, 0);

    handle.shutdown().await;

    {
        let st = shared_state.lock().unwrap();
        assert!(
            st.auth_success_count >= 2,
            "must re-authenticate on reconnect (got {})",
            st.auth_success_count
        );
        assert_eq!(st.exec_history.len(), 3);
        let nums: Vec<u32> = st
            .exec_history
            .iter()
            .map(|e| u32::from_be_bytes(e.args[1].as_slice().try_into().unwrap()))
            .collect();
        assert_eq!(nums, vec![1, 2, 3]);
    }
    server2.stop().await;
}

// ============================================================================
// 4. Irreversible-Only Gate, Generic Filters, Backpressure & Redaction
// ============================================================================

#[tokio::test]
async fn push_worker_irreversible_only_buffers_reverts_and_flushes_on_lib() {
    let server = MockWormServer::start(MockServerConfig {
        enforce_worm_immutability: true,
        ..MockServerConfig::default()
    })
    .await;

    let cfg = WormDbPushConfig {
        endpoint: server.endpoint(),
        irreversible_only: true,
        set_worm_flag: true,
        mode: WormDbPushMode::Kv,
        ..WormDbPushConfig::default()
    };
    let handle = WormDbPushWorker::spawn(cfg).expect("spawn irreversible worker");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;

    let fork_a_key = encode_primary_row_key(0xAA, 1, 1, 1).to_vec();
    let fork_b_key = encode_primary_row_key(0xBB, 1, 1, 1).to_vec();
    let blk11_key = encode_primary_row_key(0xCC, 1, 1, 1).to_vec();
    let blk12_key = encode_primary_row_key(0xDD, 1, 1, 1).to_vec();

    // Reversible block 10 (fork A) must NOT be pushed yet.
    assert!(handle.try_enqueue(WormDbPushEvent::BlockApplied {
        block_num: 10,
        block_id: id_with_byte(0xA0),
        previous_id: id_with_byte(0x09),
        timestamp_us: 1,
        producer: 1,
        lib_block_num: 8,
        is_irreversible: false,
        mutations: vec![WormDbMutationRecord::upsert(
            StorageSlot::KeyValue as u8,
            fork_a_key.clone(),
            b"fork-a".to_vec(),
        )],
        actions: vec![],
    }));

    // Revert fork A -> discarded silently, zero commands sent to WormDB.
    assert!(handle.try_enqueue(WormDbPushEvent::BlockReverted {
        block_num: 10,
        block_id: id_with_byte(0xA0),
        new_head_block_num: 9,
        new_head_block_id: id_with_byte(0x09),
        restore: Vec::new(),
    }));

    // Apply winning fork B at block 10 and speculative block 11.
    assert!(handle.try_enqueue(WormDbPushEvent::BlockApplied {
        block_num: 10,
        block_id: id_with_byte(0xB0),
        previous_id: id_with_byte(0x09),
        timestamp_us: 2,
        producer: 2,
        lib_block_num: 8,
        is_irreversible: false,
        mutations: vec![WormDbMutationRecord::upsert(
            StorageSlot::KeyValue as u8,
            fork_b_key.clone(),
            b"fork-b".to_vec(),
        )],
        actions: vec![],
    }));
    assert!(handle.try_enqueue(WormDbPushEvent::BlockApplied {
        block_num: 11,
        block_id: id_with_byte(0xB1),
        previous_id: id_with_byte(0xB0),
        timestamp_us: 3,
        producer: 2,
        lib_block_num: 8,
        is_irreversible: false,
        mutations: vec![WormDbMutationRecord::upsert(
            StorageSlot::KeyValue as u8,
            blk11_key.clone(),
            b"blk-11".to_vec(),
        )],
        actions: vec![],
    }));

    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(stats.snapshot().blocks_pushed, 0);
    assert_eq!(stats.snapshot().reverts_pushed, 0);
    assert!(server.state.lock().unwrap().kv.is_empty());

    // Finalize LIB = 10 -> releases ONLY fork B block 10 + meta:lib (block 11 stays buffered!).
    assert!(handle.try_enqueue(WormDbPushEvent::IrreversibleAdvanced {
        lib_block_num: 10,
        lib_block_id: id_with_byte(0xB0),
        state_commitment: None,
    }));
    wait_until(Duration::from_secs(2), || {
        stats.snapshot().blocks_pushed == 1
    })
    .await;

    {
        let st = server.state.lock().unwrap();
        let tid = StorageSlot::KeyValue as u8;
        assert!(
            !st.kv.contains_key(
                format!("antelope:row:{tid}:{}", hex::encode(&fork_a_key)).as_bytes()
            )
        );
        assert!(
            st.kv.contains_key(
                format!("antelope:row:{tid}:{}", hex::encode(&fork_b_key)).as_bytes()
            )
        );
        assert!(
            !st.kv
                .contains_key(format!("antelope:row:{tid}:{}", hex::encode(&blk11_key)).as_bytes())
        );
    }

    // Already-irreversible block 12 MUST drain buffered block 11 BEFORE pushing block 12
    // so blocks are pushed strictly in ascending order [10, 11, 12] without stranding 11.
    assert!(handle.try_enqueue(WormDbPushEvent::BlockApplied {
        block_num: 12,
        block_id: id_with_byte(0xB2),
        previous_id: id_with_byte(0xB1),
        timestamp_us: 4,
        producer: 2,
        lib_block_num: 12,
        is_irreversible: true,
        mutations: vec![WormDbMutationRecord::upsert(
            StorageSlot::KeyValue as u8,
            blk12_key.clone(),
            b"blk-12".to_vec(),
        )],
        actions: vec![],
    }));
    assert!(handle.try_enqueue(WormDbPushEvent::IrreversibleAdvanced {
        lib_block_num: 12,
        lib_block_id: id_with_byte(0xB2),
        state_commitment: None,
    }));
    wait_until(Duration::from_secs(2), || {
        let s = stats.snapshot();
        s.blocks_pushed == 3 && s.last_pushed_block == 12
    })
    .await;

    assert_eq!(stats.snapshot().reverts_pushed, 0);
    handle.shutdown().await;

    {
        let st = server.state.lock().unwrap();
        let tid = StorageSlot::KeyValue as u8;
        assert!(
            st.kv
                .contains_key(format!("antelope:row:{tid}:{}", hex::encode(&blk11_key)).as_bytes()),
            "buffered block 11 must be drained before block 12"
        );
        assert!(
            st.kv
                .contains_key(format!("antelope:row:{tid}:{}", hex::encode(&blk12_key)).as_bytes()),
            "block 12 must be written"
        );
        let head: WormDbHeadWatermark =
            serde_json::from_slice(&st.kv[b"antelope:meta:head".as_slice()].value).unwrap();
        assert_eq!(
            head.block_num, 12,
            "meta:head must stay at 12 and never regress to 11"
        );
        // Verify exact ascending block push order via `meta:head` write history: [10, 11, 12].
        let head_nums: Vec<u32> = st
            .set_history
            .iter()
            .filter(|(k, _, _)| k == b"antelope:meta:head")
            .map(|(_, v, _)| {
                serde_json::from_slice::<WormDbHeadWatermark>(v)
                    .unwrap()
                    .block_num
            })
            .collect();
        assert_eq!(head_nums, vec![10, 11, 12]);
    }
    server.stop().await;
}

#[tokio::test]
async fn push_worker_irreversible_only_drains_buffered_blocks_strictly_ascending_before_irreversible_apply()
 {
    let server = MockWormServer::start(MockServerConfig::default()).await;
    let cfg = WormDbPushConfig {
        endpoint: server.endpoint(),
        irreversible_only: true,
        mode: WormDbPushMode::KvAndExec {
            procedure: "apply_ordered".to_owned(),
        },
        ..WormDbPushConfig::default()
    };
    let handle = WormDbPushWorker::spawn(cfg).expect("spawn ordered irreversible worker");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;

    let shared_key = encode_primary_row_key(0x42, 1, 1, 7).to_vec();

    // Buffer reversible blocks 10 and 11 (both mutate the same key) with lib = 8.
    for (num, val) in [(10u32, b"v10".as_slice()), (11u32, b"v11".as_slice())] {
        assert!(handle.try_enqueue(WormDbPushEvent::BlockApplied {
            block_num: num,
            block_id: id_with_byte(num as u8),
            previous_id: id_with_byte((num - 1) as u8),
            timestamp_us: i64::from(num),
            producer: 1,
            lib_block_num: 8,
            is_irreversible: false,
            mutations: vec![WormDbMutationRecord::upsert(
                StorageSlot::KeyValue as u8,
                shared_key.clone(),
                val.to_vec(),
            )],
            actions: vec![],
        }));
    }

    // Also enqueue a duplicate buffered-then-irreversible block 12 scenario: first reversible 12,
    // then immediately-irreversible 12 (`lib_block_num = 12`) + `IrreversibleAdvanced(12)`.
    assert!(handle.try_enqueue(WormDbPushEvent::BlockApplied {
        block_num: 12,
        block_id: id_with_byte(12),
        previous_id: id_with_byte(11),
        timestamp_us: 12,
        producer: 1,
        lib_block_num: 8,
        is_irreversible: false,
        mutations: vec![WormDbMutationRecord::upsert(
            StorageSlot::KeyValue as u8,
            shared_key.clone(),
            b"v12-stale".to_vec(),
        )],
        actions: vec![],
    }));
    assert!(handle.try_enqueue(WormDbPushEvent::BlockApplied {
        block_num: 12,
        block_id: id_with_byte(12),
        previous_id: id_with_byte(11),
        timestamp_us: 12,
        producer: 1,
        lib_block_num: 12,
        is_irreversible: true,
        mutations: vec![WormDbMutationRecord::upsert(
            StorageSlot::KeyValue as u8,
            shared_key.clone(),
            b"v12-final".to_vec(),
        )],
        actions: vec![],
    }));
    assert!(handle.try_enqueue(WormDbPushEvent::IrreversibleAdvanced {
        lib_block_num: 12,
        lib_block_id: id_with_byte(12),
        state_commitment: Some(id_with_byte(0xFE)),
    }));

    wait_until(Duration::from_secs(2), || {
        let s = stats.snapshot();
        s.blocks_pushed == 3 && s.last_pushed_block == 12
    })
    .await;
    handle.shutdown().await;

    {
        let st = server.state.lock().unwrap();
        // Exact EXEC sequence must be BlockApplied(10), BlockApplied(11), BlockApplied(12), LibAdvanced(12).
        assert_eq!(st.exec_history.len(), 4);
        let seq: Vec<(u8, u32)> = st
            .exec_history
            .iter()
            .map(|e| {
                (
                    e.args[0][0],
                    u32::from_be_bytes(e.args[1].as_slice().try_into().unwrap()),
                )
            })
            .collect();
        assert_eq!(
            seq,
            vec![
                (EXEC_EVENT_KIND_BLOCK_APPLIED, 10),
                (EXEC_EVENT_KIND_BLOCK_APPLIED, 11),
                (EXEC_EVENT_KIND_BLOCK_APPLIED, 12),
                (EXEC_EVENT_KIND_LIB_ADVANCED, 12),
            ]
        );

        // Every drained BlockApplied in EXEC must carry `EXEC_FLAG_IRREVERSIBLE` and `lib_block_num == 12`.
        for item in st.exec_history.iter().take(3) {
            let dec = decode_exec_block_applied(&item.args[3]).unwrap();
            assert_ne!(dec.flags & EXEC_FLAG_IRREVERSIBLE, 0);
            assert_eq!(dec.lib_block_num, 12);
        }

        // Shared key final KV value must be block 12's authoritative `"v12-final"`, never overwritten by 10/11!
        let tid = StorageSlot::KeyValue as u8;
        let full_key = format!("antelope:row:{tid}:{}", hex::encode(&shared_key));
        assert_eq!(st.kv[full_key.as_bytes()].value, b"v12-final");

        // `meta:head` must finish at 12 (strict ascending [10, 11, 12]) and `meta:lib` at 12.
        let head_nums: Vec<u32> = st
            .set_history
            .iter()
            .filter(|(k, _, _)| k == b"antelope:meta:head")
            .map(|(_, v, _)| {
                serde_json::from_slice::<WormDbHeadWatermark>(v)
                    .unwrap()
                    .block_num
            })
            .collect();
        assert_eq!(head_nums, vec![10, 11, 12]);
        let lib: WormDbLibWatermark =
            serde_json::from_slice(&st.kv[b"antelope:meta:lib".as_slice()].value).unwrap();
        assert_eq!(lib.lib_block_num, 12);
        assert_eq!(lib.state_commitment, Some(id_with_byte(0xFE)));
    }
    server.stop().await;
}

#[tokio::test]
async fn push_worker_generic_table_contract_and_action_filters() {
    let server = MockWormServer::start(MockServerConfig::default()).await;

    let contract_a: u64 = 0x1111_0000_0000_0001;
    let contract_b: u64 = 0x2222_0000_0000_0002;
    let act_transfer: u64 = 0xAAAA_0000_0000_0001;
    let act_other: u64 = 0xBBBB_0000_0000_0002;

    assert!(is_contract_table_slot(StorageSlot::KeyValue as u8));
    assert!(is_contract_table_slot(StorageSlot::TableId as u8));
    assert!(!is_contract_table_slot(StorageSlot::Account as u8));

    let cfg = WormDbPushConfig {
        endpoint: server.endpoint(),
        tables: vec![StorageSlot::KeyValue as u8],
        contract_codes: vec![contract_a],
        action_filters: vec![(contract_a, act_transfer)],
        mode: WormDbPushMode::Kv,
        ..WormDbPushConfig::default()
    };

    let handle = WormDbPushWorker::spawn(cfg).expect("spawn filtered worker");
    let stats = handle.stats();

    let keep_kv_key = encode_primary_row_key(contract_a, 1, 2, 10).to_vec();
    let drop_contract_b_key = encode_primary_row_key(contract_b, 1, 2, 10).to_vec();
    let drop_table_id_key = encode_table_key(contract_a, 1, 2).to_vec();
    let drop_account_key = encode_u64_key(contract_a).to_vec();

    // Direct mutation conversion from owned TableMutation as well.
    let m_keep = WormDbMutationRecord::from(TableMutation::Upsert {
        table: ChainbaseTable::KeyValue,
        key: keep_kv_key.clone(),
        value: b"keep-me".to_vec(),
    });
    let m_drop_contract = WormDbMutationRecord::upsert(
        StorageSlot::KeyValue as u8,
        drop_contract_b_key.clone(),
        b"drop-contract".to_vec(),
    );
    let m_drop_table = WormDbMutationRecord::upsert(
        StorageSlot::TableId as u8,
        drop_table_id_key.clone(),
        b"drop-table".to_vec(),
    );
    let m_drop_acct = WormDbMutationRecord::delete(StorageSlot::Account as u8, drop_account_key);

    // Actions: only `(contract_a, act_transfer)` (direct or receiver notification) should pass.
    let a_direct_keep = sample_action(1, contract_a, contract_a, act_transfer);
    let a_notify_keep = sample_action(2, contract_b, contract_a, act_transfer);
    let a_wrong_name = sample_action(3, contract_a, contract_a, act_other);
    let a_wrong_acct = sample_action(4, contract_b, contract_b, act_transfer);

    assert!(handle.try_enqueue(WormDbPushEvent::BlockApplied {
        block_num: 20,
        block_id: id_with_byte(20),
        previous_id: id_with_byte(19),
        timestamp_us: 20,
        producer: 1,
        lib_block_num: 20,
        is_irreversible: true,
        mutations: vec![m_keep, m_drop_contract, m_drop_table, m_drop_acct],
        actions: vec![a_direct_keep, a_notify_keep, a_wrong_name, a_wrong_acct],
    }));

    wait_until(Duration::from_secs(2), || {
        stats.snapshot().blocks_pushed == 1
    })
    .await;
    handle.shutdown().await;

    let snap = stats.snapshot();
    assert_eq!(snap.mutations_pushed, 1);
    assert_eq!(snap.actions_pushed, 2);

    {
        let st = server.state.lock().unwrap();
        let kv_tid = StorageSlot::KeyValue as u8;
        assert!(st.kv.contains_key(
            format!("antelope:row:{kv_tid}:{}", hex::encode(&keep_kv_key)).as_bytes()
        ));
        assert!(
            !st.kv.contains_key(
                format!(
                    "antelope:row:{kv_tid}:{}",
                    hex::encode(&drop_contract_b_key)
                )
                .as_bytes()
            )
        );
        assert!(st.kv.contains_key(b"antelope:action:20:1".as_slice()));
        assert!(st.kv.contains_key(b"antelope:action:20:2".as_slice()));
        assert!(!st.kv.contains_key(b"antelope:action:20:3".as_slice()));
        assert!(!st.kv.contains_key(b"antelope:action:20:4".as_slice()));
    }

    server.stop().await;
}

#[tokio::test]
async fn push_worker_non_blocking_bounded_queue_drops_when_server_down() {
    // Bind a loopback listener that accepts TCP and never replies so worker stays busy/disconnected.
    let blackhole = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bh_addr = blackhole.local_addr().unwrap();
    let _bh_guard = tokio::spawn(async move {
        let mut sockets = Vec::new();
        while let Ok((s, _)) = blackhole.accept().await {
            sockets.push(s);
        }
    });

    let cfg = WormDbPushConfig {
        endpoint: bh_addr.to_string(),
        connect_timeout_ms: 200,
        io_timeout_ms: 200,
        queue_capacity: 4,
        initial_backoff_ms: 500,
        max_backoff_ms: 1_000,
        ..WormDbPushConfig::default()
    };

    let handle = WormDbPushWorker::spawn(cfg).expect("spawn worker");
    let sender = handle.sender().expect("cloneable sender");
    assert!(format!("{handle:?}").contains("WormDbPushHandle"));
    assert!(format!("{sender:?}").contains("WormDbPushSender"));

    let t0 = Instant::now();
    let mut accepted = 0usize;
    let mut dropped = 0usize;
    for i in 1u32..=64 {
        let ev = WormDbPushEvent::BlockApplied {
            block_num: i,
            block_id: id_with_byte((i & 0xFF) as u8),
            previous_id: Checksum256::ZERO,
            timestamp_us: i64::from(i),
            producer: 1,
            lib_block_num: 0,
            is_irreversible: false,
            mutations: vec![],
            actions: vec![],
        };
        let ok = if i % 2 == 0 {
            handle.try_enqueue(ev)
        } else {
            sender.try_enqueue(ev)
        };
        if ok {
            accepted += 1;
        } else {
            dropped += 1;
        }
    }
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_millis(100),
        "64 try_enqueue calls against dead peer took {elapsed:?} (must be non-blocking)"
    );
    assert!(
        accepted >= 4,
        "bounded queue capacity 4 should accept at least 4"
    );
    assert!(
        dropped >= 50,
        "excess events must be dropped non-blockingly"
    );
    assert_eq!(sender.stats_snapshot().events_dropped, dropped as u64);

    // PRR-080: the first drop latches a gap (never silent) and, in KV mode, halts the sink so
    // every later event is refused instead of being queued after a hole.
    let snap = sender.stats_snapshot();
    assert!(snap.gap_latched, "a dropped live event must latch a gap");
    assert!(snap.gap_halted, "KV mode halts on a gap by default");
    assert_eq!(snap.gap_reason, Some(WormDbGapReason::QueueFull));
    assert_eq!(snap.gap_first_missing_block, accepted as u32 + 1);
    assert_eq!(snap.gaps_total, 1);
    assert_eq!(snap.drops.queue_full, 1);
    assert_eq!(snap.drops.gap_halted, dropped as u64 - 1);

    // Shutdown must exit promptly even though server is hung!
    let shut_t0 = Instant::now();
    handle.shutdown().await;
    assert!(
        shut_t0.elapsed() < Duration::from_secs(2),
        "shutdown hung against blackhole server"
    );
    // Cloned sender after shutdown must also fail non-blockingly and increment drop counter.
    assert!(!sender.try_enqueue(WormDbPushEvent::IrreversibleAdvanced {
        lib_block_num: 999,
        lib_block_id: Checksum256::ZERO,
        state_commitment: None,
    }));
    assert_eq!(
        sender.stats().snapshot().events_dropped,
        (dropped + 1) as u64
    );
}

#[test]
fn config_debug_redacts_auth_token_and_validates_bounds() {
    let secret = "super-sensitive-wormdb-bearer-token-99999";
    let cfg = WormDbPushConfig {
        auth_token: Some(secret.to_owned()),
        ..WormDbPushConfig::default()
    };

    let dbg_compact = format!("{cfg:?}");
    let dbg_pretty = format!("{cfg:#?}");
    assert!(
        !dbg_compact.contains(secret),
        "compact Debug leaked auth_token"
    );
    assert!(
        !dbg_pretty.contains(secret),
        "pretty Debug leaked auth_token"
    );
    assert!(dbg_compact.contains("[REDACTED]"));
    assert!(dbg_pretty.contains("[REDACTED]"));

    // Config validation rejects invalid edge cases.
    let mut bad = cfg.clone();
    bad.endpoint = "   ".to_owned();
    assert!(matches!(
        bad.validate(),
        Err(WormWireError::InvalidConfig(_))
    ));

    let mut bad = cfg.clone();
    bad.queue_capacity = 0;
    assert!(matches!(
        bad.validate(),
        Err(WormWireError::InvalidConfig(_))
    ));

    let mut bad = cfg.clone();
    bad.max_frame_bytes = MAX_WORMWIRE_FRAME_BYTES + 1;
    assert!(matches!(
        bad.validate(),
        Err(WormWireError::InvalidConfig(_))
    ));

    let mut bad = cfg.clone();
    bad.mode = WormDbPushMode::Exec {
        procedure: String::new(),
    };
    assert!(matches!(
        bad.validate(),
        Err(WormWireError::InvalidConfig(_))
    ));

    let mut bad = cfg;
    bad.initial_backoff_ms = 500;
    bad.max_backoff_ms = 100;
    assert!(matches!(
        bad.validate(),
        Err(WormWireError::InvalidConfig(_))
    ));
}

#[tokio::test]
async fn push_worker_handles_oversized_outgoing_exec_and_worm_conflicts_without_wedging() {
    // 1. Oversized outgoing EXEC payload (> max_frame_bytes) must NOT trigger a reconnect loop
    //    or block subsequent normal events.
    let server = MockWormServer::start(MockServerConfig::default()).await;
    let cfg = WormDbPushConfig {
        endpoint: server.endpoint(),
        max_frame_bytes: 512,
        mode: WormDbPushMode::Exec {
            procedure: "ingest".to_owned(),
        },
        ..WormDbPushConfig::default()
    };
    let handle = WormDbPushWorker::spawn(cfg).expect("spawn small-cap worker");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;

    // Event 1 exceeds 512-byte frame cap.
    assert!(handle.try_enqueue(WormDbPushEvent::BlockApplied {
        block_num: 1,
        block_id: id_with_byte(1),
        previous_id: Checksum256::ZERO,
        timestamp_us: 1,
        producer: 1,
        lib_block_num: 1,
        is_irreversible: true,
        mutations: vec![WormDbMutationRecord::upsert(
            StorageSlot::KeyValue as u8,
            vec![0x11; 32],
            vec![0xAB; 1_024],
        )],
        actions: vec![],
    }));

    // Event 2 fits comfortably and must deliver cleanly on the SAME TCP connection.
    assert!(handle.try_enqueue(WormDbPushEvent::BlockApplied {
        block_num: 2,
        block_id: id_with_byte(2),
        previous_id: id_with_byte(1),
        timestamp_us: 2,
        producer: 1,
        lib_block_num: 2,
        is_irreversible: true,
        mutations: vec![WormDbMutationRecord::upsert(
            StorageSlot::KeyValue as u8,
            vec![0x22; 32],
            b"ok".to_vec(),
        )],
        actions: vec![],
    }));

    wait_until(Duration::from_secs(2), || {
        stats.snapshot().blocks_pushed == 1 && stats.snapshot().last_pushed_block == 2
    })
    .await;
    let snap = stats.snapshot();
    assert_eq!(snap.reconnects, 0, "outgoing frame cap must not drop TCP");
    assert_eq!(snap.last_error_count, 1);
    // PRR-080: the unencodable event latches a gap instead of being skipped silently; Exec mode
    // continues with the next event by default.
    assert!(snap.gap_latched);
    assert!(
        !snap.gap_halted,
        "Exec mode continues after a gap by default"
    );
    assert_eq!(snap.gap_reason, Some(WormDbGapReason::EventRejected));
    assert_eq!(snap.gap_first_missing_block, 1);
    handle.shutdown().await;
    server.stop().await;

    // 2. A WORM immutability conflict on a DIFFERENT value (`0x03 ERR`) means WormDB no longer
    //    mirrors the chain row. PRR-080: it latches a `RowRejected` gap and halts (KV default)
    //    instead of logging "continuing block" and advancing; it still never drops the TCP session.
    let server2 = MockWormServer::start(MockServerConfig {
        enforce_worm_immutability: true,
        ..MockServerConfig::default()
    })
    .await;
    let cfg2 = WormDbPushConfig {
        endpoint: server2.endpoint(),
        set_worm_flag: true,
        irreversible_only: true,
        mode: WormDbPushMode::Kv,
        ..WormDbPushConfig::default()
    };
    let handle2 = WormDbPushWorker::spawn(cfg2).expect("spawn worm worker");
    let stats2 = handle2.stats();
    wait_until(Duration::from_secs(2), || stats2.snapshot().connected).await;

    let k1 = encode_primary_row_key(0x55, 1, 1, 1).to_vec();
    let k2 = encode_primary_row_key(0x55, 1, 1, 2).to_vec();

    // Block 1 writes k1 with WORM flag.
    assert!(handle2.try_enqueue(WormDbPushEvent::BlockApplied {
        block_num: 1,
        block_id: id_with_byte(1),
        previous_id: Checksum256::ZERO,
        timestamp_us: 1,
        producer: 1,
        lib_block_num: 1,
        is_irreversible: true,
        mutations: vec![WormDbMutationRecord::upsert(
            StorageSlot::KeyValue as u8,
            k1.clone(),
            b"first".to_vec(),
        )],
        actions: vec![],
    }));

    // Block 2 attempts to overwrite k1 (rejected by WORM!) AND writes fresh k2.
    assert!(handle2.try_enqueue(WormDbPushEvent::BlockApplied {
        block_num: 2,
        block_id: id_with_byte(2),
        previous_id: id_with_byte(1),
        timestamp_us: 2,
        producer: 1,
        lib_block_num: 2,
        is_irreversible: true,
        mutations: vec![
            WormDbMutationRecord::upsert(
                StorageSlot::KeyValue as u8,
                k1.clone(),
                b"conflict".to_vec(),
            ),
            WormDbMutationRecord::upsert(
                StorageSlot::KeyValue as u8,
                k2.clone(),
                b"fresh".to_vec(),
            ),
        ],
        actions: vec![],
    }));

    wait_until(Duration::from_secs(2), || {
        server2
            .state
            .lock()
            .unwrap()
            .kv
            .contains_key(b"antelope:meta:gap".as_slice())
    })
    .await;
    let snap2 = stats2.snapshot();
    assert_eq!(snap2.reconnects, 0);
    assert!(snap2.last_error_count >= 1);
    assert_eq!(
        snap2.blocks_pushed, 1,
        "the conflicting block is not counted"
    );
    assert_eq!(snap2.mutations_pushed, 1);
    assert_eq!(snap2.last_pushed_block, 1);
    assert!(snap2.gap_latched && snap2.gap_halted);
    assert_eq!(snap2.gap_reason, Some(WormDbGapReason::RowRejected));
    assert_eq!(snap2.gap_first_missing_block, 2);
    // Halted: later blocks are refused at the sender.
    assert!(!handle2.try_enqueue(WormDbPushEvent::IrreversibleAdvanced {
        lib_block_num: 2,
        lib_block_id: id_with_byte(2),
        state_commitment: None,
    }));
    handle2.shutdown().await;

    {
        let st = server2.state.lock().unwrap();
        let tid = StorageSlot::KeyValue as u8;
        let k1_full = format!("antelope:row:{tid}:{}", hex::encode(&k1));
        assert_eq!(st.kv[k1_full.as_bytes()].value, b"first");
        let marker: WormDbGapMarker =
            serde_json::from_slice(&st.kv[b"antelope:meta:gap".as_slice()].value).unwrap();
        assert_eq!(marker.reason, WormDbGapReason::RowRejected);
        assert_eq!(marker.first_missing_block, 2);
        assert_eq!(marker.last_good_block, 1);
        assert_eq!(marker.on_gap, WormDbGapPolicy::Halt);
        assert_eq!(st.kv[b"antelope:meta:gap".as_slice()].flags, SET_FLAG_NONE);
        assert!(!st.kv.contains_key(b"antelope:meta:lib".as_slice()));
    }
    server2.stop().await;
}

#[tokio::test]
async fn wormwire_client_send_pipelined_multi_chunk_and_frame_ceiling_safety() {
    let server = MockWormServer::start(MockServerConfig::default()).await;
    let mut client = WormWireClient::connect_with_options(
        &server.endpoint(),
        WormWireClientOptions {
            connect_timeout: Duration::from_secs(2),
            io_timeout: Duration::from_secs(2),
            max_frame_bytes: 1024,
            auth_opcode: CMD_AUTH,
        },
    )
    .await
    .expect("connect");

    // Pre-write validation: an oversized frame in a batch rejects BEFORE writing
    // anything and leaves the TCP stream completely unpoisoned and reusable.
    let bad_batch = vec![(CMD_STATUS, Vec::new()), (CMD_SET, vec![0u8; 2048])];
    let err = client
        .send_pipelined(&bad_batch)
        .await
        .expect_err("oversized batch frame must reject before send");
    assert!(matches!(
        err,
        WormWireError::FrameTooLarge {
            len: 2048,
            max: 1024
        }
    ));
    assert!(!client.is_poisoned());

    // Build 320 pipelined commands (> MAX_PIPELINE_CHUNK_FRAMES=256) mixing SET + GET
    // to verify multi-chunk framing, buffered reads, and strict FIFO response ordering.
    let mut cmds = Vec::with_capacity(320);
    for i in 0u32..160 {
        let k = format!("pipe:{i:04}");
        let v = format!("val-{i:04}");
        let mut set_payload = Vec::new();
        set_payload.push(SET_FLAG_NONE);
        set_payload.extend_from_slice(&(k.len() as u32).to_be_bytes());
        set_payload.extend_from_slice(k.as_bytes());
        set_payload.extend_from_slice(&(v.len() as u32).to_be_bytes());
        set_payload.extend_from_slice(v.as_bytes());
        cmds.push((CMD_SET, set_payload));

        let mut get_payload = Vec::new();
        get_payload.extend_from_slice(&(k.len() as u32).to_be_bytes());
        get_payload.extend_from_slice(k.as_bytes());
        cmds.push((CMD_GET, get_payload));
    }

    let resps = client
        .send_pipelined(&cmds)
        .await
        .expect("320-frame multi-chunk pipeline must succeed");
    assert_eq!(resps.len(), 320);
    assert!(!client.is_poisoned());

    for i in 0usize..160 {
        assert!(matches!(resps[i * 2], WormWireResponse::Ok(_)));
        let expected = format!("val-{i:04}");
        assert_eq!(
            resps[i * 2 + 1],
            WormWireResponse::Value(expected.into_bytes())
        );
    }

    server.stop().await;
}

#[tokio::test]
async fn wormdb_push_worker_pipelined_burst_500_blocks_preserves_fifo_order() {
    let server = MockWormServer::start(MockServerConfig::default()).await;
    let cfg = WormDbPushConfig {
        endpoint: server.endpoint(),
        key_prefix: "antelope:".to_owned(),
        queue_capacity: 1024,
        mode: WormDbPushMode::Kv,
        pub_channel: Some("antelope:events".to_owned()),
        ..WormDbPushConfig::default()
    };

    let handle = WormDbPushWorker::spawn(cfg).expect("spawn worker");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;

    const BLOCKS: u32 = 500;
    const MUTS_PER_BLK: usize = 18;
    let started = Instant::now();

    for b in 1..=BLOCKS {
        let mut mutations = Vec::with_capacity(MUTS_PER_BLK);
        for m in 0..MUTS_PER_BLK {
            let key = encode_primary_row_key(0x55, 1, 1, u64::from(b) * 100 + m as u64).to_vec();
            mutations.push(WormDbMutationRecord::upsert(
                StorageSlot::KeyValue as u8,
                key,
                vec![0xAB; 64],
            ));
        }
        assert!(handle.try_enqueue(WormDbPushEvent::BlockApplied {
            block_num: b,
            block_id: id_with_byte((b & 0xFF) as u8),
            previous_id: id_with_byte(((b - 1) & 0xFF) as u8),
            timestamp_us: i64::from(b) * 200_000,
            producer: 0x1122_3344,
            lib_block_num: b.saturating_sub(2),
            is_irreversible: false,
            mutations,
            actions: Vec::new(),
        }));
    }

    wait_until(Duration::from_secs(10), || {
        stats.snapshot().blocks_pushed == u64::from(BLOCKS)
    })
    .await;
    let elapsed = started.elapsed();

    let snap = stats.snapshot();
    assert_eq!(snap.blocks_pushed, u64::from(BLOCKS));
    assert_eq!(
        snap.mutations_pushed,
        u64::from(BLOCKS) * MUTS_PER_BLK as u64
    );
    assert_eq!(
        snap.commands_sent,
        u64::from(BLOCKS) * (MUTS_PER_BLK as u64 + 2)
    );
    assert_eq!(snap.last_pushed_block, BLOCKS);
    assert_eq!(snap.last_error_count, 0);
    assert_eq!(snap.events_dropped, 0);

    handle.shutdown().await;

    {
        let st = server.state.lock().unwrap();
        assert_eq!(st.pub_history.len(), BLOCKS as usize);
        let head: WormDbHeadWatermark =
            serde_json::from_slice(&st.kv[b"antelope:meta:head".as_slice()].value).unwrap();
        assert_eq!(head.block_num, BLOCKS);
    }

    let ops = u64::from(BLOCKS) * (MUTS_PER_BLK as u64 + 2);
    let secs = elapsed.as_secs_f64().max(1e-6);
    eprintln!(
        "[pipelined push bench] {BLOCKS} blocks ({ops} WormWire cmds) in {:.2} ms ({:.0} blk/s, {:.0} cmd/s)",
        secs * 1000.0,
        f64::from(BLOCKS) / secs,
        ops as f64 / secs,
    );

    server.stop().await;
}

// ============================================================================
// 5. PRR-080: Gap Latch, Byte-Bounded Queue, Draining While Disconnected
// ============================================================================

fn applied_block(
    block_num: u32,
    block_id: Checksum256,
    previous_id: Checksum256,
    mutations: Vec<WormDbMutationRecord>,
    actions: Vec<WormDbActionRecord>,
) -> WormDbPushEvent {
    WormDbPushEvent::BlockApplied {
        block_num,
        block_id,
        previous_id,
        timestamp_us: i64::from(block_num),
        producer: 1,
        lib_block_num: block_num.saturating_sub(2),
        is_irreversible: false,
        mutations,
        actions,
    }
}

/// Block `n` with id `block_id(n)` building on `block_id(n - 1)`.
fn chained(block_num: u32, mutations: Vec<WormDbMutationRecord>) -> WormDbPushEvent {
    applied_block(
        block_num,
        block_id(block_num),
        block_id(block_num.wrapping_sub(1)),
        mutations,
        Vec::new(),
    )
}

fn block_id(block_num: u32) -> Checksum256 {
    let mut bytes = [0u8; 32];
    bytes[..4].copy_from_slice(&block_num.to_be_bytes());
    bytes[31] = 0xA5;
    Checksum256::from_bytes(bytes)
}

fn kv_row(code: u64, primary_key: u64, value: &[u8]) -> WormDbMutationRecord {
    WormDbMutationRecord::upsert(
        StorageSlot::KeyValue as u8,
        encode_primary_row_key(code, 1, 1, primary_key).to_vec(),
        value.to_vec(),
    )
}

fn row_key(prefix: &str, code: u64, primary_key: u64) -> Vec<u8> {
    let tid = StorageSlot::KeyValue as u8;
    format!(
        "{prefix}row:{tid}:{}",
        hex::encode(encode_primary_row_key(code, 1, 1, primary_key))
    )
    .into_bytes()
}

/// A loopback port with nothing listening (yet).
async fn unused_loopback_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    addr
}

fn stored_gap_marker(state: &Arc<Mutex<MockWormState>>, prefix: &str) -> Option<WormDbGapMarker> {
    let key = format!("{prefix}meta:gap");
    state
        .lock()
        .unwrap()
        .kv
        .get(key.as_bytes())
        .map(|e| serde_json::from_slice(&e.value).expect("gap marker JSON"))
}

fn head_history(state: &Arc<Mutex<MockWormState>>, prefix: &str) -> Vec<u32> {
    let key = format!("{prefix}meta:head");
    state
        .lock()
        .unwrap()
        .set_history
        .iter()
        .filter(|(k, _, _)| k.as_slice() == key.as_bytes())
        .map(|(_, v, _)| {
            serde_json::from_slice::<WormDbHeadWatermark>(v)
                .unwrap()
                .block_num
        })
        .collect()
}

fn fast_reconnect_cfg(endpoint: String) -> WormDbPushConfig {
    WormDbPushConfig {
        endpoint,
        connect_timeout_ms: 500,
        io_timeout_ms: 1_000,
        initial_backoff_ms: 20,
        max_backoff_ms: 50,
        ..WormDbPushConfig::default()
    }
}

#[tokio::test]
async fn queue_overflow_latches_gap_and_halts_kv() {
    let addr = unused_loopback_addr().await;
    let cfg = WormDbPushConfig {
        queue_capacity: 4,
        ..fast_reconnect_cfg(addr.to_string())
    };
    let handle = WormDbPushWorker::spawn(cfg).expect("spawn worker");
    let stats = handle.stats();

    // The writer bursts 20 blocks while the worker cannot run (no await in between).
    let mut accepted = Vec::new();
    for b in 1u32..=20 {
        if handle.try_enqueue(chained(b, vec![kv_row(0x77, u64::from(b), b"v")])) {
            accepted.push(b);
        }
    }
    assert_eq!(accepted, vec![1, 2, 3, 4]);
    let snap = stats.snapshot();
    assert!(snap.gap_latched && snap.gap_halted);
    assert_eq!(snap.gap_reason, Some(WormDbGapReason::QueueFull));
    assert_eq!(snap.gap_first_missing_block, 5);
    assert_eq!(snap.gaps_total, 1);
    assert_eq!(snap.drops.queue_full, 1);
    assert_eq!(snap.drops.gap_halted, 15);
    assert_eq!(snap.events_dropped, 16);

    // WormDB comes back: the four pre-gap blocks are delivered, then the marker, then nothing.
    let server = MockWormServer::start_on(addr, MockServerConfig::default(), None).await;
    wait_until(Duration::from_secs(5), || {
        stored_gap_marker(&server.state, "antelope:").is_some()
    })
    .await;
    assert!(!handle.try_enqueue(chained(21, Vec::new())));
    handle.shutdown().await;

    let marker = stored_gap_marker(&server.state, "antelope:").unwrap();
    assert_eq!(marker.reason, WormDbGapReason::QueueFull);
    assert_eq!(marker.first_missing_block, 5);
    assert_eq!(marker.last_good_block, 4);
    assert_eq!(marker.on_gap, WormDbGapPolicy::Halt);
    assert_eq!(head_history(&server.state, "antelope:"), vec![1, 2, 3, 4]);
    {
        let st = server.state.lock().unwrap();
        assert!(st.kv.contains_key(&row_key("antelope:", 0x77, 4)));
        assert!(!st.kv.contains_key(&row_key("antelope:", 0x77, 5)));
    }
    let snap = stats.snapshot();
    assert_eq!(snap.blocks_pushed, 4);
    assert_eq!(snap.gap_last_good_block, 4);
    server.stop().await;
}

#[tokio::test]
async fn disconnected_worker_drains_rx_within_byte_budget() {
    let addr = unused_loopback_addr().await;
    let cfg = WormDbPushConfig {
        // Far below the outage backlog: only draining while disconnected avoids a gap.
        queue_capacity: 8,
        ..fast_reconnect_cfg(addr.to_string())
    };
    let handle = WormDbPushWorker::spawn(cfg).expect("spawn worker");
    let stats = handle.stats();

    const BLOCKS: u32 = 600;
    for b in 1..=BLOCKS {
        assert!(
            handle.try_enqueue(chained(b, vec![kv_row(0x88, u64::from(b), b"x")])),
            "block {b} dropped during the outage"
        );
        if b % 4 == 0 {
            tokio::task::yield_now().await;
        }
    }
    let during = stats.snapshot();
    assert!(!during.connected);
    assert!(!during.gap_latched);
    assert_eq!(during.events_dropped, 0);
    assert!(
        during.queued_bytes > 0,
        "the backlog is charged to the byte budget"
    );

    let server = MockWormServer::start_on(addr, MockServerConfig::default(), None).await;
    wait_until(Duration::from_secs(10), || {
        stats.snapshot().blocks_pushed == u64::from(BLOCKS)
    })
    .await;
    let snap = stats.snapshot();
    assert!(!snap.gap_latched);
    assert_eq!(snap.events_dropped, 0);
    assert_eq!(snap.queued_bytes, 0, "delivered events release their bytes");
    handle.shutdown().await;
    assert_eq!(
        head_history(&server.state, "antelope:"),
        (1..=BLOCKS).collect::<Vec<_>>()
    );
    assert!(stored_gap_marker(&server.state, "antelope:").is_none());
    server.stop().await;
}

#[tokio::test]
async fn queue_byte_budget_latches_queue_bytes_gap() {
    let addr = unused_loopback_addr().await;
    let cfg = WormDbPushConfig {
        queue_max_bytes: 4_096,
        ..fast_reconnect_cfg(addr.to_string())
    };
    let handle = WormDbPushWorker::spawn(cfg).expect("spawn worker");
    let stats = handle.stats();
    let big = vec![0xCD; 1_500];
    let results: Vec<bool> = (1u32..=3)
        .map(|b| handle.try_enqueue(chained(b, vec![kv_row(0x99, u64::from(b), &big)])))
        .collect();
    assert_eq!(results, vec![true, true, false]);
    let snap = stats.snapshot();
    assert_eq!(snap.drops.queue_bytes, 1);
    assert_eq!(snap.gap_reason, Some(WormDbGapReason::QueueBytes));
    assert_eq!(snap.gap_first_missing_block, 3);
    assert!(snap.queued_bytes > 3_000 && snap.queued_bytes <= 4_096);
    handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn overflow_block_waits_for_space_before_latching() {
    let addr = unused_loopback_addr().await;
    let cfg = WormDbPushConfig {
        queue_max_bytes: 2_048,
        overflow: WormDbOverflowPolicy::Block,
        block_timeout_ms: 150,
        ..fast_reconnect_cfg(addr.to_string())
    };
    let handle = WormDbPushWorker::spawn(cfg).expect("spawn worker");
    let sender = handle.sender().expect("sender");
    let big = vec![0xEF; 1_500];
    let (first, second, waited) = tokio::task::spawn_blocking(move || {
        let first = sender.try_enqueue(chained(1, vec![kv_row(0x42, 1, &big)]));
        let t0 = Instant::now();
        let second = sender.try_enqueue(chained(2, vec![kv_row(0x42, 2, &big)]));
        (first, second, t0.elapsed())
    })
    .await
    .unwrap();
    assert!(first);
    assert!(!second, "WormDB is down, so no space frees up");
    assert!(
        waited >= Duration::from_millis(140),
        "block mode must wait for space before latching (waited {waited:?})"
    );
    let snap = handle.stats_snapshot();
    assert_eq!(snap.gap_reason, Some(WormDbGapReason::QueueBytes));
    handle.shutdown().await;
}

#[tokio::test]
async fn rejected_event_latches_instead_of_advancing() {
    let server = MockWormServer::start(MockServerConfig {
        reject_set_key_containing: Some(b"action:11:".to_vec()),
        ..MockServerConfig::default()
    })
    .await;
    let handle = WormDbPushWorker::spawn(fast_reconnect_cfg(server.endpoint())).expect("spawn");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;

    assert!(handle.try_enqueue(chained(10, vec![kv_row(0x10, 10, b"ten")])));
    wait_until(Duration::from_secs(2), || {
        stats.snapshot().blocks_pushed == 1
    })
    .await;
    assert!(handle.try_enqueue(applied_block(
        11,
        block_id(11),
        block_id(10),
        vec![kv_row(0x10, 11, b"eleven")],
        vec![sample_action(1_100, 0x10, 0x10, 0x20)],
    )));
    wait_until(Duration::from_secs(2), || {
        stored_gap_marker(&server.state, "antelope:").is_some()
    })
    .await;

    let snap = stats.snapshot();
    assert_eq!(snap.gap_reason, Some(WormDbGapReason::RowRejected));
    assert_eq!(snap.gap_first_missing_block, 11);
    assert!(snap.gap_halted);
    assert_eq!(
        snap.blocks_pushed, 1,
        "the rejected block must not count as pushed"
    );
    assert_eq!(snap.last_pushed_block, 10);
    // Nothing after the gap reaches WormDB.
    assert!(!handle.try_enqueue(chained(12, vec![kv_row(0x10, 12, b"twelve")])));
    handle.shutdown().await;

    let marker = stored_gap_marker(&server.state, "antelope:").unwrap();
    assert_eq!(marker.reason, WormDbGapReason::RowRejected);
    assert_eq!(marker.first_missing_block, 11);
    assert_eq!(marker.last_good_block, 10);
    assert!(
        !server
            .state
            .lock()
            .unwrap()
            .kv
            .contains_key(&row_key("antelope:", 0x10, 12))
    );
    server.stop().await;
}

#[tokio::test]
async fn discontinuity_latches() {
    let server = MockWormServer::start(MockServerConfig::default()).await;
    let cfg = WormDbPushConfig {
        pub_channel: Some("chain:events".to_owned()),
        ..fast_reconnect_cfg(server.endpoint())
    };
    let handle = WormDbPushWorker::spawn(cfg).expect("spawn");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;

    assert!(handle.try_enqueue(chained(10, vec![kv_row(0x20, 10, b"a")])));
    // Block 11 never reached the sink.
    assert!(handle.try_enqueue(chained(12, vec![kv_row(0x20, 12, b"c")])));
    wait_until(Duration::from_secs(2), || {
        stored_gap_marker(&server.state, "antelope:").is_some()
    })
    .await;

    let snap = stats.snapshot();
    assert_eq!(snap.gap_reason, Some(WormDbGapReason::Discontinuity));
    assert_eq!(snap.gap_first_missing_block, 11);
    assert_eq!(snap.blocks_pushed, 1);
    handle.shutdown().await;

    let marker = stored_gap_marker(&server.state, "antelope:").unwrap();
    assert_eq!(marker.first_missing_block, 11);
    assert_eq!(marker.last_good_block, 10);
    assert_eq!(head_history(&server.state, "antelope:"), vec![10]);
    {
        let st = server.state.lock().unwrap();
        assert!(!st.kv.contains_key(&row_key("antelope:", 0x20, 12)));
        // A `gap` notification is published on the lifecycle channel.
        let last: WormDbPubNotification =
            serde_json::from_slice(&st.pub_history.last().unwrap().message).unwrap();
        assert!(matches!(
            last,
            WormDbPubNotification::Gap {
                reason: WormDbGapReason::Discontinuity,
                first_missing_block: 11,
                last_good_block: 10,
                ..
            }
        ));
    }
    server.stop().await;
}

fn seeded_state(entries: &[(&str, Vec<u8>)]) -> Arc<Mutex<MockWormState>> {
    let mut state = MockWormState::default();
    for (key, value) in entries {
        state.kv.insert(
            key.as_bytes().to_vec(),
            StoredEntry {
                value: value.clone(),
                flags: SET_FLAG_NONE,
            },
        );
    }
    Arc::new(Mutex::new(state))
}

fn head_json(block_num: u32, block_id: Checksum256) -> Vec<u8> {
    serde_json::to_vec(&WormDbHeadWatermark {
        block_num,
        block_id,
        previous_id: Checksum256::ZERO,
        timestamp_us: 0,
        producer: 0,
        lib_block_num: 0,
        reverted_block_num: None,
    })
    .unwrap()
}

#[tokio::test]
async fn startup_discontinuity_latches() {
    let state = seeded_state(&[("antelope:meta:head", head_json(100, block_id(100)))]);
    let server = MockWormServer::start_on(
        "127.0.0.1:0".parse().unwrap(),
        MockServerConfig::default(),
        Some(Arc::clone(&state)),
    )
    .await;
    let handle = WormDbPushWorker::spawn(fast_reconnect_cfg(server.endpoint())).expect("spawn");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;

    // For example, the node restarted from a newer snapshot: blocks 101..=499 are missing.
    assert!(handle.try_enqueue(chained(500, vec![kv_row(0x30, 500, b"late")])));
    wait_until(Duration::from_secs(2), || {
        stored_gap_marker(&state, "antelope:").is_some()
    })
    .await;
    let snap = stats.snapshot();
    assert_eq!(snap.gap_reason, Some(WormDbGapReason::StartupDiscontinuity));
    assert_eq!(snap.gap_first_missing_block, 101);
    assert_eq!(snap.blocks_pushed, 0);
    handle.shutdown().await;

    let marker = stored_gap_marker(&state, "antelope:").unwrap();
    assert_eq!(marker.first_missing_block, 101);
    assert_eq!(marker.last_good_block, 100);
    assert!(head_history(&state, "antelope:").is_empty());
    server.stop().await;
}

#[tokio::test]
async fn startup_probe_accepts_replay_and_latches_divergence() {
    // Replay of blocks WormDB already holds (restart re-executing reversible blocks) is fine.
    let state = seeded_state(&[("antelope:meta:head", head_json(100, block_id(100)))]);
    let server = MockWormServer::start_on(
        "127.0.0.1:0".parse().unwrap(),
        MockServerConfig::default(),
        Some(Arc::clone(&state)),
    )
    .await;
    let handle = WormDbPushWorker::spawn(fast_reconnect_cfg(server.endpoint())).expect("spawn");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;
    for b in 98u32..=101 {
        assert!(handle.try_enqueue(chained(b, Vec::new())));
    }
    wait_until(Duration::from_secs(2), || {
        stats.snapshot().blocks_pushed == 4
    })
    .await;
    assert!(!stats.snapshot().gap_latched);
    handle.shutdown().await;
    server.stop().await;

    // A first block that builds on a different block than the stored head is a fork WormDB
    // never saw reverted.
    let state = seeded_state(&[("antelope:meta:head", head_json(100, block_id(100)))]);
    let server = MockWormServer::start_on(
        "127.0.0.1:0".parse().unwrap(),
        MockServerConfig::default(),
        Some(Arc::clone(&state)),
    )
    .await;
    let handle = WormDbPushWorker::spawn(fast_reconnect_cfg(server.endpoint())).expect("spawn");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;
    assert!(handle.try_enqueue(applied_block(
        101,
        block_id(101),
        id_with_byte(0xEE),
        Vec::new(),
        Vec::new(),
    )));
    wait_until(Duration::from_secs(2), || stats.snapshot().gap_latched).await;
    assert_eq!(
        stats.snapshot().gap_reason,
        Some(WormDbGapReason::StartupDivergence)
    );
    assert_eq!(stats.snapshot().blocks_pushed, 0);
    handle.shutdown().await;
    server.stop().await;
}

#[tokio::test]
async fn persisted_gap_survives_restart() {
    let persisted = WormDbGapMarker {
        reason: WormDbGapReason::Discontinuity,
        first_missing_block: 42,
        last_good_block: 41,
        latched_at_unix_ms: 1,
        gaps_total: 1,
        on_gap: WormDbGapPolicy::Halt,
    };
    let state = seeded_state(&[("antelope:meta:gap", serde_json::to_vec(&persisted).unwrap())]);
    let server = MockWormServer::start_on(
        "127.0.0.1:0".parse().unwrap(),
        MockServerConfig::default(),
        Some(Arc::clone(&state)),
    )
    .await;

    // Restart without clearing: the sink stays halted.
    let handle = WormDbPushWorker::spawn(fast_reconnect_cfg(server.endpoint())).expect("spawn");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;
    let snap = stats.snapshot();
    assert!(snap.gap_latched && snap.gap_halted);
    assert_eq!(snap.gap_reason, Some(WormDbGapReason::Discontinuity));
    assert_eq!(snap.gap_first_missing_block, 42);
    assert_eq!(snap.gaps_total, 0, "a restored latch is not a new gap");
    assert!(!handle.try_enqueue(chained(42, vec![kv_row(0x40, 42, b"x")])));
    handle.shutdown().await;
    assert!(state.lock().unwrap().set_history.is_empty());
    assert_eq!(stored_gap_marker(&state, "antelope:"), Some(persisted));

    // After re-seeding, the operator sets clear_gap_on_start: the marker is deleted and pushes resume.
    let cfg = WormDbPushConfig {
        clear_gap_on_start: true,
        ..fast_reconnect_cfg(server.endpoint())
    };
    let handle = WormDbPushWorker::spawn(cfg).expect("spawn");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;
    assert!(handle.try_enqueue(chained(42, vec![kv_row(0x40, 42, b"x")])));
    wait_until(Duration::from_secs(2), || {
        stats.snapshot().blocks_pushed == 1
    })
    .await;
    assert!(!stats.snapshot().gap_latched);
    handle.shutdown().await;
    assert!(stored_gap_marker(&state, "antelope:").is_none());
    assert!(
        state
            .lock()
            .unwrap()
            .del_history
            .contains(&b"antelope:meta:gap".to_vec())
    );
    server.stop().await;
}

#[tokio::test]
async fn continue_mode_appends_gaps_list() {
    // Pre-existing history at the cap: the list stays bounded and keeps the newest entries.
    let old = WormDbGapMarker {
        reason: WormDbGapReason::QueueFull,
        first_missing_block: 1,
        last_good_block: 0,
        latched_at_unix_ms: 1,
        gaps_total: 1,
        on_gap: WormDbGapPolicy::Continue,
    };
    let seeded = vec![old; MAX_PERSISTED_GAPS];
    let state = seeded_state(&[("antelope:meta:gaps", serde_json::to_vec(&seeded).unwrap())]);
    let server = MockWormServer::start_on(
        "127.0.0.1:0".parse().unwrap(),
        MockServerConfig::default(),
        Some(Arc::clone(&state)),
    )
    .await;
    let cfg = WormDbPushConfig {
        mode: WormDbPushMode::Exec {
            procedure: "ingest".to_owned(),
        },
        exec_notify_gap: true,
        ..fast_reconnect_cfg(server.endpoint())
    };
    assert_eq!(cfg.effective_on_gap(), WormDbGapPolicy::Continue);
    let handle = WormDbPushWorker::spawn(cfg).expect("spawn");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;

    for event in [
        chained(1, Vec::new()),
        chained(2, Vec::new()),
        chained(4, Vec::new()), // block 3 missing
        chained(5, Vec::new()),
        // Block 6 builds on an unknown parent: a fork the sink never saw reverted.
        applied_block(6, block_id(6), id_with_byte(0xEE), Vec::new(), Vec::new()),
    ] {
        assert!(handle.try_enqueue(event));
    }
    wait_until(Duration::from_secs(2), || {
        stats.snapshot().blocks_pushed == 5
    })
    .await;
    let snap = stats.snapshot();
    assert!(snap.gap_latched);
    assert!(!snap.gap_halted);
    assert_eq!(snap.gaps_total, 2);
    assert_eq!(
        snap.gap_first_missing_block, 3,
        "the first gap stays reported"
    );
    handle.shutdown().await;

    {
        let st = state.lock().unwrap();
        let kinds: Vec<(u8, u32)> = st
            .exec_history
            .iter()
            .map(|e| {
                (
                    e.args[0][0],
                    u32::from_be_bytes(e.args[1].as_slice().try_into().unwrap()),
                )
            })
            .collect();
        assert_eq!(
            kinds,
            vec![
                (EXEC_EVENT_KIND_BLOCK_APPLIED, 1),
                (EXEC_EVENT_KIND_BLOCK_APPLIED, 2),
                (EXEC_EVENT_KIND_GAP, 3),
                (EXEC_EVENT_KIND_BLOCK_APPLIED, 4),
                (EXEC_EVENT_KIND_BLOCK_APPLIED, 5),
                (EXEC_EVENT_KIND_GAP, 6),
                (EXEC_EVENT_KIND_BLOCK_APPLIED, 6),
            ]
        );
        let notify: WormDbGapMarker = serde_json::from_slice(&st.exec_history[2].args[3]).unwrap();
        assert_eq!(notify.reason, WormDbGapReason::Discontinuity);
        assert_eq!(notify.last_good_block, 2);

        let gaps: Vec<WormDbGapMarker> =
            serde_json::from_slice(&st.kv[b"antelope:meta:gaps".as_slice()].value).unwrap();
        assert_eq!(gaps.len(), MAX_PERSISTED_GAPS);
        let newest: Vec<u32> = gaps[MAX_PERSISTED_GAPS - 2..]
            .iter()
            .map(|g| g.first_missing_block)
            .collect();
        assert_eq!(newest, vec![3, 6]);
        let latest: WormDbGapMarker =
            serde_json::from_slice(&st.kv[b"antelope:meta:gap".as_slice()].value).unwrap();
        assert_eq!(latest.first_missing_block, 6);
        assert_eq!(latest.on_gap, WormDbGapPolicy::Continue);
    }
    server.stop().await;
}

#[tokio::test]
async fn irreversible_gate_lib_id_mismatch_latches_gap() {
    let server = MockWormServer::start(MockServerConfig::default()).await;
    let cfg = WormDbPushConfig {
        irreversible_only: true,
        ..fast_reconnect_cfg(server.endpoint())
    };
    let handle = WormDbPushWorker::spawn(cfg).expect("spawn");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;

    assert!(handle.try_enqueue(chained(10, vec![kv_row(0x50, 10, b"fork-a")])));
    // LIB finalizes a different block 10: the revert of the buffered one never arrived.
    assert!(handle.try_enqueue(WormDbPushEvent::IrreversibleAdvanced {
        lib_block_num: 10,
        lib_block_id: id_with_byte(0xB0),
        state_commitment: None,
    }));
    wait_until(Duration::from_secs(2), || {
        stored_gap_marker(&server.state, "antelope:").is_some()
    })
    .await;
    let snap = stats.snapshot();
    assert_eq!(snap.gap_reason, Some(WormDbGapReason::LibIdMismatch));
    assert_eq!(snap.gap_first_missing_block, 10);
    assert_eq!(snap.drops.lib_id_mismatch, 1);
    assert_eq!(snap.blocks_pushed, 0);
    handle.shutdown().await;
    {
        let st = server.state.lock().unwrap();
        assert!(!st.kv.contains_key(&row_key("antelope:", 0x50, 10)));
        assert!(
            !st.kv.contains_key(b"antelope:meta:lib".as_slice()),
            "the LIB watermark must not advance past a gap"
        );
    }
    server.stop().await;
}

#[tokio::test]
async fn irreversible_gate_overflow_latches_gap() {
    let server = MockWormServer::start(MockServerConfig::default()).await;
    let cfg = WormDbPushConfig {
        irreversible_only: true,
        ..fast_reconnect_cfg(server.endpoint())
    };
    let handle = WormDbPushWorker::spawn(cfg).expect("spawn");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;

    // A finality stall longer than the gate bound (4096 reversible blocks).
    for b in 1u32..=4_097 {
        let mut event = chained(b, Vec::new());
        if let WormDbPushEvent::BlockApplied { lib_block_num, .. } = &mut event {
            *lib_block_num = 0;
        }
        assert!(handle.try_enqueue(event));
        if b % 512 == 0 {
            tokio::task::yield_now().await;
        }
    }
    wait_until(Duration::from_secs(5), || {
        stored_gap_marker(&server.state, "antelope:").is_some()
    })
    .await;
    let snap = stats.snapshot();
    assert_eq!(snap.gap_reason, Some(WormDbGapReason::GateOverflow));
    assert_eq!(snap.gap_first_missing_block, 1);
    assert_eq!(snap.drops.gate_overflow, 1);
    assert!(snap.gap_halted);
    assert_eq!(snap.queued_bytes, 0, "halting releases the gated backlog");
    handle.shutdown().await;
    server.stop().await;
}

#[tokio::test]
async fn worm_replay_of_identical_values_is_not_a_gap() {
    let server = MockWormServer::start(MockServerConfig {
        enforce_worm_immutability: true,
        ..MockServerConfig::default()
    })
    .await;
    let cfg = WormDbPushConfig {
        set_worm_flag: true,
        irreversible_only: true,
        ..fast_reconnect_cfg(server.endpoint())
    };
    let block = || {
        let mut event = applied_block(
            7,
            block_id(7),
            block_id(6),
            vec![kv_row(0x60, 7, b"seven")],
            vec![sample_action(700, 0x60, 0x60, 0x61)],
        );
        if let WormDbPushEvent::BlockApplied {
            is_irreversible, ..
        } = &mut event
        {
            *is_irreversible = true;
        }
        event
    };

    let first = WormDbPushWorker::spawn(cfg.clone()).expect("spawn");
    let stats = first.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;
    assert!(first.try_enqueue(block()));
    wait_until(Duration::from_secs(2), || {
        stats.snapshot().blocks_pushed == 1
    })
    .await;
    first.shutdown().await;

    // A restart replays the same block: the WORM keys refuse the SET, but they already hold the
    // identical value, so nothing was lost.
    let replay = WormDbPushWorker::spawn(cfg).expect("spawn");
    let stats = replay.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;
    assert!(replay.try_enqueue(block()));
    wait_until(Duration::from_secs(2), || {
        stats.snapshot().blocks_pushed == 1
    })
    .await;
    let snap = stats.snapshot();
    assert!(!snap.gap_latched);
    assert_eq!(snap.mutations_pushed, 1);
    assert_eq!(snap.actions_pushed, 1);
    assert_eq!(snap.last_error_count, 0);
    replay.shutdown().await;
    assert!(stored_gap_marker(&server.state, "antelope:").is_none());
    server.stop().await;
}

/// Reversible block `n` (LIB 0) carrying a row of `row_bytes` bytes, held by the irreversible gate.
fn gated_block(block_num: u32, row_bytes: usize) -> WormDbPushEvent {
    let mut event = chained(
        block_num,
        vec![kv_row(0x71, u64::from(block_num), &vec![0xAB; row_bytes])],
    );
    if let WormDbPushEvent::BlockApplied { lib_block_num, .. } = &mut event {
        *lib_block_num = 0;
    }
    event
}

fn lib_advanced(lib_block_num: u32) -> WormDbPushEvent {
    WormDbPushEvent::IrreversibleAdvanced {
        lib_block_num,
        lib_block_id: block_id(lib_block_num),
        state_commitment: None,
    }
}

/// Lets the worker take everything queued and go idle (current-thread runtime).
async fn let_worker_go_idle() {
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
}

fn stored_gaps_list(state: &Arc<Mutex<MockWormState>>, prefix: &str) -> Vec<WormDbGapMarker> {
    let key = format!("{prefix}meta:gaps");
    state
        .lock()
        .unwrap()
        .kv
        .get(key.as_bytes())
        .map(|e| serde_json::from_slice(&e.value).expect("gaps list JSON"))
        .unwrap_or_default()
}

#[tokio::test]
async fn sender_drop_wakes_idle_worker_to_persist_gap() {
    let server = MockWormServer::start(MockServerConfig::default()).await;
    let cfg = WormDbPushConfig {
        irreversible_only: true,
        queue_max_bytes: 4_096,
        ..fast_reconnect_cfg(server.endpoint())
    };
    let handle = WormDbPushWorker::spawn(cfg).expect("spawn");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;

    // Two reversible blocks sit in the gate, charged to the byte budget; the worker is idle.
    assert!(handle.try_enqueue(gated_block(1, 1_500)));
    assert!(handle.try_enqueue(gated_block(2, 1_500)));
    let_worker_go_idle().await;
    assert!(stats.snapshot().queued_bytes > 3_000);

    assert!(!handle.try_enqueue(gated_block(3, 1_500)));
    // No further event reaches the worker: the drop itself must get the marker written.
    wait_until(Duration::from_secs(5), || {
        stored_gap_marker(&server.state, "antelope:").is_some()
    })
    .await;
    let marker = stored_gap_marker(&server.state, "antelope:").unwrap();
    assert_eq!(marker.reason, WormDbGapReason::QueueBytes);
    // Halting discards the gate, so gated blocks 1 and 2 never reach WormDB either.
    assert_eq!(marker.first_missing_block, 1);
    assert_eq!(marker.last_good_block, 0);
    assert_eq!(marker.on_gap, WormDbGapPolicy::Halt);
    wait_until(Duration::from_secs(2), || {
        stats.snapshot().queued_bytes == 0
    })
    .await;
    let snap = stats.snapshot();
    assert!(snap.gap_halted);
    assert_eq!(snap.gaps_total, 1);
    assert_eq!(snap.gap_first_missing_block, 1);
    assert_eq!(snap.drops.queue_bytes, 1);
    assert_eq!(snap.blocks_pushed, 0);
    assert!(!handle.try_enqueue(lib_advanced(2)));
    handle.shutdown().await;
    server.stop().await;
}

/// Fills the irreversible gate up to the byte budget; returns the last block it accepted.
async fn fill_gate_to_byte_budget(handle: &antelope_node::wormwire::WormDbPushHandle) -> u32 {
    let mut block = 1u32;
    while handle.try_enqueue(gated_block(block, 8_000)) {
        block += 1;
        assert!(block < 64, "the byte budget never refused a block");
        tokio::task::yield_now().await;
    }
    block - 1
}

#[tokio::test]
async fn gate_at_byte_budget_halts_and_releases_backlog_without_another_event() {
    let server = MockWormServer::start(MockServerConfig::default()).await;
    let cfg = WormDbPushConfig {
        irreversible_only: true,
        queue_max_bytes: 64 * 1024,
        ..fast_reconnect_cfg(server.endpoint())
    };
    let handle = WormDbPushWorker::spawn(cfg).expect("spawn");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;

    let last = fill_gate_to_byte_budget(&handle).await;
    assert!(last >= 2);
    // Halted by the drop: the LIB advance is refused as halted, not on the byte budget.
    assert!(!handle.try_enqueue(lib_advanced(last)));
    wait_until(Duration::from_secs(5), || {
        stored_gap_marker(&server.state, "antelope:").is_some()
    })
    .await;
    wait_until(Duration::from_secs(2), || {
        stats.snapshot().queued_bytes == 0
    })
    .await;
    let marker = stored_gap_marker(&server.state, "antelope:").unwrap();
    assert_eq!(marker.reason, WormDbGapReason::QueueBytes);
    // The gated blocks `1..=last` were discarded with the gate: WormDB misses them as well.
    assert_eq!(marker.first_missing_block, 1);
    assert_eq!(marker.last_good_block, 0);
    let snap = stats.snapshot();
    assert_eq!(snap.gap_first_missing_block, 1);
    assert_eq!(snap.drops.queue_bytes, 1);
    assert_eq!(snap.drops.gap_halted, 1 + u64::from(last));
    assert_eq!(snap.blocks_pushed, 0);
    handle.shutdown().await;
    server.stop().await;
}

#[tokio::test]
async fn gate_at_byte_budget_still_admits_lib_advance_in_continue_mode() {
    let server = MockWormServer::start(MockServerConfig::default()).await;
    // Exactly eight gated blocks fill the budget, leaving no slack for the LIB advance.
    let cfg = WormDbPushConfig {
        irreversible_only: true,
        queue_max_bytes: 8 * gated_block(1, 8_000).approximate_size_bytes(),
        on_gap: Some(WormDbGapPolicy::Continue),
        ..fast_reconnect_cfg(server.endpoint())
    };
    let handle = WormDbPushWorker::spawn(cfg).expect("spawn");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;

    let last = fill_gate_to_byte_budget(&handle).await;
    assert_eq!(last, 8);
    assert_eq!(
        stats.snapshot().queued_bytes,
        8 * u64::try_from(gated_block(1, 8_000).approximate_size_bytes()).unwrap()
    );
    // The fixed-size LIB advance is never refused on the byte budget: it drains the gate.
    assert!(handle.try_enqueue(lib_advanced(last)));
    wait_until(Duration::from_secs(5), || {
        stats.snapshot().blocks_pushed == u64::from(last)
    })
    .await;
    // Delivery resumes after the gap (block `last + 1` is missing).
    let mut after = chained(last + 2, vec![kv_row(0x71, u64::from(last + 2), b"after")]);
    if let WormDbPushEvent::BlockApplied {
        is_irreversible,
        lib_block_num,
        ..
    } = &mut after
    {
        *is_irreversible = true;
        *lib_block_num = last + 2;
    }
    assert!(handle.try_enqueue(after));
    wait_until(Duration::from_secs(5), || {
        stats.snapshot().blocks_pushed == u64::from(last) + 1
    })
    .await;
    wait_until(Duration::from_secs(2), || {
        stats.snapshot().queued_bytes == 0
    })
    .await;
    let snap = stats.snapshot();
    assert!(snap.gap_latched && !snap.gap_halted);
    assert_eq!(
        snap.gaps_total, 1,
        "the gated blocks before the gap must not turn it into a second discontinuity"
    );
    assert_eq!(snap.gap_first_missing_block, last + 1);
    handle.shutdown().await;

    let gaps = stored_gaps_list(&server.state, "antelope:");
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].reason, WormDbGapReason::QueueBytes);
    assert_eq!(gaps[0].first_missing_block, last + 1);
    assert_eq!(gaps[0].last_good_block, last);
    let mut expected_heads: Vec<u32> = (1..=last).collect();
    expected_heads.push(last + 2);
    assert_eq!(head_history(&server.state, "antelope:"), expected_heads);
    server.stop().await;
}

#[tokio::test]
async fn continue_mode_outage_drops_count_as_one_gap() {
    let addr = unused_loopback_addr().await;
    let cfg = WormDbPushConfig {
        queue_max_bytes: 8 * 1024,
        on_gap: Some(WormDbGapPolicy::Continue),
        ..fast_reconnect_cfg(addr.to_string())
    };
    let handle = WormDbPushWorker::spawn(cfg).expect("spawn");
    let stats = handle.stats();
    let big = vec![0x5A; 1_500];

    let mut block = 1u32;
    while handle.try_enqueue(chained(block, vec![kv_row(0x72, u64::from(block), &big)])) {
        block += 1;
        assert!(block < 64, "the byte budget never refused a block");
    }
    let first_missing = block;
    // The outage goes on: every block is refused, while the fixed-size LIB advances in between
    // are still admitted. The worker wakes on every drop.
    const DROPPED_AFTER: u32 = 20;
    for _ in 0..DROPPED_AFTER {
        assert!(handle.try_enqueue(lib_advanced(first_missing - 1)));
        block += 1;
        assert!(!handle.try_enqueue(chained(block, vec![kv_row(0x72, u64::from(block), &big)])));
        let_worker_go_idle().await;
    }
    let during = stats.snapshot();
    assert!(!during.connected);
    assert_eq!(during.drops.queue_bytes, u64::from(DROPPED_AFTER) + 1);
    assert_eq!(
        during.gaps_total, 1,
        "one outage is one gap, not one per drop"
    );
    assert_eq!(during.gap_first_missing_block, first_missing);

    let server = MockWormServer::start_on(addr, MockServerConfig::default(), None).await;
    wait_until(Duration::from_secs(10), || {
        let snap = stats.snapshot();
        snap.blocks_pushed == u64::from(first_missing - 1) && snap.queued_bytes == 0
    })
    .await;
    block += 1;
    assert!(handle.try_enqueue(chained(block, vec![kv_row(0x72, u64::from(block), b"x")])));
    wait_until(Duration::from_secs(5), || {
        stats.snapshot().blocks_pushed == u64::from(first_missing)
    })
    .await;
    assert_eq!(stats.snapshot().gaps_total, 1);
    handle.shutdown().await;

    let gaps = stored_gaps_list(&server.state, "antelope:");
    assert_eq!(gaps.len(), 1, "exactly one meta:gaps entry for the outage");
    assert_eq!(gaps[0].first_missing_block, first_missing);
    assert_eq!(gaps[0].last_good_block, first_missing - 1);
    server.stop().await;
}

#[tokio::test]
async fn continue_mode_outage_bounds_and_coalesces_lib_advances() {
    let addr = unused_loopback_addr().await;
    let queue_max_bytes = 8 * 1024;
    let cfg = WormDbPushConfig {
        queue_max_bytes,
        on_gap: Some(WormDbGapPolicy::Continue),
        ..fast_reconnect_cfg(addr.to_string())
    };
    let handle = WormDbPushWorker::spawn(cfg).expect("spawn");
    let stats = handle.stats();
    let big = vec![0x5A; 1_500];

    // Saturate the byte budget with blocks while WormDB is unreachable.
    let mut block = 1u32;
    while handle.try_enqueue(chained(block, vec![kv_row(0x73, u64::from(block), &big)])) {
        block += 1;
        assert!(block < 64, "the byte budget never refused a block");
    }
    let last_block = block - 1;
    let bound = control_event_byte_limit(u64::try_from(queue_max_bytes).unwrap());

    // A long outage: one LIB advance per block, far more than the budget could ever hold.
    const LIB_EVENTS: u32 = 10_000;
    const BATCH: u32 = 200;
    let mut lib = 0u32;
    for _ in 0..LIB_EVENTS / BATCH {
        for _ in 0..BATCH {
            lib += 1;
            assert!(
                handle.try_enqueue(lib_advanced(lib)),
                "LIB advance {lib} refused although the worker coalesces them"
            );
        }
        let_worker_go_idle().await;
        let queued = stats.snapshot().queued_bytes;
        assert!(
            queued <= bound,
            "queued bytes {queued} exceed the control-event bound {bound}"
        );
    }
    let during = stats.snapshot();
    assert!(!during.connected);
    assert_eq!(during.gaps_total, 1);
    assert_eq!(during.drops.queue_bytes, 1);

    let server = MockWormServer::start_on(addr, MockServerConfig::default(), None).await;
    wait_until(Duration::from_secs(10), || {
        let snap = stats.snapshot();
        snap.blocks_pushed == u64::from(last_block)
            && snap.last_pushed_block == lib
            && snap.queued_bytes == 0
    })
    .await;
    handle.shutdown().await;

    let lib_sets: Vec<u32> = server
        .state
        .lock()
        .unwrap()
        .set_history
        .iter()
        .filter(|(k, _, _)| k.as_slice() == b"antelope:meta:lib")
        .map(|(_, v, _)| {
            serde_json::from_slice::<WormDbLibWatermark>(v)
                .unwrap()
                .lib_block_num
        })
        .collect();
    assert_eq!(
        lib_sets,
        vec![lib],
        "the outage's LIB advances collapse into the newest one"
    );
    server.stop().await;
}

#[tokio::test]
async fn control_events_past_the_headroom_are_dropped_as_queue_bytes() {
    // The worker never runs while the reverts are enqueued, so nothing is released: control
    // events may exceed the block budget only by the fixed headroom.
    let addr = unused_loopback_addr().await;
    let queue_max_bytes = 4 * 1024;
    let cfg = WormDbPushConfig {
        queue_max_bytes,
        on_gap: Some(WormDbGapPolicy::Continue),
        ..fast_reconnect_cfg(addr.to_string())
    };
    let handle = WormDbPushWorker::spawn(cfg).expect("spawn");
    let stats = handle.stats();
    let bound = control_event_byte_limit(u64::try_from(queue_max_bytes).unwrap());
    let revert_bytes = u64::try_from(
        WormDbPushEvent::BlockReverted {
            block_num: 2,
            block_id: block_id(2),
            new_head_block_num: 1,
            new_head_block_id: block_id(1),
            restore: Vec::new(),
        }
        .approximate_size_bytes(),
    )
    .unwrap();
    // Reverts are never coalesced; enqueue them without letting the worker run.
    let mut accepted = 0u64;
    for n in 0..2 * bound / revert_bytes {
        let block_num = u32::try_from(n).unwrap() + 2;
        if !handle.try_enqueue(WormDbPushEvent::BlockReverted {
            block_num,
            block_id: block_id(block_num),
            new_head_block_num: block_num - 1,
            new_head_block_id: block_id(block_num - 1),
            restore: Vec::new(),
        }) {
            break;
        }
        accepted += 1;
    }
    assert_eq!(accepted, bound / revert_bytes);
    let snap = stats.snapshot();
    assert!(snap.queued_bytes <= bound);
    assert_eq!(snap.drops.queue_bytes, 1);
    assert!(snap.gap_latched);
    handle.shutdown().await;
}

#[tokio::test]
async fn revert_too_large_for_headroom_is_enqueued_without_its_restore_list() {
    // The worker never runs while these are enqueued. A revert whose core restore list does not
    // fit the control headroom is still enqueued, without the list (the undo journal rolls the
    // block back), instead of being dropped as a queue-bytes gap.
    let addr = unused_loopback_addr().await;
    let queue_max_bytes = 4 * 1024;
    let cfg = WormDbPushConfig {
        queue_max_bytes,
        ..fast_reconnect_cfg(addr.to_string())
    };
    let handle = WormDbPushWorker::spawn(cfg).expect("spawn");
    let stats = handle.stats();
    let bound = control_event_byte_limit(u64::try_from(queue_max_bytes).unwrap());
    assert!(handle.try_enqueue(chained(2, vec![kv_row(0x9D, 1, b"x")])));
    let big = vec![0u8; usize::try_from(bound).unwrap()];
    let event = reverted(2, block_id(2), block_id(1), vec![kv_row(0x9D, 1, &big)]);
    assert!(u64::try_from(event.approximate_size_bytes()).unwrap() > bound);
    assert!(handle.try_enqueue(event));
    let snap = stats.snapshot();
    assert_eq!(snap.drops.queue_bytes, 0);
    assert!(!snap.gap_latched);
    assert!(snap.queued_bytes <= bound);
    handle.shutdown().await;
}

#[tokio::test]
async fn continue_mode_marker_keeps_last_good_block_of_rejection() {
    let addr = unused_loopback_addr().await;
    let cfg = WormDbPushConfig {
        on_gap: Some(WormDbGapPolicy::Continue),
        ..fast_reconnect_cfg(addr.to_string())
    };
    let handle = WormDbPushWorker::spawn(cfg).expect("spawn");
    let stats = handle.stats();

    // Queued during an outage, so they go out as one pipelined burst on reconnect.
    assert!(handle.try_enqueue(chained(10, vec![kv_row(0x10, 10, b"ten")])));
    assert!(handle.try_enqueue(applied_block(
        11,
        block_id(11),
        block_id(10),
        vec![kv_row(0x10, 11, b"eleven")],
        vec![sample_action(1_100, 0x10, 0x10, 0x20)],
    )));
    assert!(handle.try_enqueue(chained(12, vec![kv_row(0x10, 12, b"twelve")])));
    let_worker_go_idle().await;

    let server = MockWormServer::start_on(
        addr,
        MockServerConfig {
            reject_set_key_containing: Some(b"action:11:".to_vec()),
            ..MockServerConfig::default()
        },
        None,
    )
    .await;
    wait_until(Duration::from_secs(5), || {
        !stored_gaps_list(&server.state, "antelope:").is_empty()
            && stats.snapshot().queued_bytes == 0
    })
    .await;
    handle.shutdown().await;

    let gaps = stored_gaps_list(&server.state, "antelope:");
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].reason, WormDbGapReason::RowRejected);
    assert_eq!(gaps[0].first_missing_block, 11);
    assert_eq!(
        gaps[0].last_good_block, 10,
        "block 12 finished after the rejection but before the marker was written"
    );
    assert_eq!(stats.snapshot().gap_last_good_block, 10);
    server.stop().await;
}

#[tokio::test]
async fn rejected_event_in_burst_halts_before_later_events_of_that_burst() {
    let addr = unused_loopback_addr().await;
    let cfg = WormDbPushConfig {
        queue_max_bytes: 4_096,
        ..fast_reconnect_cfg(addr.to_string())
    };
    let handle = WormDbPushWorker::spawn(cfg).expect("spawn");
    let stats = handle.stats();

    // Queued during an outage, so they go out as one pipelined burst on reconnect.
    assert!(handle.try_enqueue(chained(10, vec![kv_row(0x10, 10, b"ten")])));
    assert!(handle.try_enqueue(applied_block(
        11,
        block_id(11),
        block_id(10),
        vec![kv_row(0x10, 11, b"eleven")],
        vec![sample_action(1_100, 0x10, 0x10, 0x20)],
    )));
    assert!(handle.try_enqueue(chained(12, vec![kv_row(0x10, 12, b"twelve")])));
    let_worker_go_idle().await;
    // A later sender-side drop queues a receive-side gap behind the three blocks.
    assert!(!handle.try_enqueue(chained(13, vec![kv_row(0x10, 13, &[0x13; 4_000])])));
    assert_eq!(stats.snapshot().gap_first_missing_block, 13);

    let server = MockWormServer::start_on(
        addr,
        MockServerConfig {
            reject_set_key_containing: Some(b"action:11:".to_vec()),
            ..MockServerConfig::default()
        },
        None,
    )
    .await;
    wait_until(Duration::from_secs(5), || {
        stored_gap_marker(&server.state, "antelope:").is_some()
    })
    .await;
    handle.shutdown().await;

    let marker = stored_gap_marker(&server.state, "antelope:").unwrap();
    assert_eq!(marker.reason, WormDbGapReason::RowRejected);
    assert_eq!(marker.first_missing_block, 11);
    assert_eq!(
        marker.last_good_block, 10,
        "block 12 follows the rejected block and must not count as delivered"
    );
    let snap = stats.snapshot();
    assert_eq!(snap.blocks_pushed, 1);
    assert_eq!(snap.last_pushed_block, 10);
    assert_eq!(
        snap.gap_first_missing_block, 11,
        "the earliest missing block"
    );
    assert_eq!(snap.gap_last_good_block, 10);
    server.stop().await;
}

#[test]
fn queue_capacity_above_channel_limit_is_refused() {
    let cfg = WormDbPushConfig {
        queue_capacity: usize::MAX,
        ..WormDbPushConfig::default()
    };
    assert!(matches!(
        cfg.validate(),
        Err(WormWireError::InvalidConfig(msg)) if msg.contains("queue_capacity")
    ));
}

// ============================================================================
// 6. PRR-079: exact fork rollback in reversible KV mode (undo journal)
// ============================================================================

const PFX: &str = "antelope:";

/// Row key relative to the prefix, as stored in undo records.
fn rel_row(code: u64, primary_key: u64) -> String {
    String::from_utf8(row_key("", code, primary_key)).unwrap()
}

fn full_key(rel: &str) -> Vec<u8> {
    format!("{PFX}{rel}").into_bytes()
}

fn stored(state: &Arc<Mutex<MockWormState>>, key: &[u8]) -> Option<Vec<u8>> {
    state.lock().unwrap().kv.get(key).map(|e| e.value.clone())
}

fn set_values(state: &Arc<Mutex<MockWormState>>, key: &[u8]) -> Vec<Vec<u8>> {
    state
        .lock()
        .unwrap()
        .set_history
        .iter()
        .filter(|(k, _, _)| k.as_slice() == key)
        .map(|(_, v, _)| v.clone())
        .collect()
}

fn get_count(state: &Arc<Mutex<MockWormState>>, key: &[u8]) -> usize {
    state
        .lock()
        .unwrap()
        .get_history
        .iter()
        .filter(|k| k.as_slice() == key)
        .count()
}

fn delete_row(code: u64, primary_key: u64) -> WormDbMutationRecord {
    WormDbMutationRecord::delete(
        StorageSlot::KeyValue as u8,
        encode_primary_row_key(code, 1, 1, primary_key).to_vec(),
    )
}

fn reverted(
    block_num: u32,
    reverted_id: Checksum256,
    new_head_id: Checksum256,
    restore: Vec<WormDbMutationRecord>,
) -> WormDbPushEvent {
    WormDbPushEvent::BlockReverted {
        block_num,
        block_id: reverted_id,
        new_head_block_num: block_num - 1,
        new_head_block_id: new_head_id,
        restore,
    }
}

fn fork_id(block_num: u32, fork: u8) -> Checksum256 {
    let mut bytes = block_id(block_num).0;
    bytes[30] = fork;
    Checksum256::from_bytes(bytes)
}

fn undo_entry(record: &WormDbUndoRecord) -> (String, Vec<u8>) {
    (
        format!("{PFX}undo:{}", record.block_num),
        encode_undo_record(record).unwrap(),
    )
}

async fn seeded_server(entries: &[(&str, Vec<u8>)]) -> (MockWormServer, Arc<Mutex<MockWormState>>) {
    let state = seeded_state(entries);
    let server = MockWormServer::start_on(
        "127.0.0.1:0".parse().unwrap(),
        MockServerConfig::default(),
        Some(Arc::clone(&state)),
    )
    .await;
    (server, state)
}

#[test]
fn undo_record_codec_round_trips_and_rejects_bad_input() {
    let record = WormDbUndoRecord {
        block_num: 77,
        block_id: block_id(77),
        previous_id: block_id(76),
        timestamp_us: -5,
        producer: 0xAB,
        lib_block_num: 75,
        action_keys: vec!["action:77:1".to_owned(), "action:77:2".to_owned()],
        row_preimages: vec![
            (rel_row(0x10, 1), Some(b"prior".to_vec())),
            (rel_row(0x10, 2), None),
            (rel_row(0x10, 3), Some(Vec::new())),
        ],
    };
    let bytes = encode_undo_record(&record).unwrap();
    assert_eq!(decode_undo_record(&bytes).unwrap(), record);

    let mut bad_version = bytes.clone();
    bad_version[0] = 0x7F;
    assert!(decode_undo_record(&bad_version).is_err());
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(decode_undo_record(&trailing).is_err());
    assert!(decode_undo_record(&bytes[..bytes.len() - 1]).is_err());
}

#[tokio::test]
async fn kv_revert_restores_prior_row_values_and_deletes_actions() {
    let r_key = full_key(&rel_row(0x90, 1));
    let k_key = full_key(&rel_row(0x90, 2));
    let (server, state) = seeded_server(&[
        (std::str::from_utf8(&r_key).unwrap(), b"a0".to_vec()),
        (std::str::from_utf8(&k_key).unwrap(), b"k0".to_vec()),
    ])
    .await;
    let handle = WormDbPushWorker::spawn(fast_reconnect_cfg(server.endpoint())).expect("spawn");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;

    // Fork block 10A: updates R, deletes K, records an action. Then 10A is reverted (without
    // core pre-images: the journal alone restores it) and the winning 10B touches other rows.
    let id_10a = fork_id(10, 0xA);
    assert!(handle.try_enqueue(applied_block(
        10,
        id_10a,
        block_id(9),
        vec![kv_row(0x90, 1, b"a1"), delete_row(0x90, 2)],
        vec![sample_action(7, 0x90, 0x90, 0x91)],
    )));
    assert!(handle.try_enqueue(reverted(10, id_10a, block_id(9), Vec::new())));
    assert!(handle.try_enqueue(chained(10, vec![kv_row(0x90, 3, b"other")])));
    wait_until(Duration::from_secs(2), || {
        let s = stats.snapshot();
        s.blocks_pushed == 2 && s.reverts_pushed == 1
    })
    .await;

    assert_eq!(
        set_values(&state, &r_key),
        vec![b"a1".to_vec(), b"a0".to_vec()]
    );
    assert_eq!(stored(&state, &r_key).as_deref(), Some(b"a0".as_slice()));
    assert_eq!(stored(&state, &k_key).as_deref(), Some(b"k0".as_slice()));
    assert!(stored(&state, &full_key("action:10:7")).is_none());
    // `undo:10` now belongs to the winning block.
    let undo_10 = decode_undo_record(&stored(&state, &full_key("undo:10")).unwrap()).unwrap();
    assert_eq!(undo_10.block_id, block_id(10));
    let snap = stats.snapshot();
    assert!(!snap.gap_latched);
    assert_eq!(snap.revert_rows_restored, 2);
    assert_eq!(snap.undo_records, 1);
    assert!(snap.undo_commands_sent > 0);

    // Once irreversible, the undo record is deleted.
    assert!(handle.try_enqueue(lib_advanced(10)));
    wait_until(Duration::from_secs(2), || {
        stored(&state, &full_key("undo:10")).is_none()
    })
    .await;
    wait_until(Duration::from_secs(2), || {
        stats.snapshot().undo_records == 0
    })
    .await;
    handle.shutdown().await;
    server.stop().await;
}

#[tokio::test]
async fn kv_revert_prefers_core_restore_preimages_and_applies_filters() {
    let r_key = full_key(&rel_row(0x90, 1));
    let foreign_key = full_key(&rel_row(0x99, 1));
    // WormDB holds a value the chain never had (for example written by another tool): only the
    // core pre-image says what the row was before the block.
    let (server, state) =
        seeded_server(&[(std::str::from_utf8(&r_key).unwrap(), b"stale".to_vec())]).await;
    let cfg = WormDbPushConfig {
        contract_codes: vec![0x90],
        ..fast_reconnect_cfg(server.endpoint())
    };
    let handle = WormDbPushWorker::spawn(cfg).expect("spawn");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;

    assert!(handle.try_enqueue(chained(20, vec![kv_row(0x90, 1, b"a1")])));
    wait_until(Duration::from_secs(2), || {
        stats.snapshot().blocks_pushed == 1
    })
    .await;
    assert!(handle.try_enqueue(reverted(
        20,
        block_id(20),
        block_id(19),
        vec![kv_row(0x90, 1, b"a0"), kv_row(0x99, 1, b"not-mine")],
    )));
    wait_until(Duration::from_secs(2), || {
        stats.snapshot().reverts_pushed == 1
    })
    .await;

    assert_eq!(stored(&state, &r_key).as_deref(), Some(b"a0".as_slice()));
    assert!(
        stored(&state, &foreign_key).is_none(),
        "a filtered-out contract row is never written"
    );
    assert!(!stats.snapshot().gap_latched);
    handle.shutdown().await;
    server.stop().await;
}

#[tokio::test]
async fn kv_revert_chained_blocks_use_local_preimages() {
    let r_key = full_key(&rel_row(0x91, 1));
    // Everything is queued while WormDB is down, so the four events go out as one burst.
    let addr = unused_loopback_addr().await;
    let handle = WormDbPushWorker::spawn(fast_reconnect_cfg(addr.to_string())).expect("spawn");
    let stats = handle.stats();
    assert!(handle.try_enqueue(chained(20, vec![kv_row(0x91, 1, b"b1")])));
    assert!(handle.try_enqueue(chained(21, vec![kv_row(0x91, 1, b"b2")])));
    assert!(handle.try_enqueue(reverted(21, block_id(21), block_id(20), Vec::new())));
    assert!(handle.try_enqueue(reverted(20, block_id(20), block_id(19), Vec::new())));

    let state = seeded_state(&[(std::str::from_utf8(&r_key).unwrap(), b"b0".to_vec())]);
    let server =
        MockWormServer::start_on(addr, MockServerConfig::default(), Some(Arc::clone(&state))).await;
    wait_until(Duration::from_secs(5), || {
        stats.snapshot().reverts_pushed == 2
    })
    .await;

    assert_eq!(
        set_values(&state, &r_key),
        vec![
            b"b1".to_vec(),
            b"b2".to_vec(),
            b"b1".to_vec(),
            b"b0".to_vec()
        ],
        "each revert restores the value before its own block"
    );
    assert_eq!(
        get_count(&state, &r_key),
        1,
        "the second block's pre-image comes from the first block, not from WormDB"
    );
    assert!(!stats.snapshot().gap_latched);
    handle.shutdown().await;
    server.stop().await;
}

#[tokio::test]
async fn kv_replay_after_reconnect_does_not_recapture_preimage() {
    let r_key = full_key(&rel_row(0x92, 1));
    let state = seeded_state(&[(std::str::from_utf8(&r_key).unwrap(), b"v0".to_vec())]);
    let server = MockWormServer::start_on(
        "127.0.0.1:0".parse().unwrap(),
        MockServerConfig {
            // WormDB applies R = v1, then the connection breaks before the burst completes.
            drop_after_set_key_containing: Some(r_key.clone()),
            ..MockServerConfig::default()
        },
        Some(Arc::clone(&state)),
    )
    .await;
    let handle = WormDbPushWorker::spawn(fast_reconnect_cfg(server.endpoint())).expect("spawn");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;

    assert!(handle.try_enqueue(chained(
        30,
        vec![kv_row(0x92, 1, b"v1"), kv_row(0x92, 2, b"s1")]
    )));
    wait_until(Duration::from_secs(5), || {
        stats.snapshot().blocks_pushed == 1
    })
    .await;
    assert!(stats.snapshot().reconnects >= 1, "the burst was replayed");

    assert!(handle.try_enqueue(reverted(30, block_id(30), block_id(29), Vec::new())));
    wait_until(Duration::from_secs(2), || {
        stats.snapshot().reverts_pushed == 1
    })
    .await;
    assert_eq!(
        stored(&state, &r_key).as_deref(),
        Some(b"v0".as_slice()),
        "the revert restores the value from before the first attempt"
    );
    assert_eq!(get_count(&state, &r_key), 1, "no second pre-image read");
    assert!(!stats.snapshot().gap_latched);
    handle.shutdown().await;
    server.stop().await;
}

#[tokio::test]
async fn kv_revert_without_undo_latches_gap() {
    // Neither the journal nor WormDB has an undo record for the reverted block.
    let (server, state) = seeded_server(&[]).await;
    let handle = WormDbPushWorker::spawn(fast_reconnect_cfg(server.endpoint())).expect("spawn");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;
    assert!(handle.try_enqueue(reverted(40, block_id(40), block_id(39), Vec::new())));
    wait_until(Duration::from_secs(2), || {
        stored_gap_marker(&state, PFX).is_some()
    })
    .await;
    let snap = stats.snapshot();
    assert!(snap.gap_latched && snap.gap_halted);
    assert_eq!(snap.gap_reason, Some(WormDbGapReason::RevertWithoutUndo));
    assert_eq!(snap.gap_first_missing_block, 40);
    let marker = stored_gap_marker(&state, PFX).unwrap();
    assert_eq!(marker.reason, WormDbGapReason::RevertWithoutUndo);
    assert!(
        !state
            .lock()
            .unwrap()
            .del_history
            .iter()
            .any(|k| k.starts_with(format!("{PFX}row:").as_bytes())),
        "rows are never deleted blindly"
    );
    handle.shutdown().await;
    server.stop().await;

    // The record persisted by an earlier process (or evicted from memory) is read from WormDB.
    let r_rel = rel_row(0x93, 1);
    let record = WormDbUndoRecord {
        block_num: 41,
        block_id: block_id(41),
        previous_id: block_id(40),
        timestamp_us: 41,
        producer: 1,
        lib_block_num: 39,
        action_keys: vec!["action:41:5".to_owned()],
        row_preimages: vec![(r_rel.clone(), Some(b"r40".to_vec()))],
    };
    let (undo_key, undo_val) = undo_entry(&record);
    let r_key = full_key(&r_rel);
    let (server, state) = seeded_server(&[
        (undo_key.as_str(), undo_val),
        (std::str::from_utf8(&r_key).unwrap(), b"r41".to_vec()),
        ("antelope:action:41:5", b"act".to_vec()),
    ])
    .await;
    let handle = WormDbPushWorker::spawn(fast_reconnect_cfg(server.endpoint())).expect("spawn");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;
    assert!(handle.try_enqueue(reverted(41, block_id(41), block_id(40), Vec::new())));
    wait_until(Duration::from_secs(2), || {
        stats.snapshot().reverts_pushed == 1
    })
    .await;
    assert_eq!(stored(&state, &r_key).as_deref(), Some(b"r40".as_slice()));
    assert!(stored(&state, &full_key("action:41:5")).is_none());
    assert!(stored(&state, undo_key.as_bytes()).is_none());
    assert!(!stats.snapshot().gap_latched);
    handle.shutdown().await;
    server.stop().await;
}

fn lib_json(lib_block_num: u32) -> Vec<u8> {
    serde_json::to_vec(&WormDbLibWatermark {
        lib_block_num,
        lib_block_id: block_id(lib_block_num),
        state_commitment: None,
    })
    .unwrap()
}

/// WormDB as a previous run left it: LIB 50, fork A blocks 51 and 52 applied with undo records.
fn fork_a_seed() -> Vec<(String, Vec<u8>)> {
    let r_rel = rel_row(0x94, 1);
    let s_rel = rel_row(0x94, 2);
    let undo_51 = WormDbUndoRecord {
        block_num: 51,
        block_id: fork_id(51, 0xA),
        previous_id: block_id(50),
        timestamp_us: 51,
        producer: 1,
        lib_block_num: 50,
        action_keys: vec!["action:51:1".to_owned()],
        row_preimages: vec![(r_rel.clone(), Some(b"r50".to_vec()))],
    };
    let undo_52 = WormDbUndoRecord {
        block_num: 52,
        block_id: fork_id(52, 0xA),
        previous_id: fork_id(51, 0xA),
        timestamp_us: 52,
        producer: 1,
        lib_block_num: 50,
        action_keys: vec!["action:52:2".to_owned()],
        row_preimages: vec![
            (r_rel.clone(), Some(b"r51a".to_vec())),
            (s_rel.clone(), None),
        ],
    };
    vec![
        (format!("{PFX}meta:head"), head_json(52, fork_id(52, 0xA))),
        (format!("{PFX}meta:lib"), lib_json(50)),
        undo_entry(&undo_51),
        undo_entry(&undo_52),
        (format!("{PFX}{r_rel}"), b"r52a".to_vec()),
        (format!("{PFX}{s_rel}"), b"s52a".to_vec()),
        (format!("{PFX}action:51:1"), b"x".to_vec()),
        (format!("{PFX}action:52:2"), b"y".to_vec()),
    ]
}

async fn fork_a_server() -> (MockWormServer, Arc<Mutex<MockWormState>>) {
    let seed = fork_a_seed();
    let entries: Vec<(&str, Vec<u8>)> = seed.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
    seeded_server(&entries).await
}

#[tokio::test]
async fn kv_startup_divergence_unwinds_from_persisted_undo() {
    let (server, state) = fork_a_server().await;
    let r_key = full_key(&rel_row(0x94, 1));
    let s_key = full_key(&rel_row(0x94, 2));
    let handle = WormDbPushWorker::spawn(fast_reconnect_cfg(server.endpoint())).expect("spawn");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;

    // After the restart the node follows fork B from block 51.
    let id_51b = fork_id(51, 0xB);
    assert!(handle.try_enqueue(applied_block(
        51,
        id_51b,
        block_id(50),
        vec![kv_row(0x94, 1, b"r51b")],
        Vec::new(),
    )));
    wait_until(Duration::from_secs(2), || {
        stats.snapshot().blocks_pushed == 1
    })
    .await;

    let snap = stats.snapshot();
    assert!(!snap.gap_latched, "{:?}", snap.gap_reason);
    assert_eq!(snap.startup_unwound_blocks, 2);
    // Unwound 52 then 51 (R back to r50, S deleted, both action records gone), then 51B applied.
    assert_eq!(
        set_values(&state, &r_key),
        vec![b"r51a".to_vec(), b"r50".to_vec(), b"r51b".to_vec()]
    );
    assert_eq!(stored(&state, &r_key).as_deref(), Some(b"r51b".as_slice()));
    assert!(stored(&state, &s_key).is_none());
    assert!(stored(&state, &full_key("action:51:1")).is_none());
    assert!(stored(&state, &full_key("action:52:2")).is_none());
    assert!(stored(&state, &full_key("undo:52")).is_none());
    let undo_51 = decode_undo_record(&stored(&state, &full_key("undo:51")).unwrap()).unwrap();
    assert_eq!(undo_51.block_id, id_51b);
    assert_eq!(
        undo_51.row_preimages,
        vec![(rel_row(0x94, 1), Some(b"r50".to_vec()))]
    );
    assert_eq!(
        head_history(&state, PFX),
        vec![51, 50, 51],
        "meta:head follows each unwound block, then the applied one"
    );
    handle.shutdown().await;
    server.stop().await;
}

/// `fork_a_seed` (plus `extra` entries) behind a mock server built from `cfg`.
async fn fork_a_server_with(
    cfg: MockServerConfig,
    extra: &[(String, Vec<u8>)],
) -> (MockWormServer, Arc<Mutex<MockWormState>>) {
    let mut seed = fork_a_seed();
    seed.extend(extra.iter().cloned());
    let entries: Vec<(&str, Vec<u8>)> = seed.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
    let state = seeded_state(&entries);
    let server = MockWormServer::start_on(
        "127.0.0.1:0".parse().unwrap(),
        cfg,
        Some(Arc::clone(&state)),
    )
    .await;
    (server, state)
}

/// Applies 51B on top of the fork A seed and checks WormDB ends exactly as a clean unwind of
/// 52A and 51A followed by 51B leaves it. `r_sets` is every value written to R, in order (a
/// rollback interrupted after R's `SET` writes it again).
async fn apply_51b_and_check_fork_a_unwound(
    state: &Arc<Mutex<MockWormState>>,
    cfg: WormDbPushConfig,
    r_sets: &[&[u8]],
) {
    let r_key = full_key(&rel_row(0x94, 1));
    let s_key = full_key(&rel_row(0x94, 2));
    let handle = WormDbPushWorker::spawn(cfg).expect("spawn");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;
    let id_51b = fork_id(51, 0xB);
    assert!(handle.try_enqueue(applied_block(
        51,
        id_51b,
        block_id(50),
        vec![kv_row(0x94, 1, b"r51b")],
        Vec::new(),
    )));
    wait_until(Duration::from_secs(3), || {
        let snap = stats.snapshot();
        snap.blocks_pushed == 1 || snap.gap_latched
    })
    .await;

    let snap = stats.snapshot();
    assert!(
        !snap.gap_latched,
        "{:?} at {}",
        snap.gap_reason, snap.gap_first_missing_block
    );
    assert!(stored_gap_marker(state, PFX).is_none());
    assert_eq!(snap.blocks_pushed, 1);
    assert!(
        snap.reconnects >= 1,
        "the dropped connection was re-established"
    );
    assert_eq!(
        get_count(state, &full_key("meta:head")),
        2,
        "the reconnect re-probes meta:head"
    );
    assert_eq!(
        set_values(state, &r_key),
        r_sets.iter().map(|v| v.to_vec()).collect::<Vec<_>>()
    );
    assert_eq!(stored(state, &r_key).as_deref(), Some(b"r51b".as_slice()));
    assert!(stored(state, &s_key).is_none());
    assert!(stored(state, &full_key("action:51:1")).is_none());
    assert!(stored(state, &full_key("action:52:2")).is_none());
    assert!(stored(state, &full_key("undo:52")).is_none());
    let undo_51 = decode_undo_record(&stored(state, &full_key("undo:51")).unwrap()).unwrap();
    assert_eq!(undo_51.block_id, id_51b);
    assert_eq!(
        undo_51.row_preimages,
        vec![(rel_row(0x94, 1), Some(b"r50".to_vec()))]
    );
    let head: WormDbHeadWatermark =
        serde_json::from_slice(&stored(state, &full_key("meta:head")).unwrap()).unwrap();
    assert_eq!((head.block_num, head.block_id), (51, id_51b));
    assert_eq!(
        snap.undo_records, 1,
        "only undo:51 is left in WormDB, so only it is tracked"
    );
    handle.shutdown().await;
}

/// R's values in a clean unwind of 52A and 51A followed by 51B.
const FORK_A_R_SETS: [&[u8]; 3] = [b"r51a", b"r50", b"r51b"];

#[tokio::test]
async fn kv_startup_unwind_interrupted_mid_burst_re_probes_and_finishes() {
    // The unwind burst of 52A and 51A reaches WormDB only up to 52A's `DEL undo:52` (52A is
    // fully rolled back and meta:head says 51A), then the connection drops. The reconnect must
    // re-read WormDB's state and unwind 51A, not report undo:52 as missing.
    let (server, state) = fork_a_server_with(
        MockServerConfig {
            drop_after_del_key_containing: Some(full_key("undo:52")),
            ..MockServerConfig::default()
        },
        &[],
    )
    .await;
    let cfg = fast_reconnect_cfg(server.endpoint());
    apply_51b_and_check_fork_a_unwound(&state, cfg, &FORK_A_R_SETS).await;
    assert!(state.lock().unwrap().dropped_once);
    assert_eq!(
        head_history(&state, PFX),
        vec![51, 50, 51],
        "52A unwound once before the drop, 51A after the reconnect, then 51B"
    );
    server.stop().await;
}

#[tokio::test]
async fn kv_startup_unwind_interrupted_inside_the_second_block_re_probes_and_finishes() {
    // The unwind burst reaches WormDB through 52A's `DEL undo:52` and 51A's first row rollback
    // (R back to r50; R's first SET in the burst is 52A's), then the connection drops: undo:52 is
    // gone and meta:head still says 51A. The reconnect must unwind 51A again from undo:51.
    let (server, state) = fork_a_server_with(
        MockServerConfig {
            drop_after_set_key_containing: Some(full_key(&rel_row(0x94, 1))),
            drop_after_set_skip: 1,
            ..MockServerConfig::default()
        },
        &[],
    )
    .await;
    let cfg = fast_reconnect_cfg(server.endpoint());
    apply_51b_and_check_fork_a_unwound(&state, cfg, &[b"r51a", b"r50", b"r50", b"r51b"]).await;
    assert!(state.lock().unwrap().dropped_once);
    assert_eq!(
        head_history(&state, PFX),
        vec![51, 50, 51],
        "52A unwound before the drop, 51A's meta:head written after the reconnect, then 51B"
    );
    server.stop().await;
}

#[tokio::test]
async fn kv_startup_unwind_interrupted_then_unusable_head_reply_latches_a_gap() {
    // The unwind burst drops after 52A's `DEL undo:52` (meta:head now says 51A), and the
    // re-probe's meta:head read is refused. WormDB still holds 51A, which the node does not
    // follow, and the worker cannot unwind it without a usable head: it must latch a gap, not
    // push 51B over 51A (that would leave 51A's action key and rewrite undo:51 with 51A's
    // value of R as 51B's pre-image).
    let (server, state) = fork_a_server_with(
        MockServerConfig {
            drop_after_del_key_containing: Some(full_key("undo:52")),
            reject_get_key_containing: Some(full_key("meta:head")),
            reject_get_skip: 1,
            ..MockServerConfig::default()
        },
        &[],
    )
    .await;
    let handle = WormDbPushWorker::spawn(fast_reconnect_cfg(server.endpoint())).expect("spawn");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;
    assert!(handle.try_enqueue(applied_block(
        51,
        fork_id(51, 0xB),
        block_id(50),
        vec![kv_row(0x94, 1, b"r51b")],
        Vec::new(),
    )));
    wait_until(Duration::from_secs(3), || {
        let snap = stats.snapshot();
        snap.blocks_pushed == 1 || snap.gap_latched
    })
    .await;

    let snap = stats.snapshot();
    assert!(snap.gap_latched, "the unusable re-probe must latch a gap");
    assert_eq!(snap.gap_reason, Some(WormDbGapReason::StartupDivergence));
    assert_eq!(snap.gap_first_missing_block, 51);
    assert_eq!(snap.blocks_pushed, 0, "51B is never written over 51A");
    wait_until(Duration::from_secs(2), || {
        stored_gap_marker(&state, PFX).is_some()
    })
    .await;
    let marker = stored_gap_marker(&state, PFX).expect("gap marker persisted");
    assert_eq!(marker.reason, WormDbGapReason::StartupDivergence);
    assert_eq!(marker.first_missing_block, 51);
    assert!(state.lock().unwrap().dropped_once);
    assert_eq!(
        get_count(&state, &full_key("meta:head")),
        2,
        "the reconnect re-probed meta:head"
    );
    // WormDB is exactly as the dropped burst left it: 52A unwound, 51A untouched.
    let seed: HashMap<String, Vec<u8>> = fork_a_seed().into_iter().collect();
    assert!(stored(&state, &full_key("undo:52")).is_none());
    assert_eq!(
        stored(&state, &full_key("undo:51")),
        seed.get(&format!("{PFX}undo:51")).cloned(),
        "undo:51 still holds 51A's record"
    );
    assert_eq!(
        stored(&state, &full_key("action:51:1")).as_deref(),
        Some(b"x".as_slice()),
        "51A's action key is still there"
    );
    assert_eq!(
        stored(&state, &full_key(&rel_row(0x94, 1))).as_deref(),
        Some(b"r51a".as_slice())
    );
    let head: WormDbHeadWatermark =
        serde_json::from_slice(&stored(&state, &full_key("meta:head")).unwrap()).unwrap();
    assert_eq!((head.block_num, head.block_id), (51, fork_id(51, 0xA)));
    handle.shutdown().await;
    server.stop().await;
}

#[tokio::test]
async fn kv_startup_probe_interrupted_after_clearing_gap_re_probes_head() {
    // clear_gap_on_start deletes the persisted marker, then the connection drops before the
    // probe's meta:head is used. The reconnect must still probe meta:head and unwind fork A.
    let marker = WormDbGapMarker {
        reason: WormDbGapReason::Discontinuity,
        first_missing_block: 40,
        last_good_block: 39,
        latched_at_unix_ms: 1,
        gaps_total: 1,
        on_gap: WormDbGapPolicy::Halt,
    };
    let (server, state) = fork_a_server_with(
        MockServerConfig {
            drop_after_del_key_containing: Some(full_key("meta:gap")),
            ..MockServerConfig::default()
        },
        &[(
            format!("{PFX}meta:gap"),
            serde_json::to_vec(&marker).unwrap(),
        )],
    )
    .await;
    let cfg = WormDbPushConfig {
        clear_gap_on_start: true,
        ..fast_reconnect_cfg(server.endpoint())
    };
    apply_51b_and_check_fork_a_unwound(&state, cfg, &FORK_A_R_SETS).await;
    assert!(state.lock().unwrap().dropped_once);
    assert_eq!(head_history(&state, PFX), vec![51, 50, 51]);
    server.stop().await;
}

#[tokio::test]
async fn kv_and_exec_startup_unwind_tells_the_procedure_about_unwound_blocks() {
    let (server, state) = fork_a_server().await;
    let cfg = WormDbPushConfig {
        mode: WormDbPushMode::KvAndExec {
            procedure: "dual_proc".to_owned(),
        },
        ..fast_reconnect_cfg(server.endpoint())
    };
    let handle = WormDbPushWorker::spawn(cfg).expect("spawn");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;
    assert!(handle.try_enqueue(applied_block(
        51,
        fork_id(51, 0xB),
        block_id(50),
        vec![kv_row(0x94, 1, b"r51b")],
        Vec::new(),
    )));
    wait_until(Duration::from_secs(2), || {
        stats.snapshot().blocks_pushed == 1
    })
    .await;
    assert_eq!(stats.snapshot().startup_unwound_blocks, 2);
    let execs = state.lock().unwrap().exec_history.clone();
    let kinds: Vec<(u8, u32)> = execs
        .iter()
        .map(|e| {
            (
                e.args[0][0],
                u32::from_be_bytes(e.args[1].as_slice().try_into().unwrap()),
            )
        })
        .collect();
    assert_eq!(
        kinds,
        vec![
            (EXEC_EVENT_KIND_BLOCK_REVERTED, 52),
            (EXEC_EVENT_KIND_BLOCK_REVERTED, 51),
            (EXEC_EVENT_KIND_BLOCK_APPLIED, 51),
        ]
    );
    assert_eq!(execs[0].args[2], fork_id(52, 0xA).as_bytes().to_vec());
    let to_51a = decode_exec_block_reverted(&execs[0].args[3]).unwrap();
    assert_eq!(to_51a.new_head_block_num, 51);
    assert_eq!(to_51a.new_head_block_id, fork_id(51, 0xA));
    let to_50 = decode_exec_block_reverted(&execs[1].args[3]).unwrap();
    assert_eq!(to_50.new_head_block_num, 50);
    assert_eq!(to_50.new_head_block_id, block_id(50));
    handle.shutdown().await;
    server.stop().await;
}

#[tokio::test]
async fn kv_startup_replay_reuses_stored_preimages_and_unwinds_at_divergence() {
    let (server, state) = fork_a_server().await;
    let r_key = full_key(&rel_row(0x94, 1));
    let s_key = full_key(&rel_row(0x94, 2));
    let handle = WormDbPushWorker::spawn(fast_reconnect_cfg(server.endpoint())).expect("spawn");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;

    // The node replays 51A (same block WormDB holds), then switches to 52B.
    let id_51a = fork_id(51, 0xA);
    let id_52b = fork_id(52, 0xB);
    assert!(handle.try_enqueue(applied_block(
        51,
        id_51a,
        block_id(50),
        vec![kv_row(0x94, 1, b"r51a")],
        Vec::new(),
    )));
    assert!(handle.try_enqueue(applied_block(
        52,
        id_52b,
        id_51a,
        vec![kv_row(0x94, 1, b"r52b")],
        Vec::new(),
    )));
    wait_until(Duration::from_secs(2), || {
        stats.snapshot().blocks_pushed == 2
    })
    .await;
    assert_eq!(stats.snapshot().startup_unwound_blocks, 1);
    assert!(stored(&state, &s_key).is_none(), "52A's row was unwound");
    assert!(stored(&state, &full_key("action:52:2")).is_none());
    assert_eq!(stored(&state, &r_key).as_deref(), Some(b"r52b".as_slice()));

    // Reverting both blocks walks R back to its value before 51A. The replayed 51A kept the
    // stored pre-image (r50); reading it again at replay time would have returned r52a.
    assert!(handle.try_enqueue(reverted(52, id_52b, id_51a, Vec::new())));
    assert!(handle.try_enqueue(reverted(51, id_51a, block_id(50), Vec::new())));
    wait_until(Duration::from_secs(2), || {
        stats.snapshot().reverts_pushed == 2
    })
    .await;
    assert_eq!(stored(&state, &r_key).as_deref(), Some(b"r50".as_slice()));
    assert!(stored(&state, &full_key("action:51:1")).is_none());
    assert!(stored(&state, &full_key("undo:51")).is_none());
    assert!(stored(&state, &full_key("undo:52")).is_none());
    assert!(!stats.snapshot().gap_latched);
    handle.shutdown().await;
    server.stop().await;
}

#[tokio::test]
async fn kv_startup_divergence_without_records_latches_gap() {
    // meta:head says 52A, the records are missing (written by an older node), and the node
    // replays a different block 52: WormDB cannot be unwound, so the gap is visible.
    let (server, state) = seeded_server(&[
        ("antelope:meta:head", head_json(52, fork_id(52, 0xA))),
        ("antelope:meta:lib", lib_json(50)),
    ])
    .await;
    let handle = WormDbPushWorker::spawn(fast_reconnect_cfg(server.endpoint())).expect("spawn");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;
    assert!(handle.try_enqueue(chained(51, Vec::new())));
    assert!(handle.try_enqueue(chained(52, Vec::new())));
    wait_until(Duration::from_secs(2), || {
        stored_gap_marker(&state, PFX).is_some()
    })
    .await;
    let snap = stats.snapshot();
    assert_eq!(snap.gap_reason, Some(WormDbGapReason::StartupDivergence));
    assert_eq!(snap.gap_first_missing_block, 52);
    handle.shutdown().await;
    server.stop().await;
}

/// WormDB as a run that stopped while writing block 51A left it: `undo:51` and part of 51A's
/// writes (R and its action record) are stored, but `meta:head` still says 50.
fn half_written_51a_seed() -> Vec<(String, Vec<u8>)> {
    let r_rel = rel_row(0x96, 1);
    let undo_51 = WormDbUndoRecord {
        block_num: 51,
        block_id: fork_id(51, 0xA),
        previous_id: block_id(50),
        timestamp_us: 51,
        producer: 1,
        lib_block_num: 49,
        action_keys: vec!["action:51:1".to_owned()],
        row_preimages: vec![(r_rel.clone(), Some(b"r50".to_vec()))],
    };
    vec![
        (format!("{PFX}meta:head"), head_json(50, block_id(50))),
        (format!("{PFX}meta:lib"), lib_json(49)),
        undo_entry(&undo_51),
        (format!("{PFX}{r_rel}"), b"r51a".to_vec()),
        (format!("{PFX}action:51:1"), b"x".to_vec()),
    ]
}

async fn half_written_51a_server() -> (MockWormServer, Arc<Mutex<MockWormState>>) {
    let seed = half_written_51a_seed();
    let entries: Vec<(&str, Vec<u8>)> = seed.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
    seeded_server(&entries).await
}

#[tokio::test]
async fn kv_startup_unwinds_half_written_block_above_meta_head() {
    let (server, state) = half_written_51a_server().await;
    let r_key = full_key(&rel_row(0x96, 1));
    let s_key = full_key(&rel_row(0x96, 2));
    let handle = WormDbPushWorker::spawn(fast_reconnect_cfg(server.endpoint())).expect("spawn");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;

    // The node now follows 51B (same parent as the half-written 51A), touching another row.
    let id_51b = fork_id(51, 0xB);
    assert!(handle.try_enqueue(applied_block(
        51,
        id_51b,
        block_id(50),
        vec![kv_row(0x96, 2, b"s51b")],
        Vec::new(),
    )));
    wait_until(Duration::from_secs(2), || {
        stats.snapshot().blocks_pushed == 1
    })
    .await;

    let snap = stats.snapshot();
    assert!(!snap.gap_latched, "{:?}", snap.gap_reason);
    assert_eq!(snap.startup_unwound_blocks, 1);
    assert_eq!(
        stored(&state, &r_key).as_deref(),
        Some(b"r50".as_slice()),
        "51A's partial row write is rolled back"
    );
    assert!(stored(&state, &full_key("action:51:1")).is_none());
    assert_eq!(stored(&state, &s_key).as_deref(), Some(b"s51b".as_slice()));
    let undo_51 = decode_undo_record(&stored(&state, &full_key("undo:51")).unwrap()).unwrap();
    assert_eq!(undo_51.block_id, id_51b, "51A's record is gone");
    assert_eq!(head_history(&state, PFX), vec![50, 51]);
    let head: WormDbHeadWatermark =
        serde_json::from_slice(&stored(&state, b"antelope:meta:head").unwrap()).unwrap();
    assert_eq!(head.block_id, id_51b);
    handle.shutdown().await;
    server.stop().await;
}

#[tokio::test]
async fn kv_startup_replay_of_half_written_block_reuses_its_record() {
    let (server, state) = half_written_51a_server().await;
    let r_key = full_key(&rel_row(0x96, 1));
    let handle = WormDbPushWorker::spawn(fast_reconnect_cfg(server.endpoint())).expect("spawn");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;

    // The node replays 51A, then reverts it without core pre-images.
    let id_51a = fork_id(51, 0xA);
    assert!(handle.try_enqueue(applied_block(
        51,
        id_51a,
        block_id(50),
        vec![kv_row(0x96, 1, b"r51a")],
        Vec::new(),
    )));
    wait_until(Duration::from_secs(2), || {
        stats.snapshot().blocks_pushed == 1
    })
    .await;
    assert_eq!(stats.snapshot().startup_unwound_blocks, 0);
    assert_eq!(
        get_count(&state, &r_key),
        0,
        "the stored pre-image is reused, not read back from WormDB"
    );
    let undo_51 = decode_undo_record(&stored(&state, &full_key("undo:51")).unwrap()).unwrap();
    assert_eq!(
        undo_51.row_preimages,
        vec![(rel_row(0x96, 1), Some(b"r50".to_vec()))],
        "the persisted record keeps the value from before the first attempt"
    );

    assert!(handle.try_enqueue(reverted(51, id_51a, block_id(50), Vec::new())));
    wait_until(Duration::from_secs(2), || {
        stats.snapshot().reverts_pushed == 1
    })
    .await;
    assert_eq!(stored(&state, &r_key).as_deref(), Some(b"r50".as_slice()));
    assert!(stored(&state, &full_key("action:51:1")).is_none());
    assert!(stored(&state, &full_key("undo:51")).is_none());
    assert!(!stats.snapshot().gap_latched);
    handle.shutdown().await;
    server.stop().await;
}

#[tokio::test]
async fn kv_startup_resume_above_head_deletes_previous_run_undo_keys() {
    let (server, state) = fork_a_server().await;
    let handle = WormDbPushWorker::spawn(fast_reconnect_cfg(server.endpoint())).expect("spawn");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;

    // A normal resume: the first block extends the stored head, then LIB passes every block
    // (both go out in one burst, so the LIB advance also deletes the record written with it).
    assert!(handle.try_enqueue(applied_block(
        53,
        block_id(53),
        fork_id(52, 0xA),
        Vec::new(),
        Vec::new(),
    )));
    assert!(handle.try_enqueue(lib_advanced(53)));
    wait_until(Duration::from_secs(2), || {
        stored(&state, &full_key("undo:51")).is_none()
            && stored(&state, &full_key("undo:52")).is_none()
            && stored(&state, &full_key("undo:53")).is_none()
    })
    .await;
    wait_until(Duration::from_secs(2), || {
        stats.snapshot().undo_records == 0
    })
    .await;
    let snap = stats.snapshot();
    assert!(!snap.gap_latched, "{:?}", snap.gap_reason);
    assert_eq!(snap.startup_unwound_blocks, 0);
    handle.shutdown().await;
    server.stop().await;
}

#[tokio::test]
async fn kv_revert_of_block_evicted_by_journal_byte_cap_reads_undo_back() {
    let r_key = full_key(&rel_row(0x97, 1));
    let (server, state) =
        seeded_server(&[(std::str::from_utf8(&r_key).unwrap(), vec![0u8; 512])]).await;
    // A tiny byte budget caps the in-memory journal at about two records.
    let cap = 2_048usize;
    let cfg = WormDbPushConfig {
        queue_max_bytes: cap,
        ..fast_reconnect_cfg(server.endpoint())
    };
    let handle = WormDbPushWorker::spawn(cfg).expect("spawn");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;

    for (pushed, n) in (1u64..).zip(100u32..=105) {
        let value = [u8::try_from(n - 99).unwrap(); 512];
        assert!(handle.try_enqueue(chained(n, vec![kv_row(0x97, 1, &value)])));
        wait_until(Duration::from_secs(2), || {
            stats.snapshot().blocks_pushed == pushed
        })
        .await;
        let bytes = stats.snapshot().undo_journal_bytes;
        assert!(bytes > 0 && bytes <= cap as u64, "journal bytes {bytes}");
    }
    let snap = stats.snapshot();
    assert!(
        snap.undo_journal_evictions >= 3,
        "{}",
        snap.undo_journal_evictions
    );
    assert_eq!(snap.undo_records, 6, "evicted records stay persisted");

    // Revert every block, newest first: evicted ones come back from `undo:{n}`.
    for n in (100u32..=105).rev() {
        assert!(handle.try_enqueue(reverted(n, block_id(n), block_id(n - 1), Vec::new())));
    }
    wait_until(Duration::from_secs(5), || {
        stats.snapshot().reverts_pushed == 6
    })
    .await;
    assert_eq!(
        stored(&state, &r_key).as_deref(),
        Some([0u8; 512].as_slice()),
        "every revert restored the value before its block"
    );
    assert!(get_count(&state, &full_key("undo:100")) >= 1, "read back");
    assert!(stored(&state, &full_key("undo:100")).is_none());
    let snap = stats.snapshot();
    assert!(!snap.gap_latched, "{:?}", snap.gap_reason);
    assert_eq!(snap.undo_records, 0);
    assert_eq!(snap.undo_journal_bytes, 0);
    handle.shutdown().await;
    server.stop().await;
}

#[tokio::test]
async fn kv_startup_unwind_past_journal_byte_cap_stays_within_cap() {
    // A previous run left fork A blocks 51..=62 above LIB 50, each with an undo record of about
    // 700 bytes; the journal cap (2 KiB) holds only a few of them. The node now follows fork B
    // from 51, so all twelve blocks are unwound: records past the cap are read back from
    // WormDB in batches while the in-memory journal stays within the cap.
    let cap = 2_048usize;
    let shared_rel = rel_row(0x9A, 1);
    let value = |n: u32| vec![u8::try_from(n % 256).unwrap(); 300];
    let mut seed: Vec<(String, Vec<u8>)> = vec![
        (format!("{PFX}meta:head"), head_json(62, fork_id(62, 0xA))),
        (format!("{PFX}meta:lib"), lib_json(50)),
        (format!("{PFX}{shared_rel}"), value(62)),
    ];
    for n in 51u32..=62 {
        let own_rel = rel_row(0x9A, u64::from(n) + 100);
        let record = WormDbUndoRecord {
            block_num: n,
            block_id: fork_id(n, 0xA),
            previous_id: if n == 51 {
                block_id(50)
            } else {
                fork_id(n - 1, 0xA)
            },
            timestamp_us: i64::from(n),
            producer: 1,
            lib_block_num: 50,
            action_keys: vec![format!("action:{n}:{n}")],
            row_preimages: vec![
                (shared_rel.clone(), Some(value(n - 1))),
                (own_rel.clone(), None),
            ],
        };
        seed.push(undo_entry(&record));
        seed.push((format!("{PFX}{own_rel}"), b"own".to_vec()));
        seed.push((format!("{PFX}action:{n}:{n}"), b"a".to_vec()));
    }
    let entries: Vec<(&str, Vec<u8>)> = seed.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
    let (server, state) = seeded_server(&entries).await;
    let cfg = WormDbPushConfig {
        queue_max_bytes: cap,
        ..fast_reconnect_cfg(server.endpoint())
    };
    let handle = WormDbPushWorker::spawn(cfg).expect("spawn");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;

    assert!(handle.try_enqueue(applied_block(
        51,
        fork_id(51, 0xB),
        block_id(50),
        vec![kv_row(0x9A, 1, b"r51b")],
        Vec::new(),
    )));
    wait_until(Duration::from_secs(5), || {
        stats.snapshot().blocks_pushed == 1
    })
    .await;

    let snap = stats.snapshot();
    assert!(!snap.gap_latched, "{:?}", snap.gap_reason);
    assert_eq!(snap.startup_unwound_blocks, 12);
    assert!(
        snap.undo_journal_peak_bytes > 0 && snap.undo_journal_peak_bytes <= cap as u64,
        "journal peak {} over the {cap}-byte cap",
        snap.undo_journal_peak_bytes
    );
    // The newest record stayed in memory from the startup load; the oldest did not fit the cap
    // and was read back from WormDB when the unwind reached it.
    assert_eq!(get_count(&state, &full_key("undo:62")), 1);
    assert!(get_count(&state, &full_key("undo:51")) >= 2);
    // Every block was rolled back newest first, then 51B was applied.
    let shared_key = full_key(&shared_rel);
    let mut expected: Vec<Vec<u8>> = (50u32..=61).rev().map(value).collect();
    expected.push(b"r51b".to_vec());
    assert_eq!(set_values(&state, &shared_key), expected);
    for n in 51u32..=62 {
        let own_key = full_key(&rel_row(0x9A, u64::from(n) + 100));
        assert!(stored(&state, &own_key).is_none(), "row of block {n}");
        assert!(stored(&state, &full_key(&format!("action:{n}:{n}"))).is_none());
        if n > 51 {
            assert!(stored(&state, &full_key(&format!("undo:{n}"))).is_none());
        }
    }
    let mut heads: Vec<u32> = (50u32..=61).rev().collect();
    heads.push(51);
    assert_eq!(head_history(&state, PFX), heads);
    let undo_51 = decode_undo_record(&stored(&state, &full_key("undo:51")).unwrap()).unwrap();
    assert_eq!(undo_51.block_id, fork_id(51, 0xB));
    assert_eq!(
        undo_51.row_preimages,
        vec![(shared_rel.clone(), Some(value(50)))]
    );
    handle.shutdown().await;
    server.stop().await;
}

#[tokio::test]
async fn kv_startup_after_crash_during_replay_keeps_the_previous_window() {
    // A first run left LIB 30 and fork A up to 61A with undo records 41..=61. The next run
    // stopped during its startup replay after delivering 40A, so meta:head says 40A while
    // undo:41..=61 (chained from 40A), their rows and their action keys are still in WormDB.
    // This run replays 41A..=49A, then follows fork B at 50: 50A..=61A must be unwound. A stale
    // undo:62 from another fork does not extend 61A and stays out of the window.
    let shared_rel = rel_row(0x9B, 1);
    let value = |n: u32| format!("v{n}").into_bytes();
    let own_rel = |n: u32| rel_row(0x9B, u64::from(n) + 100);
    let mut seed: Vec<(String, Vec<u8>)> = vec![
        (format!("{PFX}meta:head"), head_json(40, fork_id(40, 0xA))),
        (format!("{PFX}meta:lib"), lib_json(30)),
        (format!("{PFX}{shared_rel}"), value(61)),
    ];
    for n in 41u32..=61 {
        let record = WormDbUndoRecord {
            block_num: n,
            block_id: fork_id(n, 0xA),
            previous_id: fork_id(n - 1, 0xA),
            timestamp_us: i64::from(n),
            producer: 1,
            lib_block_num: 30,
            action_keys: vec![format!("action:{n}:{n}")],
            row_preimages: vec![(shared_rel.clone(), Some(value(n - 1))), (own_rel(n), None)],
        };
        seed.push(undo_entry(&record));
        seed.push((format!("{PFX}{}", own_rel(n)), b"own".to_vec()));
        seed.push((format!("{PFX}action:{n}:{n}"), b"a".to_vec()));
    }
    seed.push(undo_entry(&WormDbUndoRecord {
        block_num: 62,
        block_id: fork_id(62, 0xC),
        previous_id: fork_id(61, 0xC),
        timestamp_us: 62,
        producer: 1,
        lib_block_num: 30,
        action_keys: Vec::new(),
        row_preimages: vec![(own_rel(62), None)],
    }));
    seed.push((format!("{PFX}{}", own_rel(62)), b"own".to_vec()));
    let entries: Vec<(&str, Vec<u8>)> = seed.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
    let (server, state) = seeded_server(&entries).await;
    let handle = WormDbPushWorker::spawn(fast_reconnect_cfg(server.endpoint())).expect("spawn");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;

    for n in 41u32..=49 {
        assert!(handle.try_enqueue(applied_block(
            n,
            fork_id(n, 0xA),
            fork_id(n - 1, 0xA),
            vec![
                kv_row(0x9B, 1, &value(n)),
                kv_row(0x9B, u64::from(n) + 100, b"own"),
            ],
            Vec::new(),
        )));
    }
    assert!(handle.try_enqueue(applied_block(
        50,
        fork_id(50, 0xB),
        fork_id(49, 0xA),
        vec![kv_row(0x9B, 1, b"v50b")],
        Vec::new(),
    )));
    wait_until(Duration::from_secs(5), || {
        let snap = stats.snapshot();
        snap.blocks_pushed == 10 || snap.gap_latched
    })
    .await;

    let snap = stats.snapshot();
    assert!(
        !snap.gap_latched,
        "{:?} at {}",
        snap.gap_reason, snap.gap_first_missing_block
    );
    assert_eq!(snap.blocks_pushed, 10);
    assert_eq!(snap.startup_unwound_blocks, 12, "50A..=61A are unwound");
    for n in 50u32..=61 {
        assert!(
            stored(&state, &full_key(&own_rel(n))).is_none(),
            "row of block {n}"
        );
        assert!(
            stored(&state, &full_key(&format!("action:{n}:{n}"))).is_none(),
            "action of block {n}"
        );
        if n > 50 {
            assert!(
                stored(&state, &full_key(&format!("undo:{n}"))).is_none(),
                "undo:{n}"
            );
        }
    }
    for n in 41u32..=49 {
        assert!(stored(&state, &full_key(&own_rel(n))).is_some());
        assert!(stored(&state, &full_key(&format!("action:{n}:{n}"))).is_some());
        // The replayed blocks reuse their stored records (no pre-image read back from WormDB,
        // which holds fork A values of later blocks).
        let undo =
            decode_undo_record(&stored(&state, &full_key(&format!("undo:{n}"))).unwrap()).unwrap();
        assert_eq!(undo.block_id, fork_id(n, 0xA));
        assert_eq!(
            undo.row_preimages,
            vec![(shared_rel.clone(), Some(value(n - 1))), (own_rel(n), None)]
        );
    }
    // The shared row walks back from 61A's value to 49A's, then takes 50B's.
    let shared_key = full_key(&shared_rel);
    let mut expected: Vec<Vec<u8>> = (41u32..=49).map(value).collect();
    expected.extend((49u32..=60).rev().map(value));
    expected.push(b"v50b".to_vec());
    assert_eq!(set_values(&state, &shared_key), expected);
    let undo_50 = decode_undo_record(&stored(&state, &full_key("undo:50")).unwrap()).unwrap();
    assert_eq!(undo_50.block_id, fork_id(50, 0xB));
    assert_eq!(
        undo_50.row_preimages,
        vec![(shared_rel.clone(), Some(value(49)))]
    );
    let head: WormDbHeadWatermark =
        serde_json::from_slice(&stored(&state, &full_key("meta:head")).unwrap()).unwrap();
    assert_eq!((head.block_num, head.block_id), (50, fork_id(50, 0xB)));
    assert!(stored_gap_marker(&state, PFX).is_none());
    assert!(
        stored(&state, &full_key(&own_rel(62))).is_some(),
        "the record that does not extend the window is not unwound"
    );
    handle.shutdown().await;
    server.stop().await;
}

#[tokio::test]
async fn kv_refused_preimage_read_latches_rejection_instead_of_retrying() {
    // WormDB answers ERR to the pre-image GET of one row. Retrying would repeat the refusal
    // forever, so the first event that needs the read is rejected (a visible gap at that block)
    // and the irreversible block before it, which needs no read, is still delivered.
    let refused_rel = rel_row(0x9C, 7);
    let server = MockWormServer::start_on(
        "127.0.0.1:0".parse().unwrap(),
        MockServerConfig {
            reject_get_key_containing: Some(refused_rel.clone().into_bytes()),
            ..MockServerConfig::default()
        },
        None,
    )
    .await;
    let handle = WormDbPushWorker::spawn(fast_reconnect_cfg(server.endpoint())).expect("spawn");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;

    assert!(handle.try_enqueue(WormDbPushEvent::BlockApplied {
        block_num: 10,
        block_id: block_id(10),
        previous_id: block_id(9),
        timestamp_us: 10,
        producer: 1,
        lib_block_num: 10,
        is_irreversible: true,
        mutations: vec![kv_row(0x9C, 6, b"v10")],
        actions: Vec::new(),
    }));
    assert!(handle.try_enqueue(chained(11, vec![kv_row(0x9C, 7, b"v11")])));
    wait_until(Duration::from_secs(2), || stats.snapshot().gap_latched).await;

    let snap = stats.snapshot();
    assert_eq!(snap.gap_reason, Some(WormDbGapReason::EventRejected));
    assert_eq!(snap.gap_first_missing_block, 11);
    assert_eq!(snap.blocks_pushed, 1, "block 10 needed no undo read");
    assert_eq!(
        server.state.lock().unwrap().connections_accepted,
        1,
        "a refusal is not retried over a new connection"
    );
    assert_eq!(
        stored(&server.state, &full_key(&rel_row(0x9C, 6))).as_deref(),
        Some(b"v10".as_slice())
    );
    assert!(stored(&server.state, &full_key(&refused_rel)).is_none());
    handle.shutdown().await;
    server.stop().await;
}

#[tokio::test]
async fn kv_startup_uses_head_lib_when_meta_lib_lags() {
    // Block 51 was applied as irreversible (no undo record) and the run stopped before its LIB
    // advance reached meta:lib; 52 is reversible with a record. Replaying 51 then 52 is not a
    // divergence.
    let r_rel = rel_row(0x98, 1);
    let undo_52 = WormDbUndoRecord {
        block_num: 52,
        block_id: block_id(52),
        previous_id: block_id(51),
        timestamp_us: 52,
        producer: 1,
        lib_block_num: 51,
        action_keys: Vec::new(),
        row_preimages: vec![(r_rel.clone(), Some(b"r51".to_vec()))],
    };
    let head = serde_json::to_vec(&WormDbHeadWatermark {
        block_num: 52,
        block_id: block_id(52),
        previous_id: block_id(51),
        timestamp_us: 52,
        producer: 1,
        lib_block_num: 51,
        reverted_block_num: None,
    })
    .unwrap();
    let (undo_key, undo_val) = undo_entry(&undo_52);
    let r_key = full_key(&r_rel);
    let (server, state) = seeded_server(&[
        ("antelope:meta:head", head),
        ("antelope:meta:lib", lib_json(50)),
        (undo_key.as_str(), undo_val),
        (std::str::from_utf8(&r_key).unwrap(), b"r52".to_vec()),
    ])
    .await;
    let handle = WormDbPushWorker::spawn(fast_reconnect_cfg(server.endpoint())).expect("spawn");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;
    assert!(handle.try_enqueue(chained(51, vec![kv_row(0x98, 1, b"r51")])));
    assert!(handle.try_enqueue(chained(52, vec![kv_row(0x98, 1, b"r52")])));
    wait_until(Duration::from_secs(2), || {
        stats.snapshot().blocks_pushed == 2
    })
    .await;
    let snap = stats.snapshot();
    assert!(!snap.gap_latched, "{:?}", snap.gap_reason);
    assert_eq!(snap.startup_unwound_blocks, 0);
    assert!(stored_gap_marker(&state, PFX).is_none());
    assert_eq!(stored(&state, &r_key).as_deref(), Some(b"r52".as_slice()));
    handle.shutdown().await;
    server.stop().await;
}

#[tokio::test]
async fn revert_head_watermark_preserves_lib_and_parent() {
    let (server, state) = seeded_server(&[]).await;
    let handle = WormDbPushWorker::spawn(fast_reconnect_cfg(server.endpoint())).expect("spawn");
    let stats = handle.stats();
    wait_until(Duration::from_secs(2), || stats.snapshot().connected).await;
    assert!(handle.try_enqueue(chained(59, vec![kv_row(0x95, 1, b"x")])));
    assert!(handle.try_enqueue(chained(60, vec![kv_row(0x95, 1, b"y")])));
    assert!(handle.try_enqueue(reverted(60, block_id(60), block_id(59), Vec::new())));
    wait_until(Duration::from_secs(2), || {
        stats.snapshot().reverts_pushed == 1
    })
    .await;

    let head: WormDbHeadWatermark =
        serde_json::from_slice(&stored(&state, b"antelope:meta:head").unwrap()).unwrap();
    assert_eq!(head.block_num, 59);
    assert_eq!(head.block_id, block_id(59));
    assert_eq!(head.previous_id, block_id(58), "parent of the new head");
    assert_eq!(head.timestamp_us, 59);
    assert_eq!(head.producer, 1);
    assert_eq!(head.lib_block_num, 58, "the last LIB, not 0");
    assert_eq!(head.reverted_block_num, Some(60));
    handle.shutdown().await;
    server.stop().await;
}
