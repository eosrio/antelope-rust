//! Loopback integration tests for the pure-Rust, zero-`unsafe` `ADEP` v1 Deep API server,
//! bounded [`DeepDeltaArchive`], and async [`DeepApiClient`] SDK.

use std::collections::{BTreeMap, HashMap};
use std::ops::Bound;
use std::str::FromStr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use antelope_node::deep_api::{
    ADEP_HANDSHAKE_V1, DEFAULT_DEEP_MAX_FRAME_BYTES, DeepActionRecord, DeepApiClient,
    DeepApiConfig, DeepApiError, DeepApiServer, DeepApiStatus, DeepDeltaArchive,
    DeepMutationRecord, DeepScanResult, DeepScanRow, DeepStateSource, DeepStreamEvent,
    DeepSubscriptionFilter, ERR_BAD_REQUEST, ERR_BUSY, ERR_FORBIDDEN, ERR_FRAME_TOO_LARGE,
    ERR_LAGGED, ERR_UNAUTHORIZED, MSG_BLOCK_APPLIED, MSG_BLOCK_REVERTED, MSG_ERROR, MSG_GET_STATUS,
    MSG_OK, MSG_PING, MSG_PONG, MSG_SCAN_PAGE, MSG_SCAN_PREFIX, MSG_STATUS, MSG_SUBSCRIBE_DELTAS,
    MSG_UNSUBSCRIBE, ScanSlotPolicy, constant_time_eq,
};
use antelope_primitives::{Checksum256, Name};
use antelope_state::keys::{encode_primary_row_key, encode_table_key};
use antelope_state::{ChainbaseTable, StorageSlot, TableMutation};
use rs_abieos::{AbiHandle, Abieos};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TEST_TOKEN_ABI_JSON: &str = r#"{
    "version": "eosio::abi/1.1",
    "types": [],
    "structs": [
        {
            "name": "transfer",
            "base": "",
            "fields": [
                { "name": "from", "type": "name" },
                { "name": "to", "type": "name" },
                { "name": "quantity", "type": "asset" },
                { "name": "memo", "type": "string" }
            ]
        },
        {
            "name": "account",
            "base": "",
            "fields": [
                { "name": "balance", "type": "asset" }
            ]
        }
    ],
    "actions": [
        { "name": "transfer", "type": "transfer", "ricardian_contract": "" }
    ],
    "tables": [
        { "name": "accounts", "index_type": "i64", "key_names": [], "key_types": [], "type": "account" }
    ],
    "ricardian_clauses": [],
    "error_messages": [],
    "abi_extensions": [],
    "variants": []
}"#;

fn name_u64(s: &str) -> u64 {
    Name::from_str(s).expect("valid Antelope name").as_u64()
}

fn checksum_byte(tag: u8) -> Checksum256 {
    Checksum256::from_bytes([tag; 32])
}

fn encode_kv_value(payer: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&payer.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

type SlotMap = HashMap<u8, BTreeMap<Vec<u8>, Vec<u8>>>;

/// Deterministic in-memory [`DeepStateSource`] pinning scans to a configured LIB watermark.
struct MockDeepStateSource {
    status: RwLock<DeepApiStatus>,
    slots: RwLock<SlotMap>,
    abis: RwLock<HashMap<u64, Vec<u8>>>,
}

impl MockDeepStateSource {
    fn new(status: DeepApiStatus) -> Self {
        Self {
            status: RwLock::new(status),
            slots: RwLock::new(HashMap::new()),
            abis: RwLock::new(HashMap::new()),
        }
    }

    fn put_row(&self, slot_id: u8, key: Vec<u8>, value: Vec<u8>) {
        self.slots
            .write()
            .expect("slots lock")
            .entry(slot_id)
            .or_default()
            .insert(key, value);
    }

    fn set_abi(&self, account: u64, raw_abi: Vec<u8>) {
        self.abis
            .write()
            .expect("abis lock")
            .insert(account, raw_abi);
    }

    fn scan_slot(
        &self,
        slot_id: u8,
        prefix: &[u8],
        after_key: Option<&[u8]>,
        limit: usize,
    ) -> DeepScanResult {
        let status = self.status.read().expect("status lock").clone();
        if limit == 0 {
            return DeepScanResult {
                lib_block_num: status.lib_block_num,
                lib_block_id: status.lib_block_id,
                rows: Vec::new(),
                next_cursor: None,
                has_more: false,
            };
        }

        let slots = self.slots.read().expect("slots lock");
        let Some(map) = slots.get(&slot_id) else {
            return DeepScanResult {
                lib_block_num: status.lib_block_num,
                lib_block_id: status.lib_block_id,
                rows: Vec::new(),
                next_cursor: None,
                has_more: false,
            };
        };

        let start_bound = match after_key {
            Some(cursor) => Bound::Excluded(cursor.to_vec()),
            None => Bound::Included(prefix.to_vec()),
        };

        let mut rows = Vec::new();
        let mut has_more = false;
        for (k, v) in map.range((start_bound, Bound::Unbounded)) {
            if !k.starts_with(prefix) {
                break;
            }
            if rows.len() == limit {
                has_more = true;
                break;
            }
            rows.push(DeepScanRow {
                key: k.clone(),
                value: v.clone(),
                decoded_json: None,
            });
        }
        let next_cursor = if has_more {
            rows.last().map(|r| r.key.clone())
        } else {
            None
        };

        DeepScanResult {
            lib_block_num: status.lib_block_num,
            lib_block_id: status.lib_block_id,
            rows,
            next_cursor,
            has_more,
        }
    }
}

impl DeepStateSource for MockDeepStateSource {
    fn status(&self) -> DeepApiStatus {
        self.status.read().expect("status lock").clone()
    }

    fn scan_prefix(
        &self,
        slot_id: u8,
        prefix: &[u8],
        after_key: Option<&[u8]>,
        limit: usize,
    ) -> Result<DeepScanResult, DeepApiError> {
        Ok(self.scan_slot(slot_id, prefix, after_key, limit))
    }

    fn scan_contract_rows(
        &self,
        code: u64,
        scope: Option<u64>,
        table: Option<u64>,
        after_key: Option<&[u8]>,
        limit: usize,
    ) -> Result<DeepScanResult, DeepApiError> {
        let mut prefix = Vec::with_capacity(24);
        prefix.extend_from_slice(&code.to_be_bytes());
        if let Some(s) = scope {
            prefix.extend_from_slice(&s.to_be_bytes());
            if let Some(t) = table {
                prefix.extend_from_slice(&t.to_be_bytes());
            }
        }
        Ok(self.scan_slot(StorageSlot::KeyValue as u8, &prefix, after_key, limit))
    }

    fn raw_abi(&self, account: u64) -> Option<Vec<u8>> {
        self.abis.read().expect("abis lock").get(&account).cloned()
    }
}

fn default_status(head: u32, lib: u32) -> DeepApiStatus {
    DeepApiStatus {
        chain_id: checksum_byte(0xAA),
        head_block_num: head,
        head_block_id: checksum_byte(head as u8),
        lib_block_num: lib,
        lib_block_id: checksum_byte(lib as u8),
        latest_state_commitment: Some(checksum_byte(0xCC)),
        delta_begin_block: 0,
        delta_end_block: 0,
    }
}

#[tokio::test]
async fn adep_v1_handshake_raw_wire_and_bad_magic_rejection() {
    let state = Arc::new(MockDeepStateSource::new(default_status(10, 8)));
    let archive = Arc::new(DeepDeltaArchive::default());
    let cfg = DeepApiConfig::new("127.0.0.1:0".parse().expect("addr"));
    let server = DeepApiServer::bind(cfg, state, archive)
        .await
        .expect("bind server");
    let addr = server.local_addr();

    // 1. Exact raw ADEP v1 handshake + raw binary PING/PONG frame.
    let mut raw = TcpStream::connect(addr).await.expect("connect");
    raw.write_all(&[b'A', b'D', b'E', b'P', 0x00, 0x01])
        .await
        .expect("write handshake");
    let mut reply_hello = [0u8; 6];
    raw.read_exact(&mut reply_hello)
        .await
        .expect("read server handshake");
    assert_eq!(reply_hello, ADEP_HANDSHAKE_V1);

    let ping_body = [0xDE, 0xAD, 0xBE, 0xEF];
    let mut frame = Vec::with_capacity(9);
    frame.push(MSG_PING);
    frame.extend_from_slice(&(ping_body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&ping_body);
    raw.write_all(&frame).await.expect("write ping");

    let mut pong_hdr = [0u8; 5];
    raw.read_exact(&mut pong_hdr).await.expect("read pong hdr");
    assert_eq!(pong_hdr[0], MSG_PONG);
    assert_eq!(
        u32::from_be_bytes([pong_hdr[1], pong_hdr[2], pong_hdr[3], pong_hdr[4]]),
        4
    );
    let mut pong_body = [0u8; 4];
    raw.read_exact(&mut pong_body)
        .await
        .expect("read pong body");
    assert_eq!(pong_body, ping_body);
    drop(raw);

    // 2. Bad magic rejected immediately without server handshake echo.
    let mut bad_magic = TcpStream::connect(addr).await.expect("connect bad magic");
    bad_magic
        .write_all(b"HTTP/1")
        .await
        .expect("write bad magic");
    let mut buf = [0u8; 6];
    let n = bad_magic.read(&mut buf).await.expect("read EOF");
    assert_eq!(n, 0, "server must close connection on invalid ADEP magic");

    // 3. Unsupported version rejected immediately.
    let mut bad_ver = TcpStream::connect(addr).await.expect("connect bad ver");
    bad_ver
        .write_all(&[b'A', b'D', b'E', b'P', 0x00, 0x02])
        .await
        .expect("write bad ver");
    let n = bad_ver.read(&mut buf).await.expect("read EOF");
    assert_eq!(n, 0, "server must close connection on unsupported version");

    server.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn auth_bearer_token_enforcement_constant_time_and_debug_redaction() {
    assert!(constant_time_eq(b"token-abc-123", b"token-abc-123"));
    assert!(!constant_time_eq(b"token-abc-123", b"token-abc-124"));
    assert!(!constant_time_eq(b"token-abc-123", b"token-abc-12"));
    assert!(!constant_time_eq(b"token-abc-123", b""));
    assert!(constant_time_eq(b"", b""));

    let state = Arc::new(MockDeepStateSource::new(default_status(50, 48)));
    let archive = Arc::new(DeepDeltaArchive::new(64));

    // Empty auth_token must fail config validation.
    let mut empty_cfg = DeepApiConfig::new("127.0.0.1:0".parse().expect("addr"));
    empty_cfg.auth_token = Some(String::new());
    assert!(matches!(
        DeepApiServer::bind(empty_cfg, Arc::clone(&state) as _, Arc::clone(&archive)).await,
        Err(DeepApiError::InvalidConfig(_))
    ));

    let secret = "bearer-super-secret-value-987654";
    let mut cfg = DeepApiConfig::new("127.0.0.1:0".parse().expect("addr"));
    cfg.auth_token = Some(secret.to_owned());

    // Debug output must NEVER expose the plaintext secret.
    let dbg_str = format!("{cfg:?}");
    assert!(!dbg_str.contains(secret));
    assert!(dbg_str.contains("<redacted>"));

    let server = DeepApiServer::bind(cfg, state, archive)
        .await
        .expect("bind auth server");
    let addr = server.local_addr();

    // 1. Issuing GET_STATUS before AUTH -> Unauthorized + disconnect.
    let mut unauth = DeepApiClient::connect(addr, None)
        .await
        .expect("handshake ok before auth");
    let err = unauth
        .get_status()
        .await
        .expect_err("unauthenticated GET_STATUS must fail");
    assert!(matches!(err, DeepApiError::Unauthorized(_)));
    // Subsequent command fails because server disconnected immediately.
    assert!(unauth.ping(b"hi").await.is_err());

    // 2. Wrong bearer token -> Unauthorized + disconnect.
    let bad_res = DeepApiClient::connect(addr, Some("bearer-super-secret-value-000000")).await;
    assert!(matches!(bad_res, Err(DeepApiError::Unauthorized(_))));

    // 3. Correct bearer token -> full access.
    let mut client = DeepApiClient::connect(addr, Some(secret))
        .await
        .expect("valid auth succeeds");
    assert_eq!(client.ping(b"ok").await.expect("ping"), b"ok");
    let st = client.get_status().await.expect("status");
    assert_eq!(st.head_block_num, 50);
    assert_eq!(st.lib_block_num, 48);

    // Stats reflect active client and both auth failures.
    let stats = server.stats();
    assert_eq!(stats.active_clients(), 1);
    assert_eq!(stats.auth_failures(), 2);

    drop(client);
    server.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn multipage_scan_at_pinned_lib_watermark_and_gapless_delta_handoff() {
    let token = name_u64("eosio.token");
    let alice = name_u64("alice");
    let bob = name_u64("bob");
    let accounts_tbl = name_u64("accounts");
    let stat_tbl = name_u64("stat");

    let state = Arc::new(MockDeepStateSource::new(default_status(100, 100)));
    let archive = Arc::new(DeepDeltaArchive::new(256));

    // Seed 3 system Account rows (StorageSlot::Account = 0) and 7 contract KeyValue rows at LIB 100.
    for acct_idx in 1u64..=3 {
        state.put_row(
            StorageSlot::Account as u8,
            acct_idx.to_be_bytes().to_vec(),
            vec![acct_idx as u8; 16],
        );
    }

    let mut ground_truth: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let initial_kv_rows = [
        (token, alice, accounts_tbl, 1u64, b"a1-lib100".to_vec()),
        (token, alice, accounts_tbl, 2u64, b"a2-lib100".to_vec()),
        (token, alice, accounts_tbl, 3u64, b"a3-lib100".to_vec()),
        (token, alice, stat_tbl, 10u64, b"s10-lib100".to_vec()),
        (token, bob, accounts_tbl, 1u64, b"b1-lib100".to_vec()),
        (token, bob, accounts_tbl, 2u64, b"b2-lib100".to_vec()),
        (token, bob, accounts_tbl, 3u64, b"b3-lib100".to_vec()),
    ];
    for (c, s, t, pk, payload) in &initial_kv_rows {
        let key = encode_primary_row_key(*c, *s, *t, *pk).to_vec();
        let val = encode_kv_value(*s, payload);
        state.put_row(StorageSlot::KeyValue as u8, key.clone(), val.clone());
        ground_truth.insert(key, val);
    }

    // System slots are scannable only when `scan_slots` enables them (PRR-066).
    let mut cfg = DeepApiConfig::new("127.0.0.1:0".parse().expect("addr"));
    cfg.scan_slots = ScanSlotPolicy::with_slots([StorageSlot::Account]);
    let server = DeepApiServer::bind(cfg, Arc::clone(&state) as _, Arc::clone(&archive))
        .await
        .expect("bind");
    let mut client = DeepApiClient::connect(server.local_addr(), None)
        .await
        .expect("connect");

    // 1. Multi-page SCAN_PREFIX on StorageSlot::Account (limit = 2 -> 2 pages: 2 + 1).
    let p1 = client
        .scan_prefix(StorageSlot::Account as u8, &[], None, 2, false)
        .await
        .expect("scan prefix page 1");
    assert_eq!(p1.lib_block_num, 100);
    assert_eq!(p1.lib_block_id, checksum_byte(100));
    assert!(p1.has_more);
    assert_eq!(p1.rows.len(), 2);

    let p2 = client
        .scan_prefix(
            StorageSlot::Account as u8,
            &[],
            p1.next_cursor.as_deref(),
            2,
            false,
        )
        .await
        .expect("scan prefix page 2");
    assert_eq!(p2.lib_block_num, 100);
    assert!(!p2.has_more);
    assert!(p2.next_cursor.is_none());
    assert_eq!(p2.rows.len(), 1);

    // limit == 0 returns empty page with pinned watermark cleanly.
    let zero_page = client
        .scan_contract_rows(token, None, None, None, 0, false)
        .await
        .expect("limit 0 scan");
    assert_eq!(zero_page.lib_block_num, 100);
    assert!(zero_page.rows.is_empty());
    assert!(!zero_page.has_more);

    // 2. Scoped SCAN_CONTRACT_ROWS filtering by (code, Some(alice)) and (code, Some(alice), Some(accounts)).
    let alice_all = client
        .scan_contract_rows(token, Some(alice), None, None, 10, false)
        .await
        .expect("alice scan");
    assert_eq!(alice_all.rows.len(), 4);
    let alice_accounts = client
        .scan_contract_rows(token, Some(alice), Some(accounts_tbl), None, 10, false)
        .await
        .expect("alice accounts scan");
    assert_eq!(alice_accounts.rows.len(), 3);

    // Filtering by table without scope must fail closed with ERR_BAD_REQUEST.
    let bad_scope_err = client
        .scan_contract_rows(token, None, Some(accounts_tbl), None, 10, false)
        .await
        .expect_err("table without scope must be rejected");
    assert!(
        matches!(bad_scope_err, DeepApiError::ServerError { code, .. } if code == ERR_BAD_REQUEST),
        "expected ERR_BAD_REQUEST, got {bad_scope_err:?}"
    );

    // 3. Multi-page SCAN_CONTRACT_ROWS (limit = 2) while live blocks 101..=103 arrive concurrently!
    let mut reconstructed: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let mut cursor: Option<Vec<u8>> = None;
    let mut page_count = 0usize;
    let mut watermark_lib;

    // Key mutations to occur in live blocks 101, 102, 103.
    let k_update = encode_primary_row_key(token, alice, accounts_tbl, 2).to_vec();
    let v_update = encode_kv_value(alice, b"a2-blk101");
    let k_insert = encode_primary_row_key(token, bob, accounts_tbl, 4).to_vec();
    let v_insert = encode_kv_value(bob, b"b4-blk102");
    let k_delete = encode_primary_row_key(token, bob, accounts_tbl, 1).to_vec();

    loop {
        let page = client
            .scan_contract_rows(token, None, None, cursor.as_deref(), 2, false)
            .await
            .expect("scan contract page");
        watermark_lib = page.lib_block_num;
        assert_eq!(page.lib_block_num, 100);
        for row in page.rows {
            assert!(row.decoded_json.is_none());
            reconstructed.insert(row.key, row.value);
        }
        page_count += 1;

        // Push live deltas into archive mid-scan (blocks 101, 102, 103).
        if page_count == 1 {
            let m101 = DeepMutationRecord::from_table_mutation(&TableMutation::Upsert {
                table: ChainbaseTable::KeyValue,
                key: k_update.clone(),
                value: v_update.clone(),
            });
            archive.push(DeepStreamEvent::BlockApplied {
                block_num: 101,
                block_id: checksum_byte(101),
                previous_id: checksum_byte(100),
                timestamp_us: 1_700_000_101_000_000,
                producer: alice,
                lib_block_num: 100,
                mutations: vec![m101],
                actions: Vec::new(),
            });
            ground_truth.insert(k_update.clone(), v_update.clone());
        } else if page_count == 2 {
            let m102 = DeepMutationRecord::from_table_mutation(&TableMutation::Upsert {
                table: ChainbaseTable::KeyValue,
                key: k_insert.clone(),
                value: v_insert.clone(),
            });
            archive.push(DeepStreamEvent::BlockApplied {
                block_num: 102,
                block_id: checksum_byte(102),
                previous_id: checksum_byte(101),
                timestamp_us: 1_700_000_102_000_000,
                producer: bob,
                lib_block_num: 101,
                mutations: vec![m102],
                actions: Vec::new(),
            });
            ground_truth.insert(k_insert.clone(), v_insert.clone());
        }

        if !page.has_more {
            break;
        }
        cursor = page.next_cursor;
    }
    assert_eq!(page_count, 4); // 2 + 2 + 2 + 1 = 7 rows
    assert_eq!(reconstructed.len(), 7);

    // Push block 103 (deleting a row) right before subscribing.
    let m103 = DeepMutationRecord::from_table_mutation(&TableMutation::Delete {
        table: ChainbaseTable::KeyValue,
        key: k_delete.clone(),
    });
    archive.push(DeepStreamEvent::BlockApplied {
        block_num: 103,
        block_id: checksum_byte(103),
        previous_id: checksum_byte(102),
        timestamp_us: 1_700_000_103_000_000,
        producer: alice,
        lib_block_num: 102,
        mutations: vec![m103],
        actions: Vec::new(),
    });
    ground_truth.remove(&k_delete);

    // GET_STATUS now reports delta_begin_block = 101, delta_end_block = 103.
    let status = client.get_status().await.expect("status");
    assert_eq!(status.delta_begin_block, 101);
    assert_eq!(status.delta_end_block, 103);
    assert_eq!(status.latest_state_commitment, Some(checksum_byte(0xCC)));

    // 4. Seamless gapless handoff: subscribe at `watermark_lib + 1` (block 101)!
    client
        .subscribe(&DeepSubscriptionFilter {
            start_block_num: watermark_lib + 1,
            initial_credits: 16,
            tables: vec![StorageSlot::KeyValue as u8],
            contract_codes: vec![token],
            action_filters: Vec::new(),
            include_mutations: true,
            include_actions: false,
            irreversible_only: false,
            decode_abi: false,
            include_restore: false,
        })
        .await
        .expect("subscribe at lib + 1");

    let mut applied_blocks = Vec::new();
    for _ in 0..3 {
        match client.next_event().await.expect("delta event") {
            DeepStreamEvent::BlockApplied {
                block_num,
                mutations,
                ..
            } => {
                applied_blocks.push(block_num);
                for m in mutations {
                    if m.is_delete {
                        reconstructed.remove(&m.key);
                    } else {
                        reconstructed.insert(m.key, m.value);
                    }
                }
            }
            other => panic!("unexpected event during gapless handoff: {other:?}"),
        }
    }

    assert_eq!(applied_blocks, vec![101, 102, 103]);
    assert_eq!(
        reconstructed, ground_truth,
        "reconstructed LIB scan + delta replay must match ground truth bit-for-bit"
    );

    let snap = server.stats_snapshot();
    assert_eq!(snap.total_scans, 9);
    assert_eq!(snap.total_events_sent, 3);
    assert_eq!(server.stats().total_scans(), 9);
    assert_eq!(server.stats().total_events_sent(), 3);
    assert_eq!(server.archive().retained_block_count(), 3);

    drop(client);
    server.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn server_side_filtering_tables_contracts_actions_and_unsubscribe() {
    let contract_a = name_u64("contract.a");
    let contract_b = name_u64("contract.b");
    let alice = name_u64("alice");
    let tbl_main = name_u64("main");
    let act_transfer = name_u64("transfer");
    let act_issue = name_u64("issue");
    let act_mint = name_u64("mint");

    let state = Arc::new(MockDeepStateSource::new(default_status(50, 50)));
    let archive = Arc::new(DeepDeltaArchive::new(64));

    archive.push(DeepStreamEvent::BlockApplied {
        block_num: 51,
        block_id: checksum_byte(51),
        previous_id: checksum_byte(50),
        timestamp_us: 1_700_000_051_000_000,
        producer: alice,
        lib_block_num: 51,
        mutations: vec![
            DeepMutationRecord {
                is_delete: false,
                table_id: StorageSlot::Account as u8,
                key: alice.to_be_bytes().to_vec(),
                value: vec![1, 2, 3],
                decoded_json: None,
            },
            DeepMutationRecord {
                is_delete: false,
                table_id: StorageSlot::KeyValue as u8,
                key: encode_primary_row_key(contract_a, alice, tbl_main, 1).to_vec(),
                value: encode_kv_value(alice, b"row-a"),
                decoded_json: None,
            },
            DeepMutationRecord {
                is_delete: false,
                table_id: StorageSlot::KeyValue as u8,
                key: encode_primary_row_key(contract_b, alice, tbl_main, 2).to_vec(),
                value: encode_kv_value(alice, b"row-b"),
                decoded_json: None,
            },
            DeepMutationRecord {
                is_delete: false,
                table_id: StorageSlot::Index64 as u8,
                key: encode_table_key(contract_a, alice, tbl_main).to_vec(),
                value: vec![9, 9],
                decoded_json: None,
            },
        ],
        actions: vec![
            DeepActionRecord {
                global_sequence: 1,
                recv_sequence: 1,
                account: contract_a,
                receiver: contract_a,
                name: act_transfer,
                data: b"t1".to_vec(),
                return_value: Vec::new(),
                decoded_json: None,
                trx_id: checksum_byte(1),
            },
            DeepActionRecord {
                global_sequence: 2,
                recv_sequence: 2,
                account: contract_a,
                receiver: contract_a,
                name: act_issue,
                data: b"i2".to_vec(),
                return_value: Vec::new(),
                decoded_json: None,
                trx_id: checksum_byte(2),
            },
            DeepActionRecord {
                global_sequence: 3,
                recv_sequence: 1,
                account: contract_b,
                receiver: contract_b,
                name: act_mint,
                data: b"m3".to_vec(),
                return_value: Vec::new(),
                decoded_json: None,
                trx_id: checksum_byte(3),
            },
        ],
    });

    let server = DeepApiServer::bind(
        DeepApiConfig::new("127.0.0.1:0".parse().expect("addr")),
        state,
        archive,
    )
    .await
    .expect("bind");
    let addr = server.local_addr();

    // 1. Filter by table_id == KeyValue only.
    let mut c1 = DeepApiClient::connect(addr, None).await.expect("c1");
    c1.subscribe(&DeepSubscriptionFilter {
        start_block_num: 51,
        initial_credits: 4,
        tables: vec![StorageSlot::KeyValue as u8],
        contract_codes: Vec::new(),
        action_filters: Vec::new(),
        include_mutations: true,
        include_actions: false,
        irreversible_only: false,
        decode_abi: false,
        include_restore: false,
    })
    .await
    .expect("sub c1");
    match c1.next_event().await.expect("c1 ev") {
        DeepStreamEvent::BlockApplied {
            mutations, actions, ..
        } => {
            assert_eq!(mutations.len(), 2);
            assert!(
                mutations
                    .iter()
                    .all(|m| m.table_id == StorageSlot::KeyValue as u8)
            );
            assert!(actions.is_empty());
        }
        other => panic!("unexpected {other:?}"),
    }

    // 2. Filter by contract_codes == [contract_a] -> KeyValue + Index64 for contract_a, plus contract_a actions.
    c1.unsubscribe().await.expect("unsubscribe");
    c1.subscribe(&DeepSubscriptionFilter {
        start_block_num: 51,
        initial_credits: 4,
        tables: Vec::new(),
        contract_codes: vec![contract_a],
        action_filters: Vec::new(),
        include_mutations: true,
        include_actions: true,
        irreversible_only: false,
        decode_abi: false,
        include_restore: false,
    })
    .await
    .expect("resub c1");
    match c1.next_event().await.expect("c1 ev2") {
        DeepStreamEvent::BlockApplied {
            mutations, actions, ..
        } => {
            assert_eq!(mutations.len(), 2);
            assert_eq!(actions.len(), 2);
            assert!(actions.iter().all(|a| a.account == contract_a));
        }
        other => panic!("unexpected {other:?}"),
    }

    // 3. Filter by exact action_filters == [(contract_a, transfer)], include_mutations = false.
    let mut c2 = DeepApiClient::connect(addr, None).await.expect("c2");
    c2.subscribe(&DeepSubscriptionFilter {
        start_block_num: 51,
        initial_credits: 4,
        tables: Vec::new(),
        contract_codes: Vec::new(),
        action_filters: vec![(contract_a, act_transfer)],
        include_mutations: false,
        include_actions: true,
        irreversible_only: false,
        decode_abi: false,
        include_restore: false,
    })
    .await
    .expect("sub c2");
    match c2.next_event().await.expect("c2 ev") {
        DeepStreamEvent::BlockApplied {
            mutations, actions, ..
        } => {
            assert!(mutations.is_empty());
            assert_eq!(actions.len(), 1);
            assert_eq!(actions[0].account, contract_a);
            assert_eq!(actions[0].name, act_transfer);
            assert_eq!(actions[0].global_sequence, 1);
        }
        other => panic!("unexpected {other:?}"),
    }

    // 4. Wildcard action_filters == [(0, act_mint)] matches any contract invoking `mint`.
    c2.unsubscribe().await.expect("unsub c2");
    c2.subscribe(&DeepSubscriptionFilter {
        start_block_num: 51,
        initial_credits: 4,
        tables: Vec::new(),
        contract_codes: Vec::new(),
        action_filters: vec![(0, act_mint)],
        include_mutations: false,
        include_actions: true,
        irreversible_only: false,
        decode_abi: false,
        include_restore: false,
    })
    .await
    .expect("sub wildcard");
    match c2.next_event().await.expect("wildcard ev") {
        DeepStreamEvent::BlockApplied { actions, .. } => {
            assert_eq!(actions.len(), 1);
            assert_eq!(actions[0].account, contract_b);
            assert_eq!(actions[0].name, act_mint);
        }
        other => panic!("unexpected {other:?}"),
    }

    drop(c1);
    drop(c2);
    server.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn fork_rollback_lib_advanced_and_irreversible_only_isolation() {
    let state = Arc::new(MockDeepStateSource::new(default_status(200, 200)));
    let archive = Arc::new(DeepDeltaArchive::new(128));
    let server = DeepApiServer::bind(
        DeepApiConfig::new("127.0.0.1:0".parse().expect("addr")),
        state,
        Arc::clone(&archive),
    )
    .await
    .expect("bind");
    let addr = server.local_addr();

    let mut live_client = DeepApiClient::connect(addr, None)
        .await
        .expect("live client");
    live_client
        .subscribe(&DeepSubscriptionFilter {
            start_block_num: 201,
            initial_credits: 16,
            irreversible_only: false,
            ..Default::default()
        })
        .await
        .expect("live sub");

    let mut irrev_client = DeepApiClient::connect(addr, None)
        .await
        .expect("irrev client");
    irrev_client
        .subscribe(&DeepSubscriptionFilter {
            start_block_num: 201,
            initial_credits: 16,
            irreversible_only: true,
            ..Default::default()
        })
        .await
        .expect("irrev sub");

    let producer = name_u64("bp.one");
    let id_200 = checksum_byte(200);
    let id_201 = checksum_byte(201);
    let id_202a = checksum_byte(0xA2);
    let id_202b = checksum_byte(0xB2);
    let id_203b = checksum_byte(0xB3);
    let commit_202 = checksum_byte(0xC2);
    let commit_203 = checksum_byte(0xC3);

    // Push reversible 201, fork branch 202a, revert 202a, then winning branch 202b & 203b.
    archive.push(DeepStreamEvent::BlockApplied {
        block_num: 201,
        block_id: id_201,
        previous_id: id_200,
        timestamp_us: 1001,
        producer,
        lib_block_num: 200,
        mutations: Vec::new(),
        actions: Vec::new(),
    });
    archive.push(DeepStreamEvent::BlockApplied {
        block_num: 202,
        block_id: id_202a,
        previous_id: id_201,
        timestamp_us: 1002,
        producer,
        lib_block_num: 200,
        mutations: Vec::new(),
        actions: Vec::new(),
    });
    archive.push(DeepStreamEvent::BlockReverted {
        block_num: 202,
        block_id: id_202a,
        new_head_block_num: 201,
        new_head_block_id: id_201,
        restore: Vec::new(),
    });
    archive.push(DeepStreamEvent::BlockApplied {
        block_num: 202,
        block_id: id_202b,
        previous_id: id_201,
        timestamp_us: 1003,
        producer,
        lib_block_num: 200,
        mutations: Vec::new(),
        actions: Vec::new(),
    });
    archive.push(DeepStreamEvent::BlockApplied {
        block_num: 203,
        block_id: id_203b,
        previous_id: id_202b,
        timestamp_us: 1004,
        producer,
        lib_block_num: 200,
        mutations: Vec::new(),
        actions: Vec::new(),
    });

    // Live subscriber sees exact fork progression including BlockReverted.
    let mut live_trace = Vec::new();
    for _ in 0..5 {
        live_trace.push(live_client.next_event().await.expect("live event"));
    }
    assert!(matches!(
        live_trace[0],
        DeepStreamEvent::BlockApplied {
            block_num: 201,
            block_id,
            ..
        } if block_id == id_201
    ));
    assert!(matches!(
        live_trace[1],
        DeepStreamEvent::BlockApplied {
            block_num: 202,
            block_id,
            ..
        } if block_id == id_202a
    ));
    assert!(matches!(
        live_trace[2],
        DeepStreamEvent::BlockReverted {
            block_num: 202,
            block_id,
            new_head_block_num: 201,
            new_head_block_id,
            ..
        } if block_id == id_202a && new_head_block_id == id_201
    ));
    assert!(matches!(
        live_trace[3],
        DeepStreamEvent::BlockApplied {
            block_num: 202,
            block_id,
            ..
        } if block_id == id_202b
    ));
    assert!(matches!(
        live_trace[4],
        DeepStreamEvent::BlockApplied {
            block_num: 203,
            block_id,
            ..
        } if block_id == id_203b
    ));

    // Irreversible-only subscriber MUST NOT receive any reversible or reverted blocks yet!
    assert!(
        tokio::time::timeout(Duration::from_millis(80), irrev_client.next_event())
            .await
            .is_err(),
        "irreversible_only subscriber must hold reversible blocks until LIB advances"
    );

    // Advance LIB across winning branch 202b and 203b with state commitments.
    archive.push(DeepStreamEvent::LibAdvanced {
        lib_block_num: 202,
        lib_block_id: id_202b,
        state_commitment: Some(commit_202),
    });
    archive.push(DeepStreamEvent::LibAdvanced {
        lib_block_num: 203,
        lib_block_id: id_203b,
        state_commitment: Some(commit_203),
    });
    assert_eq!(archive.current_lib(), 203);

    // Live subscriber receives both LibAdvanced events.
    assert_eq!(
        live_client.next_event().await.expect("live lib 202"),
        DeepStreamEvent::LibAdvanced {
            lib_block_num: 202,
            lib_block_id: id_202b,
            state_commitment: Some(commit_202),
        }
    );
    assert_eq!(
        live_client.next_event().await.expect("live lib 203"),
        DeepStreamEvent::LibAdvanced {
            lib_block_num: 203,
            lib_block_id: id_203b,
            state_commitment: Some(commit_203),
        }
    );

    // Irreversible-only subscriber receives strictly canonical finalized blocks (NO 202a, NO BlockReverted!).
    let mut irrev_events = Vec::new();
    for _ in 0..5 {
        irrev_events.push(irrev_client.next_event().await.expect("irrev event"));
    }
    assert!(matches!(
        irrev_events[0],
        DeepStreamEvent::BlockApplied {
            block_num: 201,
            block_id,
            ..
        } if block_id == id_201
    ));
    assert!(matches!(
        irrev_events[1],
        DeepStreamEvent::BlockApplied {
            block_num: 202,
            block_id,
            ..
        } if block_id == id_202b
    ));
    assert_eq!(
        irrev_events[2],
        DeepStreamEvent::LibAdvanced {
            lib_block_num: 202,
            lib_block_id: id_202b,
            state_commitment: Some(commit_202),
        }
    );
    assert!(matches!(
        irrev_events[3],
        DeepStreamEvent::BlockApplied {
            block_num: 203,
            block_id,
            ..
        } if block_id == id_203b
    ));
    assert_eq!(
        irrev_events[4],
        DeepStreamEvent::LibAdvanced {
            lib_block_num: 203,
            lib_block_id: id_203b,
            state_commitment: Some(commit_203),
        }
    );

    drop(live_client);
    drop(irrev_client);
    server.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn credit_backpressure_pauses_at_zero_resumes_on_ack_and_never_blocks_ingestion() {
    let state = Arc::new(MockDeepStateSource::new(default_status(300, 300)));
    let archive = Arc::new(DeepDeltaArchive::new(128));
    let server = DeepApiServer::bind(
        DeepApiConfig::new("127.0.0.1:0".parse().expect("addr")),
        state,
        Arc::clone(&archive),
    )
    .await
    .expect("bind");

    let mut client = DeepApiClient::connect(server.local_addr(), None)
        .await
        .expect("connect");

    // Start with initial_credits = 2.
    client
        .subscribe(&DeepSubscriptionFilter {
            start_block_num: 301,
            initial_credits: 2,
            ..Default::default()
        })
        .await
        .expect("subscribe");

    let producer = name_u64("bp.one");
    let push_blk = |n: u32| {
        archive.push(DeepStreamEvent::BlockApplied {
            block_num: n,
            block_id: checksum_byte(n as u8),
            previous_id: checksum_byte((n - 1) as u8),
            timestamp_us: i64::from(n) * 500_000,
            producer,
            lib_block_num: n.saturating_sub(1),
            mutations: Vec::new(),
            actions: Vec::new(),
        });
    };

    // Push 6 blocks immediately: archive.push must never block even though client only has 2 credits.
    for b in 301..=306 {
        push_blk(b);
    }

    // Receive exactly the 2 credited blocks (301, 302).
    assert_eq!(client.next_event().await.expect("301").block_num(), 301);
    assert_eq!(client.next_event().await.expect("302").block_num(), 302);

    // At 0 credits, server MUST pause delivery.
    assert!(
        tokio::time::timeout(Duration::from_millis(80), client.next_event())
            .await
            .is_err(),
        "server must pause delivery when credits == 0"
    );

    // Control RPCs (`ping`, `get_status`) remain responsive while stream is paused at 0 credits.
    assert_eq!(client.ping(b"alive").await.expect("ping"), b"alive");
    assert_eq!(
        client.get_status().await.expect("status").delta_end_block,
        306
    );

    // Ingestion keeps proceeding freely while client is paused at 0 credits.
    push_blk(307);
    push_blk(308);
    assert_eq!(archive.retained_event_count(), 8);

    // Replenish 3 credits -> immediately resumes with 303, 304, 305, then pauses again.
    client.ack_credits(3).await.expect("ack 3");
    for expected in [303u32, 304, 305] {
        assert_eq!(
            client.next_event().await.expect("resumed").block_num(),
            expected
        );
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(80), client.next_event())
            .await
            .is_err(),
        "server must pause again after exhausting replenished credits"
    );

    // Replenish 10 credits -> immediately delivers remaining 306, 307, 308.
    client.ack_credits(10).await.expect("ack 10");
    for expected in [306u32, 307, 308] {
        assert_eq!(
            client.next_event().await.expect("tail").block_num(),
            expected
        );
    }

    // Also verify initial_credits == 0 holds until first ACK_CREDITS.
    client.unsubscribe().await.expect("unsub");
    client
        .subscribe(&DeepSubscriptionFilter {
            start_block_num: 308,
            initial_credits: 0,
            ..Default::default()
        })
        .await
        .expect("sub zero credits");
    assert!(
        tokio::time::timeout(Duration::from_millis(60), client.next_event())
            .await
            .is_err()
    );
    client.ack_credits(1).await.expect("ack 1");
    assert_eq!(client.next_event().await.expect("308").block_num(), 308);

    drop(client);
    server.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn optional_rs_abieos_decoding_and_graceful_fallback_on_missing_or_corrupt_abi() {
    let token = name_u64("eosio.token");
    let no_abi_acct = name_u64("noabi.acct");
    let bad_abi_acct = name_u64("badabi.acct");
    let alice = name_u64("alice");
    let accounts_tbl = name_u64("accounts");
    let transfer_act = name_u64("transfer");

    // Compile real Antelope ABI & binary payloads using `rs_abieos`.
    let abieos = Abieos::new();
    let token_abi_bin = abieos
        .abi_json_to_bin(TEST_TOKEN_ABI_JSON)
        .expect("compile test token ABI");
    let mut handle = AbiHandle::from_bin(&token_abi_bin).expect("load token ABI");
    let balance_bin = handle
        .json_to_bin("account", r#"{"balance":"42.5000 TLOS"}"#)
        .expect("encode account row");
    let transfer_bin = handle
        .json_to_bin(
            "transfer",
            r#"{"from":"alice","to":"bob","quantity":"1.2500 TLOS","memo":"deep-api"}"#,
        )
        .expect("encode transfer action");

    let state = Arc::new(MockDeepStateSource::new(default_status(400, 400)));
    state.set_abi(token, token_abi_bin);
    state.set_abi(bad_abi_acct, vec![0xFF, 0xFE, 0x01, 0x02]); // deliberately corrupt ABI bytes

    let valid_row_key = encode_primary_row_key(token, alice, accounts_tbl, 1).to_vec();
    let valid_row_val = encode_kv_value(alice, &balance_bin);
    let corrupt_row_key = encode_primary_row_key(token, alice, accounts_tbl, 2).to_vec();
    let corrupt_row_val = encode_kv_value(alice, &[0x01, 0x02]); // truncated asset (< 16 bytes)

    state.put_row(
        StorageSlot::KeyValue as u8,
        valid_row_key.clone(),
        valid_row_val.clone(),
    );
    state.put_row(
        StorageSlot::KeyValue as u8,
        corrupt_row_key.clone(),
        corrupt_row_val.clone(),
    );

    let archive = Arc::new(DeepDeltaArchive::new(64));
    archive.push(DeepStreamEvent::BlockApplied {
        block_num: 401,
        block_id: checksum_byte(41),
        previous_id: checksum_byte(40),
        timestamp_us: 1_700_000_401_000_000,
        producer: alice,
        lib_block_num: 401,
        mutations: vec![
            DeepMutationRecord {
                is_delete: false,
                table_id: StorageSlot::KeyValue as u8,
                key: valid_row_key.clone(),
                value: valid_row_val.clone(),
                decoded_json: None,
            },
            DeepMutationRecord {
                is_delete: false,
                table_id: StorageSlot::KeyValue as u8,
                key: encode_primary_row_key(no_abi_acct, alice, accounts_tbl, 1).to_vec(),
                value: encode_kv_value(alice, &balance_bin),
                decoded_json: None,
            },
            DeepMutationRecord {
                is_delete: false,
                table_id: StorageSlot::KeyValue as u8,
                key: encode_primary_row_key(bad_abi_acct, alice, accounts_tbl, 1).to_vec(),
                value: encode_kv_value(alice, &balance_bin),
                decoded_json: None,
            },
            DeepMutationRecord {
                is_delete: false,
                table_id: StorageSlot::KeyValue as u8,
                key: corrupt_row_key,
                value: corrupt_row_val,
                decoded_json: None,
            },
        ],
        actions: vec![
            DeepActionRecord {
                global_sequence: 10,
                recv_sequence: 1,
                account: token,
                receiver: token,
                name: transfer_act,
                data: transfer_bin,
                return_value: Vec::new(),
                decoded_json: None,
                trx_id: checksum_byte(0x11),
            },
            DeepActionRecord {
                global_sequence: 11,
                recv_sequence: 1,
                account: no_abi_acct,
                receiver: no_abi_acct,
                name: transfer_act,
                data: vec![1, 2, 3],
                return_value: Vec::new(),
                decoded_json: None,
                trx_id: checksum_byte(0x12),
            },
            DeepActionRecord {
                global_sequence: 12,
                recv_sequence: 1,
                account: token,
                receiver: token,
                name: transfer_act,
                data: vec![0xAA], // truncated/invalid transfer payload
                return_value: Vec::new(),
                decoded_json: None,
                trx_id: checksum_byte(0x13),
            },
        ],
    });

    let server = DeepApiServer::bind(
        DeepApiConfig::new("127.0.0.1:0".parse().expect("addr")),
        state,
        archive,
    )
    .await
    .expect("bind");
    let mut client = DeepApiClient::connect(server.local_addr(), None)
        .await
        .expect("connect");

    // 1. SCAN_CONTRACT_ROWS with decode_abi = false -> zero decoded_json.
    let raw_page = client
        .scan_contract_rows(token, Some(alice), Some(accounts_tbl), None, 10, false)
        .await
        .expect("raw scan");
    assert_eq!(raw_page.rows.len(), 2);
    assert!(raw_page.rows.iter().all(|r| r.decoded_json.is_none()));

    // 2. SCAN_CONTRACT_ROWS with decode_abi = true -> valid row decoded, corrupt row gracefully None.
    let dec_page = client
        .scan_contract_rows(token, Some(alice), Some(accounts_tbl), None, 10, true)
        .await
        .expect("decoded scan");
    assert_eq!(dec_page.rows.len(), 2);
    let row0_json: Value = serde_json::from_str(
        dec_page.rows[0]
            .decoded_json
            .as_deref()
            .expect("valid row decoded"),
    )
    .expect("valid JSON");
    assert_eq!(row0_json["balance"], "42.5000 TLOS");
    assert!(
        dec_page.rows[1].decoded_json.is_none(),
        "corrupt row must gracefully fall back to None"
    );

    // Also verify SCAN_PREFIX with decode_abi = true decodes KeyValue slot rows cleanly.
    let kv_prefix_page = client
        .scan_prefix(
            StorageSlot::KeyValue as u8,
            &token.to_be_bytes(),
            None,
            10,
            true,
        )
        .await
        .expect("decoded prefix scan");
    assert_eq!(kv_prefix_page.rows.len(), 2);
    assert!(kv_prefix_page.rows[0].decoded_json.is_some());
    assert!(kv_prefix_page.rows[1].decoded_json.is_none());

    // 3. SUBSCRIBE_DELTAS with decode_abi = false -> all decoded_json are None.
    client
        .subscribe(&DeepSubscriptionFilter {
            start_block_num: 401,
            initial_credits: 4,
            decode_abi: false,
            ..Default::default()
        })
        .await
        .expect("sub raw");
    match client.next_event().await.expect("raw block") {
        DeepStreamEvent::BlockApplied {
            mutations, actions, ..
        } => {
            assert!(mutations.iter().all(|m| m.decoded_json.is_none()));
            assert!(actions.iter().all(|a| a.decoded_json.is_none()));
        }
        other => panic!("unexpected {other:?}"),
    }

    // 4. SUBSCRIBE_DELTAS with decode_abi = true -> valid row + action decoded; missing/corrupt gracefully None!
    client.unsubscribe().await.expect("unsub");
    client
        .subscribe(&DeepSubscriptionFilter {
            start_block_num: 401,
            initial_credits: 4,
            decode_abi: true,
            ..Default::default()
        })
        .await
        .expect("sub decoded");
    match client.next_event().await.expect("decoded block") {
        DeepStreamEvent::BlockApplied {
            mutations, actions, ..
        } => {
            assert_eq!(mutations.len(), 4);
            let m0: Value = serde_json::from_str(
                mutations[0]
                    .decoded_json
                    .as_deref()
                    .expect("valid mutation decoded"),
            )
            .expect("valid JSON");
            assert_eq!(m0["balance"], "42.5000 TLOS");
            assert!(mutations[1].decoded_json.is_none()); // missing ABI
            assert!(mutations[2].decoded_json.is_none()); // corrupt ABI
            assert!(mutations[3].decoded_json.is_none()); // corrupt row bytes

            assert_eq!(actions.len(), 3);
            let a0: Value = serde_json::from_str(
                actions[0]
                    .decoded_json
                    .as_deref()
                    .expect("valid action decoded"),
            )
            .expect("valid JSON");
            assert_eq!(a0["from"], "alice");
            assert_eq!(a0["to"], "bob");
            assert_eq!(a0["quantity"], "1.2500 TLOS");
            assert_eq!(a0["memo"], "deep-api");
            assert!(actions[1].decoded_json.is_none()); // missing ABI
            assert!(actions[2].decoded_json.is_none()); // corrupt action data
        }
        other => panic!("unexpected {other:?}"),
    }

    drop(client);
    server.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn oversized_frame_dos_rejection_max_clients_semaphore_and_lag_error() {
    let state = Arc::new(MockDeepStateSource::new(default_status(10, 10)));
    // Small archive capacity = 4 to exercise bounded ring eviction & ERR_LAGGED detection.
    let archive = Arc::new(DeepDeltaArchive::new(4));

    let mut cfg = DeepApiConfig::new("127.0.0.1:0".parse().expect("addr"));
    cfg.max_frame_bytes = 1_024;
    cfg.max_clients = 2;

    let server = DeepApiServer::bind(cfg, state, Arc::clone(&archive))
        .await
        .expect("bind");
    let addr = server.local_addr();

    // 1. Oversized frame DoS rejection: declare 65_536 B (> 1_024 B) and 4 GiB (u32::MAX)
    //    WITHOUT sending any payload -> server rejects immediately before allocating!
    for declared_len in [65_536u32, u32::MAX] {
        let mut peer = TcpStream::connect(addr).await.expect("connect dos");
        peer.write_all(&ADEP_HANDSHAKE_V1)
            .await
            .expect("write hello");
        let mut srv_hello = [0u8; 6];
        peer.read_exact(&mut srv_hello).await.expect("read hello");
        assert_eq!(srv_hello, ADEP_HANDSHAKE_V1);

        let mut bad_hdr = [0u8; 5];
        bad_hdr[0] = MSG_PING;
        bad_hdr[1..5].copy_from_slice(&declared_len.to_be_bytes());
        peer.write_all(&bad_hdr).await.expect("write bad hdr");

        let mut resp_hdr = [0u8; 5];
        tokio::time::timeout(Duration::from_secs(2), peer.read_exact(&mut resp_hdr))
            .await
            .expect("timely ERR_FRAME_TOO_LARGE")
            .expect("read error hdr");
        assert_eq!(resp_hdr[0], MSG_ERROR);
        let err_len =
            u32::from_be_bytes([resp_hdr[1], resp_hdr[2], resp_hdr[3], resp_hdr[4]]) as usize;
        let mut err_body = vec![0u8; err_len];
        peer.read_exact(&mut err_body)
            .await
            .expect("read error body");
        let err_code = u16::from_be_bytes([err_body[0], err_body[1]]);
        assert_eq!(err_code, ERR_FRAME_TOO_LARGE);

        // Server immediately closes the connection after sending ERROR.
        let mut eof_buf = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(2), peer.read(&mut eof_buf))
            .await
            .expect("timely disconnect")
            .expect("read eof");
        assert_eq!(n, 0);
    }

    // 2. Enforce max_clients = 2 semaphore.
    let mut c1 = DeepApiClient::connect(addr, None).await.expect("c1");
    let mut c2 = DeepApiClient::connect(addr, None).await.expect("c2");
    assert_eq!(c1.ping(b"1").await.expect("p1"), b"1");
    assert_eq!(c2.ping(b"2").await.expect("p2"), b"2");
    assert_eq!(server.stats().active_clients(), 2);

    // 3rd simultaneous client must fail cleanly (server closes connection without permit).
    let c3 =
        DeepApiClient::connect_with_options(addr, None, 1_024, Duration::from_millis(500)).await;
    assert!(
        c3.is_err(),
        "3rd client must be rejected when max_clients == 2"
    );

    // 3. Subscriber falling behind bounded ring archive (cap = 4) receives explicit ERR_LAGGED
    //    (both live AND irreversible_only modes), and subscribing at an evicted block fails closed.
    c1.subscribe(&DeepSubscriptionFilter {
        start_block_num: 11,
        initial_credits: 0, // pause at block 11
        ..Default::default()
    })
    .await
    .expect("sub c1 paused");
    c2.subscribe(&DeepSubscriptionFilter {
        start_block_num: 11,
        initial_credits: 0,
        irreversible_only: true,
        ..Default::default()
    })
    .await
    .expect("sub c2 irrev paused");
    for b in 11u32..=30 {
        archive.push(DeepStreamEvent::BlockApplied {
            block_num: b,
            block_id: checksum_byte(b as u8),
            previous_id: checksum_byte((b - 1) as u8),
            timestamp_us: i64::from(b),
            producer: name_u64("bp.one"),
            lib_block_num: b,
            mutations: Vec::new(),
            actions: Vec::new(),
        });
    }
    assert!(archive.retained_block_count() <= 4);

    c1.ack_credits(1).await.expect("resume lagged live");
    let lag_err = c1
        .next_event()
        .await
        .expect_err("lagged live subscriber must receive ERR_LAGGED");
    assert!(
        matches!(lag_err, DeepApiError::ServerError { code, .. } if code == ERR_LAGGED),
        "expected ERR_LAGGED, got {lag_err:?}"
    );

    c2.ack_credits(1).await.expect("resume lagged irrev");
    let irrev_lag_err = c2
        .next_event()
        .await
        .expect_err("lagged irreversible_only subscriber must receive ERR_LAGGED");
    assert!(
        matches!(irrev_lag_err, DeepApiError::ServerError { code, .. } if code == ERR_LAGGED),
        "expected ERR_LAGGED, got {irrev_lag_err:?}"
    );

    // Subscribing fresh at an already-evicted start_block_num fails closed immediately.
    let evicted_sub_err = c2
        .subscribe(&DeepSubscriptionFilter {
            start_block_num: 15,
            initial_credits: 4,
            ..Default::default()
        })
        .await
        .expect_err("subscribing at evicted block must return ERR_LAGGED");
    assert!(
        matches!(evicted_sub_err, DeepApiError::ServerError { code, .. } if code == ERR_LAGGED),
        "expected ERR_LAGGED, got {evicted_sub_err:?}"
    );

    // Interleaved ping() while active stream events are in flight preserves all events in FIFO order.
    c2.subscribe(&DeepSubscriptionFilter {
        start_block_num: 27,
        initial_credits: 10,
        ..Default::default()
    })
    .await
    .expect("sub retained tail");
    assert_eq!(c2.ping(b"interleaved").await.expect("ping"), b"interleaved");
    for expected in 27u32..=30 {
        assert_eq!(
            c2.next_event().await.expect("retained tail").block_num(),
            expected
        );
    }

    // Dropping c1 frees semaphore slot for a fresh client.
    drop(c1);
    let mut c4 = None;
    for _ in 0..20 {
        if let Ok(cli) = DeepApiClient::connect(addr, None).await {
            c4 = Some(cli);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut c4 = c4.expect("new client connects after permit released");
    assert_eq!(c4.ping(b"4").await.expect("p4"), b"4");

    drop(c2);
    drop(c4);
    server.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn unauthenticated_slowloris_times_out_and_releases_semaphore_permit() {
    let state = Arc::new(MockDeepStateSource::new(default_status(60, 58)));
    let archive = Arc::new(DeepDeltaArchive::new(64));

    let secret = "slowloris-guard-secret";
    let mut cfg = DeepApiConfig::new("127.0.0.1:0".parse().expect("addr"));
    cfg.auth_token = Some(secret.to_owned());
    cfg.max_clients = 1;
    cfg.io_timeout = Duration::from_millis(150);

    let server = DeepApiServer::bind(cfg, state, archive)
        .await
        .expect("bind");
    let addr = server.local_addr();

    // Hostile peer completes the 6-byte ADEP v1 handshake, trickles 1 byte, and never completes AUTH.
    let mut slowloris = TcpStream::connect(addr).await.expect("connect slowloris");
    slowloris
        .write_all(&ADEP_HANDSHAKE_V1)
        .await
        .expect("write handshake");
    let mut srv_hello = [0u8; 6];
    slowloris
        .read_exact(&mut srv_hello)
        .await
        .expect("read server handshake");
    assert_eq!(srv_hello, ADEP_HANDSHAKE_V1);

    // Trickle 1 partial frame byte mid-way to verify the pinned auth deadline cannot be reset.
    tokio::time::sleep(Duration::from_millis(50)).await;
    slowloris.write_all(&[0x01]).await.expect("trickle 1 byte");

    // Server MUST time out the unauthenticated peer with ERR_UNAUTHORIZED and close the socket.
    let mut err_hdr = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(2), slowloris.read_exact(&mut err_hdr))
        .await
        .expect("timely auth timeout error")
        .expect("read auth timeout header");
    assert_eq!(err_hdr[0], MSG_ERROR);
    let err_len = u32::from_be_bytes([err_hdr[1], err_hdr[2], err_hdr[3], err_hdr[4]]) as usize;
    let mut err_body = vec![0u8; err_len];
    slowloris
        .read_exact(&mut err_body)
        .await
        .expect("read auth timeout body");
    assert_eq!(
        u16::from_be_bytes([err_body[0], err_body[1]]),
        ERR_UNAUTHORIZED
    );

    let mut eof_buf = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(2), slowloris.read(&mut eof_buf))
        .await
        .expect("timely disconnect")
        .expect("read eof");
    assert_eq!(n, 0);

    // Wait briefly for the task to drop its Semaphore permit and ActiveClientGuard.
    for _ in 0..20 {
        if server.stats().active_clients() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(server.stats().active_clients(), 0);
    assert_eq!(server.stats().auth_failures(), 1);

    // Legitimate authenticated client MUST now succeed (permit was NOT leaked!).
    let mut legit = DeepApiClient::connect_with_options(
        addr,
        Some(secret),
        DEFAULT_DEEP_MAX_FRAME_BYTES,
        Duration::from_secs(2),
    )
    .await
    .expect("legit client acquires released permit");
    assert_eq!(legit.ping(b"free").await.expect("ping"), b"free");
    assert_eq!(legit.get_status().await.expect("status").head_block_num, 60);

    drop(legit);
    server.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn fork_churn_max_events_eviction_returns_err_lagged_not_silent_gap() {
    let state = Arc::new(MockDeepStateSource::new(default_status(101, 99)));
    // max_retained_blocks = 4 => max_events = 16.
    let archive = Arc::new(DeepDeltaArchive::new(4));
    let producer = name_u64("bp.one");

    // Block 100 enters canonical_blocks and events.
    archive.push(DeepStreamEvent::BlockApplied {
        block_num: 100,
        block_id: checksum_byte(100),
        previous_id: checksum_byte(99),
        timestamp_us: 100_000,
        producer,
        lib_block_num: 99,
        mutations: Vec::new(),
        actions: Vec::new(),
    });

    // Churn block 101 with 12 apply/revert cycles (24 events > max_events = 16) while keeping
    // canonical_blocks.len() <= 2 (so canonical block 100 is NEVER evicted, only `events` is!).
    for cycle in 0u8..12 {
        let fork_id = checksum_byte(0x10 + cycle);
        archive.push(DeepStreamEvent::BlockApplied {
            block_num: 101,
            block_id: fork_id,
            previous_id: checksum_byte(100),
            timestamp_us: 101_000 + i64::from(cycle),
            producer,
            lib_block_num: 99,
            mutations: Vec::new(),
            actions: Vec::new(),
        });
        archive.push(DeepStreamEvent::BlockReverted {
            block_num: 101,
            block_id: fork_id,
            new_head_block_num: 100,
            new_head_block_id: checksum_byte(100),
            restore: Vec::new(),
        });
    }
    let final_101 = checksum_byte(0xF1);
    archive.push(DeepStreamEvent::BlockApplied {
        block_num: 101,
        block_id: final_101,
        previous_id: checksum_byte(100),
        timestamp_us: 101_999,
        producer,
        lib_block_num: 99,
        mutations: Vec::new(),
        actions: Vec::new(),
    });
    assert_eq!(
        archive.retained_block_count(),
        2,
        "canonical_blocks still retains blocks 100 and 101"
    );

    let server = DeepApiServer::bind(
        DeepApiConfig::new("127.0.0.1:0".parse().expect("addr")),
        state,
        Arc::clone(&archive),
    )
    .await
    .expect("bind");
    let addr = server.local_addr();

    // Live subscription requesting start_block_num = 100 MUST fail closed with ERR_LAGGED
    // rather than silently jumping past evicted BlockApplied(100).
    let mut live_client = DeepApiClient::connect(addr, None).await.expect("connect");
    let err = live_client
        .subscribe(&DeepSubscriptionFilter {
            start_block_num: 100,
            initial_credits: 16,
            irreversible_only: false,
            ..Default::default()
        })
        .await
        .expect_err("live sub at churn-evicted block 100 must return ERR_LAGGED");
    assert!(
        matches!(err, DeepApiError::ServerError { code, .. } if code == ERR_LAGGED),
        "expected ERR_LAGGED, got {err:?}"
    );

    // Meanwhile, once LIB advances to 101, an irreversible_only subscriber starting at 100
    // still receives canonical blocks 100 and 101 losslessly because canonical_blocks retained them.
    archive.push(DeepStreamEvent::LibAdvanced {
        lib_block_num: 101,
        lib_block_id: final_101,
        state_commitment: Some(checksum_byte(0xC1)),
    });
    live_client
        .subscribe(&DeepSubscriptionFilter {
            start_block_num: 100,
            initial_credits: 16,
            irreversible_only: true,
            ..Default::default()
        })
        .await
        .expect("irreversible_only sub succeeds while canonical blocks retained");
    assert_eq!(
        live_client
            .next_event()
            .await
            .expect("canon 100")
            .block_num(),
        100
    );
    assert!(matches!(
        live_client.next_event().await.expect("canon 101"),
        DeepStreamEvent::BlockApplied {
            block_num: 101,
            block_id,
            ..
        } if block_id == final_101
    ));
    assert_eq!(
        live_client.next_event().await.expect("lib 101"),
        DeepStreamEvent::LibAdvanced {
            lib_block_num: 101,
            lib_block_id: final_101,
            state_commitment: Some(checksum_byte(0xC1)),
        }
    );

    drop(live_client);
    server.shutdown().await.expect("shutdown");
}

// ============================================================================
// PRR-065: archive floors, strict continuity, client verification and anchored resume
// ============================================================================

/// Distinct 32-byte id for `(block_num, fork)`.
fn block_id(n: u32, fork: u8) -> Checksum256 {
    let mut bytes = [0u8; 32];
    bytes[..4].copy_from_slice(&n.to_be_bytes());
    bytes[31] = fork;
    Checksum256::from_bytes(bytes)
}

fn applied_event(n: u32, id: Checksum256, previous_id: Checksum256, lib: u32) -> DeepStreamEvent {
    DeepStreamEvent::BlockApplied {
        block_num: n,
        block_id: id,
        previous_id,
        timestamp_us: i64::from(n) * 500_000,
        producer: name_u64("bp.one"),
        lib_block_num: lib,
        mutations: Vec::new(),
        actions: Vec::new(),
    }
}

fn reverted_event(n: u32, id: Checksum256, new_head_id: Checksum256) -> DeepStreamEvent {
    DeepStreamEvent::BlockReverted {
        block_num: n,
        block_id: id,
        new_head_block_num: n - 1,
        new_head_block_id: new_head_id,
        restore: Vec::new(),
    }
}

/// Pushes the main-fork chain `range` (`id = block_id(n, 0)`).
fn push_main_chain(archive: &DeepDeltaArchive, range: std::ops::RangeInclusive<u32>, lib: u32) {
    for n in range {
        archive.push(applied_event(n, block_id(n, 0), block_id(n - 1, 0), lib));
    }
}

async fn bind_test_server(
    archive: &Arc<DeepDeltaArchive>,
    head: u32,
    lib: u32,
) -> (DeepApiServer, std::net::SocketAddr) {
    let state = Arc::new(MockDeepStateSource::new(default_status(head, lib)));
    let server = DeepApiServer::bind(
        DeepApiConfig::new("127.0.0.1:0".parse().expect("addr")),
        state,
        Arc::clone(archive),
    )
    .await
    .expect("bind");
    let addr = server.local_addr();
    (server, addr)
}

async fn next_event_timely(client: &mut DeepApiClient) -> Result<DeepStreamEvent, DeepApiError> {
    tokio::time::timeout(Duration::from_secs(5), client.next_event())
        .await
        .expect("stream event within 5 s")
}

fn is_lagged(err: &DeepApiError) -> bool {
    matches!(err, DeepApiError::ServerError { code, .. } if *code == ERR_LAGGED)
}

#[tokio::test]
async fn subscribe_on_empty_archive_then_floor_above_start_is_lagged() {
    let archive = Arc::new(DeepDeltaArchive::new(64));
    let (server, addr) = bind_test_server(&archive, 0, 0).await;

    let mut live = DeepApiClient::connect(addr, None).await.expect("live");
    live.subscribe(&DeepSubscriptionFilter {
        start_block_num: 5,
        initial_credits: 16,
        ..Default::default()
    })
    .await
    .expect("live sub on empty archive");
    let mut irrev = DeepApiClient::connect(addr, None).await.expect("irrev");
    irrev
        .subscribe(&DeepSubscriptionFilter {
            start_block_num: 5,
            initial_credits: 16,
            irreversible_only: true,
            ..Default::default()
        })
        .await
        .expect("irreversible sub on empty archive");

    // The node (re)started at block 100: blocks 5..=99 never reach this archive.
    push_main_chain(&archive, 100..=102, 102);

    // Before the fix both clients silently received block 100.
    let live_err = next_event_timely(&mut live)
        .await
        .expect_err("live stream must abort instead of skipping 5..=99");
    assert!(
        is_lagged(&live_err),
        "expected ERR_LAGGED, got {live_err:?}"
    );
    let irrev_err = next_event_timely(&mut irrev)
        .await
        .expect_err("irreversible stream must abort instead of skipping 5..=99");
    assert!(
        is_lagged(&irrev_err),
        "expected ERR_LAGGED, got {irrev_err:?}"
    );

    // The abort is sticky until the client subscribes again.
    assert!(is_lagged(&live.next_event().await.expect_err("sticky")));

    let snap = server.stats_snapshot();
    assert_eq!(snap.continuity_aborts, 1, "live abort comes from the guard");
    assert_eq!(snap.lagged_disconnects, 2);
    assert_eq!(snap.archive_floor_block, 100);
    assert_eq!(snap.total_events_sent, 0);

    drop(live);
    drop(irrev);
    server.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn start_below_restart_floor_is_rejected_and_status_reports_floor() {
    let archive = Arc::new(DeepDeltaArchive::new(128));
    push_main_chain(&archive, 1_000..=1_010, 1_005);
    let (server, addr) = bind_test_server(&archive, 1_010, 1_005).await;
    let mut client = DeepApiClient::connect(addr, None).await.expect("connect");

    let status = client.get_status().await.expect("status");
    assert_eq!(status.delta_begin_block, 1_000);
    assert_eq!(status.delta_end_block, 1_010);

    for irreversible_only in [false, true] {
        let err = client
            .subscribe(&DeepSubscriptionFilter {
                start_block_num: 500,
                initial_credits: 16,
                irreversible_only,
                ..Default::default()
            })
            .await
            .expect_err("start below the archive floor must be rejected");
        match err {
            DeepApiError::ServerError { code, message } => {
                assert_eq!(code, ERR_LAGGED);
                assert!(message.contains("below archive floor 1000"), "{message}");
            }
            other => panic!("expected ERR_LAGGED, got {other:?}"),
        }
    }

    // `start_block_num = 0` keeps tailing from the oldest retained block.
    client
        .subscribe(&DeepSubscriptionFilter {
            start_block_num: 0,
            initial_credits: 16,
            irreversible_only: true,
            ..Default::default()
        })
        .await
        .expect("irreversible tail from floor");
    for expected in 1_000u32..=1_005 {
        assert_eq!(
            next_event_timely(&mut client)
                .await
                .expect("tail")
                .block_num(),
            expected
        );
    }

    drop(client);
    server.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn live_subscriber_inside_reversible_window_receives_fork_events_below_start() {
    let archive = Arc::new(DeepDeltaArchive::new(64));
    push_main_chain(&archive, 101..=106, 100);
    let (server, addr) = bind_test_server(&archive, 106, 100).await;

    let mut client = DeepApiClient::connect(addr, None).await.expect("connect");
    client
        .subscribe(&DeepSubscriptionFilter {
            start_block_num: 105,
            initial_credits: 64,
            ..Default::default()
        })
        .await
        .expect("subscribe inside the reversible window");

    // Fork switch popping 106, 105, 104 and applying 104', 105', 106'.
    archive.push(reverted_event(106, block_id(106, 0), block_id(105, 0)));
    archive.push(reverted_event(105, block_id(105, 0), block_id(104, 0)));
    archive.push(reverted_event(104, block_id(104, 0), block_id(103, 0)));
    archive.push(applied_event(104, block_id(104, 1), block_id(103, 0), 100));
    archive.push(applied_event(105, block_id(105, 1), block_id(104, 1), 100));
    archive.push(applied_event(106, block_id(106, 1), block_id(105, 1), 100));

    let mut trace = Vec::new();
    for _ in 0..8 {
        // Client continuity verification is on by default; every event must chain.
        let ev = next_event_timely(&mut client).await.expect("fork event");
        let tag = match &ev {
            DeepStreamEvent::BlockApplied {
                block_num,
                block_id: id,
                ..
            } => format!(
                "A{block_num}{}",
                if id.as_bytes()[31] == 1 { "'" } else { "" }
            ),
            DeepStreamEvent::BlockReverted { block_num, .. } => format!("R{block_num}"),
            DeepStreamEvent::LibAdvanced { lib_block_num, .. } => format!("L{lib_block_num}"),
        };
        trace.push(tag);
    }
    // Before the fix R104 and A104' were filtered out (below start 105), so the client saw
    // Applied(105') whose parent it never received.
    assert_eq!(
        trace,
        vec![
            "A105", "A106", "R106", "R105", "R104", "A104'", "A105'", "A106'"
        ]
    );
    assert_eq!(
        client.stream_position().last_block,
        Some((106, block_id(106, 1)))
    );
    assert_eq!(server.stats_snapshot().continuity_aborts, 0);

    drop(client);
    server.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn anchored_resume_detects_replaced_reversible_block() {
    let archive = Arc::new(DeepDeltaArchive::new(64));
    push_main_chain(&archive, 101..=103, 100);
    archive.push(DeepStreamEvent::LibAdvanced {
        lib_block_num: 101,
        lib_block_id: block_id(101, 0),
        state_commitment: None,
    });
    push_main_chain(&archive, 104..=105, 101);
    let (server, addr) = bind_test_server(&archive, 105, 101).await;
    let filter = DeepSubscriptionFilter {
        initial_credits: 64,
        ..Default::default()
    };

    // A wrong scan watermark id is refused by the server.
    let mut probe = DeepApiClient::connect(addr, None).await.expect("probe");
    let bad = probe
        .subscribe_anchored(&filter, (100, block_id(100, 9)))
        .await
        .expect_err("non-canonical anchor must be refused");
    assert!(is_lagged(&bad), "expected ERR_LAGGED, got {bad:?}");
    drop(probe);

    // Scan-to-stream hand-off anchored at LIB 100 (= floor - 1), consume through H = 105.
    let mut first = DeepApiClient::connect(addr, None).await.expect("first");
    first
        .subscribe_anchored(&filter, (100, block_id(100, 0)))
        .await
        .expect("anchored at floor - 1");
    let mut seen = Vec::new();
    for _ in 0..6 {
        seen.push(
            next_event_timely(&mut first)
                .await
                .expect("event")
                .block_num(),
        );
    }
    assert_eq!(seen, vec![101, 102, 103, 101, 104, 105]);
    let saved = first.stream_position();
    assert_eq!(saved.last_block, Some((105, block_id(105, 0))));
    assert_eq!(saved.last_lib, Some((101, block_id(101, 0))));
    drop(first);

    // While disconnected, a fork replaces H.
    archive.push(reverted_event(105, block_id(105, 0), block_id(104, 0)));
    archive.push(applied_event(105, block_id(105, 1), block_id(104, 0), 101));
    archive.push(applied_event(106, block_id(106, 1), block_id(105, 1), 101));

    // A plain subscribe at H + 1 would silently continue from 106' (parent 105' unseen).
    let mut second = DeepApiClient::connect(addr, None).await.expect("second");
    second.set_stream_position(saved);
    let err = second
        .resume(&filter)
        .await
        .expect_err("resume past a replaced block must fail");
    match err {
        DeepApiError::AnchorMismatch { lib, detail } => {
            assert_eq!(lib, Some((101, block_id(101, 0))));
            assert!(detail.contains("anchor 105 not canonical"), "{detail}");
        }
        other => panic!("expected AnchorMismatch, got {other:?}"),
    }

    // Roll back to the last LIB and continue anchored there: every later event chains.
    second
        .subscribe_anchored(&filter, (101, block_id(101, 0)))
        .await
        .expect("anchored at LIB");
    let mut replay = Vec::new();
    loop {
        let ev = next_event_timely(&mut second).await.expect("replay");
        let done = matches!(ev, DeepStreamEvent::BlockApplied { block_num: 106, .. });
        replay.push(ev.block_num());
        if done {
            break;
        }
    }
    assert_eq!(replay, vec![102, 103, 101, 104, 105, 105, 105, 106]);

    // An unchanged chain resumes seamlessly on a new connection.
    let position = second.stream_position();
    drop(second);
    archive.push(applied_event(107, block_id(107, 1), block_id(106, 1), 101));
    let mut third = DeepApiClient::connect(addr, None).await.expect("third");
    third.set_stream_position(position);
    third.resume(&filter).await.expect("resume at the tip");
    assert!(matches!(
        next_event_timely(&mut third).await.expect("107"),
        DeepStreamEvent::BlockApplied { block_num: 107, block_id: id, .. } if id == block_id(107, 1)
    ));

    drop(third);
    server.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn anchored_stream_never_lowers_last_lib_below_the_anchor() {
    // The core emits IrreversibleAdvanced after the BlockApplied that raised LIB, so the ring
    // right after Applied(103) holds LibAdvanced(101), which trails a scan watermark at 103.
    let archive = Arc::new(DeepDeltaArchive::new(64));
    push_main_chain(&archive, 101..=103, 100);
    archive.push(DeepStreamEvent::LibAdvanced {
        lib_block_num: 101,
        lib_block_id: block_id(101, 0),
        state_commitment: None,
    });
    push_main_chain(&archive, 104..=105, 101);
    let (server, addr) = bind_test_server(&archive, 105, 101).await;
    let filter = DeepSubscriptionFilter {
        initial_credits: 64,
        ..Default::default()
    };
    let anchor = (103, block_id(103, 0));

    let mut first = DeepApiClient::connect(addr, None).await.expect("first");
    first
        .subscribe_anchored(&filter, anchor)
        .await
        .expect("anchored at the scan watermark");
    let mut seen = Vec::new();
    for _ in 0..3 {
        let ev = next_event_timely(&mut first).await.expect("event");
        seen.push(match ev {
            DeepStreamEvent::LibAdvanced { lib_block_num, .. } => format!("L{lib_block_num}"),
            other => format!("A{}", other.block_num()),
        });
        // Before the fix the trailing LibAdvanced(101) lowered last_lib to 101.
        assert_eq!(first.stream_position().last_lib, Some(anchor));
    }
    assert_eq!(seen, vec!["L101", "A104", "A105"]);
    let saved = first.stream_position();
    assert_eq!(saved.last_block, Some((105, block_id(105, 0))));
    drop(first);

    // While disconnected, a fork replaces 105: recovery must roll back to 103, not 101.
    archive.push(reverted_event(105, block_id(105, 0), block_id(104, 0)));
    archive.push(applied_event(105, block_id(105, 1), block_id(104, 0), 101));
    archive.push(applied_event(106, block_id(106, 1), block_id(105, 1), 101));

    let mut second = DeepApiClient::connect(addr, None).await.expect("second");
    second.set_stream_position(saved);
    let lib = match second.resume(&filter).await {
        Err(DeepApiError::AnchorMismatch { lib, .. }) => lib,
        other => panic!("expected AnchorMismatch, got {other:?}"),
    };
    assert_eq!(
        lib,
        Some(anchor),
        "recovery point must not trail the anchor"
    );

    // Re-anchoring at the reported LIB replays nothing the application already holds.
    second
        .subscribe_anchored(&filter, lib.expect("lib"))
        .await
        .expect("anchored at LIB");
    let mut replay = Vec::new();
    loop {
        let ev = next_event_timely(&mut second).await.expect("replay");
        let done = matches!(ev, DeepStreamEvent::BlockApplied { block_num: 106, .. });
        if let DeepStreamEvent::BlockApplied { block_num, .. } = ev {
            replay.push(block_num);
        }
        if done {
            break;
        }
    }
    assert_eq!(replay, vec![104, 105, 105, 106]);
    assert_eq!(second.stream_position().last_lib, Some(anchor));

    drop(second);
    server.shutdown().await.expect("shutdown");
}

// --- Raw `ADEP` v1 mock server helpers (scripted server behavior) ---

async fn mock_accept(listener: &TcpListener) -> TcpStream {
    let (mut stream, _) = listener.accept().await.expect("mock accept");
    let mut hello = [0u8; 6];
    stream.read_exact(&mut hello).await.expect("mock hello");
    assert_eq!(hello, ADEP_HANDSHAKE_V1);
    stream
        .write_all(&ADEP_HANDSHAKE_V1)
        .await
        .expect("mock hello reply");
    stream
}

async fn mock_read_frame(stream: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).await.ok()?;
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await.ok()?;
    Some((hdr[0], payload))
}

async fn mock_write_frame(stream: &mut TcpStream, msg_type: u8, payload: &[u8]) {
    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.push(msg_type);
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    stream.write_all(&frame).await.expect("mock write");
}

fn mock_applied(n: u32, id: Checksum256, previous_id: Checksum256) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&n.to_be_bytes());
    p.extend_from_slice(id.as_bytes());
    p.extend_from_slice(previous_id.as_bytes());
    p.extend_from_slice(&i64::from(n).to_be_bytes());
    p.extend_from_slice(&1u64.to_be_bytes());
    p.extend_from_slice(&n.saturating_sub(2).to_be_bytes());
    p.extend_from_slice(&0u32.to_be_bytes()); // mutations
    p.extend_from_slice(&0u32.to_be_bytes()); // actions
    p
}

fn mock_reverted(n: u32, id: Checksum256, new_head_id: Checksum256) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&n.to_be_bytes());
    p.extend_from_slice(id.as_bytes());
    p.extend_from_slice(&(n - 1).to_be_bytes());
    p.extend_from_slice(new_head_id.as_bytes());
    p
}

fn mock_error(code: u16, message: &str) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&code.to_be_bytes());
    p.extend_from_slice(&(message.len() as u32).to_be_bytes());
    p.extend_from_slice(message.as_bytes());
    p
}

fn mock_status(head: u32) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(checksum_byte(0xAA).as_bytes());
    p.extend_from_slice(&head.to_be_bytes());
    p.extend_from_slice(block_id(head, 0).as_bytes());
    p.extend_from_slice(&head.to_be_bytes());
    p.extend_from_slice(block_id(head, 0).as_bytes());
    p.push(0); // no commitment
    p.extend_from_slice(&0u32.to_be_bytes());
    p.extend_from_slice(&0u32.to_be_bytes());
    p
}

/// Reads until the client disconnects so the socket stays open while the client asserts.
async fn mock_wait_eof(stream: &mut TcpStream) {
    while mock_read_frame(stream).await.is_some() {}
}

#[tokio::test]
async fn client_rejects_broken_previous_id_chain() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let addr = listener.local_addr().expect("mock addr");
    let mock = tokio::spawn(async move {
        // Connection 1: Applied(10) then Applied(11) whose previous_id is not block 10.
        let mut s = mock_accept(&listener).await;
        let (t, _) = mock_read_frame(&mut s).await.expect("subscribe");
        assert_eq!(t, MSG_SUBSCRIBE_DELTAS);
        mock_write_frame(&mut s, MSG_OK, &[]).await;
        let applied_10 = mock_applied(10, block_id(10, 0), block_id(9, 0));
        let bad_11 = mock_applied(11, block_id(11, 0), block_id(10, 7));
        mock_write_frame(&mut s, MSG_BLOCK_APPLIED, &applied_10).await;
        mock_write_frame(&mut s, MSG_BLOCK_APPLIED, &bad_11).await;
        mock_wait_eof(&mut s).await;

        // Connection 2: Applied(10) then a revert of a block the client never saw as head.
        let mut s = mock_accept(&listener).await;
        let _ = mock_read_frame(&mut s).await.expect("subscribe");
        mock_write_frame(&mut s, MSG_OK, &[]).await;
        let reverted = mock_reverted(10, block_id(10, 3), block_id(9, 0));
        mock_write_frame(&mut s, MSG_BLOCK_APPLIED, &applied_10).await;
        mock_write_frame(&mut s, MSG_BLOCK_REVERTED, &reverted).await;
        mock_wait_eof(&mut s).await;

        // Connection 3: a server that predates the anchor flag (400), then a first block that
        // does not extend the client's scan watermark.
        let mut s = mock_accept(&listener).await;
        let (_, anchored) = mock_read_frame(&mut s).await.expect("anchored subscribe");
        assert_eq!(anchored[8] & 0x10, 0x10, "SDK sends the anchor flag first");
        mock_write_frame(
            &mut s,
            MSG_ERROR,
            &mock_error(ERR_BAD_REQUEST, "unknown SUBSCRIBE_DELTAS flag bits: 0x13"),
        )
        .await;
        let (_, plain) = mock_read_frame(&mut s).await.expect("fallback subscribe");
        assert_eq!(plain[8] & 0x10, 0, "fallback drops the anchor flag");
        assert_eq!(
            u32::from_be_bytes([plain[0], plain[1], plain[2], plain[3]]),
            21
        );
        mock_write_frame(&mut s, MSG_OK, &[]).await;
        let foreign_21 = mock_applied(21, block_id(21, 0), block_id(20, 5));
        mock_write_frame(&mut s, MSG_BLOCK_APPLIED, &foreign_21).await;
        mock_wait_eof(&mut s).await;

        // Connection 4: the same broken chain as connection 1, for a client that opted out.
        let mut s = mock_accept(&listener).await;
        let _ = mock_read_frame(&mut s).await.expect("subscribe");
        mock_write_frame(&mut s, MSG_OK, &[]).await;
        mock_write_frame(&mut s, MSG_BLOCK_APPLIED, &applied_10).await;
        mock_write_frame(&mut s, MSG_BLOCK_APPLIED, &bad_11).await;
        mock_wait_eof(&mut s).await;
    });

    let filter = DeepSubscriptionFilter {
        start_block_num: 10,
        ..Default::default()
    };

    let mut c1 = DeepApiClient::connect(addr, None).await.expect("c1");
    c1.subscribe(&filter).await.expect("subscribe");
    assert_eq!(
        next_event_timely(&mut c1).await.expect("10").block_num(),
        10
    );
    let err = next_event_timely(&mut c1)
        .await
        .expect_err("broken previous_id chain must be rejected");
    assert!(
        matches!(
            err,
            DeepApiError::Continuity {
                expected_block: 11,
                got_block: 11,
                ..
            }
        ),
        "{err:?}"
    );
    assert!(matches!(
        c1.next_event().await,
        Err(DeepApiError::Continuity { .. })
    ));
    drop(c1);

    let mut c2 = DeepApiClient::connect(addr, None).await.expect("c2");
    c2.subscribe(&filter).await.expect("subscribe");
    assert_eq!(
        next_event_timely(&mut c2).await.expect("10").block_num(),
        10
    );
    let err = next_event_timely(&mut c2)
        .await
        .expect_err("revert of a foreign block must be rejected");
    assert!(matches!(err, DeepApiError::Continuity { .. }), "{err:?}");
    drop(c2);

    let mut c3 = DeepApiClient::connect(addr, None).await.expect("c3");
    c3.subscribe_anchored(&filter, (20, block_id(20, 0)))
        .await
        .expect("falls back to client-only anchoring");
    let err = next_event_timely(&mut c3)
        .await
        .expect_err("first block must extend the anchor");
    assert!(
        matches!(
            err,
            DeepApiError::Continuity {
                expected_block: 21,
                got_block: 21,
                ..
            }
        ),
        "{err:?}"
    );

    drop(c3);

    // Opting out of verification accepts the same broken stream (position still tracked).
    let mut c4 = DeepApiClient::connect(addr, None).await.expect("c4");
    c4.set_verify_continuity(false);
    c4.subscribe(&filter).await.expect("subscribe");
    assert_eq!(
        next_event_timely(&mut c4).await.expect("10").block_num(),
        10
    );
    assert_eq!(
        next_event_timely(&mut c4).await.expect("11").block_num(),
        11
    );
    assert_eq!(c4.stream_position().last_block, Some((11, block_id(11, 0))));
    drop(c4);
    mock.await.expect("mock task");
}

#[tokio::test]
async fn resubscribe_discards_stale_buffered_events() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let addr = listener.local_addr().expect("mock addr");
    let mock = tokio::spawn(async move {
        let mut s = mock_accept(&listener).await;
        let (t, _) = mock_read_frame(&mut s).await.expect("subscribe 1");
        assert_eq!(t, MSG_SUBSCRIBE_DELTAS);
        mock_write_frame(&mut s, MSG_OK, &[]).await;
        for n in 10u32..=11 {
            let ev = mock_applied(n, block_id(n, 0), block_id(n - 1, 0));
            mock_write_frame(&mut s, MSG_BLOCK_APPLIED, &ev).await;
        }
        let mut stale = 12u32;
        loop {
            let Some((t, _)) = mock_read_frame(&mut s).await else {
                return;
            };
            // Old-subscription events still in flight before each reply.
            let ev = mock_applied(stale, block_id(stale, 0), block_id(stale - 1, 0));
            mock_write_frame(&mut s, MSG_BLOCK_APPLIED, &ev).await;
            stale += 1;
            mock_write_frame(&mut s, MSG_OK, &[]).await;
            if t == MSG_SUBSCRIBE_DELTAS {
                for n in 50u32..=51 {
                    let ev = mock_applied(n, block_id(n, 0), block_id(n - 1, 0));
                    mock_write_frame(&mut s, MSG_BLOCK_APPLIED, &ev).await;
                }
                mock_wait_eof(&mut s).await;
                return;
            }
            assert_eq!(t, MSG_UNSUBSCRIBE);
        }
    });

    let mut client = DeepApiClient::connect(addr, None).await.expect("client");
    client
        .subscribe(&DeepSubscriptionFilter {
            start_block_num: 10,
            ..Default::default()
        })
        .await
        .expect("subscribe 1");
    assert_eq!(
        next_event_timely(&mut client)
            .await
            .expect("10")
            .block_num(),
        10
    );
    client
        .subscribe(&DeepSubscriptionFilter {
            start_block_num: 50,
            ..Default::default()
        })
        .await
        .expect("subscribe 2");
    // Before the fix the stale Applied(11)/Applied(12) buffered during the RPC came first.
    assert_eq!(
        next_event_timely(&mut client)
            .await
            .expect("50")
            .block_num(),
        50
    );
    assert_eq!(
        next_event_timely(&mut client)
            .await
            .expect("51")
            .block_num(),
        51
    );
    drop(client);
    mock.await.expect("mock task");
}

#[tokio::test]
async fn lagged_during_get_status_is_reported_by_next_event() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let addr = listener.local_addr().expect("mock addr");
    let mock = tokio::spawn(async move {
        let mut s = mock_accept(&listener).await;
        let _ = mock_read_frame(&mut s).await.expect("subscribe");
        mock_write_frame(&mut s, MSG_OK, &[]).await;
        let (t, _) = mock_read_frame(&mut s).await.expect("get_status");
        assert_eq!(t, MSG_GET_STATUS);
        let ev = mock_applied(10, block_id(10, 0), block_id(9, 0));
        mock_write_frame(&mut s, MSG_BLOCK_APPLIED, &ev).await;
        mock_write_frame(
            &mut s,
            MSG_ERROR,
            &mock_error(
                ERR_LAGGED,
                "subscriber fell behind delta archive retention window",
            ),
        )
        .await;
        mock_write_frame(&mut s, MSG_STATUS, &mock_status(42)).await;
        mock_wait_eof(&mut s).await;
    });

    let mut client = DeepApiClient::connect(addr, None).await.expect("client");
    client
        .subscribe(&DeepSubscriptionFilter {
            start_block_num: 10,
            ..Default::default()
        })
        .await
        .expect("subscribe");
    // Before the fix get_status returned the stream's 410 and the STATUS reply was orphaned.
    let status = client
        .get_status()
        .await
        .expect("GET_STATUS is answered despite the interleaved stream abort");
    assert_eq!(status.head_block_num, 42);
    assert_eq!(
        next_event_timely(&mut client)
            .await
            .expect("event buffered before the abort")
            .block_num(),
        10
    );
    let err = next_event_timely(&mut client)
        .await
        .expect_err("the stored 410 is reported");
    assert!(is_lagged(&err), "{err:?}");
    assert!(is_lagged(&client.next_event().await.expect_err("sticky")));
    drop(client);
    mock.await.expect("mock task");
}

// ============================================================================
// PRR-066: byte-bounded scans, scan-slot policy, scans off the select arm, and per-connection
// and global outbound byte budgets
// ============================================================================

/// Scans whose prefix starts with this marker block on the gate until the test opens it.
const SLOW_SCAN_PREFIX: &[u8] = b"slow";

/// [`MockDeepStateSource`] whose `SLOW_SCAN_PREFIX` scans block on a gate (bounded at 10 s so a
/// failing test cannot hang the suite).
struct GatedStateSource {
    inner: MockDeepStateSource,
    open: std::sync::Mutex<bool>,
    opened: std::sync::Condvar,
    entered: std::sync::atomic::AtomicUsize,
}

impl GatedStateSource {
    fn new(status: DeepApiStatus) -> Self {
        Self {
            inner: MockDeepStateSource::new(status),
            open: std::sync::Mutex::new(false),
            opened: std::sync::Condvar::new(),
            entered: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    fn open_gate(&self) {
        *self.open.lock().expect("gate lock") = true;
        self.opened.notify_all();
    }

    fn entered(&self) -> usize {
        self.entered.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn wait_gate(&self) {
        self.entered
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let guard = self.open.lock().expect("gate lock");
        let _guard = self
            .opened
            .wait_timeout_while(guard, Duration::from_secs(10), |open| !*open)
            .expect("gate wait");
    }
}

impl DeepStateSource for GatedStateSource {
    fn status(&self) -> DeepApiStatus {
        self.inner.status()
    }

    fn scan_prefix(
        &self,
        slot_id: u8,
        prefix: &[u8],
        after_key: Option<&[u8]>,
        limit: usize,
    ) -> Result<DeepScanResult, DeepApiError> {
        if prefix.starts_with(SLOW_SCAN_PREFIX) {
            self.wait_gate();
        }
        self.inner.scan_prefix(slot_id, prefix, after_key, limit)
    }

    fn scan_contract_rows(
        &self,
        code: u64,
        scope: Option<u64>,
        table: Option<u64>,
        after_key: Option<&[u8]>,
        limit: usize,
    ) -> Result<DeepScanResult, DeepApiError> {
        self.inner
            .scan_contract_rows(code, scope, table, after_key, limit)
    }

    fn raw_abi(&self, account: u64) -> Option<Vec<u8>> {
        self.inner.raw_abi(account)
    }
}

async fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !cond() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn kv_key(i: u64) -> Vec<u8> {
    encode_primary_row_key(name_u64("big.table"), 1, name_u64("rows"), i).to_vec()
}

fn raw_scan_prefix_req(
    slot_id: u8,
    prefix: &[u8],
    after_key: Option<&[u8]>,
    limit: u32,
) -> Vec<u8> {
    let mut p = vec![slot_id];
    p.extend_from_slice(&(prefix.len() as u32).to_be_bytes());
    p.extend_from_slice(prefix);
    match after_key {
        Some(k) => {
            p.push(1);
            p.extend_from_slice(&(k.len() as u32).to_be_bytes());
            p.extend_from_slice(k);
        }
        None => p.push(0),
    }
    p.extend_from_slice(&limit.to_be_bytes());
    p.push(0); // decode_abi = false
    p
}

fn raw_subscribe_req(start_block_num: u32, credits: u32) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&start_block_num.to_be_bytes());
    p.extend_from_slice(&credits.to_be_bytes());
    p.push(0x01); // include mutations
    p.extend_from_slice(&0u32.to_be_bytes()); // tables
    p.extend_from_slice(&0u32.to_be_bytes()); // contract codes
    p.extend_from_slice(&0u32.to_be_bytes()); // action filters
    p
}

/// Returns the first row key of a raw `SCAN_PAGE` payload.
fn raw_scan_page_first_key(payload: &[u8]) -> Vec<u8> {
    let mut pos = 4 + 32 + 1;
    if payload[pos] == 1 {
        let len = u32::from_be_bytes(payload[pos + 1..pos + 5].try_into().unwrap()) as usize;
        pos += 5 + len;
    } else {
        pos += 1;
    }
    let rows = u32::from_be_bytes(payload[pos..pos + 4].try_into().unwrap());
    assert!(rows >= 1, "page has no rows");
    pos += 4;
    let key_len = u32::from_be_bytes(payload[pos..pos + 4].try_into().unwrap()) as usize;
    payload[pos + 4..pos + 4 + key_len].to_vec()
}

async fn raw_connect(addr: std::net::SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(addr).await.expect("raw connect");
    stream
        .write_all(&ADEP_HANDSHAKE_V1)
        .await
        .expect("raw hello");
    let mut hello = [0u8; 6];
    stream
        .read_exact(&mut hello)
        .await
        .expect("raw hello reply");
    assert_eq!(hello, ADEP_HANDSHAKE_V1);
    stream
}

async fn raw_read_timely(stream: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    tokio::time::timeout(Duration::from_secs(5), mock_read_frame(stream))
        .await
        .expect("frame within 5 s")
}

fn is_server_code(err: &DeepApiError, want: u16) -> bool {
    matches!(err, DeepApiError::ServerError { code, .. } if *code == want)
}

#[tokio::test]
async fn scan_page_is_byte_bounded_and_paginates_to_completion() {
    const ROWS: u64 = 100;
    const ROW_BYTES: usize = 64 * 1024;
    let state = Arc::new(MockDeepStateSource::new(default_status(50, 40)));
    for i in 0..ROWS {
        state.put_row(
            StorageSlot::KeyValue as u8,
            kv_key(i),
            vec![i as u8; ROW_BYTES],
        );
    }
    let archive = Arc::new(DeepDeltaArchive::new(16));
    let mut cfg = DeepApiConfig::new("127.0.0.1:0".parse().expect("addr"));
    cfg.max_frame_bytes = 1024 * 1024;
    let page_cap = cfg.effective_scan_page_max_bytes();
    assert_eq!(page_cap, 1024 * 1024);
    let server = DeepApiServer::bind(cfg, Arc::clone(&state) as _, archive)
        .await
        .expect("bind");
    let mut client = DeepApiClient::connect(server.local_addr(), None)
        .await
        .expect("connect");

    // SCAN_PREFIX: before the fix the 6.4 MiB page failed with 413 and the rows were unreachable.
    let mut seen = Vec::new();
    let mut after: Option<Vec<u8>> = None;
    let mut pages = 0;
    loop {
        let page = client
            .scan_prefix(
                StorageSlot::KeyValue as u8,
                &name_u64("big.table").to_be_bytes(),
                after.as_deref(),
                10_000,
                false,
            )
            .await
            .expect("byte-bounded scan page");
        pages += 1;
        assert_eq!(
            (page.lib_block_num, page.lib_block_id),
            (40, checksum_byte(40))
        );
        let bytes: usize = page.rows.iter().map(|r| r.key.len() + r.value.len()).sum();
        assert!(bytes <= page_cap, "page carries {bytes} B > cap {page_cap}");
        assert!(!page.rows.is_empty());
        seen.extend(page.rows.iter().map(|r| r.key.clone()));
        if !page.has_more {
            assert!(page.next_cursor.is_none());
            break;
        }
        assert_eq!(page.next_cursor.as_ref(), page.rows.last().map(|r| &r.key));
        after = page.next_cursor;
        assert!(pages <= ROWS, "pagination must terminate");
    }
    assert!(pages > 1, "a 6.4 MiB table must span several 1 MiB pages");
    let expected: Vec<Vec<u8>> = (0..ROWS).map(kv_key).collect();
    assert_eq!(seen, expected, "every row exactly once, in key order");

    // SCAN_CONTRACT_ROWS follows the same byte cap.
    let first = client
        .scan_contract_rows(name_u64("big.table"), None, None, None, 10_000, false)
        .await
        .expect("contract rows page");
    assert!(first.has_more);
    assert!(first.rows.len() < ROWS as usize);

    let snap = server.stats_snapshot();
    assert!(snap.scan_pages_truncated_total >= pages - 1);
    assert!(snap.scan_bytes_total > ROWS * ROW_BYTES as u64);

    // A single row above max_frame_bytes is reported with its key so the client can skip it.
    let huge_key = kv_key(ROWS + 1);
    state.put_row(
        StorageSlot::KeyValue as u8,
        huge_key.clone(),
        vec![0xEE; 2 * 1024 * 1024],
    );
    state.put_row(StorageSlot::KeyValue as u8, kv_key(ROWS + 2), vec![1; 16]);
    let err = client
        .scan_prefix(
            StorageSlot::KeyValue as u8,
            &[],
            Some(&kv_key(ROWS - 1)),
            10,
            false,
        )
        .await
        .expect_err("oversized row");
    match &err {
        DeepApiError::ServerError { code, message } => {
            assert_eq!(*code, ERR_FRAME_TOO_LARGE);
            assert!(message.contains(&hex::encode(&huge_key)), "{message}");
        }
        other => panic!("expected 413, got {other:?}"),
    }
    let after_huge = client
        .scan_prefix(StorageSlot::KeyValue as u8, &[], Some(&huge_key), 10, false)
        .await
        .expect("skip the oversized row");
    assert_eq!(after_huge.rows.len(), 1);
    assert_eq!(after_huge.rows[0].key, kv_key(ROWS + 2));

    drop(client);
    server.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn scan_slot_policy_denies_system_slots_by_default_and_keeps_400_for_unknown_ids() {
    let state = Arc::new(MockDeepStateSource::new(default_status(10, 10)));
    state.put_row(StorageSlot::Code as u8, vec![0xC0; 32], b"wasm".to_vec());
    state.put_row(
        StorageSlot::Account as u8,
        7u64.to_be_bytes().to_vec(),
        vec![7],
    );
    state.put_row(StorageSlot::KeyValue as u8, kv_key(1), vec![1; 8]);
    let archive = Arc::new(DeepDeltaArchive::new(16));

    let server = DeepApiServer::bind(
        DeepApiConfig::new("127.0.0.1:0".parse().expect("addr")),
        Arc::clone(&state) as _,
        Arc::clone(&archive),
    )
    .await
    .expect("bind");
    let mut client = DeepApiClient::connect(server.local_addr(), None)
        .await
        .expect("connect");

    // Before the fix any slot was scannable, code included.
    let denied = client
        .scan_prefix(StorageSlot::Code as u8, &[], None, 10, false)
        .await
        .expect_err("code slot is not scannable by default");
    assert!(is_server_code(&denied, ERR_FORBIDDEN), "{denied:?}");
    // Unknown slot ids stay malformed requests (400), checked before the policy.
    let unknown = client
        .scan_prefix(255, &[], None, 10, false)
        .await
        .expect_err("unknown slot");
    assert!(is_server_code(&unknown, ERR_BAD_REQUEST), "{unknown:?}");
    // Contract-table slots and SCAN_CONTRACT_ROWS are always allowed.
    let kv = client
        .scan_prefix(StorageSlot::KeyValue as u8, &[], None, 10, false)
        .await
        .expect("contract slot scan");
    assert_eq!(kv.rows.len(), 1);
    // The connection survives the refusals.
    assert_eq!(client.ping(b"ok").await.expect("ping"), b"ok");
    assert_eq!(server.stats_snapshot().scan_denied_total, 1);
    drop(client);
    server.shutdown().await.expect("shutdown");

    // An explicit allow-list enables exactly the listed system slots.
    let mut cfg = DeepApiConfig::new("127.0.0.1:0".parse().expect("addr"));
    cfg.scan_slots = ScanSlotPolicy::with_slots([StorageSlot::Code]);
    let server = DeepApiServer::bind(cfg, Arc::clone(&state) as _, Arc::clone(&archive))
        .await
        .expect("bind listed");
    let mut client = DeepApiClient::connect(server.local_addr(), None)
        .await
        .expect("connect");
    let code = client
        .scan_prefix(StorageSlot::Code as u8, &[], None, 10, false)
        .await
        .expect("listed code slot");
    assert_eq!(code.rows.len(), 1);
    let account = client
        .scan_prefix(StorageSlot::Account as u8, &[], None, 10, false)
        .await
        .expect_err("unlisted account slot");
    assert!(is_server_code(&account, ERR_FORBIDDEN), "{account:?}");
    drop(client);
    server.shutdown().await.expect("shutdown");

    // `["*"]` opens every slot.
    let mut cfg = DeepApiConfig::new("127.0.0.1:0".parse().expect("addr"));
    cfg.scan_slots = ScanSlotPolicy::All;
    let server = DeepApiServer::bind(cfg, Arc::clone(&state) as _, archive)
        .await
        .expect("bind all");
    let mut client = DeepApiClient::connect(server.local_addr(), None)
        .await
        .expect("connect");
    for slot in [StorageSlot::Code, StorageSlot::Account] {
        let page = client
            .scan_prefix(slot as u8, &[], None, 10, false)
            .await
            .expect("every slot allowed");
        assert_eq!(page.rows.len(), 1);
    }
    drop(client);
    server.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn pipelined_large_scans_without_reading_apply_backpressure_not_disconnect() {
    const DISTINCT_ROWS: u64 = 64;
    const REQUESTS: u64 = 512;
    let state = Arc::new(MockDeepStateSource::new(default_status(10, 10)));
    for i in 0..DISTINCT_ROWS {
        state.put_row(
            StorageSlot::KeyValue as u8,
            kv_key(i),
            vec![i as u8; 128 * 1024],
        );
    }
    let archive = Arc::new(DeepDeltaArchive::new(16));
    let mut cfg = DeepApiConfig::new("127.0.0.1:0".parse().expect("addr"));
    cfg.scan_page_max_bytes = Some(512 * 1024);
    let per_client = cfg.effective_max_buffered_bytes_per_client();
    assert_eq!(per_client, 1024 * 1024);
    let server = DeepApiServer::bind(cfg, Arc::clone(&state) as _, archive)
        .await
        .expect("bind");

    let mut stream = raw_connect(server.local_addr()).await;
    let mut batch = Vec::new();
    for i in 0..REQUESTS {
        let row = i % DISTINCT_ROWS;
        let after = (row > 0).then(|| kv_key(row - 1));
        let req = raw_scan_prefix_req(StorageSlot::KeyValue as u8, &[], after.as_deref(), 1);
        batch.push(MSG_SCAN_PREFIX);
        batch.extend_from_slice(&(req.len() as u32).to_be_bytes());
        batch.extend_from_slice(&req);
    }
    stream.write_all(&batch).await.expect("pipeline requests");
    // Do not read for a while: the server must throttle instead of disconnecting.
    tokio::time::sleep(Duration::from_secs(1)).await;

    for i in 0..REQUESTS {
        let (t, payload) = raw_read_timely(&mut stream)
            .await
            .unwrap_or_else(|| panic!("connection closed at reply {i}"));
        // Before the fix the server sent "client control reply backlog exceeded" and closed.
        assert_eq!(
            t,
            MSG_SCAN_PAGE,
            "reply {i}: {}",
            String::from_utf8_lossy(&payload)
        );
        assert_eq!(raw_scan_page_first_key(&payload), kv_key(i % DISTINCT_ROWS));
    }

    let snap = server.stats_snapshot();
    assert_eq!(snap.total_scans, REQUESTS);
    assert!(
        snap.client_buffered_bytes_high_water <= per_client,
        "connection buffered {} B > budget {per_client} B",
        snap.client_buffered_bytes_high_water
    );
    drop(stream);
    server.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn slow_stream_reader_memory_is_bounded_and_nothing_is_dropped() {
    const EVENTS: u32 = 48;
    let archive = Arc::new(DeepDeltaArchive::new(256));
    push_main_chain(&archive, 1..=1, 1);
    for n in 2..=EVENTS + 1 {
        archive.push(DeepStreamEvent::BlockApplied {
            block_num: n,
            block_id: block_id(n, 0),
            previous_id: block_id(n - 1, 0),
            timestamp_us: i64::from(n),
            producer: name_u64("bp.one"),
            lib_block_num: 1,
            mutations: vec![DeepMutationRecord {
                is_delete: false,
                table_id: StorageSlot::KeyValue as u8,
                key: kv_key(u64::from(n)),
                value: vec![n as u8; 200 * 1024],
                decoded_json: None,
            }],
            actions: Vec::new(),
        });
    }
    let state = Arc::new(MockDeepStateSource::new(default_status(EVENTS + 1, 1)));
    let mut cfg = DeepApiConfig::new("127.0.0.1:0".parse().expect("addr"));
    cfg.scan_page_max_bytes = Some(256 * 1024);
    let per_client = cfg.effective_max_buffered_bytes_per_client();
    let server = DeepApiServer::bind(cfg, state, Arc::clone(&archive))
        .await
        .expect("bind");

    let mut stream = raw_connect(server.local_addr()).await;
    mock_write_frame(
        &mut stream,
        MSG_SUBSCRIBE_DELTAS,
        &raw_subscribe_req(2, EVENTS),
    )
    .await;
    // The client does not read while the server has every event available.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (t, _) = raw_read_timely(&mut stream).await.expect("subscribe reply");
    assert_eq!(t, MSG_OK);
    for n in 2..=EVENTS + 1 {
        let (t, payload) = raw_read_timely(&mut stream).await.expect("event");
        assert_eq!(t, MSG_BLOCK_APPLIED);
        assert_eq!(u32::from_be_bytes(payload[..4].try_into().unwrap()), n);
    }
    let snap = server.stats_snapshot();
    assert_eq!(snap.total_events_sent, u64::from(EVENTS));
    // Before the fix up to `send_queue_capacity` (128) events were queued per connection.
    assert!(
        snap.client_buffered_bytes_high_water <= per_client,
        "connection buffered {} B > budget {per_client} B",
        snap.client_buffered_bytes_high_water
    );
    drop(stream);
    server.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn oversize_event_between_budget_and_frame_limit_is_delivered() {
    let archive = Arc::new(DeepDeltaArchive::new(16));
    push_main_chain(&archive, 1..=1, 1);
    let big = 3 * 1024 * 1024;
    archive.push(DeepStreamEvent::BlockApplied {
        block_num: 2,
        block_id: block_id(2, 0),
        previous_id: block_id(1, 0),
        timestamp_us: 2,
        producer: name_u64("bp.one"),
        lib_block_num: 1,
        mutations: vec![DeepMutationRecord {
            is_delete: false,
            table_id: StorageSlot::KeyValue as u8,
            key: kv_key(2),
            value: vec![0xAB; big],
            decoded_json: None,
        }],
        actions: Vec::new(),
    });
    let state = Arc::new(MockDeepStateSource::new(default_status(2, 1)));
    let mut cfg = DeepApiConfig::new("127.0.0.1:0".parse().expect("addr"));
    cfg.scan_page_max_bytes = Some(1024 * 1024);
    let per_client = cfg.effective_max_buffered_bytes_per_client();
    assert!(per_client < big);
    let server = DeepApiServer::bind(cfg, state, Arc::clone(&archive))
        .await
        .expect("bind");
    let mut client = DeepApiClient::connect(server.local_addr(), None)
        .await
        .expect("connect");
    client
        .subscribe(&DeepSubscriptionFilter {
            start_block_num: 2,
            initial_credits: 4,
            ..Default::default()
        })
        .await
        .expect("subscribe");
    match next_event_timely(&mut client).await.expect("big event") {
        DeepStreamEvent::BlockApplied {
            block_num,
            mutations,
            ..
        } => {
            assert_eq!(block_num, 2);
            assert_eq!(mutations[0].value.len(), big);
        }
        other => panic!("unexpected {other:?}"),
    }
    drop(client);
    server.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn scan_does_not_block_events_or_shutdown() {
    let state = Arc::new(GatedStateSource::new(default_status(10, 10)));
    let archive = Arc::new(DeepDeltaArchive::new(64));
    push_main_chain(&archive, 10..=10, 10);
    let server = DeepApiServer::bind(
        DeepApiConfig::new("127.0.0.1:0".parse().expect("addr")),
        Arc::clone(&state) as _,
        Arc::clone(&archive),
    )
    .await
    .expect("bind");

    let mut stream = raw_connect(server.local_addr()).await;
    mock_write_frame(
        &mut stream,
        MSG_SUBSCRIBE_DELTAS,
        &raw_subscribe_req(11, 100),
    )
    .await;
    assert_eq!(raw_read_timely(&mut stream).await.expect("ok").0, MSG_OK);
    mock_write_frame(
        &mut stream,
        MSG_SCAN_PREFIX,
        &raw_scan_prefix_req(StorageSlot::KeyValue as u8, SLOW_SCAN_PREFIX, None, 10),
    )
    .await;
    let gated = Arc::clone(&state);
    wait_until("the scan to start", || gated.entered() == 1).await;

    // Before the fix the scan was awaited inside the select arm: no event until it finished.
    push_main_chain(&archive, 11..=13, 10);
    for n in 11..=13u32 {
        let (t, payload) = raw_read_timely(&mut stream)
            .await
            .expect("event while the scan runs");
        assert_eq!(t, MSG_BLOCK_APPLIED);
        assert_eq!(u32::from_be_bytes(payload[..4].try_into().unwrap()), n);
    }

    // Shutdown closes the connection while the scan is still blocked.
    server.signal_shutdown();
    let closed = tokio::time::timeout(Duration::from_secs(1), mock_wait_eof(&mut stream)).await;
    assert!(
        closed.is_ok(),
        "connection must close despite the in-flight scan"
    );
    state.open_gate();
    server.shutdown().await.expect("shutdown");
}

/// Connects and runs the ADEP handshake; `None` when the server closes the connection instead
/// (no free `max_clients` slot).
async fn try_handshake(addr: std::net::SocketAddr) -> Option<TcpStream> {
    let mut stream = TcpStream::connect(addr).await.ok()?;
    stream.write_all(&ADEP_HANDSHAKE_V1).await.ok()?;
    let mut hello = [0u8; 6];
    match tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut hello)).await {
        Ok(Ok(_)) if hello == ADEP_HANDSHAKE_V1 => Some(stream),
        _ => None,
    }
}

#[tokio::test]
async fn disconnect_during_scan_holds_client_slot_and_byte_budget_until_the_scan_finishes() {
    let state = Arc::new(GatedStateSource::new(default_status(10, 10)));
    let archive = Arc::new(DeepDeltaArchive::new(64));
    push_main_chain(&archive, 10..=10, 10);
    let mut cfg = DeepApiConfig::new("127.0.0.1:0".parse().expect("addr"));
    cfg.max_clients = 1;
    let page_bytes = cfg.effective_scan_page_max_bytes();
    let server = DeepApiServer::bind(cfg, Arc::clone(&state) as _, Arc::clone(&archive))
        .await
        .expect("bind");
    let addr = server.local_addr();

    // A subscribes (so the server keeps writing to it) and starts a scan that blocks.
    let mut a = raw_connect(addr).await;
    mock_write_frame(&mut a, MSG_SUBSCRIBE_DELTAS, &raw_subscribe_req(11, 100)).await;
    assert_eq!(raw_read_timely(&mut a).await.expect("ok").0, MSG_OK);
    mock_write_frame(
        &mut a,
        MSG_SCAN_PREFIX,
        &raw_scan_prefix_req(StorageSlot::KeyValue as u8, SLOW_SCAN_PREFIX, None, 10),
    )
    .await;
    let gated = Arc::clone(&state);
    wait_until("the scan to start", || gated.entered() == 1).await;
    assert!(server.stats_snapshot().buffered_bytes >= page_bytes);

    // A disconnects; the events pushed next fail to write and end A's session while its scan
    // is still blocked. Before the fix the session detached the scan, released its page
    // reservation and gave the only client slot to the next connection, so a client could
    // stack blocking scans without bound by reconnecting.
    drop(a);
    for n in 11..=20u32 {
        push_main_chain(&archive, n..=n, 10);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            try_handshake(addr).await.is_none(),
            "a connection beyond max_clients was admitted while the scan still runs (block {n})"
        );
        let snap = server.stats_snapshot();
        assert_eq!(snap.active_clients, 1, "block {n}");
        assert!(
            snap.buffered_bytes >= page_bytes,
            "the scan's byte reservation was released before the scan finished (block {n}): {}",
            snap.buffered_bytes
        );
    }

    // Once the scan finishes, the slot and the reservation are released.
    state.open_gate();
    let stats = server.stats();
    wait_until("the slot and budget to be released", || {
        let snap = stats.snapshot();
        snap.active_clients == 0 && snap.buffered_bytes == 0
    })
    .await;
    let mut c = DeepApiClient::connect(addr, None)
        .await
        .expect("the slot is free after the scan");
    assert_eq!(c.ping(b"alive").await.expect("ping"), b"alive");
    drop(c);
    server.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn global_budget_wait_is_live_across_connections_and_times_out_busy() {
    let state = Arc::new(GatedStateSource::new(default_status(10, 10)));
    state
        .inner
        .put_row(StorageSlot::KeyValue as u8, kv_key(1), vec![1; 64]);
    let archive = Arc::new(DeepDeltaArchive::new(16));
    let mut cfg = DeepApiConfig::new("127.0.0.1:0".parse().expect("addr"));
    cfg.max_frame_bytes = 1024 * 1024;
    cfg.scan_page_max_bytes = Some(1024 * 1024);
    cfg.max_total_buffered_bytes = Some(1024 * 1024);
    cfg.io_timeout = Duration::from_secs(1);
    let server = DeepApiServer::bind(cfg, Arc::clone(&state) as _, archive)
        .await
        .expect("bind");
    let addr = server.local_addr();

    // Connection A holds the whole global budget with a scan that blocks on the gate.
    let mut a = DeepApiClient::connect(addr, None).await.expect("a");
    let a_scan = tokio::spawn(async move {
        let page = a
            .scan_prefix(
                StorageSlot::KeyValue as u8,
                SLOW_SCAN_PREFIX,
                None,
                10,
                false,
            )
            .await;
        (a, page)
    });
    let gated = Arc::clone(&state);
    wait_until("A's scan to start", || gated.entered() == 1).await;

    // B's scan waits for global budget; past io_timeout it is refused with 503, and the
    // connection stays usable.
    let mut b = DeepApiClient::connect(addr, None).await.expect("b");
    let busy = b
        .scan_prefix(StorageSlot::KeyValue as u8, &[], None, 10, false)
        .await
        .expect_err("global budget exhausted");
    assert!(is_server_code(&busy, ERR_BUSY), "{busy:?}");
    assert_eq!(server.stats_snapshot().busy_rejections_total, 1);
    assert_eq!(b.ping(b"alive").await.expect("ping"), b"alive");

    // A waiting scan completes as soon as A releases its reservation.
    let b_scan = tokio::spawn(async move {
        let page = b
            .scan_prefix(StorageSlot::KeyValue as u8, &[], None, 10, false)
            .await;
        (b, page)
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    state.open_gate();
    let (a, a_page) = a_scan.await.expect("a task");
    assert!(a_page.expect("A's page").rows.is_empty());
    let (b, b_page) = b_scan.await.expect("b task");
    assert_eq!(b_page.expect("B's page after the wait").rows.len(), 1);
    assert_eq!(server.stats_snapshot().busy_rejections_total, 1);

    drop(a);
    drop(b);
    server.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn non_loopback_bind_without_auth_is_refused_unless_opted_in() {
    let state = Arc::new(MockDeepStateSource::new(default_status(1, 1)));
    let archive = Arc::new(DeepDeltaArchive::new(16));
    let cfg = DeepApiConfig::new("0.0.0.0:0".parse().expect("addr"));
    let err = DeepApiServer::bind(cfg, Arc::clone(&state) as _, Arc::clone(&archive))
        .await
        .err()
        .expect("wildcard bind without auth must be refused");
    assert!(
        matches!(&err, DeepApiError::InvalidConfig(msg) if msg.contains("allow_unauthenticated_remote")),
        "{err:?}"
    );

    assert!(
        antelope_node::deep_api::is_loopback_bind("[::ffff:127.0.0.1]:0".parse().expect("addr")),
        "IPv4-mapped loopback is loopback"
    );
    assert!(!antelope_node::deep_api::is_loopback_bind(
        "[::]:0".parse().expect("addr")
    ));
}

// ============================================================================
// PRR-079: exact rollback pre-images in BLOCK_REVERTED
// ============================================================================

#[tokio::test]
async fn revert_restore_list_reaches_only_opted_in_subscribers_filtered() {
    let archive = Arc::new(DeepDeltaArchive::new(64));
    let kv = StorageSlot::KeyValue as u8;
    let token = name_u64("eosio.token");
    let other = name_u64("other.code");
    let accounts = name_u64("accounts");
    let token_row = encode_primary_row_key(token, token, accounts, 1).to_vec();
    let other_row = encode_primary_row_key(other, other, accounts, 1).to_vec();

    push_main_chain(&archive, 100..=100, 99);
    let fork_101 = block_id(101, 0xA);
    archive.push(applied_event(101, fork_101, block_id(100, 0), 99));
    archive.push(DeepStreamEvent::BlockReverted {
        block_num: 101,
        block_id: fork_101,
        new_head_block_num: 100,
        new_head_block_id: block_id(100, 0),
        restore: vec![
            DeepMutationRecord {
                is_delete: false,
                table_id: kv,
                key: token_row.clone(),
                value: b"prior-balance".to_vec(),
                decoded_json: None,
            },
            DeepMutationRecord {
                is_delete: true,
                table_id: kv,
                key: other_row,
                value: Vec::new(),
                decoded_json: None,
            },
        ],
    });
    let (server, addr) = bind_test_server(&archive, 101, 99).await;

    // Opted in, filtered to one contract: only that contract's pre-image arrives.
    let mut opted = DeepApiClient::connect(addr, None).await.expect("client");
    opted
        .subscribe(&DeepSubscriptionFilter {
            start_block_num: 100,
            initial_credits: 16,
            contract_codes: vec![token],
            include_restore: true,
            ..Default::default()
        })
        .await
        .expect("subscribe with restore");
    // Default subscriber: same revert, no restore list.
    let mut plain = DeepApiClient::connect(addr, None).await.expect("client");
    plain
        .subscribe(&DeepSubscriptionFilter {
            start_block_num: 100,
            initial_credits: 16,
            ..Default::default()
        })
        .await
        .expect("subscribe");

    for client in [&mut opted, &mut plain] {
        for n in [100, 101] {
            assert!(matches!(
                next_event_timely(client).await.expect("applied"),
                DeepStreamEvent::BlockApplied { block_num, .. } if block_num == n
            ));
        }
    }
    match next_event_timely(&mut opted).await.expect("revert") {
        DeepStreamEvent::BlockReverted {
            block_num: 101,
            restore,
            ..
        } => {
            assert_eq!(restore.len(), 1, "{restore:?}");
            assert!(!restore[0].is_delete);
            assert_eq!(restore[0].key, token_row);
            assert_eq!(restore[0].value, b"prior-balance");
        }
        other => panic!("expected BlockReverted(101), got {other:?}"),
    }
    match next_event_timely(&mut plain).await.expect("revert") {
        DeepStreamEvent::BlockReverted {
            block_num: 101,
            restore,
            ..
        } => assert!(restore.is_empty()),
        other => panic!("expected BlockReverted(101), got {other:?}"),
    }

    // A client that predates the flag gets the original 72-byte BLOCK_REVERTED frame.
    let mut raw = raw_connect(addr).await;
    mock_write_frame(&mut raw, MSG_SUBSCRIBE_DELTAS, &raw_subscribe_req(100, 16)).await;
    let reverted = loop {
        let (t, payload) = raw_read_timely(&mut raw).await.expect("frame");
        if t == MSG_BLOCK_REVERTED {
            break payload;
        }
    };
    assert_eq!(reverted.len(), 72);
    assert_eq!(server.stats_snapshot().revert_restore_rows_total, 1);

    server.shutdown().await.expect("shutdown");
}
