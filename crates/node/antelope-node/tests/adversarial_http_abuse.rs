//! Adversarial HTTP abuse hardening & Spring-exact paginated
//! `POST /v1/chain/get_accounts_by_authorizers` integration tests.
//!
//! 1. **Spring `POST /v1/chain/get_accounts_by_authorizers` Parity & Pagination:**
//!    - Backed by a real `ChainState<MemBackend>` calling `antelope_chain::get_accounts_by_authorizers`
//!      over loopback TCP HTTP/1.1.
//!    - Verifies lookup by public key (`PUB_K1_...`, legacy `EOS...` normalized to `PUB_K1_...`,
//!      and `PUB_R1_...`), lookup by wildcard account (`"bob"`, `{ "actor": "bob" }`,
//!      `{ "actor": "bob", "permission": "" }`), lookup by exact `actor@permission`
//!      (`"bob@active"` and `{ "actor": "bob", "permission": "active" }`), combined queries
//!      matching multiple authorizers on the same `(account_name, permission_name)`,
//!      deduplication of overlapping filters, and deterministic `(account_name, permission_name)`
//!      sorting.
//!    - Verifies exact lossless pagination (`limit = 1, 2, 3, exact_total`) across `more` ->
//!      `lower_bound` cursor round-trips (including splitting across multiple authorizers on a
//!      single permission), manual `lower_bound` cursors, `limit` clamping at `10_000`, and
//!      canonical Spring `fc::exception` JSON envelopes (`3010001` `name_type_exception`,
//!      `3010002` `public_key_type_exception`, `3010000` `chain_type_exception`, `3200006` `405`).
//! 2. **HTTP Abuse Hardening:**
//!    - Oversized request body rejection (`413 Payload Too Large` with Spring `error_results`
//!      envelope) for normal bodies, lying pre-allocation `Content-Length`, single oversized
//!      chunk, and cumulative multi-chunk overflow.
//!    - Malformed HTTP/1.1 framing & malformed JSON rejection with Spring `error_results`
//!      envelopes (garbage request lines, HTTP/2.0, empty/colonless headers, signed
//!      `Content-Length: +2`, conflicting duplicate `Content-Length`, `Content-Length` +
//!      `Transfer-Encoding` smuggling, `Transfer-Encoding: gzip, chunked` smuggling, duplicate
//!      `Transfer-Encoding`, signed chunk size, oversized headers `431`, and broken JSON)
//!      followed by verified healthy recovery.
//!    - Concurrent burst saturation against a tightly bounded HTTP pool
//!      (`max_concurrent_requests = 4`), proving `peak_active <= max_concurrent_requests`,
//!      zero panics/deadlocks, clean `200`/`408` Spring responses, and `in_flight_requests == 0`
//!      drain after burst.
//!    - Admin & producer endpoint `403 Forbidden` isolation when disabled across every
//!      `/v1/producer/*` and `/v1/ha/*` route on both `POST` and `GET`, proving zero service
//!      admin callbacks execute and none appear in `/v1/node/get_supported_apis`.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use antelope_chain::{
    AccountQueryInfo, AccountsByAuthorizersRequest, AccountsByAuthorizersResult, Asset, Authority,
    ChainInfoSnapshot, ChainPermissionRow, CurrencyStats, MAX_ACCOUNTS_BY_AUTHORIZERS_LIMIT,
    PermissionLevelWeight, ProducersQueryRequest, ProducersQueryResult, RawCodeAndAbi,
    TableRowsRawResult, TableRowsRequest, TransactionTrace, get_accounts_by_authorizers,
    put_chain_permission,
};
use antelope_crypto::PrivateKey;
use antelope_node::ha_mesh::{HaHandoffRequest, HaHandoffResponse, HaMeshStatus};
use antelope_node::http_api::{
    ApiError, BlockLookup, ChainApiService, HttpApiConfig, HttpApiServer, SnapshotCreatedInfo,
    SpringErrorResponse, format_wire_public_key, parse_wire_public_key,
};
use antelope_node::producer::{
    ProducerDrainRequest, ProducerDrainStatus, ProducerRuntimeOptions, ProducerRuntimeOptionsUpdate,
};
use antelope_primitives::{
    BlockSlot, Checksum256, KeyWeight, Name, PackedTransaction, PermissionLevel, SignedBlock,
    TimingSpec, Transaction, WirePublicKey,
};
use antelope_state::{ChainState, MemBackend, ReversibleLimits};
use reqwest::Client;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const WELL_KNOWN_LEGACY_EOS_PUBKEY: &str = "EOS6MRyAjQq8ud7hVNYcfnVPJqcVpscN5So8BhtHuGYqET5GDW5CV";

fn n(s: &str) -> Name {
    Name::from_str(s).expect("valid Antelope name")
}

fn loopback_ephemeral() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

fn assert_spring_error(
    status: u16,
    body: &SpringErrorResponse,
    expected_http: u16,
    expected_fc_code: i64,
    expected_name: &str,
    expected_method: &str,
) {
    assert_eq!(status, expected_http, "HTTP status mismatch: {body:?}");
    assert_eq!(body.code, expected_http, "envelope.code mismatch: {body:?}");
    assert!(
        !body.message.is_empty(),
        "envelope.message must not be empty: {body:?}"
    );
    assert_eq!(
        body.error.code, expected_fc_code,
        "error.code mismatch: {body:?}"
    );
    assert_eq!(
        body.error.name, expected_name,
        "error.name mismatch: {body:?}"
    );
    assert!(
        !body.error.what.is_empty(),
        "error.what must not be empty: {body:?}"
    );
    assert!(
        !body.error.details.is_empty(),
        "error.details must not be empty: {body:?}"
    );
    assert_eq!(
        body.error.details[0].file, "antelope_node",
        "detail.file mismatch: {body:?}"
    );
    assert_eq!(
        body.error.details[0].method, expected_method,
        "detail.method mismatch: {body:?}"
    );
}

/// Real `ChainState<MemBackend>`-backed [`ChainApiService`] used for both Spring
/// `get_accounts_by_authorizers` verification and HTTP abuse / saturation stress testing.
struct AbuseTestService {
    timing: TimingSpec,
    state: Mutex<ChainState<MemBackend>>,
    info_delay: Option<Duration>,
    active_calls: AtomicUsize,
    peak_active_calls: AtomicUsize,
    admin_calls: AtomicUsize,
    last_seen_limit: AtomicUsize,
}

impl AbuseTestService {
    fn new(state: ChainState<MemBackend>) -> Self {
        Self {
            timing: TimingSpec::ANTELOPE_500MS,
            state: Mutex::new(state),
            info_delay: None,
            active_calls: AtomicUsize::new(0),
            peak_active_calls: AtomicUsize::new(0),
            admin_calls: AtomicUsize::new(0),
            last_seen_limit: AtomicUsize::new(0),
        }
    }

    fn with_info_delay(mut self, delay: Duration) -> Self {
        self.info_delay = Some(delay);
        self
    }

    fn record_enter(&self) {
        let cur = self.active_calls.fetch_add(1, Ordering::SeqCst) + 1;
        let mut prev = self.peak_active_calls.load(Ordering::SeqCst);
        while cur > prev {
            match self.peak_active_calls.compare_exchange_weak(
                prev,
                cur,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => break,
                Err(actual) => prev = actual,
            }
        }
    }

    fn record_exit(&self) {
        self.active_calls.fetch_sub(1, Ordering::SeqCst);
    }
}

impl ChainApiService for AbuseTestService {
    fn timing_spec(&self) -> TimingSpec {
        self.timing
    }

    fn get_info(&self) -> Result<ChainInfoSnapshot, ApiError> {
        self.record_enter();
        if let Some(d) = self.info_delay {
            std::thread::sleep(d);
        }
        self.record_exit();
        Ok(ChainInfoSnapshot {
            chain_id: Checksum256::from_bytes([0x42; 32]),
            head_block_num: 1_000,
            head_block_id: Checksum256::from_bytes([0x10; 32]),
            head_block_slot: BlockSlot::new(1_000),
            head_block_time_us: self
                .timing
                .slot_to_timestamp_us(BlockSlot::new(1_000))
                .unwrap(),
            head_block_producer: n("eosio"),
            last_irreversible_block_num: 990,
            last_irreversible_block_id: Checksum256::from_bytes([0x09; 32]),
            last_irreversible_block_time_us: None,
            fork_db_head_block_num: 1_000,
            fork_db_head_block_id: Checksum256::from_bytes([0x10; 32]),
            earliest_available_block_num: 1,
            virtual_block_cpu_limit: 200_000,
            virtual_block_net_limit: 1_048_576,
            block_cpu_limit: 200_000,
            block_net_limit: 1_048_576,
            total_cpu_weight: 10_000,
            total_net_weight: 10_000,
        })
    }

    fn get_signed_block(&self, lookup: BlockLookup) -> Result<SignedBlock, ApiError> {
        Err(ApiError::UnknownBlock(format!("{lookup:?}")))
    }

    fn get_account(&self, account: Name) -> Result<AccountQueryInfo, ApiError> {
        Err(ApiError::UnknownAccount(account.to_string()))
    }

    fn get_abi_bytes(&self, account: Name) -> Result<Vec<u8>, ApiError> {
        Err(ApiError::UnknownAccount(account.to_string()))
    }

    fn get_code_hash(&self, account: Name) -> Result<Checksum256, ApiError> {
        Err(ApiError::UnknownAccount(account.to_string()))
    }

    fn get_raw_code_and_abi(&self, account: Name) -> Result<RawCodeAndAbi, ApiError> {
        Err(ApiError::UnknownAccount(account.to_string()))
    }

    fn get_table_rows_raw(&self, _req: &TableRowsRequest) -> Result<TableRowsRawResult, ApiError> {
        Ok(TableRowsRawResult::default())
    }

    fn get_currency_balance(
        &self,
        _code: Name,
        _account: Name,
        _symbol_filter: Option<&str>,
    ) -> Result<Vec<Asset>, ApiError> {
        Ok(Vec::new())
    }

    fn get_currency_stats(
        &self,
        _code: Name,
        _symbol: &str,
    ) -> Result<BTreeMap<String, CurrencyStats>, ApiError> {
        Ok(BTreeMap::new())
    }

    fn get_producers_raw(
        &self,
        _req: &ProducersQueryRequest,
    ) -> Result<ProducersQueryResult, ApiError> {
        Ok(ProducersQueryResult::default())
    }

    fn get_required_keys(
        &self,
        _trx: &Transaction,
        _available_keys: &[WirePublicKey],
    ) -> Result<Vec<WirePublicKey>, ApiError> {
        Ok(Vec::new())
    }

    fn get_accounts_by_authorizers(
        &self,
        req: &AccountsByAuthorizersRequest,
    ) -> Result<AccountsByAuthorizersResult, ApiError> {
        self.last_seen_limit
            .store(req.limit as usize, Ordering::SeqCst);
        let state = self.state.lock().unwrap();
        get_accounts_by_authorizers(&state, req).map_err(ApiError::from)
    }

    fn push_transaction(
        &self,
        _packed_trx: &PackedTransaction,
        _read_only: bool,
    ) -> Result<TransactionTrace, ApiError> {
        Err(ApiError::Internal("unused in abuse test".into()))
    }

    fn create_snapshot(&self) -> Result<SnapshotCreatedInfo, ApiError> {
        self.admin_calls.fetch_add(1, Ordering::SeqCst);
        Err(ApiError::Internal("should never be invoked".into()))
    }

    fn producer_pause(&self) -> Result<(), ApiError> {
        self.admin_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn producer_resume(&self) -> Result<(), ApiError> {
        self.admin_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn producer_paused(&self) -> Result<bool, ApiError> {
        self.admin_calls.fetch_add(1, Ordering::SeqCst);
        Ok(false)
    }

    fn producer_get_runtime_options(&self) -> Result<ProducerRuntimeOptions, ApiError> {
        self.admin_calls.fetch_add(1, Ordering::SeqCst);
        Err(ApiError::Internal("should never be invoked".into()))
    }

    fn producer_update_runtime_options(
        &self,
        _update: &ProducerRuntimeOptionsUpdate,
    ) -> Result<(), ApiError> {
        self.admin_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn producer_schedule_protocol_feature_activations(
        &self,
        _digests: &[Checksum256],
    ) -> Result<(), ApiError> {
        self.admin_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn producer_pause_finalizer(&self) -> Result<(), ApiError> {
        self.admin_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn producer_resume_finalizer(&self) -> Result<(), ApiError> {
        self.admin_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn producer_drain(&self, _req: &ProducerDrainRequest) -> Result<ProducerDrainStatus, ApiError> {
        self.admin_calls.fetch_add(1, Ordering::SeqCst);
        Err(ApiError::Internal("should never be invoked".into()))
    }

    fn producer_drain_status(&self) -> Result<ProducerDrainStatus, ApiError> {
        self.admin_calls.fetch_add(1, Ordering::SeqCst);
        Err(ApiError::Internal("should never be invoked".into()))
    }

    fn ha_status(&self) -> Result<HaMeshStatus, ApiError> {
        self.admin_calls.fetch_add(1, Ordering::SeqCst);
        Err(ApiError::Internal("should never be invoked".into()))
    }

    fn ha_handoff(&self, _req: &HaHandoffRequest) -> Result<HaHandoffResponse, ApiError> {
        self.admin_calls.fetch_add(1, Ordering::SeqCst);
        Err(ApiError::Internal("should never be invoked".into()))
    }
}

struct SeededAuthorizerState {
    state: ChainState<MemBackend>,
    key_k1_a: WirePublicKey,
    key_k1_a_pub: String,
    key_k1_legacy: WirePublicKey,
    key_k1_legacy_pub: String,
    key_r1: WirePublicKey,
    key_r1_pub: String,
}

fn build_seeded_authorizer_state() -> SeededAuthorizerState {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());

    let key_k1_a = PrivateKey::from_k1_bytes([0x11; 32]).unwrap().public_key();
    let key_k1_a_pub = format_wire_public_key(&key_k1_a).unwrap();

    let key_k1_legacy = parse_wire_public_key(WELL_KNOWN_LEGACY_EOS_PUBKEY).unwrap();
    let key_k1_legacy_pub = format_wire_public_key(&key_k1_legacy).unwrap();

    let key_r1 = PrivateKey::from_r1_bytes([0x22; 32]).unwrap().public_key();
    let key_r1_pub = format_wire_public_key(&key_r1).unwrap();

    let perm = |owner: &str, parent: &str, name: &str, auth: Authority| ChainPermissionRow {
        parent: if parent.is_empty() {
            0
        } else {
            n(parent).as_u64()
        },
        owner: n(owner).as_u64(),
        name: n(name).as_u64(),
        last_updated: 1_000,
        last_used: 1_000,
        auth,
    };

    // Intentionally insert accounts out of alphabetical order to prove deterministic sorting.
    let rows = vec![
        // zulu@owner: key_k1_a (w=2, th=2)
        perm(
            "zulu",
            "",
            "owner",
            Authority {
                threshold: 2,
                keys: vec![KeyWeight {
                    key: key_k1_a.clone(),
                    weight: 2,
                }],
                accounts: Vec::new(),
                waits: Vec::new(),
            },
        ),
        // charlie@active: bob@custom (w=3) + key_k1_a (w=1), th=3
        perm(
            "charlie",
            "owner",
            "active",
            Authority {
                threshold: 3,
                keys: vec![KeyWeight {
                    key: key_k1_a.clone(),
                    weight: 1,
                }],
                accounts: vec![PermissionLevelWeight {
                    permission: PermissionLevel {
                        actor: n("bob"),
                        permission: n("custom"),
                    },
                    weight: 3,
                }],
                waits: Vec::new(),
            },
        ),
        // alice@active: bob@active (w=2) + key_k1_a (w=1) + key_k1_legacy (w=1), th=3
        perm(
            "alice",
            "owner",
            "active",
            Authority {
                threshold: 3,
                keys: vec![
                    KeyWeight {
                        key: key_k1_legacy.clone(),
                        weight: 1,
                    },
                    KeyWeight {
                        key: key_k1_a.clone(),
                        weight: 1,
                    },
                ],
                accounts: vec![PermissionLevelWeight {
                    permission: PermissionLevel {
                        actor: n("bob"),
                        permission: n("active"),
                    },
                    weight: 2,
                }],
                waits: Vec::new(),
            },
        ),
        // alice@owner: key_r1 (w=1, th=1)
        perm(
            "alice",
            "",
            "owner",
            Authority {
                threshold: 1,
                keys: vec![KeyWeight {
                    key: key_r1.clone(),
                    weight: 1,
                }],
                accounts: Vec::new(),
                waits: Vec::new(),
            },
        ),
        // dave@active: bob@active (w=1) + bob@eosio.code (w=1), th=2
        perm(
            "dave",
            "owner",
            "active",
            Authority {
                threshold: 2,
                keys: Vec::new(),
                accounts: vec![
                    PermissionLevelWeight {
                        permission: PermissionLevel {
                            actor: n("bob"),
                            permission: n("active"),
                        },
                        weight: 1,
                    },
                    PermissionLevelWeight {
                        permission: PermissionLevel {
                            actor: n("bob"),
                            permission: n("eosio.code"),
                        },
                        weight: 1,
                    },
                ],
                waits: Vec::new(),
            },
        ),
        // echo@posting: key_k1_legacy (w=1, th=1)
        perm(
            "echo",
            "active",
            "posting",
            Authority {
                threshold: 1,
                keys: vec![KeyWeight {
                    key: key_k1_legacy.clone(),
                    weight: 1,
                }],
                accounts: Vec::new(),
                waits: Vec::new(),
            },
        ),
    ];
    for row in &rows {
        put_chain_permission(&mut state, row).unwrap();
    }

    SeededAuthorizerState {
        state,
        key_k1_a,
        key_k1_a_pub,
        key_k1_legacy,
        key_k1_legacy_pub,
        key_r1,
        key_r1_pub,
    }
}

async fn send_raw_http_response(addr: SocketAddr, payload: &[u8]) -> (u16, SpringErrorResponse) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(payload).await.unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut raw))
        .await
        .expect("server must respond promptly to malformed/oversized HTTP")
        .unwrap();
    let text = String::from_utf8(raw).expect("UTF-8 HTTP response");
    let (head, body) = text
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("expected HTTP headers + body, got: {text:?}"));
    let status_line = head.lines().next().unwrap_or("");
    let status: u16 = status_line
        .split_ascii_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("malformed HTTP status line: {status_line:?}"));
    let parsed: SpringErrorResponse = serde_json::from_str(body)
        .unwrap_or_else(|e| panic!("expected SpringErrorResponse JSON, got {body:?}: {e}"));
    (status, parsed)
}

// =============================================================================
// 1. Paginated Spring `POST /v1/chain/get_accounts_by_authorizers` Parity
// =============================================================================

#[tokio::test]
async fn get_accounts_by_authorizers_lookup_modes_pagination_and_spring_errors() {
    let seeded = build_seeded_authorizer_state();
    let _ = (&seeded.key_k1_a, &seeded.key_k1_legacy, &seeded.key_r1);
    let svc = Arc::new(AbuseTestService::new(seeded.state));

    let mut cfg = HttpApiConfig::new(loopback_ephemeral());
    cfg.request_timeout = Duration::from_secs(5);
    // Spring `enable-account-queries` (off by default, PRR-044).
    cfg.enable_account_queries = true;
    let handle = HttpApiServer::bind(cfg, Arc::clone(&svc) as Arc<dyn ChainApiService>)
        .await
        .expect("bind HttpApiServer");
    let base = format!("http://{}", handle.local_addr());
    let client = Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // 1. Empty query `{}` returns empty `accounts` and omits `more`.
    let empty_resp = client
        .post(format!("{base}/v1/chain/get_accounts_by_authorizers"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(empty_resp.status(), 200);
    let empty_val: Value = empty_resp.json().await.unwrap();
    assert_eq!(empty_val, json!({ "accounts": [] }));
    assert!(empty_val.get("more").is_none());

    // 2. Lookup by key: `PUB_K1_...`, legacy `EOS...` (normalizing to `PUB_K1_...`), and `PUB_R1_...`.
    let by_k1: Value = client
        .post(format!("{base}/v1/chain/get_accounts_by_authorizers"))
        .json(&json!({ "keys": [&seeded.key_k1_a_pub] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(by_k1.get("more").is_none());
    assert_eq!(
        by_k1["accounts"],
        json!([
            {
                "account_name": "alice",
                "permission_name": "active",
                "authorizing_key": seeded.key_k1_a_pub,
                "weight": 1,
                "threshold": 3
            },
            {
                "account_name": "charlie",
                "permission_name": "active",
                "authorizing_key": seeded.key_k1_a_pub,
                "weight": 1,
                "threshold": 3
            },
            {
                "account_name": "zulu",
                "permission_name": "owner",
                "authorizing_key": seeded.key_k1_a_pub,
                "weight": 2,
                "threshold": 2
            }
        ])
    );
    // Mutual exclusivity: key matches omit `authorizing_account`.
    for row in by_k1["accounts"].as_array().unwrap() {
        assert!(row.get("authorizing_account").is_none());
        assert!(row.get("authorizing_key").is_some());
    }

    // Legacy `EOS...` input matches stored K1 key and formats canonical `PUB_K1_...`.
    let by_legacy_eos: Value = client
        .post(format!("{base}/v1/chain/get_accounts_by_authorizers"))
        .json(&json!({ "keys": [WELL_KNOWN_LEGACY_EOS_PUBKEY] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        by_legacy_eos["accounts"],
        json!([
            {
                "account_name": "alice",
                "permission_name": "active",
                "authorizing_key": seeded.key_k1_legacy_pub,
                "weight": 1,
                "threshold": 3
            },
            {
                "account_name": "echo",
                "permission_name": "posting",
                "authorizing_key": seeded.key_k1_legacy_pub,
                "weight": 1,
                "threshold": 1
            }
        ])
    );

    // `PUB_R1_...` lookup.
    let by_r1: Value = client
        .post(format!("{base}/v1/chain/get_accounts_by_authorizers"))
        .json(&json!({ "keys": [&seeded.key_r1_pub] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        by_r1["accounts"],
        json!([
            {
                "account_name": "alice",
                "permission_name": "owner",
                "authorizing_key": seeded.key_r1_pub,
                "weight": 1,
                "threshold": 1
            }
        ])
    );

    // 3. Lookup by wildcard account (`"bob"`, `{ "actor": "bob" }`, `{ "actor": "bob", "permission": "" }`).
    let expected_bob_wildcard = json!([
        {
            "account_name": "alice",
            "permission_name": "active",
            "authorizing_account": { "actor": "bob", "permission": "active" },
            "weight": 2,
            "threshold": 3
        },
        {
            "account_name": "charlie",
            "permission_name": "active",
            "authorizing_account": { "actor": "bob", "permission": "custom" },
            "weight": 3,
            "threshold": 3
        },
        {
            "account_name": "dave",
            "permission_name": "active",
            "authorizing_account": { "actor": "bob", "permission": "active" },
            "weight": 1,
            "threshold": 2
        },
        {
            "account_name": "dave",
            "permission_name": "active",
            "authorizing_account": { "actor": "bob", "permission": "eosio.code" },
            "weight": 1,
            "threshold": 2
        }
    ]);
    for wildcard_payload in [
        json!({ "accounts": ["bob"] }),
        json!({ "accounts": [{ "actor": "bob" }] }),
        json!({ "accounts": [{ "actor": "bob", "permission": "" }] }),
        json!({ "accounts": [{ "actor": "bob", "permission": null }] }),
    ] {
        let resp: Value = client
            .post(format!("{base}/v1/chain/get_accounts_by_authorizers"))
            .json(&wildcard_payload)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            resp["accounts"], expected_bob_wildcard,
            "wildcard lookup mismatch for {wildcard_payload}"
        );
        for row in resp["accounts"].as_array().unwrap() {
            assert!(row.get("authorizing_key").is_none());
            assert!(row.get("authorizing_account").is_some());
        }
    }

    // 4. Lookup by exact `actor@permission` (`"bob@active"` and object `{ "actor": "bob", "permission": "active" }`).
    let expected_bob_active = json!([
        {
            "account_name": "alice",
            "permission_name": "active",
            "authorizing_account": { "actor": "bob", "permission": "active" },
            "weight": 2,
            "threshold": 3
        },
        {
            "account_name": "dave",
            "permission_name": "active",
            "authorizing_account": { "actor": "bob", "permission": "active" },
            "weight": 1,
            "threshold": 2
        }
    ]);
    for exact_payload in [
        json!({ "accounts": ["bob@active"] }),
        json!({ "accounts": [{ "actor": "bob", "permission": "active" }] }),
    ] {
        let resp: Value = client
            .post(format!("{base}/v1/chain/get_accounts_by_authorizers"))
            .json(&exact_payload)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            resp["accounts"], expected_bob_active,
            "exact actor@perm lookup mismatch for {exact_payload}"
        );
    }

    // 5. Combined lookup (overlapping account filters + duplicate keys) -> deduplicated & sorted!
    let combined_body = json!({
        "accounts": [
            "bob",
            "bob@active",
            { "actor": "bob", "permission": "custom" }
        ],
        "keys": [
            &seeded.key_k1_a_pub,
            WELL_KNOWN_LEGACY_EOS_PUBKEY,
            &seeded.key_k1_a_pub,
            &seeded.key_r1_pub
        ]
    });
    let full_combined: Value = client
        .post(format!("{base}/v1/chain/get_accounts_by_authorizers"))
        .json(&combined_body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let full_rows = full_combined["accounts"].as_array().unwrap();
    // alice@active (3: bob@active, k1_a, k1_legacy), alice@owner (1: r1),
    // charlie@active (2: bob@custom, k1_a), dave@active (2: bob@active, bob@eosio.code),
    // echo@posting (1: k1_legacy), zulu@owner (1: k1_a) => 10 unique rows total.
    assert_eq!(full_rows.len(), 10, "got: {full_combined:#}");
    assert!(full_combined.get("more").is_none());

    // Verify strict ascending `(account_name, permission_name)` order.
    let pairs: Vec<(&str, &str)> = full_rows
        .iter()
        .map(|r| {
            (
                r["account_name"].as_str().unwrap(),
                r["permission_name"].as_str().unwrap(),
            )
        })
        .collect();
    let mut sorted_pairs = pairs.clone();
    sorted_pairs.sort();
    assert_eq!(
        pairs, sorted_pairs,
        "results MUST be sorted by (account_name, permission_name)"
    );

    // 6. Full pagination round-trip (`limit = 1, 2, 3, 10`) proving exact partition equality
    //    even when pages split across multiple authorizers on the SAME `(account_name, permission_name)`.
    for page_limit in [1u32, 2, 3, 10] {
        let mut collected = Vec::new();
        let mut next_cursor: Option<String> = None;
        let mut page_count = 0usize;
        loop {
            page_count += 1;
            assert!(
                page_count <= 20,
                "pagination must terminate cleanly for limit={page_limit}"
            );
            let mut req_obj = combined_body.clone();
            req_obj["limit"] = json!(page_limit);
            if let Some(ref cur) = next_cursor {
                req_obj["lower_bound"] = json!(cur);
            }
            let resp = client
                .post(format!("{base}/v1/chain/get_accounts_by_authorizers"))
                .json(&req_obj)
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200);
            let page: Value = resp.json().await.unwrap();
            let page_rows = page["accounts"].as_array().unwrap();
            assert!(
                page_rows.len() <= page_limit as usize,
                "page size {} exceeded limit {}",
                page_rows.len(),
                page_limit
            );
            collected.extend(page_rows.iter().cloned());
            match page.get("more").and_then(Value::as_str) {
                Some(more_cur) => {
                    assert!(!more_cur.is_empty());
                    assert_eq!(
                        page_rows.len(),
                        page_limit as usize,
                        "truncated page must be full before emitting more"
                    );
                    next_cursor = Some(more_cur.to_owned());
                }
                None => {
                    assert!(
                        page.get("more").is_none(),
                        "non-truncated page must omit 'more'"
                    );
                    break;
                }
            }
        }
        assert_eq!(
            &collected, full_rows,
            "paginated round-trip (limit={page_limit}) must equal full unpaginated dataset"
        );
        if page_limit == 10 {
            assert_eq!(
                page_count, 1,
                "exact boundary (count == limit) must omit 'more' on page 1"
            );
        }
    }

    // Manual `lower_bound` starting at `"dave"` and limit clamping above `10_000`.
    let from_dave: Value = client
        .post(format!("{base}/v1/chain/get_accounts_by_authorizers"))
        .json(&json!({
            "accounts": ["bob"],
            "keys": [&seeded.key_k1_a_pub],
            "lower_bound": "dave",
            "limit": 999_999
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        svc.last_seen_limit.load(Ordering::SeqCst),
        MAX_ACCOUNTS_BY_AUTHORIZERS_LIMIT as usize
    );
    let dave_accts: Vec<&str> = from_dave["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["account_name"].as_str().unwrap())
        .collect();
    assert_eq!(dave_accts, vec!["dave", "dave", "zulu"]);

    // 7. Canonical Spring `fc::exception` errors on invalid inputs!
    // 7a. Invalid account / permission names -> `3010001` (`name_type_exception`, HTTP `400`).
    for bad_name_payload in [
        json!({ "accounts": ["INVALID!"] }),
        json!({ "accounts": [""] }),
        json!({ "accounts": ["bob@"] }),
        json!({ "accounts": ["@active"] }),
        json!({ "accounts": ["a@b@c"] }),
        json!({ "accounts": ["toolongaccountname"] }),
        json!({ "accounts": [" alice "] }),
        json!({ "accounts": [{ "actor": "INVALID_ACTOR" }] }),
        json!({ "accounts": [{ "actor": "" }] }),
        json!({ "accounts": [{ "actor": "bob", "permission": "BAD!" }] }),
        json!({ "accounts": ["bob"], "lower_bound": "INVALID!" }),
    ] {
        let resp = client
            .post(format!("{base}/v1/chain/get_accounts_by_authorizers"))
            .json(&bad_name_payload)
            .send()
            .await
            .unwrap();
        let status = resp.status().as_u16();
        let err: SpringErrorResponse = resp.json().await.unwrap();
        assert_spring_error(
            status,
            &err,
            400,
            3_010_001,
            "name_type_exception",
            "/v1/chain/get_accounts_by_authorizers",
        );
    }

    // 7b. Invalid public keys -> `3010002` (`public_key_type_exception`, HTTP `400`).
    let mut bad_checksum = seeded.key_k1_a_pub.clone();
    let replacement = if bad_checksum.ends_with('A') {
        'B'
    } else {
        'A'
    };
    bad_checksum.pop();
    bad_checksum.push(replacement);
    for bad_key_payload in [
        json!({ "keys": ["NOT_A_VALID_KEY"] }),
        json!({ "keys": [""] }),
        json!({ "keys": [bad_checksum] }),
        json!({ "keys": [&seeded.key_k1_a_pub], "lower_bound": "alice@active:k:zzzz" }),
    ] {
        let resp = client
            .post(format!("{base}/v1/chain/get_accounts_by_authorizers"))
            .json(&bad_key_payload)
            .send()
            .await
            .unwrap();
        let status = resp.status().as_u16();
        let err: SpringErrorResponse = resp.json().await.unwrap();
        assert_spring_error(
            status,
            &err,
            400,
            3_010_002,
            "public_key_type_exception",
            "/v1/chain/get_accounts_by_authorizers",
        );
    }

    // 7c. Malformed parameter types, bad cursor tag, and filter array DoS cap -> `3010000` (`chain_type_exception`).
    let oversized_filters: Vec<&str> = vec!["alice"; 1_025];
    for bad_type_payload in [
        json!({ "accounts": "bob" }),
        json!({ "accounts": [123] }),
        json!({ "accounts": [{}] }),
        json!({ "accounts": [{ "actor": "bob", "permission": 42 }] }),
        json!({ "keys": "PUB_K1_x" }),
        json!({ "keys": [123] }),
        json!({ "accounts": ["bob"], "limit": -1 }),
        json!({ "accounts": ["bob"], "limit": "not_a_num" }),
        json!({ "accounts": ["bob"], "lower_bound": 99 }),
        json!({ "accounts": ["bob"], "lower_bound": "alice@active:bogus" }),
        json!({ "accounts": oversized_filters }),
    ] {
        let resp = client
            .post(format!("{base}/v1/chain/get_accounts_by_authorizers"))
            .json(&bad_type_payload)
            .send()
            .await
            .unwrap();
        let status = resp.status().as_u16();
        let err: SpringErrorResponse = resp.json().await.unwrap();
        assert_spring_error(
            status,
            &err,
            400,
            3_010_000,
            "chain_type_exception",
            "/v1/chain/get_accounts_by_authorizers",
        );
    }

    // 7d. GET on POST-only endpoint -> `405 Method Not Allowed`, `3200006` (`invalid_http_request`).
    let wrong_method = client
        .get(format!("{base}/v1/chain/get_accounts_by_authorizers"))
        .send()
        .await
        .unwrap();
    let status = wrong_method.status().as_u16();
    let err: SpringErrorResponse = wrong_method.json().await.unwrap();
    assert_spring_error(
        status,
        &err,
        405,
        3_200_006,
        "invalid_http_request",
        "/v1/chain/get_accounts_by_authorizers",
    );

    handle.wait_stopped().await.unwrap();
}

// =============================================================================
// 2. HTTP Abuse Hardening: Oversized Body (413) & Malformed HTTP/JSON Envelopes
// =============================================================================

#[tokio::test]
async fn http_abuse_oversized_body_413_and_malformed_http_json_spring_envelopes() {
    let svc = Arc::new(AbuseTestService::new(ChainState::new_in_memory(
        ReversibleLimits::default(),
    )));
    let mut cfg = HttpApiConfig::new(loopback_ephemeral());
    cfg.max_body_bytes = 512;
    cfg.max_header_bytes = 1_024;
    cfg.request_timeout = Duration::from_secs(3);
    cfg.enable_account_queries = true;
    let handle = HttpApiServer::bind(cfg, svc).await.unwrap();
    let addr = handle.local_addr();
    let base = format!("http://{addr}");
    let client = Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // 1. Oversized POST body via reqwest (> 512 B) -> `413 Payload Too Large`.
    let big_resp = client
        .post(format!("{base}/v1/chain/get_accounts_by_authorizers"))
        .body(vec![b'x'; 2_048])
        .send()
        .await
        .unwrap();
    let s = big_resp.status().as_u16();
    let err: SpringErrorResponse = big_resp.json().await.unwrap();
    assert_spring_error(
        s,
        &err,
        413,
        3_200_006,
        "invalid_http_request",
        "http_parse",
    );

    // 2. Lying `Content-Length: 50000000` (50 MiB) rejected immediately pre-allocation with `413`.
    let (s, err) = send_raw_http_response(
        addr,
        b"POST /v1/chain/get_accounts_by_authorizers HTTP/1.1\r\n\
          Host: localhost\r\n\
          Content-Length: 50000000\r\n\r\n",
    )
    .await;
    assert_spring_error(
        s,
        &err,
        413,
        3_200_006,
        "invalid_http_request",
        "http_parse",
    );

    // 3. Single oversized chunk (`400` hex = 1024 > 512) rejected pre-allocation with `413`.
    let (s, err) = send_raw_http_response(
        addr,
        b"POST /v1/chain/get_accounts_by_authorizers HTTP/1.1\r\n\
          Host: localhost\r\n\
          Transfer-Encoding: chunked\r\n\r\n\
          400\r\n",
    )
    .await;
    assert_spring_error(
        s,
        &err,
        413,
        3_200_006,
        "invalid_http_request",
        "http_parse",
    );

    // 4. Multi-chunk cumulative overflow (`180` + `180` = 768 > 512) rejected with `413`.
    let chunk_384 = "a".repeat(384);
    let multi_chunk = format!(
        "POST /v1/chain/get_accounts_by_authorizers HTTP/1.1\r\n\
         Host: localhost\r\n\
         Transfer-Encoding: chunked\r\n\r\n\
         180\r\n{chunk_384}\r\n180\r\n"
    );
    let (s, err) = send_raw_http_response(addr, multi_chunk.as_bytes()).await;
    assert_spring_error(
        s,
        &err,
        413,
        3_200_006,
        "invalid_http_request",
        "http_parse",
    );

    // 5. Malformed JSON payloads -> `400` Spring `3010000` (`chain_type_exception`).
    for bad_json in [
        "{not valid json",
        "{\"accounts\": [}",
        "[1, 2, 3]",
        "\"bare_string\"",
    ] {
        let resp = client
            .post(format!("{base}/v1/chain/get_accounts_by_authorizers"))
            .body(bad_json)
            .send()
            .await
            .unwrap();
        let s = resp.status().as_u16();
        let err: SpringErrorResponse = resp.json().await.unwrap();
        assert_spring_error(
            s,
            &err,
            400,
            3_010_000,
            "chain_type_exception",
            "/v1/chain/get_accounts_by_authorizers",
        );
    }

    // 6. Malformed & smuggling raw HTTP/1.1 probes -> canonical `400`/`431` Spring envelopes.
    let bad_http_cases: &[(&[u8], u16)] = &[
        (b"GARBAGE\r\n\r\n", 400),
        (b"GET /v1/chain/get_info HTTP/2.0\r\nHost: localhost\r\n\r\n", 400),
        (b"GET /v1/chain/get_info HTTP/1.1\r\nBrokenHeaderNoColon\r\n\r\n", 400),
        (b"GET /v1/chain/get_info HTTP/1.1\r\n: empty-name\r\n\r\n", 400),
        (
            b"POST /v1/chain/get_info HTTP/1.1\r\nHost: localhost\r\nContent-Length: +2\r\n\r\n{}",
            400,
        ),
        (
            b"POST /v1/chain/get_info HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nContent-Length: 4\r\n\r\n{}",
            400,
        ),
        (
            b"POST /v1/chain/get_info HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n{}",
            400,
        ),
        (
            b"POST /v1/chain/get_info HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
            400,
        ),
        (
            b"POST /v1/chain/get_info HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            400,
        ),
        (
            b"POST /v1/chain/get_info HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n+2\r\n{}\r\n0\r\n\r\n",
            400,
        ),
    ];
    for (raw_req, expected_code) in bad_http_cases {
        let (s, err) = send_raw_http_response(addr, raw_req).await;
        assert_spring_error(
            s,
            &err,
            *expected_code,
            3_200_006,
            "invalid_http_request",
            "http_parse",
        );
    }

    // Oversized header block -> `431 Request Header Fields Too Large`.
    let huge_hdr = format!(
        "GET /v1/chain/get_info HTTP/1.1\r\nHost: localhost\r\nX-Pad: {}\r\n\r\n",
        "H".repeat(2_048)
    );
    let (s, err) = send_raw_http_response(addr, huge_hdr.as_bytes()).await;
    assert_spring_error(
        s,
        &err,
        431,
        3_200_006,
        "invalid_http_request",
        "http_parse",
    );

    // 7. Server remains 100% healthy after all abuse probes!
    let ok_resp = client
        .get(format!("{base}/v1/chain/get_info"))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), 200);
    let info: Value = ok_resp.json().await.unwrap();
    assert_eq!(info["head_block_num"], 1_000);

    handle.wait_stopped().await.unwrap();
}

// =============================================================================
// 3. Concurrent Burst Saturation Against Bounded HTTP Worker Pool
// =============================================================================

#[tokio::test]
async fn http_abuse_concurrent_burst_saturation_bounded_pool_no_panic_or_deadlock() {
    let svc = Arc::new(
        AbuseTestService::new(ChainState::new_in_memory(ReversibleLimits::default()))
            .with_info_delay(Duration::from_millis(25)),
    );
    let max_conc = 4usize;
    let mut cfg = HttpApiConfig::new(loopback_ephemeral());
    cfg.max_concurrent_requests = max_conc;
    cfg.request_timeout = Duration::from_millis(120);
    let handle = HttpApiServer::bind(cfg, Arc::clone(&svc) as Arc<dyn ChainApiService>)
        .await
        .unwrap();
    let base = format!("http://{}", handle.local_addr());

    // Fire 48 simultaneous requests (12x the bounded concurrency ceiling) so some succeed
    // and saturated waiters hit clean `408 deadline_exception` without panics or deadlocks.
    let mut tasks = Vec::new();
    for _ in 0..48usize {
        let u = format!("{base}/v1/chain/get_info");
        tasks.push(tokio::spawn(async move {
            let client = Client::builder()
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap();
            let resp = client.get(u).send().await.expect("HTTP response");
            let status = resp.status().as_u16();
            match status {
                200 => {
                    let v: Value = resp.json().await.unwrap();
                    assert_eq!(v["head_block_num"], 1_000);
                }
                408 => {
                    let err: SpringErrorResponse = resp.json().await.unwrap();
                    assert_spring_error(
                        status,
                        &err,
                        408,
                        3_080_006,
                        "deadline_exception",
                        "/v1/chain/get_info",
                    );
                }
                other => panic!("unexpected HTTP status under saturation burst: {other}"),
            }
            status
        }));
    }

    let mut ok_count = 0usize;
    let mut timeout_count = 0usize;
    for t in tasks {
        match t.await.expect("burst task must not panic") {
            200 => ok_count += 1,
            408 => timeout_count += 1,
            _ => unreachable!(),
        }
    }
    assert!(ok_count > 0, "at least some burst requests must succeed");
    assert!(
        timeout_count > 0,
        "48x25ms requests against 4 permits / 120ms deadline must exercise 408 saturation shedding"
    );
    assert!(
        svc.peak_active_calls.load(Ordering::SeqCst) <= max_conc,
        "active worker concurrency {} exceeded bounded pool cap {max_conc}",
        svc.peak_active_calls.load(Ordering::SeqCst)
    );

    // Wait briefly for any in-flight timed-out worker thread to finish, then confirm clean drain.
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(
        handle.in_flight_requests(),
        0,
        "in_flight_requests must drain to 0 after saturation burst"
    );

    // Server must immediately serve a fresh valid request after saturation!
    let recovery = Client::new()
        .get(format!("{base}/v1/chain/get_info"))
        .send()
        .await
        .unwrap();
    assert_eq!(recovery.status(), 200);

    handle.wait_stopped().await.unwrap();
}

// =============================================================================
// 4. Admin & Producer Endpoint `403 Forbidden` Isolation When Disabled
// =============================================================================

#[tokio::test]
async fn http_abuse_admin_and_producer_endpoints_403_isolated_when_disabled() {
    let svc = Arc::new(AbuseTestService::new(ChainState::new_in_memory(
        ReversibleLimits::default(),
    )));
    let cfg = HttpApiConfig::new(loopback_ephemeral());
    assert!(!cfg.enable_admin_snapshot_api);
    assert!(!cfg.enable_producer_api);
    assert!(!cfg.enable_account_queries);

    let handle = HttpApiServer::bind(cfg, Arc::clone(&svc) as Arc<dyn ChainApiService>)
        .await
        .unwrap();
    let base = format!("http://{}", handle.local_addr());
    let client = Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let restricted_routes = [
        "/v1/producer/create_snapshot",
        "/v1/producer/pause",
        "/v1/producer/resume",
        "/v1/producer/paused",
        "/v1/producer/get_runtime_options",
        "/v1/producer/update_runtime_options",
        "/v1/producer/schedule_protocol_feature_activations",
        "/v1/producer/pause_finalizer",
        "/v1/producer/resume_finalizer",
        "/v1/producer/drain",
        "/v1/producer/drain_status",
        "/v1/ha/status",
        "/v1/ha/handoff",
    ];

    // 1. `/v1/node/get_supported_apis` omits ALL restricted routes, and (Spring
    // `enable-account-queries = false` by default, PRR-044) `get_accounts_by_authorizers`.
    let supported: Value = client
        .get(format!("{base}/v1/node/get_supported_apis"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let apis = supported["apis"].as_array().unwrap();
    assert!(
        !apis
            .iter()
            .any(|v| v == "/v1/chain/get_accounts_by_authorizers")
    );
    let account_query = client
        .post(format!("{base}/v1/chain/get_accounts_by_authorizers"))
        .body(r#"{"accounts":["alice"]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(
        account_query.status(),
        404,
        "disabled account queries must be an unknown endpoint"
    );
    for route in restricted_routes {
        assert!(
            !apis.iter().any(|v| v == route),
            "restricted route {route} MUST NOT appear in get_supported_apis when disabled"
        );
    }

    // 2. Every restricted route returns `403 Forbidden` (`3110000` `plugin_exception`) on BOTH POST and GET.
    for route in restricted_routes {
        for is_post in [true, false] {
            let resp = if is_post {
                client
                    .post(format!("{base}{route}"))
                    .body("{}")
                    .send()
                    .await
                    .unwrap()
            } else {
                client.get(format!("{base}{route}")).send().await.unwrap()
            };
            let s = resp.status().as_u16();
            let err: SpringErrorResponse = resp.json().await.unwrap();
            assert_spring_error(s, &err, 403, 3_110_000, "plugin_exception", route);
        }
    }

    // 3. Zero admin/producer/HA service callbacks were ever invoked!
    assert_eq!(
        svc.admin_calls.load(Ordering::SeqCst),
        0,
        "disabled admin/producer/HA routes MUST NEVER invoke backend methods"
    );

    handle.wait_stopped().await.unwrap();
}
