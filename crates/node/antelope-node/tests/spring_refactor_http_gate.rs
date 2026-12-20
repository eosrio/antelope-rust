//! Step 3 HTTP & Error-Mapping Gate Suite (Pre-PR 11 Baseline).
//!
//! Pins unmodified `spring` HTTP API behavior before `/v1/chain/*` routes and assertion-code
//! mapping move behind a profile route/error registry:
//! 1. **Exact `/v1/node/get_supported_apis` contract:** exact sorted route lists across every
//!    feature flag combination (`supports_light_stream`, `enable_account_queries`,
//!    `enable_admin_snapshot_api`, `enable_producer_api`, and `read_only_trx_enabled`).
//! 2. **Exhaustive `/v1/chain/*` route baseline:** exact HTTP status codes, `Content-Type`,
//!    and JSON response shapes across all 35 `/v1/chain/*` routes (happy path on in-memory node
//!    state, malformed JSON / bad arguments, unsupported HTTP methods, trailing-slash
//!    normalization, and exact `404` status + Spring `error_results` body for
//!    `/v1/chain/nonexistent`).
//! 3. **Protected core/admin/producer/observability routes & listener separation:** pins
//!    `/healthz`, `/metrics`, `/api/snapshot`, `/api/stream`, `/api/topology`,
//!    `/v1/monitor/topology`, `/v1/monitor/bp_peering`, `/v1/producer/*`, and `/v1/ha/*`,
//!    proving observability routes live solely on `MonitorServer` (404 on `HttpApiServer`),
//!    chain/producer routes live solely off `MonitorServer` (404 on `MonitorServer`), and
//!    producer/admin routes stay disabled (`403`) on public chain listeners unless explicitly
//!    enabled and authenticated.
//! 4. **Exhaustive `classify_chain_validation_error` & error serialization pinning:** exercises
//!    every branch of `classify_chain_validation_error`, `classify_chain_spec_error`,
//!    `classify_state_error`, `SpringRpcError::from_chain_error`, all `SpringRpcError` variants,
//!    all `ApiError` variants (including `push_transaction` HTTP 500 coercion vs `409`/`503`),
//!    anti-spoofing `HostAbort` priority, and strict non-leakage invariants (never leaking source
//!    file paths, panic backtraces, Bearer tokens, or cross-request state).
//! 5. **Middleware & limit parity baseline:** pins `max_body_bytes` (`413` on `Content-Length`
//!    and chunked bodies, exact boundary), `max_header_bytes` (`431`), HTTP smuggling (`400`),
//!    `max_concurrent_requests` + `request_timeout` (`408` + `RequestContext` cancellation),
//!    CORS & `OPTIONS` preflight (`204`), read-mode / read-only enforcement (`read_only_trx_enabled`,
//!    `ReadOnlyTrxOptions`, `HttpReadMode`, `BudgetedBackend`, read-only write-endpoint rejection,
//!    and read-only `MonitorServer` `405`), and Bearer token auth + loopback binding guards.
//!
//! Runs 100% in-memory over loopback TCP sockets with zero external network calls and zero OS
//! temp directory usage.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use antelope_chain::{
    AccountPermissionInfo, AccountQueryInfo, AccountResourceLimit, AccountsByAuthorizersRequest,
    AccountsByAuthorizersResult, ActionTrace, Asset, Authority, ChainError, ChainInfoSnapshot,
    ChainPermissionRow, CurrencyStats, FilterListViolation, MAX_TABLE_ROWS_LIMIT,
    PermissionLevelWeight, ProducersQueryRequest, ProducersQueryResult, RawCodeAndAbi, RawTableRow,
    SubjectiveBillingConfig, SubjectiveBillingSnapshot, SubjectiveBillingUpdate,
    TableRowsRawResult, TableRowsRequest, TransactionFilterLists, TransactionTrace,
    WhitelistBlacklistUpdate, get_accounts_by_authorizers, put_chain_permission,
};
use antelope_crypto::{SavannaMerkleProof, bls_public_key_from_secret};
use antelope_finality::{FinalityCore, SavannaBootstrapState};
use antelope_node::ha_mesh::{
    FsiSyncMode, HaHandoffRequest, HaHandoffResponse, HaMeshStatus, HaNodeRole, HaRoleState,
};
use antelope_node::http_api::{
    ActionProofResponse, ActionProofSelector, ActivatedProtocolFeatureInfo,
    ActivatedProtocolFeaturesRequest, ActivatedProtocolFeaturesResult, ApiError, BlockLookup,
    ChainApiService, ConsensusParameters, FinalizerInfoResult, FinalizerVoteInfo, HttpApiConfig,
    HttpApiError, HttpApiServer, LightBootstrapLookup, LightBootstrapResponse,
    ProducerScheduleInfo, SnapshotCreatedInfo, SpringErrorResponse, SpringRpcError,
    TableByScopeRequest, TableByScopeResult, TableByScopeRow, current_request_context,
    format_wire_public_key, format_wire_signature,
};
use antelope_node::monitor::{
    BlockLogBoundsFn, MonitorConfig, MonitorServer, TelemetryHub, TelemetryInit,
};
use antelope_node::producer::{
    ProducerDrainRequest, ProducerDrainState, ProducerDrainStatus, ProducerRuntimeOptions,
    ProducerRuntimeOptionsUpdate,
};
use antelope_node::read_view::{BudgetedBackend, HttpReadMode};
use antelope_node::trx_time_limits::{READ_ONLY_DISABLED_MESSAGE, ReadOnlyTrxOptions};
use antelope_primitives::{
    Action, ActionReceipt, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot,
    Checksum256, CompressionType, FinalityLeafNode, FinalizerAuthority, FinalizerPolicy,
    IncrementalMerkleTree, KeyWeight, Name, PackedTransaction, PermissionLevel, ProducerAuthority,
    ProducerAuthoritySchedule, ProposerPolicy, SignedBlock, SignedBlockHeader, SignedTransaction,
    TimingSpec, Transaction, TransactionHeader, TransactionReceiptHeader, TransactionStatus,
    VarUint32, WireBlsPublicKey, WirePublicKey, WireSignature,
};
use antelope_state::keys::SecondaryKeyError;
use antelope_state::types::{ChainConfig, WasmConfig as StateWasmConfig};
use antelope_state::{
    ChainState, ChainbaseTable, FinalizedBackend, MemBackend, ReversibleLimits, StateError,
    StorageSlot, StorageWriteOp,
};
use reqwest::Client;
use rs_abieos::Abieos;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

// =============================================================================
// Shared Fixtures & Helpers (100% In-Memory, Zero OS Temp Dirs)
// =============================================================================

const GATE_ABI_JSON: &str = r#"{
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
        {
            "name": "accounts",
            "index_type": "i64",
            "key_names": [],
            "key_types": [],
            "type": "account"
        }
    ],
    "ricardian_clauses": [],
    "error_messages": [],
    "abi_extensions": [],
    "variants": []
}"#;

const BASE_APIS_WITHOUT_LIGHT_STREAM: &[&str] = &[
    "/v1/chain/abi_bin_to_json",
    "/v1/chain/abi_json_to_bin",
    "/v1/chain/compute_transaction",
    "/v1/chain/get_abi",
    "/v1/chain/get_account",
    "/v1/chain/get_action_proof",
    "/v1/chain/get_activated_protocol_features",
    "/v1/chain/get_block",
    "/v1/chain/get_block_header",
    "/v1/chain/get_block_header_state",
    "/v1/chain/get_block_info",
    "/v1/chain/get_code",
    "/v1/chain/get_code_hash",
    "/v1/chain/get_consensus_parameters",
    "/v1/chain/get_currency_balance",
    "/v1/chain/get_currency_stats",
    "/v1/chain/get_finalizer_info",
    "/v1/chain/get_info",
    "/v1/chain/get_light_bootstrap",
    "/v1/chain/get_producer_schedule",
    "/v1/chain/get_producers",
    "/v1/chain/get_raw_abi",
    "/v1/chain/get_raw_block",
    "/v1/chain/get_raw_code_and_abi",
    "/v1/chain/get_required_keys",
    "/v1/chain/get_table_by_scope",
    "/v1/chain/get_table_rows",
    "/v1/chain/get_transaction_id",
    "/v1/chain/push_transaction",
    "/v1/chain/push_transactions",
    "/v1/chain/send_read_only_transaction",
    "/v1/chain/send_transaction",
    "/v1/chain/send_transaction2",
    "/v1/node/get_supported_apis",
];

const PRODUCER_AND_HA_APIS: &[&str] = &[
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
    "/v1/producer/get_whitelist_blacklist",
    "/v1/producer/set_whitelist_blacklist",
    "/v1/producer/get_greylist",
    "/v1/producer/add_greylist_accounts",
    "/v1/producer/remove_greylist_accounts",
    "/v1/producer/get_subjective_billing",
    "/v1/producer/set_subjective_billing",
    "/v1/ha/status",
    "/v1/ha/handoff",
];

const ALL_PRODUCER_AND_HA_ROUTES: &[(&str, &str)] = &[
    ("POST", "/v1/producer/create_snapshot"),
    ("POST", "/v1/producer/pause"),
    ("POST", "/v1/producer/resume"),
    ("GET", "/v1/producer/paused"),
    ("GET", "/v1/producer/get_runtime_options"),
    ("POST", "/v1/producer/update_runtime_options"),
    ("POST", "/v1/producer/schedule_protocol_feature_activations"),
    ("POST", "/v1/producer/pause_finalizer"),
    ("POST", "/v1/producer/resume_finalizer"),
    ("POST", "/v1/producer/drain"),
    ("GET", "/v1/producer/drain_status"),
    ("GET", "/v1/producer/get_whitelist_blacklist"),
    ("POST", "/v1/producer/set_whitelist_blacklist"),
    ("GET", "/v1/producer/get_greylist"),
    ("POST", "/v1/producer/add_greylist_accounts"),
    ("POST", "/v1/producer/remove_greylist_accounts"),
    ("GET", "/v1/producer/get_subjective_billing"),
    ("POST", "/v1/producer/set_subjective_billing"),
    ("GET", "/v1/ha/status"),
    ("POST", "/v1/ha/handoff"),
];

const POST_ONLY_CHAIN_ROUTES: &[&str] = &[
    "/v1/chain/abi_bin_to_json",
    "/v1/chain/abi_json_to_bin",
    "/v1/chain/compute_transaction",
    "/v1/chain/get_abi",
    "/v1/chain/get_account",
    "/v1/chain/get_action_proof",
    "/v1/chain/get_activated_protocol_features",
    "/v1/chain/get_block",
    "/v1/chain/get_block_header",
    "/v1/chain/get_block_header_state",
    "/v1/chain/get_block_info",
    "/v1/chain/get_code",
    "/v1/chain/get_code_hash",
    "/v1/chain/get_currency_balance",
    "/v1/chain/get_currency_stats",
    "/v1/chain/get_producers",
    "/v1/chain/get_raw_abi",
    "/v1/chain/get_raw_block",
    "/v1/chain/get_raw_code_and_abi",
    "/v1/chain/get_required_keys",
    "/v1/chain/get_table_by_scope",
    "/v1/chain/get_table_rows",
    "/v1/chain/get_transaction_id",
    "/v1/chain/push_transaction",
    "/v1/chain/push_transactions",
    "/v1/chain/send_read_only_transaction",
    "/v1/chain/send_transaction",
    "/v1/chain/send_transaction2",
];

fn n(s: &str) -> Name {
    Name::from_str(s).expect("valid Antelope name")
}

fn loopback_ephemeral() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

fn sample_k1_key() -> WirePublicKey {
    WirePublicKey::K1([
        0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87,
        0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16,
        0xf8, 0x17, 0x98,
    ])
}

fn sample_bls_key(seed: u8) -> WireBlsPublicKey {
    let mut sk = [0u8; 32];
    sk[0] = seed.max(1);
    let pk = bls_public_key_from_secret(&sk).expect("valid BLS key");
    WireBlsPublicKey(pk.0)
}

fn sample_signed_block() -> SignedBlock {
    let mut prev = [0u8; 32];
    prev[..4].copy_from_slice(&99u32.to_be_bytes());
    prev[4..].fill(0x55);
    SignedBlock {
        signed_header: SignedBlockHeader {
            header: BlockHeader {
                timestamp: BlockSlot::new(100),
                producer: n("proda"),
                confirmed: 0,
                previous: Checksum256::from_bytes(prev),
                transaction_mroot: Checksum256::from_bytes([0xaa; 32]),
                action_mroot: Checksum256::from_bytes([0xbb; 32]),
                schedule_version: 1,
                new_producers: None,
                header_extensions: Vec::new(),
            },
            producer_signature: WireSignature::K1([0x1f; 65]),
        },
        transactions: Vec::new(),
        block_extensions: Vec::new(),
    }
}

fn sample_packed_trx_json() -> Value {
    let trx = Transaction {
        header: TransactionHeader {
            expiration: 1_767_225_600,
            ref_block_num: 100,
            ref_block_prefix: 123_456,
            max_net_usage_words: VarUint32(0),
            max_cpu_usage_ms: 0,
            delay_sec: VarUint32(0),
        },
        context_free_actions: Vec::new(),
        actions: vec![Action {
            account: n("eosio.token"),
            name: n("transfer"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: vec![0xde, 0xad, 0xbe, 0xef],
        }],
        transaction_extensions: Vec::new(),
    };
    let packed = PackedTransaction::from_signed_transaction(
        &SignedTransaction {
            transaction: trx,
            signatures: vec![WireSignature::K1([0x1f; 65])],
            context_free_data: Vec::new(),
        },
        CompressionType::None,
    )
    .expect("pack sample transaction");
    json!({
        "signatures": [format_wire_signature(&packed.signatures[0]).expect("format sig")],
        "compression": "none",
        "packed_context_free_data": hex::encode(&packed.packed_context_free_data),
        "packed_trx": hex::encode(&packed.packed_trx),
    })
}

fn sample_read_only_trx_json() -> Value {
    let trx = Transaction {
        header: TransactionHeader {
            expiration: 1_767_225_600,
            ref_block_num: 100,
            ref_block_prefix: 123_456,
            max_net_usage_words: VarUint32(0),
            max_cpu_usage_ms: 0,
            delay_sec: VarUint32(0),
        },
        context_free_actions: Vec::new(),
        actions: vec![Action {
            account: n("eosio.token"),
            name: n("transfer"),
            authorization: Vec::new(),
            data: vec![0xca, 0xfe],
        }],
        transaction_extensions: Vec::new(),
    };
    let packed = PackedTransaction::from_signed_transaction(
        &SignedTransaction {
            transaction: trx,
            signatures: Vec::new(),
            context_free_data: Vec::new(),
        },
        CompressionType::None,
    )
    .expect("pack read-only transaction");
    json!({
        "signatures": [],
        "compression": "none",
        "packed_context_free_data": "",
        "packed_trx": hex::encode(&packed.packed_trx),
    })
}

fn sample_transaction_json() -> Value {
    json!({
        "expiration": "2026-01-01T00:00:00",
        "ref_block_num": 100,
        "ref_block_prefix": 123_456,
        "max_net_usage_words": 0,
        "max_cpu_usage_ms": 0,
        "delay_sec": 0,
        "context_free_actions": [],
        "actions": [{
            "account": "eosio.token",
            "name": "transfer",
            "authorization": [{ "actor": "alice", "permission": "active" }],
            "data": "deadbeef"
        }],
        "transaction_extensions": []
    })
}

/// Verifies a serialized `SpringErrorResponse` has the exact canonical Spring `error_results`
/// JSON key structure and never leaks source file paths, panic backtraces, or secret tokens.
fn assert_no_internal_leaks(raw_json: &str, err: &SpringErrorResponse, secrets: &[&str]) {
    let val: Value = serde_json::from_str(raw_json).expect("valid error JSON");
    let top_keys: Vec<&str> = val
        .as_object()
        .expect("error response must be JSON object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        top_keys,
        vec!["code", "error", "message"],
        "unexpected top-level error_results keys: {raw_json}"
    );
    let err_keys: Vec<&str> = val["error"]
        .as_object()
        .expect("error.error must be JSON object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        err_keys,
        vec!["code", "details", "name", "what"],
        "unexpected error_info keys: {raw_json}"
    );
    assert!(!err.error.details.is_empty(), "details must be non-empty");
    for (idx, detail) in err.error.details.iter().enumerate() {
        let detail_keys: Vec<&str> = val["error"]["details"][idx]
            .as_object()
            .expect("detail must be JSON object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            detail_keys,
            vec!["file", "line_number", "message", "method"],
            "unexpected error_detail keys: {raw_json}"
        );
        assert_eq!(
            detail.file, "antelope_node",
            "detail.file must be pinned to 'antelope_node', never a source path: {detail:?}"
        );
        assert_eq!(
            detail.line_number, 0,
            "detail.line_number must be pinned to 0: {detail:?}"
        );
    }
    let lower = raw_json.to_ascii_lowercase();
    for forbidden in [
        "stack backtrace:",
        "rust_backtrace",
        "panicked at",
        "crates/node/",
        "crates\\node\\",
        "src/http_api.rs",
        "src\\http_api.rs",
        "c:\\users\\",
        "/home/",
        "/users/",
    ] {
        assert!(
            !lower.contains(forbidden),
            "error response leaked forbidden internal marker '{forbidden}': {raw_json}"
        );
    }
    for secret in secrets {
        assert!(
            !raw_json.contains(secret),
            "error response leaked secret value: {raw_json}"
        );
    }
}

/// Sends a raw HTTP/1.1 payload over TCP and reads the full response until EOF, failing
/// explicitly if the read times out instead of returning a partial buffer.
async fn raw_http_exchange(addr: SocketAddr, request: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect loopback");
    stream.write_all(request).await.expect("write raw request");
    stream.flush().await.expect("flush raw request");
    let mut resp = Vec::new();
    match tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut resp)).await {
        Ok(Ok(_)) => String::from_utf8_lossy(&resp).into_owned(),
        Ok(Err(err)) if !resp.is_empty() && err.kind() == std::io::ErrorKind::ConnectionReset => {
            String::from_utf8_lossy(&resp).into_owned()
        }
        Ok(Err(err)) => {
            panic!(
                "raw_http_exchange I/O error reading response from {addr}: {err}; partial_len={}",
                resp.len()
            );
        }
        Err(_) => {
            panic!(
                "raw_http_exchange timed out waiting for response from {addr}; partial_len={}",
                resp.len()
            );
        }
    }
}

/// Parses HTTP status code, header block, and body slice from a raw HTTP/1.1 response string.
fn parse_raw_http_response(raw: &str) -> (u16, &str, &str) {
    let (headers, body) = raw
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("missing HTTP header delimiter in response: {raw:?}"));
    let status_line = headers
        .lines()
        .next()
        .unwrap_or_else(|| panic!("empty HTTP response: {raw:?}"));
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or_else(|| panic!("malformed HTTP status line: {status_line:?}"));
    (status, headers, body)
}

/// Sends a single HTTP/1.1 request on an open Keep-Alive stream and parses status + body by
/// `Content-Length`.
async fn keep_alive_exchange(stream: &mut TcpStream, request: &[u8]) -> (u16, String, String) {
    stream.write_all(request).await.expect("write keep-alive");
    stream.flush().await.expect("flush keep-alive");

    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut tmp))
            .await
            .expect("read header timeout")
            .expect("read header");
        assert!(n > 0, "unexpected EOF waiting for keep-alive headers");
        buf.extend_from_slice(&tmp[..n]);
    };
    let header_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let content_len = header_str
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut tmp))
            .await
            .expect("read body timeout")
            .expect("read body");
        assert!(n > 0, "unexpected EOF waiting for keep-alive body");
        body.extend_from_slice(&tmp[..n]);
    }
    let status = header_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .expect("parse status");
    (
        status,
        header_str,
        String::from_utf8_lossy(&body[..content_len]).into_owned(),
    )
}

// =============================================================================
// Rich In-Memory ChainApiService Fixture
// =============================================================================

struct GateChainService {
    timing: TimingSpec,
    supports_light_stream: bool,
    read_only_reject_writes: bool,
    abi_bin: Vec<u8>,
    sample_block: SignedBlock,
    sample_key: WirePublicKey,
    state: Mutex<ChainState<MemBackend>>,
    info_delay: Option<Duration>,
    active_calls: AtomicUsize,
    peak_active_calls: AtomicUsize,
    admin_calls: AtomicUsize,
    push_calls: AtomicUsize,
    last_table_rows_limit: AtomicUsize,
    last_push_read_only: AtomicBool,
    observed_cancel_flag: AtomicBool,
    next_push_error: Mutex<Option<ApiError>>,
    paused: AtomicBool,
    finalizer_paused: AtomicBool,
    runtime_options: Mutex<ProducerRuntimeOptions>,
    filter_lists: Mutex<TransactionFilterLists>,
    greylist: Mutex<BTreeSet<Name>>,
}

impl GateChainService {
    fn new() -> Self {
        let abi_bin = Abieos::new()
            .abi_json_to_bin(GATE_ABI_JSON)
            .expect("compile gate ABI");
        let sample_key = sample_k1_key();
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        let perm = ChainPermissionRow {
            parent: 0,
            owner: n("alice").as_u64(),
            name: n("active").as_u64(),
            last_updated: 0,
            last_used: 0,
            auth: Authority {
                threshold: 1,
                keys: vec![KeyWeight {
                    key: sample_key.clone(),
                    weight: 1,
                }],
                accounts: vec![PermissionLevelWeight {
                    permission: PermissionLevel {
                        actor: n("bob"),
                        permission: n("active"),
                    },
                    weight: 1,
                }],
                waits: Vec::new(),
            },
        };
        put_chain_permission(&mut state, &perm).expect("seed permission");
        state
            .commit_irreversible_with_sync(1, false)
            .expect("commit");

        Self {
            timing: TimingSpec::ANTELOPE_500MS,
            supports_light_stream: false,
            read_only_reject_writes: false,
            abi_bin,
            sample_block: sample_signed_block(),
            sample_key,
            state: Mutex::new(state),
            info_delay: None,
            active_calls: AtomicUsize::new(0),
            peak_active_calls: AtomicUsize::new(0),
            admin_calls: AtomicUsize::new(0),
            push_calls: AtomicUsize::new(0),
            last_table_rows_limit: AtomicUsize::new(0),
            last_push_read_only: AtomicBool::new(false),
            observed_cancel_flag: AtomicBool::new(false),
            next_push_error: Mutex::new(None),
            paused: AtomicBool::new(false),
            finalizer_paused: AtomicBool::new(false),
            runtime_options: Mutex::new(ProducerRuntimeOptions::default()),
            filter_lists: Mutex::new(TransactionFilterLists::default()),
            greylist: Mutex::new(BTreeSet::new()),
        }
    }

    fn with_light_stream(mut self, enabled: bool) -> Self {
        self.supports_light_stream = enabled;
        self
    }

    fn with_info_delay(mut self, delay: Duration) -> Self {
        self.info_delay = Some(delay);
        self
    }

    fn with_read_only_reject_writes(mut self, reject: bool) -> Self {
        self.read_only_reject_writes = reject;
        self
    }

    fn set_next_push_error(&self, err: ApiError) {
        *self.next_push_error.lock().unwrap() = Some(err);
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

impl ChainApiService for GateChainService {
    fn supports_light_stream(&self) -> bool {
        self.supports_light_stream
    }

    fn timing_spec(&self) -> TimingSpec {
        self.timing
    }

    fn get_info(&self) -> Result<ChainInfoSnapshot, ApiError> {
        self.record_enter();
        if let Some(delay) = self.info_delay {
            let start = Instant::now();
            while start.elapsed() < delay {
                if current_request_context().is_some_and(|ctx| ctx.cancel.load(Ordering::Relaxed)) {
                    self.observed_cancel_flag.store(true, Ordering::SeqCst);
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            if current_request_context().is_some_and(|ctx| ctx.cancel.load(Ordering::Relaxed)) {
                self.observed_cancel_flag.store(true, Ordering::SeqCst);
            }
        }
        self.record_exit();
        let head_id = self.sample_block.block_id().expect("block id");
        Ok(ChainInfoSnapshot {
            chain_id: Checksum256::from_bytes([0x11; 32]),
            head_block_num: 100,
            head_block_id: head_id,
            head_block_slot: BlockSlot::new(100),
            head_block_time_us: self
                .timing
                .slot_to_timestamp_us(BlockSlot::new(100))
                .expect("slot ts"),
            head_block_producer: n("proda"),
            last_irreversible_block_num: 98,
            last_irreversible_block_id: Checksum256::from_bytes([0x22; 32]),
            last_irreversible_block_time_us: Some(
                self.timing
                    .slot_to_timestamp_us(BlockSlot::new(98))
                    .expect("lib ts"),
            ),
            fork_db_head_block_num: 100,
            fork_db_head_block_id: head_id,
            earliest_available_block_num: 1,
            virtual_block_cpu_limit: 200_000,
            virtual_block_net_limit: 1_048_576,
            block_cpu_limit: 200_000,
            block_net_limit: 1_048_576,
            total_cpu_weight: 5_000,
            total_net_weight: 5_000,
        })
    }

    fn get_signed_block(&self, lookup: BlockLookup) -> Result<SignedBlock, ApiError> {
        let head_id = self.sample_block.block_id().expect("block id");
        match lookup {
            BlockLookup::Num(100) => Ok(self.sample_block.clone()),
            BlockLookup::Id(id) if id == head_id => Ok(self.sample_block.clone()),
            other => Err(ApiError::UnknownBlock(format!("block {other:?} not found"))),
        }
    }

    fn get_light_bootstrap(
        &self,
        _lookup: LightBootstrapLookup,
    ) -> Result<LightBootstrapResponse, ApiError> {
        let block_id = self.sample_block.block_id().expect("block id");
        let active_schedule = ProducerAuthoritySchedule {
            version: 1,
            producers: vec![ProducerAuthority {
                producer_name: n("proda"),
                authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: self.sample_key.clone(),
                        weight: 1,
                    }],
                }),
            }],
        };
        let active_fin = FinalizerPolicy {
            generation: 1,
            threshold: 1,
            finalizers: vec![FinalizerAuthority {
                description: "fin-alpha".into(),
                weight: 1,
                public_key: sample_bls_key(1),
            }],
        };
        Ok(LightBootstrapResponse {
            chain_id: Checksum256::from_bytes([0x11; 32]),
            block_num: 100,
            block_id,
            last_irreversible_block_num: 98,
            timing_spec: self.timing,
            bootstrap: SavannaBootstrapState {
                block_id,
                header: self.sample_block.signed_header.header.clone(),
                activated_protocol_features: Default::default(),
                core: FinalityCore::create_for_genesis_block(Checksum256::ZERO, BlockSlot::new(0)),
                active_finalizer_policy: active_fin.into(),
                active_proposer_policy: ProposerPolicy {
                    proposal_time: BlockSlot::new(0),
                    proposer_schedule: active_schedule,
                },
                latest_proposed_proposer_policy: None,
                latest_pending_proposer_policy: None,
                proposed_finalizer_policies: Vec::new(),
                pending_finalizer_policy: None,
                latest_qc_claim_block_active_finalizer_policy: None,
                finalizer_policy_generation: 1,
                last_pending_finalizer_policy_digest: Checksum256::ZERO,
                last_pending_finalizer_policy_start_timestamp: BlockSlot::new(0),
            },
        })
    }

    fn get_action_proof(
        &self,
        lookup: BlockLookup,
        _selector: ActionProofSelector,
    ) -> Result<ActionProofResponse, ApiError> {
        let block_id = self.sample_block.block_id().expect("block id");
        if lookup != BlockLookup::Num(100) && lookup != BlockLookup::Id(block_id) {
            return Err(ApiError::UnknownBlock(format!(
                "action proof not available for {lookup:?}"
            )));
        }
        let receipt_digest = Checksum256::from_bytes([0x77; 32]);
        Ok(ActionProofResponse {
            block_num: 100,
            block_id,
            action_mroot: receipt_digest,
            finality_mroot: Checksum256::from_bytes([0x88; 32]),
            finality_leaf: FinalityLeafNode {
                major_version: 1,
                minor_version: 0,
                block_num: 100,
                timestamp: BlockSlot::new(100),
                parent_timestamp: BlockSlot::new(99),
                finality_digest: Checksum256::from_bytes([0x99; 32]),
                action_mroot: receipt_digest,
            },
            pre_validation_tree: IncrementalMerkleTree::default(),
            receipt_digest,
            leaf_index: 0,
            leaf_count: 1,
            action_proof: SavannaMerkleProof {
                leaf_index: 0,
                leaf_count: 1,
                steps: Vec::new(),
            },
            chain_id: Some(Checksum256::from_bytes([0x11; 32])),
            action: None,
            return_value: None,
            receipt: None,
            details_omitted: false,
        })
    }

    fn get_account(&self, account: Name) -> Result<AccountQueryInfo, ApiError> {
        if account != n("alice") && account != n("eosio.token") && account != n("eosio") {
            return Err(ApiError::UnknownAccount(account.to_string()));
        }
        Ok(AccountQueryInfo {
            account_name: account,
            head_block_num: 100,
            head_block_time_us: self
                .timing
                .slot_to_timestamp_us(BlockSlot::new(100))
                .expect("ts"),
            privileged: account == n("eosio"),
            last_code_update_us: 0,
            created_us: self
                .timing
                .slot_to_timestamp_us(BlockSlot::new(1))
                .expect("created"),
            ram_quota: 65_536,
            net_weight: 100,
            cpu_weight: 100,
            net_limit: AccountResourceLimit {
                used: 128,
                available: 4_096,
                max: 4_224,
                last_usage_update_slot: 100,
                current_used: 128,
            },
            cpu_limit: AccountResourceLimit {
                used: 500,
                available: 10_000,
                max: 10_500,
                last_usage_update_slot: 100,
                current_used: 500,
            },
            ram_usage: 4_096,
            permissions: vec![AccountPermissionInfo {
                perm_name: n("active"),
                parent: n("owner"),
                required_auth: Authority {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: self.sample_key.clone(),
                        weight: 1,
                    }],
                    accounts: Vec::new(),
                    waits: Vec::new(),
                },
                last_used_us: 0,
                linked_actions: Vec::new(),
            }],
            abi_bytes: if account == n("eosio.token") {
                self.abi_bin.clone()
            } else {
                Vec::new()
            },
            code_hash: Checksum256::from_bytes([0xab; 32]),
            vm_type: 0,
            vm_version: 0,
        })
    }

    fn get_abi_bytes(&self, account: Name) -> Result<Vec<u8>, ApiError> {
        if account == n("eosio.token") {
            Ok(self.abi_bin.clone())
        } else if account == n("alice") || account == n("eosio") {
            Ok(Vec::new())
        } else {
            Err(ApiError::UnknownAccount(account.to_string()))
        }
    }

    fn get_code_hash(&self, account: Name) -> Result<Checksum256, ApiError> {
        if account == n("eosio.token") {
            Ok(Checksum256::from_bytes([0xab; 32]))
        } else {
            Err(ApiError::UnknownAccount(account.to_string()))
        }
    }

    fn get_raw_code_and_abi(&self, account: Name) -> Result<RawCodeAndAbi, ApiError> {
        if account != n("eosio.token") {
            return Err(ApiError::UnknownAccount(account.to_string()));
        }
        Ok(RawCodeAndAbi {
            account_name: account,
            code_hash: Checksum256::from_bytes([0xab; 32]),
            vm_type: 0,
            vm_version: 0,
            wasm: b"\0asm\x01\0\0\0".to_vec(),
            abi: self.abi_bin.clone(),
        })
    }

    fn get_table_rows_raw(&self, req: &TableRowsRequest) -> Result<TableRowsRawResult, ApiError> {
        assert!(req.limit <= MAX_TABLE_ROWS_LIMIT);
        self.last_table_rows_limit
            .store(req.limit as usize, Ordering::SeqCst);
        let mut row_bytes = [0u8; 16];
        row_bytes[0..8].copy_from_slice(&420_000i64.to_le_bytes());
        let sym = 4u64 | (u64::from(b'S') << 8) | (u64::from(b'Y') << 16) | (u64::from(b'S') << 24);
        row_bytes[8..16].copy_from_slice(&sym.to_le_bytes());
        Ok(TableRowsRawResult {
            rows: vec![RawTableRow {
                primary_key: sym >> 8,
                payer: n("alice"),
                data: row_bytes.to_vec(),
            }],
            more: false,
            next_key: String::new(),
        })
    }

    fn get_table_by_scope(
        &self,
        _req: &TableByScopeRequest,
    ) -> Result<TableByScopeResult, ApiError> {
        Ok(TableByScopeResult {
            rows: vec![TableByScopeRow {
                code: n("eosio.token"),
                scope: n("alice"),
                table: n("accounts"),
                payer: n("alice"),
                count: 1,
            }],
            more: String::new(),
        })
    }

    fn get_producer_schedule(&self) -> Result<ProducerScheduleInfo, ApiError> {
        Ok(ProducerScheduleInfo {
            active: Some(ProducerAuthoritySchedule {
                version: 1,
                producers: vec![ProducerAuthority {
                    producer_name: n("proda"),
                    authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                        threshold: 1,
                        keys: vec![KeyWeight {
                            key: self.sample_key.clone(),
                            weight: 1,
                        }],
                    }),
                }],
            }),
            pending: None,
            proposed: None,
        })
    }

    fn get_finalizer_info(&self) -> Result<FinalizerInfoResult, ApiError> {
        let bls = sample_bls_key(1);
        Ok(FinalizerInfoResult {
            active_finalizer_policy: Some(FinalizerPolicy {
                generation: 1,
                threshold: 1,
                finalizers: vec![FinalizerAuthority {
                    description: "fin-alpha".into(),
                    weight: 1,
                    public_key: bls,
                }],
            }),
            pending_finalizer_policy: None,
            last_tracked_votes: vec![FinalizerVoteInfo {
                description: "fin-alpha".into(),
                public_key: bls,
                is_vote_strong: true,
                finalizer_policy_generation: 1,
                voted_for_block_id: self.sample_block.block_id().expect("id"),
                voted_for_block_num: 100,
                voted_for_block_timestamp: BlockSlot::new(100),
            }],
        })
    }

    fn get_activated_protocol_features(
        &self,
        _req: &ActivatedProtocolFeaturesRequest,
    ) -> Result<ActivatedProtocolFeaturesResult, ApiError> {
        Ok(ActivatedProtocolFeaturesResult {
            activated_protocol_features: vec![ActivatedProtocolFeatureInfo {
                feature_digest: Checksum256::from_bytes([0x33; 32]),
                activation_ordinal: 0,
                activation_block_num: 1,
                description_digest: Checksum256::from_bytes([0x44; 32]),
                dependencies: Vec::new(),
                protocol_feature_type: "builtin".into(),
                specification: vec![("builtin_feature_codename".into(), "SAVANNA".into())],
            }],
            more: None,
        })
    }

    fn get_currency_balance(
        &self,
        _code: Name,
        account: Name,
        symbol_filter: Option<&str>,
    ) -> Result<Vec<Asset>, ApiError> {
        if account != n("alice") {
            return Ok(Vec::new());
        }
        if let Some(sym) = symbol_filter
            && !sym.eq_ignore_ascii_case("SYS")
        {
            return Ok(Vec::new());
        }
        Ok(vec![Asset {
            amount: 420_000,
            precision: 4,
            symbol: "SYS".into(),
        }])
    }

    fn get_currency_stats(
        &self,
        _code: Name,
        symbol: &str,
    ) -> Result<BTreeMap<String, CurrencyStats>, ApiError> {
        let mut map = BTreeMap::new();
        if symbol.eq_ignore_ascii_case("SYS") {
            map.insert(
                "SYS".into(),
                CurrencyStats {
                    supply: Asset {
                        amount: 10_000_000,
                        precision: 4,
                        symbol: "SYS".into(),
                    },
                    max_supply: Asset {
                        amount: 100_000_000,
                        precision: 4,
                        symbol: "SYS".into(),
                    },
                    issuer: n("eosio"),
                },
            );
        }
        Ok(map)
    }

    fn get_producers_raw(
        &self,
        _req: &ProducersQueryRequest,
    ) -> Result<ProducersQueryResult, ApiError> {
        Ok(ProducersQueryResult {
            rows: vec![RawTableRow {
                primary_key: n("proda").as_u64(),
                payer: n("eosio"),
                data: vec![0xde, 0xad, 0xbe, 0xef],
            }],
            more: None,
            global_row_bytes: None,
        })
    }

    fn get_required_keys(
        &self,
        _trx: &Transaction,
        available_keys: &[WirePublicKey],
    ) -> Result<Vec<WirePublicKey>, ApiError> {
        Ok(available_keys
            .iter()
            .filter(|k| **k == self.sample_key)
            .cloned()
            .collect())
    }

    fn get_accounts_by_authorizers(
        &self,
        req: &AccountsByAuthorizersRequest,
    ) -> Result<AccountsByAuthorizersResult, ApiError> {
        let state = self.state.lock().unwrap();
        get_accounts_by_authorizers(&state, req).map_err(ApiError::from)
    }

    fn get_consensus_parameters(&self) -> Result<ConsensusParameters, ApiError> {
        Ok(ConsensusParameters {
            chain_config: ChainConfig {
                max_block_net_usage: 1_048_576,
                max_action_return_value_size: 256,
                ..Default::default()
            },
            action_return_value_active: true,
            wasm_config: Some(StateWasmConfig {
                max_pages: 528,
                ..Default::default()
            }),
        })
    }

    fn push_transaction(
        &self,
        packed_trx: &PackedTransaction,
        read_only: bool,
    ) -> Result<TransactionTrace, ApiError> {
        self.push_calls.fetch_add(1, Ordering::SeqCst);
        self.last_push_read_only.store(read_only, Ordering::SeqCst);
        if let Some(err) = self.next_push_error.lock().unwrap().take() {
            return Err(err);
        }
        if self.read_only_reject_writes && !read_only {
            return Err(ApiError::Spring(SpringRpcError::UnsupportedFeature(
                "node is running in read-only mode; write transactions are disabled".into(),
            )));
        }
        let trx = packed_trx
            .unpack_transaction()
            .map_err(|e| ApiError::BadRequest(e.to_string()))?;
        let id = trx.id().map_err(|e| ApiError::Internal(e.to_string()))?;
        let act = trx.actions.first().cloned().unwrap_or_default();
        Ok(TransactionTrace {
            id,
            block_num: 101,
            block_time: BlockSlot::new(101),
            receipt: Some(TransactionReceiptHeader {
                status: TransactionStatus::Executed,
                cpu_usage_us: 120,
                net_usage_words: VarUint32(12),
            }),
            net_usage: 96,
            scheduled: false,
            action_traces: vec![ActionTrace {
                action_ordinal: 1,
                creator_action_ordinal: 0,
                closest_unnotified_ancestor_action_ordinal: 0,
                receipt: Some(ActionReceipt {
                    receiver: act.account,
                    act_digest: Checksum256::ZERO,
                    global_sequence: 1,
                    recv_sequence: 1,
                    auth_sequence: BTreeMap::new(),
                    code_sequence: VarUint32(1),
                    abi_sequence: VarUint32(1),
                }),
                receipt_extension: None,
                receiver: act.account,
                act,
                context_free: false,
                console: String::new(),
                trx_id: id,
                block_num: 101,
                block_time: BlockSlot::new(101),
                account_ram_deltas: BTreeMap::new(),
                return_value: Vec::new(),
                elapsed_us: 10,
                executed_wasm: false,
            }],
        })
    }

    fn compute_transaction(
        &self,
        packed_trx: &PackedTransaction,
    ) -> Result<TransactionTrace, ApiError> {
        self.push_transaction(packed_trx, true)
    }

    fn create_snapshot(&self) -> Result<SnapshotCreatedInfo, ApiError> {
        self.admin_calls.fetch_add(1, Ordering::SeqCst);
        Ok(SnapshotCreatedInfo {
            head_block_id: self.sample_block.block_id().expect("id"),
            head_block_num: 100,
            head_block_time_us: self
                .timing
                .slot_to_timestamp_us(BlockSlot::new(100))
                .expect("ts"),
            version: 8,
            snapshot_name: "snapshot-00000064.bin".into(),
        })
    }

    fn producer_pause(&self) -> Result<(), ApiError> {
        self.admin_calls.fetch_add(1, Ordering::SeqCst);
        self.paused.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn producer_resume(&self) -> Result<(), ApiError> {
        self.admin_calls.fetch_add(1, Ordering::SeqCst);
        self.paused.store(false, Ordering::SeqCst);
        Ok(())
    }

    fn producer_paused(&self) -> Result<bool, ApiError> {
        self.admin_calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.paused.load(Ordering::SeqCst))
    }

    fn producer_get_runtime_options(&self) -> Result<ProducerRuntimeOptions, ApiError> {
        self.admin_calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.runtime_options.lock().unwrap().clone())
    }

    fn producer_update_runtime_options(
        &self,
        update: &ProducerRuntimeOptionsUpdate,
    ) -> Result<(), ApiError> {
        self.admin_calls.fetch_add(1, Ordering::SeqCst);
        self.runtime_options
            .lock()
            .unwrap()
            .apply_update(update, &self.timing)
            .map_err(|e| ApiError::BadRequest(e.to_string()))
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
        self.finalizer_paused.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn producer_resume_finalizer(&self) -> Result<(), ApiError> {
        self.admin_calls.fetch_add(1, Ordering::SeqCst);
        self.finalizer_paused.store(false, Ordering::SeqCst);
        Ok(())
    }

    fn producer_drain(&self, req: &ProducerDrainRequest) -> Result<ProducerDrainStatus, ApiError> {
        self.admin_calls.fetch_add(1, Ordering::SeqCst);
        Ok(ProducerDrainStatus {
            state: if req.cancel {
                ProducerDrainState::Idle
            } else {
                ProducerDrainState::Armed
            },
            producer_paused: self.paused.load(Ordering::SeqCst),
            finalizer_paused: self.finalizer_paused.load(Ordering::SeqCst),
            in_own_round: false,
            remaining_round_slots: 0,
            slots_until_own_round: Some(24),
            seconds_until_own_round: Some(12.0),
            min_quiet_seconds: req.min_quiet_seconds.unwrap_or(10),
            head_block_num: 100,
            lib_block_num: 98,
            exit_waiting: None,
        })
    }

    fn producer_drain_status(&self) -> Result<ProducerDrainStatus, ApiError> {
        self.admin_calls.fetch_add(1, Ordering::SeqCst);
        Ok(ProducerDrainStatus {
            state: ProducerDrainState::Idle,
            producer_paused: self.paused.load(Ordering::SeqCst),
            finalizer_paused: self.finalizer_paused.load(Ordering::SeqCst),
            in_own_round: false,
            remaining_round_slots: 0,
            slots_until_own_round: Some(24),
            seconds_until_own_round: Some(12.0),
            min_quiet_seconds: 10,
            head_block_num: 100,
            lib_block_num: 98,
            exit_waiting: None,
        })
    }

    fn producer_get_whitelist_blacklist(&self) -> Result<TransactionFilterLists, ApiError> {
        self.admin_calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.filter_lists.lock().unwrap().clone())
    }

    fn producer_set_whitelist_blacklist(
        &self,
        update: &WhitelistBlacklistUpdate,
    ) -> Result<(), ApiError> {
        self.admin_calls.fetch_add(1, Ordering::SeqCst);
        self.filter_lists
            .lock()
            .unwrap()
            .apply_update(update.clone())
            .map_err(|e| ApiError::BadRequest(e.to_string()))
    }

    fn producer_get_greylist(&self) -> Result<BTreeSet<Name>, ApiError> {
        self.admin_calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.greylist.lock().unwrap().clone())
    }

    fn producer_add_greylist_accounts(&self, accounts: &[Name]) -> Result<(), ApiError> {
        self.admin_calls.fetch_add(1, Ordering::SeqCst);
        self.greylist
            .lock()
            .unwrap()
            .extend(accounts.iter().copied());
        Ok(())
    }

    fn producer_remove_greylist_accounts(&self, accounts: &[Name]) -> Result<(), ApiError> {
        self.admin_calls.fetch_add(1, Ordering::SeqCst);
        let mut gl = self.greylist.lock().unwrap();
        for a in accounts {
            gl.remove(a);
        }
        Ok(())
    }

    fn producer_get_subjective_billing(
        &self,
        _account: Option<Name>,
    ) -> Result<SubjectiveBillingSnapshot, ApiError> {
        self.admin_calls.fetch_add(1, Ordering::SeqCst);
        Ok(SubjectiveBillingSnapshot {
            config: SubjectiveBillingConfig::default(),
            tracked_accounts: 0,
            pending_transactions: 0,
            account: None,
        })
    }

    fn producer_set_subjective_billing(
        &self,
        _update: &SubjectiveBillingUpdate,
    ) -> Result<(), ApiError> {
        self.admin_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn ha_status(&self) -> Result<HaMeshStatus, ApiError> {
        self.admin_calls.fetch_add(1, Ordering::SeqCst);
        Ok(HaMeshStatus {
            enabled: true,
            cluster_id: "spring-gate".into(),
            node_id: "node1".into(),
            static_role: HaNodeRole::Producer,
            state: HaRoleState::Active,
            epoch: 1,
            leader_id: Some("node1".into()),
            quorum_size: 2,
            connected_voting_nodes: 3,
            signing_allowed: true,
            lease_remaining_ms: 900,
            fsi_sync_mode: FsiSyncMode::Quorum,
            fsi_seq: 1,
            threshold_bls_enabled: false,
            threshold_share_index: None,
            threshold_group_public_key: None,
            pending_handoff_target: None,
            peers: Vec::new(),
            lease_safety_margin_ms: 150,
            lease_anchor_age_ms: Some(50),
            heartbeats_refused: 0,
            threshold_compromise_tolerant: false,
            threshold_validating_cosigner: true,
            threshold_crash_tolerance: Some(1),
            cosign_requests_rejected: 0,
            fsi_merges_rejected: 0,
        })
    }

    fn ha_handoff(&self, req: &HaHandoffRequest) -> Result<HaHandoffResponse, ApiError> {
        self.admin_calls.fetch_add(1, Ordering::SeqCst);
        Ok(HaHandoffResponse {
            accepted: true,
            state: HaRoleState::Active,
            from_node: "node1".into(),
            target_node: req.target.clone(),
            current_epoch: 1,
            message: "handoff scheduled".into(),
        })
    }
}

fn make_in_memory_telemetry(http_addr: SocketAddr, monitor_addr: SocketAddr) -> Arc<TelemetryHub> {
    TelemetryHub::new(TelemetryInit {
        network: "spring-gate".into(),
        chain_id: Checksum256::from_bytes([0x11; 32]),
        backend: "mem",
        engine: "wasmi",
        timing: TimingSpec::ANTELOPE_500MS,
        boot_mode_label: "in-memory-gate".into(),
        data_dir: PathBuf::from("nonexistent-in-memory-gate-data"),
        state_path: None,
        blocks_dir: PathBuf::from("nonexistent-in-memory-gate-blocks"),
        fork_db_path: PathBuf::from("nonexistent-in-memory-gate-forkdb"),
        configured_peers: Vec::new(),
        http_listen: Some(http_addr),
        ship_listen: None,
        p2p_listen: None,
        monitor_listen: Some(monitor_addr),
        deep_api_listen: None,
        wormdb_endpoint: None,
        producer_names: vec!["proda".into()],
        finalizer_keys_count: 1,
    })
}

// =============================================================================
// 1. Exact `/v1/node/get_supported_apis` Pinning (`http_api.rs:3053-3089, 3808-3848`)
// =============================================================================

#[tokio::test]
async fn gate_supported_apis_exact_matrix_across_all_feature_flags() {
    let client = Client::new();

    // Helper: compute exact expected list for a flag tuple.
    let expected_apis = |light: bool, acct_queries: bool, admin_snap: bool, prod_api: bool| {
        let mut apis: Vec<&str> = BASE_APIS_WITHOUT_LIGHT_STREAM.to_vec();
        if light {
            let pos = apis
                .binary_search(&"/v1/chain/get_light_stream_info")
                .unwrap_or_else(|p| p);
            apis.insert(pos, "/v1/chain/get_light_stream_info");
        }
        if acct_queries {
            let pos = apis
                .binary_search(&"/v1/chain/get_accounts_by_authorizers")
                .unwrap_or_else(|p| p);
            apis.insert(pos, "/v1/chain/get_accounts_by_authorizers");
        }
        if admin_snap {
            apis.push("/v1/producer/create_snapshot");
        }
        if prod_api {
            apis.extend_from_slice(PRODUCER_AND_HA_APIS);
        }
        apis
    };

    let cases = [
        ("default", false, false, false, false, true, 34usize),
        (
            "read_only_disabled_keeps_route_listed",
            false,
            false,
            false,
            false,
            false,
            34usize,
        ),
        (
            "light_stream_enabled",
            true,
            false,
            false,
            false,
            true,
            35usize,
        ),
        (
            "account_queries_enabled",
            false,
            true,
            false,
            false,
            true,
            35usize,
        ),
        (
            "admin_snapshot_enabled",
            false,
            false,
            true,
            false,
            true,
            35usize,
        ),
        (
            "producer_api_enabled",
            false,
            false,
            false,
            true,
            true,
            53usize,
        ),
        ("all_enabled", true, true, true, true, true, 56usize),
    ];

    for (label, light, acct_queries, admin_snap, prod_api, ro_trx, expected_len) in cases {
        let svc = Arc::new(GateChainService::new().with_light_stream(light));
        let mut cfg = HttpApiConfig::new(loopback_ephemeral());
        cfg.enable_account_queries = acct_queries;
        cfg.enable_admin_snapshot_api = admin_snap;
        cfg.enable_producer_api = prod_api;
        cfg.read_only_trx_enabled = ro_trx;

        let handle = HttpApiServer::bind(cfg, svc).await.expect("bind http");
        let base = format!("http://{}", handle.local_addr());

        for method in ["GET", "POST"] {
            let req = if method == "GET" {
                client.get(format!("{base}/v1/node/get_supported_apis"))
            } else {
                client.post(format!("{base}/v1/node/get_supported_apis/"))
            };
            let resp = req.send().await.expect("send get_supported_apis");
            assert_eq!(resp.status().as_u16(), 200, "{label} {method}");
            assert_eq!(
                resp.headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok()),
                Some("application/json"),
                "{label} {method} content-type"
            );
            let body: Value = resp.json().await.expect("json");
            assert_eq!(
                body.as_object().map(|o| o.len()),
                Some(1),
                "{label}: envelope must contain ONLY 'apis': {body}"
            );
            let got: Vec<&str> = body["apis"]
                .as_array()
                .expect("apis array")
                .iter()
                .map(|v| v.as_str().expect("string api entry"))
                .collect();
            let expected = expected_apis(light, acct_queries, admin_snap, prod_api);
            assert_eq!(got.len(), expected_len, "{label} {method} count");
            assert_eq!(got, expected, "{label} {method} exact list mismatch");

            // Uniqueness invariant: no route may ever be registered twice.
            let unique: BTreeSet<&str> = got.iter().copied().collect();
            assert_eq!(unique.len(), got.len(), "{label}: duplicate API entry");
        }

        handle.wait_stopped().await.expect("stop");
    }
}

// =============================================================================
// 2. Exhaustive `/v1/chain/*` Route Matrix (Happy Path, Bad Args, 405, 404)
// =============================================================================

#[tokio::test]
async fn gate_chain_routes_happy_path_shapes_and_status_codes() {
    let svc = Arc::new(GateChainService::new().with_light_stream(true));
    let mut cfg = HttpApiConfig::new(loopback_ephemeral());
    cfg.enable_account_queries = true;
    cfg.light_webtransport_url = Some("https://127.0.0.1:4433/v1/chain/light_stream".into());
    let handle = HttpApiServer::bind(cfg, svc).await.expect("bind http");
    let base = format!("http://{}", handle.local_addr());
    let client = Client::new();

    // 1. GET & POST /v1/chain/get_info (+ trailing slash)
    for url in [
        format!("{base}/v1/chain/get_info"),
        format!("{base}/v1/chain/get_info/"),
    ] {
        let resp = client.get(&url).send().await.unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(
            resp.headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
            Some("application/json")
        );
        let info: Value = resp.json().await.unwrap();
        for key in [
            "server_version",
            "chain_id",
            "head_block_num",
            "last_irreversible_block_num",
            "last_irreversible_block_id",
            "head_block_id",
            "head_block_time",
            "head_block_producer",
            "virtual_block_cpu_limit",
            "virtual_block_net_limit",
            "block_cpu_limit",
            "block_net_limit",
            "server_version_string",
            "fork_db_head_block_num",
            "fork_db_head_block_id",
            "server_full_version_string",
            "total_cpu_weight",
            "total_net_weight",
            "earliest_available_block_num",
            "last_irreversible_block_time",
        ] {
            assert!(info.get(key).is_some(), "get_info missing '{key}': {info}");
        }
        assert_eq!(info["head_block_num"], 100);
        assert_eq!(info["head_block_producer"], "proda");
    }

    // 2. Block query routes: get_block, get_raw_block, get_block_header, get_block_info,
    //    get_block_header_state
    let block_resp = client
        .post(format!("{base}/v1/chain/get_block"))
        .json(&json!({ "block_num_or_id": 100 }))
        .send()
        .await
        .unwrap();
    assert_eq!(block_resp.status().as_u16(), 200);
    let block_val: Value = block_resp.json().await.unwrap();
    assert_eq!(block_val["block_num"], 100);
    assert_eq!(block_val["producer"], "proda");
    assert!(block_val["id"].as_str().is_some_and(|s| s.len() == 64));
    assert!(block_val["ref_block_prefix"].is_u64());
    assert!(block_val["transactions"].is_array());

    let raw_block_resp = client
        .post(format!("{base}/v1/chain/get_raw_block"))
        .json(&json!({ "block_num_or_id": block_val["id"] }))
        .send()
        .await
        .unwrap();
    assert_eq!(raw_block_resp.status().as_u16(), 200);
    let raw_block: Value = raw_block_resp.json().await.unwrap();
    assert_eq!(raw_block["block_num"], 100);
    assert!(raw_block["block_extensions"].is_array());

    let hdr_resp = client
        .post(format!("{base}/v1/chain/get_block_header"))
        .json(&json!({ "block_num_or_id": 100, "include_extensions": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(hdr_resp.status().as_u16(), 200);
    let hdr: Value = hdr_resp.json().await.unwrap();
    assert_eq!(hdr["block_num"], 100);
    assert!(hdr["signed_block_header"].is_object());
    assert!(hdr["block_extensions"].is_array());

    let binfo_resp = client
        .post(format!("{base}/v1/chain/get_block_info"))
        .json(&json!({ "block_num": 100 }))
        .send()
        .await
        .unwrap();
    assert_eq!(binfo_resp.status().as_u16(), 200);
    let binfo: Value = binfo_resp.json().await.unwrap();
    assert_eq!(binfo["block_num"], 100);
    assert_eq!(binfo["ref_block_num"], 100);
    assert_eq!(binfo["producer"], "proda");
    assert!(binfo["producer_signature"].is_string());

    let bhs_resp = client
        .post(format!("{base}/v1/chain/get_block_header_state"))
        .json(&json!({ "block_num_or_id": 100 }))
        .send()
        .await
        .unwrap();
    assert_eq!(bhs_resp.status().as_u16(), 200);
    let bhs: Value = bhs_resp.json().await.unwrap();
    for key in [
        "id",
        "block_num",
        "header",
        "dpos_proposed_irreversible_blocknum",
        "dpos_irreversible_blocknum",
        "blockroot_merkle",
        "producer_to_last_produced",
        "producer_to_last_implied_irb",
        "valid_block_signing_authority",
        "confirm_count",
        "active_schedule",
        "pending_schedule",
        "activated_protocol_features",
        "additional_signatures",
    ] {
        assert!(
            bhs.get(key).is_some(),
            "get_block_header_state missing '{key}'"
        );
    }

    // 3. Light-client routes: get_light_bootstrap, get_light_stream_info, get_action_proof
    for method in ["GET", "POST"] {
        let req = if method == "GET" {
            client.get(format!("{base}/v1/chain/get_light_bootstrap"))
        } else {
            client
                .post(format!("{base}/v1/chain/get_light_bootstrap"))
                .json(&json!({ "block_num_or_id": 100 }))
        };
        let resp = req.send().await.unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let bs: Value = resp.json().await.unwrap();
        assert_eq!(bs["block_num"], 100);
        assert!(bs["bootstrap"].is_object());
        assert!(bs["timing_spec"].is_object());
    }

    let ls_info_resp = client
        .get(format!("{base}/v1/chain/get_light_stream_info"))
        .send()
        .await
        .unwrap();
    assert_eq!(ls_info_resp.status().as_u16(), 200);
    assert_eq!(
        ls_info_resp
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let ls_info: Value = ls_info_resp.json().await.unwrap();
    assert_eq!(ls_info["websocket_path"], "/v1/chain/light_stream");
    assert_eq!(
        ls_info["webtransport_url"],
        "https://127.0.0.1:4433/v1/chain/light_stream"
    );

    let proof_resp = client
        .post(format!("{base}/v1/chain/get_action_proof"))
        .json(&json!({ "block_num_or_id": 100, "action_index": 0 }))
        .send()
        .await
        .unwrap();
    assert_eq!(proof_resp.status().as_u16(), 200);
    let proof: Value = proof_resp.json().await.unwrap();
    assert_eq!(proof["block_num"], 100);
    assert_eq!(proof["leaf_index"], 0);
    assert_eq!(proof["leaf_count"], 1);
    assert!(proof["finality_leaf"].is_object());
    assert!(proof["action_proof"].is_object());

    // 4. Account, ABI, code, and authorizer routes
    let acct_resp = client
        .post(format!("{base}/v1/chain/get_account"))
        .json(&json!({ "account_name": "alice" }))
        .send()
        .await
        .unwrap();
    assert_eq!(acct_resp.status().as_u16(), 200);
    let acct: Value = acct_resp.json().await.unwrap();
    assert_eq!(acct["account_name"], "alice");
    for key in [
        "head_block_num",
        "head_block_time",
        "privileged",
        "last_code_update",
        "created",
        "ram_quota",
        "net_weight",
        "cpu_weight",
        "net_limit",
        "cpu_limit",
        "ram_usage",
        "permissions",
        "total_resources",
        "self_delegated_bandwidth",
        "refund_request",
        "voter_info",
        "rex_info",
        "subjective_cpu_bill_limit",
        "eosio_any_linked_actions",
    ] {
        assert!(acct.get(key).is_some(), "get_account missing '{key}'");
    }

    let auth_resp = client
        .post(format!("{base}/v1/chain/get_accounts_by_authorizers"))
        .json(&json!({ "accounts": ["bob@active"] }))
        .send()
        .await
        .unwrap();
    assert_eq!(auth_resp.status().as_u16(), 200);
    let auth_val: Value = auth_resp.json().await.unwrap();
    assert_eq!(auth_val["accounts"][0]["account_name"], "alice");
    assert_eq!(auth_val["accounts"][0]["permission_name"], "active");

    let abi_resp = client
        .post(format!("{base}/v1/chain/get_abi"))
        .json(&json!({ "account_name": "eosio.token" }))
        .send()
        .await
        .unwrap();
    assert_eq!(abi_resp.status().as_u16(), 200);
    let abi_val: Value = abi_resp.json().await.unwrap();
    assert_eq!(abi_val["account_name"], "eosio.token");
    assert!(abi_val["abi"]["abi_extensions"].is_array());

    let raw_abi_resp = client
        .post(format!("{base}/v1/chain/get_raw_abi"))
        .json(&json!({ "account_name": "eosio.token" }))
        .send()
        .await
        .unwrap();
    assert_eq!(raw_abi_resp.status().as_u16(), 200);
    let raw_abi: Value = raw_abi_resp.json().await.unwrap();
    assert!(raw_abi["abi"].is_string());
    let abi_hash = raw_abi["abi_hash"].as_str().unwrap().to_owned();
    // Matching abi_hash omits base64 abi payload (Spring parity).
    let raw_abi_cached = client
        .post(format!("{base}/v1/chain/get_raw_abi"))
        .json(&json!({ "account_name": "eosio.token", "abi_hash": abi_hash }))
        .send()
        .await
        .unwrap();
    assert_eq!(raw_abi_cached.status().as_u16(), 200);
    let raw_abi_cached_val: Value = raw_abi_cached.json().await.unwrap();
    assert!(raw_abi_cached_val.get("abi").is_none());

    let code_resp = client
        .post(format!("{base}/v1/chain/get_code"))
        .json(&json!({ "account_name": "eosio.token", "code_as_wasm": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(code_resp.status().as_u16(), 200);
    let code_val: Value = code_resp.json().await.unwrap();
    assert_eq!(code_val["account_name"], "eosio.token");
    assert_eq!(code_val["wast"], "");
    assert!(code_val["wasm"].as_str().is_some_and(|w| !w.is_empty()));
    assert!(code_val["abi"].is_object());

    // code_as_wasm: false -> 500 3100008 unsupported_feature
    let wast_resp = client
        .post(format!("{base}/v1/chain/get_code"))
        .json(&json!({ "account_name": "eosio.token", "code_as_wasm": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(wast_resp.status().as_u16(), 500);
    let wast_err: SpringErrorResponse = wast_resp.json().await.unwrap();
    assert_eq!(wast_err.error.code, 3_100_008);
    assert_eq!(wast_err.error.name, "unsupported_feature");

    let code_hash_resp = client
        .post(format!("{base}/v1/chain/get_code_hash"))
        .json(&json!({ "account_name": "eosio.token" }))
        .send()
        .await
        .unwrap();
    assert_eq!(code_hash_resp.status().as_u16(), 200);
    let code_hash_val: Value = code_hash_resp.json().await.unwrap();
    assert_eq!(code_hash_val["account_name"], "eosio.token");
    assert_eq!(
        code_hash_val["code_hash"],
        Checksum256::from_bytes([0xab; 32]).to_string()
    );

    let raw_ca_resp = client
        .post(format!("{base}/v1/chain/get_raw_code_and_abi"))
        .json(&json!({ "account_name": "eosio.token" }))
        .send()
        .await
        .unwrap();
    assert_eq!(raw_ca_resp.status().as_u16(), 200);
    let raw_ca: Value = raw_ca_resp.json().await.unwrap();
    assert_eq!(raw_ca["account_name"], "eosio.token");
    assert!(raw_ca["wasm"].is_string());
    assert!(raw_ca["abi"].is_string());

    // 5. ABI codec round-trip: abi_json_to_bin & abi_bin_to_json
    let j2b_resp = client
        .post(format!("{base}/v1/chain/abi_json_to_bin"))
        .json(&json!({
            "code": "eosio.token",
            "action": "transfer",
            "args": { "from": "alice", "to": "bob", "quantity": "1.0000 SYS", "memo": "hi" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(j2b_resp.status().as_u16(), 200);
    let j2b: Value = j2b_resp.json().await.unwrap();
    let binargs = j2b["binargs"].as_str().expect("binargs hex");

    let b2j_resp = client
        .post(format!("{base}/v1/chain/abi_bin_to_json"))
        .json(&json!({
            "code": "eosio.token",
            "action": "transfer",
            "binargs": binargs
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(b2j_resp.status().as_u16(), 200);
    let b2j: Value = b2j_resp.json().await.unwrap();
    assert_eq!(b2j["args"]["from"], "alice");
    assert_eq!(b2j["args"]["to"], "bob");
    assert_eq!(b2j["args"]["quantity"], "1.0000 SYS");
    assert_eq!(b2j["args"]["memo"], "hi");

    // 6. Tables, currency, protocol features, schedules, finalizers, consensus params
    let tbs_resp = client
        .post(format!("{base}/v1/chain/get_table_by_scope"))
        .json(&json!({ "code": "eosio.token" }))
        .send()
        .await
        .unwrap();
    assert_eq!(tbs_resp.status().as_u16(), 200);
    let tbs: Value = tbs_resp.json().await.unwrap();
    assert_eq!(tbs["rows"][0]["scope"], "alice");
    assert_eq!(tbs["more"], "");

    let tr_json_resp = client
        .post(format!("{base}/v1/chain/get_table_rows"))
        .json(&json!({
            "code": "eosio.token",
            "scope": "alice",
            "table": "accounts",
            "json": true,
            "show_payer": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(tr_json_resp.status().as_u16(), 200);
    let tr_json: Value = tr_json_resp.json().await.unwrap();
    assert_eq!(tr_json["rows"][0]["data"]["balance"], "42.0000 SYS");
    assert_eq!(tr_json["rows"][0]["payer"], "alice");
    assert_eq!(tr_json["more"], false);
    assert!(tr_json.get("next_key").is_some());

    let bal_resp = client
        .post(format!("{base}/v1/chain/get_currency_balance"))
        .json(&json!({ "code": "eosio.token", "account": "alice", "symbol": "SYS" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bal_resp.status().as_u16(), 200);
    assert_eq!(
        bal_resp.json::<Value>().await.unwrap(),
        json!(["42.0000 SYS"])
    );

    let stats_resp = client
        .post(format!("{base}/v1/chain/get_currency_stats"))
        .json(&json!({ "code": "eosio.token", "symbol": "SYS" }))
        .send()
        .await
        .unwrap();
    assert_eq!(stats_resp.status().as_u16(), 200);
    let stats: Value = stats_resp.json().await.unwrap();
    assert_eq!(stats["SYS"]["supply"], "1000.0000 SYS");
    assert_eq!(stats["SYS"]["issuer"], "eosio");

    let apf_resp = client
        .post(format!("{base}/v1/chain/get_activated_protocol_features"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(apf_resp.status().as_u16(), 200);
    let apf: Value = apf_resp.json().await.unwrap();
    assert_eq!(
        apf["activated_protocol_features"][0]["protocol_feature_type"],
        "builtin"
    );

    for (path, key) in [
        ("/v1/chain/get_consensus_parameters", "chain_config"),
        ("/v1/chain/get_finalizer_info", "active_finalizer_policy"),
        ("/v1/chain/get_producer_schedule", "active"),
    ] {
        for method in ["GET", "POST"] {
            let resp = if method == "GET" {
                client.get(format!("{base}{path}")).send().await.unwrap()
            } else {
                client.post(format!("{base}{path}")).send().await.unwrap()
            };
            assert_eq!(resp.status().as_u16(), 200, "{method} {path}");
            let v: Value = resp.json().await.unwrap();
            assert!(v.get(key).is_some(), "{method} {path} missing '{key}'");
        }
    }

    let prod_resp = client
        .post(format!("{base}/v1/chain/get_producers"))
        .json(&json!({ "json": false, "limit": 10 }))
        .send()
        .await
        .unwrap();
    assert_eq!(prod_resp.status().as_u16(), 200);
    let prod: Value = prod_resp.json().await.unwrap();
    assert_eq!(prod["rows"][0], "deadbeef");
    assert_eq!(prod["more"], "");

    // 7. Transaction endpoints: get_required_keys, get_transaction_id, push_transaction,
    //    send_transaction, push_transactions, send_transaction2, compute_transaction,
    //    send_read_only_transaction
    let k1_str = format_wire_public_key(&sample_k1_key()).unwrap();
    let req_keys_resp = client
        .post(format!("{base}/v1/chain/get_required_keys"))
        .json(&json!({
            "transaction": sample_transaction_json(),
            "available_keys": [k1_str]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(req_keys_resp.status().as_u16(), 200);
    let req_keys: Value = req_keys_resp.json().await.unwrap();
    assert_eq!(req_keys["required_keys"].as_array().map(Vec::len), Some(1));

    let txid_resp = client
        .post(format!("{base}/v1/chain/get_transaction_id"))
        .json(&sample_transaction_json())
        .send()
        .await
        .unwrap();
    assert_eq!(txid_resp.status().as_u16(), 200);
    let txid_val: Value = txid_resp.json().await.unwrap();
    assert!(txid_val.as_str().is_some_and(|s| s.len() == 64));

    let packed_json = sample_packed_trx_json();
    for path in ["/v1/chain/push_transaction", "/v1/chain/send_transaction"] {
        let resp = client
            .post(format!("{base}{path}"))
            .json(&packed_json)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            202,
            "{path} must answer 202 Accepted"
        );
        let v: Value = resp.json().await.unwrap();
        assert!(v["transaction_id"].as_str().is_some_and(|s| s.len() == 64));
        assert!(v["processed"].is_object());
    }

    // push_transactions: happy path + empty batch + >1000 cap
    let batch_resp = client
        .post(format!("{base}/v1/chain/push_transactions"))
        .json(&json!([packed_json, "not-an-object"]))
        .send()
        .await
        .unwrap();
    assert_eq!(batch_resp.status().as_u16(), 202);
    let batch: Value = batch_resp.json().await.unwrap();
    let arr = batch.as_array().expect("batch array");
    assert_eq!(arr.len(), 2);
    assert!(arr[0]["transaction_id"].as_str().unwrap() != Checksum256::ZERO.to_string());
    assert_eq!(arr[1]["transaction_id"], Checksum256::ZERO.to_string());
    assert!(arr[1]["processed"]["error"].is_string());

    let empty_batch = client
        .post(format!("{base}/v1/chain/push_transactions"))
        .body("[]")
        .send()
        .await
        .unwrap();
    assert_eq!(empty_batch.status().as_u16(), 202);
    assert_eq!(empty_batch.json::<Value>().await.unwrap(), json!([]));

    let too_many_body = serde_json::to_vec(&vec![Value::Null; 1001]).unwrap();
    let too_many = client
        .post(format!("{base}/v1/chain/push_transactions"))
        .body(too_many_body)
        .send()
        .await
        .unwrap();
    assert_eq!(too_many.status().as_u16(), 500);
    let too_many_err: SpringErrorResponse = too_many.json().await.unwrap();
    assert_eq!(too_many_err.error.code, 3_040_012);
    assert_eq!(too_many_err.error.name, "too_many_tx_at_once");

    // send_transaction2: 202 Accepted, and retry_trx = true -> 500 3100008 unsupported_feature
    let st2_resp = client
        .post(format!("{base}/v1/chain/send_transaction2"))
        .json(&json!({
            "return_failure_trace": false,
            "retry_trx": false,
            "transaction": packed_json
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(st2_resp.status().as_u16(), 202);
    let st2_val: Value = st2_resp.json().await.unwrap();
    assert!(st2_val["transaction_id"].is_string());

    let st2_retry = client
        .post(format!("{base}/v1/chain/send_transaction2"))
        .json(&json!({ "retry_trx": true, "transaction": packed_json }))
        .send()
        .await
        .unwrap();
    assert_eq!(st2_retry.status().as_u16(), 500);
    let st2_retry_err: SpringErrorResponse = st2_retry.json().await.unwrap();
    assert_eq!(st2_retry_err.error.code, 3_100_008);
    assert_eq!(st2_retry_err.error.name, "unsupported_feature");

    // compute_transaction & send_read_only_transaction -> 200 OK
    for path in [
        "/v1/chain/compute_transaction",
        "/v1/chain/send_read_only_transaction",
    ] {
        let resp = client
            .post(format!("{base}{path}"))
            .json(&sample_read_only_trx_json())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200, "{path} must answer 200 OK");
        let v: Value = resp.json().await.unwrap();
        assert!(v["transaction_id"].is_string());
        assert!(v["processed"].is_object());
    }

    handle.wait_stopped().await.expect("stop");
}

#[tokio::test]
async fn gate_chain_routes_bad_args_unsupported_methods_and_exact_404() {
    let svc = Arc::new(GateChainService::new()); // default: light_stream=false, account_queries=false
    let cfg = HttpApiConfig::new(loopback_ephemeral());
    let handle = HttpApiServer::bind(cfg, svc).await.expect("bind http");
    let base = format!("http://{}", handle.local_addr());
    let client = Client::new();

    // 1. Exact 404 pinning for unknown /v1/chain/nonexistent (GET & POST) + disabled gated routes
    for (method, path, expected_method_tag) in [
        ("GET", "/v1/chain/nonexistent", "/v1/chain/nonexistent"),
        ("POST", "/v1/chain/nonexistent", "/v1/chain/nonexistent"),
        ("POST", "/v1/chain/nonexistent/", "/v1/chain/nonexistent"),
        (
            "POST",
            "/v1/chain/get_accounts_by_authorizers",
            "/v1/chain/get_accounts_by_authorizers",
        ),
        (
            "GET",
            "/v1/chain/get_light_stream_info",
            "/v1/chain/get_light_stream_info",
        ),
        ("GET", "/v2/chain/get_info", "/v2/chain/get_info"),
        ("GET", "/", "/"),
    ] {
        let req = if method == "GET" {
            client.get(format!("{base}{path}"))
        } else {
            client.post(format!("{base}{path}")).body("{}")
        };
        let resp = req.send().await.unwrap();
        assert_eq!(resp.status().as_u16(), 404, "{method} {path}");
        assert_eq!(
            resp.headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
            Some("application/json"),
            "{method} {path} content-type"
        );
        let text = resp.text().await.unwrap();
        let err: SpringErrorResponse = serde_json::from_str(&text).unwrap();
        assert_eq!(err.code, 404);
        assert_eq!(err.message, "Not Found");
        assert_eq!(err.error.code, 3_200_006);
        assert_eq!(err.error.name, "invalid_http_request");
        assert_eq!(err.error.what, "invalid http request");
        assert_eq!(err.error.details.len(), 1);
        assert_eq!(err.error.details[0].file, "antelope_node");
        assert_eq!(err.error.details[0].line_number, 0);
        assert_eq!(err.error.details[0].method, expected_method_tag);
        assert_eq!(
            err.error.details[0].message,
            format!("unknown API route '{path}'")
        );
        assert_no_internal_leaks(&text, &err, &[]);
    }

    // Disabled WebSocket light_stream upgrade route returns 404 (method tag "light_stream").
    let ls_ws_resp = client
        .get(format!("{base}/v1/chain/light_stream"))
        .send()
        .await
        .unwrap();
    assert_eq!(ls_ws_resp.status().as_u16(), 404);
    let ls_ws_text = ls_ws_resp.text().await.unwrap();
    let ls_ws_err: SpringErrorResponse = serde_json::from_str(&ls_ws_text).unwrap();
    assert_eq!(ls_ws_err.code, 404);
    assert_eq!(ls_ws_err.error.code, 3_200_006);
    assert_eq!(ls_ws_err.error.name, "invalid_http_request");
    assert_eq!(ls_ws_err.error.details[0].method, "light_stream");
    assert_no_internal_leaks(&ls_ws_text, &ls_ws_err, &[]);

    // 2. Unsupported HTTP methods: GET on EVERY POST-only /v1/chain/* route -> 405
    for &route in POST_ONLY_CHAIN_ROUTES {
        let resp = client.get(format!("{base}{route}")).send().await.unwrap();
        assert_eq!(resp.status().as_u16(), 405, "GET {route} must be 405");
        let text = resp.text().await.unwrap();
        let err: SpringErrorResponse = serde_json::from_str(&text).unwrap();
        assert_eq!(err.code, 405);
        assert_eq!(err.message, "Method Not Allowed");
        assert_eq!(err.error.code, 3_200_006);
        assert_eq!(err.error.name, "invalid_http_request");
        assert_eq!(err.error.what, "invalid http request");
        assert_eq!(err.error.details[0].method, route);
        assert_eq!(
            err.error.details[0].message,
            format!("endpoint '{route}' requires POST, got 'GET'")
        );
        assert_no_internal_leaks(&text, &err, &[]);
    }

    // PUT / DELETE / PATCH rejected globally with 405 before route dispatch
    for (method, path) in [
        ("PUT", "/v1/chain/get_info"),
        ("DELETE", "/v1/node/get_supported_apis"),
        ("PATCH", "/v1/chain/get_block"),
        ("DELETE", "/v1/chain/nonexistent"),
    ] {
        let req = client.request(
            reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
            format!("{base}{path}"),
        );
        let resp = req.send().await.unwrap();
        assert_eq!(resp.status().as_u16(), 405, "{method} {path}");
        let text = resp.text().await.unwrap();
        let err: SpringErrorResponse = serde_json::from_str(&text).unwrap();
        assert_eq!(err.code, 405);
        assert_eq!(err.message, "Method Not Allowed");
        assert_eq!(err.error.code, 3_200_006);
        assert_eq!(err.error.name, "invalid_http_request");
        assert_eq!(
            err.error.details[0].message,
            format!("HTTP method '{method}' is not supported for '{path}'")
        );
        assert_no_internal_leaks(&text, &err, &[]);
    }

    // 3. Malformed JSON & typed parameter validation errors across core /v1/chain/* routes
    let bad_arg_cases: &[(&str, &str, u16, &str, i64, &str, &str)] = &[
        (
            "/v1/chain/get_account",
            "{not valid json",
            400,
            "Bad Request",
            3_010_000,
            "chain_type_exception",
            "Chain type exception",
        ),
        (
            "/v1/chain/get_block",
            "[1,2,3]",
            400,
            "Bad Request",
            3_010_000,
            "chain_type_exception",
            "Chain type exception",
        ),
        (
            "/v1/chain/get_account",
            r#"{"account_name":"INVALID!"}"#,
            400,
            "Bad Request",
            3_010_001,
            "name_type_exception",
            "Invalid name",
        ),
        (
            "/v1/chain/get_account",
            r#"{"account_name":"alice","expected_core_symbol":"BAD"}"#,
            400,
            "Bad Request",
            3_200_006,
            "invalid_http_request",
            "invalid http request",
        ),
        (
            "/v1/chain/get_account",
            r#"{"account_name":"noaccount"}"#,
            400,
            "Bad Request",
            3_060_002,
            "account_query_exception",
            "Account Query Exception",
        ),
        (
            "/v1/chain/get_block",
            r#"{"block_num_or_id":"not-a-block"}"#,
            400,
            "Bad Request",
            3_010_008,
            "block_id_type_exception",
            "Invalid block ID",
        ),
        (
            "/v1/chain/get_block",
            r#"{"block_num_or_id":999999}"#,
            400,
            "Bad Request",
            3_100_002,
            "unknown_block_exception",
            "Unknown block",
        ),
        (
            "/v1/chain/get_currency_stats",
            r#"{"code":"eosio.token","symbol":"TOOLONGSYMBOL!"}"#,
            400,
            "Bad Request",
            3_010_014,
            "symbol_type_exception",
            "Invalid symbol",
        ),
        (
            "/v1/chain/get_required_keys",
            r#"{"transaction":{"expiration":"2026-01-01T00:00:00","actions":[]},"available_keys":["NOT_A_KEY"]}"#,
            400,
            "Bad Request",
            3_010_002,
            "public_key_type_exception",
            "Invalid public key",
        ),
        (
            "/v1/chain/push_transaction",
            r#"{"compression":"unknown","packed_trx":"00"}"#,
            400,
            "Bad Request",
            3_010_010,
            "packed_transaction_type_exception",
            "Invalid packed transaction",
        ),
        (
            "/v1/chain/get_table_rows",
            r#"{"code":"eosio.token","scope":"alice","table":"accounts","index_position":"99"}"#,
            500,
            "Internal Service Error",
            3_060_003,
            "contract_table_query_exception",
            "Contract Table Query Exception",
        ),
        (
            "/v1/chain/compute_transaction",
            "{}",
            400,
            "Bad Request",
            3_200_006,
            "invalid_http_request",
            "invalid http request",
        ),
        (
            "/v1/chain/send_read_only_transaction",
            "   ",
            400,
            "Bad Request",
            3_200_006,
            "invalid_http_request",
            "invalid http request",
        ),
        (
            "/v1/chain/send_transaction2",
            "{ \t }",
            400,
            "Bad Request",
            3_200_006,
            "invalid_http_request",
            "invalid http request",
        ),
    ];

    for &(route, body, exp_http, exp_msg, exp_code, exp_name, exp_what) in bad_arg_cases {
        let resp = client
            .post(format!("{base}{route}"))
            .body(body.to_owned())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), exp_http, "{route} body={body}");
        assert_eq!(
            resp.headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
            Some("application/json")
        );
        let text = resp.text().await.unwrap();
        let err: SpringErrorResponse = serde_json::from_str(&text).unwrap();
        assert_eq!(err.code, exp_http, "{route}: {err:?}");
        assert_eq!(err.message, exp_msg, "{route}: {err:?}");
        assert_eq!(err.error.code, exp_code, "{route}: {err:?}");
        assert_eq!(err.error.name, exp_name, "{route}: {err:?}");
        assert_eq!(err.error.what, exp_what, "{route}: {err:?}");
        assert_eq!(err.error.details[0].method, route, "{route}: {err:?}");
        assert_no_internal_leaks(&text, &err, &[]);
    }

    handle.wait_stopped().await.expect("stop");
}

// =============================================================================
// 3. Protected Core/Admin/Producer/Observability Routes & Listener Separation
// =============================================================================

#[tokio::test]
async fn gate_listener_separation_observability_and_disabled_admin_producer_routes() {
    let svc = Arc::new(GateChainService::new());
    let http_cfg = HttpApiConfig::new(loopback_ephemeral()); // producer & admin snapshot disabled
    let http_handle = HttpApiServer::bind(http_cfg, Arc::clone(&svc) as Arc<dyn ChainApiService>)
        .await
        .expect("bind public chain listener");
    let http_addr = http_handle.local_addr();
    let http_base = format!("http://{http_addr}");

    let telemetry = make_in_memory_telemetry(http_addr, loopback_ephemeral());
    let p2p_slot = Arc::new(RwLock::new(None));
    let bounds_fn: BlockLogBoundsFn = Arc::new(|| (1, 100));
    let mon_cfg = MonitorConfig {
        listen_addr: loopback_ephemeral(),
        max_connections: 16,
        stream_interval_ms: 250,
    };
    let mon_handle = MonitorServer::bind(mon_cfg, Arc::clone(&telemetry), p2p_slot, bounds_fn)
        .await
        .expect("bind isolated monitor listener");
    let mon_addr = mon_handle.local_addr();
    let mon_base = format!("http://{mon_addr}");
    assert_ne!(http_addr, mon_addr, "listeners must bind distinct sockets");

    let client = Client::new();

    // A. Observability routes MUST work on MonitorServer with exact status/content-type/headers.
    let hz = client
        .get(format!("{mon_base}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(hz.status().as_u16(), 200);
    assert_eq!(
        hz.headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/json; charset=utf-8")
    );
    assert_eq!(
        hz.headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        hz.headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        hz.headers()
            .get("x-frame-options")
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(hz.text().await.unwrap(), r#"{"ok":true}"#);

    let metrics = client
        .get(format!("{mon_base}/metrics"))
        .send()
        .await
        .unwrap();
    assert_eq!(metrics.status().as_u16(), 200);
    assert_eq!(
        metrics
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("text/plain; version=0.0.4; charset=utf-8")
    );
    let prom = metrics.text().await.unwrap();
    assert!(
        prom.contains("# HELP") && prom.contains("antelope_"),
        "prom={prom}"
    );

    let snap = client
        .get(format!("{mon_base}/api/snapshot"))
        .send()
        .await
        .unwrap();
    assert_eq!(snap.status().as_u16(), 200);
    assert_eq!(
        snap.headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/json; charset=utf-8")
    );
    let snap_val: Value = snap.json().await.unwrap();
    assert!(snap_val.is_object());

    for mon_json_path in [
        "/api/topology",
        "/v1/monitor/topology",
        "/v1/monitor/bp_peering",
    ] {
        let resp = client
            .get(format!("{mon_base}{mon_json_path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200, "{mon_json_path}");
        let v: Value = resp.json().await.unwrap();
        assert_eq!(v, json!({ "enabled": false }), "{mon_json_path}");
    }

    for html_path in ["/", "/index.html"] {
        let resp = client
            .get(format!("{mon_base}{html_path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200, "{html_path}");
        assert_eq!(
            resp.headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
            Some("text/html; charset=utf-8")
        );
    }

    // HEAD accepted on MonitorServer with empty body.
    let head_hz = client
        .head(format!("{mon_base}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(head_hz.status().as_u16(), 200);
    assert!(head_hz.bytes().await.unwrap().is_empty());

    // SSE /api/stream emits event: snapshot frame.
    let mut sse = TcpStream::connect(mon_addr).await.unwrap();
    sse.write_all(b"GET /api/stream HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut sse_buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let sse_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < sse_deadline {
        let rem = sse_deadline.saturating_duration_since(Instant::now());
        if let Ok(Ok(n)) = tokio::time::timeout(rem, sse.read(&mut chunk)).await {
            if n == 0 {
                break;
            }
            sse_buf.extend_from_slice(&chunk[..n]);
            let text = String::from_utf8_lossy(&sse_buf);
            if text.contains("event: snapshot\ndata: ") {
                break;
            }
        }
    }
    let sse_text = String::from_utf8_lossy(&sse_buf);
    assert!(
        sse_text.starts_with("HTTP/1.1 200 OK\r\n")
            && sse_text.contains("Content-Type: text/event-stream; charset=utf-8")
            && sse_text.contains("event: snapshot\ndata: "),
        "unexpected SSE stream output: {sse_text}"
    );
    drop(sse);

    // B. MonitorServer strictly rejects ALL mutating verbs (405) and NEVER exposes /v1/chain/*
    //    or /v1/producer/* or /v1/ha/* (404 on GET).
    for verb in ["POST", "PUT", "DELETE", "PATCH"] {
        for path in [
            "/healthz",
            "/metrics",
            "/api/snapshot",
            "/v1/chain/get_info",
            "/v1/producer/pause",
        ] {
            let raw = raw_http_exchange(
                mon_addr,
                format!("{verb} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n")
                    .as_bytes(),
            )
            .await;
            let (status, _, body) = parse_raw_http_response(&raw);
            assert_eq!(status, 405, "MonitorServer {verb} {path} must be 405");
            assert_eq!(
                body,
                r#"{"error":"monitor listener is strictly read-only (GET/HEAD only)"}"#
            );
        }
    }
    for non_monitor_path in [
        "/v1/chain/get_info",
        "/v1/node/get_supported_apis",
        "/v1/producer/paused",
        "/v1/ha/status",
    ] {
        let resp = client
            .get(format!("{mon_base}{non_monitor_path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            404,
            "MonitorServer GET {non_monitor_path}"
        );
        assert_eq!(resp.text().await.unwrap(), r#"{"error":"not found"}"#);
    }

    // C. Critical failure transitions /healthz to 503 Service Unavailable with ok=false.
    telemetry.record_critical_failure("chain-writer", "simulated critical stop");
    let hz_fail = client
        .get(format!("{mon_base}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(hz_fail.status().as_u16(), 503);
    let hz_fail_json: Value = hz_fail.json().await.unwrap();
    assert_eq!(hz_fail_json["ok"], false);
    assert_eq!(hz_fail_json["critical_failure"]["thread"], "chain-writer");

    // D. Public HttpApiServer MUST NEVER expose MonitorServer observability routes (exact 404).
    for obs_path in [
        "/healthz",
        "/metrics",
        "/api/snapshot",
        "/api/stream",
        "/api/topology",
        "/v1/monitor/topology",
        "/v1/monitor/bp_peering",
    ] {
        let resp = client
            .get(format!("{http_base}{obs_path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            404,
            "public chain API must NOT serve observability route {obs_path}"
        );
        let err: SpringErrorResponse = resp.json().await.unwrap();
        assert_eq!(err.code, 404);
        assert_eq!(err.error.code, 3_200_006);
        assert_eq!(err.error.name, "invalid_http_request");
    }

    // E. Public HttpApiServer with default flags MUST deny ALL 20 /v1/producer/* and /v1/ha/*
    //    routes with 403 Forbidden (3110000 plugin_exception) and ZERO service callbacks.
    for &(method, path) in ALL_PRODUCER_AND_HA_ROUTES {
        for probe_method in [method, "GET", "POST"] {
            let resp = if probe_method == "GET" {
                client
                    .get(format!("{http_base}{path}"))
                    .send()
                    .await
                    .unwrap()
            } else {
                client
                    .post(format!("{http_base}{path}"))
                    .body("{}")
                    .send()
                    .await
                    .unwrap()
            };
            assert_eq!(
                resp.status().as_u16(),
                403,
                "disabled {probe_method} {path} must return 403"
            );
            let text = resp.text().await.unwrap();
            let err: SpringErrorResponse = serde_json::from_str(&text).unwrap();
            assert_eq!(err.code, 403);
            assert_eq!(err.message, "Forbidden");
            assert_eq!(err.error.code, 3_110_000);
            assert_eq!(err.error.name, "plugin_exception");
            assert_eq!(err.error.what, "Plugin exception");
            assert_eq!(err.error.details[0].method, path);
            assert_no_internal_leaks(&text, &err, &[]);
        }
    }
    assert_eq!(
        svc.admin_calls.load(Ordering::SeqCst),
        0,
        "disabled producer/admin routes must invoke zero callbacks"
    );

    mon_handle.wait_stopped().await;
    http_handle.wait_stopped().await.expect("stop http");
}

#[tokio::test]
async fn gate_producer_and_admin_snapshot_flag_isolation_and_bind_guards() {
    let client = Client::new();

    // 1. Non-loopback bind MUST fail closed when producer or admin snapshot API is enabled
    //    without explicit `allow_remote_producer_api = true`.
    for (enable_prod, enable_snap) in [(true, false), (false, true), (true, true)] {
        let mut cfg = HttpApiConfig::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
        cfg.enable_producer_api = enable_prod;
        cfg.enable_admin_snapshot_api = enable_snap;
        let err = HttpApiServer::bind(cfg, Arc::new(GateChainService::new()))
            .await
            .err()
            .expect("non-loopback privileged listener must fail closed");
        assert!(
            matches!(err, HttpApiError::InvalidConfig(ref m) if m.contains("allow_remote_producer_api")),
            "unexpected bind error: {err:?}"
        );
    }

    // 2. Enabling ONLY `enable_admin_snapshot_api` enables ONLY `/v1/producer/create_snapshot`
    //    (201 Created), while `/v1/producer/paused` and `/v1/ha/status` remain 403.
    let svc_snap = Arc::new(GateChainService::new());
    let mut cfg_snap = HttpApiConfig::new(loopback_ephemeral());
    cfg_snap.enable_admin_snapshot_api = true;
    let h_snap = HttpApiServer::bind(cfg_snap, svc_snap).await.unwrap();
    let base_snap = format!("http://{}", h_snap.local_addr());

    let ok_snap = client
        .post(format!("{base_snap}/v1/producer/create_snapshot"))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_snap.status().as_u16(), 201);
    let snap_val: Value = ok_snap.json().await.unwrap();
    assert_eq!(snap_val["version"], 8);
    assert_eq!(snap_val["head_block_num"], 100);

    let get_snap = client
        .get(format!("{base_snap}/v1/producer/create_snapshot"))
        .send()
        .await
        .unwrap();
    assert_eq!(get_snap.status().as_u16(), 405);

    for still_disabled in ["/v1/producer/paused", "/v1/producer/pause", "/v1/ha/status"] {
        let resp = client
            .get(format!("{base_snap}{still_disabled}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 403, "{still_disabled}");
    }
    h_snap.wait_stopped().await.unwrap();

    // 3. Enabling ONLY `enable_producer_api` enables all 19 producer+HA routes while
    //    `/v1/producer/create_snapshot` remains 403!
    let svc_prod = Arc::new(GateChainService::new());
    let mut cfg_prod = HttpApiConfig::new(loopback_ephemeral());
    cfg_prod.enable_producer_api = true;
    let h_prod = HttpApiServer::bind(cfg_prod, svc_prod).await.unwrap();
    let base_prod = format!("http://{}", h_prod.local_addr());

    let denied_snap = client
        .post(format!("{base_prod}/v1/producer/create_snapshot"))
        .send()
        .await
        .unwrap();
    assert_eq!(denied_snap.status().as_u16(), 403);

    let enabled_cases: &[(&str, &str, &str, u16)] = &[
        ("POST", "/v1/producer/pause", "{}", 201),
        ("GET", "/v1/producer/paused", "", 200),
        ("POST", "/v1/producer/resume", "{}", 201),
        ("GET", "/v1/producer/get_runtime_options", "", 200),
        (
            "POST",
            "/v1/producer/update_runtime_options",
            r#"{"max_transaction_time":25}"#,
            201,
        ),
        (
            "POST",
            "/v1/producer/schedule_protocol_feature_activations",
            r#"{"protocol_features_to_activate":[]}"#,
            201,
        ),
        ("POST", "/v1/producer/pause_finalizer", "{}", 201),
        ("POST", "/v1/producer/resume_finalizer", "{}", 201),
        (
            "POST",
            "/v1/producer/drain",
            r#"{"min_quiet_seconds":10}"#,
            202,
        ),
        ("POST", "/v1/producer/drain", r#"{"cancel":true}"#, 200),
        ("GET", "/v1/producer/drain_status", "", 200),
        ("GET", "/v1/producer/get_whitelist_blacklist", "", 200),
        (
            "POST",
            "/v1/producer/set_whitelist_blacklist",
            r#"{"actor_blacklist":["bob"]}"#,
            201,
        ),
        ("GET", "/v1/producer/get_greylist", "", 200),
        (
            "POST",
            "/v1/producer/add_greylist_accounts",
            r#"{"accounts":["bob"]}"#,
            201,
        ),
        (
            "POST",
            "/v1/producer/remove_greylist_accounts",
            r#"{"accounts":["bob"]}"#,
            201,
        ),
        ("GET", "/v1/producer/get_subjective_billing", "", 200),
        (
            "POST",
            "/v1/producer/set_subjective_billing",
            r#"{"disable_subjective_billing":true}"#,
            201,
        ),
        ("GET", "/v1/ha/status", "", 200),
        ("POST", "/v1/ha/handoff", r#"{"target":"node2"}"#, 200),
    ];

    for &(method, path, body, exp_status) in enabled_cases {
        let resp = if method == "GET" {
            client
                .get(format!("{base_prod}{path}"))
                .send()
                .await
                .unwrap()
        } else {
            client
                .post(format!("{base_prod}{path}"))
                .body(body.to_owned())
                .send()
                .await
                .unwrap()
        };
        assert_eq!(resp.status().as_u16(), exp_status, "{method} {path}");
        if method == "POST" {
            let get_resp = client
                .get(format!("{base_prod}{path}"))
                .send()
                .await
                .unwrap();
            assert_eq!(get_resp.status().as_u16(), 405, "GET {path} must be 405");
        }
    }

    h_prod.wait_stopped().await.unwrap();
}

// =============================================================================
// 4. Exhaustive `classify_chain_validation_error` & Error Serialization Pinning
// =============================================================================

#[test]
fn gate_exhaustive_classify_chain_validation_error_branches_and_anti_spoofing() {
    // Every single branch and priority rule in `http_api.rs:1064-1259`.
    let cases: &[(&str, u16, &str, i64, &str, &str)] = &[
        // --- Group 1: Contract HostAbort traps (anti-spoof priority!) ---
        (
            r#"WASM trap on alice <= alice::act: HostAbort { message: "assertion failure with error code: 999 duplicate transaction missing authority" }"#,
            500,
            "Internal Service Error",
            3_050_004,
            "eosio_assert_code_exception",
            "eosio_assert_code assertion failure",
        ),
        (
            r#"WASM trap on alice <= alice::act: HostAbort { message: "assertion failure with message: duplicate transaction expired transaction missing authority of eosio abort() called" }"#,
            500,
            "Internal Service Error",
            3_050_003,
            "eosio_assert_message_exception",
            "eosio_assert_message assertion failure",
        ),
        (
            r#"WASM trap on alice <= alice::act: HostAbort { message: "missing authority of bob" }"#,
            401,
            "UnAuthorized",
            3_090_003,
            "unsatisfied_authorization",
            "Provided keys, permissions, and delays do not satisfy declared authorizations",
        ),
        (
            r#"WASM trap on alice <= alice::act: HostAbort { message: "abort() called" }"#,
            500,
            "Internal Service Error",
            3_050_008,
            "abort_called",
            "Abort Called",
        ),
        (
            r#"WASM trap on alice <= alice::act: HostAbort { message: "transaction execution deadline exceeded (30ms)" }"#,
            408,
            "Request Timeout",
            3_080_006,
            "deadline_exception",
            "Transaction took too long",
        ),
        (
            r#"WASM trap on alice <= alice::act: HostAbort { message: "unimplemented host intrinsic foo" }"#,
            500,
            "Internal Service Error",
            3_070_000,
            "wasm_exception",
            "WASM Exception",
        ),
        (
            r#"WASM trap on alice <= alice::act: HostAbort { message: "unknown host intrinsic bar" }"#,
            500,
            "Internal Service Error",
            3_070_000,
            "wasm_exception",
            "WASM Exception",
        ),
        (
            r#"WASM trap on alice <= alice::act: HostAbort { message: "pointer validation error out of bounds" }"#,
            500,
            "Internal Service Error",
            3_070_000,
            "wasm_exception",
            "WASM Exception",
        ),
        (
            r#"WASM trap on alice <= alice::act: HostAbort { message: "arithmetic error division by zero" }"#,
            500,
            "Internal Service Error",
            3_070_000,
            "wasm_exception",
            "WASM Exception",
        ),
        (
            r#"WASM trap on alice <= alice::act: HostAbort { message: "inline action size 600000 exceeds max_inline_action_size" }"#,
            500,
            "Internal Service Error",
            3_050_009,
            "inline_action_too_big",
            "Inline Action exceeds maximum size limit",
        ),
        // Anti-spoof fallback: unrecognized HostAbort MUST stay ActionValidateException (3050000),
        // never falling through to tx_duplicate / expired_tx_exception / unsatisfied_authorization!
        (
            r#"WASM trap on alice <= alice::act: HostAbort { message: "custom abort mentioning duplicate transaction and expired transaction and missing authority" }"#,
            500,
            "Internal Service Error",
            3_050_000,
            "action_validate_exception",
            "Action validate exception",
        ),
        // --- Group 2: Non-HostAbort WASM trap prefix (`WASM trap on `) ---
        (
            "WASM trap on alice <= alice::act: DeadlineExceeded",
            408,
            "Request Timeout",
            3_080_006,
            "deadline_exception",
            "Transaction took too long",
        ),
        (
            "WASM trap on alice <= alice::act: Unreachable",
            500,
            "Internal Service Error",
            3_070_000,
            "wasm_exception",
            "WASM Exception",
        ),
        (
            "WASM trap on alice <= alice::act: CallDepthExceeded",
            500,
            "Internal Service Error",
            3_070_000,
            "wasm_exception",
            "WASM Exception",
        ),
        (
            "WASM trap on alice <= alice::act: MemoryOutOfBounds",
            500,
            "Internal Service Error",
            3_070_000,
            "wasm_exception",
            "WASM Exception",
        ),
        // --- Group 3: Direct (unwrapped) contract assertion / abort diagnostics ---
        (
            "assertion failure with error code: 42",
            500,
            "Internal Service Error",
            3_050_004,
            "eosio_assert_code_exception",
            "eosio_assert_code assertion failure",
        ),
        (
            "eosio_assert_code triggered",
            500,
            "Internal Service Error",
            3_050_004,
            "eosio_assert_code_exception",
            "eosio_assert_code assertion failure",
        ),
        (
            "assertion failure with message: insufficient balance",
            500,
            "Internal Service Error",
            3_050_003,
            "eosio_assert_message_exception",
            "eosio_assert_message assertion failure",
        ),
        (
            "eosio_assert_message rejected",
            500,
            "Internal Service Error",
            3_050_003,
            "eosio_assert_message_exception",
            "eosio_assert_message assertion failure",
        ),
        (
            "eosio_assert condition failed",
            500,
            "Internal Service Error",
            3_050_003,
            "eosio_assert_message_exception",
            "eosio_assert_message assertion failure",
        ),
        (
            "abort() called during execution",
            500,
            "Internal Service Error",
            3_050_008,
            "abort_called",
            "Abort Called",
        ),
        // --- Group 4: WASM compilation / validation / VM profile / engine runtime errors ---
        (
            "wasm frontend rejected module",
            500,
            "Internal Service Error",
            3_070_000,
            "wasm_exception",
            "WASM Exception",
        ),
        (
            "wasm engine compilation failed",
            500,
            "Internal Service Error",
            3_070_000,
            "wasm_exception",
            "WASM Exception",
        ),
        (
            "wasmi module instantiation failed",
            500,
            "Internal Service Error",
            3_070_000,
            "wasm_exception",
            "WASM Exception",
        ),
        (
            "wasmtime compiler error",
            500,
            "Internal Service Error",
            3_070_000,
            "wasm_exception",
            "WASM Exception",
        ),
        (
            "wasm validation failed: forbidden float opcode",
            500,
            "Internal Service Error",
            3_070_000,
            "wasm_exception",
            "WASM Exception",
        ),
        (
            "unwrapped wasm trap inside contract",
            500,
            "Internal Service Error",
            3_070_000,
            "wasm_exception",
            "WASM Exception",
        ),
        (
            "wasm execution error",
            500,
            "Internal Service Error",
            3_070_000,
            "wasm_exception",
            "WASM Exception",
        ),
        (
            "wasm_exception: bad section",
            500,
            "Internal Service Error",
            3_070_000,
            "wasm_exception",
            "WASM Exception",
        ),
        (
            "unsupported contract vm profile 99",
            500,
            "Internal Service Error",
            3_070_000,
            "wasm_exception",
            "WASM Exception",
        ),
        // --- Group 5: Packed transaction wire-unpack failures ---
        (
            "failed unpacking packed_transaction: trailing bytes",
            400,
            "Bad Request",
            3_010_010,
            "packed_transaction_type_exception",
            "Invalid packed transaction",
        ),
        (
            "failed unpacking packed_context_free_data: truncated",
            400,
            "Bad Request",
            3_010_010,
            "packed_transaction_type_exception",
            "Invalid packed transaction",
        ),
        // --- Group 6: Transaction-level consensus checks (incl. duplicate sig > duplicate tx!) ---
        (
            "duplicate transaction signature at index 1",
            500,
            "Internal Service Error",
            3_090_001,
            "tx_duplicate_sig",
            "Duplicate signature included",
        ),
        (
            "duplicate pq transaction signature detected",
            500,
            "Internal Service Error",
            3_090_001,
            "tx_duplicate_sig",
            "Duplicate signature included",
        ),
        (
            "tx_duplicate_sig rejected",
            500,
            "Internal Service Error",
            3_090_001,
            "tx_duplicate_sig",
            "Duplicate signature included",
        ),
        (
            "duplicate transaction 01234567",
            409,
            "Conflict",
            3_040_008,
            "tx_duplicate",
            "Duplicate transaction",
        ),
        (
            "tx_duplicate: already applied",
            409,
            "Conflict",
            3_040_008,
            "tx_duplicate",
            "Duplicate transaction",
        ),
        (
            "transaction expired at 1700000000",
            500,
            "Internal Service Error",
            3_040_005,
            "expired_tx_exception",
            "Expired Transaction",
        ),
        (
            "expired transaction rejected",
            500,
            "Internal Service Error",
            3_040_005,
            "expired_tx_exception",
            "Expired Transaction",
        ),
        (
            "expired_tx_exception",
            500,
            "Internal Service Error",
            3_040_005,
            "expired_tx_exception",
            "Expired Transaction",
        ),
        (
            "transaction expiration too far in future",
            500,
            "Internal Service Error",
            3_040_006,
            "tx_exp_too_far_exception",
            "Transaction Expiration Too Far",
        ),
        (
            "tx_exp_too_far exceeded max_transaction_lifetime",
            500,
            "Internal Service Error",
            3_040_006,
            "tx_exp_too_far_exception",
            "Transaction Expiration Too Far",
        ),
        (
            "TaPoS prefix mismatch",
            500,
            "Internal Service Error",
            3_040_007,
            "invalid_ref_block_exception",
            "Invalid Reference Block",
        ),
        (
            "missing block_summary_object for ref_block_num",
            500,
            "Internal Service Error",
            3_040_007,
            "invalid_ref_block_exception",
            "Invalid Reference Block",
        ),
        (
            "invalid reference block 999",
            500,
            "Internal Service Error",
            3_040_007,
            "invalid_ref_block_exception",
            "Invalid Reference Block",
        ),
        (
            "invalid_ref_block error",
            500,
            "Internal Service Error",
            3_040_007,
            "invalid_ref_block_exception",
            "Invalid Reference Block",
        ),
        (
            "context-free actions cannot have authorizations",
            500,
            "Internal Service Error",
            3_040_004,
            "cfa_irrelevant_auth",
            "Context-free action should have no required authority",
        ),
        (
            "read-only action 'transfer' cannot have authorizations",
            500,
            "Internal Service Error",
            3_050_000,
            "action_validate_exception",
            "Action validate exception",
        ),
        (
            "db mutation not allowed in read-only transaction",
            500,
            "Internal Service Error",
            3_050_000,
            "action_validate_exception",
            "Action validate exception",
        ),
        (
            "transaction must have at least one authorization",
            500,
            "Internal Service Error",
            3_040_003,
            "tx_no_auths",
            "Transaction should have at least one required authority",
        ),
        // --- Group 7: Resource exhaustion & RAM authorization rules ---
        (
            "cannot increase RAM of bob without authorization",
            500,
            "Internal Service Error",
            3_050_010,
            "unauthorized_ram_usage_increase",
            "Action attempts to increase RAM usage of account without authorization",
        ),
        (
            "unauthorized_ram_usage_increase for bob",
            500,
            "Internal Service Error",
            3_050_010,
            "unauthorized_ram_usage_increase",
            "Action attempts to increase RAM usage of account without authorization",
        ),
        (
            "account alice has insufficient RAM",
            500,
            "Internal Service Error",
            3_080_001,
            "ram_usage_exceeded",
            "Account using more than allotted RAM usage",
        ),
        (
            "ram usage overflow on alice",
            500,
            "Internal Service Error",
            3_080_001,
            "ram_usage_exceeded",
            "Account using more than allotted RAM usage",
        ),
        (
            "ram_usage_exceeded",
            500,
            "Internal Service Error",
            3_080_001,
            "ram_usage_exceeded",
            "Account using more than allotted RAM usage",
        ),
        (
            "account exceeded allotted ram",
            500,
            "Internal Service Error",
            3_080_001,
            "ram_usage_exceeded",
            "Account using more than allotted RAM usage",
        ),
        (
            "transaction net usage 5000 exceeds available 100",
            500,
            "Internal Service Error",
            3_080_002,
            "tx_net_usage_exceeded",
            "Transaction exceeded the current network usage limit imposed on the transaction",
        ),
        (
            "block net budget exhausted",
            500,
            "Internal Service Error",
            3_080_002,
            "tx_net_usage_exceeded",
            "Transaction exceeded the current network usage limit imposed on the transaction",
        ),
        (
            "tx_net_usage_exceeded",
            500,
            "Internal Service Error",
            3_080_002,
            "tx_net_usage_exceeded",
            "Transaction exceeded the current network usage limit imposed on the transaction",
        ),
        (
            "exceeded network usage limit",
            500,
            "Internal Service Error",
            3_080_002,
            "tx_net_usage_exceeded",
            "Transaction exceeded the current network usage limit imposed on the transaction",
        ),
        (
            "billed cpu time 9000 exceeds cap 1000",
            500,
            "Internal Service Error",
            3_080_004,
            "tx_cpu_usage_exceeded",
            "Transaction exceeded the current CPU usage limit imposed on the transaction",
        ),
        (
            "tx exceeds remaining block cpu",
            500,
            "Internal Service Error",
            3_080_004,
            "tx_cpu_usage_exceeded",
            "Transaction exceeded the current CPU usage limit imposed on the transaction",
        ),
        (
            "tx exceeded remaining block cpu",
            500,
            "Internal Service Error",
            3_080_004,
            "tx_cpu_usage_exceeded",
            "Transaction exceeded the current CPU usage limit imposed on the transaction",
        ),
        (
            "block cpu budget exhausted",
            500,
            "Internal Service Error",
            3_080_004,
            "tx_cpu_usage_exceeded",
            "Transaction exceeded the current CPU usage limit imposed on the transaction",
        ),
        (
            "tx_cpu_usage_exceeded",
            500,
            "Internal Service Error",
            3_080_004,
            "tx_cpu_usage_exceeded",
            "Transaction exceeded the current CPU usage limit imposed on the transaction",
        ),
        (
            "exceeded cpu usage limit",
            500,
            "Internal Service Error",
            3_080_004,
            "tx_cpu_usage_exceeded",
            "Transaction exceeded the current CPU usage limit imposed on the transaction",
        ),
        // Spring `checktime` messages, classified by the limit that armed the deadline (#241).
        (
            "transaction 0123456789abcdef was executing for too long 100us reached node configured max-transaction-time 5000us",
            500,
            "Internal Service Error",
            3_080_004,
            "tx_cpu_usage_exceeded",
            "Transaction exceeded the current CPU usage limit imposed on the transaction",
        ),
        (
            "greylisted transaction 0123456789abcdef was executing for too long 100us reached on chain max_transaction_cpu_usage 50000us",
            500,
            "Internal Service Error",
            3_080_008,
            "greylist_cpu_usage_exceeded",
            "Transaction cpu usage is too high for greylisted account",
        ),
        (
            "not enough time left in block to complete executing transaction 100us",
            500,
            "Internal Service Error",
            3_080_005,
            "block_cpu_usage_exceeded",
            "Transaction CPU usage is too much for the remaining allowable usage of the current block",
        ),
        (
            "the transaction was unable to complete by deadline, but it is possible it could have succeeded if it were allowed to run to completion 100",
            500,
            "Internal Service Error",
            3_081_001,
            "leeway_deadline_exception",
            "Transaction reached the deadline set due to leeway on account CPU limits",
        ),
        (
            "execution deadline exceeded",
            408,
            "Request Timeout",
            3_080_006,
            "deadline_exception",
            "Transaction took too long",
        ),
        (
            "deadline_exception triggered",
            408,
            "Request Timeout",
            3_080_006,
            "deadline_exception",
            "Transaction took too long",
        ),
        (
            "compiler busy compiling contract",
            408,
            "Request Timeout",
            3_080_006,
            "deadline_exception",
            "Transaction took too long",
        ),
        // --- Group 8: Signature & authorization verification ---
        (
            "transaction has 1 irrelevant unused signature",
            500,
            "Internal Service Error",
            3_090_002,
            "tx_irrelevant_sig",
            "Irrelevant signature included",
        ),
        (
            "tx_irrelevant_sig detected",
            500,
            "Internal Service Error",
            3_090_002,
            "tx_irrelevant_sig",
            "Irrelevant signature included",
        ),
        (
            "action declares irrelevant authority bob@owner",
            500,
            "Internal Service Error",
            3_090_005,
            "irrelevant_auth_exception",
            "Irrelevant authority included",
        ),
        (
            "irrelevant_auth_exception",
            500,
            "Internal Service Error",
            3_090_005,
            "irrelevant_auth_exception",
            "Irrelevant authority included",
        ),
        (
            "missing authority of alice",
            401,
            "UnAuthorized",
            3_090_003,
            "unsatisfied_authorization",
            "Provided keys, permissions, and delays do not satisfy declared authorizations",
        ),
        (
            "unsatisfied authorization alice@active",
            401,
            "UnAuthorized",
            3_090_003,
            "unsatisfied_authorization",
            "Provided keys, permissions, and delays do not satisfy declared authorizations",
        ),
        (
            "unsatisfied_authorization",
            401,
            "UnAuthorized",
            3_090_003,
            "unsatisfied_authorization",
            "Provided keys, permissions, and delays do not satisfy declared authorizations",
        ),
        (
            "available_keys insufficient",
            401,
            "UnAuthorized",
            3_090_003,
            "unsatisfied_authorization",
            "Provided keys, permissions, and delays do not satisfy declared authorizations",
        ),
        (
            "authorization check failed",
            401,
            "UnAuthorized",
            3_090_003,
            "unsatisfied_authorization",
            "Provided keys, permissions, and delays do not satisfy declared authorizations",
        ),
        (
            "declared permission does not exist",
            401,
            "UnAuthorized",
            3_090_003,
            "unsatisfied_authorization",
            "Provided keys, permissions, and delays do not satisfy declared authorizations",
        ),
        (
            "minimum permission requirement unmet",
            401,
            "UnAuthorized",
            3_090_003,
            "unsatisfied_authorization",
            "Provided keys, permissions, and delays do not satisfy declared authorizations",
        ),
        (
            "non-existent permission alice@custom",
            401,
            "UnAuthorized",
            3_090_003,
            "unsatisfied_authorization",
            "Provided keys, permissions, and delays do not satisfy declared authorizations",
        ),
        (
            "signature failed cryptographic verification",
            401,
            "UnAuthorized",
            3_090_003,
            "unsatisfied_authorization",
            "Provided keys, permissions, and delays do not satisfy declared authorizations",
        ),
        (
            "key_hint does not match recovered key",
            401,
            "UnAuthorized",
            3_090_003,
            "unsatisfied_authorization",
            "Provided keys, permissions, and delays do not satisfy declared authorizations",
        ),
        // --- Group 9: Action / account / table diagnostics ---
        (
            "account alice already exists",
            500,
            "Internal Service Error",
            3_050_001,
            "account_name_exists_exception",
            "Account name already exists",
        ),
        (
            "inline action payload exceeds max_inline_action_size",
            500,
            "Internal Service Error",
            3_050_009,
            "inline_action_too_big",
            "Inline Action exceeds maximum size limit",
        ),
        (
            "contract table missing",
            500,
            "Internal Service Error",
            3_060_003,
            "contract_table_query_exception",
            "Contract Table Query Exception",
        ),
        (
            "table query failed",
            500,
            "Internal Service Error",
            3_060_003,
            "contract_table_query_exception",
            "Contract Table Query Exception",
        ),
        // --- Group 10: Canonical fallback ---
        (
            "unrecognized validation failure",
            500,
            "Internal Service Error",
            3_050_000,
            "action_validate_exception",
            "Action validate exception",
        ),
    ];

    for &(reason, exp_http, exp_msg, exp_code, exp_name, exp_what) in cases {
        // Test BOTH raw reason AND `"block validation failed at height 42: <reason>"` prefix
        // stripping parity (`strip_validation_failed_prefix`).
        let wrapped = format!("block validation failed at height 42: {reason}");
        for input in [reason, wrapped.as_str()] {
            let chain_err = ChainError::ValidationFailed {
                block_num: 42,
                reason: input.to_owned(),
            };
            let rpc_err = SpringRpcError::from_chain_error(&chain_err);
            let (status, resp) = rpc_err.to_spring_response("/v1/chain/push_transaction");
            assert_eq!(status, exp_http, "input={input:?}");
            assert_eq!(resp.code, exp_http, "input={input:?}");
            assert_eq!(resp.message, exp_msg, "input={input:?}");
            assert_eq!(resp.error.code, exp_code, "input={input:?}");
            assert_eq!(resp.error.name, exp_name, "input={input:?}");
            assert_eq!(resp.error.what, exp_what, "input={input:?}");
            assert_eq!(resp.error.details.len(), 1);
            assert_eq!(resp.error.details[0].message, input);
            assert_eq!(resp.error.details[0].file, "antelope_node");
            assert_eq!(resp.error.details[0].line_number, 0);
            assert_eq!(resp.error.details[0].method, "/v1/chain/push_transaction");

            let json_str = serde_json::to_string(&resp).expect("serialize SpringErrorResponse");
            assert_no_internal_leaks(&json_str, &resp, &[]);
        }
    }

    // Non-digit height prefix MUST NOT be stripped by `strip_validation_failed_prefix`:
    // Group 2 (`starts_with("WASM trap on ")` -> 3080006) does not fire, so Group 4
    // (`contains("wasm trap")` -> 3070000) classifies it instead.
    let non_digit = SpringRpcError::from_chain_error(&ChainError::ValidationFailed {
        block_num: 1,
        reason: "block validation failed at height abc: WASM trap on alice <= alice::act: DeadlineExceeded".into(),
    });
    assert_eq!(non_digit.fc_code(), 3_070_000);
    assert_eq!(non_digit.name(), "wasm_exception");
}

#[test]
fn gate_chain_spec_state_filter_and_all_spring_rpc_error_variants() {
    // 1. `classify_chain_spec_error` (all 6 branches)
    let spec_cases: &[(&str, u16, i64, &str)] = &[
        (
            "bad index_position",
            500,
            3_060_003,
            "contract_table_query_exception",
        ),
        (
            "bad table key_type",
            500,
            3_060_003,
            "contract_table_query_exception",
        ),
        (
            "unsupported secondary index query",
            500,
            3_060_003,
            "contract_table_query_exception",
        ),
        (
            "invalid bound key",
            500,
            3_060_003,
            "contract_table_query_exception",
        ),
        (
            "invalid contract table",
            500,
            3_060_003,
            "contract_table_query_exception",
        ),
        ("bad symbol code", 400, 3_010_014, "symbol_type_exception"),
        ("invalid name foo", 400, 3_010_001, "name_type_exception"),
        ("bad antelope name", 400, 3_010_001, "name_type_exception"),
        (
            "bad public key",
            400,
            3_010_002,
            "public_key_type_exception",
        ),
        (
            "bad block_num_or_id",
            400,
            3_010_008,
            "block_id_type_exception",
        ),
        ("bad block id", 400, 3_010_008, "block_id_type_exception"),
        ("generic spec issue", 400, 3_010_000, "chain_type_exception"),
    ];
    for &(msg, exp_http, exp_code, exp_name) in spec_cases {
        let err = SpringRpcError::from_chain_error(&ChainError::Spec(msg.to_owned()));
        let (st, resp) = err.to_spring_response("/v1/chain/test");
        assert_eq!(
            (st, resp.error.code, resp.error.name.as_str()),
            (exp_http, exp_code, exp_name)
        );
    }

    // 2. `ChainError::FilterListRejected` (all 6 FilterListViolation variants)
    let filter_cases = [
        (
            FilterListViolation::ActorWhitelist,
            3_130_001,
            "actor_whitelist_exception",
        ),
        (
            FilterListViolation::ActorBlacklist,
            3_130_002,
            "actor_blacklist_exception",
        ),
        (
            FilterListViolation::ContractWhitelist,
            3_130_003,
            "contract_whitelist_exception",
        ),
        (
            FilterListViolation::ContractBlacklist,
            3_130_004,
            "contract_blacklist_exception",
        ),
        (
            FilterListViolation::ActionBlacklist,
            3_130_005,
            "action_blacklist_exception",
        ),
        (
            FilterListViolation::KeyBlacklist,
            3_130_006,
            "key_blacklist_exception",
        ),
    ];
    for (kind, exp_code, exp_name) in filter_cases {
        let err = SpringRpcError::from_chain_error(&ChainError::FilterListRejected {
            block_num: 100,
            kind,
            detail: "policy violation".into(),
        });
        let (st, resp) = err.to_spring_response("/v1/chain/push_transaction");
        assert_eq!(
            (st, resp.error.code, resp.error.name.as_str()),
            (500, exp_code, exp_name)
        );
    }

    // 3. Direct `ChainError` variants: GreylistNet, GreylistCpu, TxCpu, UnknownParent, State, Unimplemented
    let direct_chain_cases: Vec<(ChainError, u16, i64, &str)> = vec![
        (
            ChainError::GreylistNetUsageExceeded {
                block_num: 100,
                reason: "net cap".into(),
            },
            500,
            3_080_007,
            "greylist_net_usage_exceeded",
        ),
        (
            ChainError::GreylistCpuUsageExceeded {
                block_num: 100,
                reason: "cpu cap".into(),
            },
            500,
            3_080_008,
            "greylist_cpu_usage_exceeded",
        ),
        (
            ChainError::TxCpuUsageExceeded {
                block_num: 100,
                reason: "subjective cap".into(),
            },
            500,
            3_080_004,
            "tx_cpu_usage_exceeded",
        ),
        (
            ChainError::BlockCpuUsageExceeded {
                block_num: 100,
                reason: "block cap".into(),
            },
            500,
            3_080_005,
            "block_cpu_usage_exceeded",
        ),
        (
            ChainError::DeadlineExceeded {
                block_num: 100,
                reason: "wall clock".into(),
            },
            408,
            3_080_006,
            "deadline_exception",
        ),
        (
            ChainError::LeewayDeadlineException {
                block_num: 100,
                reason: "leeway cap".into(),
            },
            500,
            3_081_001,
            "leeway_deadline_exception",
        ),
        (
            ChainError::UnknownParent {
                block_num: 100,
                previous: Checksum256::ZERO,
            },
            400,
            3_100_002,
            "unknown_block_exception",
        ),
        (
            ChainError::State(StateError::NotFound {
                table: ChainbaseTable::Account,
            }),
            400,
            3_060_002,
            "account_query_exception",
        ),
        (
            ChainError::State(StateError::NotFound {
                table: ChainbaseTable::AccountMetadata,
            }),
            400,
            3_060_002,
            "account_query_exception",
        ),
        (
            ChainError::State(StateError::NotFound {
                table: ChainbaseTable::KeyValue,
            }),
            500,
            3_000_000,
            "chain_exception",
        ),
        (
            ChainError::State(StateError::SecondaryKey(SecondaryKeyError::NanKey {
                bits: 0x7ff8_0000_0000_0000,
            })),
            500,
            3_060_003,
            "contract_table_query_exception",
        ),
        (
            ChainError::State(StateError::InvalidIterator("end iterator".into())),
            500,
            3_060_003,
            "contract_table_query_exception",
        ),
        (
            ChainError::State(StateError::TableAccessViolation {
                table_code: 1,
                receiver: 2,
            }),
            500,
            3_050_000,
            "action_validate_exception",
        ),
        (
            ChainError::State(StateError::DuplicateKey {
                table: ChainbaseTable::KeyValue,
            }),
            500,
            3_050_000,
            "action_validate_exception",
        ),
        (
            ChainError::State(StateError::InvalidPayer),
            500,
            3_050_000,
            "action_validate_exception",
        ),
        (
            ChainError::State(StateError::NoActiveUndoSession),
            500,
            3_000_000,
            "chain_exception",
        ),
        (
            ChainError::Unimplemented("stub"),
            500,
            3_000_000,
            "chain_exception",
        ),
    ];
    for (chain_err, exp_http, exp_code, exp_name) in direct_chain_cases {
        let rpc_err = SpringRpcError::from_chain_error(&chain_err);
        let (st, resp) = rpc_err.to_spring_response("/v1/chain/test");
        assert_eq!(
            (st, resp.error.code, resp.error.name.as_str()),
            (exp_http, exp_code, exp_name),
            "chain_err={chain_err:?}"
        );
        let json_str = serde_json::to_string(&resp).unwrap();
        assert_no_internal_leaks(&json_str, &resp, &[]);
    }

    // 4. Pin EVERY single `SpringRpcError` variant's `(http_status, http_message, fc_code, name, what)`.
    let all_variants: Vec<(SpringRpcError, u16, &str, i64, &str, &str)> = vec![
        (
            SpringRpcError::ChainException("d".into()),
            500,
            "Internal Service Error",
            3_000_000,
            "chain_exception",
            "Blockchain Exception",
        ),
        (
            SpringRpcError::ChainTypeException("d".into()),
            400,
            "Bad Request",
            3_010_000,
            "chain_type_exception",
            "Chain type exception",
        ),
        (
            SpringRpcError::NameTypeException("d".into()),
            400,
            "Bad Request",
            3_010_001,
            "name_type_exception",
            "Invalid name",
        ),
        (
            SpringRpcError::PublicKeyTypeException("d".into()),
            400,
            "Bad Request",
            3_010_002,
            "public_key_type_exception",
            "Invalid public key",
        ),
        (
            SpringRpcError::BlockIdTypeException("d".into()),
            400,
            "Bad Request",
            3_010_008,
            "block_id_type_exception",
            "Invalid block ID",
        ),
        (
            SpringRpcError::PackedTransactionTypeException("d".into()),
            400,
            "Bad Request",
            3_010_010,
            "packed_transaction_type_exception",
            "Invalid packed transaction",
        ),
        (
            SpringRpcError::SymbolTypeException("d".into()),
            400,
            "Bad Request",
            3_010_014,
            "symbol_type_exception",
            "Invalid symbol",
        ),
        (
            SpringRpcError::AbiException("d".into()),
            500,
            "Internal Service Error",
            3_015_000,
            "abi_exception",
            "ABI exception",
        ),
        (
            SpringRpcError::AbiSerializationDeadline("d".into()),
            500,
            "Internal Service Error",
            3_015_010,
            "abi_serialization_deadline_exception",
            "ABI serialization time has exceeded the deadline",
        ),
        (
            SpringRpcError::AbiRecursionDepth("d".into()),
            500,
            "Internal Service Error",
            3_015_011,
            "abi_recursion_depth_exception",
            "ABI recursive definition has exceeded the max recursion depth",
        ),
        (
            SpringRpcError::TransactionException("d".into()),
            500,
            "Internal Service Error",
            3_040_000,
            "transaction_exception",
            "Transaction exception",
        ),
        (
            SpringRpcError::TxNoAuths("d".into()),
            500,
            "Internal Service Error",
            3_040_003,
            "tx_no_auths",
            "Transaction should have at least one required authority",
        ),
        (
            SpringRpcError::CfaIrrelevantAuth("d".into()),
            500,
            "Internal Service Error",
            3_040_004,
            "cfa_irrelevant_auth",
            "Context-free action should have no required authority",
        ),
        (
            SpringRpcError::ExpiredTxException("d".into()),
            500,
            "Internal Service Error",
            3_040_005,
            "expired_tx_exception",
            "Expired Transaction",
        ),
        (
            SpringRpcError::TxExpTooFarException("d".into()),
            500,
            "Internal Service Error",
            3_040_006,
            "tx_exp_too_far_exception",
            "Transaction Expiration Too Far",
        ),
        (
            SpringRpcError::InvalidRefBlockException("d".into()),
            500,
            "Internal Service Error",
            3_040_007,
            "invalid_ref_block_exception",
            "Invalid Reference Block",
        ),
        (
            SpringRpcError::TxDuplicate("d".into()),
            409,
            "Conflict",
            3_040_008,
            "tx_duplicate",
            "Duplicate transaction",
        ),
        (
            SpringRpcError::TxNotFound("d".into()),
            500,
            "Internal Service Error",
            3_040_011,
            "tx_not_found",
            "The transaction can not be found",
        ),
        (
            SpringRpcError::TooManyTxAtOnce("d".into()),
            500,
            "Internal Service Error",
            3_040_012,
            "too_many_tx_at_once",
            "Pushing too many transactions at once",
        ),
        (
            SpringRpcError::ActionValidateException("d".into()),
            500,
            "Internal Service Error",
            3_050_000,
            "action_validate_exception",
            "Action validate exception",
        ),
        (
            SpringRpcError::AccountNameExistsException("d".into()),
            500,
            "Internal Service Error",
            3_050_001,
            "account_name_exists_exception",
            "Account name already exists",
        ),
        (
            SpringRpcError::EosioAssertMessageException("d".into()),
            500,
            "Internal Service Error",
            3_050_003,
            "eosio_assert_message_exception",
            "eosio_assert_message assertion failure",
        ),
        (
            SpringRpcError::EosioAssertCodeException("d".into()),
            500,
            "Internal Service Error",
            3_050_004,
            "eosio_assert_code_exception",
            "eosio_assert_code assertion failure",
        ),
        (
            SpringRpcError::AbortCalled("d".into()),
            500,
            "Internal Service Error",
            3_050_008,
            "abort_called",
            "Abort Called",
        ),
        (
            SpringRpcError::InlineActionTooBig("d".into()),
            500,
            "Internal Service Error",
            3_050_009,
            "inline_action_too_big",
            "Inline Action exceeds maximum size limit",
        ),
        (
            SpringRpcError::UnauthorizedRamUsageIncrease("d".into()),
            500,
            "Internal Service Error",
            3_050_010,
            "unauthorized_ram_usage_increase",
            "Action attempts to increase RAM usage of account without authorization",
        ),
        (
            SpringRpcError::AccountQueryException("d".into()),
            400,
            "Bad Request",
            3_060_002,
            "account_query_exception",
            "Account Query Exception",
        ),
        (
            SpringRpcError::ContractTableQueryException("d".into()),
            500,
            "Internal Service Error",
            3_060_003,
            "contract_table_query_exception",
            "Contract Table Query Exception",
        ),
        (
            SpringRpcError::WasmException("d".into()),
            500,
            "Internal Service Error",
            3_070_000,
            "wasm_exception",
            "WASM Exception",
        ),
        (
            SpringRpcError::RamUsageExceeded("d".into()),
            500,
            "Internal Service Error",
            3_080_001,
            "ram_usage_exceeded",
            "Account using more than allotted RAM usage",
        ),
        (
            SpringRpcError::TxNetUsageExceeded("d".into()),
            500,
            "Internal Service Error",
            3_080_002,
            "tx_net_usage_exceeded",
            "Transaction exceeded the current network usage limit imposed on the transaction",
        ),
        (
            SpringRpcError::TxCpuUsageExceeded("d".into()),
            500,
            "Internal Service Error",
            3_080_004,
            "tx_cpu_usage_exceeded",
            "Transaction exceeded the current CPU usage limit imposed on the transaction",
        ),
        (
            SpringRpcError::BlockCpuUsageExceeded("d".into()),
            500,
            "Internal Service Error",
            3_080_005,
            "block_cpu_usage_exceeded",
            "Transaction CPU usage is too much for the remaining allowable usage of the current block",
        ),
        (
            SpringRpcError::DeadlineException("d".into()),
            408,
            "Request Timeout",
            3_080_006,
            "deadline_exception",
            "Transaction took too long",
        ),
        (
            SpringRpcError::LeewayDeadlineException("d".into()),
            500,
            "Internal Service Error",
            3_081_001,
            "leeway_deadline_exception",
            "Transaction reached the deadline set due to leeway on account CPU limits",
        ),
        (
            SpringRpcError::GreylistNetUsageExceeded("d".into()),
            500,
            "Internal Service Error",
            3_080_007,
            "greylist_net_usage_exceeded",
            "Transaction net usage is too high for greylisted account",
        ),
        (
            SpringRpcError::GreylistCpuUsageExceeded("d".into()),
            500,
            "Internal Service Error",
            3_080_008,
            "greylist_cpu_usage_exceeded",
            "Transaction cpu usage is too high for greylisted account",
        ),
        (
            SpringRpcError::TxDuplicateSig("d".into()),
            500,
            "Internal Service Error",
            3_090_001,
            "tx_duplicate_sig",
            "Duplicate signature included",
        ),
        (
            SpringRpcError::TxIrrelevantSig("d".into()),
            500,
            "Internal Service Error",
            3_090_002,
            "tx_irrelevant_sig",
            "Irrelevant signature included",
        ),
        (
            SpringRpcError::UnsatisfiedAuthorization("d".into()),
            401,
            "UnAuthorized",
            3_090_003,
            "unsatisfied_authorization",
            "Provided keys, permissions, and delays do not satisfy declared authorizations",
        ),
        (
            SpringRpcError::IrrelevantAuthException("d".into()),
            500,
            "Internal Service Error",
            3_090_005,
            "irrelevant_auth_exception",
            "Irrelevant authority included",
        ),
        (
            SpringRpcError::UnknownBlockException("d".into()),
            400,
            "Bad Request",
            3_100_002,
            "unknown_block_exception",
            "Unknown block",
        ),
        (
            SpringRpcError::UnsupportedFeature("d".into()),
            500,
            "Internal Service Error",
            3_100_008,
            "unsupported_feature",
            "Feature is currently unsupported",
        ),
        (
            SpringRpcError::PluginException("d".into()),
            403,
            "Forbidden",
            3_110_000,
            "plugin_exception",
            "Plugin exception",
        ),
        (
            SpringRpcError::ActorWhitelistException("d".into()),
            500,
            "Internal Service Error",
            3_130_001,
            "actor_whitelist_exception",
            "Authorizing actor of transaction is not on the whitelist",
        ),
        (
            SpringRpcError::ActorBlacklistException("d".into()),
            500,
            "Internal Service Error",
            3_130_002,
            "actor_blacklist_exception",
            "Authorizing actor of transaction is on the blacklist",
        ),
        (
            SpringRpcError::ContractWhitelistException("d".into()),
            500,
            "Internal Service Error",
            3_130_003,
            "contract_whitelist_exception",
            "Contract to execute is not on the whitelist",
        ),
        (
            SpringRpcError::ContractBlacklistException("d".into()),
            500,
            "Internal Service Error",
            3_130_004,
            "contract_blacklist_exception",
            "Contract to execute is on the blacklist",
        ),
        (
            SpringRpcError::ActionBlacklistException("d".into()),
            500,
            "Internal Service Error",
            3_130_005,
            "action_blacklist_exception",
            "Action to execute is on the blacklist",
        ),
        (
            SpringRpcError::KeyBlacklistException("d".into()),
            500,
            "Internal Service Error",
            3_130_006,
            "key_blacklist_exception",
            "Public key in authority is on the blacklist",
        ),
        (
            SpringRpcError::InvalidHttpRequest {
                http_code: 413,
                detail: "d".into(),
            },
            413,
            "Payload Too Large",
            3_200_006,
            "invalid_http_request",
            "invalid http request",
        ),
        (
            SpringRpcError::ServiceUnavailable("d".into()),
            503,
            "Service Unavailable",
            3_000_000,
            "chain_exception",
            "Blockchain Exception",
        ),
        (
            SpringRpcError::ActionProofDetailsOmitted("d".into()),
            400,
            "Bad Request",
            3_990_001,
            "action_proof_details_omitted",
            "Action proof details omitted",
        ),
    ];
    assert_eq!(
        all_variants.len(),
        53,
        "all 53 SpringRpcError variants pinned"
    );
    for (variant, exp_http, exp_msg, exp_code, exp_name, exp_what) in all_variants {
        assert_eq!(variant.http_status(), exp_http);
        assert_eq!(variant.http_message(), exp_msg);
        assert_eq!(variant.fc_code(), exp_code);
        assert_eq!(variant.name(), exp_name);
        assert_eq!(variant.what(), exp_what);
        let (st, resp) = variant.to_spring_response("/v1/chain/test");
        assert_eq!(st, exp_http);
        assert_eq!(resp.code, exp_http);
        assert_eq!(resp.message, exp_msg);
        assert_eq!(resp.error.code, exp_code);
        assert_eq!(resp.error.name, exp_name);
        assert_eq!(resp.error.what, exp_what);
        let raw = serde_json::to_string(&resp).unwrap();
        assert_no_internal_leaks(&raw, &resp, &[]);
    }

    // 5. Pin ALL 12 `ApiError` variants (including `TransactionFailed` HTTP 500 coercion).
    let api_error_cases: Vec<(ApiError, u16, &str, i64, &str)> = vec![
        (
            ApiError::BadRequest("bad".into()),
            400,
            "Bad Request",
            3_010_000,
            "chain_type_exception",
        ),
        (
            ApiError::Unauthorized("unauth".into()),
            401,
            "UnAuthorized",
            3_090_003,
            "unsatisfied_authorization",
        ),
        (
            ApiError::Forbidden("forbid".into()),
            403,
            "Forbidden",
            3_110_000,
            "plugin_exception",
        ),
        (
            ApiError::NotFound("missing".into()),
            404,
            "Not Found",
            3_200_006,
            "invalid_http_request",
        ),
        (
            ApiError::UnknownBlock("999".into()),
            400,
            "Bad Request",
            3_100_002,
            "unknown_block_exception",
        ),
        (
            ApiError::UnknownAccount("ghost".into()),
            400,
            "Bad Request",
            3_060_002,
            "account_query_exception",
        ),
        (
            ApiError::Conflict("dup".into()),
            409,
            "Conflict",
            3_040_008,
            "tx_duplicate",
        ),
        (
            ApiError::AbiError("bad abi".into()),
            500,
            "Internal Service Error",
            3_015_000,
            "abi_exception",
        ),
        (
            ApiError::TransactionFailed(SpringRpcError::UnsatisfiedAuthorization("missing".into())),
            500,
            "Internal Service Error",
            3_090_003,
            "unsatisfied_authorization",
        ),
        (
            ApiError::Timeout("slow".into()),
            408,
            "Request Timeout",
            3_080_006,
            "deadline_exception",
        ),
        (
            ApiError::Internal("internal".into()),
            500,
            "Internal Service Error",
            3_000_000,
            "chain_exception",
        ),
        (
            ApiError::Spring(SpringRpcError::UnsupportedFeature("off".into())),
            500,
            "Internal Service Error",
            3_100_008,
            "unsupported_feature",
        ),
    ];
    for (api_err, exp_http, exp_msg, exp_code, exp_name) in api_error_cases {
        let (st, resp) = api_err.to_spring_response("/v1/chain/test");
        assert_eq!(st, exp_http, "{api_err:?}");
        assert_eq!(resp.code, exp_http, "{api_err:?}");
        assert_eq!(resp.message, exp_msg, "{api_err:?}");
        assert_eq!(resp.error.code, exp_code, "{api_err:?}");
        assert_eq!(resp.error.name, exp_name, "{api_err:?}");
        let raw = serde_json::to_string(&resp).unwrap();
        assert_no_internal_leaks(&raw, &resp, &[]);
    }
}

#[tokio::test]
async fn gate_push_transaction_http_error_mapping_and_keep_alive_non_leakage() {
    let svc = Arc::new(GateChainService::new());
    let cfg = HttpApiConfig::new(loopback_ephemeral());
    let handle = HttpApiServer::bind(cfg, Arc::clone(&svc) as Arc<dyn ChainApiService>)
        .await
        .expect("bind http");
    let addr = handle.local_addr();
    let base = format!("http://{addr}");
    let client = Client::new();
    let packed_json = sample_packed_trx_json();

    // 1. Live loopback `push_transaction` error-status coercion vs pre-execution statuses:
    //    - `UnsatisfiedAuthorization` / `DeadlineException` / `EosioAssert*` -> HTTP 500 (Spring parity)
    //    - `TxDuplicate` -> keeps HTTP 409 Conflict
    //    - `ServiceUnavailable` -> keeps HTTP 503 Service Unavailable
    let push_cases: Vec<(ApiError, u16, &str, i64, &str)> = vec![
        (
            ApiError::from(ChainError::ValidationFailed {
                block_num: 101,
                reason: r#"WASM trap on alice <= alice::hi: HostAbort { message: "assertion failure with error code: 77" }"#.into(),
            }),
            500,
            "Internal Service Error",
            3_050_004,
            "eosio_assert_code_exception",
        ),
        (
            ApiError::from(ChainError::ValidationFailed {
                block_num: 101,
                reason: "missing authority of alice".into(),
            }),
            500,
            "Internal Service Error",
            3_090_003,
            "unsatisfied_authorization",
        ),
        (
            ApiError::from(ChainError::ValidationFailed {
                block_num: 101,
                reason: "compiler busy".into(),
            }),
            500,
            "Internal Service Error",
            3_080_006,
            "deadline_exception",
        ),
        (
            ApiError::from(ChainError::ValidationFailed {
                block_num: 101,
                reason: "duplicate transaction deadbeef".into(),
            }),
            409,
            "Conflict",
            3_040_008,
            "tx_duplicate",
        ),
        (
            ApiError::Spring(SpringRpcError::ServiceUnavailable("api queue full".into())),
            503,
            "Service Unavailable",
            3_000_000,
            "chain_exception",
        ),
    ];

    for (injected, exp_http, exp_msg, exp_code, exp_name) in push_cases {
        svc.set_next_push_error(injected);
        let resp = client
            .post(format!("{base}/v1/chain/push_transaction"))
            .json(&packed_json)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), exp_http);
        let text = resp.text().await.unwrap();
        let err: SpringErrorResponse = serde_json::from_str(&text).unwrap();
        assert_eq!(err.code, exp_http);
        assert_eq!(err.message, exp_msg);
        assert_eq!(err.error.code, exp_code);
        assert_eq!(err.error.name, exp_name);
        assert_eq!(err.error.details[0].method, "/v1/chain/push_transaction");
        assert_no_internal_leaks(&text, &err, &[]);
    }

    // 2. Keep-Alive isolation: error details from request A must NEVER leak into request B on the
    //    same persistent TCP connection.
    let mut conn = TcpStream::connect(addr).await.unwrap();
    let sentinel = "UNIQUE_REQ_A_SENTINEL_987654321";
    let body_a = format!(r#"{{"account_name":"{sentinel}"}}"#);
    let req_a = format!(
        "POST /v1/chain/get_account HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{}",
        body_a.len(),
        body_a
    );
    let (st_a, _, raw_a) = keep_alive_exchange(&mut conn, req_a.as_bytes()).await;
    assert_eq!(st_a, 400);
    assert!(raw_a.contains(sentinel));

    let req_b = b"POST /v1/chain/get_block HTTP/1.1\r\nHost: localhost\r\nContent-Length: 23\r\n\r\n{\"block_num_or_id\":999}";
    let (st_b, _, raw_b) = keep_alive_exchange(&mut conn, req_b).await;
    assert_eq!(st_b, 400);
    let err_b: SpringErrorResponse = serde_json::from_str(&raw_b).unwrap();
    assert_eq!(err_b.error.code, 3_100_002);
    assert_eq!(err_b.error.details.len(), 1);
    assert_eq!(err_b.error.details[0].method, "/v1/chain/get_block");
    assert!(
        !raw_b.contains(sentinel),
        "request B leaked unrelated request A state: {raw_b}"
    );
    assert_no_internal_leaks(&raw_b, &err_b, &[sentinel]);

    let req_c = b"GET /v1/chain/get_info HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let (st_c, _, raw_c) = keep_alive_exchange(&mut conn, req_c).await;
    assert_eq!(st_c, 200);
    assert!(!raw_c.contains(sentinel));

    handle.wait_stopped().await.expect("stop");
}

// =============================================================================
// 5. Middleware & Limit Parity Baseline
// =============================================================================

#[tokio::test]
async fn gate_middleware_body_header_limits_smuggling_cors_and_timeout_concurrency() {
    // A. Body size limit (exact boundary + Content-Length 413 + chunked 413), header limit (431),
    //    request smuggling (400), and CORS / OPTIONS preflight (204).
    let svc = Arc::new(GateChainService::new());
    let mut cfg = HttpApiConfig::new(loopback_ephemeral());
    cfg.max_body_bytes = 64;
    cfg.max_header_bytes = 512;
    cfg.cors_origin = Some("https://app.example".into());
    let handle = HttpApiServer::bind(cfg, Arc::clone(&svc) as Arc<dyn ChainApiService>)
        .await
        .expect("bind");
    let addr = handle.local_addr();
    let base = format!("http://{addr}");
    let client = Client::new();

    // Exact boundary: 64-byte valid JSON succeeds (200), 65-byte body fails BEFORE routing (413).
    let exact_64 = format!(r#"{{"account_name":"alice"{}}}"#, " ".repeat(64 - 24));
    assert_eq!(exact_64.len(), 64);
    let ok_boundary = client
        .post(format!("{base}/v1/chain/get_account"))
        .body(exact_64)
        .send()
        .await
        .unwrap();
    assert_eq!(ok_boundary.status().as_u16(), 200);
    assert_eq!(
        ok_boundary
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("https://app.example")
    );

    // 65 bytes via Content-Length -> 413 Payload Too Large on BOTH known and unknown routes.
    for path in [
        "/v1/chain/get_account",
        "/v1/chain/nonexistent",
        "/v1/producer/pause",
    ] {
        let raw = raw_http_exchange(
            addr,
            format!(
                "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 65\r\n\r\n{}",
                "a".repeat(65)
            )
            .as_bytes(),
        )
        .await;
        let (status, _, body) = parse_raw_http_response(&raw);
        assert_eq!(status, 413, "{path}");
        let err: SpringErrorResponse = serde_json::from_str(body).unwrap();
        assert_eq!(err.code, 413);
        assert_eq!(err.message, "Payload Too Large");
        assert_eq!(err.error.code, 3_200_006);
        assert_eq!(err.error.name, "invalid_http_request");
        assert_eq!(err.error.details[0].method, "http_parse");
        assert_no_internal_leaks(body, &err, &[]);
    }

    // Chunked transfer exceeding max_body_bytes (40 + 40 = 80 > 64) -> 413.
    let chunked_over = format!(
        "POST /v1/chain/get_account HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n28\r\n{}\r\n28\r\n{}\r\n0\r\n\r\n",
        "x".repeat(40),
        "y".repeat(40),
    );
    let raw_chunked = raw_http_exchange(addr, chunked_over.as_bytes()).await;
    let (st_chunked, _, body_chunked) = parse_raw_http_response(&raw_chunked);
    assert_eq!(st_chunked, 413);
    let err_chunked: SpringErrorResponse = serde_json::from_str(body_chunked).unwrap();
    assert_eq!(err_chunked.error.code, 3_200_006);
    assert_eq!(err_chunked.error.name, "invalid_http_request");

    // Oversized header block (> 512 bytes) -> 431 Request Header Fields Too Large.
    let big_hdr = format!(
        "GET /v1/chain/get_info HTTP/1.1\r\nHost: localhost\r\nX-Pad: {}\r\n\r\n",
        "z".repeat(600)
    );
    let raw_431 = raw_http_exchange(addr, big_hdr.as_bytes()).await;
    let (st_431, _, body_431) = parse_raw_http_response(&raw_431);
    assert_eq!(st_431, 431);
    let err_431: SpringErrorResponse = serde_json::from_str(body_431).unwrap();
    assert_eq!(err_431.code, 431);
    assert_eq!(err_431.message, "Request Header Fields Too Large");
    assert_eq!(err_431.error.code, 3_200_006);

    // HTTP/1.1 smuggling: Content-Length + Transfer-Encoding -> 400.
    let smuggle = b"POST /v1/chain/get_info HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    let raw_smuggle = raw_http_exchange(addr, smuggle).await;
    let (st_smuggle, _, body_smuggle) = parse_raw_http_response(&raw_smuggle);
    assert_eq!(st_smuggle, 400);
    let err_smuggle: SpringErrorResponse = serde_json::from_str(body_smuggle).unwrap();
    assert_eq!(err_smuggle.error.code, 3_200_006);
    assert_eq!(err_smuggle.error.name, "invalid_http_request");

    // Duplicate Authorization header -> 400 on chain routes too (parser-level guard).
    let dup_auth = b"GET /v1/chain/get_info HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer a\r\nAuthorization: Bearer b\r\n\r\n";
    let raw_dup = raw_http_exchange(addr, dup_auth).await;
    let (st_dup, _, body_dup) = parse_raw_http_response(&raw_dup);
    assert_eq!(st_dup, 400);
    let err_dup: SpringErrorResponse = serde_json::from_str(body_dup).unwrap();
    assert_eq!(err_dup.error.code, 3_200_006);

    // CORS OPTIONS preflight -> 204 No Content with exact CORS headers on chain & node routes.
    for opt_path in ["/v1/chain/get_info", "/v1/node/get_supported_apis"] {
        let raw_opt = raw_http_exchange(
            addr,
            format!("OPTIONS {opt_path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await;
        let (st_opt, hdr_opt, body_opt) = parse_raw_http_response(&raw_opt);
        assert_eq!(st_opt, 204, "OPTIONS {opt_path}");
        assert!(body_opt.is_empty());
        assert!(hdr_opt.contains("Access-Control-Allow-Origin: https://app.example"));
        assert!(hdr_opt.contains("Access-Control-Allow-Methods: GET, POST, OPTIONS"));
        assert!(
            hdr_opt.contains("Access-Control-Allow-Headers: Content-Type, Accept, Authorization")
        );
    }

    handle.wait_stopped().await.unwrap();

    // Header count cap (> 128 headers -> 431) and server-side `max_table_rows_limit` clamping.
    let clamp_svc = Arc::new(GateChainService::new());
    let mut clamp_cfg = HttpApiConfig::new(loopback_ephemeral());
    clamp_cfg.max_table_rows_limit = 7;
    let clamp_handle = HttpApiServer::bind(
        clamp_cfg,
        Arc::clone(&clamp_svc) as Arc<dyn ChainApiService>,
    )
    .await
    .unwrap();
    let clamp_addr = clamp_handle.local_addr();
    let clamp_resp = client
        .post(format!("http://{clamp_addr}/v1/chain/get_table_rows"))
        .json(&json!({
            "code": "eosio.token",
            "scope": "alice",
            "table": "accounts",
            "limit": 500
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(clamp_resp.status().as_u16(), 200);
    assert_eq!(clamp_svc.last_table_rows_limit.load(Ordering::SeqCst), 7);

    let mut too_many_headers =
        String::from("GET /v1/chain/get_info HTTP/1.1\r\nHost: localhost\r\n");
    for i in 0..130 {
        too_many_headers.push_str(&format!("X-H{i}: 1\r\n"));
    }
    too_many_headers.push_str("\r\n");
    let raw_hdr_cnt = raw_http_exchange(clamp_addr, too_many_headers.as_bytes()).await;
    let (st_hdr_cnt, _, body_hdr_cnt) = parse_raw_http_response(&raw_hdr_cnt);
    assert_eq!(st_hdr_cnt, 431);
    let err_hdr_cnt: SpringErrorResponse = serde_json::from_str(body_hdr_cnt).unwrap();
    assert_eq!(err_hdr_cnt.error.code, 3_200_006);
    clamp_handle.wait_stopped().await.unwrap();

    // B. Concurrency ceiling (`max_concurrent_requests = 2`) + request timeout (`408`) +
    //    `RequestContext` cancel propagation.
    let slow_svc = Arc::new(GateChainService::new().with_info_delay(Duration::from_millis(500)));
    let mut slow_cfg = HttpApiConfig::new(loopback_ephemeral());
    slow_cfg.max_concurrent_requests = 2;
    slow_cfg.request_timeout = Duration::from_millis(100);
    let slow_handle =
        HttpApiServer::bind(slow_cfg, Arc::clone(&slow_svc) as Arc<dyn ChainApiService>)
            .await
            .unwrap();
    let slow_base = format!("http://{}", slow_handle.local_addr());

    let mut tasks = Vec::new();
    for _ in 0..6 {
        let c = client.clone();
        let url = format!("{slow_base}/v1/chain/get_info");
        tasks.push(tokio::spawn(async move {
            let resp = c.get(url).send().await.unwrap();
            let status = resp.status().as_u16();
            let err: SpringErrorResponse = resp.json().await.unwrap();
            (status, err)
        }));
    }
    for t in tasks {
        let (status, err) = t.await.unwrap();
        assert_eq!(status, 408);
        assert_eq!(err.code, 408);
        assert_eq!(err.message, "Request Timeout");
        assert_eq!(err.error.code, 3_080_006);
        assert_eq!(err.error.name, "deadline_exception");
        assert_eq!(err.error.what, "Transaction took too long");
    }

    // Wait for in-flight blocking workers to observe `RequestContext.cancel` and unwind before
    // asserting cancellation visibility and confirming zero leaked permits.
    let drain_deadline = Instant::now() + Duration::from_secs(3);
    while slow_handle.in_flight_requests() > 0 && Instant::now() < drain_deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(slow_handle.in_flight_requests(), 0);
    let peak = slow_svc.peak_active_calls.load(Ordering::SeqCst);
    assert!(
        (1..=2).contains(&peak),
        "concurrency ceiling violated or no worker entered handler: peak={peak}"
    );
    assert!(
        slow_svc.observed_cancel_flag.load(Ordering::SeqCst),
        "timed-out request must flip RequestContext.cancel on worker thread"
    );
    slow_handle.wait_stopped().await.unwrap();
}

#[tokio::test]
async fn gate_middleware_read_mode_enforcement_and_auth_parity() {
    let client = Client::new();

    // 1. `read_only_trx_enabled = false`: route stays listed, body validation runs first (400),
    //    valid transaction object fails with 500 `3100008` `unsupported_feature` and exact
    //    `READ_ONLY_DISABLED_MESSAGE`, never reaching `ChainApiService::push_transaction`.
    let svc_ro_off = Arc::new(GateChainService::new());
    let mut cfg_ro_off = HttpApiConfig::new(loopback_ephemeral());
    cfg_ro_off.read_only_trx_enabled = false;
    let h_ro_off = HttpApiServer::bind(
        cfg_ro_off,
        Arc::clone(&svc_ro_off) as Arc<dyn ChainApiService>,
    )
    .await
    .unwrap();
    let base_ro_off = format!("http://{}", h_ro_off.local_addr());

    let empty_ro = client
        .post(format!("{base_ro_off}/v1/chain/send_read_only_transaction"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(empty_ro.status().as_u16(), 400);
    let empty_ro_err: SpringErrorResponse = empty_ro.json().await.unwrap();
    assert_eq!(empty_ro_err.error.code, 3_200_006);

    let denied_ro = client
        .post(format!("{base_ro_off}/v1/chain/send_read_only_transaction"))
        .json(&sample_read_only_trx_json())
        .send()
        .await
        .unwrap();
    assert_eq!(denied_ro.status().as_u16(), 500);
    let denied_ro_err: SpringErrorResponse = denied_ro.json().await.unwrap();
    assert_eq!(denied_ro_err.code, 500);
    assert_eq!(denied_ro_err.message, "Internal Service Error");
    assert_eq!(denied_ro_err.error.code, 3_100_008);
    assert_eq!(denied_ro_err.error.name, "unsupported_feature");
    assert_eq!(
        denied_ro_err.error.details[0].message,
        READ_ONLY_DISABLED_MESSAGE
    );
    assert_eq!(svc_ro_off.push_calls.load(Ordering::SeqCst), 0);
    h_ro_off.wait_stopped().await.unwrap();

    // 2. Read-only node policy rejecting write endpoints while reads + send_read_only_transaction work.
    let svc_ro_node = Arc::new(GateChainService::new().with_read_only_reject_writes(true));
    let h_ro_node = HttpApiServer::bind(
        HttpApiConfig::new(loopback_ephemeral()),
        Arc::clone(&svc_ro_node) as Arc<dyn ChainApiService>,
    )
    .await
    .unwrap();
    let base_ro_node = format!("http://{}", h_ro_node.local_addr());

    let packed_json = sample_packed_trx_json();
    for write_route in ["/v1/chain/push_transaction", "/v1/chain/send_transaction"] {
        let resp = client
            .post(format!("{base_ro_node}{write_route}"))
            .json(&packed_json)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 500, "{write_route}");
        let err: SpringErrorResponse = resp.json().await.unwrap();
        assert_eq!(err.error.code, 3_100_008);
        assert_eq!(err.error.name, "unsupported_feature");
    }
    let st2_denied = client
        .post(format!("{base_ro_node}/v1/chain/send_transaction2"))
        .json(&json!({ "retry_trx": false, "transaction": packed_json }))
        .send()
        .await
        .unwrap();
    assert_eq!(st2_denied.status().as_u16(), 500);
    let st2_err: SpringErrorResponse = st2_denied.json().await.unwrap();
    assert_eq!(st2_err.error.code, 3_100_008);

    // Read endpoints & read-only transaction remain operational.
    let ro_ok = client
        .post(format!(
            "{base_ro_node}/v1/chain/send_read_only_transaction"
        ))
        .json(&sample_read_only_trx_json())
        .send()
        .await
        .unwrap();
    assert_eq!(ro_ok.status().as_u16(), 200);
    assert!(svc_ro_node.last_push_read_only.load(Ordering::SeqCst));
    let info_ok = client
        .get(format!("{base_ro_node}/v1/chain/get_info"))
        .send()
        .await
        .unwrap();
    assert_eq!(info_ok.status().as_u16(), 200);
    h_ro_node.wait_stopped().await.unwrap();

    // 3. `HttpReadMode`, `ReadOnlyTrxOptions`, and `BudgetedBackend` write refusal invariants.
    assert_eq!(HttpReadMode::from_str("head").unwrap(), HttpReadMode::Head);
    assert_eq!(
        HttpReadMode::from_str("irreversible").unwrap(),
        HttpReadMode::Irreversible
    );
    assert!(HttpReadMode::from_str("speculative").is_err());

    let non_prod_ro = ReadOnlyTrxOptions::default().resolve(true, false).unwrap();
    assert!(non_prod_ro.enabled());
    assert_eq!(non_prod_ro.threads, 3);
    let prod_default_ro = ReadOnlyTrxOptions::default().resolve(true, true).unwrap();
    assert!(!prod_default_ro.enabled());
    assert_eq!(prod_default_ro.threads, 0);
    assert!(
        ReadOnlyTrxOptions {
            threads: Some(1),
            ..Default::default()
        }
        .resolve(true, true)
        .is_err()
    );

    let budgeted = BudgetedBackend::new(Arc::new(MemBackend::new()), None, None, None);
    let write_err = budgeted
        .apply_batch(
            &[StorageWriteOp::Put {
                slot: StorageSlot::KeyValue,
                key: b"k".to_vec(),
                value: b"v".to_vec(),
            }],
            None,
        )
        .expect_err("read-only BudgetedBackend must reject writes");
    assert!(matches!(write_err, StateError::Backend(_)));

    // 4. Bearer token authentication parity: pins HTTP 401/403/200/201 Bearer auth enforcement
    //    and secret redaction on `/v1/producer/*` and `/v1/ha/*` (constant-time token comparison
    //    is covered by the `constant_time_token_eq` unit tests in `http_api.rs`), while
    //    `/v1/chain/*` and `/v1/node/get_supported_apis` stay open without a token.
    let secret = "spring-gate-bearer-secret-token";
    let svc_auth = Arc::new(GateChainService::new());
    let mut cfg_auth = HttpApiConfig::new(loopback_ephemeral());
    cfg_auth.enable_producer_api = true;
    cfg_auth.enable_admin_snapshot_api = true;
    cfg_auth.producer_api_token = Some(secret.to_owned());

    // Debug formatting redacts token.
    let dbg = format!("{cfg_auth:?}");
    assert!(!dbg.contains(secret));
    assert!(dbg.contains("<redacted>"));

    let h_auth = HttpApiServer::bind(cfg_auth, svc_auth).await.unwrap();
    let base_auth = format!("http://{}", h_auth.local_addr());

    for privileged_path in ["/v1/producer/paused", "/v1/ha/status"] {
        // Missing Authorization -> 401 UnAuthorized (3090003)
        let r_missing = client
            .get(format!("{base_auth}{privileged_path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(r_missing.status().as_u16(), 401);
        let t_missing = r_missing.text().await.unwrap();
        let e_missing: SpringErrorResponse = serde_json::from_str(&t_missing).unwrap();
        assert_eq!(e_missing.code, 401);
        assert_eq!(e_missing.message, "UnAuthorized");
        assert_eq!(e_missing.error.code, 3_090_003);
        assert_eq!(e_missing.error.name, "unsatisfied_authorization");
        assert_no_internal_leaks(&t_missing, &e_missing, &[secret]);

        // Wrong scheme -> 401
        let r_scheme = client
            .get(format!("{base_auth}{privileged_path}"))
            .header("Authorization", "Basic dXNlcjpwYXNz")
            .send()
            .await
            .unwrap();
        assert_eq!(r_scheme.status().as_u16(), 401);

        // Wrong Bearer token -> 403 Forbidden (3110000)
        let r_wrong = client
            .get(format!("{base_auth}{privileged_path}"))
            .header("Authorization", "Bearer wrong-token")
            .send()
            .await
            .unwrap();
        assert_eq!(r_wrong.status().as_u16(), 403);
        let t_wrong = r_wrong.text().await.unwrap();
        let e_wrong: SpringErrorResponse = serde_json::from_str(&t_wrong).unwrap();
        assert_eq!(e_wrong.code, 403);
        assert_eq!(e_wrong.error.code, 3_110_000);
        assert_eq!(e_wrong.error.name, "plugin_exception");
        assert_no_internal_leaks(&t_wrong, &e_wrong, &[secret, "wrong-token"]);

        // Matching Bearer token (case-insensitive scheme) -> 200 OK
        let r_ok = client
            .get(format!("{base_auth}{privileged_path}"))
            .header("Authorization", format!("bearer {secret}"))
            .send()
            .await
            .unwrap();
        assert_eq!(r_ok.status().as_u16(), 200, "{privileged_path}");
    }

    // Snapshot route also requires Bearer token when configured.
    let snap_unauth = client
        .post(format!("{base_auth}/v1/producer/create_snapshot"))
        .send()
        .await
        .unwrap();
    assert_eq!(snap_unauth.status().as_u16(), 401);
    let snap_auth = client
        .post(format!("{base_auth}/v1/producer/create_snapshot"))
        .header("Authorization", format!("Bearer {secret}"))
        .send()
        .await
        .unwrap();
    assert_eq!(snap_auth.status().as_u16(), 201);

    // Public chain & node routes remain open without Bearer auth.
    for open_path in ["/v1/chain/get_info", "/v1/node/get_supported_apis"] {
        let resp = client
            .get(format!("{base_auth}{open_path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200, "{open_path} must stay open");
    }

    h_auth.wait_stopped().await.unwrap();
}
