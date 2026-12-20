//! Real loopback `HttpApiServer` integration tests verifying canonical `AntelopeIO/spring`
//! `libraries/chain/include/eosio/chain/exceptions.hpp` JSON error envelopes and numeric codes
//! (`3010000`..`3200006`) for WharfKit, Cleos, Anchor, and ecosystem RPC clients.
//!
//! Two complementary proof layers:
//! 1. **Full Spring Error Matrix (`spring_rpc_error_codes_comprehensive_loopback_matrix`):**
//!    Exercises every required Spring exception code over real loopback TCP HTTP/1.1 — unknown
//!    block (`3100002`), unknown account (`3060002`), invalid JSON (`3010000`), invalid name
//!    (`3010001`), invalid public key (`3010002`), invalid block ID (`3010008`), invalid packed
//!    tx (`3010010`), invalid symbol (`3010014`), invalid table query (`3060003`), expired tx
//!    (`3040005`), expiration too far (`3040006`), invalid TaPoS (`3040007`), duplicate tx
//!    (`3040008` / `409`), `eosio_assert` (`3050003`), `eosio_assert_code` (`3050004`),
//!    `abort_called` (`3050008`), unauthorized RAM increase (`3050010`), WASM trap/validation
//!    (`3070000`), RAM exceeded (`3080001`), TX NET exceeded (`3080002`), TX CPU exceeded
//!    (`3080004`), deadline exceeded (`3080006`), missing authority (`3090003`),
//!    duplicate/irrelevant sig & auth (`3090001`/`3090002`/`3090005`), action validation fallback
//!    (`3050000`), disabled admin/producer endpoints (`403` / `3110000`), unknown route
//!    (`404` / `3200006`), wrong method (`405` / `3200006`), and oversized payload (`413` / `3200006`).
//!    Also verifies anti-spoofing: a contract asserting `"duplicate transaction"` or
//!    `"missing authority of eosio"` MUST remain `3050003` (`eosio_assert_message_exception`).
//! 2. **Real `SavannaChainController` End-to-End WASM & Consensus Proof
//!    (`real_savanna_controller_end_to_end_spring_error_codes`):**
//!    Deploys a real WebAssembly contract (`asserttest`) onto a live in-memory
//!    `SavannaChainController` served over loopback `HttpApiServer`, proving real WASM
//!    `eosio_assert` (`3050003`), `eosio_assert_code` (`3050004`), `require_auth` (`3090003`),
//!    `unreachable` trap (`3070000`), anti-spoof assertion (`3050003`), real expired tx
//!    (`3040005`), real invalid TaPoS (`3040007`), real duplicate tx (`3040008`), real
//!    unsatisfied signature (`3090003`), unknown block (`3100002`), and unknown account (`3060002`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, AccountQueryInfo, Asset, Authority, ChainController, ChainError,
    ChainInfoSnapshot, ChainPermissionRow, CurrencyStats, EOSIO_ACCOUNT, ExecutionTier,
    ProducersQueryRequest, ProducersQueryResult, ProtocolFeature, RawCodeAndAbi,
    SavannaChainController, TableRowsRawResult, TableRowsRequest, TransactionTrace,
    put_chain_permission, well_known_name,
};
use antelope_crypto::{PrivateKey, sha256};
use antelope_finality::{
    BlsSecretKey, FinalityCore, FinalizerAuthority, FinalizerPolicy, SavannaBootstrapState,
};
use antelope_node::http_api::{
    ApiError, BlockLookup, ChainApiService, HttpApiConfig, HttpApiServer, SpringErrorResponse,
    format_wire_signature,
};
use antelope_primitives::codec::{FcEncode, FcWriter};
use antelope_primitives::{
    Action, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, ChainSpec,
    Checksum256, CompressionType, FinalityExtension, FinalityLeafNode, ForkExtensions,
    HeaderExtension, IdentitySpec, IncrementalMerkleTree, KeyWeight, Name, NetworkSpec,
    PackedTransaction, PermissionLevel, ProducerAuthority, ProducerAuthoritySchedule,
    ProposerPolicy, QcClaim, SignedBlock, SignedTransaction, TimingSpec, Transaction,
    TransactionHeader, VarUint32, WireBlsPublicKey, WirePublicKey,
};
use antelope_state::types::{
    AccountMetadataRow, AccountRow, ActivatedProtocolFeature, BlockSummaryRow, ChainConfig,
    CodeRow, DynamicGlobalPropertyRow, ElasticLimitParameters, GlobalPropertyRow, ProtocolStateRow,
    Ratio, ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow,
    TransactionRow, UsageAccumulator, WasmConfig as StateWasmConfig,
};
use antelope_state::{ChainState, MemBackend, ReversibleLimits, SINGLETON_KEY, StorageSlot};
use reqwest::Client;
use serde_json::{Value, json};

const PROPER_SVNN_SCHEDULE_VERSION: u32 = 1u32 << 31;

fn n(s: &str) -> Name {
    Name::from_str(s).expect("valid Antelope name")
}

fn loopback_ephemeral() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

/// Expected fields of a Spring `http_plugin::error_results` JSON error response.
struct ExpectedSpringError<'a> {
    http_code: u16,
    http_msg: &'a str,
    fc_code: i64,
    name: &'a str,
    what: &'a str,
    method: &'a str,
    detail_substr: &'a str,
}

/// Strictly validates the full Spring `http_plugin::error_results` JSON envelope against
/// expected HTTP status, HTTP message phrase, FC numeric code, symbolic name, `what`,
/// `"antelope_node"` file tag, `line_number == 0`, endpoint `method`, and detail substring.
fn assert_spring_error(status: u16, body: &SpringErrorResponse, exp: ExpectedSpringError<'_>) {
    assert_eq!(
        status, exp.http_code,
        "HTTP status mismatch for {}: body={body:?}",
        exp.name
    );
    assert_eq!(
        body.code, exp.http_code,
        "envelope.code mismatch for {}: body={body:?}",
        exp.name
    );
    assert_eq!(
        body.message, exp.http_msg,
        "envelope.message mismatch for {}: body={body:?}",
        exp.name
    );
    assert_eq!(
        body.error.code, exp.fc_code,
        "error.code mismatch for {}: body={body:?}",
        exp.name
    );
    assert_eq!(
        body.error.name, exp.name,
        "error.name mismatch for {}: body={body:?}",
        exp.name
    );
    assert_eq!(
        body.error.what, exp.what,
        "error.what mismatch for {}: body={body:?}",
        exp.name
    );
    assert!(
        !body.error.details.is_empty(),
        "error.details must be non-empty for {}: body={body:?}",
        exp.name
    );
    let detail = &body.error.details[0];
    assert_eq!(
        detail.file, "antelope_node",
        "detail.file must be 'antelope_node' for {}: body={body:?}",
        exp.name
    );
    assert_eq!(
        detail.line_number, 0,
        "detail.line_number mismatch for {}: body={body:?}",
        exp.name
    );
    assert_eq!(
        detail.method, exp.method,
        "detail.method mismatch for {}: body={body:?}",
        exp.name
    );
    assert!(
        detail
            .message
            .to_ascii_lowercase()
            .contains(&exp.detail_substr.to_ascii_lowercase()),
        "detail.message '{}' missing expected substring '{}'",
        detail.message,
        exp.detail_substr
    );
}

// =============================================================================
// Layer 1: Exhaustive Spring Error Matrix Service + Loopback HTTP Proof
// =============================================================================

struct FaultInjectingService {
    timing: TimingSpec,
    next_push_error: Mutex<Option<ChainError>>,
    delay_get_info: Option<Duration>,
}

impl FaultInjectingService {
    fn new() -> Self {
        Self {
            timing: TimingSpec::ANTELOPE_500MS,
            next_push_error: Mutex::new(None),
            delay_get_info: None,
        }
    }

    fn set_next_push_chain_error(&self, err: ChainError) {
        *self.next_push_error.lock().unwrap() = Some(err);
    }
}

impl ChainApiService for FaultInjectingService {
    fn timing_spec(&self) -> TimingSpec {
        self.timing
    }

    fn get_info(&self) -> Result<ChainInfoSnapshot, ApiError> {
        if let Some(d) = self.delay_get_info {
            std::thread::sleep(d);
        }
        Ok(ChainInfoSnapshot {
            chain_id: Checksum256::from_bytes([0x11; 32]),
            head_block_num: 100,
            head_block_id: Checksum256::from_bytes([0x22; 32]),
            head_block_slot: BlockSlot::new(100),
            head_block_time_us: self
                .timing
                .slot_to_timestamp_us(BlockSlot::new(100))
                .unwrap(),
            head_block_producer: n("proda"),
            last_irreversible_block_num: 98,
            last_irreversible_block_id: Checksum256::from_bytes([0x33; 32]),
            last_irreversible_block_time_us: None,
            fork_db_head_block_num: 100,
            fork_db_head_block_id: Checksum256::from_bytes([0x22; 32]),
            earliest_available_block_num: 1,
            virtual_block_cpu_limit: 200_000,
            virtual_block_net_limit: 1_048_576,
            block_cpu_limit: 200_000,
            block_net_limit: 1_048_576,
            total_cpu_weight: 1_000,
            total_net_weight: 1_000,
        })
    }

    fn get_signed_block(&self, lookup: BlockLookup) -> Result<SignedBlock, ApiError> {
        Err(ApiError::UnknownBlock(format!(
            "block {lookup:?} not found"
        )))
    }

    fn get_account(&self, account: Name) -> Result<AccountQueryInfo, ApiError> {
        Err(ApiError::UnknownAccount(format!(
            "unknown key ({account}): account not found"
        )))
    }

    fn get_abi_bytes(&self, account: Name) -> Result<Vec<u8>, ApiError> {
        Err(ApiError::UnknownAccount(format!(
            "unknown account '{account}'"
        )))
    }

    fn get_code_hash(&self, account: Name) -> Result<Checksum256, ApiError> {
        Err(ApiError::UnknownAccount(format!(
            "unknown account '{account}'"
        )))
    }

    fn get_raw_code_and_abi(&self, account: Name) -> Result<RawCodeAndAbi, ApiError> {
        Err(ApiError::UnknownAccount(format!(
            "unknown account '{account}'"
        )))
    }

    fn get_table_rows_raw(&self, _req: &TableRowsRequest) -> Result<TableRowsRawResult, ApiError> {
        Err(ApiError::from(ChainError::Spec(
            "unsupported table name for secondary index query".into(),
        )))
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
        Ok(ProducersQueryResult {
            rows: Vec::new(),
            more: None,
            global_row_bytes: None,
        })
    }

    fn get_required_keys(
        &self,
        _trx: &Transaction,
        _available_keys: &[WirePublicKey],
    ) -> Result<Vec<WirePublicKey>, ApiError> {
        Err(ApiError::from(ChainError::ValidationFailed {
            block_num: 100,
            reason: "available_keys cannot satisfy required authorization alice@active".into(),
        }))
    }

    fn push_transaction(
        &self,
        _packed_trx: &PackedTransaction,
        _read_only: bool,
    ) -> Result<TransactionTrace, ApiError> {
        let err = self
            .next_push_error
            .lock()
            .unwrap()
            .take()
            .unwrap_or_else(|| ChainError::ValidationFailed {
                block_num: 101,
                reason: "generic action validation error".into(),
            });
        Err(ApiError::from(err))
    }
}

fn minimal_packed_push_body() -> Value {
    let trx = Transaction {
        header: TransactionHeader {
            expiration: 1_750_000_000,
            ref_block_num: 1,
            ref_block_prefix: 42,
            max_net_usage_words: VarUint32(0),
            max_cpu_usage_ms: 0,
            delay_sec: VarUint32(0),
        },
        context_free_actions: Vec::new(),
        actions: vec![Action {
            account: n("eosio"),
            name: n("noop"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: Vec::new(),
        }],
        transaction_extensions: Vec::new(),
    };
    json!({
        "signatures": [],
        "compression": "none",
        "packed_context_free_data": "",
        "packed_trx": hex::encode(trx.to_fc_bytes().unwrap()),
    })
}

#[tokio::test]
async fn spring_rpc_error_codes_comprehensive_loopback_matrix() {
    let svc = Arc::new(FaultInjectingService::new());
    let mut cfg = HttpApiConfig::new(loopback_ephemeral());
    cfg.max_body_bytes = 512;
    cfg.request_timeout = Duration::from_secs(5);
    let handle = HttpApiServer::bind(cfg, Arc::clone(&svc) as Arc<dyn ChainApiService>)
        .await
        .expect("bind loopback HttpApiServer");
    let base = format!("http://{}", handle.local_addr());
    let client = Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // 1. Unknown block (`3100002`, HTTP `400`) across get_block / get_block_info / get_block_header_state.
    for (route, payload) in [
        ("/v1/chain/get_block", json!({ "block_num_or_id": 999_999 })),
        ("/v1/chain/get_block_info", json!({ "block_num": 999_999 })),
        (
            "/v1/chain/get_block_header_state",
            json!({ "block_num_or_id": 999_999 }),
        ),
    ] {
        let resp = client
            .post(format!("{base}{route}"))
            .json(&payload)
            .send()
            .await
            .unwrap();
        let status = resp.status().as_u16();
        let body: SpringErrorResponse = resp.json().await.unwrap();
        assert_spring_error(
            status,
            &body,
            ExpectedSpringError {
                http_code: 400,
                http_msg: "Bad Request",
                fc_code: 3_100_002,
                name: "unknown_block_exception",
                what: "Unknown block",
                method: route,
                detail_substr: "not found",
            },
        );
    }

    // 2. Unknown account (`3060002`, HTTP `400`) across get_account / get_abi / get_raw_abi /
    //    get_code_hash / get_raw_code_and_abi.
    for route in [
        "/v1/chain/get_account",
        "/v1/chain/get_abi",
        "/v1/chain/get_raw_abi",
        "/v1/chain/get_code_hash",
        "/v1/chain/get_raw_code_and_abi",
    ] {
        let resp = client
            .post(format!("{base}{route}"))
            .json(&json!({ "account_name": "ghostacct" }))
            .send()
            .await
            .unwrap();
        let status = resp.status().as_u16();
        let body: SpringErrorResponse = resp.json().await.unwrap();
        assert_spring_error(
            status,
            &body,
            ExpectedSpringError {
                http_code: 400,
                http_msg: "Bad Request",
                fc_code: 3_060_002,
                name: "account_query_exception",
                what: "Account Query Exception",
                method: route,
                detail_substr: "ghostacct",
            },
        );
    }

    // 3. Chain type parse errors (`3010000`..`3010014`, HTTP `400`).
    // 3a. Malformed JSON -> `3010000` (`chain_type_exception`).
    let bad_json = client
        .post(format!("{base}/v1/chain/get_account"))
        .body("{not valid json")
        .send()
        .await
        .unwrap();
    let s = bad_json.status().as_u16();
    let b: SpringErrorResponse = bad_json.json().await.unwrap();
    assert_spring_error(
        s,
        &b,
        ExpectedSpringError {
            http_code: 400,
            http_msg: "Bad Request",
            fc_code: 3_010_000,
            name: "chain_type_exception",
            what: "Chain type exception",
            method: "/v1/chain/get_account",
            detail_substr: "malformed JSON",
        },
    );

    // 3b. Invalid Antelope name -> `3010001` (`name_type_exception`).
    let bad_name = client
        .post(format!("{base}/v1/chain/get_account"))
        .json(&json!({ "account_name": "INVALID_NAME!" }))
        .send()
        .await
        .unwrap();
    let s = bad_name.status().as_u16();
    let b: SpringErrorResponse = bad_name.json().await.unwrap();
    assert_spring_error(
        s,
        &b,
        ExpectedSpringError {
            http_code: 400,
            http_msg: "Bad Request",
            fc_code: 3_010_001,
            name: "name_type_exception",
            what: "Invalid name",
            method: "/v1/chain/get_account",
            detail_substr: "INVALID_NAME!",
        },
    );

    // 3c. Invalid public key -> `3010002` (`public_key_type_exception`).
    let bad_key = client
        .post(format!("{base}/v1/chain/get_required_keys"))
        .json(&json!({
            "transaction": {
                "expiration": "2026-01-01T00:00:00",
                "actions": []
            },
            "available_keys": ["NOT_A_VALID_KEY"]
        }))
        .send()
        .await
        .unwrap();
    let s = bad_key.status().as_u16();
    let b: SpringErrorResponse = bad_key.json().await.unwrap();
    assert_spring_error(
        s,
        &b,
        ExpectedSpringError {
            http_code: 400,
            http_msg: "Bad Request",
            fc_code: 3_010_002,
            name: "public_key_type_exception",
            what: "Invalid public key",
            method: "/v1/chain/get_required_keys",
            detail_substr: "NOT_A_VALID_KEY",
        },
    );

    // 3d. Invalid block_num_or_id -> `3010008` (`block_id_type_exception`).
    let bad_blk = client
        .post(format!("{base}/v1/chain/get_block"))
        .json(&json!({ "block_num_or_id": "not-a-number-or-hex" }))
        .send()
        .await
        .unwrap();
    let s = bad_blk.status().as_u16();
    let b: SpringErrorResponse = bad_blk.json().await.unwrap();
    assert_spring_error(
        s,
        &b,
        ExpectedSpringError {
            http_code: 400,
            http_msg: "Bad Request",
            fc_code: 3_010_008,
            name: "block_id_type_exception",
            what: "Invalid block ID",
            method: "/v1/chain/get_block",
            detail_substr: "not-a-number-or-hex",
        },
    );

    // 3e. Invalid packed_trx hex -> `3010010` (`packed_transaction_type_exception`).
    let bad_trx = client
        .post(format!("{base}/v1/chain/push_transaction"))
        .json(&json!({
            "signatures": [],
            "compression": "none",
            "packed_context_free_data": "",
            "packed_trx": "zzzz_not_hex"
        }))
        .send()
        .await
        .unwrap();
    let s = bad_trx.status().as_u16();
    let b: SpringErrorResponse = bad_trx.json().await.unwrap();
    assert_spring_error(
        s,
        &b,
        ExpectedSpringError {
            http_code: 400,
            http_msg: "Bad Request",
            fc_code: 3_010_010,
            name: "packed_transaction_type_exception",
            what: "Invalid packed transaction",
            method: "/v1/chain/push_transaction",
            detail_substr: "packed_trx",
        },
    );

    // 3f. Invalid token symbol code -> `3010014` (`symbol_type_exception`).
    let bad_sym = client
        .post(format!("{base}/v1/chain/get_currency_stats"))
        .json(&json!({ "code": "eosio.token", "symbol": "TOOLONGSYMBOL" }))
        .send()
        .await
        .unwrap();
    let s = bad_sym.status().as_u16();
    let b: SpringErrorResponse = bad_sym.json().await.unwrap();
    assert_spring_error(
        s,
        &b,
        ExpectedSpringError {
            http_code: 400,
            http_msg: "Bad Request",
            fc_code: 3_010_014,
            name: "symbol_type_exception",
            what: "Invalid symbol",
            method: "/v1/chain/get_currency_stats",
            detail_substr: "TOOLONGSYMBOL",
        },
    );

    // 4. Contract table query exceptions (`3060003`, HTTP `500`).
    for (payload, substr) in [
        (
            json!({
                "code": "eosio.token",
                "scope": "alice",
                "table": "accounts",
                "index_position": "99"
            }),
            "index_position",
        ),
        (
            json!({
                "code": "eosio.token",
                "scope": "alice",
                "table": "accounts",
                "index_position": "2",
                "key_type": "bogus_key_type"
            }),
            "key_type",
        ),
        (
            json!({
                "code": "eosio.token",
                "scope": "alice",
                "table": "accounts",
                "index_position": "2",
                "key_type": "float64",
                "lower_bound": "NaN"
            }),
            "NaN",
        ),
    ] {
        let resp = client
            .post(format!("{base}/v1/chain/get_table_rows"))
            .json(&payload)
            .send()
            .await
            .unwrap();
        let s = resp.status().as_u16();
        let b: SpringErrorResponse = resp.json().await.unwrap();
        assert_spring_error(
            s,
            &b,
            ExpectedSpringError {
                http_code: 500,
                http_msg: "Internal Service Error",
                fc_code: 3_060_003,
                name: "contract_table_query_exception",
                what: "Contract Table Query Exception",
                method: "/v1/chain/get_table_rows",
                detail_substr: substr,
            },
        );
    }

    // 5. Full `push_transaction` `ChainError::ValidationFailed` -> Spring exception code matrix.
    let push_body = minimal_packed_push_body();
    let push_cases: &[(&str, u16, &str, i64, &str, &str, &str)] = &[
        (
            "transaction expired: expiration_us=100 < pending_block_time_us=200",
            500,
            "Internal Service Error",
            3_040_005,
            "expired_tx_exception",
            "Expired Transaction",
            "transaction expired",
        ),
        (
            "transaction expiration too far in future: expiration_us=999999 > max=500",
            500,
            "Internal Service Error",
            3_040_006,
            "tx_exp_too_far_exception",
            "Transaction Expiration Too Far",
            "expiration too far",
        ),
        (
            "TaPoS mismatch for ref_block_num=1 prefix=42 against summary block_id=00",
            500,
            "Internal Service Error",
            3_040_007,
            "invalid_ref_block_exception",
            "Invalid Reference Block",
            "tapos mismatch",
        ),
        (
            "duplicate transaction 0123456789abcdef",
            409,
            "Conflict",
            3_040_008,
            "tx_duplicate",
            "Duplicate transaction",
            "duplicate transaction",
        ),
        (
            "WASM trap on eosio.token <= eosio.token::transfer: HostAbort { message: \"assertion failure with message: overdrawn balance\" }",
            500,
            "Internal Service Error",
            3_050_003,
            "eosio_assert_message_exception",
            "eosio_assert_message assertion failure",
            "overdrawn balance",
        ),
        (
            "WASM trap on eosio.token <= eosio.token::transfer: HostAbort { message: \"assertion failure with error code: 9001\" }",
            500,
            "Internal Service Error",
            3_050_004,
            "eosio_assert_code_exception",
            "eosio_assert_code assertion failure",
            "9001",
        ),
        (
            "WASM trap on asserttest <= asserttest::boom: HostAbort { message: \"abort() called\" }",
            500,
            "Internal Service Error",
            3_050_008,
            "abort_called",
            "Abort Called",
            "abort() called",
        ),
        (
            "unprivileged contract asserttest cannot increase RAM of unauthorized account bob",
            500,
            "Internal Service Error",
            3_050_010,
            "unauthorized_ram_usage_increase",
            "Action attempts to increase RAM usage of account without authorization",
            "cannot increase ram",
        ),
        (
            "WASM trap on asserttest <= asserttest::boom: Unreachable",
            500,
            "Internal Service Error",
            3_070_000,
            "wasm_exception",
            "WASM Exception",
            "unreachable",
        ),
        (
            "WASM frontend validation/rewrite failed for deadbeef: invalid opcode",
            500,
            "Internal Service Error",
            3_070_000,
            "wasm_exception",
            "WASM Exception",
            "wasm frontend",
        ),
        (
            "account alice has insufficient RAM: usage=8192 > limit=4096",
            500,
            "Internal Service Error",
            3_080_001,
            "ram_usage_exceeded",
            "Account using more than allotted RAM usage",
            "insufficient ram",
        ),
        (
            "transaction net usage (1024 bytes) exceeds objective limit (512 bytes)",
            500,
            "Internal Service Error",
            3_080_002,
            "tx_net_usage_exceeded",
            "Transaction exceeded the current network usage limit imposed on the transaction",
            "net usage",
        ),
        (
            "billed CPU time (50000 us) exceeds objective limit (10000 us)",
            500,
            "Internal Service Error",
            3_080_004,
            "tx_cpu_usage_exceeded",
            "Transaction exceeded the current CPU usage limit imposed on the transaction",
            "billed cpu time",
        ),
        (
            "transaction 0123456789abcdef exceeds remaining block CPU budget (5000us > 1000us)",
            500,
            "Internal Service Error",
            3_080_004,
            "tx_cpu_usage_exceeded",
            "Transaction exceeded the current CPU usage limit imposed on the transaction",
            "exceeds remaining block cpu budget",
        ),
        (
            "WASM trap on asserttest <= asserttest::spin: DeadlineExceeded",
            500,
            "Internal Service Error",
            3_080_006,
            "deadline_exception",
            "Transaction took too long",
            "deadlineexceeded",
        ),
        (
            "duplicate transaction signature key at index 1",
            500,
            "Internal Service Error",
            3_090_001,
            "tx_duplicate_sig",
            "Duplicate signature included",
            "duplicate transaction signature",
        ),
        (
            "transaction bears 1 irrelevant unused signature(s)",
            500,
            "Internal Service Error",
            3_090_002,
            "tx_irrelevant_sig",
            "Irrelevant signature included",
            "irrelevant unused signature",
        ),
        (
            "unsatisfied authorization alice@active",
            500,
            "Internal Service Error",
            3_090_003,
            "unsatisfied_authorization",
            "Provided keys, permissions, and delays do not satisfy declared authorizations",
            "alice@active",
        ),
        (
            "WASM trap on asserttest <= asserttest::needbob: HostAbort { message: \"missing authority of bob\" }",
            500,
            "Internal Service Error",
            3_090_003,
            "unsatisfied_authorization",
            "Provided keys, permissions, and delays do not satisfy declared authorizations",
            "missing authority of bob",
        ),
        (
            "action eosio::noop declares irrelevant authority bob@owner; minimum authority is bob@active",
            500,
            "Internal Service Error",
            3_090_005,
            "irrelevant_auth_exception",
            "Irrelevant authority included",
            "irrelevant authority",
        ),
        (
            "read-only action 'transfer' cannot have authorizations",
            500,
            "Internal Service Error",
            3_050_000,
            "action_validate_exception",
            "Action validate exception",
            "read-only action",
        ),
        // Anti-spoofing proofs: contract assertions containing outer-error keywords MUST NOT spoof!
        (
            "WASM trap on asserttest <= asserttest::spoof: HostAbort { message: \"assertion failure with message: duplicate transaction\" }",
            500,
            "Internal Service Error",
            3_050_003,
            "eosio_assert_message_exception",
            "eosio_assert_message assertion failure",
            "duplicate transaction",
        ),
        (
            "WASM trap on asserttest <= asserttest::spoof: HostAbort { message: \"assertion failure with message: missing authority of eosio\" }",
            500,
            "Internal Service Error",
            3_050_003,
            "eosio_assert_message_exception",
            "eosio_assert_message assertion failure",
            "missing authority of eosio",
        ),
        (
            "WASM trap on asserttest <= asserttest::spoof: HostAbort { message: \"assertion failure with message: transaction expired\" }",
            500,
            "Internal Service Error",
            3_050_003,
            "eosio_assert_message_exception",
            "eosio_assert_message assertion failure",
            "transaction expired",
        ),
    ];

    for &(reason, exp_http, exp_msg, exp_code, exp_name, exp_what, exp_substr) in push_cases {
        svc.set_next_push_chain_error(ChainError::ValidationFailed {
            block_num: 101,
            reason: reason.to_owned(),
        });
        let resp = client
            .post(format!("{base}/v1/chain/push_transaction"))
            .json(&push_body)
            .send()
            .await
            .unwrap();
        let s = resp.status().as_u16();
        let b: SpringErrorResponse = resp.json().await.unwrap();
        assert_spring_error(
            s,
            &b,
            ExpectedSpringError {
                http_code: exp_http,
                http_msg: exp_msg,
                fc_code: exp_code,
                name: exp_name,
                what: exp_what,
                method: "/v1/chain/push_transaction",
                detail_substr: exp_substr,
            },
        );
    }

    // 6. Disabled producer & admin snapshot endpoints -> HTTP `403`, `3110000` (`plugin_exception`).
    for route in [
        "/v1/producer/create_snapshot",
        "/v1/producer/pause",
        "/v1/producer/resume",
        "/v1/producer/paused",
        "/v1/producer/get_runtime_options",
        "/v1/producer/update_runtime_options",
        "/v1/producer/schedule_protocol_feature_activations",
    ] {
        let resp = client
            .post(format!("{base}{route}"))
            .body("{}")
            .send()
            .await
            .unwrap();
        let s = resp.status().as_u16();
        let b: SpringErrorResponse = resp.json().await.unwrap();
        assert_spring_error(
            s,
            &b,
            ExpectedSpringError {
                http_code: 403,
                http_msg: "Forbidden",
                fc_code: 3_110_000,
                name: "plugin_exception",
                what: "Plugin exception",
                method: route,
                detail_substr: "disabled",
            },
        );
    }

    // 7. Unknown route (`404`), wrong method (`405`), oversized body (`413`) -> `3200006` (`invalid_http_request`).
    let nf = client
        .post(format!("{base}/v1/chain/no_such_route"))
        .body("{}")
        .send()
        .await
        .unwrap();
    let s = nf.status().as_u16();
    let b: SpringErrorResponse = nf.json().await.unwrap();
    assert_spring_error(
        s,
        &b,
        ExpectedSpringError {
            http_code: 404,
            http_msg: "Not Found",
            fc_code: 3_200_006,
            name: "invalid_http_request",
            what: "invalid http request",
            method: "/v1/chain/no_such_route",
            detail_substr: "unknown API route",
        },
    );

    let bad_method = client
        .get(format!("{base}/v1/chain/get_account"))
        .send()
        .await
        .unwrap();
    let s = bad_method.status().as_u16();
    let b: SpringErrorResponse = bad_method.json().await.unwrap();
    assert_spring_error(
        s,
        &b,
        ExpectedSpringError {
            http_code: 405,
            http_msg: "Method Not Allowed",
            fc_code: 3_200_006,
            name: "invalid_http_request",
            what: "invalid http request",
            method: "/v1/chain/get_account",
            detail_substr: "requires POST",
        },
    );

    let huge = client
        .post(format!("{base}/v1/chain/get_account"))
        .body(vec![b'x'; 2048])
        .send()
        .await
        .unwrap();
    let s = huge.status().as_u16();
    let b: SpringErrorResponse = huge.json().await.unwrap();
    assert_spring_error(
        s,
        &b,
        ExpectedSpringError {
            http_code: 413,
            http_msg: "Payload Too Large",
            fc_code: 3_200_006,
            name: "invalid_http_request",
            what: "invalid http request",
            method: "http_parse",
            detail_substr: "exceeded hard limit",
        },
    );

    handle.wait_stopped().await.unwrap();

    // 8. HTTP request timeout -> HTTP `408`, `3080006` (`deadline_exception`, no collision with `3080004`!).
    let mut slow_svc = FaultInjectingService::new();
    slow_svc.delay_get_info = Some(Duration::from_millis(250));
    let mut slow_cfg = HttpApiConfig::new(loopback_ephemeral());
    slow_cfg.request_timeout = Duration::from_millis(60);
    let slow_handle = HttpApiServer::bind(slow_cfg, Arc::new(slow_svc))
        .await
        .unwrap();
    let slow_resp = client
        .get(format!(
            "http://{}/v1/chain/get_info",
            slow_handle.local_addr()
        ))
        .send()
        .await
        .unwrap();
    let s = slow_resp.status().as_u16();
    let b: SpringErrorResponse = slow_resp.json().await.unwrap();
    assert_spring_error(
        s,
        &b,
        ExpectedSpringError {
            http_code: 408,
            http_msg: "Request Timeout",
            fc_code: 3_080_006,
            name: "deadline_exception",
            what: "Transaction took too long",
            method: "/v1/chain/get_info",
            detail_substr: "exceeded deadline",
        },
    );
    slow_handle.wait_stopped().await.unwrap();
}

// =============================================================================
// Layer 2: Real `SavannaChainController` + Real WASM Contract End-to-End Proof
// =============================================================================

fn push_uleb(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut byte = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn push_sleb_i64(out: &mut Vec<u8>, mut val: i64) {
    loop {
        let byte = (val & 0x7f) as u8;
        val >>= 7;
        let sign_bit = (byte & 0x40) != 0;
        if (val == 0 && !sign_bit) || (val == -1 && sign_bit) {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

fn push_section(wasm: &mut Vec<u8>, id: u8, payload: &[u8]) {
    wasm.push(id);
    push_uleb(wasm, payload.len() as u64);
    wasm.extend_from_slice(payload);
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    push_uleb(out, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}

/// Constructs a minimal, deterministic, valid WebAssembly MVP module exporting
/// `apply(receiver: i64, code: i64, action: i64)` and `memory`:
/// - `failmsg`  -> `env.eosio_assert(0, "insufficient balance")` (`3050003`)
/// - `failcode` -> `env.eosio_assert_code(0, 7777)` (`3050004`)
/// - `needbob`  -> `env.require_auth("bob")` (`3090003`)
/// - `trapwasm` -> `unreachable` (`3070000`)
/// - `spoof`    -> `env.eosio_assert(0, "duplicate transaction")` (`3050003` — MUST NOT spoof `3040008`!)
fn build_asserttest_wasm() -> Vec<u8> {
    let mut wasm = Vec::new();
    wasm.extend_from_slice(b"\0asm\x01\x00\x00\x00");

    // Section 1: Type section (4 signatures)
    let mut types = Vec::new();
    push_uleb(&mut types, 4);
    types.extend_from_slice(&[0x60, 0x02, 0x7f, 0x7f, 0x00]); // 0: (i32, i32) -> ()  eosio_assert
    types.extend_from_slice(&[0x60, 0x02, 0x7f, 0x7e, 0x00]); // 1: (i32, i64) -> ()  eosio_assert_code
    types.extend_from_slice(&[0x60, 0x01, 0x7e, 0x00]); //       2: (i64) -> ()       require_auth
    types.extend_from_slice(&[0x60, 0x03, 0x7e, 0x7e, 0x7e, 0x00]); // 3: (i64, i64, i64) -> () apply
    push_section(&mut wasm, 1, &types);

    // Section 2: Import section (3 host functions)
    let mut imports = Vec::new();
    push_uleb(&mut imports, 3);
    for (name, ty_idx) in [
        ("eosio_assert", 0u64),
        ("eosio_assert_code", 1),
        ("require_auth", 2),
    ] {
        push_str(&mut imports, "env");
        push_str(&mut imports, name);
        imports.push(0x00); // func import
        push_uleb(&mut imports, ty_idx);
    }
    push_section(&mut wasm, 2, &imports);

    // Section 3: Function section (func index 3 -> type 3)
    push_section(&mut wasm, 3, &[0x01, 0x03]);

    // Section 5: Memory section (1 memory, min 1 page)
    push_section(&mut wasm, 5, &[0x01, 0x00, 0x01]);

    // Section 7: Export section (`memory` -> mem 0, `apply` -> func 3)
    let mut exports = Vec::new();
    push_uleb(&mut exports, 2);
    push_str(&mut exports, "memory");
    exports.extend_from_slice(&[0x02, 0x00]);
    push_str(&mut exports, "apply");
    exports.extend_from_slice(&[0x00, 0x03]);
    push_section(&mut wasm, 7, &exports);

    // Section 10: Code section (func 3: apply)
    let mut body = Vec::new();
    body.push(0x00); // 0 local declarations

    // Helper: if (local.get 2 == action_name) { ... }
    let emit_if_action = |out: &mut Vec<u8>, act: &str, emit_then: &dyn Fn(&mut Vec<u8>)| {
        out.extend_from_slice(&[0x20, 0x02]); // local.get 2 (action)
        out.push(0x42); // i64.const
        push_sleb_i64(out, n(act).as_u64() as i64);
        out.push(0x51); // i64.eq
        out.extend_from_slice(&[0x04, 0x40]); // if (void)
        emit_then(out);
        out.push(0x0b); // end
    };

    emit_if_action(&mut body, "failmsg", &|out| {
        out.extend_from_slice(&[0x41, 0x00]); // i32.const 0
        out.extend_from_slice(&[0x41, 16]); // i32.const 16 ("insufficient balance\0")
        out.extend_from_slice(&[0x10, 0x00]); // call 0 (eosio_assert)
    });
    emit_if_action(&mut body, "failcode", &|out| {
        out.extend_from_slice(&[0x41, 0x00]); // i32.const 0
        out.push(0x42); // i64.const 7777
        push_sleb_i64(out, 7777);
        out.extend_from_slice(&[0x10, 0x01]); // call 1 (eosio_assert_code)
    });
    emit_if_action(&mut body, "needbob", &|out| {
        out.push(0x42); // i64.const name("bob")
        push_sleb_i64(out, n("bob").as_u64() as i64);
        out.extend_from_slice(&[0x10, 0x02]); // call 2 (require_auth)
    });
    emit_if_action(&mut body, "trapwasm", &|out| {
        out.push(0x00); // unreachable
    });
    emit_if_action(&mut body, "spoof", &|out| {
        out.extend_from_slice(&[0x41, 0x00]); // i32.const 0
        out.push(0x41); // i32.const 64 ("duplicate transaction\0")
        push_sleb_i64(out, 64);
        out.extend_from_slice(&[0x10, 0x00]); // call 0 (eosio_assert)
    });
    body.push(0x0b); // end apply

    let mut code_sec = Vec::new();
    push_uleb(&mut code_sec, 1);
    push_uleb(&mut code_sec, body.len() as u64);
    code_sec.extend_from_slice(&body);
    push_section(&mut wasm, 10, &code_sec);

    // Section 11: Data section (2 NUL-terminated C strings at offsets 16 and 64)
    let msg1 = b"insufficient balance\0";
    let msg2 = b"duplicate transaction\0";
    let mut data_sec = Vec::new();
    push_uleb(&mut data_sec, 2);
    // Segment 0 @ offset 16
    data_sec.push(0x00);
    data_sec.push(0x41);
    push_sleb_i64(&mut data_sec, 16);
    data_sec.push(0x0b);
    push_uleb(&mut data_sec, msg1.len() as u64);
    data_sec.extend_from_slice(msg1);
    // Segment 1 @ offset 64
    data_sec.push(0x00);
    data_sec.push(0x41);
    push_sleb_i64(&mut data_sec, 64);
    data_sec.push(0x0b);
    push_uleb(&mut data_sec, msg2.len() as u64);
    data_sec.extend_from_slice(msg2);
    push_section(&mut wasm, 11, &data_sec);

    wasm
}

fn deterministic_scalar(tag: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = tag
            .wrapping_mul(23)
            .wrapping_add((i as u8).wrapping_mul(41))
            .wrapping_add(7);
    }
    s[0] &= 0x3F;
    s[31] |= 1;
    s
}

fn single_key_auth(pk: WirePublicKey) -> Authority {
    Authority {
        threshold: 1,
        keys: vec![KeyWeight { key: pk, weight: 1 }],
        accounts: vec![],
        waits: vec![],
    }
}

fn seed_account(
    state: &mut ChainState<MemBackend>,
    name: Name,
    pk: &WirePublicKey,
    privileged: bool,
    wasm_code: Option<&[u8]>,
) {
    state
        .put_account(&AccountRow {
            name: name.as_u64(),
            creation_date: 1000,
            abi: vec![],
        })
        .unwrap();
    let code_hash = if let Some(code) = wasm_code {
        let digest = sha256(code);
        state
            .put_code(&CodeRow {
                code_hash: *digest.as_bytes(),
                code: code.to_vec(),
                code_ref_count: 1,
                first_block_used: 100,
                vm_type: 0,
                vm_version: 0,
            })
            .unwrap();
        *digest.as_bytes()
    } else {
        [0u8; 32]
    };
    state
        .put_account_metadata(&AccountMetadataRow {
            name: name.as_u64(),
            recv_sequence: 0,
            auth_sequence: 0,
            code_sequence: u64::from(wasm_code.is_some()),
            abi_sequence: 0,
            code_hash,
            last_code_update: 0,
            flags: if privileged {
                ACCOUNT_FLAG_PRIVILEGED
            } else {
                0
            },
            vm_type: 0,
            vm_version: 0,
        })
        .unwrap();
    put_chain_permission(
        state,
        &ChainPermissionRow {
            owner: name.as_u64(),
            name: well_known_name("owner").as_u64(),
            parent: 0,
            last_updated: 0,
            last_used: 0,
            auth: single_key_auth(pk.clone()),
        },
    )
    .unwrap();
    state
        .put_permission_usage(name.as_u64(), well_known_name("owner").as_u64(), 0)
        .unwrap();
    put_chain_permission(
        state,
        &ChainPermissionRow {
            owner: name.as_u64(),
            name: well_known_name("active").as_u64(),
            parent: well_known_name("owner").as_u64(),
            last_updated: 0,
            last_used: 0,
            auth: single_key_auth(pk.clone()),
        },
    )
    .unwrap();
    state
        .put_permission_usage(name.as_u64(), well_known_name("active").as_u64(), 0)
        .unwrap();
    state
        .put_resource_limits(&ResourceLimitsRow {
            owner: name.as_u64(),
            net_weight: -1,
            cpu_weight: -1,
            ram_bytes: -1,
        })
        .unwrap();
    state
        .put_resource_usage(&ResourceUsageRow {
            owner: name.as_u64(),
            net_usage: UsageAccumulator {
                last_ordinal: 0,
                value_ex: 0,
                consumed: 0,
            },
            cpu_usage: UsageAccumulator {
                last_ordinal: 0,
                value_ex: 0,
                consumed: 0,
            },
            ram_usage: 0,
        })
        .unwrap();
}

fn encode_v8_savanna_state_bytes(
    bootstrap: &SavannaBootstrapState,
    genesis_block_num: u32,
) -> Vec<u8> {
    let mut bs = FcWriter::new();
    bs.write_u8(0); // bs_l: None
    bs.write_u8(1); // bs: Some
    bootstrap.block_id.fc_encode(&mut bs).unwrap();
    bootstrap.header.fc_encode(&mut bs).unwrap();
    bs.write_u8(1); // activated_protocol_features
    bs.write_varuint32(u32::try_from(bootstrap.activated_protocol_features.len()).unwrap());
    for d in &bootstrap.activated_protocol_features {
        d.fc_encode(&mut bs).unwrap();
    }
    let links = bootstrap.core.links().to_vec();
    bs.write_varuint32(u32::try_from(links.len()).unwrap());
    for l in &links {
        bs.write_raw(&l.source_block_num.to_le_bytes());
        bs.write_raw(&l.target_block_num.to_le_bytes());
        bs.write_u8(u8::from(l.is_strong));
    }
    let refs = bootstrap.core.refs().to_vec();
    bs.write_varuint32(u32::try_from(refs.len()).unwrap());
    for r in &refs {
        r.block_id.fc_encode(&mut bs).unwrap();
        r.timestamp.fc_encode(&mut bs).unwrap();
        r.finality_digest.fc_encode(&mut bs).unwrap();
        bs.write_raw(&r.active_policy_generation.to_le_bytes());
        bs.write_raw(&r.pending_policy_generation.to_le_bytes());
    }
    bootstrap
        .core
        .genesis_timestamp()
        .fc_encode(&mut bs)
        .unwrap();
    bs.write_u8(1); // active_finalizer_policy
    bs.write_raw(&bootstrap.active_finalizer_policy.generation.to_le_bytes());
    bs.write_raw(&bootstrap.active_finalizer_policy.threshold.to_le_bytes());
    bs.write_varuint32(u32::try_from(bootstrap.active_finalizer_policy.finalizers.len()).unwrap());
    for f in &bootstrap.active_finalizer_policy.finalizers {
        bs.write_str(&f.description).unwrap();
        bs.write_raw(&f.weight.to_le_bytes());
        WireBlsPublicKey(*f.public_key.as_bytes())
            .fc_encode(&mut bs)
            .unwrap();
    }
    bs.write_u8(1); // active_proposer_policy
    bootstrap.active_proposer_policy.fc_encode(&mut bs).unwrap();
    bs.write_u8(0);
    bs.write_u8(0);
    bs.write_varuint32(0);
    bs.write_u8(0);
    bs.write_u8(0);
    bs.write_raw(&bootstrap.finalizer_policy_generation.to_le_bytes());
    bootstrap
        .last_pending_finalizer_policy_digest
        .fc_encode(&mut bs)
        .unwrap();
    bootstrap
        .last_pending_finalizer_policy_start_timestamp
        .fc_encode(&mut bs)
        .unwrap();

    let mut tree = IncrementalMerkleTree::default();
    let genesis_leaf = FinalityLeafNode::new(
        genesis_block_num,
        bootstrap.header.timestamp,
        BlockSlot::new(0),
        Checksum256::ZERO,
        Checksum256::ZERO,
    );
    tree.append(genesis_leaf.digest().unwrap());
    let root = tree.root();
    bs.write_u8(1);
    tree.fc_encode(&mut bs).unwrap();
    bs.write_varuint32(1);
    root.fc_encode(&mut bs).unwrap();
    bs.into_bytes()
}

struct RealControllerApiService {
    timing: TimingSpec,
    ctrl: Mutex<SavannaChainController<MemBackend>>,
    compute_hard_deadline_ms: Option<u64>,
}

impl ChainApiService for RealControllerApiService {
    fn timing_spec(&self) -> TimingSpec {
        self.timing
    }

    fn get_info(&self) -> Result<ChainInfoSnapshot, ApiError> {
        let ctrl = self.ctrl.lock().unwrap();
        ctrl.chain_info_snapshot(ctrl.head().block_num)
            .map_err(ApiError::from)
    }

    fn get_signed_block(&self, lookup: BlockLookup) -> Result<SignedBlock, ApiError> {
        Err(ApiError::UnknownBlock(format!(
            "block {lookup:?} not found in block log"
        )))
    }

    fn get_account(&self, account: Name) -> Result<AccountQueryInfo, ApiError> {
        self.ctrl
            .lock()
            .unwrap()
            .get_account_info(account)
            .map_err(ApiError::from)?
            .ok_or_else(|| ApiError::UnknownAccount(account.to_string()))
    }

    fn get_abi_bytes(&self, account: Name) -> Result<Vec<u8>, ApiError> {
        self.ctrl
            .lock()
            .unwrap()
            .get_abi_bytes(account)
            .map_err(ApiError::from)?
            .ok_or_else(|| ApiError::UnknownAccount(account.to_string()))
    }

    fn get_code_hash(&self, account: Name) -> Result<Checksum256, ApiError> {
        self.ctrl
            .lock()
            .unwrap()
            .get_code_hash(account)
            .map_err(ApiError::from)?
            .ok_or_else(|| ApiError::UnknownAccount(account.to_string()))
    }

    fn get_raw_code_and_abi(&self, account: Name) -> Result<RawCodeAndAbi, ApiError> {
        self.ctrl
            .lock()
            .unwrap()
            .get_raw_code_and_abi(account)
            .map_err(ApiError::from)?
            .ok_or_else(|| ApiError::UnknownAccount(account.to_string()))
    }

    fn get_table_rows_raw(&self, req: &TableRowsRequest) -> Result<TableRowsRawResult, ApiError> {
        self.ctrl
            .lock()
            .unwrap()
            .get_table_rows_raw(req)
            .map_err(ApiError::from)
    }

    fn get_currency_balance(
        &self,
        code: Name,
        account: Name,
        symbol_filter: Option<&str>,
    ) -> Result<Vec<Asset>, ApiError> {
        self.ctrl
            .lock()
            .unwrap()
            .get_currency_balance(code, account, symbol_filter)
            .map_err(ApiError::from)
    }

    fn get_currency_stats(
        &self,
        code: Name,
        symbol: &str,
    ) -> Result<BTreeMap<String, CurrencyStats>, ApiError> {
        self.ctrl
            .lock()
            .unwrap()
            .get_currency_stats(code, symbol)
            .map_err(ApiError::from)
    }

    fn get_producers_raw(
        &self,
        req: &ProducersQueryRequest,
    ) -> Result<ProducersQueryResult, ApiError> {
        self.ctrl
            .lock()
            .unwrap()
            .get_producers_raw(req)
            .map_err(ApiError::from)
    }

    fn get_required_keys(
        &self,
        trx: &Transaction,
        available_keys: &[WirePublicKey],
    ) -> Result<Vec<WirePublicKey>, ApiError> {
        self.ctrl
            .lock()
            .unwrap()
            .get_required_keys(trx, available_keys)
            .map_err(ApiError::from)
    }

    fn push_transaction(
        &self,
        packed_trx: &PackedTransaction,
        read_only: bool,
    ) -> Result<TransactionTrace, ApiError> {
        self.ctrl
            .lock()
            .unwrap()
            .push_transaction_speculative(packed_trx, read_only)
            .map_err(ApiError::from)
    }

    fn compute_transaction(
        &self,
        packed_trx: &PackedTransaction,
    ) -> Result<TransactionTrace, ApiError> {
        let hard_deadline = self
            .compute_hard_deadline_ms
            .map(|ms| std::time::Instant::now() + Duration::from_millis(ms));
        self.ctrl
            .lock()
            .unwrap()
            .push_transaction_speculative_with_options(
                packed_trx,
                None,
                &antelope_chain::SpeculativeTrxOptions {
                    dry_run: true,
                    hard_deadline,
                    ..antelope_chain::SpeculativeTrxOptions::default()
                },
            )
            .map_err(ApiError::from)
    }
}

fn sign_and_pack(
    spec: &ChainSpec,
    header: TransactionHeader,
    action: Action,
    signer: Option<&PrivateKey>,
) -> (Checksum256, Value) {
    let trx = Transaction {
        header,
        context_free_actions: Vec::new(),
        actions: vec![action],
        transaction_extensions: Vec::new(),
    };
    let trx_id = trx.id().unwrap();
    let signatures = match signer {
        Some(sk) => {
            let digest = trx.sig_digest(&spec.network.chain_id, &[]).unwrap();
            vec![sk.sign_digest(&digest).expect("sign transaction")]
        }
        None => Vec::new(),
    };
    let packed = PackedTransaction::from_signed_transaction(
        &SignedTransaction {
            transaction: trx,
            signatures,
            context_free_data: Vec::new(),
        },
        CompressionType::None,
    )
    .expect("pack transaction");
    let sig_strs: Vec<String> = packed
        .signatures
        .iter()
        .map(|s| format_wire_signature(s).unwrap())
        .collect();
    let body = json!({
        "signatures": sig_strs,
        "compression": "none",
        "packed_context_free_data": hex::encode(&packed.packed_context_free_data),
        "packed_trx": hex::encode(&packed.packed_trx),
    });
    (trx_id, body)
}

#[tokio::test]
async fn real_savanna_controller_end_to_end_spring_error_codes() {
    let spec = ChainSpec {
        network: NetworkSpec {
            name: "rpc-errors-test".into(),
            chain_id: Checksum256::from_bytes([0x55; 32]),
        },
        timing: TimingSpec::ANTELOPE_500MS,
        identity: IdentitySpec {
            system_account: EOSIO_ACCOUNT,
            system_account_prefix: "eosio.".into(),
            default_key_prefix: "EOS".into(),
        },
        extensions: ForkExtensions::default(),
    };

    let prod_sk = PrivateKey::from_k1_bytes(deterministic_scalar(1)).unwrap();
    let prod_pk = prod_sk.public_key();
    let alice_sk = PrivateKey::from_k1_bytes(deterministic_scalar(2)).unwrap();
    let alice_pk = alice_sk.public_key();
    let bob_sk = PrivateKey::from_k1_bytes(deterministic_scalar(3)).unwrap();
    let bob_pk = bob_sk.public_key();
    let bls_sk = BlsSecretKey::from_seed(b"antelope-rust-rpc-spring-errors-bls-seed-0001").unwrap();

    let genesis_block_num = 100u32;
    let genesis_slot = BlockSlot::new(1000);
    let active_finalizer_policy = FinalizerPolicy {
        generation: 1,
        threshold: 1,
        finalizers: vec![FinalizerAuthority {
            description: "proda".into(),
            weight: 1,
            public_key: bls_sk.public_key(),
        }],
    };
    let fin_policy_digest = active_finalizer_policy.digest().unwrap();
    let producers = vec![ProducerAuthority {
        producer_name: n("proda"),
        authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
            threshold: 1,
            keys: vec![KeyWeight {
                key: prod_pk.clone(),
                weight: 1,
            }],
        }),
    }];
    let active_proposer_policy = ProposerPolicy {
        proposal_time: genesis_slot,
        proposer_schedule: ProducerAuthoritySchedule {
            version: 1,
            producers: producers.clone(),
        },
    };
    let mut prev_99 = [0u8; 32];
    prev_99[0..4].copy_from_slice(&99u32.to_be_bytes());
    let genesis_header = BlockHeader {
        timestamp: genesis_slot,
        producer: n("proda"),
        confirmed: 0,
        previous: Checksum256::from_bytes(prev_99),
        transaction_mroot: Checksum256::ZERO,
        action_mroot: Checksum256::ZERO,
        schedule_version: PROPER_SVNN_SCHEDULE_VERSION,
        new_producers: None,
        header_extensions: vec![
            HeaderExtension::Finality(FinalityExtension {
                qc_claim: QcClaim {
                    block_num: genesis_block_num,
                    is_strong_qc: false,
                },
                new_finalizer_policy_diff: None,
                new_proposer_policy_diff: None,
            })
            .to_extension()
            .unwrap(),
        ],
    };
    let genesis_id = genesis_header.block_id().unwrap();
    let core = FinalityCore::create_for_genesis_block(genesis_id, genesis_slot);
    let activated_set: BTreeSet<Checksum256> = ProtocolFeature::ALL
        .iter()
        .map(|f| f.default_digest())
        .collect();
    let bootstrap = SavannaBootstrapState {
        block_id: genesis_id,
        header: genesis_header,
        activated_protocol_features: activated_set,
        core,
        active_finalizer_policy: active_finalizer_policy.clone(),
        active_proposer_policy,
        latest_proposed_proposer_policy: None,
        latest_pending_proposer_policy: None,
        proposed_finalizer_policies: vec![],
        pending_finalizer_policy: None,
        latest_qc_claim_block_active_finalizer_policy: None,
        finalizer_policy_generation: active_finalizer_policy.generation,
        last_pending_finalizer_policy_digest: fin_policy_digest,
        last_pending_finalizer_policy_start_timestamp: genesis_slot,
    };

    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let raw_bs = encode_v8_savanna_state_bytes(&bootstrap, genesis_block_num);
    state
        .put_slot(StorageSlot::BlockState, SINGLETON_KEY.to_vec(), raw_bs)
        .unwrap();
    state
        .put_global_property(&GlobalPropertyRow {
            proposed_schedule_block_num: None,
            proposed_schedule: antelope_state::types::ProducerAuthoritySchedule {
                version: 1,
                producers: vec![],
            },
            configuration: ChainConfig {
                max_block_net_usage: 1_048_576,
                target_block_net_usage_pct: 1000,
                max_transaction_net_usage: 524_288,
                base_per_transaction_net_usage: 12,
                net_usage_leeway: 500,
                context_free_discount_net_usage_num: 20,
                context_free_discount_net_usage_den: 100,
                max_block_cpu_usage: 200_000,
                target_block_cpu_usage_pct: 1000,
                max_transaction_cpu_usage: 150_000,
                min_transaction_cpu_usage: 100,
                max_transaction_lifetime: 3600,
                deferred_trx_expiration_window: 600,
                max_transaction_delay: 45 * 86_400,
                max_inline_action_size: 524_288,
                max_inline_action_depth: 6,
                max_authority_depth: 6,
                max_action_return_value_size: 256,
            },
            chain_id: *spec.network.chain_id.as_bytes(),
            wasm_configuration: StateWasmConfig {
                max_mutable_global_bytes: 1024,
                max_table_elements: 1024,
                max_section_elements: 8192,
                max_linear_memory_init: 65_536,
                max_func_local_bytes: 8192,
                max_nested_structures: 1024,
                max_symbol_bytes: 8192,
                max_module_bytes: 20 * 1024 * 1024,
                max_code_bytes: 20 * 1024 * 1024,
                max_pages: 528,
                max_call_depth: 251,
            },
        })
        .unwrap();
    state
        .put_protocol_state(&ProtocolStateRow {
            activated_protocol_features: ProtocolFeature::ALL
                .iter()
                .map(|f| ActivatedProtocolFeature {
                    feature_digest: *f.default_digest().as_bytes(),
                    activation_block_num: genesis_block_num,
                })
                .collect(),
            preactivated_protocol_features: vec![],
            whitelisted_intrinsics: vec![],
            num_supported_key_types: 3,
        })
        .unwrap();
    state
        .put_dynamic_global_property(&DynamicGlobalPropertyRow {
            global_action_sequence: 1,
        })
        .unwrap();
    state
        .put_resource_limits_config(&ResourceLimitsConfigRow {
            cpu_limit_parameters: ElasticLimitParameters {
                target: 20_000 * 172_800,
                max: 200_000 * 172_800,
                periods: 172_800,
                max_multiplier: 1000,
                contract_rate: Ratio {
                    numerator: 99,
                    denominator: 100,
                },
                expand_rate: Ratio {
                    numerator: 1000,
                    denominator: 999,
                },
            },
            net_limit_parameters: ElasticLimitParameters {
                target: 104_857 * 172_800,
                max: 1_048_576 * 172_800,
                periods: 172_800,
                max_multiplier: 1000,
                contract_rate: Ratio {
                    numerator: 99,
                    denominator: 100,
                },
                expand_rate: Ratio {
                    numerator: 1000,
                    denominator: 999,
                },
            },
            account_cpu_usage_average_window: 172_800,
            account_net_usage_average_window: 172_800,
        })
        .unwrap();
    state
        .put_resource_limits_state(&ResourceLimitsStateRow {
            average_block_net_usage: UsageAccumulator {
                last_ordinal: genesis_block_num,
                value_ex: 0,
                consumed: 0,
            },
            average_block_cpu_usage: UsageAccumulator {
                last_ordinal: genesis_block_num,
                value_ex: 0,
                consumed: 0,
            },
            pending_net_usage: 0,
            pending_cpu_usage: 0,
            total_net_weight: 1_000_000,
            total_cpu_weight: 1_000_000,
            total_ram_bytes: 64 * 1024 * 1024,
            virtual_net_limit: 1_048_576 * 172_800,
            virtual_cpu_limit: 200_000 * 172_800,
        })
        .unwrap();
    state
        .put_block_summary(
            genesis_block_num as u16,
            &BlockSummaryRow {
                block_id: *genesis_id.as_bytes(),
            },
        )
        .unwrap();

    let wasm_bytes = build_asserttest_wasm();
    seed_account(&mut state, EOSIO_ACCOUNT, &prod_pk, true, None);
    seed_account(&mut state, n("proda"), &prod_pk, false, None);
    seed_account(&mut state, n("alice"), &alice_pk, false, None);
    seed_account(&mut state, n("bob"), &bob_pk, false, None);
    seed_account(
        &mut state,
        n("asserttest"),
        &alice_pk,
        false,
        Some(&wasm_bytes),
    );

    let head_sec =
        u32::try_from(spec.timing.slot_to_timestamp_ms(genesis_slot).unwrap() / 1000).unwrap();

    // Pre-record one duplicate transaction in `transaction_object` so pushing it triggers real
    // `record_input_transaction` -> `3040008` (`tx_duplicate`, HTTP `409`).
    let mut dup_header = TransactionHeader {
        expiration: head_sec + 120,
        ref_block_num: 0,
        ref_block_prefix: 0,
        max_net_usage_words: VarUint32(0),
        max_cpu_usage_ms: 0,
        delay_sec: VarUint32(0),
    };
    dup_header.set_reference_block(&genesis_id);
    let (dup_trx_id, dup_body) = sign_and_pack(
        &spec,
        dup_header,
        Action {
            account: n("asserttest"),
            name: n("noop"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: Vec::new(),
        },
        Some(&alice_sk),
    );
    state
        .put_transaction(&TransactionRow {
            expiration: head_sec + 120,
            trx_id: *dup_trx_id.as_bytes(),
        })
        .unwrap();

    let ctrl = SavannaChainController::from_chain_state_with_tier(
        spec.clone(),
        state,
        ExecutionTier::Wasmi,
    )
    .expect("init real SavannaChainController");
    let svc = Arc::new(RealControllerApiService {
        timing: spec.timing,
        ctrl: Mutex::new(ctrl),
        compute_hard_deadline_ms: None,
    });

    let mut cfg = HttpApiConfig::new(loopback_ephemeral());
    cfg.request_timeout = Duration::from_secs(5);
    let handle = HttpApiServer::bind(cfg, svc)
        .await
        .expect("bind loopback HttpApiServer");
    let base = format!("http://{}", handle.local_addr());
    let client = Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let mk_header = |exp: u32, good_tapos: bool| {
        let mut h = TransactionHeader {
            expiration: exp,
            ref_block_num: 0,
            ref_block_prefix: 0,
            max_net_usage_words: VarUint32(0),
            max_cpu_usage_ms: 0,
            delay_sec: VarUint32(0),
        };
        h.set_reference_block(&genesis_id);
        if !good_tapos {
            h.ref_block_prefix ^= 0xDEAD_BEEF;
        }
        h
    };

    // 1. Real WASM `eosio_assert` -> `3050003` (`eosio_assert_message_exception`, HTTP `500`).
    let (_, body_assert_msg) = sign_and_pack(
        &spec,
        mk_header(head_sec + 120, true),
        Action {
            account: n("asserttest"),
            name: n("failmsg"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: Vec::new(),
        },
        Some(&alice_sk),
    );
    let r = client
        .post(format!("{base}/v1/chain/push_transaction"))
        .json(&body_assert_msg)
        .send()
        .await
        .unwrap();
    let s = r.status().as_u16();
    let e: SpringErrorResponse = r.json().await.unwrap();
    assert_spring_error(
        s,
        &e,
        ExpectedSpringError {
            http_code: 500,
            http_msg: "Internal Service Error",
            fc_code: 3_050_003,
            name: "eosio_assert_message_exception",
            what: "eosio_assert_message assertion failure",
            method: "/v1/chain/push_transaction",
            detail_substr: "insufficient balance",
        },
    );

    // 2. Real WASM `eosio_assert_code` -> `3050004` (`eosio_assert_code_exception`, HTTP `500`).
    let (_, body_assert_code) = sign_and_pack(
        &spec,
        mk_header(head_sec + 120, true),
        Action {
            account: n("asserttest"),
            name: n("failcode"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: Vec::new(),
        },
        Some(&alice_sk),
    );
    let r = client
        .post(format!("{base}/v1/chain/push_transaction"))
        .json(&body_assert_code)
        .send()
        .await
        .unwrap();
    let s = r.status().as_u16();
    let e: SpringErrorResponse = r.json().await.unwrap();
    assert_spring_error(
        s,
        &e,
        ExpectedSpringError {
            http_code: 500,
            http_msg: "Internal Service Error",
            fc_code: 3_050_004,
            name: "eosio_assert_code_exception",
            what: "eosio_assert_code assertion failure",
            method: "/v1/chain/push_transaction",
            detail_substr: "7777",
        },
    );

    // 3. Real WASM `require_auth(bob)` without bob's auth -> `3090003` (`unsatisfied_authorization`, HTTP `500`).
    let (_, body_need_bob) = sign_and_pack(
        &spec,
        mk_header(head_sec + 120, true),
        Action {
            account: n("asserttest"),
            name: n("needbob"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: Vec::new(),
        },
        Some(&alice_sk),
    );
    let r = client
        .post(format!("{base}/v1/chain/push_transaction"))
        .json(&body_need_bob)
        .send()
        .await
        .unwrap();
    let s = r.status().as_u16();
    let e: SpringErrorResponse = r.json().await.unwrap();
    assert_spring_error(
        s,
        &e,
        ExpectedSpringError {
            http_code: 500,
            http_msg: "Internal Service Error",
            fc_code: 3_090_003,
            name: "unsatisfied_authorization",
            what: "Provided keys, permissions, and delays do not satisfy declared authorizations",
            method: "/v1/chain/push_transaction",
            detail_substr: "missing authority of bob",
        },
    );

    // 4. Real WASM `unreachable` trap -> `3070000` (`wasm_exception`, HTTP `500`).
    let (_, body_trap) = sign_and_pack(
        &spec,
        mk_header(head_sec + 120, true),
        Action {
            account: n("asserttest"),
            name: n("trapwasm"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: Vec::new(),
        },
        Some(&alice_sk),
    );
    let r = client
        .post(format!("{base}/v1/chain/push_transaction"))
        .json(&body_trap)
        .send()
        .await
        .unwrap();
    let s = r.status().as_u16();
    let e: SpringErrorResponse = r.json().await.unwrap();
    assert_spring_error(
        s,
        &e,
        ExpectedSpringError {
            http_code: 500,
            http_msg: "Internal Service Error",
            fc_code: 3_070_000,
            name: "wasm_exception",
            what: "WASM Exception",
            method: "/v1/chain/push_transaction",
            detail_substr: "unreachable",
        },
    );

    // 5. Real WASM anti-spoofing: `eosio_assert(0, "duplicate transaction")` MUST stay `3050003`!
    let (_, body_spoof) = sign_and_pack(
        &spec,
        mk_header(head_sec + 120, true),
        Action {
            account: n("asserttest"),
            name: n("spoof"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: Vec::new(),
        },
        Some(&alice_sk),
    );
    let r = client
        .post(format!("{base}/v1/chain/push_transaction"))
        .json(&body_spoof)
        .send()
        .await
        .unwrap();
    let s = r.status().as_u16();
    let e: SpringErrorResponse = r.json().await.unwrap();
    assert_spring_error(
        s,
        &e,
        ExpectedSpringError {
            http_code: 500,
            http_msg: "Internal Service Error",
            fc_code: 3_050_003,
            name: "eosio_assert_message_exception",
            what: "eosio_assert_message assertion failure",
            method: "/v1/chain/push_transaction",
            detail_substr: "duplicate transaction",
        },
    );

    // 6. Real expired transaction -> `3040005` (`expired_tx_exception`, HTTP `500`).
    let (_, body_expired) = sign_and_pack(
        &spec,
        mk_header(head_sec.saturating_sub(60), true),
        Action {
            account: n("asserttest"),
            name: n("noop"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: Vec::new(),
        },
        Some(&alice_sk),
    );
    let r = client
        .post(format!("{base}/v1/chain/push_transaction"))
        .json(&body_expired)
        .send()
        .await
        .unwrap();
    let s = r.status().as_u16();
    let e: SpringErrorResponse = r.json().await.unwrap();
    assert_spring_error(
        s,
        &e,
        ExpectedSpringError {
            http_code: 500,
            http_msg: "Internal Service Error",
            fc_code: 3_040_005,
            name: "expired_tx_exception",
            what: "Expired Transaction",
            method: "/v1/chain/push_transaction",
            detail_substr: "transaction expired",
        },
    );

    // 7. Real invalid TaPoS -> `3040007` (`invalid_ref_block_exception`, HTTP `500`).
    let (_, body_bad_tapos) = sign_and_pack(
        &spec,
        mk_header(head_sec + 120, false),
        Action {
            account: n("asserttest"),
            name: n("noop"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: Vec::new(),
        },
        Some(&alice_sk),
    );
    let r = client
        .post(format!("{base}/v1/chain/push_transaction"))
        .json(&body_bad_tapos)
        .send()
        .await
        .unwrap();
    let s = r.status().as_u16();
    let e: SpringErrorResponse = r.json().await.unwrap();
    assert_spring_error(
        s,
        &e,
        ExpectedSpringError {
            http_code: 500,
            http_msg: "Internal Service Error",
            fc_code: 3_040_007,
            name: "invalid_ref_block_exception",
            what: "Invalid Reference Block",
            method: "/v1/chain/push_transaction",
            detail_substr: "tapos mismatch",
        },
    );

    // 8. Real duplicate transaction -> `3040008` (`tx_duplicate`, HTTP `409`).
    let r = client
        .post(format!("{base}/v1/chain/push_transaction"))
        .json(&dup_body)
        .send()
        .await
        .unwrap();
    let s = r.status().as_u16();
    let e: SpringErrorResponse = r.json().await.unwrap();
    assert_spring_error(
        s,
        &e,
        ExpectedSpringError {
            http_code: 409,
            http_msg: "Conflict",
            fc_code: 3_040_008,
            name: "tx_duplicate",
            what: "Duplicate transaction",
            method: "/v1/chain/push_transaction",
            detail_substr: "duplicate transaction",
        },
    );

    // 9. Real unsigned transaction declaring `alice@active` -> `3090003` (`unsatisfied_authorization`, HTTP `500`).
    // Use a distinct expiration (`head_sec + 125`) so `trx_id` differs from the pre-seeded duplicate tx above.
    let (_, body_unsigned) = sign_and_pack(
        &spec,
        mk_header(head_sec + 125, true),
        Action {
            account: n("asserttest"),
            name: n("noop"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: Vec::new(),
        },
        None,
    );
    let r = client
        .post(format!("{base}/v1/chain/push_transaction"))
        .json(&body_unsigned)
        .send()
        .await
        .unwrap();
    let s = r.status().as_u16();
    let e: SpringErrorResponse = r.json().await.unwrap();
    assert_spring_error(
        s,
        &e,
        ExpectedSpringError {
            http_code: 500,
            http_msg: "Internal Service Error",
            fc_code: 3_090_003,
            name: "unsatisfied_authorization",
            what: "Provided keys, permissions, and delays do not satisfy declared authorizations",
            method: "/v1/chain/push_transaction",
            detail_substr: "alice@active",
        },
    );

    // 10. Real unknown account & unknown block against real controller.
    let unk_acct = client
        .post(format!("{base}/v1/chain/get_account"))
        .json(&json!({ "account_name": "ghostacct" }))
        .send()
        .await
        .unwrap();
    let s = unk_acct.status().as_u16();
    let e: SpringErrorResponse = unk_acct.json().await.unwrap();
    assert_spring_error(
        s,
        &e,
        ExpectedSpringError {
            http_code: 400,
            http_msg: "Bad Request",
            fc_code: 3_060_002,
            name: "account_query_exception",
            what: "Account Query Exception",
            method: "/v1/chain/get_account",
            detail_substr: "ghostacct",
        },
    );

    let unk_blk = client
        .post(format!("{base}/v1/chain/get_block"))
        .json(&json!({ "block_num_or_id": 999_999 }))
        .send()
        .await
        .unwrap();
    let s = unk_blk.status().as_u16();
    let e: SpringErrorResponse = unk_blk.json().await.unwrap();
    assert_spring_error(
        s,
        &e,
        ExpectedSpringError {
            http_code: 400,
            http_msg: "Bad Request",
            fc_code: 3_100_002,
            name: "unknown_block_exception",
            what: "Unknown block",
            method: "/v1/chain/get_block",
            detail_substr: "999999",
        },
    );

    handle.wait_stopped().await.unwrap();
}

/// Issue #241 end-to-end HTTP test:
/// - Dry-run (`/v1/chain/compute_transaction`), `/v1/chain/push_transaction`, and
///   `/v1/chain/send_read_only_transaction` stopped by CPU limits (`max_transaction_time_us`,
///   `max_cpu_usage_ms`, `read_only_max_transaction_time_us`, on-chain `max_transaction_cpu_usage`,
///   subjective account CPU cap, account CPU with leeway `0` or `> 0`, greylist-capped account CPU,
///   greylisted account hitting a tighter tx cap, and block CPU) return HTTP `500` with Spring's
///   exact exception codes (`3080004`, `3080005`, `3080008`, `3081001`), names, `what()`, and
///   numeric billed time (`<digits>us`) + limit in the detail.
/// - Only node-window `hard_deadline` / HTTP request timeout returns HTTP `408` with `3080006`
///   (`deadline_exception`).
#[tokio::test]
async fn issue_241_http_cpu_limit_errors_and_node_deadline_distinction() {
    use antelope_chain::{ResourceGreylist, SubjectiveBillingConfig};

    let build_spin_wasm = || -> Vec<u8> {
        let mut wasm = Vec::new();
        wasm.extend_from_slice(b"\0asm\x01\x00\x00\x00");
        // Type section: 0: () -> i64 (current_time), 1: (i64, i64, i64) -> () (apply)
        let mut types = Vec::new();
        push_uleb(&mut types, 2);
        types.extend_from_slice(&[0x60, 0x00, 0x01, 0x7e]);
        types.extend_from_slice(&[0x60, 0x03, 0x7e, 0x7e, 0x7e, 0x00]);
        push_section(&mut wasm, 1, &types);
        // Import section: env.current_time -> func 0 (type 0)
        let mut imports = Vec::new();
        push_uleb(&mut imports, 1);
        push_str(&mut imports, "env");
        push_str(&mut imports, "current_time");
        imports.push(0x00);
        push_uleb(&mut imports, 0);
        push_section(&mut wasm, 2, &imports);
        // Function section: func 1 -> type 1
        push_section(&mut wasm, 3, &[0x01, 0x01]);
        // Memory section: 1 page
        push_section(&mut wasm, 5, &[0x01, 0x00, 0x01]);
        // Export section: memory, apply
        let mut exports = Vec::new();
        push_uleb(&mut exports, 2);
        push_str(&mut exports, "memory");
        exports.extend_from_slice(&[0x02, 0x00]);
        push_str(&mut exports, "apply");
        exports.extend_from_slice(&[0x00, 0x01]);
        push_section(&mut wasm, 7, &exports);
        // Code section: loop { drop(call 0); br 0 }
        let body: &[u8] = &[
            0x00, // 0 locals
            0x03, 0x40, // loop (empty blocktype)
            0x10, 0x00, // call 0 (current_time)
            0x1a, // drop
            0x0c, 0x00, // br 0
            0x0b, // end loop
            0x0b, // end apply
        ];
        let mut code_sec = Vec::new();
        push_uleb(&mut code_sec, 1);
        push_uleb(&mut code_sec, body.len() as u64);
        code_sec.extend_from_slice(body);
        push_section(&mut wasm, 10, &code_sec);
        wasm
    };

    let spec = ChainSpec {
        network: NetworkSpec {
            name: "issue-241-http".into(),
            chain_id: Checksum256::from_bytes([0x41; 32]),
        },
        timing: TimingSpec::ANTELOPE_500MS,
        identity: IdentitySpec {
            system_account: EOSIO_ACCOUNT,
            system_account_prefix: "eosio.".into(),
            default_key_prefix: "EOS".into(),
        },
        extensions: ForkExtensions::default(),
    };

    let prod_sk = PrivateKey::from_k1_bytes(deterministic_scalar(11)).unwrap();
    let prod_pk = prod_sk.public_key();
    let alice_sk = PrivateKey::from_k1_bytes(deterministic_scalar(12)).unwrap();
    let alice_pk = alice_sk.public_key();
    let bls_sk = BlsSecretKey::from_seed(b"issue-241-http-bls-seed-00000001").unwrap();

    let genesis_block_num = 100u32;
    let genesis_slot = BlockSlot::new(1000);
    let active_finalizer_policy = FinalizerPolicy {
        generation: 1,
        threshold: 1,
        finalizers: vec![FinalizerAuthority {
            description: "proda".into(),
            weight: 1,
            public_key: bls_sk.public_key(),
        }],
    };
    let fin_policy_digest = active_finalizer_policy.digest().unwrap();
    let producers = vec![ProducerAuthority {
        producer_name: n("proda"),
        authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
            threshold: 1,
            keys: vec![KeyWeight {
                key: prod_pk.clone(),
                weight: 1,
            }],
        }),
    }];
    let active_proposer_policy = ProposerPolicy {
        proposal_time: genesis_slot,
        proposer_schedule: ProducerAuthoritySchedule {
            version: 1,
            producers,
        },
    };
    let mut prev_99 = [0u8; 32];
    prev_99[0..4].copy_from_slice(&99u32.to_be_bytes());
    let genesis_header = BlockHeader {
        timestamp: genesis_slot,
        producer: n("proda"),
        confirmed: 0,
        previous: Checksum256::from_bytes(prev_99),
        transaction_mroot: Checksum256::ZERO,
        action_mroot: Checksum256::ZERO,
        schedule_version: PROPER_SVNN_SCHEDULE_VERSION,
        new_producers: None,
        header_extensions: vec![
            HeaderExtension::Finality(FinalityExtension {
                qc_claim: QcClaim {
                    block_num: genesis_block_num,
                    is_strong_qc: false,
                },
                new_finalizer_policy_diff: None,
                new_proposer_policy_diff: None,
            })
            .to_extension()
            .unwrap(),
        ],
    };
    let genesis_id = genesis_header.block_id().unwrap();
    let core = FinalityCore::create_for_genesis_block(genesis_id, genesis_slot);
    let activated_set: BTreeSet<Checksum256> = ProtocolFeature::ALL
        .iter()
        .map(|f| f.default_digest())
        .collect();
    let bootstrap = SavannaBootstrapState {
        block_id: genesis_id,
        header: genesis_header,
        activated_protocol_features: activated_set,
        core,
        active_finalizer_policy: active_finalizer_policy.clone(),
        active_proposer_policy,
        latest_proposed_proposer_policy: None,
        latest_pending_proposer_policy: None,
        proposed_finalizer_policies: vec![],
        pending_finalizer_policy: None,
        latest_qc_claim_block_active_finalizer_policy: None,
        finalizer_policy_generation: active_finalizer_policy.generation,
        last_pending_finalizer_policy_digest: fin_policy_digest,
        last_pending_finalizer_policy_start_timestamp: genesis_slot,
    };

    let spin_wasm = build_spin_wasm();

    let build_state = |max_block_cpu_us: u32,
                       max_tx_cpu_us: u32,
                       alice_cpu_weight: i64,
                       virtual_cpu_limit: u64| {
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        let raw_bs = encode_v8_savanna_state_bytes(&bootstrap, genesis_block_num);
        state
            .put_slot(StorageSlot::BlockState, SINGLETON_KEY.to_vec(), raw_bs)
            .unwrap();
        state
            .put_global_property(&GlobalPropertyRow {
                proposed_schedule_block_num: None,
                proposed_schedule: antelope_state::types::ProducerAuthoritySchedule {
                    version: 1,
                    producers: vec![],
                },
                configuration: antelope_state::types::ChainConfig {
                    max_block_net_usage: 1_048_576,
                    target_block_net_usage_pct: 1000,
                    max_transaction_net_usage: 524_288,
                    base_per_transaction_net_usage: 12,
                    net_usage_leeway: 500,
                    context_free_discount_net_usage_num: 20,
                    context_free_discount_net_usage_den: 100,
                    max_block_cpu_usage: max_block_cpu_us,
                    target_block_cpu_usage_pct: 1000,
                    max_transaction_cpu_usage: max_tx_cpu_us,
                    min_transaction_cpu_usage: 100,
                    max_transaction_lifetime: 3600,
                    deferred_trx_expiration_window: 600,
                    max_transaction_delay: 45 * 86_400,
                    max_inline_action_size: 524_288,
                    max_inline_action_depth: 6,
                    max_authority_depth: 6,
                    max_action_return_value_size: 256,
                },
                chain_id: *spec.network.chain_id.as_bytes(),
                wasm_configuration: StateWasmConfig {
                    max_mutable_global_bytes: 1024,
                    max_table_elements: 1024,
                    max_section_elements: 8192,
                    max_linear_memory_init: 65_536,
                    max_func_local_bytes: 8192,
                    max_nested_structures: 1024,
                    max_symbol_bytes: 8192,
                    max_module_bytes: 20 * 1024 * 1024,
                    max_code_bytes: 20 * 1024 * 1024,
                    max_pages: 528,
                    max_call_depth: 251,
                },
            })
            .unwrap();
        state
            .put_protocol_state(&ProtocolStateRow {
                activated_protocol_features: ProtocolFeature::ALL
                    .iter()
                    .map(|f| ActivatedProtocolFeature {
                        feature_digest: *f.default_digest().as_bytes(),
                        activation_block_num: genesis_block_num,
                    })
                    .collect(),
                preactivated_protocol_features: vec![],
                whitelisted_intrinsics: vec![],
                num_supported_key_types: 3,
            })
            .unwrap();
        state
            .put_dynamic_global_property(&DynamicGlobalPropertyRow {
                global_action_sequence: 1,
            })
            .unwrap();
        state
            .put_resource_limits_config(&ResourceLimitsConfigRow {
                cpu_limit_parameters: ElasticLimitParameters {
                    target: 20_000,
                    max: u64::from(max_block_cpu_us),
                    periods: 120,
                    max_multiplier: 1000,
                    contract_rate: Ratio {
                        numerator: 99,
                        denominator: 100,
                    },
                    expand_rate: Ratio {
                        numerator: 1000,
                        denominator: 999,
                    },
                },
                net_limit_parameters: ElasticLimitParameters {
                    target: 104_857,
                    max: 1_048_576,
                    periods: 120,
                    max_multiplier: 1000,
                    contract_rate: Ratio {
                        numerator: 99,
                        denominator: 100,
                    },
                    expand_rate: Ratio {
                        numerator: 1000,
                        denominator: 999,
                    },
                },
                account_cpu_usage_average_window: 1,
                account_net_usage_average_window: 1,
            })
            .unwrap();
        state
            .put_resource_limits_state(&ResourceLimitsStateRow {
                average_block_net_usage: UsageAccumulator {
                    last_ordinal: genesis_block_num,
                    value_ex: 0,
                    consumed: 0,
                },
                average_block_cpu_usage: UsageAccumulator {
                    last_ordinal: genesis_block_num,
                    value_ex: 0,
                    consumed: 0,
                },
                pending_net_usage: 0,
                pending_cpu_usage: 0,
                total_net_weight: 1000,
                total_cpu_weight: if alice_cpu_weight > 0 {
                    u64::try_from(alice_cpu_weight).unwrap() * 10
                } else {
                    1000
                },
                total_ram_bytes: 64 * 1024 * 1024,
                virtual_net_limit: 1_048_576,
                virtual_cpu_limit,
            })
            .unwrap();
        state
            .record_block_summary(genesis_block_num, *genesis_id.as_bytes())
            .unwrap();

        seed_account(&mut state, EOSIO_ACCOUNT, &prod_pk, true, None);
        seed_account(&mut state, n("proda"), &prod_pk, false, None);
        seed_account(&mut state, n("alice"), &alice_pk, false, None);
        seed_account(&mut state, n("looper"), &alice_pk, false, Some(&spin_wasm));
        if alice_cpu_weight >= 0 {
            state
                .put_resource_limits(&ResourceLimitsRow {
                    owner: n("alice").as_u64(),
                    net_weight: -1,
                    cpu_weight: alice_cpu_weight,
                    ram_bytes: -1,
                })
                .unwrap();
        }
        state
    };

    let head_sec =
        u32::try_from(spec.timing.slot_to_timestamp_ms(genesis_slot).unwrap() / 1000).unwrap();
    let mk_header = |exp: u32, max_cpu_ms: u8| {
        let mut h = TransactionHeader {
            expiration: exp,
            ref_block_num: 0,
            ref_block_prefix: 0,
            max_net_usage_words: VarUint32(0),
            max_cpu_usage_ms: max_cpu_ms,
            delay_sec: VarUint32(0),
        };
        h.set_reference_block(&genesis_id);
        h
    };

    let assert_billed_us_after = |resp: &SpringErrorResponse, prefix: &str, ctx: &str| {
        let msg = &resp.error.details[0].message;
        let rest = msg
            .split_once(prefix)
            .map(|(_, tail)| tail)
            .unwrap_or_else(|| {
                panic!("{ctx}: expected prefix {prefix:?} in HTTP detail, got: {msg:?}")
            });
        let tok = rest.split_whitespace().next().unwrap_or("");
        let clean = tok.trim_matches(|c: char| !c.is_ascii_alphanumeric());
        let billed: u64 = clean
            .strip_suffix("us")
            .and_then(|d| d.parse().ok())
            .unwrap_or_else(|| {
                panic!(
                    "{ctx}: expected numeric '<billed>us' after {prefix:?}, got {tok:?} in {msg:?}"
                )
            });
        assert!(
            billed > 0,
            "{ctx}: expected positive billed time, got {billed}us in {msg:?}"
        );
    };

    // Part A: dry-run (`/v1/chain/compute_transaction`), `/v1/chain/push_transaction`, and
    // `/v1/chain/send_read_only_transaction` hitting CPU limits -> HTTP 500, 3080004.
    let mut ctrl = SavannaChainController::from_chain_state_with_tier(
        spec.clone(),
        build_state(200_000, 150_000, -1, 200_000),
        ExecutionTier::Wasmi,
    )
    .unwrap();
    ctrl.set_max_transaction_time_us(15_000);
    ctrl.set_read_only_max_transaction_time_us(15_000);
    let svc = Arc::new(RealControllerApiService {
        timing: spec.timing,
        ctrl: Mutex::new(ctrl),
        compute_hard_deadline_ms: None,
    });
    let mut cfg = HttpApiConfig::new(loopback_ephemeral());
    cfg.request_timeout = Duration::from_secs(5);
    cfg.read_only_trx_enabled = true;
    let handle = HttpApiServer::bind(cfg, Arc::clone(&svc) as Arc<dyn ChainApiService>)
        .await
        .unwrap();
    let base = format!("http://{}", handle.local_addr());
    let client = Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // 1. Dry-run (`compute_transaction`) hitting node `max_transaction_time_us` -> HTTP 500, 3080004.
    let (_, body_dry) = sign_and_pack(
        &spec,
        mk_header(head_sec + 120, 0),
        Action {
            account: n("looper"),
            name: n("spin"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: Vec::new(),
        },
        None,
    );
    let r = client
        .post(format!("{base}/v1/chain/compute_transaction"))
        .json(&body_dry)
        .send()
        .await
        .unwrap();
    let s = r.status().as_u16();
    let e: SpringErrorResponse = r.json().await.unwrap();
    assert_spring_error(
        s,
        &e,
        ExpectedSpringError {
            http_code: 500,
            http_msg: "Internal Service Error",
            fc_code: 3_080_004,
            name: "tx_cpu_usage_exceeded",
            what: "Transaction exceeded the current CPU usage limit imposed on the transaction",
            method: "/v1/chain/compute_transaction",
            detail_substr: "reached node configured max-transaction-time 15000us",
        },
    );
    assert_billed_us_after(&e, "was executing for too long ", "compute node max time");

    // 2. Dry-run (`compute_transaction`) hitting user `max_cpu_usage_ms = 8` -> HTTP 500, 3080004.
    let (_, body_user_cap) = sign_and_pack(
        &spec,
        mk_header(head_sec + 121, 8),
        Action {
            account: n("looper"),
            name: n("spin"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: Vec::new(),
        },
        None,
    );
    let r = client
        .post(format!("{base}/v1/chain/compute_transaction"))
        .json(&body_user_cap)
        .send()
        .await
        .unwrap();
    let s = r.status().as_u16();
    let e: SpringErrorResponse = r.json().await.unwrap();
    assert_spring_error(
        s,
        &e,
        ExpectedSpringError {
            http_code: 500,
            http_msg: "Internal Service Error",
            fc_code: 3_080_004,
            name: "tx_cpu_usage_exceeded",
            what: "Transaction exceeded the current CPU usage limit imposed on the transaction",
            method: "/v1/chain/compute_transaction",
            detail_substr: "reached trx specified max_cpu_usage_ms 8000us",
        },
    );
    assert_billed_us_after(&e, "was executing for too long ", "compute user cap");

    // 3. Signed `push_transaction` hitting node `max_transaction_time_us` -> HTTP 500, 3080004.
    let (_, body_push) = sign_and_pack(
        &spec,
        mk_header(head_sec + 122, 0),
        Action {
            account: n("looper"),
            name: n("spin"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: Vec::new(),
        },
        Some(&alice_sk),
    );
    let r = client
        .post(format!("{base}/v1/chain/push_transaction"))
        .json(&body_push)
        .send()
        .await
        .unwrap();
    let s = r.status().as_u16();
    let e: SpringErrorResponse = r.json().await.unwrap();
    assert_spring_error(
        s,
        &e,
        ExpectedSpringError {
            http_code: 500,
            http_msg: "Internal Service Error",
            fc_code: 3_080_004,
            name: "tx_cpu_usage_exceeded",
            what: "Transaction exceeded the current CPU usage limit imposed on the transaction",
            method: "/v1/chain/push_transaction",
            detail_substr: "reached node configured max-transaction-time 15000us",
        },
    );
    assert_billed_us_after(&e, "was executing for too long ", "push node max time");

    // 4. Signed `push_transaction` hitting user `max_cpu_usage_ms = 8` -> HTTP 500, 3080004.
    let (_, body_push_user_cap) = sign_and_pack(
        &spec,
        mk_header(head_sec + 123, 8),
        Action {
            account: n("looper"),
            name: n("spin"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: Vec::new(),
        },
        Some(&alice_sk),
    );
    let r = client
        .post(format!("{base}/v1/chain/push_transaction"))
        .json(&body_push_user_cap)
        .send()
        .await
        .unwrap();
    let s = r.status().as_u16();
    let e: SpringErrorResponse = r.json().await.unwrap();
    assert_spring_error(
        s,
        &e,
        ExpectedSpringError {
            http_code: 500,
            http_msg: "Internal Service Error",
            fc_code: 3_080_004,
            name: "tx_cpu_usage_exceeded",
            what: "Transaction exceeded the current CPU usage limit imposed on the transaction",
            method: "/v1/chain/push_transaction",
            detail_substr: "reached trx specified max_cpu_usage_ms 8000us",
        },
    );
    assert_billed_us_after(&e, "was executing for too long ", "push user cap");

    // 5. `send_read_only_transaction` hitting `read_only_max_transaction_time_us` -> HTTP 500, 3080004.
    let (_, body_ro) = sign_and_pack(
        &spec,
        mk_header(head_sec + 124, 0),
        Action {
            account: n("looper"),
            name: n("spin"),
            authorization: Vec::new(),
            data: Vec::new(),
        },
        None,
    );
    let r = client
        .post(format!("{base}/v1/chain/send_read_only_transaction"))
        .json(&body_ro)
        .send()
        .await
        .unwrap();
    let s = r.status().as_u16();
    let e: SpringErrorResponse = r.json().await.unwrap();
    assert_spring_error(
        s,
        &e,
        ExpectedSpringError {
            http_code: 500,
            http_msg: "Internal Service Error",
            fc_code: 3_080_004,
            name: "tx_cpu_usage_exceeded",
            what: "Transaction exceeded the current CPU usage limit imposed on the transaction",
            method: "/v1/chain/send_read_only_transaction",
            detail_substr: "reached node configured max-transaction-time 15000us",
        },
    );
    assert_billed_us_after(&e, "was executing for too long ", "read-only node max time");
    handle.wait_stopped().await.unwrap();

    // Part A2: Real Block CPU (`3080005`, HTTP 500) over live HTTP (no mock injection):
    // chain `max_block_cpu_usage = 10_000` is strictly tighter than `max_transaction_cpu_usage`
    // (150_000), `max_transaction_time_us` (50_000), and unlimited `alice`, so live
    // `/v1/chain/compute_transaction` and `/v1/chain/push_transaction` themselves hit
    // `BlockCpuUsageExceeded` (`3080005`, HTTP `500`) with real billed time.
    let mut ctrl_block = SavannaChainController::from_chain_state_with_tier(
        spec.clone(),
        build_state(10_000, 150_000, -1, 200_000),
        ExecutionTier::Wasmi,
    )
    .unwrap();
    ctrl_block.set_max_transaction_time_us(50_000);
    let svc_block = Arc::new(RealControllerApiService {
        timing: spec.timing,
        ctrl: Mutex::new(ctrl_block),
        compute_hard_deadline_ms: None,
    });
    let mut cfg_block = HttpApiConfig::new(loopback_ephemeral());
    cfg_block.request_timeout = Duration::from_secs(5);
    let handle_block = HttpApiServer::bind(cfg_block, svc_block as Arc<dyn ChainApiService>)
        .await
        .unwrap();
    let base_block = format!("http://{}", handle_block.local_addr());

    for (path, payload, label) in [
        (
            "/v1/chain/compute_transaction",
            &body_dry,
            "compute block cpu",
        ),
        ("/v1/chain/push_transaction", &body_push, "push block cpu"),
    ] {
        let r = client
            .post(format!("{base_block}{path}"))
            .json(payload)
            .send()
            .await
            .unwrap();
        let s = r.status().as_u16();
        let e: SpringErrorResponse = r.json().await.unwrap();
        assert_spring_error(
            s,
            &e,
            ExpectedSpringError {
                http_code: 500,
                http_msg: "Internal Service Error",
                fc_code: 3_080_005,
                name: "block_cpu_usage_exceeded",
                what: "Transaction CPU usage is too much for the remaining allowable usage of the current block",
                method: path,
                detail_substr: "not enough time left in block to complete executing transaction ",
            },
        );
        assert!(
            e.error.details[0].message.contains("(limit 10000us)"),
            "{label}: expected block CPU limit in detail: {:?}",
            e.error.details[0].message
        );
        assert_billed_us_after(&e, "executing transaction ", label);
    }
    handle_block.wait_stopped().await.unwrap();

    // Part B: On-chain `max_transaction_cpu_usage` (`3080004`, HTTP 500).
    let mut ctrl_onchain = SavannaChainController::from_chain_state_with_tier(
        spec.clone(),
        build_state(200_000, 12_000, -1, 200_000),
        ExecutionTier::Wasmi,
    )
    .unwrap();
    ctrl_onchain.set_max_transaction_time_us(50_000);
    let svc_onchain = Arc::new(RealControllerApiService {
        timing: spec.timing,
        ctrl: Mutex::new(ctrl_onchain),
        compute_hard_deadline_ms: None,
    });
    let mut cfg_onchain = HttpApiConfig::new(loopback_ephemeral());
    cfg_onchain.request_timeout = Duration::from_secs(5);
    let handle_onchain = HttpApiServer::bind(cfg_onchain, svc_onchain as Arc<dyn ChainApiService>)
        .await
        .unwrap();
    let base_onchain = format!("http://{}", handle_onchain.local_addr());

    let r = client
        .post(format!("{base_onchain}/v1/chain/compute_transaction"))
        .json(&body_dry)
        .send()
        .await
        .unwrap();
    let s = r.status().as_u16();
    let e: SpringErrorResponse = r.json().await.unwrap();
    assert_spring_error(
        s,
        &e,
        ExpectedSpringError {
            http_code: 500,
            http_msg: "Internal Service Error",
            fc_code: 3_080_004,
            name: "tx_cpu_usage_exceeded",
            what: "Transaction exceeded the current CPU usage limit imposed on the transaction",
            method: "/v1/chain/compute_transaction",
            detail_substr: "reached on chain max_transaction_cpu_usage 12000us",
        },
    );
    assert_billed_us_after(&e, "was executing for too long ", "on-chain max cpu");
    handle_onchain.wait_stopped().await.unwrap();

    // Part C: Account CPU with leeway > 0 (`3081001`), leeway == 0 (`3081001`), greylist-capped
    // account CPU (`3081001`), and greylisted account hitting a tighter tx cap (`3080008`).
    let mut ctrl_leeway = SavannaChainController::from_chain_state_with_tier(
        spec.clone(),
        build_state(50_000, 150_000, 100, 100_000),
        ExecutionTier::Wasmi,
    )
    .unwrap();
    ctrl_leeway.set_max_transaction_time_us(50_000);
    ctrl_leeway
        .set_subjective_billing_config(SubjectiveBillingConfig {
            subjective_cpu_leeway_us: 5_000,
            ..SubjectiveBillingConfig::default()
        })
        .unwrap();
    let svc_leeway = Arc::new(RealControllerApiService {
        timing: spec.timing,
        ctrl: Mutex::new(ctrl_leeway),
        compute_hard_deadline_ms: None,
    });
    let mut cfg_b = HttpApiConfig::new(loopback_ephemeral());
    cfg_b.request_timeout = Duration::from_secs(5);
    let handle_b = HttpApiServer::bind(cfg_b, Arc::clone(&svc_leeway) as Arc<dyn ChainApiService>)
        .await
        .unwrap();
    let base_b = format!("http://{}", handle_b.local_addr());

    // C1: Account CPU (10ms) + leeway (5ms) = 15ms -> HTTP 500, 3081001 (`leeway_deadline_exception`).
    let r = client
        .post(format!("{base_b}/v1/chain/compute_transaction"))
        .json(&body_dry)
        .send()
        .await
        .unwrap();
    let s = r.status().as_u16();
    let e: SpringErrorResponse = r.json().await.unwrap();
    assert_spring_error(
        s,
        &e,
        ExpectedSpringError {
            http_code: 500,
            http_msg: "Internal Service Error",
            fc_code: 3_081_001,
            name: "leeway_deadline_exception",
            what: "Transaction reached the deadline set due to leeway on account CPU limits",
            method: "/v1/chain/compute_transaction",
            detail_substr: "the transaction was unable to complete by deadline",
        },
    );
    assert!(
        e.error.details[0].message.contains("15000us"),
        "expected 15000us limit: {:?}",
        e.error.details[0].message
    );
    assert_billed_us_after(&e, "run to completion ", "leeway > 0");

    // C2: Account CPU with leeway == 0 (10ms) -> HTTP 500, 3081001 (`leeway_deadline_exception`),
    //     matching Spring `transaction_context.cpp:205-208`.
    {
        let mut guard = svc_leeway.ctrl.lock().unwrap();
        guard
            .set_subjective_billing_config(SubjectiveBillingConfig {
                subjective_cpu_leeway_us: 0,
                ..SubjectiveBillingConfig::default()
            })
            .unwrap();
    }
    let r = client
        .post(format!("{base_b}/v1/chain/compute_transaction"))
        .json(&body_dry)
        .send()
        .await
        .unwrap();
    let s = r.status().as_u16();
    let e: SpringErrorResponse = r.json().await.unwrap();
    assert_spring_error(
        s,
        &e,
        ExpectedSpringError {
            http_code: 500,
            http_msg: "Internal Service Error",
            fc_code: 3_081_001,
            name: "leeway_deadline_exception",
            what: "Transaction reached the deadline set due to leeway on account CPU limits",
            method: "/v1/chain/compute_transaction",
            detail_substr: "the transaction was unable to complete by deadline",
        },
    );
    assert!(
        e.error.details[0].message.contains("10000us"),
        "expected 10000us limit: {:?}",
        e.error.details[0].message
    );
    assert_billed_us_after(&e, "run to completion ", "account cpu leeway == 0");

    // C3: Greylist-capped account CPU (5ms < 10ms) -> HTTP 500, 3081001 (`leeway_deadline_exception`),
    //     matching Spring `transaction_context.cpp:189-191, 205-208`.
    {
        let mut gl = ResourceGreylist::default();
        gl.accounts.insert(n("alice"));
        svc_leeway
            .ctrl
            .lock()
            .unwrap()
            .set_resource_greylist(gl)
            .unwrap();
    }
    let r = client
        .post(format!("{base_b}/v1/chain/compute_transaction"))
        .json(&body_dry)
        .send()
        .await
        .unwrap();
    let s = r.status().as_u16();
    let e: SpringErrorResponse = r.json().await.unwrap();
    assert_spring_error(
        s,
        &e,
        ExpectedSpringError {
            http_code: 500,
            http_msg: "Internal Service Error",
            fc_code: 3_081_001,
            name: "leeway_deadline_exception",
            what: "Transaction reached the deadline set due to leeway on account CPU limits",
            method: "/v1/chain/compute_transaction",
            detail_substr: "the transaction was unable to complete by deadline",
        },
    );
    assert!(
        e.error.details[0].message.contains("5000us"),
        "expected 5000us greylist-capped limit: {:?}",
        e.error.details[0].message
    );
    assert_billed_us_after(&e, "run to completion ", "greylist-capped account cpu");

    // C4: Spring `transaction_context.cpp:191, 525-528`: greylist reduced `alice` CPU
    //     (`5_000us < 10_000us`, `cpu_limit_due_to_greylist == true`) AND a tighter tx cap
    //     (`max_cpu_usage_ms = 3`, 3_000us < 5_000us) arms `3080004` -> MUST return HTTP 500,
    //     `3080008` (`greylist_cpu_usage_exceeded`) with `"greylisted transaction ..."` + billed us!
    let (_, body_gl_3080008) = sign_and_pack(
        &spec,
        mk_header(head_sec + 128, 3),
        Action {
            account: n("looper"),
            name: n("spin"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: Vec::new(),
        },
        None,
    );
    let r = client
        .post(format!("{base_b}/v1/chain/compute_transaction"))
        .json(&body_gl_3080008)
        .send()
        .await
        .unwrap();
    let s = r.status().as_u16();
    let e: SpringErrorResponse = r.json().await.unwrap();
    assert_spring_error(
        s,
        &e,
        ExpectedSpringError {
            http_code: 500,
            http_msg: "Internal Service Error",
            fc_code: 3_080_008,
            name: "greylist_cpu_usage_exceeded",
            what: "Transaction cpu usage is too high for greylisted account",
            method: "/v1/chain/compute_transaction",
            detail_substr: "greylisted transaction ",
        },
    );
    assert!(
        e.error.details[0]
            .message
            .contains("reached trx specified max_cpu_usage_ms 3000us"),
        "expected trx max_cpu_usage_ms suffix in greylist 3080008 detail: {:?}",
        e.error.details[0].message
    );
    assert_billed_us_after(
        &e,
        "was executing for too long ",
        "greylisted tx_cpu_usage_exceeded -> 3080008",
    );
    handle_b.wait_stopped().await.unwrap();

    // Part D: Subjective account CPU cap (`3080004`, HTTP 500) via signed `push_transaction`.
    let mut ctrl_sub = SavannaChainController::from_chain_state_with_tier(
        spec.clone(),
        build_state(200_000, 150_000, 100, 350_000),
        ExecutionTier::Wasmi,
    )
    .unwrap();
    ctrl_sub.set_max_transaction_time_us(50_000);
    ctrl_sub
        .set_subjective_billing_config(SubjectiveBillingConfig {
            disable_subjective_billing: false,
            disable_subjective_api_billing: false,
            subjective_cpu_leeway_us: 0,
            subjective_account_max_failures: 10,
            ..SubjectiveBillingConfig::default()
        })
        .unwrap();
    let svc_sub = Arc::new(RealControllerApiService {
        timing: spec.timing,
        ctrl: Mutex::new(ctrl_sub),
        compute_hard_deadline_ms: None,
    });
    let mut cfg_sub = HttpApiConfig::new(loopback_ephemeral());
    cfg_sub.request_timeout = Duration::from_secs(5);
    let handle_sub = HttpApiServer::bind(cfg_sub, svc_sub as Arc<dyn ChainApiService>)
        .await
        .unwrap();
    let base_sub = format!("http://{}", handle_sub.local_addr());

    // First push (5ms user cap) records >= 5ms subjective failure bill against alice's 35ms CPU.
    let (_, body_sub_seed) = sign_and_pack(
        &spec,
        mk_header(head_sec + 126, 5),
        Action {
            account: n("looper"),
            name: n("spin"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: Vec::new(),
        },
        Some(&alice_sk),
    );
    let _ = client
        .post(format!("{base_sub}/v1/chain/push_transaction"))
        .json(&body_sub_seed)
        .send()
        .await
        .unwrap();
    let (_, body_sub_hit) = sign_and_pack(
        &spec,
        mk_header(head_sec + 127, 0),
        Action {
            account: n("looper"),
            name: n("spin"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: Vec::new(),
        },
        Some(&alice_sk),
    );
    let r = client
        .post(format!("{base_sub}/v1/chain/push_transaction"))
        .json(&body_sub_hit)
        .send()
        .await
        .unwrap();
    let s = r.status().as_u16();
    let e: SpringErrorResponse = r.json().await.unwrap();
    assert_spring_error(
        s,
        &e,
        ExpectedSpringError {
            http_code: 500,
            http_msg: "Internal Service Error",
            fc_code: 3_080_004,
            name: "tx_cpu_usage_exceeded",
            what: "Transaction exceeded the current CPU usage limit imposed on the transaction",
            method: "/v1/chain/push_transaction",
            detail_substr: "with a subjective cpu of (",
        },
    );
    assert!(
        e.error.details[0]
            .message
            .contains("reached account cpu limit "),
        "expected account cpu limit suffix: {:?}",
        e.error.details[0].message
    );
    assert_billed_us_after(&e, "was executing for too long ", "subjective account cpu");
    handle_sub.wait_stopped().await.unwrap();

    // Part E: Node-window `hard_deadline` (HTTP request timeout < tx CPU limit) keeps HTTP `408`,
    // `3080006` (`deadline_exception`, "Transaction took too long").
    let mut ctrl_node = SavannaChainController::from_chain_state_with_tier(
        spec.clone(),
        build_state(200_000, 150_000, -1, 200_000),
        ExecutionTier::Wasmi,
    )
    .unwrap();
    ctrl_node.set_max_transaction_time_us(150_000);
    let svc_c = Arc::new(RealControllerApiService {
        timing: spec.timing,
        ctrl: Mutex::new(ctrl_node),
        compute_hard_deadline_ms: Some(10),
    });
    let mut cfg_c = HttpApiConfig::new(loopback_ephemeral());
    cfg_c.request_timeout = Duration::from_secs(5);
    let handle_c = HttpApiServer::bind(cfg_c, svc_c as Arc<dyn ChainApiService>)
        .await
        .unwrap();
    let base_c = format!("http://{}", handle_c.local_addr());

    let r = client
        .post(format!("{base_c}/v1/chain/compute_transaction"))
        .json(&body_dry)
        .send()
        .await
        .unwrap();
    let s = r.status().as_u16();
    let e: SpringErrorResponse = r.json().await.unwrap();
    assert_spring_error(
        s,
        &e,
        ExpectedSpringError {
            http_code: 408,
            http_msg: "Request Timeout",
            fc_code: 3_080_006,
            name: "deadline_exception",
            what: "Transaction took too long",
            method: "/v1/chain/compute_transaction",
            detail_substr: "deadline exceeded ",
        },
    );
    assert_billed_us_after(&e, "deadline exceeded ", "node hard_deadline");
    handle_c.wait_stopped().await.unwrap();
}
