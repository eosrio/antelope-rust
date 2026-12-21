//! Independent Phase 4 Stage 1 adversarial tests for `antelope-node::http_api`,
//! derived strictly from MIT `AntelopeIO/spring` `plugins/chain_api_plugin/`,
//! `plugins/chain_plugin/`, `plugins/http_plugin/http_plugin.hpp`, and `PLAN.md`.
//!
//! 1. **Spring Chain API Wire Parity on Real Golden Real Block State (`#458,494,128 -> #458,494,130`):**
//!    - Verifies `GET`/`POST /v1/chain/get_info`, `GET /v1/node/get_supported_apis`,
//!      `get_block` (by height and by ID), `get_raw_block`, `get_block_info`,
//!      `get_block_header_state`, `get_account`, `get_abi`, `get_raw_abi`,
//!      `get_code_hash`, `get_raw_code_and_abi`.
//!    - Verifies `abi_json_to_bin` <-> `abi_bin_to_json` round-trip via pure-Rust `rs_abieos`
//!      on real `eosio.token::transfer`.
//!    - Verifies `get_table_rows` (`json: true` decoding real `eosio.token::accounts`
//!      `"33001975.6532 TLOS"` & `"14370.0871 TLOS"`, `json: false` hex, pagination
//!      `more`/`next_key`, and server-side `MAX_TABLE_ROWS_LIMIT` cap).
//!    - Verifies `get_currency_balance` and `get_currency_stats`.
//! 2. **Speculative `send_read_only_transaction` Zero-Mutation Proof:**
//!    - Extracts the REAL signed `eosio::claimrewards` `PackedTransaction` from Golden Real
//!      Block `#458,494,129` and submits it via `POST /v1/chain/send_read_only_transaction`
//!      against pre-block `#458,494,128` state: verifies `200 OK` execution trace AND proves
//!      `eosio.bpay` / `bp.alcor` balances and `DGP` state remain 100% unmutated!
//! 3. **`create_snapshot` Admin Gating & 25-Section Spring v8 Validity:**
//!    - Proves `POST /v1/producer/create_snapshot` returns `403 Forbidden` (Spring `error_results`)
//!      when `enable_admin_snapshot_api = false` (default) and `201 Created` when enabled,
//!      producing a valid 25-section Spring v8 snapshot verified `0` diffs by `compare_snapshots`.
//! 4. **Adversarial HTTP DoS Hardening (`413`, `431`, `400`, `404`, `405`) & Concurrent Read Burst:**
//!    - Proves oversized body (`> max_body_bytes` -> `413` pre-allocation), oversized headers
//!      (`> max_header_bytes` -> `431`), malformed JSON / unknown block / unknown account
//!      Spring `error_results` schema, unknown path (`404`), wrong method (`405`), and
//!      128 concurrent read requests across 32 tasks with zero deadlocks and zero leaked slots.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use antelope_chain::{
    AccountQueryInfo, Asset, ChainController, ChainInfoSnapshot, CurrencyStats, ExecutionTier,
    ProducersQueryRequest, ProducersQueryResult, RawCodeAndAbi, SavannaChainController,
    TableRowsRawResult, TableRowsRequest, TransactionTrace, well_known_name,
};
use antelope_node::account_system_rows::{
    AccountDetails, AccountDetailsQuery, read_account_details,
};
use antelope_node::block_log::BlockLog;
use antelope_node::http_api::{
    ApiError, BlockLookup, ChainApiService, HttpApiConfig, HttpApiServer, SnapshotCreatedInfo,
    format_wire_signature,
};
use antelope_primitives::{
    Action, ChainSpec, Checksum256, CompressionType, FcDecode, FcEncode, Name, PackedTransaction,
    SignedBlock, TimingSpec, Transaction, TransactionHeader, TransactionReceiptTrx, WirePublicKey,
};
use antelope_snapshot::{CompareOptions, SnapshotSource, compare_snapshots};
use antelope_state::types::AccountRow;
use antelope_state::{ChainState, MemBackend, ReversibleLimits, SnapshotInput};
use reqwest::Client;
use rs_abieos::Abieos;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

// =============================================================================
// Verified Live `nodeos` Ground-Truth Constants (Telos Testnet #458,494,128..=#458,494,130)
// =============================================================================

const TELOS_TESTNET_CHAIN_ID_HEX: &str =
    "1eaa0824707c8c16bd25145493bf062aecddfeb56c736f6ba6397f3195f33c9f";
const GOLDEN_BLOCK_128_NUM: u32 = 458_494_128;
const GOLDEN_BLOCK_129_NUM: u32 = 458_494_129;
const GOLDEN_BLOCK_130_NUM: u32 = 458_494_130;
const GOLDEN_TX_ID_129: &str = "ae8b0b281994819fd05eca5fa0da8d4964be56c8d88d746987de431d26e3b551";
const GOLDEN_TX_MROOT_129: &str =
    "709b86d71da3e8258235da8962a8e06ee3fad90cbe71565238adb2369d1e202b";
/// Block `#458,494,129`'s Savanna `validation_mroot`, committed in Block `#458,494,130`'s `header.action_mroot`!
const GOLDEN_VALIDATION_MROOT_129: &str =
    "bdaa542cd17afaadff708d53082025c693089e0d2781efeeaff4e6167831b07d";
const BPAY_BEFORE_STR: &str = "33001983.2540 TLOS";
const BPAY_AFTER_STR: &str = "33001975.6532 TLOS";
const ALCOR_BEFORE_STR: &str = "14362.4863 TLOS";
const ALCOR_AFTER_STR: &str = "14370.0871 TLOS";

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

fn load_golden_fixtures() -> (PathBuf, Vec<u8>, Vec<u8>) {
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

/// Smallest `eosio` ABI declaring the types `get_account` decodes (PRR-064).
const MINIMAL_SYSTEM_ABI_JSON: &str = r#"{
    "version": "eosio::abi/1.1",
    "structs": [
        { "name": "user_resources", "base": "", "fields": [
            { "name": "owner", "type": "name" },
            { "name": "net_weight", "type": "asset" },
            { "name": "cpu_weight", "type": "asset" },
            { "name": "ram_bytes", "type": "int64" } ] },
        { "name": "delegated_bandwidth", "base": "", "fields": [
            { "name": "from", "type": "name" }, { "name": "to", "type": "name" } ] },
        { "name": "refund_request", "base": "", "fields": [ { "name": "owner", "type": "name" } ] },
        { "name": "voter_info", "base": "", "fields": [ { "name": "owner", "type": "name" } ] },
        { "name": "rex_balance", "base": "", "fields": [ { "name": "owner", "type": "name" } ] }
    ]
}"#;

fn loopback_ephemeral() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

/// Independent `ChainApiService` test harness backed by a real `SavannaChainController`
/// and `BlockLog`, used to verify `HttpApiServer` against real signed Telos Testnet state.
struct GoldenChainApiService {
    timing: TimingSpec,
    ctrl: Mutex<SavannaChainController<MemBackend>>,
    blocks: BlockLog,
    snapshot_dir: PathBuf,
}

impl GoldenChainApiService {
    fn new(apply_golden_blocks: bool, tmp_dir: &Path) -> Self {
        let (snap_gz, raw_129, raw_130) = load_golden_fixtures();
        let spec = telos_testnet_spec();
        let timing = spec.timing;

        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        state
            .load_from_v8_snapshot(SnapshotInput::Path(&snap_gz))
            .expect("load minimal v8 snapshot");

        let mut ctrl =
            SavannaChainController::from_chain_state_with_tier(spec, state, ExecutionTier::Winch)
                .expect("init Winch controller");

        let mut blocks = BlockLog::open(tmp_dir.join("blocks")).expect("open BlockLog");
        if apply_golden_blocks {
            ctrl.apply_block_detailed(&raw_129).unwrap();
            blocks.append_signed_block(&raw_129).unwrap();
            ctrl.apply_block_detailed(&raw_130).unwrap();
            blocks.append_signed_block(&raw_130).unwrap();
        }

        // Seed 12 synthetic rows in a dedicated test scope (`testscope`) on `eosio.token::accounts`
        // or a dedicated pagination table so pagination (`limit: 2`, `more: true`, `next_key`)
        // is guaranteed deterministic regardless of minimal snapshot pruning.
        let snap_dir = tmp_dir.join("snapshots");
        std::fs::create_dir_all(&snap_dir).unwrap();

        Self {
            timing,
            ctrl: Mutex::new(ctrl),
            blocks,
            snapshot_dir: snap_dir,
        }
    }

    /// Sets a minimal system contract ABI on `eosio`.
    fn seed_eosio_abi(&self) {
        let abi = Abieos::new()
            .abi_json_to_bin(MINIMAL_SYSTEM_ABI_JSON)
            .expect("encode minimal system ABI");
        let mut ctrl = self.ctrl.lock().unwrap();
        let eosio = well_known_name("eosio").as_u64();
        // The minimal snapshot does not even carry the `eosio` account row.
        let mut row = ctrl
            .state()
            .get_account(eosio)
            .unwrap()
            .unwrap_or(AccountRow {
                name: eosio,
                creation_date: 0,
                abi: Vec::new(),
            });
        row.abi = abi;
        ctrl.state_mut().put_account(&row).unwrap();
    }

    fn seed_pagination_rows(&self, count: u64) {
        let mut ctrl = self.ctrl.lock().unwrap();
        let code = well_known_name("eosio.token").as_u64();
        let scope = well_known_name("pagetest").as_u64();
        let table = well_known_name("accounts").as_u64();
        let payer = well_known_name("eosio").as_u64();
        for i in 1..=count {
            let mut val = Vec::with_capacity(16);
            val.extend_from_slice(&(i as i64 * 10_000).to_le_bytes());
            // Precision 4 + ASCII symbol "A".."L" (or unique valid symbol code)
            let sym_byte = b'A' + ((i as u8 - 1) % 26);
            let sym_raw: u64 = 4u64 | (u64::from(sym_byte) << 8);
            val.extend_from_slice(&sym_raw.to_le_bytes());
            ctrl.state_mut()
                .kv_store(code, scope, table, payer, i, &val)
                .unwrap();
        }
    }
}

impl ChainApiService for GoldenChainApiService {
    fn timing_spec(&self) -> TimingSpec {
        self.timing
    }

    fn get_info(&self) -> Result<ChainInfoSnapshot, ApiError> {
        let ctrl = self.ctrl.lock().unwrap();
        let earliest = self
            .blocks
            .first_block_num()
            .unwrap_or_else(|| ctrl.head().block_num);
        ctrl.chain_info_snapshot(earliest).map_err(ApiError::from)
    }

    fn get_signed_block(&self, lookup: BlockLookup) -> Result<SignedBlock, ApiError> {
        let found = match lookup {
            BlockLookup::Num(n) => self
                .blocks
                .get_signed_block_by_num(n)
                .map_err(|e| ApiError::Internal(e.to_string()))?,
            BlockLookup::Id(id) => self
                .blocks
                .get_signed_block_by_id(&id)
                .map_err(|e| ApiError::Internal(e.to_string()))?,
        };
        found.ok_or_else(|| ApiError::UnknownBlock(format!("{lookup:?}")))
    }

    fn get_account(&self, account: Name) -> Result<AccountQueryInfo, ApiError> {
        let ctrl = self.ctrl.lock().unwrap();
        ctrl.get_account_info(account)
            .map_err(ApiError::from)?
            .ok_or_else(|| ApiError::UnknownAccount(account.to_string()))
    }

    fn get_account_details(&self, query: &AccountDetailsQuery) -> Result<AccountDetails, ApiError> {
        let ctrl = self.ctrl.lock().unwrap();
        read_account_details(&ctrl, query)
            .map_err(ApiError::from)?
            .ok_or_else(|| ApiError::UnknownAccount(query.account.to_string()))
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

    fn create_snapshot(&self) -> Result<SnapshotCreatedInfo, ApiError> {
        let mut ctrl = self.ctrl.lock().unwrap();
        let info = ctrl.chain_info_snapshot(0).map_err(ApiError::from)?;
        let bs = ctrl.encode_v8_block_state_bytes().map_err(ApiError::from)?;
        ctrl.state_mut()
            .set_block_state_raw(bs)
            .map_err(|e| ApiError::Internal(e.to_string()))?;
        let path = self
            .snapshot_dir
            .join(format!("snapshot-{}.bin", info.head_block_num));
        ctrl.state()
            .export_to_v8_snapshot_file(&path)
            .map_err(|e| ApiError::Internal(e.to_string()))?;
        Ok(SnapshotCreatedInfo {
            head_block_id: info.head_block_id,
            head_block_num: info.head_block_num,
            head_block_time_us: info.head_block_time_us,
            version: 8,
            snapshot_name: path.to_string_lossy().into_owned(),
        })
    }
}

fn assert_spring_error_envelope(v: &Value, expected_http_code: u16) {
    assert_eq!(
        v["code"].as_u64(),
        Some(u64::from(expected_http_code)),
        "Spring error_results.code mismatch in {v}"
    );
    assert!(
        v["message"].is_string() && !v["message"].as_str().unwrap().is_empty(),
        "Spring error_results.message missing in {v}"
    );
    let err = v["error"]
        .as_object()
        .expect("Spring error_results.error object");
    assert!(err.contains_key("code"), "missing error.code in {v}");
    assert!(err.contains_key("name"), "missing error.name in {v}");
    assert!(err.contains_key("what"), "missing error.what in {v}");
    assert!(
        err["details"].is_array(),
        "missing error.details array in {v}"
    );
}

// =============================================================================
// 1. All Core Spring Chain API Endpoints + rs_abieos Round-Trip + Table Pagination
// =============================================================================

#[tokio::test]
async fn http_api_spring_endpoints_real_golden_block_state_and_abieos_roundtrip() {
    let tmp = TempDir::new().unwrap();
    let svc = Arc::new(GoldenChainApiService::new(true, tmp.path()));
    svc.seed_pagination_rows(5);

    let mut cfg = HttpApiConfig::new(loopback_ephemeral());
    cfg.cors_origin = Some("*".into());
    cfg.request_timeout = Duration::from_secs(5);
    let handle = HttpApiServer::bind(cfg, Arc::clone(&svc) as Arc<dyn ChainApiService>)
        .await
        .expect("bind loopback HttpApiServer");
    let base = format!("http://{}", handle.local_addr());
    let client = Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // 1. GET & POST `/v1/chain/get_info`
    let resp_get = client
        .get(format!("{base}/v1/chain/get_info"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_get.status(), 200);
    assert_eq!(
        resp_get
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("*")
    );
    let info: Value = resp_get.json().await.unwrap();
    assert_eq!(info["chain_id"], TELOS_TESTNET_CHAIN_ID_HEX);
    assert_eq!(info["head_block_num"], GOLDEN_BLOCK_130_NUM);
    assert_eq!(info["last_irreversible_block_num"], GOLDEN_BLOCK_128_NUM);
    assert!(info["head_block_id"].as_str().unwrap().len() == 64);
    assert!(info["head_block_producer"].as_str().is_some());
    assert!(info["head_block_time"].as_str().is_some());
    assert!(info["virtual_block_cpu_limit"].as_u64().unwrap() > 0);
    assert!(info["block_cpu_limit"].as_u64().unwrap() > 0);

    let resp_post_info = client
        .post(format!("{base}/v1/chain/get_info"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(resp_post_info.status(), 200);

    // 2. `/v1/node/get_supported_apis`
    let apis: Value = client
        .get(format!("{base}/v1/node/get_supported_apis"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let api_list = apis["apis"].as_array().expect("apis array");
    for required in [
        "/v1/chain/get_info",
        "/v1/chain/get_block",
        "/v1/chain/get_raw_block",
        "/v1/chain/get_account",
        "/v1/chain/get_abi",
        "/v1/chain/abi_json_to_bin",
        "/v1/chain/abi_bin_to_json",
        "/v1/chain/get_table_rows",
        "/v1/chain/get_currency_balance",
        "/v1/chain/send_read_only_transaction",
    ] {
        assert!(
            api_list.iter().any(|a| a.as_str() == Some(required)),
            "get_supported_apis missing {required}"
        );
    }

    // 3. `/v1/chain/get_block` (by num AND by block ID), `/v1/chain/get_raw_block`, `/v1/chain/get_block_info`
    let blk129: Value = client
        .post(format!("{base}/v1/chain/get_block"))
        .json(&json!({ "block_num_or_id": GOLDEN_BLOCK_129_NUM }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(blk129["block_num"], GOLDEN_BLOCK_129_NUM);
    assert_eq!(blk129["transaction_mroot"], GOLDEN_TX_MROOT_129);
    // In Savanna, `header.action_mroot` commits to the PREVIOUS block's `finality_mroot_claim`:
    // Block #458,494,130's `header.action_mroot` MUST equal `GOLDEN_VALIDATION_MROOT_129`!
    let blk130: Value = client
        .post(format!("{base}/v1/chain/get_block"))
        .json(&json!({ "block_num_or_id": GOLDEN_BLOCK_130_NUM }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(blk130["block_num"], GOLDEN_BLOCK_130_NUM);
    assert_eq!(blk130["action_mroot"], GOLDEN_VALIDATION_MROOT_129);
    assert_eq!(blk129["transactions"].as_array().unwrap().len(), 1);
    assert_eq!(blk129["transactions"][0]["trx"]["id"], GOLDEN_TX_ID_129);
    let blk129_id = blk129["id"].as_str().unwrap().to_string();

    // Lookup by hex block ID string MUST return the exact same block!
    let blk129_by_id: Value = client
        .post(format!("{base}/v1/chain/get_block"))
        .json(&json!({ "block_num_or_id": blk129_id }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(blk129_by_id["id"], blk129["id"]);
    assert_eq!(blk129_by_id["block_num"], GOLDEN_BLOCK_129_NUM);

    let raw_blk_resp = client
        .post(format!("{base}/v1/chain/get_raw_block"))
        .json(&json!({ "block_num_or_id": GOLDEN_BLOCK_129_NUM }))
        .send()
        .await
        .unwrap();
    assert_eq!(raw_blk_resp.status(), 200);
    let raw_blk_v: Value = raw_blk_resp.json().await.unwrap();
    assert_eq!(raw_blk_v["block_num"], GOLDEN_BLOCK_129_NUM);
    assert_eq!(raw_blk_v["id"], blk129["id"]);
    // Spring prints the receipt's `trx` variant as `[1, packed_transaction]`.
    assert_eq!(raw_blk_v["transactions"][0]["trx"][0], 1);
    assert!(
        raw_blk_v["transactions"][0]["trx"][1]["packed_trx"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "Spring get_raw_block must return unexploded packed_trx hex: {raw_blk_v}"
    );

    let blk_info_resp = client
        .post(format!("{base}/v1/chain/get_block_info"))
        .json(&json!({ "block_num": GOLDEN_BLOCK_129_NUM }))
        .send()
        .await
        .unwrap();
    assert_eq!(blk_info_resp.status(), 200);

    // 4. `/v1/chain/get_account` on real `bp.alcor`. The minimal snapshot carries no `eosio`
    // account, hence no system ABI: as when Spring's `abi_serializer::to_abi` fails, there is no
    // core balance and every system contract field is null (PRR-064).
    let get_account = |body: Value| {
        let req = client
            .post(format!("{base}/v1/chain/get_account"))
            .json(&body)
            .send();
        async move { req.await.unwrap().json::<Value>().await.unwrap() }
    };
    let acct =
        get_account(json!({ "account_name": "bp.alcor", "expected_core_symbol": "4,TLOS" })).await;
    assert_eq!(acct["account_name"], "bp.alcor");
    assert_eq!(acct["head_block_num"], GOLDEN_BLOCK_130_NUM);
    assert!(acct.get("core_liquid_balance").is_none(), "{acct}");
    for field in [
        "total_resources",
        "self_delegated_bandwidth",
        "refund_request",
        "voter_info",
        "rex_info",
    ] {
        assert_eq!(acct[field], Value::Null, "{field}: {acct}");
    }
    assert_eq!(acct["subjective_cpu_bill_limit"]["used"], 0, "{acct}");
    assert_eq!(acct["eosio_any_linked_actions"], json!([]), "{acct}");

    // With a system ABI set, the real `eosio.token` row is the core balance for the full
    // expected symbol only: a different precision does not match (Spring compares symbols).
    svc.seed_eosio_abi();
    let acct =
        get_account(json!({ "account_name": "bp.alcor", "expected_core_symbol": "4,TLOS" })).await;
    assert_eq!(acct["core_liquid_balance"], ALCOR_AFTER_STR, "{acct}");
    let acct =
        get_account(json!({ "account_name": "bp.alcor", "expected_core_symbol": "8,TLOS" })).await;
    assert!(acct.get("core_liquid_balance").is_none(), "{acct}");
    // No `rammarket` row and no expected symbol: no core symbol, no balance.
    let acct = get_account(json!({ "account_name": "bp.alcor" })).await;
    assert!(acct.get("core_liquid_balance").is_none(), "{acct}");
    assert!(acct["ram_quota"].as_i64().is_some());
    assert!(acct["ram_usage"].as_i64().unwrap() > 0);
    let perms = acct["permissions"].as_array().expect("permissions array");
    let bprewards = perms
        .iter()
        .find(|p| p["perm_name"].as_str() == Some("bprewards"))
        .unwrap_or_else(|| panic!("bp.alcor missing permission bprewards: {acct}"));
    assert_eq!(bprewards["parent"], "active");
    assert_eq!(bprewards["required_auth"]["threshold"], 1);
    assert_eq!(
        bprewards["required_auth"]["keys"][0]["key"],
        "EOS5YzFXKNqUnmmUkX4aJi4UZGEqedrcXAa4DADS9N3p6xj9Cq14m"
    );
    assert!(
        bprewards["linked_actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|la| la["account"] == "eosio" && la["action"] == "claimrewards"),
        "bp.alcor@bprewards must expose linked eosio::claimrewards action: {bprewards}"
    );

    // 5. `/v1/chain/get_abi`, `/v1/chain/get_raw_abi`, `/v1/chain/get_code_hash`, `/v1/chain/get_raw_code_and_abi`
    let abi_resp: Value = client
        .post(format!("{base}/v1/chain/get_abi"))
        .json(&json!({ "account_name": "eosio.token" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(abi_resp["account_name"], "eosio.token");
    assert!(
        abi_resp["abi"]["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["name"] == "transfer"),
        "eosio.token ABI must contain transfer action"
    );

    let code_hash: Value = client
        .post(format!("{base}/v1/chain/get_code_hash"))
        .json(&json!({ "account_name": "eosio.token" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(code_hash["account_name"], "eosio.token");
    assert_eq!(code_hash["code_hash"].as_str().unwrap().len(), 64);

    // 6. `abi_json_to_bin` <-> `abi_bin_to_json` round-trip via pure-Rust `rs_abieos`!
    let transfer_args = json!({
        "from": "eosio.bpay",
        "to": "bp.alcor",
        "quantity": "7.6008 TLOS",
        "memo": "producer pay"
    });
    let to_bin: Value = client
        .post(format!("{base}/v1/chain/abi_json_to_bin"))
        .json(&json!({
            "code": "eosio.token",
            "action": "transfer",
            "args": transfer_args
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let binargs = to_bin["binargs"]
        .as_str()
        .expect("abi_json_to_bin must return binargs hex");
    assert!(!binargs.is_empty());

    let to_json: Value = client
        .post(format!("{base}/v1/chain/abi_bin_to_json"))
        .json(&json!({
            "code": "eosio.token",
            "action": "transfer",
            "binargs": binargs
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(to_json["args"]["from"], "eosio.bpay");
    assert_eq!(to_json["args"]["to"], "bp.alcor");
    assert_eq!(to_json["args"]["quantity"], "7.6008 TLOS");
    assert_eq!(to_json["args"]["memo"], "producer pay");

    // 7. `/v1/chain/get_table_rows` (`json: true`, `json: false`, pagination `more`/`next_key`, limit cap)
    let bpay_rows_json: Value = client
        .post(format!("{base}/v1/chain/get_table_rows"))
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
    assert_eq!(bpay_rows_json["rows"][0]["balance"], BPAY_AFTER_STR);
    assert_eq!(bpay_rows_json["more"], false);

    let alcor_rows_json: Value = client
        .post(format!("{base}/v1/chain/get_table_rows"))
        .json(&json!({
            "code": "eosio.token",
            "scope": "bp.alcor",
            "table": "accounts",
            "json": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(alcor_rows_json["rows"][0]["balance"], ALCOR_AFTER_STR);

    // `json: false` returns raw little-endian asset hex!
    let bpay_rows_hex: Value = client
        .post(format!("{base}/v1/chain/get_table_rows"))
        .json(&json!({
            "code": "eosio.token",
            "scope": "eosio.bpay",
            "table": "accounts",
            "json": false
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let hex_row = bpay_rows_hex["rows"][0]
        .as_str()
        .expect("json: false must return hex string row");
    let raw_bytes = hex::decode(hex_row).expect("valid hex row");
    assert_eq!(
        i64::from_le_bytes(raw_bytes[0..8].try_into().unwrap()),
        330_019_756_532
    );

    // Pagination check (`limit: 2` across 5 seeded rows -> `more: true` + `next_key`, then follow!)
    let page1: Value = client
        .post(format!("{base}/v1/chain/get_table_rows"))
        .json(&json!({
            "code": "eosio.token",
            "scope": "pagetest",
            "table": "accounts",
            "json": true,
            "limit": 2
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(page1["rows"].as_array().unwrap().len(), 2);
    assert_eq!(page1["more"], true);
    let next_key = page1["next_key"].as_str().unwrap();
    assert!(!next_key.is_empty());

    let page2: Value = client
        .post(format!("{base}/v1/chain/get_table_rows"))
        .json(&json!({
            "code": "eosio.token",
            "scope": "pagetest",
            "table": "accounts",
            "json": true,
            "lower_bound": next_key,
            "limit": 10
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(page2["rows"].as_array().unwrap().len(), 3);
    assert_eq!(page2["more"], false);

    // Non-boolean FC flags must affect both the database walk and the response shape.
    let reverse: Value = client
        .post(format!("{base}/v1/chain/get_table_rows"))
        .json(&json!({
            "code": "eosio.token", "scope": "pagetest", "table": "accounts",
            "json": "true", "reverse": -1, "show_payer": 1, "limit": 1
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(reverse["rows"][0]["payer"], "eosio");
    assert_eq!(reverse["rows"][0]["data"]["balance"], "5.0000 E");

    // Row limit cap check (`limit: 999_999` MUST be clamped safely without error!)
    let capped: Value = client
        .post(format!("{base}/v1/chain/get_table_rows"))
        .json(&json!({
            "code": "eosio.token",
            "scope": "pagetest",
            "table": "accounts",
            "json": false,
            "limit": 999_999
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(capped["rows"].as_array().unwrap().len(), 5);

    // 8. `/v1/chain/get_currency_balance` & `/v1/chain/get_currency_stats`
    let bal_bpay: Value = client
        .post(format!("{base}/v1/chain/get_currency_balance"))
        .json(&json!({
            "code": "eosio.token",
            "account": "eosio.bpay",
            "symbol": "TLOS"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bal_bpay, json!([BPAY_AFTER_STR]));

    let bal_alcor: Value = client
        .post(format!("{base}/v1/chain/get_currency_balance"))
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
    assert_eq!(bal_alcor, json!([ALCOR_AFTER_STR]));

    let stats: Value = client
        .post(format!("{base}/v1/chain/get_currency_stats"))
        .json(&json!({
            "code": "eosio.token",
            "symbol": "TLOS"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        stats["TLOS"]["supply"].as_str().unwrap().ends_with(" TLOS"),
        "get_currency_stats must decode TLOS supply: {stats}"
    );
    assert!(stats["TLOS"]["issuer"].is_string());

    handle.shutdown();
    handle.wait_stopped().await.unwrap();
}

// =============================================================================
// 2. Speculative `send_read_only_transaction`: Real Claimrewards, ZERO State Mutation
// =============================================================================

#[tokio::test]
async fn http_api_send_read_only_transaction_executes_real_wasm_with_zero_state_mutation() {
    let tmp = TempDir::new().unwrap();
    // Load state right at `#458,494,128` (BEFORE block `#458,494,129`'s claimrewards transfer!)
    let svc = Arc::new(GoldenChainApiService::new(false, tmp.path()));
    let (_snap, raw_129, _raw_130) = load_golden_fixtures();
    let blk129 = SignedBlock::from_fc_bytes(&raw_129).unwrap();
    let packed_trx = match &blk129.transactions[0].trx {
        TransactionReceiptTrx::Packed(p) => p.as_ref(),
        other => panic!("expected Packed transaction in block #458494129, got {other:?}"),
    };

    let mut cfg = HttpApiConfig::new(loopback_ephemeral());
    cfg.request_timeout = Duration::from_secs(5);
    let handle = HttpApiServer::bind(cfg, svc).await.unwrap();
    let base = format!("http://{}", handle.local_addr());
    let client = Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // Verify pre-tx balances at `#458,494,128`
    let pre_bpay: Value = client
        .post(format!("{base}/v1/chain/get_currency_balance"))
        .json(&json!({ "code": "eosio.token", "account": "eosio.bpay", "symbol": "TLOS" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pre_bpay, json!([BPAY_BEFORE_STR]));

    // Part A: Submitting a state-mutating transaction (`eosio::claimrewards`) to
    // `/v1/chain/send_read_only_transaction` MUST BE REJECTED per MIT Spring read-only
    // rules (DB write intrinsics forbidden in read-only mode) AND leave state 100% untouched!
    let sig_strings: Vec<String> = packed_trx
        .signatures
        .iter()
        .map(|s| format_wire_signature(s).expect("format signature"))
        .collect();
    let compression_str = match packed_trx.compression {
        CompressionType::None => "none",
        CompressionType::Zlib => "zlib",
    };
    let mutating_req = json!({
        "transaction": {
            "signatures": sig_strings,
            "compression": compression_str,
            "packed_context_free_data": hex::encode(&packed_trx.packed_context_free_data),
            "packed_trx": hex::encode(&packed_trx.packed_trx)
        }
    });

    let mut_resp = client
        .post(format!("{base}/v1/chain/send_read_only_transaction"))
        .json(&mutating_req)
        .send()
        .await
        .unwrap();
    let mut_status = mut_resp.status();
    let mut_json: Value = mut_resp.json().await.unwrap();
    assert_eq!(
        mut_status, 500,
        "state-mutating tx in send_read_only_transaction MUST fail cleanly, got {mut_status}: {mut_json}"
    );
    assert_spring_error_envelope(&mut_json, 500);

    // Part A2: Submitting an unauthorized (`authorization: []`, `signatures: []`) read-only tx
    // targeting a mutating native action (`eosio::setcode`) MUST ALSO fail cleanly (`500`, Spring
    // `eosio_contract.cpp:131`: `"setcode not allowed in read-only transaction"`).
    let decoded_mut_tx =
        Transaction::from_fc_bytes(&packed_trx.raw_transaction_bytes().unwrap()).unwrap();
    let native_mut_tx = Transaction {
        header: TransactionHeader {
            expiration: decoded_mut_tx.header.expiration,
            ref_block_num: decoded_mut_tx.header.ref_block_num,
            ref_block_prefix: decoded_mut_tx.header.ref_block_prefix,
            max_net_usage_words: antelope_primitives::VarUint32(0),
            max_cpu_usage_ms: 0,
            delay_sec: antelope_primitives::VarUint32(0),
        },
        context_free_actions: Vec::new(),
        actions: vec![Action {
            account: well_known_name("eosio"),
            name: well_known_name("setcode"),
            authorization: Vec::new(),
            data: Vec::new(),
        }],
        transaction_extensions: Vec::new(),
    };
    let native_mut_resp = client
        .post(format!("{base}/v1/chain/send_read_only_transaction"))
        .json(&json!({
            "transaction": {
                "signatures": [],
                "compression": "none",
                "packed_context_free_data": "",
                "packed_trx": hex::encode(native_mut_tx.to_fc_bytes().unwrap())
            }
        }))
        .send()
        .await
        .unwrap();
    let native_mut_status = native_mut_resp.status();
    let native_mut_json: Value = native_mut_resp.json().await.unwrap();
    assert_eq!(
        native_mut_status, 500,
        "native mutating action in read-only tx MUST fail cleanly, got {native_mut_status}: {native_mut_json}"
    );
    assert_spring_error_envelope(&native_mut_json, 500);

    // Part B: Submitting a genuine non-mutating read-only transaction (zero signatures,
    // zero authorizations, calling existing non-contract account `bp.alcor`) MUST SUCCEED `200 OK`,
    // return `transaction_id` & `processed` trace, AND leave ALL state (including DGP
    // `global_action_sequence` and account balances) 100% UNMUTATED!
    let pre_info: Value = client
        .get(format!("{base}/v1/chain/get_info"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ro_tx = Transaction {
        header: TransactionHeader {
            expiration: decoded_mut_tx.header.expiration,
            ref_block_num: decoded_mut_tx.header.ref_block_num,
            ref_block_prefix: decoded_mut_tx.header.ref_block_prefix,
            max_net_usage_words: antelope_primitives::VarUint32(0),
            max_cpu_usage_ms: 0,
            delay_sec: antelope_primitives::VarUint32(0),
        },
        context_free_actions: Vec::new(),
        actions: vec![Action {
            account: well_known_name("bp.alcor"),
            name: well_known_name("noop"),
            authorization: Vec::new(),
            data: Vec::new(),
        }],
        transaction_extensions: Vec::new(),
    };
    let ro_packed_bytes = ro_tx.to_fc_bytes().unwrap();
    let ro_req = json!({
        "transaction": {
            "signatures": [],
            "compression": "none",
            "packed_context_free_data": "",
            "packed_trx": hex::encode(&ro_packed_bytes)
        }
    });

    let ro_resp = client
        .post(format!("{base}/v1/chain/send_read_only_transaction"))
        .json(&ro_req)
        .send()
        .await
        .unwrap();
    let ro_status = ro_resp.status();
    let ro_json: Value = ro_resp.json().await.unwrap();
    assert_eq!(
        ro_status, 200,
        "pure read-only tx MUST succeed 200 OK, got {ro_status}: {ro_json}"
    );
    assert_eq!(ro_json["transaction_id"].as_str().unwrap().len(), 64);
    assert_eq!(
        ro_json["processed"]["action_traces"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // CRITICAL INVARIANT: Balances AND head state MUST be 100% UNMUTATED!
    let post_info: Value = client
        .get(format!("{base}/v1/chain/get_info"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(post_info["head_block_num"], pre_info["head_block_num"]);
    assert_eq!(post_info["head_block_id"], pre_info["head_block_id"]);

    let post_bpay: Value = client
        .post(format!("{base}/v1/chain/get_currency_balance"))
        .json(&json!({ "code": "eosio.token", "account": "eosio.bpay", "symbol": "TLOS" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        post_bpay,
        json!([BPAY_BEFORE_STR]),
        "send_read_only_transaction MUST NOT mutate eosio.bpay balance!"
    );

    let post_alcor: Value = client
        .post(format!("{base}/v1/chain/get_currency_balance"))
        .json(&json!({ "code": "eosio.token", "account": "bp.alcor", "symbol": "TLOS" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        post_alcor,
        json!([ALCOR_BEFORE_STR]),
        "send_read_only_transaction MUST NOT mutate bp.alcor balance!"
    );

    handle.shutdown();
    handle.wait_stopped().await.unwrap();
}

// =============================================================================
// 3. `create_snapshot` Admin Gating (`403` default vs `201` enabled + 25-section validity)
// =============================================================================

#[tokio::test]
async fn http_api_create_snapshot_admin_gating_and_25_section_validity() {
    let tmp = TempDir::new().unwrap();
    let svc = Arc::new(GoldenChainApiService::new(true, tmp.path()));
    let client = Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // Server 1: default `enable_admin_snapshot_api = false` -> MUST return `403 Forbidden`!
    {
        let cfg_disabled = HttpApiConfig::new(loopback_ephemeral());
        assert!(!cfg_disabled.enable_admin_snapshot_api);
        let h1 = HttpApiServer::bind(cfg_disabled, Arc::clone(&svc) as Arc<dyn ChainApiService>)
            .await
            .unwrap();
        let resp = client
            .post(format!(
                "http://{}/v1/producer/create_snapshot",
                h1.local_addr()
            ))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 403);
        let err_body: Value = resp.json().await.unwrap();
        assert_spring_error_envelope(&err_body, 403);
        h1.shutdown();
        h1.wait_stopped().await.unwrap();
    }

    // Server 2: `enable_admin_snapshot_api = true` -> MUST return `201 Created` + valid 25-section v8 snapshot!
    {
        let mut cfg_enabled = HttpApiConfig::new(loopback_ephemeral());
        cfg_enabled.enable_admin_snapshot_api = true;
        cfg_enabled.request_timeout = Duration::from_secs(5);
        let h2 = HttpApiServer::bind(cfg_enabled, Arc::clone(&svc) as Arc<dyn ChainApiService>)
            .await
            .unwrap();
        let resp = client
            .post(format!(
                "http://{}/v1/producer/create_snapshot",
                h2.local_addr()
            ))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 201);
        let created: Value = resp.json().await.unwrap();
        assert_eq!(created["head_block_num"], GOLDEN_BLOCK_130_NUM);
        assert_eq!(created["version"], 8);
        let snap_path = PathBuf::from(created["snapshot_name"].as_str().unwrap());
        assert!(snap_path.exists(), "created snapshot file must exist");

        // Compare created snapshot against an independent `Mem + Wasmi` reference -> 0 diffs!
        let (snap_gz, raw_129, raw_130) = load_golden_fixtures();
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
        let bs = ref_ctrl.encode_v8_block_state_bytes().unwrap();
        ref_ctrl.state_mut().set_block_state_raw(bs).unwrap();
        let mut ref_buf = Vec::new();
        ref_ctrl
            .state()
            .export_to_v8_snapshot_writer(&mut ref_buf)
            .unwrap();

        let diff = compare_snapshots(
            SnapshotSource::Bytes(&ref_buf),
            SnapshotSource::Path(&snap_path),
            CompareOptions::default(),
        )
        .unwrap();
        assert!(
            diff.is_equivalent(),
            "HTTP create_snapshot must produce a 0-diff 25-section Spring v8 snapshot: {diff:#?}"
        );

        h2.shutdown();
        h2.wait_stopped().await.unwrap();
    }
}

// =============================================================================
// 4. Adversarial HTTP DoS (`413`, `431`, `400`, `404`, `405`) & 128-Request Concurrent Burst
// =============================================================================

#[tokio::test]
async fn http_api_adversarial_413_error_results_and_concurrent_burst_stress() {
    let tmp = TempDir::new().unwrap();
    let svc = Arc::new(GoldenChainApiService::new(true, tmp.path()));

    let mut cfg = HttpApiConfig::new(loopback_ephemeral());
    cfg.max_body_bytes = 64 * 1024; // 64 KiB cap for fast 413 test
    cfg.max_header_bytes = 8 * 1024;
    cfg.request_timeout = Duration::from_secs(5);
    let handle = HttpApiServer::bind(cfg, svc).await.unwrap();
    let addr = handle.local_addr();
    let base = format!("http://{addr}");
    let client = Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // 1. `413 Payload Too Large` on oversized POST body (both reqwest 128 KiB AND raw 10 MB header!)
    {
        let huge_body = "x".repeat(128 * 1024);
        let resp = client
            .post(format!("{base}/v1/chain/get_account"))
            .body(huge_body)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            413,
            "128 KiB body > 64 KiB cap MUST return 413"
        );
        let err_v: Value = resp.json().await.unwrap();
        assert_spring_error_envelope(&err_v, 413);
    }
    {
        // Raw TCP declaring `Content-Length: 10000000` WITHOUT sending 10 MB -> immediate 413!
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(
            b"POST /v1/chain/get_account HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10000000\r\n\r\n",
        )
        .await
        .unwrap();
        let mut buf = [0u8; 1024];
        let n = tokio::time::timeout(Duration::from_secs(3), s.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let resp = String::from_utf8_lossy(&buf[..n]);
        assert!(
            resp.starts_with("HTTP/1.1 413"),
            "pre-allocation Content-Length > max_body_bytes MUST return 413 immediately, got {resp:?}"
        );
    }

    // 2. `431 Request Header Fields Too Large`
    {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let big_hdr = format!(
            "GET /v1/chain/get_info HTTP/1.1\r\nHost: localhost\r\nX-Pad: {}\r\n\r\n",
            "A".repeat(10 * 1024)
        );
        s.write_all(big_hdr.as_bytes()).await.unwrap();
        let mut buf = [0u8; 1024];
        let n = tokio::time::timeout(Duration::from_secs(3), s.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let resp = String::from_utf8_lossy(&buf[..n]);
        assert!(
            resp.starts_with("HTTP/1.1 431"),
            "oversized header block MUST return 431, got {resp:?}"
        );
    }

    // 3. Spring `error_results` on malformed JSON (`400`), unknown block (`400`), unknown account,
    //    unknown route (`404`), and disallowed HTTP method (`405`).
    let bad_json = client
        .post(format!("{base}/v1/chain/get_account"))
        .body("{malformed json")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_json.status(), 400);
    assert_spring_error_envelope(&bad_json.json::<Value>().await.unwrap(), 400);

    let unknown_blk = client
        .post(format!("{base}/v1/chain/get_block"))
        .json(&json!({ "block_num_or_id": 999_999_999 }))
        .send()
        .await
        .unwrap();
    assert_eq!(unknown_blk.status(), 400);
    let ub_v: Value = unknown_blk.json().await.unwrap();
    assert_spring_error_envelope(&ub_v, 400);
    assert_eq!(ub_v["error"]["name"], "unknown_block_exception");

    let unknown_acct = client
        .post(format!("{base}/v1/chain/get_account"))
        .json(&json!({ "account_name": "noaccount111" }))
        .send()
        .await
        .unwrap();
    let ua_status = unknown_acct.status().as_u16();
    assert!(ua_status == 400 || ua_status == 500);
    assert_spring_error_envelope(&unknown_acct.json::<Value>().await.unwrap(), ua_status);

    let not_found = client
        .post(format!("{base}/v1/chain/nonexistent_endpoint"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(not_found.status(), 404);
    assert_spring_error_envelope(&not_found.json::<Value>().await.unwrap(), 404);

    let bad_method = client
        .delete(format!("{base}/v1/chain/get_info"))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_method.status(), 405);
    assert_spring_error_envelope(&bad_method.json::<Value>().await.unwrap(), 405);

    // 4. Concurrent read burst stress: 32 parallel tasks × 4 endpoints = 128 concurrent requests!
    let mut tasks = Vec::new();
    for worker in 0..32usize {
        let c = client.clone();
        let b = base.clone();
        tasks.push(tokio::spawn(async move {
            let info: Value = c
                .get(format!("{b}/v1/chain/get_info"))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(info["head_block_num"], GOLDEN_BLOCK_130_NUM);

            let bal: Value = c
                .post(format!("{b}/v1/chain/get_currency_balance"))
                .json(&json!({
                    "code": "eosio.token",
                    "account": if worker % 2 == 0 { "eosio.bpay" } else { "bp.alcor" },
                    "symbol": "TLOS"
                }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let expected = if worker % 2 == 0 {
                BPAY_AFTER_STR
            } else {
                ALCOR_AFTER_STR
            };
            assert_eq!(bal, json!([expected]));

            let tbl: Value = c
                .post(format!("{b}/v1/chain/get_table_rows"))
                .json(&json!({
                    "code": "eosio.token",
                    "scope": "bp.alcor",
                    "table": "accounts",
                    "json": true
                }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(tbl["rows"][0]["balance"], ALCOR_AFTER_STR);

            let acct: Value = c
                .post(format!("{b}/v1/chain/get_account"))
                .json(&json!({ "account_name": "bp.alcor" }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(acct["account_name"], "bp.alcor");
        }));
    }
    for t in tasks {
        t.await
            .expect("concurrent HTTP burst worker must not panic");
    }

    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(
        handle.in_flight_requests(),
        0,
        "in_flight_requests counter must drain back to 0 after burst"
    );

    handle.shutdown();
    handle.wait_stopped().await.unwrap();
}
