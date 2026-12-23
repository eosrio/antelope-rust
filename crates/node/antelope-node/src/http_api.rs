//! Pure-Rust, zero-`unsafe` off-thread HTTP/1.1 Spring `chain_api_plugin` server (Port Lane C).
//!
//! Mirrors Spring (`e6a99f68b`):
//! - `plugins/http_plugin/include/eosio/http_plugin/http_plugin.hpp` & `http_plugin.cpp`
//!   (Spring `error_results` JSON envelope, `max-body-size`, `max-response-time-ms`,
//!   HTTP/1.1 Keep-Alive, optional CORS headers & `OPTIONS` preflight)
//! - `plugins/chain_api_plugin/chain_api_plugin.cpp` & `plugins/chain_plugin/chain_plugin.{hpp,cpp}`
//!   (all core `/v1/chain/*` read/write endpoints and status codes `200`/`202`/`400`/`401`/`403`/`404`/`408`/`409`/`413`/`500`)
//! - `plugins/producer_api_plugin/producer_api_plugin.cpp` (`/v1/producer/create_snapshot`, `201 Created`
//!   when explicitly enabled via `enable_admin_snapshot_api`, `403 Forbidden` by default)
//!
//! # Architecture & Thread Isolation
//! All JSON parsing, `rs_abieos` (`rust-backend`) ABI encoding/decoding, Base64/hex
//! formatting, and `serde_json` serialization execute exclusively on the HTTP blocking
//! worker pool via `tokio::task::spawn_blocking` — **never** on the single-threaded
//! consensus/state-writer thread.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ops::Deref;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use antelope_chain::{
    AccountPermissionInfo, AccountQueryInfo, AccountResourceLimit, AccountsByAuthorizersCursor,
    AccountsByAuthorizersRequest, AccountsByAuthorizersResult, ActionTrace, Asset,
    AuthorizerAccountFilter, AuthorizerKind, ChainError, ChainInfoSnapshot, CurrencyStats,
    DEFAULT_ACCOUNTS_BY_AUTHORIZERS_LIMIT, FilterListViolation, MAX_ACCOUNTS_BY_AUTHORIZERS_LIMIT,
    MAX_PRODUCERS_LIMIT, MAX_TABLE_ROWS_LIMIT, ProducersQueryRequest, ProducersQueryResult,
    RawCodeAndAbi, SubjectiveBillingSnapshot, SubjectiveBillingUpdate, TableBoundKey,
    TableIndexKind, TableRowsRawResult, TableRowsRequest, TransactionFilterLists, TransactionTrace,
    WhitelistBlacklistUpdate, parse_action_blacklist_entry, parse_filter_name,
    parse_filter_public_key, parse_index_position, symbol_code_to_u64,
};
use antelope_crypto::{
    BlsPublicKey, BlsSignature, SavannaMerkleProof, alcor_strings, bls_public_key_to_str,
    bls_signature_to_str, sha256,
};
use antelope_finality::SavannaBootstrapState;
use antelope_primitives::{
    Action, ActionReceipt, BlockExtension, BlockSigningAuthority, BlockSlot, Checksum256,
    CompressionType, DynamicBitset, Extension, FcDecode, FcEncode, FcReader, FinalityExtension,
    FinalityLeafNode, FinalizerAuthority, FinalizerPolicy, FinalizerPolicyDiff, HeaderExtension,
    IncrementalMerkleTree, Name, PackedTransaction, PermissionLevel, ProducerAuthority,
    ProducerAuthoritySchedule, ProposerPolicyDiff, Qc, QcSig, SignedBlock, SignedBlockHeader,
    SignedTransaction, TimingSpec, Transaction, TransactionHeader, TransactionReceipt,
    TransactionReceiptTrx, TransactionStatus, VarUint32, WireBlsPublicKey, WirePublicKey,
    WireSignature,
};
use antelope_state::keys::Key256;
use antelope_state::{ChainbaseTable, StateError};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use rs_abieos::{AbiHandle, Abieos, CodecOptions};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::{Map, Value, json};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, Semaphore, watch};
use tokio::task::JoinHandle;

use crate::abi_codec::{self, AbiEntry, RequestAbis, spring_i64_json, spring_u64_json};
use crate::account_system_rows::{
    AccountDetails, AccountDetailsQuery, collect_account_system_rows, parse_spring_symbol,
    render_system_fields_with_timing, zero_subjective_cpu_bill_limit,
};
use crate::ha_mesh::{HaHandoffRequest, HaHandoffResponse, HaMeshStatus};
use crate::http_routes::{
    ChainRouteRegistry, CoreChainRoute, CoreChainRouteSpec, CoreDispatch, CoreRouteGate,
    DEFAULT_HTTP_MAX_MODULE_RESPONSE_BYTES, RouteTarget, encode_bounded_module_response,
    sanitize_module_error_response,
};
use crate::producer::{
    ProducerDrainRequest, ProducerDrainState, ProducerDrainStatus, ProducerRuntimeOptions,
    ProducerRuntimeOptionsUpdate,
};

use crate::rpc::parse_antelope_signature_str;

/// Default hard upper bound on incoming HTTP request body bytes (`1 MiB`).
pub const DEFAULT_HTTP_MAX_BODY_BYTES: usize = 1024 * 1024;

/// Default hard upper bound on incoming HTTP request header bytes (`16 KiB`).
pub const DEFAULT_HTTP_MAX_HEADER_BYTES: usize = 16 * 1024;

/// Default per-request execution deadline in milliseconds (`500 ms`).
pub const DEFAULT_HTTP_REQUEST_TIMEOUT_MS: u64 = 500;

/// Default idle Keep-Alive connection timeout in seconds (`15 s`).
pub const DEFAULT_HTTP_KEEP_ALIVE_TIMEOUT_SECS: u64 = 15;

/// Longest [`HttpApiHandle::wait_stopped`] waits for connection tasks and blocking
/// workers to drop server state after shutdown. Holders that outlive this grace
/// period are logged and shutdown returns rather than hanging.
const HTTP_SHUTDOWN_HOLDER_GRACE: Duration = Duration::from_secs(10);

/// Default maximum concurrent in-flight HTTP requests.
pub const DEFAULT_HTTP_MAX_CONCURRENT_REQUESTS: usize = 128;

/// Default hard upper bound on rows returned by `/v1/chain/get_table_rows` (`1,000`).
pub const DEFAULT_HTTP_MAX_TABLE_ROWS_LIMIT: u32 = MAX_TABLE_ROWS_LIMIT;

/// Default page limit for `/v1/chain/get_accounts_by_authorizers` (`1,000`).
pub const DEFAULT_HTTP_ACCOUNTS_BY_AUTHORIZERS_LIMIT: u32 = DEFAULT_ACCOUNTS_BY_AUTHORIZERS_LIMIT;

/// Default per-call ABI decode deadline (Spring `abi-serializer-max-time-ms`, `15`).
pub const DEFAULT_ABI_SERIALIZER_MAX_TIME_MS: u64 = 15;

/// Default row-walk time limit of `get_table_rows` and `get_producers` in milliseconds (Spring
/// `http-max-response-time-ms`, `15`; PRR-045).
pub const DEFAULT_HTTP_MAX_RESPONSE_TIME_MS: i64 = 15;

/// Default cap on rows `get_currency_balance` and `get_currency_stats` scan in one request
/// (`[http] max_scanned_rows`, PRR-045).
pub const DEFAULT_HTTP_MAX_SCANNED_ROWS: u64 = 100_000;

/// Hard cap on entries per filter array (`accounts` / `keys`) in `/v1/chain/get_accounts_by_authorizers`.
const MAX_AUTHORIZER_QUERY_FILTERS: usize = 1_024;

/// Hard cap on a single HTTP chunk-size line (`<hex>[;ext]\r\n`).
const MAX_CHUNK_LINE_BYTES: usize = 128;

/// Hard cap on parsed HTTP header count per request.
const MAX_HEADER_COUNT: usize = 128;

/// Hard cap on read chunk size while draining socket bytes.
const SOCKET_READ_CHUNK_BYTES: usize = 16 * 1024;

const LIGHT_STREAM_INFO_PATH: &str = "/v1/chain/get_light_stream_info";

/// Configuration for [`HttpApiServer`].
#[derive(Clone)]
pub struct HttpApiConfig {
    /// Local TCP bind address (e.g. `127.0.0.1:8888` or `127.0.0.1:0` in tests).
    pub listen_addr: SocketAddr,
    /// Hard maximum request body size in bytes (requests exceeding this receive `413` before allocation).
    pub max_body_bytes: usize,
    /// Hard maximum HTTP header block size in bytes (exceeding returns `431`).
    pub max_header_bytes: usize,
    /// Hard per-request timeout covering body read and handler execution (exceeding returns `408`).
    pub request_timeout: Duration,
    /// Idle timeout waiting for the next HTTP/1.1 Keep-Alive request on an open TCP connection.
    pub keep_alive_timeout: Duration,
    /// Bounded concurrency ceiling enforced via [`Semaphore`].
    pub max_concurrent_requests: usize,
    /// Dedicated bounded concurrency ceiling for asynchronously held
    /// `POST /v1/chain/send_transaction2` (`retry_trx = true`) connections (separate from
    /// [`Self::max_concurrent_requests`] so held retry waiters never starve normal RPCs).
    pub max_retry_waiters: usize,
    /// Per-canonical-IP concurrency ceiling for asynchronously held
    /// `POST /v1/chain/send_transaction2` (`retry_trx = true`) connections (`0` = unlimited).
    pub max_retry_waiters_per_ip: usize,
    /// Server-side upper bound on `/v1/chain/get_table_rows` `limit` (clamped to [`MAX_TABLE_ROWS_LIMIT`]).
    pub max_table_rows_limit: u32,
    /// Enables `POST /v1/producer/create_snapshot` (`201 Created`). Disabled (`false` -> `403`) by default.
    pub enable_admin_snapshot_api: bool,
    /// Enables `/v1/producer/{pause,resume,paused,get_runtime_options,update_runtime_options,
    /// schedule_protocol_feature_activations,get_whitelist_blacklist,set_whitelist_blacklist,
    /// get_greylist,add_greylist_accounts,remove_greylist_accounts}` and `/v1/ha/*`.
    /// Disabled (`false` -> `403`) by default.
    pub enable_producer_api: bool,
    /// Explicitly allow `/v1/producer/*` and `/v1/ha/*` on non-loopback `listen_addr` bindings
    /// and non-loopback peer sockets. Disabled (`false`, fail-closed) by default.
    pub allow_remote_producer_api: bool,
    /// Optional Bearer token required on all `/v1/producer/*` and `/v1/ha/*` requests.
    /// Redacted in `Debug` output and never logged.
    pub producer_api_token: Option<String>,
    /// Serves `POST /v1/chain/get_accounts_by_authorizers` (Spring `enable-account-queries`).
    /// Disabled by default: the route is then an unknown endpoint (`404`) and is not listed in
    /// `/v1/node/get_supported_apis` (PRR-044).
    pub enable_account_queries: bool,
    /// Executes `POST /v1/chain/send_read_only_transaction` (Spring `read-only-threads > 0`).
    /// When `false` the route stays listed and fails with `unsupported_feature` (`3100008`,
    /// PRR-012). Enabled by default, as on a Spring API node.
    pub read_only_trx_enabled: bool,
    /// Per-call ABI (de)serialization deadline in milliseconds (Spring
    /// `abi-serializer-max-time-ms`, default `15`; `None` = no deadline). Applied to every ABI
    /// decode and encode of the API: table and producer rows, `get_account` system rows,
    /// `abi_bin_to_json` / `abi_json_to_bin`, block and trace action data, and JSON
    /// transactions (PRR-045, PRR-064).
    pub abi_serializer_max_time_ms: Option<u64>,
    /// Row-walk time limit of `get_table_rows` and `get_producers` (Spring
    /// `http-max-response-time-ms`, default 15 ms; `None` = unlimited). The walk stops once this
    /// much time has passed since it started and answers the rows so far with `more` set; a
    /// request's `time_limit_ms` can only narrow it (PRR-045).
    pub max_response_time: Option<Duration>,
    /// Optional `Access-Control-Allow-Origin` header value (e.g. `Some("*".into())`).
    pub cors_origin: Option<String>,
    /// Additional browser origin allowed for light stream connections and discovery.
    pub light_stream_allowed_origin: Option<String>,
    /// Operator-advertised public HTTP/3 endpoint, if configured.
    pub light_webtransport_url: Option<String>,
    /// Live lowercase SHA-256 hex digest of the self-signed WebTransport leaf, if enabled.
    pub light_webtransport_certificate_sha256: Option<watch::Receiver<String>>,
    /// Short server version hash/tag emitted in `/v1/chain/get_info` (`server_version`).
    pub server_version: String,
    /// Human-readable version emitted in `/v1/chain/get_info` (`server_version_string`).
    pub server_version_string: String,
    /// Full version banner emitted in `/v1/chain/get_info` (`server_full_version_string`).
    pub server_full_version_string: String,
    /// Hard maximum encoded JSON response size in bytes for profile module HTTP routes
    /// (default `4 MiB`). Responses exceeding this cap are discarded before writing and
    /// replaced with HTTP `500` and a fixed safe Spring error body.
    pub max_module_response_bytes: usize,
    /// Immutable startup chain route and error-mapping registry consulted after every core
    /// access check. Defaults to core's built-in Spring registry (today's exact routes).
    pub route_registry: Arc<ChainRouteRegistry>,
}

pub(crate) fn validate_light_stream_origin(
    allowed_origin: Option<&str>,
) -> Result<(), HttpApiError> {
    if let Some(origin) = allowed_origin
        && origin != "*"
        && !reqwest::Url::parse(origin).is_ok_and(|url| {
            matches!(url.scheme(), "http" | "https") && url.origin().ascii_serialization() == origin
        })
    {
        return Err(HttpApiError::InvalidConfig(
            "light_stream_allowed_origin must be an HTTP(S) origin or *".into(),
        ));
    }
    Ok(())
}

impl HttpApiConfig {
    /// Builds a default-hardened [`HttpApiConfig`] bound to `listen_addr`.
    #[must_use]
    pub fn new(listen_addr: SocketAddr) -> Self {
        let ver = env!("CARGO_PKG_VERSION");
        Self {
            listen_addr,
            max_body_bytes: DEFAULT_HTTP_MAX_BODY_BYTES,
            max_header_bytes: DEFAULT_HTTP_MAX_HEADER_BYTES,
            request_timeout: Duration::from_millis(DEFAULT_HTTP_REQUEST_TIMEOUT_MS),
            keep_alive_timeout: Duration::from_secs(DEFAULT_HTTP_KEEP_ALIVE_TIMEOUT_SECS),
            max_concurrent_requests: DEFAULT_HTTP_MAX_CONCURRENT_REQUESTS,
            max_retry_waiters: crate::trx_retry::DEFAULT_TRX_RETRY_MAX_WAITERS,
            max_retry_waiters_per_ip: crate::trx_retry::DEFAULT_TRX_RETRY_MAX_WAITERS_PER_IP,
            max_table_rows_limit: DEFAULT_HTTP_MAX_TABLE_ROWS_LIMIT,
            enable_admin_snapshot_api: false,
            enable_producer_api: false,
            allow_remote_producer_api: false,
            producer_api_token: None,
            enable_account_queries: false,
            read_only_trx_enabled: true,
            abi_serializer_max_time_ms: Some(DEFAULT_ABI_SERIALIZER_MAX_TIME_MS),
            max_response_time: http_max_response_time(DEFAULT_HTTP_MAX_RESPONSE_TIME_MS),
            cors_origin: None,
            light_stream_allowed_origin: None,
            light_webtransport_url: None,
            light_webtransport_certificate_sha256: None,
            server_version: format!("antelope-rust-{ver}"),
            server_version_string: format!("v{ver}"),
            server_full_version_string: format!("antelope-rust-v{ver}"),
            max_module_response_bytes: DEFAULT_HTTP_MAX_MODULE_RESPONSE_BYTES,
            route_registry: ChainRouteRegistry::spring(),
        }
    }

    fn validate(&self) -> Result<(), HttpApiError> {
        validate_light_stream_origin(self.light_stream_allowed_origin.as_deref())?;
        if self.max_body_bytes == 0 {
            return Err(HttpApiError::InvalidConfig(
                "max_body_bytes must be > 0".into(),
            ));
        }
        if self.max_module_response_bytes == 0 {
            return Err(HttpApiError::InvalidConfig(
                "max_module_response_bytes must be > 0".into(),
            ));
        }
        if self.max_header_bytes < 256 {
            return Err(HttpApiError::InvalidConfig(
                "max_header_bytes must be >= 256".into(),
            ));
        }
        if self.request_timeout.is_zero() {
            return Err(HttpApiError::InvalidConfig(
                "request_timeout must be > 0".into(),
            ));
        }
        if self.max_concurrent_requests == 0 {
            return Err(HttpApiError::InvalidConfig(
                "max_concurrent_requests must be > 0".into(),
            ));
        }
        if self.max_retry_waiters == 0 {
            return Err(HttpApiError::InvalidConfig(
                "max_retry_waiters must be > 0".into(),
            ));
        }
        if self.max_table_rows_limit == 0 {
            return Err(HttpApiError::InvalidConfig(
                "max_table_rows_limit must be > 0".into(),
            ));
        }
        if let Some(origin) = &self.cors_origin
            && (origin.contains('\r') || origin.contains('\n'))
        {
            return Err(HttpApiError::InvalidConfig(
                "cors_origin must not contain CR/LF characters".into(),
            ));
        }
        if let Some(token) = &self.producer_api_token
            && (token.is_empty() || token.chars().any(char::is_whitespace))
        {
            return Err(HttpApiError::InvalidConfig(
                "producer_api_token must not be empty or contain whitespace".into(),
            ));
        }
        if (self.enable_producer_api || self.enable_admin_snapshot_api)
            && !self.listen_addr.ip().to_canonical().is_loopback()
            && !self.allow_remote_producer_api
        {
            let flag_name = if self.enable_producer_api && self.enable_admin_snapshot_api {
                "enable_producer_api = true / enable_admin_snapshot_api = true"
            } else if self.enable_producer_api {
                "enable_producer_api = true"
            } else {
                "enable_admin_snapshot_api = true"
            };
            return Err(HttpApiError::InvalidConfig(format!(
                "refusing to bind HTTP API on non-loopback {} with {flag_name}: \
                 bind [http].listen to loopback or set [http].allow_remote_producer_api = true \
                 (--allow-remote-producer-api); configure [http].producer_api_token \
                 (or ANTELOPE_PRODUCER_API_TOKEN) for defense-in-depth behind reverse proxies",
                self.listen_addr
            )));
        }
        Ok(())
    }
}

impl fmt::Debug for HttpApiConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpApiConfig")
            .field("listen_addr", &self.listen_addr)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("max_header_bytes", &self.max_header_bytes)
            .field("request_timeout", &self.request_timeout)
            .field("keep_alive_timeout", &self.keep_alive_timeout)
            .field("max_concurrent_requests", &self.max_concurrent_requests)
            .field("max_retry_waiters", &self.max_retry_waiters)
            .field("max_retry_waiters_per_ip", &self.max_retry_waiters_per_ip)
            .field("max_table_rows_limit", &self.max_table_rows_limit)
            .field("enable_admin_snapshot_api", &self.enable_admin_snapshot_api)
            .field("enable_producer_api", &self.enable_producer_api)
            .field("allow_remote_producer_api", &self.allow_remote_producer_api)
            .field(
                "producer_api_token",
                &self.producer_api_token.as_ref().map(|_| "<redacted>"),
            )
            .field("enable_account_queries", &self.enable_account_queries)
            .field("read_only_trx_enabled", &self.read_only_trx_enabled)
            .field(
                "abi_serializer_max_time_ms",
                &self.abi_serializer_max_time_ms,
            )
            .field("max_response_time", &self.max_response_time)
            .field("cors_origin", &self.cors_origin)
            .field(
                "light_stream_allowed_origin",
                &self.light_stream_allowed_origin,
            )
            .field("light_webtransport_url", &self.light_webtransport_url)
            .field("server_version", &self.server_version)
            .field("server_version_string", &self.server_version_string)
            .field(
                "server_full_version_string",
                &self.server_full_version_string,
            )
            .field("max_module_response_bytes", &self.max_module_response_bytes)
            .finish()
    }
}

impl Default for HttpApiConfig {
    fn default() -> Self {
        Self::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8888))
    }
}

/// Validates a Spring `http-max-response-time-ms` value: `-1` (unlimited) or non-negative.
pub fn validate_http_max_response_time_ms(ms: i64) -> Result<(), String> {
    if ms < -1 {
        return Err(format!(
            "http-max-response-time-ms must be -1, or non-negative: {ms}"
        ));
    }
    Ok(())
}

/// Converts a Spring `http-max-response-time-ms` value into [`HttpApiConfig::max_response_time`]
/// (`-1`, or any negative value, is unlimited).
#[must_use]
pub fn http_max_response_time(ms: i64) -> Option<Duration> {
    u64::try_from(ms).ok().map(Duration::from_millis)
}

/// Deadline and cancel flag of the HTTP request a blocking worker thread is serving
/// (PRR-012, PRR-045).
///
/// [`HttpApiServer`] installs it for the duration of each handler, so a [`ChainApiService`] can
/// bound and cancel the chain writer work it queues for the request without a signature change.
#[derive(Debug, Clone)]
pub struct RequestContext {
    /// The instant the request answers `408`.
    pub deadline: Instant,
    /// Set by the connection task once the request has answered `408`.
    pub cancel: Arc<AtomicBool>,
}

impl RequestContext {
    pub(crate) fn expired(&self) -> bool {
        self.cancel.load(Ordering::Relaxed) || Instant::now() >= self.deadline
    }
}

thread_local! {
    static REQUEST_CONTEXT: std::cell::RefCell<Option<RequestContext>> =
        const { std::cell::RefCell::new(None) };
}

/// The [`RequestContext`] of the request this thread is serving, if any.
#[must_use]
pub fn current_request_context() -> Option<RequestContext> {
    REQUEST_CONTEXT.with(|c| c.borrow().clone())
}

/// Installs `ctx` as this thread's [`RequestContext`] until the guard drops.
#[must_use]
pub fn enter_request_context(ctx: RequestContext) -> RequestContextGuard {
    let prev = REQUEST_CONTEXT.with(|c| c.replace(Some(ctx)));
    RequestContextGuard { prev }
}

/// Restores the previous [`RequestContext`] when dropped.
pub struct RequestContextGuard {
    prev: Option<RequestContext>,
}

impl Drop for RequestContextGuard {
    fn drop(&mut self) {
        let prev = self.prev.take();
        REQUEST_CONTEXT.with(|c| *c.borrow_mut() = prev);
    }
}

/// Server startup/lifecycle errors for [`HttpApiServer`].
#[derive(Debug, Error)]
pub enum HttpApiError {
    /// Socket bind or listener I/O error.
    #[error("HTTP API I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Invalid [`HttpApiConfig`] parameter.
    #[error("invalid HTTP API config: {0}")]
    InvalidConfig(String),
    /// Background accept-loop join error during shutdown.
    #[error("HTTP API task join error: {0}")]
    Join(String),
}

/// Spring `http_plugin::error_results::error_info::error_detail` (`http_plugin.hpp:150-156`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpringErrorDetail {
    /// Diagnostic detail message.
    pub message: String,
    /// Source file tag (`"antelope_node"`).
    pub file: String,
    /// Source line number.
    pub line_number: u32,
    /// Method or endpoint tag.
    pub method: String,
}

/// Spring `http_plugin::error_results::error_info` (`http_plugin.hpp:149-160`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpringErrorBody {
    /// Numeric Spring/FC exception code (e.g. `3100002` for `unknown_block_exception`).
    pub code: i64,
    /// Exception symbolic name (e.g. `"unknown_block_exception"`).
    pub name: String,
    /// Short exception summary.
    pub what: String,
    /// Ordered diagnostic detail records.
    pub details: Vec<SpringErrorDetail>,
}

/// Exact Spring `http_plugin::error_results` JSON envelope (`http_plugin.hpp:144-166`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpringErrorResponse {
    /// HTTP status code (e.g. `400`, `401`, `403`, `404`, `405`, `408`, `409`, `413`, `431`, `500`).
    pub code: u16,
    /// HTTP status phrase matching Spring `http_plugin` (`"Bad Request"`, `"Internal Service Error"`, ...).
    pub message: String,
    /// Nested FC exception object.
    pub error: SpringErrorBody,
}

impl SpringErrorResponse {
    /// Constructs a [`SpringErrorResponse`] with one detail entry tagged with `"antelope_node"`.
    #[must_use]
    pub fn new(
        http_code: u16,
        http_message: impl Into<String>,
        fc_code: i64,
        name: impl Into<String>,
        what: impl Into<String>,
        detail: impl Into<String>,
        method: impl Into<String>,
    ) -> Self {
        Self {
            code: http_code,
            message: http_message.into(),
            error: SpringErrorBody {
                code: fc_code,
                name: name.into(),
                what: what.into(),
                details: vec![SpringErrorDetail {
                    message: detail.into(),
                    file: "antelope_node".to_owned(),
                    line_number: 0,
                    method: method.into(),
                }],
            },
        }
    }
}

/// Canonical Spring `fc::exception` RPC error classification matching
/// `AntelopeIO/spring` `libraries/chain/include/eosio/chain/exceptions.hpp` and
/// `plugins/http_plugin/http_plugin.cpp`, plus node-specific light-client errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpringRpcError {
    /// `3000000` (`chain_exception`, HTTP `500`) — unexpected internal chain exception.
    ChainException(String),
    /// `3010000` (`chain_type_exception`, HTTP `400`) — malformed JSON, missing field, or invalid parameter.
    ChainTypeException(String),
    /// `3010001` (`name_type_exception`, HTTP `400`) — invalid Antelope name syntax.
    NameTypeException(String),
    /// `3010002` (`public_key_type_exception`, HTTP `400`) — invalid Antelope public key encoding.
    PublicKeyTypeException(String),
    /// `3010008` (`block_id_type_exception`, HTTP `400`) — invalid block height or 64-char hex block ID.
    BlockIdTypeException(String),
    /// `3010010` (`packed_transaction_type_exception`, HTTP `400`) — invalid packed transaction, compression, or signature encoding.
    PackedTransactionTypeException(String),
    /// `3010014` (`symbol_type_exception`, HTTP `400`) — invalid Antelope token symbol or symbol code.
    SymbolTypeException(String),
    /// `3015000` (`abi_exception`, HTTP `500`) — ABI parse, lookup, or JSON/binary serialization error.
    AbiException(String),
    /// `3015010` (`abi_serialization_deadline_exception`, HTTP `500`) — an ABI (de)serialization
    /// exceeded `abi-serializer-max-time-ms`.
    AbiSerializationDeadline(String),
    /// `3015011` (`abi_recursion_depth_exception`, HTTP `500`) — an ABI value nests deeper than
    /// the maximum recursion depth.
    AbiRecursionDepth(String),
    /// `3040000` (`transaction_exception`, HTTP `500`) — general transaction validation failure.
    TransactionException(String),
    /// `3040003` (`tx_no_auths`, HTTP `500`) — transaction declares zero required authorities.
    TxNoAuths(String),
    /// `3040004` (`cfa_irrelevant_auth`, HTTP `500`) — context-free action declares an authorization.
    CfaIrrelevantAuth(String),
    /// `3040005` (`expired_tx_exception`, HTTP `500`) — transaction expiration timestamp is in the past.
    ExpiredTxException(String),
    /// `3040006` (`tx_exp_too_far_exception`, HTTP `500`) — transaction expiration exceeds `max_transaction_lifetime`.
    TxExpTooFarException(String),
    /// `3040007` (`invalid_ref_block_exception`, HTTP `500`) — invalid TaPoS reference block number/prefix.
    InvalidRefBlockException(String),
    /// `3040008` (`tx_duplicate`, HTTP `409`) — duplicate transaction ID already recorded/applied.
    TxDuplicate(String),
    /// `3040011` (`tx_not_found`, HTTP `500`) — requested transaction could not be found.
    TxNotFound(String),
    /// `3040012` (`too_many_tx_at_once`, HTTP `500`) — `push_transactions` batch is over 1000.
    TooManyTxAtOnce(String),
    /// `3050000` (`action_validate_exception`, HTTP `500`) — general action/contract execution validation error.
    ActionValidateException(String),
    /// `3050001` (`account_name_exists_exception`, HTTP `500`) — account name already exists.
    AccountNameExistsException(String),
    /// `3050003` (`eosio_assert_message_exception`, HTTP `500`) — `eosio_assert` / `eosio_assert_message` failure.
    EosioAssertMessageException(String),
    /// `3050004` (`eosio_assert_code_exception`, HTTP `500`) — `eosio_assert_code` numeric assertion failure.
    EosioAssertCodeException(String),
    /// `3050004` (`eosio_assert_code_exception`, allowed HTTP status `400`/`404`/`409`/`422`/`500`)
    /// — a contract `eosio_assert_code` failure mapped by the active profile module's
    /// assertion-code mapper to an allowed HTTP status and bounded diagnostic message.
    MappedAssertionCode {
        /// Allowed HTTP status from [`crate::http_routes::AssertionHttpStatus`].
        http_code: u16,
        /// Bounded diagnostic message (core-truncated to
        /// [`crate::http_routes::MAX_MODULE_ERROR_DETAIL_BYTES`]).
        detail: String,
    },
    /// `3050008` (`abort_called`, HTTP `500`) — contract invoked `abort()`.
    AbortCalled(String),
    /// `3050009` (`inline_action_too_big`, HTTP `500`) — inline action exceeded maximum size limit.
    InlineActionTooBig(String),
    /// `3050010` (`unauthorized_ram_usage_increase`, HTTP `500`) — action attempted to increase RAM without authorization.
    UnauthorizedRamUsageIncrease(String),
    /// `3060002` (`account_query_exception`, HTTP `400`) — unknown account in `get_account`/`get_abi`/`get_raw_abi`/`get_code_hash`/`get_raw_code_and_abi`.
    AccountQueryException(String),
    /// `3060003` (`contract_table_query_exception`, HTTP `500`) — invalid contract table or secondary index query.
    ContractTableQueryException(String),
    /// `3070000` (`wasm_exception`, HTTP `500`) — WASM validation, compilation, instantiation, or runtime trap.
    WasmException(String),
    /// `3080000` (`tx_resource_exhaustion`, HTTP `500`) — node transaction retry storage or
    /// tracked-count resource limit reached.
    TxResourceExhaustion(String),
    /// `3080001` (`ram_usage_exceeded`, HTTP `500`) — account exceeded allotted RAM usage quota.
    RamUsageExceeded(String),
    /// `3080002` (`tx_net_usage_exceeded`, HTTP `500`) — transaction exceeded current NET usage limit.
    TxNetUsageExceeded(String),
    /// `3080004` (`tx_cpu_usage_exceeded`, HTTP `500`) — transaction exceeded current CPU usage limit.
    TxCpuUsageExceeded(String),
    /// `3080005` (`block_cpu_usage_exceeded`, HTTP `500`) — transaction CPU usage exceeded remaining block CPU.
    BlockCpuUsageExceeded(String),
    /// `3080006` (`deadline_exception`, HTTP `408`) — HTTP request or node-imposed execution deadline exceeded.
    DeadlineException(String),
    /// `3080007` (`greylist_net_usage_exceeded`, HTTP `500`) — transaction NET usage exceeded greylisted account limit.
    GreylistNetUsageExceeded(String),
    /// `3080008` (`greylist_cpu_usage_exceeded`, HTTP `500`) — transaction CPU usage exceeded greylisted account limit.
    GreylistCpuUsageExceeded(String),
    /// `3081001` (`leeway_deadline_exception`, HTTP `500`) — transaction reached the deadline set due to leeway on account CPU limits.
    LeewayDeadlineException(String),
    /// `3090001` (`tx_duplicate_sig`, HTTP `500`) — duplicate signature included in transaction.
    TxDuplicateSig(String),
    /// `3090002` (`tx_irrelevant_sig`, HTTP `500`) — irrelevant unused signature included in transaction.
    TxIrrelevantSig(String),
    /// `3090003` (`unsatisfied_authorization`, HTTP `401`) — missing or unsatisfied required authorization.
    UnsatisfiedAuthorization(String),
    /// `3090005` (`irrelevant_auth_exception`, HTTP `500`) — irrelevant authority declared on action.
    IrrelevantAuthException(String),
    /// `3090007` (`invalid_permission`, HTTP `500`) — an empty actor or permission name.
    InvalidPermission(String),
    /// `3100002` (`unknown_block_exception`, HTTP `400`) — requested block height or ID does not exist.
    UnknownBlockException(String),
    /// `3100008` (`unsupported_feature`, HTTP `500`) — feature not enabled on this node (e.g.
    /// `send_read_only_transaction` with `read-only-threads = 0`).
    UnsupportedFeature(String),
    /// `3110000` (`plugin_exception`, HTTP `403`) — disabled or forbidden admin/producer API route.
    PluginException(String),
    /// `3130001` (`actor_whitelist_exception`, HTTP `500`) — authorizing actor is not on the actor whitelist.
    ActorWhitelistException(String),
    /// `3130002` (`actor_blacklist_exception`, HTTP `500`) — authorizing actor is on the actor blacklist.
    ActorBlacklistException(String),
    /// `3130003` (`contract_whitelist_exception`, HTTP `500`) — contract to execute is not on the contract whitelist.
    ContractWhitelistException(String),
    /// `3130004` (`contract_blacklist_exception`, HTTP `500`) — contract to execute is on the contract blacklist.
    ContractBlacklistException(String),
    /// `3130005` (`action_blacklist_exception`, HTTP `500`) — action to execute is on the action blacklist.
    ActionBlacklistException(String),
    /// `3130006` (`key_blacklist_exception`, HTTP `500`) — public key in authority is on the key blacklist.
    KeyBlacklistException(String),
    /// `3200006` (`invalid_http_request`, HTTP `400`/`404`/`405`/`413`/`431`) — HTTP framing, unknown route, wrong method, or size limit error.
    InvalidHttpRequest {
        /// Exact HTTP status code (`400`, `404`, `405`, `413`, `431`).
        http_code: u16,
        /// Detailed diagnostic message.
        detail: String,
    },
    /// `3000000` (`chain_exception`, HTTP `503`) — HTTP API server shutting down / temporarily unavailable.
    ServiceUnavailable(String),
    /// Node-specific `3990001` (`action_proof_details_omitted`, HTTP `400`) — incomplete
    /// cached action details prevent a reliable filter lookup.
    ActionProofDetailsOmitted(String),
}

impl SpringRpcError {
    /// Returns the numeric FC exception code (node extensions use `399xxxx`).
    #[must_use]
    pub const fn fc_code(&self) -> i64 {
        match self {
            Self::ChainException(_) | Self::ServiceUnavailable(_) => 3_000_000,
            Self::ChainTypeException(_) => 3_010_000,
            Self::NameTypeException(_) => 3_010_001,
            Self::PublicKeyTypeException(_) => 3_010_002,
            Self::BlockIdTypeException(_) => 3_010_008,
            Self::PackedTransactionTypeException(_) => 3_010_010,
            Self::SymbolTypeException(_) => 3_010_014,
            Self::AbiException(_) => 3_015_000,
            Self::AbiSerializationDeadline(_) => 3_015_010,
            Self::AbiRecursionDepth(_) => 3_015_011,
            Self::TransactionException(_) => 3_040_000,
            Self::TxNoAuths(_) => 3_040_003,
            Self::CfaIrrelevantAuth(_) => 3_040_004,
            Self::ExpiredTxException(_) => 3_040_005,
            Self::TxExpTooFarException(_) => 3_040_006,
            Self::InvalidRefBlockException(_) => 3_040_007,
            Self::TxDuplicate(_) => 3_040_008,
            Self::TxNotFound(_) => 3_040_011,
            Self::TooManyTxAtOnce(_) => 3_040_012,
            Self::ActionValidateException(_) => 3_050_000,
            Self::AccountNameExistsException(_) => 3_050_001,
            Self::EosioAssertMessageException(_) => 3_050_003,
            Self::EosioAssertCodeException(_) | Self::MappedAssertionCode { .. } => 3_050_004,
            Self::AbortCalled(_) => 3_050_008,
            Self::InlineActionTooBig(_) => 3_050_009,
            Self::UnauthorizedRamUsageIncrease(_) => 3_050_010,
            Self::AccountQueryException(_) => 3_060_002,
            Self::ContractTableQueryException(_) => 3_060_003,
            Self::WasmException(_) => 3_070_000,
            Self::TxResourceExhaustion(_) => 3_080_000,
            Self::RamUsageExceeded(_) => 3_080_001,
            Self::TxNetUsageExceeded(_) => 3_080_002,
            Self::TxCpuUsageExceeded(_) => 3_080_004,
            Self::BlockCpuUsageExceeded(_) => 3_080_005,
            Self::DeadlineException(_) => 3_080_006,
            Self::GreylistNetUsageExceeded(_) => 3_080_007,
            Self::GreylistCpuUsageExceeded(_) => 3_080_008,
            Self::LeewayDeadlineException(_) => 3_081_001,
            Self::TxDuplicateSig(_) => 3_090_001,
            Self::TxIrrelevantSig(_) => 3_090_002,
            Self::UnsatisfiedAuthorization(_) => 3_090_003,
            Self::IrrelevantAuthException(_) => 3_090_005,
            Self::InvalidPermission(_) => 3_090_007,
            Self::UnknownBlockException(_) => 3_100_002,
            Self::UnsupportedFeature(_) => 3_100_008,
            Self::PluginException(_) => 3_110_000,
            Self::ActorWhitelistException(_) => 3_130_001,
            Self::ActorBlacklistException(_) => 3_130_002,
            Self::ContractWhitelistException(_) => 3_130_003,
            Self::ContractBlacklistException(_) => 3_130_004,
            Self::ActionBlacklistException(_) => 3_130_005,
            Self::KeyBlacklistException(_) => 3_130_006,
            Self::InvalidHttpRequest { .. } => 3_200_006,
            Self::ActionProofDetailsOmitted(_) => 3_990_001,
        }
    }

    /// Returns the symbolic RPC exception name.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::ChainException(_) | Self::ServiceUnavailable(_) => "chain_exception",
            Self::ChainTypeException(_) => "chain_type_exception",
            Self::NameTypeException(_) => "name_type_exception",
            Self::PublicKeyTypeException(_) => "public_key_type_exception",
            Self::BlockIdTypeException(_) => "block_id_type_exception",
            Self::PackedTransactionTypeException(_) => "packed_transaction_type_exception",
            Self::SymbolTypeException(_) => "symbol_type_exception",
            Self::AbiException(_) => "abi_exception",
            Self::AbiSerializationDeadline(_) => "abi_serialization_deadline_exception",
            Self::AbiRecursionDepth(_) => "abi_recursion_depth_exception",
            Self::TransactionException(_) => "transaction_exception",
            Self::TxNoAuths(_) => "tx_no_auths",
            Self::CfaIrrelevantAuth(_) => "cfa_irrelevant_auth",
            Self::ExpiredTxException(_) => "expired_tx_exception",
            Self::TxExpTooFarException(_) => "tx_exp_too_far_exception",
            Self::InvalidRefBlockException(_) => "invalid_ref_block_exception",
            Self::TxDuplicate(_) => "tx_duplicate",
            Self::TxNotFound(_) => "tx_not_found",
            Self::TooManyTxAtOnce(_) => "too_many_tx_at_once",
            Self::ActionValidateException(_) => "action_validate_exception",
            Self::AccountNameExistsException(_) => "account_name_exists_exception",
            Self::EosioAssertMessageException(_) => "eosio_assert_message_exception",
            Self::EosioAssertCodeException(_) | Self::MappedAssertionCode { .. } => {
                "eosio_assert_code_exception"
            }
            Self::AbortCalled(_) => "abort_called",
            Self::InlineActionTooBig(_) => "inline_action_too_big",
            Self::UnauthorizedRamUsageIncrease(_) => "unauthorized_ram_usage_increase",
            Self::AccountQueryException(_) => "account_query_exception",
            Self::ContractTableQueryException(_) => "contract_table_query_exception",
            Self::WasmException(_) => "wasm_exception",
            Self::TxResourceExhaustion(_) => "tx_resource_exhaustion",
            Self::RamUsageExceeded(_) => "ram_usage_exceeded",
            Self::TxNetUsageExceeded(_) => "tx_net_usage_exceeded",
            Self::TxCpuUsageExceeded(_) => "tx_cpu_usage_exceeded",
            Self::BlockCpuUsageExceeded(_) => "block_cpu_usage_exceeded",
            Self::DeadlineException(_) => "deadline_exception",
            Self::GreylistNetUsageExceeded(_) => "greylist_net_usage_exceeded",
            Self::GreylistCpuUsageExceeded(_) => "greylist_cpu_usage_exceeded",
            Self::LeewayDeadlineException(_) => "leeway_deadline_exception",
            Self::TxDuplicateSig(_) => "tx_duplicate_sig",
            Self::TxIrrelevantSig(_) => "tx_irrelevant_sig",
            Self::UnsatisfiedAuthorization(_) => "unsatisfied_authorization",
            Self::IrrelevantAuthException(_) => "irrelevant_auth_exception",
            Self::InvalidPermission(_) => "invalid_permission",
            Self::UnknownBlockException(_) => "unknown_block_exception",
            Self::UnsupportedFeature(_) => "unsupported_feature",
            Self::PluginException(_) => "plugin_exception",
            Self::ActorWhitelistException(_) => "actor_whitelist_exception",
            Self::ActorBlacklistException(_) => "actor_blacklist_exception",
            Self::ContractWhitelistException(_) => "contract_whitelist_exception",
            Self::ContractBlacklistException(_) => "contract_blacklist_exception",
            Self::ActionBlacklistException(_) => "action_blacklist_exception",
            Self::KeyBlacklistException(_) => "key_blacklist_exception",
            Self::InvalidHttpRequest { .. } => "invalid_http_request",
            Self::ActionProofDetailsOmitted(_) => "action_proof_details_omitted",
        }
    }

    /// Returns the RPC exception `what()` summary.
    #[must_use]
    pub const fn what(&self) -> &'static str {
        match self {
            Self::ChainException(_) | Self::ServiceUnavailable(_) => "Blockchain Exception",
            Self::ChainTypeException(_) => "Chain type exception",
            Self::NameTypeException(_) => "Invalid name",
            Self::PublicKeyTypeException(_) => "Invalid public key",
            Self::BlockIdTypeException(_) => "Invalid block ID",
            Self::PackedTransactionTypeException(_) => "Invalid packed transaction",
            Self::SymbolTypeException(_) => "Invalid symbol",
            Self::AbiException(_) => "ABI exception",
            Self::AbiSerializationDeadline(_) => "ABI serialization time has exceeded the deadline",
            Self::AbiRecursionDepth(_) => {
                "ABI recursive definition has exceeded the max recursion depth"
            }
            Self::TransactionException(_) => "Transaction exception",
            Self::TxNoAuths(_) => "Transaction should have at least one required authority",
            Self::CfaIrrelevantAuth(_) => "Context-free action should have no required authority",
            Self::ExpiredTxException(_) => "Expired Transaction",
            Self::TxExpTooFarException(_) => "Transaction Expiration Too Far",
            Self::InvalidRefBlockException(_) => "Invalid Reference Block",
            Self::TxDuplicate(_) => "Duplicate transaction",
            Self::TxNotFound(_) => "The transaction can not be found",
            Self::TooManyTxAtOnce(_) => "Pushing too many transactions at once",
            Self::ActionValidateException(_) => "Action validate exception",
            Self::AccountNameExistsException(_) => "Account name already exists",
            Self::EosioAssertMessageException(_) => "eosio_assert_message assertion failure",
            Self::EosioAssertCodeException(_) | Self::MappedAssertionCode { .. } => {
                "eosio_assert_code assertion failure"
            }
            Self::AbortCalled(_) => "Abort Called",
            Self::InlineActionTooBig(_) => "Inline Action exceeds maximum size limit",
            Self::UnauthorizedRamUsageIncrease(_) => {
                "Action attempts to increase RAM usage of account without authorization"
            }
            Self::AccountQueryException(_) => "Account Query Exception",
            Self::ContractTableQueryException(_) => "Contract Table Query Exception",
            Self::WasmException(_) => "WASM Exception",
            Self::TxResourceExhaustion(_) => "Resource exhausted exception",
            Self::RamUsageExceeded(_) => "Account using more than allotted RAM usage",
            Self::TxNetUsageExceeded(_) => {
                "Transaction exceeded the current network usage limit imposed on the transaction"
            }
            Self::TxCpuUsageExceeded(_) => {
                "Transaction exceeded the current CPU usage limit imposed on the transaction"
            }
            Self::BlockCpuUsageExceeded(_) => {
                "Transaction CPU usage is too much for the remaining allowable usage of the current block"
            }
            Self::DeadlineException(_) => "Transaction took too long",
            Self::GreylistNetUsageExceeded(_) => {
                "Transaction net usage is too high for greylisted account"
            }
            Self::GreylistCpuUsageExceeded(_) => {
                "Transaction cpu usage is too high for greylisted account"
            }
            Self::LeewayDeadlineException(_) => {
                "Transaction reached the deadline set due to leeway on account CPU limits"
            }
            Self::TxDuplicateSig(_) => "Duplicate signature included",
            Self::TxIrrelevantSig(_) => "Irrelevant signature included",
            Self::UnsatisfiedAuthorization(_) => {
                "Provided keys, permissions, and delays do not satisfy declared authorizations"
            }
            Self::IrrelevantAuthException(_) => "Irrelevant authority included",
            Self::InvalidPermission(_) => "Invalid Permission",
            Self::UnknownBlockException(_) => "Unknown block",
            Self::UnsupportedFeature(_) => "Feature is currently unsupported",
            Self::PluginException(_) => "Plugin exception",
            Self::ActorWhitelistException(_) => {
                "Authorizing actor of transaction is not on the whitelist"
            }
            Self::ActorBlacklistException(_) => {
                "Authorizing actor of transaction is on the blacklist"
            }
            Self::ContractWhitelistException(_) => "Contract to execute is not on the whitelist",
            Self::ContractBlacklistException(_) => "Contract to execute is on the blacklist",
            Self::ActionBlacklistException(_) => "Action to execute is on the blacklist",
            Self::KeyBlacklistException(_) => "Public key in authority is on the blacklist",
            Self::InvalidHttpRequest { .. } => "invalid http request",
            Self::ActionProofDetailsOmitted(_) => "Action proof details omitted",
        }
    }

    /// Returns the Spring `http_plugin` HTTP status code for this error.
    #[must_use]
    pub const fn http_status(&self) -> u16 {
        match self {
            Self::ChainTypeException(_)
            | Self::NameTypeException(_)
            | Self::PublicKeyTypeException(_)
            | Self::BlockIdTypeException(_)
            | Self::PackedTransactionTypeException(_)
            | Self::SymbolTypeException(_)
            | Self::AccountQueryException(_)
            | Self::UnknownBlockException(_)
            | Self::ActionProofDetailsOmitted(_) => 400,
            Self::UnsatisfiedAuthorization(_) => 401,
            Self::PluginException(_) => 403,
            Self::DeadlineException(_) => 408,
            Self::TxDuplicate(_) => 409,
            Self::InvalidHttpRequest { http_code, .. }
            | Self::MappedAssertionCode { http_code, .. } => *http_code,
            Self::ServiceUnavailable(_) => 503,
            Self::ChainException(_)
            | Self::AbiException(_)
            | Self::AbiSerializationDeadline(_)
            | Self::AbiRecursionDepth(_)
            | Self::TransactionException(_)
            | Self::TxNoAuths(_)
            | Self::CfaIrrelevantAuth(_)
            | Self::ExpiredTxException(_)
            | Self::TxExpTooFarException(_)
            | Self::InvalidRefBlockException(_)
            | Self::TxNotFound(_)
            | Self::TooManyTxAtOnce(_)
            | Self::ActionValidateException(_)
            | Self::AccountNameExistsException(_)
            | Self::EosioAssertMessageException(_)
            | Self::EosioAssertCodeException(_)
            | Self::AbortCalled(_)
            | Self::InlineActionTooBig(_)
            | Self::UnauthorizedRamUsageIncrease(_)
            | Self::ContractTableQueryException(_)
            | Self::WasmException(_)
            | Self::TxResourceExhaustion(_)
            | Self::RamUsageExceeded(_)
            | Self::TxNetUsageExceeded(_)
            | Self::TxCpuUsageExceeded(_)
            | Self::BlockCpuUsageExceeded(_)
            | Self::GreylistNetUsageExceeded(_)
            | Self::GreylistCpuUsageExceeded(_)
            | Self::LeewayDeadlineException(_)
            | Self::TxDuplicateSig(_)
            | Self::TxIrrelevantSig(_)
            | Self::IrrelevantAuthException(_)
            | Self::InvalidPermission(_)
            | Self::UnsupportedFeature(_)
            | Self::ActorWhitelistException(_)
            | Self::ActorBlacklistException(_)
            | Self::ContractWhitelistException(_)
            | Self::ContractBlacklistException(_)
            | Self::ActionBlacklistException(_)
            | Self::KeyBlacklistException(_) => 500,
        }
    }

    /// Returns the HTTP status phrase emitted in [`SpringErrorResponse::message`].
    #[must_use]
    pub const fn http_message(&self) -> &'static str {
        match self.http_status() {
            401 => "UnAuthorized",
            other => http_reason_phrase(other),
        }
    }

    /// Returns the diagnostic detail string attached to this error.
    #[must_use]
    pub fn detail(&self) -> &str {
        match self {
            Self::ChainException(m)
            | Self::ChainTypeException(m)
            | Self::NameTypeException(m)
            | Self::PublicKeyTypeException(m)
            | Self::BlockIdTypeException(m)
            | Self::PackedTransactionTypeException(m)
            | Self::SymbolTypeException(m)
            | Self::AbiException(m)
            | Self::AbiSerializationDeadline(m)
            | Self::AbiRecursionDepth(m)
            | Self::TransactionException(m)
            | Self::TxNoAuths(m)
            | Self::CfaIrrelevantAuth(m)
            | Self::ExpiredTxException(m)
            | Self::TxExpTooFarException(m)
            | Self::InvalidRefBlockException(m)
            | Self::TxDuplicate(m)
            | Self::TxNotFound(m)
            | Self::TooManyTxAtOnce(m)
            | Self::ActionValidateException(m)
            | Self::AccountNameExistsException(m)
            | Self::EosioAssertMessageException(m)
            | Self::EosioAssertCodeException(m)
            | Self::AbortCalled(m)
            | Self::InlineActionTooBig(m)
            | Self::UnauthorizedRamUsageIncrease(m)
            | Self::AccountQueryException(m)
            | Self::ContractTableQueryException(m)
            | Self::WasmException(m)
            | Self::TxResourceExhaustion(m)
            | Self::RamUsageExceeded(m)
            | Self::TxNetUsageExceeded(m)
            | Self::TxCpuUsageExceeded(m)
            | Self::BlockCpuUsageExceeded(m)
            | Self::DeadlineException(m)
            | Self::GreylistNetUsageExceeded(m)
            | Self::GreylistCpuUsageExceeded(m)
            | Self::LeewayDeadlineException(m)
            | Self::TxDuplicateSig(m)
            | Self::TxIrrelevantSig(m)
            | Self::UnsatisfiedAuthorization(m)
            | Self::IrrelevantAuthException(m)
            | Self::InvalidPermission(m)
            | Self::UnknownBlockException(m)
            | Self::UnsupportedFeature(m)
            | Self::PluginException(m)
            | Self::ActorWhitelistException(m)
            | Self::ActorBlacklistException(m)
            | Self::ContractWhitelistException(m)
            | Self::ContractBlacklistException(m)
            | Self::ActionBlacklistException(m)
            | Self::KeyBlacklistException(m)
            | Self::InvalidHttpRequest { detail: m, .. }
            | Self::MappedAssertionCode { detail: m, .. }
            | Self::ActionProofDetailsOmitted(m)
            | Self::ServiceUnavailable(m) => m.as_str(),
        }
    }

    /// Renders this error into its `(HTTP status, SpringErrorResponse)` pair.
    #[must_use]
    pub fn to_spring_response(&self, method: &str) -> (u16, SpringErrorResponse) {
        let http_code = self.http_status();
        (
            http_code,
            SpringErrorResponse::new(
                http_code,
                self.http_message(),
                self.fc_code(),
                self.name(),
                self.what(),
                self.detail(),
                method,
            ),
        )
    }

    /// Classifies an [`antelope_chain::ChainError`] into its canonical [`SpringRpcError`].
    #[must_use]
    pub fn from_chain_error(err: &ChainError) -> Self {
        match err {
            ChainError::Spec(msg) => classify_chain_spec_error(msg),
            ChainError::ValidationFailed { reason, .. } => {
                crate::http_routes::classify_assertion_code_with_active_profile(reason)
                    .unwrap_or_else(|| classify_chain_validation_error(reason))
            }
            ChainError::ActionAdmissionRefused { code, reason, .. } => {
                let detail = format!("action admission refused (code {code}): {reason}");
                crate::http_routes::classify_assertion_code_with_active_profile(&detail)
                    .unwrap_or(Self::ActionValidateException(detail))
            }
            ChainError::ActionReceiptExtensionTooLarge {
                code,
                profile_id,
                actual_bytes,
                max_bytes,
                ..
            } => {
                let detail = format!(
                    "action receipt extension too large (code {code}, profile '{profile_id}'): {actual_bytes} bytes exceeds maximum {max_bytes}"
                );
                crate::http_routes::classify_assertion_code_with_active_profile(&detail)
                    .unwrap_or(Self::ActionValidateException(detail))
            }
            ChainError::FilterListRejected { kind, detail, .. } => match kind {
                FilterListViolation::ActorWhitelist => {
                    Self::ActorWhitelistException(detail.clone())
                }
                FilterListViolation::ActorBlacklist => {
                    Self::ActorBlacklistException(detail.clone())
                }
                FilterListViolation::ContractWhitelist => {
                    Self::ContractWhitelistException(detail.clone())
                }
                FilterListViolation::ContractBlacklist => {
                    Self::ContractBlacklistException(detail.clone())
                }
                FilterListViolation::ActionBlacklist => {
                    Self::ActionBlacklistException(detail.clone())
                }
                FilterListViolation::KeyBlacklist => Self::KeyBlacklistException(detail.clone()),
            },
            ChainError::GreylistNetUsageExceeded { reason, .. } => {
                Self::GreylistNetUsageExceeded(reason.clone())
            }
            ChainError::GreylistCpuUsageExceeded { reason, .. } => {
                Self::GreylistCpuUsageExceeded(reason.clone())
            }
            ChainError::TxCpuUsageExceeded { reason, .. } => {
                Self::TxCpuUsageExceeded(reason.clone())
            }
            ChainError::BlockCpuUsageExceeded { reason, .. } => {
                Self::BlockCpuUsageExceeded(reason.clone())
            }
            ChainError::DeadlineExceeded { reason, .. } => Self::DeadlineException(reason.clone()),
            ChainError::LeewayDeadlineExceeded { reason, .. } => {
                Self::LeewayDeadlineException(reason.clone())
            }
            ChainError::UnknownParent {
                block_num,
                previous,
            } => Self::UnknownBlockException(format!(
                "block {block_num} has unknown parent {previous}"
            )),
            ChainError::State(state_err) => classify_state_error(state_err),
            other => Self::ChainException(other.to_string()),
        }
    }
}

impl fmt::Display for SpringRpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.detail())
    }
}

fn classify_state_error(err: &StateError) -> SpringRpcError {
    match err {
        StateError::NotFound {
            table: ChainbaseTable::Account | ChainbaseTable::AccountMetadata,
        } => SpringRpcError::AccountQueryException(err.to_string()),
        StateError::SecondaryKey(_) | StateError::InvalidIterator(_) => {
            SpringRpcError::ContractTableQueryException(err.to_string())
        }
        StateError::TableAccessViolation { .. }
        | StateError::DuplicateKey { .. }
        | StateError::InvalidPayer => SpringRpcError::ActionValidateException(err.to_string()),
        other => SpringRpcError::ChainException(other.to_string()),
    }
}

fn classify_chain_spec_error(msg: &str) -> SpringRpcError {
    let lower = msg.to_ascii_lowercase();
    let owned = msg.to_owned();
    if lower.contains("index_position")
        || lower.contains("table key_type")
        || lower.contains("secondary index query")
        || lower.contains("bound key")
        || lower.contains("contract table")
    {
        return SpringRpcError::ContractTableQueryException(owned);
    }
    if lower.contains("symbol code") {
        return SpringRpcError::SymbolTypeException(owned);
    }
    if lower.contains("invalid name") || lower.contains("antelope name") {
        return SpringRpcError::NameTypeException(owned);
    }
    if lower.contains("public key") {
        return SpringRpcError::PublicKeyTypeException(owned);
    }
    if lower.contains("block_num_or_id") || lower.contains("block id") {
        return SpringRpcError::BlockIdTypeException(owned);
    }
    SpringRpcError::ChainTypeException(owned)
}

/// Strips the outer `"block validation failed at height N: "` Display prefix if present so
/// errors wrapped via `ChainError::to_string()` classify identically to raw `reason` strings.
pub(crate) fn strip_validation_failed_prefix(raw: &str) -> &str {
    const PREFIX: &str = "block validation failed at height ";
    if let Some(rest) = raw.strip_prefix(PREFIX)
        && let Some((digits, tail)) = rest.split_once(": ")
        && !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
    {
        return tail;
    }
    raw
}

/// Extracts the inner `HostError` message from `exec.rs`'s formatted
/// `WASM trap on <recv> <= <code>::<act>: HostAbort { message: "<msg>" }` string.
pub(crate) fn extract_host_abort_message(s: &str) -> Option<&str> {
    const MARKER: &str = "HostAbort { message: \"";
    let start = s.find(MARKER)? + MARKER.len();
    let rest = &s[start..];
    Some(rest.strip_suffix("\" }").unwrap_or(rest))
}

/// Classifies a `ChainError::ValidationFailed` reason into its canonical Spring `fc::exception`.
///
/// Security ordering: contract-originated `HostAbort` messages are classified first by their
/// exact host-intrinsic prefix so an adversarial contract calling `eosio_assert(false, "...")`
/// cannot spoof outer transaction/authorization error codes (`tx_duplicate`, `expired_tx_exception`,
/// `unsatisfied_authorization`).
fn classify_chain_validation_error(raw: &str) -> SpringRpcError {
    let trimmed = strip_validation_failed_prefix(raw);
    let owned = raw.to_owned();

    // 1. Contract host-abort traps (`HostError` -> `TrapKind::HostAbort`) MUST run before generic
    //    substring checks so contract assertion payloads cannot spoof outer transaction errors.
    if let Some(host_msg) = extract_host_abort_message(trimmed) {
        let lower_host = host_msg.to_ascii_lowercase();
        if lower_host.starts_with("assertion failure with error code:") {
            return SpringRpcError::EosioAssertCodeException(owned);
        }
        if lower_host.starts_with("assertion failure with message:") {
            return SpringRpcError::EosioAssertMessageException(owned);
        }
        if lower_host.starts_with("missing authority of ") {
            return SpringRpcError::UnsatisfiedAuthorization(owned);
        }
        if lower_host.starts_with("abort() called") {
            return SpringRpcError::AbortCalled(owned);
        }
        if lower_host.starts_with("transaction execution deadline exceeded") {
            return SpringRpcError::DeadlineException(owned);
        }
        if lower_host.starts_with("unimplemented host intrinsic")
            || lower_host.starts_with("unknown host intrinsic")
            || lower_host.starts_with("pointer validation error")
            || lower_host.starts_with("arithmetic error")
        {
            return SpringRpcError::WasmException(owned);
        }
        if lower_host.contains("inline action") && lower_host.contains("exceeds") {
            return SpringRpcError::InlineActionTooBig(owned);
        }
        return SpringRpcError::ActionValidateException(owned);
    }

    // 2. Non-HostAbort WASM traps emitted by `exec.rs` (`Unreachable`, `CallDepthExceeded`,
    //    `MemoryOutOfBounds`, `DeadlineExceeded`, etc.).
    if trimmed.starts_with("WASM trap on ") {
        if trimmed.ends_with(": DeadlineExceeded") {
            return SpringRpcError::DeadlineException(owned);
        }
        return SpringRpcError::WasmException(owned);
    }

    let lower = trimmed.to_ascii_lowercase();

    // 3. Direct (unwrapped) contract assertion / abort diagnostics.
    if lower.contains("assertion failure with error code:") || lower.contains("eosio_assert_code") {
        return SpringRpcError::EosioAssertCodeException(owned);
    }
    if lower.contains("assertion failure with message:")
        || lower.contains("eosio_assert_message")
        || lower.contains("eosio_assert")
    {
        return SpringRpcError::EosioAssertMessageException(owned);
    }
    if lower.contains("abort() called") {
        return SpringRpcError::AbortCalled(owned);
    }

    // 4. WASM compilation, validation, VM profile, or engine runtime errors (`3070000`).
    if lower.contains("wasm frontend")
        || lower.contains("wasm engine")
        || lower.contains("wasmi module")
        || lower.contains("wasmtime")
        || lower.contains("wasm validation")
        || lower.contains("wasm trap")
        || lower.contains("wasm execution")
        || lower.contains("wasm_exception")
        || lower.contains("unsupported contract vm profile")
    {
        return SpringRpcError::WasmException(owned);
    }

    // 5. Packed transaction wire-unpack failures (`3010010`).
    if lower.contains("failed unpacking packed_transaction")
        || lower.contains("failed unpacking packed_context_free_data")
    {
        return SpringRpcError::PackedTransactionTypeException(owned);
    }

    // 6. Transaction-level consensus checks (`3040000` series).
    // Check `duplicate transaction signature` (`3090001`) before `duplicate transaction` (`3040008`)
    // because the signature error shares the `"duplicate transaction"` prefix.
    if lower.contains("duplicate transaction signature")
        || lower.contains("duplicate pq transaction signature")
        || lower.contains("tx_duplicate_sig")
    {
        return SpringRpcError::TxDuplicateSig(owned);
    }
    if lower.contains("duplicate transaction") || lower.contains("tx_duplicate") {
        return SpringRpcError::TxDuplicate(owned);
    }
    if lower.contains("transaction expired")
        || lower.contains("expired transaction")
        || lower.contains("expired_tx_exception")
    {
        return SpringRpcError::ExpiredTxException(owned);
    }
    if lower.contains("transaction expiration too far") || lower.contains("tx_exp_too_far") {
        return SpringRpcError::TxExpTooFarException(owned);
    }
    if lower.contains("tapos")
        || lower.contains("missing block_summary_object")
        || lower.contains("invalid reference block")
        || lower.contains("invalid_ref_block")
    {
        return SpringRpcError::InvalidRefBlockException(owned);
    }
    if lower.contains("context-free actions cannot have authorizations") {
        return SpringRpcError::CfaIrrelevantAuth(owned);
    }
    if (lower.contains("read-only action") && lower.contains("cannot have authorizations"))
        || lower.contains("not allowed in read-only transaction")
    {
        return SpringRpcError::ActionValidateException(owned);
    }
    if lower.contains("transaction must have at least one authorization") {
        return SpringRpcError::TxNoAuths(owned);
    }

    // 7. Resource exhaustion & RAM authorization rules (`3050010`, `3080001..3080006`).
    if lower.contains("cannot increase ram of") || lower.contains("unauthorized_ram_usage_increase")
    {
        return SpringRpcError::UnauthorizedRamUsageIncrease(owned);
    }
    if lower.contains("insufficient ram")
        || lower.contains("ram usage overflow")
        || lower.contains("ram_usage_exceeded")
        || lower.contains("allotted ram")
    {
        return SpringRpcError::RamUsageExceeded(owned);
    }
    if (lower.contains("transaction net usage") && lower.contains("exceeds"))
        || lower.contains("block net budget")
        || lower.contains("tx_net_usage_exceeded")
        || lower.contains("network usage limit")
    {
        return SpringRpcError::TxNetUsageExceeded(owned);
    }
    if lower.contains("block_cpu_usage_exceeded") {
        return SpringRpcError::BlockCpuUsageExceeded(owned);
    }
    if lower.contains("leeway_deadline_exception") {
        return SpringRpcError::LeewayDeadlineException(owned);
    }
    if (lower.contains("billed cpu time") && lower.contains("exceeds"))
        || lower.contains("exceeds remaining block cpu")
        || lower.contains("exceeded remaining block cpu")
        || lower.contains("block cpu budget")
        || lower.contains("tx_cpu_usage_exceeded")
        || lower.contains("cpu usage limit")
    {
        return SpringRpcError::TxCpuUsageExceeded(owned);
    }
    // "compiler busy": the contract is not compiled and the node would not wait for it.
    // Like a deadline, it says nothing about the transaction, which may be sent again.
    if lower.contains("deadline exceeded")
        || lower.contains("deadline_exception")
        || lower.contains("compiler busy")
    {
        return SpringRpcError::DeadlineException(owned);
    }

    // 8. Signature and authorization verification (`3090002..3090005`; `3090001` handled above).
    if lower.contains("irrelevant unused signature") || lower.contains("tx_irrelevant_sig") {
        return SpringRpcError::TxIrrelevantSig(owned);
    }
    if lower.contains("declares irrelevant authority")
        || lower.contains("irrelevant_auth_exception")
    {
        return SpringRpcError::IrrelevantAuthException(owned);
    }
    // Spring `find_permission` / `get_permission` reject an empty actor or permission name
    // with `invalid_permission` before any lookup (`authorization_manager.cpp:266-277`).
    if lower.contains("invalid permission") || lower.contains("invalid_permission") {
        return SpringRpcError::InvalidPermission(owned);
    }
    if lower.contains("missing authority")
        || lower.contains("unsatisfied authorization")
        || lower.contains("unsatisfied_authorization")
        || lower.contains("available_keys")
        || lower.contains("authorization")
        || lower.contains("declared permission")
        || lower.contains("minimum permission")
        || lower.contains("non-existent permission")
        || lower.contains("failed cryptographic verification")
        || lower.contains("key_hint does not match")
    {
        return SpringRpcError::UnsatisfiedAuthorization(owned);
    }

    // 9. Action / account / table diagnostics (`3050001`, `3050009`, `3060003`).
    if lower.contains("already exists") && lower.contains("account") {
        return SpringRpcError::AccountNameExistsException(owned);
    }
    if lower.contains("inline action") && lower.contains("exceeds") {
        return SpringRpcError::InlineActionTooBig(owned);
    }
    if lower.contains("contract table") || lower.contains("table query") {
        return SpringRpcError::ContractTableQueryException(owned);
    }

    // 10. Canonical Spring fallback for chain action/execution validation errors (`3050000`).
    SpringRpcError::ActionValidateException(owned)
}

/// Typed application-level API error returned by [`ChainApiService`] and endpoint handlers.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ApiError {
    /// Malformed JSON, missing field, or invalid parameter (`HTTP 400`).
    #[error("{0}")]
    BadRequest(String),
    /// Missing or unsatisfied authorization (`HTTP 401`).
    #[error("{0}")]
    Unauthorized(String),
    /// Disabled or unauthorized admin route (`HTTP 403`).
    #[error("{0}")]
    Forbidden(String),
    /// Unknown route or missing resource (`HTTP 404`).
    #[error("{0}")]
    NotFound(String),
    /// Requested block height or block ID does not exist (`HTTP 400`, `unknown_block_exception`).
    #[error("unknown block: {0}")]
    UnknownBlock(String),
    /// Requested account does not exist (`HTTP 400`, `account_query_exception`).
    #[error("unknown account: {0}")]
    UnknownAccount(String),
    /// Duplicate transaction conflict (`HTTP 409`, `tx_duplicate`).
    #[error("{0}")]
    Conflict(String),
    /// ABI parse, lookup, or serialization/deserialization error (`HTTP 500`, `abi_exception`).
    #[error("{0}")]
    AbiError(String),
    /// A pushed transaction failed while executing (`HTTP 500` whatever the exception).
    ///
    /// Spring stores the failure in the trace as a plain `fc::exception` and rethrows that, so
    /// `http_plugin` answers 500 while keeping the exception's code and name.
    #[error("{0}")]
    TransactionFailed(SpringRpcError),
    /// Request or execution deadline expired (`HTTP 408`, `deadline_exception`).
    #[error("{0}")]
    Timeout(String),
    /// Unexpected internal error (`HTTP 500`, `chain_exception`).
    #[error("{0}")]
    Internal(String),
    /// Explicit Spring-compatible RPC exception.
    #[error("{0}")]
    Spring(SpringRpcError),
}

impl ApiError {
    /// Maps this API error into its canonical [`SpringRpcError`] classification.
    #[must_use]
    pub fn to_spring_rpc_error(&self) -> SpringRpcError {
        match self {
            Self::Spring(err) => err.clone(),
            Self::BadRequest(msg) => SpringRpcError::ChainTypeException(msg.clone()),
            Self::Unauthorized(msg) => SpringRpcError::UnsatisfiedAuthorization(msg.clone()),
            Self::Forbidden(msg) => SpringRpcError::PluginException(msg.clone()),
            Self::NotFound(msg) => SpringRpcError::InvalidHttpRequest {
                http_code: 404,
                detail: msg.clone(),
            },
            Self::UnknownBlock(msg) => SpringRpcError::UnknownBlockException(msg.clone()),
            Self::UnknownAccount(msg) => SpringRpcError::AccountQueryException(msg.clone()),
            Self::Conflict(msg) => SpringRpcError::TxDuplicate(msg.clone()),
            Self::AbiError(msg) => SpringRpcError::AbiException(msg.clone()),
            Self::TransactionFailed(err) => err.clone(),
            Self::Timeout(msg) => SpringRpcError::DeadlineException(msg.clone()),
            Self::Internal(msg) => SpringRpcError::ChainException(msg.clone()),
        }
    }

    /// Converts this error into its `(HTTP status code, SpringErrorResponse)` pair matching
    /// Spring `http_plugin::handle_exception` (`http_plugin.cpp:546-600`).
    #[must_use]
    pub fn to_spring_response(&self, method: &str) -> (u16, SpringErrorResponse) {
        let (status, mut response) = self.to_spring_rpc_error().to_spring_response(method);
        if !matches!(self, Self::TransactionFailed(_)) {
            return (status, response);
        }
        response.code = 500;
        response.message = http_reason_phrase(500).to_owned();
        (500, response)
    }

    /// Marks an error returned by executing a pushed transaction. Duplicates (`409`), a full
    /// queue (`503`), and profile-mapped contract assertion codes (`MappedAssertionCode`) keep
    /// their own allowed HTTP status.
    fn into_transaction_failure(self) -> Self {
        match self {
            Self::Spring(
                err @ (SpringRpcError::TxDuplicate(_)
                | SpringRpcError::ServiceUnavailable(_)
                | SpringRpcError::MappedAssertionCode { .. }),
            ) => Self::Spring(err),
            Self::Spring(err) => Self::TransactionFailed(err),
            other => other,
        }
    }
}

impl From<SpringRpcError> for ApiError {
    fn from(err: SpringRpcError) -> Self {
        Self::Spring(err)
    }
}

impl From<ChainError> for ApiError {
    fn from(err: ChainError) -> Self {
        Self::Spring(SpringRpcError::from_chain_error(&err))
    }
}

/// Block identifier parsed from Spring's `block_num_or_id` request parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BlockLookup {
    /// 1-based block height.
    Num(u32),
    /// 32-byte canonical block ID.
    Id(Checksum256),
}

/// Typed header-state info returned by [`ChainApiService::get_block_header_state`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockHeaderStateInfo {
    /// Canonical block ID.
    pub id: Checksum256,
    /// Block height.
    pub block_num: u32,
    /// Signed block header.
    pub header: SignedBlockHeader,
    /// Optional additional block signatures (block extension ID `1`).
    pub additional_signatures: Vec<WireSignature>,
}

/// Lookup selector for `GET/POST /v1/chain/get_light_bootstrap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LightBootstrapLookup {
    /// Prefer the latest finalized (LIB) cached bootstrap if available, else current head.
    #[default]
    Default,
    /// Specific block number or ID.
    Block(BlockLookup),
    /// Return a cached bootstrap approximately `n` blocks behind current head (clamped to the
    /// earliest cached block so clients can immediately verify the trailing live window).
    BlocksBehindHead(u32),
}

/// Compact portable light-client bootstrap payload returned by `/v1/chain/get_light_bootstrap`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LightBootstrapResponse {
    /// Chain ID (hex).
    pub chain_id: Checksum256,
    /// Block height of `bootstrap`.
    pub block_num: u32,
    /// Canonical block ID of `bootstrap`.
    pub block_id: Checksum256,
    /// Last irreversible block number at `bootstrap`.
    pub last_irreversible_block_num: u32,
    /// Chain timing parameters (`block_interval_ms`, `blocks_per_round`, `epoch_ms`).
    pub timing_spec: TimingSpec,
    /// Complete portable Savanna bootstrap state consumable directly by `antelope-light-wasm`.
    pub bootstrap: SavannaBootstrapState,
}

/// Maximum decoded byte length accepted for `data_prefix_hex` / `data_contains_hex` filters on
/// `POST /v1/chain/get_action_proof`.
const MAX_ACTION_PROOF_FILTER_BYTES: usize = 64 * 1024;

/// Compact executed Antelope action included in an enriched [`ActionProofResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionProofAction {
    /// Contract account implementing the action.
    pub account: Name,
    /// Action name.
    pub name: Name,
    /// Declared authorizations (`[{ actor, permission }]`).
    pub authorization: Vec<PermissionLevel>,
    /// Lowercase hex-encoded `fc::raw` action data payload.
    pub data: String,
}

/// Filter criteria for locating a specific action leaf in `POST /v1/chain/get_action_proof`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActionProofFilter {
    /// Match `action.account`.
    pub account: Option<Name>,
    /// Match `action.name`.
    pub action_name: Option<Name>,
    /// Optional match on `receipt.receiver`.
    pub receiver: Option<Name>,
    /// Optional match requiring `action.data.starts_with(prefix)`.
    pub data_prefix: Option<Vec<u8>>,
    /// Optional match requiring `action.data` to contain this contiguous byte slice.
    pub data_contains: Option<Vec<u8>>,
    /// 0-based index among matching non-`onblock` leaves (default `0`).
    pub occurrence: usize,
}

/// Selector for choosing an action receipt leaf in `POST /v1/chain/get_action_proof`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionProofSelector {
    /// Select by 0-based action receipt index inside the block (`action_index` / `leaf_index`).
    Index(usize),
    /// Select by exact Savanna action receipt digest (`receipt_digest`).
    ReceiptDigest(Checksum256),
    /// Select by action metadata filter (`account`, `action_name`, `receiver`,
    /// `data_prefix_hex`, `data_contains_hex`, `occurrence`).
    Filter(ActionProofFilter),
}

/// Complete two-step Savanna action inclusion proof returned by `POST /v1/chain/get_action_proof`.
///
/// The core fields (`finality_leaf`, `pre_validation_tree`, `receipt_digest`, `action_proof`) match
/// `antelope_finality::SavannaActionProof` verbatim so browser light clients can verify the
/// HTTP response body directly without reshaping. Optional enriched fields (`chain_id`, `action`,
/// `return_value`, `receipt`) enable zero-extra-roundtrip assembly of MPC/IBC action-proof
/// envelopes while remaining 100% backwards-compatible with existing consumers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionProofResponse {
    /// Block height containing the proven action receipt.
    pub block_num: u32,
    /// Canonical block ID of `block_num`.
    pub block_id: Checksum256,
    /// Per-block Savanna action-receipt Merkle root (`finality_leaf.action_mroot`).
    pub action_mroot: Checksum256,
    /// Savanna cumulative `validation_tree` root immediately after appending `finality_leaf`
    /// (matches `header.action_mroot` on subsequent blocks whose `qc_claim.block_num == block_num`).
    pub finality_mroot: Checksum256,
    /// Savanna Finality Merkle Tree leaf committing to `action_mroot` and `finality_digest`.
    pub finality_leaf: FinalityLeafNode,
    /// Cumulative `validation_tree` frontier immediately prior to appending `finality_leaf`.
    pub pre_validation_tree: IncrementalMerkleTree,
    /// Proven Savanna action leaf digest (Spring `action_trace::digest_savanna`).
    pub receipt_digest: Checksum256,
    /// Zero-based index of the proven action inside the block's receipt tree.
    pub leaf_index: usize,
    /// Total action receipts committed in `block_num`.
    pub leaf_count: usize,
    /// Savanna `bit_floor` Merkle inclusion proof inside `action_mroot`.
    pub action_proof: SavannaMerkleProof,
    /// Chain ID of this node (lowercase 64-char hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_id: Option<Checksum256>,
    /// Compact executed action payload (omitted when not cached, e.g. `eosio::onblock`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<ActionProofAction>,
    /// Lowercase hex-encoded action return value (`""` when empty; omitted when not cached).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_value: Option<String>,
    /// Consensus [`ActionReceipt`] emitted by the Antelope VM (omitted when not cached).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<ActionReceipt>,
    /// Some non-`onblock` details are missing in this block, not necessarily at this leaf.
    /// Older nodes do not report coverage. The Merkle proof is unaffected.
    #[serde(default)]
    pub details_omitted: bool,
}

/// Metadata returned by `POST /v1/producer/create_snapshot` (`201 Created`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotCreatedInfo {
    /// Head block ID at snapshot creation time.
    pub head_block_id: Checksum256,
    /// Head block height at snapshot creation time.
    pub head_block_num: u32,
    /// Head block timestamp in microseconds since Unix epoch.
    pub head_block_time_us: i64,
    /// Portable snapshot format version (`8` for Spring v8).
    pub version: u32,
    /// Snapshot output path or file name.
    pub snapshot_name: String,
}

/// Request parameters for `POST /v1/chain/get_table_by_scope`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableByScopeRequest {
    /// Contract account name (`code`).
    pub code: Name,
    /// Optional table name filter (`None` returns all tables for `code`).
    pub table: Option<Name>,
    /// Optional inclusive lower scope bound.
    pub lower_bound: Option<u64>,
    /// Optional inclusive upper scope bound.
    pub upper_bound: Option<u64>,
    /// Maximum number of scope rows to return.
    pub limit: u32,
    /// Walk scopes in descending order.
    pub reverse: bool,
    /// Accepted for client parity; Spring always emits `payer` on each row.
    pub show_payer: bool,
}

/// Single row returned by `POST /v1/chain/get_table_by_scope`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TableByScopeRow {
    /// Contract account name.
    pub code: Name,
    /// Table scope name.
    pub scope: Name,
    /// Table name.
    pub table: Name,
    /// RAM payer for the table scope.
    pub payer: Name,
    /// Number of primary rows stored in this `(code, scope, table)`.
    pub count: u32,
}

/// Result returned by [`ChainApiService::get_table_by_scope`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TableByScopeResult {
    /// Matching table scope rows.
    pub rows: Vec<TableByScopeRow>,
    /// Next scope cursor to pass as `lower_bound` (empty when no more rows exist).
    pub more: String,
}

/// Active, pending, and proposed producer schedules returned by
/// `POST /v1/chain/get_producer_schedule`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProducerScheduleInfo {
    /// Currently active producer authority schedule.
    pub active: Option<ProducerAuthoritySchedule>,
    /// Pending producer authority schedule awaiting activation, if any.
    pub pending: Option<ProducerAuthoritySchedule>,
    /// Proposed producer authority schedule, if any.
    pub proposed: Option<ProducerAuthoritySchedule>,
}

/// Last tracked vote entry reported by `POST /v1/chain/get_finalizer_info`
/// (Spring `tracked_votes::vote_info`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalizerVoteInfo {
    /// Finalizer description string.
    pub description: String,
    /// Finalizer BLS12-381 G1 public key.
    pub public_key: WireBlsPublicKey,
    /// Whether the last observed vote was a strong vote.
    pub is_vote_strong: bool,
    /// Policy generation of the voted finalizer policy.
    pub finalizer_policy_generation: u32,
    /// Block ID of the last observed vote.
    pub voted_for_block_id: Checksum256,
    /// Block number of the last observed vote.
    pub voted_for_block_num: u32,
    /// Block timestamp slot of the last observed vote.
    pub voted_for_block_timestamp: BlockSlot,
}

/// Savanna finalizer policies and tracked votes returned by
/// `POST /v1/chain/get_finalizer_info`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FinalizerInfoResult {
    /// Currently active Savanna finalizer policy, if Savanna is active.
    pub active_finalizer_policy: Option<FinalizerPolicy>,
    /// Currently pending Savanna finalizer policy during a transition, if any.
    pub pending_finalizer_policy: Option<FinalizerPolicy>,
    /// Last tracked votes sorted by description.
    pub last_tracked_votes: Vec<FinalizerVoteInfo>,
}

/// Request parameters for `POST /v1/chain/get_activated_protocol_features`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActivatedProtocolFeaturesRequest {
    /// Inclusive lower bound (ordinal when `search_by_block_num == false`, else block number).
    pub lower_bound: Option<u32>,
    /// Inclusive upper bound (ordinal when `search_by_block_num == false`, else block number).
    pub upper_bound: Option<u32>,
    /// Maximum features to return (`u32::MAX` for unbounded).
    pub limit: u32,
    /// Search/filter by `activation_block_num` instead of `activation_ordinal`.
    pub search_by_block_num: bool,
    /// Return features in descending order.
    pub reverse: bool,
}

/// Single activated protocol feature record returned by
/// `POST /v1/chain/get_activated_protocol_features`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivatedProtocolFeatureInfo {
    /// SHA-256 protocol feature digest.
    pub feature_digest: Checksum256,
    /// Zero-based activation sequence ordinal.
    pub activation_ordinal: u32,
    /// Block height at which this feature was activated.
    pub activation_block_num: u32,
    /// Description digest for this protocol feature.
    pub description_digest: Checksum256,
    /// Prerequisite protocol feature digests.
    pub dependencies: Vec<Checksum256>,
    /// Feature type tag (Spring `"builtin"`).
    pub protocol_feature_type: String,
    /// Key-value specification entries (e.g. `("builtin_feature_codename", "SAVANNA")`).
    pub specification: Vec<(String, String)>,
}

/// Result returned by [`ChainApiService::get_activated_protocol_features`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActivatedProtocolFeaturesResult {
    /// Activated protocol features matching the query.
    pub activated_protocol_features: Vec<ActivatedProtocolFeatureInfo>,
    /// Next bound cursor when truncated by `limit`, omitted when complete.
    pub more: Option<u32>,
}

/// Consensus limits from `global_property_object` for `POST /v1/chain/get_consensus_parameters`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsensusParameters {
    /// `global_property_object::configuration`.
    pub chain_config: antelope_state::types::ChainConfig,
    /// Spring renders `chain_config_v1` (with `max_action_return_value_size`) once
    /// `ACTION_RETURN_VALUE` is active, and `chain_config_v0` before.
    pub action_return_value_active: bool,
    /// `global_property_object::wasm_configuration`, present once `CONFIGURABLE_WASM_LIMITS2`
    /// is active.
    pub wasm_config: Option<antelope_state::types::WasmConfig>,
}

/// Decoupled, `Send + Sync` chain query and transaction service powering [`HttpApiServer`].
///
/// Chain queries execute inside `tokio::task::spawn_blocking` off the HTTP async reactor and
/// return strictly typed Rust structs or raw binary bytes — **zero `rs_abieos` ABI decoding
/// or `serde_json` formatting occurs inside the state writer**.
pub trait ChainApiService: Send + Sync + 'static {
    /// Whether this service can stream finalized Savanna headers. Checked on the async
    /// reactor before a WebSocket upgrade, so this must not block.
    fn supports_light_stream(&self) -> bool {
        false
    }

    /// Whether the in-memory Savanna light-client proof cache is enabled (`light_proof_cache_blocks > 0`).
    /// When `false`, `/v1/chain/get_light_bootstrap` and `/v1/chain/get_action_proof` are omitted
    /// from `/v1/node/get_supported_apis` and return `unsupported_feature`.
    fn supports_light_proofs(&self) -> bool {
        true
    }

    /// Current finalized height and notifications after subsequent finalized headers are readable.
    fn subscribe_finalized(&self) -> Option<watch::Receiver<u32>> {
        None
    }

    /// Returns the chain's [`TimingSpec`] for converting [`BlockSlot`] to ISO-8601 timestamps.
    fn timing_spec(&self) -> TimingSpec;

    /// Reads head, LIB, and elastic resource limits for `/v1/chain/get_info`.
    fn get_info(&self) -> Result<ChainInfoSnapshot, ApiError>;

    /// Reads a signed block by height or ID for `/v1/chain/get_block`, `/v1/chain/get_raw_block`,
    /// `/v1/chain/get_block_info`, and default `/v1/chain/get_block_header_state`.
    fn get_signed_block(&self, lookup: BlockLookup) -> Result<SignedBlock, ApiError>;

    /// Reads header state for `/v1/chain/get_block_header_state`.
    /// Default implementation derives header state directly from [`Self::get_signed_block`],
    /// matching Spring `chain_plugin.cpp` (`read_only::get_block_header_state`).
    fn get_block_header_state(
        &self,
        lookup: BlockLookup,
    ) -> Result<BlockHeaderStateInfo, ApiError> {
        let block = self.get_signed_block(lookup)?;
        let id = block
            .block_id()
            .map_err(|e| ApiError::Internal(format!("compute block_id failed: {e}")))?;
        let additional_signatures = block
            .block_extensions
            .iter()
            .find_map(|ext| match BlockExtension::from_extension(ext) {
                Ok(BlockExtension::AdditionalBlockSignatures(add)) => Some(add.signatures),
                _ => None,
            })
            .unwrap_or_default();
        Ok(BlockHeaderStateInfo {
            id,
            block_num: block.block_num(),
            header: block.signed_header,
            additional_signatures,
        })
    }

    /// Returns a compact [`LightBootstrapResponse`] for `GET/POST /v1/chain/get_light_bootstrap`.
    fn get_light_bootstrap(
        &self,
        _lookup: LightBootstrapLookup,
    ) -> Result<LightBootstrapResponse, ApiError> {
        Err(ApiError::BadRequest(
            "light-client bootstrap cache is not enabled on this ChainApiService".into(),
        ))
    }

    /// Returns a two-step [`ActionProofResponse`] for `POST /v1/chain/get_action_proof`.
    fn get_action_proof(
        &self,
        lookup: BlockLookup,
        _selector: ActionProofSelector,
    ) -> Result<ActionProofResponse, ApiError> {
        Err(ApiError::UnknownBlock(format!(
            "action proof not available for block lookup {lookup:?}"
        )))
    }

    /// Reads complete account metadata, resources, and permissions for `/v1/chain/get_account`.
    fn get_account(&self, account: Name) -> Result<AccountQueryInfo, ApiError>;

    /// Reads account metadata together with the head block height observed when the read ran.
    ///
    /// Default implementation pairs [`Self::get_info`]'s `head_block_num` with
    /// [`Self::get_account`]. Chain-backed services override this to return the exact block
    /// height of the single state view/writer job that served the read.
    fn get_account_at_block(&self, account: Name) -> Result<(u32, AccountQueryInfo), ApiError> {
        let info = self.get_info()?;
        let account = self.get_account(account)?;
        Ok((info.head_block_num, account))
    }

    /// Reads everything `/v1/chain/get_account` renders: the account, its `eosio.any` linked
    /// actions and the raw system contract rows (PRR-064). A chain-backed service should read
    /// all of it from one state view; the default composes [`Self::get_account`],
    /// [`Self::get_abi_bytes`] and point lookups through [`Self::get_table_rows_raw`], and
    /// reports no `eosio.any` links.
    fn get_account_details(&self, query: &AccountDetailsQuery) -> Result<AccountDetails, ApiError> {
        compose_account_details(self, query)
    }

    /// Reads raw binary `abi_def` bytes for `account` (`Vec::new()` if account exists with no ABI).
    fn get_abi_bytes(&self, account: Name) -> Result<Vec<u8>, ApiError>;

    /// Reads raw binary `abi_def` bytes together with the head block height observed for the read.
    fn get_abi_bytes_at_block(&self, account: Name) -> Result<(u32, Vec<u8>), ApiError> {
        let info = self.get_info()?;
        let abi = self.get_abi_bytes(account)?;
        Ok((info.head_block_num, abi))
    }

    /// Reads deployed contract `code_hash` for `account`.
    fn get_code_hash(&self, account: Name) -> Result<Checksum256, ApiError>;

    /// Reads deployed contract `code_hash` together with the head block height observed for the read.
    fn get_code_hash_at_block(&self, account: Name) -> Result<(u32, Checksum256), ApiError> {
        let info = self.get_info()?;
        let hash = self.get_code_hash(account)?;
        Ok((info.head_block_num, hash))
    }

    /// Reads raw deployed WASM bytecode and raw binary ABI bytes for `account`.
    fn get_raw_code_and_abi(&self, account: Name) -> Result<RawCodeAndAbi, ApiError>;

    /// Queries raw contract table rows across primary or secondary indexes.
    fn get_table_rows_raw(&self, req: &TableRowsRequest) -> Result<TableRowsRawResult, ApiError>;

    /// [`Self::get_table_rows_raw`] with Spring's row-walk time limit
    /// (`http-max-response-time-ms`, narrowed by the request's `time_limit_ms`): once
    /// `time_limit` has passed since the walk started it stops and answers the rows so far with
    /// `more = true` and the `next_key` to resume from, returning at least one row when one is
    /// in range (PRR-045). `None` is unlimited. The default ignores the limit.
    fn get_table_rows_raw_with_time_limit(
        &self,
        req: &TableRowsRequest,
        _time_limit: Option<Duration>,
    ) -> Result<TableRowsRawResult, ApiError> {
        self.get_table_rows_raw(req)
    }

    /// Queries contract table scopes for `POST /v1/chain/get_table_by_scope`.
    fn get_table_by_scope(
        &self,
        _req: &TableByScopeRequest,
    ) -> Result<TableByScopeResult, ApiError> {
        Ok(TableByScopeResult::default())
    }

    /// [`Self::get_table_by_scope`] with Spring's row-walk time limit.
    fn get_table_by_scope_with_time_limit(
        &self,
        req: &TableByScopeRequest,
        _time_limit: Option<Duration>,
    ) -> Result<TableByScopeResult, ApiError> {
        self.get_table_by_scope(req)
    }

    /// Returns the active, pending, and proposed producer schedules for
    /// `POST /v1/chain/get_producer_schedule`.
    fn get_producer_schedule(&self) -> Result<ProducerScheduleInfo, ApiError> {
        Ok(ProducerScheduleInfo::default())
    }

    /// Returns active/pending Savanna finalizer policies and tracked votes for
    /// `POST /v1/chain/get_finalizer_info`.
    fn get_finalizer_info(&self) -> Result<FinalizerInfoResult, ApiError> {
        Ok(FinalizerInfoResult::default())
    }

    /// Returns activated protocol features with Spring pagination for
    /// `POST /v1/chain/get_activated_protocol_features`.
    fn get_activated_protocol_features(
        &self,
        _req: &ActivatedProtocolFeaturesRequest,
    ) -> Result<ActivatedProtocolFeaturesResult, ApiError> {
        Ok(ActivatedProtocolFeaturesResult::default())
    }

    /// Queries token balances for `(code, account)` with optional case-insensitive symbol filter.
    fn get_currency_balance(
        &self,
        code: Name,
        account: Name,
        symbol_filter: Option<&str>,
    ) -> Result<Vec<Asset>, ApiError>;

    /// Queries token statistics for `(code, symbol)`.
    fn get_currency_stats(
        &self,
        code: Name,
        symbol: &str,
    ) -> Result<BTreeMap<String, CurrencyStats>, ApiError>;

    /// Queries raw `eosio::producers` rows ordered by descending vote weight.
    fn get_producers_raw(
        &self,
        req: &ProducersQueryRequest,
    ) -> Result<ProducersQueryResult, ApiError>;

    /// [`Self::get_producers_raw`] with Spring's row-walk time limit, as
    /// [`Self::get_table_rows_raw_with_time_limit`]: `more` names the next producer.
    fn get_producers_raw_with_time_limit(
        &self,
        req: &ProducersQueryRequest,
        _time_limit: Option<Duration>,
    ) -> Result<ProducersQueryResult, ApiError> {
        self.get_producers_raw(req)
    }

    /// Computes the required subset of `available_keys` needed to authorize `trx`.
    fn get_required_keys(
        &self,
        trx: &Transaction,
        available_keys: &[WirePublicKey],
    ) -> Result<Vec<WirePublicKey>, ApiError>;

    /// Queries account permissions authorized by the specified account permissions and/or public
    /// keys with deterministic `(account_name, permission_name, authorizer)` ordering and cursor
    /// pagination (`POST /v1/chain/get_accounts_by_authorizers`).
    ///
    /// Default implementation returns an empty paginated result so existing mock and runtime
    /// backends keep compiling cleanly until wired in integration.
    fn get_accounts_by_authorizers(
        &self,
        _req: &AccountsByAuthorizersRequest,
    ) -> Result<AccountsByAuthorizersResult, ApiError> {
        Ok(AccountsByAuthorizersResult::default())
    }

    /// Executes `packed_trx` (`read_only == true` for `/v1/chain/send_read_only_transaction`,
    /// `read_only == false` for `/v1/chain/push_transaction` and `/v1/chain/send_transaction`).
    fn push_transaction(
        &self,
        packed_trx: &PackedTransaction,
        read_only: bool,
    ) -> Result<TransactionTrace, ApiError>;

    /// Executes `packed_trx` speculatively and atomically registers it for block/LIB retry
    /// confirmation (`POST /v1/chain/send_transaction2` with `retry_trx = true`).
    ///
    /// Default implementation returns `unsupported_feature` (`3100008`), matching a node with
    /// `transaction_retry_max_storage_size_gb = 0`.
    fn push_transaction_with_retry(
        &self,
        _packed_trx: &PackedTransaction,
        _retry_trx_num_blocks: Option<u16>,
    ) -> Result<PendingRetryTransaction, ApiError> {
        Err(ApiError::Spring(SpringRpcError::UnsupportedFeature(
            "Transaction retry not enabled on node. transaction-retry-max-storage-size-gb is 0"
                .into(),
        )))
    }

    /// Executes `packed_trx` as a Spring `compute_transaction` dry run
    /// (`/v1/chain/compute_transaction`): authorization is checked without failing on missing
    /// signatures, every state change is rolled back, and the transaction is neither queued
    /// nor relayed (PRR-012). The default reports the endpoint as unsupported.
    fn compute_transaction(
        &self,
        _packed_trx: &PackedTransaction,
    ) -> Result<TransactionTrace, ApiError> {
        Err(ApiError::Spring(SpringRpcError::UnsupportedFeature(
            "compute_transaction is not supported by this service".into(),
        )))
    }

    /// Reads the chain and WASM consensus limits for `POST /v1/chain/get_consensus_parameters`.
    /// The default reports the endpoint as unsupported.
    fn get_consensus_parameters(&self) -> Result<ConsensusParameters, ApiError> {
        Err(ApiError::Spring(SpringRpcError::UnsupportedFeature(
            "get_consensus_parameters is not supported by this service".into(),
        )))
    }

    /// Exports a portable v8 snapshot for `POST /v1/producer/create_snapshot` (invoked ONLY
    /// when [`HttpApiConfig::enable_admin_snapshot_api`] is `true`).
    fn create_snapshot(&self) -> Result<SnapshotCreatedInfo, ApiError> {
        Err(ApiError::Forbidden(
            "snapshot creation is not supported by this service".into(),
        ))
    }

    /// Pauses block production (`POST /v1/producer/pause`).
    fn producer_pause(&self) -> Result<(), ApiError> {
        Err(ApiError::Forbidden(
            "producer API is not supported by this service".into(),
        ))
    }

    /// Resumes block production (`POST /v1/producer/resume`).
    fn producer_resume(&self) -> Result<(), ApiError> {
        Err(ApiError::Forbidden(
            "producer API is not supported by this service".into(),
        ))
    }

    /// Returns whether block production is currently paused (`GET/POST /v1/producer/paused`).
    fn producer_paused(&self) -> Result<bool, ApiError> {
        Err(ApiError::Forbidden(
            "producer API is not supported by this service".into(),
        ))
    }

    /// Returns current [`ProducerRuntimeOptions`] (`GET/POST /v1/producer/get_runtime_options`).
    fn producer_get_runtime_options(&self) -> Result<ProducerRuntimeOptions, ApiError> {
        Err(ApiError::Forbidden(
            "producer API is not supported by this service".into(),
        ))
    }

    /// Applies partial runtime option updates (`POST /v1/producer/update_runtime_options`).
    fn producer_update_runtime_options(
        &self,
        _update: &ProducerRuntimeOptionsUpdate,
    ) -> Result<(), ApiError> {
        Err(ApiError::Forbidden(
            "producer API is not supported by this service".into(),
        ))
    }

    /// Schedules protocol feature activation digests (`POST /v1/producer/schedule_protocol_feature_activations`).
    fn producer_schedule_protocol_feature_activations(
        &self,
        _digests: &[Checksum256],
    ) -> Result<(), ApiError> {
        Err(ApiError::Forbidden(
            "producer API is not supported by this service".into(),
        ))
    }

    /// Pauses local Savanna BLS finalizer vote emission (`POST /v1/producer/pause_finalizer`).
    fn producer_pause_finalizer(&self) -> Result<(), ApiError> {
        Err(ApiError::Forbidden(
            "producer API is not supported by this service".into(),
        ))
    }

    /// Resumes local Savanna BLS finalizer vote emission (`POST /v1/producer/resume_finalizer`).
    fn producer_resume_finalizer(&self) -> Result<(), ApiError> {
        Err(ApiError::Forbidden(
            "producer API is not supported by this service".into(),
        ))
    }

    /// Requests (or cancels) a zero-missed-blocks graceful drain exit (`POST /v1/producer/drain`).
    fn producer_drain(&self, _req: &ProducerDrainRequest) -> Result<ProducerDrainStatus, ApiError> {
        Err(ApiError::Forbidden(
            "producer API is not supported by this service".into(),
        ))
    }

    /// Inspects schedule quiet window and graceful-drain status (`GET/POST /v1/producer/drain_status`).
    fn producer_drain_status(&self) -> Result<ProducerDrainStatus, ApiError> {
        Err(ApiError::Forbidden(
            "producer API is not supported by this service".into(),
        ))
    }

    /// Returns the active local-policy filter lists (`GET/POST /v1/producer/get_whitelist_blacklist`).
    fn producer_get_whitelist_blacklist(&self) -> Result<TransactionFilterLists, ApiError> {
        Err(ApiError::Forbidden(
            "producer API is not supported by this service".into(),
        ))
    }

    /// Atomically updates one or more local-policy filter lists (`POST /v1/producer/set_whitelist_blacklist`).
    fn producer_set_whitelist_blacklist(
        &self,
        _update: &WhitelistBlacklistUpdate,
    ) -> Result<(), ApiError> {
        Err(ApiError::Forbidden(
            "producer API is not supported by this service".into(),
        ))
    }

    /// Returns the active local-policy resource greylist accounts (`GET/POST /v1/producer/get_greylist`).
    fn producer_get_greylist(&self) -> Result<BTreeSet<Name>, ApiError> {
        Err(ApiError::Forbidden(
            "producer API is not supported by this service".into(),
        ))
    }

    /// Adds accounts to the local-policy resource greylist (`POST /v1/producer/add_greylist_accounts`).
    fn producer_add_greylist_accounts(&self, _accounts: &[Name]) -> Result<(), ApiError> {
        Err(ApiError::Forbidden(
            "producer API is not supported by this service".into(),
        ))
    }

    /// Removes accounts from the local-policy resource greylist (`POST /v1/producer/remove_greylist_accounts`).
    fn producer_remove_greylist_accounts(&self, _accounts: &[Name]) -> Result<(), ApiError> {
        Err(ApiError::Forbidden(
            "producer API is not supported by this service".into(),
        ))
    }

    /// Inspects live subjective billing configuration and optional per-account status
    /// (`GET/POST /v1/producer/get_subjective_billing`).
    fn producer_get_subjective_billing(
        &self,
        _account: Option<Name>,
    ) -> Result<SubjectiveBillingSnapshot, ApiError> {
        Err(ApiError::Forbidden(
            "producer API is not supported by this service".into(),
        ))
    }

    /// Atomically applies a partial subjective billing update while preserving unrelated live
    /// bills (`POST /v1/producer/set_subjective_billing`).
    fn producer_set_subjective_billing(
        &self,
        _update: &SubjectiveBillingUpdate,
    ) -> Result<(), ApiError> {
        Err(ApiError::Forbidden(
            "producer API is not supported by this service".into(),
        ))
    }

    /// Inspects live `[ha_mesh]` quorum, role, lease, and FSI replication status (`GET /v1/ha/status`).
    fn ha_status(&self) -> Result<HaMeshStatus, ApiError> {
        Err(ApiError::Forbidden(
            "ha_mesh is not enabled on this node".into(),
        ))
    }

    /// Requests a zero-missed-blocks coordinated `[ha_mesh]` leadership handoff (`POST /v1/ha/handoff`).
    fn ha_handoff(&self, _req: &HaHandoffRequest) -> Result<HaHandoffResponse, ApiError> {
        Err(ApiError::Forbidden(
            "ha_mesh is not enabled on this node".into(),
        ))
    }
}

/// Pure-Rust, zero-`unsafe` async HTTP/1.1 Spring `chain_api_plugin` server.
pub struct HttpApiServer;

impl HttpApiServer {
    /// Binds a TCP listener on `config.listen_addr` and starts serving Spring HTTP/1.1 requests.
    pub async fn bind(
        config: HttpApiConfig,
        service: Arc<dyn ChainApiService>,
    ) -> Result<HttpApiHandle, HttpApiError> {
        config.validate()?;
        let listener = TcpListener::bind(config.listen_addr).await?;
        let local_addr = listener.local_addr()?;

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let in_flight = Arc::new(AtomicUsize::new(0));
        let semaphore = Arc::new(Semaphore::new(config.max_concurrent_requests));
        let retry_waiters =
            RetryWaiterPool::new(config.max_retry_waiters, config.max_retry_waiters_per_ip);
        let state = SharedServerState::new(ServerState {
            stream_slots: Semaphore::new(config.max_concurrent_requests.min(32)),
            config,
            service,
            semaphore,
            retry_waiters,
            in_flight: Arc::clone(&in_flight),
            holders: AtomicUsize::new(1),
            released: Notify::new(),
            next_holder_id: AtomicU64::new(1),
            live_holders: Mutex::new(BTreeMap::from([(
                0,
                HolderRecord {
                    kind: "accept loop",
                    peer: None,
                },
            )])),
        });

        let accept_task = tokio::spawn(run_accept_loop(listener, state, shutdown_rx));
        Ok(HttpApiHandle {
            local_addr,
            in_flight,
            shutdown_tx,
            accept_task: Some(accept_task),
        })
    }
}

/// Running handle for a bound [`HttpApiServer`].
pub struct HttpApiHandle {
    local_addr: SocketAddr,
    in_flight: Arc<AtomicUsize>,
    shutdown_tx: watch::Sender<bool>,
    accept_task: Option<JoinHandle<()>>,
}

impl HttpApiHandle {
    /// Returns the actual local TCP socket address (resolving ephemeral port `0`).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the number of HTTP requests currently executing.
    #[must_use]
    pub fn in_flight_requests(&self) -> usize {
        self.in_flight.load(Ordering::Relaxed)
    }

    /// Signals the accept loop and active Keep-Alive connections to stop accepting new requests.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Signals shutdown and awaits the accept loop plus every connection task and
    /// blocking worker that still holds the chain service, up to a fixed grace period.
    pub async fn wait_stopped(mut self) -> Result<(), HttpApiError> {
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self.accept_task.take() {
            task.await.map_err(|e| HttpApiError::Join(e.to_string()))?;
        }
        Ok(())
    }
}

impl Drop for HttpApiHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

struct HolderRecord {
    kind: &'static str,
    peer: Option<SocketAddr>,
}

struct ServerState {
    stream_slots: Semaphore,
    config: HttpApiConfig,
    service: Arc<dyn ChainApiService>,
    semaphore: Arc<Semaphore>,
    retry_waiters: Arc<RetryWaiterPool>,
    in_flight: Arc<AtomicUsize>,
    /// Live [`SharedServerState`] clones, including the accept loop.
    holders: AtomicUsize,
    released: Notify,
    next_holder_id: AtomicU64,
    live_holders: Mutex<BTreeMap<u64, HolderRecord>>,
}

/// Reference-counted server state. Dropping a clone wakes shutdown so
/// [`HttpApiHandle::wait_stopped`] can wait until the chain service (and any
/// database handle it holds) is released.
struct SharedServerState {
    inner: Arc<ServerState>,
    id: u64,
}

impl SharedServerState {
    fn new(state: ServerState) -> Self {
        Self {
            inner: Arc::new(state),
            id: 0,
        }
    }

    fn share(&self, kind: &'static str, peer: Option<SocketAddr>) -> Self {
        let id = self.inner.next_holder_id.fetch_add(1, Ordering::Relaxed);
        self.inner.holders.fetch_add(1, Ordering::AcqRel);
        self.inner
            .live_holders
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id, HolderRecord { kind, peer });
        Self {
            inner: Arc::clone(&self.inner),
            id,
        }
    }

    fn remaining_holder_labels(&self) -> Vec<String> {
        self.inner
            .live_holders
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .filter(|holder| holder.kind != "accept loop")
            .map(|holder| match holder.peer {
                Some(peer) => format!("{} {peer}", holder.kind),
                None => holder.kind.to_string(),
            })
            .collect()
    }
}

impl Drop for SharedServerState {
    fn drop(&mut self) {
        self.inner
            .live_holders
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.id);
        self.inner.holders.fetch_sub(1, Ordering::Release);
        self.inner.released.notify_waiters();
    }
}

impl Deref for SharedServerState {
    type Target = ServerState;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

struct InFlightGuard(Arc<AtomicUsize>);

impl InFlightGuard {
    fn acquire(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(Arc::clone(counter))
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn run_accept_loop(
    listener: TcpListener,
    state: SharedServerState,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer_addr)) => {
                        let _ = stream.set_nodelay(true);
                        let conn_state = state.share("connection", Some(peer_addr));
                        let conn_shutdown = shutdown_rx.clone();
                        tokio::spawn(async move {
                            handle_connection(stream, peer_addr, conn_state, conn_shutdown).await;
                        });
                    }
                    Err(err) => {
                        tracing::warn!("http_api accept error: {err}");
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                }
            }
        }
    }
    // Keep wait_stopped from returning while connection tasks or blocking workers still
    // retain the chain service. Streaming slots only cover upgraded sessions; ordinary
    // keep-alive connections and timed-out `spawn_blocking` workers also hold `ServerState`.
    // A remote client must not be able to pin this wait forever: after a fixed grace
    // period, log the holders that remain and return.
    let grace_deadline = Instant::now() + HTTP_SHUTDOWN_HOLDER_GRACE;
    loop {
        let notified = state.released.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if state.holders.load(Ordering::Acquire) == 1 {
            break;
        }
        let remaining = grace_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            let leftover = state.remaining_holder_labels();
            tracing::error!(
                remaining = leftover.len(),
                holders = ?leftover,
                grace = ?HTTP_SHUTDOWN_HOLDER_GRACE,
                "HTTP shutdown grace expired with live connection or worker holders"
            );
            break;
        }
        if tokio::time::timeout(remaining, notified).await.is_err() {
            let leftover = state.remaining_holder_labels();
            tracing::error!(
                remaining = leftover.len(),
                holders = ?leftover,
                grace = ?HTTP_SHUTDOWN_HOLDER_GRACE,
                "HTTP shutdown grace expired with live connection or worker holders"
            );
            break;
        }
    }
    state.stream_slots.close();
}

// ============================================================================
// Pure-Rust HTTP/1.1 connection framing & parser (0 unsafe)
// ============================================================================

struct HttpRequest {
    light_stream: Option<crate::light_stream::Upgrade>,
    method: String,
    path: String,
    authorization: Option<String>,
    body: Vec<u8>,
    keep_alive: bool,
}

enum ReadRequestError {
    Eof,
    IdleTimeout,
    RequestTimeout,
    HeadersTooLarge,
    PayloadTooLarge { max_bytes: usize },
    Upgrade(ApiError),
    BadRequest(String),
    Io,
}

struct ConnReader {
    stream: TcpStream,
    buf: Vec<u8>,
    pos: usize,
    shutdown: watch::Receiver<bool>,
}

impl ConnReader {
    fn new(stream: TcpStream, shutdown: watch::Receiver<bool>) -> Self {
        Self {
            stream,
            buf: Vec::with_capacity(4096),
            pos: 0,
            shutdown,
        }
    }

    fn shutdown_signalled(&self) -> bool {
        *self.shutdown.borrow()
    }

    fn buffered(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    fn consume(&mut self, n: usize) {
        self.pos += n;
        if self.pos >= self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos >= 8192 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
    }

    async fn read_more_within(
        &mut self,
        deadline: Instant,
        max_chunk: usize,
    ) -> Result<usize, ReadRequestError> {
        if self.shutdown_signalled() {
            return Err(ReadRequestError::Eof);
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(ReadRequestError::RequestTimeout);
        }
        let rem = deadline.saturating_duration_since(now);
        let mut tmp = vec![0u8; max_chunk.clamp(1, SOCKET_READ_CHUNK_BYTES)];
        tokio::select! {
            changed = self.shutdown.changed() => {
                if changed.is_err() || self.shutdown_signalled() {
                    Err(ReadRequestError::Eof)
                } else {
                    Err(ReadRequestError::IdleTimeout)
                }
            }
            res = tokio::time::timeout(rem, self.stream.read(&mut tmp)) => {
                let n = res
                    .map_err(|_| ReadRequestError::RequestTimeout)?
                    .map_err(|_| ReadRequestError::Io)?;
                if n > 0 {
                    self.buf.extend_from_slice(&tmp[..n]);
                }
                Ok(n)
            }
        }
    }

    async fn read_more_idle(&mut self, timeout: Duration) -> Result<usize, ReadRequestError> {
        if self.shutdown_signalled() {
            return Err(ReadRequestError::Eof);
        }
        let mut tmp = [0u8; 4096];
        tokio::select! {
            changed = self.shutdown.changed() => {
                if changed.is_err() || self.shutdown_signalled() {
                    return Err(ReadRequestError::Eof);
                }
                Err(ReadRequestError::IdleTimeout)
            }
            res = tokio::time::timeout(timeout, self.stream.read(&mut tmp)) => {
                match res {
                    Ok(Ok(0)) => Err(ReadRequestError::Eof),
                    Ok(Ok(n)) => {
                        self.buf.extend_from_slice(&tmp[..n]);
                        Ok(n)
                    }
                    Ok(Err(_)) => Err(ReadRequestError::Io),
                    Err(_) => Err(ReadRequestError::IdleTimeout),
                }
            }
        }
    }

    async fn write_continue(&mut self, deadline: Instant) -> Result<(), ReadRequestError> {
        if self.shutdown_signalled() {
            return Err(ReadRequestError::Eof);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(ReadRequestError::RequestTimeout);
        }
        tokio::select! {
            changed = self.shutdown.changed() => {
                if changed.is_err() || self.shutdown_signalled() {
                    Err(ReadRequestError::Eof)
                } else {
                    Err(ReadRequestError::IdleTimeout)
                }
            }
            res = tokio::time::timeout(
                remaining,
                self.stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n"),
            ) => {
                match res {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(_)) => Err(ReadRequestError::Io),
                    Err(_) => Err(ReadRequestError::RequestTimeout),
                }
            }
        }
    }

    async fn read_line_crlf(
        &mut self,
        deadline: Instant,
        max_len: usize,
    ) -> Result<Vec<u8>, ReadRequestError> {
        loop {
            if let Some(idx) = find_crlf(self.buffered()) {
                if idx > max_len {
                    return Err(ReadRequestError::BadRequest(
                        "HTTP chunk line exceeds maximum length".into(),
                    ));
                }
                let line = self.buffered()[..idx].to_vec();
                self.consume(idx + 2);
                return Ok(line);
            }
            if self.buffered().len() > max_len + 2 {
                return Err(ReadRequestError::BadRequest(
                    "HTTP chunk line exceeds maximum length".into(),
                ));
            }
            let n = self.read_more_within(deadline, 512).await?;
            if n == 0 {
                return Err(ReadRequestError::BadRequest(
                    "unexpected EOF reading chunked request".into(),
                ));
            }
        }
    }

    async fn read_exact_into(
        &mut self,
        deadline: Instant,
        out: &mut Vec<u8>,
        mut remaining: usize,
    ) -> Result<(), ReadRequestError> {
        while remaining > 0 {
            if !self.buffered().is_empty() {
                let take = remaining.min(self.buffered().len());
                out.extend_from_slice(&self.buffered()[..take]);
                self.consume(take);
                remaining -= take;
                continue;
            }
            let n = self
                .read_more_within(deadline, remaining.min(SOCKET_READ_CHUNK_BYTES))
                .await?;
            if n == 0 {
                return Err(ReadRequestError::BadRequest(
                    "unexpected EOF while reading HTTP request body".into(),
                ));
            }
        }
        Ok(())
    }

    async fn discard_exact(
        &mut self,
        deadline: Instant,
        mut remaining: usize,
    ) -> Result<(), ReadRequestError> {
        while remaining > 0 {
            if !self.buffered().is_empty() {
                let take = remaining.min(self.buffered().len());
                self.consume(take);
                remaining -= take;
                continue;
            }
            let n = self.read_more_within(deadline, remaining.min(256)).await?;
            if n == 0 {
                return Err(ReadRequestError::BadRequest(
                    "unexpected EOF reading chunk delimiter".into(),
                ));
            }
        }
        Ok(())
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

async fn read_http_request(
    conn: &mut ConnReader,
    state: &ServerState,
) -> Result<(HttpRequest, Instant), ReadRequestError> {
    let config = &state.config;
    // Wait for first byte of request (respecting keep-alive idle timeout and shutdown).
    if conn.buffered().is_empty() {
        conn.read_more_idle(config.keep_alive_timeout).await?;
    }

    // Request timer starts once request bytes begin arriving.
    let deadline = Instant::now() + config.request_timeout;

    // 1. Read header block strictly bounded by `max_header_bytes`.
    let header_end = loop {
        if let Some(pos) = find_header_end(conn.buffered()) {
            if pos + 4 > config.max_header_bytes {
                return Err(ReadRequestError::HeadersTooLarge);
            }
            break pos;
        }
        if conn.buffered().len() >= config.max_header_bytes {
            return Err(ReadRequestError::HeadersTooLarge);
        }
        let max_more = (config.max_header_bytes - conn.buffered().len()).min(4096);
        let n = conn.read_more_within(deadline, max_more).await?;
        if n == 0 {
            return Err(ReadRequestError::Eof);
        }
    };

    let header_bytes = conn.buffered()[..header_end].to_vec();
    conn.consume(header_end + 4);

    let header_str = std::str::from_utf8(&header_bytes)
        .map_err(|_| ReadRequestError::BadRequest("non-UTF-8 HTTP request headers".into()))?;
    let mut lines = header_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| ReadRequestError::BadRequest("empty HTTP request line".into()))?;
    let mut parts = request_line.split_ascii_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| ReadRequestError::BadRequest("missing HTTP method".into()))?;
    let target = parts
        .next()
        .ok_or_else(|| ReadRequestError::BadRequest("missing HTTP request target".into()))?;
    let version = parts
        .next()
        .ok_or_else(|| ReadRequestError::BadRequest("missing HTTP version".into()))?;
    if parts.next().is_some() {
        return Err(ReadRequestError::BadRequest(
            "malformed HTTP request line".into(),
        ));
    }
    let is_http_11 = match version {
        "HTTP/1.1" => true,
        "HTTP/1.0" => false,
        other => {
            return Err(ReadRequestError::BadRequest(format!(
                "unsupported HTTP version '{other}'"
            )));
        }
    };

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut connection_close = false;
    let mut connection_keep_alive = false;
    let mut expect_continue = false;
    let mut authorization: Option<String> = None;
    let mut header_count = 0usize;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        header_count += 1;
        if header_count > MAX_HEADER_COUNT {
            return Err(ReadRequestError::HeadersTooLarge);
        }
        let Some((raw_name, raw_val)) = line.split_once(':') else {
            return Err(ReadRequestError::BadRequest(
                "malformed HTTP header line".into(),
            ));
        };
        let name = raw_name.trim();
        let val = raw_val.trim();
        if name.is_empty() {
            return Err(ReadRequestError::BadRequest(
                "empty HTTP header name".into(),
            ));
        }
        if name.eq_ignore_ascii_case("content-length") {
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ReadRequestError::BadRequest(format!(
                    "invalid Content-Length header '{val}'"
                )));
            }
            let parsed = val.parse::<usize>().map_err(|_| {
                ReadRequestError::BadRequest(format!("invalid Content-Length header '{val}'"))
            })?;
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Err(ReadRequestError::BadRequest(
                    "conflicting duplicate Content-Length headers".into(),
                ));
            }
            content_length = Some(parsed);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if val.eq_ignore_ascii_case("chunked") {
                if chunked {
                    return Err(ReadRequestError::BadRequest(
                        "duplicate Transfer-Encoding header".into(),
                    ));
                }
                chunked = true;
            } else {
                return Err(ReadRequestError::BadRequest(format!(
                    "unsupported Transfer-Encoding '{val}'"
                )));
            }
        } else if name.eq_ignore_ascii_case("connection") {
            for tok in val.split(',').map(|s| s.trim()) {
                if tok.eq_ignore_ascii_case("close") {
                    connection_close = true;
                } else if tok.eq_ignore_ascii_case("keep-alive") {
                    connection_keep_alive = true;
                }
            }
        } else if name.eq_ignore_ascii_case("expect") && val.eq_ignore_ascii_case("100-continue") {
            expect_continue = true;
        } else if name.eq_ignore_ascii_case("authorization") {
            if authorization.is_some() {
                return Err(ReadRequestError::BadRequest(
                    "duplicate Authorization headers".into(),
                ));
            }
            authorization = Some(val.to_owned());
        }
    }

    // RFC 9112 §6.3 smuggling guard: reject simultaneous Transfer-Encoding and Content-Length.
    if chunked && content_length.is_some() {
        return Err(ReadRequestError::BadRequest(
            "both Transfer-Encoding and Content-Length specified".into(),
        ));
    }

    // Strict pre-allocation DoS guard: reject oversized Content-Length BEFORE allocating.
    if let Some(cl) = content_length
        && cl > config.max_body_bytes
    {
        return Err(ReadRequestError::PayloadTooLarge {
            max_bytes: config.max_body_bytes,
        });
    }

    if expect_continue {
        conn.write_continue(deadline).await?;
    }

    // 2. Read bounded request body.
    let body = if chunked {
        let mut out = Vec::new();
        loop {
            let line = conn.read_line_crlf(deadline, MAX_CHUNK_LINE_BYTES).await?;
            let line_str = std::str::from_utf8(&line)
                .map_err(|_| ReadRequestError::BadRequest("non-UTF-8 chunk size".into()))?;
            let hex_len = line_str.split(';').next().unwrap_or("").trim();
            if hex_len.is_empty() || !hex_len.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(ReadRequestError::BadRequest(format!(
                    "invalid chunk size '{hex_len}'"
                )));
            }
            let chunk_len = usize::from_str_radix(hex_len, 16).map_err(|_| {
                ReadRequestError::BadRequest(format!("invalid chunk size '{hex_len}'"))
            })?;
            if chunk_len == 0 {
                // Consume optional trailer headers up to empty line.
                let mut trailer_bytes = 0usize;
                loop {
                    let tr = conn.read_line_crlf(deadline, MAX_CHUNK_LINE_BYTES).await?;
                    if tr.is_empty() {
                        break;
                    }
                    trailer_bytes = trailer_bytes.saturating_add(tr.len() + 2);
                    if trailer_bytes > config.max_header_bytes {
                        return Err(ReadRequestError::HeadersTooLarge);
                    }
                }
                break;
            }
            if out
                .len()
                .checked_add(chunk_len)
                .is_none_or(|total| total > config.max_body_bytes)
            {
                return Err(ReadRequestError::PayloadTooLarge {
                    max_bytes: config.max_body_bytes,
                });
            }
            conn.read_exact_into(deadline, &mut out, chunk_len).await?;
            // Consume trailing `\r\n` after chunk payload.
            let mut crlf = Vec::with_capacity(2);
            conn.read_exact_into(deadline, &mut crlf, 2).await?;
            if crlf != b"\r\n" {
                return Err(ReadRequestError::BadRequest(
                    "missing CRLF after chunk payload".into(),
                ));
            }
        }
        out
    } else if let Some(cl) = content_length {
        // Cap initial capacity at 64 KiB so a lying Content-Length header cannot pre-allocate 1 MiB.
        let mut out = Vec::with_capacity(cl.min(64 * 1024));
        conn.read_exact_into(deadline, &mut out, cl).await?;
        out
    } else {
        let _ = conn.discard_exact(deadline, 0).await;
        Vec::new()
    };

    let keep_alive = if connection_close {
        false
    } else if is_http_11 {
        true
    } else {
        connection_keep_alive
    };

    let (path, query) = target
        .split_once('?')
        .map_or((target, None), |(p, q)| (p, Some(q)));
    let light_stream = if path == crate::light_stream::PATH && method != "OPTIONS" {
        crate::light_stream::require_supported(state.service.as_ref())
            .map_err(ReadRequestError::Upgrade)?;
        if method != "GET" || !is_http_11 || !body.is_empty() {
            return Err(ReadRequestError::BadRequest(
                "expected WebSocket HTTP/1.1 GET".into(),
            ));
        }
        Some(
            crate::light_stream::Upgrade::parse(
                header_str,
                query,
                config
                    .light_stream_allowed_origin
                    .as_deref()
                    .or(config.cors_origin.as_deref()),
            )
            .map_err(ReadRequestError::Upgrade)?,
        )
    } else {
        None
    };
    Ok((
        HttpRequest {
            light_stream,
            method: method.to_owned(),
            path: path.to_owned(),
            authorization,
            body,
            keep_alive,
        },
        deadline,
    ))
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    body: &[u8],
    keep_alive: bool,
    cors_origin: Option<&str>,
    no_store: bool,
) -> bool {
    let reason = http_reason_phrase(status);
    let conn_hdr = if keep_alive { "keep-alive" } else { "close" };
    let mut header = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: {conn_hdr}\r\n",
        body.len()
    );
    if no_store {
        header.push_str("Cache-Control: no-store\r\n");
    }
    if let Some(origin) = cors_origin {
        header.push_str(&format!(
            "Access-Control-Allow-Origin: {origin}\r\n\
             Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n\
             Access-Control-Allow-Headers: Content-Type, Accept, Authorization\r\n"
        ));
    }
    header.push_str("\r\n");

    let write_timeout = Duration::from_secs(5);
    let res = tokio::time::timeout(write_timeout, async {
        stream.write_all(header.as_bytes()).await?;
        if !body.is_empty() {
            stream.write_all(body).await?;
        }
        stream.flush().await
    })
    .await;
    let ok = matches!(res, Ok(Ok(())));
    if !keep_alive {
        // RFC 9112 §9.6 graceful TCP write half-close + brief zero-heap-allocation drain
        // so clients pushing oversized bodies (e.g. multi-MiB 413) reliably receive the
        // full HTTP response before socket teardown without TCP RST on Windows loopback.
        let _ = stream.shutdown().await;
        let drain_deadline = Instant::now() + Duration::from_millis(150);
        let mut discard = [0u8; 16 * 1024];
        let mut drained = 0usize;
        while drained < 16 * 1024 * 1024 {
            let rem = drain_deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            match tokio::time::timeout(rem, stream.read(&mut discard)).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(n)) => drained += n,
            }
        }
    }
    ok
}

const fn http_reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
        431 => "Request Header Fields Too Large",
        500 => "Internal Service Error",
        503 => "Service Unavailable",
        _ => "Unknown",
    }
}

async fn handle_connection(
    stream: TcpStream,
    peer_addr: SocketAddr,
    state: SharedServerState,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut conn = ConnReader::new(stream, shutdown_rx.clone());
    let cors = state.config.cors_origin.clone();

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        let (req, deadline) = match read_http_request(&mut conn, &state).await {
            Ok(pair) => pair,
            Err(ReadRequestError::Eof | ReadRequestError::IdleTimeout | ReadRequestError::Io) => {
                break;
            }
            Err(ReadRequestError::HeadersTooLarge) => {
                let (status, err) = SpringRpcError::InvalidHttpRequest {
                    http_code: 431,
                    detail: format!(
                        "HTTP request headers exceeded limit of {} bytes",
                        state.config.max_header_bytes
                    ),
                }
                .to_spring_response("http_parse");
                let bytes = encode_json_bytes(&err);
                let _ = write_http_response(
                    &mut conn.stream,
                    status,
                    &bytes,
                    false,
                    cors.as_deref(),
                    false,
                )
                .await;
                break;
            }
            Err(ReadRequestError::PayloadTooLarge { max_bytes }) => {
                let (status, err) = SpringRpcError::InvalidHttpRequest {
                    http_code: 413,
                    detail: format!("HTTP request body exceeded hard limit of {max_bytes} bytes"),
                }
                .to_spring_response("http_parse");
                let bytes = encode_json_bytes(&err);
                let _ = write_http_response(
                    &mut conn.stream,
                    status,
                    &bytes,
                    false,
                    cors.as_deref(),
                    false,
                )
                .await;
                break;
            }
            Err(ReadRequestError::RequestTimeout) => {
                let (status, err) = SpringRpcError::DeadlineException(format!(
                    "HTTP request exceeded timeout of {:?}",
                    state.config.request_timeout
                ))
                .to_spring_response("http_parse");
                let bytes = encode_json_bytes(&err);
                let _ = write_http_response(
                    &mut conn.stream,
                    status,
                    &bytes,
                    false,
                    cors.as_deref(),
                    false,
                )
                .await;
                break;
            }
            Err(ReadRequestError::Upgrade(e)) => {
                let (status, err) = e.to_spring_rpc_error().to_spring_response("light_stream");
                let bytes = encode_json_bytes(&err);
                let _ = write_http_response(
                    &mut conn.stream,
                    status,
                    &bytes,
                    false,
                    cors.as_deref(),
                    false,
                )
                .await;
                break;
            }
            Err(ReadRequestError::BadRequest(msg)) => {
                let (status, err) = SpringRpcError::InvalidHttpRequest {
                    http_code: 400,
                    detail: msg,
                }
                .to_spring_response("http_parse");
                let bytes = encode_json_bytes(&err);
                let _ = write_http_response(
                    &mut conn.stream,
                    status,
                    &bytes,
                    false,
                    cors.as_deref(),
                    false,
                )
                .await;
                break;
            }
        };

        let discovery = req.path.trim_end_matches('/') == LIGHT_STREAM_INFO_PATH;
        let cors = if discovery {
            state
                .config
                .light_stream_allowed_origin
                .as_ref()
                .or(cors.as_ref())
        } else {
            cors.as_ref()
        }
        .cloned();
        if let Some(upgrade) = req.light_stream {
            let Ok(_slot) = state.stream_slots.try_acquire() else {
                let _ = write_http_response(
                    &mut conn.stream,
                    503,
                    b"{}",
                    false,
                    cors.as_deref(),
                    false,
                )
                .await;
                break;
            };
            let buffered = conn.buffered().to_vec();
            crate::light_stream::serve_websocket(
                conn.stream,
                buffered,
                upgrade,
                Arc::clone(&state.service),
                shutdown_rx,
            )
            .await;
            return;
        }

        // Handle CORS OPTIONS preflight directly on the async reactor.
        if req.method.eq_ignore_ascii_case("OPTIONS") {
            let ok = write_http_response(
                &mut conn.stream,
                204,
                &[],
                req.keep_alive,
                cors.as_deref(),
                false,
            )
            .await;
            if !ok || !req.keep_alive {
                break;
            }
            continue;
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            let (status, err) = SpringRpcError::DeadlineException(format!(
                "HTTP request {} exceeded {:?}",
                req.path, state.config.request_timeout
            ))
            .to_spring_response(&req.path);
            let bytes = encode_json_bytes(&err);
            let _ = write_http_response(
                &mut conn.stream,
                status,
                &bytes,
                false,
                cors.as_deref(),
                false,
            )
            .await;
            break;
        }

        // Enforce bounded concurrency via semaphore within remaining request deadline.
        // Shutdown also ends the wait so a saturated pool cannot pin the connection.
        let permit = {
            let acquire =
                tokio::time::timeout(remaining, Arc::clone(&state.semaphore).acquire_owned());
            tokio::pin!(acquire);
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                    acquire.await
                }
                result = &mut acquire => result,
            }
        };
        let permit = match permit {
            Ok(Ok(p)) => p,
            Ok(Err(_)) => {
                let (status, err) =
                    SpringRpcError::ServiceUnavailable("HTTP API server is shutting down".into())
                        .to_spring_response(&req.path);
                let bytes = encode_json_bytes(&err);
                let _ = write_http_response(
                    &mut conn.stream,
                    status,
                    &bytes,
                    false,
                    cors.as_deref(),
                    false,
                )
                .await;
                break;
            }
            Err(_) => {
                let (status, err) = SpringRpcError::DeadlineException(format!(
                    "concurrency limit ({}) saturated past {:?}",
                    state.config.max_concurrent_requests, state.config.request_timeout
                ))
                .to_spring_response(&req.path);
                let bytes = encode_json_bytes(&err);
                let _ = write_http_response(
                    &mut conn.stream,
                    status,
                    &bytes,
                    false,
                    cors.as_deref(),
                    false,
                )
                .await;
                break;
            }
        };

        let in_flight_guard = InFlightGuard::acquire(&state.in_flight);

        // Execute ALL JSON decoding, `rs_abieos` ABI work, and service queries off the async
        // reactor inside `spawn_blocking` bounded by remaining request timeout.
        // Move both `permit` and `in_flight_guard` into the blocking task so timed-out
        // requests cannot release their concurrency slot until the worker thread finishes,
        // preventing slow-request timeout floods from bypassing `max_concurrent_requests`.
        let dispatch_state = state.share("blocking worker", Some(peer_addr));
        let method = req.method;
        let path = req.path;
        let authorization = req.authorization;
        let body = req.body;
        let keep_alive = req.keep_alive;
        let path_for_err = path.clone();

        let rem_exec = deadline.saturating_duration_since(Instant::now());
        // Set once the request times out, so a worker still decoding stops early (PRR-064).
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel);
        let worker_shutdown = shutdown_rx.clone();
        let blocking_fut = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let _in_flight_guard = in_flight_guard;
            // Writer work queued for this request carries its deadline and cancel flag
            // (PRR-012, PRR-045).
            let _request_ctx = enter_request_context(RequestContext {
                deadline,
                cancel: Arc::clone(&worker_cancel),
            });
            dispatch_http_request_with_context(
                &dispatch_state.config,
                dispatch_state.service.as_ref(),
                peer_addr,
                authorization.as_deref(),
                &method,
                &path,
                &body,
                &worker_cancel,
                Some(AsyncRetryContext {
                    peer_ip: peer_addr.ip(),
                    pool: &dispatch_state.retry_waiters,
                    shutdown_rx: &worker_shutdown,
                }),
            )
        });

        let (status, resp_bytes, force_close) = match tokio::time::timeout(rem_exec, blocking_fut)
            .await
        {
            Ok(Ok(DispatchOutcome::Ready { status, body })) => (status, body, false),
            Ok(Ok(DispatchOutcome::PendingRetry {
                path,
                mut pending,
                _retry_guard,
            })) => {
                // Blocking worker, `max_concurrent_requests` permit, and `in_flight_guard`
                // have already been released; `_retry_guard` already holds the global + per-IP
                // retry waiter slots acquired BEFORE speculative execution.
                let sleep = tokio::time::sleep(pending.wait_timeout);
                tokio::pin!(sleep);
                let mut detect_disconnect = true;
                let mut peek_buf = [0u8; 1];
                let outcome = loop {
                    tokio::select! {
                        res = &mut pending.receiver => {
                            pending.disarm_abandon();
                            break match res {
                                Ok(Ok(val)) => Some((202, encode_json_bytes(&val), false)),
                                Ok(Err(api_err)) => {
                                    let (st, spring_err) = api_err.to_spring_response(&path);
                                    Some((st, encode_json_bytes(&spring_err), false))
                                }
                                Err(_) => {
                                    let (st, spring_err) = SpringRpcError::ServiceUnavailable(
                                        "transaction retry waiter closed before completion".into(),
                                    )
                                    .to_spring_response(&path);
                                    Some((st, encode_json_bytes(&spring_err), true))
                                }
                            };
                        }
                        _ = &mut sleep => {
                            // Last-resort HTTP safety ceiling: emit HTTP 408 deadline_exception
                            // (never 3040005 expired_tx_exception, which belongs exclusively to
                            // TrxRetryDb for unseen expired transactions). Dropping `pending`
                            // invokes `on_abandon` to untrack the entry immediately.
                            let (st, spring_err) = SpringRpcError::DeadlineException(
                                "Timed out waiting for transaction retry confirmation".into(),
                            )
                            .to_spring_response(&path);
                            break Some((st, encode_json_bytes(&spring_err), false));
                        }
                        changed = shutdown_rx.changed() => {
                            let _ = changed;
                            let (st, spring_err) = SpringRpcError::ServiceUnavailable(
                                "HTTP API server is shutting down".into(),
                            )
                            .to_spring_response(&path);
                            break Some((st, encode_json_bytes(&spring_err), true));
                        }
                        peek_res = conn.stream.peek(&mut peek_buf), if detect_disconnect => {
                            match peek_res {
                                Ok(0) | Err(_) => {
                                    // Client disconnected mid-wait: drop `pending` (untracking
                                    // the entry) and `_retry_guard` (freeing global + per-IP
                                    // slots), then close the connection cleanly.
                                    break None;
                                }
                                Ok(_) => {
                                    // Pipelined bytes are buffered; disable peek to avoid spinning.
                                    detect_disconnect = false;
                                }
                            }
                        }
                    }
                };
                drop(pending);
                drop(_retry_guard);
                match outcome {
                    Some(triple) => triple,
                    None => break,
                }
            }
            Ok(Err(join_err)) => {
                let (status, err) = SpringRpcError::ChainException(format!(
                    "HTTP worker task panicked: {join_err}"
                ))
                .to_spring_response(&path_for_err);
                (status, encode_json_bytes(&err), true)
            }
            Err(_) => {
                cancel.store(true, Ordering::Relaxed);
                let (status, err) = SpringRpcError::DeadlineException(format!(
                    "request {} exceeded deadline of {:?}",
                    path_for_err, state.config.request_timeout
                ))
                .to_spring_response(&path_for_err);
                (status, encode_json_bytes(&err), true)
            }
        };

        let keep = keep_alive && !force_close;
        let ok = write_http_response(
            &mut conn.stream,
            status,
            &resp_bytes,
            keep,
            cors.as_deref(),
            discovery,
        )
        .await;
        if !ok || !keep {
            break;
        }
    }
}

// ============================================================================
// Route dispatch & Spring endpoint implementations (blocking worker pool)
// ============================================================================

/// Bounded global + per-canonical-IP admission pool for asynchronously held
/// `POST /v1/chain/send_transaction2` (`retry_trx = true`) requests.
struct RetryWaiterPool {
    global: Arc<Semaphore>,
    max_global: usize,
    max_per_ip: usize,
    per_ip: Mutex<HashMap<IpAddr, usize>>,
}

impl RetryWaiterPool {
    fn new(max_global: usize, max_per_ip: usize) -> Arc<Self> {
        Arc::new(Self {
            global: Arc::new(Semaphore::new(max_global)),
            max_global,
            max_per_ip,
            per_ip: Mutex::new(HashMap::new()),
        })
    }

    fn try_acquire(self: &Arc<Self>, peer_ip: IpAddr) -> Result<RetryWaiterGuard, ApiError> {
        let global_permit = Arc::clone(&self.global).try_acquire_owned().map_err(|_| {
            ApiError::Spring(SpringRpcError::TxResourceExhaustion(format!(
                "HTTP retry waiter limit ({}) reached",
                self.max_global
            )))
        })?;
        let ip = if self.max_per_ip > 0 {
            let canonical = peer_ip.to_canonical();
            let mut counts = self
                .per_ip
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let entry = counts.entry(canonical).or_insert(0);
            if *entry >= self.max_per_ip {
                return Err(ApiError::Spring(SpringRpcError::TxResourceExhaustion(
                    format!(
                        "HTTP per-IP retry waiter limit ({}) reached",
                        self.max_per_ip
                    ),
                )));
            }
            *entry += 1;
            Some(canonical)
        } else {
            None
        };
        Ok(RetryWaiterGuard {
            _global_permit: global_permit,
            pool: Arc::clone(self),
            ip,
        })
    }
}

/// RAII guard holding both the global semaphore permit and the per-canonical-IP slot for an
/// active async retry waiter.
struct RetryWaiterGuard {
    _global_permit: tokio::sync::OwnedSemaphorePermit,
    pool: Arc<RetryWaiterPool>,
    ip: Option<IpAddr>,
}

impl Drop for RetryWaiterGuard {
    fn drop(&mut self) {
        if let Some(ip) = self.ip {
            let mut counts = self
                .pool
                .per_ip
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(count) = counts.get_mut(&ip) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    counts.remove(&ip);
                }
            }
        }
    }
}

/// Context passed from the async HTTP connection handler to `handle_send_transaction2` so
/// shutdown and global/per-IP retry waiter limits are checked BEFORE calling
/// [`ChainApiService::push_transaction_with_retry`].
struct AsyncRetryContext<'a> {
    peer_ip: IpAddr,
    pool: &'a Arc<RetryWaiterPool>,
    shutdown_rx: &'a watch::Receiver<bool>,
}

/// Pending asynchronous `POST /v1/chain/send_transaction2` (`retry_trx = true`) completion
/// returned by [`ChainApiService::push_transaction_with_retry`].
pub struct PendingRetryTransaction {
    /// Resolves with `{transaction_id, processed}` once confirmed, or with an [`ApiError`] on
    /// expiration, finality stall, or shutdown.
    pub receiver: tokio::sync::oneshot::Receiver<Result<Value, ApiError>>,
    /// Safety wait ceiling enforced on the async HTTP connection task.
    pub wait_timeout: Duration,
    on_abandon: Option<Box<dyn FnOnce() + Send>>,
}

impl PendingRetryTransaction {
    /// Builds a [`PendingRetryTransaction`] without an abandon callback.
    #[must_use]
    pub fn new(
        receiver: tokio::sync::oneshot::Receiver<Result<Value, ApiError>>,
        wait_timeout: Duration,
    ) -> Self {
        Self {
            receiver,
            wait_timeout,
            on_abandon: None,
        }
    }

    /// Registers a non-blocking callback invoked when this handle is dropped without first
    /// receiving a terminal result from `TrxRetryDb` (client disconnect, HTTP wait timeout,
    /// shutdown, or late-reply abandonment).
    pub fn set_on_abandon(&mut self, on_abandon: impl FnOnce() + Send + 'static) {
        self.on_abandon = Some(Box::new(on_abandon));
    }

    /// Disarms the abandon callback once `receiver` has already yielded a terminal outcome.
    pub fn disarm_abandon(&mut self) {
        self.on_abandon = None;
    }
}

impl Drop for PendingRetryTransaction {
    fn drop(&mut self) {
        // Mark the receiver closed BEFORE running `on_abandon` so `TrxRetryDb::untrack` on
        // the writer thread always observes `waiter.is_closed() == true`.
        self.receiver.close();
        if let Some(cb) = self.on_abandon.take() {
            cb();
        }
    }
}

enum DispatchOutcome {
    Ready {
        status: u16,
        body: Vec<u8>,
    },
    PendingRetry {
        path: String,
        pending: PendingRetryTransaction,
        _retry_guard: RetryWaiterGuard,
    },
}

enum CoreRouteOutcome {
    Ready(u16, Value),
    PendingRetry {
        pending: PendingRetryTransaction,
        guard: RetryWaiterGuard,
    },
}

#[cfg(test)]
fn dispatch_http_request(
    config: &HttpApiConfig,
    service: &dyn ChainApiService,
    method: &str,
    path: &str,
    body: &[u8],
) -> (u16, Vec<u8>) {
    dispatch_http_request_with_cancel(config, service, method, path, body, &AtomicBool::new(false))
}

#[cfg(test)]
fn dispatch_http_request_with_cancel(
    config: &HttpApiConfig,
    service: &dyn ChainApiService,
    method: &str,
    path: &str,
    body: &[u8],
    cancel: &AtomicBool,
) -> (u16, Vec<u8>) {
    match dispatch_http_request_with_context(
        config,
        service,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        None,
        method,
        path,
        body,
        cancel,
        None,
    ) {
        DispatchOutcome::Ready { status, body } => (status, body),
        DispatchOutcome::PendingRetry { path, .. } => {
            panic!("unexpected PendingRetry outcome for synchronous test dispatch on {path}")
        }
    }
}

#[cfg(test)]
fn dispatch_http_request_with_peer(
    config: &HttpApiConfig,
    service: &dyn ChainApiService,
    peer_addr: SocketAddr,
    authorization: Option<&str>,
    method: &str,
    path: &str,
    body: &[u8],
) -> (u16, Vec<u8>) {
    match dispatch_http_request_with_context(
        config,
        service,
        peer_addr,
        authorization,
        method,
        path,
        body,
        &AtomicBool::new(false),
        None,
    ) {
        DispatchOutcome::Ready { status, body } => (status, body),
        DispatchOutcome::PendingRetry { path, .. } => {
            panic!("unexpected PendingRetry outcome for synchronous test dispatch on {path}")
        }
    }
}

/// Returns `true` for privileged control-plane routes gated behind loopback / Bearer auth.
#[inline]
fn is_producer_or_ha_route(normalized_path: &str) -> bool {
    normalized_path.starts_with("/v1/producer/") || normalized_path.starts_with("/v1/ha/")
}

/// Constant-time comparison of two secret tokens via SHA-256 digest XOR fold so neither
/// token contents nor token length leak through timing side channels.
fn constant_time_token_eq(provided: &str, expected: &str) -> bool {
    let a = sha256(provided.as_bytes());
    let b = sha256(expected.as_bytes());
    let mut diff = 0u8;
    for (&x, &y) in a.as_bytes().iter().zip(b.as_bytes().iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Enforces socket-level loopback isolation (NEVER trusting `X-Forwarded-For`) and optional
/// constant-time `Authorization: Bearer <token>` authentication on all `/v1/producer/*` and
/// `/v1/ha/*` routes.
fn enforce_producer_api_access(
    config: &HttpApiConfig,
    peer_addr: SocketAddr,
    authorization: Option<&str>,
    route: &str,
) -> Result<(), ApiError> {
    if !peer_addr.ip().to_canonical().is_loopback() && !config.allow_remote_producer_api {
        return Err(ApiError::Forbidden(format!(
            "{route} is restricted to loopback peers (set allow_remote_producer_api = true to override)"
        )));
    }
    if let Some(expected) = config.producer_api_token.as_deref() {
        let Some(raw_auth) = authorization else {
            return Err(ApiError::Unauthorized(format!(
                "{route} requires Authorization: Bearer token"
            )));
        };
        let Some((scheme, token)) = raw_auth.split_once(' ') else {
            return Err(ApiError::Unauthorized(format!(
                "{route} requires Authorization: Bearer token"
            )));
        };
        let token = token.trim();
        if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() {
            return Err(ApiError::Unauthorized(format!(
                "{route} requires Authorization: Bearer token"
            )));
        }
        if !constant_time_token_eq(token, expected) {
            return Err(ApiError::Forbidden(format!(
                "{route} rejected invalid Bearer token"
            )));
        }
    }
    Ok(())
}

/// Routes one request. `cancel` is set by the connection task once the request has timed out.
#[allow(clippy::too_many_arguments)]
fn dispatch_http_request_with_context(
    config: &HttpApiConfig,
    service: &dyn ChainApiService,
    peer_addr: SocketAddr,
    authorization: Option<&str>,
    method: &str,
    path: &str,
    body: &[u8],
    cancel: &AtomicBool,
    async_retry: Option<AsyncRetryContext<'_>>,
) -> DispatchOutcome {
    let normalized = path.trim_end_matches('/');
    let method_tag = if normalized.is_empty() {
        "/"
    } else {
        normalized
    };
    let is_get = method.eq_ignore_ascii_case("GET");
    let is_post = method.eq_ignore_ascii_case("POST");

    if !is_get && !is_post {
        let (status, err) = SpringRpcError::InvalidHttpRequest {
            http_code: 405,
            detail: format!("HTTP method '{method}' is not supported for '{method_tag}'"),
        }
        .to_spring_response(method_tag);
        return DispatchOutcome::Ready {
            status,
            body: encode_json_bytes(&err),
        };
    }

    if is_producer_or_ha_route(normalized)
        && let Err(err) = enforce_producer_api_access(config, peer_addr, authorization, normalized)
    {
        let (status, spring_err) = err.to_spring_response(method_tag);
        return DispatchOutcome::Ready {
            status,
            body: encode_json_bytes(&spring_err),
        };
    }

    // Core access checks above (verb validation, producer/HA loopback and Bearer checks) and
    // the connection-level limits run before the immutable route registry is consulted.
    let routes = &*config.route_registry;
    let _error_rules = routes.enter_error_scope();
    let ctx = CoreDispatch {
        config,
        service,
        is_post,
        method,
        method_tag,
        path,
        body,
        cancel,
    };
    let result: Result<CoreRouteOutcome, ApiError> = match routes.lookup(normalized) {
        Some(RouteTarget::Core(spec)) => dispatch_core_chain_route_outcome(spec, &ctx, async_retry),
        Some(RouteTarget::Module(entry)) => {
            let (status, body) = match crate::http_routes::run_module_route(entry, &ctx) {
                Ok((status, val)) => encode_bounded_module_response(
                    status,
                    &val,
                    config.max_module_response_bytes,
                    method_tag,
                ),
                Err(err) => {
                    let (status, spring_err) = err.to_spring_response(method_tag);
                    let (status, spring_err) =
                        sanitize_module_error_response(status, spring_err, method_tag);
                    (status, encode_json_bytes(&spring_err))
                }
            };
            return DispatchOutcome::Ready { status, body };
        }
        None => match normalized {
            "/v1/producer/create_snapshot" => {
                if !config.enable_admin_snapshot_api {
                    Err(ApiError::Forbidden(
                        "/v1/producer/create_snapshot is disabled (enable_admin_snapshot_api = false)"
                            .into(),
                    ))
                } else if !is_post {
                    let (status, body) = method_not_allowed(method, normalized);
                    return DispatchOutcome::Ready { status, body };
                } else {
                    handle_create_snapshot(service).map(|(s, v)| CoreRouteOutcome::Ready(s, v))
                }
            }
            "/v1/producer/pause" => {
                if !config.enable_producer_api {
                    Err(ApiError::Forbidden(
                        "/v1/producer/pause is disabled (enable_producer_api = false)".into(),
                    ))
                } else if !is_post {
                    let (status, body) = method_not_allowed(method, normalized);
                    return DispatchOutcome::Ready { status, body };
                } else {
                    service
                        .producer_pause()
                        .map(|()| CoreRouteOutcome::Ready(201, json!({ "result": "ok" })))
                }
            }
            "/v1/producer/resume" => {
                if !config.enable_producer_api {
                    Err(ApiError::Forbidden(
                        "/v1/producer/resume is disabled (enable_producer_api = false)".into(),
                    ))
                } else if !is_post {
                    let (status, body) = method_not_allowed(method, normalized);
                    return DispatchOutcome::Ready { status, body };
                } else {
                    service
                        .producer_resume()
                        .map(|()| CoreRouteOutcome::Ready(201, json!({ "result": "ok" })))
                }
            }
            "/v1/producer/paused" => {
                if !config.enable_producer_api {
                    Err(ApiError::Forbidden(
                        "/v1/producer/paused is disabled (enable_producer_api = false)".into(),
                    ))
                } else {
                    service
                        .producer_paused()
                        .map(|paused| CoreRouteOutcome::Ready(200, Value::Bool(paused)))
                }
            }
            "/v1/producer/get_runtime_options" => {
                if !config.enable_producer_api {
                    Err(ApiError::Forbidden(
                        "/v1/producer/get_runtime_options is disabled (enable_producer_api = false)"
                            .into(),
                    ))
                } else {
                    service.producer_get_runtime_options().and_then(|opts| {
                        serde_json::to_value(opts)
                            .map(|v| CoreRouteOutcome::Ready(200, v))
                            .map_err(|e| ApiError::Internal(e.to_string()))
                    })
                }
            }
            "/v1/producer/update_runtime_options" => {
                if !config.enable_producer_api {
                    Err(ApiError::Forbidden(
                        "/v1/producer/update_runtime_options is disabled (enable_producer_api = false)"
                            .into(),
                    ))
                } else if !is_post {
                    let (status, body) = method_not_allowed(method, normalized);
                    return DispatchOutcome::Ready { status, body };
                } else {
                    handle_update_runtime_options(service, body)
                        .map(|(s, v)| CoreRouteOutcome::Ready(s, v))
                }
            }
            "/v1/producer/schedule_protocol_feature_activations" => {
                if !config.enable_producer_api {
                    Err(ApiError::Forbidden(
                        "/v1/producer/schedule_protocol_feature_activations is disabled (enable_producer_api = false)"
                            .into(),
                    ))
                } else if !is_post {
                    let (status, body) = method_not_allowed(method, normalized);
                    return DispatchOutcome::Ready { status, body };
                } else {
                    handle_schedule_protocol_feature_activations(service, body)
                        .map(|(s, v)| CoreRouteOutcome::Ready(s, v))
                }
            }
            "/v1/producer/pause_finalizer" => {
                if !config.enable_producer_api {
                    Err(ApiError::Forbidden(
                        "/v1/producer/pause_finalizer is disabled (enable_producer_api = false)"
                            .into(),
                    ))
                } else if !is_post {
                    let (status, body) = method_not_allowed(method, normalized);
                    return DispatchOutcome::Ready { status, body };
                } else {
                    service.producer_pause_finalizer().map(|()| {
                        CoreRouteOutcome::Ready(
                            201,
                            json!({ "result": "ok", "finalizer_paused": true }),
                        )
                    })
                }
            }
            "/v1/producer/resume_finalizer" => {
                if !config.enable_producer_api {
                    Err(ApiError::Forbidden(
                        "/v1/producer/resume_finalizer is disabled (enable_producer_api = false)"
                            .into(),
                    ))
                } else if !is_post {
                    let (status, body) = method_not_allowed(method, normalized);
                    return DispatchOutcome::Ready { status, body };
                } else {
                    service.producer_resume_finalizer().map(|()| {
                        CoreRouteOutcome::Ready(
                            201,
                            json!({ "result": "ok", "finalizer_paused": false }),
                        )
                    })
                }
            }
            "/v1/producer/drain" => {
                if !config.enable_producer_api {
                    Err(ApiError::Forbidden(
                        "/v1/producer/drain is disabled (enable_producer_api = false)".into(),
                    ))
                } else if !is_post {
                    let (status, body) = method_not_allowed(method, normalized);
                    return DispatchOutcome::Ready { status, body };
                } else {
                    handle_producer_drain(service, body).map(|(s, v)| CoreRouteOutcome::Ready(s, v))
                }
            }
            "/v1/producer/drain_status" => {
                if !config.enable_producer_api {
                    Err(ApiError::Forbidden(
                        "/v1/producer/drain_status is disabled (enable_producer_api = false)"
                            .into(),
                    ))
                } else {
                    service.producer_drain_status().and_then(|st| {
                        serde_json::to_value(st)
                            .map(|v| CoreRouteOutcome::Ready(200, v))
                            .map_err(|e| ApiError::Internal(e.to_string()))
                    })
                }
            }
            "/v1/producer/get_whitelist_blacklist" => {
                if !config.enable_producer_api {
                    Err(ApiError::Forbidden(
                        "/v1/producer/get_whitelist_blacklist is disabled (enable_producer_api = false)"
                            .into(),
                    ))
                } else {
                    handle_get_whitelist_blacklist(service)
                        .map(|(s, v)| CoreRouteOutcome::Ready(s, v))
                }
            }
            "/v1/producer/set_whitelist_blacklist" => {
                if !config.enable_producer_api {
                    Err(ApiError::Forbidden(
                        "/v1/producer/set_whitelist_blacklist is disabled (enable_producer_api = false)"
                            .into(),
                    ))
                } else if !is_post {
                    let (status, body) = method_not_allowed(method, normalized);
                    return DispatchOutcome::Ready { status, body };
                } else {
                    handle_set_whitelist_blacklist(service, body)
                        .map(|(s, v)| CoreRouteOutcome::Ready(s, v))
                }
            }
            "/v1/producer/get_greylist" => {
                if !config.enable_producer_api {
                    Err(ApiError::Forbidden(
                        "/v1/producer/get_greylist is disabled (enable_producer_api = false)"
                            .into(),
                    ))
                } else {
                    handle_get_greylist(service).map(|(s, v)| CoreRouteOutcome::Ready(s, v))
                }
            }
            "/v1/producer/add_greylist_accounts" => {
                if !config.enable_producer_api {
                    Err(ApiError::Forbidden(
                        "/v1/producer/add_greylist_accounts is disabled (enable_producer_api = false)"
                            .into(),
                    ))
                } else if !is_post {
                    let (status, body) = method_not_allowed(method, normalized);
                    return DispatchOutcome::Ready { status, body };
                } else {
                    handle_add_greylist_accounts(service, body)
                        .map(|(s, v)| CoreRouteOutcome::Ready(s, v))
                }
            }
            "/v1/producer/remove_greylist_accounts" => {
                if !config.enable_producer_api {
                    Err(ApiError::Forbidden(
                        "/v1/producer/remove_greylist_accounts is disabled (enable_producer_api = false)"
                            .into(),
                    ))
                } else if !is_post {
                    let (status, body) = method_not_allowed(method, normalized);
                    return DispatchOutcome::Ready { status, body };
                } else {
                    handle_remove_greylist_accounts(service, body)
                        .map(|(s, v)| CoreRouteOutcome::Ready(s, v))
                }
            }
            "/v1/producer/get_subjective_billing" => {
                if !config.enable_producer_api {
                    Err(ApiError::Forbidden(
                        "/v1/producer/get_subjective_billing is disabled (enable_producer_api = false)"
                            .into(),
                    ))
                } else {
                    handle_get_subjective_billing(service, body)
                        .map(|(s, v)| CoreRouteOutcome::Ready(s, v))
                }
            }
            "/v1/producer/set_subjective_billing" => {
                if !config.enable_producer_api {
                    Err(ApiError::Forbidden(
                        "/v1/producer/set_subjective_billing is disabled (enable_producer_api = false)"
                            .into(),
                    ))
                } else if !is_post {
                    let (status, body) = method_not_allowed(method, normalized);
                    return DispatchOutcome::Ready { status, body };
                } else {
                    handle_set_subjective_billing(service, body)
                        .map(|(s, v)| CoreRouteOutcome::Ready(s, v))
                }
            }
            "/v1/ha/status" => {
                if !config.enable_producer_api {
                    Err(ApiError::Forbidden(
                        "/v1/ha/status is disabled (enable_producer_api = false)".into(),
                    ))
                } else {
                    service.ha_status().and_then(|st| {
                        serde_json::to_value(st)
                            .map(|v| CoreRouteOutcome::Ready(200, v))
                            .map_err(|e| ApiError::Internal(e.to_string()))
                    })
                }
            }
            "/v1/ha/handoff" => {
                if !config.enable_producer_api {
                    Err(ApiError::Forbidden(
                        "/v1/ha/handoff is disabled (enable_producer_api = false)".into(),
                    ))
                } else if !is_post {
                    let (status, body) = method_not_allowed(method, normalized);
                    return DispatchOutcome::Ready { status, body };
                } else {
                    serde_json::from_slice::<HaHandoffRequest>(body)
                        .map_err(|e| {
                            ApiError::BadRequest(format!("invalid ha handoff request: {e}"))
                        })
                        .and_then(|req| service.ha_handoff(&req))
                        .and_then(|resp| {
                            serde_json::to_value(resp)
                                .map(|v| CoreRouteOutcome::Ready(200, v))
                                .map_err(|e| ApiError::Internal(e.to_string()))
                        })
                }
            }
            _ => Err(ApiError::NotFound(format!("unknown API route '{path}'"))),
        },
    };

    match result {
        Ok(CoreRouteOutcome::Ready(status, val)) => DispatchOutcome::Ready {
            status,
            body: encode_json_bytes(&val),
        },
        Ok(CoreRouteOutcome::PendingRetry { pending, guard }) => DispatchOutcome::PendingRetry {
            path: method_tag.to_owned(),
            pending,
            _retry_guard: guard,
        },
        Err(err) => {
            let (status, spring_err) = err.to_spring_response(method_tag);
            DispatchOutcome::Ready {
                status,
                body: encode_json_bytes(&spring_err),
            }
        }
    }
}

/// Synchronous core chain route dispatch used by module route delegation (`http_routes.rs`).
pub(crate) fn dispatch_core_chain_route(
    spec: &CoreChainRouteSpec,
    ctx: &CoreDispatch<'_>,
) -> Result<(u16, Value), ApiError> {
    match dispatch_core_chain_route_outcome(spec, ctx, None)? {
        CoreRouteOutcome::Ready(status, val) => Ok((status, val)),
        CoreRouteOutcome::PendingRetry { .. } => {
            Err(ApiError::Spring(SpringRpcError::UnsupportedFeature(
                "retry_trx is not supported via delegated module routes".into(),
            )))
        }
    }
}

/// Runs one core chain route, returning either a synchronous JSON response or a non-blocking
/// [`PendingRetryTransaction`] hold for `send_transaction2` (`retry_trx = true`).
fn dispatch_core_chain_route_outcome(
    spec: &CoreChainRouteSpec,
    ctx: &CoreDispatch<'_>,
    async_retry: Option<AsyncRetryContext<'_>>,
) -> Result<CoreRouteOutcome, ApiError> {
    let CoreDispatch {
        config,
        service,
        is_post,
        method,
        method_tag,
        path,
        body,
        cancel,
    } = *ctx;
    let gated_off = match spec.gate {
        CoreRouteGate::Always => false,
        CoreRouteGate::LightStream => !service.supports_light_stream(),
        CoreRouteGate::AccountQueries => !config.enable_account_queries,
    };
    if gated_off {
        return Err(ApiError::NotFound(format!("unknown API route '{path}'")));
    }
    if !spec.methods.allows(is_post) {
        require_post(is_post, method, method_tag)?;
    }
    if spec.route == CoreChainRoute::SendTransaction2 {
        return handle_send_transaction2(config, service, body, cancel, async_retry);
    }
    let ready = match spec.route {
        CoreChainRoute::GetInfo => handle_get_info(config, service).map(|v| (200, v)),
        CoreChainRoute::NodeGetSupportedApis => Ok((
            200,
            handle_get_supported_apis(
                config,
                service.supports_light_stream(),
                service.supports_light_proofs(),
            ),
        )),
        CoreChainRoute::GetBlock => handle_get_block(config, service, body, false, cancel),
        CoreChainRoute::GetRawBlock => handle_get_block(config, service, body, true, cancel),
        CoreChainRoute::GetBlockHeader => handle_get_block_header(service, body),
        CoreChainRoute::GetBlockInfo => handle_get_block_info(service, body),
        CoreChainRoute::GetBlockHeaderState => handle_get_block_header_state(service, body),
        CoreChainRoute::GetLightStreamInfo => {
            let mut info = json!({
                "websocket_path": crate::light_stream::PATH,
                "webtransport_url": config.light_webtransport_url,
            });
            if let Some(pin) = &config.light_webtransport_certificate_sha256 {
                info["webtransport_certificate_sha256"] = json!(&*pin.borrow());
            }
            Ok((200, info))
        }
        CoreChainRoute::GetLightBootstrap => handle_get_light_bootstrap(service, body),
        CoreChainRoute::GetActionProof => handle_get_action_proof(service, body),
        CoreChainRoute::GetActivatedProtocolFeatures => {
            handle_get_activated_protocol_features(service, body)
        }
        CoreChainRoute::GetAccount => handle_get_account(config, service, body, cancel),
        // Spring registers this route only with `enable-account-queries` (PRR-044); otherwise it
        // is an unknown endpoint (gated above).
        CoreChainRoute::GetAccountsByAuthorizers => {
            handle_get_accounts_by_authorizers(service, body)
        }
        CoreChainRoute::GetAbi => handle_get_abi(service, body),
        CoreChainRoute::GetRawAbi => handle_get_raw_abi(service, body),
        CoreChainRoute::GetCode => handle_get_code(service, body),
        CoreChainRoute::GetCodeHash => handle_get_code_hash(service, body),
        CoreChainRoute::GetConsensusParameters => handle_get_consensus_parameters(service),
        CoreChainRoute::GetTransactionId => {
            handle_get_transaction_id(config, service, body, cancel)
        }
        CoreChainRoute::GetRawCodeAndAbi => handle_get_raw_code_and_abi(service, body),
        CoreChainRoute::AbiJsonToBin => handle_abi_json_to_bin(config, service, body, cancel),
        CoreChainRoute::AbiBinToJson => handle_abi_bin_to_json(config, service, body, cancel),
        CoreChainRoute::GetTableByScope => handle_get_table_by_scope(config, service, body),
        CoreChainRoute::GetTableRows => handle_get_table_rows(config, service, body, cancel),
        CoreChainRoute::GetCurrencyBalance => handle_get_currency_balance(service, body),
        CoreChainRoute::GetCurrencyStats => handle_get_currency_stats(service, body),
        CoreChainRoute::GetFinalizerInfo => handle_get_finalizer_info(service),
        CoreChainRoute::GetProducerSchedule => handle_get_producer_schedule(service),
        CoreChainRoute::GetProducers => handle_get_producers(config, service, body, cancel),
        CoreChainRoute::GetRequiredKeys => handle_get_required_keys(config, service, body, cancel),
        CoreChainRoute::PushTransaction | CoreChainRoute::SendTransaction => {
            handle_push_transaction(config, service, body, false, 202, cancel)
        }
        CoreChainRoute::PushTransactions => handle_push_transactions(config, service, body, cancel),
        CoreChainRoute::SendTransaction2 => unreachable!("handled above"),
        // Spring registers it unconditionally and runs it as a `dry_run` transaction
        // (`chain_plugin.cpp:2602`, PRR-012).
        CoreChainRoute::ComputeTransaction => {
            require_params_body(body)?;
            handle_compute_transaction(config, service, body, cancel)
        }
        CoreChainRoute::SendReadOnlyTransaction => {
            require_params_body(body)?;
            handle_push_transaction(config, service, body, true, 200, cancel)
        }
    }?;
    Ok(CoreRouteOutcome::Ready(ready.0, ready.1))
}

fn require_post(is_post: bool, method: &str, route: &str) -> Result<(), ApiError> {
    if is_post {
        Ok(())
    } else {
        Err(ApiError::Spring(SpringRpcError::InvalidHttpRequest {
            http_code: 405,
            detail: format!("endpoint '{route}' requires POST, got '{method}'"),
        }))
    }
}

fn method_not_allowed(method: &str, route: &str) -> (u16, Vec<u8>) {
    let (status, err) = SpringRpcError::InvalidHttpRequest {
        http_code: 405,
        detail: format!("endpoint '{route}' requires POST, got '{method}'"),
    }
    .to_spring_response(route);
    (status, encode_json_bytes(&err))
}

fn encode_json_bytes<T: Serialize>(val: &T) -> Vec<u8> {
    serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec())
}

/// Spring `parse_params` with `http_params_types::params_required` (`is_empty_content`): a
/// body that is empty, only spaces, or `{}` with only spaces/tabs inside is rejected with
/// `invalid_http_request` (400).
fn require_params_body(body: &[u8]) -> Result<(), ApiError> {
    let start = body.iter().position(|&b| b != b' ').unwrap_or(body.len());
    let end = body
        .iter()
        .rposition(|&b| b != b' ')
        .map_or(start, |i| i + 1);
    let trimmed = &body[start..end];
    let empty_object = trimmed.len() > 1
        && trimmed.first() == Some(&b'{')
        && trimmed.last() == Some(&b'}')
        && trimmed[1..trimmed.len() - 1]
            .iter()
            .all(|&b| b == b' ' || b == b'\t');
    if trimmed.is_empty() || empty_object {
        return Err(ApiError::Spring(SpringRpcError::InvalidHttpRequest {
            http_code: 400,
            detail: "A Request body is required".into(),
        }));
    }
    Ok(())
}

fn invalid_http_params() -> ApiError {
    ApiError::Spring(SpringRpcError::InvalidHttpRequest {
        http_code: 400,
        detail: "Unable to parse valid input from POST body".into(),
    })
}

fn require_fc_object_body(body: &[u8]) -> Result<(), ApiError> {
    require_params_body(body)?;
    // Serde also accepts positional arrays for structs; fc reflects objects only.
    if body.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(invalid_http_params());
    }
    Ok(())
}

fn parse_json_object(body: &[u8]) -> Result<Map<String, Value>, ApiError> {
    if body.is_empty() {
        return Ok(Map::new());
    }
    let val: Value = serde_json::from_slice(body).map_err(|e| {
        ApiError::Spring(SpringRpcError::ChainTypeException(format!(
            "malformed JSON request body: {e}"
        )))
    })?;
    val.as_object().cloned().ok_or_else(|| {
        ApiError::Spring(SpringRpcError::ChainTypeException(
            "expected JSON object request body".into(),
        ))
    })
}

/// Spring v1.2.2 `fc::variant::as_bool` (`libfc/src/variant.cpp:439`), for flags
/// that default to false. Numbers use a zero test; strings must be exactly "true" or "false".
fn parse_bool_param(params: &Map<String, Value>, field: &str) -> Result<bool, ApiError> {
    match params.get(field) {
        None | Some(Value::Null) => Some(false),
        Some(Value::Bool(b)) => Some(*b),
        Some(Value::Number(n)) => n.as_f64().map(|v| v != 0.0),
        Some(Value::String(s)) => s.parse::<bool>().ok(),
        _ => None,
    }
    .ok_or_else(|| {
        ApiError::Spring(SpringRpcError::InvalidHttpRequest {
            http_code: 400,
            detail: format!(
                "Unable to parse valid input from POST body: invalid boolean '{field}'"
            ),
        })
    })
}

fn parse_required_name(obj: &Map<String, Value>, field: &str) -> Result<Name, ApiError> {
    let raw = obj.get(field).and_then(Value::as_str).ok_or_else(|| {
        ApiError::Spring(SpringRpcError::ChainTypeException(format!(
            "missing required string field '{field}'"
        )))
    })?;
    Name::from_str(raw).map_err(|e| {
        ApiError::Spring(SpringRpcError::NameTypeException(format!(
            "invalid Antelope name '{raw}' in '{field}': {e}"
        )))
    })
}

fn parse_optional_name(obj: &Map<String, Value>, field: &str) -> Result<Option<Name>, ApiError> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.is_empty() => Ok(None),
        Some(Value::String(s)) => Name::from_str(s).map(Some).map_err(|e| {
            ApiError::Spring(SpringRpcError::NameTypeException(format!(
                "invalid Antelope name '{s}' in '{field}': {e}"
            )))
        }),
        Some(_) => Err(ApiError::Spring(SpringRpcError::ChainTypeException(
            format!("expected string for field '{field}'"),
        ))),
    }
}

#[derive(Deserialize)]
struct JsonStr<'a>(#[serde(borrow)] std::borrow::Cow<'a, str>);

/// Spring v1.2.2 `fc::variant::as_uint64` (variant.cpp:398). Keep the token:
/// fc's legacy JSON reader rejects overflowing integers and treats exponent
/// notation as a string, whereas serde_json::Value turns both into doubles.
fn fc_as_uint64(value: &RawValue) -> Option<u64> {
    match value.get() {
        "null" | "false" => Some(0),
        "true" => Some(1),
        raw if raw.starts_with('"') => {
            // boost::lexical_cast<uint64_t> accepts one sign, checks the
            // unsigned magnitude for overflow, then negates modulo 2^64.
            let JsonStr(text) = serde_json::from_str(raw).ok()?;
            let n = text.parse::<i128>().ok()?;
            (n.unsigned_abs() <= u128::from(u64::MAX)).then_some(n as u64)
        }
        raw if raw.starts_with(['[', '{']) || raw.contains(['e', 'E']) => None,
        raw if raw.contains('.') => {
            // C++ [conv.fpint] is undefined outside this range after truncation.
            const TWO_TO_64: f64 = (1_u128 << 64) as f64;
            let n = raw.parse::<f64>().ok()?.trunc();
            (0.0..TWO_TO_64).contains(&n).then_some(n as u64)
        }
        raw if raw.starts_with('-') => raw.parse::<i64>().ok().map(|n| n as u64),
        raw => raw.parse().ok(),
    }
}

/// Spring v1.2.2 `fc::variant::as_int64` (variant.cpp:377). Positive integer
/// tokens are read as uint64 before casting, but strings must fit int64.
fn fc_as_int64(value: &RawValue) -> Option<i64> {
    match value.get() {
        raw if raw.starts_with('"') => {
            let JsonStr(text) = serde_json::from_str(raw).ok()?;
            text.parse().ok()
        }
        raw if raw.starts_with(['[', '{']) => None,
        raw if raw.contains('.') => {
            if raw.contains(['e', 'E']) {
                return None;
            }
            // As for uint64, reject undefined C++ floating-to-integer casts.
            const TWO_TO_63: f64 = (1_u64 << 63) as f64;
            let n = raw.parse::<f64>().ok()?.trunc();
            (-TWO_TO_63..TWO_TO_63).contains(&n).then_some(n as i64)
        }
        _ => fc_as_uint64(value).map(|n| n as i64),
    }
}

fn parse_block_lookup(val: &Value, field: &str) -> Result<BlockLookup, ApiError> {
    if let Some(n) = val.as_u64() {
        let num = u32::try_from(n).map_err(|_| {
            ApiError::Spring(SpringRpcError::BlockIdTypeException(format!(
                "'{field}' {n} overflows u32"
            )))
        })?;
        return Ok(BlockLookup::Num(num));
    }
    if let Some(s) = val.as_str() {
        let trimmed = s.trim();
        if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            let id = Checksum256::from_str(trimmed).map_err(|e| {
                ApiError::Spring(SpringRpcError::BlockIdTypeException(format!(
                    "invalid hex block id '{trimmed}' in '{field}': {e}"
                )))
            })?;
            return Ok(BlockLookup::Id(id));
        }
        let num = trimmed.parse::<u32>().map_err(|_| {
            ApiError::Spring(SpringRpcError::BlockIdTypeException(format!(
                "invalid block_num_or_id '{trimmed}' in '{field}' (expected u32 or 64-char hex id)"
            )))
        })?;
        return Ok(BlockLookup::Num(num));
    }
    Err(ApiError::Spring(SpringRpcError::BlockIdTypeException(
        format!("'{field}' must be an integer block number or string"),
    )))
}

fn handle_get_info(
    config: &HttpApiConfig,
    service: &dyn ChainApiService,
) -> Result<Value, ApiError> {
    let info = service.get_info()?;
    let mut obj = Map::new();
    obj.insert("server_version".into(), json!(config.server_version));
    obj.insert("chain_id".into(), json!(info.chain_id.to_string()));
    obj.insert("head_block_num".into(), json!(info.head_block_num));
    obj.insert(
        "last_irreversible_block_num".into(),
        json!(info.last_irreversible_block_num),
    );
    obj.insert(
        "last_irreversible_block_id".into(),
        json!(info.last_irreversible_block_id.to_string()),
    );
    obj.insert(
        "head_block_id".into(),
        json!(info.head_block_id.to_string()),
    );
    obj.insert(
        "head_block_time".into(),
        json!(format_time_point_us(info.head_block_time_us)),
    );
    obj.insert(
        "head_block_producer".into(),
        json!(info.head_block_producer.to_string()),
    );
    obj.insert(
        "virtual_block_cpu_limit".into(),
        spring_u64_json(info.virtual_block_cpu_limit),
    );
    obj.insert(
        "virtual_block_net_limit".into(),
        spring_u64_json(info.virtual_block_net_limit),
    );
    obj.insert(
        "block_cpu_limit".into(),
        spring_u64_json(info.block_cpu_limit),
    );
    obj.insert(
        "block_net_limit".into(),
        spring_u64_json(info.block_net_limit),
    );
    obj.insert(
        "server_version_string".into(),
        json!(config.server_version_string),
    );
    obj.insert(
        "fork_db_head_block_num".into(),
        json!(info.fork_db_head_block_num),
    );
    obj.insert(
        "fork_db_head_block_id".into(),
        json!(info.fork_db_head_block_id.to_string()),
    );
    obj.insert(
        "server_full_version_string".into(),
        json!(config.server_full_version_string),
    );
    obj.insert(
        "total_cpu_weight".into(),
        spring_u64_json(info.total_cpu_weight),
    );
    obj.insert(
        "total_net_weight".into(),
        spring_u64_json(info.total_net_weight),
    );
    obj.insert(
        "earliest_available_block_num".into(),
        json!(info.earliest_available_block_num),
    );
    if let Some(lib_time_us) = info.last_irreversible_block_time_us {
        obj.insert(
            "last_irreversible_block_time".into(),
            json!(format_time_point_us(lib_time_us)),
        );
    }
    Ok(Value::Object(obj))
}

fn handle_get_supported_apis(
    config: &HttpApiConfig,
    supports_light_stream: bool,
    supports_light_proofs: bool,
) -> Value {
    // The registry's base listing is kept strictly sorted (unit-tested) for the `binary_search`.
    let mut apis: Vec<&str> = config.route_registry.base_supported_apis().to_vec();
    if !supports_light_stream {
        apis.retain(|&api| api != LIGHT_STREAM_INFO_PATH);
    }
    if !supports_light_proofs {
        apis.retain(|&api| {
            api != "/v1/chain/get_light_bootstrap" && api != "/v1/chain/get_action_proof"
        });
    }
    if config.enable_account_queries {
        const ACCOUNT_QUERIES_API: &str = "/v1/chain/get_accounts_by_authorizers";
        let pos = apis
            .binary_search(&ACCOUNT_QUERIES_API)
            .unwrap_or_else(|pos| pos);
        apis.insert(pos, ACCOUNT_QUERIES_API);
    }
    if config.enable_admin_snapshot_api {
        apis.push("/v1/producer/create_snapshot");
    }
    if config.enable_producer_api {
        apis.extend_from_slice(&[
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
        ]);
    }
    json!({ "apis": apis })
}

fn handle_get_block(
    config: &HttpApiConfig,
    service: &dyn ChainApiService,
    body: &[u8],
    raw: bool,
    cancel: &AtomicBool,
) -> Result<(u16, Value), ApiError> {
    let params = parse_json_object(body)?;
    let val = params
        .get("block_num_or_id")
        .ok_or_else(|| ApiError::BadRequest("missing required field 'block_num_or_id'".into()))?;
    let lookup = parse_block_lookup(val, "block_num_or_id")?;
    let block = service.get_signed_block(lookup)?;
    let timing = service.timing_spec();
    let id = block
        .block_id()
        .map_err(|e| ApiError::Internal(format!("compute block_id failed: {e}")))?;
    let block_num = block.block_num();
    let ref_block_prefix = u32::from_le_bytes([id.0[8], id.0[9], id.0[10], id.0[11]]);

    let mut obj = if raw {
        format_signed_block_header_fields(&block.signed_header, &timing)?
    } else {
        format_decoded_block_header_fields(&block.signed_header, &timing)?
    };
    let mut abi_cache = AbiCache::new(service, config, cancel);
    let mut tx_json = Vec::with_capacity(block.transactions.len());
    for receipt in &block.transactions {
        tx_json.push(format_transaction_receipt(receipt, raw, &mut abi_cache)?);
    }
    obj.insert("transactions".into(), Value::Array(tx_json));
    if raw {
        obj.insert(
            "block_extensions".into(),
            format_extensions_json(&block.block_extensions),
        );
    } else {
        insert_decoded_block_extensions(&mut obj, &block.block_extensions)?;
    }
    obj.insert("id".into(), json!(id.to_string()));
    obj.insert("block_num".into(), json!(block_num));
    obj.insert("ref_block_prefix".into(), json!(ref_block_prefix));
    Ok((200, Value::Object(obj)))
}

fn handle_get_block_header(
    service: &dyn ChainApiService,
    body: &[u8],
) -> Result<(u16, Value), ApiError> {
    let params = parse_json_object(body)?;
    let val = params
        .get("block_num_or_id")
        .or_else(|| params.get("block_num"))
        .ok_or_else(|| ApiError::BadRequest("missing required field 'block_num_or_id'".into()))?;
    let lookup = parse_block_lookup(val, "block_num_or_id")?;
    let include_extensions = parse_bool_param(&params, "include_extensions")?;
    Ok((200, block_header_json(service, lookup, include_extensions)?))
}

pub(crate) fn block_header_json(
    service: &dyn ChainApiService,
    lookup: BlockLookup,
    include_extensions: bool,
) -> Result<Value, ApiError> {
    let block = service.get_signed_block(lookup)?;
    let timing = service.timing_spec();
    let id = block
        .block_id()
        .map_err(|e| ApiError::Internal(format!("compute block_id failed: {e}")))?;
    let block_num = block.block_num();
    let header_obj = Value::Object(format_signed_block_header_fields(
        &block.signed_header,
        &timing,
    )?);
    let mut out = Map::new();
    out.insert("id".into(), json!(id.to_string()));
    out.insert("block_num".into(), json!(block_num));
    out.insert("signed_block_header".into(), header_obj);
    if include_extensions {
        out.insert(
            "block_extensions".into(),
            format_extensions_json(&block.block_extensions),
        );
    }
    Ok(Value::Object(out))
}

fn handle_get_light_bootstrap(
    service: &dyn ChainApiService,
    body: &[u8],
) -> Result<(u16, Value), ApiError> {
    let trimmed = std::str::from_utf8(body)
        .map_err(|_| ApiError::BadRequest("request body must be valid UTF-8".into()))?
        .trim();
    let lookup = if trimmed.is_empty() {
        LightBootstrapLookup::Default
    } else {
        let params = parse_json_object(body)?;
        if let Some(val) = params
            .get("block_num_or_id")
            .or_else(|| params.get("block_num"))
        {
            LightBootstrapLookup::Block(parse_block_lookup(val, "block_num_or_id")?)
        } else if let Some(behind) = params.get("blocks_behind_head") {
            let n = behind.as_u64().ok_or_else(|| {
                ApiError::BadRequest(
                    "field 'blocks_behind_head' must be a non-negative integer".into(),
                )
            })?;
            let clamped = u32::try_from(n).unwrap_or(u32::MAX);
            LightBootstrapLookup::BlocksBehindHead(clamped)
        } else {
            LightBootstrapLookup::Default
        }
    };
    let resp = service.get_light_bootstrap(lookup)?;
    let val = serde_json::to_value(&resp)
        .map_err(|e| ApiError::Internal(format!("failed serializing light bootstrap: {e}")))?;
    Ok((200, val))
}

fn parse_optional_usize_field(
    params: &Map<String, Value>,
    field: &str,
) -> Result<Option<usize>, ApiError> {
    match params.get(field) {
        Some(v) if !v.is_null() => {
            let idx_u64 = v.as_u64().ok_or_else(|| {
                ApiError::BadRequest(format!("field '{field}' must be a non-negative integer"))
            })?;
            let idx = usize::try_from(idx_u64)
                .map_err(|_| ApiError::BadRequest(format!("field '{field}' overflows usize")))?;
            Ok(Some(idx))
        }
        _ => Ok(None),
    }
}

fn parse_optional_name_field(
    params: &Map<String, Value>,
    field: &str,
) -> Result<Option<Name>, ApiError> {
    match params.get(field) {
        Some(v) if !v.is_null() => {
            let s = v
                .as_str()
                .ok_or_else(|| {
                    ApiError::BadRequest(format!("field '{field}' must be an Antelope name string"))
                })?
                .trim();
            if s.is_empty() {
                return Err(ApiError::BadRequest(format!(
                    "field '{field}' must not be empty"
                )));
            }
            let name = Name::from_str(s)
                .map_err(|e| ApiError::BadRequest(format!("invalid '{field}': {e}")))?;
            Ok(Some(name))
        }
        _ => Ok(None),
    }
}

fn parse_optional_hex_bytes_field(
    params: &Map<String, Value>,
    field: &str,
) -> Result<Option<Vec<u8>>, ApiError> {
    match params.get(field) {
        Some(v) if !v.is_null() => {
            let raw = v
                .as_str()
                .ok_or_else(|| {
                    ApiError::BadRequest(format!("field '{field}' must be a hex string"))
                })?
                .trim();
            let stripped = raw
                .strip_prefix("0x")
                .or_else(|| raw.strip_prefix("0X"))
                .unwrap_or(raw);
            if stripped.len() / 2 > MAX_ACTION_PROOF_FILTER_BYTES {
                return Err(ApiError::BadRequest(format!(
                    "field '{field}' exceeds maximum {MAX_ACTION_PROOF_FILTER_BYTES} bytes"
                )));
            }
            let bytes = hex::decode(stripped)
                .map_err(|e| ApiError::BadRequest(format!("invalid '{field}': {e}")))?;
            Ok(Some(bytes))
        }
        _ => Ok(None),
    }
}

fn handle_get_action_proof(
    service: &dyn ChainApiService,
    body: &[u8],
) -> Result<(u16, Value), ApiError> {
    let params = parse_json_object(body)?;
    let val = params
        .get("block_num_or_id")
        .or_else(|| params.get("block_num"))
        .ok_or_else(|| ApiError::BadRequest("missing required field 'block_num_or_id'".into()))?;
    let lookup = parse_block_lookup(val, "block_num_or_id")?;

    let action_index_field = parse_optional_usize_field(&params, "action_index")?;
    let leaf_index_field = parse_optional_usize_field(&params, "leaf_index")?;
    if action_index_field.is_some() && leaf_index_field.is_some() {
        return Err(ApiError::BadRequest(
            "provide either 'action_index' or 'leaf_index', not both".into(),
        ));
    }
    let action_index = action_index_field.or(leaf_index_field);

    let receipt_digest = match params.get("receipt_digest") {
        Some(v) if !v.is_null() => {
            let hex_s = v.as_str().ok_or_else(|| {
                ApiError::BadRequest("field 'receipt_digest' must be a 64-char hex string".into())
            })?;
            Some(
                Checksum256::from_str(hex_s.trim())
                    .map_err(|e| ApiError::BadRequest(format!("invalid 'receipt_digest': {e}")))?,
            )
        }
        _ => None,
    };

    let account = parse_optional_name_field(&params, "account")?;
    let action_name = parse_optional_name_field(&params, "action_name")?;
    let receiver = parse_optional_name_field(&params, "receiver")?;
    let data_prefix = parse_optional_hex_bytes_field(&params, "data_prefix_hex")?;
    let data_contains = parse_optional_hex_bytes_field(&params, "data_contains_hex")?;
    let occurrence = parse_optional_usize_field(&params, "occurrence")?;

    let has_filter_predicate = account.is_some()
        || action_name.is_some()
        || receiver.is_some()
        || data_prefix.is_some()
        || data_contains.is_some();
    let has_filter = has_filter_predicate || occurrence.is_some();

    let selector_modes = usize::from(action_index.is_some())
        + usize::from(receipt_digest.is_some())
        + usize::from(has_filter);
    if selector_modes > 1 {
        return Err(ApiError::BadRequest(
            "provide at most one selector: 'action_index'/'leaf_index', 'receipt_digest', or action filters ('account', 'action_name', 'receiver', 'data_prefix_hex', 'data_contains_hex', 'occurrence')".into(),
        ));
    }
    if occurrence.is_some() && !has_filter_predicate {
        return Err(ApiError::BadRequest(
            "field 'occurrence' requires at least one action filter ('account', 'action_name', 'receiver', 'data_prefix_hex', or 'data_contains_hex')".into(),
        ));
    }

    let selector = if let Some(idx) = action_index {
        ActionProofSelector::Index(idx)
    } else if let Some(digest) = receipt_digest {
        ActionProofSelector::ReceiptDigest(digest)
    } else if has_filter_predicate {
        ActionProofSelector::Filter(ActionProofFilter {
            account,
            action_name,
            receiver,
            data_prefix,
            data_contains,
            occurrence: occurrence.unwrap_or(0),
        })
    } else {
        ActionProofSelector::Index(0)
    };

    let resp = service.get_action_proof(lookup, selector)?;
    let out = serde_json::to_value(&resp)
        .map_err(|e| ApiError::Internal(format!("failed serializing action proof: {e}")))?;
    Ok((200, out))
}

fn handle_get_block_info(
    service: &dyn ChainApiService,
    body: &[u8],
) -> Result<(u16, Value), ApiError> {
    #[derive(Deserialize)]
    struct GetBlockInfoParams<'a> {
        #[serde(borrow)]
        block_num: Option<&'a RawValue>,
    }

    require_fc_object_body(body)?;
    let params: GetBlockInfoParams<'_> =
        serde_json::from_slice(body).map_err(|_| invalid_http_params())?;
    // Unlike get_block, Spring reflects only uint32_t block_num = 0 here.
    let height = match params.block_num {
        Some(value) => fc_as_uint64(value).ok_or_else(invalid_http_params)? as u32,
        None => 0,
    };
    let block = service.get_signed_block(BlockLookup::Num(height))?;
    let timing = service.timing_spec();
    let id = block
        .block_id()
        .map_err(|e| ApiError::Internal(format!("compute block_id failed: {e}")))?;
    let block_num = block.block_num();
    let ref_block_num = (block_num & 0xFFFF) as u16;
    let ref_block_prefix = u32::from_le_bytes([id.0[8], id.0[9], id.0[10], id.0[11]]);
    let hdr = &block.signed_header.header;
    let ts_us = timing.slot_to_timestamp_us(hdr.timestamp).unwrap_or(0);
    let sig_str = format_wire_signature(&block.signed_header.producer_signature)?;

    Ok((
        200,
        json!({
            "block_num": block_num,
            "ref_block_num": ref_block_num,
            "id": id.to_string(),
            "timestamp": format_time_point_us(ts_us),
            "producer": hdr.producer.to_string(),
            "confirmed": hdr.confirmed,
            "previous": hdr.previous.to_string(),
            "transaction_mroot": hdr.transaction_mroot.to_string(),
            "action_mroot": hdr.action_mroot.to_string(),
            "schedule_version": hdr.schedule_version,
            "producer_signature": sig_str,
            "ref_block_prefix": ref_block_prefix,
        }),
    ))
}

fn handle_get_block_header_state(
    service: &dyn ChainApiService,
    body: &[u8],
) -> Result<(u16, Value), ApiError> {
    let params = parse_json_object(body)?;
    let val = params
        .get("block_num_or_id")
        .ok_or_else(|| ApiError::BadRequest("missing required field 'block_num_or_id'".into()))?;
    let lookup = parse_block_lookup(val, "block_num_or_id")?;
    let state = service.get_block_header_state(lookup)?;
    let timing = service.timing_spec();
    let mut header_map = format_signed_block_header_fields(&state.header, &timing)?;
    // Spring `get_block_header_state` serializes `block_header_state_legacy` via `fc::to_variant`,
    // which omits empty `std::optional` fields (`header.new_producers` when unset).
    if state.header.header.new_producers.is_none() {
        header_map.remove("new_producers");
    }
    let header_obj = Value::Object(header_map);
    let mut add_sigs = Vec::with_capacity(state.additional_signatures.len());
    for sig in &state.additional_signatures {
        add_sigs.push(Value::String(format_wire_signature(sig)?));
    }
    // Match Spring `chain_plugin.cpp` (`read_only::get_block_header_state`) +
    // `block_header_state_legacy.hpp`: populates `id`, `block_num`, `header`, and
    // `additional_signatures`, emitting the exact Savanna/legacy defaults for all 10
    // remaining `block_header_state_legacy` fields.
    Ok((
        200,
        json!({
            "id": state.id.to_string(),
            "block_num": state.block_num,
            "header": header_obj,
            "dpos_proposed_irreversible_blocknum": 0u32,
            "dpos_irreversible_blocknum": 0u32,
            "blockroot_merkle": {
                "_active_nodes": [],
                "_node_count": 0u64,
            },
            "producer_to_last_produced": [],
            "producer_to_last_implied_irb": [],
            "valid_block_signing_authority": [
                0u8,
                {
                    "threshold": 0u32,
                    "keys": [],
                }
            ],
            "confirm_count": [],
            "active_schedule": {
                "version": 0u32,
                "producers": [],
            },
            "pending_schedule": {
                "schedule_lib_num": 0u32,
                "schedule_hash": Checksum256::ZERO.to_string(),
                "schedule": {
                    "version": 0u32,
                    "producers": [],
                },
            },
            "activated_protocol_features": Value::Null,
            "additional_signatures": add_sigs,
        }),
    ))
}

fn handle_get_account(
    config: &HttpApiConfig,
    service: &dyn ChainApiService,
    body: &[u8],
    cancel: &AtomicBool,
) -> Result<(u16, Value), ApiError> {
    let params = parse_json_object(body)?;
    let account = parse_required_name(&params, "account_name")?;
    // Spring `std::optional<symbol>`: a full `"<precision>,<CODE>"` symbol (PRR-064). Spring
    // parses it in `parse_params`, which re-types any failure as `invalid_http_request`.
    let invalid_symbol = |detail: String| {
        ApiError::Spring(SpringRpcError::InvalidHttpRequest {
            http_code: 400,
            detail: format!("Unable to parse valid input from POST body: {detail}"),
        })
    };
    let expected_core_symbol = match params.get("expected_core_symbol") {
        None | Some(Value::Null) => None,
        Some(Value::String(raw)) => Some(parse_spring_symbol(raw).map_err(|e| match e {
            ApiError::Spring(err) => invalid_symbol(err.detail().to_owned()),
            other => other,
        })?),
        Some(_) => {
            return Err(invalid_symbol(
                "'expected_core_symbol' must be a symbol string such as \"4,SYS\"".into(),
            ));
        }
    };

    let details = service.get_account_details(&AccountDetailsQuery {
        account,
        expected_core_symbol,
    })?;
    let timing = service.timing_spec();
    let system = render_system_fields_with_timing(
        &details.system,
        config.abi_serializer_max_time_ms,
        timing,
        cancel,
    )?;
    let info = &details.info;

    let mut perms_json = Vec::with_capacity(info.permissions.len());
    for perm in &info.permissions {
        perms_json.push(format_account_permission(perm)?);
    }

    let mut out = Map::new();
    out.insert("account_name".into(), json!(info.account_name.to_string()));
    out.insert("head_block_num".into(), json!(info.head_block_num));
    out.insert(
        "head_block_time".into(),
        json!(format_time_point_us(info.head_block_time_us)),
    );
    out.insert("privileged".into(), json!(info.privileged));
    out.insert(
        "last_code_update".into(),
        json!(format_time_point_us(info.last_code_update_us)),
    );
    out.insert(
        "created".into(),
        json!(format_time_point_us(info.created_us)),
    );
    if let Some(bal) = system.core_liquid_balance {
        out.insert("core_liquid_balance".into(), json!(bal));
    }
    out.insert("ram_quota".into(), spring_i64_json(info.ram_quota));
    out.insert("net_weight".into(), spring_i64_json(info.net_weight));
    out.insert("cpu_weight".into(), spring_i64_json(info.cpu_weight));
    out.insert(
        "net_limit".into(),
        format_resource_limit(&info.net_limit, &timing),
    );
    out.insert(
        "cpu_limit".into(),
        format_resource_limit(&info.cpu_limit, &timing),
    );
    out.insert("ram_usage".into(), spring_i64_json(info.ram_usage));
    out.insert("permissions".into(), Value::Array(perms_json));
    out.insert("total_resources".into(), system.total_resources);
    out.insert(
        "self_delegated_bandwidth".into(),
        system.self_delegated_bandwidth,
    );
    out.insert("refund_request".into(), system.refund_request);
    out.insert("voter_info".into(), system.voter_info);
    out.insert("rex_info".into(), system.rex_info);
    out.insert(
        "subjective_cpu_bill_limit".into(),
        format_resource_limit(&details.subjective_cpu_bill_limit, &timing),
    );
    out.insert(
        "eosio_any_linked_actions".into(),
        Value::Array(
            details
                .eosio_any_linked_actions
                .iter()
                .map(|(code, action)| format_linked_action(*code, *action))
                .collect(),
        ),
    );
    Ok((200, Value::Object(out)))
}

fn handle_get_abi(service: &dyn ChainApiService, body: &[u8]) -> Result<(u16, Value), ApiError> {
    let params = parse_json_object(body)?;
    let account = parse_required_name(&params, "account_name")?;
    let abi_bytes = service.get_abi_bytes(account)?;
    let mut out = Map::new();
    out.insert("account_name".into(), json!(account.to_string()));
    if !abi_bytes.is_empty() {
        out.insert("abi".into(), abi_def_json(account, &abi_bytes)?);
    }
    Ok((200, Value::Object(out)))
}

/// Decodes a binary `abi_def` the way Spring renders it in `get_abi` / `get_code`: `abieos`
/// leaves out the empty `abi_extensions` array, which Spring always includes.
fn abi_def_json(account: Name, abi_bytes: &[u8]) -> Result<Value, ApiError> {
    let abi_json_str = Abieos::new()
        .abi_bin_to_json(abi_bytes)
        .map_err(|e| ApiError::AbiError(format!("failed decoding ABI for '{account}': {e}")))?;
    let mut abi: Value = serde_json::from_str(&abi_json_str).map_err(|e| {
        ApiError::AbiError(format!("decoded ABI JSON for '{account}' invalid: {e}"))
    })?;
    if let Some(obj) = abi.as_object_mut() {
        obj.entry("abi_extensions").or_insert_with(|| json!([]));
    }
    Ok(abi)
}

fn handle_get_raw_abi(
    service: &dyn ChainApiService,
    body: &[u8],
) -> Result<(u16, Value), ApiError> {
    let params = parse_json_object(body)?;
    let account = parse_required_name(&params, "account_name")?;
    let expected_hash = match params.get("abi_hash") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.is_empty() => None,
        Some(Value::String(s)) => Some(
            Checksum256::from_str(s)
                .map_err(|e| ApiError::BadRequest(format!("invalid hex 'abi_hash' '{s}': {e}")))?,
        ),
        Some(_) => {
            return Err(ApiError::BadRequest(
                "'abi_hash' must be a 64-character hex string".into(),
            ));
        }
    };

    let raw = service.get_raw_code_and_abi(account)?;
    // Spring hashes the ABI bytes even when there are none and sends them (as `""`) unless
    // the caller already holds that hash.
    let abi_hash = sha256(&raw.abi);

    let mut out = Map::new();
    out.insert("account_name".into(), json!(raw.account_name.to_string()));
    out.insert("code_hash".into(), json!(raw.code_hash.to_string()));
    out.insert("abi_hash".into(), json!(abi_hash.to_string()));
    if expected_hash != Some(abi_hash) {
        out.insert("abi".into(), json!(BASE64_STANDARD.encode(&raw.abi)));
    }
    Ok((200, Value::Object(out)))
}

fn handle_get_code_hash(
    service: &dyn ChainApiService,
    body: &[u8],
) -> Result<(u16, Value), ApiError> {
    let params = parse_json_object(body)?;
    let account = parse_required_name(&params, "account_name")?;
    let code_hash = service.get_code_hash(account)?;
    Ok((
        200,
        json!({
            "account_name": account.to_string(),
            "code_hash": code_hash.to_string(),
        }),
    ))
}

fn handle_get_raw_code_and_abi(
    service: &dyn ChainApiService,
    body: &[u8],
) -> Result<(u16, Value), ApiError> {
    let params = parse_json_object(body)?;
    let account = parse_required_name(&params, "account_name")?;
    let raw = service.get_raw_code_and_abi(account)?;
    Ok((
        200,
        json!({
            "account_name": raw.account_name.to_string(),
            "wasm": BASE64_STANDARD.encode(&raw.wasm),
            "abi": BASE64_STANDARD.encode(&raw.abi),
        }),
    ))
}

/// `/v1/chain/get_code` (Spring `read_only::get_code`). Spring puts the WASM bytes in a JSON
/// string and drops every byte that does not form valid UTF-8 (969 of the 17,367 bytes of
/// `eosio.token` on Alcor Testnet), so its `wasm` cannot be decoded back. Here every byte maps
/// to the code point of the same value: ASCII bytes match Spring and the code round-trips.
/// `get_raw_code_and_abi` remains the byte-exact way to fetch code.
fn handle_get_code(service: &dyn ChainApiService, body: &[u8]) -> Result<(u16, Value), ApiError> {
    let params = parse_json_object(body)?;
    let account = parse_required_name(&params, "account_name")?;
    let code_as_wasm = match params.get("code_as_wasm") {
        None | Some(Value::Null) => true,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return Err(ApiError::BadRequest(
                "'code_as_wasm' must be a boolean".into(),
            ));
        }
    };
    let raw = service.get_raw_code_and_abi(account)?;
    if !code_as_wasm {
        return Err(ApiError::Spring(SpringRpcError::UnsupportedFeature(
            "Returning WAST from get_code is no longer supported".into(),
        )));
    }
    let code_hash = if raw.wasm.is_empty() {
        Checksum256::ZERO
    } else {
        raw.code_hash
    };
    let mut out = Map::new();
    out.insert("account_name".into(), json!(raw.account_name.to_string()));
    out.insert("wast".into(), json!(""));
    out.insert(
        "wasm".into(),
        json!(raw.wasm.iter().map(|&b| char::from(b)).collect::<String>()),
    );
    out.insert("code_hash".into(), json!(code_hash.to_string()));
    if !raw.abi.is_empty() {
        out.insert("abi".into(), abi_def_json(account, &raw.abi)?);
    }
    Ok((200, Value::Object(out)))
}

/// `/v1/chain/get_consensus_parameters` (Spring `read_only::get_consensus_parameters`).
fn handle_get_consensus_parameters(
    service: &dyn ChainApiService,
) -> Result<(u16, Value), ApiError> {
    let params = service.get_consensus_parameters()?;
    let mut chain_config = serde_json::to_value(params.chain_config)
        .map_err(|e| ApiError::Internal(format!("failed encoding chain_config: {e}")))?;
    if !params.action_return_value_active
        && let Some(obj) = chain_config.as_object_mut()
    {
        obj.remove("max_action_return_value_size");
    }
    let mut out = Map::new();
    out.insert("chain_config".into(), chain_config);
    if let Some(wasm_config) = params.wasm_config {
        let wasm_config = serde_json::to_value(wasm_config)
            .map_err(|e| ApiError::Internal(format!("failed encoding wasm_config: {e}")))?;
        out.insert("wasm_config".into(), wasm_config);
    }
    Ok((200, Value::Object(out)))
}

fn handle_abi_json_to_bin(
    config: &HttpApiConfig,
    service: &dyn ChainApiService,
    body: &[u8],
    cancel: &AtomicBool,
) -> Result<(u16, Value), ApiError> {
    let params = parse_json_object(body)?;
    let code = parse_required_name(&params, "code")?;
    let action = parse_required_name(&params, "action")?;
    let args = params
        .get("args")
        .ok_or_else(|| ApiError::BadRequest("missing required field 'args'".into()))?;
    let args_json = if let Some(s) = args.as_str() {
        s.to_owned()
    } else {
        serde_json::to_string(args)
            .map_err(|e| ApiError::BadRequest(format!("failed serializing 'args': {e}")))?
    };

    let abi_bytes = service.get_abi_bytes(code)?;
    if abi_bytes.is_empty() {
        return Err(ApiError::AbiError(format!(
            "contract '{code}' does not have an ABI set"
        )));
    }
    let mut abis = RequestAbis::new(
        config.abi_serializer_max_time_ms,
        service.timing_spec(),
        cancel,
    );
    let entry = abis
        .handle(code, || Some(abi_bytes))
        .map_err(|e| ApiError::AbiError(format!("failed loading ABI for '{code}': {e}")))?
        .ok_or_else(|| ApiError::AbiError(format!("contract '{code}' does not have an ABI set")))?;
    let action_type = entry
        .type_for_action(action.as_u64())
        .ok_or_else(|| {
            ApiError::AbiError(format!(
                "action '{action}' not found in ABI for contract '{code}'"
            ))
        })?
        .to_owned();
    let bin = abi_codec::json_to_bin(entry, &action_type, &args_json, cancel)
        .map_err(|e| e.into_api_error(&format!("abi_json_to_bin({code}::{action}) failed")))?;
    Ok((200, json!({ "binargs": hex::encode(&bin) })))
}

fn handle_abi_bin_to_json(
    config: &HttpApiConfig,
    service: &dyn ChainApiService,
    body: &[u8],
    cancel: &AtomicBool,
) -> Result<(u16, Value), ApiError> {
    let params = parse_json_object(body)?;
    let code = parse_required_name(&params, "code")?;
    let action = parse_required_name(&params, "action")?;
    let binargs_hex = params
        .get("binargs")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            ApiError::BadRequest("missing required hex string field 'binargs'".into())
        })?;
    let bin = hex::decode(binargs_hex.trim())
        .map_err(|e| ApiError::BadRequest(format!("invalid hex in 'binargs': {e}")))?;

    let abi_bytes = service.get_abi_bytes(code)?;
    if abi_bytes.is_empty() {
        return Err(ApiError::AbiError(format!(
            "contract '{code}' does not have an ABI set"
        )));
    }
    let mut abis = RequestAbis::new(
        config.abi_serializer_max_time_ms,
        service.timing_spec(),
        cancel,
    );
    let entry = abis
        .handle(code, || Some(abi_bytes))
        .map_err(|e| ApiError::AbiError(format!("failed loading ABI for '{code}': {e}")))?
        .ok_or_else(|| ApiError::AbiError(format!("contract '{code}' does not have an ABI set")))?;
    let action_type = entry
        .type_for_action(action.as_u64())
        .ok_or_else(|| {
            ApiError::AbiError(format!(
                "abi_bin_to_json({code}::{action}) failed: action not declared in ABI"
            ))
        })?
        .to_owned();
    let args_val = abi_codec::bin_to_json_value(entry, &action_type, &bin, cancel)
        .map_err(|e| e.into_api_error(&format!("abi_bin_to_json({code}::{action}) failed")))?;
    Ok((200, json!({ "args": args_val })))
}

fn handle_get_table_rows(
    config: &HttpApiConfig,
    service: &dyn ChainApiService,
    body: &[u8],
    cancel: &AtomicBool,
) -> Result<(u16, Value), ApiError> {
    let params = parse_json_object(body)?;
    let want_json = parse_bool_param(&params, "json")?;
    let code = parse_required_name(&params, "code")?;
    let scope_val = params
        .get("scope")
        .ok_or_else(|| ApiError::BadRequest("missing required field 'scope'".into()))?;
    let scope = parse_table_scope(scope_val)?;
    let table = parse_required_name(&params, "table")?;

    let index_pos_str = match params.get("index_position") {
        None | Some(Value::Null) => "1".to_owned(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(_) => {
            return Err(ApiError::Spring(
                SpringRpcError::ContractTableQueryException(
                    "'index_position' must be a string or integer".into(),
                ),
            ));
        }
    };
    let index_position = parse_index_position(&index_pos_str)?;
    let key_type = params
        .get("key_type")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_owned();
    let encode_type = params
        .get("encode_type")
        .and_then(Value::as_str)
        .unwrap_or("dec")
        .trim()
        .to_ascii_lowercase();
    let index_kind = TableIndexKind::from_key_type(index_position, &key_type)?;

    let lower_bound = match params.get("lower_bound") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.trim().is_empty() => None,
        Some(v) => Some(parse_table_bound_key(
            v,
            index_kind,
            &key_type,
            &encode_type,
        )?),
    };
    let upper_bound = match params.get("upper_bound") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.trim().is_empty() => None,
        Some(v) => Some(parse_table_bound_key(
            v,
            index_kind,
            &key_type,
            &encode_type,
        )?),
    };

    let raw_limit = match params.get("limit") {
        None | Some(Value::Null) => 10u32,
        Some(Value::Number(n)) => n
            .as_u64()
            .map(|v| u32::try_from(v).unwrap_or(u32::MAX))
            .or_else(|| spring_wrapped_negative_u32(n))
            .ok_or_else(|| ApiError::BadRequest("'limit' must be an integer".into()))?,
        Some(Value::String(s)) => s
            .trim()
            .parse::<u32>()
            .map_err(|_| ApiError::BadRequest(format!("invalid integer 'limit' '{s}'")))?,
        Some(_) => {
            return Err(ApiError::BadRequest("'limit' must be an integer".into()));
        }
    };
    let effective_cap = config.max_table_rows_limit.min(MAX_TABLE_ROWS_LIMIT);
    let limit = if raw_limit == 0 {
        10.min(effective_cap)
    } else {
        raw_limit.min(effective_cap)
    };
    let reverse = parse_bool_param(&params, "reverse")?;
    let show_payer = parse_bool_param(&params, "show_payer")?;

    let time_limit = row_walk_time_limit(config, &params)?;

    let req = TableRowsRequest {
        code,
        scope,
        table,
        index_position,
        index_kind,
        lower_bound,
        upper_bound,
        limit,
        reverse,
        show_payer,
    };
    let raw = service
        .get_table_rows_raw_with_time_limit(&req, time_limit)
        .map_err(|err| match err {
            ApiError::BadRequest(msg)
            | ApiError::Spring(SpringRpcError::ChainTypeException(msg)) => {
                ApiError::Spring(SpringRpcError::ContractTableQueryException(msg))
            }
            other => other,
        })?;

    // Decode table rows strictly off-thread via `rs_abieos` when `json == true`. As in Spring
    // (`binary_to_variant` with `abi-serializer-max-time-ms` per row), a row that does not
    // decode fails the whole request: no partial result (PRR-045). A missing ABI or table
    // type still renders hex.
    let mut abis = AbiCache::new(service, config, cancel);
    if want_json {
        abi_codec::ensure_not_cancelled(cancel)
            .map_err(|e| e.into_api_error(&format!("get_table_rows({code}::{table})")))?;
    }
    let mut decoder = if want_json {
        abis.get_mut(code).and_then(|entry| {
            let ty = entry.type_for_table(table.as_u64())?.to_owned();
            Some((entry, ty))
        })
    } else {
        None
    };

    let mut rows_out = Vec::with_capacity(raw.rows.len());
    for row in &raw.rows {
        let row_val = if let Some((entry, ty)) = decoder.as_mut() {
            abi_codec::bin_to_json_value(entry, ty, &row.data, cancel).map_err(|e| {
                e.into_api_error(&format!(
                    "get_table_rows({code}::{table}) row decode failed"
                ))
            })?
        } else {
            Value::String(hex::encode(&row.data))
        };

        if show_payer {
            rows_out.push(json!({
                "data": row_val,
                "payer": row.payer.to_string(),
            }));
        } else {
            rows_out.push(row_val);
        }
    }

    Ok((
        200,
        json!({
            "rows": rows_out,
            "more": raw.more,
            "next_key": raw.next_key,
        }),
    ))
}

fn handle_get_table_by_scope(
    config: &HttpApiConfig,
    service: &dyn ChainApiService,
    body: &[u8],
) -> Result<(u16, Value), ApiError> {
    let params = parse_json_object(body)?;
    let code = parse_required_name(&params, "code")?;
    let table = parse_optional_name(&params, "table")?;

    let lower_bound = match params.get("lower_bound") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.trim().is_empty() => None,
        Some(v) => Some(parse_table_scope(v)?),
    };
    let upper_bound = match params.get("upper_bound") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.trim().is_empty() => None,
        Some(v) => Some(parse_table_scope(v)?),
    };

    let raw_limit = match params.get("limit") {
        None | Some(Value::Null) => 10u32,
        Some(Value::Number(n)) => n
            .as_u64()
            .map(|v| u32::try_from(v).unwrap_or(u32::MAX))
            .or_else(|| spring_wrapped_negative_u32(n))
            .ok_or_else(|| ApiError::BadRequest("'limit' must be an integer".into()))?,
        Some(Value::String(s)) => s
            .trim()
            .parse::<u32>()
            .map_err(|_| ApiError::BadRequest(format!("invalid integer 'limit' '{s}'")))?,
        Some(_) => {
            return Err(ApiError::BadRequest("'limit' must be an integer".into()));
        }
    };
    let effective_cap = config.max_table_rows_limit.min(MAX_TABLE_ROWS_LIMIT);
    let limit = if raw_limit == 0 {
        10.min(effective_cap)
    } else {
        raw_limit.min(effective_cap)
    };
    let reverse = parse_bool_param(&params, "reverse")?;
    let show_payer = params
        .get("show_payer")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let time_limit = row_walk_time_limit(config, &params)?;

    let req = TableByScopeRequest {
        code,
        table,
        lower_bound,
        upper_bound,
        limit,
        reverse,
        show_payer,
    };
    let res = service.get_table_by_scope_with_time_limit(&req, time_limit)?;
    let rows_out: Vec<Value> = res
        .rows
        .iter()
        .map(|row| {
            json!({
                "code": row.code.to_string(),
                "scope": row.scope.to_string(),
                "table": row.table.to_string(),
                "payer": row.payer.to_string(),
                "count": row.count,
            })
        })
        .collect();
    Ok((
        200,
        json!({
            "rows": rows_out,
            "more": res.more,
        }),
    ))
}

fn handle_get_producer_schedule(service: &dyn ChainApiService) -> Result<(u16, Value), ApiError> {
    let info = service.get_producer_schedule()?;
    let active = match &info.active {
        Some(sched) => format_producer_authority_schedule(sched)?,
        None => Value::Null,
    };
    let pending = match &info.pending {
        Some(sched) => format_producer_authority_schedule(sched)?,
        None => Value::Null,
    };
    let proposed = match &info.proposed {
        Some(sched) => format_producer_authority_schedule(sched)?,
        None => Value::Null,
    };
    Ok((
        200,
        json!({
            "active": active,
            "pending": pending,
            "proposed": proposed,
        }),
    ))
}

fn handle_get_finalizer_info(service: &dyn ChainApiService) -> Result<(u16, Value), ApiError> {
    let info = service.get_finalizer_info()?;
    let timing = service.timing_spec();
    let active = match &info.active_finalizer_policy {
        Some(policy) => format_finalizer_policy(policy),
        None => Value::Null,
    };
    let pending = match &info.pending_finalizer_policy {
        Some(policy) => format_finalizer_policy(policy),
        None => Value::Null,
    };
    let mut votes = info.last_tracked_votes;
    votes.sort_by(|a, b| a.description.cmp(&b.description));
    let votes_json: Vec<Value> = votes
        .iter()
        .map(|v| {
            let ts_us = timing
                .slot_to_timestamp_us(v.voted_for_block_timestamp)
                .unwrap_or(0);
            json!({
                "description": v.description,
                "public_key": bls_public_key_to_str(&BlsPublicKey(v.public_key.0)),
                "is_vote_strong": v.is_vote_strong,
                "finalizer_policy_generation": v.finalizer_policy_generation,
                "voted_for_block_id": v.voted_for_block_id.to_string(),
                "voted_for_block_num": v.voted_for_block_num,
                "voted_for_block_timestamp": format_time_point_us(ts_us),
            })
        })
        .collect();
    Ok((
        200,
        json!({
            "active_finalizer_policy": active,
            "pending_finalizer_policy": pending,
            "last_tracked_votes": votes_json,
        }),
    ))
}

/// Spring reads `uint32_t` request fields with fc's `static_cast<uint32_t>(variant.as_uint64())`,
/// and `as_uint64` casts a negative JSON integer to `uint64_t` instead of rejecting it
/// (`libfc/src/variant.cpp`). So `"limit": -1` reaches Spring as `0xFFFFFFFF`, "no client limit"
/// (the server cap still applies), and clients send it. Returns that value for a negative JSON
/// integer and `None` for anything else.
fn spring_wrapped_negative_u32(n: &serde_json::Number) -> Option<u32> {
    n.as_i64().filter(|v| *v < 0).map(|v| v as u64 as u32)
}

fn parse_optional_u32_param(
    params: &Map<String, Value>,
    field: &str,
) -> Result<Option<u32>, ApiError> {
    match params.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .or_else(|| spring_wrapped_negative_u32(n))
            .map(Some)
            .ok_or_else(|| {
                ApiError::BadRequest(format!("'{field}' must be an unsigned 32-bit integer"))
            }),
        Some(Value::String(s)) if s.trim().is_empty() => Ok(None),
        Some(Value::String(s)) => s
            .trim()
            .parse::<u32>()
            .map(Some)
            .map_err(|_| ApiError::BadRequest(format!("invalid integer '{field}' '{s}'"))),
        Some(_) => Err(ApiError::BadRequest(format!(
            "'{field}' must be an unsigned 32-bit integer"
        ))),
    }
}

fn handle_get_activated_protocol_features(
    service: &dyn ChainApiService,
    body: &[u8],
) -> Result<(u16, Value), ApiError> {
    let params = parse_json_object(body)?;
    let lower_bound = parse_optional_u32_param(&params, "lower_bound")?;
    let upper_bound = parse_optional_u32_param(&params, "upper_bound")?;
    let limit = parse_optional_u32_param(&params, "limit")?.unwrap_or(u32::MAX);
    let search_by_block_num = parse_bool_param(&params, "search_by_block_num")?;
    let reverse = parse_bool_param(&params, "reverse")?;

    let req = ActivatedProtocolFeaturesRequest {
        lower_bound,
        upper_bound,
        limit,
        search_by_block_num,
        reverse,
    };
    let res = service.get_activated_protocol_features(&req)?;
    let features: Vec<Value> = res
        .activated_protocol_features
        .iter()
        .map(|f| {
            // Spring keeps dependencies in a `flat_set`, so they print in ascending order.
            let mut deps: Vec<String> = f.dependencies.iter().map(ToString::to_string).collect();
            deps.sort_unstable();
            let specs: Vec<Value> = f
                .specification
                .iter()
                .map(|(name, value)| json!({ "name": name, "value": value }))
                .collect();
            json!({
                "feature_digest": f.feature_digest.to_string(),
                "activation_ordinal": f.activation_ordinal,
                "activation_block_num": f.activation_block_num,
                "description_digest": f.description_digest.to_string(),
                "dependencies": deps,
                "protocol_feature_type": f.protocol_feature_type,
                "specification": specs,
            })
        })
        .collect();
    let mut out = Map::new();
    out.insert("activated_protocol_features".into(), Value::Array(features));
    if let Some(more) = res.more {
        out.insert("more".into(), json!(more));
    }
    Ok((200, Value::Object(out)))
}

/// Spring's row-walk limit: `http-max-response-time-ms`, narrowed by the request's optional
/// `time_limit_ms` (`chain_plugin.hpp:587`, `chain_plugin.cpp:1817`). `None` is unlimited.
fn row_walk_time_limit(
    config: &HttpApiConfig,
    params: &Map<String, Value>,
) -> Result<Option<Duration>, ApiError> {
    let requested =
        match params.get("time_limit_ms") {
            None | Some(Value::Null) => None,
            Some(Value::Number(n)) => Some(
                n.as_u64()
                    .and_then(|v| u32::try_from(v).ok())
                    .or_else(|| spring_wrapped_negative_u32(n))
                    .ok_or_else(|| {
                        ApiError::BadRequest(
                            "'time_limit_ms' must be an unsigned 32-bit integer".into(),
                        )
                    })?,
            ),
            Some(Value::String(s)) => Some(s.trim().parse::<u32>().map_err(|_| {
                ApiError::BadRequest(format!("invalid integer 'time_limit_ms' '{s}'"))
            })?),
            Some(_) => {
                return Err(ApiError::BadRequest(
                    "'time_limit_ms' must be an unsigned 32-bit integer".into(),
                ));
            }
        }
        .map(|ms| Duration::from_millis(u64::from(ms)));
    Ok(match (config.max_response_time, requested) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    })
}

fn handle_get_currency_balance(
    service: &dyn ChainApiService,
    body: &[u8],
) -> Result<(u16, Value), ApiError> {
    let params = parse_json_object(body)?;
    let code = parse_required_name(&params, "code")?;
    let account = parse_required_name(&params, "account")?;
    let symbol = params
        .get("symbol")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let balances = service.get_currency_balance(code, account, symbol)?;
    let formatted: Vec<Value> = balances
        .iter()
        .map(|a| Value::String(a.format_string()))
        .collect();
    Ok((200, Value::Array(formatted)))
}

fn handle_get_currency_stats(
    service: &dyn ChainApiService,
    body: &[u8],
) -> Result<(u16, Value), ApiError> {
    let params = parse_json_object(body)?;
    let code = parse_required_name(&params, "code")?;
    let symbol = params
        .get("symbol")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::BadRequest("missing required string field 'symbol'".into()))?;
    let _ = symbol_code_to_u64(symbol)?;

    let stats = service.get_currency_stats(code, symbol)?;
    let mut out = Map::new();
    for (sym, entry) in stats {
        out.insert(
            sym,
            json!({
                "supply": entry.supply.format_string(),
                "max_supply": entry.max_supply.format_string(),
                "issuer": entry.issuer.to_string(),
            }),
        );
    }
    Ok((200, Value::Object(out)))
}

fn handle_get_producers(
    config: &HttpApiConfig,
    service: &dyn ChainApiService,
    body: &[u8],
    cancel: &AtomicBool,
) -> Result<(u16, Value), ApiError> {
    let params = parse_json_object(body)?;
    let want_json = parse_bool_param(&params, "json")?;
    let lower_bound = parse_optional_name(&params, "lower_bound")?.unwrap_or(Name::EMPTY);
    let limit = match params.get("limit") {
        None | Some(Value::Null) => 50u32,
        Some(Value::Number(n)) => n
            .as_u64()
            .map(|v| u32::try_from(v).unwrap_or(MAX_PRODUCERS_LIMIT))
            .or_else(|| spring_wrapped_negative_u32(n))
            .ok_or_else(|| ApiError::BadRequest("'limit' must be an integer".into()))?,
        Some(Value::String(s)) => s
            .trim()
            .parse::<u32>()
            .map_err(|_| ApiError::BadRequest(format!("invalid integer 'limit' '{s}'")))?,
        Some(_) => {
            return Err(ApiError::BadRequest("'limit' must be an integer".into()));
        }
    }
    .min(MAX_PRODUCERS_LIMIT);

    let time_limit = row_walk_time_limit(config, &params)?;

    let req = ProducersQueryRequest { lower_bound, limit };
    let res = service.get_producers_raw_with_time_limit(&req, time_limit)?;

    let eosio = Name::from_str("eosio").expect("valid name eosio");
    let producers_tbl = Name::from_str("producers").expect("valid name producers");
    let global_tbl = Name::from_str("global").expect("valid name global");

    // Spring decodes the `global` and `producers` rows with `abi-serializer-max-time-ms` per
    // row, and a row that does not decode fails the request (PRR-045). Without the `eosio`
    // ABI (or the table in it) rows stay hex.
    let mut abis = AbiCache::new(service, config, cancel);
    let mut eosio_abi = abis.get_mut(eosio);
    let mut decode_row = |table: Name, bytes: &[u8]| -> Result<Option<Value>, ApiError> {
        let Some(entry) = eosio_abi.as_deref_mut() else {
            return Ok(None);
        };
        let Some(ty) = entry.type_for_table(table.as_u64()).map(str::to_owned) else {
            return Ok(None);
        };
        abi_codec::bin_to_json_value(entry, &ty, bytes, cancel)
            .map(Some)
            .map_err(|e| e.into_api_error(&format!("get_producers {table} row decode failed")))
    };

    let total_producer_vote_weight = match res.global_row_bytes.as_deref() {
        Some(bytes) => decode_row(global_tbl, bytes)?
            .and_then(|val| {
                val.get("total_producer_vote_weight").map(|v| match v {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                })
            })
            .unwrap_or_default(),
        None => String::new(),
    };

    let mut rows_out = Vec::with_capacity(res.rows.len());
    for row in &res.rows {
        let decoded = if want_json {
            decode_row(producers_tbl, &row.data)?
        } else {
            None
        };
        rows_out.push(decoded.unwrap_or_else(|| Value::String(hex::encode(&row.data))));
    }

    Ok((
        200,
        json!({
            "rows": rows_out,
            "total_producer_vote_weight": total_producer_vote_weight,
            "more": res.more.map_or_else(String::new, |n| n.to_string()),
        }),
    ))
}

fn handle_get_required_keys(
    config: &HttpApiConfig,
    service: &dyn ChainApiService,
    body: &[u8],
    cancel: &AtomicBool,
) -> Result<(u16, Value), ApiError> {
    let params = parse_transaction_params(body)?;
    let trx_val = params
        .get("transaction")
        .ok_or_else(|| ApiError::BadRequest("missing required field 'transaction'".into()))?;
    let keys_arr: Vec<JsonStr<'_>> = params
        .get("available_keys")
        .and_then(|v| serde_json::from_str(v.get()).ok())
        .ok_or_else(|| {
            ApiError::BadRequest("'available_keys' must be an array of strings".into())
        })?;

    let mut abi_cache = AbiCache::new(service, config, cancel);
    let trx = parse_transaction_json(
        &parse_transaction_params(trx_val.get().as_bytes())?,
        &mut abi_cache,
    )?;
    let mut available_keys = Vec::with_capacity(keys_arr.len());
    for JsonStr(key) in keys_arr {
        available_keys.push(parse_wire_public_key(&key)?);
    }

    let required = service.get_required_keys(&trx, &available_keys)?;
    let mut formatted = Vec::with_capacity(required.len());
    for key in &required {
        formatted.push(Value::String(format_wire_public_key(key)?));
    }
    Ok((200, json!({ "required_keys": formatted })))
}

fn parse_non_empty_antelope_name(raw: &str, field: &str) -> Result<Name, ApiError> {
    if raw.is_empty() {
        return Err(ApiError::Spring(SpringRpcError::NameTypeException(
            format!("empty Antelope name in '{field}'"),
        )));
    }
    Name::from_str(raw).map_err(|e| {
        ApiError::Spring(SpringRpcError::NameTypeException(format!(
            "invalid Antelope name '{raw}' in '{field}': {e}"
        )))
    })
}

fn parse_authorizer_account_filter(val: &Value) -> Result<AuthorizerAccountFilter, ApiError> {
    match val {
        Value::String(s) => {
            if s.is_empty() {
                return Err(ApiError::Spring(SpringRpcError::NameTypeException(
                    "empty account name in 'accounts'".into(),
                )));
            }
            if let Some((actor_str, perm_str)) = s.split_once('@') {
                if actor_str.is_empty() || perm_str.is_empty() || perm_str.contains('@') {
                    return Err(ApiError::Spring(SpringRpcError::NameTypeException(
                        format!("invalid account@permission authorizer '{s}' in 'accounts'"),
                    )));
                }
                let actor = parse_non_empty_antelope_name(actor_str, "accounts[].actor")?;
                let permission = parse_non_empty_antelope_name(perm_str, "accounts[].permission")?;
                Ok(AuthorizerAccountFilter {
                    actor,
                    permission: Some(permission),
                })
            } else {
                let actor = parse_non_empty_antelope_name(s, "accounts[]")?;
                Ok(AuthorizerAccountFilter {
                    actor,
                    permission: None,
                })
            }
        }
        Value::Object(obj) => {
            let actor_raw = obj.get("actor").and_then(Value::as_str).ok_or_else(|| {
                ApiError::Spring(SpringRpcError::ChainTypeException(
                    "missing required string field 'actor' in 'accounts' entry".into(),
                ))
            })?;
            let actor = parse_non_empty_antelope_name(actor_raw, "accounts[].actor")?;
            let permission = match obj.get("permission") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) if s.is_empty() => None,
                Some(Value::String(s)) => {
                    Some(parse_non_empty_antelope_name(s, "accounts[].permission")?)
                }
                Some(_) => {
                    return Err(ApiError::Spring(SpringRpcError::ChainTypeException(
                        "expected string for field 'permission' in 'accounts' entry".into(),
                    )));
                }
            };
            Ok(AuthorizerAccountFilter { actor, permission })
        }
        _ => Err(ApiError::Spring(SpringRpcError::ChainTypeException(
            "'accounts' entries must be strings or objects with 'actor'".into(),
        ))),
    }
}

fn handle_get_accounts_by_authorizers(
    service: &dyn ChainApiService,
    body: &[u8],
) -> Result<(u16, Value), ApiError> {
    let params = parse_json_object(body)?;

    let accounts = match params.get("accounts") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(arr)) => {
            if arr.len() > MAX_AUTHORIZER_QUERY_FILTERS {
                return Err(ApiError::Spring(SpringRpcError::ChainTypeException(
                    format!(
                        "'accounts' length {} exceeds maximum {MAX_AUTHORIZER_QUERY_FILTERS}",
                        arr.len()
                    ),
                )));
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(parse_authorizer_account_filter(item)?);
            }
            out
        }
        Some(_) => {
            return Err(ApiError::Spring(SpringRpcError::ChainTypeException(
                "'accounts' must be an array".into(),
            )));
        }
    };

    let keys = match params.get("keys") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(arr)) => {
            if arr.len() > MAX_AUTHORIZER_QUERY_FILTERS {
                return Err(ApiError::Spring(SpringRpcError::ChainTypeException(
                    format!(
                        "'keys' length {} exceeds maximum {MAX_AUTHORIZER_QUERY_FILTERS}",
                        arr.len()
                    ),
                )));
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let ks = item.as_str().ok_or_else(|| {
                    ApiError::Spring(SpringRpcError::ChainTypeException(
                        "'keys' entries must be strings".into(),
                    ))
                })?;
                out.push(parse_wire_public_key(ks)?);
            }
            out
        }
        Some(_) => {
            return Err(ApiError::Spring(SpringRpcError::ChainTypeException(
                "'keys' must be an array".into(),
            )));
        }
    };

    let raw_limit = match params.get("limit") {
        None | Some(Value::Null) => DEFAULT_HTTP_ACCOUNTS_BY_AUTHORIZERS_LIMIT,
        Some(Value::Number(n)) => n
            .as_u64()
            .map(|v| u32::try_from(v).unwrap_or(u32::MAX))
            .ok_or_else(|| {
                ApiError::Spring(SpringRpcError::ChainTypeException(
                    "'limit' must be a non-negative integer".into(),
                ))
            })?,
        Some(Value::String(s)) => s.trim().parse::<u32>().map_err(|_| {
            ApiError::Spring(SpringRpcError::ChainTypeException(format!(
                "invalid integer 'limit' '{s}'"
            )))
        })?,
        Some(_) => {
            return Err(ApiError::Spring(SpringRpcError::ChainTypeException(
                "'limit' must be a non-negative integer".into(),
            )));
        }
    };
    let limit = if raw_limit == 0 {
        DEFAULT_HTTP_ACCOUNTS_BY_AUTHORIZERS_LIMIT
    } else {
        raw_limit.min(MAX_ACCOUNTS_BY_AUTHORIZERS_LIMIT)
    };

    let lower_bound = match params.get("lower_bound") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.is_empty() => None,
        Some(Value::String(s)) => {
            Some(AccountsByAuthorizersCursor::from_str(s).map_err(ApiError::from)?)
        }
        Some(_) => {
            return Err(ApiError::Spring(SpringRpcError::ChainTypeException(
                "'lower_bound' must be a cursor string".into(),
            )));
        }
    };

    let req = AccountsByAuthorizersRequest {
        accounts,
        keys,
        limit,
        lower_bound,
    };
    let mut res = service.get_accounts_by_authorizers(&req)?;
    res.accounts.sort_by(|a, b| {
        (a.account_name, a.permission_name, &a.authorizer).cmp(&(
            b.account_name,
            b.permission_name,
            &b.authorizer,
        ))
    });

    let mut accounts_out = Vec::with_capacity(res.accounts.len());
    for entry in &res.accounts {
        let mut item = Map::new();
        item.insert("account_name".into(), json!(entry.account_name.to_string()));
        item.insert(
            "permission_name".into(),
            json!(entry.permission_name.to_string()),
        );
        match &entry.authorizer {
            AuthorizerKind::Account(pl) => {
                item.insert(
                    "authorizing_account".into(),
                    json!({
                        "actor": pl.actor.to_string(),
                        "permission": pl.permission.to_string(),
                    }),
                );
            }
            AuthorizerKind::Key(pk) => {
                item.insert(
                    "authorizing_key".into(),
                    Value::String(format_wire_public_key(pk)?),
                );
            }
        }
        item.insert("weight".into(), json!(entry.weight));
        item.insert("threshold".into(), json!(entry.threshold));
        accounts_out.push(Value::Object(item));
    }

    let mut out = Map::new();
    out.insert("accounts".into(), Value::Array(accounts_out));
    if let Some(more_cursor) = &res.more {
        out.insert("more".into(), Value::String(more_cursor.to_string()));
    }
    Ok((200, Value::Object(out)))
}

fn handle_push_transaction(
    config: &HttpApiConfig,
    service: &dyn ChainApiService,
    body: &[u8],
    read_only: bool,
    success_status: u16,
    cancel: &AtomicBool,
) -> Result<(u16, Value), ApiError> {
    // Spring parses the body before checking the read-only gate (PRR-012).
    let params = parse_transaction_params(body)?;
    if read_only && !config.read_only_trx_enabled {
        return Err(ApiError::Spring(SpringRpcError::UnsupportedFeature(
            crate::trx_time_limits::READ_ONLY_DISABLED_MESSAGE.to_owned(),
        )));
    }
    let result = push_transaction_result(config, service, params, read_only, cancel)?;
    Ok((success_status, result))
}

fn ensure_submission_active(cancel: &AtomicBool) -> Result<(), ApiError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(ApiError::Timeout(
            "Transaction submission cancelled: the request exceeded its deadline".into(),
        ));
    }
    Ok(())
}

/// Executes one transaction given in any `push_transaction` body form and answers
/// `{transaction_id, processed}`.
fn push_transaction_result(
    config: &HttpApiConfig,
    service: &dyn ChainApiService,
    params: TransactionParams<'_>,
    read_only: bool,
    cancel: &AtomicBool,
) -> Result<Value, ApiError> {
    ensure_submission_active(cancel)?;
    let mut abi_cache = AbiCache::new(service, config, cancel);
    let packed = parse_packed_transaction_params(params, &mut abi_cache)?;
    // Packed or hex-only input bypasses the ABI codec's cancellation checks.
    ensure_submission_active(cancel)?;
    let trace = service
        .push_transaction(&packed, read_only)
        .map_err(ApiError::into_transaction_failure)?;
    let timing = service.timing_spec();
    let processed = format_transaction_trace(&trace, &timing, &mut abi_cache)?;
    Ok(json!({
        "transaction_id": trace.id.to_string(),
        "processed": processed,
    }))
}

/// Spring `read_write::push_transactions` caps a batch at 1000 transactions.
const MAX_PUSH_TRANSACTIONS: usize = 1000;

/// `/v1/chain/push_transactions` (Spring `read_write::push_transactions`): pushes each
/// transaction in order. A failed one does not stop the batch; its slot answers a zero
/// `transaction_id` and `processed: {error}`, as in Spring. An empty batch answers `[]`, where
/// Spring fails with `vector::_M_range_check`.
fn handle_push_transactions(
    config: &HttpApiConfig,
    service: &dyn ChainApiService,
    body: &[u8],
    cancel: &AtomicBool,
) -> Result<(u16, Value), ApiError> {
    ensure_submission_active(cancel)?;
    require_params_body(body)?;
    let items: Vec<&RawValue> = serde_json::from_slice(body).map_err(|e| {
        ApiError::BadRequest(format!("push_transactions expects a JSON array: {e}"))
    })?;
    if items.len() > MAX_PUSH_TRANSACTIONS {
        return Err(ApiError::Spring(SpringRpcError::TooManyTxAtOnce(
            "Attempt to push too many transactions at once".into(),
        )));
    }
    let mut results = Vec::with_capacity(items.len());
    for item in items {
        let result = serde_json::from_str(item.get())
            .map_err(|_| {
                packed_transaction_error("each push_transactions entry must be a JSON object")
            })
            .and_then(|params| push_transaction_result(config, service, params, false, cancel));
        // Cancellation belongs to the entire request. Ordinary per-transaction errors
        // still occupy their respective slots, including execution timeouts.
        ensure_submission_active(cancel)?;
        results.push(result.unwrap_or_else(|e| {
            json!({
                "transaction_id": Checksum256::ZERO.to_string(),
                "processed": { "error": e.to_string() },
            })
        }));
    }
    Ok((202, Value::Array(results)))
}

/// Parses optional `retry_trx_num_blocks` (`uint16_t` in `0..=65535`, or `null`/omitted = LIB).
fn parse_retry_trx_num_blocks(val: Option<&RawValue>) -> Result<Option<u16>, ApiError> {
    let Some(raw) = val.map(RawValue::get) else {
        return Ok(None);
    };
    if raw == "null" {
        return Ok(None);
    }
    if raw.starts_with('"') {
        let parsed: String = serde_json::from_str(raw).map_err(|_| {
            ApiError::BadRequest("'retry_trx_num_blocks' must be an integer in 0..=65535".into())
        })?;
        let trimmed = parsed.trim();
        if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ApiError::BadRequest(
                "'retry_trx_num_blocks' must be an integer in 0..=65535".into(),
            ));
        }
        let n = trimmed.parse::<u16>().map_err(|_| {
            ApiError::BadRequest("'retry_trx_num_blocks' must be an integer in 0..=65535".into())
        })?;
        return Ok(Some(n));
    }
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ApiError::BadRequest(
            "'retry_trx_num_blocks' must be an integer in 0..=65535".into(),
        ));
    }
    let n = raw.parse::<u16>().map_err(|_| {
        ApiError::BadRequest("'retry_trx_num_blocks' must be an integer in 0..=65535".into())
    })?;
    Ok(Some(n))
}

/// `/v1/chain/send_transaction2` (Spring `read_write::send_transaction2`):
/// `{return_failure_trace, retry_trx, retry_trx_num_blocks, transaction}`.
///
/// When `retry_trx = true`, executes speculatively and atomically registers the transaction in
/// the node's [`crate::trx_retry::TrxRetryDb`] (returning a non-blocking async hold until
/// confirmed or expired; returns `unsupported_feature` when `transaction_retry_max_storage_size_gb`
/// is `0`). As with `compute_transaction`, a failed transaction answers an HTTP error rather than
/// a failure trace.
fn handle_send_transaction2(
    config: &HttpApiConfig,
    service: &dyn ChainApiService,
    body: &[u8],
    cancel: &AtomicBool,
    async_retry: Option<AsyncRetryContext<'_>>,
) -> Result<CoreRouteOutcome, ApiError> {
    require_params_body(body)?;
    let params = parse_transaction_params(body)?;
    for flag in ["return_failure_trace", "retry_trx"] {
        if !matches!(
            params.get(flag).map(|v| v.get()),
            None | Some("null" | "true" | "false")
        ) {
            return Err(ApiError::BadRequest(format!("'{flag}' must be a boolean")));
        }
    }
    let retry_trx = params.get("retry_trx").is_some_and(|v| v.get() == "true");
    let retry_trx_num_blocks =
        parse_retry_trx_num_blocks(params.get("retry_trx_num_blocks").copied())?;
    let transaction = params
        .get("transaction")
        .and_then(|v| serde_json::from_str(v.get()).ok())
        .ok_or_else(|| packed_transaction_error("missing object field 'transaction'"))?;
    if !retry_trx {
        let result = push_transaction_result(config, service, transaction, false, cancel)?;
        return Ok(CoreRouteOutcome::Ready(202, result));
    }
    let Some(retry_ctx) = async_retry else {
        return Err(ApiError::Spring(SpringRpcError::UnsupportedFeature(
            "retry_trx is not supported on synchronous or delegated module routes".into(),
        )));
    };
    if *retry_ctx.shutdown_rx.borrow() {
        return Err(ApiError::Spring(SpringRpcError::ServiceUnavailable(
            "HTTP API server is shutting down".into(),
        )));
    }
    // Acquire both global and per-IP retry waiter permits BEFORE ABI parsing, speculative
    // execution, tracking, or P2P gossip so saturated nodes reject cleanly with zero side effects.
    let guard = retry_ctx.pool.try_acquire(retry_ctx.peer_ip)?;
    ensure_submission_active(cancel)?;
    let mut abi_cache = AbiCache::new(service, config, cancel);
    let packed = parse_packed_transaction_params(transaction, &mut abi_cache)?;
    ensure_submission_active(cancel)?;
    let pending = service
        .push_transaction_with_retry(&packed, retry_trx_num_blocks)
        .map_err(ApiError::into_transaction_failure)?;
    Ok(CoreRouteOutcome::PendingRetry { pending, guard })
}

/// `/v1/chain/get_transaction_id` (Spring `read_only::get_transaction_id`): the body is a
/// transaction, and the answer its id as a JSON string. Action `data` may be hex or, unlike
/// Spring, JSON decoded with the contract ABI.
fn handle_get_transaction_id(
    config: &HttpApiConfig,
    service: &dyn ChainApiService,
    body: &[u8],
    cancel: &AtomicBool,
) -> Result<(u16, Value), ApiError> {
    let params = parse_transaction_params(body)?;
    let mut abi_cache = AbiCache::new(service, config, cancel);
    let trx = parse_transaction_json(&params, &mut abi_cache)?;
    let id = trx
        .id()
        .map_err(|e| ApiError::Internal(format!("compute transaction id failed: {e}")))?;
    Ok((200, json!(id.to_string())))
}

/// `/v1/chain/compute_transaction` (Spring `read_only::compute_transaction`): the same
/// `{transaction_id, processed}` shape as `push_transaction`, answered `200`. Signatures are
/// optional. Unlike Spring (`return_failure_trace = true`), a transaction that fails answers
/// the error rather than a failure trace.
fn handle_compute_transaction(
    config: &HttpApiConfig,
    service: &dyn ChainApiService,
    body: &[u8],
    cancel: &AtomicBool,
) -> Result<(u16, Value), ApiError> {
    let params = parse_transaction_params(body)?;
    let mut abi_cache = AbiCache::new(service, config, cancel);
    let packed = parse_packed_transaction_params(params, &mut abi_cache)?;
    let trace = service.compute_transaction(&packed)?;
    let timing = service.timing_spec();
    let processed = format_transaction_trace(&trace, &timing, &mut abi_cache)?;
    Ok((
        200,
        json!({
            "transaction_id": trace.id.to_string(),
            "processed": processed,
        }),
    ))
}

fn handle_create_snapshot(service: &dyn ChainApiService) -> Result<(u16, Value), ApiError> {
    let snap = service.create_snapshot()?;
    Ok((
        201,
        json!({
            "head_block_id": snap.head_block_id.to_string(),
            "head_block_num": snap.head_block_num,
            "head_block_time": format_time_point_us(snap.head_block_time_us),
            "version": snap.version,
            "snapshot_name": snap.snapshot_name,
        }),
    ))
}

fn handle_update_runtime_options(
    service: &dyn ChainApiService,
    body: &[u8],
) -> Result<(u16, Value), ApiError> {
    // Only the five fields reflected by Spring's producer_plugin::runtime_options
    // use FC conversion. Keep the node's other keys strictly typed.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RuntimeOptionsParams<'a> {
        #[serde(borrow)]
        max_transaction_time: Option<&'a RawValue>,
        #[serde(borrow)]
        max_irreversible_block_age: Option<&'a RawValue>,
        #[serde(borrow)]
        produce_block_offset_ms: Option<&'a RawValue>,
        #[serde(borrow)]
        subjective_cpu_leeway_us: Option<&'a RawValue>,
        #[serde(borrow)]
        greylist_limit: Option<&'a RawValue>,
        produce_time_offset_us: Option<i32>,
        last_block_time_offset_us: Option<i32>,
        max_scheduled_transaction_time_per_block_ms: Option<i32>,
        cpu_effort_percent: Option<u32>,
        last_block_cpu_effort_percent: Option<u32>,
    }

    require_fc_object_body(body)?;
    // Keep the offending key in the operator's error for typos and duplicates.
    let params: RuntimeOptionsParams<'_> = serde_json::from_slice(body).map_err(|e| {
        ApiError::Spring(SpringRpcError::InvalidHttpRequest {
            http_code: 400,
            detail: format!("invalid runtime options JSON: {e}"),
        })
    })?;
    // Missing and null optionals both leave the live value alone. Narrow
    // before the writer validates the whole update against the chain timing.
    let int32 = |value: Option<&RawValue>| {
        value
            .map(|v| {
                fc_as_int64(v)
                    .map(|n| n as i32)
                    .ok_or_else(invalid_http_params)
            })
            .transpose()
    };
    let update = ProducerRuntimeOptionsUpdate {
        max_transaction_time: int32(params.max_transaction_time)?,
        max_irreversible_block_age: int32(params.max_irreversible_block_age)?,
        produce_block_offset_ms: int32(params.produce_block_offset_ms)?,
        subjective_cpu_leeway_us: int32(params.subjective_cpu_leeway_us)?,
        greylist_limit: params
            .greylist_limit
            .map(|v| {
                fc_as_uint64(v)
                    .map(|n| n as u32)
                    .ok_or_else(invalid_http_params)
            })
            .transpose()?,
        produce_time_offset_us: params.produce_time_offset_us,
        last_block_time_offset_us: params.last_block_time_offset_us,
        max_scheduled_transaction_time_per_block_ms: params
            .max_scheduled_transaction_time_per_block_ms,
        cpu_effort_percent: params.cpu_effort_percent,
        last_block_cpu_effort_percent: params.last_block_cpu_effort_percent,
    };
    service.producer_update_runtime_options(&update)?;
    Ok((201, json!({ "result": "ok" })))
}

fn handle_get_whitelist_blacklist(service: &dyn ChainApiService) -> Result<(u16, Value), ApiError> {
    let lists = service.producer_get_whitelist_blacklist()?;
    let actor_whitelist: Vec<String> = lists
        .actor_whitelist
        .iter()
        .map(ToString::to_string)
        .collect();
    let actor_blacklist: Vec<String> = lists
        .actor_blacklist
        .iter()
        .map(ToString::to_string)
        .collect();
    let contract_whitelist: Vec<String> = lists
        .contract_whitelist
        .iter()
        .map(ToString::to_string)
        .collect();
    let contract_blacklist: Vec<String> = lists
        .contract_blacklist
        .iter()
        .map(ToString::to_string)
        .collect();
    let action_blacklist: Vec<[String; 2]> = lists
        .action_blacklist
        .iter()
        .map(|(code, act)| [code.to_string(), act.to_string()])
        .collect();
    let mut key_blacklist = Vec::with_capacity(lists.key_blacklist.len());
    for key in &lists.key_blacklist {
        key_blacklist.push(format_wire_public_key(key)?);
    }
    Ok((
        200,
        json!({
            "actor_whitelist": actor_whitelist,
            "actor_blacklist": actor_blacklist,
            "contract_whitelist": contract_whitelist,
            "contract_blacklist": contract_blacklist,
            "action_blacklist": action_blacklist,
            "key_blacklist": key_blacklist,
        }),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ActionBlacklistJsonEntry {
    Pair([String; 2]),
    ColonSpec(String),
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct SetWhitelistBlacklistRequest {
    actor_whitelist: Option<Vec<String>>,
    actor_blacklist: Option<Vec<String>>,
    contract_whitelist: Option<Vec<String>>,
    contract_blacklist: Option<Vec<String>>,
    action_blacklist: Option<Vec<ActionBlacklistJsonEntry>>,
    key_blacklist: Option<Vec<String>>,
}

fn parse_name_set_for_api(field: &'static str, raw: &[String]) -> Result<BTreeSet<Name>, ApiError> {
    let mut out = BTreeSet::new();
    for entry in raw {
        let name = parse_filter_name(field, entry)
            .map_err(|e| ApiError::Spring(SpringRpcError::NameTypeException(e.to_string())))?;
        out.insert(name);
    }
    Ok(out)
}

fn handle_set_whitelist_blacklist(
    service: &dyn ChainApiService,
    body: &[u8],
) -> Result<(u16, Value), ApiError> {
    let req: SetWhitelistBlacklistRequest = if body.is_empty() {
        SetWhitelistBlacklistRequest::default()
    } else {
        serde_json::from_slice(body)
            .map_err(|e| ApiError::BadRequest(format!("invalid whitelist/blacklist JSON: {e}")))?
    };
    if req.actor_whitelist.is_none()
        && req.actor_blacklist.is_none()
        && req.contract_whitelist.is_none()
        && req.contract_blacklist.is_none()
        && req.action_blacklist.is_none()
        && req.key_blacklist.is_none()
    {
        return Err(ApiError::BadRequest(
            "set_whitelist_blacklist requires at least one list field".into(),
        ));
    }

    let actor_whitelist = match req.actor_whitelist {
        Some(ref v) => Some(parse_name_set_for_api("actor_whitelist", v)?),
        None => None,
    };
    let actor_blacklist = match req.actor_blacklist {
        Some(ref v) => Some(parse_name_set_for_api("actor_blacklist", v)?),
        None => None,
    };
    let contract_whitelist = match req.contract_whitelist {
        Some(ref v) => Some(parse_name_set_for_api("contract_whitelist", v)?),
        None => None,
    };
    let contract_blacklist = match req.contract_blacklist {
        Some(ref v) => Some(parse_name_set_for_api("contract_blacklist", v)?),
        None => None,
    };
    let action_blacklist = match req.action_blacklist {
        Some(entries) => {
            let mut set = BTreeSet::new();
            for entry in entries {
                let pair = match entry {
                    ActionBlacklistJsonEntry::Pair([code_s, act_s]) => {
                        let code = parse_filter_name("action_blacklist", &code_s).map_err(|e| {
                            ApiError::Spring(SpringRpcError::NameTypeException(e.to_string()))
                        })?;
                        let act = parse_filter_name("action_blacklist", &act_s).map_err(|e| {
                            ApiError::Spring(SpringRpcError::NameTypeException(e.to_string()))
                        })?;
                        (code, act)
                    }
                    ActionBlacklistJsonEntry::ColonSpec(spec) => {
                        parse_action_blacklist_entry(&spec)
                            .map_err(|e| ApiError::BadRequest(e.to_string()))?
                    }
                };
                set.insert(pair);
            }
            Some(set)
        }
        None => None,
    };
    let key_blacklist = match req.key_blacklist {
        Some(entries) => {
            let mut set = BTreeSet::new();
            for raw in entries {
                let key = parse_filter_public_key(&raw).map_err(|e| {
                    ApiError::Spring(SpringRpcError::PublicKeyTypeException(e.to_string()))
                })?;
                set.insert(key);
            }
            Some(set)
        }
        None => None,
    };

    let update = WhitelistBlacklistUpdate {
        actor_whitelist,
        actor_blacklist,
        contract_whitelist,
        contract_blacklist,
        action_blacklist,
        key_blacklist,
    };
    service.producer_set_whitelist_blacklist(&update)?;
    Ok((201, json!({ "result": "ok" })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GreylistAccountsRequest {
    accounts: Vec<String>,
}

fn handle_get_greylist(service: &dyn ChainApiService) -> Result<(u16, Value), ApiError> {
    let accounts: Vec<String> = service
        .producer_get_greylist()?
        .into_iter()
        .map(|n| n.to_string())
        .collect();
    Ok((200, json!({ "accounts": accounts })))
}

fn handle_add_greylist_accounts(
    service: &dyn ChainApiService,
    body: &[u8],
) -> Result<(u16, Value), ApiError> {
    let req: GreylistAccountsRequest = serde_json::from_slice(body)
        .map_err(|e| ApiError::BadRequest(format!("invalid greylist accounts JSON: {e}")))?;
    let accounts: Vec<Name> = parse_name_set_for_api("accounts", &req.accounts)?
        .into_iter()
        .collect();
    service.producer_add_greylist_accounts(&accounts)?;
    Ok((201, json!({ "result": "ok" })))
}

fn handle_remove_greylist_accounts(
    service: &dyn ChainApiService,
    body: &[u8],
) -> Result<(u16, Value), ApiError> {
    let req: GreylistAccountsRequest = serde_json::from_slice(body)
        .map_err(|e| ApiError::BadRequest(format!("invalid greylist accounts JSON: {e}")))?;
    let accounts: Vec<Name> = parse_name_set_for_api("accounts", &req.accounts)?
        .into_iter()
        .collect();
    service.producer_remove_greylist_accounts(&accounts)?;
    Ok((201, json!({ "result": "ok" })))
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct GetSubjectiveBillingRequest {
    account: Option<String>,
}

fn handle_get_subjective_billing(
    service: &dyn ChainApiService,
    body: &[u8],
) -> Result<(u16, Value), ApiError> {
    let req: GetSubjectiveBillingRequest = if body.is_empty() {
        GetSubjectiveBillingRequest::default()
    } else {
        serde_json::from_slice(body).map_err(|e| {
            ApiError::BadRequest(format!("invalid get_subjective_billing JSON: {e}"))
        })?
    };
    let account = match req.account {
        Some(ref raw) => Some(
            parse_filter_name("account", raw)
                .map_err(|e| ApiError::Spring(SpringRpcError::NameTypeException(e.to_string())))?,
        ),
        None => None,
    };
    let snap = service.producer_get_subjective_billing(account)?;
    let exempt: Vec<String> = snap
        .config
        .disable_subjective_account_billing
        .iter()
        .map(ToString::to_string)
        .collect();
    let mut out = Map::new();
    out.insert(
        "disable_subjective_billing".into(),
        json!(snap.config.disable_subjective_billing),
    );
    out.insert(
        "disable_subjective_api_billing".into(),
        json!(snap.config.disable_subjective_api_billing),
    );
    out.insert(
        "disable_subjective_p2p_billing".into(),
        json!(snap.config.disable_subjective_p2p_billing),
    );
    out.insert("disable_subjective_account_billing".into(), json!(exempt));
    out.insert(
        "subjective_cpu_leeway_us".into(),
        json!(snap.config.subjective_cpu_leeway_us),
    );
    out.insert(
        "subjective_account_max_failures".into(),
        json!(snap.config.subjective_account_max_failures),
    );
    out.insert(
        "subjective_account_max_failures_window_size".into(),
        json!(snap.config.subjective_account_max_failures_window_size),
    );
    out.insert(
        "subjective_account_decay_time_minutes".into(),
        json!(snap.config.subjective_account_decay_time_minutes),
    );
    out.insert("tracked_accounts".into(), json!(snap.tracked_accounts));
    out.insert(
        "pending_transactions".into(),
        json!(snap.pending_transactions),
    );
    if let Some(acct) = snap.account {
        out.insert(
            "account".into(),
            json!({
                "account": acct.account.to_string(),
                "exempt": acct.exempt,
                "subjective_cpu_bill_us": acct.subjective_cpu_bill_us,
                "raw_subjective_cpu_bill_us": acct.raw_subjective_cpu_bill_us,
                "pending_cpu_us": acct.pending_cpu_us,
                "decayed_failure_cpu_us": acct.decayed_failure_cpu_us,
                "failures_in_window": acct.failures_in_window,
                "throttled": acct.throttled,
                "leeway_debt_us": acct.leeway_debt_us,
            }),
        );
    }
    Ok((200, Value::Object(out)))
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct SetSubjectiveBillingRequest {
    disable_subjective_billing: Option<bool>,
    disable_subjective_api_billing: Option<bool>,
    disable_subjective_p2p_billing: Option<bool>,
    disable_subjective_account_billing: Option<Vec<String>>,
    add_exempt_accounts: Option<Vec<String>>,
    remove_exempt_accounts: Option<Vec<String>>,
    subjective_cpu_leeway_us: Option<i32>,
    subjective_account_max_failures: Option<u32>,
    subjective_account_max_failures_window_size: Option<u32>,
    subjective_account_decay_time_minutes: Option<u32>,
    clear_accounts: Option<Vec<String>>,
}

fn handle_set_subjective_billing(
    service: &dyn ChainApiService,
    body: &[u8],
) -> Result<(u16, Value), ApiError> {
    if body.is_empty() {
        return Err(ApiError::BadRequest(
            "set_subjective_billing requires at least one field to update".into(),
        ));
    }
    let req: SetSubjectiveBillingRequest = serde_json::from_slice(body)
        .map_err(|e| ApiError::BadRequest(format!("invalid set_subjective_billing JSON: {e}")))?;
    let disable_subjective_account_billing = match req.disable_subjective_account_billing {
        Some(ref list) => Some(parse_name_set_for_api(
            "disable_subjective_account_billing",
            list,
        )?),
        None => None,
    };
    let add_exempt_accounts = match req.add_exempt_accounts {
        Some(ref list) => parse_name_set_for_api("add_exempt_accounts", list)?
            .into_iter()
            .collect(),
        None => Vec::new(),
    };
    let remove_exempt_accounts = match req.remove_exempt_accounts {
        Some(ref list) => parse_name_set_for_api("remove_exempt_accounts", list)?
            .into_iter()
            .collect(),
        None => Vec::new(),
    };
    let clear_accounts = match req.clear_accounts {
        Some(ref list) => parse_name_set_for_api("clear_accounts", list)?
            .into_iter()
            .collect(),
        None => Vec::new(),
    };
    let update = SubjectiveBillingUpdate {
        disable_subjective_billing: req.disable_subjective_billing,
        disable_subjective_api_billing: req.disable_subjective_api_billing,
        disable_subjective_p2p_billing: req.disable_subjective_p2p_billing,
        disable_subjective_account_billing,
        add_exempt_accounts,
        remove_exempt_accounts,
        subjective_cpu_leeway_us: req.subjective_cpu_leeway_us,
        subjective_account_max_failures: req.subjective_account_max_failures,
        subjective_account_max_failures_window_size: req
            .subjective_account_max_failures_window_size,
        subjective_account_decay_time_minutes: req.subjective_account_decay_time_minutes,
        clear_accounts,
    };
    if update.is_empty() {
        return Err(ApiError::BadRequest(
            "set_subjective_billing requires at least one field to update".into(),
        ));
    }
    service.producer_set_subjective_billing(&update)?;
    Ok((201, json!({ "result": "ok" })))
}

fn handle_schedule_protocol_feature_activations(
    service: &dyn ChainApiService,
    body: &[u8],
) -> Result<(u16, Value), ApiError> {
    const MAX_SCHEDULED_PROTOCOL_FEATURES: usize = 256;

    let val: Value = serde_json::from_slice(body)
        .map_err(|e| ApiError::BadRequest(format!("invalid JSON body: {e}")))?;
    let arr = val
        .get("protocol_features_to_activate")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            ApiError::BadRequest("missing array field 'protocol_features_to_activate'".into())
        })?;
    if arr.len() > MAX_SCHEDULED_PROTOCOL_FEATURES {
        return Err(ApiError::BadRequest(format!(
            "protocol_features_to_activate length {} exceeds maximum {MAX_SCHEDULED_PROTOCOL_FEATURES}",
            arr.len()
        )));
    }
    let mut digests = Vec::with_capacity(arr.len());
    for item in arr {
        let hex_str = item.as_str().ok_or_else(|| {
            ApiError::BadRequest("protocol_features_to_activate entries must be hex strings".into())
        })?;
        let digest = Checksum256::from_str(hex_str).map_err(|e| {
            ApiError::BadRequest(format!("invalid feature digest '{hex_str}': {e}"))
        })?;
        digests.push(digest);
    }
    service.producer_schedule_protocol_feature_activations(&digests)?;
    Ok((201, json!({ "result": "ok" })))
}

fn handle_producer_drain(
    service: &dyn ChainApiService,
    body: &[u8],
) -> Result<(u16, Value), ApiError> {
    let trimmed = std::str::from_utf8(body)
        .map_err(|e| ApiError::BadRequest(format!("invalid UTF-8 body: {e}")))?
        .trim();
    let req: ProducerDrainRequest = if trimmed.is_empty() {
        ProducerDrainRequest::default()
    } else {
        serde_json::from_str(trimmed)
            .map_err(|e| ApiError::BadRequest(format!("invalid JSON body: {e}")))?
    };
    let status = service.producer_drain(&req)?;
    let http_code = match status.state {
        ProducerDrainState::Armed => 202,
        ProducerDrainState::Idle | ProducerDrainState::Exiting => 200,
    };
    let val = serde_json::to_value(status).map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok((http_code, val))
}

// ============================================================================
// Off-thread per-request `rs_abieos` ABI cache & JSON formatters/parsers
// ============================================================================

/// The ABIs of one request: handles come from the worker's pool ([`RequestAbis`]) and carry
/// Spring's per-call `abi-serializer-max-time-ms` deadline; decoding stops once the request
/// was cancelled (PRR-045).
struct AbiCache<'a> {
    service: &'a dyn ChainApiService,
    abis: RequestAbis<'a>,
}

impl<'a> AbiCache<'a> {
    fn new(
        service: &'a dyn ChainApiService,
        config: &HttpApiConfig,
        cancel: &'a AtomicBool,
    ) -> Self {
        Self {
            service,
            abis: RequestAbis::new(
                config.abi_serializer_max_time_ms,
                service.timing_spec(),
                cancel,
            ),
        }
    }

    fn cancel(&self) -> &'a AtomicBool {
        self.abis.cancel()
    }

    /// The cached ABI entry for `account`: `Ok(None)` without an ABI, `Err` when it does not parse.
    fn try_get_mut(&mut self, account: Name) -> Result<Option<&mut AbiEntry>, String> {
        let service = self.service;
        self.abis
            .handle(account, || service.get_abi_bytes(account).ok())
    }

    /// The cached ABI entry for `account`, or `None` without a usable ABI (or once cancelled).
    fn get_mut(&mut self, account: Name) -> Option<&mut AbiEntry> {
        if self.abis.is_cancelled() {
            return None;
        }
        self.try_get_mut(account).ok().flatten()
    }

    /// Spring `abi_to_variant::add` for action data: any failure to decode (missing ABI or
    /// type, unpack error, `abi-serializer-max-time-ms` overrun) leaves the data as hex. A
    /// cancelled request skips decoding.
    fn decode_action_data(&mut self, act: &Action) -> Option<Value> {
        let cancel = self.cancel();
        let entry = self.get_mut(act.account)?;
        let ty = entry.type_for_action(act.name.as_u64())?.to_owned();
        abi_codec::bin_to_json_value(entry, &ty, &act.data, cancel).ok()
    }

    fn encode_action_data(
        &mut self,
        account: Name,
        action: Name,
        args: &Value,
    ) -> Result<Vec<u8>, ApiError> {
        if let Some(hex_str) = args.as_str() {
            return hex::decode(hex_str.trim())
                .map_err(|e| ApiError::BadRequest(format!("invalid hex action data: {e}")));
        }
        let args_json = serde_json::to_string(args)
            .map_err(|e| ApiError::BadRequest(format!("failed serializing action args: {e}")))?;
        let cancel = self.cancel();
        abi_codec::ensure_not_cancelled(cancel)
            .map_err(|e| e.into_api_error(&format!("encode {account}::{action}")))?;
        let entry = self.get_mut(account).ok_or_else(|| {
            ApiError::AbiError(format!(
                "cannot encode JSON action data for {account}::{action}: ABI unavailable"
            ))
        })?;
        let ty = entry
            .type_for_action(action.as_u64())
            .ok_or_else(|| {
                ApiError::AbiError(format!(
                    "action '{action}' not declared in ABI for '{account}'"
                ))
            })?
            .to_owned();
        abi_codec::json_to_bin(entry, &ty, &args_json, cancel)
            .map_err(|e| e.into_api_error(&format!("encode {account}::{action} failed")))
    }
}

fn format_signed_block_header_fields(
    signed: &SignedBlockHeader,
    timing: &TimingSpec,
) -> Result<Map<String, Value>, ApiError> {
    let mut obj = format_signed_block_header_base(&signed.header, timing)?;
    obj.insert(
        "header_extensions".into(),
        format_extensions_json(&signed.header.header_extensions),
    );
    obj.insert(
        "producer_signature".into(),
        json!(format_wire_signature(&signed.producer_signature)?),
    );
    Ok(obj)
}

/// Formats a signed block header for `POST /v1/chain/get_block`, mirroring Spring v1.2.2
/// `abi_to_variant::add(signed_block)`: known `header_extensions` (protocol feature activation,
/// producer schedule change, Savanna finality extension) are decoded into their structured
/// top-level JSON fields, falling back to raw `"header_extensions": [[tag, hex]]` only when
/// unknown or undecodable extension tags are present.
fn format_decoded_block_header_fields(
    signed: &SignedBlockHeader,
    timing: &TimingSpec,
) -> Result<Map<String, Value>, ApiError> {
    let mut obj = format_signed_block_header_base(&signed.header, timing)?;
    let mut unknown_exts: Vec<Extension> = Vec::new();
    for ext in &signed.header.header_extensions {
        match HeaderExtension::from_extension(ext) {
            Ok(HeaderExtension::ProtocolFeatureActivation(pfa)) => {
                let features: Vec<Value> = pfa
                    .protocol_features
                    .iter()
                    .map(|d| json!({ "feature_digest": d.to_string() }))
                    .collect();
                obj.insert("new_protocol_features".into(), Value::Array(features));
            }
            Ok(HeaderExtension::ProducerScheduleChange(sched)) => {
                obj.insert(
                    "new_producer_schedule".into(),
                    format_producer_authority_schedule(&sched.0)?,
                );
            }
            Ok(HeaderExtension::Finality(fin)) => {
                obj.insert(
                    "finality_extension".into(),
                    format_finality_extension(&fin, timing)?,
                );
            }
            Err(_) => {
                unknown_exts.push(ext.clone());
            }
        }
    }
    if !unknown_exts.is_empty() {
        obj.insert(
            "header_extensions".into(),
            format_extensions_json(&unknown_exts),
        );
    }
    obj.insert(
        "producer_signature".into(),
        json!(format_wire_signature(&signed.producer_signature)?),
    );
    Ok(obj)
}

fn format_signed_block_header_base(
    hdr: &antelope_primitives::BlockHeader,
    timing: &TimingSpec,
) -> Result<Map<String, Value>, ApiError> {
    let ts_us = timing.slot_to_timestamp_us(hdr.timestamp).unwrap_or(0);
    let new_producers = match &hdr.new_producers {
        None => Value::Null,
        Some(sched) => {
            let mut producers = Vec::with_capacity(sched.producers.len());
            for p in &sched.producers {
                producers.push(json!({
                    "producer_name": p.producer_name.to_string(),
                    "block_signing_key": format_wire_public_key(&p.block_signing_key)?,
                }));
            }
            json!({
                "version": sched.version,
                "producers": producers,
            })
        }
    };
    let mut obj = Map::new();
    obj.insert("timestamp".into(), json!(format_time_point_us(ts_us)));
    obj.insert("producer".into(), json!(hdr.producer.to_string()));
    obj.insert("confirmed".into(), json!(hdr.confirmed));
    obj.insert("previous".into(), json!(hdr.previous.to_string()));
    obj.insert(
        "transaction_mroot".into(),
        json!(hdr.transaction_mroot.to_string()),
    );
    obj.insert("action_mroot".into(), json!(hdr.action_mroot.to_string()));
    obj.insert("schedule_version".into(), json!(hdr.schedule_version));
    obj.insert("new_producers".into(), new_producers);
    Ok(obj)
}

/// Decodes Spring v1.2.2 `block_extensions` (`additional_signatures` ID 2, `qc_extension` ID 3)
/// into structured top-level fields on `POST /v1/chain/get_block`, falling back to raw
/// `"block_extensions": [[tag, hex]]` only for unknown/undecodable tags.
fn insert_decoded_block_extensions(
    obj: &mut Map<String, Value>,
    exts: &[Extension],
) -> Result<(), ApiError> {
    let mut unknown_exts: Vec<Extension> = Vec::new();
    for ext in exts {
        match BlockExtension::from_extension(ext) {
            Ok(BlockExtension::AdditionalBlockSignatures(add)) => {
                let mut sigs = Vec::with_capacity(add.signatures.len());
                for sig in &add.signatures {
                    sigs.push(Value::String(format_wire_signature(sig)?));
                }
                obj.insert(
                    "additional_signatures".into(),
                    json!({ "signatures": sigs }),
                );
            }
            Ok(BlockExtension::QuorumCertificate(qc_ext)) => {
                obj.insert(
                    "qc_extension".into(),
                    json!({ "qc": format_qc(&qc_ext.qc) }),
                );
            }
            Ok(BlockExtension::PqQuorumCertificate(_)) | Err(_) => {
                unknown_exts.push(ext.clone());
            }
        }
    }
    if !unknown_exts.is_empty() {
        obj.insert(
            "block_extensions".into(),
            format_extensions_json(&unknown_exts),
        );
    }
    Ok(())
}

fn format_producer_authority(pa: &ProducerAuthority) -> Result<Value, ApiError> {
    let auth_val = match &pa.authority {
        BlockSigningAuthority::V0(v0) => {
            let mut keys = Vec::with_capacity(v0.keys.len());
            for kw in &v0.keys {
                keys.push(json!({
                    "key": format_wire_public_key(&kw.key)?,
                    "weight": kw.weight,
                }));
            }
            json!([
                0,
                {
                    "threshold": v0.threshold,
                    "keys": keys,
                }
            ])
        }
    };
    Ok(json!({
        "producer_name": pa.producer_name.to_string(),
        "authority": auth_val,
    }))
}

fn format_producer_authority_schedule(
    sched: &ProducerAuthoritySchedule,
) -> Result<Value, ApiError> {
    let mut producers = Vec::with_capacity(sched.producers.len());
    for pa in &sched.producers {
        producers.push(format_producer_authority(pa)?);
    }
    Ok(json!({
        "version": sched.version,
        "producers": producers,
    }))
}

fn format_finalizer_authority(fa: &FinalizerAuthority) -> Value {
    json!({
        "description": fa.description,
        "weight": spring_u64_json(fa.weight),
        "public_key": bls_public_key_to_str(&BlsPublicKey(fa.public_key.0)),
    })
}

fn format_finalizer_policy(policy: &FinalizerPolicy) -> Value {
    let finalizers: Vec<Value> = policy
        .finalizers
        .iter()
        .map(format_finalizer_authority)
        .collect();
    json!({
        "generation": policy.generation,
        "threshold": spring_u64_json(policy.threshold),
        "finalizers": finalizers,
    })
}

fn format_finalizer_policy_diff(diff: &FinalizerPolicyDiff) -> Value {
    let insert_indexes: Vec<Value> = diff
        .finalizers_diff
        .insert_indexes
        .iter()
        .map(|(idx, fa)| json!([idx, format_finalizer_authority(fa)]))
        .collect();
    json!({
        "generation": diff.generation,
        "threshold": spring_u64_json(diff.threshold),
        "finalizers_diff": {
            "remove_indexes": diff.finalizers_diff.remove_indexes,
            "insert_indexes": insert_indexes,
        },
    })
}

fn format_proposer_policy_diff(
    diff: &ProposerPolicyDiff,
    timing: &TimingSpec,
) -> Result<Value, ApiError> {
    let ts_us = timing.slot_to_timestamp_us(diff.proposal_time).unwrap_or(0);
    let mut insert_indexes = Vec::with_capacity(diff.producer_auth_diff.insert_indexes.len());
    for (idx, pa) in &diff.producer_auth_diff.insert_indexes {
        insert_indexes.push(json!([idx, format_producer_authority(pa)?]));
    }
    Ok(json!({
        "version": diff.version,
        "proposal_time": format_time_point_us(ts_us),
        "producer_auth_diff": {
            "remove_indexes": diff.producer_auth_diff.remove_indexes,
            "insert_indexes": insert_indexes,
        },
    }))
}

fn format_finality_extension(
    ext: &FinalityExtension,
    timing: &TimingSpec,
) -> Result<Value, ApiError> {
    let mut obj = Map::new();
    obj.insert(
        "qc_claim".into(),
        json!({
            "block_num": ext.qc_claim.block_num,
            "is_strong_qc": ext.qc_claim.is_strong_qc,
        }),
    );
    if let Some(fdiff) = &ext.new_finalizer_policy_diff {
        obj.insert(
            "new_finalizer_policy_diff".into(),
            format_finalizer_policy_diff(fdiff),
        );
    }
    if let Some(pdiff) = &ext.new_proposer_policy_diff {
        obj.insert(
            "new_proposer_policy_diff".into(),
            format_proposer_policy_diff(pdiff, timing)?,
        );
    }
    Ok(Value::Object(obj))
}

/// Formats a [`DynamicBitset`] identically to Spring `boost::to_string(bs, r)` (MSB-first `'0'`/`'1'`).
fn format_dynamic_bitset(bs: &DynamicBitset) -> String {
    let mut s = String::with_capacity(bs.len());
    for i in (0..bs.len()).rev() {
        s.push(if bs.get(i) == Some(true) { '1' } else { '0' });
    }
    s
}

fn format_qc_sig(sig: &QcSig) -> Value {
    let mut obj = Map::new();
    if let Some(strong) = &sig.strong_votes {
        obj.insert(
            "strong_votes".into(),
            Value::String(format_dynamic_bitset(strong)),
        );
    }
    if let Some(weak) = &sig.weak_votes {
        obj.insert(
            "weak_votes".into(),
            Value::String(format_dynamic_bitset(weak)),
        );
    }
    obj.insert(
        "sig".into(),
        Value::String(bls_signature_to_str(&BlsSignature(sig.sig.0))),
    );
    Value::Object(obj)
}

fn format_qc(qc: &Qc) -> Value {
    let mut obj = Map::new();
    obj.insert("block_num".into(), json!(qc.block_num));
    obj.insert(
        "active_policy_sig".into(),
        format_qc_sig(&qc.active_policy_sig),
    );
    if let Some(pending) = &qc.pending_policy_sig {
        obj.insert("pending_policy_sig".into(), format_qc_sig(pending));
    }
    Value::Object(obj)
}

fn format_extensions_json(exts: &[Extension]) -> Value {
    let mut arr = Vec::with_capacity(exts.len());
    for e in exts {
        arr.push(json!([e.kind, hex::encode(&e.data)]));
    }
    Value::Array(arr)
}

fn format_tx_status(status: TransactionStatus) -> &'static str {
    match status {
        TransactionStatus::Executed => "executed",
        TransactionStatus::SoftFail => "soft_fail",
        TransactionStatus::HardFail => "hard_fail",
        TransactionStatus::Delayed => "delayed",
        TransactionStatus::Expired => "expired",
    }
}

fn format_compression(compression: CompressionType) -> &'static str {
    match compression {
        CompressionType::None => "none",
        CompressionType::Zlib => "zlib",
    }
}

fn format_transaction_receipt(
    receipt: &TransactionReceipt,
    raw: bool,
    abi_cache: &mut AbiCache<'_>,
) -> Result<Value, ApiError> {
    let trx_val = match &receipt.trx {
        // `get_raw_block` prints `signed_block` through `fc::variant`, which writes the
        // receipt's `std::variant<transaction_id_type, packed_transaction>` as `[index, value]`.
        TransactionReceiptTrx::Id(id) if raw => json!([0, id.to_string()]),
        TransactionReceiptTrx::Id(id) => Value::String(id.to_string()),
        TransactionReceiptTrx::Packed(pt) => {
            let mut sigs = Vec::with_capacity(pt.signatures.len());
            for s in &pt.signatures {
                sigs.push(Value::String(format_wire_signature(s)?));
            }
            if raw {
                json!([1, {
                    "signatures": sigs,
                    "compression": format_compression(pt.compression),
                    "packed_context_free_data": hex::encode(&pt.packed_context_free_data),
                    "packed_trx": hex::encode(&pt.packed_trx),
                }])
            } else {
                let id_str = pt
                    .id()
                    .map(|id| id.to_string())
                    .unwrap_or_else(|_| Checksum256::ZERO.to_string());
                let cfd_hex: Vec<Value> = pt
                    .unpack_context_free_data()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|b| Value::String(hex::encode(b)))
                    .collect();
                let unpacked_trx = pt
                    .unpack_transaction()
                    .ok()
                    .map(|t| format_transaction_json(&t, abi_cache));

                let mut trx_obj = Map::new();
                trx_obj.insert("id".into(), json!(id_str));
                trx_obj.insert("signatures".into(), Value::Array(sigs));
                trx_obj.insert(
                    "compression".into(),
                    json!(format_compression(pt.compression)),
                );
                trx_obj.insert(
                    "packed_context_free_data".into(),
                    json!(hex::encode(&pt.packed_context_free_data)),
                );
                trx_obj.insert("context_free_data".into(), Value::Array(cfd_hex));
                trx_obj.insert("packed_trx".into(), json!(hex::encode(&pt.packed_trx)));
                if let Some(trx_json) = unpacked_trx {
                    trx_obj.insert("transaction".into(), trx_json);
                }
                Value::Object(trx_obj)
            }
        }
    };

    Ok(json!({
        "status": format_tx_status(receipt.header.status),
        "cpu_usage_us": receipt.header.cpu_usage_us,
        "net_usage_words": receipt.header.net_usage_words.0,
        "trx": trx_val,
    }))
}

fn format_transaction_json(trx: &Transaction, abi_cache: &mut AbiCache<'_>) -> Value {
    let cf_actions: Vec<Value> = trx
        .context_free_actions
        .iter()
        .map(|a| format_action_json(a, abi_cache))
        .collect();
    let actions: Vec<Value> = trx
        .actions
        .iter()
        .map(|a| format_action_json(a, abi_cache))
        .collect();
    let mut out = json!({
        "expiration": format_time_point_sec(trx.header.expiration),
        "ref_block_num": trx.header.ref_block_num,
        "ref_block_prefix": trx.header.ref_block_prefix,
        "max_net_usage_words": trx.header.max_net_usage_words.0,
        "max_cpu_usage_ms": trx.header.max_cpu_usage_ms,
        "delay_sec": trx.header.delay_sec.0,
        "context_free_actions": cf_actions,
        "actions": actions,
    });
    if let Some(generation) = deferred_transaction_generation_json(&trx.transaction_extensions) {
        out["deferred_transaction_generation"] = generation;
    }
    out
}

/// Spring's `abi_serializer` prints a transaction without its raw `transaction_extensions`;
/// only `deferred_transaction_generation_context` (extension 0) is decoded and printed
/// (`abi_serializer.hpp`, `add(..., const transaction&, ...)`).
fn deferred_transaction_generation_json(exts: &[Extension]) -> Option<Value> {
    let data = &exts.iter().find(|e| e.kind == 0)?.data;
    let (trx_id, rest) = data.split_first_chunk::<32>()?;
    let (sender_id, rest) = rest.split_first_chunk::<16>()?;
    let (sender, _) = rest.split_first_chunk::<8>()?;
    Some(json!({
        "sender_trx_id": Checksum256::from(*trx_id).to_string(),
        "sender_id": u128::from_le_bytes(*sender_id).to_string(),
        "sender": Name::from_raw(u64::from_le_bytes(*sender)).to_string(),
    }))
}

fn format_action_json(act: &Action, abi_cache: &mut AbiCache<'_>) -> Value {
    format_action_json_with_decoder(act, &mut |a| abi_cache.decode_action_data(a))
}

fn format_action_json_with_decoder(
    act: &Action,
    decode_action: &mut impl FnMut(&Action) -> Option<Value>,
) -> Value {
    let hex_data = hex::encode(&act.data);
    let data_val = decode_action(act).unwrap_or_else(|| Value::String(hex_data.clone()));
    let auth: Vec<Value> = act
        .authorization
        .iter()
        .map(|p| {
            json!({
                "actor": p.actor.to_string(),
                "permission": p.permission.to_string(),
            })
        })
        .collect();
    json!({
        "account": act.account.to_string(),
        "name": act.name.to_string(),
        "authorization": auth,
        "data": data_val,
        "hex_data": hex_data,
    })
}

fn format_transaction_trace(
    trace: &TransactionTrace,
    timing: &TimingSpec,
    abi_cache: &mut AbiCache<'_>,
) -> Result<Value, ApiError> {
    format_transaction_trace_with_decoder(trace, timing, &mut |act| {
        abi_cache.decode_action_data(act)
    })
}

/// Formats `{transaction_id, processed}` for `trace` using a caller-supplied ABI lookup closure
/// (used by [`crate::trx_retry::TrxRetryDb`] at block-apply time while the block's live ABI state
/// is current).
pub(crate) fn format_transaction_response_with_abi_lookup<F>(
    trace: &TransactionTrace,
    timing: &TimingSpec,
    abi_serializer_max_time_ms: Option<u64>,
    mut get_abi: F,
) -> Result<Value, ApiError>
where
    F: FnMut(Name) -> Option<Vec<u8>>,
{
    let never_cancel = AtomicBool::new(false);
    let mut abis = RequestAbis::new(abi_serializer_max_time_ms, *timing, &never_cancel);
    let processed = format_transaction_trace_with_decoder(trace, timing, &mut |act| {
        let entry = abis
            .handle(act.account, || get_abi(act.account))
            .ok()
            .flatten()?;
        let ty = entry.type_for_action(act.name.as_u64())?.to_owned();
        abi_codec::bin_to_json_value(entry, &ty, &act.data, &never_cancel).ok()
    })?;
    Ok(json!({
        "transaction_id": trace.id.to_string(),
        "processed": processed,
    }))
}

fn format_transaction_trace_with_decoder(
    trace: &TransactionTrace,
    timing: &TimingSpec,
    decode_action: &mut impl FnMut(&Action) -> Option<Value>,
) -> Result<Value, ApiError> {
    let block_time_us = timing.slot_to_timestamp_us(trace.block_time).unwrap_or(0);
    let receipt_val = match &trace.receipt {
        Some(r) => json!({
            "status": format_tx_status(r.status),
            "cpu_usage_us": r.cpu_usage_us,
            "net_usage_words": r.net_usage_words.0,
        }),
        None => Value::Null,
    };
    let mut actions = Vec::with_capacity(trace.action_traces.len());
    for at in &trace.action_traces {
        actions.push(format_action_trace_with_decoder(at, timing, decode_action));
    }
    Ok(json!({
        "id": trace.id.to_string(),
        "block_num": trace.block_num,
        "block_time": format_time_point_us(block_time_us),
        "producer_block_id": Value::Null,
        "receipt": receipt_val,
        "elapsed": trace.receipt.map_or(0, |r| r.cpu_usage_us),
        "net_usage": trace.net_usage,
        "scheduled": trace.scheduled,
        "action_traces": actions,
        "account_ram_delta": Value::Null,
        "except": Value::Null,
        "error_code": Value::Null,
    }))
}

fn format_action_trace_with_decoder(
    at: &ActionTrace,
    timing: &TimingSpec,
    decode_action: &mut impl FnMut(&Action) -> Option<Value>,
) -> Value {
    let block_time_us = timing.slot_to_timestamp_us(at.block_time).unwrap_or(0);
    let receipt_val = match &at.receipt {
        Some(r) => {
            let auth_seq: Vec<Value> = r
                .auth_sequence
                .iter()
                .map(|(acct, seq)| json!([acct.to_string(), seq]))
                .collect();
            json!({
                "receiver": r.receiver.to_string(),
                "act_digest": r.act_digest.to_string(),
                "global_sequence": r.global_sequence,
                "recv_sequence": r.recv_sequence,
                "auth_sequence": auth_seq,
                "code_sequence": r.code_sequence.0,
                "abi_sequence": r.abi_sequence.0,
            })
        }
        None => Value::Null,
    };
    let ram_deltas: Vec<Value> = at
        .account_ram_deltas
        .iter()
        .map(|(acct, delta)| {
            json!({
                "account": acct.to_string(),
                "delta": delta,
            })
        })
        .collect();

    let mut obj = Map::new();
    obj.insert("action_ordinal".into(), json!(at.action_ordinal));
    obj.insert(
        "creator_action_ordinal".into(),
        json!(at.creator_action_ordinal),
    );
    obj.insert(
        "closest_unnotified_ancestor_action_ordinal".into(),
        json!(at.closest_unnotified_ancestor_action_ordinal),
    );
    obj.insert("receipt".into(), receipt_val);
    obj.insert("receiver".into(), json!(at.receiver.to_string()));
    obj.insert(
        "act".into(),
        format_action_json_with_decoder(&at.act, decode_action),
    );
    obj.insert("context_free".into(), json!(at.context_free));
    obj.insert("elapsed".into(), json!(0));
    obj.insert("console".into(), json!(at.console));
    obj.insert("trx_id".into(), json!(at.trx_id.to_string()));
    obj.insert("block_num".into(), json!(at.block_num));
    obj.insert(
        "block_time".into(),
        json!(format_time_point_us(block_time_us)),
    );
    obj.insert("producer_block_id".into(), Value::Null);
    obj.insert("account_ram_deltas".into(), Value::Array(ram_deltas));
    obj.insert("except".into(), Value::Null);
    obj.insert("error_code".into(), Value::Null);
    if !at.return_value.is_empty() {
        obj.insert(
            "return_value_hex_data".into(),
            json!(hex::encode(&at.return_value)),
        );
    }
    Value::Object(obj)
}

fn format_resource_limit(limit: &AccountResourceLimit, timing: &TimingSpec) -> Value {
    let update_us = timing
        .slot_to_timestamp_us(BlockSlot::new(limit.last_usage_update_slot))
        .unwrap_or(0);
    json!({
        "used": spring_i64_json(limit.used),
        "available": spring_i64_json(limit.available),
        "max": spring_i64_json(limit.max),
        "last_usage_update_time": format_time_point_us(update_us),
        "current_used": spring_i64_json(limit.current_used),
    })
}

/// Default [`ChainApiService::get_account_details`]: composes [`ChainApiService::get_account`],
/// [`ChainApiService::get_abi_bytes`] and primary-key point lookups through
/// [`ChainApiService::get_table_rows_raw`] (separate calls, so not one state view), with no
/// `eosio.any` links (PRR-064).
pub fn compose_account_details<S: ChainApiService + ?Sized>(
    service: &S,
    query: &AccountDetailsQuery,
) -> Result<AccountDetails, ApiError> {
    let info = service.get_account(query.account)?;
    let eosio_abi = match service.get_abi_bytes(antelope_chain::EOSIO_ACCOUNT) {
        Ok(bytes) => bytes,
        Err(ApiError::UnknownAccount(_)) => Vec::new(),
        Err(e) => return Err(e),
    };
    let system = collect_account_system_rows(
        eosio_abi,
        query.account,
        query.expected_core_symbol,
        |code, scope, table, pk| -> Result<_, ApiError> {
            let req = TableRowsRequest {
                code,
                scope,
                table,
                index_position: 1,
                index_kind: TableIndexKind::Primary,
                lower_bound: Some(TableBoundKey::U64(pk)),
                upper_bound: Some(TableBoundKey::U64(pk)),
                limit: 1,
                reverse: false,
                show_payer: false,
            };
            Ok(service
                .get_table_rows_raw(&req)?
                .rows
                .into_iter()
                .find(|row| row.primary_key == pk)
                .map(|row| row.data))
        },
    )?;
    Ok(AccountDetails {
        info,
        eosio_any_linked_actions: Vec::new(),
        system,
        subjective_cpu_bill_limit: zero_subjective_cpu_bill_limit(),
    })
}

/// Spring `linked_action { account, optional<name> action }`: a contract-wide link (empty
/// `message_type`) has no `action` key.
fn format_linked_action(code: Name, action: Name) -> Value {
    let mut obj = Map::new();
    obj.insert("account".into(), json!(code.to_string()));
    if action != Name::EMPTY {
        obj.insert("action".into(), json!(action.to_string()));
    }
    Value::Object(obj)
}

fn format_account_permission(perm: &AccountPermissionInfo) -> Result<Value, ApiError> {
    let mut keys = Vec::with_capacity(perm.required_auth.keys.len());
    for kw in &perm.required_auth.keys {
        keys.push(json!({
            "key": format_wire_public_key(&kw.key)?,
            "weight": kw.weight,
        }));
    }
    let accounts: Vec<Value> = perm
        .required_auth
        .accounts
        .iter()
        .map(|aw| {
            json!({
                "permission": {
                    "actor": aw.permission.actor.to_string(),
                    "permission": aw.permission.permission.to_string(),
                },
                "weight": aw.weight,
            })
        })
        .collect();
    let waits: Vec<Value> = perm
        .required_auth
        .waits
        .iter()
        .map(|ww| {
            json!({
                "wait_sec": ww.wait_sec,
                "weight": ww.weight,
            })
        })
        .collect();
    let linked: Vec<Value> = perm
        .linked_actions
        .iter()
        .map(|(code, action)| format_linked_action(*code, *action))
        .collect();

    Ok(json!({
        "perm_name": perm.perm_name.to_string(),
        "parent": perm.parent.to_string(),
        "required_auth": {
            "threshold": perm.required_auth.threshold,
            "keys": keys,
            "accounts": accounts,
            "waits": waits,
        },
        "linked_actions": linked,
    }))
}

fn parse_table_scope(val: &Value) -> Result<u64, ApiError> {
    if let Some(n) = val.as_u64() {
        return Ok(n);
    }
    let Some(s) = val.as_str() else {
        return Err(ApiError::Spring(
            SpringRpcError::ContractTableQueryException(
                "'scope' must be an Antelope name string or unsigned integer".into(),
            ),
        ));
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    if let Some(hex_body) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        return u64::from_str_radix(hex_body, 16).map_err(|_| {
            ApiError::Spring(SpringRpcError::ContractTableQueryException(format!(
                "invalid hex scope '{trimmed}'"
            )))
        });
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit())
        && let Ok(n) = trimmed.parse::<u64>()
    {
        return Ok(n);
    }
    if let Ok(name) = Name::from_str(trimmed) {
        return Ok(name.as_u64());
    }
    if let Ok(sym) = symbol_code_to_u64(trimmed) {
        return Ok(sym);
    }
    Err(ApiError::Spring(
        SpringRpcError::ContractTableQueryException(format!(
            "invalid table scope '{trimmed}' (expected name, u64, 0x-hex, or symbol code)"
        )),
    ))
}

fn parse_table_bound_key(
    val: &Value,
    kind: TableIndexKind,
    key_type: &str,
    encode_type: &str,
) -> Result<TableBoundKey, ApiError> {
    let table_err =
        |msg: String| ApiError::Spring(SpringRpcError::ContractTableQueryException(msg));
    let kt = key_type.to_ascii_lowercase();
    match kind {
        TableIndexKind::Primary | TableIndexKind::SecondaryI64 => {
            if let Some(n) = val.as_u64() {
                return Ok(TableBoundKey::U64(n));
            }
            let Some(s) = val.as_str() else {
                return Err(table_err(
                    "bound key must be a string or unsigned integer".into(),
                ));
            };
            let t = s.trim();
            if kt == "name" {
                let n = Name::from_str(t)
                    .map(|n| n.as_u64())
                    .or_else(|_| t.parse::<u64>())
                    .map_err(|_| table_err(format!("invalid name bound '{t}'")))?;
                return Ok(TableBoundKey::U64(n));
            }
            if kt == "symbol_code" {
                return Ok(TableBoundKey::U64(
                    symbol_code_to_u64(t).map_err(|e| table_err(e.to_string()))?,
                ));
            }
            if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                let n = u64::from_str_radix(h, 16)
                    .map_err(|_| table_err(format!("invalid hex u64 bound '{t}'")))?;
                return Ok(TableBoundKey::U64(n));
            }
            if let Ok(n) = t.parse::<u64>() {
                return Ok(TableBoundKey::U64(n));
            }
            if let Ok(name) = Name::from_str(t) {
                return Ok(TableBoundKey::U64(name.as_u64()));
            }
            if let Ok(sym) = symbol_code_to_u64(t) {
                return Ok(TableBoundKey::U64(sym));
            }
            Err(table_err(format!("invalid u64/name bound key '{t}'")))
        }
        TableIndexKind::SecondaryI128 => {
            if let Some(n) = val.as_u64() {
                return Ok(TableBoundKey::U128(u128::from(n)));
            }
            let s = val
                .as_str()
                .ok_or_else(|| table_err("i128 bound key must be a string or integer".into()))?;
            let t = s.trim();
            let v = if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                u128::from_str_radix(h, 16)
                    .map_err(|_| table_err(format!("invalid hex i128 bound '{t}'")))?
            } else if encode_type == "hex" {
                u128::from_str_radix(t, 16)
                    .map_err(|_| table_err(format!("invalid hex i128 bound '{t}'")))?
            } else {
                t.parse::<u128>()
                    .map_err(|_| table_err(format!("invalid decimal i128 bound '{t}'")))?
            };
            Ok(TableBoundKey::U128(v))
        }
        TableIndexKind::SecondaryI256 => {
            let s = val
                .as_str()
                .ok_or_else(|| table_err("i256/sha256 bound key must be a hex string".into()))?;
            let raw_hex = s
                .trim()
                .strip_prefix("0x")
                .or_else(|| s.trim().strip_prefix("0X"))
                .unwrap_or_else(|| s.trim());
            let decoded = hex::decode(raw_hex)
                .map_err(|e| table_err(format!("invalid hex i256 bound '{s}': {e}")))?;
            let mut buf = [0u8; 32];
            if decoded.len() == 32 {
                buf.copy_from_slice(&decoded);
            } else if kt == "ripemd160" && decoded.len() == 20 {
                buf[..20].copy_from_slice(&decoded);
            } else {
                return Err(table_err(format!(
                    "i256/sha256 bound key must be 32 bytes (64 hex chars), got {} bytes",
                    decoded.len()
                )));
            }
            Ok(TableBoundKey::Key256(Key256::from_ship_bytes(buf).0))
        }
        TableIndexKind::SecondaryFloat64 => {
            let f = if let Some(f) = val.as_f64() {
                f
            } else if let Some(s) = val.as_str() {
                s.trim()
                    .parse::<f64>()
                    .map_err(|_| table_err(format!("invalid float64 bound '{s}'")))?
            } else {
                return Err(table_err(
                    "float64 bound key must be a number or numeric string".into(),
                ));
            };
            if f.is_nan() {
                return Err(table_err("NaN is not a valid float64 table bound".into()));
            }
            Ok(TableBoundKey::Float64Bits(f.to_bits()))
        }
        TableIndexKind::SecondaryFloat128 => {
            let s = val.as_str().ok_or_else(|| {
                table_err("float128 bound key must be a 16-byte hex string".into())
            })?;
            let raw_hex = s
                .trim()
                .strip_prefix("0x")
                .or_else(|| s.trim().strip_prefix("0X"))
                .unwrap_or_else(|| s.trim());
            let decoded = hex::decode(raw_hex)
                .map_err(|e| table_err(format!("invalid hex float128 bound '{s}': {e}")))?;
            let arr: [u8; 16] = decoded.try_into().map_err(|_| {
                table_err(format!(
                    "float128 bound key must be exactly 16 bytes (32 hex chars): '{s}'"
                ))
            })?;
            Ok(TableBoundKey::Float128Bits(arr))
        }
    }
}

// Keep FC scalars as tokens through wrappers and batches. As with Map<String, Value>,
// the last occurrence of a repeated field wins. Only action data needs a Value tree.
type TransactionParams<'a> = BTreeMap<String, &'a RawValue>;

fn parse_transaction_params(body: &[u8]) -> Result<TransactionParams<'_>, ApiError> {
    if body.is_empty() {
        return Ok(BTreeMap::new());
    }
    serde_json::from_slice(body).map_err(|e| {
        ApiError::Spring(SpringRpcError::ChainTypeException(format!(
            "expected JSON object request body: {e}"
        )))
    })
}

fn packed_transaction_error(message: impl Into<String>) -> ApiError {
    ApiError::Spring(SpringRpcError::PackedTransactionTypeException(
        message.into(),
    ))
}

// Spring's reflected compression_type accepts names or signed decimal strings.
// Unlike its int-backed enum cast, do not alias unrelated integers to 0 or 1.
fn parse_compression(value: &RawValue) -> Result<CompressionType, ApiError> {
    let tag = if value.get().starts_with('"') {
        let JsonStr(text) = serde_json::from_str(value.get())
            .map_err(|_| packed_transaction_error("invalid compression string"))?;
        match text.as_ref() {
            "none" => Some(0),
            "zlib" => Some(1),
            s => s.parse::<i64>().ok().map(|v| v as u64),
        }
    } else {
        // On the accepted range, as_int64 and as_uint64 truncate identically.
        fc_as_uint64(value)
    };
    match tag {
        Some(0) => Ok(CompressionType::None),
        Some(1) => Ok(CompressionType::Zlib),
        _ => Err(packed_transaction_error(
            "unsupported packed_transaction compression",
        )),
    }
}

fn parse_packed_transaction_params(
    mut params: TransactionParams<'_>,
    abi_cache: &mut AbiCache<'_>,
) -> Result<PackedTransaction, ApiError> {
    // Accept a bare envelope, a wrapped envelope, or our unpacked JSON shorthand.
    let mut unpacked = None;
    if !params.contains_key("packed_trx")
        && let Some(raw) = params.get("transaction")
    {
        let inner = parse_transaction_params(raw.get().as_bytes())?;
        if inner.contains_key("packed_trx") || inner.contains_key("transaction") {
            params = inner;
        } else {
            unpacked = Some(inner);
        }
    }

    let compression = match params.get("compression") {
        Some(raw) => parse_compression(raw)?,
        None if params.contains_key("packed_trx") => {
            return Err(packed_transaction_error("missing 'compression'"));
        }
        None => CompressionType::None,
    };
    let signatures = parse_signatures_field(&params)?;
    let packed_context_free_data = match params.get("packed_context_free_data") {
        Some(raw) if raw.get().starts_with('"') => {
            let JsonStr(s) = serde_json::from_str(raw.get())
                .map_err(|_| packed_transaction_error("invalid 'packed_context_free_data'"))?;
            hex::decode(s.trim()).map_err(|e| {
                packed_transaction_error(format!("invalid hex in 'packed_context_free_data': {e}"))
            })?
        }
        _ => Vec::new(),
    };

    // abi_serializer.hpp:882 uses wire bytes only for a nonempty string.
    let packed_trx = if let Some(raw) = params.get("packed_trx")
        && raw.get().starts_with('"')
        && raw.get() != r#""""# {
        let JsonStr(s) = serde_json::from_str(raw.get())
            .map_err(|_| packed_transaction_error("invalid 'packed_trx'"))?;
        hex::decode(s.trim())
            .map_err(|e| packed_transaction_error(format!("invalid hex in 'packed_trx': {e}")))?
    } else {
        let obj = if let Some(obj) = unpacked {
            obj
        } else if let Some(raw) = params.get("transaction") {
            parse_transaction_params(raw.get().as_bytes())?
        } else if params.contains_key("actions") && !params.contains_key("packed_trx") {
            params
        } else {
            return Err(packed_transaction_error(
                "expected 'packed_trx' or 'transaction' in request body",
            ));
        };
        let signed = SignedTransaction {
            transaction: parse_transaction_json(&obj, abi_cache)?,
            ..Default::default()
        };
        PackedTransaction::from_signed_transaction(&signed, compression)
            .map_err(|e| packed_transaction_error(format!("failed packing JSON transaction: {e}")))?
            .packed_trx
    };
    Ok(PackedTransaction {
        signatures,
        compression,
        packed_context_free_data,
        packed_trx,
    })
}

fn parse_signatures_field(obj: &TransactionParams<'_>) -> Result<Vec<WireSignature>, ApiError> {
    let Some(raw) = obj.get("signatures").filter(|v| v.get() != "null") else {
        return Ok(Vec::new());
    };
    let entries: Vec<JsonStr<'_>> = serde_json::from_str(raw.get())
        .map_err(|_| packed_transaction_error("'signatures' must be an array of strings"))?;
    entries
        .into_iter()
        .map(|JsonStr(s)| {
            parse_antelope_signature_str(&s)
                .map_err(|e| packed_transaction_error(format!("invalid signature '{s}': {e}")))
        })
        .collect()
}

fn parse_transaction_json(
    obj: &TransactionParams<'_>,
    abi_cache: &mut AbiCache<'_>,
) -> Result<Transaction, ApiError> {
    let expiration = match obj.get("expiration") {
        None => 0,
        Some(raw) => {
            let JsonStr(s) = serde_json::from_str(raw.get()).map_err(|_| {
                ApiError::BadRequest("'expiration' must be an ISO-8601 string".into())
            })?;
            parse_iso8601_to_sec(&s)?
        }
    };

    // FC narrows as_uint64 to the field width, including unsigned_int (varuint32).
    let uint = |field: &str| match obj.get(field) {
        None => Ok(0),
        Some(raw) => fc_as_uint64(raw)
            .ok_or_else(|| ApiError::BadRequest(format!("invalid unsigned integer '{field}'"))),
    };
    let header = TransactionHeader {
        expiration,
        ref_block_num: uint("ref_block_num")? as u16,
        ref_block_prefix: uint("ref_block_prefix")? as u32,
        max_net_usage_words: VarUint32(uint("max_net_usage_words")? as u32),
        max_cpu_usage_ms: uint("max_cpu_usage_ms")? as u8,
        delay_sec: VarUint32(uint("delay_sec")? as u32),
    };

    Ok(Transaction {
        header,
        context_free_actions: parse_actions_array(
            obj.get("context_free_actions").copied(),
            abi_cache,
        )?,
        actions: parse_actions_array(obj.get("actions").copied(), abi_cache)?,
        transaction_extensions: parse_extensions_opt(obj.get("transaction_extensions").copied())?,
    })
}

fn parse_actions_array(
    val: Option<&RawValue>,
    abi_cache: &mut AbiCache<'_>,
) -> Result<Vec<Action>, ApiError> {
    let Some(v) = val.filter(|v| v.get() != "null") else {
        return Ok(Vec::new());
    };
    let arr: Vec<Value> = serde_json::from_str(v.get())
        .map_err(|_| ApiError::BadRequest("actions field must be a JSON array".into()))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in &arr {
        let obj = item
            .as_object()
            .ok_or_else(|| ApiError::BadRequest("action entry must be a JSON object".into()))?;
        let account = parse_required_name(obj, "account")?;
        let name = parse_required_name(obj, "name")?;
        let mut authorization = Vec::new();
        if let Some(auth_arr) = obj.get("authorization").and_then(Value::as_array) {
            for a in auth_arr {
                let aobj = a.as_object().ok_or_else(|| {
                    ApiError::BadRequest("authorization entry must be a JSON object".into())
                })?;
                authorization.push(PermissionLevel {
                    actor: parse_required_name(aobj, "actor")?,
                    permission: parse_required_name(aobj, "permission")?,
                });
            }
        }
        let data = if let Some(hex_data) = obj.get("hex_data").and_then(Value::as_str) {
            hex::decode(hex_data.trim())
                .map_err(|e| ApiError::BadRequest(format!("invalid action hex_data: {e}")))?
        } else if let Some(data_val) = obj.get("data") {
            abi_cache.encode_action_data(account, name, data_val)?
        } else {
            Vec::new()
        };
        out.push(Action {
            account,
            name,
            authorization,
            data,
        });
    }
    Ok(out)
}

fn parse_extensions_opt(val: Option<&RawValue>) -> Result<Vec<Extension>, ApiError> {
    let Some(v) = val.filter(|v| v.get() != "null") else {
        return Ok(Vec::new());
    };
    let arr: Vec<&RawValue> = serde_json::from_str(v.get())
        .map_err(|_| ApiError::BadRequest("extensions field must be an array".into()))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let (id, data) = if item.get().starts_with('[') {
            serde_json::from_str::<(&RawValue, &RawValue)>(item.get())
                .map_err(|_| ApiError::BadRequest("extension tuple must have 2 elements".into()))?
        } else {
            // Preserve the node's object aliases for Spring's [type, hex] pair.
            let obj = parse_transaction_params(item.get().as_bytes())?;
            let id = obj
                .get("type")
                .or_else(|| obj.get("first"))
                .ok_or_else(|| ApiError::BadRequest("extension missing 'type'".into()))?;
            let data = obj
                .get("data")
                .or_else(|| obj.get("second"))
                .ok_or_else(|| ApiError::BadRequest("extension missing 'data'".into()))?;
            (*id, *data)
        };
        let kind = fc_as_uint64(id)
            .ok_or_else(|| ApiError::BadRequest("invalid transaction_extensions type".into()))?
            as u16;
        let JsonStr(hex_s) = serde_json::from_str(data.get())
            .map_err(|_| ApiError::BadRequest("extension data must be hex string".into()))?;
        let data = hex::decode(hex_s.trim())
            .map_err(|e| ApiError::BadRequest(format!("invalid extension hex: {e}")))?;
        out.push(Extension { kind, data });
    }
    Ok(out)
}

// ============================================================================
// Public Antelope time, public-key, and signature formatting helpers
// ============================================================================

/// Formats a Unix timestamp in microseconds into Spring's exact ISO-8601 UTC format
/// (`YYYY-MM-DDTHH:MM:SS.mmm`, no trailing `Z`).
#[must_use]
pub fn format_time_point_us(us: i64) -> String {
    let total_ms = us.div_euclid(1_000);
    let ms = total_ms.rem_euclid(1_000) as u32;
    let total_sec = total_ms.div_euclid(1_000);
    let sec_of_day = total_sec.rem_euclid(86_400) as u32;
    let days = total_sec.div_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = sec_of_day / 3_600;
    let minute = (sec_of_day % 3_600) / 60;
    let second = sec_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{ms:03}")
}

/// Formats Unix seconds (`fc::time_point_sec`) into Spring's `YYYY-MM-DDTHH:MM:SS` UTC format.
#[must_use]
pub fn format_time_point_sec(sec: u32) -> String {
    let total_sec = i64::from(sec);
    let sec_of_day = total_sec.rem_euclid(86_400) as u32;
    let days = total_sec.div_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = sec_of_day / 3_600;
    let minute = (sec_of_day % 3_600) / 60;
    let second = sec_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}")
}

/// Howard Hinnant's exact civil-date-from-days-since-1970-01-01 algorithm.
const fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

fn parse_iso8601_to_sec(ts: &str) -> Result<u32, ApiError> {
    let invalid = || ApiError::BadRequest("invalid ISO-8601 'expiration'".into());
    // time_point_sec discards subsecond precision. Validate the entire suffix first.
    let s = ts.strip_suffix('Z').unwrap_or(ts);
    let whole = match s.split_once(['.', ',']) {
        Some((whole, frac)) if !frac.is_empty() && frac.bytes().all(|b| b.is_ascii_digit()) => {
            whole
        }
        Some(_) => return Err(invalid()),
        None => s,
    };
    // Spring time.cpp:38-41 accepts both basic and extended ISO timestamps.
    let extended;
    let iso = match whole.len() {
        19 => whole,
        15 if whole.is_ascii() && whole.as_bytes()[8] == b'T' => {
            extended = format!(
                "{}-{}-{}T{}:{}:{}",
                &whole[..4],
                &whole[4..6],
                &whole[6..8],
                &whole[9..11],
                &whole[11..13],
                &whole[13..]
            );
            &extended
        }
        _ => return Err(invalid()),
    };
    let us = crate::genesis::parse_iso8601_to_us(iso).map_err(|_| invalid())?;
    u32::try_from(us / 1_000_000).map_err(|_| invalid())
}

/// Formats a [`WirePublicKey`] into canonical Spring v1.2.2 notation (`EOS...` for K1,
/// `PUB_R1_...` for R1, `PUB_WA_...` for WebAuthn, plus Alcor/PQ prefixes).
pub fn format_wire_public_key(key: &WirePublicKey) -> Result<String, ApiError> {
    match key {
        WirePublicKey::K1(_) | WirePublicKey::R1(_) | WirePublicKey::WebAuthn(_) => {
            let fc_bytes = key
                .to_fc_bytes()
                .map_err(|e| ApiError::Internal(format!("encode WirePublicKey failed: {e}")))?;
            let opts = CodecOptions::default().with_keys(abi_codec::spring_key_format_config());
            let mut handle = AbiHandle::builtin_only_with_options(opts)
                .map_err(|e| ApiError::Internal(format!("init public_key codec failed: {e}")))?;
            let json_str = handle
                .bin_to_json("public_key", &fc_bytes)
                .map_err(|e| ApiError::Internal(format!("format public_key failed: {e}")))?;
            serde_json::from_str::<String>(&json_str)
                .map_err(|e| ApiError::Internal(format!("unquote public_key JSON failed: {e}")))
        }
        WirePublicKey::Em(bytes) => Ok(format!(
            "PUB_EM_{}",
            alcor_strings::em_public_key_body(bytes)
        )),
        WirePublicKey::Ed(bytes) => Ok(format!("PUB_ED_{}", alcor_strings::ed_body(bytes))),
        WirePublicKey::Tr(bytes) => Ok(format!(
            "PUB_TR_{}",
            alcor_strings::em_public_key_body(bytes)
        )),
        WirePublicKey::MlDsa(bytes) => {
            Ok(antelope_crypto::MlDsaPublicKey::from_bytes(**bytes).to_pub_string())
        }
        WirePublicKey::MlDsa65(bytes) => {
            Ok(antelope_crypto::MlDsa65PublicKey::from_bytes(**bytes).to_pub_string())
        }
        WirePublicKey::FnDsa512(bytes) => {
            Ok(antelope_crypto::FnDsa512PublicKey::from_bytes(**bytes).to_pub_string())
        }
        WirePublicKey::FnDsa1024(bytes) => {
            Ok(antelope_crypto::FnDsa1024PublicKey::from_bytes(**bytes).to_pub_string())
        }
        WirePublicKey::Lms(bytes) => antelope_crypto::LmsPublicKey::from_bytes(bytes)
            .map(|pk| pk.to_pub_string())
            .map_err(|e| ApiError::Internal(format!("format PUB_LMS key failed: {e}"))),
    }
}

/// Parses a Spring public key string (`PUB_K1_...`, `PUB_R1_...`, `PUB_WA_...`, or legacy `EOS...`)
/// into [`WirePublicKey`] using `rs_abieos::AbiHandle::builtin_only()`.
pub fn parse_wire_public_key(s: &str) -> Result<WirePublicKey, ApiError> {
    let key_err = |msg: String| ApiError::Spring(SpringRpcError::PublicKeyTypeException(msg));
    let trimmed = s.trim();
    // `EM` / `ED` / `TR` wallet keys in their Spring string form (see `antelope_crypto::alcor_strings`).
    if let Some(body) = trimmed.strip_prefix("PUB_EM_") {
        let key = alcor_strings::parse_em_public_key_body(body)
            .map_err(|e| key_err(format!("invalid PUB_EM key '{trimmed}': {e}")))?;
        return Ok(WirePublicKey::Em(key));
    }
    if let Some(body) = trimmed.strip_prefix("PUB_ED_") {
        let key = alcor_strings::parse_ed_body(body, "ED public key")
            .map_err(|e| key_err(format!("invalid PUB_ED key '{trimmed}': {e}")))?;
        return Ok(WirePublicKey::Ed(key));
    }
    if let Some(body) = trimmed.strip_prefix("PUB_TR_") {
        let key = alcor_strings::parse_em_public_key_body(body)
            .map_err(|e| key_err(format!("invalid PUB_TR key '{trimmed}': {e}")))?;
        return Ok(WirePublicKey::Tr(key));
    }

    let quoted = serde_json::to_string(trimmed)
        .map_err(|e| key_err(format!("invalid public key string: {e}")))?;
    let opts = CodecOptions::default().with_keys(abi_codec::spring_key_format_config());
    let mut handle = AbiHandle::builtin_only_with_options(opts)
        .map_err(|e| key_err(format!("init public_key codec failed: {e}")))?;
    let fc_bytes = handle
        .json_to_bin("public_key", &quoted)
        .map_err(|e| key_err(format!("invalid Antelope public key '{trimmed}': {e}")))?;
    let mut reader = FcReader::new(&fc_bytes);
    WirePublicKey::fc_decode(&mut reader)
        .map_err(|e| key_err(format!("failed decoding WirePublicKey '{trimmed}': {e}")))
}

/// Formats a [`WireSignature`] into canonical Spring `SIG_K1_`/`SIG_R1_`/`SIG_WA_` notation
/// using `rs_abieos::AbiHandle::builtin_only()`.
pub fn format_wire_signature(sig: &WireSignature) -> Result<String, ApiError> {
    match sig {
        WireSignature::K1(_) | WireSignature::R1(_) | WireSignature::WebAuthn(_) => {
            let fc_bytes = sig
                .to_fc_bytes()
                .map_err(|e| ApiError::Internal(format!("encode WireSignature failed: {e}")))?;
            let mut handle = AbiHandle::builtin_only();
            let json_str = handle
                .bin_to_json("signature", &fc_bytes)
                .map_err(|e| ApiError::Internal(format!("format signature failed: {e}")))?;
            serde_json::from_str::<String>(&json_str)
                .map_err(|e| ApiError::Internal(format!("unquote signature JSON failed: {e}")))
        }
        WireSignature::Em(bytes) => Ok(format!(
            "SIG_EM_{}",
            alcor_strings::em_signature_body(bytes)
        )),
        WireSignature::Ed(bytes) => Ok(format!("SIG_ED_{}", alcor_strings::ed_body(bytes))),
        WireSignature::Tr(bytes) => Ok(format!(
            "SIG_TR_{}",
            alcor_strings::em_signature_body(bytes)
        )),
        WireSignature::MlDsa { sig, .. } => {
            Ok(antelope_crypto::MlDsaSignature::from_bytes(**sig).to_sig_string())
        }
        WireSignature::MlDsa65 { sig, .. } => {
            Ok(antelope_crypto::MlDsa65Signature::from_bytes(**sig).to_sig_string())
        }
        WireSignature::FnDsa512 { sig, .. } => {
            Ok(antelope_crypto::FnDsa512Signature::from_bytes(**sig).to_sig_string())
        }
        WireSignature::FnDsa1024 { sig, .. } => {
            Ok(antelope_crypto::FnDsa1024Signature::from_bytes(**sig).to_sig_string())
        }
        WireSignature::Lms { sig, .. } => antelope_crypto::LmsSignature::from_bytes(sig)
            .map(|s| s.to_sig_string())
            .map_err(|e| ApiError::Internal(format!("format SIG_LMS signature failed: {e}"))),
    }
}

// ============================================================================
// Unit & loopback integration tests (real HTTP/1.1 TCP + real `rs_abieos` ABI)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tron_key_and_signature_strings_round_trip() {
        let compressed: [u8; 33] =
            hex::decode("038318535b54105d4a7aae60c08fc45f9687181b4fdfc625bd1a753fa7397fed75")
                .unwrap()
                .try_into()
                .unwrap();
        let key = WirePublicKey::Tr(compressed);
        let text = format_wire_public_key(&key).unwrap();
        assert!(text.starts_with("PUB_TR_04"), "{text}");
        assert_eq!(parse_wire_public_key(&text).unwrap(), key);
        assert!(parse_wire_public_key(&format!("PUB_TR_04{}", "ff".repeat(64))).is_err());

        let sig = WireSignature::Tr([0x07; 65]);
        let sig_text = format_wire_signature(&sig).unwrap();
        assert_eq!(sig_text, format!("SIG_TR_0x{}", "07".repeat(65)));
        assert_eq!(
            crate::rpc::parse_antelope_signature_str(&sig_text).unwrap(),
            sig
        );
    }

    /// A contract that is not compiled yet says nothing about the transaction, so the
    /// client must get the retryable deadline error and not an action failure.
    /// Spring's `find_permission` throws `invalid_permission` (`3090007`, HTTP `500`) for an
    /// empty actor or permission name. A well-formed permission that does not exist is
    /// `unsatisfied_authorization` (`3090003`, HTTP `401`).
    #[test]
    fn invalid_and_missing_permissions_get_springs_codes() {
        for (reason, code, status) in [
            (
                "block validation failed at height 10: Invalid permission alice@",
                3_090_007,
                500,
            ),
            (
                "block validation failed at height 10: non-existent permission alice@nosuchperm",
                3_090_003,
                401,
            ),
        ] {
            let err = classify_chain_validation_error(reason);
            assert_eq!(
                (err.fc_code(), err.http_status()),
                (code, status),
                "{reason}"
            );
        }
        assert_eq!(
            classify_chain_validation_error("Invalid permission @active").name(),
            "invalid_permission"
        );
    }

    #[test]
    fn a_busy_compiler_is_reported_as_a_deadline_and_not_as_an_action_failure() {
        for reason in [
            "compiler busy: alice is not compiled and no compilation could be started for it <= alice::write",
            "transaction deadline exceeded while alice was being compiled <= alice::write",
        ] {
            assert!(
                matches!(
                    classify_chain_validation_error(reason),
                    SpringRpcError::DeadlineException(_)
                ),
                "{reason}"
            );
        }
    }
    use std::sync::atomic::AtomicBool;

    use antelope_chain::{Authority, RawTableRow};
    use antelope_primitives::{ActionReceipt, BlockHeader, KeyWeight, TransactionReceiptHeader};

    #[test]
    fn failed_pushed_transaction_answers_500_like_spring() {
        let auth = ApiError::from(SpringRpcError::UnsatisfiedAuthorization("missing".into()))
            .into_transaction_failure();
        let (status, resp) = auth.to_spring_response("push_transaction");
        assert_eq!((status, resp.code), (500, 500));
        assert_eq!(resp.error.name, "unsatisfied_authorization");
        assert_eq!(resp.error.code, 3_090_003);

        let dup =
            ApiError::from(SpringRpcError::TxDuplicate("dup".into())).into_transaction_failure();
        assert_eq!(dup.to_spring_response("push_transaction").0, 409);
    }

    #[test]
    fn deferred_transaction_generation_is_decoded_like_spring() {
        let mut data = vec![0xab; 32];
        data.extend_from_slice(&7_u128.to_le_bytes());
        data.extend_from_slice(&Name::from_str("alice").unwrap().as_u64().to_le_bytes());
        let exts = vec![Extension { kind: 0, data }];
        assert_eq!(
            deferred_transaction_generation_json(&exts).unwrap(),
            json!({
                "sender_trx_id": "ab".repeat(32),
                "sender_id": "7",
                "sender": "alice",
            })
        );
        assert_eq!(deferred_transaction_generation_json(&[]), None);
    }

    const EOSIO_TOKEN_ABI_JSON: &str = r#"{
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

    struct MockChainService {
        timing: TimingSpec,
        token_abi_bin: Vec<u8>,
        sample_block: SignedBlock,
        supports_light_stream: bool,
        finalized: watch::Sender<u32>,
        available_blocks: std::ops::RangeInclusive<u32>,
        sample_key: WirePublicKey,
        delay_get_info: Option<Duration>,
        /// Served by `get_account_details` instead of the default composition (PRR-064).
        account_details: Option<AccountDetails>,
        /// `get_account_details` waits for a message (or a hang-up) here first (PRR-064).
        details_gate: Option<std::sync::Mutex<std::sync::mpsc::Receiver<()>>>,
        last_push_read_only: AtomicBool,
        snapshot_called: AtomicBool,
    }

    impl MockChainService {
        fn new() -> Self {
            let abieos = Abieos::new();
            let token_abi_bin = abieos
                .abi_json_to_bin(EOSIO_TOKEN_ABI_JSON)
                .expect("compile eosio.token ABI");

            let timing = TimingSpec {
                block_interval_ms: 500,
                epoch_ms: 946_684_800_000,
                blocks_per_round: 12,
            };

            let mut handle = AbiHandle::from_bin(&token_abi_bin).expect("load token ABI");
            let transfer_bin = handle
                .json_to_bin(
                    "transfer",
                    r#"{"from":"alice","to":"bob","quantity":"1.2500 TLOS","memo":"hello"}"#,
                )
                .expect("encode transfer");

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
                    account: Name::from_str("eosio.token").unwrap(),
                    name: Name::from_str("transfer").unwrap(),
                    authorization: vec![PermissionLevel {
                        actor: Name::from_str("alice").unwrap(),
                        permission: Name::from_str("active").unwrap(),
                    }],
                    data: transfer_bin,
                }],
                transaction_extensions: Vec::new(),
            };
            let packed = PackedTransaction {
                signatures: vec![WireSignature::K1([0x1fu8; 65])],
                compression: CompressionType::None,
                packed_context_free_data: Vec::new(),
                packed_trx: trx.to_fc_bytes().unwrap(),
            };

            let mut prev = [0u8; 32];
            prev[0..4].copy_from_slice(&99u32.to_be_bytes());
            let mut block = SignedBlock {
                signed_header: SignedBlockHeader {
                    header: BlockHeader {
                        timestamp: BlockSlot::new(100),
                        producer: Name::from_str("eosio").unwrap(),
                        confirmed: 0,
                        previous: Checksum256::from_bytes(prev),
                        transaction_mroot: Checksum256::ZERO,
                        action_mroot: Checksum256::ZERO,
                        schedule_version: BlockHeader::PROPER_SVNN_SCHEDULE_VERSION,
                        new_producers: None,
                        header_extensions: Vec::new(),
                    },
                    producer_signature: WireSignature::K1([0x20u8; 65]),
                },
                transactions: vec![TransactionReceipt {
                    header: TransactionReceiptHeader {
                        status: TransactionStatus::Executed,
                        cpu_usage_us: 250,
                        net_usage_words: VarUint32(16),
                    },
                    trx: TransactionReceiptTrx::Packed(Box::new(packed)),
                }],
                block_extensions: Vec::new(),
            };
            block.signed_header.header.transaction_mroot =
                block.compute_transaction_mroot().unwrap();

            // Valid 33-byte compressed secp256k1 generator point G.
            let sample_key = WirePublicKey::K1([
                0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce,
                0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81,
                0x5b, 0x16, 0xf8, 0x17, 0x98,
            ]);

            Self {
                timing,
                token_abi_bin,
                sample_block: block,
                supports_light_stream: true,
                finalized: watch::channel(99).0,
                available_blocks: 100..=100,
                sample_key,
                delay_get_info: None,
                account_details: None,
                details_gate: None,
                last_push_read_only: AtomicBool::new(false),
                snapshot_called: AtomicBool::new(false),
            }
        }
    }

    fn upgrade_request(addr: SocketAddr, from: u32) -> String {
        format!(
            "GET /v1/chain/light_stream?from={from} HTTP/1.1\r\nHost: {addr}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        )
    }

    async fn light_handshake(
        addr: SocketAddr,
        from: u32,
    ) -> (String, tokio::io::BufReader<TcpStream>) {
        use tokio::io::{AsyncBufReadExt, BufReader};
        let mut peer = TcpStream::connect(addr).await.unwrap();
        peer.write_all(upgrade_request(addr, from).as_bytes())
            .await
            .unwrap();
        let mut client = BufReader::new(peer);
        let mut headers = String::new();
        while !headers.ends_with("\r\n\r\n") {
            assert_ne!(client.read_line(&mut headers).await.unwrap(), 0);
        }
        (headers, client)
    }

    async fn open_light_socket(
        addr: SocketAddr,
        from: u32,
    ) -> crate::ship_server::WsFrameReader<tokio::io::BufReader<TcpStream>> {
        let (headers, client) = light_handshake(addr, from).await;
        assert!(headers.starts_with("HTTP/1.1 101"));
        assert!(headers.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
        crate::ship_server::WsFrameReader::new(client, false, 1024 * 1024)
    }

    #[tokio::test]
    async fn unsupported_light_stream_rejects_upgrade_and_omits_discovery() {
        let mut service = MockChainService::new();
        service.supports_light_stream = false;
        let service = Arc::new(service);
        // A finality subscription alone must not enable resumable streams.
        assert!(matches!(
            crate::light_stream::LightStream::open(service.clone(), Some(100)).await,
            Err(ApiError::NotFound(_))
        ));
        let mut config = HttpApiConfig::new("127.0.0.1:0".parse().unwrap());
        config.light_webtransport_url =
            Some("https://node.example:4433/v1/chain/light_stream".into());
        let server = HttpApiServer::bind(config, service).await.unwrap();
        let addr = server.local_addr();
        let (headers, _) = light_handshake(addr, 100).await;
        assert!(headers.starts_with("HTTP/1.1 404"), "{headers}");

        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let info = format!("http://{addr}{LIGHT_STREAM_INFO_PATH}");
        for request in [client.get(&info), client.post(&info)] {
            let response = request.send().await.unwrap();
            assert_eq!(response.status(), 404);
        }
        let listing: Value = client
            .get(format!("http://{addr}/v1/node/get_supported_apis"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let apis = listing["apis"].as_array().unwrap();
        assert!(!apis.iter().any(|api| api == LIGHT_STREAM_INFO_PATH));
        server.wait_stopped().await.unwrap();
    }

    #[tokio::test]
    async fn wait_stopped_releases_service_held_by_keep_alive_connections() {
        let service = Arc::new(MockChainService::new());
        let config = HttpApiConfig::new("127.0.0.1:0".parse().unwrap());
        let server = HttpApiServer::bind(config, service.clone()).await.unwrap();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let response = client
            .get(format!("http://{}/v1/chain/get_info", server.local_addr()))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let _: Value = response.json().await.unwrap();
        // Keep the client alive so the HTTP/1.1 connection stays pooled across shutdown.
        server.wait_stopped().await.unwrap();
        assert_eq!(
            Arc::strong_count(&service),
            1,
            "HTTP shutdown returned while a keep-alive connection still held the chain service"
        );
        drop(client);
    }

    #[tokio::test]
    async fn wait_stopped_returns_when_client_stalls_mid_request() {
        let service = Arc::new(MockChainService::new());
        let mut config = HttpApiConfig::new("127.0.0.1:0".parse().unwrap());
        config.request_timeout = Duration::from_millis(400);
        let read_deadline = config.request_timeout;
        let server = HttpApiServer::bind(config, service).await.unwrap();
        let mut client = TcpStream::connect(server.local_addr()).await.unwrap();
        client
            .write_all(b"GET /v1/chain/get_info HTTP/1.1\r\nHost: localhost\r\n")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        tokio::time::timeout(read_deadline, server.wait_stopped())
            .await
            .expect("wait_stopped must return within the request read deadline")
            .unwrap();
        drop(client);
    }

    #[tokio::test]
    async fn light_stream_bounds_websocket_replay_and_keeps_live_sessions_open() {
        use crate::ship_server::WsInboundMessage;

        let mut service = MockChainService::new();
        service.available_blocks = 1..=280;
        service.finalized.send_replace(140);
        let service = Arc::new(service);
        let config = HttpApiConfig::new("127.0.0.1:0".parse().unwrap());
        let server = HttpApiServer::bind(config, service.clone()).await.unwrap();
        let mut reader = open_light_socket(server.local_addr(), 1).await;
        for n in 1..=280 {
            if n == 129 {
                assert!(matches!(
                    reader.read_message().await.unwrap(),
                    WsInboundMessage::Close
                ));
                reader = open_light_socket(server.local_addr(), n).await;
            }
            if n > 140 {
                service.finalized.send_replace(n);
            }
            let WsInboundMessage::Text(bytes) = reader.read_message().await.unwrap() else {
                panic!("expected header {n}");
            };
            let frame: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(frame["data"]["block_num"], n);
        }
        server.wait_stopped().await.unwrap();
    }

    #[tokio::test]
    async fn light_stream_bounds_future_cursors_and_reports_origin_denial() {
        use crate::light_stream::LightStream;
        let service = Arc::new(MockChainService::new()); // finalized at 99
        assert!(
            LightStream::open(service.clone(), Some(1_099))
                .await
                .is_ok()
        );
        assert!(matches!(
            LightStream::open(service.clone(), Some(1_100)).await,
            Err(ApiError::BadRequest(_))
        ));
        let config = HttpApiConfig::new("127.0.0.1:0".parse().unwrap());
        let server = HttpApiServer::bind(config, service).await.unwrap();
        let response = reqwest::Client::new()
            .get(format!(
                "http://{}/v1/chain/light_stream",
                server.local_addr()
            ))
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
            .header("Origin", "https://another.example")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 403);
        server.wait_stopped().await.unwrap();
    }

    #[tokio::test]
    async fn light_stream_replays_waits_for_finality_and_reports_gaps() {
        use crate::ship_server::WsInboundMessage;
        use tokio::io::{AsyncBufReadExt, BufReader};

        let service = Arc::new(MockChainService::new());
        service.finalized.send_replace(95); // A faster peer already brought the client to 99.
        let mut config = HttpApiConfig::new("127.0.0.1:0".parse().unwrap());
        config.max_concurrent_requests = 1;
        let server = HttpApiServer::bind(config, service.clone()).await.unwrap();
        let addr = server.local_addr();
        let mut reader = open_light_socket(addr, 100).await;
        // One idle subscriber has consumed its stream slot; ordinary RPC is still usable.
        let mut second = TcpStream::connect(addr).await.unwrap();
        second
            .write_all(upgrade_request(addr, 100).as_bytes())
            .await
            .unwrap();
        let mut status = String::new();
        BufReader::new(second).read_line(&mut status).await.unwrap();
        assert!(status.starts_with("HTTP/1.1 503"));
        let expected = reqwest::Client::new()
            .post(format!("http://{addr}/v1/chain/get_block_header"))
            .json(&json!({"block_num_or_id":100,"include_extensions":true}))
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap();

        service.finalized.send_replace(100);
        let WsInboundMessage::Text(bytes) =
            tokio::time::timeout(Duration::from_secs(2), reader.read_message())
                .await
                .unwrap()
                .unwrap()
        else {
            panic!("missing finalized header");
        };
        let frame: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(frame, json!({"type":"header", "data":expected}));

        service.finalized.send_replace(101);
        let WsInboundMessage::Text(bytes) = reader.read_message().await.unwrap() else {
            panic!("missing terminal gap");
        };
        let frame: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(frame["type"], "error");
        assert!(matches!(
            reader.read_message().await.unwrap(),
            WsInboundMessage::Close
        ));
        server.wait_stopped().await.unwrap();
    }

    #[tokio::test]
    async fn light_webtransport_pushes_finalized_header_over_quic() {
        use crate::light_webtransport::{self, LightWebTransportConfig};
        use tokio::io::{AsyncBufReadExt, BufReader};
        use wtransport::{ClientConfig, Endpoint, Identity, endpoint::ConnectOptions};

        let dir = tempfile::tempdir().unwrap();
        let certificate = dir.path().join("cert.pem");
        let private_key = dir.path().join("key.pem");
        let identity = Identity::self_signed(["localhost"]).unwrap();
        identity
            .certificate_chain()
            .store_pemfile(&certificate)
            .await
            .unwrap();
        identity
            .private_key()
            .store_secret_pemfile(&private_key)
            .await
            .unwrap();
        let config = LightWebTransportConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            certificate: Some(certificate),
            private_key: Some(private_key),
            public_url: None,
        };
        let hash = identity.certificate_chain().as_slice()[0].hash();
        let server = light_webtransport::bind(&config).unwrap();
        assert!(server.certificate_sha256().is_none());
        let url = format!(
            "https://127.0.0.1:{}{}?from=100",
            server.local_addr().unwrap().port(),
            crate::light_stream::PATH
        );
        let client = Endpoint::client(
            ClientConfig::builder()
                .with_bind_default()
                .with_server_certificate_hashes([hash])
                .keep_alive_interval(Some(Duration::from_millis(50)))
                .build(),
        )
        .unwrap();
        let service = Arc::new(MockChainService::new());
        let (stop, stopped) = watch::channel(false);
        let allowed = "https://example.org";
        let task = tokio::spawn(light_webtransport::serve(
            server,
            service.clone(),
            Some(allowed.to_owned()),
            Duration::from_millis(500),
            stopped,
        ));
        tokio::time::timeout(Duration::from_secs(8), async {
            let connect = |origin| {
                ConnectOptions::builder(&url)
                    .add_header("origin", origin)
                    .build()
            };
            assert!(
                client
                    .connect(connect("https://other.example"))
                    .await
                    .is_err()
            );
            let conn = client.connect(connect(allowed)).await.unwrap();
            service.finalized.send_replace(100);
            let mut lines = BufReader::new(conn.accept_uni().await.unwrap()).lines();
            let first: Value =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(first["type"], "header");
            assert_eq!(first["data"]["block_num"], 100);
            // Even a QUIC connection receiving transport keepalives releases its slot when
            // the application stream makes no progress. The SDK can resume at the next height.
            assert!(lines.next_line().await.unwrap().is_none());
            stop.send_replace(true);
            task.await.unwrap();
            let _ = conn.closed().await;
        })
        .await
        .expect("WebTransport handshake, finalized header and shutdown");

        // A fresh receiver can already have observed the shutdown version at subscription time.
        // No further watch notification is needed to tear down the listener.
        let already_stopped = stop.subscribe();
        tokio::time::timeout(
            Duration::from_secs(1),
            light_webtransport::serve(
                light_webtransport::bind(&config).unwrap(),
                service,
                None,
                Duration::from_secs(60),
                already_stopped,
            ),
        )
        .await
        .expect("listener exits on pre-existing shutdown");
    }

    impl ChainApiService for MockChainService {
        fn supports_light_stream(&self) -> bool {
            self.supports_light_stream
        }

        fn subscribe_finalized(&self) -> Option<watch::Receiver<u32>> {
            Some(self.finalized.subscribe())
        }

        fn timing_spec(&self) -> TimingSpec {
            self.timing
        }

        fn get_info(&self) -> Result<ChainInfoSnapshot, ApiError> {
            if let Some(d) = self.delay_get_info {
                std::thread::sleep(d);
            }
            let head_id = self.sample_block.block_id().unwrap();
            Ok(ChainInfoSnapshot {
                chain_id: Checksum256::from_bytes([0x11; 32]),
                head_block_num: 100,
                head_block_id: head_id,
                head_block_slot: BlockSlot::new(100),
                head_block_time_us: self
                    .timing
                    .slot_to_timestamp_us(BlockSlot::new(100))
                    .unwrap(),
                head_block_producer: Name::from_str("eosio").unwrap(),
                last_irreversible_block_num: 98,
                last_irreversible_block_id: Checksum256::from_bytes([0x22; 32]),
                last_irreversible_block_time_us: Some(
                    self.timing
                        .slot_to_timestamp_us(BlockSlot::new(98))
                        .unwrap(),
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
            let id = self.sample_block.block_id().unwrap();
            match lookup {
                BlockLookup::Num(n) if self.available_blocks.contains(&n) => {
                    let mut block = self.sample_block.clone();
                    let mut previous = *block.signed_header.header.previous.as_bytes();
                    previous[..4].copy_from_slice(&(n - 1).to_be_bytes());
                    block.signed_header.header.previous = Checksum256::from_bytes(previous);
                    Ok(block)
                }
                BlockLookup::Id(q) if q == id => Ok(self.sample_block.clone()),
                other => Err(ApiError::UnknownBlock(format!("{other:?}"))),
            }
        }

        fn get_account_details(
            &self,
            query: &AccountDetailsQuery,
        ) -> Result<AccountDetails, ApiError> {
            if let Some(gate) = &self.details_gate {
                let _ = gate.lock().unwrap().recv();
            }
            match &self.account_details {
                Some(details) => Ok(details.clone()),
                None => compose_account_details(self, query),
            }
        }

        fn get_account(&self, account: Name) -> Result<AccountQueryInfo, ApiError> {
            if account != Name::from_str("alice").unwrap()
                && account != Name::from_str("eosio.token").unwrap()
            {
                return Err(ApiError::UnknownAccount(account.to_string()));
            }
            Ok(AccountQueryInfo {
                account_name: account,
                head_block_num: 100,
                head_block_time_us: self
                    .timing
                    .slot_to_timestamp_us(BlockSlot::new(100))
                    .unwrap(),
                privileged: false,
                last_code_update_us: 0,
                created_us: self.timing.slot_to_timestamp_us(BlockSlot::new(1)).unwrap(),
                ram_quota: 65_536,
                net_weight: 100,
                cpu_weight: 100,
                net_limit: AccountResourceLimit {
                    used: 128,
                    available: 4096,
                    max: 4224,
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
                ram_usage: 4096,
                permissions: vec![AccountPermissionInfo {
                    perm_name: Name::from_str("active").unwrap(),
                    parent: Name::from_str("owner").unwrap(),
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
                abi_bytes: if account == Name::from_str("eosio.token").unwrap() {
                    self.token_abi_bin.clone()
                } else {
                    Vec::new()
                },
                code_hash: Checksum256::from_bytes([0xab; 32]),
                vm_type: 0,
                vm_version: 0,
            })
        }

        fn get_abi_bytes(&self, account: Name) -> Result<Vec<u8>, ApiError> {
            // `eosio` carries a (token) ABI so `get_account` reports system fields (PRR-064).
            if account == Name::from_str("eosio.token").unwrap()
                || account == Name::from_str("eosio").unwrap()
            {
                Ok(self.token_abi_bin.clone())
            } else if account == Name::from_str("alice").unwrap() {
                Ok(Vec::new())
            } else {
                Err(ApiError::UnknownAccount(account.to_string()))
            }
        }

        fn get_code_hash(&self, account: Name) -> Result<Checksum256, ApiError> {
            if account == Name::from_str("eosio.token").unwrap() {
                Ok(Checksum256::from_bytes([0xab; 32]))
            } else {
                Err(ApiError::UnknownAccount(account.to_string()))
            }
        }

        fn get_raw_code_and_abi(&self, account: Name) -> Result<RawCodeAndAbi, ApiError> {
            if account != Name::from_str("eosio.token").unwrap() {
                return Err(ApiError::UnknownAccount(account.to_string()));
            }
            Ok(RawCodeAndAbi {
                account_name: account,
                code_hash: Checksum256::from_bytes([0xab; 32]),
                vm_type: 0,
                vm_version: 0,
                wasm: b"\0asm\x01\0\0\0".to_vec(),
                abi: self.token_abi_bin.clone(),
            })
        }

        fn get_consensus_parameters(&self) -> Result<ConsensusParameters, ApiError> {
            Ok(ConsensusParameters {
                chain_config: antelope_state::types::ChainConfig {
                    max_block_net_usage: 1_048_576,
                    max_action_return_value_size: 256,
                    ..Default::default()
                },
                action_return_value_active: false,
                wasm_config: Some(antelope_state::types::WasmConfig {
                    max_pages: 528,
                    ..Default::default()
                }),
            })
        }

        fn get_table_rows_raw(
            &self,
            req: &TableRowsRequest,
        ) -> Result<TableRowsRawResult, ApiError> {
            assert!(req.limit <= MAX_TABLE_ROWS_LIMIT);
            let mut row_bytes = [0u8; 16];
            row_bytes[0..8].copy_from_slice(&420_000i64.to_le_bytes());
            let sym = 4u64
                | (u64::from(b'T') << 8)
                | (u64::from(b'L') << 16)
                | (u64::from(b'O') << 24)
                | (u64::from(b'S') << 32);
            row_bytes[8..16].copy_from_slice(&sym.to_le_bytes());
            Ok(TableRowsRawResult {
                rows: vec![RawTableRow {
                    primary_key: sym >> 8,
                    payer: Name::from_str("alice").unwrap(),
                    data: row_bytes.to_vec(),
                }],
                more: false,
                next_key: String::new(),
            })
        }

        fn get_currency_balance(
            &self,
            _code: Name,
            account: Name,
            symbol_filter: Option<&str>,
        ) -> Result<Vec<Asset>, ApiError> {
            if account != Name::from_str("alice").unwrap() {
                return Ok(Vec::new());
            }
            let asset = Asset {
                amount: 420_000,
                precision: 4,
                symbol: "TLOS".into(),
            };
            if let Some(f) = symbol_filter
                && !f.eq_ignore_ascii_case("TLOS")
            {
                return Ok(Vec::new());
            }
            Ok(vec![asset])
        }

        fn get_currency_stats(
            &self,
            _code: Name,
            symbol: &str,
        ) -> Result<BTreeMap<String, CurrencyStats>, ApiError> {
            let mut map = BTreeMap::new();
            if symbol.eq_ignore_ascii_case("TLOS") {
                map.insert(
                    "TLOS".into(),
                    CurrencyStats {
                        supply: Asset {
                            amount: 10_000_000_000,
                            precision: 4,
                            symbol: "TLOS".into(),
                        },
                        max_supply: Asset {
                            amount: 100_000_000_000,
                            precision: 4,
                            symbol: "TLOS".into(),
                        },
                        issuer: Name::from_str("eosio").unwrap(),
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
                    primary_key: Name::from_str("eosio").unwrap().as_u64(),
                    payer: Name::from_str("eosio").unwrap(),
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

        fn push_transaction(
            &self,
            packed_trx: &PackedTransaction,
            read_only: bool,
        ) -> Result<TransactionTrace, ApiError> {
            self.last_push_read_only.store(read_only, Ordering::SeqCst);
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
                    console: "ok".into(),
                    trx_id: id,
                    block_num: 101,
                    block_time: BlockSlot::new(101),
                    account_ram_deltas: BTreeMap::new(),
                    return_value: Vec::new(),
                    elapsed_us: 0,
                    executed_wasm: false,
                }],
            })
        }

        fn create_snapshot(&self) -> Result<SnapshotCreatedInfo, ApiError> {
            self.snapshot_called.store(true, Ordering::SeqCst);
            Ok(SnapshotCreatedInfo {
                head_block_id: self.sample_block.block_id().unwrap(),
                head_block_num: 100,
                head_block_time_us: self
                    .timing
                    .slot_to_timestamp_us(BlockSlot::new(100))
                    .unwrap(),
                version: 8,
                snapshot_name: "snapshot-00000064.bin".into(),
            })
        }
    }

    #[test]
    fn time_point_and_public_key_roundtrip() {
        assert_eq!(
            format_time_point_us(946_684_800_000_000),
            "2000-01-01T00:00:00.000"
        );
        assert_eq!(
            format_time_point_us(946_684_800_500_000),
            "2000-01-01T00:00:00.500"
        );
        assert_eq!(format_time_point_sec(946_684_800), "2000-01-01T00:00:00");
        assert_eq!(
            parse_iso8601_to_sec("2000-01-01T00:00:00").unwrap(),
            946_684_800
        );

        let key = WirePublicKey::K1([
            0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce,
            0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81,
            0x5b, 0x16, 0xf8, 0x17, 0x98,
        ]);
        let formatted = format_wire_public_key(&key).expect("format K1");
        assert!(
            formatted.starts_with("EOS"),
            "Spring v1.2.2 formats K1 keys as legacy EOS..., got {formatted}"
        );
        let parsed = parse_wire_public_key(&formatted).expect("parse legacy EOS K1");
        assert_eq!(parsed, key);
        // `PUB_K1_...` modern format is still accepted on input.
        let mut modern_handle = AbiHandle::builtin_only();
        let pub_k1_json = modern_handle
            .bin_to_json("public_key", &key.to_fc_bytes().unwrap())
            .expect("format modern PUB_K1_");
        let pub_k1_str: String = serde_json::from_str(&pub_k1_json).unwrap();
        assert!(pub_k1_str.starts_with("PUB_K1_"), "{pub_k1_str}");
        let pub_k1_parsed =
            parse_wire_public_key(&pub_k1_str).expect("parse PUB_K1_ still accepted");
        assert_eq!(pub_k1_parsed, key);
    }

    #[test]
    fn wax_raw_block_tags_packed_and_scheduled_receipts_without_changing_get_block() {
        let vectors: Value = serde_json::from_str(include_str!(
            "../../../core/antelope-chain/tests/fixtures/wax_deferred_vectors.json"
        ))
        .unwrap();
        let mut svc = MockChainService::new();
        let cfg = HttpApiConfig::new("127.0.0.1:0".parse().unwrap());
        let cancel = AtomicBool::new(false);
        for case in ["setrand", "onerror"] {
            let bytes = hex::decode(vectors[case]["signed_block"].as_str().unwrap()).unwrap();
            svc.sample_block = SignedBlock::from_fc_bytes_exact(&bytes, "WAX block").unwrap();
            let body = json!({"block_num_or_id": vectors[case]["id"]}).to_string();
            let get = |raw| {
                handle_get_block(&cfg, &svc, body.as_bytes(), raw, &cancel)
                    .unwrap()
                    .1
            };
            let raw = get(true);
            let decoded = get(false);
            for (i, receipt) in svc.sample_block.transactions.iter().enumerate() {
                let wire = &raw["transactions"][i]["trx"];
                let expanded = &decoded["transactions"][i]["trx"];
                match &receipt.trx {
                    TransactionReceiptTrx::Packed(pt) => {
                        assert_eq!(wire.as_array().unwrap().len(), 2);
                        assert_eq!(wire[0], 1);
                        assert_eq!(wire[1]["packed_trx"], hex::encode(&pt.packed_trx));
                        assert!(wire[1].get("transaction").is_none());
                        assert_eq!(expanded["id"], pt.id().unwrap().to_string());
                    }
                    TransactionReceiptTrx::Id(id) => {
                        assert_eq!(*wire, json!([0, id.to_string()]));
                        assert_eq!(expanded, &id.to_string());
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn full_spring_endpoints_rs_abieos_and_rpc_block_client_interop() {
        let svc = Arc::new(MockChainService::new());
        let mut cfg = HttpApiConfig::new("127.0.0.1:0".parse().unwrap());
        cfg.cors_origin = Some("*".into());
        cfg.enable_account_queries = true;
        let handle = HttpApiServer::bind(cfg, Arc::clone(&svc) as Arc<dyn ChainApiService>)
            .await
            .expect("bind http server");
        let base = format!("http://{}", handle.local_addr());
        let client = reqwest::Client::new();

        // 1. GET /v1/chain/get_info & RpcBlockClient interoperability!
        let rpc_client = crate::rpc::RpcBlockClient::new(&base, Duration::from_secs(5)).unwrap();
        let info = rpc_client
            .get_info()
            .await
            .expect("RpcBlockClient::get_info");
        assert_eq!(info.head_block_num, 100);
        assert_eq!(info.last_irreversible_block_num, 98);
        let fetched_block = rpc_client
            .fetch_signed_block(100, &svc.timing)
            .await
            .expect("RpcBlockClient::fetch_signed_block via get_raw_block");
        assert_eq!(fetched_block.header.block_num(), 100);
        assert_eq!(fetched_block.transaction_count, 1);

        // 2. POST /v1/chain/get_block decodes action data via rs_abieos!
        let blk_resp: Value = client
            .post(format!("{base}/v1/chain/get_block"))
            .json(&json!({ "block_num_or_id": "100" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(blk_resp["block_num"], 100);
        assert_eq!(
            blk_resp["transactions"][0]["trx"]["transaction"]["actions"][0]["data"]["quantity"],
            "1.2500 TLOS"
        );

        // 3. POST /v1/chain/get_block_info & /v1/chain/get_block_header_state
        let binfo: Value = client
            .post(format!("{base}/v1/chain/get_block_info"))
            .json(&json!({ "block_num": 100 }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(binfo["ref_block_num"], 100);

        let bhdr: Value = client
            .post(format!("{base}/v1/chain/get_block_header_state"))
            .json(&json!({ "block_num_or_id": 100 }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(bhdr["block_num"], 100);

        // 4. POST /v1/chain/get_account
        let acct: Value = client
            .post(format!("{base}/v1/chain/get_account"))
            .json(&json!({ "account_name": "alice", "expected_core_symbol": "4,TLOS" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(acct["account_name"], "alice");
        assert_eq!(acct["core_liquid_balance"], "42.0000 TLOS");
        assert_eq!(acct["permissions"][0]["perm_name"], "active");

        // 5. ABI endpoints: get_abi, get_raw_abi, get_code_hash, get_raw_code_and_abi,
        //    abi_json_to_bin & abi_bin_to_json round-trip
        let abi_resp: Value = client
            .post(format!("{base}/v1/chain/get_abi"))
            .json(&json!({ "account_name": "eosio.token" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(abi_resp["abi"]["version"], "eosio::abi/1.1");

        let j2b: Value = client
            .post(format!("{base}/v1/chain/abi_json_to_bin"))
            .json(&json!({
                "code": "eosio.token",
                "action": "transfer",
                "args": { "from": "alice", "to": "bob", "quantity": "9.5000 TLOS", "memo": "hi" }
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let binargs = j2b["binargs"].as_str().unwrap();
        let b2j: Value = client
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
        assert_eq!(b2j["args"]["quantity"], "9.5000 TLOS");
        assert_eq!(b2j["args"]["memo"], "hi");

        // 6. get_table_rows (json=true decoded via rs_abieos, show_payer=true, json=false hex)
        let tbl_json: Value = client
            .post(format!("{base}/v1/chain/get_table_rows"))
            .json(&json!({
                "code": "eosio.token",
                "scope": "alice",
                "table": "accounts",
                "json": true,
                "show_payer": true,
                "limit": 99_999
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(tbl_json["rows"][0]["data"]["balance"], "42.0000 TLOS");
        assert_eq!(tbl_json["rows"][0]["payer"], "alice");

        // 7. get_currency_balance, get_currency_stats, get_producers, get_required_keys
        let bal: Value = client
            .post(format!("{base}/v1/chain/get_currency_balance"))
            .json(&json!({ "code": "eosio.token", "account": "alice", "symbol": "TLOS" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(bal, json!(["42.0000 TLOS"]));

        let stats: Value = client
            .post(format!("{base}/v1/chain/get_currency_stats"))
            .json(&json!({ "code": "eosio.token", "symbol": "TLOS" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(stats["TLOS"]["issuer"], "eosio");

        let prods: Value = client
            .post(format!("{base}/v1/chain/get_producers"))
            .json(&json!({ "json": false, "limit": 10 }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(prods["rows"][0], "deadbeef");

        let pub_str = format_wire_public_key(&svc.sample_key).unwrap();
        let req_keys: Value = client
            .post(format!("{base}/v1/chain/get_required_keys"))
            .json(&json!({
                "transaction": {
                    "expiration": "2026-01-01T00:00:00",
                    "ref_block_num": 1,
                    "ref_block_prefix": 2,
                    "actions": [{
                        "account": "eosio.token",
                        "name": "transfer",
                        "authorization": [{ "actor": "alice", "permission": "active" }],
                        "data": { "from": "alice", "to": "bob", "quantity": "1.0000 TLOS", "memo": "" }
                    }]
                },
                "available_keys": [pub_str]
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(req_keys["required_keys"][0], pub_str);

        // 8. push_transaction (202 Accepted) vs send_read_only_transaction (200 OK)
        let push_resp = client
            .post(format!("{base}/v1/chain/push_transaction"))
            .json(&json!({
                "signatures": [],
                "transaction": {
                    "expiration": "2026-01-01T00:00:00",
                    "actions": [{
                        "account": "eosio.token",
                        "name": "transfer",
                        "authorization": [{ "actor": "alice", "permission": "active" }],
                        "data": { "from": "alice", "to": "bob", "quantity": "1.0000 TLOS", "memo": "" }
                    }]
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(push_resp.status(), 202);
        assert!(!svc.last_push_read_only.load(Ordering::SeqCst));

        let ro_resp = client
            .post(format!("{base}/v1/chain/send_read_only_transaction"))
            .json(&json!({
                "transaction": {
                    "expiration": "2026-01-01T00:00:00",
                    "actions": [{
                        "account": "eosio.token",
                        "name": "transfer",
                        "authorization": [{ "actor": "alice", "permission": "active" }],
                        "data": { "from": "alice", "to": "bob", "quantity": "1.0000 TLOS", "memo": "" }
                    }]
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(ro_resp.status(), 200);
        assert!(svc.last_push_read_only.load(Ordering::SeqCst));

        // 9. get_supported_apis omits create_snapshot when disabled; create_snapshot returns 403!
        let apis: Value = client
            .get(format!("{base}/v1/node/get_supported_apis"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let api_list = apis["apis"].as_array().unwrap();
        assert!(api_list.iter().any(|api| api == LIGHT_STREAM_INFO_PATH));
        assert!(
            api_list
                .iter()
                .any(|v| v == "/v1/chain/get_accounts_by_authorizers")
        );
        assert!(!api_list.iter().any(|v| v == "/v1/producer/create_snapshot"));

        // Safe default `ChainApiService::get_accounts_by_authorizers` returns empty accounts
        // while request validation still enforces canonical Spring error codes.
        let authz_default: Value = client
            .post(format!("{base}/v1/chain/get_accounts_by_authorizers"))
            .json(&json!({ "accounts": ["alice", "bob@active"], "keys": [pub_str] }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(authz_default, json!({ "accounts": [] }));

        let authz_bad_name = client
            .post(format!("{base}/v1/chain/get_accounts_by_authorizers"))
            .json(&json!({ "accounts": ["INVALID!"] }))
            .send()
            .await
            .unwrap();
        assert_eq!(authz_bad_name.status(), 400);
        let authz_bad_name_err: SpringErrorResponse = authz_bad_name.json().await.unwrap();
        assert_eq!(authz_bad_name_err.error.code, 3_010_001);
        assert_eq!(authz_bad_name_err.error.name, "name_type_exception");

        let authz_bad_key = client
            .post(format!("{base}/v1/chain/get_accounts_by_authorizers"))
            .json(&json!({ "keys": ["NOT_A_KEY"] }))
            .send()
            .await
            .unwrap();
        assert_eq!(authz_bad_key.status(), 400);
        let authz_bad_key_err: SpringErrorResponse = authz_bad_key.json().await.unwrap();
        assert_eq!(authz_bad_key_err.error.code, 3_010_002);
        assert_eq!(authz_bad_key_err.error.name, "public_key_type_exception");

        let snap_denied = client
            .post(format!("{base}/v1/producer/create_snapshot"))
            .send()
            .await
            .unwrap();
        assert_eq!(snap_denied.status(), 403);
        assert!(!svc.snapshot_called.load(Ordering::SeqCst));

        handle.wait_stopped().await.expect("clean shutdown");
    }

    #[tokio::test]
    async fn stream_discovery_advertises_only_configured_public_transport() {
        const ENDPOINT: &str = "https://node.example:4433/v1/chain/light_stream";
        const PIN: &str = "e3ff75a855d410afb18228a3d76d5c7a3c56d5b4570e4b82b77d712a79a01e31";
        const ROTATED_PIN: &str =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let service = Arc::new(MockChainService::new());
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        for (endpoint, pin) in [
            (None, None),
            (Some(ENDPOINT), None),
            (Some(ENDPOINT), Some(PIN)),
        ] {
            let active_pin = pin.map(|value| watch::Sender::new(value.to_owned()));
            let mut config = HttpApiConfig::new("127.0.0.1:0".parse().unwrap());
            config.light_webtransport_url = endpoint.map(str::to_string);
            config.light_webtransport_certificate_sha256 =
                active_pin.as_ref().map(watch::Sender::subscribe);
            let server = HttpApiServer::bind(config, service.clone()).await.unwrap();
            let url = format!("http://{}{LIGHT_STREAM_INFO_PATH}", server.local_addr());
            let request = || async {
                let response = client.get(&url).send().await.unwrap();
                assert_eq!(response.status(), 200);
                assert_eq!(response.headers()["cache-control"], "no-store");
                response.json::<Value>().await.unwrap()
            };
            let expected = |pin: Option<&str>| {
                let mut info = json!({
                    "websocket_path": crate::light_stream::PATH,
                    "webtransport_url": endpoint,
                });
                if let Some(pin) = pin {
                    info["webtransport_certificate_sha256"] = json!(pin);
                }
                info
            };
            assert_eq!(request().await, expected(pin));
            if let Some(active_pin) = active_pin {
                active_pin.send_replace(ROTATED_PIN.to_owned());
                assert_eq!(request().await, expected(Some(ROTATED_PIN)));
            }
            server.wait_stopped().await.unwrap();
        }
        let mut config = HttpApiConfig {
            light_stream_allowed_origin: Some("https://eosrio.github.io".into()),
            ..Default::default()
        };
        assert!(config.validate().is_ok());
        config.light_stream_allowed_origin = Some("https://eosrio.github.io/path".into());
        assert!(config.validate().is_err());
    }

    fn supported_apis(cfg: &HttpApiConfig) -> Vec<String> {
        handle_get_supported_apis(cfg, true, true)["apis"]
            .as_array()
            .expect("apis array")
            .iter()
            .map(|v| v.as_str().expect("api string").to_owned())
            .collect()
    }

    fn get_account_json(svc: &MockChainService, body: &[u8]) -> (u16, Value) {
        let cfg = HttpApiConfig::new("127.0.0.1:0".parse().unwrap());
        let (status, bytes) =
            dispatch_http_request(&cfg, svc, "POST", "/v1/chain/get_account", body);
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    /// PRR-064: `get_account` renders Spring's system contract fields, `eosio.any` links and
    /// `subjective_cpu_bill_limit` from one state read. Before, the five system fields were
    /// always `null`, `eosio_any_linked_actions` always `[]`, `subjective_cpu_bill_limit` was
    /// missing and the balance matched on the symbol code only.
    #[test]
    fn prr064_get_account_renders_spring_system_fields() {
        use crate::account_system_rows::test_fixtures::{
            ALICE, SYS4, details_from_state, seeded_state,
        };
        let state = seeded_state(true);
        let query = AccountDetailsQuery {
            account: Name::from_str(ALICE).unwrap(),
            expected_core_symbol: None,
        };
        let mut svc = MockChainService::new();
        svc.account_details = Some(details_from_state(&state, &query));

        let (status, acct) = get_account_json(&svc, br#"{"account_name":"alice"}"#);
        assert_eq!(status, 200, "{acct}");
        assert_eq!(acct["core_liquid_balance"], "12.3456 SYS");
        assert_eq!(acct["total_resources"]["owner"], "alice");
        assert_eq!(acct["total_resources"]["net_weight"], "1.0000 SYS");
        assert_eq!(acct["total_resources"]["cpu_weight"], "2.0000 SYS");
        // Spring `fc::json` (`stringify_large_ints_and_doubles`) renders 64-bit ints within
        // `[-0xffffffff, 0xffffffff]` as JSON numbers and larger values as strings.
        assert_eq!(acct["total_resources"]["ram_bytes"], 8192);
        assert_eq!(acct["self_delegated_bandwidth"]["from"], "alice");
        assert_eq!(acct["refund_request"]["request_time"], 7);
        assert_eq!(acct["voter_info"]["producers"], json!(["bpa", "bpb"]));
        assert_eq!(acct["rex_info"]["vote_stake"], "3.0000 SYS");
        assert_eq!(
            acct["subjective_cpu_bill_limit"],
            json!({
                "used": 0,
                "available": 0,
                "max": 0,
                "last_usage_update_time": "2000-01-01T00:00:00.000",
                "current_used": 0
            })
        );
        let links = acct["eosio_any_linked_actions"].as_array().unwrap();
        assert_eq!(links.len(), 2, "{acct}");
        assert!(links.contains(&json!({ "account": "eosio.token", "action": "transfer" })));
        // A contract-wide link has no `action` key (Spring `optional<name>`).
        assert!(links.contains(&json!({ "account": "eosio.msig" })));

        // A malformed system row fails the request with an ABI error instead of `null`.
        let mut corrupt = details_from_state(&state, &query);
        corrupt.system.voter_info = Some(vec![0xFF; 3]);
        svc.account_details = Some(corrupt);
        let (status, err) = get_account_json(&svc, br#"{"account_name":"alice"}"#);
        assert_eq!(status, 500, "{err}");
        assert_eq!(err["error"]["code"], 3_015_000);

        // `expected_core_symbol` is a full Spring symbol: a bare code or a non-string fails
        // Spring's `parse_params`, which answers `invalid_http_request` (before, "SYS" was
        // accepted and matched any precision).
        for body in [
            br#"{"account_name":"alice","expected_core_symbol":"SYS"}"#.as_slice(),
            br#"{"account_name":"alice","expected_core_symbol":""}"#.as_slice(),
            br#"{"account_name":"alice","expected_core_symbol":4}"#.as_slice(),
        ] {
            let (status, err) = get_account_json(&svc, body);
            assert_eq!(status, 400, "{err}");
            assert_eq!(err["error"]["code"], 3_200_006, "{err}");
            assert_eq!(err["error"]["name"], "invalid_http_request", "{err}");
        }
        assert_eq!(parse_spring_symbol("4,SYS").unwrap(), SYS4);
    }

    /// PRR-064: once a request has timed out (408), the worker still decoding its account
    /// rows is cancelled instead of running to completion.
    #[tokio::test]
    async fn prr064_timed_out_get_account_cancels_its_decode() {
        use crate::account_system_rows::CANCELLED_RENDERS_FOR_TEST;
        use crate::account_system_rows::test_fixtures::{ALICE, details_from_state, seeded_state};
        // A core symbol no other test uses, so the probe only sees this request's decode.
        const PROBE: u64 = u64::from_le_bytes([4, b'P', b'R', b'B', b'X', b'Q', 0, 0]);
        let cancelled = || {
            CANCELLED_RENDERS_FOR_TEST
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(&PROBE)
        };
        let state = seeded_state(true);
        let query = AccountDetailsQuery {
            account: Name::from_str(ALICE).unwrap(),
            expected_core_symbol: None,
        };
        let (release, gate) = std::sync::mpsc::channel();
        let mut details = details_from_state(&state, &query);
        details.system.core_symbol = PROBE;
        let mut svc = MockChainService::new();
        svc.account_details = Some(details);
        svc.details_gate = Some(std::sync::Mutex::new(gate));
        let mut cfg = HttpApiConfig::new("127.0.0.1:0".parse().unwrap());
        cfg.request_timeout = Duration::from_millis(100);
        cfg.abi_serializer_max_time_ms = None;
        let handle = HttpApiServer::bind(cfg, Arc::new(svc)).await.unwrap();

        assert!(!cancelled());
        let resp = reqwest::Client::new()
            .post(format!(
                "http://{}/v1/chain/get_account",
                handle.local_addr()
            ))
            .json(&json!({ "account_name": "alice" }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 408);
        // The worker is still parked in the service; let it go on to decode.
        release.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !cancelled() {
            assert!(Instant::now() < deadline, "decode was never cancelled");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        handle.wait_stopped().await.unwrap();
    }

    #[test]
    fn prr044_account_queries_are_an_unknown_endpoint_unless_enabled() {
        const ROUTE: &str = "/v1/chain/get_accounts_by_authorizers";
        let svc = MockChainService::new();
        let body = br#"{"accounts":["alice"]}"#;

        // Default (Spring `enable-account-queries = false`): unknown endpoint, not advertised.
        let cfg = HttpApiConfig::new("127.0.0.1:0".parse().unwrap());
        assert!(!cfg.enable_account_queries);
        let (status, bytes) = dispatch_http_request(&cfg, &svc, "POST", ROUTE, body);
        assert_eq!(status, 404, "{}", String::from_utf8_lossy(&bytes));
        let err: SpringErrorResponse = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(err.error.name, "invalid_http_request");
        assert!(!supported_apis(&cfg).iter().any(|api| api == ROUTE));

        // Opt-in: routed and advertised in sorted position.
        let mut enabled = cfg.clone();
        enabled.enable_account_queries = true;
        let (status, bytes) = dispatch_http_request(&enabled, &svc, "POST", ROUTE, body);
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&bytes));
        let apis = supported_apis(&enabled);
        assert!(apis.iter().any(|api| api == ROUTE));
        let chain_apis: Vec<&String> = apis
            .iter()
            .filter(|api| api.starts_with("/v1/chain/"))
            .collect();
        let mut sorted = chain_apis.clone();
        sorted.sort();
        assert_eq!(chain_apis, sorted);
        // `handle_get_supported_apis` inserts the optional route with `binary_search`, which
        // needs the whole base list sorted and free of duplicates.
        assert!(
            cfg.route_registry
                .base_supported_apis()
                .windows(2)
                .all(|w| w[0] < w[1]),
            "the registry's base supported API listing must stay strictly sorted"
        );
    }

    fn post_json(svc: &MockChainService, route: &str, body: &Value) -> (u16, Value) {
        let cfg = HttpApiConfig::new("127.0.0.1:0".parse().unwrap());
        let body = serde_json::to_vec(body).unwrap();
        let (status, bytes) = dispatch_http_request(&cfg, svc, "POST", route, &body);
        let value = serde_json::from_slice(&bytes)
            .unwrap_or_else(|e| panic!("{route}: {e}: {}", String::from_utf8_lossy(&bytes)));
        (status, value)
    }

    #[test]
    fn block_info_looks_up_spring_uint32_heights() {
        let mut svc = MockChainService::new();
        svc.available_blocks = 1..=u32::MAX;
        let path = "/v1/chain/get_block_info";
        for (value, height) in [
            (json!(true), 1),
            (json!(1.5), 1),
            (json!("+1"), 1),
            (json!(format!("{:064}", 1)), 1),
            (json!(4_294_967_396_u64), 100),
            (json!(4_294_967_396.75), 100),
            (json!("4294967396"), 100),
            (json!(-4_294_967_196_i64), 100),
            (json!(-1), u32::MAX),
            (json!("-1"), u32::MAX),
            (json!(u64::MAX), u32::MAX),
            (json!("18446744073709551615"), u32::MAX),
            (json!("-18446744073709551615"), 1),
        ] {
            let req = json!({ "block_num": value });
            let (status, body) = post_json(&svc, path, &req);
            assert_eq!(status, 200, "{req}: {body}");
            assert_eq!(body["block_num"], height, "{req}: {body}");
        }

        // The only missing height in this service is zero. A miss is not a parse failure.
        for req in [
            json!({ "block_num": null }),
            json!({ "block_num": false }),
            json!({ "block_num": -0.5 }),
            json!({ "block_num": "-0" }),
            json!({ "block_num": i64::MIN }),
            json!({ "block_num": 4_294_967_296_u64 }),
            json!({ "block_num": "4294967296" }),
            json!({ "block_num_or_id": 100 }),
        ] {
            let (status, body) = post_json(&svc, path, &req);
            assert_eq!(status, 400, "{req}: {body}");
            assert_eq!(body["error"]["code"], 3_100_002, "{req}: {body}");
            assert_eq!(body["error"]["name"], "unknown_block_exception", "{req}");
        }
    }

    #[test]
    fn block_info_rejects_invalid_fc_inputs_before_lookup() {
        let svc = MockChainService::new();
        let cfg = HttpApiConfig::new("127.0.0.1:0".parse().unwrap());
        // Send literal tokens: round-tripping through Value loses exponent and overflow cases.
        let reject = |req: &str| {
            let (status, bytes) = dispatch_http_request(
                &cfg,
                &svc,
                "POST",
                "/v1/chain/get_block_info",
                req.as_bytes(),
            );
            let body: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(status, 400, "{req}: {body}");
            assert_eq!(body["error"]["code"], 3_200_006, "{req}: {body}");
            assert_eq!(body["error"]["name"], "invalid_http_request", "{req}");
        };
        for req in ["", "{}", " { \t } ", "[100]", "null", "{"] {
            reject(req);
        }
        for token in [
            r#""""#,
            r#""abc""#,
            r#"" 100""#,
            r#""100 ""#,
            r#""-+1""#,
            r#""1.5""#,
            r#""0x10""#,
            r#""18446744073709551616""#,
            r#""-18446744073709551616""#,
            "18446744073709551616",
            "-9223372036854775809",
            "18446744073709551616.0",
            "-1.0",
            "1e2",
            "1.0E+2",
            "[]",
            "{}",
        ] {
            reject(&format!(r#"{{"block_num":{token}}}"#));
        }
        let id = svc.sample_block.block_id().unwrap();
        reject(&format!(r#"{{"block_num":"{id}"}}"#));
    }

    #[test]
    fn block_header_boolean_coercion_matches_spring() {
        let svc = MockChainService::new();
        let path = "/v1/chain/get_block_header";
        for (flag, include) in [
            (json!(true), true),
            (json!("true"), true),
            (json!(1), true),
            (json!(-1), true),
            (json!(u64::MAX), true),
            (json!(-0.25), true),
            (json!(false), false),
            (json!("false"), false),
            (json!(0), false),
            (json!(-0.0), false),
            (Value::Null, false),
        ] {
            let req = json!({ "block_num_or_id": 100, "include_extensions": flag });
            let (status, body) = post_json(&svc, path, &req);
            assert_eq!(status, 200, "{req}: {body}");
            assert_eq!(body.get("block_extensions").is_some(), include, "{req}");
        }

        for bad in [
            json!("1"),
            json!("0"),
            json!("TRUE"),
            json!(" true "),
            json!(""),
            json!([]),
            json!({}),
        ] {
            let req = json!({ "block_num_or_id": 100, "include_extensions": bad });
            let (status, body) = post_json(&svc, path, &req);
            assert_eq!(status, 400, "{req}: {body}");
            assert_eq!(body["error"]["code"], 3_200_006, "{req}: {body}");
            assert_eq!(
                body["error"]["name"], "invalid_http_request",
                "{req}: {body}"
            );
        }
    }

    fn sample_transfer_trx() -> Value {
        json!({
            "expiration": "2026-01-01T00:00:00",
            "ref_block_num": 1,
            "ref_block_prefix": 2,
            "actions": [{
                "account": "eosio.token",
                "name": "transfer",
                "authorization": [{ "actor": "alice", "permission": "active" }],
                "data": { "from": "alice", "to": "bob", "quantity": "1.0000 TLOS", "memo": "" }
            }]
        })
    }

    #[test]
    fn new_spring_routes_are_advertised() {
        let cfg = HttpApiConfig::new("127.0.0.1:0".parse().unwrap());
        let apis = supported_apis(&cfg);
        for route in [
            "/v1/chain/get_code",
            "/v1/chain/get_consensus_parameters",
            "/v1/chain/get_transaction_id",
            "/v1/chain/push_transactions",
            "/v1/chain/send_transaction2",
        ] {
            assert!(
                apis.iter().any(|api| api == route),
                "{route} not advertised"
            );
        }
    }

    #[test]
    fn get_abi_includes_abi_extensions_like_spring() {
        let svc = MockChainService::new();
        let (status, body) = post_json(
            &svc,
            "/v1/chain/get_abi",
            &json!({"account_name": "eosio.token"}),
        );
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["abi"]["abi_extensions"], json!([]));
    }

    #[test]
    fn get_code_returns_code_hash_wasm_and_abi() {
        let svc = MockChainService::new();
        let (status, body) = post_json(
            &svc,
            "/v1/chain/get_code",
            &json!({"account_name": "eosio.token"}),
        );
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["account_name"], "eosio.token");
        assert_eq!(body["wast"], "");
        assert_eq!(body["wasm"], "\0asm\u{1}\0\0\0");
        assert_eq!(
            body["code_hash"],
            Checksum256::from_bytes([0xab; 32]).to_string()
        );
        assert_eq!(body["abi"]["abi_extensions"], json!([]));
        assert!(body["abi"]["actions"].is_array());

        let (status, body) = post_json(
            &svc,
            "/v1/chain/get_code",
            &json!({"account_name": "eosio.token", "code_as_wasm": false}),
        );
        assert_eq!(status, 500, "{body}");
        assert_eq!(body["error"]["name"], "unsupported_feature");
    }

    #[test]
    fn get_consensus_parameters_follows_activated_features() {
        let svc = MockChainService::new();
        let (status, body) = post_json(&svc, "/v1/chain/get_consensus_parameters", &json!({}));
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["chain_config"]["max_block_net_usage"], 1_048_576);
        // `ACTION_RETURN_VALUE` is inactive in the mock: Spring renders `chain_config_v0`.
        assert!(
            body["chain_config"]
                .get("max_action_return_value_size")
                .is_none()
        );
        assert_eq!(body["wasm_config"]["max_pages"], 528);
    }

    #[test]
    fn get_transaction_id_matches_packed_transaction_id() {
        let svc = MockChainService::new();
        let trx = sample_transfer_trx();
        let (status, body) = post_json(&svc, "/v1/chain/get_transaction_id", &trx);
        assert_eq!(status, 200, "{body}");

        let (_, pushed) = post_json(
            &svc,
            "/v1/chain/push_transaction",
            &json!({"signatures": [], "transaction": trx}),
        );
        assert_eq!(body, pushed["transaction_id"]);
    }

    #[test]
    fn get_transaction_id_preserves_decimal_header_strings() {
        let svc = MockChainService::new();
        let expected = Transaction {
            header: TransactionHeader {
                ref_block_num: 123,
                ref_block_prefix: u32::MAX,
                max_net_usage_words: VarUint32(500),
                max_cpu_usage_ms: u8::MAX,
                delay_sec: VarUint32(15),
                ..Default::default()
            },
            ..Default::default()
        };
        let mut trx = json!({
            "ref_block_num": 123, "ref_block_prefix": u32::MAX, "max_net_usage_words": 500,
            "max_cpu_usage_ms": u8::MAX, "delay_sec": 15,
        });
        let route = "/v1/chain/get_transaction_id";
        let id = json!(expected.id().unwrap().to_string());
        assert_eq!(post_json(&svc, route, &trx), (200, id.clone()));
        for value in trx.as_object_mut().unwrap().values_mut() {
            *value = Value::String(value.to_string());
        }
        assert_eq!(post_json(&svc, route, &trx), (200, id));
    }

    #[test]
    fn get_transaction_id_narrows_fc_unsigned_fields_before_hashing() {
        let svc = MockChainService::new();
        for (input, wide) in [
            (json!(-1), u64::MAX),
            (json!("-1"), u64::MAX),
            (json!("+4294967297"), 4_294_967_297),
            (json!(65536), 65536),
            (json!("256"), 256),
            (json!(null), 0),
            (json!(false), 0),
            (json!(true), 1),
            (json!(1.5), 1),
            (json!(-0.5), 0),
            (json!("18446744073709551615"), u64::MAX),
            (json!("-18446744073709551615"), 1),
        ] {
            let req = json!({
                "ref_block_num": input, "ref_block_prefix": input, "max_net_usage_words": input,
                "max_cpu_usage_ms": input, "delay_sec": input,
                "transaction_extensions": [[input, "a1"], {"type":input,"data":"b2"}, {"first":input,"second":"c3"}]
            });
            let expected = Transaction {
                header: TransactionHeader {
                    ref_block_num: wide as u16,
                    ref_block_prefix: wide as u32,
                    max_net_usage_words: VarUint32(wide as u32),
                    max_cpu_usage_ms: wide as u8,
                    delay_sec: VarUint32(wide as u32),
                    ..Default::default()
                },
                transaction_extensions: [0xa1, 0xb2, 0xc3]
                    .into_iter()
                    .map(|b| Extension {
                        kind: wide as u16,
                        data: vec![b],
                    })
                    .collect(),
                ..Default::default()
            };
            let (status, id) = post_json(&svc, "/v1/chain/get_transaction_id", &req);
            assert_eq!(status, 200, "{req}: {id}");
            assert_eq!(id, expected.id().unwrap().to_string(), "{req}");
        }
    }

    #[test]
    fn get_transaction_id_rejects_invalid_fc_integers() {
        let svc = MockChainService::new();
        let cfg = HttpApiConfig::default();
        for field in [
            "ref_block_num",
            "ref_block_prefix",
            "max_net_usage_words",
            "max_cpu_usage_ms",
            "delay_sec",
            "transaction_extensions",
        ] {
            // Preserve literal exponents and oversized integers that Value converts to f64.
            for token in [
                r#""""#,
                r#""abc""#,
                r#""1.5""#,
                r#"" 1""#,
                r#""-+1""#,
                r#""18446744073709551616""#,
                "[]",
                "{}",
                "18446744073709551616",
                "-9223372036854775809",
                "1e0",
                "-1.0",
                "18446744073709551616.0",
            ] {
                let req = if field == "transaction_extensions" {
                    format!(r#"{{"{field}":[[{token},"ab"]]}}"#)
                } else {
                    format!(r#"{{"{field}":{token}}}"#)
                };
                let (status, bytes) = dispatch_http_request(
                    &cfg,
                    &svc,
                    "POST",
                    "/v1/chain/get_transaction_id",
                    req.as_bytes(),
                );
                let body: Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(status, 400, "{req}: {body}");
                assert!(
                    body["error"]["details"][0]["message"]
                        .as_str()
                        .unwrap()
                        .contains(field),
                    "{req}: {body}"
                );
            }
        }
    }

    #[test]
    fn transaction_expiration_uses_iso_seconds_not_unix_numbers() {
        let svc = MockChainService::new();
        let route = "/v1/chain/get_transaction_id";
        for (expiration, seconds) in [
            ("1970-01-01T00:00:00", 0),
            ("20000229T123456", 951_827_696),
            ("2000-02-29T12:34:56.1234567Z", 951_827_696),
            ("20000229T123456,5", 951_827_696),
            ("2106-02-07T06:28:15", u32::MAX),
        ] {
            let expected = Transaction {
                header: TransactionHeader {
                    expiration: seconds,
                    ..Default::default()
                },
                ..Default::default()
            };
            assert_eq!(
                post_json(&svc, route, &json!({"expiration":expiration})),
                (200, json!(expected.id().unwrap().to_string())),
                "{expiration}"
            );
        }
        for expiration in [
            json!(null),
            json!(false),
            json!(true),
            json!(0),
            json!(1600000000),
            json!(20261220),
            json!(1.5),
            json!("20261220"),
            json!("2026-12-20"),
            json!("2001-02-29T00:00:00"),
            json!("20261220T240000"),
            json!("2026-12-20T00:00:00.bad"),
            json!("2026-12-20T00:00:00:01"),
            json!("1969-12-31T23:59:59"),
            json!("2106-02-07T06:28:16"),
            json!("2026-12-20T00:00:00ZZ"),
            json!("2026年12月20"),
            json!([]),
            json!({}),
        ] {
            let (status, body) = post_json(&svc, route, &json!({"expiration":expiration}));
            assert_eq!(status, 400, "{expiration}: {body}");
        }
    }

    #[test]
    fn packed_compression_selects_the_wire_decoder() {
        let svc = MockChainService::new();
        let signed = SignedTransaction::default();
        let id = signed.transaction.id().unwrap().to_string();
        let route = "/v1/chain/push_transaction";
        for (compression, tags) in [
            (
                CompressionType::None,
                json!([false, null, 0, "0", "-0", "none", -0.5, 0.5]),
            ),
            (
                CompressionType::Zlib,
                json!([true, 1, "1", "+1", "zlib", 1.5, 1.9]),
            ),
        ] {
            let packed = PackedTransaction::from_signed_transaction(&signed, compression).unwrap();
            let mut req = json!({"signatures":[], "packed_trx":hex::encode(packed.packed_trx)});
            assert_eq!(post_json(&svc, route, &req).0, 400);
            for tag in tags.as_array().unwrap() {
                req["compression"] = tag.clone();
                let (status, body) = post_json(&svc, route, &req);
                assert_eq!(status, 202, "{req}: {body}");
                assert_eq!(body["transaction_id"], id, "{req}");
            }
        }

        let raw = hex::encode(signed.transaction.to_fc_bytes().unwrap());
        for tag in json!([
            "",
            "NONE",
            "ZLIB",
            " none ",
            " 1",
            "1.5",
            -1,
            2,
            4294967296_u64,
            4294967297_u64,
            -4294967295_i64,
            "4294967297",
            [],
            {}
        ])
        .as_array()
        .unwrap()
        {
            let req = json!({"compression":tag,"packed_trx":raw});
            let (status, body) = post_json(&svc, route, &req);
            assert_eq!(status, 400, "{req}: {body}");
            assert_eq!(body["error"]["code"], 3_010_010, "{req}");
        }
    }

    #[test]
    fn transaction_wrappers_preserve_fc_tokens_and_batch_failures() {
        let svc = MockChainService::new();
        let cfg = HttpApiConfig::default();
        let trx =
            json!({"ref_block_num":"-1", "transaction_extensions":[[65537,"ab"]], "actions":[]});
        let expected = Transaction {
            header: TransactionHeader {
                ref_block_num: u16::MAX,
                ..Default::default()
            },
            transaction_extensions: vec![Extension {
                kind: 1,
                data: vec![0xab],
            }],
            ..Default::default()
        };
        let id = expected.id().unwrap().to_string();
        let input =
            json!({"signatures":[], "compression":true, "packed_trx":"", "transaction":trx});
        let (status, body) = post_json(
            &svc,
            "/v1/chain/send_transaction2",
            &json!({"transaction":input}),
        );
        assert_eq!(status, 202, "{body}");
        assert_eq!(body["transaction_id"], id);
        let (status, body) = post_json(&svc, "/v1/chain/send_transaction", &trx);
        assert_eq!(status, 202, "{body}");
        assert_eq!(body["transaction_id"], id);

        let overflow = r#"{"transaction":{"ref_block_num":18446744073709551616}}"#;
        for (route, req) in [
            (
                "get_required_keys",
                r#"{"transaction":{"delay_sec":1e0},"available_keys":[]}"#,
            ),
            ("compute_transaction", overflow),
            ("send_read_only_transaction", overflow),
            ("push_transaction", overflow),
            ("send_transaction", overflow),
            (
                "send_transaction2",
                r#"{"transaction":{"transaction":{"max_cpu_usage_ms":1e0}}}"#,
            ),
        ] {
            let (status, bytes) = dispatch_http_request(
                &cfg,
                &svc,
                "POST",
                &format!("/v1/chain/{route}"),
                req.as_bytes(),
            );
            assert_eq!(status, 400, "{route}: {}", String::from_utf8_lossy(&bytes));
        }
        let req =
            format!(r#"[{input},{overflow},{{"transaction":{{"expiration":null}}}},{input}]"#);
        let (status, bytes) = dispatch_http_request(
            &cfg,
            &svc,
            "POST",
            "/v1/chain/push_transactions",
            req.as_bytes(),
        );
        let batch: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(status, 202, "{batch}");
        assert_eq!(batch[0]["transaction_id"], id);
        for i in [1, 2] {
            assert_eq!(batch[i]["transaction_id"], Checksum256::ZERO.to_string());
            assert!(batch[i]["processed"]["error"].is_string());
        }
        assert_eq!(batch[3]["transaction_id"], id);
    }

    #[test]
    fn push_transactions_reports_each_result_in_order() {
        let svc = MockChainService::new();
        let good = json!({"signatures": [], "transaction": sample_transfer_trx()});
        let bad = json!({"signatures": []});
        let (status, body) = post_json(
            &svc,
            "/v1/chain/push_transactions",
            &json!([good, bad, good]),
        );
        assert_eq!(status, 202, "{body}");
        let results = body.as_array().unwrap();
        assert_eq!(results.len(), 3);
        assert_eq!(results[0], results[2]);
        assert!(results[0]["processed"]["action_traces"].is_array());
        assert_eq!(results[1]["transaction_id"], Checksum256::ZERO.to_string());
        assert!(
            results[1]["processed"]["error"]
                .as_str()
                .unwrap()
                .contains("packed_trx")
        );

        let (status, body) = post_json(&svc, "/v1/chain/push_transactions", &json!([]));
        assert_eq!((status, body), (202, json!([])));

        let too_many = Value::Array(vec![good; MAX_PUSH_TRANSACTIONS + 1]);
        let (status, body) = post_json(&svc, "/v1/chain/push_transactions", &too_many);
        assert_eq!(status, 500, "{body}");
        assert_eq!(body["error"]["code"], 3_040_012);
        assert_eq!(body["error"]["name"], "too_many_tx_at_once");
    }

    #[test]
    fn send_transaction2_pushes_and_rejects_retry() {
        let svc = MockChainService::new();
        let trx = json!({"signatures": [], "transaction": sample_transfer_trx()});
        let (status, body) = post_json(
            &svc,
            "/v1/chain/send_transaction2",
            &json!({"return_failure_trace": true, "retry_trx": false, "transaction": trx}),
        );
        assert_eq!(status, 202, "{body}");
        assert!(body["transaction_id"].is_string());
        assert!(!svc.last_push_read_only.load(Ordering::SeqCst));

        let (status, body) = post_json(
            &svc,
            "/v1/chain/send_transaction2",
            &json!({"retry_trx": true, "transaction": trx}),
        );
        assert_eq!(status, 500, "{body}");
        assert_eq!(body["error"]["name"], "unsupported_feature");

        let (status, body) = post_json(
            &svc,
            "/v1/chain/send_transaction2",
            &json!({"retry_trx": false}),
        );
        assert_eq!(status, 400, "{body}");
        assert_eq!(body["error"]["name"], "packed_transaction_type_exception");
    }

    #[test]
    fn send_transaction2_validates_retry_trx_num_blocks() {
        let svc = MockChainService::new();
        let trx = json!({"signatures": [], "transaction": sample_transfer_trx()});
        for bad in [
            json!(-1),
            json!(65_536),
            json!(1.5),
            json!("abc"),
            json!("-1"),
            json!("65536"),
            json!(true),
            json!([]),
            json!({}),
        ] {
            let (status, body) = post_json(
                &svc,
                "/v1/chain/send_transaction2",
                &json!({"retry_trx": false, "retry_trx_num_blocks": bad, "transaction": trx}),
            );
            assert_eq!(status, 400, "bad retry_trx_num_blocks={bad}: {body}");
        }
        for good in [json!(null), json!(0), json!(2), json!("2"), json!(65_535)] {
            let (status, body) = post_json(
                &svc,
                "/v1/chain/send_transaction2",
                &json!({"retry_trx": false, "retry_trx_num_blocks": good, "transaction": trx}),
            );
            assert_eq!(status, 202, "good retry_trx_num_blocks={good}: {body}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn send_transaction2_retry_hold_is_non_blocking_and_bounded() {
        use std::collections::VecDeque;
        use tokio::sync::oneshot;

        struct RetryMockService {
            inner: MockChainService,
            waiters: Mutex<VecDeque<oneshot::Sender<Result<Value, ApiError>>>>,
            recorded_num_blocks: Mutex<Vec<Option<u16>>>,
        }

        impl ChainApiService for RetryMockService {
            fn timing_spec(&self) -> TimingSpec {
                self.inner.timing_spec()
            }
            fn get_info(&self) -> Result<ChainInfoSnapshot, ApiError> {
                self.inner.get_info()
            }
            fn get_signed_block(&self, lookup: BlockLookup) -> Result<SignedBlock, ApiError> {
                self.inner.get_signed_block(lookup)
            }
            fn get_account(&self, account: Name) -> Result<AccountQueryInfo, ApiError> {
                self.inner.get_account(account)
            }
            fn get_abi_bytes(&self, account: Name) -> Result<Vec<u8>, ApiError> {
                self.inner.get_abi_bytes(account)
            }
            fn get_code_hash(&self, account: Name) -> Result<Checksum256, ApiError> {
                self.inner.get_code_hash(account)
            }
            fn get_raw_code_and_abi(&self, account: Name) -> Result<RawCodeAndAbi, ApiError> {
                self.inner.get_raw_code_and_abi(account)
            }
            fn get_table_rows_raw(
                &self,
                req: &TableRowsRequest,
            ) -> Result<TableRowsRawResult, ApiError> {
                self.inner.get_table_rows_raw(req)
            }
            fn get_currency_balance(
                &self,
                code: Name,
                account: Name,
                symbol_filter: Option<&str>,
            ) -> Result<Vec<Asset>, ApiError> {
                self.inner
                    .get_currency_balance(code, account, symbol_filter)
            }
            fn get_currency_stats(
                &self,
                code: Name,
                symbol: &str,
            ) -> Result<BTreeMap<String, CurrencyStats>, ApiError> {
                self.inner.get_currency_stats(code, symbol)
            }
            fn get_producers_raw(
                &self,
                req: &ProducersQueryRequest,
            ) -> Result<ProducersQueryResult, ApiError> {
                self.inner.get_producers_raw(req)
            }
            fn get_required_keys(
                &self,
                trx: &Transaction,
                available_keys: &[WirePublicKey],
            ) -> Result<Vec<WirePublicKey>, ApiError> {
                self.inner.get_required_keys(trx, available_keys)
            }
            fn push_transaction(
                &self,
                packed_trx: &PackedTransaction,
                read_only: bool,
            ) -> Result<TransactionTrace, ApiError> {
                self.inner.push_transaction(packed_trx, read_only)
            }
            fn push_transaction_with_retry(
                &self,
                _packed_trx: &PackedTransaction,
                retry_trx_num_blocks: Option<u16>,
            ) -> Result<PendingRetryTransaction, ApiError> {
                self.recorded_num_blocks
                    .lock()
                    .unwrap()
                    .push(retry_trx_num_blocks);
                let (tx, rx) = oneshot::channel();
                self.waiters.lock().unwrap().push_back(tx);
                Ok(PendingRetryTransaction::new(rx, Duration::from_secs(10)))
            }
        }

        let svc = Arc::new(RetryMockService {
            inner: MockChainService::new(),
            waiters: Mutex::new(VecDeque::new()),
            recorded_num_blocks: Mutex::new(Vec::new()),
        });
        let mut cfg = HttpApiConfig::new("127.0.0.1:0".parse().unwrap());
        // Strict 1-slot regular concurrency cap proves held retry requests release their permit!
        cfg.max_concurrent_requests = 1;
        cfg.max_retry_waiters = 2;
        cfg.max_retry_waiters_per_ip = 2;
        cfg.request_timeout = Duration::from_secs(2);
        let server = HttpApiServer::bind(cfg, Arc::clone(&svc) as Arc<dyn ChainApiService>)
            .await
            .unwrap();
        let addr = server.local_addr();
        let client = reqwest::Client::new();
        let trx = json!({"signatures": [], "transaction": sample_transfer_trx()});

        // Launch two concurrent retry_trx: true requests (exceeding max_concurrent_requests=1).
        let c1 = client.clone();
        let b1 = json!({"retry_trx": true, "retry_trx_num_blocks": 0, "transaction": trx});
        let h1 = tokio::spawn(async move {
            c1.post(format!("http://{addr}/v1/chain/send_transaction2"))
                .json(&b1)
                .send()
                .await
                .unwrap()
        });
        let c2 = client.clone();
        let b2 = json!({"retry_trx": true, "retry_trx_num_blocks": 2, "transaction": trx});
        let h2 = tokio::spawn(async move {
            c2.post(format!("http://{addr}/v1/chain/send_transaction2"))
                .json(&b2)
                .send()
                .await
                .unwrap()
        });

        // Wait until both requests are parked in async retry wait.
        let deadline = Instant::now() + Duration::from_secs(2);
        while svc.waiters.lock().unwrap().len() < 2 {
            assert!(Instant::now() < deadline, "retry waiters did not park");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // Regular concurrency slot must be free: `get_info` completes immediately!
        assert_eq!(server.in_flight_requests(), 0);
        let info_resp = client
            .get(format!("http://{addr}/v1/chain/get_info"))
            .send()
            .await
            .unwrap();
        assert_eq!(info_resp.status().as_u16(), 200);

        // A third retry_trx request exceeds `max_retry_waiters = 2` -> 500 tx_resource_exhaustion
        // BEFORE invoking `push_transaction_with_retry` (zero execution/gossip side effects).
        assert_eq!(svc.recorded_num_blocks.lock().unwrap().len(), 2);
        let over_resp = client
            .post(format!("http://{addr}/v1/chain/send_transaction2"))
            .json(&json!({"retry_trx": true, "transaction": trx}))
            .send()
            .await
            .unwrap();
        assert_eq!(over_resp.status().as_u16(), 500);
        let over_body: Value = over_resp.json().await.unwrap();
        assert_eq!(over_body["error"]["code"], 3_080_000);
        assert_eq!(over_body["error"]["name"], "tx_resource_exhaustion");
        assert_eq!(
            svc.recorded_num_blocks.lock().unwrap().len(),
            2,
            "capacity rejection must happen before push_transaction_with_retry"
        );

        // Resolve waiter 1 with 202 in-block trace and waiter 2 with ExpiredTxException.
        let tx1 = svc.waiters.lock().unwrap().pop_front().unwrap();
        let tx2 = svc.waiters.lock().unwrap().pop_front().unwrap();
        let _ = tx1.send(Ok(json!({
            "transaction_id": Checksum256::ZERO.to_string(),
            "processed": { "block_num": 500 }
        })));
        let _ = tx2.send(Err(ApiError::Spring(SpringRpcError::ExpiredTxException(
            "expired".into(),
        ))));

        let r1 = h1.await.unwrap();
        let r2 = h2.await.unwrap();
        let s1 = r1.status().as_u16();
        let v1: Value = r1.json().await.unwrap();
        let s2 = r2.status().as_u16();
        let v2: Value = r2.json().await.unwrap();
        let mut pairs = [(s1, v1), (s2, v2)];
        pairs.sort_by_key(|(s, _)| *s);
        assert_eq!(pairs[0].0, 202, "{:?}", pairs[0].1);
        assert_eq!(pairs[0].1["processed"]["block_num"], 500);
        assert_eq!(pairs[1].0, 500, "{:?}", pairs[1].1);
        assert_eq!(pairs[1].1["error"]["code"], 3_040_005);
        assert_eq!(pairs[1].1["error"]["name"], "expired_tx_exception");

        // Verify server shutdown cleanly unblocks a held retry request with HTTP 503.
        let c3 = client.clone();
        let b3 = json!({"retry_trx": true, "transaction": trx});
        let h3 = tokio::spawn(async move {
            c3.post(format!("http://{addr}/v1/chain/send_transaction2"))
                .json(&b3)
                .send()
                .await
        });
        let deadline = Instant::now() + Duration::from_secs(2);
        while svc.waiters.lock().unwrap().is_empty() {
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        server.wait_stopped().await.unwrap();
        let resp3 = h3
            .await
            .unwrap()
            .expect("shutdown must write clean 503 response to held retry waiter");
        assert_eq!(resp3.status().as_u16(), 503);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn send_transaction2_retry_per_ip_cap_timeout_and_abandon_callbacks() {
        use std::collections::VecDeque;
        use std::net::Ipv6Addr;
        use tokio::sync::oneshot;

        struct CountingRetryService {
            inner: MockChainService,
            calls: AtomicUsize,
            abandoned: Arc<AtomicUsize>,
            wait_timeout_ms: AtomicU64,
            waiters: Mutex<VecDeque<oneshot::Sender<Result<Value, ApiError>>>>,
        }

        impl ChainApiService for CountingRetryService {
            fn timing_spec(&self) -> TimingSpec {
                self.inner.timing_spec()
            }
            fn get_info(&self) -> Result<ChainInfoSnapshot, ApiError> {
                self.inner.get_info()
            }
            fn get_signed_block(&self, lookup: BlockLookup) -> Result<SignedBlock, ApiError> {
                self.inner.get_signed_block(lookup)
            }
            fn get_account(&self, account: Name) -> Result<AccountQueryInfo, ApiError> {
                self.inner.get_account(account)
            }
            fn get_abi_bytes(&self, account: Name) -> Result<Vec<u8>, ApiError> {
                self.inner.get_abi_bytes(account)
            }
            fn get_code_hash(&self, account: Name) -> Result<Checksum256, ApiError> {
                self.inner.get_code_hash(account)
            }
            fn get_raw_code_and_abi(&self, account: Name) -> Result<RawCodeAndAbi, ApiError> {
                self.inner.get_raw_code_and_abi(account)
            }
            fn get_table_rows_raw(
                &self,
                req: &TableRowsRequest,
            ) -> Result<TableRowsRawResult, ApiError> {
                self.inner.get_table_rows_raw(req)
            }
            fn get_currency_balance(
                &self,
                code: Name,
                account: Name,
                symbol_filter: Option<&str>,
            ) -> Result<Vec<Asset>, ApiError> {
                self.inner
                    .get_currency_balance(code, account, symbol_filter)
            }
            fn get_currency_stats(
                &self,
                code: Name,
                symbol: &str,
            ) -> Result<BTreeMap<String, CurrencyStats>, ApiError> {
                self.inner.get_currency_stats(code, symbol)
            }
            fn get_producers_raw(
                &self,
                req: &ProducersQueryRequest,
            ) -> Result<ProducersQueryResult, ApiError> {
                self.inner.get_producers_raw(req)
            }
            fn get_required_keys(
                &self,
                trx: &Transaction,
                available_keys: &[WirePublicKey],
            ) -> Result<Vec<WirePublicKey>, ApiError> {
                self.inner.get_required_keys(trx, available_keys)
            }
            fn push_transaction(
                &self,
                packed_trx: &PackedTransaction,
                read_only: bool,
            ) -> Result<TransactionTrace, ApiError> {
                self.inner.push_transaction(packed_trx, read_only)
            }
            fn push_transaction_with_retry(
                &self,
                _packed_trx: &PackedTransaction,
                _retry_trx_num_blocks: Option<u16>,
            ) -> Result<PendingRetryTransaction, ApiError> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let (tx, rx) = oneshot::channel();
                self.waiters.lock().unwrap().push_back(tx);
                let mut pending = PendingRetryTransaction::new(
                    rx,
                    Duration::from_millis(self.wait_timeout_ms.load(Ordering::SeqCst)),
                );
                let abandoned = Arc::clone(&self.abandoned);
                pending.set_on_abandon(move || {
                    abandoned.fetch_add(1, Ordering::SeqCst);
                });
                Ok(pending)
            }
        }

        // 1. Direct RetryWaiterPool check: per-IP canonicalization (IPv4 + IPv4-mapped IPv6),
        //    independent second IP allowed, and map entry removed on guard Drop.
        let pool = RetryWaiterPool::new(4, 1);
        let ip1_v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let ip1_mapped = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc000, 0x0201));
        let ip2_v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        let g1 = pool.try_acquire(ip1_v4).unwrap();
        let err_same = pool.try_acquire(ip1_mapped).err().unwrap();
        assert_eq!(err_same.to_spring_rpc_error().fc_code(), 3_080_000);
        let g2 = pool.try_acquire(ip2_v4).unwrap();
        assert_eq!(pool.per_ip.lock().unwrap().len(), 2);
        drop(g1);
        assert_eq!(pool.per_ip.lock().unwrap().len(), 1);
        drop(g2);
        assert!(pool.per_ip.lock().unwrap().is_empty());

        // 2. Delegated module route `dispatch_core_chain_route` refuses retry_trx: true BEFORE
        //    calling `push_transaction_with_retry` (0 backend calls).
        let abandoned = Arc::new(AtomicUsize::new(0));
        let svc = Arc::new(CountingRetryService {
            inner: MockChainService::new(),
            calls: AtomicUsize::new(0),
            abandoned: Arc::clone(&abandoned),
            wait_timeout_ms: AtomicU64::new(30_000),
            waiters: Mutex::new(VecDeque::new()),
        });
        let trx = json!({"signatures": [], "transaction": sample_transfer_trx()});
        let delegated_body =
            serde_json::to_vec(&json!({"retry_trx": true, "transaction": trx})).unwrap();
        let delegated_cfg = HttpApiConfig::new("127.0.0.1:0".parse().unwrap());
        let spec = match delegated_cfg
            .route_registry
            .lookup("/v1/chain/send_transaction2")
            .unwrap()
        {
            RouteTarget::Core(spec) => spec,
            RouteTarget::Module(_) => panic!("expected core route"),
        };
        let cancel = AtomicBool::new(false);
        let delegated_ctx = CoreDispatch {
            config: &delegated_cfg,
            service: svc.as_ref(),
            is_post: true,
            method: "POST",
            method_tag: "/v1/chain/send_transaction2",
            path: "/v1/chain/send_transaction2",
            body: &delegated_body,
            cancel: &cancel,
        };
        let err = dispatch_core_chain_route(spec, &delegated_ctx).unwrap_err();
        assert_eq!(err.to_spring_rpc_error().fc_code(), 3_100_008);
        assert_eq!(
            svc.calls.load(Ordering::SeqCst),
            0,
            "delegated route must refuse retry_trx before backend call"
        );

        // 3a. HTTP server with max_retry_waiters = 4, max_retry_waiters_per_ip = 1:
        //     request 1 holds with a generous 30s timeout (race-free under loaded CI) while
        //     request 2 from 127.0.0.1 hits the per-IP cap with 0 backend calls.
        let mut cfg = HttpApiConfig::new("127.0.0.1:0".parse().unwrap());
        cfg.max_retry_waiters = 4;
        cfg.max_retry_waiters_per_ip = 1;
        let server = HttpApiServer::bind(cfg, Arc::clone(&svc) as Arc<dyn ChainApiService>)
            .await
            .unwrap();
        let addr = server.local_addr();
        let client = reqwest::Client::new();

        let c1 = client.clone();
        let b1 = json!({"retry_trx": true, "transaction": trx});
        let h1 = tokio::spawn(async move {
            c1.post(format!("http://{addr}/v1/chain/send_transaction2"))
                .json(&b1)
                .send()
                .await
                .unwrap()
        });
        let deadline = Instant::now() + Duration::from_secs(2);
        while svc.calls.load(Ordering::SeqCst) < 1 {
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // Second request from same IP rejected BEFORE backend call!
        let over_ip = client
            .post(format!("http://{addr}/v1/chain/send_transaction2"))
            .json(&json!({"retry_trx": true, "transaction": trx}))
            .send()
            .await
            .unwrap();
        assert_eq!(over_ip.status().as_u16(), 500);
        let over_ip_body: Value = over_ip.json().await.unwrap();
        assert_eq!(over_ip_body["error"]["code"], 3_080_000);
        assert_eq!(over_ip_body["error"]["name"], "tx_resource_exhaustion");
        assert_eq!(
            svc.calls.load(Ordering::SeqCst),
            1,
            "per-IP cap must reject before push_transaction_with_retry"
        );

        // Complete request 1 cleanly -> 202 and `on_abandon` is disarmed (0 abandon calls).
        let tx1 = svc.waiters.lock().unwrap().pop_front().unwrap();
        let _ = tx1.send(Ok(json!({
            "transaction_id": Checksum256::ZERO.to_string(),
            "processed": { "block_num": 600 }
        })));
        let r1 = h1.await.unwrap();
        assert_eq!(r1.status().as_u16(), 202);
        assert_eq!(abandoned.load(Ordering::SeqCst), 0);

        // 3b. Dedicated short-timeout subcase: HTTP wait_timeout safety net -> HTTP 408
        //     deadline_exception (never 3040005) AND triggers `on_abandon` callback.
        svc.wait_timeout_ms.store(80, Ordering::SeqCst);
        let r_timeout = client
            .post(format!("http://{addr}/v1/chain/send_transaction2"))
            .json(&json!({"retry_trx": true, "transaction": trx}))
            .send()
            .await
            .unwrap();
        assert_eq!(r_timeout.status().as_u16(), 408);
        let r_timeout_body: Value = r_timeout.json().await.unwrap();
        assert_eq!(r_timeout_body["error"]["code"], 3_080_006);
        assert_eq!(r_timeout_body["error"]["name"], "deadline_exception");
        assert_eq!(abandoned.load(Ordering::SeqCst), 1);

        server.wait_stopped().await.unwrap();

        // 4. Direct drop vs disarmed drop check on PendingRetryTransaction.
        let drop_hits = Arc::new(AtomicUsize::new(0));
        {
            let (_tx, rx) = oneshot::channel();
            let mut p = PendingRetryTransaction::new(rx, Duration::from_secs(1));
            let hits = Arc::clone(&drop_hits);
            p.set_on_abandon(move || {
                hits.fetch_add(1, Ordering::SeqCst);
            });
        }
        assert_eq!(drop_hits.load(Ordering::SeqCst), 1);
        {
            let (_tx, rx) = oneshot::channel();
            let mut p = PendingRetryTransaction::new(rx, Duration::from_secs(1));
            let hits = Arc::clone(&drop_hits);
            p.set_on_abandon(move || {
                hits.fetch_add(1, Ordering::SeqCst);
            });
            p.disarm_abandon();
        }
        assert_eq!(drop_hits.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn prr012_read_only_trx_disabled_returns_unsupported_feature_and_stays_listed() {
        const ROUTE: &str = "/v1/chain/send_read_only_transaction";
        let svc = MockChainService::new();
        let body = br#"{"transaction":{"expiration":"2026-01-01T00:00:00","actions":[]}}"#;

        let mut cfg = HttpApiConfig::new("127.0.0.1:0".parse().unwrap());
        cfg.read_only_trx_enabled = false;
        let (status, bytes) = dispatch_http_request(&cfg, &svc, "POST", ROUTE, body);
        assert_eq!(status, 500, "{}", String::from_utf8_lossy(&bytes));
        let err: SpringErrorResponse = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(err.code, 500);
        assert_eq!(err.error.code, 3_100_008);
        assert_eq!(err.error.name, "unsupported_feature");
        assert_eq!(err.error.what, "Feature is currently unsupported");
        assert_eq!(
            err.error.details[0].message,
            crate::trx_time_limits::READ_ONLY_DISABLED_MESSAGE
        );
        assert!(
            !svc.last_push_read_only.load(Ordering::SeqCst),
            "the service must not execute the transaction"
        );
        // Spring keeps the route registered (`chain_api_plugin.cpp:174-176`).
        assert!(supported_apis(&cfg).iter().any(|api| api == ROUTE));

        // Spring parses the required params before the read-only gate: body errors are 400s
        // whether read-only execution is enabled or not.
        for enabled in [false, true] {
            cfg.read_only_trx_enabled = enabled;
            for empty in [&b""[..], b"   ", b"{}", b" { \t } "] {
                let (status, bytes) = dispatch_http_request(&cfg, &svc, "POST", ROUTE, empty);
                assert_eq!(status, 400, "{}", String::from_utf8_lossy(&bytes));
                let err: SpringErrorResponse = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(err.error.code, 3_200_006, "enabled={enabled}");
                assert_eq!(err.error.name, "invalid_http_request");
                assert_eq!(err.error.details[0].message, "A Request body is required");
            }
            for malformed in [&b"{not json"[..], b"[1,2]"] {
                let (status, bytes) = dispatch_http_request(&cfg, &svc, "POST", ROUTE, malformed);
                assert_eq!(status, 400, "{}", String::from_utf8_lossy(&bytes));
                let err: SpringErrorResponse = serde_json::from_slice(&bytes).unwrap();
                assert_ne!(err.error.code, 3_100_008, "enabled={enabled}");
            }
        }
        assert!(!svc.last_push_read_only.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn enforces_413_400_408_201_snapshot_and_spring_error_results() {
        // A. Oversized body -> 413 Payload Too Large & malformed JSON -> 400 Spring error_results
        let svc = Arc::new(MockChainService::new());
        let mut cfg = HttpApiConfig::new("127.0.0.1:0".parse().unwrap());
        cfg.max_body_bytes = 256;
        cfg.enable_admin_snapshot_api = true;
        let handle = HttpApiServer::bind(cfg, Arc::clone(&svc) as Arc<dyn ChainApiService>)
            .await
            .unwrap();
        let base = format!("http://{}", handle.local_addr());
        let client = reqwest::Client::new();

        let big = client
            .post(format!("{base}/v1/chain/get_account"))
            .body(vec![b'a'; 1024])
            .send()
            .await
            .unwrap();
        assert_eq!(big.status(), 413);
        let big_err: SpringErrorResponse = big.json().await.unwrap();
        assert_eq!(big_err.code, 413);
        assert_eq!(big_err.error.name, "invalid_http_request");

        let bad_json = client
            .post(format!("{base}/v1/chain/get_account"))
            .body("{not valid json")
            .send()
            .await
            .unwrap();
        assert_eq!(bad_json.status(), 400);
        let bad_err: SpringErrorResponse = bad_json.json().await.unwrap();
        assert_eq!(bad_err.code, 400);
        assert!(!bad_err.error.details.is_empty());

        // Enabled create_snapshot -> 201 Created
        let snap_ok = client
            .post(format!("{base}/v1/producer/create_snapshot"))
            .send()
            .await
            .unwrap();
        assert_eq!(snap_ok.status(), 201);
        let snap_val: Value = snap_ok.json().await.unwrap();
        assert_eq!(snap_val["version"], 8);
        assert_eq!(snap_val["snapshot_name"], "snapshot-00000064.bin");
        handle.wait_stopped().await.unwrap();

        // B. Per-request deadline -> 408 Request Timeout
        let mut slow_svc = MockChainService::new();
        slow_svc.delay_get_info = Some(Duration::from_millis(250));
        let mut slow_cfg = HttpApiConfig::new("127.0.0.1:0".parse().unwrap());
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
        assert_eq!(slow_resp.status(), 408);
        let slow_err: SpringErrorResponse = slow_resp.json().await.unwrap();
        assert_eq!(slow_err.code, 408);
        assert_eq!(slow_err.error.name, "deadline_exception");
        slow_handle.wait_stopped().await.unwrap();
    }

    #[tokio::test]
    async fn keep_alive_chunked_smuggling_431_404_405_options_and_raw_abi_cache() {
        let svc = Arc::new(MockChainService::new());
        let mut cfg = HttpApiConfig::new("127.0.0.1:0".parse().unwrap());
        cfg.max_header_bytes = 512;
        cfg.max_body_bytes = 1024;
        cfg.cors_origin = Some("https://example.org".into());
        let handle = HttpApiServer::bind(cfg, Arc::clone(&svc) as Arc<dyn ChainApiService>)
            .await
            .unwrap();
        let addr = handle.local_addr();
        let base = format!("http://{addr}");
        let client = reqwest::Client::new();

        // 1. Two sequential HTTP/1.1 Keep-Alive requests on ONE raw TCP socket (including chunked POST).
        let mut raw = TcpStream::connect(addr).await.unwrap();
        let req1 = "GET /v1/chain/get_info HTTP/1.1\r\nHost: localhost\r\n\r\n";
        raw.write_all(req1.as_bytes()).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n1 = raw.read(&mut buf).await.unwrap();
        let resp1 = std::str::from_utf8(&buf[..n1]).unwrap();
        assert!(resp1.starts_with("HTTP/1.1 200 OK\r\n"), "got: {resp1}");
        assert!(resp1.contains("Connection: keep-alive"));
        assert!(resp1.contains("Access-Control-Allow-Origin: https://example.org"));

        let chunk_body = r#"{"account_name":"eosio.token"}"#;
        let req2 = format!(
            "POST /v1/chain/get_code_hash HTTP/1.1\r\n\
             Host: localhost\r\n\
             Transfer-Encoding: chunked\r\n\
             Connection: close\r\n\r\n\
             {:x}\r\n{chunk_body}\r\n0\r\n\r\n",
            chunk_body.len()
        );
        raw.write_all(req2.as_bytes()).await.unwrap();
        let mut resp2_bytes = Vec::new();
        raw.read_to_end(&mut resp2_bytes).await.unwrap();
        let resp2 = String::from_utf8(resp2_bytes).unwrap();
        assert!(resp2.starts_with("HTTP/1.1 200 OK\r\n"), "got: {resp2}");
        assert!(resp2.contains("abababab"), "got: {resp2}");

        // 2. Oversized chunked body -> 413 pre-allocation.
        let mut s_chunk413 = TcpStream::connect(addr).await.unwrap();
        let over_chunk = "POST /v1/chain/get_account HTTP/1.1\r\n\
                          Host: localhost\r\n\
                          Transfer-Encoding: chunked\r\n\r\n\
                          800\r\n";
        s_chunk413.write_all(over_chunk.as_bytes()).await.unwrap();
        let mut out413 = Vec::new();
        s_chunk413.read_to_end(&mut out413).await.unwrap();
        let s413 = String::from_utf8(out413).unwrap();
        assert!(
            s413.starts_with("HTTP/1.1 413 Payload Too Large\r\n"),
            "got: {s413}"
        );

        // 3. Request smuggling (both Transfer-Encoding and Content-Length) -> 400.
        let mut s_smug = TcpStream::connect(addr).await.unwrap();
        s_smug
            .write_all(
                b"POST /v1/chain/get_account HTTP/1.1\r\n\
                  Host: localhost\r\n\
                  Content-Length: 2\r\n\
                  Transfer-Encoding: chunked\r\n\r\n{}",
            )
            .await
            .unwrap();
        let mut out_smug = Vec::new();
        s_smug.read_to_end(&mut out_smug).await.unwrap();
        assert!(
            String::from_utf8(out_smug)
                .unwrap()
                .starts_with("HTTP/1.1 400 Bad Request\r\n")
        );

        // 4. Oversized headers (> 512 bytes) -> 431.
        let mut s_hdr = TcpStream::connect(addr).await.unwrap();
        let huge_hdr = format!(
            "GET /v1/chain/get_info HTTP/1.1\r\nX-Pad: {}\r\n\r\n",
            "x".repeat(700)
        );
        s_hdr.write_all(huge_hdr.as_bytes()).await.unwrap();
        let mut out_hdr = Vec::new();
        s_hdr.read_to_end(&mut out_hdr).await.unwrap();
        assert!(
            String::from_utf8(out_hdr)
                .unwrap()
                .starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n")
        );

        // 5. OPTIONS preflight, 404 unknown route, 405 wrong method.
        let opt = client
            .request(
                reqwest::Method::OPTIONS,
                format!("{base}/v1/chain/get_info"),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(opt.status(), 204);
        assert_eq!(
            opt.headers().get("access-control-allow-origin").unwrap(),
            "https://example.org"
        );

        let nf = client
            .get(format!("{base}/v1/chain/nonexistent_endpoint"))
            .send()
            .await
            .unwrap();
        assert_eq!(nf.status(), 404);
        let nf_err: SpringErrorResponse = nf.json().await.unwrap();
        assert_eq!(nf_err.code, 404);

        let wrong_method = client
            .get(format!("{base}/v1/chain/get_account"))
            .send()
            .await
            .unwrap();
        assert_eq!(wrong_method.status(), 405);

        // 6. get_raw_abi conditional hash caching + UnknownBlock/UnknownAccount Spring codes.
        let raw_abi1: Value = client
            .post(format!("{base}/v1/chain/get_raw_abi"))
            .json(&json!({ "account_name": "eosio.token" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let abi_hash = raw_abi1["abi_hash"].as_str().unwrap().to_owned();
        assert!(raw_abi1.get("abi").is_some());

        let raw_abi2: Value = client
            .post(format!("{base}/v1/chain/get_raw_abi"))
            .json(&json!({ "account_name": "eosio.token", "abi_hash": abi_hash }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(raw_abi2.get("abi").is_none());

        let unk_blk = client
            .post(format!("{base}/v1/chain/get_block"))
            .json(&json!({ "block_num_or_id": 999_999 }))
            .send()
            .await
            .unwrap();
        assert_eq!(unk_blk.status(), 400);
        let unk_blk_err: SpringErrorResponse = unk_blk.json().await.unwrap();
        assert_eq!(unk_blk_err.error.code, 3_100_002);
        assert_eq!(unk_blk_err.error.name, "unknown_block_exception");

        let unk_acct = client
            .post(format!("{base}/v1/chain/get_account"))
            .json(&json!({ "account_name": "ghostacct" }))
            .send()
            .await
            .unwrap();
        assert_eq!(unk_acct.status(), 400);
        let unk_acct_err: SpringErrorResponse = unk_acct.json().await.unwrap();
        assert_eq!(unk_acct_err.error.code, 3_060_002);
        assert_eq!(unk_acct_err.error.name, "account_query_exception");

        handle.wait_stopped().await.unwrap();
    }

    #[tokio::test]
    async fn table_bound_key_parsers_and_concurrent_burst() {
        // Verify secondary index bound parsing across all 5 Antelope index kinds.
        assert_eq!(
            parse_table_bound_key(&json!("alice"), TableIndexKind::Primary, "name", "dec").unwrap(),
            TableBoundKey::U64(Name::from_str("alice").unwrap().as_u64())
        );
        assert_eq!(
            parse_table_bound_key(
                &json!("TLOS"),
                TableIndexKind::Primary,
                "symbol_code",
                "dec"
            )
            .unwrap(),
            TableBoundKey::U64(symbol_code_to_u64("TLOS").unwrap())
        );
        assert_eq!(
            parse_table_bound_key(
                &json!("12345678901234567890"),
                TableIndexKind::SecondaryI128,
                "i128",
                "dec"
            )
            .unwrap(),
            TableBoundKey::U128(12_345_678_901_234_567_890)
        );
        let hex256 = "01".repeat(32);
        let k256 = parse_table_bound_key(
            &json!(hex256),
            TableIndexKind::SecondaryI256,
            "sha256",
            "hex",
        )
        .unwrap();
        assert!(matches!(k256, TableBoundKey::Key256(_)));
        assert_eq!(
            parse_table_bound_key(
                &json!("3.5"),
                TableIndexKind::SecondaryFloat64,
                "float64",
                "dec"
            )
            .unwrap(),
            TableBoundKey::Float64Bits(3.5f64.to_bits())
        );
        assert!(
            parse_table_bound_key(
                &json!("NaN"),
                TableIndexKind::SecondaryFloat64,
                "float64",
                "dec"
            )
            .is_err()
        );
        let hex128 = format!("0x{}", "00".repeat(16));
        assert_eq!(
            parse_table_bound_key(
                &json!(hex128),
                TableIndexKind::SecondaryFloat128,
                "float128",
                "hex"
            )
            .unwrap(),
            TableBoundKey::Float128Bits([0u8; 16])
        );

        // Concurrent 32-request burst verifying bounded concurrency + clean drain.
        let svc = Arc::new(MockChainService::new());
        let mut cfg = HttpApiConfig::new("127.0.0.1:0".parse().unwrap());
        cfg.max_concurrent_requests = 16;
        cfg.request_timeout = Duration::from_secs(5);
        let handle = HttpApiServer::bind(cfg, svc).await.unwrap();
        let base = format!("http://{}", handle.local_addr());
        let client = reqwest::Client::new();

        let mut tasks = Vec::new();
        for _ in 0..32 {
            let c = client.clone();
            let u = format!("{base}/v1/chain/get_info");
            tasks.push(tokio::spawn(async move {
                let r = c.get(u).send().await.unwrap();
                assert_eq!(r.status(), 200);
                let v: Value = r.json().await.unwrap();
                assert_eq!(v["head_block_num"], 100);
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        assert_eq!(handle.in_flight_requests(), 0);

        // Multi-megabyte (> 1 MiB default limit) POST reliably receives 413 Payload Too Large.
        let big_2mib = client
            .post(format!("{base}/v1/chain/get_account"))
            .body(vec![b'z'; 2 * 1024 * 1024])
            .send()
            .await
            .unwrap();
        assert_eq!(big_2mib.status(), 413);
        let err_413: SpringErrorResponse = big_2mib.json().await.unwrap();
        assert_eq!(err_413.code, 413);

        handle.wait_stopped().await.unwrap();
    }

    #[test]
    fn get_account_renders_live_subjective_cpu_bill_limit() {
        let state = crate::account_system_rows::test_fixtures::seeded_state(false);
        let query = AccountDetailsQuery {
            account: Name::from_str("alice").unwrap(),
            expected_core_symbol: None,
        };
        let mut details =
            crate::account_system_rows::test_fixtures::details_from_state(&state, &query);
        details.subjective_cpu_bill_limit.used = 7_777;
        let mut acct_svc = MockChainService::new();
        acct_svc.account_details = Some(details);
        let (st, acct_json) = get_account_json(&acct_svc, br#"{"account_name":"alice"}"#);
        assert_eq!(st, 200);
        assert_eq!(acct_json["subjective_cpu_bill_limit"]["used"], 7_777);
        assert_eq!(acct_json["subjective_cpu_bill_limit"]["available"], 0);
        assert_eq!(acct_json["subjective_cpu_bill_limit"]["max"], 0);
    }
}

/// PRR-045 phase 1c: Spring `abi-serializer-max-time-ms`, codec limits, cancellation and the
/// per-thread ABI pool on the HTTP decode paths.
#[cfg(test)]
mod prr045_abi_codec_tests {
    use super::*;
    use std::sync::Mutex;

    use antelope_chain::RawTableRow;
    use antelope_primitives::{BlockHeader, TransactionReceiptHeader};

    const ABI_JSON: &str = r#"{
        "version": "eosio::abi/1.1",
        "types": [],
        "structs": [
            { "name": "blob", "base": "", "fields": [ { "name": "items", "type": "uint8[]" } ] },
            { "name": "node", "base": "", "fields": [ { "name": "next", "type": "node?" } ] },
            { "name": "empty", "base": "", "fields": [] },
            { "name": "holder", "base": "", "fields": [ { "name": "items", "type": "empty[]" } ] },
            { "name": "producer_info", "base": "", "fields": [
                { "name": "owner", "type": "name" }, { "name": "items", "type": "uint8[]" } ] },
            { "name": "eosio_global_state", "base": "", "fields": [
                { "name": "total_producer_vote_weight", "type": "float64" },
                { "name": "items", "type": "uint8[]" } ] }
        ],
        "actions": [
            { "name": "blob", "type": "blob", "ricardian_contract": "" },
            { "name": "node", "type": "node", "ricardian_contract": "" },
            { "name": "holder", "type": "holder", "ricardian_contract": "" }
        ],
        "tables": [
            { "name": "blobs", "index_type": "i64", "key_names": [], "key_types": [], "type": "blob" },
            { "name": "producers", "index_type": "i64", "key_names": [], "key_types": [], "type": "producer_info" },
            { "name": "global", "index_type": "i64", "key_names": [], "key_types": [], "type": "eosio_global_state" }
        ],
        "ricardian_clauses": [],
        "error_messages": [],
        "abi_extensions": [],
        "variants": []
    }"#;

    /// `blob { items: [1, 2, 3] }`.
    const BLOB_BIN: [u8; 4] = [3, 1, 2, 3];

    fn n(s: &str) -> Name {
        Name::from_str(s).unwrap()
    }

    struct AbiTestService {
        abi: Mutex<Vec<u8>>,
        rows: Vec<Vec<u8>>,
        block: SignedBlock,
        abi_fetches: AtomicUsize,
    }

    impl AbiTestService {
        fn new(rows: Vec<Vec<u8>>) -> Self {
            let abi = Abieos::new()
                .abi_json_to_bin(ABI_JSON)
                .expect("compile ABI");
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
                    account: n("blobs"),
                    name: n("blob"),
                    authorization: vec![PermissionLevel {
                        actor: n("alice"),
                        permission: n("active"),
                    }],
                    data: BLOB_BIN.to_vec(),
                }],
                transaction_extensions: Vec::new(),
            };
            let packed = PackedTransaction {
                signatures: vec![WireSignature::K1([0x1fu8; 65])],
                compression: CompressionType::None,
                packed_context_free_data: Vec::new(),
                packed_trx: trx.to_fc_bytes().unwrap(),
            };
            let block = SignedBlock {
                signed_header: SignedBlockHeader {
                    header: BlockHeader {
                        timestamp: BlockSlot::new(100),
                        producer: n("eosio"),
                        confirmed: 0,
                        previous: Checksum256::ZERO,
                        transaction_mroot: Checksum256::ZERO,
                        action_mroot: Checksum256::ZERO,
                        schedule_version: BlockHeader::PROPER_SVNN_SCHEDULE_VERSION,
                        new_producers: None,
                        header_extensions: Vec::new(),
                    },
                    producer_signature: WireSignature::K1([0x20u8; 65]),
                },
                transactions: vec![TransactionReceipt {
                    header: TransactionReceiptHeader {
                        status: TransactionStatus::Executed,
                        cpu_usage_us: 250,
                        net_usage_words: VarUint32(16),
                    },
                    trx: TransactionReceiptTrx::Packed(Box::new(packed)),
                }],
                block_extensions: Vec::new(),
            };
            Self {
                abi: Mutex::new(abi),
                rows,
                block,
                abi_fetches: AtomicUsize::new(0),
            }
        }
    }

    fn unsupported<T>() -> Result<T, ApiError> {
        Err(ApiError::Internal("not used by this test".into()))
    }

    impl ChainApiService for AbiTestService {
        fn timing_spec(&self) -> TimingSpec {
            TimingSpec {
                block_interval_ms: 500,
                epoch_ms: 946_684_800_000,
                blocks_per_round: 12,
            }
        }

        fn get_info(&self) -> Result<ChainInfoSnapshot, ApiError> {
            unsupported()
        }

        fn get_signed_block(&self, _lookup: BlockLookup) -> Result<SignedBlock, ApiError> {
            Ok(self.block.clone())
        }

        fn get_account(&self, _account: Name) -> Result<AccountQueryInfo, ApiError> {
            unsupported()
        }

        fn get_abi_bytes(&self, _account: Name) -> Result<Vec<u8>, ApiError> {
            self.abi_fetches.fetch_add(1, Ordering::Relaxed);
            Ok(self.abi.lock().unwrap().clone())
        }

        fn get_code_hash(&self, _account: Name) -> Result<Checksum256, ApiError> {
            unsupported()
        }

        fn get_raw_code_and_abi(&self, _account: Name) -> Result<RawCodeAndAbi, ApiError> {
            unsupported()
        }

        fn get_table_rows_raw(
            &self,
            _req: &TableRowsRequest,
        ) -> Result<TableRowsRawResult, ApiError> {
            Ok(TableRowsRawResult {
                rows: self
                    .rows
                    .iter()
                    .enumerate()
                    .map(|(i, data)| RawTableRow {
                        primary_key: i as u64,
                        payer: n("alice"),
                        data: data.clone(),
                    })
                    .collect(),
                more: false,
                next_key: String::new(),
            })
        }

        fn get_currency_balance(
            &self,
            _code: Name,
            _account: Name,
            _symbol_filter: Option<&str>,
        ) -> Result<Vec<Asset>, ApiError> {
            unsupported()
        }

        fn get_currency_stats(
            &self,
            _code: Name,
            _symbol: &str,
        ) -> Result<BTreeMap<String, CurrencyStats>, ApiError> {
            unsupported()
        }

        fn get_producers_raw(
            &self,
            _req: &ProducersQueryRequest,
        ) -> Result<ProducersQueryResult, ApiError> {
            let mut producer = n("alice").as_u64().to_le_bytes().to_vec();
            producer.extend_from_slice(&[1, 7]);
            let mut global = 2.5f64.to_le_bytes().to_vec();
            global.extend_from_slice(&[2, 1, 2]);
            Ok(ProducersQueryResult {
                rows: vec![RawTableRow {
                    primary_key: n("alice").as_u64(),
                    payer: n("alice"),
                    data: producer,
                }],
                more: None,
                global_row_bytes: Some(global),
            })
        }

        fn get_required_keys(
            &self,
            _trx: &Transaction,
            _available_keys: &[WirePublicKey],
        ) -> Result<Vec<WirePublicKey>, ApiError> {
            unsupported()
        }

        fn push_transaction(
            &self,
            _packed_trx: &PackedTransaction,
            _read_only: bool,
        ) -> Result<TransactionTrace, ApiError> {
            unsupported()
        }
    }

    fn config(max_time_ms: Option<u64>) -> HttpApiConfig {
        let mut cfg = HttpApiConfig::new("127.0.0.1:0".parse().unwrap());
        cfg.abi_serializer_max_time_ms = max_time_ms;
        cfg
    }

    fn call(
        cfg: &HttpApiConfig,
        svc: &AbiTestService,
        path: &str,
        body: Value,
        cancel: bool,
    ) -> (u16, Value) {
        let body = serde_json::to_vec(&body).unwrap();
        let (status, bytes) = dispatch_http_request_with_cancel(
            cfg,
            svc,
            "POST",
            path,
            &body,
            &AtomicBool::new(cancel),
        );
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    fn error_code(body: &Value) -> i64 {
        body["error"]["code"].as_i64().unwrap_or_default()
    }

    fn table_rows_req() -> Value {
        json!({ "code": "blobs", "scope": "blobs", "table": "blobs", "json": true })
    }

    /// Spring decodes each row with `abi-serializer-max-time-ms`; an overrun fails the request
    /// with `abi_serialization_deadline_exception` (`3015010`). Before, rows decoded with no
    /// deadline at all.
    #[test]
    fn prr045_table_rows_overrun_is_spring_abi_serialization_deadline() {
        let svc = AbiTestService::new(vec![BLOB_BIN.to_vec(); 3]);
        let (status, body) = call(
            &config(Some(15)),
            &svc,
            "/v1/chain/get_table_rows",
            table_rows_req(),
            false,
        );
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["rows"][2], json!({ "items": [1, 2, 3] }));

        let (status, body) = call(
            &config(Some(0)),
            &svc,
            "/v1/chain/get_table_rows",
            table_rows_req(),
            false,
        );
        assert_eq!(status, 500, "{body}");
        assert_eq!(error_code(&body), 3_015_010, "{body}");
        assert_eq!(
            body["error"]["name"],
            "abi_serialization_deadline_exception"
        );
        assert!(body.get("rows").is_none(), "no partial result: {body}");
    }

    /// A row that does not unpack fails the request (Spring `binary_to_variant` throws). Before,
    /// it was silently rendered as hex.
    #[test]
    fn prr045_table_row_unpack_failure_fails_the_request() {
        let svc = AbiTestService::new(vec![BLOB_BIN.to_vec(), vec![5, 1]]);
        let (status, body) = call(
            &config(Some(15)),
            &svc,
            "/v1/chain/get_table_rows",
            table_rows_req(),
            false,
        );
        assert_eq!(status, 500, "{body}");
        assert_eq!(error_code(&body), 3_015_000, "{body}");

        // `json = false` never decodes.
        let mut req = table_rows_req();
        req["json"] = json!(false);
        let (status, body) = call(
            &config(Some(15)),
            &svc,
            "/v1/chain/get_table_rows",
            req,
            false,
        );
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["rows"][1], "0501");
    }

    /// Spring `abi_to_variant::add` leaves action data that does not decode in time as hex.
    #[test]
    fn prr045_block_action_data_overrun_stays_hex() {
        let svc = AbiTestService::new(Vec::new());
        let req = json!({ "block_num_or_id": 100 });
        let data = |body: &Value| {
            body["transactions"][0]["trx"]["transaction"]["actions"][0]["data"].clone()
        };

        let (status, body) = call(
            &config(Some(15)),
            &svc,
            "/v1/chain/get_block",
            req.clone(),
            false,
        );
        assert_eq!(status, 200, "{body}");
        assert_eq!(data(&body), json!({ "items": [1, 2, 3] }));

        let (status, body) = call(&config(Some(0)), &svc, "/v1/chain/get_block", req, false);
        assert_eq!(status, 200, "{body}");
        assert_eq!(data(&body), json!("03010203"));
    }

    /// Once the connection task cancels a timed-out request, its worker stops decoding: before,
    /// it decoded every row and action to completion for a response nobody reads.
    #[test]
    fn prr045_cancelled_request_stops_decoding() {
        let svc = AbiTestService::new(vec![BLOB_BIN.to_vec(); 3]);
        let cfg = config(Some(15));

        let (status, body) = call(
            &cfg,
            &svc,
            "/v1/chain/get_table_rows",
            table_rows_req(),
            true,
        );
        assert_eq!(status, 408, "{body}");
        assert_eq!(error_code(&body), 3_080_006, "{body}");

        let (status, body) = call(
            &cfg,
            &svc,
            "/v1/chain/abi_bin_to_json",
            json!({ "code": "blobs", "action": "blob", "binargs": "03010203" }),
            true,
        );
        assert_eq!(status, 408, "{body}");

        let (status, body) = call(
            &cfg,
            &svc,
            "/v1/chain/abi_json_to_bin",
            json!({ "code": "blobs", "action": "blob", "args": { "items": [1] } }),
            true,
        );
        assert_eq!(status, 408, "{body}");

        // A cancelled `get_block` does not even read the ABI.
        let before = svc.abi_fetches.load(Ordering::Relaxed);
        let (_, body) = call(
            &cfg,
            &svc,
            "/v1/chain/get_block",
            json!({ "block_num_or_id": 100 }),
            true,
        );
        assert_eq!(
            body["transactions"][0]["trx"]["transaction"]["actions"][0]["data"],
            json!("03010203")
        );
        assert_eq!(svc.abi_fetches.load(Ordering::Relaxed), before);
    }

    /// A self-recursive optional and a huge count of empty structs are refused by the codec
    /// limits (PRR-014/015): the first as Spring's `abi_recursion_depth_exception`.
    #[test]
    fn prr045_abi_bin_to_json_refuses_hostile_payloads() {
        let svc = AbiTestService::new(Vec::new());
        let cfg = config(Some(15));
        let mut deep = vec![1u8; 10_000];
        deep.push(0);
        let (status, body) = call(
            &cfg,
            &svc,
            "/v1/chain/abi_bin_to_json",
            json!({ "code": "blobs", "action": "node", "binargs": hex::encode(&deep) }),
            false,
        );
        assert_eq!(status, 500, "{body}");
        assert_eq!(error_code(&body), 3_015_011, "{body}");
        assert_eq!(body["error"]["name"], "abi_recursion_depth_exception");

        let (status, body) = call(
            &cfg,
            &svc,
            "/v1/chain/abi_bin_to_json",
            json!({ "code": "blobs", "action": "holder", "binargs": "ffffffff0f" }),
            false,
        );
        assert_eq!(status, 500, "{body}");
        assert_eq!(error_code(&body), 3_015_000, "{body}");
    }

    #[test]
    fn prr045_abi_conversions_honor_abi_serializer_max_time_ms() {
        let svc = AbiTestService::new(Vec::new());
        let to_bin = json!({ "code": "blobs", "action": "blob", "args": { "items": [1, 2, 3] } });
        let to_json = json!({ "code": "blobs", "action": "blob", "binargs": "03010203" });

        let (status, body) = call(
            &config(Some(15)),
            &svc,
            "/v1/chain/abi_json_to_bin",
            to_bin.clone(),
            false,
        );
        assert_eq!((status, body["binargs"].clone()), (200, json!("03010203")));
        let (status, body) = call(
            &config(Some(15)),
            &svc,
            "/v1/chain/abi_bin_to_json",
            to_json.clone(),
            false,
        );
        assert_eq!(
            (status, body["args"].clone()),
            (200, json!({ "items": [1, 2, 3] }))
        );

        for (path, req) in [
            ("/v1/chain/abi_json_to_bin", to_bin),
            ("/v1/chain/abi_bin_to_json", to_json),
        ] {
            let (status, body) = call(&config(Some(0)), &svc, path, req, false);
            assert_eq!(status, 500, "{path}: {body}");
            assert_eq!(error_code(&body), 3_015_010, "{path}: {body}");
        }
    }

    #[test]
    fn get_producers_numeric_json_flag_selects_decoded_rows() {
        let svc = AbiTestService::new(Vec::new());
        let (status, body) = call(
            &config(None),
            &svc,
            "/v1/chain/get_producers",
            json!({ "json": 1 }),
            false,
        );
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["rows"][0]["owner"], "alice");
    }

    #[test]
    fn prr045_get_producers_honors_abi_serializer_max_time_ms() {
        let svc = AbiTestService::new(Vec::new());
        let req = json!({ "json": true, "limit": 10 });
        let (status, body) = call(
            &config(Some(15)),
            &svc,
            "/v1/chain/get_producers",
            req.clone(),
            false,
        );
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["rows"][0]["owner"], "alice");
        assert_eq!(body["total_producer_vote_weight"], "2.50000000000000000");

        // Before, a decode failure silently produced an empty weight and hex rows.
        let (status, body) = call(
            &config(Some(0)),
            &svc,
            "/v1/chain/get_producers",
            req,
            false,
        );
        assert_eq!(status, 500, "{body}");
        assert_eq!(error_code(&body), 3_015_010, "{body}");
    }

    /// Handles are parsed once per worker thread and reused across requests until the ABI
    /// changes (`setabi`), which is detected by its digest.
    #[test]
    fn prr045_abi_is_parsed_once_per_worker_thread_until_it_changes() {
        let svc = AbiTestService::new(vec![BLOB_BIN.to_vec()]);
        let cfg = config(Some(15));
        let parses = abi_codec::abi_parses_on_this_thread();
        for _ in 0..3 {
            let (status, body) = call(
                &cfg,
                &svc,
                "/v1/chain/get_table_rows",
                table_rows_req(),
                false,
            );
            assert_eq!(status, 200, "{body}");
        }
        assert_eq!(abi_codec::abi_parses_on_this_thread(), parses + 1);

        // `setabi`: the field is renamed, and the next request decodes with the new ABI.
        *svc.abi.lock().unwrap() = Abieos::new()
            .abi_json_to_bin(&ABI_JSON.replace(
                r#""name": "items", "type": "uint8[]" } ] },"#,
                r#""name": "bytes", "type": "uint8[]" } ] },"#,
            ))
            .unwrap();
        let (status, body) = call(
            &cfg,
            &svc,
            "/v1/chain/get_table_rows",
            table_rows_req(),
            false,
        );
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["rows"][0], json!({ "bytes": [1, 2, 3] }));
        assert_eq!(abi_codec::abi_parses_on_this_thread(), parses + 2);
    }
}

/// PRR-012 / PRR-045: request context for queued writer work, Spring's row-walk time limit and
/// `compute_transaction`.
#[cfg(test)]
mod prr012_prr045_request_context_tests {
    use super::*;
    use std::sync::Mutex;

    fn n(s: &str) -> Name {
        Name::from_str(s).unwrap()
    }

    /// Records what the HTTP layer hands the service.
    #[derive(Default)]
    struct RecordingService {
        time_limits: Mutex<Vec<Option<Duration>>>,
        compute_calls: AtomicUsize,
        push_calls: AtomicUsize,
        cancel_on_push: Option<Arc<AtomicBool>>,
        /// `get_table_rows` waits for its request's cancel flag and records whether it saw it.
        wait_for_cancel: bool,
        saw_cancel: Mutex<Option<bool>>,
        saw_context: Mutex<Option<Duration>>,
        /// `(endpoint, limit)` as each row walk received it.
        limits: Mutex<Vec<(&'static str, u32)>>,
        /// `(lower_bound, upper_bound)` `get_activated_protocol_features` received.
        feature_bounds: Mutex<Vec<(Option<u32>, Option<u32>)>>,
    }

    fn unsupported<T>() -> Result<T, ApiError> {
        Err(ApiError::Internal("not used by this test".into()))
    }

    fn trace() -> TransactionTrace {
        TransactionTrace {
            id: Checksum256::from_bytes([0x11; 32]),
            block_num: 7,
            block_time: BlockSlot::new(100),
            receipt: None,
            net_usage: 0,
            scheduled: false,
            action_traces: Vec::new(),
        }
    }

    impl ChainApiService for RecordingService {
        fn timing_spec(&self) -> TimingSpec {
            TimingSpec {
                block_interval_ms: 500,
                epoch_ms: 946_684_800_000,
                blocks_per_round: 12,
            }
        }
        fn get_info(&self) -> Result<ChainInfoSnapshot, ApiError> {
            unsupported()
        }
        fn get_signed_block(&self, _lookup: BlockLookup) -> Result<SignedBlock, ApiError> {
            unsupported()
        }
        fn get_account(&self, _account: Name) -> Result<AccountQueryInfo, ApiError> {
            unsupported()
        }
        fn get_abi_bytes(&self, _account: Name) -> Result<Vec<u8>, ApiError> {
            Ok(Vec::new())
        }
        fn get_code_hash(&self, _account: Name) -> Result<Checksum256, ApiError> {
            unsupported()
        }
        fn get_raw_code_and_abi(&self, _account: Name) -> Result<RawCodeAndAbi, ApiError> {
            unsupported()
        }
        fn get_table_rows_raw(
            &self,
            _req: &TableRowsRequest,
        ) -> Result<TableRowsRawResult, ApiError> {
            unsupported()
        }
        fn get_table_rows_raw_with_time_limit(
            &self,
            req: &TableRowsRequest,
            time_limit: Option<Duration>,
        ) -> Result<TableRowsRawResult, ApiError> {
            self.time_limits.lock().unwrap().push(time_limit);
            self.limits
                .lock()
                .unwrap()
                .push(("get_table_rows", req.limit));
            if self.wait_for_cancel {
                let ctx = current_request_context().expect("request context installed");
                *self.saw_context.lock().unwrap() =
                    Some(ctx.deadline.saturating_duration_since(Instant::now()));
                let give_up = Instant::now() + Duration::from_secs(10);
                while !ctx.cancel.load(Ordering::Relaxed) && Instant::now() < give_up {
                    std::thread::sleep(Duration::from_millis(2));
                }
                *self.saw_cancel.lock().unwrap() = Some(ctx.cancel.load(Ordering::Relaxed));
            }
            Ok(TableRowsRawResult::default())
        }
        fn get_currency_balance(
            &self,
            _code: Name,
            _account: Name,
            _symbol_filter: Option<&str>,
        ) -> Result<Vec<Asset>, ApiError> {
            unsupported()
        }
        fn get_currency_stats(
            &self,
            _code: Name,
            _symbol: &str,
        ) -> Result<BTreeMap<String, CurrencyStats>, ApiError> {
            unsupported()
        }
        fn get_producers_raw(
            &self,
            _req: &ProducersQueryRequest,
        ) -> Result<ProducersQueryResult, ApiError> {
            unsupported()
        }
        fn get_producers_raw_with_time_limit(
            &self,
            req: &ProducersQueryRequest,
            time_limit: Option<Duration>,
        ) -> Result<ProducersQueryResult, ApiError> {
            self.time_limits.lock().unwrap().push(time_limit);
            self.limits
                .lock()
                .unwrap()
                .push(("get_producers", req.limit));
            Ok(ProducersQueryResult {
                rows: Vec::new(),
                more: None,
                global_row_bytes: None,
            })
        }
        fn get_table_by_scope_with_time_limit(
            &self,
            req: &TableByScopeRequest,
            time_limit: Option<Duration>,
        ) -> Result<TableByScopeResult, ApiError> {
            self.time_limits.lock().unwrap().push(time_limit);
            self.limits
                .lock()
                .unwrap()
                .push(("get_table_by_scope", req.limit));
            Ok(TableByScopeResult::default())
        }
        fn get_activated_protocol_features(
            &self,
            req: &ActivatedProtocolFeaturesRequest,
        ) -> Result<ActivatedProtocolFeaturesResult, ApiError> {
            self.limits
                .lock()
                .unwrap()
                .push(("get_activated_protocol_features", req.limit));
            self.feature_bounds
                .lock()
                .unwrap()
                .push((req.lower_bound, req.upper_bound));
            Ok(ActivatedProtocolFeaturesResult::default())
        }
        fn get_required_keys(
            &self,
            _trx: &Transaction,
            _available_keys: &[WirePublicKey],
        ) -> Result<Vec<WirePublicKey>, ApiError> {
            unsupported()
        }
        fn push_transaction(
            &self,
            _packed_trx: &PackedTransaction,
            _read_only: bool,
        ) -> Result<TransactionTrace, ApiError> {
            self.push_calls.fetch_add(1, Ordering::Relaxed);
            if let Some(cancel) = &self.cancel_on_push {
                cancel.store(true, Ordering::Relaxed);
            }
            Ok(trace())
        }
        fn compute_transaction(
            &self,
            _packed_trx: &PackedTransaction,
        ) -> Result<TransactionTrace, ApiError> {
            self.compute_calls.fetch_add(1, Ordering::Relaxed);
            Ok(trace())
        }
    }

    fn post(cfg: &HttpApiConfig, svc: &RecordingService, path: &str, body: &Value) -> (u16, Value) {
        let body = serde_json::to_vec(body).unwrap();
        let (status, bytes) = dispatch_http_request(cfg, svc, "POST", path, &body);
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    /// Spring reads these `uint32_t` fields with `static_cast<uint32_t>(variant.as_uint64())`, so
    /// a negative JSON integer wraps instead of failing: `"limit": -1` means no client limit.
    /// Block explorers send exactly that (`code: eosio, table: global, limit: -1`), and this node
    /// answered 400. The server caps still apply to the wrapped value.
    #[test]
    fn negative_uint32_request_fields_wrap_like_spring() {
        let svc = RecordingService::default();
        let cfg = HttpApiConfig::new("127.0.0.1:0".parse().unwrap());
        let table_cap = cfg.max_table_rows_limit.min(MAX_TABLE_ROWS_LIMIT);

        let explorer_global = json!({
            "code": "eosio", "scope": "eosio", "table": "global",
            "lower_bound": "", "upper_bound": "", "index_position": 1, "key_type": "i64",
            "limit": -1, "reverse": false, "json": true, "show_payer": false
        });
        let (status, body) = post(&cfg, &svc, "/v1/chain/get_table_rows", &explorer_global);
        assert_eq!(status, 200, "{body}");
        let (status, body) = post(
            &cfg,
            &svc,
            "/v1/chain/get_table_by_scope",
            &json!({ "code": "eosio", "limit": -1 }),
        );
        assert_eq!(status, 200, "{body}");
        let (status, body) = post(
            &cfg,
            &svc,
            "/v1/chain/get_producers",
            &json!({ "json": false, "limit": -1 }),
        );
        assert_eq!(status, 200, "{body}");
        let (status, body) = post(
            &cfg,
            &svc,
            "/v1/chain/get_activated_protocol_features",
            &json!({ "lower_bound": -1, "upper_bound": -2, "limit": -1 }),
        );
        assert_eq!(status, 200, "{body}");

        assert_eq!(
            *svc.limits.lock().unwrap(),
            vec![
                ("get_table_rows", table_cap),
                ("get_table_by_scope", table_cap),
                ("get_producers", MAX_PRODUCERS_LIMIT),
                ("get_activated_protocol_features", u32::MAX),
            ]
        );
        assert_eq!(
            *svc.feature_bounds.lock().unwrap(),
            vec![(Some(u32::MAX), Some(u32::MAX - 1))]
        );

        // Fractions and other types are still refused.
        for bad in [json!(-1.5), json!(2.5), json!(true), json!([1])] {
            let (status, _) = post(
                &cfg,
                &svc,
                "/v1/chain/get_table_rows",
                &json!({ "code": "eosio", "scope": "eosio", "table": "global", "limit": bad }),
            );
            assert_eq!(status, 400, "limit {bad} should be refused");
        }
    }

    /// Spring `http-max-response-time-ms` (default 15 ms) bounds the table and producer row
    /// walks, and a request's `time_limit_ms` can only narrow it. Before, no limit reached the
    /// service and `time_limit_ms` was ignored.
    #[test]
    fn prr045_row_walk_time_limit_follows_spring_http_max_response_time() {
        let svc = RecordingService::default();
        let mut cfg = HttpApiConfig::new("127.0.0.1:0".parse().unwrap());
        assert_eq!(cfg.max_response_time, Some(Duration::from_millis(15)));
        let rows = |extra: Value| {
            let mut body = json!({ "code": "eosio", "scope": "eosio", "table": "producers" });
            body.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            body
        };

        let (status, _) = post(&cfg, &svc, "/v1/chain/get_table_rows", &rows(json!({})));
        assert_eq!(status, 200);
        let (status, _) = post(
            &cfg,
            &svc,
            "/v1/chain/get_table_rows",
            &rows(json!({ "time_limit_ms": 5 })),
        );
        assert_eq!(status, 200);
        let (status, _) = post(
            &cfg,
            &svc,
            "/v1/chain/get_table_rows",
            &rows(json!({ "time_limit_ms": "500" })),
        );
        assert_eq!(status, 200);
        let (status, _) = post(
            &cfg,
            &svc,
            "/v1/chain/get_producers",
            &json!({ "time_limit_ms": 0 }),
        );
        assert_eq!(status, 200);
        cfg.max_response_time = http_max_response_time(-1);
        let (status, _) = post(&cfg, &svc, "/v1/chain/get_producers", &json!({}));
        assert_eq!(status, 200);
        let (status, _) = post(
            &cfg,
            &svc,
            "/v1/chain/get_table_rows",
            &rows(json!({ "time_limit_ms": 40 })),
        );
        assert_eq!(status, 200);
        let ms = |v: u64| Some(Duration::from_millis(v));
        assert_eq!(
            *svc.time_limits.lock().unwrap(),
            vec![ms(15), ms(5), ms(15), ms(0), None, ms(40)]
        );

        // `optional<uint32_t>` in Spring: `-1` wraps to `0xFFFFFFFF` ms and Spring takes
        // `min(now + time_limit_ms, deadline)`, so with no server limit the walk gets ~49.7 days.
        let (status, body) = post(
            &cfg,
            &svc,
            "/v1/chain/get_table_rows",
            &rows(json!({ "time_limit_ms": -1 })),
        );
        assert_eq!(status, 200, "{body}");
        assert_eq!(
            svc.time_limits.lock().unwrap().last().copied().flatten(),
            ms(u64::from(u32::MAX))
        );
        // Fractions are still refused.
        let (status, body) = post(
            &cfg,
            &svc,
            "/v1/chain/get_table_rows",
            &rows(json!({ "time_limit_ms": 1.5 })),
        );
        assert_eq!(status, 400, "{body}");
        assert_eq!(svc.time_limits.lock().unwrap().len(), 7);
    }

    #[test]
    fn prr045_http_max_response_time_accepts_spring_values_only() {
        assert!(validate_http_max_response_time_ms(-1).is_ok());
        assert!(validate_http_max_response_time_ms(0).is_ok());
        assert!(validate_http_max_response_time_ms(15).is_ok());
        assert!(validate_http_max_response_time_ms(-2).is_err());
        assert_eq!(http_max_response_time(-1), None);
        assert_eq!(http_max_response_time(0), Some(Duration::ZERO));
    }

    /// The service sees the request's deadline and cancel flag while it runs on the blocking
    /// pool, and a request that answers 408 sets the flag, so writer work queued for it is
    /// skipped or stopped. Before, nothing reached the service and timed-out work ran on.
    #[tokio::test]
    async fn prr012_timed_out_request_cancels_the_service_call_through_its_context() {
        let svc = Arc::new(RecordingService {
            wait_for_cancel: true,
            ..RecordingService::default()
        });
        let mut cfg = HttpApiConfig::new("127.0.0.1:0".parse().unwrap());
        cfg.request_timeout = Duration::from_millis(150);
        let handle = HttpApiServer::bind(cfg, Arc::clone(&svc) as Arc<dyn ChainApiService>)
            .await
            .unwrap();
        assert!(current_request_context().is_none());
        let resp = reqwest::Client::new()
            .post(format!(
                "http://{}/v1/chain/get_table_rows",
                handle.local_addr()
            ))
            .json(&json!({ "code": "eosio", "scope": "eosio", "table": "producers" }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 408);
        let give_up = Instant::now() + Duration::from_secs(10);
        while svc.saw_cancel.lock().unwrap().is_none() {
            assert!(Instant::now() < give_up, "service never returned");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(*svc.saw_cancel.lock().unwrap(), Some(true));
        let remaining = svc.saw_context.lock().unwrap().expect("context deadline");
        assert!(remaining <= Duration::from_millis(150), "{remaining:?}");
        handle.wait_stopped().await.unwrap();
    }

    #[test]
    fn cancelled_submissions_never_reach_the_service() {
        let svc = RecordingService::default();
        let cfg = HttpApiConfig::default();
        let trx = json!({"packed_trx": hex::encode(Transaction::default().to_fc_bytes().unwrap())});
        for (route, body) in [
            ("/v1/chain/send_transaction2", json!({"transaction": trx})),
            ("/v1/chain/push_transactions", json!([trx, trx])),
            ("/v1/chain/push_transactions", json!([])),
            ("/v1/chain/push_transaction", json!({"actions": []})),
            ("/v1/chain/send_transaction", trx),
        ] {
            let (status, bytes) = dispatch_http_request_with_cancel(
                &cfg,
                &svc,
                "POST",
                route,
                &serde_json::to_vec(&body).unwrap(),
                &AtomicBool::new(true),
            );
            assert_eq!(svc.push_calls.load(Ordering::Relaxed), 0, "{route}");
            assert_eq!(status, 408, "{route}: {}", String::from_utf8_lossy(&bytes));
            let err: SpringErrorResponse = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(err.error.name, "deadline_exception");
            assert_eq!(err.error.code, 3_080_006);
        }
    }

    #[test]
    fn cancelled_batch_stops_after_the_in_flight_transaction() {
        let cancel = Arc::new(AtomicBool::new(false));
        let svc = RecordingService {
            cancel_on_push: Some(Arc::clone(&cancel)),
            ..Default::default()
        };
        let (status, bytes) = dispatch_http_request_with_cancel(
            &HttpApiConfig::default(),
            &svc,
            "POST",
            "/v1/chain/push_transactions",
            br#"[{"actions":[]},{"actions":[]}]"#,
            &cancel,
        );
        assert_eq!(svc.push_calls.load(Ordering::Relaxed), 1);
        assert_eq!(status, 408, "{}", String::from_utf8_lossy(&bytes));
    }

    /// Spring registers `compute_transaction` unconditionally (`chain_api_plugin.cpp:156`) and
    /// answers 200 with `{transaction_id, processed}`; signatures are optional and the
    /// transaction never reaches `push_transaction`. Before, the route was an unknown endpoint.
    #[test]
    fn prr012_compute_transaction_is_routed_as_a_dry_run_and_listed() {
        let svc = RecordingService::default();
        let cfg = HttpApiConfig::new("127.0.0.1:0".parse().unwrap());
        let trx = Transaction {
            header: TransactionHeader {
                expiration: 1_000,
                ref_block_num: 1,
                ref_block_prefix: 2,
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
                data: vec![1, 2, 3],
            }],
            transaction_extensions: Vec::new(),
        };
        let body = json!({
            "transaction": {
                "compression": "none",
                "packed_context_free_data": "",
                "packed_trx": hex::encode(trx.to_fc_bytes().unwrap()),
            }
        });
        let (status, resp) = post(&cfg, &svc, "/v1/chain/compute_transaction", &body);
        assert_eq!(status, 200, "{resp}");
        assert_eq!(resp["transaction_id"], "11".repeat(32));
        assert!(resp.get("processed").is_some(), "{resp}");
        assert_eq!(svc.compute_calls.load(Ordering::Relaxed), 1);
        assert_eq!(svc.push_calls.load(Ordering::Relaxed), 0);

        // `params_required`, as in Spring.
        let (status, _) =
            dispatch_http_request(&cfg, &svc, "POST", "/v1/chain/compute_transaction", b"");
        assert_eq!(status, 400);
        let (status, _) =
            dispatch_http_request(&cfg, &svc, "GET", "/v1/chain/compute_transaction", b"{}");
        assert_eq!(status, 405);

        let apis = handle_get_supported_apis(
            &cfg,
            svc.supports_light_stream(),
            svc.supports_light_proofs(),
        );
        assert!(
            apis["apis"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == "/v1/chain/compute_transaction")
        );
    }

    struct FilterAndGreylistService {
        filter_lists: std::sync::Mutex<TransactionFilterLists>,
        greylist: std::sync::Mutex<BTreeSet<Name>>,
        runtime_options: std::sync::Mutex<ProducerRuntimeOptions>,
        subjective_billing: std::sync::Mutex<antelope_chain::SubjectiveBillingEngine>,
    }

    impl Default for FilterAndGreylistService {
        fn default() -> Self {
            Self {
                filter_lists: std::sync::Mutex::new(TransactionFilterLists::default()),
                greylist: std::sync::Mutex::new(BTreeSet::new()),
                runtime_options: std::sync::Mutex::new(ProducerRuntimeOptions::default()),
                subjective_billing: std::sync::Mutex::new(
                    antelope_chain::SubjectiveBillingEngine::default(),
                ),
            }
        }
    }

    impl ChainApiService for FilterAndGreylistService {
        fn timing_spec(&self) -> TimingSpec {
            TimingSpec {
                block_interval_ms: 500,
                epoch_ms: 946_684_800_000,
                blocks_per_round: 12,
            }
        }

        fn get_info(&self) -> Result<ChainInfoSnapshot, ApiError> {
            Ok(ChainInfoSnapshot {
                chain_id: Checksum256::ZERO,
                head_block_num: 1,
                last_irreversible_block_num: 1,
                last_irreversible_block_id: Checksum256::ZERO,
                head_block_id: Checksum256::ZERO,
                head_block_slot: BlockSlot::new(1),
                head_block_time_us: 946_684_800_000_000,
                head_block_producer: n("eosio"),
                virtual_block_cpu_limit: 200_000,
                virtual_block_net_limit: 1_048_576,
                block_cpu_limit: 200_000,
                block_net_limit: 1_048_576,
                fork_db_head_block_num: 1,
                fork_db_head_block_id: Checksum256::ZERO,
                earliest_available_block_num: 1,
                last_irreversible_block_time_us: Some(946_684_800_000_000),
                total_cpu_weight: 0,
                total_net_weight: 0,
            })
        }

        fn get_signed_block(&self, _lookup: BlockLookup) -> Result<SignedBlock, ApiError> {
            unsupported()
        }

        fn get_account(&self, _account: Name) -> Result<AccountQueryInfo, ApiError> {
            unsupported()
        }

        fn get_abi_bytes(&self, _account: Name) -> Result<Vec<u8>, ApiError> {
            Ok(Vec::new())
        }

        fn get_code_hash(&self, _account: Name) -> Result<Checksum256, ApiError> {
            unsupported()
        }

        fn get_raw_code_and_abi(&self, _account: Name) -> Result<RawCodeAndAbi, ApiError> {
            unsupported()
        }

        fn get_table_rows_raw(
            &self,
            _req: &TableRowsRequest,
        ) -> Result<TableRowsRawResult, ApiError> {
            unsupported()
        }

        fn get_currency_balance(
            &self,
            _code: Name,
            _account: Name,
            _symbol_filter: Option<&str>,
        ) -> Result<Vec<Asset>, ApiError> {
            unsupported()
        }

        fn get_currency_stats(
            &self,
            _code: Name,
            _symbol: &str,
        ) -> Result<BTreeMap<String, CurrencyStats>, ApiError> {
            unsupported()
        }

        fn get_producers_raw(
            &self,
            _req: &ProducersQueryRequest,
        ) -> Result<ProducersQueryResult, ApiError> {
            unsupported()
        }

        fn get_required_keys(
            &self,
            _trx: &Transaction,
            _available_keys: &[WirePublicKey],
        ) -> Result<Vec<WirePublicKey>, ApiError> {
            unsupported()
        }

        fn push_transaction(
            &self,
            _packed_trx: &PackedTransaction,
            _read_only: bool,
        ) -> Result<TransactionTrace, ApiError> {
            unsupported()
        }

        fn producer_paused(&self) -> Result<bool, ApiError> {
            Ok(false)
        }

        fn producer_get_runtime_options(&self) -> Result<ProducerRuntimeOptions, ApiError> {
            Ok(self.runtime_options.lock().unwrap().clone())
        }

        fn producer_update_runtime_options(
            &self,
            update: &ProducerRuntimeOptionsUpdate,
        ) -> Result<(), ApiError> {
            self.runtime_options
                .lock()
                .unwrap()
                .apply_update(update, &self.timing_spec())
                .map_err(|e| ApiError::BadRequest(e.to_string()))
        }

        fn producer_get_whitelist_blacklist(&self) -> Result<TransactionFilterLists, ApiError> {
            Ok(self.filter_lists.lock().unwrap().clone())
        }

        fn producer_set_whitelist_blacklist(
            &self,
            update: &WhitelistBlacklistUpdate,
        ) -> Result<(), ApiError> {
            self.filter_lists
                .lock()
                .unwrap()
                .apply_update(update.clone())
                .map_err(|e| ApiError::BadRequest(e.to_string()))
        }

        fn producer_get_greylist(&self) -> Result<BTreeSet<Name>, ApiError> {
            Ok(self.greylist.lock().unwrap().clone())
        }

        fn producer_add_greylist_accounts(&self, accounts: &[Name]) -> Result<(), ApiError> {
            self.greylist
                .lock()
                .unwrap()
                .extend(accounts.iter().copied());
            Ok(())
        }

        fn producer_remove_greylist_accounts(&self, accounts: &[Name]) -> Result<(), ApiError> {
            let mut gl = self.greylist.lock().unwrap();
            for a in accounts {
                gl.remove(a);
            }
            Ok(())
        }

        fn producer_get_subjective_billing(
            &self,
            account: Option<Name>,
        ) -> Result<SubjectiveBillingSnapshot, ApiError> {
            Ok(self
                .subjective_billing
                .lock()
                .unwrap()
                .snapshot(account, 10, 946_684_800_000_000))
        }

        fn producer_set_subjective_billing(
            &self,
            update: &SubjectiveBillingUpdate,
        ) -> Result<(), ApiError> {
            let mut sb = self.subjective_billing.lock().unwrap();
            sb.apply_update(update)
                .map_err(|e| ApiError::BadRequest(e.to_string()))?;
            if let Some(leeway) = update.subjective_cpu_leeway_us {
                self.runtime_options
                    .lock()
                    .unwrap()
                    .subjective_cpu_leeway_us = Some(leeway);
            }
            Ok(())
        }

        fn ha_status(&self) -> Result<HaMeshStatus, ApiError> {
            Ok(HaMeshStatus {
                enabled: true,
                cluster_id: "test".into(),
                node_id: "node1".into(),
                static_role: crate::ha_mesh::HaNodeRole::Producer,
                state: crate::ha_mesh::HaRoleState::Active,
                epoch: 1,
                leader_id: Some("node1".into()),
                quorum_size: 2,
                connected_voting_nodes: 3,
                signing_allowed: true,
                lease_remaining_ms: 900,
                fsi_sync_mode: crate::ha_mesh::FsiSyncMode::Quorum,
                fsi_seq: 1,
                threshold_bls_enabled: false,
                threshold_share_index: None,
                threshold_group_public_key: None,
                pending_handoff_target: None,
                peers: vec![],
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
    }

    fn post_any(
        cfg: &HttpApiConfig,
        svc: &dyn ChainApiService,
        path: &str,
        body: &Value,
    ) -> (u16, Value) {
        let body = serde_json::to_vec(body).unwrap();
        let (status, bytes) = dispatch_http_request(cfg, svc, "POST", path, &body);
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    #[test]
    fn producer_and_ha_routes_enforce_loopback_and_bearer_token_while_chain_stays_open() {
        let svc = FilterAndGreylistService::default();
        let mut cfg = HttpApiConfig::new("127.0.0.1:8888".parse().unwrap());
        cfg.enable_producer_api = true;

        let loopback: SocketAddr = "127.0.0.1:54321".parse().unwrap();
        let remote: SocketAddr = "203.0.113.5:54321".parse().unwrap();

        // 1. Non-loopback peer receives 403 on ALL /v1/producer/* and /v1/ha/* routes,
        //    while /v1/chain/get_info stays 200 OK.
        for (method, path) in [
            ("GET", "/v1/producer/paused"),
            ("GET", "/v1/producer/get_whitelist_blacklist"),
            ("POST", "/v1/producer/set_whitelist_blacklist"),
            ("GET", "/v1/producer/get_greylist"),
            ("POST", "/v1/producer/add_greylist_accounts"),
            ("POST", "/v1/producer/remove_greylist_accounts"),
            ("GET", "/v1/ha/status"),
            ("POST", "/v1/ha/handoff"),
        ] {
            let (st, _) =
                dispatch_http_request_with_peer(&cfg, &svc, remote, None, method, path, b"{}");
            assert_eq!(st, 403, "remote peer must get 403 on {path}");
        }
        let (st, _) = dispatch_http_request_with_peer(
            &cfg,
            &svc,
            remote,
            None,
            "GET",
            "/v1/chain/get_info",
            b"",
        );
        assert_eq!(st, 200, "/v1/chain/* must stay unaffected for remote peers");

        // Loopback peer succeeds when no token is configured.
        let (st, _) = dispatch_http_request_with_peer(
            &cfg,
            &svc,
            loopback,
            None,
            "GET",
            "/v1/producer/get_whitelist_blacklist",
            b"",
        );
        assert_eq!(st, 200);
        let (st, _) = dispatch_http_request_with_peer(
            &cfg,
            &svc,
            loopback,
            None,
            "GET",
            "/v1/ha/status",
            b"",
        );
        assert_eq!(st, 200);

        // 2. Bearer token enforcement on /v1/producer/* AND /v1/ha/* + Debug redaction.
        cfg.allow_remote_producer_api = true;
        cfg.producer_api_token = Some("top-secret-bp-token-93".into());
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("top-secret-bp-token-93"));
        assert!(dbg.contains("<redacted>"));

        for path in [
            "/v1/producer/get_whitelist_blacklist",
            "/v1/producer/get_greylist",
            "/v1/ha/status",
        ] {
            // Missing header -> 401
            let (st, _) =
                dispatch_http_request_with_peer(&cfg, &svc, remote, None, "GET", path, b"");
            assert_eq!(st, 401, "missing token must get 401 on {path}");
            // Non-Bearer scheme -> 401
            let (st, _) = dispatch_http_request_with_peer(
                &cfg,
                &svc,
                remote,
                Some("Basic dXNlcjpwYXNz"),
                "GET",
                path,
                b"",
            );
            assert_eq!(st, 401, "wrong scheme must get 401 on {path}");
            // Wrong token -> 403
            let (st, _) = dispatch_http_request_with_peer(
                &cfg,
                &svc,
                remote,
                Some("Bearer wrong-token"),
                "GET",
                path,
                b"",
            );
            assert_eq!(st, 403, "wrong token must get 403 on {path}");
            // Correct token -> 200
            let (st, _) = dispatch_http_request_with_peer(
                &cfg,
                &svc,
                remote,
                Some("Bearer top-secret-bp-token-93"),
                "GET",
                path,
                b"",
            );
            assert_eq!(st, 200, "matching token must succeed on {path}");
        }
        // /v1/chain/* still requires no Bearer token.
        let (st, _) = dispatch_http_request_with_peer(
            &cfg,
            &svc,
            remote,
            None,
            "GET",
            "/v1/chain/get_info",
            b"",
        );
        assert_eq!(st, 200);

        // 3. HttpApiConfig::validate rejects non-loopback bind without allow_remote_producer_api.
        let mut bad_bind = HttpApiConfig::new("0.0.0.0:8888".parse().unwrap());
        bad_bind.enable_producer_api = true;
        let validate_err = bad_bind.validate().unwrap_err().to_string();
        assert!(
            validate_err.contains("[http].allow_remote_producer_api = true")
                && validate_err.contains("--allow-remote-producer-api")
                && validate_err.contains("producer_api_token"),
            "unexpected HttpApiConfig::validate error: {validate_err}"
        );
        bad_bind.allow_remote_producer_api = true;
        assert!(bad_bind.validate().is_ok());

        // 3b. HttpApiConfig::validate also rejects non-loopback bind with enable_admin_snapshot_api = true.
        let mut bad_snap_bind = HttpApiConfig::new("0.0.0.0:8888".parse().unwrap());
        bad_snap_bind.enable_admin_snapshot_api = true;
        let snap_err = bad_snap_bind.validate().unwrap_err().to_string();
        assert!(
            snap_err.contains("[http].allow_remote_producer_api = true")
                && snap_err.contains("--allow-remote-producer-api")
                && snap_err.contains("producer_api_token"),
            "unexpected admin snapshot validate error: {snap_err}"
        );
        bad_snap_bind.allow_remote_producer_api = true;
        assert!(bad_snap_bind.validate().is_ok());
    }

    #[test]
    fn runtime_options_narrow_spring_fields_before_atomic_validation() {
        let svc = FilterAndGreylistService::default();
        let mut cfg = HttpApiConfig::new("127.0.0.1:8888".parse().unwrap());
        cfg.enable_producer_api = true;
        let update = |req: &Value| post_any(&cfg, &svc, "/v1/producer/update_runtime_options", req);
        let options = || svc.producer_get_runtime_options().unwrap();

        let (status, body) = update(&json!({
            "max_transaction_time": 4_294_967_295_u64,
            "max_irreversible_block_age": "+42",
            "produce_block_offset_ms": "4294973295",
            "subjective_cpu_leeway_us": false,
            "greylist_limit": 4_294_967_297_u64,
            "cpu_effort_percent": 65,
        }));
        assert_eq!((status, body), (201, json!({"result":"ok"})));
        assert_eq!(
            options(),
            ProducerRuntimeOptions {
                max_transaction_time: -1,
                max_irreversible_block_age: 42,
                produce_block_offset_ms: 5_999,
                subjective_cpu_leeway_us: Some(0),
                greylist_limit: 1,
                cpu_effort_percent: 65,
                ..Default::default()
            }
        );

        for (input, expected) in [
            (json!(true), 1),
            (json!(-2.9), -2),
            (json!(u64::MAX), -1),
            (json!("9223372036854775807"), -1),
            (json!("-9223372036854775808"), 0),
            (json!("2147483648"), i32::MIN),
        ] {
            let (status, body) = update(&json!({"max_irreversible_block_age": input}));
            assert_eq!(status, 201, "{input}: {body}");
            assert_eq!(options().max_irreversible_block_age, expected, "{input}");
        }
        for (input, expected) in [
            (json!(999.9), 999),
            (json!(true), 1),
            (json!("9223372036854775810"), 2),
            (json!(-4_294_967_293_i64), 3),
        ] {
            let (status, body) = update(&json!({"greylist_limit": input}));
            assert_eq!(status, 201, "{input}: {body}");
            assert_eq!(options().greylist_limit, expected, "{input}");
        }

        let (status, body) = update(&json!({
            "max_transaction_time": "+25", "produce_block_offset_ms": 12.9,
            "subjective_cpu_leeway_us": "100", "greylist_limit": "-4294967294"
        }));
        assert_eq!(status, 201, "{body}");
        let before = options();
        assert_eq!(before.max_transaction_time, 25);
        assert_eq!(before.produce_block_offset_ms, 12);
        assert_eq!(before.subjective_cpu_leeway_us, Some(100));
        assert_eq!(before.greylist_limit, 2);
        for mut req in [
            json!({"max_transaction_time": 4_294_967_296_u64}),
            json!({"subjective_cpu_leeway_us": 2_147_483_648_u64}),
            json!({"produce_block_offset_ms": "4294973296"}),
            json!({"produce_block_offset_ms": -1.5}),
            json!({"greylist_limit": 4_294_967_296_u64}),
            json!({"greylist_limit": -1}),
        ] {
            req["max_irreversible_block_age"] = json!(77);
            let (status, body) = update(&req);
            assert_eq!(status, 400, "{req}: {body}");
            assert_eq!(
                body["error"]["name"], "chain_type_exception",
                "{req}: {body}"
            );
            assert_eq!(options(), before, "{req}");
        }
    }

    #[test]
    fn runtime_options_distinguish_null_updates_from_invalid_requests() {
        let svc = FilterAndGreylistService::default();
        let mut cfg = HttpApiConfig::new("127.0.0.1:8888".parse().unwrap());
        cfg.enable_producer_api = true;
        let route = "/v1/producer/update_runtime_options";
        let post = |body: &str| dispatch_http_request(&cfg, &svc, "POST", route, body.as_bytes());
        assert_eq!(
            post(r#"{"max_transaction_time":55,"subjective_cpu_leeway_us":5}"#).0,
            201
        );
        let before = svc.producer_get_runtime_options().unwrap();
        for noop in [
            "{\n}",
            "\n{}\n",
            r#"{"max_transaction_time":null}"#,
            r#"{"max_transaction_time":null,"max_irreversible_block_age":null,"produce_block_offset_ms":null,"subjective_cpu_leeway_us":null,"greylist_limit":null}"#,
        ] {
            assert_eq!(post(noop).0, 201, "{noop:?}");
            assert_eq!(
                svc.producer_get_runtime_options().unwrap(),
                before,
                "{noop:?}"
            );
        }

        let reject = |req: &str| {
            let (status, bytes) = post(req);
            let body: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(status, 400, "{req:?}: {body}");
            assert_eq!(body["error"]["code"], 3_200_006, "{req:?}: {body}");
            assert_eq!(
                body["error"]["name"], "invalid_http_request",
                "{req:?}: {body}"
            );
            assert_eq!(
                svc.producer_get_runtime_options().unwrap(),
                before,
                "{req:?}"
            );
            body
        };
        for (req, key) in [
            (
                r#"{"max_transaction_time":10,"max_transaction_time":20}"#,
                "max_transaction_time",
            ),
            (
                r#"{"max_transaction_time":10,"produce_blok_offset_ms":5}"#,
                "produce_blok_offset_ms",
            ),
        ] {
            let body = reject(req);
            assert!(
                body["error"]["details"][0]["message"]
                    .as_str()
                    .unwrap()
                    .contains(key),
                "{req}: {body}"
            );
        }
        for req in [
            "",
            "   ",
            "{}",
            " { } ",
            "{\t}",
            "{",
            "null",
            "[]",
            "[25,null,null,null,null,null,null,null,null,null]",
            r#"{"cpu_effort_percent":"65"}"#,
            r#"{"produce_time_offset_us":true}"#,
            r#"{"greylist_limit":18446744073709551616}"#,
            r#"{"greylist_limit":"-18446744073709551616"}"#,
            r#"{"greylist_limit":-1.0}"#,
        ] {
            reject(req);
        }
        for token in [
            r#""""#,
            r#"" 5""#,
            r#""5 ""#,
            r#""+""#,
            r#""5.0""#,
            r#""true""#,
            "[]",
            "{}",
            "1e2",
            "1.0E2",
            "18446744073709551616",
            "-9223372036854775809",
            r#""9223372036854775808""#,
            r#""-9223372036854775809""#,
            "9223372036854775808.0",
            "-9223372036854777856.0",
        ] {
            reject(&format!(
                r#"{{"max_transaction_time":12,"max_irreversible_block_age":{token}}}"#
            ));
        }
    }

    #[test]
    fn live_whitelist_blacklist_greylist_and_runtime_options_atomic_updates() {
        let svc = FilterAndGreylistService::default();
        let mut cfg = HttpApiConfig::new("127.0.0.1:8888".parse().unwrap());
        cfg.enable_producer_api = true;

        // Supported APIs include all 5 new endpoints.
        let apis = handle_get_supported_apis(&cfg, false, true);
        let list = apis["apis"].as_array().unwrap();
        for ep in [
            "/v1/producer/get_whitelist_blacklist",
            "/v1/producer/set_whitelist_blacklist",
            "/v1/producer/get_greylist",
            "/v1/producer/add_greylist_accounts",
            "/v1/producer/remove_greylist_accounts",
            "/v1/producer/get_subjective_billing",
            "/v1/producer/set_subjective_billing",
        ] {
            assert!(
                list.iter().any(|v| v == ep),
                "missing {ep} in supported apis"
            );
        }

        // Set initial actor_whitelist, contract_blacklist, action_blacklist (pair shape), and key_blacklist (EOS form).
        let eos_key = "EOS6MRyAjQq8ud7hVNYcfnVPJqcVpscN5So8BhtHuGYqET5GDW5CV";
        let (st, _) = post_any(
            &cfg,
            &svc,
            "/v1/producer/set_whitelist_blacklist",
            &json!({
                "actor_whitelist": ["alice"],
                "contract_blacklist": ["badcontract"],
                "action_blacklist": [["eosio.token", "transfer"]],
                "key_blacklist": [eos_key],
            }),
        );
        assert_eq!(st, 201);

        let (st, bytes) = dispatch_http_request(
            &cfg,
            &svc,
            "POST",
            "/v1/producer/get_whitelist_blacklist",
            b"",
        );
        assert_eq!(st, 200);
        let got: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(got["actor_whitelist"], json!(["alice"]));
        assert_eq!(got["actor_blacklist"], json!([]));
        assert_eq!(got["contract_whitelist"], json!([]));
        assert_eq!(got["contract_blacklist"], json!(["badcontract"]));
        assert_eq!(
            got["action_blacklist"],
            json!([["eosio.token", "transfer"]])
        );
        assert_eq!(got["key_blacklist"], json!([eos_key]));

        // Empty `{}` or empty body MUST be rejected with 400 (Spring parity).
        let (st, _) = post_any(
            &cfg,
            &svc,
            "/v1/producer/set_whitelist_blacklist",
            &json!({}),
        );
        assert_eq!(st, 400);
        let (st, _) = dispatch_http_request(
            &cfg,
            &svc,
            "POST",
            "/v1/producer/set_whitelist_blacklist",
            b"",
        );
        assert_eq!(st, 400);

        // Atomic validation rollback: an invalid public key in the same request as another valid
        // list change MUST fail and leave ALL lists unchanged!
        let (st, _) = post_any(
            &cfg,
            &svc,
            "/v1/producer/set_whitelist_blacklist",
            &json!({
                "contract_blacklist": [],
                "key_blacklist": ["NOT_A_VALID_KEY"],
            }),
        );
        assert_eq!(st, 400);
        let (_, bytes) = dispatch_http_request(
            &cfg,
            &svc,
            "POST",
            "/v1/producer/get_whitelist_blacklist",
            b"",
        );
        let after_fail: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(after_fail, got);

        // Spring allows setting both actor_whitelist and actor_blacklist simultaneously (whitelist wins).
        let (st, _) = post_any(
            &cfg,
            &svc,
            "/v1/producer/set_whitelist_blacklist",
            &json!({
                "actor_blacklist": ["bob"],
            }),
        );
        assert_eq!(st, 201);
        let (_, bytes) = dispatch_http_request(
            &cfg,
            &svc,
            "POST",
            "/v1/producer/get_whitelist_blacklist",
            b"",
        );
        let both_lists: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(both_lists["actor_whitelist"], json!(["alice"]));
        assert_eq!(both_lists["actor_blacklist"], json!(["bob"]));

        // Clear actor_blacklist back so subsequent assertions see clean state.
        let (st, _) = post_any(
            &cfg,
            &svc,
            "/v1/producer/set_whitelist_blacklist",
            &json!({ "actor_blacklist": [] }),
        );
        assert_eq!(st, 201);

        // Partial update omitting actor_whitelist leaves actor_whitelist intact while updating action_blacklist.
        let (st, _) = post_any(
            &cfg,
            &svc,
            "/v1/producer/set_whitelist_blacklist",
            &json!({
                "action_blacklist": [["eosio.token", "issue"]],
            }),
        );
        assert_eq!(st, 201);
        let (_, bytes) = dispatch_http_request(
            &cfg,
            &svc,
            "POST",
            "/v1/producer/get_whitelist_blacklist",
            b"",
        );
        let after_partial: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(after_partial["actor_whitelist"], json!(["alice"]));
        assert_eq!(
            after_partial["action_blacklist"],
            json!([["eosio.token", "issue"]])
        );

        // Greylist add / get / remove + update_runtime_options greylist_limit.
        let (st, _) = post_any(
            &cfg,
            &svc,
            "/v1/producer/add_greylist_accounts",
            &json!({ "accounts": ["spam2", "spam1"] }),
        );
        assert_eq!(st, 201);
        let (st, bytes) =
            dispatch_http_request(&cfg, &svc, "POST", "/v1/producer/get_greylist", b"");
        assert_eq!(st, 200);
        let gl: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(gl["accounts"], json!(["spam1", "spam2"]));

        let (st, _) = post_any(
            &cfg,
            &svc,
            "/v1/producer/remove_greylist_accounts",
            &json!({ "accounts": ["spam1"] }),
        );
        assert_eq!(st, 201);
        let (_, bytes) =
            dispatch_http_request(&cfg, &svc, "POST", "/v1/producer/get_greylist", b"");
        let gl: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(gl["accounts"], json!(["spam2"]));

        let (st, _) = post_any(
            &cfg,
            &svc,
            "/v1/producer/update_runtime_options",
            &json!({ "greylist_limit": 25 }),
        );
        assert_eq!(st, 201);
        let (_, bytes) =
            dispatch_http_request(&cfg, &svc, "POST", "/v1/producer/get_runtime_options", b"");
        let opts: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(opts["greylist_limit"], 25);

        let (st, _) = post_any(
            &cfg,
            &svc,
            "/v1/producer/update_runtime_options",
            &json!({ "greylist_limit": 0 }),
        );
        assert_eq!(st, 400);
        let (st, _) = post_any(
            &cfg,
            &svc,
            "/v1/producer/update_runtime_options",
            &json!({ "greylist_limit": 1001 }),
        );
        assert_eq!(st, 400);
    }

    #[test]
    fn spring_rpc_error_codes_for_filter_lists_and_greylist() {
        let cases = [
            (
                ChainError::FilterListRejected {
                    block_num: 10,
                    kind: FilterListViolation::ActorWhitelist,
                    detail: "actor not whitelisted".into(),
                },
                3_130_001,
                "actor_whitelist_exception",
            ),
            (
                ChainError::FilterListRejected {
                    block_num: 10,
                    kind: FilterListViolation::ActorBlacklist,
                    detail: "actor blacklisted".into(),
                },
                3_130_002,
                "actor_blacklist_exception",
            ),
            (
                ChainError::FilterListRejected {
                    block_num: 10,
                    kind: FilterListViolation::ContractWhitelist,
                    detail: "contract not whitelisted".into(),
                },
                3_130_003,
                "contract_whitelist_exception",
            ),
            (
                ChainError::FilterListRejected {
                    block_num: 10,
                    kind: FilterListViolation::ContractBlacklist,
                    detail: "contract blacklisted".into(),
                },
                3_130_004,
                "contract_blacklist_exception",
            ),
            (
                ChainError::FilterListRejected {
                    block_num: 10,
                    kind: FilterListViolation::ActionBlacklist,
                    detail: "action blacklisted".into(),
                },
                3_130_005,
                "action_blacklist_exception",
            ),
            (
                ChainError::FilterListRejected {
                    block_num: 10,
                    kind: FilterListViolation::KeyBlacklist,
                    detail: "key blacklisted".into(),
                },
                3_130_006,
                "key_blacklist_exception",
            ),
            (
                ChainError::GreylistNetUsageExceeded {
                    block_num: 10,
                    reason: "greylist net exceeded".into(),
                },
                3_080_007,
                "greylist_net_usage_exceeded",
            ),
            (
                ChainError::GreylistCpuUsageExceeded {
                    block_num: 10,
                    reason: "greylist cpu exceeded".into(),
                },
                3_080_008,
                "greylist_cpu_usage_exceeded",
            ),
        ];
        for (err, expected_code, expected_name) in cases {
            let mapped = SpringRpcError::from_chain_error(&err);
            assert_eq!(mapped.fc_code(), expected_code);
            assert_eq!(mapped.name(), expected_name);
            assert_eq!(mapped.http_status(), 500);
        }
    }

    #[tokio::test]
    async fn tcp_producer_api_enforces_bearer_token_and_rejects_duplicate_authorization_headers() {
        let svc = Arc::new(FilterAndGreylistService::default());
        let mut cfg = HttpApiConfig::new("127.0.0.1:0".parse().unwrap());
        cfg.enable_producer_api = true;
        cfg.producer_api_token = Some("tcp-bp-secret-93".into());
        let handle = HttpApiServer::bind(cfg, svc).await.expect("bind");
        let base = format!("http://{}", handle.local_addr());
        let client = reqwest::Client::new();

        // /v1/chain/get_info stays accessible without a token.
        let r = client
            .get(format!("{base}/v1/chain/get_info"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);

        // /v1/producer/get_whitelist_blacklist & /v1/ha/status require Bearer token.
        for path in ["/v1/producer/get_whitelist_blacklist", "/v1/ha/status"] {
            let r = client.get(format!("{base}{path}")).send().await.unwrap();
            assert_eq!(r.status(), 401);
            let r = client
                .get(format!("{base}{path}"))
                .header("Authorization", "Bearer wrong")
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 403);
            let r = client
                .get(format!("{base}{path}"))
                .header("Authorization", "Bearer tcp-bp-secret-93")
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 200);
        }

        // Duplicate Authorization headers fail closed with 400 Bad Request over raw TCP.
        let mut raw = TcpStream::connect(handle.local_addr()).await.unwrap();
        raw.write_all(
            b"GET /v1/producer/get_whitelist_blacklist HTTP/1.1\r\n\
              Host: 127.0.0.1\r\n\
              Authorization: Bearer tcp-bp-secret-93\r\n\
              Authorization: Bearer other\r\n\
              Connection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut buf = Vec::new();
        raw.read_to_end(&mut buf).await.unwrap();
        let resp = String::from_utf8_lossy(&buf);
        assert!(
            resp.starts_with("HTTP/1.1 400 "),
            "expected 400, got: {resp}"
        );

        handle.wait_stopped().await.unwrap();
    }

    #[test]
    fn subjective_billing_producer_api_auth_gate_live_update_preservation_and_error_codes() {
        use antelope_chain::{SubjectiveBillingLane, validate_subjective_cpu_leeway_us};

        let svc = FilterAndGreylistService::default();
        let mut cfg = HttpApiConfig::new("127.0.0.1:8888".parse().unwrap());
        cfg.enable_producer_api = true;

        // 1. PR #95 security gate: non-loopback peer receives 403 on both new endpoints.
        let remote: SocketAddr = "203.0.113.42:55555".parse().unwrap();
        for (method, path) in [
            ("GET", "/v1/producer/get_subjective_billing"),
            ("POST", "/v1/producer/get_subjective_billing"),
            ("POST", "/v1/producer/set_subjective_billing"),
        ] {
            let (st, _) =
                dispatch_http_request_with_peer(&cfg, &svc, remote, None, method, path, b"{}");
            assert_eq!(st, 403, "remote peer must get 403 on {method} {path}");
        }

        // 2. Bearer token enforcement on both new endpoints.
        let mut auth_cfg = cfg.clone();
        auth_cfg.producer_api_token = Some("sb-secret-94".into());
        let local: SocketAddr = "127.0.0.1:55555".parse().unwrap();
        for (method, path, body) in [
            (
                "POST",
                "/v1/producer/get_subjective_billing",
                b"{}".as_slice(),
            ),
            (
                "POST",
                "/v1/producer/set_subjective_billing",
                br#"{"disable_subjective_api_billing":false}"#.as_slice(),
            ),
        ] {
            let (st, _) =
                dispatch_http_request_with_peer(&auth_cfg, &svc, local, None, method, path, body);
            assert_eq!(st, 401, "missing token must return 401 on {path}");
            let (st, _) = dispatch_http_request_with_peer(
                &auth_cfg,
                &svc,
                local,
                Some("Bearer wrong"),
                method,
                path,
                body,
            );
            assert_eq!(st, 403, "wrong token must return 403 on {path}");
        }

        // 3. Seed accrued bills on accounts A (alice) and B (bob).
        {
            let mut sb = svc.subjective_billing.lock().unwrap();
            sb.apply_update(&SubjectiveBillingUpdate {
                disable_subjective_api_billing: Some(false),
                ..SubjectiveBillingUpdate::default()
            })
            .unwrap();
            let now_us = 946_684_800_000_000_i64;
            sb.record_failure(
                SubjectiveBillingLane::Api,
                &[n("alice")],
                1_200,
                now_us,
                10,
                true,
            );
            sb.record_failure(
                SubjectiveBillingLane::Api,
                &[n("bob")],
                2_500,
                now_us,
                10,
                true,
            );
            sb.record_failure(
                SubjectiveBillingLane::Api,
                &[n("bob")],
                500,
                now_us,
                10,
                true,
            );
        }

        // 4. Empty `{}` or empty body rejected with 400 on set_subjective_billing; GET -> 405.
        let (st, _) = post_any(
            &cfg,
            &svc,
            "/v1/producer/set_subjective_billing",
            &json!({}),
        );
        assert_eq!(st, 400);
        let (st, _) = dispatch_http_request(
            &cfg,
            &svc,
            "POST",
            "/v1/producer/set_subjective_billing",
            b"",
        );
        assert_eq!(st, 400);
        let (st, _) = dispatch_http_request(
            &cfg,
            &svc,
            "GET",
            "/v1/producer/set_subjective_billing",
            b"",
        );
        assert_eq!(st, 405);

        // 5. Invalid partial update (negative leeway) rejected atomically without mutating state.
        let (st, _) = post_any(
            &cfg,
            &svc,
            "/v1/producer/set_subjective_billing",
            &json!({
                "add_exempt_accounts": ["carol"],
                "subjective_cpu_leeway_us": -5,
            }),
        );
        assert_eq!(st, 400);
        assert!(validate_subjective_cpu_leeway_us(-5).is_err());

        // 6. Valid live update: add carol to exemptions, update decay/window, selectively clear alice.
        //    Bob's live accrued subjective CPU bill (3000 us) & failure count (2) MUST be preserved!
        let (st, _) = post_any(
            &cfg,
            &svc,
            "/v1/producer/set_subjective_billing",
            &json!({
                "add_exempt_accounts": ["carol"],
                "subjective_cpu_leeway_us": 42000,
                "subjective_account_max_failures": 5,
                "subjective_account_max_failures_window_size": 2,
                "subjective_account_decay_time_minutes": 60,
                "clear_accounts": ["alice"],
            }),
        );
        assert_eq!(st, 201);

        let (st, bob_resp) = post_any(
            &cfg,
            &svc,
            "/v1/producer/get_subjective_billing",
            &json!({ "account": "bob" }),
        );
        assert_eq!(st, 200);
        assert_eq!(
            bob_resp["disable_subjective_account_billing"],
            json!(["carol"])
        );
        assert_eq!(bob_resp["subjective_cpu_leeway_us"], 42_000);
        assert_eq!(bob_resp["subjective_account_max_failures"], 5);
        assert_eq!(bob_resp["subjective_account_max_failures_window_size"], 2);
        assert_eq!(bob_resp["subjective_account_decay_time_minutes"], 60);
        assert_eq!(bob_resp["tracked_accounts"], 1);
        assert_eq!(bob_resp["account"]["account"], "bob");
        assert_eq!(bob_resp["account"]["subjective_cpu_bill_us"], 3_000);
        assert_eq!(bob_resp["account"]["failures_in_window"], 2);

        let (st, alice_resp) = post_any(
            &cfg,
            &svc,
            "/v1/producer/get_subjective_billing",
            &json!({ "account": "alice" }),
        );
        assert_eq!(st, 200);
        assert_eq!(alice_resp["account"]["subjective_cpu_bill_us"], 0);
        assert_eq!(alice_resp["account"]["failures_in_window"], 0);

        // 7. update_runtime_options updates subjective_cpu_leeway_us live and rejects negative values.
        let (st, _) = post_any(
            &cfg,
            &svc,
            "/v1/producer/update_runtime_options",
            &json!({ "subjective_cpu_leeway_us": 15_000 }),
        );
        assert_eq!(st, 201);
        let (st, bytes) =
            dispatch_http_request(&cfg, &svc, "GET", "/v1/producer/get_runtime_options", b"");
        assert_eq!(st, 200);
        let opts: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(opts["subjective_cpu_leeway_us"], 15_000);
        let (st, _) = post_any(
            &cfg,
            &svc,
            "/v1/producer/update_runtime_options",
            &json!({ "subjective_cpu_leeway_us": -1 }),
        );
        assert_eq!(st, 400);

        // 8. ChainError CPU/deadline variants map cleanly to canonical Spring codes & HTTP statuses.
        let mapped = SpringRpcError::from_chain_error(&ChainError::TxCpuUsageExceeded {
            block_num: 10,
            reason: "subjective throttle".into(),
        });
        assert_eq!(mapped.fc_code(), 3_080_004);
        assert_eq!(mapped.name(), "tx_cpu_usage_exceeded");
        assert_eq!(mapped.http_status(), 500);

        let block_cpu = SpringRpcError::from_chain_error(&ChainError::BlockCpuUsageExceeded {
            block_num: 10,
            reason: "not enough time left in block to complete executing transaction 5000us (limit 4000us)".into(),
        });
        assert_eq!(block_cpu.fc_code(), 3_080_005);
        assert_eq!(block_cpu.name(), "block_cpu_usage_exceeded");
        assert_eq!(
            block_cpu.what(),
            "Transaction CPU usage is too much for the remaining allowable usage of the current block"
        );
        assert_eq!(block_cpu.http_status(), 500);

        let node_deadline = SpringRpcError::from_chain_error(&ChainError::DeadlineExceeded {
            block_num: 10,
            reason: "deadline exceeded 5000us (limit 4000us)".into(),
        });
        assert_eq!(node_deadline.fc_code(), 3_080_006);
        assert_eq!(node_deadline.name(), "deadline_exception");
        assert_eq!(node_deadline.what(), "Transaction took too long");
        assert_eq!(node_deadline.http_status(), 408);

        let leeway = SpringRpcError::from_chain_error(&ChainError::LeewayDeadlineExceeded {
            block_num: 10,
            reason: "the transaction was unable to complete by deadline, but it is possible it could have succeeded if it were allowed to run to completion 15000us (limit 12000us)".into(),
        });
        assert_eq!(leeway.fc_code(), 3_081_001);
        assert_eq!(leeway.name(), "leeway_deadline_exception");
        assert_eq!(
            leeway.what(),
            "Transaction reached the deadline set due to leeway on account CPU limits"
        );
        assert_eq!(leeway.http_status(), 500);
    }
}
