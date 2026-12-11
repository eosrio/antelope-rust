//! Production-grade Reference Relayer for `mpc.signer` on Antelope Savanna chains.
//!
//! Closes the end-to-end relay loop between an on-chain `mpc.signer` contract, a companion
//! `antelope-mpc node`, and optional foreign-chain RPC broadcasters:
//!
//! 1. **Poll pending requests:** Queries `/v1/chain/get_info` and `/v1/chain/get_table_rows`
//!    (`table = "requests"`, `status == 0`) with pagination, enforcing finality
//!    (`created_block <= last_irreversible_block_num` when `require_irreversible = true`) and
//!    an atomically persisted idempotent cursor + dedup set so restarts never double-submit or
//!    stall.
//! 2. **Collect threshold signature:** Calls the MPC node's authenticated `POST /v1/mpc/sign`
//!    with `Authorization: Bearer <token>` (or `POST /v1/mpc/observe_and_sign` with a finalized
//!    `SignRequestProofEnvelope` when `use_action_proofs = true`). Auth failures (`401`/`403`)
//!    fail closed immediately without mutating cursor state.
//! 3. **Pack, sign, and push `mpc.signer::respond`:** Encodes exact `fc::raw` bytes for
//!    `respond(responder, request_id, derived_pubkey, signature)`, computes `tx.sig_digest`,
//!    signs with a dedicated relayer private key loaded strictly from file or environment variable
//!    (never hardcoded), formats canonical `SIG_K1_`/`SIG_R1_`, and submits via
//!    `/v1/chain/push_transaction` with bounded exponential-backoff retry on transient failures.
//! 4. **Optional target-chain broadcast hook:** Pluggable [`TargetChainBroadcaster`] trait
//!    (built-in EVM `eth_sendRawTransaction`, Solana `sendTransaction`, Bitcoin
//!    `sendrawtransaction`, or webhook), defaulting safely to Antelope `respond`-only mode.
//! 5. **Observability:** Prometheus text exposition metrics (`GET /metrics` + `GET /healthz`)
//!    and structured JSON logs on `stderr` (never emitting bearer tokens or private keys).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use antelope_crypto::{PrivateKey, base58_encode};
use antelope_finality::SavannaActionProof;
use antelope_primitives::{
    Action, ActionReceipt, Checksum256, FcDecode, FcEncode, FcReader, FcWriter, Name,
    PermissionLevel, Transaction, TransactionHeader, VarUint32, WireSignature,
};
use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use zeroize::Zeroize;

use crate::error::{MpcError, MpcResult};
use crate::net_node::ADMIN_TOKEN_ENV;
use crate::observer::{DEFAULT_MPC_CONTRACT, SignRequestProofEnvelope};
use crate::service::{
    DOMAIN_ECDSA_SECP256K1, DOMAIN_FROST_ED25519, DOMAIN_TAPROOT_BIP340, SignedResponse,
    ThresholdOutput,
};

/// Default environment variable holding the dedicated relayer Antelope signing private key
/// (`PVT_K1_...`, `PVT_R1_...`, or legacy WIF `5...`).
pub const RELAYER_KEY_ENV: &str = "ANTELOPE_MPC_RELAYER_KEY";
/// On-chain `requests.status` value for pending requests (`contracts/mpc-signer/src/lib.rs`).
pub const REQUEST_STATUS_PENDING: u8 = 0;
/// Maximum HTTP response body accepted by the relayer's RPC client (16 MiB).
const MAX_RELAYER_HTTP_BYTES: usize = 16 * 1024 * 1024;
/// Default connect timeout per HTTP request.
const RELAYER_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Default total wall-clock timeout per fast Antelope RPC HTTP request (`30 s`).
const RELAYER_HTTP_TIMEOUT: Duration = Duration::from_secs(30);
/// Default total wall-clock timeout in seconds for companion MPC node HTTP calls (`300 s`,
/// matching `ceremony_io_timeout_secs`).
pub const DEFAULT_MPC_HTTP_TIMEOUT_SECS: u64 = 300;
/// Default per-rank leader failover delay in seconds for deterministic per-request stagger (`20 s`).
pub const DEFAULT_LEADER_FAILOVER_DELAY_SECS: u64 = 20;
/// Cache TTL for active committee responder accounts fetched from `mpc.signer::committee`.
const COMMITTEE_CACHE_TTL: Duration = Duration::from_secs(60);
/// Short backoff TTL before re-querying `mpc.signer::committee` after an RPC/schema error.
const COMMITTEE_ERROR_BACKOFF_TTL: Duration = Duration::from_secs(15);

/// Classified error returned by relayer operations so callers and retry loops distinguish
/// fail-closed authentication errors, permanent contract/input errors, and retryable transient
/// transport/server faults.
#[derive(Debug, Error)]
pub enum RelayerError {
    /// HTTP `401` / `403` authentication or authorization rejection (never retried).
    #[error("authentication failed (HTTP {status}): {body}")]
    AuthFailed {
        /// HTTP status code (`401` or `403`).
        status: u16,
        /// Response body snippet.
        body: String,
    },
    /// Permanent non-retryable failure (invalid config, `4xx` contract rejection, bad payload).
    #[error("permanent relayer error: {0}")]
    Permanent(String),
    /// Transient transport, timeout, or `5xx`/`429` error eligible for bounded backoff retry.
    #[error("transient relayer error: {0}")]
    Transient(String),
}

impl RelayerError {
    /// Returns `true` iff this failure is transient and safe to retry with exponential backoff.
    #[must_use]
    pub const fn is_transient(&self) -> bool {
        matches!(self, Self::Transient(_))
    }

    /// Returns `true` iff this failure was an authentication / authorization rejection.
    #[must_use]
    pub const fn is_auth_failed(&self) -> bool {
        matches!(self, Self::AuthFailed { .. })
    }
}

/// Optional target-chain JSON-RPC broadcaster settings (defaults to safe `respond`-only mode).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetChainBroadcastConfig {
    /// Optional EVM JSON-RPC endpoint for `eth_sendRawTransaction` (only invoked if a raw tx is provided).
    #[serde(default)]
    pub evm_rpc_url: Option<String>,
    /// Optional Solana JSON-RPC endpoint for `sendTransaction` (Base64 wire tx).
    #[serde(default)]
    pub solana_rpc_url: Option<String>,
    /// Optional Bitcoin JSON-RPC endpoint for `sendrawtransaction`.
    #[serde(default)]
    pub bitcoin_rpc_url: Option<String>,
    /// Optional webhook URL receiving `{request, signed}` JSON notifications after `respond`.
    #[serde(default)]
    pub webhook_url: Option<String>,
}

/// Configuration for [`MpcRelayer`] (TOML-serializable; secrets are loaded from files or env vars).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayerConfig {
    /// Antelope node HTTP RPC base URL (e.g., `"http://127.0.0.1:8888"`).
    pub antelope_rpc_url: String,
    /// Companion `antelope-mpc node` HTTP API base URL (e.g., `"http://127.0.0.1:8787"`).
    pub mpc_node_url: String,
    /// On-chain MPC signer contract account (default `"mpc.signer"`).
    #[serde(default = "default_mpc_contract")]
    pub mpc_contract: String,
    /// Optional pinned 64-hex Antelope `chain_id` (checked against `/v1/chain/get_info`).
    #[serde(default)]
    pub chain_id: Option<String>,
    /// Authorized committee responder account submitting `mpc.signer::respond`.
    pub responder: String,
    /// Permission name used on the `respond` action (default `"active"`).
    #[serde(default = "default_permission")]
    pub responder_permission: String,
    /// Path to file containing the relayer's private key (`PVT_K1_...`, `PVT_R1_...`, or WIF).
    /// When omitted, loaded from `relayer_key_env` (default `ANTELOPE_MPC_RELAYER_KEY`).
    #[serde(default)]
    pub relayer_key_file: Option<String>,
    /// Environment variable name for the relayer private key (default `ANTELOPE_MPC_RELAYER_KEY`).
    #[serde(default = "default_relayer_key_env")]
    pub relayer_key_env: String,
    /// Optional file containing the MPC node's admin bearer token (mode `0600`).
    /// When omitted, loaded from `mpc_admin_token_env` (default `ANTELOPE_MPC_ADMIN_TOKEN`).
    #[serde(default)]
    pub mpc_admin_token_file: Option<String>,
    /// Environment variable name for the MPC bearer token (default `ANTELOPE_MPC_ADMIN_TOKEN`).
    #[serde(default = "default_admin_token_env")]
    pub mpc_admin_token_env: String,
    /// Optional path to persist the idempotent JSON cursor and dedup set across restarts.
    #[serde(default)]
    pub state_path: Option<String>,
    /// Polling interval in milliseconds when running in daemon loop mode (default `500`).
    #[serde(default = "default_poll_interval_ms")]
    pub poll_interval_ms: u64,
    /// Maximum rows fetched per `/v1/chain/get_table_rows` batch (default `100`).
    #[serde(default = "default_table_batch_limit")]
    pub table_batch_limit: u32,
    /// Wait until `request.created_block <= last_irreversible_block_num` before signing (default `true`).
    #[serde(default = "default_true")]
    pub require_irreversible: bool,
    /// When `true`, fetches finalized [`SignRequestProofEnvelope`]s and calls
    /// `POST /v1/mpc/observe_and_sign`; when `false` (default), calls authenticated
    /// `POST /v1/mpc/sign`.
    #[serde(default)]
    pub use_action_proofs: bool,
    /// When `true`, requests EOSIO-canonical signatures on Domain 0 (`secp256k1` ECDSA).
    #[serde(default)]
    pub eosio_canonical: bool,
    /// Antelope transaction expiration offset in seconds added to `head_block_time` (default `60`).
    #[serde(default = "default_tx_expiration_secs")]
    pub tx_expiration_secs: u32,
    /// Maximum retries on transient HTTP/network errors per RPC call (default `3`).
    #[serde(default = "default_max_retries")]
    pub max_retries: u32,
    /// Initial exponential backoff delay in milliseconds (default `250`).
    #[serde(default = "default_initial_backoff_ms")]
    pub initial_backoff_ms: u64,
    /// Maximum capped exponential backoff delay in milliseconds (default `5000`).
    #[serde(default = "default_max_backoff_ms")]
    pub max_backoff_ms: u64,
    /// Total wall-clock HTTP timeout in seconds for companion MPC node calls
    /// (`/v1/mpc/observe_and_sign`, `/v1/mpc/sign`, `/v1/mpc/sync_block`; default `300`, matching
    /// `ceremony_io_timeout_secs`). Fast Antelope RPC polls keep a `30 s` timeout.
    #[serde(default = "default_mpc_http_timeout_secs")]
    pub mpc_http_timeout_secs: u64,
    /// Per-rank failover delay in seconds for deterministic per-request leader stagger across
    /// active `mpc.signer::committee` responders (`0` disables staggering; default `20`).
    #[serde(default = "default_leader_failover_delay_secs")]
    pub leader_failover_delay_secs: u64,
    /// Optional loopback listen address (`host:port`) exposing Prometheus `GET /metrics` and `GET /healthz`.
    #[serde(default)]
    pub metrics_listen: Option<String>,
    /// Domains delivered off-chain after signing, with no Antelope `respond` transaction.
    #[serde(default)]
    pub offchain_only_domains: Vec<u64>,
    /// Optional target-chain broadcaster hooks (defaults to Antelope `respond`-only mode).
    #[serde(default)]
    pub target_chain: TargetChainBroadcastConfig,
}

impl RelayerConfig {
    /// Effective total HTTP timeout for companion MPC node calls (clamped to `>= 1 s`).
    #[must_use]
    pub fn mpc_http_timeout(&self) -> Duration {
        Duration::from_secs(self.mpc_http_timeout_secs.max(1))
    }

    /// Per-rank failover delay for deterministic leader stagger (`0` disables stagger).
    #[must_use]
    pub const fn leader_failover_delay(&self) -> Duration {
        Duration::from_secs(self.leader_failover_delay_secs)
    }
}

impl fmt::Debug for RelayerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayerConfig")
            .field("antelope_rpc_url", &self.antelope_rpc_url)
            .field("mpc_node_url", &self.mpc_node_url)
            .field("mpc_contract", &self.mpc_contract)
            .field("chain_id", &self.chain_id)
            .field("responder", &self.responder)
            .field("responder_permission", &self.responder_permission)
            .field("relayer_key_file", &self.relayer_key_file)
            .field("relayer_key_env", &self.relayer_key_env)
            .field("mpc_admin_token_file", &self.mpc_admin_token_file)
            .field("mpc_admin_token_env", &self.mpc_admin_token_env)
            .field("state_path", &self.state_path)
            .field("poll_interval_ms", &self.poll_interval_ms)
            .field("require_irreversible", &self.require_irreversible)
            .field("use_action_proofs", &self.use_action_proofs)
            .field("eosio_canonical", &self.eosio_canonical)
            .field("mpc_http_timeout_secs", &self.mpc_http_timeout_secs)
            .field(
                "leader_failover_delay_secs",
                &self.leader_failover_delay_secs,
            )
            .field("metrics_listen", &self.metrics_listen)
            .field("offchain_only_domains", &self.offchain_only_domains)
            .finish()
    }
}

fn default_mpc_contract() -> String {
    DEFAULT_MPC_CONTRACT.to_owned()
}
fn default_permission() -> String {
    "active".to_owned()
}
fn default_relayer_key_env() -> String {
    RELAYER_KEY_ENV.to_owned()
}
fn default_admin_token_env() -> String {
    ADMIN_TOKEN_ENV.to_owned()
}
const fn default_poll_interval_ms() -> u64 {
    500
}
const fn default_table_batch_limit() -> u32 {
    100
}
const fn default_true() -> bool {
    true
}
const fn default_tx_expiration_secs() -> u32 {
    60
}
const fn default_max_retries() -> u32 {
    3
}
const fn default_initial_backoff_ms() -> u64 {
    250
}
const fn default_max_backoff_ms() -> u64 {
    5_000
}
const fn default_mpc_http_timeout_secs() -> u64 {
    DEFAULT_MPC_HTTP_TIMEOUT_SECS
}
const fn default_leader_failover_delay_secs() -> u64 {
    DEFAULT_LEADER_FAILOVER_DELAY_SECS
}

/// Computes this responder's deterministic failover rank (`0` = primary leader acting
/// immediately, `1..n-1` = staggered backups) for `request_id` against `active_responders`.
///
/// Active responders are sorted canonically by account name and deduplicated. Falls back
/// gracefully to rank `0` when `active_responders` is empty or `my_responder` is not listed.
#[must_use]
pub fn compute_leader_rank(
    request_id: u64,
    my_responder: &str,
    active_responders: &[String],
) -> usize {
    let mut sorted: Vec<&str> = active_responders
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    sorted.sort_unstable();
    sorted.dedup();
    if sorted.is_empty() {
        return 0;
    }
    let me = my_responder.trim();
    let Some(my_idx) = sorted.iter().position(|&acct| acct == me) else {
        return 0;
    };
    let n = sorted.len();
    let leader_idx = (request_id % (n as u64)) as usize;
    (my_idx + n - leader_idx) % n
}

fn deserialize_bool_from_bool_or_int<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    struct BoolOrIntVisitor;
    impl de::Visitor<'_> for BoolOrIntVisitor {
        type Value = bool;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a boolean, 0/1 integer, or boolean string")
        }

        fn visit_bool<E: de::Error>(self, v: bool) -> Result<bool, E> {
            Ok(v)
        }

        fn visit_u64<E: de::Error>(self, v: u64) -> Result<bool, E> {
            match v {
                0 => Ok(false),
                1 => Ok(true),
                _ => Err(E::custom(format!("invalid boolean integer {v}"))),
            }
        }

        fn visit_i64<E: de::Error>(self, v: i64) -> Result<bool, E> {
            match v {
                0 => Ok(false),
                1 => Ok(true),
                _ => Err(E::custom(format!("invalid boolean integer {v}"))),
            }
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<bool, E> {
            match v.trim().to_ascii_lowercase().as_str() {
                "true" | "1" => Ok(true),
                "false" | "0" => Ok(false),
                _ => Err(E::custom(format!("invalid boolean string '{v}'"))),
            }
        }
    }
    deserializer.deserialize_any(BoolOrIntVisitor)
}

/// Normalizes an optional `0x`-prefixed or mixed-case hex string to canonical lowercase hex.
fn normalize_hex_str(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    stripped.to_ascii_lowercase()
}

fn deserialize_u64_from_num_or_str<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    struct NumOrStrVisitor;
    impl de::Visitor<'_> for NumOrStrVisitor {
        type Value = u64;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a non-negative integer or base-10 unsigned integer string")
        }

        fn visit_u64<E: de::Error>(self, v: u64) -> Result<u64, E> {
            Ok(v)
        }

        fn visit_i64<E: de::Error>(self, v: i64) -> Result<u64, E> {
            u64::try_from(v).map_err(|_| E::custom(format!("negative integer {v} not allowed")))
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<u64, E> {
            let trimmed = v.trim();
            if trimmed.is_empty() || trimmed.starts_with('+') {
                return Err(E::custom(format!("invalid unsigned decimal string '{v}'")));
            }
            trimmed
                .parse::<u64>()
                .map_err(|e| E::custom(format!("invalid unsigned integer string '{v}': {e}")))
        }
    }
    deserializer.deserialize_any(NumOrStrVisitor)
}

fn deserialize_u32_from_num_or_str<'de, D>(deserializer: D) -> Result<u32, D::Error>
where
    D: Deserializer<'de>,
{
    let v = deserialize_u64_from_num_or_str(deserializer)?;
    u32::try_from(v).map_err(|_| de::Error::custom(format!("integer {v} overflows u32")))
}

fn deserialize_u8_from_num_or_str<'de, D>(deserializer: D) -> Result<u8, D::Error>
where
    D: Deserializer<'de>,
{
    let v = deserialize_u64_from_num_or_str(deserializer)?;
    u8::try_from(v).map_err(|_| de::Error::custom(format!("integer {v} overflows u8")))
}

fn deserialize_opt_usize_from_num_or_str<'de, D>(deserializer: D) -> Result<Option<usize>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<Value>::deserialize(deserializer)?;
    match opt {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => {
            let v = n.as_u64().ok_or_else(|| {
                de::Error::custom(format!("expected non-negative integer, got {n}"))
            })?;
            usize::try_from(v)
                .map(Some)
                .map_err(|_| de::Error::custom(format!("integer {v} overflows usize")))
        }
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed.starts_with('+') {
                return Err(de::Error::custom(format!(
                    "invalid unsigned decimal string '{s}'"
                )));
            }
            let v: u64 = trimmed
                .parse()
                .map_err(|e| de::Error::custom(format!("invalid unsigned integer '{s}': {e}")))?;
            usize::try_from(v)
                .map(Some)
                .map_err(|_| de::Error::custom(format!("integer {v} overflows usize")))
        }
        Some(other) => Err(de::Error::custom(format!(
            "expected integer, decimal string, or null; got {other}"
        ))),
    }
}

fn deserialize_hex_lowercase<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    Ok(normalize_hex_str(&raw))
}

fn deserialize_opt_hex_lowercase<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    Ok(opt.map(|s| normalize_hex_str(&s)))
}

fn deserialize_string_or_num_default<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<Value>::deserialize(deserializer)?;
    match opt {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(s)) => Ok(s),
        Some(Value::Number(n)) => Ok(n.to_string()),
        Some(other) => Err(de::Error::custom(format!(
            "expected string, number, or null for next_key; got {other}"
        ))),
    }
}

/// On-chain pending request row decoded from `mpc.signer`'s `requests` table.
///
/// Accepts both JSON integers (Spring / `beta.9`) and decimal strings (Alcor `beta.8` and
/// Spring `u64 > u32::MAX`) for numeric fields, and normalizes hex checksums case-insensitively.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingContractRequest {
    /// Monotonic primary key in `mpc.signer::requests`.
    #[serde(deserialize_with = "deserialize_u64_from_num_or_str")]
    pub request_id: u64,
    /// Authenticated caller Antelope account name.
    pub caller: String,
    /// Target MPC domain ID (`0`, `1`, `2`, `3`).
    #[serde(deserialize_with = "deserialize_u64_from_num_or_str")]
    pub domain_id: u64,
    /// Caller derivation path.
    pub path: String,
    /// 32-byte payload hash hex (normalized to lowercase).
    #[serde(deserialize_with = "deserialize_hex_lowercase")]
    pub payload_hash: String,
    /// On-chain computed SHA3-256 tweak hex (optional in minimal mocks; normalized to lowercase).
    #[serde(default, deserialize_with = "deserialize_hex_lowercase")]
    pub tweak: String,
    /// Mode 1 callback contract (`""` for Mode 2).
    #[serde(default)]
    pub callback_contract: String,
    /// Mode 1 callback action (`""` for Mode 2).
    #[serde(default)]
    pub callback_action: String,
    /// Request status (`0 = pending`, `1 = fulfilled`, `2 = cancelled`).
    #[serde(deserialize_with = "deserialize_u8_from_num_or_str")]
    pub status: u8,
    /// Block number in which `sign` executed.
    #[serde(default, deserialize_with = "deserialize_u32_from_num_or_str")]
    pub created_block: u32,
    /// Optional action index inside `created_block` (used when `use_action_proofs = true`).
    #[serde(default, deserialize_with = "deserialize_opt_usize_from_num_or_str")]
    pub action_index: Option<usize>,
    /// Optional raw unsigned foreign transaction hex attached by an external solver/bridge.
    #[serde(default, deserialize_with = "deserialize_opt_hex_lowercase")]
    pub raw_foreign_tx_hex: Option<String>,
}

/// Canonical `fc::raw` payload of `mpc.signer::respond(responder, request_id, derived_pubkey, signature)`.
///
/// Layout matches `contracts/mpc-signer/src/lib.rs:51,869-875` byte-for-byte.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RespondActionPayload {
    /// Active committee responder account (`require_auth(responder)` on-chain).
    pub responder: Name,
    /// Primary key of the fulfilled request in `mpc.signer::requests`.
    pub request_id: u64,
    /// Derived public key bytes (33-byte SEC1 for Domain 0, 32-byte Ed25519/x-only for Domains 1/3).
    pub derived_pubkey: Vec<u8>,
    /// Threshold signature bytes (65-byte compact K1 for Domain 0, 64-byte FROST/BIP-340 for Domains 1/3).
    pub signature: Vec<u8>,
}

impl RespondActionPayload {
    /// Encodes canonically into Antelope `fc::raw` action data bytes.
    pub fn to_fc_bytes(&self) -> MpcResult<Vec<u8>> {
        let mut w = FcWriter::new();
        self.responder
            .fc_encode(&mut w)
            .map_err(|e| MpcError::Encoding(e.to_string()))?;
        self.request_id
            .fc_encode(&mut w)
            .map_err(|e| MpcError::Encoding(e.to_string()))?;
        w.write_bytes(&self.derived_pubkey)
            .map_err(|e| MpcError::Encoding(e.to_string()))?;
        w.write_bytes(&self.signature)
            .map_err(|e| MpcError::Encoding(e.to_string()))?;
        Ok(w.into_bytes())
    }

    /// Decodes strictly from Antelope `fc::raw` action data bytes (rejecting trailing garbage).
    pub fn from_fc_bytes(bytes: &[u8]) -> MpcResult<Self> {
        let mut r = FcReader::new(bytes);
        let responder = Name::fc_decode(&mut r).map_err(|e| MpcError::Encoding(e.to_string()))?;
        let request_id = u64::fc_decode(&mut r).map_err(|e| MpcError::Encoding(e.to_string()))?;
        let derived_pubkey = r
            .read_bytes()
            .map_err(|e| MpcError::Encoding(e.to_string()))?
            .to_vec();
        let signature = r
            .read_bytes()
            .map_err(|e| MpcError::Encoding(e.to_string()))?
            .to_vec();
        if r.remaining() != 0 {
            return Err(MpcError::Encoding(format!(
                "trailing {} bytes in RespondActionPayload",
                r.remaining()
            )));
        }
        Ok(Self {
            responder,
            request_id,
            derived_pubkey,
            signature,
        })
    }
}

/// Persisted idempotent cursor and deduplication state saved atomically across relayer restarts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayerState {
    /// Next `request_id` lower bound for `/v1/chain/get_table_rows` polling.
    pub cursor_next_request_id: u64,
    /// Set of `request_id`s already submitted to `mpc.signer::respond` or delivered off-chain.
    pub submitted_request_ids: BTreeSet<u64>,
    /// Cumulative count of successfully relayed requests persisted across restarts.
    pub total_relayed: u64,
}

impl RelayerState {
    /// Loads persisted state from `path` if it exists, or returns empty initial state.
    pub fn load_or_default(path: &Path) -> Result<Self, RelayerError> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path).map_err(|e| {
            RelayerError::Permanent(format!("read relayer state {}: {e}", path.display()))
        })?;
        serde_json::from_str(&raw).map_err(|e| {
            RelayerError::Permanent(format!("corrupt relayer state {}: {e}", path.display()))
        })
    }

    /// Atomically persists state via temporary file write + rename.
    pub fn save_atomic(&self, path: &Path) -> Result<(), RelayerError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| {
                RelayerError::Permanent(format!("create state directory {}: {e}", parent.display()))
            })?;
        }
        let mut tmp_name = path
            .file_name()
            .map(|n| n.to_os_string())
            .unwrap_or_else(|| "relayer.state.json".into());
        tmp_name.push(".tmp");
        let tmp_path = path.with_file_name(tmp_name);
        let data = serde_json::to_vec_pretty(self)
            .map_err(|e| RelayerError::Permanent(format!("serialize relayer state: {e}")))?;
        fs::write(&tmp_path, data).map_err(|e| {
            RelayerError::Permanent(format!("write temp state {}: {e}", tmp_path.display()))
        })?;
        fs::rename(&tmp_path, path).map_err(|e| {
            RelayerError::Permanent(format!("rename temp state to {}: {e}", path.display()))
        })
    }

    /// Advances `cursor_next_request_id` past contiguous submitted IDs starting at the cursor.
    fn advance_contiguous_cursor(&mut self) {
        if self.cursor_next_request_id == 0 {
            self.cursor_next_request_id = 1;
        }
        while self
            .submitted_request_ids
            .contains(&self.cursor_next_request_id)
        {
            self.cursor_next_request_id = self.cursor_next_request_id.saturating_add(1);
        }
    }
}

/// Prometheus-compatible atomic counters exposed by [`MpcRelayer`].
#[derive(Debug, Default)]
pub struct RelayerMetrics {
    /// Total poll cycles executed.
    pub polls_total: AtomicU64,
    /// Total pending rows inspected from `mpc.signer::requests`.
    pub requests_seen_total: AtomicU64,
    /// Requests skipped because they were already recorded in the idempotent dedup set.
    pub requests_skipped_dedup_total: AtomicU64,
    /// Requests deferred because `created_block > last_irreversible_block_num`.
    pub requests_skipped_unfinalized_total: AtomicU64,
    /// Requests deferred waiting for a lower-rank primary leader's failover stagger window.
    pub requests_skipped_leader_stagger_total: AtomicU64,
    /// Successful MPC threshold signatures obtained.
    pub mpc_sign_ok_total: AtomicU64,
    /// Non-auth MPC signing errors.
    pub mpc_sign_err_total: AtomicU64,
    /// Fail-closed HTTP 401/403 MPC authentication errors.
    pub mpc_auth_err_total: AtomicU64,
    /// Successful `mpc.signer::respond` Antelope transactions pushed.
    pub respond_push_ok_total: AtomicU64,
    /// Failed `mpc.signer::respond` pushes.
    pub respond_push_err_total: AtomicU64,
    /// Signed requests completed through off-chain delivery.
    pub requests_offchain_delivered_total: AtomicU64,
    /// Successful optional target-chain broadcasts.
    pub target_broadcast_ok_total: AtomicU64,
    /// Failed optional target-chain broadcasts.
    pub target_broadcast_err_total: AtomicU64,
    /// Transient HTTP retry attempts performed.
    pub retries_total: AtomicU64,
    /// Highest `request_id` successfully relayed.
    pub last_processed_request_id: AtomicU64,
}

impl RelayerMetrics {
    /// Formats all counters in standard Prometheus text exposition format (`0.0.4`).
    #[must_use]
    pub fn render_prometheus(&self) -> String {
        format!(
            "# HELP antelope_mpc_relayer_polls_total Total table polling cycles executed.\n\
             # TYPE antelope_mpc_relayer_polls_total counter\n\
             antelope_mpc_relayer_polls_total {}\n\
             # HELP antelope_mpc_relayer_requests_seen_total Pending mpc.signer requests inspected.\n\
             # TYPE antelope_mpc_relayer_requests_seen_total counter\n\
             antelope_mpc_relayer_requests_seen_total {}\n\
             # HELP antelope_mpc_relayer_requests_skipped_dedup_total Requests skipped by idempotent cursor/dedup state.\n\
             # TYPE antelope_mpc_relayer_requests_skipped_dedup_total counter\n\
             antelope_mpc_relayer_requests_skipped_dedup_total {}\n\
             # HELP antelope_mpc_relayer_requests_skipped_unfinalized_total Requests deferred awaiting Savanna LIB finality.\n\
             # TYPE antelope_mpc_relayer_requests_skipped_unfinalized_total counter\n\
             antelope_mpc_relayer_requests_skipped_unfinalized_total {}\n\
             # HELP antelope_mpc_relayer_requests_skipped_leader_stagger_total Requests deferred awaiting primary leader failover window.\n\
             # TYPE antelope_mpc_relayer_requests_skipped_leader_stagger_total counter\n\
             antelope_mpc_relayer_requests_skipped_leader_stagger_total {}\n\
             # HELP antelope_mpc_relayer_mpc_sign_ok_total Successful threshold MPC signatures fetched.\n\
             # TYPE antelope_mpc_relayer_mpc_sign_ok_total counter\n\
             antelope_mpc_relayer_mpc_sign_ok_total {}\n\
             # HELP antelope_mpc_relayer_mpc_sign_err_total Failed MPC signing attempts (non-auth).\n\
             # TYPE antelope_mpc_relayer_mpc_sign_err_total counter\n\
             antelope_mpc_relayer_mpc_sign_err_total {}\n\
             # HELP antelope_mpc_relayer_mpc_auth_err_total Fail-closed HTTP 401/403 MPC auth failures.\n\
             # TYPE antelope_mpc_relayer_mpc_auth_err_total counter\n\
             antelope_mpc_relayer_mpc_auth_err_total {}\n\
             # HELP antelope_mpc_relayer_respond_push_ok_total Successful mpc.signer::respond pushes.\n\
             # TYPE antelope_mpc_relayer_respond_push_ok_total counter\n\
             antelope_mpc_relayer_respond_push_ok_total {}\n\
             # HELP antelope_mpc_relayer_respond_push_err_total Failed mpc.signer::respond pushes.\n\
             # TYPE antelope_mpc_relayer_respond_push_err_total counter\n\
             antelope_mpc_relayer_respond_push_err_total {}\n\
             # HELP antelope_mpc_relayer_requests_offchain_delivered_total Signed requests completed through off-chain delivery.\n\
             # TYPE antelope_mpc_relayer_requests_offchain_delivered_total counter\n\
             antelope_mpc_relayer_requests_offchain_delivered_total {}\n\
             # HELP antelope_mpc_relayer_target_broadcast_ok_total Successful optional target-chain broadcasts.\n\
             # TYPE antelope_mpc_relayer_target_broadcast_ok_total counter\n\
             antelope_mpc_relayer_target_broadcast_ok_total {}\n\
             # HELP antelope_mpc_relayer_target_broadcast_err_total Failed optional target-chain broadcasts.\n\
             # TYPE antelope_mpc_relayer_target_broadcast_err_total counter\n\
             antelope_mpc_relayer_target_broadcast_err_total {}\n\
             # HELP antelope_mpc_relayer_retries_total Transient RPC retry attempts.\n\
             # TYPE antelope_mpc_relayer_retries_total counter\n\
             antelope_mpc_relayer_retries_total {}\n\
             # HELP antelope_mpc_relayer_last_processed_request_id Highest request_id relayed.\n\
             # TYPE antelope_mpc_relayer_last_processed_request_id gauge\n\
             antelope_mpc_relayer_last_processed_request_id {}\n",
            self.polls_total.load(Ordering::Relaxed),
            self.requests_seen_total.load(Ordering::Relaxed),
            self.requests_skipped_dedup_total.load(Ordering::Relaxed),
            self.requests_skipped_unfinalized_total
                .load(Ordering::Relaxed),
            self.requests_skipped_leader_stagger_total
                .load(Ordering::Relaxed),
            self.mpc_sign_ok_total.load(Ordering::Relaxed),
            self.mpc_sign_err_total.load(Ordering::Relaxed),
            self.mpc_auth_err_total.load(Ordering::Relaxed),
            self.respond_push_ok_total.load(Ordering::Relaxed),
            self.respond_push_err_total.load(Ordering::Relaxed),
            self.requests_offchain_delivered_total
                .load(Ordering::Relaxed),
            self.target_broadcast_ok_total.load(Ordering::Relaxed),
            self.target_broadcast_err_total.load(Ordering::Relaxed),
            self.retries_total.load(Ordering::Relaxed),
            self.last_processed_request_id.load(Ordering::Relaxed),
        )
    }
}

/// Optional pluggable hook invoked after an Antelope `mpc.signer::respond` push succeeds,
/// allowing operators to forward signed foreign-chain transactions to EVM/Solana/Bitcoin RPCs
/// or custom solver webhooks. Defaults safely to [`NoopBroadcaster`] (`respond`-only mode).
pub trait TargetChainBroadcaster: Send + Sync {
    /// Short human-readable name for logging.
    fn name(&self) -> &'static str;

    /// Optionally broadcasts the signed foreign transaction and returns a target tx hash/ID.
    fn broadcast(
        &self,
        request: &PendingContractRequest,
        signed: &SignedResponse,
    ) -> Result<Option<String>, RelayerError>;
}

/// Safe default broadcaster: Antelope `respond`-only mode (performs no external broadcasts).
#[derive(Debug, Default)]
pub struct NoopBroadcaster;

impl TargetChainBroadcaster for NoopBroadcaster {
    fn name(&self) -> &'static str {
        "noop"
    }

    fn broadcast(
        &self,
        _request: &PendingContractRequest,
        _signed: &SignedResponse,
    ) -> Result<Option<String>, RelayerError> {
        Ok(None)
    }
}

/// Built-in target-chain JSON-RPC / webhook broadcaster configured via [`TargetChainBroadcastConfig`].
#[derive(Debug, Clone)]
pub struct RpcTargetBroadcaster {
    config: TargetChainBroadcastConfig,
}

impl RpcTargetBroadcaster {
    /// Creates a new configured target-chain broadcaster.
    #[must_use]
    pub const fn new(config: TargetChainBroadcastConfig) -> Self {
        Self { config }
    }
}

impl TargetChainBroadcaster for RpcTargetBroadcaster {
    fn name(&self) -> &'static str {
        "rpc_target_broadcaster"
    }

    fn broadcast(
        &self,
        request: &PendingContractRequest,
        signed: &SignedResponse,
    ) -> Result<Option<String>, RelayerError> {
        if let Some(webhook) = &self.config.webhook_url {
            let body = serde_json::json!({
                "request": request,
                "signed": signed,
            })
            .to_string();
            let resp = http_request_json("POST", webhook, "", None, Some(&body))?;
            return Ok(Some(resp));
        }

        let Some(raw_tx_hex) = request
            .raw_foreign_tx_hex
            .as_deref()
            .filter(|s| !s.is_empty())
        else {
            return Ok(None);
        };

        match signed.domain_id {
            DOMAIN_ECDSA_SECP256K1 => {
                if let Some(url) = &self.config.evm_rpc_url {
                    let prefixed = if raw_tx_hex.starts_with("0x") {
                        raw_tx_hex.to_owned()
                    } else {
                        format!("0x{raw_tx_hex}")
                    };
                    let body = serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": request.request_id,
                        "method": "eth_sendRawTransaction",
                        "params": [prefixed],
                    })
                    .to_string();
                    let resp = http_request_json("POST", url, "", None, Some(&body))?;
                    let v: Value = serde_json::from_str(&resp)
                        .map_err(|e| RelayerError::Transient(format!("EVM RPC JSON: {e}")))?;
                    if let Some(err) = v.get("error")
                        && !err.is_null()
                    {
                        return Err(RelayerError::Transient(format!("EVM RPC error: {err}")));
                    }
                    return Ok(v
                        .get("result")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned));
                }
            }
            DOMAIN_FROST_ED25519 => {
                if let Some(url) = &self.config.solana_rpc_url {
                    let raw_bytes = hex::decode(raw_tx_hex).map_err(|e| {
                        RelayerError::Permanent(format!("invalid Solana raw_foreign_tx_hex: {e}"))
                    })?;
                    let b64 = base64_encode_std(&raw_bytes);
                    let body = serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": request.request_id,
                        "method": "sendTransaction",
                        "params": [b64, { "encoding": "base64" }],
                    })
                    .to_string();
                    let resp = http_request_json("POST", url, "", None, Some(&body))?;
                    let v: Value = serde_json::from_str(&resp)
                        .map_err(|e| RelayerError::Transient(format!("Solana RPC JSON: {e}")))?;
                    if let Some(err) = v.get("error")
                        && !err.is_null()
                    {
                        return Err(RelayerError::Transient(format!("Solana RPC error: {err}")));
                    }
                    return Ok(v
                        .get("result")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned));
                }
            }
            DOMAIN_TAPROOT_BIP340 => {
                if let Some(url) = &self.config.bitcoin_rpc_url {
                    let body = serde_json::json!({
                        "jsonrpc": "1.0",
                        "id": request.request_id,
                        "method": "sendrawtransaction",
                        "params": [raw_tx_hex],
                    })
                    .to_string();
                    let resp = http_request_json("POST", url, "", None, Some(&body))?;
                    let v: Value = serde_json::from_str(&resp)
                        .map_err(|e| RelayerError::Transient(format!("Bitcoin RPC JSON: {e}")))?;
                    if let Some(err) = v.get("error")
                        && !err.is_null()
                    {
                        return Err(RelayerError::Transient(format!("Bitcoin RPC error: {err}")));
                    }
                    return Ok(v
                        .get("result")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned));
                }
            }
            _ => {}
        }
        Ok(None)
    }
}

fn base64_encode_std(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Summary of one `MpcRelayer::poll_once` cycle.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollCycleReport {
    /// Pending rows inspected during this poll.
    pub seen: usize,
    /// Requests successfully signed & pushed to `mpc.signer::respond`.
    pub relayed_request_ids: Vec<u64>,
    /// Requests skipped because they were already in the idempotent dedup set.
    pub skipped_dedup: usize,
    /// Requests deferred awaiting LIB finality (`created_block > lib`).
    pub skipped_unfinalized: usize,
    /// Requests deferred awaiting a higher-priority leader's failover stagger window.
    #[serde(default)]
    pub skipped_leader_stagger: usize,
    /// Optional target-chain tx IDs returned by the broadcaster hook, keyed by `request_id`.
    pub target_broadcasts: BTreeMap<u64, String>,
    /// Per-request non-auth errors encountered during this poll.
    pub errors: BTreeMap<u64, String>,
}

/// Lightweight HTTP server exposing Prometheus `GET /metrics` and `GET /healthz`.
pub struct RelayerMetricsServer {
    local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl RelayerMetricsServer {
    /// Starts the metrics HTTP server on `bind_addr`.
    pub fn start(bind_addr: &str, metrics: Arc<RelayerMetrics>) -> Result<Self, RelayerError> {
        let listener = TcpListener::bind(bind_addr).map_err(|e| {
            RelayerError::Permanent(format!("bind metrics listener {bind_addr}: {e}"))
        })?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| RelayerError::Permanent(e.to_string()))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| RelayerError::Permanent(e.to_string()))?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let join = thread::spawn(move || {
            while !stop_flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 2048];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        let req_line = std::str::from_utf8(&buf[..n])
                            .unwrap_or("")
                            .lines()
                            .next()
                            .unwrap_or("");
                        let path = req_line.split_whitespace().nth(1).unwrap_or("/");
                        let (status, ct, body) = match path {
                            "/metrics" => (
                                "200 OK",
                                "text/plain; version=0.0.4",
                                metrics.render_prometheus(),
                            ),
                            "/healthz" => ("200 OK", "application/json", r#"{"ok":true}"#.into()),
                            _ => (
                                "404 Not Found",
                                "application/json",
                                r#"{"error":"not found"}"#.into(),
                            ),
                        };
                        let resp = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(15));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            local_addr,
            stop,
            join: Some(join),
        })
    }

    /// Actual bound socket address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Stops the metrics HTTP listener thread cleanly.
    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for RelayerMetricsServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Stateful Reference Relayer polling `mpc.signer::requests`, authenticating against an
/// `antelope-mpc node`, pushing signed `mpc.signer::respond` transactions, and invoking optional
/// target-chain broadcasters.
pub struct MpcRelayer {
    config: RelayerConfig,
    mpc_contract: Name,
    responder: Name,
    responder_permission: Name,
    pinned_chain_id: Option<Checksum256>,
    relayer_key: PrivateKey,
    mpc_admin_token: String,
    state_path: Option<PathBuf>,
    state: RelayerState,
    metrics: Arc<RelayerMetrics>,
    broadcaster: Box<dyn TargetChainBroadcaster>,
    metrics_server: Option<RelayerMetricsServer>,
    /// Cached canonical list of active `mpc.signer::committee` accounts with `(fetched_at, ttl)`.
    cached_committee: Option<(Instant, Duration, Vec<String>)>,
    /// Monotonic timestamp when each finalized pending `request_id` was first observed locally.
    first_seen_at: BTreeMap<u64, Instant>,
}

impl Drop for MpcRelayer {
    fn drop(&mut self) {
        self.mpc_admin_token.zeroize();
    }
}

impl MpcRelayer {
    /// Constructs a relayer loading the signing private key and MPC admin bearer token from the
    /// configured files or environment variables (never hardcoded).
    pub fn from_config(config: RelayerConfig) -> Result<Self, RelayerError> {
        let mut raw_key = load_secret_from_file_or_env(
            config.relayer_key_file.as_deref(),
            &config.relayer_key_env,
            "relayer signing key",
        )?;
        let relayer_key = PrivateKey::parse_str(&raw_key).map_err(|e| {
            raw_key.zeroize();
            RelayerError::Permanent(format!("invalid relayer private key: {e}"))
        })?;
        raw_key.zeroize();

        let mpc_admin_token = load_secret_from_file_or_env(
            config.mpc_admin_token_file.as_deref(),
            &config.mpc_admin_token_env,
            "MPC admin bearer token",
        )?;
        Self::new(config, relayer_key, mpc_admin_token)
    }

    /// Constructs a relayer with explicitly supplied `relayer_key` and `mpc_admin_token`.
    pub fn new(
        config: RelayerConfig,
        relayer_key: PrivateKey,
        mpc_admin_token: String,
    ) -> Result<Self, RelayerError> {
        let mpc_contract = Name::from_str(&config.mpc_contract).map_err(|e| {
            RelayerError::Permanent(format!(
                "invalid mpc_contract '{}': {e}",
                config.mpc_contract
            ))
        })?;
        let responder = Name::from_str(&config.responder).map_err(|e| {
            RelayerError::Permanent(format!("invalid responder '{}': {e}", config.responder))
        })?;
        let responder_permission = Name::from_str(&config.responder_permission).map_err(|e| {
            RelayerError::Permanent(format!(
                "invalid responder_permission '{}': {e}",
                config.responder_permission
            ))
        })?;
        let pinned_chain_id = match config.chain_id.as_deref().filter(|s| !s.is_empty()) {
            Some(h) => Some(Checksum256::from_str(h).map_err(|e| {
                RelayerError::Permanent(format!("invalid pinned chain_id '{h}': {e}"))
            })?),
            None => None,
        };
        if mpc_admin_token.trim().is_empty() && !config.use_action_proofs {
            return Err(RelayerError::Permanent(
                "MPC admin bearer token must not be empty for direct /v1/mpc/sign".into(),
            ));
        }

        let state_path = config.state_path.as_ref().map(PathBuf::from);
        let state = match &state_path {
            Some(p) => RelayerState::load_or_default(p)?,
            None => RelayerState::default(),
        };
        let metrics = Arc::new(RelayerMetrics::default());
        let metrics_server = match config.metrics_listen.as_deref().filter(|s| !s.is_empty()) {
            Some(addr) => Some(RelayerMetricsServer::start(addr, Arc::clone(&metrics))?),
            None => None,
        };
        let has_target_cfg = config.target_chain.evm_rpc_url.is_some()
            || config.target_chain.solana_rpc_url.is_some()
            || config.target_chain.bitcoin_rpc_url.is_some()
            || config.target_chain.webhook_url.is_some();
        let broadcaster: Box<dyn TargetChainBroadcaster> = if has_target_cfg {
            Box::new(RpcTargetBroadcaster::new(config.target_chain.clone()))
        } else {
            Box::new(NoopBroadcaster)
        };

        Ok(Self {
            config,
            mpc_contract,
            responder,
            responder_permission,
            pinned_chain_id,
            relayer_key,
            mpc_admin_token,
            state_path,
            state,
            metrics,
            broadcaster,
            metrics_server,
            cached_committee: None,
            first_seen_at: BTreeMap::new(),
        })
    }

    /// Replaces the target-chain broadcaster hook (defaults to [`NoopBroadcaster`] or configured RPC).
    pub fn with_broadcaster(mut self, broadcaster: Box<dyn TargetChainBroadcaster>) -> Self {
        self.broadcaster = broadcaster;
        self
    }

    /// Shared handle to Prometheus counters.
    #[must_use]
    pub fn metrics(&self) -> Arc<RelayerMetrics> {
        Arc::clone(&self.metrics)
    }

    /// Bound address of the Prometheus `/metrics` listener, if enabled.
    #[must_use]
    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_server
            .as_ref()
            .map(RelayerMetricsServer::local_addr)
    }

    /// Current persisted cursor & deduplication state snapshot.
    #[must_use]
    pub const fn state(&self) -> &RelayerState {
        &self.state
    }

    /// Runs one complete poll -> authenticated MPC sign -> `mpc.signer::respond` push -> optional
    /// target broadcast cycle.
    ///
    /// Authentication failures (`401`/`403`) fail closed immediately as `Err(RelayerError::AuthFailed)`
    /// without advancing the cursor or marking any request as submitted.
    pub fn poll_once(&mut self) -> Result<PollCycleReport, RelayerError> {
        self.metrics.polls_total.fetch_add(1, Ordering::Relaxed);
        let mut report = PollCycleReport::default();

        let info = self.fetch_chain_info()?;
        if let Some(pinned) = &self.pinned_chain_id
            && &info.chain_id != pinned
        {
            return Err(RelayerError::Permanent(format!(
                "Antelope RPC chain_id {} != pinned {}",
                info.chain_id, pinned
            )));
        }

        let rows = self.fetch_pending_requests()?;
        let mut active_committee_loaded: Option<Vec<String>> = None;
        let mut active_pending_ids = BTreeSet::new();
        for req in rows {
            if req.status != REQUEST_STATUS_PENDING {
                self.first_seen_at.remove(&req.request_id);
                // Non-pending row already finalized/cancelled on-chain; safe to advance cursor if contiguous.
                if req.request_id == self.state.cursor_next_request_id {
                    self.state.cursor_next_request_id = req.request_id.saturating_add(1);
                }
                continue;
            }
            report.seen += 1;
            self.metrics
                .requests_seen_total
                .fetch_add(1, Ordering::Relaxed);

            if self.state.submitted_request_ids.contains(&req.request_id) {
                self.first_seen_at.remove(&req.request_id);
                report.skipped_dedup += 1;
                self.metrics
                    .requests_skipped_dedup_total
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }

            if self.config.require_irreversible
                && req.created_block > info.last_irreversible_block_num
            {
                report.skipped_unfinalized += 1;
                self.metrics
                    .requests_skipped_unfinalized_total
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }

            // Deterministic per-request leader stagger across active `mpc.signer::committee`
            // responders so redundant relayers never race on the same `request_id` and burn
            // Beaver triples simultaneously.
            active_pending_ids.insert(req.request_id);
            if self.config.leader_failover_delay_secs > 0 {
                let active_responders = match &active_committee_loaded {
                    Some(list) => list,
                    None => {
                        let fetched = self.fetch_active_committee();
                        active_committee_loaded = Some(fetched);
                        active_committee_loaded.as_ref().expect("just inserted")
                    }
                };
                let rank =
                    compute_leader_rank(req.request_id, &self.config.responder, active_responders);
                let seen_at = *self
                    .first_seen_at
                    .entry(req.request_id)
                    .or_insert_with(Instant::now);
                let delay = Duration::from_secs(
                    (rank as u64).saturating_mul(self.config.leader_failover_delay_secs),
                );
                if rank > 0 && seen_at.elapsed() < delay {
                    report.skipped_leader_stagger += 1;
                    self.metrics
                        .requests_skipped_leader_stagger_total
                        .fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            }

            let signed = match self.request_mpc_signature(&info, &req) {
                Ok(resp) => {
                    self.metrics
                        .mpc_sign_ok_total
                        .fetch_add(1, Ordering::Relaxed);
                    resp
                }
                Err(e @ RelayerError::AuthFailed { .. }) => {
                    self.metrics
                        .mpc_auth_err_total
                        .fetch_add(1, Ordering::Relaxed);
                    log_json(
                        "ERROR",
                        "mpc_auth_failed",
                        serde_json::json!({
                            "request_id": req.request_id,
                            "domain_id": req.domain_id,
                            "error": e.to_string(),
                        }),
                    );
                    // Fail closed immediately on auth error without touching cursor/dedup state.
                    return Err(e);
                }
                Err(e) => {
                    self.metrics
                        .mpc_sign_err_total
                        .fetch_add(1, Ordering::Relaxed);
                    log_json(
                        "WARN",
                        "mpc_sign_failed",
                        serde_json::json!({
                            "request_id": req.request_id,
                            "domain_id": req.domain_id,
                            "error": e.to_string(),
                        }),
                    );
                    report.errors.insert(req.request_id, e.to_string());
                    continue;
                }
            };

            let configured_offchain = is_mode2_request(&req)
                && self.config.offchain_only_domains.contains(&req.domain_id);
            let respond = if configured_offchain {
                Ok(None)
            } else {
                extract_respond_wire_bytes(&signed).and_then(|(derived_pubkey, signature)| {
                    self.push_respond_tx(&info, &req, derived_pubkey, signature)
                })
            };
            let tx_id = match respond {
                Ok(id) => id,
                Err(e) => {
                    self.metrics
                        .respond_push_err_total
                        .fetch_add(1, Ordering::Relaxed);
                    log_json(
                        "WARN",
                        "respond_push_failed",
                        serde_json::json!({
                            "request_id": req.request_id,
                            "domain_id": req.domain_id,
                            "error": e.to_string(),
                        }),
                    );
                    report.errors.insert(req.request_id, e.to_string());
                    continue;
                }
            };

            // Without proof-backed caching, delivery must succeed before the request advances.
            let required_broadcast = if tx_id.is_none() && !self.config.use_action_proofs {
                let delivery = if self.broadcaster.name() == "noop" {
                    Ok(None)
                } else {
                    self.broadcaster.broadcast(&req, &signed)
                };
                match delivery {
                    Ok(Some(tx)) => Some(tx),
                    outcome => {
                        let error = match outcome {
                            Err(e) => {
                                self.metrics.target_broadcast_err_total.fetch_add(1, Ordering::Relaxed);
                                e.to_string()
                            }
                            _ => "Mode 2 requires action proofs or a broadcaster that delivers the signature".into(),
                        };
                        log_json(
                            "WARN",
                            "offchain_delivery_incomplete",
                            serde_json::json!({
                                "request_id": req.request_id,
                                "domain_id": req.domain_id,
                                "broadcaster": self.broadcaster.name(),
                                "error": &error,
                            }),
                        );
                        report.errors.insert(req.request_id, error);
                        continue;
                    }
                }
            } else {
                None
            };

            self.first_seen_at.remove(&req.request_id);
            active_pending_ids.remove(&req.request_id);
            self.state.submitted_request_ids.insert(req.request_id);
            self.state.total_relayed = self.state.total_relayed.saturating_add(1);
            self.state.advance_contiguous_cursor();
            self.metrics
                .last_processed_request_id
                .fetch_max(req.request_id, Ordering::Relaxed);
            if let Some(path) = &self.state_path {
                self.state.save_atomic(path)?;
            }

            report.relayed_request_ids.push(req.request_id);
            if let Some(tx_id) = tx_id {
                self.metrics
                    .respond_push_ok_total
                    .fetch_add(1, Ordering::Relaxed);
                log_json(
                    "INFO",
                    "respond_pushed",
                    serde_json::json!({
                        "request_id": req.request_id,
                        "domain_id": req.domain_id,
                        "tx_id": tx_id,
                        "epoch": signed.epoch,
                    }),
                );
            } else {
                self.metrics
                    .requests_offchain_delivered_total
                    .fetch_add(1, Ordering::Relaxed);
                log_json(
                    "INFO",
                    "respond_skipped_offchain_mode2",
                    serde_json::json!({
                        "request_id": req.request_id,
                        "domain_id": req.domain_id,
                        "epoch": signed.epoch,
                        "reason": if configured_offchain { "configured_domain" } else { "legacy_profile" },
                    }),
                );
            }

            let broadcast = required_broadcast.map_or_else(
                || self.broadcaster.broadcast(&req, &signed),
                |id| Ok(Some(id)),
            );
            match broadcast {
                Ok(Some(foreign_tx_id)) => {
                    self.metrics
                        .target_broadcast_ok_total
                        .fetch_add(1, Ordering::Relaxed);
                    log_json(
                        "INFO",
                        "target_chain_broadcast",
                        serde_json::json!({
                            "request_id": req.request_id,
                            "broadcaster": self.broadcaster.name(),
                            "target_tx_id": foreign_tx_id,
                        }),
                    );
                    report
                        .target_broadcasts
                        .insert(req.request_id, foreign_tx_id);
                }
                Ok(None) => {}
                Err(e) => {
                    self.metrics
                        .target_broadcast_err_total
                        .fetch_add(1, Ordering::Relaxed);
                    log_json(
                        "WARN",
                        "target_chain_broadcast_failed",
                        serde_json::json!({
                            "request_id": req.request_id,
                            "broadcaster": self.broadcaster.name(),
                            "error": e.to_string(),
                        }),
                    );
                }
            }
        }

        // Prune `first_seen_at` for any requests that were settled or cancelled on-chain by
        // another relayer before our failover window arrived.
        self.first_seen_at
            .retain(|req_id, _| active_pending_ids.contains(req_id));

        if let Some(path) = &self.state_path {
            self.state.save_atomic(path)?;
        }
        Ok(report)
    }

    /// Runs the polling daemon loop until `stop` becomes `true` (or an unrecoverable auth error
    /// occurs).
    pub fn run_loop(&mut self, stop: &AtomicBool) -> Result<(), RelayerError> {
        let interval = Duration::from_millis(self.config.poll_interval_ms.max(50));
        while !stop.load(Ordering::Relaxed) {
            match self.poll_once() {
                Ok(_) => {}
                Err(e) if e.is_auth_failed() => return Err(e),
                Err(e) => {
                    log_json(
                        "WARN",
                        "poll_cycle_failed",
                        serde_json::json!({ "error": e.to_string() }),
                    );
                }
            }
            let slept_until = Instant::now() + interval;
            while Instant::now() < slept_until && !stop.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(25).min(interval));
            }
        }
        Ok(())
    }

    fn with_retry<T, F>(&self, mut op: F) -> Result<T, RelayerError>
    where
        F: FnMut() -> Result<T, RelayerError>,
    {
        let mut attempt = 0u32;
        let mut delay_ms = self.config.initial_backoff_ms.max(1);
        let max_delay_ms = self.config.max_backoff_ms.max(delay_ms);
        loop {
            match op() {
                Ok(v) => return Ok(v),
                Err(e) if e.is_transient() && attempt < self.config.max_retries => {
                    attempt += 1;
                    self.metrics.retries_total.fetch_add(1, Ordering::Relaxed);
                    thread::sleep(Duration::from_millis(delay_ms));
                    delay_ms = delay_ms.saturating_mul(2).min(max_delay_ms);
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn fetch_chain_info(&self) -> Result<AntelopeChainInfo, RelayerError> {
        let raw = self.with_retry(|| {
            http_request_json(
                "GET",
                &self.config.antelope_rpc_url,
                "/v1/chain/get_info",
                None,
                None,
            )
        })?;
        let v: Value = serde_json::from_str(&raw)
            .map_err(|e| RelayerError::Transient(format!("invalid get_info JSON: {e}")))?;
        let chain_id_str = v["chain_id"]
            .as_str()
            .ok_or_else(|| RelayerError::Permanent("get_info missing chain_id".into()))?;
        let chain_id = Checksum256::from_str(chain_id_str)
            .map_err(|e| RelayerError::Permanent(format!("invalid get_info chain_id: {e}")))?;
        let head_block_num_u64 = v["head_block_num"].as_u64().ok_or_else(|| {
            RelayerError::Transient("get_info missing numeric head_block_num".into())
        })?;
        let head_block_num = u32::try_from(head_block_num_u64).map_err(|_| {
            RelayerError::Transient(format!(
                "get_info head_block_num out of u32 range: {head_block_num_u64}"
            ))
        })?;
        let head_block_id_str = v["head_block_id"]
            .as_str()
            .ok_or_else(|| RelayerError::Permanent("get_info missing head_block_id".into()))?;
        let head_block_id = Checksum256::from_str(head_block_id_str)
            .map_err(|e| RelayerError::Permanent(format!("invalid head_block_id: {e}")))?;
        let lib_num_u64 = v["last_irreversible_block_num"].as_u64().ok_or_else(|| {
            RelayerError::Transient(
                "get_info missing numeric last_irreversible_block_num (refusing to fail open)"
                    .into(),
            )
        })?;
        let lib_num = u32::try_from(lib_num_u64).map_err(|_| {
            RelayerError::Transient(format!(
                "get_info last_irreversible_block_num out of u32 range: {lib_num_u64}"
            ))
        })?;
        let tapos_block_id = v["last_irreversible_block_id"]
            .as_str()
            .and_then(|s| Checksum256::from_str(s).ok())
            .unwrap_or(head_block_id);
        let head_block_time_sec = match v["head_block_time"].as_str() {
            Some(ts) => parse_antelope_iso8601_secs(ts)?,
            None => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as u32,
        };
        Ok(AntelopeChainInfo {
            chain_id,
            head_block_num,
            last_irreversible_block_num: lib_num,
            tapos_block_id,
            head_block_time_sec,
        })
    }

    fn fetch_pending_requests(&self) -> Result<Vec<PendingContractRequest>, RelayerError> {
        let mut all = Vec::new();
        let mut lower_bound = self.state.cursor_next_request_id.to_string();
        let limit = self.config.table_batch_limit.clamp(1, 1000);
        // Bounded pagination cap prevents an infinite loop if a buggy node returns `more = true`
        // with an unchanged `next_key`.
        for _page in 0..64 {
            let body = serde_json::json!({
                "code": self.config.mpc_contract,
                "scope": self.config.mpc_contract,
                "table": "requests",
                "json": true,
                "lower_bound": lower_bound,
                "limit": limit,
            })
            .to_string();
            let raw = self.with_retry(|| {
                http_request_json(
                    "POST",
                    &self.config.antelope_rpc_url,
                    "/v1/chain/get_table_rows",
                    None,
                    Some(&body),
                )
            })?;
            let resp: TableRowsResponse = serde_json::from_str(&raw).map_err(|e| {
                RelayerError::Transient(format!("invalid get_table_rows JSON: {e}"))
            })?;
            all.extend(resp.rows);
            if !resp.more || resp.next_key.is_empty() || resp.next_key == lower_bound {
                break;
            }
            lower_bound = resp.next_key;
        }
        Ok(all)
    }

    /// Fetches and caches canonically sorted active responder account names from
    /// `mpc.signer::committee`. Falls back gracefully to an empty list (`rank = 0`) if the
    /// query fails or the RPC returns an unexpected table shape.
    fn fetch_active_committee(&mut self) -> Vec<String> {
        if let Some((fetched_at, ttl, cached)) = &self.cached_committee
            && fetched_at.elapsed() < *ttl
        {
            return cached.clone();
        }
        let fetched = self.query_active_committee_uncached();
        match fetched {
            Ok(mut active) => {
                active.sort_unstable();
                active.dedup();
                self.cached_committee = Some((Instant::now(), COMMITTEE_CACHE_TTL, active.clone()));
                active
            }
            Err(_) => {
                self.cached_committee =
                    Some((Instant::now(), COMMITTEE_ERROR_BACKOFF_TTL, Vec::new()));
                Vec::new()
            }
        }
    }

    fn query_active_committee_uncached(&self) -> Result<Vec<String>, RelayerError> {
        let mut active = Vec::new();
        let mut lower_bound = String::new();
        for _page in 0..16 {
            let mut body_val = serde_json::json!({
                "code": self.config.mpc_contract,
                "scope": self.config.mpc_contract,
                "table": "committee",
                "json": true,
                "limit": 100,
            });
            if !lower_bound.is_empty() {
                body_val["lower_bound"] = Value::String(lower_bound.clone());
            }
            let raw = http_request_json(
                "POST",
                &self.config.antelope_rpc_url,
                "/v1/chain/get_table_rows",
                None,
                Some(&body_val.to_string()),
            )?;
            let resp: CommitteeTableRowsResponse = serde_json::from_str(&raw).map_err(|e| {
                RelayerError::Transient(format!("invalid committee get_table_rows JSON: {e}"))
            })?;
            for row in resp.rows {
                let acct = row.account.trim();
                if row.active && !acct.is_empty() {
                    active.push(acct.to_owned());
                }
            }
            if !resp.more || resp.next_key.is_empty() || resp.next_key == lower_bound {
                break;
            }
            lower_bound = resp.next_key;
        }
        Ok(active)
    }

    fn request_mpc_signature(
        &self,
        info: &AntelopeChainInfo,
        req: &PendingContractRequest,
    ) -> Result<SignedResponse, RelayerError> {
        let token = (!self.mpc_admin_token.is_empty()).then_some(self.mpc_admin_token.as_str());
        let mpc_timeout = self.config.mpc_http_timeout();
        if self.config.use_action_proofs {
            // Sync block header / O(1) same-generation jump onto MPC committee so every peer has
            // `req.created_block` finalized before verifying the `SignRequestProofEnvelope`.
            let sync_body = serde_json::json!({ "block_num": req.created_block }).to_string();
            match self.with_retry(|| {
                http_request_json_with_timeout(
                    "POST",
                    &self.config.mpc_node_url,
                    "/v1/mpc/sync_block",
                    token,
                    Some(&sync_body),
                    mpc_timeout,
                )
            }) {
                Ok(_) => {}
                Err(e @ RelayerError::AuthFailed { .. }) if token.is_some() => return Err(e),
                Err(e) => {
                    log_json(
                        "WARN",
                        "observer_sync_warn",
                        serde_json::json!({
                            "request_id": req.request_id,
                            "created_block": req.created_block,
                            "error": e.to_string(),
                        }),
                    );
                }
            }

            let proof_req = build_action_proof_request_json(&self.config.mpc_contract, req);
            let env_raw = self.with_retry(|| {
                http_request_json(
                    "POST",
                    &self.config.antelope_rpc_url,
                    "/v1/chain/get_action_proof",
                    None,
                    Some(&proof_req),
                )
            })?;
            let envelope = parse_action_proof_envelope(&env_raw, Some(info.chain_id))?;
            let body = serde_json::json!({
                "envelope": envelope,
                "eosio_canonical": self.config.eosio_canonical && req.domain_id == DOMAIN_ECDSA_SECP256K1,
            })
            .to_string();
            let resp_raw = self.with_retry(|| {
                http_request_json_with_timeout(
                    "POST",
                    &self.config.mpc_node_url,
                    "/v1/mpc/observe_and_sign",
                    token,
                    Some(&body),
                    mpc_timeout,
                )
            })?;
            serde_json::from_str(&resp_raw).map_err(|e| {
                RelayerError::Permanent(format!("invalid observe_and_sign response JSON: {e}"))
            })
        } else {
            let body = serde_json::json!({
                "domain_id": req.domain_id,
                "caller": req.caller,
                "path": req.path,
                "payload_hex": req.payload_hash,
                "eosio_canonical": self.config.eosio_canonical && req.domain_id == DOMAIN_ECDSA_SECP256K1,
            })
            .to_string();
            let resp_raw = self.with_retry(|| {
                http_request_json_with_timeout(
                    "POST",
                    &self.config.mpc_node_url,
                    "/v1/mpc/sign",
                    token,
                    Some(&body),
                    mpc_timeout,
                )
            })?;
            serde_json::from_str(&resp_raw)
                .map_err(|e| RelayerError::Permanent(format!("invalid /v1/mpc/sign JSON: {e}")))
        }
    }

    fn push_respond_tx(
        &self,
        info: &AntelopeChainInfo,
        req: &PendingContractRequest,
        derived_pubkey: Vec<u8>,
        signature: Vec<u8>,
    ) -> Result<Option<String>, RelayerError> {
        let payload = RespondActionPayload {
            responder: self.responder,
            request_id: req.request_id,
            derived_pubkey,
            signature,
        };
        let expiration = info
            .head_block_time_sec
            .saturating_add(self.config.tx_expiration_secs);
        let (tx_id, body_json) = build_signed_respond_tx(
            &info.chain_id,
            &info.tapos_block_id,
            expiration,
            self.mpc_contract,
            self.responder,
            self.responder_permission,
            &payload,
            &self.relayer_key,
        )
        .map_err(|e| RelayerError::Permanent(format!("build respond tx: {e}")))?;
        let body = body_json.to_string();
        const PATH: &str = "/v1/chain/push_transaction";
        self.with_retry(|| {
            let (status, raw) = http_request_json_response(
                "POST",
                &self.config.antelope_rpc_url,
                PATH,
                None,
                Some(&body),
                RELAYER_HTTP_TIMEOUT,
            )?;
            if is_mode2_request(req) && is_legacy_mode2_assertion(status, &raw, self.mpc_contract) {
                return Ok(None);
            }
            let raw = classify_http_response(status, PATH, raw)?;
            let value: Value = serde_json::from_str(&raw).unwrap_or(Value::Null);
            Ok(Some(
                value
                    .get("transaction_id")
                    .and_then(Value::as_str)
                    .map_or_else(|| tx_id.clone(), ToOwned::to_owned),
            ))
        })
    }
}

fn is_mode2_request(req: &PendingContractRequest) -> bool {
    req.callback_contract.is_empty() && req.callback_action.is_empty()
}

const LEGACY_MODE2_ASSERTION: &str = "on-chain verification for this curve requires Modern Profile (0,1); use Mode 2 off-chain delivery";

fn is_legacy_mode2_assertion(status: u16, body: &str, contract: Name) -> bool {
    if status != 500 {
        return false;
    }
    let Ok(value) = serde_json::from_str::<Value>(body) else {
        return false;
    };
    let error = &value["error"];
    let named_assertion = error["name"] == "eosio_assert_message_exception";
    if error.get("name").is_some() && !named_assertion {
        return false;
    }
    let prefix = "assertion failure with message: ";
    let wrapped = format!(
        "WASM trap on {contract} <= {contract}::respond: HostAbort {{ message: \"{prefix}{LEGACY_MODE2_ASSERTION}\" }}"
    );
    error["details"].as_array().is_some_and(|details| {
        details
            .iter()
            .filter_map(|detail| detail["message"].as_str())
            .any(|message| {
                message.strip_prefix(prefix) == Some(LEGACY_MODE2_ASSERTION)
                    || (named_assertion
                        && (message == LEGACY_MODE2_ASSERTION || message == wrapped))
            })
    })
}

#[derive(Debug, Clone)]
struct AntelopeChainInfo {
    chain_id: Checksum256,
    #[allow(dead_code)]
    head_block_num: u32,
    last_irreversible_block_num: u32,
    tapos_block_id: Checksum256,
    head_block_time_sec: u32,
}

#[derive(Debug, Deserialize)]
struct TableRowsResponse {
    #[serde(default)]
    rows: Vec<PendingContractRequest>,
    #[serde(default)]
    more: bool,
    #[serde(default, deserialize_with = "deserialize_string_or_num_default")]
    next_key: String,
}

#[derive(Debug, Deserialize)]
struct CommitteeMemberRow {
    account: String,
    #[serde(
        default = "default_true",
        deserialize_with = "deserialize_bool_from_bool_or_int"
    )]
    active: bool,
}

#[derive(Debug, Deserialize)]
struct CommitteeTableRowsResponse {
    #[serde(default)]
    rows: Vec<CommitteeMemberRow>,
    #[serde(default)]
    more: bool,
    #[serde(default, deserialize_with = "deserialize_string_or_num_default")]
    next_key: String,
}

/// Builds the JSON request body for `POST /v1/chain/get_action_proof`.
///
/// Uses explicit `action_index` when provided on the request row; otherwise queries by
/// `(account, action_name = "sign", data_contains_hex)` so `eosio::onblock` at `leaf_index = 0`
/// is skipped and the exact `mpc.signer::sign` receipt is proven.
#[must_use]
pub fn build_action_proof_request_json(mpc_contract: &str, req: &PendingContractRequest) -> String {
    if let Some(idx) = req.action_index {
        serde_json::json!({
            "block_num_or_id": req.created_block,
            "action_index": idx,
        })
        .to_string()
    } else if !req.payload_hash.is_empty() {
        serde_json::json!({
            "block_num_or_id": req.created_block,
            "account": mpc_contract,
            "action_name": "sign",
            "receiver": mpc_contract,
            "data_contains_hex": normalize_hex_str(&req.payload_hash),
        })
        .to_string()
    } else {
        serde_json::json!({
            "block_num_or_id": req.created_block,
            "account": mpc_contract,
            "action_name": "sign",
            "receiver": mpc_contract,
        })
        .to_string()
    }
}

/// Parses a `/v1/chain/get_action_proof` response into a [`SignRequestProofEnvelope`].
///
/// Supports both:
/// 1. Already-nested [`SignRequestProofEnvelope`] JSON (mock servers & existing tests).
/// 2. Enriched flat `antelope-node` `ActionProofResponse` JSON (`chain_id`, `action`,
///    `return_value`, `receipt` alongside top-level `finality_leaf`, `pre_validation_tree`,
///    `receipt_digest`, `action_proof`), decoding `action.data` and `return_value` from either
///    hex strings or JSON byte arrays.
///
/// Emits a clear actionable diagnostic error if an older `antelope-node` (`beta.9`) omits the
/// enriched `action` / `receipt` fields.
pub fn parse_action_proof_envelope(
    raw_json: &str,
    fallback_chain_id: Option<Checksum256>,
) -> Result<SignRequestProofEnvelope, RelayerError> {
    let val: Value = serde_json::from_str(raw_json).map_err(|e| {
        RelayerError::Permanent(format!("invalid /v1/chain/get_action_proof JSON: {e}"))
    })?;
    let Some(obj) = val.as_object() else {
        return Err(RelayerError::Permanent(
            "/v1/chain/get_action_proof response must be a JSON object".into(),
        ));
    };

    // Path 1: Already-nested `SignRequestProofEnvelope` (`{ chain_id, action, return_value, receipt, proof }`).
    if let Some(proof_val) = obj.get("proof").filter(|v| v.is_object()) {
        if let Ok(env) = serde_json::from_value::<SignRequestProofEnvelope>(val.clone()) {
            return Ok(env);
        }
        let chain_id = extract_envelope_chain_id(obj, fallback_chain_id)?;
        let action_val = obj.get("action").ok_or_else(|| {
            RelayerError::Permanent("SignRequestProofEnvelope missing 'action'".into())
        })?;
        let receipt_val = obj.get("receipt").ok_or_else(|| {
            RelayerError::Permanent("SignRequestProofEnvelope missing 'receipt'".into())
        })?;
        let action = parse_action_value(action_val)?;
        let return_value = parse_optional_bytes_or_hex(
            obj.get("return_value")
                .or_else(|| obj.get("return_value_hex")),
            "return_value",
        )?;
        let receipt = parse_action_receipt_value(receipt_val)?;
        let proof: SavannaActionProof = serde_json::from_value(proof_val.clone()).map_err(|e| {
            RelayerError::Permanent(format!("invalid nested SavannaActionProof: {e}"))
        })?;
        return Ok(SignRequestProofEnvelope {
            chain_id,
            action,
            return_value,
            receipt,
            proof,
        });
    }

    // Path 2: Enriched flat `antelope-node` `ActionProofResponse`.
    if obj.contains_key("finality_leaf") && obj.contains_key("action_proof") {
        let action_opt = obj.get("action").filter(|v| !v.is_null());
        let receipt_opt = obj.get("receipt").filter(|v| !v.is_null());
        let (Some(action_val), Some(receipt_val)) = (action_opt, receipt_opt) else {
            let block_num = obj.get("block_num").and_then(Value::as_u64).unwrap_or(0);
            let leaf_index = obj.get("leaf_index").and_then(Value::as_u64).unwrap_or(0);
            return Err(RelayerError::Permanent(format!(
                "/v1/chain/get_action_proof response for block #{block_num} (leaf_index={leaf_index}) \
                 is missing enriched 'action' and/or 'receipt' fields; consensus ActionReceipt \
                 fields (global_sequence, recv_sequence, auth_sequence) are not present in \
                 signed_block, so an antelope-node with enriched get_action_proof support is \
                 required when use_action_proofs = true"
            )));
        };

        let chain_id = extract_envelope_chain_id(obj, fallback_chain_id)?;
        let action = parse_action_value(action_val)?;
        let return_value = parse_optional_bytes_or_hex(
            obj.get("return_value")
                .or_else(|| obj.get("return_value_hex")),
            "return_value",
        )?;
        let receipt = parse_action_receipt_value(receipt_val)?;
        let proof: SavannaActionProof = serde_json::from_value(serde_json::json!({
            "finality_leaf": obj.get("finality_leaf").cloned().unwrap_or(Value::Null),
            "pre_validation_tree": obj.get("pre_validation_tree").cloned().unwrap_or(Value::Null),
            "receipt_digest": obj.get("receipt_digest").cloned().unwrap_or(Value::Null),
            "action_proof": obj.get("action_proof").cloned().unwrap_or(Value::Null),
        }))
        .map_err(|e| {
            RelayerError::Permanent(format!(
                "invalid SavannaActionProof fields in get_action_proof response: {e}"
            ))
        })?;
        return Ok(SignRequestProofEnvelope {
            chain_id,
            action,
            return_value,
            receipt,
            proof,
        });
    }

    Err(RelayerError::Permanent(
        "unrecognized /v1/chain/get_action_proof response shape (expected nested SignRequestProofEnvelope or enriched ActionProofResponse)".into(),
    ))
}

fn extract_envelope_chain_id(
    obj: &serde_json::Map<String, Value>,
    fallback_chain_id: Option<Checksum256>,
) -> Result<Checksum256, RelayerError> {
    if let Some(cid_val) = obj.get("chain_id").filter(|v| !v.is_null()) {
        let cid_str = cid_val.as_str().ok_or_else(|| {
            RelayerError::Permanent(
                "get_action_proof 'chain_id' must be a 64-char hex string".into(),
            )
        })?;
        return Checksum256::from_str(&normalize_hex_str(cid_str)).map_err(|e| {
            RelayerError::Permanent(format!("invalid chain_id in get_action_proof: {e}"))
        });
    }
    fallback_chain_id.ok_or_else(|| {
        RelayerError::Permanent(
            "get_action_proof response missing 'chain_id' and no fallback chain_id available"
                .into(),
        )
    })
}

fn parse_bytes_or_hex_value(val: &Value, field: &str) -> Result<Vec<u8>, RelayerError> {
    match val {
        Value::Null => Ok(Vec::new()),
        Value::String(s) => {
            let norm = normalize_hex_str(s);
            if norm.is_empty() {
                return Ok(Vec::new());
            }
            hex::decode(&norm).map_err(|e| {
                RelayerError::Permanent(format!("invalid hex in action proof '{field}': {e}"))
            })
        }
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let b = item
                    .as_u64()
                    .and_then(|n| u8::try_from(n).ok())
                    .ok_or_else(|| {
                        RelayerError::Permanent(format!(
                            "invalid byte entry in action proof '{field}'"
                        ))
                    })?;
                out.push(b);
            }
            Ok(out)
        }
        other => Err(RelayerError::Permanent(format!(
            "expected hex string or byte array for '{field}', got {other}"
        ))),
    }
}

fn parse_optional_bytes_or_hex(val: Option<&Value>, field: &str) -> Result<Vec<u8>, RelayerError> {
    match val {
        None => Ok(Vec::new()),
        Some(v) => parse_bytes_or_hex_value(v, field),
    }
}

fn parse_action_value(val: &Value) -> Result<Action, RelayerError> {
    if let Ok(act) = serde_json::from_value::<Action>(val.clone()) {
        return Ok(act);
    }
    let Some(obj) = val.as_object() else {
        return Err(RelayerError::Permanent(
            "get_action_proof 'action' must be a JSON object".into(),
        ));
    };
    let account_str = obj
        .get("account")
        .and_then(Value::as_str)
        .ok_or_else(|| RelayerError::Permanent("action missing string 'account'".into()))?;
    let name_str = obj
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| RelayerError::Permanent("action missing string 'name'".into()))?;
    let account = Name::from_str(account_str).map_err(|e| {
        RelayerError::Permanent(format!("invalid action.account '{account_str}': {e}"))
    })?;
    let name = Name::from_str(name_str)
        .map_err(|e| RelayerError::Permanent(format!("invalid action.name '{name_str}': {e}")))?;
    let auth_val = obj
        .get("authorization")
        .cloned()
        .unwrap_or_else(|| Value::Array(Vec::new()));
    let authorization: Vec<PermissionLevel> = serde_json::from_value(auth_val)
        .map_err(|e| RelayerError::Permanent(format!("invalid action.authorization: {e}")))?;
    let data = parse_optional_bytes_or_hex(
        obj.get("data").or_else(|| obj.get("hex_data")),
        "action.data",
    )?;
    Ok(Action {
        account,
        name,
        authorization,
        data,
    })
}

fn parse_u64_json_value(val: &Value, field: &str) -> Result<u64, RelayerError> {
    match val {
        Value::Number(n) => n.as_u64().ok_or_else(|| {
            RelayerError::Permanent(format!("field '{field}' must be an unsigned integer"))
        }),
        Value::String(s) => s
            .trim()
            .parse::<u64>()
            .map_err(|e| RelayerError::Permanent(format!("invalid u64 string for '{field}': {e}"))),
        other => Err(RelayerError::Permanent(format!(
            "expected integer or decimal string for '{field}', got {other}"
        ))),
    }
}

fn parse_action_receipt_value(val: &Value) -> Result<ActionReceipt, RelayerError> {
    if let Ok(rcpt) = serde_json::from_value::<ActionReceipt>(val.clone()) {
        return Ok(rcpt);
    }
    let Some(obj) = val.as_object() else {
        return Err(RelayerError::Permanent(
            "get_action_proof 'receipt' must be a JSON object".into(),
        ));
    };
    let receiver_str = obj
        .get("receiver")
        .and_then(Value::as_str)
        .ok_or_else(|| RelayerError::Permanent("receipt missing string 'receiver'".into()))?;
    let receiver = Name::from_str(receiver_str).map_err(|e| {
        RelayerError::Permanent(format!("invalid receipt.receiver '{receiver_str}': {e}"))
    })?;
    let act_digest_str = obj
        .get("act_digest")
        .and_then(Value::as_str)
        .ok_or_else(|| RelayerError::Permanent("receipt missing string 'act_digest'".into()))?;
    let act_digest = Checksum256::from_str(&normalize_hex_str(act_digest_str))
        .map_err(|e| RelayerError::Permanent(format!("invalid receipt.act_digest: {e}")))?;
    let global_sequence = parse_u64_json_value(
        obj.get("global_sequence")
            .ok_or_else(|| RelayerError::Permanent("receipt missing 'global_sequence'".into()))?,
        "receipt.global_sequence",
    )?;
    let recv_sequence = parse_u64_json_value(
        obj.get("recv_sequence")
            .ok_or_else(|| RelayerError::Permanent("receipt missing 'recv_sequence'".into()))?,
        "receipt.recv_sequence",
    )?;
    let mut auth_sequence = BTreeMap::new();
    match obj.get("auth_sequence") {
        Some(Value::Object(map)) => {
            for (k, v) in map {
                let actor = Name::from_str(k).map_err(|e| {
                    RelayerError::Permanent(format!("invalid auth_sequence actor '{k}': {e}"))
                })?;
                let seq = parse_u64_json_value(v, "receipt.auth_sequence")?;
                auth_sequence.insert(actor, seq);
            }
        }
        Some(Value::Array(arr)) => {
            for entry in arr {
                let pair = entry.as_array().filter(|p| p.len() == 2).ok_or_else(|| {
                    RelayerError::Permanent(
                        "receipt.auth_sequence array entries must be [actor, seq] pairs".into(),
                    )
                })?;
                let k = pair[0].as_str().ok_or_else(|| {
                    RelayerError::Permanent("receipt.auth_sequence actor must be string".into())
                })?;
                let actor = Name::from_str(k).map_err(|e| {
                    RelayerError::Permanent(format!("invalid auth_sequence actor '{k}': {e}"))
                })?;
                let seq = parse_u64_json_value(&pair[1], "receipt.auth_sequence")?;
                auth_sequence.insert(actor, seq);
            }
        }
        None | Some(Value::Null) => {}
        Some(other) => {
            return Err(RelayerError::Permanent(format!(
                "invalid receipt.auth_sequence: {other}"
            )));
        }
    }
    let code_sequence = u32::try_from(parse_u64_json_value(
        obj.get("code_sequence").unwrap_or(&Value::from(0u64)),
        "receipt.code_sequence",
    )?)
    .map_err(|_| RelayerError::Permanent("receipt.code_sequence overflows u32".into()))?;
    let abi_sequence = u32::try_from(parse_u64_json_value(
        obj.get("abi_sequence").unwrap_or(&Value::from(0u64)),
        "receipt.abi_sequence",
    )?)
    .map_err(|_| RelayerError::Permanent("receipt.abi_sequence overflows u32".into()))?;
    Ok(ActionReceipt {
        receiver,
        act_digest,
        global_sequence,
        recv_sequence,
        auth_sequence,
        code_sequence: VarUint32(code_sequence),
        abi_sequence: VarUint32(abi_sequence),
    })
}

/// Extracts `(derived_pubkey_bytes, signature_bytes)` formatted for `mpc.signer::respond` from a
/// [`SignedResponse`].
pub fn extract_respond_wire_bytes(
    resp: &SignedResponse,
) -> Result<(Vec<u8>, Vec<u8>), RelayerError> {
    let derived_pk = hex::decode(&resp.derived_public_key_hex)
        .map_err(|e| RelayerError::Permanent(format!("invalid derived_public_key_hex: {e}")))?;
    let sig_bytes = match &resp.output {
        ThresholdOutput::EcdsaSecp256k1 {
            antelope_compact_hex,
            ..
        } => hex::decode(antelope_compact_hex)
            .map_err(|e| RelayerError::Permanent(format!("invalid antelope_compact_hex: {e}")))?,
        ThresholdOutput::FrostEd25519 { signature_hex, .. }
        | ThresholdOutput::TaprootBip340 { signature_hex, .. } => hex::decode(signature_hex)
            .map_err(|e| RelayerError::Permanent(format!("invalid signature_hex: {e}")))?,
        ThresholdOutput::CkdBls12381 { output } => serde_json::to_vec(output)
            .map_err(|e| RelayerError::Permanent(format!("encode CKD wire output: {e}")))?,
    };
    Ok((derived_pk, sig_bytes))
}

/// Builds, signs, and JSON-encodes a canonical `/v1/chain/push_transaction` payload for
/// `mpc.signer::respond`.
#[allow(clippy::too_many_arguments)]
pub fn build_signed_respond_tx(
    chain_id: &Checksum256,
    ref_block_id: &Checksum256,
    expiration_sec: u32,
    mpc_contract: Name,
    responder: Name,
    responder_permission: Name,
    payload: &RespondActionPayload,
    relayer_key: &PrivateKey,
) -> MpcResult<(String, Value)> {
    let mut header = TransactionHeader {
        expiration: expiration_sec,
        ref_block_num: 0,
        ref_block_prefix: 0,
        max_net_usage_words: VarUint32(0),
        max_cpu_usage_ms: 0,
        delay_sec: VarUint32(0),
    };
    header.set_reference_block(ref_block_id);
    let action = Action {
        account: mpc_contract,
        name: Name::from_str("respond").expect("valid static action name"),
        authorization: vec![PermissionLevel {
            actor: responder,
            permission: responder_permission,
        }],
        data: payload.to_fc_bytes()?,
    };
    let tx = Transaction {
        header,
        context_free_actions: Vec::new(),
        actions: vec![action],
        transaction_extensions: Vec::new(),
    };
    let tx_id = tx
        .id()
        .map_err(|e| MpcError::Encoding(format!("tx id: {e}")))?;
    let digest = tx
        .sig_digest(chain_id, &[])
        .map_err(|e| MpcError::Encoding(format!("tx sig_digest: {e}")))?;
    let sig = relayer_key
        .sign_digest(&digest)
        .map_err(|e| MpcError::Protocol(format!("sign respond tx: {e}")))?;
    let sig_str = format_wire_signature(&sig)?;
    let packed_trx = tx
        .to_fc_bytes()
        .map_err(|e| MpcError::Encoding(format!("pack tx: {e}")))?;
    let push_json = serde_json::json!({
        "signatures": [sig_str],
        "compression": "none",
        "packed_context_free_data": "",
        "packed_trx": hex::encode(packed_trx),
    });
    Ok((tx_id.to_string(), push_json))
}

/// Formats an Antelope [`WireSignature`] (`K1` or `R1`) into canonical Spring `SIG_K1_...` /
/// `SIG_R1_...` Base58Check-RIPEMD160 notation (zero external crates).
pub fn format_wire_signature(sig: &WireSignature) -> MpcResult<String> {
    let (prefix, raw, suffix): (&str, &[u8; 65], &[u8]) = match sig {
        WireSignature::K1(b) => ("SIG_K1_", b, b"K1"),
        WireSignature::R1(b) => ("SIG_R1_", b, b"R1"),
        _ => {
            return Err(MpcError::Encoding(
                "relayer only supports K1 and R1 Antelope transaction signatures".into(),
            ));
        }
    };
    let mut check_input = Vec::with_capacity(raw.len() + suffix.len());
    check_input.extend_from_slice(raw);
    check_input.extend_from_slice(suffix);
    let digest = ripemd160(&check_input);
    let mut payload = Vec::with_capacity(raw.len() + 4);
    payload.extend_from_slice(raw);
    payload.extend_from_slice(&digest[..4]);
    Ok(format!("{prefix}{}", base58_encode(&payload)))
}

fn load_secret_from_file_or_env(
    file_path: Option<&str>,
    env_var: &str,
    label: &str,
) -> Result<String, RelayerError> {
    if let Some(path) = file_path.filter(|s| !s.is_empty()) {
        let raw = fs::read_to_string(path).map_err(|e| {
            RelayerError::Permanent(format!("failed to read {label} file '{path}': {e}"))
        })?;
        let trimmed = raw.trim().to_owned();
        if trimmed.is_empty() {
            return Err(RelayerError::Permanent(format!(
                "{label} file '{path}' is empty"
            )));
        }
        return Ok(trimmed);
    }
    if let Ok(val) = std::env::var(env_var) {
        let trimmed = val.trim().to_owned();
        if !trimmed.is_empty() {
            return Ok(trimmed);
        }
    }
    Err(RelayerError::Permanent(format!(
        "missing {label}: set file path in config or environment variable {env_var}"
    )))
}

fn log_json(level: &str, event: &str, fields: Value) {
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let entry = serde_json::json!({
        "ts_ms": ts_ms,
        "level": level,
        "component": "antelope-mpc-relayer",
        "event": event,
        "data": fields,
    });
    eprintln!("{entry}");
}

/// Parses an Antelope ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SS[.fff]`) into Unix seconds.
pub fn parse_antelope_iso8601_secs(ts: &str) -> Result<u32, RelayerError> {
    let base = ts.trim().trim_end_matches('Z');
    let base = base.split('.').next().unwrap_or(base);
    let (date, time) = base
        .split_once('T')
        .ok_or_else(|| RelayerError::Permanent(format!("invalid Antelope timestamp '{ts}'")))?;
    let mut dparts = date.split('-');
    let year: i64 = dparts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| RelayerError::Permanent(format!("invalid year in '{ts}'")))?;
    let month: u32 = dparts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| RelayerError::Permanent(format!("invalid month in '{ts}'")))?;
    let day: u32 = dparts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| RelayerError::Permanent(format!("invalid day in '{ts}'")))?;
    let mut tparts = time.split(':');
    let hour: u32 = tparts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| RelayerError::Permanent(format!("invalid hour in '{ts}'")))?;
    let min: u32 = tparts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| RelayerError::Permanent(format!("invalid minute in '{ts}'")))?;
    let sec: u32 = tparts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| RelayerError::Permanent(format!("invalid second in '{ts}'")))?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 59 {
        return Err(RelayerError::Permanent(format!(
            "out-of-range Antelope timestamp '{ts}'"
        )));
    }
    // Howard Hinnant's proleptic Gregorian days-from-civil algorithm (exact since 1970-01-01).
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe as i64 - 719_468;
    let total_secs = days * 86_400 + i64::from(hour) * 3_600 + i64::from(min) * 60 + i64::from(sec);
    u32::try_from(total_secs)
        .map_err(|_| RelayerError::Permanent(format!("timestamp '{ts}' out of u32 range")))
}

/// Pure-std HTTP/1.1 JSON client with default `30 s` timeout (used for fast Antelope RPC polls).
fn http_request_json(
    method: &str,
    base_url: &str,
    path: &str,
    bearer_token: Option<&str>,
    body: Option<&str>,
) -> Result<String, RelayerError> {
    http_request_json_with_timeout(
        method,
        base_url,
        path,
        bearer_token,
        body,
        RELAYER_HTTP_TIMEOUT,
    )
}

/// Pure-std HTTP/1.1 JSON client with optional `Authorization: Bearer` header, explicit total
/// deadline, bounded response size, chunked transfer-encoding decoding, and strict error
/// classification.
fn http_request_json_with_timeout(
    method: &str,
    base_url: &str,
    path: &str,
    bearer_token: Option<&str>,
    body: Option<&str>,
    total_timeout: Duration,
) -> Result<String, RelayerError> {
    let (status, body) =
        http_request_json_response(method, base_url, path, bearer_token, body, total_timeout)?;
    classify_http_response(status, path, body)
}

fn http_request_json_response(
    method: &str,
    base_url: &str,
    path: &str,
    bearer_token: Option<&str>,
    body: Option<&str>,
    total_timeout: Duration,
) -> Result<(u16, String), RelayerError> {
    let deadline = Instant::now() + total_timeout.max(Duration::from_secs(1));
    let trimmed = base_url.strip_prefix("http://").ok_or_else(|| {
        RelayerError::Permanent(format!(
            "only http:// URLs are supported directly (place a local TLS reverse proxy for HTTPS): '{base_url}'"
        ))
    })?;
    let (host_port, base_path) = match trimmed.find('/') {
        Some(idx) => (&trimmed[..idx], trimmed[idx..].trim_end_matches('/')),
        None => (trimmed, ""),
    };
    let full_path = if path.is_empty() {
        if base_path.is_empty() {
            "/".to_owned()
        } else {
            base_path.to_owned()
        }
    } else {
        format!("{base_path}{path}")
    };

    let addrs: Vec<_> = host_port
        .to_socket_addrs()
        .map_err(|e| RelayerError::Transient(format!("resolve {host_port}: {e}")))?
        .collect();
    let mut stream = None;
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, RELAYER_CONNECT_TIMEOUT) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let mut stream = stream.ok_or_else(|| {
        RelayerError::Transient(format!(
            "connect {host_port}: {}",
            last_err.map_or_else(|| "no addresses".to_owned(), |e| e.to_string())
        ))
    })?;

    let remaining = |deadline: Instant| -> Result<Duration, RelayerError> {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(RelayerError::Transient(format!(
                "HTTP {method} {full_path} timed out"
            )));
        }
        Ok(left)
    };
    stream
        .set_write_timeout(Some(remaining(deadline)?))
        .map_err(|e| RelayerError::Transient(e.to_string()))?;

    let mut req = format!("{method} {full_path} HTTP/1.1\r\nHost: {host_port}\r\n");
    if let Some(tok) = bearer_token {
        req.push_str("Authorization: Bearer ");
        req.push_str(tok);
        req.push_str("\r\n");
    }
    if let Some(b) = body {
        req.push_str("Content-Type: application/json\r\nContent-Length: ");
        req.push_str(&b.len().to_string());
        req.push_str("\r\nConnection: close\r\n\r\n");
        req.push_str(b);
    } else {
        req.push_str("Connection: close\r\n\r\n");
    }
    stream
        .write_all(req.as_bytes())
        .map_err(|e| RelayerError::Transient(format!("HTTP write {full_path}: {e}")))?;

    let mut raw = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        stream
            .set_read_timeout(Some(remaining(deadline)?))
            .map_err(|e| RelayerError::Transient(e.to_string()))?;
        let n = match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                remaining(deadline)?;
                continue;
            }
            Err(e) => {
                return Err(RelayerError::Transient(format!(
                    "HTTP read {full_path}: {e}"
                )));
            }
        };
        if raw.len() + n > MAX_RELAYER_HTTP_BYTES {
            return Err(RelayerError::Permanent(format!(
                "HTTP response from {full_path} exceeded {MAX_RELAYER_HTTP_BYTES} bytes"
            )));
        }
        raw.extend_from_slice(&chunk[..n]);
    }
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| RelayerError::Transient("malformed HTTP response".into()))?;
    let head = std::str::from_utf8(&raw[..sep])
        .map_err(|e| RelayerError::Transient(format!("non-UTF-8 HTTP headers: {e}")))?;
    let body_bytes = &raw[sep + 4..];
    let is_chunked = head.lines().any(|line| {
        line.split_once(':').is_some_and(|(k, v)| {
            k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    });
    let decoded_body = if is_chunked {
        decode_chunked_body(body_bytes)?
    } else {
        body_bytes.to_vec()
    };
    let resp_body = String::from_utf8(decoded_body)
        .map_err(|e| RelayerError::Transient(format!("non-UTF-8 HTTP body: {e}")))?;

    let status_line = head.lines().next().unwrap_or("");
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    Ok((code, resp_body))
}

fn classify_http_response(
    code: u16,
    path: &str,
    resp_body: String,
) -> Result<String, RelayerError> {
    if (200..300).contains(&code) {
        return Ok(resp_body);
    }
    if code == 401 || code == 403 {
        return Err(RelayerError::AuthFailed {
            status: code,
            body: resp_body,
        });
    }
    if code == 408 || code == 409 || code == 429 || code >= 500 || code == 0 {
        return Err(RelayerError::Transient(format!(
            "HTTP {code} from {path}: {resp_body}"
        )));
    }
    Err(RelayerError::Permanent(format!(
        "HTTP {code} from {path}: {resp_body}"
    )))
}

fn decode_chunked_body(mut data: &[u8]) -> Result<Vec<u8>, RelayerError> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = data.windows(2).position(|w| w == b"\r\n") else {
            return Err(RelayerError::Transient(
                "truncated chunked HTTP body".into(),
            ));
        };
        let len_str = std::str::from_utf8(&data[..pos])
            .map_err(|_| RelayerError::Transient("non-UTF-8 chunk length".into()))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(len_str, 16)
            .map_err(|_| RelayerError::Transient("invalid hex chunk length".into()))?;
        data = &data[pos + 2..];
        if chunk_len == 0 {
            break;
        }
        let needed = chunk_len
            .checked_add(2)
            .ok_or_else(|| RelayerError::Transient("chunk length overflow".into()))?;
        if data.len() < needed {
            return Err(RelayerError::Transient("truncated chunk payload".into()));
        }
        if &data[chunk_len..needed] != b"\r\n" {
            return Err(RelayerError::Transient(
                "malformed chunked HTTP body: missing CRLF terminator".into(),
            ));
        }
        out.extend_from_slice(&data[..chunk_len]);
        data = &data[needed..];
    }
    Ok(out)
}

// ===============================================================================================
// Pure-Rust ISO/IEC 10118-3 RIPEMD-160 (zero external dependencies; for Spring SIG_K1_/SIG_R1_)
// ===============================================================================================

#[allow(clippy::many_single_char_names)]
fn ripemd160(msg: &[u8]) -> [u8; 20] {
    const RL: [usize; 80] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9,
        5, 2, 14, 11, 8, 3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12, 1, 9, 11, 10, 0, 8,
        12, 4, 13, 3, 7, 15, 14, 5, 6, 2, 4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
    ];
    const RR: [usize; 80] = [
        5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, 6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8,
        12, 4, 9, 1, 2, 15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13, 8, 6, 4, 1, 3, 11,
        15, 0, 5, 12, 2, 13, 9, 7, 10, 14, 12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
    ];
    const SL: [u32; 80] = [
        11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8, 7, 6, 8, 13, 11, 9, 7, 15, 7, 12,
        15, 9, 11, 7, 13, 12, 11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5, 11, 12, 14,
        15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12, 9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11,
        8, 5, 6,
    ];
    const SR: [u32; 80] = [
        8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6, 9, 13, 15, 7, 12, 8, 9, 11, 7, 7,
        12, 7, 6, 15, 13, 11, 9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5, 15, 5, 8, 11,
        14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8, 8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13,
        11, 11,
    ];
    const KL: [u32; 5] = [
        0x0000_0000,
        0x5a82_7999,
        0x6ed9_eba1,
        0x8f1b_bcdc,
        0xa953_fd4e,
    ];
    const KR: [u32; 5] = [
        0x50a2_8be6,
        0x5c4d_d124,
        0x6d70_3ef3,
        0x7a6d_76e9,
        0x0000_0000,
    ];

    let bit_len = (msg.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(msg.len() + 72);
    padded.extend_from_slice(msg);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_le_bytes());

    let mut h: [u32; 5] = [
        0x6745_2301,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    for block in padded.as_chunks::<64>().0 {
        let mut x = [0u32; 16];
        for (i, w) in block.as_chunks::<4>().0.iter().enumerate() {
            x[i] = u32::from_le_bytes(*w);
        }
        let (mut al, mut bl, mut cl, mut dl, mut el) = (h[0], h[1], h[2], h[3], h[4]);
        let (mut ar, mut br, mut cr, mut dr, mut er) = (h[0], h[1], h[2], h[3], h[4]);

        for j in 0..80 {
            let fl = match j {
                0..=15 => bl ^ cl ^ dl,
                16..=31 => (bl & cl) | (!bl & dl),
                32..=47 => (bl | !cl) ^ dl,
                48..=63 => (bl & dl) | (cl & !dl),
                _ => bl ^ (cl | !dl),
            };
            let t = al
                .wrapping_add(fl)
                .wrapping_add(x[RL[j]])
                .wrapping_add(KL[j / 16])
                .rotate_left(SL[j])
                .wrapping_add(el);
            al = el;
            el = dl;
            dl = cl.rotate_left(10);
            cl = bl;
            bl = t;

            let fr = match j {
                0..=15 => br ^ (cr | !dr),
                16..=31 => (br & dr) | (cr & !dr),
                32..=47 => (br | !cr) ^ dr,
                48..=63 => (br & cr) | (!br & dr),
                _ => br ^ cr ^ dr,
            };
            let t = ar
                .wrapping_add(fr)
                .wrapping_add(x[RR[j]])
                .wrapping_add(KR[j / 16])
                .rotate_left(SR[j])
                .wrapping_add(er);
            ar = er;
            er = dr;
            dr = cr.rotate_left(10);
            cr = br;
            br = t;
        }
        let t = h[1].wrapping_add(cl).wrapping_add(dr);
        h[1] = h[2].wrapping_add(dl).wrapping_add(er);
        h[2] = h[3].wrapping_add(el).wrapping_add(ar);
        h[3] = h[4].wrapping_add(al).wrapping_add(br);
        h[4] = h[0].wrapping_add(bl).wrapping_add(cr);
        h[0] = t;
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * (i + 1)].copy_from_slice(&word.to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use antelope_crypto::{CanonicalCheckMode, base58_decode, format_ecdsa_public_key, recover_k1};
    use antelope_primitives::WirePublicKey;

    use super::*;

    #[test]
    fn pure_rust_ripemd160_matches_official_iso_vectors_and_antelope_crypto() {
        let vectors = [
            ("", "9c1185a5c5e9fc54612808977ee8f548b2258d31"),
            ("a", "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"),
            ("abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
            ("message digest", "5d0689ef49d2fae572b881b123a85ffa21595f36"),
            (
                "abcdefghijklmnopqrstuvwxyz",
                "f71c27109c692c1b56bbdceb5b9d2865b3708dbc",
            ),
        ];
        for (input, expected) in vectors {
            assert_eq!(hex::encode(ripemd160(input.as_bytes())), expected);
        }

        // Cross-check our RIPEMD-160 checksum against antelope_crypto::format_ecdsa_public_key!
        let sk = PrivateKey::from_k1_bytes([0x17; 32]).unwrap();
        let pk = sk.public_key();
        let WirePublicKey::K1(raw33) = pk else {
            panic!("expected K1 pubkey");
        };
        let crypto_fmt = format_ecdsa_public_key(&pk).unwrap();
        let mut chk_in = Vec::with_capacity(35);
        chk_in.extend_from_slice(&raw33);
        chk_in.extend_from_slice(b"K1");
        let chk = &ripemd160(&chk_in)[..4];
        let mut payload = Vec::with_capacity(37);
        payload.extend_from_slice(&raw33);
        payload.extend_from_slice(chk);
        assert_eq!(crypto_fmt, format!("PUB_K1_{}", base58_encode(&payload)));
    }

    #[test]
    fn respond_tx_packing_signing_and_recovery_matches_antelope_spec() {
        let sk = PrivateKey::from_k1_bytes([0x29; 32]).unwrap();
        let WirePublicKey::K1(expected_pk) = sk.public_key() else {
            panic!("expected K1");
        };
        let chain_id = Checksum256([0xab; 32]);
        let mut ref_id = [0u8; 32];
        ref_id[0..4].copy_from_slice(&42u32.to_be_bytes());
        ref_id[8..12].copy_from_slice(&0x1122_3344u32.to_le_bytes());
        let ref_block_id = Checksum256(ref_id);

        let payload = RespondActionPayload {
            responder: Name::from_str("relayer.mpc").unwrap(),
            request_id: 7,
            derived_pubkey: vec![0x02; 33],
            signature: vec![0x1f; 65],
        };
        assert_eq!(
            RespondActionPayload::from_fc_bytes(&payload.to_fc_bytes().unwrap()).unwrap(),
            payload
        );

        let exp = parse_antelope_iso8601_secs("2026-12-09T20:30:00.500").unwrap() + 60;
        let (_tx_id, push_json) = build_signed_respond_tx(
            &chain_id,
            &ref_block_id,
            exp,
            Name::from_str("mpc.signer").unwrap(),
            Name::from_str("relayer.mpc").unwrap(),
            Name::from_str("active").unwrap(),
            &payload,
            &sk,
        )
        .unwrap();

        let sig_str = push_json["signatures"][0].as_str().unwrap();
        assert!(sig_str.starts_with("SIG_K1_"));
        let decoded = base58_decode(sig_str.strip_prefix("SIG_K1_").unwrap()).unwrap();
        assert_eq!(decoded.len(), 69);
        let sig65: [u8; 65] = decoded[..65].try_into().unwrap();
        let mut check_in = Vec::with_capacity(67);
        check_in.extend_from_slice(&sig65);
        check_in.extend_from_slice(b"K1");
        assert_eq!(&decoded[65..69], &ripemd160(&check_in)[..4]);

        let raw_trx = hex::decode(push_json["packed_trx"].as_str().unwrap()).unwrap();
        let trx = Transaction::from_fc_bytes(&raw_trx).unwrap();
        assert_eq!(trx.header.ref_block_num, 42);
        assert_eq!(trx.header.ref_block_prefix, 0x1122_3344);
        assert_eq!(trx.header.expiration, exp);
        assert_eq!(trx.actions.len(), 1);
        assert_eq!(
            RespondActionPayload::from_fc_bytes(&trx.actions[0].data).unwrap(),
            payload
        );

        let digest = trx.sig_digest(&chain_id, &[]).unwrap();
        let recovered = recover_k1(&digest, &sig65, CanonicalCheckMode::EnforceCanonical).unwrap();
        assert_eq!(recovered, expected_pk);
    }

    #[test]
    fn relayer_state_persists_atomically_and_advances_contiguous_cursor() {
        let dir =
            std::env::temp_dir().join(format!("antelope-mpc-relayer-state-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("state.json");

        let mut st = RelayerState::load_or_default(&path).unwrap();
        assert_eq!(st.cursor_next_request_id, 0);
        st.submitted_request_ids.insert(1);
        st.submitted_request_ids.insert(3);
        st.advance_contiguous_cursor();
        // ID 2 not yet done, so cursor stops at 2 while 1 and 3 stay tracked.
        assert_eq!(st.cursor_next_request_id, 2);
        st.save_atomic(&path).unwrap();

        let mut loaded = RelayerState::load_or_default(&path).unwrap();
        assert_eq!(loaded, st);
        loaded.submitted_request_ids.insert(2);
        loaded.advance_contiguous_cursor();
        assert_eq!(loaded.cursor_next_request_id, 4);
        loaded.save_atomic(&path).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn decode_chunked_body_rejects_overflow_and_missing_crlf_without_panicking() {
        // Valid multi-chunk payload with chunk extension.
        assert_eq!(
            decode_chunked_body(b"4;ext=1\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n").unwrap(),
            b"Wikipedia"
        );
        // Overflowing chunk sizes (>= usize::MAX - 1) must error cleanly, never panic!
        assert!(decode_chunked_body(b"ffffffffffffffff\r\nabcd\r\n0\r\n\r\n").is_err());
        assert!(decode_chunked_body(b"fffffffffffffffe\r\nabcd\r\n0\r\n\r\n").is_err());
        // Missing CRLF terminator after chunk payload must be rejected.
        assert!(decode_chunked_body(b"4\r\nWikiXX0\r\n\r\n").is_err());
        assert!(decode_chunked_body(b"4\r\nWi").is_err());
    }

    #[test]
    fn fetch_chain_info_fails_closed_when_lib_or_head_missing_or_overflows() {
        let serve_info = |json_body: String| -> Result<AntelopeChainInfo, RelayerError> {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            thread::spawn(move || {
                if let Ok((mut s, _)) = listener.accept() {
                    let mut buf = [0u8; 2048];
                    let _ = s.read(&mut buf);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json_body}",
                        json_body.len()
                    );
                    let _ = s.write_all(resp.as_bytes());
                }
            });
            let sk = PrivateKey::from_k1_bytes([0x33; 32]).unwrap();
            let cfg = RelayerConfig {
                antelope_rpc_url: format!("http://{addr}"),
                mpc_node_url: "http://127.0.0.1:1".into(),
                mpc_contract: "mpc.signer".into(),
                chain_id: None,
                responder: "relayer.mpc".into(),
                responder_permission: "active".into(),
                relayer_key_file: None,
                relayer_key_env: RELAYER_KEY_ENV.into(),
                mpc_admin_token_file: None,
                mpc_admin_token_env: ADMIN_TOKEN_ENV.into(),
                state_path: None,
                poll_interval_ms: 100,
                table_batch_limit: 10,
                require_irreversible: true,
                use_action_proofs: false,
                eosio_canonical: false,
                tx_expiration_secs: 60,
                max_retries: 0,
                initial_backoff_ms: 1,
                max_backoff_ms: 1,
                mpc_http_timeout_secs: DEFAULT_MPC_HTTP_TIMEOUT_SECS,
                leader_failover_delay_secs: DEFAULT_LEADER_FAILOVER_DELAY_SECS,
                metrics_listen: None,
                offchain_only_domains: Vec::new(),
                target_chain: TargetChainBroadcastConfig::default(),
            };
            let relayer = MpcRelayer::new(cfg, sk, "test-token".into()).unwrap();
            relayer.fetch_chain_info()
        };

        let cid = Checksum256([0x11; 32]).to_string();
        let hid = Checksum256([0x22; 32]).to_string();
        // Missing last_irreversible_block_num MUST fail closed (never fall back to head!).
        let err = serve_info(
            serde_json::json!({
                "chain_id": cid,
                "head_block_num": 500,
                "head_block_id": hid,
            })
            .to_string(),
        )
        .unwrap_err();
        assert!(err.is_transient(), "expected transient error, got {err:?}");
        assert!(err.to_string().contains("last_irreversible_block_num"));

        // Overflowing u32 LIB MUST fail closed too.
        let err_ovf = serve_info(
            serde_json::json!({
                "chain_id": cid,
                "head_block_num": 500,
                "head_block_id": hid,
                "last_irreversible_block_num": u64::from(u32::MAX) + 1,
            })
            .to_string(),
        )
        .unwrap_err();
        assert!(err_ovf.is_transient());
        assert!(err_ovf.to_string().contains("out of u32 range"));
    }

    #[test]
    fn pending_contract_request_deserializes_beta8_strings_beta9_numbers_and_large_u64() {
        // 1. Live Alcor beta.8 format: stringified u64/u32/u8, extra `created_time`, uppercase hex.
        let beta8_json = serde_json::json!({
            "request_id": "1",
            "caller": "alice",
            "domain_id": "0",
            "path": "evm/0",
            "payload_hash": "0xAABBCCDD00112233445566778899AABBCCDDEEFF00112233445566778899AABB",
            "tweak": "FFEEDDCCBBAA99887766554433221100FFEEDDCCBBAA99887766554433221100",
            "callback_contract": "",
            "callback_action": "",
            "status": "0",
            "created_block": "6776382",
            "created_time": "1765400000",
            "action_index": "1"
        });
        let req_b8: PendingContractRequest = serde_json::from_value(beta8_json).unwrap();
        assert_eq!(req_b8.request_id, 1);
        assert_eq!(req_b8.domain_id, 0);
        assert_eq!(req_b8.status, 0);
        assert_eq!(req_b8.created_block, 6_776_382);
        assert_eq!(req_b8.action_index, Some(1));
        assert_eq!(
            req_b8.payload_hash,
            "aabbccdd00112233445566778899aabbccddeeff00112233445566778899aabb"
        );
        assert_eq!(
            req_b8.tweak,
            "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"
        );

        // 2. Spring / beta.9 numeric format with null/omitted action_index.
        let beta9_json = serde_json::json!({
            "request_id": 2,
            "caller": "bob",
            "domain_id": 3,
            "path": "btc/0",
            "payload_hash": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            "status": 0,
            "created_block": 6776390
        });
        let req_b9: PendingContractRequest = serde_json::from_value(beta9_json).unwrap();
        assert_eq!(req_b9.request_id, 2);
        assert_eq!(req_b9.domain_id, 3);
        assert_eq!(req_b9.status, 0);
        assert_eq!(req_b9.created_block, 6_776_390);
        assert_eq!(req_b9.action_index, None);

        // 3. Spring > u32::MAX stringified u64 values (including u64::MAX).
        let big_id = u64::from(u32::MAX) + 42;
        let big_json = serde_json::json!({
            "request_id": big_id.to_string(),
            "caller": "carol",
            "domain_id": u64::MAX.to_string(),
            "path": "sol/0",
            "payload_hash": "11".repeat(32),
            "status": 0,
            "created_block": 100
        });
        let req_big: PendingContractRequest = serde_json::from_value(big_json).unwrap();
        assert_eq!(req_big.request_id, big_id);
        assert_eq!(req_big.domain_id, u64::MAX);

        // 4. Negative or non-numeric strings fail cleanly.
        let neg_json = serde_json::json!({
            "request_id": -1,
            "caller": "alice",
            "domain_id": 0,
            "path": "p",
            "payload_hash": "00".repeat(32),
            "status": 0
        });
        assert!(serde_json::from_value::<PendingContractRequest>(neg_json).is_err());

        let bad_str = serde_json::json!({
            "request_id": "not-a-number",
            "caller": "alice",
            "domain_id": 0,
            "path": "p",
            "payload_hash": "00".repeat(32),
            "status": 0
        });
        assert!(serde_json::from_value::<PendingContractRequest>(bad_str).is_err());
    }

    #[test]
    fn action_proof_request_and_envelope_parser_handle_enriched_nested_and_legacy_nodes() {
        use crate::devnet::SavannaDevnet;
        use crate::observer::SignActionPayload;

        let chain_id = Checksum256([0x5a; 32]);
        let mut devnet = SavannaDevnet::new(chain_id).unwrap();
        let payload_hash = Checksum256([0xab; 32]);
        let sign_payload = SignActionPayload {
            caller: Name::from_str("alice").unwrap(),
            domain_id: 0,
            path: "evm/0".into(),
            payload_hash,
            callback_contract: Name::from_raw(0),
            callback_action: Name::from_raw(0),
        };
        let onblock = Action {
            account: Name::from_str("eosio").unwrap(),
            name: Name::from_str("onblock").unwrap(),
            authorization: vec![PermissionLevel {
                actor: Name::from_str("eosio").unwrap(),
                permission: Name::from_str("active").unwrap(),
            }],
            data: vec![0xde, 0xad],
        };
        let sign_act = SavannaDevnet::build_sign_action(&sign_payload).unwrap();
        let ret_val = vec![0x01, 0x02, 0x03, 0x04];
        let _b101 = devnet
            .produce_block(
                vec![(onblock, Vec::new()), (sign_act, ret_val.clone())],
                false,
            )
            .unwrap();
        let expected_env = devnet.build_sign_proof_envelope(101, 1).unwrap();

        // 1. Request builder: without action_index -> filter by account/action_name/data_contains_hex.
        let req_auto = PendingContractRequest {
            request_id: 2,
            caller: "alice".into(),
            domain_id: 0,
            path: "evm/0".into(),
            payload_hash: payload_hash.to_string().to_ascii_uppercase(),
            tweak: String::new(),
            callback_contract: String::new(),
            callback_action: String::new(),
            status: 0,
            created_block: 101,
            action_index: None,
            raw_foreign_tx_hex: None,
        };
        let auto_q: Value =
            serde_json::from_str(&build_action_proof_request_json("mpc.signer", &req_auto))
                .unwrap();
        assert_eq!(auto_q["block_num_or_id"], 101);
        assert!(auto_q.get("block_num").is_none());
        assert_eq!(auto_q["account"], "mpc.signer");
        assert_eq!(auto_q["action_name"], "sign");
        assert_eq!(auto_q["receiver"], "mpc.signer");
        assert_eq!(auto_q["data_contains_hex"], payload_hash.to_string());
        assert!(auto_q.get("action_index").is_none());

        // With explicit action_index -> pass action_index directly.
        let mut req_idx = req_auto.clone();
        req_idx.action_index = Some(1);
        let idx_q: Value =
            serde_json::from_str(&build_action_proof_request_json("mpc.signer", &req_idx)).unwrap();
        assert_eq!(idx_q["block_num_or_id"], 101);
        assert!(idx_q.get("block_num").is_none());
        assert_eq!(idx_q["action_index"], 1);
        assert!(idx_q.get("account").is_none());

        // 2. Parse enriched flat antelope-node ActionProofResponse (hex action.data & return_value).
        let enriched_json = serde_json::json!({
            "block_num": 101,
            "block_id": Checksum256([0x12; 32]),
            "action_mroot": expected_env.proof.finality_leaf.action_mroot,
            "finality_mroot": Checksum256([0x34; 32]),
            "finality_leaf": expected_env.proof.finality_leaf,
            "pre_validation_tree": expected_env.proof.pre_validation_tree,
            "receipt_digest": expected_env.proof.receipt_digest,
            "leaf_index": 1,
            "leaf_count": 2,
            "action_proof": expected_env.proof.action_proof,
            "chain_id": chain_id.to_string(),
            "action": {
                "account": expected_env.action.account.to_string(),
                "name": expected_env.action.name.to_string(),
                "authorization": expected_env.action.authorization,
                "data": hex::encode(&expected_env.action.data),
            },
            "return_value": hex::encode(&ret_val),
            "receipt": expected_env.receipt,
        })
        .to_string();
        let parsed_enriched = parse_action_proof_envelope(&enriched_json, None).unwrap();
        assert_eq!(parsed_enriched, expected_env);

        // 3. Parse already-nested SignRequestProofEnvelope (backwards-compatible with mocks).
        let nested_json = serde_json::to_string(&expected_env).unwrap();
        let parsed_nested = parse_action_proof_envelope(&nested_json, None).unwrap();
        assert_eq!(parsed_nested, expected_env);

        // 4. Older beta.9 un-enriched response (omits action & receipt) returns a clear diagnostic.
        let legacy_json = serde_json::json!({
            "block_num": 101,
            "block_id": Checksum256([0x12; 32]),
            "action_mroot": expected_env.proof.finality_leaf.action_mroot,
            "finality_mroot": Checksum256([0x34; 32]),
            "finality_leaf": expected_env.proof.finality_leaf,
            "pre_validation_tree": expected_env.proof.pre_validation_tree,
            "receipt_digest": expected_env.proof.receipt_digest,
            "leaf_index": 0,
            "leaf_count": 2,
            "action_proof": expected_env.proof.action_proof,
        })
        .to_string();
        let err = parse_action_proof_envelope(&legacy_json, Some(chain_id)).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("action") && msg.contains("receipt") && msg.contains("enriched"),
            "expected clear diagnostic for un-enriched node, got: {msg}"
        );
    }

    #[test]
    fn deterministic_leader_rank_across_four_responders_and_fallbacks() {
        // Deliberately unsorted + duplicate input to prove canonical account sorting.
        let active: Vec<String> = vec![
            "mpc.eosrio2".into(),
            "mpc.alcor".into(),
            "mpc.eosrio1".into(),
            "mpc.bp1".into(),
            "mpc.alcor".into(),
        ];
        // Canonical order: ["mpc.alcor", "mpc.bp1", "mpc.eosrio1", "mpc.eosrio2"]
        let canonical = ["mpc.alcor", "mpc.bp1", "mpc.eosrio1", "mpc.eosrio2"];
        for req_id in 0u64..12 {
            let leader_idx = (req_id as usize) % 4;
            for (idx, acct) in canonical.iter().enumerate() {
                let expected_rank = (idx + 4 - leader_idx) % 4;
                assert_eq!(
                    compute_leader_rank(req_id, acct, &active),
                    expected_rank,
                    "req_id={req_id} acct={acct}"
                );
            }
        }
        // Fallback to rank 0 when committee is empty or responder is not listed.
        assert_eq!(compute_leader_rank(7, "mpc.alcor", &[]), 0);
        assert_eq!(compute_leader_rank(7, "unknown.acc", &active), 0);
    }

    #[test]
    fn configured_offchain_domain_signs_and_broadcasts_without_respond() {
        assert_relayer_delivery(true, "", "", "500 Internal Server Error", true, true, 0);
    }

    #[test]
    fn legacy_mode2_assertion_completes_offchain_without_retrying_respond() {
        assert_relayer_delivery(false, "", "", "500 Internal Server Error", true, true, 1);
    }

    #[test]
    fn proxy_errors_cannot_trigger_legacy_mode2_delivery() {
        for status in ["429 Too Many Requests", "503 Service Unavailable"] {
            assert_relayer_delivery(false, "", "", status, true, false, 6);
        }
    }

    #[test]
    fn configured_offchain_domain_still_pushes_mode1_respond() {
        for (contract, action) in [("alice", "callback"), ("alice", ""), ("", "callback")] {
            assert_relayer_delivery(true, contract, action, "200 OK", true, true, 1);
        }
        assert_relayer_delivery(
            true,
            "alice",
            "callback",
            "500 Internal Server Error",
            true,
            false,
            6,
        );
    }

    #[test]
    fn mode2_without_action_proofs_or_broadcaster_stays_pending() {
        assert_relayer_delivery(true, "", "", "500 Internal Server Error", false, false, 0);
        assert_relayer_delivery(false, "", "", "500 Internal Server Error", false, false, 2);
    }

    #[test]
    fn legacy_mode2_requires_an_exact_structured_assertion() {
        let contract = Name::from_str("mpc.signer").unwrap();
        let assertion = |name, message: &str| {
            serde_json::json!({
                "error": {"name": name, "details": [{"message": message}]},
            })
            .to_string()
        };
        let name = "eosio_assert_message_exception";
        let wrapped = format!(
            "WASM trap on {contract} <= {contract}::respond: HostAbort {{ message: \"assertion failure with message: {LEGACY_MODE2_ASSERTION}\" }}"
        );
        assert!(is_legacy_mode2_assertion(
            500,
            &assertion(name, &wrapped),
            contract
        ));
        assert!(is_legacy_mode2_assertion(
            500,
            &assertion(name, LEGACY_MODE2_ASSERTION),
            contract
        ));
        assert!(!is_legacy_mode2_assertion(
            500,
            LEGACY_MODE2_ASSERTION,
            contract
        ));
        assert!(!is_legacy_mode2_assertion(
            500,
            &assertion(name, &format!("{LEGACY_MODE2_ASSERTION} suffix")),
            contract
        ));
        assert!(!is_legacy_mode2_assertion(
            500,
            &assertion("transaction_exception", LEGACY_MODE2_ASSERTION),
            contract
        ));
    }

    fn assert_relayer_delivery(
        configured_offchain: bool,
        callback_contract: &str,
        callback_action: &str,
        push_status: &'static str,
        use_broadcaster: bool,
        completes: bool,
        expected_pushes: usize,
    ) {
        use std::io::{BufRead, BufReader};
        use std::sync::Mutex;

        #[derive(Default)]
        struct RecordingBroadcaster(Arc<Mutex<Vec<(u64, SignedResponse)>>>);

        impl TargetChainBroadcaster for RecordingBroadcaster {
            fn name(&self) -> &'static str {
                "recording"
            }

            fn broadcast(
                &self,
                req: &PendingContractRequest,
                signed: &SignedResponse,
            ) -> Result<Option<String>, RelayerError> {
                self.0
                    .lock()
                    .unwrap()
                    .push((req.request_id, signed.clone()));
                Ok(Some("foreign-tx".into()))
            }
        }

        let chain_id = Checksum256([0x66; 32]).to_string();
        let signed = SignedResponse {
            request_key: "direct:1".into(),
            chain_id: chain_id.clone(),
            domain_id: 1,
            epoch: 1,
            signers: vec![1, 2],
            caller: "alice".into(),
            path: "sol/0".into(),
            derived_public_key_hex: "11".repeat(32),
            derivation_digest_hex: "22".repeat(32),
            output: ThresholdOutput::FrostEd25519 {
                signature: crate::frost_ed25519::FrostEd25519Signature {
                    bytes: vec![0x33; 64],
                },
                signature_hex: "33".repeat(64),
            },
        };
        let signed_json = serde_json::to_string(&signed).unwrap();
        let info = serde_json::json!({
            "chain_id": chain_id,
            "head_block_num": 500,
            "head_block_id": Checksum256([0x77; 32]).to_string(),
            "last_irreversible_block_num": 495,
            "head_block_time": "2026-12-10T00:00:00.000",
        })
        .to_string();
        let rows = serde_json::json!({
            "rows": [{
                "request_id": 1, "caller": "alice", "domain_id": 1, "path": "sol/0",
                "payload_hash": "aa".repeat(32), "callback_contract": callback_contract,
                "callback_action": callback_action,
                "status": REQUEST_STATUS_PENDING, "created_block": 490,
            }]
        })
        .to_string();
        let assertion = serde_json::json!({"error":{"details":[{"message":
            format!("assertion failure with message: {LEGACY_MODE2_ASSERTION}")
        }]}})
        .to_string();
        let pushed = serde_json::json!({"transaction_id": "respond-tx"}).to_string();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_worker = Arc::clone(&stop);
        let worker = thread::spawn(move || {
            let mut paths = Vec::new();
            while !stop_worker.load(Ordering::Relaxed) {
                let (mut stream, _) = match listener.accept() {
                    Ok(conn) => conn,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                        continue;
                    }
                    Err(e) => panic!("{e}"),
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let path = line.split_whitespace().nth(1).unwrap().to_owned();
                let mut content_length = 0;
                loop {
                    line.clear();
                    assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(length) = line.strip_prefix("Content-Length: ") {
                        content_length = length.trim().parse().unwrap();
                    }
                }
                reader.read_exact(&mut vec![0; content_length]).unwrap();
                let (status, body) = match path.as_str() {
                    "/v1/chain/get_info" => ("200 OK", &info),
                    "/v1/chain/get_table_rows" => ("200 OK", &rows),
                    "/v1/mpc/sign" => ("200 OK", &signed_json),
                    "/v1/chain/push_transaction" if push_status == "200 OK" => {
                        (push_status, &pushed)
                    }
                    "/v1/chain/push_transaction" => (push_status, &assertion),
                    _ => panic!("unexpected request {path}"),
                };
                paths.push(path);
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
            paths
        });

        let state_path = std::env::temp_dir().join(format!(
            "antelope-mpc-relayer-offchain-{}-{addr_port}-{configured_offchain}.json",
            std::process::id(),
            addr_port = addr.port(),
        ));
        let mut cfg: RelayerConfig = toml::from_str(&format!(
            "antelope_rpc_url = \"http://{addr}\"\nmpc_node_url = \"http://{addr}\"\n\
             responder = \"relayer.mpc\"\nleader_failover_delay_secs = 0\n\
             initial_backoff_ms = 1\nmax_retries = 2"
        ))
        .unwrap();
        cfg.state_path = Some(state_path.to_string_lossy().into_owned());
        if configured_offchain {
            cfg.offchain_only_domains = vec![1];
        }
        let sk = PrivateKey::from_k1_bytes([0x44; 32]).unwrap();
        let broadcaster = RecordingBroadcaster::default();
        let deliveries = Arc::clone(&broadcaster.0);
        let mut relayer = MpcRelayer::new(cfg, sk, "test-token".into()).unwrap();
        if use_broadcaster {
            relayer = relayer.with_broadcaster(Box::new(broadcaster));
        }
        let first = relayer.poll_once();
        let second = relayer.poll_once();
        stop.store(true, Ordering::Relaxed);
        let paths = worker.join().unwrap();

        let first = first.unwrap();
        let second = second.unwrap();
        assert!(second.relayed_request_ids.is_empty());
        if completes {
            assert!(first.errors.is_empty(), "{:?}", first.errors);
            assert_eq!(first.relayed_request_ids, vec![1]);
            assert_eq!(
                first.target_broadcasts.get(&1).map(String::as_str),
                Some("foreign-tx")
            );
            assert_eq!(*deliveries.lock().unwrap(), vec![(1, signed)]);
        } else {
            assert!(first.relayed_request_ids.is_empty());
            assert!(first.target_broadcasts.is_empty());
            assert!(first.errors.contains_key(&1), "{:?}", first.errors);
            if !use_broadcaster {
                assert!(first.errors[&1].contains("requires action proofs or a broadcaster"));
            }
            assert!(deliveries.lock().unwrap().is_empty());
        }

        assert_eq!(
            paths
                .iter()
                .filter(|p| p.as_str() == "/v1/mpc/sign")
                .count(),
            if completes { 1 } else { 2 },
        );
        assert_eq!(
            paths
                .iter()
                .filter(|p| p.as_str() == "/v1/chain/push_transaction")
                .count(),
            expected_pushes,
        );
        let metrics = relayer.metrics();
        let expected_offchain = u64::from(completes && push_status != "200 OK");
        assert_eq!(
            metrics
                .requests_offchain_delivered_total
                .load(Ordering::Relaxed),
            expected_offchain
        );
        assert!(metrics.render_prometheus().contains(&format!(
            "antelope_mpc_relayer_requests_offchain_delivered_total {expected_offchain}\n"
        )));
        let saved = RelayerState::load_or_default(&state_path).unwrap();
        if completes {
            assert_eq!(saved.cursor_next_request_id, 2);
            assert_eq!(saved.submitted_request_ids, BTreeSet::from([1]));
        } else {
            assert!(saved.submitted_request_ids.is_empty());
        }
        assert_eq!(saved.total_relayed, u64::from(completes));
        fs::remove_file(state_path).unwrap();
    }

    #[test]
    fn relayer_config_defaults_and_overrides_for_mpc_timeout_and_leader_stagger() {
        let minimal_toml = r#"
antelope_rpc_url = "http://127.0.0.1:8888"
mpc_node_url = "http://127.0.0.1:8787"
responder = "mpc.alcor"
"#;
        let cfg: RelayerConfig = toml::from_str(minimal_toml).unwrap();
        assert_eq!(cfg.mpc_http_timeout_secs, 300);
        assert_eq!(cfg.mpc_http_timeout(), Duration::from_secs(300));
        assert_eq!(cfg.leader_failover_delay_secs, 20);
        assert_eq!(cfg.leader_failover_delay(), Duration::from_secs(20));
        assert!(cfg.offchain_only_domains.is_empty());

        let custom_toml = r#"
antelope_rpc_url = "http://127.0.0.1:8888"
mpc_node_url = "http://127.0.0.1:8787"
responder = "mpc.alcor"
mpc_http_timeout_secs = 420
leader_failover_delay_secs = 15
offchain_only_domains = [1]
"#;
        let custom: RelayerConfig = toml::from_str(custom_toml).unwrap();
        assert_eq!(custom.mpc_http_timeout_secs, 420);
        assert_eq!(custom.mpc_http_timeout(), Duration::from_secs(420));
        assert_eq!(custom.leader_failover_delay_secs, 15);
        assert_eq!(custom.offchain_only_domains, vec![1]);

        // Zero timeout clamps safely to 1 s.
        let mut clamped = custom;
        clamped.mpc_http_timeout_secs = 0;
        assert_eq!(clamped.mpc_http_timeout(), Duration::from_secs(1));
    }

    #[test]
    fn leader_stagger_defers_backup_relayer_and_skips_mpc_if_settled_on_chain() {
        use std::sync::{Arc, Mutex};

        #[derive(Default)]
        struct MockState {
            pending_status: u8,
            mpc_calls: usize,
        }

        let state = Arc::new(Mutex::new(MockState {
            pending_status: REQUEST_STATUS_PENDING,
            mpc_calls: 0,
        }));
        let chain_id = Checksum256([0x66; 32]);
        let head_id = Checksum256([0x77; 32]);

        // Mock Antelope RPC serving `get_info`, `committee` (4 active members), and `requests`.
        let ant_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let ant_addr = ant_listener.local_addr().unwrap();
        ant_listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_ant = Arc::clone(&stop);
        let st_ant = Arc::clone(&state);
        let ant_handle = thread::spawn(move || {
            while !stop_ant.load(Ordering::Relaxed) {
                match ant_listener.accept() {
                    Ok((mut s, _)) => {
                        let _ = s.set_nonblocking(false);
                        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 8192];
                        let n = s.read(&mut buf).unwrap_or(0);
                        let req_text = String::from_utf8_lossy(&buf[..n]);
                        let path = req_text
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("/");
                        let body_str = req_text
                            .split_once("\r\n\r\n")
                            .map(|(_, b)| b)
                            .unwrap_or("");
                        let resp_body = match path {
                            "/v1/chain/get_info" => serde_json::json!({
                                "chain_id": chain_id.to_string(),
                                "head_block_num": 500,
                                "head_block_id": head_id.to_string(),
                                "last_irreversible_block_num": 495,
                                "last_irreversible_block_id": head_id.to_string(),
                                "head_block_time": "2026-12-10T00:00:00.000",
                            })
                            .to_string(),
                            "/v1/chain/get_table_rows" => {
                                let v: Value =
                                    serde_json::from_str(body_str).unwrap_or(Value::Null);
                                if v["table"].as_str() == Some("committee") {
                                    serde_json::json!({
                                        "rows": [
                                            {"account": "mpc.alcor", "active": true},
                                            {"account": "mpc.bp1", "active": 1},
                                            {"account": "mpc.eosrio1", "active": true},
                                            {"account": "mpc.eosrio2", "active": true},
                                            {"account": "mpc.inactive", "active": false},
                                        ],
                                        "more": false,
                                        "next_key": "",
                                    })
                                    .to_string()
                                } else {
                                    let status = st_ant.lock().unwrap().pending_status;
                                    serde_json::json!({
                                        "rows": [{
                                            "request_id": 4,
                                            "caller": "alice",
                                            "domain_id": 0,
                                            "path": "evm/0",
                                            "payload_hash": "aa".repeat(32),
                                            "status": status,
                                            "created_block": 490,
                                        }],
                                        "more": false,
                                        "next_key": "",
                                    })
                                    .to_string()
                                }
                            }
                            _ => "{}".into(),
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        let _ = s.write_all(resp.as_bytes());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        // Mock MPC listener that simply counts if any sign request reaches it.
        let mpc_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mpc_addr = mpc_listener.local_addr().unwrap();
        mpc_listener.set_nonblocking(true).unwrap();
        let stop_mpc = Arc::clone(&stop);
        let st_mpc = Arc::clone(&state);
        let mpc_handle = thread::spawn(move || {
            while !stop_mpc.load(Ordering::Relaxed) {
                match mpc_listener.accept() {
                    Ok((mut s, _)) => {
                        st_mpc.lock().unwrap().mpc_calls += 1;
                        let mut buf = [0u8; 4096];
                        let _ = s.read(&mut buf);
                        let body = r#"{"error":"conflict"}"#;
                        let resp = format!(
                            "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        // For request_id=4, leader_idx = 4 % 4 = 0 ("mpc.alcor").
        // Responder "mpc.eosrio1" has canonical index 2 -> rank 2 -> waits 2 * 20s = 40s!
        let sk = PrivateKey::from_k1_bytes([0x44; 32]).unwrap();
        let cfg = RelayerConfig {
            antelope_rpc_url: format!("http://{ant_addr}"),
            mpc_node_url: format!("http://{mpc_addr}"),
            mpc_contract: "mpc.signer".into(),
            chain_id: Some(chain_id.to_string()),
            responder: "mpc.eosrio1".into(),
            responder_permission: "active".into(),
            relayer_key_file: None,
            relayer_key_env: RELAYER_KEY_ENV.into(),
            mpc_admin_token_file: None,
            mpc_admin_token_env: ADMIN_TOKEN_ENV.into(),
            state_path: None,
            poll_interval_ms: 100,
            table_batch_limit: 50,
            require_irreversible: true,
            use_action_proofs: false,
            eosio_canonical: false,
            tx_expiration_secs: 60,
            max_retries: 0,
            initial_backoff_ms: 1,
            max_backoff_ms: 1,
            mpc_http_timeout_secs: DEFAULT_MPC_HTTP_TIMEOUT_SECS,
            leader_failover_delay_secs: 20,
            metrics_listen: None,
            offchain_only_domains: Vec::new(),
            target_chain: TargetChainBroadcastConfig::default(),
        };
        let mut relayer = MpcRelayer::new(cfg, sk, "test-token".into()).unwrap();

        // Poll 1: backup relayer MUST defer request #4 and make ZERO MPC calls!
        let r1 = relayer.poll_once().unwrap();
        assert_eq!(r1.seen, 1);
        assert_eq!(r1.skipped_leader_stagger, 1);
        assert!(r1.relayed_request_ids.is_empty());
        assert_eq!(state.lock().unwrap().mpc_calls, 0);

        // Primary leader settles request #4 on-chain -> Poll 2 skips MPC completely and clears
        // `first_seen_at`!
        state.lock().unwrap().pending_status = 1;
        let r2 = relayer.poll_once().unwrap();
        assert_eq!(r2.seen, 0);
        assert_eq!(r2.skipped_leader_stagger, 0);
        assert_eq!(state.lock().unwrap().mpc_calls, 0);
        assert!(relayer.first_seen_at.is_empty());

        // Verify HTTP 409 Conflict is classified as Transient so relayer retries cleanly.
        let err_409 = http_request_json_with_timeout(
            "POST",
            &format!("http://{mpc_addr}"),
            "/v1/mpc/observe_and_sign",
            None,
            Some("{}"),
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(
            err_409.is_transient(),
            "409 Conflict must be transient: {err_409:?}"
        );

        stop.store(true, Ordering::Relaxed);
        let _ = ant_handle.join();
        let _ = mpc_handle.join();
    }
}
