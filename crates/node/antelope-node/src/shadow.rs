//! Live tip shadowing harness (`antelope-node shadow`).
//!
//! Follows a live public Savanna chain over Antelope P2P (`net_plugin`) starting from a
//! Spring v8 portable snapshot (`Mem`, `Redb`, or `Mdbx` backend; `Wasmi`, `Winch`,
//! `Cranelift`, or `Lockstep` WASM tier) and continuously cross-checks local consensus
//! outputs & state against a reference public `nodeos` HTTP/HTTPS API (`--reference-rpc`):
//! - `/v1/chain/get_block` (`id`, `transaction_mroot`, `action_mroot` / Savanna claim)
//! - `/v1/chain/get_account` (`privileged`, `ram_quota`, `ram_usage`, `permissions`)
//! - `/v1/chain/get_currency_balance` (exact formatted asset balance set)
//! - `/v1/chain/get_table_rows` (`json: false` byte-exact raw hex row comparison)
//!
//! Optionally exports an atomic post-shadow 25-section Spring v8 portable snapshot.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::future::Future;
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use antelope_chain::{
    AccountQueryInfo, ChainController, ExecutionTier, ProtocolFeatureRegistry, RuleFlags,
    SavannaChainController, TableIndexKind, TableRowsRequest, get_abi_bytes, symbol_code_to_u64,
};
use antelope_primitives::{ChainSpec, Checksum256, FcEncode, Name, TimingSpec};
use antelope_state::{ChainState, DurabilityMode, FinalizedBackend, SnapshotInput};
use anyhow::{Context, Result, anyhow, bail};
use reqwest::{Client, Response, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;

use crate::p2p::{
    DEFAULT_SYNC_BATCH_SIZE, GoAwayMessage, NetMessage, P2pClient, P2pError, SignedBlock,
    TimeMessage,
};
use crate::replay::ReplayBackendKind;
use crate::reversible_wal::{open_scratch_reversible_wal, open_scratch_reversible_wal_in};
use crate::rpc::DEFAULT_MAX_RPC_RESPONSE_BYTES;

/// Hard upper bound on buffered out-of-order P2P blocks during shadowing.
const MAX_P2P_PENDING_BLOCKS: usize = 2_048;

/// Maximum consecutive transient P2P disconnect retries before failing.
const MAX_P2P_RECONNECTS: usize = 5;

/// Maximum error response body bytes read from non-2xx HTTP RPC errors (`64 KiB`).
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;

/// Default periodic `time_message` keepalive ping interval while connected to a P2P peer.
///
/// Spring's `net_plugin` sends a re-handshake if it receives no blocks for 10 s and drops
/// any peer it has received nothing from for 20 s (`heartbeat timed out`). Pinging every
/// 5 s keeps the peer's heartbeat timer continuously fresh even at live tip or across
/// silent-producer gaps.
const P2P_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(5);

/// Bounded exponential backoff schedule for transient reference-API HTTP errors
/// (3 retry sleeps: `500 ms`, `1.5 s`, `3 s` -> 4 total attempts).
const DEFAULT_RPC_RETRY_BACKOFFS: [Duration; 3] = [
    Duration::from_millis(500),
    Duration::from_millis(1_500),
    Duration::from_millis(3_000),
];

/// Hard threshold of consecutive reference-API probe failures (after retries) before
/// aborting a shadow run as unreachable (after flushing its partial JSON report).
const MAX_CONSECUTIVE_PROBE_ERRORS: u64 = 25;

/// Maximum diagnostic probe error samples retained in [`ShadowReport`].
const MAX_PROBE_ERROR_SAMPLES: usize = 64;

/// Minimum interval between periodic atomic JSON report checkpoint flushes during long runs.
const REPORT_FLUSH_INTERVAL: Duration = Duration::from_secs(60);

/// Monotonic counter for unique atomic temp filenames.
static ATOMIC_TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Contract table specification cross-checked via `/v1/chain/get_table_rows` (`json: false`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowTableCheck {
    /// Contract account name (e.g. `"eosio.token"`).
    pub code: String,
    /// Table scope (account name, symbol code like `"TLOS"`, or decimal `u64`).
    pub scope: String,
    /// Table name (e.g. `"accounts"`, `"stat"`, `"global"`).
    pub table: String,
    /// Maximum rows to fetch and compare (`1..=1000`).
    pub limit: u32,
}

/// Single detected divergence between local validating state and reference `nodeos` RPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowMismatch {
    /// Local head block number when the mismatch was observed.
    pub block_num: u32,
    /// Endpoint class (`"get_block"`, `"get_account"`, `"get_currency_balance"`, `"get_table_rows"`).
    pub check_kind: String,
    /// Target identifier (block number, account name, or `code::scope::table`).
    pub target: String,
    /// Local validating node value.
    pub local_value: String,
    /// Reference `nodeos` HTTP RPC value.
    pub reference_value: String,
}

/// Single reference-API probe failure recorded after bounded retries were exhausted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowProbeError {
    /// Local head block number when the probe failed.
    pub block_num: u32,
    /// Endpoint class (`"get_info"`, `"get_block"`, `"get_account"`, `"get_currency_balance"`, `"get_table_rows"`).
    pub check_kind: String,
    /// Target identifier (block number, account name, or `code::scope::table`).
    pub target: String,
    /// Concise error description.
    pub error: String,
}

/// Full runtime configuration for [`run_shadow`].
#[derive(Debug, Clone)]
pub struct ShadowConfig {
    /// Loaded chain specification (`specs/*.toml`).
    pub spec: ChainSpec,
    /// Target 32-byte `chain_id`.
    pub chain_id: Checksum256,
    /// Allow `chain_id` to differ from `spec.network.chain_id`.
    pub allow_chain_id_override: bool,
    /// Spring v8 portable snapshot local path or `https://` URL.
    pub snapshot: String,
    /// Optional SHA-256 hex digest pinning the snapshot file/stream.
    pub snapshot_sha256: Option<Checksum256>,
    /// Explicitly allow plain `http://` URLs for `--snapshot`.
    pub allow_insecure_http: bool,
    /// Finalized state backend (`mem`, `redb`, or `mdbx`).
    pub backend: ReplayBackendKind,
    /// Persistent `.redb` file path (required when `backend == ReplayBackendKind::Redb`).
    pub redb_path: Option<PathBuf>,
    /// Persistent `libmdbx` directory path (required when `backend == ReplayBackendKind::Mdbx`).
    pub mdbx_path: Option<PathBuf>,
    /// Explicit operator-mapped directory for temporary shadow staging files (HTTP snapshot
    /// downloads, bulk-sort spill, and `--backend mem` reversible WAL). Never falls back to OS `/tmp`.
    pub temp_dir: Option<PathBuf>,
    /// WASM execution tier (`wasmi`, `winch`, `cranelift`, or `lockstep`).
    pub engine: ExecutionTier,
    /// Public Antelope P2P peer (`HOST:PORT`) streaming live/catch-up blocks.
    pub p2p_peer: String,
    /// Reference public `nodeos` HTTP/HTTPS API base URL (`https://...`).
    pub reference_rpc: String,
    /// Optional maximum number of blocks to follow before finishing.
    pub max_blocks: Option<u64>,
    /// Optional inclusive target end block height.
    pub end_block: Option<u32>,
    /// Cross-check cadence in blocks (e.g. every `50` blocks, plus always on final block).
    pub check_every_n_blocks: u64,
    /// Accounts cross-checked via `get_account` and `get_currency_balance`.
    pub check_accounts: Vec<String>,
    /// Token contract account for `get_currency_balance` checks (default `"eosio.token"`).
    pub check_currency_code: String,
    /// Optional symbol filter for `get_currency_balance` (e.g. `Some("TLOS")`).
    pub check_currency_symbol: Option<String>,
    /// Contract tables cross-checked via `get_table_rows` (`json: false`).
    pub check_tables: Vec<ShadowTableCheck>,
    /// When `true` (default), always run account/balance/table checks even if `reference_rpc`
    /// head is ahead of local head (suitable for quiescent system accounts or exact-tip mocks).
    /// When `false`, state checks only run once `at_live_tip` is reached while `get_block` runs
    /// at every sampled height.
    pub require_tip_state_match: bool,
    /// Optional path to atomically export a post-shadow 25-section Spring v8 snapshot.
    pub export_snapshot: Option<PathBuf>,
    /// Optional path to write the structured machine-readable [`ShadowReport`] JSON.
    pub json_report: Option<PathBuf>,
    /// Per-socket / HTTP request timeout.
    pub timeout: Duration,
    /// Strict `SB-06` incoming P2P frame byte ceiling.
    pub max_frame_bytes: usize,
    /// Maximum blocks requested per P2P `sync_request_message` batch.
    pub sync_batch_size: u32,
    /// Hard cap on any HTTP RPC response body bytes (`None` -> `16 MiB` default).
    pub max_rpc_response_bytes: Option<usize>,
    /// Capture WASM contract console output (`prints*`).
    pub contracts_console: bool,
}

/// Structured machine-readable verification report emitted by [`run_shadow`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowReport {
    /// Chain name from `--spec`.
    pub network: String,
    /// Active 32-byte chain ID (hex).
    pub chain_id: String,
    /// Finalized state backend (`"mem"`, `"redb"`, or `"mdbx"`).
    pub backend: String,
    /// Active WASM execution tier (`"wasmi"`, `"winch"`, `"cranelift"`, or `"lockstep"`).
    pub engine: String,
    /// P2P peer endpoint followed.
    pub p2p_peer: String,
    /// Reference `nodeos` HTTP API URL cross-checked.
    pub reference_rpc: String,
    /// Initial snapshot block height.
    pub snapshot_block_num: u32,
    /// Total consecutive blocks cryptographically validated and applied.
    pub blocks_applied: u64,
    /// Total transactions executed and applied.
    pub txs_applied: u64,
    /// Total actions executed (including `eosio::onblock`, inline, notifications).
    pub actions_executed: u64,
    /// Total Savanna BLS12-381 Quorum Certificates verified.
    pub qcs_verified: u64,
    /// Final local head block number reached.
    pub head_block_num: u32,
    /// Final local head block ID (hex).
    pub head_block_id: String,
    /// Final local Savanna Last Irreversible Block (LIB) reached.
    pub lib_final: u32,
    /// Latest head block number reported by `--reference-rpc`.
    pub reference_head_block_num: u32,
    /// `true` iff local head was within 20 blocks of `reference_head_block_num`.
    pub at_live_tip: bool,
    /// Total `/v1/chain/get_block` cross-checks performed.
    pub block_checks: u64,
    /// Total `/v1/chain/get_account` cross-checks performed.
    pub account_checks: u64,
    /// Total `/v1/chain/get_currency_balance` cross-checks performed.
    pub currency_balance_checks: u64,
    /// Total `/v1/chain/get_table_rows` cross-checks performed.
    pub table_rows_checks: u64,
    /// Total reference-API probes that failed after bounded retries.
    #[serde(default)]
    pub probe_errors: u64,
    /// Total cross-checks skipped because reference-API probes failed after retries.
    #[serde(default)]
    pub skipped_checks: u64,
    /// Total table checks whose only raw-row differences were known per-block `onblock`
    /// volatile fields while `reference_head_block_num != local_head_block_num`.
    #[serde(default)]
    pub moving_head_skips: u64,
    /// Moving-head skips grouped by `code::table`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub moving_head_skips_by_table: BTreeMap<String, u64>,
    /// Bounded diagnostic sample of recent reference-API probe failures.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub probe_error_samples: Vec<ShadowProbeError>,
    /// Exit disposition (`"completed"`, `"interrupted"`, `"diverged"`, `"in_progress"`, or `"error: ..."`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_reason: Option<String>,
    /// Every detected divergence (must be empty for zero-divergence pass).
    pub divergences: Vec<ShadowMismatch>,
    /// Wall-clock shadow execution duration in seconds (excludes snapshot load/export).
    pub elapsed_s: f64,
    /// Sustained block validation throughput (`blocks_applied / elapsed_s`).
    pub blk_per_s: f64,
    /// Exported post-shadow Spring v8 snapshot path, if requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exported_snapshot_path: Option<String>,
    /// Uncompressed SHA-256 of the exported v8 snapshot, if requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exported_snapshot_sha256: Option<String>,
}

/// Parses an Antelope table scope string into its raw `u64` representation matching Spring
/// `chain_plugin::read_only::get_table_rows` (`u64` decimal, 1..=7 char uppercase symbol
/// code like `"TLOS"`, or standard Antelope `Name`).
pub fn parse_scope_u64(scope: &str) -> Result<u64> {
    let trimmed = scope.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit())
        && let Ok(v) = trimmed.parse::<u64>()
    {
        return Ok(v);
    }
    if trimmed.len() <= 7 && trimmed.bytes().all(|b| b.is_ascii_uppercase()) {
        return symbol_code_to_u64(trimmed)
            .map_err(|e| anyhow!("invalid symbol scope '{scope}': {e}"));
    }
    let name =
        Name::from_str(trimmed).map_err(|e| anyhow!("invalid Antelope scope '{scope}': {e}"))?;
    Ok(name.as_u64())
}

/// Atomically exports a 25-section Spring v8 portable snapshot to `output_path` using a
/// sibling temporary file + `fsync` + atomic rename.
pub(crate) fn export_snapshot_v8_atomic<B: FinalizedBackend>(
    ctrl: &mut SavannaChainController<B>,
    output_path: &Path,
) -> Result<(Checksum256, u64)> {
    ctrl.abort_pending_speculative_block()
        .context("failed aborting pending speculative block prior to snapshot export")?;
    // When reversible blocks are pending, `apply_block_detailed` / `produce_block` already
    // staged `BlockState(head)` in `live_overlay` while preserving finalized `BlockState(lib)`
    // in the durable backend; only write `BlockState` directly to the backend when `head == lib`.
    if ctrl.state().reversible_block_count() == 0 {
        let bs_bytes = ctrl
            .encode_v8_block_state_bytes()
            .context("failed encoding v8 block_state for atomic snapshot export")?;
        ctrl.state_mut()
            .set_block_state_raw(bs_bytes)
            .context("failed persisting v8 block_state prior to atomic snapshot export")?;
    }
    export_staged_snapshot_v8_atomic(ctrl.state(), output_path)
}

/// Publish state whose v8 block_state already describes the live overlay.
pub(crate) fn export_staged_snapshot_v8_atomic<B: FinalizedBackend>(
    state: &ChainState<B>,
    output_path: &Path,
) -> Result<(Checksum256, u64)> {
    let parent = output_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("failed creating snapshot parent dir {}", parent.display()))?;

    let file_name = output_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("snapshot.bin");
    let seq = ATOMIC_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".tmp-{}-{}-{file_name}", std::process::id(), seq);
    let tmp_path = parent.join(tmp_name);

    let export_res = state.export_to_v8_snapshot_file(&tmp_path);
    let summary = match export_res {
        Ok(s) => s,
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(anyhow!(
                "failed writing temporary v8 snapshot {}: {e}",
                tmp_path.display()
            ));
        }
    };

    // Durable fsync before atomic rename.
    if let Ok(f) = File::open(&tmp_path) {
        let _ = f.sync_all();
    }

    // Rename temp file onto final path (on Windows, remove existing destination first if present).
    if let Err(rename_err) = fs::rename(&tmp_path, output_path) {
        if output_path.exists() {
            let _ = fs::remove_file(output_path);
            if let Err(retry_err) = fs::rename(&tmp_path, output_path) {
                let _ = fs::remove_file(&tmp_path);
                return Err(retry_err).with_context(|| {
                    format!(
                        "failed atomically renaming {} -> {}",
                        tmp_path.display(),
                        output_path.display()
                    )
                });
            }
        } else {
            let _ = fs::remove_file(&tmp_path);
            return Err(rename_err).with_context(|| {
                format!(
                    "failed atomically renaming {} -> {}",
                    tmp_path.display(),
                    output_path.display()
                )
            });
        }
    }

    Ok((summary.uncompressed_sha256, summary.total_rows_written))
}

/// Atomically writes `report` as pretty-printed JSON to `report_path` using a sibling
/// temporary file, `sync_all`, and atomic rename (with Windows overwrite handling).
pub fn write_shadow_report_atomic(report_path: &Path, report: &ShadowReport) -> Result<()> {
    let parent = report_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("failed creating report parent dir {}", parent.display()))?;

    let payload =
        serde_json::to_string_pretty(report).context("failed serializing shadow JSON report")?;
    let file_name = report_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("shadow-report.json");
    let seq = ATOMIC_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".tmp-{}-{}-{file_name}", std::process::id(), seq));

    {
        let mut f = File::create(&tmp_path).with_context(|| {
            format!(
                "failed creating temporary shadow report {}",
                tmp_path.display()
            )
        })?;
        if let Err(e) = f.write_all(payload.as_bytes()).and_then(|()| f.sync_all()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e).with_context(|| {
                format!(
                    "failed writing temporary shadow report {}",
                    tmp_path.display()
                )
            });
        }
    }

    if let Err(rename_err) = fs::rename(&tmp_path, report_path) {
        if report_path.exists() {
            let _ = fs::remove_file(report_path);
            if let Err(retry_err) = fs::rename(&tmp_path, report_path) {
                let _ = fs::remove_file(&tmp_path);
                return Err(retry_err).with_context(|| {
                    format!(
                        "failed atomically renaming {} -> {}",
                        tmp_path.display(),
                        report_path.display()
                    )
                });
            }
        } else {
            let _ = fs::remove_file(&tmp_path);
            return Err(rename_err).with_context(|| {
                format!(
                    "failed atomically renaming {} -> {}",
                    tmp_path.display(),
                    report_path.display()
                )
            });
        }
    }
    Ok(())
}

/// Retry schedule for transient reference-API HTTP errors.
#[derive(Debug, Clone)]
pub(crate) struct RpcRetryPolicy {
    /// Sleep durations between consecutive retry attempts.
    /// Total attempts executed = `backoffs.len() + 1`.
    pub backoffs: Vec<Duration>,
}

impl Default for RpcRetryPolicy {
    fn default() -> Self {
        Self {
            backoffs: DEFAULT_RPC_RETRY_BACKOFFS.to_vec(),
        }
    }
}

/// Internal runtime tuning knobs (production defaults in [`Default`]; overridable in tests).
#[derive(Debug, Clone)]
pub(crate) struct ShadowRuntimeTuning {
    pub keepalive_interval: Duration,
    pub retry_policy: RpcRetryPolicy,
    pub max_consecutive_probe_errors: u64,
    pub report_flush_interval: Duration,
}

impl Default for ShadowRuntimeTuning {
    fn default() -> Self {
        Self {
            keepalive_interval: P2P_KEEPALIVE_INTERVAL,
            retry_policy: RpcRetryPolicy::default(),
            max_consecutive_probe_errors: MAX_CONSECUTIVE_PROBE_ERRORS,
            report_flush_interval: REPORT_FLUSH_INTERVAL,
        }
    }
}

enum RpcAttemptError {
    Transient(anyhow::Error),
    Permanent(anyhow::Error),
}

fn is_retryable_http_status(status: StatusCode) -> bool {
    status.is_server_error()
        || status == StatusCode::REQUEST_TIMEOUT
        || status == StatusCode::TOO_MANY_REQUESTS
}

async fn retry_rpc_op<T, F, Fut>(policy: &RpcRetryPolicy, op_desc: &str, mut op: F) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = std::result::Result<T, RpcAttemptError>>,
{
    let total_attempts = policy.backoffs.len() + 1;
    let mut attempt = 0usize;
    loop {
        match op().await {
            Ok(v) => return Ok(v),
            Err(RpcAttemptError::Permanent(e)) => return Err(e),
            Err(RpcAttemptError::Transient(e)) => {
                if attempt >= policy.backoffs.len() {
                    return Err(e.context(format!(
                        "{op_desc} failed after {total_attempts} attempt(s)"
                    )));
                }
                let delay = policy.backoffs[attempt];
                attempt += 1;
                tokio::time::sleep(delay).await;
            }
        }
    }
}

async fn read_bounded_http_body(
    mut resp: Response,
    max_bytes: usize,
    url: &str,
) -> std::result::Result<Vec<u8>, RpcAttemptError> {
    if let Some(cl) = resp.content_length()
        && cl > max_bytes as u64
    {
        return Err(RpcAttemptError::Permanent(anyhow!(
            "HTTP response from {url} declared Content-Length {cl} > limit {max_bytes}"
        )));
    }
    let prealloc = resp
        .content_length()
        .and_then(|n| usize::try_from(n).ok())
        .map_or(4_096, |n| n.min(64 * 1024))
        .min(max_bytes);
    let mut buf = Vec::with_capacity(prealloc);
    while let Some(chunk) = resp
        .chunk()
        .await
        .with_context(|| format!("reading response chunk from {url}"))
        .map_err(RpcAttemptError::Transient)?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(RpcAttemptError::Permanent(anyhow!(
                "HTTP response body from {url} exceeded limit of {max_bytes} bytes"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn post_json_bounded_once(
    client: &Client,
    url: &str,
    payload: &Value,
    max_response_bytes: usize,
) -> std::result::Result<Value, RpcAttemptError> {
    let resp = client
        .post(url)
        .json(payload)
        .send()
        .await
        .with_context(|| format!("POST {url} failed"))
        .map_err(RpcAttemptError::Transient)?;
    let status = resp.status();
    if !status.is_success() {
        let err_cap = max_response_bytes.min(MAX_ERROR_BODY_BYTES);
        let err_body = read_bounded_http_body(resp, err_cap, url)
            .await
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_else(|e| match e {
                RpcAttemptError::Transient(err) | RpcAttemptError::Permanent(err) => {
                    format!("<unreadable error body: {err}>")
                }
            });
        let err = anyhow!("POST {url} returned HTTP {status}: {err_body}");
        return if is_retryable_http_status(status) {
            Err(RpcAttemptError::Transient(err))
        } else {
            Err(RpcAttemptError::Permanent(err))
        };
    }
    let bytes = read_bounded_http_body(resp, max_response_bytes, url).await?;
    serde_json::from_slice(&bytes)
        .with_context(|| format!("failed parsing JSON from {url}"))
        .map_err(RpcAttemptError::Transient)
}

async fn post_json_with_retry(
    client: &Client,
    url: &str,
    payload: &Value,
    max_response_bytes: usize,
    policy: &RpcRetryPolicy,
) -> Result<Value> {
    retry_rpc_op(policy, &format!("POST {url}"), || {
        post_json_bounded_once(client, url, payload, max_response_bytes)
    })
    .await
}

async fn get_info_rpc_once(
    client: &Client,
    url: &str,
    max_response_bytes: usize,
) -> std::result::Result<(Checksum256, u32, u32, String), RpcAttemptError> {
    let resp = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("GET {url} failed"))
        .map_err(RpcAttemptError::Transient)?;
    let status = resp.status();
    if !status.is_success() {
        let err_cap = max_response_bytes.min(MAX_ERROR_BODY_BYTES);
        let body = read_bounded_http_body(resp, err_cap, url)
            .await
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default();
        let err = anyhow!("GET {url} returned HTTP {status}: {body}");
        return if is_retryable_http_status(status) {
            Err(RpcAttemptError::Transient(err))
        } else {
            Err(RpcAttemptError::Permanent(err))
        };
    }
    let bytes = read_bounded_http_body(resp, max_response_bytes, url).await?;
    let val: Value = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse get_info from {url}"))
        .map_err(RpcAttemptError::Transient)?;
    let cid_str = val.get("chain_id").and_then(Value::as_str).ok_or_else(|| {
        RpcAttemptError::Permanent(anyhow!("reference get_info missing 'chain_id'"))
    })?;
    let chain_id = Checksum256::from_str(cid_str)
        .with_context(|| format!("invalid chain_id '{cid_str}' in get_info"))
        .map_err(RpcAttemptError::Permanent)?;
    let head = parse_json_u64(val.get("head_block_num"))
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| {
            RpcAttemptError::Permanent(anyhow!("reference get_info missing 'head_block_num'"))
        })?;
    let lib = parse_json_u64(val.get("last_irreversible_block_num"))
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
    let version = val
        .get("server_version_string")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    Ok((chain_id, head, lib, version))
}

async fn get_info_rpc_with_retry(
    client: &Client,
    reference_rpc: &str,
    max_response_bytes: usize,
    policy: &RpcRetryPolicy,
) -> Result<(Checksum256, u32, u32, String)> {
    let url = format!("{}/v1/chain/get_info", reference_rpc.trim_end_matches('/'));
    retry_rpc_op(policy, &format!("GET {url}"), || {
        get_info_rpc_once(client, &url, max_response_bytes)
    })
    .await
}

fn parse_json_i64(val: Option<&Value>) -> Option<i64> {
    match val? {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn parse_json_u64(val: Option<&Value>) -> Option<u64> {
    match val? {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

/// Cross-checks a committed block's `id`, `transaction_mroot`, and header `action_mroot`
/// (Savanna `finality_mroot_claim`) against `POST {reference_rpc}/v1/chain/get_block`.
pub async fn cross_check_block_against_rpc(
    client: &Client,
    reference_rpc: &str,
    block_num: u32,
    local_block_id: Checksum256,
    local_tx_mroot: Checksum256,
    local_action_mroot: Checksum256,
    max_response_bytes: usize,
) -> Result<Option<ShadowMismatch>> {
    cross_check_block_against_rpc_with_retry(
        client,
        reference_rpc,
        block_num,
        local_block_id,
        local_tx_mroot,
        local_action_mroot,
        max_response_bytes,
        &RpcRetryPolicy::default(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn cross_check_block_against_rpc_with_retry(
    client: &Client,
    reference_rpc: &str,
    block_num: u32,
    local_block_id: Checksum256,
    local_tx_mroot: Checksum256,
    local_action_mroot: Checksum256,
    max_response_bytes: usize,
    retry_policy: &RpcRetryPolicy,
) -> Result<Option<ShadowMismatch>> {
    let url = format!("{}/v1/chain/get_block", reference_rpc.trim_end_matches('/'));
    let val = post_json_with_retry(
        client,
        &url,
        &json!({ "block_num_or_id": block_num.to_string() }),
        max_response_bytes,
        retry_policy,
    )
    .await?;

    let ref_id = val
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("get_block({block_num}) missing 'id'"))?
        .to_ascii_lowercase();
    let ref_tx_mroot = val
        .get("transaction_mroot")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("get_block({block_num}) missing 'transaction_mroot'"))?
        .to_ascii_lowercase();
    let ref_action_mroot = val
        .get("action_mroot")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("get_block({block_num}) missing 'action_mroot'"))?
        .to_ascii_lowercase();

    let local_id = local_block_id.to_string();
    let local_tx = local_tx_mroot.to_string();
    let local_act = local_action_mroot.to_string();

    if local_id != ref_id || local_tx != ref_tx_mroot || local_act != ref_action_mroot {
        return Ok(Some(ShadowMismatch {
            block_num,
            check_kind: "get_block".to_owned(),
            target: format!("block#{block_num}"),
            local_value: format!("id={local_id} tx_mroot={local_tx} action_mroot={local_act}"),
            reference_value: format!(
                "id={ref_id} tx_mroot={ref_tx_mroot} action_mroot={ref_action_mroot}"
            ),
        }));
    }
    Ok(None)
}

#[derive(Debug, PartialEq, Eq)]
struct NormalizedPermission {
    perm_name: String,
    parent: String,
    threshold: u32,
    key_weights: Vec<u16>,
    accounts: Vec<(String, String, u16)>,
    waits: Vec<(u32, u16)>,
}

fn normalize_local_permissions(acct: &AccountQueryInfo) -> Vec<NormalizedPermission> {
    let mut out: Vec<NormalizedPermission> = acct
        .permissions
        .iter()
        .map(|p| {
            let mut key_weights: Vec<u16> = p.required_auth.keys.iter().map(|k| k.weight).collect();
            key_weights.sort_unstable();
            let mut accounts: Vec<(String, String, u16)> = p
                .required_auth
                .accounts
                .iter()
                .map(|a| {
                    (
                        a.permission.actor.to_string(),
                        a.permission.permission.to_string(),
                        a.weight,
                    )
                })
                .collect();
            accounts.sort();
            let mut waits: Vec<(u32, u16)> = p
                .required_auth
                .waits
                .iter()
                .map(|w| (w.wait_sec, w.weight))
                .collect();
            waits.sort_unstable();
            NormalizedPermission {
                perm_name: p.perm_name.to_string(),
                parent: p.parent.to_string(),
                threshold: p.required_auth.threshold,
                key_weights,
                accounts,
                waits,
            }
        })
        .collect();
    out.sort_by(|a, b| a.perm_name.cmp(&b.perm_name));
    out
}

fn normalize_rpc_permissions(val: &Value) -> Result<Vec<NormalizedPermission>> {
    let arr = val
        .get("permissions")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("get_account response missing 'permissions' array"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let perm_name = item
            .get("perm_name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let parent = item
            .get("parent")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let auth = item
            .get("required_auth")
            .ok_or_else(|| anyhow!("permission '{perm_name}' missing 'required_auth'"))?;
        let threshold = parse_json_u64(auth.get("threshold"))
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| anyhow!("permission '{perm_name}' missing u32 'threshold'"))?;

        let mut key_weights = Vec::new();
        if let Some(keys) = auth.get("keys").and_then(Value::as_array) {
            for k in keys {
                let w = parse_json_u64(k.get("weight"))
                    .and_then(|v| u16::try_from(v).ok())
                    .unwrap_or(0);
                key_weights.push(w);
            }
        }
        key_weights.sort_unstable();

        let mut accounts = Vec::new();
        if let Some(accts) = auth.get("accounts").and_then(Value::as_array) {
            for a in accts {
                let perm = a.get("permission");
                let actor = perm
                    .and_then(|p| p.get("actor"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let permission = perm
                    .and_then(|p| p.get("permission"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let w = parse_json_u64(a.get("weight"))
                    .and_then(|v| u16::try_from(v).ok())
                    .unwrap_or(0);
                accounts.push((actor, permission, w));
            }
        }
        accounts.sort();

        let mut waits = Vec::new();
        if let Some(ws) = auth.get("waits").and_then(Value::as_array) {
            for w in ws {
                let sec = parse_json_u64(w.get("wait_sec"))
                    .and_then(|v| u32::try_from(v).ok())
                    .unwrap_or(0);
                let weight = parse_json_u64(w.get("weight"))
                    .and_then(|v| u16::try_from(v).ok())
                    .unwrap_or(0);
                waits.push((sec, weight));
            }
        }
        waits.sort_unstable();

        out.push(NormalizedPermission {
            perm_name,
            parent,
            threshold,
            key_weights,
            accounts,
            waits,
        });
    }
    out.sort_by(|a, b| a.perm_name.cmp(&b.perm_name));
    Ok(out)
}

/// Cross-checks local [`AccountQueryInfo`] (`privileged`, `ram_quota`, `ram_usage`,
/// `permissions`) against `POST {reference_rpc}/v1/chain/get_account`.
pub async fn cross_check_account_against_rpc(
    client: &Client,
    reference_rpc: &str,
    block_num: u32,
    local_account: &AccountQueryInfo,
    max_response_bytes: usize,
) -> Result<Vec<ShadowMismatch>> {
    cross_check_account_against_rpc_with_retry(
        client,
        reference_rpc,
        block_num,
        local_account,
        max_response_bytes,
        &RpcRetryPolicy::default(),
    )
    .await
}

async fn cross_check_account_against_rpc_with_retry(
    client: &Client,
    reference_rpc: &str,
    block_num: u32,
    local_account: &AccountQueryInfo,
    max_response_bytes: usize,
    retry_policy: &RpcRetryPolicy,
) -> Result<Vec<ShadowMismatch>> {
    let acct_name = local_account.account_name.to_string();
    let url = format!(
        "{}/v1/chain/get_account",
        reference_rpc.trim_end_matches('/')
    );
    let val = post_json_with_retry(
        client,
        &url,
        &json!({ "account_name": acct_name }),
        max_response_bytes,
        retry_policy,
    )
    .await?;

    let mut mismatches = Vec::new();

    let ref_priv = val
        .get("privileged")
        .and_then(Value::as_bool)
        .ok_or_else(|| anyhow!("get_account({acct_name}) missing 'privileged'"))?;
    if local_account.privileged != ref_priv {
        mismatches.push(ShadowMismatch {
            block_num,
            check_kind: "get_account".to_owned(),
            target: format!("{acct_name}.privileged"),
            local_value: local_account.privileged.to_string(),
            reference_value: ref_priv.to_string(),
        });
    }

    let ref_ram_quota = parse_json_i64(val.get("ram_quota"))
        .ok_or_else(|| anyhow!("get_account({acct_name}) missing 'ram_quota'"))?;
    if local_account.ram_quota != ref_ram_quota {
        mismatches.push(ShadowMismatch {
            block_num,
            check_kind: "get_account".to_owned(),
            target: format!("{acct_name}.ram_quota"),
            local_value: local_account.ram_quota.to_string(),
            reference_value: ref_ram_quota.to_string(),
        });
    }

    let ref_ram_usage = parse_json_i64(val.get("ram_usage"))
        .ok_or_else(|| anyhow!("get_account({acct_name}) missing 'ram_usage'"))?;
    if local_account.ram_usage != ref_ram_usage {
        mismatches.push(ShadowMismatch {
            block_num,
            check_kind: "get_account".to_owned(),
            target: format!("{acct_name}.ram_usage"),
            local_value: local_account.ram_usage.to_string(),
            reference_value: ref_ram_usage.to_string(),
        });
    }

    let local_perms = normalize_local_permissions(local_account);
    let ref_perms = normalize_rpc_permissions(&val)?;
    if local_perms != ref_perms {
        mismatches.push(ShadowMismatch {
            block_num,
            check_kind: "get_account".to_owned(),
            target: format!("{acct_name}.permissions"),
            local_value: format!("{local_perms:?}"),
            reference_value: format!("{ref_perms:?}"),
        });
    }

    Ok(mismatches)
}

/// Cross-checks local formatted currency balances against
/// `POST {reference_rpc}/v1/chain/get_currency_balance`.
#[allow(clippy::too_many_arguments)]
pub async fn cross_check_currency_balance_against_rpc(
    client: &Client,
    reference_rpc: &str,
    block_num: u32,
    code: &str,
    account: &str,
    symbol: Option<&str>,
    local_balances: &[String],
    max_response_bytes: usize,
) -> Result<Option<ShadowMismatch>> {
    cross_check_currency_balance_against_rpc_with_retry(
        client,
        reference_rpc,
        block_num,
        code,
        account,
        symbol,
        local_balances,
        max_response_bytes,
        &RpcRetryPolicy::default(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn cross_check_currency_balance_against_rpc_with_retry(
    client: &Client,
    reference_rpc: &str,
    block_num: u32,
    code: &str,
    account: &str,
    symbol: Option<&str>,
    local_balances: &[String],
    max_response_bytes: usize,
    retry_policy: &RpcRetryPolicy,
) -> Result<Option<ShadowMismatch>> {
    let url = format!(
        "{}/v1/chain/get_currency_balance",
        reference_rpc.trim_end_matches('/')
    );
    let mut payload = json!({
        "code": code,
        "account": account,
    });
    if let Some(sym) = symbol {
        payload["symbol"] = Value::String(sym.to_owned());
    }
    let val =
        post_json_with_retry(client, &url, &payload, max_response_bytes, retry_policy).await?;
    let arr = val.as_array().ok_or_else(|| {
        anyhow!("get_currency_balance({code}, {account}) did not return JSON array")
    })?;

    let mut ref_sorted: Vec<String> = arr
        .iter()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect();
    ref_sorted.sort();
    let mut local_sorted: Vec<String> = local_balances.to_vec();
    local_sorted.sort();

    if local_sorted != ref_sorted {
        return Ok(Some(ShadowMismatch {
            block_num,
            check_kind: "get_currency_balance".to_owned(),
            target: format!("{code}:{account}"),
            local_value: format!("{local_sorted:?}"),
            reference_value: format!("{ref_sorted:?}"),
        }));
    }
    Ok(None)
}

/// Returns the known per-block `eosio::onblock` volatile fields for `(code, table)`.
///
/// These fields are mutated on every single block by `eosio::onblock`, so when the
/// reference RPC node is at a different head height (`ref_head != local_head`), diffs
/// confined strictly to these fields reflect moving-head timing skew rather than
/// consensus divergence.
#[must_use]
pub fn onblock_volatile_fields(code: &str, table: &str) -> &'static [&'static str] {
    match (code, table) {
        ("eosio", "producers") => &["unpaid_blocks"],
        ("eosio", "global") => &["total_unpaid_blocks", "last_producer_schedule_update"],
        _ => &[],
    }
}

/// Returns `true` iff `local_head != ref_head`, `(code, table)` has known `onblock`
/// volatile fields, `local_rows_json` and `ref_rows_json` have the same row count and
/// differ, and stripping ONLY [`onblock_volatile_fields(code, table)`] makes every row
/// strictly equal.
///
/// Never returns `true` when `local_head == ref_head` or when any non-volatile field differs.
#[must_use]
pub fn table_rows_diff_is_only_onblock_volatile(
    code: &str,
    table: &str,
    local_head: u32,
    ref_head: u32,
    local_rows_json: &[Value],
    ref_rows_json: &[Value],
) -> bool {
    if local_head == ref_head {
        return false;
    }
    let volatile = onblock_volatile_fields(code, table);
    if volatile.is_empty() || local_rows_json.len() != ref_rows_json.len() {
        return false;
    }

    let mut saw_volatile_diff = false;
    for (local_row, ref_row) in local_rows_json.iter().zip(ref_rows_json.iter()) {
        if local_row == ref_row {
            continue;
        }
        let (Some(local_obj), Some(ref_obj)) = (local_row.as_object(), ref_row.as_object()) else {
            return false;
        };
        let mut local_stripped = local_obj.clone();
        let mut ref_stripped = ref_obj.clone();
        for &field in volatile {
            local_stripped.remove(field);
            ref_stripped.remove(field);
        }
        if local_stripped != ref_stripped {
            return false;
        }
        saw_volatile_diff = true;
    }
    saw_volatile_diff
}

fn decode_table_rows_with_abi(
    abi_bytes: &[u8],
    table: Name,
    rows_bin: &[Vec<u8>],
    timing: TimingSpec,
) -> Result<Vec<Value>> {
    let options = crate::abi_codec::codec_options_with_timing(Some(500), timing);
    let mut handle = rs_abieos::AbiHandle::from_bin_with_options(abi_bytes, options)
        .map_err(|e| anyhow!("failed parsing ABI for table '{table}': {e}"))?;
    let table_type = handle
        .type_for_table(table.as_u64())
        .ok_or_else(|| anyhow!("ABI has no table type for '{table}'"))?
        .to_owned();
    let cancel = AtomicBool::new(false);
    let mut out = Vec::with_capacity(rows_bin.len());
    for row in rows_bin {
        let mut json_str = String::new();
        handle
            .bin_to_json_into_with_cancel(&table_type, row, &mut json_str, &cancel)
            .map_err(|e| anyhow!("ABI decode failed for table '{table}' ({table_type}): {e}"))?;
        let val: Value = serde_json::from_str(&json_str).map_err(|e| {
            anyhow!("decoded table '{table}' ({table_type}) is not valid JSON: {e}")
        })?;
        out.push(val);
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TableCheckOutcome {
    Matched,
    MovingHeadVolatileOnly { ref_head: u32 },
    Diverged(ShadowMismatch),
}

async fn fetch_ref_table_rows_raw(
    client: &Client,
    reference_rpc: &str,
    check: &ShadowTableCheck,
    max_response_bytes: usize,
    retry_policy: &RpcRetryPolicy,
) -> Result<Vec<String>> {
    let url = format!(
        "{}/v1/chain/get_table_rows",
        reference_rpc.trim_end_matches('/')
    );
    let payload = json!({
        "code": check.code,
        "scope": check.scope,
        "table": check.table,
        "json": false,
        "limit": check.limit.clamp(1, 1_000),
    });
    let val =
        post_json_with_retry(client, &url, &payload, max_response_bytes, retry_policy).await?;
    let arr = val.get("rows").and_then(Value::as_array).ok_or_else(|| {
        anyhow!(
            "get_table_rows({}::{}::{}) missing 'rows' array",
            check.code,
            check.scope,
            check.table
        )
    })?;

    arr.iter()
        .map(|v| {
            v.as_str()
                .map(str::to_ascii_lowercase)
                .ok_or_else(|| anyhow!("non-string hex row in get_table_rows(json=false)"))
        })
        .collect()
}

/// Cross-checks raw hex table rows against `POST {reference_rpc}/v1/chain/get_table_rows`
/// (`json: false`).
pub async fn cross_check_table_rows_against_rpc(
    client: &Client,
    reference_rpc: &str,
    block_num: u32,
    check: &ShadowTableCheck,
    local_rows_hex: &[String],
    max_response_bytes: usize,
) -> Result<Option<ShadowMismatch>> {
    let ref_rows = fetch_ref_table_rows_raw(
        client,
        reference_rpc,
        check,
        max_response_bytes,
        &RpcRetryPolicy::default(),
    )
    .await?;

    let local_lower: Vec<String> = local_rows_hex
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();

    if local_lower != ref_rows {
        return Ok(Some(ShadowMismatch {
            block_num,
            check_kind: "get_table_rows".to_owned(),
            target: format!("{}::{}::{}", check.code, check.scope, check.table),
            local_value: format!("{local_lower:?}"),
            reference_value: format!("{ref_rows:?}"),
        }));
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
async fn cross_check_table_rows_with_moving_head(
    client: &Client,
    reference_rpc: &str,
    block_num: u32,
    ref_head: &mut u32,
    check: &ShadowTableCheck,
    table_name: Name,
    local_rows_bin: &[Vec<u8>],
    abi_bytes: Option<&[u8]>,
    timing: TimingSpec,
    max_response_bytes: usize,
    retry_policy: &RpcRetryPolicy,
) -> Result<TableCheckOutcome> {
    let ref_rows = fetch_ref_table_rows_raw(
        client,
        reference_rpc,
        check,
        max_response_bytes,
        retry_policy,
    )
    .await?;

    let local_lower: Vec<String> = local_rows_bin.iter().map(hex::encode).collect();
    if local_lower == ref_rows {
        return Ok(TableCheckOutcome::Matched);
    }

    if !onblock_volatile_fields(&check.code, &check.table).is_empty() {
        // If `ref_head` looked equal before the table fetch, re-query `get_info` once to see
        // if the reference node advanced while serving `get_table_rows`. If it is still at
        // `block_num`, never mask any difference.
        if *ref_head == block_num
            && let Ok((_, latest_ref_head, _, _)) =
                get_info_rpc_with_retry(client, reference_rpc, max_response_bytes, retry_policy)
                    .await
        {
            *ref_head = latest_ref_head;
        }

        if *ref_head != block_num
            && let Some(abi) = abi_bytes
            && let Ok(ref_rows_bin) = ref_rows
                .iter()
                .map(hex::decode)
                .collect::<std::result::Result<Vec<_>, _>>()
            && let Ok(local_json) =
                decode_table_rows_with_abi(abi, table_name, local_rows_bin, timing)
            && let Ok(ref_json) = decode_table_rows_with_abi(abi, table_name, &ref_rows_bin, timing)
            && table_rows_diff_is_only_onblock_volatile(
                &check.code,
                &check.table,
                block_num,
                *ref_head,
                &local_json,
                &ref_json,
            )
        {
            return Ok(TableCheckOutcome::MovingHeadVolatileOnly {
                ref_head: *ref_head,
            });
        }
    }

    Ok(TableCheckOutcome::Diverged(ShadowMismatch {
        block_num,
        check_kind: "get_table_rows".to_owned(),
        target: format!("{}::{}::{}", check.code, check.scope, check.table),
        local_value: format!("{local_lower:?}"),
        reference_value: format!("{ref_rows:?}"),
    }))
}

pub(crate) const SHADOW_DOWNLOAD_DIR_NAME: &str = ".shadow-downloads";
const SHADOW_DOWNLOAD_PREFIX: &str = "antelope-shadow-snap-";

struct TempDownloadGuard(#[allow(dead_code)] tempfile::TempPath);

fn shadow_parent_or_dot(path: &Path) -> PathBuf {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

/// Resolves the dedicated `.shadow-downloads` directory from explicit operator paths:
/// `--temp-dir` > `--mdbx-path` > `--redb-path` parent. Returns `None` if unconfigured.
fn resolve_shadow_download_dir(cfg: &ShadowConfig) -> Option<PathBuf> {
    if let Some(dir) = &cfg.temp_dir {
        return Some(dir.join(SHADOW_DOWNLOAD_DIR_NAME));
    }
    if let Some(dir) = &cfg.mdbx_path {
        return Some(dir.join(SHADOW_DOWNLOAD_DIR_NAME));
    }
    if let Some(redb) = &cfg.redb_path {
        return Some(shadow_parent_or_dot(redb).join(SHADOW_DOWNLOAD_DIR_NAME));
    }
    None
}

fn resolve_shadow_sort_temp_dir(cfg: &ShadowConfig) -> Option<PathBuf> {
    if let Some(dir) = &cfg.temp_dir {
        return Some(dir.join(".snapshot-sort-tmp"));
    }
    if let Some(dir) = &cfg.mdbx_path {
        return Some(dir.join(".snapshot-sort-tmp"));
    }
    if let Some(redb) = &cfg.redb_path {
        return Some(shadow_parent_or_dot(redb).join(".snapshot-sort-tmp"));
    }
    None
}

/// Removes stale regular non-symlink files matching [`SHADOW_DOWNLOAD_PREFIX`] inside our
/// dedicated `.shadow-downloads` subdirectory.
fn sweep_stale_shadow_downloads(staging_dir: &Path) {
    let Ok(entries) = fs::read_dir(staging_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with(SHADOW_DOWNLOAD_PREFIX) {
            continue;
        }
        let path = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&path)
            && !meta.file_type().is_symlink()
            && meta.is_file()
        {
            let _ = fs::remove_file(&path);
        }
    }
}

async fn resolve_snapshot_input(
    snapshot: &str,
    expected_sha256: Option<Checksum256>,
    allow_insecure_http: bool,
    timeout: Duration,
    staging_dir: Option<&Path>,
) -> Result<(PathBuf, Option<TempDownloadGuard>)> {
    let lower = snapshot.to_ascii_lowercase();
    if !lower.starts_with("http://") && !lower.starts_with("https://") {
        let path = PathBuf::from(snapshot);
        anyhow::ensure!(
            path.exists(),
            "snapshot file does not exist: {}",
            path.display()
        );
        if let Some(expected) = expected_sha256 {
            let mut file = File::open(&path)?;
            let mut hasher = Sha256::new();
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            let actual = Checksum256::from_bytes(hasher.finalize().into());
            if actual != expected {
                bail!("snapshot SHA-256 mismatch: expected {expected}, actual {actual}");
            }
        }
        return Ok((path, None));
    }

    if lower.starts_with("http://") && !allow_insecure_http {
        bail!(
            "plain http:// snapshot URL rejected (use https:// or pass --allow-insecure-http): {snapshot}"
        );
    }

    let staging_dir = staging_dir.ok_or_else(|| {
        anyhow!(
            "downloading remote snapshot requires an explicit staging directory (pass --temp-dir / --snapshot-temp-dir, --mdbx-path, or --redb-path)"
        )
    })?;
    crate::snapshot_staging::prepare(staging_dir)?;
    sweep_stale_shadow_downloads(staging_dir);

    let redirect_policy = reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= 10 {
            attempt.error("too many HTTP redirects")
        } else if !allow_insecure_http && attempt.url().scheme() != "https" {
            attempt.error("refusing HTTPS-to-HTTP redirect downgrade without --allow-insecure-http")
        } else {
            attempt.follow()
        }
    });

    let client = Client::builder()
        .timeout(timeout)
        .redirect(redirect_policy)
        .user_agent("antelope-rust-shadow/0.1")
        .build()
        .context("failed building HTTP client for snapshot download")?;

    let mut resp = client
        .get(snapshot)
        .send()
        .await
        .with_context(|| format!("GET {snapshot} failed"))?;
    if !resp.status().is_success() {
        bail!("GET {snapshot} returned HTTP {}", resp.status());
    }

    let suffix = if lower.ends_with(".zst") {
        ".bin.zst"
    } else if lower.ends_with(".gz") {
        ".bin.gz"
    } else {
        ".bin"
    };
    let mut tmp = tempfile::Builder::new()
        .prefix(SHADOW_DOWNLOAD_PREFIX)
        .suffix(suffix)
        .rand_bytes(12)
        .tempfile_in(staging_dir)
        .with_context(|| {
            format!(
                "failed creating exclusive shadow snapshot download file inside {}",
                staging_dir.display()
            )
        })?;
    let mut hasher = Sha256::new();
    {
        let mut writer = BufWriter::new(tmp.as_file_mut());
        while let Some(chunk) = resp.chunk().await? {
            hasher.update(&chunk);
            writer.write_all(&chunk)?;
        }
        writer.flush()?;
    }

    if let Some(expected) = expected_sha256 {
        let actual = Checksum256::from_bytes(hasher.finalize().into());
        if actual != expected {
            bail!("snapshot SHA-256 mismatch: expected {expected}, actual {actual}");
        }
    }
    let temp_path = tmp.into_temp_path();
    let path = temp_path.to_path_buf();
    Ok((path, Some(TempDownloadGuard(temp_path))))
}

struct ShadowMetrics {
    blocks_applied: u64,
    txs_applied: u64,
    actions_executed: u64,
    qcs_verified: u64,
    block_checks: u64,
    account_checks: u64,
    currency_balance_checks: u64,
    table_rows_checks: u64,
    probe_errors: u64,
    skipped_checks: u64,
    moving_head_skips: u64,
    moving_head_skips_by_table: BTreeMap<String, u64>,
    consecutive_probe_errors: u64,
    probe_error_samples: Vec<ShadowProbeError>,
    last_checked_block: u32,
    reference_head_block_num: u32,
    last_block_roots: Option<(u32, Checksum256, Checksum256, Checksum256)>,
    divergences: Vec<ShadowMismatch>,
    started_at: Instant,
    last_report_flush: Instant,
    has_flushed_report: bool,
}

impl ShadowMetrics {
    fn new(initial_ref_head: u32) -> Self {
        let now = Instant::now();
        Self {
            blocks_applied: 0,
            txs_applied: 0,
            actions_executed: 0,
            qcs_verified: 0,
            block_checks: 0,
            account_checks: 0,
            currency_balance_checks: 0,
            table_rows_checks: 0,
            probe_errors: 0,
            skipped_checks: 0,
            moving_head_skips: 0,
            moving_head_skips_by_table: BTreeMap::new(),
            consecutive_probe_errors: 0,
            probe_error_samples: Vec::new(),
            last_checked_block: 0,
            reference_head_block_num: initial_ref_head,
            last_block_roots: None,
            divergences: Vec::new(),
            started_at: now,
            last_report_flush: now,
            has_flushed_report: false,
        }
    }

    fn record_moving_head_skip(&mut self, code: &str, table: &str) {
        self.moving_head_skips += 1;
        *self
            .moving_head_skips_by_table
            .entry(format!("{code}::{table}"))
            .or_default() += 1;
    }

    fn record_probe_ok(&mut self) {
        self.consecutive_probe_errors = 0;
    }

    fn record_probe_error(
        &mut self,
        block_num: u32,
        check_kind: &str,
        target: String,
        err: &anyhow::Error,
        counts_as_skipped_check: bool,
        max_consecutive: u64,
    ) -> Result<()> {
        self.probe_errors += 1;
        if counts_as_skipped_check {
            self.skipped_checks += 1;
        }
        self.consecutive_probe_errors += 1;
        let err_msg = format!("{err:#}");
        eprintln!(
            "antelope-node shadow: reference RPC probe error ({}/{}) at block #{block_num} [{check_kind} {target}]: {err_msg}",
            self.consecutive_probe_errors, max_consecutive
        );
        if self.probe_error_samples.len() < MAX_PROBE_ERROR_SAMPLES {
            self.probe_error_samples.push(ShadowProbeError {
                block_num,
                check_kind: check_kind.to_owned(),
                target: target.clone(),
                error: err_msg.clone(),
            });
        }
        if self.consecutive_probe_errors >= max_consecutive {
            bail!(
                "reference RPC probe error threshold exceeded ({}/{max_consecutive} consecutive failures); latest at block #{block_num} [{check_kind} {target}]: {err_msg}",
                self.consecutive_probe_errors
            );
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn build_report<B: FinalizedBackend>(
        &self,
        cfg: &ShadowConfig,
        ctrl: &SavannaChainController<B>,
        snapshot_block_num: u32,
        exported_snapshot_path: Option<String>,
        exported_snapshot_sha256: Option<String>,
        exit_reason: Option<String>,
    ) -> ShadowReport {
        let elapsed_s = self.started_at.elapsed().as_secs_f64();
        let blk_per_s = if self.blocks_applied > 0 {
            (self.blocks_applied as f64) / elapsed_s.max(1e-6)
        } else {
            0.0
        };
        let head = ctrl.head();
        let at_live_tip = head.block_num.abs_diff(self.reference_head_block_num) <= 20;
        ShadowReport {
            network: cfg.spec.network.name.clone(),
            chain_id: ctrl.chain_id().to_string(),
            backend: cfg.backend.as_str().to_owned(),
            engine: ctrl.execution_tier().as_str().to_owned(),
            p2p_peer: cfg.p2p_peer.clone(),
            reference_rpc: cfg.reference_rpc.clone(),
            snapshot_block_num,
            blocks_applied: self.blocks_applied,
            txs_applied: self.txs_applied,
            actions_executed: self.actions_executed,
            qcs_verified: self.qcs_verified,
            head_block_num: head.block_num,
            head_block_id: head.block_id.to_string(),
            lib_final: head.last_irreversible_block_num,
            reference_head_block_num: self.reference_head_block_num,
            at_live_tip,
            block_checks: self.block_checks,
            account_checks: self.account_checks,
            currency_balance_checks: self.currency_balance_checks,
            table_rows_checks: self.table_rows_checks,
            probe_errors: self.probe_errors,
            skipped_checks: self.skipped_checks,
            moving_head_skips: self.moving_head_skips,
            moving_head_skips_by_table: self.moving_head_skips_by_table.clone(),
            probe_error_samples: self.probe_error_samples.clone(),
            exit_reason,
            divergences: self.divergences.clone(),
            elapsed_s,
            blk_per_s,
            exported_snapshot_path,
            exported_snapshot_sha256,
        }
    }

    fn maybe_flush_periodic_report<B: FinalizedBackend>(
        &mut self,
        cfg: &ShadowConfig,
        ctrl: &SavannaChainController<B>,
        snapshot_block_num: u32,
        flush_interval: Duration,
    ) {
        let Some(report_path) = &cfg.json_report else {
            return;
        };
        if self.has_flushed_report && self.last_report_flush.elapsed() < flush_interval {
            return;
        }
        let report = self.build_report(
            cfg,
            ctrl,
            snapshot_block_num,
            None,
            None,
            Some("in_progress".to_owned()),
        );
        if let Err(err) = write_shadow_report_atomic(report_path, &report) {
            eprintln!(
                "antelope-node shadow: periodic JSON report flush to {} failed: {err:#}",
                report_path.display()
            );
        } else {
            self.last_report_flush = Instant::now();
            self.has_flushed_report = true;
        }
    }
}

fn spawn_shutdown_signal_listener() -> (watch::Sender<bool>, watch::Receiver<bool>, JoinHandle<()>)
{
    let (tx, rx) = watch::channel(false);
    let tx_bg = tx.clone();
    let handle = tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            match signal(SignalKind::terminate()) {
                Ok(mut sigterm) => {
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {}
                        _ = sigterm.recv() => {}
                    }
                }
                Err(_) => {
                    let _ = tokio::signal::ctrl_c().await;
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        eprintln!("antelope-node shadow: shutdown signal received; flushing report and exiting...");
        let _ = tx_bg.send(true);
    });
    (tx, rx, handle)
}

fn print_shadow_summary(report: &ShadowReport) {
    let moving_head_breakdown = if report.moving_head_skips_by_table.is_empty() {
        String::new()
    } else {
        let counts = report
            .moving_head_skips_by_table
            .iter()
            .map(|(table, count)| format!("{table}={count}"))
            .collect::<Vec<_>>()
            .join(", ");
        format!(" ({counts})")
    };
    println!(
        "antelope-node shadow SUMMARY: network={} backend={} engine={} blocks={} txs={} actions={} qcs={} head={} lib={} ref_head={} at_tip={} checks=(blk={},acct={},bal={},tbl={}) moving_head_skips={}{moving_head_breakdown} probe_errors={} skipped_checks={} divergences={} exit_reason={} elapsed={:.2}s rate={:.1} blk/s",
        report.network,
        report.backend,
        report.engine,
        report.blocks_applied,
        report.txs_applied,
        report.actions_executed,
        report.qcs_verified,
        report.head_block_num,
        report.lib_final,
        report.reference_head_block_num,
        report.at_live_tip,
        report.block_checks,
        report.account_checks,
        report.currency_balance_checks,
        report.table_rows_checks,
        report.moving_head_skips,
        report.probe_errors,
        report.skipped_checks,
        report.divergences.len(),
        report.exit_reason.as_deref().unwrap_or("unknown"),
        report.elapsed_s,
        report.blk_per_s,
    );
}

/// Runs the live tip shadowing harness (`antelope-node shadow`), validating blocks from
/// `--p2p-peer` and continuously cross-checking outputs & state against `--reference-rpc`.
///
/// Always atomically writes `--json-report` on normal completion, `Ctrl-C` / shutdown
/// signal, divergence, or fatal runtime error (plus periodic checkpoints during long runs)
/// so machine-readable diagnostics are never lost.
///
/// Applies blocks on the polling thread, which needs an execution-sized stack (PRR-075,
/// see [`crate::exec_stack`]); the `antelope-node` binary provides one, and a smaller
/// thread is reported with a warning once the snapshot's `wasm_config` is known.
pub async fn run_shadow(cfg: ShadowConfig) -> Result<ShadowReport> {
    let resolved_profile =
        crate::profile_registry::ProfileRegistry::builtin_spring_only().resolve_spec(&cfg.spec)?;
    run_shadow_with_profile(cfg, resolved_profile).await
}

/// Same as [`run_shadow`] using an explicitly resolved startup
/// [`crate::profile_registry::ResolvedProfile`].
pub async fn run_shadow_with_profile(
    cfg: ShadowConfig,
    resolved_profile: crate::profile_registry::ResolvedProfile,
) -> Result<ShadowReport> {
    let feature_registry = ProtocolFeatureRegistry::for_spec(&cfg.spec)?;
    run_shadow_with_profile_and_features(cfg, resolved_profile, feature_registry).await
}

/// Same as [`run_shadow_with_profile`] using an explicitly constructed startup
/// [`ProtocolFeatureRegistry`].
pub async fn run_shadow_with_profile_and_features(
    cfg: ShadowConfig,
    resolved_profile: crate::profile_registry::ResolvedProfile,
    feature_registry: Arc<ProtocolFeatureRegistry>,
) -> Result<ShadowReport> {
    anyhow::ensure!(
        resolved_profile.is_spring(),
        "non-Spring profile '{}' requires an explicit startup SnapshotSectionRegistry",
        resolved_profile.profile_id()
    );
    run_shadow_with_profile_features_and_snapshot_registry(
        cfg,
        resolved_profile,
        feature_registry,
        antelope_state::SnapshotSectionRegistry::spring(),
    )
    .await
}

/// Same as [`run_shadow_with_profile_and_features`] using an explicitly constructed startup
/// [`antelope_state::SnapshotSectionRegistry`].
pub async fn run_shadow_with_profile_features_and_snapshot_registry(
    cfg: ShadowConfig,
    resolved_profile: crate::profile_registry::ResolvedProfile,
    feature_registry: Arc<ProtocolFeatureRegistry>,
    snapshot_registry: Arc<antelope_state::SnapshotSectionRegistry>,
) -> Result<ShadowReport> {
    resolved_profile.verify_matches_spec(&cfg.spec)?;
    let (_tx, rx, sig_handle) = spawn_shutdown_signal_listener();
    let res = run_shadow_tuned_with_profile(
        cfg,
        ShadowRuntimeTuning::default(),
        rx,
        resolved_profile,
        feature_registry,
        snapshot_registry,
    )
    .await;
    sig_handle.abort();
    res
}

#[cfg(test)]
pub(crate) async fn run_shadow_tuned(
    cfg: ShadowConfig,
    tuning: ShadowRuntimeTuning,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<ShadowReport> {
    let resolved_profile =
        crate::profile_registry::ProfileRegistry::builtin_spring_only().resolve_spec(&cfg.spec)?;
    let feature_registry = ProtocolFeatureRegistry::for_spec(&cfg.spec)?;
    run_shadow_tuned_with_profile(
        cfg,
        tuning,
        shutdown_rx,
        resolved_profile,
        feature_registry,
        antelope_state::SnapshotSectionRegistry::spring(),
    )
    .await
}

pub(crate) async fn run_shadow_tuned_with_profile(
    cfg: ShadowConfig,
    tuning: ShadowRuntimeTuning,
    shutdown_rx: watch::Receiver<bool>,
    resolved_profile: crate::profile_registry::ResolvedProfile,
    feature_registry: Arc<ProtocolFeatureRegistry>,
    snapshot_registry: Arc<antelope_state::SnapshotSectionRegistry>,
) -> Result<ShadowReport> {
    cfg.spec.validate().context("invalid chain specification")?;
    resolved_profile.verify_matches_spec(&cfg.spec)?;
    anyhow::ensure!(
        snapshot_registry.profile_id() == resolved_profile.profile_id(),
        "snapshot section registry was built for profile '{}', but the resolved profile is '{}'",
        snapshot_registry.profile_id(),
        resolved_profile.profile_id()
    );
    anyhow::ensure!(
        snapshot_registry.slot_map() == &resolved_profile.slot_map(),
        "snapshot section registry slot map does not match resolved profile '{}'",
        resolved_profile.profile_id()
    );
    anyhow::ensure!(
        cfg.chain_id != Checksum256::ZERO,
        "chain_id must not be all zeros"
    );
    if !cfg.allow_chain_id_override && cfg.chain_id != cfg.spec.network.chain_id {
        bail!(
            "chain_id mismatch against ChainSpec '{}': expected {}, got {} (pass --chain-id to override)",
            cfg.spec.network.name,
            cfg.spec.network.chain_id,
            cfg.chain_id
        );
    }

    let ref_rpc_lower = cfg.reference_rpc.to_ascii_lowercase();
    anyhow::ensure!(
        ref_rpc_lower.starts_with("https://") || ref_rpc_lower.starts_with("http://"),
        "reference_rpc must start with http:// or https://"
    );

    let max_rpc_bytes = cfg
        .max_rpc_response_bytes
        .unwrap_or(DEFAULT_MAX_RPC_RESPONSE_BYTES);
    let rpc_client = Client::builder()
        .timeout(cfg.timeout)
        .user_agent("antelope-rust-shadow/0.1")
        .build()
        .context("failed building HTTP client for reference RPC")?;

    let (ref_cid, ref_head, ref_lib, ref_ver) = get_info_rpc_with_retry(
        &rpc_client,
        &cfg.reference_rpc,
        max_rpc_bytes,
        &tuning.retry_policy,
    )
    .await?;
    if ref_cid != cfg.chain_id {
        bail!(
            "reference RPC {} chain_id mismatch: expected {}, remote reported {}",
            cfg.reference_rpc,
            cfg.chain_id,
            ref_cid
        );
    }

    println!(
        "antelope-node shadow: reference RPC connected url={} server='{}' ref_head={} ref_lib={}",
        cfg.reference_rpc, ref_ver, ref_head, ref_lib,
    );

    let download_dir = resolve_shadow_download_dir(&cfg);
    let (snap_path, _snap_guard) = resolve_snapshot_input(
        &cfg.snapshot,
        cfg.snapshot_sha256,
        cfg.allow_insecure_http,
        cfg.timeout,
        download_dir.as_deref(),
    )
    .await?;

    let expected_identity = resolved_profile.persisted_identity(cfg.chain_id);
    let expected_slot_map = resolved_profile.slot_map();
    let code_binding = resolved_profile
        .default_code_cache_binding()
        .context("failed deriving shadow compiled-code cache binding")?;

    match cfg.backend {
        ReplayBackendKind::Mem => {
            // PRR-052: shadowing follows the live tip indefinitely, so reversible blocks spill to
            // a private WAL inside an explicit operator directory instead of OS `/tmp`.
            let (limits, _wal_guard) = match cfg.temp_dir.as_deref() {
                Some(dir) => open_scratch_reversible_wal_in(&dir.join(".reversible-wal"))?,
                None => open_scratch_reversible_wal(None)?,
            };
            let mut state = ChainState::new_in_memory(limits);
            state
                .verify_or_stamp_identity_and_activate_slot_map(
                    &expected_identity,
                    &expected_slot_map,
                )
                .context("in-memory shadow state identity/slot-map verification failed")?;
            state
                .activate_snapshot_registry(snapshot_registry)
                .context("in-memory shadow state snapshot registry activation failed")?;
            run_shadow_with_state_tuned(
                &cfg,
                &snap_path,
                state,
                feature_registry,
                Arc::clone(resolved_profile.ship_registry().tables()),
                resolved_profile.native_action_registry(),
                resolved_profile.action_admission_registry(),
                code_binding,
                &rpc_client,
                max_rpc_bytes,
                ref_head,
                &tuning,
                shutdown_rx,
            )
            .await
        }
        ReplayBackendKind::Redb => {
            let path = cfg
                .redb_path
                .as_ref()
                .ok_or_else(|| anyhow!("--redb-path <PATH> is required when --backend redb"))?;
            crate::store_identity::verify_existing_state_db_with_slot_map_read_only(
                ReplayBackendKind::Redb,
                path,
                &expected_identity,
                &expected_slot_map,
                false,
            )?;
            let (limits, _wal_guard) = open_scratch_reversible_wal(Some(path))?;
            let mut state = ChainState::open_redb(path, DurabilityMode::Deferred, limits)
                .with_context(|| format!("failed opening redb state at {}", path.display()))?;
            state
                .verify_or_stamp_identity_and_activate_slot_map(
                    &expected_identity,
                    &expected_slot_map,
                )
                .with_context(|| {
                    format!(
                        "shadow redb state identity/slot-map verification failed at {}",
                        path.display()
                    )
                })?;
            state
                .activate_snapshot_registry(snapshot_registry)
                .with_context(|| {
                    format!(
                        "shadow redb state snapshot registry activation failed at {}",
                        path.display()
                    )
                })?;
            run_shadow_with_state_tuned(
                &cfg,
                &snap_path,
                state,
                feature_registry,
                Arc::clone(resolved_profile.ship_registry().tables()),
                resolved_profile.native_action_registry(),
                resolved_profile.action_admission_registry(),
                code_binding,
                &rpc_client,
                max_rpc_bytes,
                ref_head,
                &tuning,
                shutdown_rx,
            )
            .await
        }
        ReplayBackendKind::Mdbx => {
            let path = cfg
                .mdbx_path
                .as_ref()
                .ok_or_else(|| anyhow!("--mdbx-path <DIR> is required when --backend mdbx"))?;
            crate::store_identity::verify_existing_state_db_with_slot_map_read_only(
                ReplayBackendKind::Mdbx,
                path,
                &expected_identity,
                &expected_slot_map,
                false,
            )?;
            let mdbx_options = resolved_profile
                .apply_to_mdbx_options(antelope_state::MdbxOptions::default())
                .context("failed applying profile storage options to shadow MDBX config")?;
            let (limits, _wal_guard) = open_scratch_reversible_wal(Some(path))?;
            let mut state = ChainState::open_mdbx_with_options(
                path,
                DurabilityMode::NoMetaSync,
                mdbx_options,
                limits,
            )
            .with_context(|| format!("failed opening mdbx state at {}", path.display()))?;
            state
                .verify_or_stamp_identity_and_activate_slot_map(
                    &expected_identity,
                    &expected_slot_map,
                )
                .with_context(|| {
                    format!(
                        "shadow mdbx state identity/slot-map verification failed at {}",
                        path.display()
                    )
                })?;
            state
                .activate_snapshot_registry(snapshot_registry)
                .with_context(|| {
                    format!(
                        "shadow mdbx state snapshot registry activation failed at {}",
                        path.display()
                    )
                })?;
            run_shadow_with_state_tuned(
                &cfg,
                &snap_path,
                state,
                feature_registry,
                Arc::clone(resolved_profile.ship_registry().tables()),
                resolved_profile.native_action_registry(),
                resolved_profile.action_admission_registry(),
                code_binding,
                &rpc_client,
                max_rpc_bytes,
                ref_head,
                &tuning,
                shutdown_rx,
            )
            .await
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShadowStopReason {
    Completed,
    Interrupted,
}

#[allow(clippy::too_many_arguments)]
async fn run_shadow_with_state_tuned<B: FinalizedBackend + Send>(
    cfg: &ShadowConfig,
    snapshot_path: &Path,
    mut state: ChainState<B>,
    feature_registry: Arc<ProtocolFeatureRegistry>,
    ship_table_registry: Arc<antelope_chain::ShipTableRegistry>,
    native_action_registry: Arc<antelope_chain::NativeActionRegistry>,
    action_admission_registry: Arc<antelope_chain::ActionAdmissionRegistry>,
    code_binding: antelope_chain::CodeCacheBinding,
    rpc_client: &Client,
    max_rpc_bytes: usize,
    initial_ref_head: u32,
    tuning: &ShadowRuntimeTuning,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<ShadowReport> {
    let t_load = Instant::now();
    let load_opts = antelope_state::SnapshotLoadOptions {
        temp_dir: resolve_shadow_sort_temp_dir(cfg),
        ..antelope_state::SnapshotLoadOptions::default()
    };
    let load_summary = state
        .load_from_v8_snapshot_with_options(SnapshotInput::Path(snapshot_path), load_opts)
        .with_context(|| {
            format!(
                "failed loading Spring v8 snapshot from {}",
                snapshot_path.display()
            )
        })?;
    let snapshot_block_num = load_summary
        .head_block_num
        .ok_or_else(|| anyhow!("snapshot missing block_state head block number"))?;

    if let Some(gp) = state.get_global_property()? {
        let snap_cid = Checksum256::from_bytes(gp.chain_id);
        if snap_cid != Checksum256::ZERO && snap_cid != cfg.chain_id {
            bail!(
                "snapshot chain_id mismatch: expected {}, snapshot has {}",
                cfg.chain_id,
                snap_cid
            );
        }
    }

    // PRR-075: blocks are applied on this thread; flag a stack too small for the
    // snapshot's `wasm_config` (the engine would fall back to the wasmi interpreter).
    let active_wasm_cfg = crate::exec_stack::active_wasm_config(&state)?
        .unwrap_or(antelope_wasm_frontend::WasmConfig::SPRING_DEFAULT);
    crate::exec_stack::warn_if_current_thread_stack_short("shadow", &active_wasm_cfg);

    println!(
        "antelope-node shadow: loaded v{} snapshot head={} ({} rows) into {} backend (engine={}) in {:.2}s",
        load_summary.version,
        snapshot_block_num,
        load_summary.total_rows_loaded,
        cfg.backend.as_str(),
        cfg.engine.as_str(),
        t_load.elapsed().as_secs_f64(),
    );

    if let Some(end) = cfg.end_block
        && end < snapshot_block_num
    {
        bail!("--end-block {end} precedes snapshot head block {snapshot_block_num}");
    }

    let mut ctrl = SavannaChainController::from_chain_state_with_feature_registry(
        cfg.spec.clone(),
        state,
        cfg.engine,
        None,
        feature_registry,
    )
    .context("failed initializing SavannaChainController from v8 snapshot")?;
    ctrl.set_ship_table_registry(ship_table_registry)
        .context("failed configuring SHiP table registry on shadow controller")?;
    ctrl.set_native_action_registry(native_action_registry)
        .context("failed configuring native action registry on shadow controller")?;
    ctrl.set_action_admission_registry(action_admission_registry)
        .context("failed configuring action admission registry on shadow controller")?;
    ctrl.set_code_cache_binding(code_binding)
        .context("failed binding shadow controller compiled-code cache")?;
    ctrl.set_contracts_console(cfg.contracts_console);
    // PRR-054: this mode writes no block log (blocks come from an external source and the state
    // is a scratch copy of the snapshot), so there is no block-log-before-state ordering to
    // enforce: the controller keeps its default in-line LIB commits (`set_defer_lib_commit`
    // stays `false`). Only the node runtime, which owns a block log, defers them.

    let mut metrics = ShadowMetrics::new(initial_ref_head);

    let loop_res = shadow_from_p2p(
        cfg,
        &mut ctrl,
        snapshot_block_num,
        rpc_client,
        max_rpc_bytes,
        tuning,
        &mut shutdown_rx,
        &mut metrics,
    )
    .await;

    let mut fatal_err: Option<anyhow::Error> = None;
    let stop_reason = match loop_res {
        Ok(reason) => reason,
        Err(err) => {
            fatal_err = Some(err);
            ShadowStopReason::Interrupted
        }
    };

    // On clean completion (not error or Ctrl-C), always run a final cross-check at the final
    // head block if not already checked there.
    if fatal_err.is_none()
        && stop_reason == ShadowStopReason::Completed
        && let Some((bnum, bid, tx_mroot, act_mroot)) = metrics.last_block_roots
        && metrics.last_checked_block != bnum
        && let Err(err) = run_checkpoint_checks(
            cfg,
            &ctrl,
            rpc_client,
            max_rpc_bytes,
            bnum,
            bid,
            tx_mroot,
            act_mroot,
            tuning,
            &shutdown_rx,
            &mut metrics,
        )
        .await
    {
        fatal_err = Some(err);
    }

    if let Err(sync_err) = ctrl.state().backend().sync() {
        if fatal_err.is_none() {
            fatal_err = Some(sync_err.into());
        } else {
            eprintln!("antelope-node shadow: backend sync failed during error exit: {sync_err:#}");
        }
    }

    let (exported_snapshot_path, exported_snapshot_sha256) = if fatal_err.is_none()
        && stop_reason == ShadowStopReason::Completed
        && let Some(out_path) = &cfg.export_snapshot
    {
        match export_snapshot_v8_atomic(&mut ctrl, out_path) {
            Ok((sha, _rows)) => (Some(out_path.display().to_string()), Some(sha.to_string())),
            Err(err) => {
                fatal_err = Some(err);
                (None, None)
            }
        }
    } else {
        (None, None)
    };

    let exit_reason = if let Some(ref err) = fatal_err {
        Some(format!("error: {err:#}"))
    } else if !metrics.divergences.is_empty() {
        Some("diverged".to_owned())
    } else if stop_reason == ShadowStopReason::Interrupted {
        Some("interrupted".to_owned())
    } else {
        Some("completed".to_owned())
    };

    let report = metrics.build_report(
        cfg,
        &ctrl,
        snapshot_block_num,
        exported_snapshot_path,
        exported_snapshot_sha256,
        exit_reason,
    );

    print_shadow_summary(&report);

    // ALWAYS write the JSON report before returning — normal exit, Ctrl-C, divergence, or fatal error.
    if let Some(report_path) = &cfg.json_report
        && let Err(write_err) = write_shadow_report_atomic(report_path, &report)
    {
        if let Some(orig_err) = fatal_err {
            eprintln!(
                "antelope-node shadow: failed writing partial JSON report to {}: {write_err:#}",
                report_path.display()
            );
            return Err(orig_err);
        }
        return Err(write_err);
    }

    if let Some(err) = fatal_err {
        return Err(err);
    }

    if !report.divergences.is_empty() {
        let first = &report.divergences[0];
        bail!(
            "live shadow verification FAILED with {} divergence(s); first at block #{} [{} {}]: local={} vs ref={}",
            report.divergences.len(),
            first.block_num,
            first.check_kind,
            first.target,
            first.local_value,
            first.reference_value,
        );
    }

    Ok(report)
}

#[allow(clippy::too_many_arguments)]
async fn run_checkpoint_checks<B: FinalizedBackend>(
    cfg: &ShadowConfig,
    ctrl: &SavannaChainController<B>,
    rpc_client: &Client,
    max_rpc_bytes: usize,
    block_num: u32,
    block_id: Checksum256,
    tx_mroot: Checksum256,
    header_action_mroot: Checksum256,
    tuning: &ShadowRuntimeTuning,
    shutdown_rx: &watch::Receiver<bool>,
    metrics: &mut ShadowMetrics,
) -> Result<()> {
    metrics.last_checked_block = block_num;

    // 1. Always verify exact historical block header roots against reference nodeos.
    match cross_check_block_against_rpc_with_retry(
        rpc_client,
        &cfg.reference_rpc,
        block_num,
        block_id,
        tx_mroot,
        header_action_mroot,
        max_rpc_bytes,
        &tuning.retry_policy,
    )
    .await
    {
        Ok(maybe_mismatch) => {
            metrics.record_probe_ok();
            metrics.block_checks += 1;
            if let Some(mismatch) = maybe_mismatch {
                metrics.divergences.push(mismatch);
            }
        }
        Err(err) => {
            metrics.record_probe_error(
                block_num,
                "get_block",
                format!("block#{block_num}"),
                &err,
                true,
                tuning.max_consecutive_probe_errors,
            )?;
        }
    }

    if *shutdown_rx.borrow() {
        return Ok(());
    }

    // Refresh reference head to track live-tip alignment accurately.
    match get_info_rpc_with_retry(
        rpc_client,
        &cfg.reference_rpc,
        max_rpc_bytes,
        &tuning.retry_policy,
    )
    .await
    {
        Ok((_, ref_head, _, _)) => {
            metrics.record_probe_ok();
            metrics.reference_head_block_num = ref_head;
        }
        Err(err) => {
            metrics.record_probe_error(
                block_num,
                "get_info",
                "get_info".to_owned(),
                &err,
                false,
                tuning.max_consecutive_probe_errors,
            )?;
        }
    }

    let at_tip = block_num.abs_diff(metrics.reference_head_block_num) <= 20;
    if !cfg.require_tip_state_match && !at_tip {
        return Ok(());
    }

    // 2. Cross-check `get_account` and `get_currency_balance`.
    let token_code = Name::from_str(&cfg.check_currency_code).map_err(|e| {
        anyhow!(
            "invalid check_currency_code '{}': {e}",
            cfg.check_currency_code
        )
    })?;
    for acct_str in &cfg.check_accounts {
        if *shutdown_rx.borrow() {
            return Ok(());
        }
        let acct_name = Name::from_str(acct_str)
            .map_err(|e| anyhow!("invalid check_account '{}': {e}", acct_str))?;

        if let Some(local_info) = ctrl.get_account_info(acct_name)? {
            match cross_check_account_against_rpc_with_retry(
                rpc_client,
                &cfg.reference_rpc,
                block_num,
                &local_info,
                max_rpc_bytes,
                &tuning.retry_policy,
            )
            .await
            {
                Ok(acct_diffs) => {
                    metrics.record_probe_ok();
                    metrics.account_checks += 1;
                    metrics.divergences.extend(acct_diffs);
                }
                Err(err) => {
                    metrics.record_probe_error(
                        block_num,
                        "get_account",
                        acct_str.clone(),
                        &err,
                        true,
                        tuning.max_consecutive_probe_errors,
                    )?;
                }
            }
        } else {
            metrics.account_checks += 1;
            metrics.divergences.push(ShadowMismatch {
                block_num,
                check_kind: "get_account".to_owned(),
                target: acct_str.clone(),
                local_value: "<missing>".to_owned(),
                reference_value: "<expected account>".to_owned(),
            });
        }

        if *shutdown_rx.borrow() {
            return Ok(());
        }

        let local_assets =
            ctrl.get_currency_balance(token_code, acct_name, cfg.check_currency_symbol.as_deref())?;
        let local_strs: Vec<String> = local_assets.iter().map(|a| a.format_string()).collect();
        match cross_check_currency_balance_against_rpc_with_retry(
            rpc_client,
            &cfg.reference_rpc,
            block_num,
            &cfg.check_currency_code,
            acct_str,
            cfg.check_currency_symbol.as_deref(),
            &local_strs,
            max_rpc_bytes,
            &tuning.retry_policy,
        )
        .await
        {
            Ok(maybe_mismatch) => {
                metrics.record_probe_ok();
                metrics.currency_balance_checks += 1;
                if let Some(mismatch) = maybe_mismatch {
                    metrics.divergences.push(mismatch);
                }
            }
            Err(err) => {
                metrics.record_probe_error(
                    block_num,
                    "get_currency_balance",
                    format!("{}:{acct_str}", cfg.check_currency_code),
                    &err,
                    true,
                    tuning.max_consecutive_probe_errors,
                )?;
            }
        }
    }

    // 3. Cross-check `get_table_rows` (`json: false`) byte-exact raw hex rows, with
    //    moving-head volatile-field filtering strictly for known `onblock` fields when
    //    `reference_head_block_num != block_num`.
    for tbl in &cfg.check_tables {
        if *shutdown_rx.borrow() {
            return Ok(());
        }
        let code = Name::from_str(&tbl.code)
            .map_err(|e| anyhow!("invalid table check code '{}': {e}", tbl.code))?;
        let scope = parse_scope_u64(&tbl.scope)?;
        let table = Name::from_str(&tbl.table)
            .map_err(|e| anyhow!("invalid table check table '{}': {e}", tbl.table))?;
        let req = TableRowsRequest {
            code,
            scope,
            table,
            index_position: 1,
            index_kind: TableIndexKind::Primary,
            lower_bound: None,
            upper_bound: None,
            limit: tbl.limit.clamp(1, 1_000),
            reverse: false,
            show_payer: false,
        };
        let local_raw = ctrl.get_table_rows_raw(&req)?;
        let local_rows_bin: Vec<Vec<u8>> = local_raw.rows.into_iter().map(|r| r.data).collect();
        let abi_bytes = if !onblock_volatile_fields(&tbl.code, &tbl.table).is_empty() {
            get_abi_bytes(ctrl.state(), code)?
        } else {
            None
        };
        let mut ref_head = metrics.reference_head_block_num;
        match cross_check_table_rows_with_moving_head(
            rpc_client,
            &cfg.reference_rpc,
            block_num,
            &mut ref_head,
            tbl,
            table,
            &local_rows_bin,
            abi_bytes.as_deref(),
            cfg.spec.timing,
            max_rpc_bytes,
            &tuning.retry_policy,
        )
        .await
        {
            Ok(outcome) => {
                metrics.record_probe_ok();
                metrics.reference_head_block_num = ref_head;
                metrics.table_rows_checks += 1;
                match outcome {
                    TableCheckOutcome::Matched => {}
                    TableCheckOutcome::MovingHeadVolatileOnly { .. } => {
                        metrics.record_moving_head_skip(&tbl.code, &tbl.table);
                    }
                    TableCheckOutcome::Diverged(mismatch) => {
                        metrics.divergences.push(mismatch);
                    }
                }
            }
            Err(err) => {
                metrics.record_probe_error(
                    block_num,
                    "get_table_rows",
                    format!("{}::{}::{}", tbl.code, tbl.scope, tbl.table),
                    &err,
                    true,
                    tuning.max_consecutive_probe_errors,
                )?;
            }
        }
    }

    Ok(())
}

fn should_stop(cfg: &ShadowConfig, head_block_num: u32, blocks_applied: u64) -> bool {
    if let Some(max) = cfg.max_blocks
        && blocks_applied >= max
    {
        return true;
    }
    if let Some(end) = cfg.end_block
        && head_block_num >= end
    {
        return true;
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LocalHeadState {
    lib_num: u32,
    lib_id: Checksum256,
    head_num: u32,
    head_id: Checksum256,
}

fn current_head_state<B: FinalizedBackend>(ctrl: &SavannaChainController<B>) -> LocalHeadState {
    let head = ctrl.head();
    let lib_num = head.last_irreversible_block_num;
    let lib_id = ctrl
        .header_state()
        .core()
        .get_block_reference(lib_num)
        .map_or(head.block_id, |r| r.block_id);
    LocalHeadState {
        lib_num,
        lib_id,
        head_num: head.block_num,
        head_id: head.block_id,
    }
}

enum ShadowOutbound {
    TimeReply(TimeMessage),
    SendHandshake(LocalHeadState),
    SyncRequest { start: u32, end: u32 },
}

enum ShadowInbound {
    SignedBlock(Box<SignedBlock>),
    Handshake { peer_head: u32 },
    ChainSize { lib_num: u32 },
    GoAway(GoAwayMessage),
    Fatal(anyhow::Error),
    Transient(P2pError),
}

/// Full-duplex P2P session transport decoupled from block execution and HTTP reference probes.
///
/// Dedicated reader and writer tasks answer incoming `time_message` pings and
/// `handshake_message` keepalives immediately (sub-millisecond on loopback / local NIC) and
/// emit periodic `time_message` keepalive pings every `keepalive_interval` even while the main
/// shadow loop is busy applying blocks or awaiting slow reference-API HTTP checks.
struct ShadowP2pTransport {
    head_tx: watch::Sender<LocalHeadState>,
    ctrl_tx: mpsc::Sender<ShadowOutbound>,
    inbound_rx: mpsc::Receiver<ShadowInbound>,
    writer_dead_rx: oneshot::Receiver<P2pError>,
    shutdown_tx: watch::Sender<bool>,
    reader_task: JoinHandle<()>,
    writer_task: JoinHandle<()>,
}

impl ShadowP2pTransport {
    fn spawn(
        client: P2pClient,
        chain_id: Checksum256,
        peer_addr: String,
        initial_head: LocalHeadState,
        io_timeout: Duration,
        keepalive_interval: Duration,
    ) -> Self {
        let (mut rx_half, mut tx_half) = client.into_split();
        let (head_tx, head_rx) = watch::channel(initial_head);
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<ShadowOutbound>(64);
        let (inbound_tx, inbound_rx) = mpsc::channel::<ShadowInbound>(MAX_P2P_PENDING_BLOCKS);
        let (shutdown_tx, mut writer_shutdown) = watch::channel(false);
        let mut reader_shutdown = shutdown_tx.subscribe();
        let (writer_dead_tx, writer_dead_rx) = oneshot::channel::<P2pError>();
        let writer_shutdown_signal = shutdown_tx.clone();

        let writer_task = tokio::spawn(async move {
            let mut keepalive = tokio::time::interval(keepalive_interval);
            keepalive.set_missed_tick_behavior(MissedTickBehavior::Delay);
            // Consume the immediate 0ms tick so the first ping fires after one interval.
            keepalive.tick().await;

            let err_opt: Option<P2pError> = loop {
                tokio::select! {
                    biased;
                    changed = writer_shutdown.changed() => {
                        if changed.is_err() || *writer_shutdown.borrow() {
                            break None;
                        }
                    }
                    ctrl = ctrl_rx.recv() => match ctrl {
                        Some(ShadowOutbound::TimeReply(tm)) => {
                            if let Err(e) = tx_half.send_time_reply(&tm, io_timeout).await {
                                break Some(e);
                            }
                        }
                        Some(ShadowOutbound::SendHandshake(hs)) => {
                            if let Err(e) = tx_half
                                .send_handshake(
                                    chain_id,
                                    hs.lib_num,
                                    hs.lib_id,
                                    hs.head_num,
                                    hs.head_id,
                                    io_timeout,
                                )
                                .await
                            {
                                break Some(e);
                            }
                        }
                        Some(ShadowOutbound::SyncRequest { start, end }) => {
                            if let Err(e) = tx_half.request_sync_blocks(start, end, io_timeout).await {
                                break Some(e);
                            }
                        }
                        None => break None,
                    },
                    _ = keepalive.tick() => {
                        if let Err(e) = tx_half.send_time_ping(io_timeout).await {
                            break Some(e);
                        }
                    }
                }
            };

            if let Some(err) = err_opt {
                let _ = writer_shutdown_signal.send(true);
                let _ = writer_dead_tx.send(err);
            }
        });

        let ctrl_tx_reader = ctrl_tx.clone();
        let reader_task = tokio::spawn(async move {
            loop {
                let msg_res = tokio::select! {
                    biased;
                    changed = reader_shutdown.changed() => {
                        if changed.is_err() || *reader_shutdown.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = rx_half.recv_message_with_raw(io_timeout) => res,
                };

                match msg_res {
                    Ok((NetMessage::Time(tm), _)) => {
                        // Peer-initiated ping (`org == 0 && xmt != 0`): reply immediately so
                        // Spring's `Clock offset` stays sub-10ms. Pongs (`org != 0`) answer our
                        // own periodic keepalive pings and must NOT be bounced back.
                        if tm.xmt != 0
                            && tm.org == 0
                            && matches!(
                                ctrl_tx_reader.try_send(ShadowOutbound::TimeReply(tm)),
                                Err(mpsc::error::TrySendError::Closed(_))
                            )
                        {
                            let _ = inbound_tx.try_send(ShadowInbound::Transient(P2pError::Closed));
                            break;
                        }
                    }
                    Ok((NetMessage::Handshake(hs), _)) => {
                        if hs.chain_id != chain_id {
                            let _ = inbound_tx
                                .send(ShadowInbound::Fatal(anyhow!(
                                    "peer {peer_addr} re-handshake chain_id mismatch: expected {chain_id}, got {}",
                                    hs.chain_id
                                )))
                                .await;
                            break;
                        }
                        // Spring sends a `handshake_message` as its 10s heartbeat probe when we
                        // send no blocks; reply promptly with our current head/LIB/time so
                        // Spring never disconnects us with `heartbeat timed out`.
                        let cur = *head_rx.borrow();
                        if matches!(
                            ctrl_tx_reader.try_send(ShadowOutbound::SendHandshake(cur)),
                            Err(mpsc::error::TrySendError::Closed(_))
                        ) {
                            let _ = inbound_tx.try_send(ShadowInbound::Transient(P2pError::Closed));
                            break;
                        }
                        let _ = inbound_tx.try_send(ShadowInbound::Handshake {
                            peer_head: hs.fork_db_head_num,
                        });
                    }
                    Ok((NetMessage::SignedBlock(sb), _)) => {
                        if let Err(mpsc::error::TrySendError::Closed(_)) =
                            inbound_tx.try_send(ShadowInbound::SignedBlock(sb))
                        {
                            break;
                        }
                    }
                    Ok((NetMessage::GoAway(ga), _)) => {
                        let _ = inbound_tx.send(ShadowInbound::GoAway(ga)).await;
                        break;
                    }
                    Ok((NetMessage::ChainSize(cs), _)) => {
                        let _ = inbound_tx.try_send(ShadowInbound::ChainSize {
                            lib_num: cs.last_irreversible_block_num,
                        });
                    }
                    Ok((_, _)) => {}
                    Err(P2pError::GoAway { reason, detail }) => {
                        let _ = inbound_tx
                            .send(ShadowInbound::Fatal(anyhow!(
                                "peer {peer_addr} sent go_away: {reason:?} ({detail})"
                            )))
                            .await;
                        break;
                    }
                    Err(e @ (P2pError::Closed | P2pError::Io(_) | P2pError::Timeout(_))) => {
                        let _ = inbound_tx.send(ShadowInbound::Transient(e)).await;
                        break;
                    }
                    Err(e) => {
                        let _ = inbound_tx
                            .send(ShadowInbound::Fatal(anyhow::Error::from(e)))
                            .await;
                        break;
                    }
                }
            }
        });

        Self {
            head_tx,
            ctrl_tx,
            inbound_rx,
            writer_dead_rx,
            shutdown_tx,
            reader_task,
            writer_task,
        }
    }

    fn update_head(&self, head: LocalHeadState) {
        self.head_tx.send_replace(head);
    }

    async fn request_sync_blocks(&self, start: u32, end: u32) -> std::result::Result<(), P2pError> {
        self.ctrl_tx
            .send(ShadowOutbound::SyncRequest { start, end })
            .await
            .map_err(|_| P2pError::Closed)
    }

    async fn send_handshake(&self, head: LocalHeadState) -> std::result::Result<(), P2pError> {
        self.head_tx.send_replace(head);
        self.ctrl_tx
            .send(ShadowOutbound::SendHandshake(head))
            .await
            .map_err(|_| P2pError::Closed)
    }

    fn stop(&self) {
        let _ = self.shutdown_tx.send(true);
        self.reader_task.abort();
        self.writer_task.abort();
    }
}

impl Drop for ShadowP2pTransport {
    fn drop(&mut self) {
        self.stop();
    }
}

enum P2pShadowErr {
    Transient(P2pError),
    Fatal(anyhow::Error),
}

#[allow(clippy::too_many_arguments)]
async fn shadow_from_p2p<B: FinalizedBackend + Send>(
    cfg: &ShadowConfig,
    ctrl: &mut SavannaChainController<B>,
    snapshot_block_num: u32,
    rpc_client: &Client,
    max_rpc_bytes: usize,
    tuning: &ShadowRuntimeTuning,
    shutdown_rx: &mut watch::Receiver<bool>,
    metrics: &mut ShadowMetrics,
) -> Result<ShadowStopReason> {
    let mut consecutive_disconnects = 0usize;
    while !should_stop(cfg, ctrl.head().block_num, metrics.blocks_applied) {
        if *shutdown_rx.borrow() {
            return Ok(ShadowStopReason::Interrupted);
        }
        let blocks_before = metrics.blocks_applied;
        match shadow_p2p_session(
            cfg,
            ctrl,
            snapshot_block_num,
            rpc_client,
            max_rpc_bytes,
            tuning,
            shutdown_rx,
            metrics,
        )
        .await
        {
            Ok(reason) => return Ok(reason),
            Err(P2pShadowErr::Transient(err)) => {
                if *shutdown_rx.borrow() {
                    return Ok(ShadowStopReason::Interrupted);
                }
                if metrics.blocks_applied > blocks_before {
                    consecutive_disconnects = 0;
                }
                consecutive_disconnects += 1;
                if consecutive_disconnects > MAX_P2P_RECONNECTS {
                    return Err(err).with_context(|| {
                        format!(
                            "P2P shadow disconnected from {} after {} blocks (head={}) and {MAX_P2P_RECONNECTS} retries",
                            cfg.p2p_peer,
                            metrics.blocks_applied,
                            ctrl.head().block_num
                        )
                    });
                }
                eprintln!(
                    "antelope-node shadow: P2P peer {} disconnected ({err}) at head=#{}, reconnecting ({consecutive_disconnects}/{MAX_P2P_RECONNECTS})...",
                    cfg.p2p_peer,
                    ctrl.head().block_num,
                );
                let backoff = Duration::from_millis(250 * consecutive_disconnects as u64);
                tokio::select! {
                    _ = tokio::time::sleep(backoff) => {}
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            return Ok(ShadowStopReason::Interrupted);
                        }
                    }
                }
            }
            Err(P2pShadowErr::Fatal(err)) => return Err(err),
        }
    }
    Ok(ShadowStopReason::Completed)
}

#[allow(clippy::too_many_arguments)]
async fn apply_and_maybe_check<B: FinalizedBackend + Send>(
    cfg: &ShadowConfig,
    ctrl: &mut SavannaChainController<B>,
    snapshot_block_num: u32,
    raw_block: &[u8],
    tx_mroot: Checksum256,
    header_action_mroot: Checksum256,
    rpc_client: &Client,
    max_rpc_bytes: usize,
    tuning: &ShadowRuntimeTuning,
    shutdown_rx: &watch::Receiver<bool>,
    transport: &ShadowP2pTransport,
    metrics: &mut ShadowMetrics,
) -> std::result::Result<(), P2pShadowErr> {
    let detailed = ctrl
        .apply_block_with_sink(raw_block, None)
        .with_context(|| {
            format!(
                "consensus validation failed during live shadow after head #{}",
                ctrl.head().block_num
            )
        })
        .map_err(P2pShadowErr::Fatal)?;

    detailed
        .rule_flags
        .verify_matches_feature_set(ctrl.features())
        .map_err(|reason| {
            P2pShadowErr::Fatal(anyhow!(
                "per-block RuleFlags diverged from FeatureSet during live shadow at block #{}: {reason}",
                detailed.outcome.block_num
            ))
        })?;
    // Independent per-block shadow check: recompute `RuleFlags` directly from the committed
    // state's activated protocol-feature digests (`protocol_state_object` when populated, else
    // `ctrl.features().activated_digest_set()` for implicit v8 snapshots) and compare with the
    // exact `RuleFlags` the block ran with.
    let state_digests: Vec<Checksum256> = ctrl
        .state()
        .get_protocol_state()
        .map_err(|e| {
            P2pShadowErr::Fatal(anyhow!(
                "failed reading protocol_state_object for RuleFlags shadow check at block #{}: {e}",
                detailed.outcome.block_num
            ))
        })?
        .map(|ps| {
            ps.activated_protocol_features
                .into_iter()
                .map(|f| Checksum256::from_bytes(f.feature_digest))
                .collect()
        })
        .unwrap_or_default();
    let recomputed = if !state_digests.is_empty() {
        RuleFlags::compute_from_digests(ctrl.features().registry(), &state_digests, &[])
    } else {
        if metrics.blocks_applied == 0 {
            eprintln!(
                "antelope-node shadow: RuleFlags at block #{} not independently checked \
                 (protocol_state_object has no activated feature rows; comparing against controller digest set)",
                detailed.outcome.block_num
            );
        }
        tracing::debug!(
            block_num = detailed.outcome.block_num,
            "RuleFlags not independently checked (protocol_state_object has no activated feature rows; comparing against controller digest set)"
        );
        RuleFlags::compute_from_digests(
            ctrl.features().registry(),
            ctrl.features().activated_digest_set(),
            &[],
        )
    }
    .map_err(|e| {
        P2pShadowErr::Fatal(anyhow!(
            "failed recomputing RuleFlags from state digests during live shadow at block #{}: {e}",
            detailed.outcome.block_num
        ))
    })?;
    if detailed.rule_flags != recomputed {
        return Err(P2pShadowErr::Fatal(anyhow!(
            "per-block RuleFlags diverged from state-digest recomputation during live shadow at block #{}: ran={:?} != recomputed={:?}",
            detailed.outcome.block_num,
            detailed.rule_flags,
            recomputed
        )));
    }

    // Publish updated head/LIB to the P2P transport immediately so any incoming
    // heartbeat `handshake_message` carries our latest head even during HTTP checks.
    transport.update_head(current_head_state(ctrl));

    metrics.blocks_applied += 1;
    metrics.txs_applied += u64::from(detailed.outcome.transactions_applied);
    metrics.actions_executed += u64::from(detailed.outcome.actions_executed);
    if detailed.qc_verified {
        metrics.qcs_verified += 1;
    }

    let bnum = detailed.outcome.block_num;
    let bid = detailed.outcome.block_id;
    metrics.last_block_roots = Some((bnum, bid, tx_mroot, header_action_mroot));

    let interval = cfg.check_every_n_blocks.max(1);
    if metrics.blocks_applied.is_multiple_of(interval) {
        run_checkpoint_checks(
            cfg,
            ctrl,
            rpc_client,
            max_rpc_bytes,
            bnum,
            bid,
            tx_mroot,
            header_action_mroot,
            tuning,
            shutdown_rx,
            metrics,
        )
        .await
        .map_err(P2pShadowErr::Fatal)?;
        metrics.maybe_flush_periodic_report(
            cfg,
            ctrl,
            snapshot_block_num,
            tuning.report_flush_interval,
        );
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn shadow_p2p_session<B: FinalizedBackend + Send>(
    cfg: &ShadowConfig,
    ctrl: &mut SavannaChainController<B>,
    snapshot_block_num: u32,
    rpc_client: &Client,
    max_rpc_bytes: usize,
    tuning: &ShadowRuntimeTuning,
    shutdown_rx: &mut watch::Receiver<bool>,
    metrics: &mut ShadowMetrics,
) -> std::result::Result<ShadowStopReason, P2pShadowErr> {
    let is_reconnect = metrics.blocks_applied > 0;
    let map_connect_err = |e: P2pError, ctx: String| match e {
        e @ (P2pError::Closed | P2pError::Io(_) | P2pError::Timeout(_)) if is_reconnect => {
            P2pShadowErr::Transient(e)
        }
        other => P2pShadowErr::Fatal(anyhow::Error::from(other).context(ctx)),
    };

    let mut client = P2pClient::connect(
        &cfg.p2p_peer,
        cfg.chain_id,
        cfg.timeout,
        cfg.max_frame_bytes,
    )
    .await
    .map_err(|e| map_connect_err(e, format!("failed connecting P2P peer {}", cfg.p2p_peer)))?;

    let initial_head = current_head_state(ctrl);
    let peer_hs = client
        .handshake(
            cfg.chain_id,
            initial_head.lib_num,
            initial_head.lib_id,
            initial_head.head_num,
            initial_head.head_id,
            cfg.timeout,
        )
        .await
        .map_err(|e| map_connect_err(e, format!("P2P handshake failed with {}", cfg.p2p_peer)))?;

    let mut peer_head = peer_hs.fork_db_head_num;
    println!(
        "antelope-node shadow: P2P handshake OK peer={} agent='{}' peer_head={} peer_lib={}",
        cfg.p2p_peer, peer_hs.agent, peer_head, peer_hs.fork_db_root_num,
    );

    let effective_keepalive = tuning
        .keepalive_interval
        .min((cfg.timeout / 2).max(Duration::from_millis(50)));
    let mut transport = ShadowP2pTransport::spawn(
        client,
        cfg.chain_id,
        cfg.p2p_peer.clone(),
        initial_head,
        cfg.timeout,
        effective_keepalive,
    );

    let batch_size = cfg.sync_batch_size.clamp(1, DEFAULT_SYNC_BATCH_SIZE * 4);
    let mut pending: BTreeMap<u32, (Vec<u8>, Checksum256, Checksum256)> = BTreeMap::new();
    let mut inflight_end: u32 = 0;

    let compute_batch =
        |head_num: u32, current_peer_head: u32, applied: u64| -> Option<(u32, u32)> {
            let mut count = batch_size;
            if let Some(max) = cfg.max_blocks {
                let rem = max.saturating_sub(applied);
                if rem == 0 {
                    return None;
                }
                count = count.min(u32::try_from(rem).unwrap_or(u32::MAX));
            }
            let start = head_num.saturating_add(1);
            let mut end = start.saturating_add(count.saturating_sub(1));
            if let Some(target_end) = cfg.end_block {
                if start > target_end {
                    return None;
                }
                end = end.min(target_end);
            }
            if start > current_peer_head {
                return None;
            }
            end = end.min(current_peer_head);
            Some((start, end))
        };

    if let Some((start, end)) =
        compute_batch(ctrl.head().block_num, peer_head, metrics.blocks_applied)
    {
        transport
            .request_sync_blocks(start, end)
            .await
            .map_err(P2pShadowErr::Transient)?;
        inflight_end = end;
    }

    while !should_stop(cfg, ctrl.head().block_num, metrics.blocks_applied) {
        if *shutdown_rx.borrow() {
            return Ok(ShadowStopReason::Interrupted);
        }

        let evt = tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_ok() && *shutdown_rx.borrow() {
                    return Ok(ShadowStopReason::Interrupted);
                }
                continue;
            }
            writer_err = &mut transport.writer_dead_rx => {
                return Err(P2pShadowErr::Transient(
                    writer_err.unwrap_or(P2pError::Closed)
                ));
            }
            maybe_evt = transport.inbound_rx.recv() => match maybe_evt {
                Some(evt) => evt,
                None => return Err(P2pShadowErr::Transient(P2pError::Closed)),
            },
        };

        match evt {
            ShadowInbound::SignedBlock(sb) => {
                let bnum = sb.block_num();
                if bnum > peer_head {
                    peer_head = bnum;
                }
                let expected_next = ctrl.head().block_num.saturating_add(1);
                if bnum < expected_next {
                    continue;
                }
                let tx_mroot = sb.header.header.transaction_mroot;
                let act_mroot = sb.header.header.action_mroot;
                let raw = sb
                    .to_fc_bytes()
                    .with_context(|| format!("failed encoding P2P block #{bnum} to fc::raw"))
                    .map_err(P2pShadowErr::Fatal)?;

                if bnum == expected_next {
                    apply_and_maybe_check(
                        cfg,
                        ctrl,
                        snapshot_block_num,
                        &raw,
                        tx_mroot,
                        act_mroot,
                        rpc_client,
                        max_rpc_bytes,
                        tuning,
                        shutdown_rx,
                        &transport,
                        metrics,
                    )
                    .await?;
                    while !should_stop(cfg, ctrl.head().block_num, metrics.blocks_applied) {
                        if *shutdown_rx.borrow() {
                            return Ok(ShadowStopReason::Interrupted);
                        }
                        let next = ctrl.head().block_num.saturating_add(1);
                        let Some((buf_raw, buf_tx, buf_act)) = pending.remove(&next) else {
                            break;
                        };
                        apply_and_maybe_check(
                            cfg,
                            ctrl,
                            snapshot_block_num,
                            &buf_raw,
                            buf_tx,
                            buf_act,
                            rpc_client,
                            max_rpc_bytes,
                            tuning,
                            shutdown_rx,
                            &transport,
                            metrics,
                        )
                        .await?;
                    }
                } else if bnum <= inflight_end.max(expected_next.saturating_add(batch_size))
                    && pending.len() < MAX_P2P_PENDING_BLOCKS
                {
                    pending.entry(bnum).or_insert((raw, tx_mroot, act_mroot));
                }

                if !should_stop(cfg, ctrl.head().block_num, metrics.blocks_applied)
                    && ctrl.head().block_num >= inflight_end
                {
                    if let Some((start, end)) =
                        compute_batch(ctrl.head().block_num, peer_head, metrics.blocks_applied)
                    {
                        transport
                            .request_sync_blocks(start, end)
                            .await
                            .map_err(P2pShadowErr::Transient)?;
                        inflight_end = end;
                    } else if inflight_end > 0 {
                        // Caught up to peer_head: advertise updated head so Spring `net_plugin`
                        // transitions this connection from `peer_sync` into live broadcast mode.
                        transport
                            .send_handshake(current_head_state(ctrl))
                            .await
                            .map_err(P2pShadowErr::Transient)?;
                        inflight_end = 0;
                    }
                }
            }
            ShadowInbound::Handshake { peer_head: hs_head } => {
                if hs_head > peer_head {
                    peer_head = hs_head;
                }
                if !should_stop(cfg, ctrl.head().block_num, metrics.blocks_applied)
                    && ctrl.head().block_num >= inflight_end
                    && let Some((start, end)) =
                        compute_batch(ctrl.head().block_num, peer_head, metrics.blocks_applied)
                {
                    transport
                        .request_sync_blocks(start, end)
                        .await
                        .map_err(P2pShadowErr::Transient)?;
                    inflight_end = end;
                }
            }
            ShadowInbound::ChainSize { lib_num } => {
                if lib_num > peer_head {
                    peer_head = lib_num;
                }
            }
            ShadowInbound::GoAway(ga) => {
                return Err(P2pShadowErr::Fatal(anyhow!(
                    "peer {} sent go_away: {:?} ({})",
                    cfg.p2p_peer,
                    ga.reason,
                    ga.reason.as_str()
                )));
            }
            ShadowInbound::Transient(e) => return Err(P2pShadowErr::Transient(e)),
            ShadowInbound::Fatal(e) => return Err(P2pShadowErr::Fatal(e)),
        }
    }

    Ok(ShadowStopReason::Completed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_mock_rpc(body: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });
        format!("http://{addr}")
    }

    #[test]
    fn parse_scope_handles_decimal_symbol_and_name() {
        assert_eq!(parse_scope_u64("").unwrap(), 0);
        assert_eq!(parse_scope_u64("12345").unwrap(), 12345);
        assert_eq!(
            parse_scope_u64("TLOS").unwrap(),
            symbol_code_to_u64("TLOS").unwrap()
        );
        assert_eq!(
            parse_scope_u64("eosio.token").unwrap(),
            Name::from_str("eosio.token").unwrap().as_u64()
        );
    }

    #[tokio::test]
    async fn cross_check_block_detects_exact_match_and_divergence() {
        let id = Checksum256::from_bytes([0x11; 32]);
        let tx = Checksum256::from_bytes([0x22; 32]);
        let act = Checksum256::from_bytes([0x33; 32]);
        let ok_body: &'static str = Box::leak(
            json!({
                "id": id.to_string(),
                "transaction_mroot": tx.to_string(),
                "action_mroot": act.to_string()
            })
            .to_string()
            .into_boxed_str(),
        );
        let client = Client::new();

        let url1 = spawn_mock_rpc(ok_body).await;
        let res_ok = cross_check_block_against_rpc(&client, &url1, 100, id, tx, act, 1024 * 1024)
            .await
            .unwrap();
        assert!(res_ok.is_none());

        let url2 = spawn_mock_rpc(ok_body).await;
        let bad_act = Checksum256::from_bytes([0x99; 32]);
        let res_diff =
            cross_check_block_against_rpc(&client, &url2, 100, id, tx, bad_act, 1024 * 1024)
                .await
                .unwrap();
        assert!(res_diff.is_some());
        assert_eq!(res_diff.unwrap().check_kind, "get_block");
    }

    #[tokio::test]
    async fn cross_check_currency_balance_and_table_rows_detect_divergence() {
        let client = Client::new();

        let bal_url = spawn_mock_rpc(r#"["100.0000 TLOS","5.0000 EOS"]"#).await;
        let ok = cross_check_currency_balance_against_rpc(
            &client,
            &bal_url,
            50,
            "eosio.token",
            "alice",
            None,
            &["5.0000 EOS".to_owned(), "100.0000 TLOS".to_owned()],
            1024 * 1024,
        )
        .await
        .unwrap();
        assert!(ok.is_none());

        let bal_url2 = spawn_mock_rpc(r#"["99.0000 TLOS"]"#).await;
        let diff = cross_check_currency_balance_against_rpc(
            &client,
            &bal_url2,
            50,
            "eosio.token",
            "alice",
            Some("TLOS"),
            &["100.0000 TLOS".to_owned()],
            1024 * 1024,
        )
        .await
        .unwrap();
        assert!(diff.is_some());

        let tbl_url =
            spawn_mock_rpc(r#"{"rows":["aabb","ccdd"],"more":false,"next_key":""}"#).await;
        let check = ShadowTableCheck {
            code: "eosio.token".to_owned(),
            scope: "TLOS".to_owned(),
            table: "stat".to_owned(),
            limit: 10,
        };
        let tbl_ok = cross_check_table_rows_against_rpc(
            &client,
            &tbl_url,
            50,
            &check,
            &["AABB".to_owned(), "ccdd".to_owned()],
            1024 * 1024,
        )
        .await
        .unwrap();
        assert!(tbl_ok.is_none());

        let tbl_url2 = spawn_mock_rpc(r#"{"rows":["aabb"],"more":false,"next_key":""}"#).await;
        let tbl_diff = cross_check_table_rows_against_rpc(
            &client,
            &tbl_url2,
            50,
            &check,
            &["ffff".to_owned()],
            1024 * 1024,
        )
        .await
        .unwrap();
        assert!(tbl_diff.is_some());
    }

    async fn read_p2p_frame(stream: &mut tokio::net::TcpStream, timeout: Duration) -> NetMessage {
        let mut hdr = [0u8; 4];
        tokio::time::timeout(timeout, stream.read_exact(&mut hdr))
            .await
            .expect("read frame header timeout")
            .expect("read frame header");
        let len = u32::from_le_bytes(hdr) as usize;
        let mut payload = vec![0u8; len];
        tokio::time::timeout(timeout, stream.read_exact(&mut payload))
            .await
            .expect("read frame payload timeout")
            .expect("read frame payload");
        NetMessage::decode_payload(&payload).expect("decode NetMessage")
    }

    async fn write_p2p_frame(stream: &mut tokio::net::TcpStream, msg: &NetMessage) {
        let payload = msg.encode_payload().expect("encode NetMessage");
        let len = u32::try_from(payload.len()).unwrap().to_le_bytes();
        stream.write_all(&len).await.unwrap();
        stream.write_all(&payload).await.unwrap();
        stream.flush().await.unwrap();
    }

    #[tokio::test]
    async fn p2p_transport_replies_to_rehandshake_and_emits_periodic_time_pings() {
        use crate::p2p::HandshakeMessage;

        let chain_id = Checksum256::from_bytes([0x42; 32]);
        let peer_node_id = Checksum256::from_bytes([0x77; 32]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let initial_head = LocalHeadState {
            lib_num: 100,
            lib_id: Checksum256::from_bytes([0x10; 32]),
            head_num: 105,
            head_id: Checksum256::from_bytes([0x15; 32]),
        };

        let client_fut = async move {
            let mut client = P2pClient::connect(
                &addr.to_string(),
                chain_id,
                Duration::from_secs(2),
                crate::p2p::DEFAULT_MAX_FRAME_BYTES,
            )
            .await
            .unwrap();
            let _peer_hs = client
                .handshake(
                    chain_id,
                    initial_head.lib_num,
                    initial_head.lib_id,
                    initial_head.head_num,
                    initial_head.head_id,
                    Duration::from_secs(2),
                )
                .await
                .unwrap();
            ShadowP2pTransport::spawn(
                client,
                chain_id,
                addr.to_string(),
                initial_head,
                Duration::from_secs(2),
                Duration::from_millis(80),
            )
        };

        let server_fut = async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = sock.set_nodelay(true);
            let first = read_p2p_frame(&mut sock, Duration::from_secs(2)).await;
            assert!(matches!(first, NetMessage::Handshake(_)));
            let peer_hs = HandshakeMessage::new_full_node(
                chain_id,
                peer_node_id,
                100,
                Checksum256::from_bytes([0x10; 32]),
                105,
                Checksum256::from_bytes([0x15; 32]),
                1,
            );
            write_p2p_frame(&mut sock, &NetMessage::Handshake(Box::new(peer_hs))).await;
            sock
        };

        let (mut transport, mut server_sock) = tokio::join!(client_fut, server_fut);

        // 1. Periodic time_message keepalive ping must arrive proactively without any peer traffic.
        let ping_msg = read_p2p_frame(&mut server_sock, Duration::from_secs(2)).await;
        let ping_xmt = match ping_msg {
            NetMessage::Time(tm) => {
                assert_eq!(tm.org, 0, "keepalive ping must have org=0");
                assert!(tm.xmt > 0, "keepalive ping must carry positive xmt");
                tm.xmt
            }
            other => panic!("expected periodic NetMessage::Time ping, got {other:?}"),
        };

        // 2. Peer replies with a pong (`org = ping_xmt`): transport must NOT echo a pong back.
        write_p2p_frame(
            &mut server_sock,
            &NetMessage::Time(TimeMessage {
                org: ping_xmt,
                rec: ping_xmt + 100,
                xmt: ping_xmt + 200,
                dst: 0,
            }),
        )
        .await;

        // 3. Advance local head and simulate Spring's 10s idle `handshake_message` probe.
        let updated_head = LocalHeadState {
            lib_num: 108,
            lib_id: Checksum256::from_bytes([0x28; 32]),
            head_num: 112,
            head_id: Checksum256::from_bytes([0x32; 32]),
        };
        transport.update_head(updated_head);

        let idle_probe = HandshakeMessage::new_full_node(
            chain_id,
            peer_node_id,
            110,
            Checksum256::from_bytes([0x2A; 32]),
            120,
            Checksum256::from_bytes([0x3A; 32]),
            2,
        );
        write_p2p_frame(
            &mut server_sock,
            &NetMessage::Handshake(Box::new(idle_probe)),
        )
        .await;

        // Read frames until we see the handshake reply (a keepalive ping might interleave).
        let mut got_rehandshake = None;
        for _ in 0..4 {
            match read_p2p_frame(&mut server_sock, Duration::from_secs(2)).await {
                NetMessage::Handshake(reply) => {
                    got_rehandshake = Some(*reply);
                    break;
                }
                NetMessage::Time(tm) => {
                    assert_eq!(
                        tm.org, 0,
                        "transport must never bounce back a pong (org != 0)"
                    );
                }
                other => panic!("unexpected frame from transport: {other:?}"),
            }
        }
        let reply = got_rehandshake.expect("transport must reply promptly to incoming handshake");
        assert_eq!(reply.chain_id, chain_id);
        assert!(reply.generation >= 2, "re-handshake must bump generation");
        assert_eq!(reply.fork_db_root_num, updated_head.lib_num);
        assert_eq!(reply.fork_db_root_id, updated_head.lib_id);
        assert_eq!(reply.fork_db_head_num, updated_head.head_num);
        assert_eq!(reply.fork_db_head_id, updated_head.head_id);
        assert!(reply.time > 0);

        // Main loop must also receive the peer's updated head notification.
        let evt = tokio::time::timeout(Duration::from_secs(2), transport.inbound_rx.recv())
            .await
            .expect("inbound handshake event timeout")
            .expect("inbound channel open");
        assert!(matches!(evt, ShadowInbound::Handshake { peer_head: 120 }));
    }

    #[tokio::test]
    async fn p2p_time_and_handshake_replies_stay_fast_during_slow_http_probe() {
        use crate::p2p::HandshakeMessage;

        let chain_id = Checksum256::from_bytes([0x55; 32]);
        let peer_node_id = Checksum256::from_bytes([0x66; 32]);
        let p2p_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p2p_addr = p2p_listener.local_addr().unwrap();

        // Spawn an HTTP server that sleeps 450ms before answering `get_block`.
        let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_addr = http_listener.local_addr().unwrap();
        let id = Checksum256::from_bytes([0x11; 32]);
        let tx = Checksum256::from_bytes([0x22; 32]);
        let act = Checksum256::from_bytes([0x33; 32]);
        let body = json!({
            "id": id.to_string(),
            "transaction_mroot": tx.to_string(),
            "action_mroot": act.to_string()
        })
        .to_string();
        let (http_started_tx, http_started_rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = http_listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let _ = http_started_tx.send(());
                tokio::time::sleep(Duration::from_millis(450)).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });

        let initial_head = LocalHeadState {
            lib_num: 10,
            lib_id: Checksum256::from_bytes([0x01; 32]),
            head_num: 12,
            head_id: Checksum256::from_bytes([0x02; 32]),
        };

        let server_task = tokio::spawn(async move {
            let (mut sock, _) = p2p_listener.accept().await.unwrap();
            let _ = sock.set_nodelay(true);
            let _ = read_p2p_frame(&mut sock, Duration::from_secs(2)).await;
            let hs = HandshakeMessage::new_full_node(
                chain_id,
                peer_node_id,
                10,
                Checksum256::from_bytes([0x01; 32]),
                12,
                Checksum256::from_bytes([0x02; 32]),
                1,
            );
            write_p2p_frame(&mut sock, &NetMessage::Handshake(Box::new(hs))).await;

            // Wait until the slow HTTP call is definitely in-flight before sending P2P probes.
            http_started_rx.await.unwrap();

            let t0 = Instant::now();
            let ping_xmt = 1_700_000_000_000_000_000_i64;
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
            let time_reply = read_p2p_frame(&mut sock, Duration::from_secs(2)).await;
            let time_rtt = t0.elapsed();
            match time_reply {
                NetMessage::Time(tm) => {
                    assert_eq!(tm.org, ping_xmt);
                    assert!(tm.rec > 0 && tm.xmt > 0);
                }
                other => panic!("expected NetMessage::Time reply, got {other:?}"),
            }

            let t1 = Instant::now();
            let rehs = HandshakeMessage::new_full_node(
                chain_id,
                peer_node_id,
                10,
                Checksum256::from_bytes([0x01; 32]),
                13,
                Checksum256::from_bytes([0x03; 32]),
                2,
            );
            write_p2p_frame(&mut sock, &NetMessage::Handshake(Box::new(rehs))).await;
            let hs_reply = read_p2p_frame(&mut sock, Duration::from_secs(2)).await;
            let hs_rtt = t1.elapsed();
            assert!(matches!(hs_reply, NetMessage::Handshake(_)));
            (time_rtt, hs_rtt)
        });

        let mut client = P2pClient::connect(
            &p2p_addr.to_string(),
            chain_id,
            Duration::from_secs(2),
            crate::p2p::DEFAULT_MAX_FRAME_BYTES,
        )
        .await
        .unwrap();
        let _ = client
            .handshake(
                chain_id,
                initial_head.lib_num,
                initial_head.lib_id,
                initial_head.head_num,
                initial_head.head_id,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        let _transport = ShadowP2pTransport::spawn(
            client,
            chain_id,
            p2p_addr.to_string(),
            initial_head,
            Duration::from_secs(2),
            Duration::from_secs(5),
        );

        let http_client = Client::new();
        let check_res = cross_check_block_against_rpc(
            &http_client,
            &format!("http://{http_addr}"),
            12,
            id,
            tx,
            act,
            1024 * 1024,
        )
        .await
        .unwrap();
        assert!(check_res.is_none());

        let (time_rtt, hs_rtt) = server_task.await.unwrap();
        assert!(
            time_rtt < Duration::from_millis(150),
            "time_message reply must NOT wait for 450ms HTTP probe (got {time_rtt:?})"
        );
        assert!(
            hs_rtt < Duration::from_millis(150),
            "handshake_message reply must NOT wait for 450ms HTTP probe (got {hs_rtt:?})"
        );
    }

    #[tokio::test]
    async fn rpc_retry_recovers_from_transient_503_and_dropped_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let id = Checksum256::from_bytes([0xAA; 32]);
        let tx = Checksum256::from_bytes([0xBB; 32]);
        let act = Checksum256::from_bytes([0xCC; 32]);
        let ok_body = json!({
            "id": id.to_string(),
            "transaction_mroot": tx.to_string(),
            "action_mroot": act.to_string()
        })
        .to_string();

        let attempts = std::sync::Arc::new(AtomicU64::new(0));
        let attempts_srv = std::sync::Arc::clone(&attempts);
        tokio::spawn(async move {
            for attempt in 0..3 {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                attempts_srv.fetch_add(1, Ordering::SeqCst);
                match attempt {
                    0 => {
                        let resp = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy";
                        let _ = s.write_all(resp.as_bytes()).await;
                    }
                    1 => {
                        // Drop socket mid-response to simulate read timeout / reset.
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{\"id\":")
                            .await;
                        drop(s);
                    }
                    _ => {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            ok_body.len(),
                            ok_body
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    }
                }
            }
        });

        let client = Client::new();
        let policy = RpcRetryPolicy {
            backoffs: vec![
                Duration::from_millis(10),
                Duration::from_millis(20),
                Duration::from_millis(40),
            ],
        };
        let res = cross_check_block_against_rpc_with_retry(
            &client,
            &format!("http://{addr}"),
            123,
            id,
            tx,
            act,
            1024 * 1024,
            &policy,
        )
        .await
        .expect("should recover on 3rd attempt after 503 + truncated body");
        assert!(res.is_none());
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn rpc_retry_does_not_retry_permanent_400_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let attempts = std::sync::Arc::new(AtomicU64::new(0));
        let attempts_srv = std::sync::Arc::clone(&attempts);
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                attempts_srv.fetch_add(1, Ordering::SeqCst);
                let resp =
                    "HTTP/1.1 400 Bad Request\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad";
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });

        let client = Client::new();
        let policy = RpcRetryPolicy {
            backoffs: vec![Duration::from_millis(10), Duration::from_millis(20)],
        };
        let err = post_json_with_retry(
            &client,
            &format!("http://{addr}/v1/chain/get_account"),
            &json!({ "account_name": "eosio" }),
            1024 * 1024,
            &policy,
        )
        .await
        .expect_err("HTTP 400 must fail immediately");
        assert!(err.to_string().contains("400"));
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn probe_error_accounting_records_skips_resets_and_enforces_threshold() {
        let mut m = ShadowMetrics::new(100);
        let e = anyhow!("HTTP read timed out");
        m.record_probe_error(100, "get_account", "eosio".to_owned(), &e, true, 3)
            .unwrap();
        m.record_probe_error(100, "get_info", "get_info".to_owned(), &e, false, 3)
            .unwrap();
        assert_eq!(m.probe_errors, 2);
        assert_eq!(m.skipped_checks, 1);
        assert_eq!(m.consecutive_probe_errors, 2);
        assert_eq!(m.probe_error_samples.len(), 2);

        // A single success resets the consecutive streak while preserving cumulative totals.
        m.record_probe_ok();
        assert_eq!(m.consecutive_probe_errors, 0);
        assert_eq!(m.probe_errors, 2);

        // Hitting max_consecutive (3) returns Err.
        m.record_probe_error(101, "get_block", "block#101".to_owned(), &e, true, 3)
            .unwrap();
        m.record_probe_error(102, "get_block", "block#102".to_owned(), &e, true, 3)
            .unwrap();
        let fatal = m
            .record_probe_error(103, "get_block", "block#103".to_owned(), &e, true, 3)
            .expect_err("3rd consecutive probe error must trigger threshold error");
        assert!(fatal.to_string().contains("threshold exceeded"));
        assert_eq!(m.probe_errors, 5);
        assert_eq!(m.skipped_checks, 4);
    }

    #[test]
    fn onblock_volatile_fields_skip_only_when_ref_head_differs() {
        let local_prod = vec![json!({
            "owner": "bp.alcor",
            "total_votes": "1000.0",
            "is_active": 1,
            "unpaid_blocks": 42
        })];
        let ref_prod_volatile_only = vec![json!({
            "owner": "bp.alcor",
            "total_votes": "1000.0",
            "is_active": 1,
            "unpaid_blocks": 49
        })];
        let ref_prod_real_diff = vec![json!({
            "owner": "bp.alcor",
            "total_votes": "9999.0",
            "is_active": 1,
            "unpaid_blocks": 49
        })];

        // Moving head + volatile-only diff -> skip (moving_head_skips).
        assert!(table_rows_diff_is_only_onblock_volatile(
            "eosio",
            "producers",
            100,
            107,
            &local_prod,
            &ref_prod_volatile_only,
        ));
        // Exact same head -> NEVER mask even volatile fields!
        assert!(!table_rows_diff_is_only_onblock_volatile(
            "eosio",
            "producers",
            100,
            100,
            &local_prod,
            &ref_prod_volatile_only,
        ));
        // Moving head + non-volatile field differs -> NEVER mask real divergence!
        assert!(!table_rows_diff_is_only_onblock_volatile(
            "eosio",
            "producers",
            100,
            107,
            &local_prod,
            &ref_prod_real_diff,
        ));
        // Unrelated table -> NEVER mask!
        assert!(!table_rows_diff_is_only_onblock_volatile(
            "eosio.token",
            "stat",
            100,
            107,
            &local_prod,
            &ref_prod_volatile_only,
        ));

        let local_global = vec![json!({
            "max_ram_size": "68719476736",
            "total_unpaid_blocks": 1000,
            "last_producer_schedule_update": "2026-12-10T11:38:54.200"
        })];
        let ref_global_volatile = vec![json!({
            "max_ram_size": "68719476736",
            "total_unpaid_blocks": 1005,
            "last_producer_schedule_update": "2026-12-10T11:38:55.200"
        })];
        let ref_global_real_diff = vec![json!({
            "max_ram_size": "12345",
            "total_unpaid_blocks": 1005,
            "last_producer_schedule_update": "2026-12-10T11:38:55.200"
        })];

        assert!(table_rows_diff_is_only_onblock_volatile(
            "eosio",
            "global",
            200,
            205,
            &local_global,
            &ref_global_volatile,
        ));
        assert!(!table_rows_diff_is_only_onblock_volatile(
            "eosio",
            "global",
            200,
            200,
            &local_global,
            &ref_global_volatile,
        ));
        assert!(!table_rows_diff_is_only_onblock_volatile(
            "eosio",
            "global",
            200,
            205,
            &local_global,
            &ref_global_real_diff,
        ));
    }

    #[tokio::test]
    async fn cross_check_table_rows_with_moving_head_decodes_abi_and_never_masks_real_diffs() {
        let abi_json = r#"{
            "version": "eosio::abi/1.2",
            "types": [],
            "structs": [
                {
                    "name": "producer_info",
                    "base": "",
                    "fields": [
                        {"name": "owner", "type": "name"},
                        {"name": "total_votes", "type": "uint64"},
                        {"name": "unpaid_blocks", "type": "uint32"}
                    ]
                }
            ],
            "actions": [],
            "tables": [
                {
                    "name": "producers",
                    "index_type": "i64",
                    "key_names": [],
                    "key_types": [],
                    "type": "producer_info"
                }
            ],
            "ricardian_clauses": [],
            "variants": []
        }"#;
        let abi_bin = rs_abieos::Abieos::new()
            .abi_json_to_bin(abi_json)
            .expect("compile test ABI");
        let mut enc = rs_abieos::AbiHandle::from_bin(&abi_bin).expect("load ABI");

        let local_row = enc
            .json_to_bin(
                "producer_info",
                r#"{"owner":"eosio","total_votes":500,"unpaid_blocks":10}"#,
            )
            .unwrap();
        let ref_volatile_row = enc
            .json_to_bin(
                "producer_info",
                r#"{"owner":"eosio","total_votes":500,"unpaid_blocks":17}"#,
            )
            .unwrap();
        let ref_tampered_row = enc
            .json_to_bin(
                "producer_info",
                r#"{"owner":"eosio","total_votes":999,"unpaid_blocks":17}"#,
            )
            .unwrap();

        let check = ShadowTableCheck {
            code: "eosio".to_owned(),
            scope: "eosio".to_owned(),
            table: "producers".to_owned(),
            limit: 10,
        };
        let table_name = Name::from_str("producers").unwrap();
        let client = Client::new();
        let fast_retry = RpcRetryPolicy {
            backoffs: vec![Duration::from_millis(5)],
        };

        // Case 1: ref_head != local_head and ONLY unpaid_blocks differs -> MovingHeadVolatileOnly.
        let body_volatile: &'static str = Box::leak(
            json!({ "rows": [hex::encode(&ref_volatile_row)], "more": false, "next_key": "" })
                .to_string()
                .into_boxed_str(),
        );
        let url1 = spawn_mock_rpc(body_volatile).await;
        let mut ref_head_ahead = 110u32;
        let out1 = cross_check_table_rows_with_moving_head(
            &client,
            &url1,
            100,
            &mut ref_head_ahead,
            &check,
            table_name,
            std::slice::from_ref(&local_row),
            Some(&abi_bin),
            crate::abi_codec::DEFAULT_CHAIN_TIMING,
            1024 * 1024,
            &fast_retry,
        )
        .await
        .unwrap();
        assert_eq!(
            out1,
            TableCheckOutcome::MovingHeadVolatileOnly { ref_head: 110 }
        );

        // Case 2: ref_head == local_head (and get_info confirms 100) -> MUST report Diverged!
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let ref_volatile_hex = hex::encode(&ref_volatile_row);
        tokio::spawn(async move {
            for _ in 0..2 {
                let (mut s, _) = listener2.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.contains("/v1/chain/get_info") {
                    json!({
                        "chain_id": Checksum256::from_bytes([0x11; 32]).to_string(),
                        "head_block_num": 100,
                        "last_irreversible_block_num": 90,
                        "server_version_string": "mock"
                    })
                    .to_string()
                } else {
                    json!({ "rows": [&ref_volatile_hex], "more": false, "next_key": "" })
                        .to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });
        let mut ref_head_same = 100u32;
        let out2 = cross_check_table_rows_with_moving_head(
            &client,
            &format!("http://{addr2}"),
            100,
            &mut ref_head_same,
            &check,
            table_name,
            std::slice::from_ref(&local_row),
            Some(&abi_bin),
            crate::abi_codec::DEFAULT_CHAIN_TIMING,
            1024 * 1024,
            &fast_retry,
        )
        .await
        .unwrap();
        assert!(
            matches!(out2, TableCheckOutcome::Diverged(_)),
            "same-head volatile diff MUST still be reported as a real divergence"
        );

        // Case 3: ref_head != local_head, but non-volatile `total_votes` also differs -> Diverged!
        let body_tampered: &'static str = Box::leak(
            json!({ "rows": [hex::encode(&ref_tampered_row)], "more": false, "next_key": "" })
                .to_string()
                .into_boxed_str(),
        );
        let url3 = spawn_mock_rpc(body_tampered).await;
        let mut ref_head_ahead3 = 110u32;
        let out3 = cross_check_table_rows_with_moving_head(
            &client,
            &url3,
            100,
            &mut ref_head_ahead3,
            &check,
            table_name,
            std::slice::from_ref(&local_row),
            Some(&abi_bin),
            crate::abi_codec::DEFAULT_CHAIN_TIMING,
            1024 * 1024,
            &fast_retry,
        )
        .await
        .unwrap();
        assert!(
            matches!(out3, TableCheckOutcome::Diverged(_)),
            "non-volatile field diff on moving head MUST be reported as a real divergence"
        );
    }

    #[test]
    fn decode_table_rows_with_abi_respects_alcor_chain_timing_and_extended_keys() {
        const ALCOR_TIMING: TimingSpec = TimingSpec {
            block_interval_ms: 200,
            epoch_ms: 1_735_689_600_000, // 2025-01-01T00:00:00.000Z
            blocks_per_round: 12,
        };
        let abi_json = r#"{
            "version": "eosio::abi/1.2",
            "types": [],
            "structs": [
                {
                    "name": "global_row",
                    "base": "",
                    "fields": [
                        { "name": "total_unpaid_blocks", "type": "uint32" },
                        { "name": "last_producer_schedule_update", "type": "block_timestamp_type" },
                        { "name": "producer_key", "type": "public_key" }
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
                    "type": "global_row"
                }
            ],
            "ricardian_clauses": [],
            "variants": []
        }"#;
        let abi_bin = rs_abieos::Abieos::new()
            .abi_json_to_bin(abi_json)
            .expect("compile Alcor test ABI");

        // Construct a raw binary row with Alcor slot `305_980_000` (2026-12-10T06:53:20.000)
        // and an extended Alcor Ed25519 public key (variant tag 4 + 32 bytes).
        let mut local_bin = Vec::new();
        local_bin.extend_from_slice(&100u32.to_le_bytes());
        local_bin.extend_from_slice(&305_980_000u32.to_le_bytes());
        local_bin.push(4u8); // ED variant (Alcor extended key: K1=0, R1=1, WA=2, EM=3, ED=4)
        local_bin.extend_from_slice(&[0x42u8; 32]);

        let mut ref_bin = Vec::new();
        ref_bin.extend_from_slice(&105u32.to_le_bytes());
        ref_bin.extend_from_slice(&305_980_005u32.to_le_bytes());
        ref_bin.push(4u8);
        ref_bin.extend_from_slice(&[0x42u8; 32]);

        let table = Name::from_str("global").unwrap();
        let local_json =
            decode_table_rows_with_abi(&abi_bin, table, &[local_bin], ALCOR_TIMING).unwrap();
        let ref_json =
            decode_table_rows_with_abi(&abi_bin, table, &[ref_bin], ALCOR_TIMING).unwrap();

        assert_eq!(
            local_json[0]["last_producer_schedule_update"],
            "2026-12-10T06:53:20.000"
        );
        assert_eq!(
            ref_json[0]["last_producer_schedule_update"],
            "2026-12-10T06:53:21.000"
        );
        assert!(
            local_json[0]["producer_key"]
                .as_str()
                .unwrap()
                .starts_with("PUB_ED_"),
            "Alcor ED key must decode cleanly: {:?}",
            local_json[0]["producer_key"]
        );
        assert!(table_rows_diff_is_only_onblock_volatile(
            "eosio",
            "global",
            100,
            105,
            &local_json,
            &ref_json,
        ));
    }

    #[test]
    fn atomic_shadow_report_write_and_roundtrip_preserves_hardening_fields() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("shadow_report.json");
        let mut metrics = ShadowMetrics::new(155);
        metrics.record_moving_head_skip("eosio", "producers");
        metrics.record_moving_head_skip("eosio", "global");
        metrics.record_moving_head_skip("eosio", "producers");
        let report = ShadowReport {
            network: "alcor-testnet".to_owned(),
            chain_id: Checksum256::from_bytes([0x11; 32]).to_string(),
            backend: "mem".to_owned(),
            engine: "wasmi".to_owned(),
            p2p_peer: "127.0.0.1:9876".to_owned(),
            reference_rpc: "http://127.0.0.1:8888".to_owned(),
            snapshot_block_num: 100,
            blocks_applied: 50,
            txs_applied: 10,
            actions_executed: 60,
            qcs_verified: 50,
            head_block_num: 150,
            head_block_id: Checksum256::from_bytes([0x22; 32]).to_string(),
            lib_final: 145,
            reference_head_block_num: 155,
            at_live_tip: true,
            block_checks: 5,
            account_checks: 4,
            currency_balance_checks: 4,
            table_rows_checks: 10,
            probe_errors: 2,
            skipped_checks: 1,
            moving_head_skips: metrics.moving_head_skips,
            moving_head_skips_by_table: metrics.moving_head_skips_by_table,
            probe_error_samples: vec![ShadowProbeError {
                block_num: 120,
                check_kind: "get_account".to_owned(),
                target: "eosio".to_owned(),
                error: "timed out".to_owned(),
            }],
            exit_reason: Some("interrupted".to_owned()),
            divergences: Vec::new(),
            elapsed_s: 12.5,
            blk_per_s: 4.0,
            exported_snapshot_path: None,
            exported_snapshot_sha256: None,
        };
        write_shadow_report_atomic(&path, &report).unwrap();
        // Overwrite atomically a second time to test Windows rename-over-existing.
        let mut updated = report.clone();
        updated.exit_reason = Some("completed".to_owned());
        write_shadow_report_atomic(&path, &updated).unwrap();

        let parsed: ShadowReport =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(parsed.probe_errors, 2);
        assert_eq!(parsed.skipped_checks, 1);
        assert_eq!(parsed.moving_head_skips, 3);
        assert_eq!(
            parsed.moving_head_skips_by_table,
            BTreeMap::from([
                ("eosio::global".to_owned(), 1),
                ("eosio::producers".to_owned(), 2),
            ])
        );
        assert_eq!(parsed.probe_error_samples.len(), 1);
        assert_eq!(parsed.exit_reason.as_deref(), Some("completed"));

        updated.moving_head_skips_by_table.clear();
        let legacy_json = serde_json::to_value(&updated).unwrap();
        assert!(legacy_json.get("moving_head_skips_by_table").is_none());
        let legacy_report: ShadowReport = serde_json::from_value(legacy_json).unwrap();
        assert_eq!(legacy_report.moving_head_skips, 3);
        assert!(legacy_report.moving_head_skips_by_table.is_empty());
    }

    #[tokio::test]
    async fn run_shadow_tuned_flushes_json_report_on_ctrl_c_shutdown_signal() {
        use crate::p2p::HandshakeMessage;

        let spec_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("..")
            .join("specs")
            .join("telos-testnet.toml");
        let spec = ChainSpec::from_toml_file(&spec_path).unwrap();
        let chain_id = spec.network.chain_id;
        let snap_gz = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("core")
            .join("antelope-chain")
            .join("tests")
            .join("fixtures")
            .join("telos_testnet_458494128_minimal.bin.gz");

        let info_body: &'static str = Box::leak(
            json!({
                "chain_id": chain_id.to_string(),
                "head_block_num": 458_494_128_u32,
                "last_irreversible_block_num": 458_494_126_u32,
                "server_version_string": "mock-spring"
            })
            .to_string()
            .into_boxed_str(),
        );
        let http_url = spawn_mock_rpc(info_body).await;

        let p2p_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p2p_addr = p2p_listener.local_addr().unwrap();
        let (connected_tx, connected_rx) = oneshot::channel::<()>();
        let p2p_task = tokio::spawn(async move {
            let (mut sock, _) = p2p_listener.accept().await.unwrap();
            let _ = read_p2p_frame(&mut sock, Duration::from_secs(5)).await;
            let hs = HandshakeMessage::new_full_node(
                chain_id,
                Checksum256::from_bytes([0xAB; 32]),
                458_494_126,
                Checksum256::from_bytes([0x01; 32]),
                458_494_128,
                Checksum256::from_bytes([0x02; 32]),
                1,
            );
            write_p2p_frame(&mut sock, &NetMessage::Handshake(Box::new(hs))).await;
            let _ = connected_tx.send(());
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let report_path = dir.path().join("interrupted_report.json");
        let cfg = ShadowConfig {
            spec,
            chain_id,
            allow_chain_id_override: false,
            snapshot: snap_gz.to_string_lossy().into_owned(),
            snapshot_sha256: None,
            allow_insecure_http: false,
            backend: ReplayBackendKind::Mem,
            redb_path: None,
            mdbx_path: None,
            temp_dir: Some(dir.path().to_path_buf()),
            engine: ExecutionTier::Wasmi,
            p2p_peer: p2p_addr.to_string(),
            reference_rpc: http_url,
            max_blocks: None,
            end_block: None,
            check_every_n_blocks: 10,
            check_accounts: Vec::new(),
            check_currency_code: "eosio.token".to_owned(),
            check_currency_symbol: None,
            check_tables: Vec::new(),
            require_tip_state_match: true,
            export_snapshot: None,
            json_report: Some(report_path.clone()),
            timeout: Duration::from_secs(5),
            max_frame_bytes: crate::p2p::DEFAULT_MAX_FRAME_BYTES,
            sync_batch_size: 100,
            max_rpc_response_bytes: None,
            contracts_console: false,
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let trigger_task = tokio::spawn(async move {
            connected_rx.await.unwrap();
            // Trigger graceful shutdown signal (simulating Ctrl-C while idling at live tip).
            shutdown_tx.send(true).unwrap();
        });

        let report = tokio::time::timeout(
            Duration::from_secs(3),
            run_shadow_tuned(
                cfg,
                ShadowRuntimeTuning {
                    keepalive_interval: Duration::from_millis(100),
                    ..ShadowRuntimeTuning::default()
                },
                shutdown_rx,
            ),
        )
        .await
        .expect("shutdown must exit promptly")
        .expect("graceful Ctrl-C with 0 divergences must return Ok(report)");
        trigger_task.await.unwrap();
        p2p_task.abort();

        assert_eq!(report.exit_reason.as_deref(), Some("interrupted"));
        assert!(report_path.exists());
        let saved: ShadowReport =
            serde_json::from_str(&fs::read_to_string(&report_path).unwrap()).unwrap();
        assert_eq!(saved.exit_reason.as_deref(), Some("interrupted"));
        assert_eq!(saved.snapshot_block_num, 458_494_128);
    }

    #[tokio::test]
    async fn shadow_snapshot_download_stages_in_operator_dir_sweeps_stale_and_never_uses_os_tmp() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let os_tmp = std::env::temp_dir();
        let os_shadow_entries = || -> std::collections::BTreeSet<String> {
            fs::read_dir(&os_tmp)
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| {
                    n.starts_with(SHADOW_DOWNLOAD_PREFIX) || n.starts_with("antelope_shadow_snap_")
                })
                .collect()
        };
        let before = os_shadow_entries();

        let payload = b"synthetic-shadow-snapshot-payload".to_vec();
        let expected_sha = Checksum256::from_bytes(Sha256::digest(&payload).into());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serve_payload = payload.clone();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let body = serve_payload.clone();
                tokio::spawn(async move {
                    let mut req_buf = [0u8; 1024];
                    let _ = stream.read(&mut req_buf).await;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        let url = format!("http://{addr}/shadow-snap.bin");

        // 1. Missing staging_dir must fail closed and never touch OS temp_dir.
        let err =
            resolve_snapshot_input(&url, Some(expected_sha), true, Duration::from_secs(5), None)
                .await
                .err()
                .expect("missing staging_dir must fail closed");
        assert!(
            err.to_string()
                .contains("requires an explicit staging directory"),
            "unexpected error: {err}"
        );
        assert_eq!(os_shadow_entries(), before);

        // 2. Dedicated `.shadow-downloads` sweeps stale files, preserves unrelated files,
        //    creates an unpredictable O_EXCL file strictly inside staging_dir, and cleans up.
        let root = tempfile::tempdir().unwrap();
        let staging_dir = root.path().join(SHADOW_DOWNLOAD_DIR_NAME);
        fs::create_dir_all(&staging_dir).unwrap();
        let stale = staging_dir.join(format!("{SHADOW_DOWNLOAD_PREFIX}stale-prev.bin"));
        let unrelated = staging_dir.join("keep-operator.txt");
        fs::write(&stale, b"stale").unwrap();
        fs::write(&unrelated, b"keep").unwrap();

        #[cfg(unix)]
        crate::snapshot_staging::assert_rejected_before_sweep(
            &stale,
            resolve_snapshot_input(
                &url,
                Some(expected_sha),
                true,
                Duration::from_secs(5),
                Some(&staging_dir),
            ),
        )
        .await;

        let (path, guard) = resolve_snapshot_input(
            &url,
            Some(expected_sha),
            true,
            Duration::from_secs(5),
            Some(&staging_dir),
        )
        .await
        .expect("download into shadow staging dir must succeed");

        assert!(!stale.exists(), "stale shadow download must be swept");
        assert!(unrelated.exists(), "unrelated file must be preserved");
        assert_eq!(path.parent(), Some(staging_dir.as_path()));
        let fname = path.file_name().unwrap().to_str().unwrap();
        assert!(fname.starts_with(SHADOW_DOWNLOAD_PREFIX));
        assert!(fname.ends_with(".bin"));
        assert!(fname.len() >= SHADOW_DOWNLOAD_PREFIX.len() + 12 + ".bin".len());
        assert_eq!(fs::read(&path).unwrap(), payload);
        assert_eq!(os_shadow_entries(), before);

        drop(guard);
        assert!(!path.exists(), "shadow download must be removed on drop");
        server.abort();
    }
}
