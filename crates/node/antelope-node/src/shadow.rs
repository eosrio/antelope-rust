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
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use antelope_chain::{
    AccountQueryInfo, ChainController, ExecutionTier, SavannaChainController, TableIndexKind,
    TableRowsRequest, symbol_code_to_u64,
};
use antelope_primitives::{ChainSpec, Checksum256, FcEncode, Name};
use antelope_state::{ChainState, DurabilityMode, FinalizedBackend, SnapshotInput};
use anyhow::{Context, Result, anyhow, bail};
use reqwest::{Client, Response};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::p2p::{DEFAULT_SYNC_BATCH_SIZE, NetMessage, P2pClient, P2pError};
use crate::replay::ReplayBackendKind;
use crate::reversible_wal::open_scratch_reversible_wal;
use crate::rpc::DEFAULT_MAX_RPC_RESPONSE_BYTES;

/// Hard upper bound on buffered out-of-order P2P blocks during shadowing.
const MAX_P2P_PENDING_BLOCKS: usize = 2_048;

/// Maximum consecutive transient P2P disconnect retries before failing.
const MAX_P2P_RECONNECTS: usize = 5;

/// Maximum error response body bytes read from non-2xx HTTP RPC errors (`64 KiB`).
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;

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
    let parent = output_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("failed creating snapshot parent dir {}", parent.display()))?;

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

    let file_name = output_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("snapshot.bin");
    let seq = ATOMIC_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".tmp-{}-{}-{file_name}", std::process::id(), seq);
    let tmp_path = parent.join(tmp_name);

    let export_res = ctrl.state().export_to_v8_snapshot_file(&tmp_path);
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

async fn read_bounded_http_body(
    mut resp: Response,
    max_bytes: usize,
    url: &str,
) -> Result<Vec<u8>> {
    if let Some(cl) = resp.content_length()
        && cl > max_bytes as u64
    {
        bail!("HTTP response from {url} declared Content-Length {cl} > limit {max_bytes}");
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
        .with_context(|| format!("reading response chunk from {url}"))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            bail!("HTTP response body from {url} exceeded limit of {max_bytes} bytes");
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn post_json_bounded(
    client: &Client,
    url: &str,
    payload: &Value,
    max_response_bytes: usize,
) -> Result<Value> {
    let resp = client
        .post(url)
        .json(payload)
        .send()
        .await
        .with_context(|| format!("POST {url} failed"))?;
    let status = resp.status();
    if !status.is_success() {
        let err_cap = max_response_bytes.min(MAX_ERROR_BODY_BYTES);
        let err_body = read_bounded_http_body(resp, err_cap, url)
            .await
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_else(|e| format!("<unreadable error body: {e}>"));
        bail!("POST {url} returned HTTP {status}: {err_body}");
    }
    let bytes = read_bounded_http_body(resp, max_response_bytes, url).await?;
    serde_json::from_slice(&bytes).with_context(|| format!("failed parsing JSON from {url}"))
}

async fn get_info_rpc(
    client: &Client,
    reference_rpc: &str,
    max_response_bytes: usize,
) -> Result<(Checksum256, u32, u32, String)> {
    let url = format!("{}/v1/chain/get_info", reference_rpc.trim_end_matches('/'));
    let resp = client
        .get(&url)
        .send()
        .await
        .with_context(|| format!("GET {url} failed"))?;
    let status = resp.status();
    if !status.is_success() {
        let err_cap = max_response_bytes.min(MAX_ERROR_BODY_BYTES);
        let body = read_bounded_http_body(resp, err_cap, &url)
            .await
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default();
        bail!("GET {url} returned HTTP {status}: {body}");
    }
    let bytes = read_bounded_http_body(resp, max_response_bytes, &url).await?;
    let val: Value =
        serde_json::from_slice(&bytes).with_context(|| format!("parse get_info from {url}"))?;
    let cid_str = val
        .get("chain_id")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("reference get_info missing 'chain_id'"))?;
    let chain_id = Checksum256::from_str(cid_str)
        .with_context(|| format!("invalid chain_id '{cid_str}' in get_info"))?;
    let head = parse_json_u64(val.get("head_block_num"))
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| anyhow!("reference get_info missing 'head_block_num'"))?;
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
    let url = format!("{}/v1/chain/get_block", reference_rpc.trim_end_matches('/'));
    let val = post_json_bounded(
        client,
        &url,
        &json!({ "block_num_or_id": block_num.to_string() }),
        max_response_bytes,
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
    let acct_name = local_account.account_name.to_string();
    let url = format!(
        "{}/v1/chain/get_account",
        reference_rpc.trim_end_matches('/')
    );
    let val = post_json_bounded(
        client,
        &url,
        &json!({ "account_name": acct_name }),
        max_response_bytes,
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
    let val = post_json_bounded(client, &url, &payload, max_response_bytes).await?;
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
    let val = post_json_bounded(client, &url, &payload, max_response_bytes).await?;
    let arr = val.get("rows").and_then(Value::as_array).ok_or_else(|| {
        anyhow!(
            "get_table_rows({}::{}::{}) missing 'rows' array",
            check.code,
            check.scope,
            check.table
        )
    })?;

    let ref_rows: Vec<String> = arr
        .iter()
        .map(|v| {
            v.as_str()
                .map(str::to_ascii_lowercase)
                .ok_or_else(|| anyhow!("non-string hex row in get_table_rows(json=false)"))
        })
        .collect::<Result<Vec<_>>>()?;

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

struct TempDownloadGuard(PathBuf);

impl Drop for TempDownloadGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

async fn resolve_snapshot_input(
    snapshot: &str,
    expected_sha256: Option<Checksum256>,
    allow_insecure_http: bool,
    timeout: Duration,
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
    let seq = ATOMIC_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = std::env::temp_dir().join(format!(
        "antelope_shadow_snap_{}_{seq}{suffix}",
        std::process::id()
    ));
    let guard = TempDownloadGuard(tmp_path.clone());
    let file = File::create(&tmp_path)?;
    let mut writer = BufWriter::new(file);
    let mut hasher = Sha256::new();
    while let Some(chunk) = resp.chunk().await? {
        hasher.update(&chunk);
        writer.write_all(&chunk)?;
    }
    writer.flush()?;

    if let Some(expected) = expected_sha256 {
        let actual = Checksum256::from_bytes(hasher.finalize().into());
        if actual != expected {
            bail!("snapshot SHA-256 mismatch: expected {expected}, actual {actual}");
        }
    }
    Ok((tmp_path, Some(guard)))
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
    last_checked_block: u32,
    reference_head_block_num: u32,
    last_block_roots: Option<(u32, Checksum256, Checksum256, Checksum256)>,
    divergences: Vec<ShadowMismatch>,
}

/// Runs the live tip shadowing harness (`antelope-node shadow`), validating blocks from
/// `--p2p-peer` and continuously cross-checking outputs & state against `--reference-rpc`.
///
/// Writes `--json-report` before returning `Err` if any divergence is detected so full
/// machine-readable diagnostics are always preserved.
///
/// Applies blocks on the polling thread, which needs an execution-sized stack (PRR-075,
/// see [`crate::exec_stack`]); the `antelope-node` binary provides one, and a smaller
/// thread is reported with a warning once the snapshot's `wasm_config` is known.
pub async fn run_shadow(cfg: ShadowConfig) -> Result<ShadowReport> {
    cfg.spec.validate().context("invalid chain specification")?;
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

    let (ref_cid, ref_head, ref_lib, ref_ver) =
        get_info_rpc(&rpc_client, &cfg.reference_rpc, max_rpc_bytes).await?;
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

    let (snap_path, _snap_guard) = resolve_snapshot_input(
        &cfg.snapshot,
        cfg.snapshot_sha256,
        cfg.allow_insecure_http,
        cfg.timeout,
    )
    .await?;

    match cfg.backend {
        ReplayBackendKind::Mem => {
            // PRR-052: shadowing follows the live tip indefinitely, so reversible blocks spill to
            // a private WAL during finality stalls instead of hitting the in-memory cap.
            let (limits, _wal_guard) = open_scratch_reversible_wal(None)?;
            let state = ChainState::new_in_memory(limits);
            run_shadow_with_state(
                &cfg,
                &snap_path,
                state,
                &rpc_client,
                max_rpc_bytes,
                ref_head,
            )
            .await
        }
        ReplayBackendKind::Redb => {
            let path = cfg
                .redb_path
                .as_ref()
                .ok_or_else(|| anyhow!("--redb-path <PATH> is required when --backend redb"))?;
            let (limits, _wal_guard) = open_scratch_reversible_wal(Some(path))?;
            let state = ChainState::open_redb(path, DurabilityMode::Deferred, limits)
                .with_context(|| format!("failed opening redb state at {}", path.display()))?;
            run_shadow_with_state(
                &cfg,
                &snap_path,
                state,
                &rpc_client,
                max_rpc_bytes,
                ref_head,
            )
            .await
        }
        ReplayBackendKind::Mdbx => {
            let path = cfg
                .mdbx_path
                .as_ref()
                .ok_or_else(|| anyhow!("--mdbx-path <DIR> is required when --backend mdbx"))?;
            let (limits, _wal_guard) = open_scratch_reversible_wal(Some(path))?;
            let state = ChainState::open_mdbx(path, DurabilityMode::NoMetaSync, limits)
                .with_context(|| format!("failed opening mdbx state at {}", path.display()))?;
            run_shadow_with_state(
                &cfg,
                &snap_path,
                state,
                &rpc_client,
                max_rpc_bytes,
                ref_head,
            )
            .await
        }
    }
}

async fn run_shadow_with_state<B: FinalizedBackend + Send>(
    cfg: &ShadowConfig,
    snapshot_path: &Path,
    mut state: ChainState<B>,
    rpc_client: &Client,
    max_rpc_bytes: usize,
    initial_ref_head: u32,
) -> Result<ShadowReport> {
    let t_load = Instant::now();
    let load_summary = state
        .load_from_v8_snapshot(SnapshotInput::Path(snapshot_path))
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

    let mut ctrl =
        SavannaChainController::from_chain_state_with_tier(cfg.spec.clone(), state, cfg.engine)
            .context("failed initializing SavannaChainController from v8 snapshot")?;
    ctrl.set_contracts_console(cfg.contracts_console);
    // PRR-054: this mode writes no block log (blocks come from an external source and the state
    // is a scratch copy of the snapshot), so there is no block-log-before-state ordering to
    // enforce: the controller keeps its default in-line LIB commits (`set_defer_lib_commit`
    // stays `false`). Only the node runtime, which owns a block log, defers them.

    let mut metrics = ShadowMetrics {
        blocks_applied: 0,
        txs_applied: 0,
        actions_executed: 0,
        qcs_verified: 0,
        block_checks: 0,
        account_checks: 0,
        currency_balance_checks: 0,
        table_rows_checks: 0,
        last_checked_block: 0,
        reference_head_block_num: initial_ref_head,
        last_block_roots: None,
        divergences: Vec::new(),
    };

    let t_shadow = Instant::now();
    shadow_from_p2p(cfg, &mut ctrl, rpc_client, max_rpc_bytes, &mut metrics).await?;

    // Always run a final cross-check at the final head block if not already checked there.
    if let Some((bnum, bid, tx_mroot, act_mroot)) = metrics.last_block_roots
        && metrics.last_checked_block != bnum
    {
        run_checkpoint_checks(
            cfg,
            &ctrl,
            rpc_client,
            max_rpc_bytes,
            bnum,
            bid,
            tx_mroot,
            act_mroot,
            &mut metrics,
        )
        .await?;
    }

    let elapsed_s = t_shadow.elapsed().as_secs_f64();
    let blk_per_s = if metrics.blocks_applied > 0 {
        (metrics.blocks_applied as f64) / elapsed_s.max(1e-6)
    } else {
        0.0
    };

    ctrl.state().backend().sync()?;

    let (exported_snapshot_path, exported_snapshot_sha256) =
        if let Some(out_path) = &cfg.export_snapshot {
            let (sha, _rows) = export_snapshot_v8_atomic(&mut ctrl, out_path)?;
            (Some(out_path.display().to_string()), Some(sha.to_string()))
        } else {
            (None, None)
        };

    let head = ctrl.head();
    let at_live_tip = head.block_num.abs_diff(metrics.reference_head_block_num) <= 20;

    let report = ShadowReport {
        network: cfg.spec.network.name.clone(),
        chain_id: ctrl.chain_id().to_string(),
        backend: cfg.backend.as_str().to_owned(),
        engine: ctrl.execution_tier().as_str().to_owned(),
        p2p_peer: cfg.p2p_peer.clone(),
        reference_rpc: cfg.reference_rpc.clone(),
        snapshot_block_num,
        blocks_applied: metrics.blocks_applied,
        txs_applied: metrics.txs_applied,
        actions_executed: metrics.actions_executed,
        qcs_verified: metrics.qcs_verified,
        head_block_num: head.block_num,
        head_block_id: head.block_id.to_string(),
        lib_final: head.last_irreversible_block_num,
        reference_head_block_num: metrics.reference_head_block_num,
        at_live_tip,
        block_checks: metrics.block_checks,
        account_checks: metrics.account_checks,
        currency_balance_checks: metrics.currency_balance_checks,
        table_rows_checks: metrics.table_rows_checks,
        divergences: metrics.divergences,
        elapsed_s,
        blk_per_s,
        exported_snapshot_path,
        exported_snapshot_sha256,
    };

    println!(
        "antelope-node shadow SUMMARY: network={} backend={} engine={} blocks={} txs={} actions={} qcs={} head={} lib={} ref_head={} at_tip={} checks=(blk={},acct={},bal={},tbl={}) divergences={} elapsed={:.2}s rate={:.1} blk/s",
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
        report.divergences.len(),
        report.elapsed_s,
        report.blk_per_s,
    );

    if let Some(report_path) = &cfg.json_report {
        if let Some(parent) = report_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(report_path, serde_json::to_string_pretty(&report)?).with_context(|| {
            format!(
                "failed writing shadow JSON report to {}",
                report_path.display()
            )
        })?;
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
    metrics: &mut ShadowMetrics,
) -> Result<()> {
    metrics.last_checked_block = block_num;

    // 1. Always verify exact historical block header roots against reference nodeos.
    metrics.block_checks += 1;
    if let Some(mismatch) = cross_check_block_against_rpc(
        rpc_client,
        &cfg.reference_rpc,
        block_num,
        block_id,
        tx_mroot,
        header_action_mroot,
        max_rpc_bytes,
    )
    .await?
    {
        metrics.divergences.push(mismatch);
    }

    // Refresh reference head to track live-tip alignment accurately.
    if let Ok((_, ref_head, _, _)) =
        get_info_rpc(rpc_client, &cfg.reference_rpc, max_rpc_bytes).await
    {
        metrics.reference_head_block_num = ref_head;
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
        let acct_name = Name::from_str(acct_str)
            .map_err(|e| anyhow!("invalid check_account '{}': {e}", acct_str))?;

        if let Some(local_info) = ctrl.get_account_info(acct_name)? {
            metrics.account_checks += 1;
            let acct_diffs = cross_check_account_against_rpc(
                rpc_client,
                &cfg.reference_rpc,
                block_num,
                &local_info,
                max_rpc_bytes,
            )
            .await?;
            metrics.divergences.extend(acct_diffs);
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

        let local_assets =
            ctrl.get_currency_balance(token_code, acct_name, cfg.check_currency_symbol.as_deref())?;
        let local_strs: Vec<String> = local_assets.iter().map(|a| a.format_string()).collect();
        metrics.currency_balance_checks += 1;
        if let Some(mismatch) = cross_check_currency_balance_against_rpc(
            rpc_client,
            &cfg.reference_rpc,
            block_num,
            &cfg.check_currency_code,
            acct_str,
            cfg.check_currency_symbol.as_deref(),
            &local_strs,
            max_rpc_bytes,
        )
        .await?
        {
            metrics.divergences.push(mismatch);
        }
    }

    // 3. Cross-check `get_table_rows` (`json: false`) byte-exact raw hex rows.
    for tbl in &cfg.check_tables {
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
        let local_hex: Vec<String> = local_raw
            .rows
            .iter()
            .map(|r| hex::encode(&r.data))
            .collect();
        metrics.table_rows_checks += 1;
        if let Some(mismatch) = cross_check_table_rows_against_rpc(
            rpc_client,
            &cfg.reference_rpc,
            block_num,
            tbl,
            &local_hex,
            max_rpc_bytes,
        )
        .await?
        {
            metrics.divergences.push(mismatch);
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

enum P2pShadowErr {
    Transient(P2pError),
    Fatal(anyhow::Error),
}

async fn shadow_from_p2p<B: FinalizedBackend + Send>(
    cfg: &ShadowConfig,
    ctrl: &mut SavannaChainController<B>,
    rpc_client: &Client,
    max_rpc_bytes: usize,
    metrics: &mut ShadowMetrics,
) -> Result<()> {
    let mut consecutive_disconnects = 0usize;
    while !should_stop(cfg, ctrl.head().block_num, metrics.blocks_applied) {
        let blocks_before = metrics.blocks_applied;
        match shadow_p2p_session(cfg, ctrl, rpc_client, max_rpc_bytes, metrics).await {
            Ok(()) => return Ok(()),
            Err(P2pShadowErr::Transient(err)) => {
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
                tokio::time::sleep(Duration::from_millis(250 * consecutive_disconnects as u64))
                    .await;
            }
            Err(P2pShadowErr::Fatal(err)) => return Err(err),
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn apply_and_maybe_check<B: FinalizedBackend + Send>(
    cfg: &ShadowConfig,
    ctrl: &mut SavannaChainController<B>,
    raw_block: &[u8],
    tx_mroot: Checksum256,
    header_action_mroot: Checksum256,
    rpc_client: &Client,
    max_rpc_bytes: usize,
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
            metrics,
        )
        .await
        .map_err(P2pShadowErr::Fatal)?;
    }

    Ok(())
}

async fn shadow_p2p_session<B: FinalizedBackend + Send>(
    cfg: &ShadowConfig,
    ctrl: &mut SavannaChainController<B>,
    rpc_client: &Client,
    max_rpc_bytes: usize,
    metrics: &mut ShadowMetrics,
) -> std::result::Result<(), P2pShadowErr> {
    let mut client = P2pClient::connect(
        &cfg.p2p_peer,
        cfg.chain_id,
        cfg.timeout,
        cfg.max_frame_bytes,
    )
    .await
    .with_context(|| format!("failed connecting P2P peer {}", cfg.p2p_peer))
    .map_err(P2pShadowErr::Fatal)?;

    let head = ctrl.head();
    let lib_num = head.last_irreversible_block_num;
    let lib_id = ctrl
        .header_state()
        .core()
        .get_block_reference(lib_num)
        .map_or(head.block_id, |r| r.block_id);

    let peer_hs = client
        .handshake(
            cfg.chain_id,
            lib_num,
            lib_id,
            head.block_num,
            head.block_id,
            cfg.timeout,
        )
        .await
        .with_context(|| format!("P2P handshake failed with {}", cfg.p2p_peer))
        .map_err(P2pShadowErr::Fatal)?;

    let mut peer_head = peer_hs.fork_db_head_num;
    println!(
        "antelope-node shadow: P2P handshake OK peer={} agent='{}' peer_head={} peer_lib={}",
        cfg.p2p_peer, peer_hs.agent, peer_head, peer_hs.fork_db_root_num,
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
        client
            .request_sync_blocks(start, end, cfg.timeout)
            .await
            .map_err(P2pShadowErr::Transient)?;
        inflight_end = end;
    }

    while !should_stop(cfg, ctrl.head().block_num, metrics.blocks_applied) {
        let msg = match client.recv_message(cfg.timeout).await {
            Ok(m) => m,
            Err(P2pError::GoAway { reason, detail }) => {
                return Err(P2pShadowErr::Fatal(anyhow!(
                    "peer {} sent go_away: {reason:?} ({detail})",
                    cfg.p2p_peer
                )));
            }
            Err(e @ (P2pError::Closed | P2pError::Io(_) | P2pError::Timeout(_))) => {
                return Err(P2pShadowErr::Transient(e));
            }
            Err(e) => {
                return Err(P2pShadowErr::Fatal(anyhow::Error::from(e)));
            }
        };

        match msg {
            NetMessage::SignedBlock(sb) => {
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
                        &raw,
                        tx_mroot,
                        act_mroot,
                        rpc_client,
                        max_rpc_bytes,
                        metrics,
                    )
                    .await?;
                    while !should_stop(cfg, ctrl.head().block_num, metrics.blocks_applied) {
                        let next = ctrl.head().block_num.saturating_add(1);
                        let Some((buf_raw, buf_tx, buf_act)) = pending.remove(&next) else {
                            break;
                        };
                        apply_and_maybe_check(
                            cfg,
                            ctrl,
                            &buf_raw,
                            buf_tx,
                            buf_act,
                            rpc_client,
                            max_rpc_bytes,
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
                        client
                            .request_sync_blocks(start, end, cfg.timeout)
                            .await
                            .map_err(P2pShadowErr::Transient)?;
                        inflight_end = end;
                    } else if inflight_end > 0 {
                        // Caught up to peer_head: advertise updated head so Spring `net_plugin`
                        // transitions this connection from `peer_sync` into live broadcast mode.
                        let cur = ctrl.head();
                        let lib_id = ctrl
                            .header_state()
                            .core()
                            .get_block_reference(cur.last_irreversible_block_num)
                            .map_or(cur.block_id, |r| r.block_id);
                        client
                            .send_handshake(
                                cfg.chain_id,
                                cur.last_irreversible_block_num,
                                lib_id,
                                cur.block_num,
                                cur.block_id,
                                cfg.timeout,
                            )
                            .await
                            .map_err(P2pShadowErr::Transient)?;
                        inflight_end = 0;
                    }
                }
            }
            NetMessage::Handshake(hs) => {
                if hs.chain_id != cfg.chain_id {
                    return Err(P2pShadowErr::Fatal(anyhow!(
                        "peer {} re-handshake chain_id mismatch: expected {}, got {}",
                        cfg.p2p_peer,
                        cfg.chain_id,
                        hs.chain_id
                    )));
                }
                if hs.fork_db_head_num > peer_head {
                    peer_head = hs.fork_db_head_num;
                }
                if !should_stop(cfg, ctrl.head().block_num, metrics.blocks_applied)
                    && ctrl.head().block_num >= inflight_end
                    && let Some((start, end)) =
                        compute_batch(ctrl.head().block_num, peer_head, metrics.blocks_applied)
                {
                    client
                        .request_sync_blocks(start, end, cfg.timeout)
                        .await
                        .map_err(P2pShadowErr::Transient)?;
                    inflight_end = end;
                }
            }
            NetMessage::Time(tm) => {
                let _ = client.send_time_reply(&tm, cfg.timeout).await;
            }
            NetMessage::GoAway(ga) => {
                return Err(P2pShadowErr::Fatal(anyhow!(
                    "peer {} sent go_away: {:?} ({})",
                    cfg.p2p_peer,
                    ga.reason,
                    ga.reason.as_str()
                )));
            }
            NetMessage::ChainSize(cs) if cs.last_irreversible_block_num > peer_head => {
                peer_head = cs.last_irreversible_block_num;
            }
            _ => {}
        }
    }

    Ok(())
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
}
