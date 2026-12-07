//! Lazy live Antelope RPC state forking (`RpcForkClient` + `fork_account_into_sandbox`).
//!
//! Connects over pure-Rust `reqwest` (`rustls-tls-native-roots`) to any Antelope
//! `chain_api_plugin` endpoint (e.g. `https://api.acc.alcor.exchange`, Vaulta, Telos, or a local
//! mock HTTP server in offline tests) to import live account permissions, deployed WASM bytecode,
//! ABI definitions, and multi-index table rows directly into [`PlaygroundSandbox`].

use std::collections::BTreeSet;
use std::time::Duration;

use antelope_chain::{Authority, PermissionLevelWeight, WaitWeight};
use antelope_crypto::sha256;
use antelope_primitives::{KeyWeight, Name, PermissionLevel};
use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use rs_abieos::{AbiHandle, Abieos};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::sandbox::{
    ForkProvenance, ForkedAccountImport, ImportedPermission, ImportedTableRow, PlaygroundSandbox,
    parse_name, parse_scope_u64, parse_wire_public_key,
};

/// Generic public Antelope RPC endpoint documented as an example reference.
pub const DEFAULT_PUBLIC_RPC_URL: &str = "https://api.acc.alcor.exchange";

/// Default HTTP timeout for remote RPC queries.
pub const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(15);

/// Subset of `/v1/chain/get_info` response fields needed for fork provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteChainInfo {
    #[serde(default)]
    pub server_version_string: String,
    pub chain_id: String,
    pub head_block_num: u32,
    #[serde(default)]
    pub last_irreversible_block_num: u32,
    #[serde(default)]
    pub head_block_id: String,
    #[serde(default)]
    pub head_block_time: String,
}

/// Remote key weight entry returned inside `/v1/chain/get_account`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteKeyWeight {
    pub key: String,
    pub weight: u16,
}

/// Remote permission level inside `/v1/chain/get_account`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemotePermissionLevel {
    pub actor: String,
    pub permission: String,
}

/// Remote account permission weight inside `/v1/chain/get_account`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemotePermissionLevelWeight {
    pub permission: RemotePermissionLevel,
    pub weight: u16,
}

/// Remote wait weight inside `/v1/chain/get_account`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteWaitWeight {
    pub wait_sec: u32,
    pub weight: u16,
}

/// Remote Antelope authority JSON structure from `/v1/chain/get_account`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RemoteAuthority {
    #[serde(default)]
    pub threshold: u32,
    #[serde(default)]
    pub keys: Vec<RemoteKeyWeight>,
    #[serde(default)]
    pub accounts: Vec<RemotePermissionLevelWeight>,
    #[serde(default)]
    pub waits: Vec<RemoteWaitWeight>,
}

/// Single remote permission record from `/v1/chain/get_account`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemotePermission {
    pub perm_name: String,
    #[serde(default)]
    pub parent: String,
    pub required_auth: RemoteAuthority,
}

/// Subset of `/v1/chain/get_account` response fields needed for account forking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteAccountInfo {
    pub account_name: String,
    #[serde(default)]
    pub privileged: bool,
    #[serde(default = "default_ram_quota")]
    pub ram_quota: i64,
    #[serde(default)]
    pub ram_usage: i64,
    #[serde(default)]
    pub permissions: Vec<RemotePermission>,
}

fn default_ram_quota() -> i64 {
    -1
}

/// Response from `/v1/chain/get_raw_code_and_abi`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteRawCodeAndAbi {
    pub account_name: String,
    #[serde(default)]
    pub wasm: String,
    #[serde(default)]
    pub abi: String,
}

/// Single scope record returned by `/v1/chain/get_table_by_scope`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteTableScope {
    pub code: String,
    pub scope: String,
    pub table: String,
    #[serde(default)]
    pub payer: String,
    #[serde(default)]
    pub count: u64,
}

/// Response wrapper from `/v1/chain/get_table_by_scope`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RemoteTableByScopeResponse {
    #[serde(default)]
    pub rows: Vec<RemoteTableScope>,
    #[serde(default)]
    pub more: String,
}

/// Request parameters for `/v1/chain/get_table_rows`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteTableRowsRequest {
    pub code: String,
    pub scope: String,
    pub table: String,
    pub json: bool,
    pub show_payer: bool,
    pub limit: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lower_bound: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upper_bound: Option<String>,
}

/// Response from `/v1/chain/get_table_rows`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RemoteTableRowsResponse {
    #[serde(default)]
    pub rows: Vec<Value>,
    #[serde(default)]
    pub more: bool,
    #[serde(default)]
    pub next_key: String,
}

/// Summary report returned by [`fork_account_into_sandbox`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForkReport {
    pub rpc_url: String,
    pub chain_id: String,
    pub head_block_num: u32,
    pub account: String,
    pub code_hash: String,
    pub wasm_bytes: usize,
    pub abi_bytes: usize,
    pub permissions_imported: usize,
    pub tables_imported: Vec<String>,
    pub rows_imported: usize,
}

/// Async pure-Rust Antelope `chain_api_plugin` RPC client backed by `reqwest` (`rustls`).
#[derive(Debug, Clone)]
pub struct RpcForkClient {
    base_url: String,
    http: reqwest::Client,
}

impl RpcForkClient {
    /// Creates an [`RpcForkClient`] targeting `rpc_url` with [`DEFAULT_RPC_TIMEOUT`].
    pub fn new(rpc_url: impl Into<String>) -> Result<Self> {
        Self::with_timeout(rpc_url, DEFAULT_RPC_TIMEOUT)
    }

    /// Creates an [`RpcForkClient`] targeting `rpc_url` with an explicit request timeout.
    pub fn with_timeout(rpc_url: impl Into<String>, timeout: Duration) -> Result<Self> {
        let normalized = rpc_url.into().trim().trim_end_matches('/').to_owned();
        if normalized.is_empty() {
            bail!("RPC URL cannot be empty");
        }
        if !normalized.starts_with("http://") && !normalized.starts_with("https://") {
            bail!("RPC URL '{normalized}' must start with http:// or https://");
        }
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .user_agent("antelope-playground/0.1")
            .build()
            .context("failed constructing reqwest rustls HTTP client")?;
        Ok(Self {
            base_url: normalized,
            http,
        })
    }

    /// Returns the normalized base RPC URL.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Calls `GET /v1/chain/get_info` (falling back to `POST` if the endpoint rejects `GET`).
    pub async fn get_info(&self) -> Result<RemoteChainInfo> {
        let url = format!("{}/v1/chain/get_info", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .with_context(|| format!("GET {url} failed"))?;
        if resp.status() == reqwest::StatusCode::METHOD_NOT_ALLOWED {
            return self.post_json("/v1/chain/get_info", &json!({})).await;
        }
        decode_json_response(resp, &url).await
    }

    /// Calls `POST /v1/chain/get_account`.
    pub async fn get_account(&self, account: &str) -> Result<RemoteAccountInfo> {
        self.post_json(
            "/v1/chain/get_account",
            &json!({ "account_name": account.trim() }),
        )
        .await
    }

    /// Calls `POST /v1/chain/get_raw_code_and_abi`.
    pub async fn get_raw_code_and_abi(&self, account: &str) -> Result<RemoteRawCodeAndAbi> {
        self.post_json(
            "/v1/chain/get_raw_code_and_abi",
            &json!({ "account_name": account.trim() }),
        )
        .await
    }

    /// Calls `POST /v1/chain/get_table_by_scope`.
    pub async fn get_table_by_scope(
        &self,
        code: &str,
        table: Option<&str>,
        limit: u32,
    ) -> Result<RemoteTableByScopeResponse> {
        let mut payload = json!({
            "code": code.trim(),
            "limit": limit,
        });
        if let Some(t) = table.map(str::trim).filter(|s| !s.is_empty()) {
            payload["table"] = json!(t);
        }
        self.post_json("/v1/chain/get_table_by_scope", &payload)
            .await
    }

    /// Calls `POST /v1/chain/get_table_rows`.
    pub async fn get_table_rows(
        &self,
        req: &RemoteTableRowsRequest,
    ) -> Result<RemoteTableRowsResponse> {
        self.post_json("/v1/chain/get_table_rows", req).await
    }

    async fn post_json<TReq, TResp>(&self, path: &str, body: &TReq) -> Result<TResp>
    where
        TReq: Serialize + ?Sized,
        TResp: for<'de> Deserialize<'de>,
    {
        let url = format!("{}{}", self.base_url, path);
        let resp = self
            .http
            .post(&url)
            .json(body)
            .send()
            .await
            .with_context(|| format!("POST {url} failed"))?;
        decode_json_response(resp, &url).await
    }
}

async fn decode_json_response<T: for<'de> Deserialize<'de>>(
    resp: reqwest::Response,
    url: &str,
) -> Result<T> {
    let status = resp.status();
    let text = resp
        .text()
        .await
        .with_context(|| format!("reading response body from {url}"))?;
    if !status.is_success() {
        bail!("RPC {url} returned HTTP {status}: {text}");
    }
    serde_json::from_str::<T>(&text)
        .with_context(|| format!("decoding JSON response from {url}: {text}"))
}

/// Pulls a live account's permissions, deployed WASM bytecode, ABI, and requested multi-index table
/// rows from any Antelope `chain_api_plugin` RPC endpoint directly into `sandbox`'s `ChainState`,
/// recording full fork provenance for offline testing and invariant fuzzing.
pub async fn fork_account_into_sandbox(
    sandbox: &mut PlaygroundSandbox,
    rpc_url: &str,
    account: &str,
    tables: &[String],
    max_rows_per_table: usize,
) -> Result<ForkReport> {
    let client = RpcForkClient::new(rpc_url)?;
    let acct_name = parse_name(account)?;
    let acct_str = acct_name.to_string();

    let info = client
        .get_info()
        .await
        .with_context(|| format!("fetching chain info from {rpc_url}"))?;
    let remote_acct = client
        .get_account(&acct_str)
        .await
        .with_context(|| format!("fetching account '{acct_str}' from {rpc_url}"))?;
    let raw_code_abi = client
        .get_raw_code_and_abi(&acct_str)
        .await
        .with_context(|| format!("fetching raw code & ABI for '{acct_str}' from {rpc_url}"))?;

    let wasm = if raw_code_abi.wasm.trim().is_empty() {
        Vec::new()
    } else {
        BASE64_STANDARD
            .decode(raw_code_abi.wasm.trim())
            .with_context(|| format!("decoding base64 WASM for '{acct_str}'"))?
    };
    let abi = if raw_code_abi.abi.trim().is_empty() {
        Vec::new()
    } else {
        BASE64_STANDARD
            .decode(raw_code_abi.abi.trim())
            .with_context(|| format!("decoding base64 ABI for '{acct_str}'"))?
    };
    let abi_json = if abi.is_empty() {
        None
    } else {
        Abieos::new().abi_bin_to_json(&abi).ok()
    };
    let abi_val: Option<Value> = abi_json
        .as_deref()
        .and_then(|s| serde_json::from_str::<Value>(s).ok());
    let mut abi_handle = if abi.is_empty() {
        None
    } else {
        AbiHandle::from_bin(&abi).ok()
    };

    let permissions = convert_remote_permissions(&remote_acct.permissions)?;
    let permissions_imported = permissions.len();

    let mut table_rows: Vec<ImportedTableRow> = Vec::new();
    let mut tables_imported: Vec<String> = Vec::new();

    for table_spec in tables {
        let table_trimmed = table_spec.trim();
        if table_trimmed.is_empty() {
            continue;
        }
        let table_name = parse_name(table_trimmed)?;
        let table_str = table_name.to_string();

        // Discover scopes via `get_table_by_scope`, falling back to the contract's own scope.
        let mut scopes: Vec<String> = match client
            .get_table_by_scope(&acct_str, Some(&table_str), 64)
            .await
        {
            Ok(resp) if !resp.rows.is_empty() => {
                let mut uniq = BTreeSet::new();
                for r in resp.rows {
                    if r.table == table_str {
                        uniq.insert(r.scope);
                    }
                }
                uniq.into_iter().collect()
            }
            _ => Vec::new(),
        };
        if scopes.is_empty() {
            scopes.push(acct_str.clone());
        }

        let table_type_name = abi_val
            .as_ref()
            .and_then(|v| lookup_table_type(v, &table_str));
        let mut table_row_count = 0usize;

        for scope_str in scopes {
            if table_row_count >= max_rows_per_table {
                break;
            }
            let scope_raw = parse_scope_u64(&scope_str)?;
            let mut lower_bound: Option<String> = None;

            while table_row_count < max_rows_per_table {
                let remaining = max_rows_per_table - table_row_count;
                let page_limit = u32::try_from(remaining.min(1_000)).unwrap_or(1_000);
                let page = client
                    .get_table_rows(&RemoteTableRowsRequest {
                        code: acct_str.clone(),
                        scope: scope_str.clone(),
                        table: table_str.clone(),
                        json: false,
                        show_payer: true,
                        limit: page_limit,
                        lower_bound: lower_bound.clone(),
                        upper_bound: None,
                    })
                    .await
                    .with_context(|| {
                        format!(
                            "fetching table rows ({acct_str}::{table_str} scope '{scope_str}') from {rpc_url}"
                        )
                    })?;

                if page.rows.is_empty() {
                    break;
                }

                for (idx, row_val) in page.rows.iter().enumerate() {
                    if table_row_count >= max_rows_per_table {
                        break;
                    }
                    let imported = decode_remote_table_row(
                        row_val,
                        acct_name,
                        scope_raw,
                        table_name,
                        idx as u64,
                        table_type_name.as_deref(),
                        abi_handle.as_mut(),
                    )?;
                    table_rows.push(imported);
                    table_row_count += 1;
                }

                if !page.more || page.next_key.trim().is_empty() {
                    break;
                }
                if lower_bound.as_deref() == Some(page.next_key.trim()) {
                    break;
                }
                lower_bound = Some(page.next_key.trim().to_owned());
            }
        }

        tables_imported.push(table_str);
    }

    let code_hash = if wasm.is_empty() {
        antelope_primitives::Checksum256::ZERO
    } else {
        sha256(&wasm)
    };
    let wasm_bytes = wasm.len();
    let abi_bytes = abi.len();

    let provenance = ForkProvenance {
        rpc_url: client.base_url().to_owned(),
        chain_id: info.chain_id.clone(),
        head_block_num: info.head_block_num,
        forked_accounts: vec![acct_str.clone()],
        rows_imported: table_rows.len(),
    };

    let rows_imported = sandbox.import_forked_account(ForkedAccountImport {
        account: acct_name,
        ram_quota: remote_acct.ram_quota,
        privileged: remote_acct.privileged,
        permissions,
        wasm,
        abi,
        abi_json,
        table_rows,
        provenance,
    })?;

    Ok(ForkReport {
        rpc_url: client.base_url().to_owned(),
        chain_id: info.chain_id,
        head_block_num: info.head_block_num,
        account: acct_str,
        code_hash: code_hash.to_string(),
        wasm_bytes,
        abi_bytes,
        permissions_imported,
        tables_imported,
        rows_imported,
    })
}

fn convert_remote_permissions(perms: &[RemotePermission]) -> Result<Vec<ImportedPermission>> {
    let mut out = Vec::with_capacity(perms.len());
    for perm in perms {
        let perm_name = parse_name(&perm.perm_name)?;
        let parent = if perm.parent.trim().is_empty() {
            Name::EMPTY
        } else {
            parse_name(&perm.parent)?
        };

        let mut keys = Vec::with_capacity(perm.required_auth.keys.len());
        for kw in &perm.required_auth.keys {
            keys.push(KeyWeight {
                key: parse_wire_public_key(&kw.key)?,
                weight: kw.weight,
            });
        }
        keys.sort_by(|a, b| a.key.cmp(&b.key));
        keys.dedup_by(|a, b| a.key == b.key);

        let mut accounts = Vec::with_capacity(perm.required_auth.accounts.len());
        for aw in &perm.required_auth.accounts {
            accounts.push(PermissionLevelWeight {
                permission: PermissionLevel {
                    actor: parse_name(&aw.permission.actor)?,
                    permission: parse_name(&aw.permission.permission)?,
                },
                weight: aw.weight,
            });
        }
        accounts.sort_by_key(|a| a.permission);
        accounts.dedup_by(|a, b| a.permission == b.permission);

        let mut waits = Vec::with_capacity(perm.required_auth.waits.len());
        for ww in &perm.required_auth.waits {
            waits.push(WaitWeight {
                wait_sec: ww.wait_sec,
                weight: ww.weight,
            });
        }
        waits.sort_by_key(|w| w.wait_sec);
        waits.dedup_by_key(|w| w.wait_sec);

        out.push(ImportedPermission {
            perm_name,
            parent,
            required_auth: Authority {
                threshold: perm.required_auth.threshold.max(1),
                keys,
                accounts,
                waits,
            },
        });
    }
    Ok(out)
}

fn lookup_table_type(abi_val: &Value, table_name: &str) -> Option<String> {
    abi_val
        .get("tables")?
        .as_array()?
        .iter()
        .find(|t| t.get("name").and_then(Value::as_str) == Some(table_name))?
        .get("type")?
        .as_str()
        .map(str::to_owned)
}

fn decode_remote_table_row(
    row_val: &Value,
    default_payer: Name,
    scope: u64,
    table: Name,
    fallback_pk: u64,
    table_type_name: Option<&str>,
    abi_handle: Option<&mut AbiHandle>,
) -> Result<ImportedTableRow> {
    let (data_val, payer_name, explicit_pk) = match row_val {
        Value::Object(obj) if obj.contains_key("data") && obj.contains_key("payer") => {
            let payer = obj
                .get("payer")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(parse_name)
                .transpose()?
                .unwrap_or(default_payer);
            let explicit_pk = obj.get("primary_key").and_then(parse_primary_key_value);
            (
                obj.get("data").expect("checked contains_key"),
                payer,
                explicit_pk,
            )
        }
        other => (other, default_payer, None),
    };

    let data_bytes = match data_val {
        Value::String(hex_str) => hex::decode(hex_str.trim())
            .with_context(|| format!("invalid hex row payload in table '{table}': {hex_str}"))?,
        Value::Object(_) => {
            let type_name = table_type_name.ok_or_else(|| {
                anyhow!(
                    "table '{table}' returned JSON row but no ABI table type is available to encode it"
                )
            })?;
            let handle = abi_handle.ok_or_else(|| {
                anyhow!("table '{table}' returned JSON row but contract has no ABI binary loaded")
            })?;
            let row_json = serde_json::to_string(data_val)?;
            handle.json_to_bin(type_name, &row_json).map_err(|e| {
                anyhow!("failed ABI-encoding forked JSON row for {table} ({type_name}): {e}")
            })?
        }
        other => bail!("unsupported table row payload in '{table}': {other}"),
    };

    let primary_key = explicit_pk.unwrap_or_else(|| {
        if data_bytes.len() >= 8 {
            u64::from_le_bytes(data_bytes[0..8].try_into().expect("8 bytes"))
        } else {
            fallback_pk
        }
    });

    Ok(ImportedTableRow {
        scope,
        table,
        primary_key,
        payer: payer_name,
        data: data_bytes,
    })
}

fn parse_primary_key_value(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => {
            let t = s.trim();
            t.parse::<u64>()
                .ok()
                .or_else(|| parse_name(t).ok().map(Name::as_u64))
        }
        _ => None,
    }
}
