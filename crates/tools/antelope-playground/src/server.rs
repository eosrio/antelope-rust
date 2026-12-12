//! Shared live playground runtime (`PlaygroundRuntime` + `PlaygroundHub`) and lightweight
//! pure-Rust Tokio HTTP/1.1 + Server-Sent Events (SSE) server serving the embedded
//! Mission-Control WebUI (`src/ui.html`) and JSON control-plane API.
//!
//! # Architecture & Guarantees
//! - **Single shared state:** Both the stdio MCP server ([`crate::mcp`]) and the HTTP/SSE API
//!   mutate the exact same `Arc<tokio::sync::Mutex<PlaygroundRuntime>>` and emit structured
//!   [`ActivityEvent`]s over a `tokio::sync::broadcast::Sender<ActivityEvent>`, so every AI
//!   agent tool call immediately streams live into the Human Mission-Control WebUI.
//! - **Zero `unsafe` code:** Pure-Rust `tokio::net::TcpListener` HTTP/1.1 parser & SSE writer.
//! - **Zero external assets:** `GET /` embeds `src/ui.html` via `include_str!`, enforced by a
//!   strict loopback Content-Security-Policy with zero external scripts, fonts, or CDNs.
//! - **Local-only access control:** every request must carry a loopback `Host` (or one listed in
//!   [`PlaygroundServerConfig::allowed_hosts`]) for the bound port, which defeats DNS rebinding;
//!   any `Origin` header must be same-origin; no CORS headers are ever emitted; and every `POST`
//!   (all mutating and compile endpoints) requires the per-process session token in the
//!   [`API_TOKEN_HEADER`] header (or `Authorization: Bearer`). The embedded WebUI receives the
//!   token through a `<meta>` tag injected when `GET /` is served to an allowed host.

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use antelope_chain::ExecutionTier;
use antelope_crypto::MeshEphemeralKeyPair;
use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, STANDARD_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Semaphore, broadcast, watch};
use tokio::task::JoinHandle;

use crate::compiler::{CompileError, CompilerCapabilities, ContractCompiler, probe_capabilities};
use crate::fork_rpc::{ForkReport, fork_account_into_sandbox};
use crate::fuzzer::{
    FuzzActionSpec, FuzzConfig, FuzzParamSpec, FuzzReport, InvariantFuzzer, InvariantRule,
};
use crate::sandbox::{
    AccountSummary, ActionAuthorization, ActionRequest, DEFAULT_ACCOUNT_RAM_BYTES, DeployResult,
    ExecutionReport, ExecutionStatus, PlaygroundSandbox, Proposal, ProposalInput, ProposalStatus,
    SandboxConfig, SandboxStatus, SnapshotSummary, TableQueryResult,
};
use crate::templates::{
    ContractTemplate, VAULT_AUDIT_ABI_JSON, all_templates, get_template, vault_audit_rs_template,
    vault_audit_wat_source,
};
use crate::types::{CompileDiagnostic, CompileRequest, CompiledContract, CompilerFrontend};

/// Embedded playground. The website's fonts are compiled into the same binary.
pub const PLAYGROUND_UI_HTML: &str = include_str!("ui.html");
const UI_FONTS: &str = include_str!("../../../../tools/site/assets/fonts.css");
const DM_SANS: &[u8] = include_bytes!("../../../../tools/site/assets/dm-sans.woff2");
const INSTRUMENT_SERIF: &[u8] =
    include_bytes!("../../../../tools/site/assets/instrument-serif.woff2");

/// Request header carrying the per-process API session token required on every `POST`.
pub const API_TOKEN_HEADER: &str = "X-Playground-Token";

/// Placeholder in `ui.html` replaced with the session token when `GET /` is served.
const UI_TOKEN_PLACEHOLDER: &str = "__APG_SESSION_TOKEN__";

/// Minimum length of an operator-supplied API session token.
pub const MIN_API_TOKEN_LEN: usize = 32;

/// Default loopback HTTP/SSE bind address (`127.0.0.1:8787`).
pub const DEFAULT_LISTEN_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8787);

/// Maximum recent activity events retained in memory for UI initial sync.
const MAX_ACTIVITY_LOG: usize = 200;

/// Broadcast channel capacity for live SSE subscribers.
const ACTIVITY_BROADCAST_CAPACITY: usize = 256;

/// Default maximum simultaneous HTTP + SSE connections.
pub const DEFAULT_MAX_CONNECTIONS: usize = 64;

/// Maximum incoming HTTP header block size (`32 KiB`).
const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;

/// Maximum incoming HTTP request body size (`16 MiB`, sufficient for base64 WASM uploads).
const MAX_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Hard read timeout for receiving a single HTTP request.
const HTTP_READ_TIMEOUT: Duration = Duration::from_secs(15);

/// SSE keep-alive comment interval.
const SSE_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);

const SECURITY_HEADERS: &str = concat!(
    "X-Content-Type-Options: nosniff\r\n",
    "X-Frame-Options: DENY\r\n",
    "Referrer-Policy: no-referrer\r\n",
    "Content-Security-Policy: default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'\r\n",
);

// ============================================================================
// Shared Runtime State & Real-Time Activity Stream
// ============================================================================

/// Real-time activity event emitted by every MCP tool call, HTTP API call, or CLI demo step.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivityEvent {
    pub id: u64,
    pub timestamp_ms: u64,
    /// Originator channel (`"mcp"`, `"http"`, `"cli"`, `"demo"`, or `"system"`).
    pub source: String,
    /// Machine-readable event category (`"compile"`, `"deploy"`, `"simulate"`, `"execute"`,
    /// `"fuzz"`, `"fork"`, `"snapshot"`, `"revert"`, `"account_create"`, `"reset"`,
    /// `"table_query"`, `"proposal_queue"`, `"proposal_decide"`, `"demo"`).
    pub kind: String,
    /// Concise human-readable headline for the Mission-Control feed.
    pub summary: String,
    /// Whether the operation succeeded cleanly.
    pub ok: bool,
    /// Optional wall-clock execution duration in microseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elapsed_us: Option<u64>,
    /// Optional chain head block height at event emission.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_num: Option<u32>,
    /// Full structured JSON report (execution trace/diffs, compile diagnostics, fuzz report, etc.).
    pub payload: Value,
}

/// Complete live runtime state shared between stdio MCP and HTTP/SSE Mission-Control WebUI.
pub struct PlaygroundRuntime {
    pub sandbox: PlaygroundSandbox,
    pub compiler: ContractCompiler,
    pub capabilities: CompilerCapabilities,
    pub activity_log: VecDeque<ActivityEvent>,
    pub next_event_id: u64,
}

impl PlaygroundRuntime {
    /// Boots a new deterministic sandbox runtime and probes local compiler toolchain capabilities.
    pub fn new(config: SandboxConfig) -> Result<Self> {
        let sandbox = PlaygroundSandbox::new(config)?;
        let compiler = ContractCompiler::new();
        let capabilities = probe_capabilities();
        Ok(Self {
            sandbox,
            compiler,
            capabilities,
            activity_log: VecDeque::with_capacity(MAX_ACTIVITY_LOG),
            next_event_id: 1,
        })
    }

    /// Appends a bounded activity event into the in-memory history ring and returns it.
    #[allow(clippy::too_many_arguments)]
    pub fn record_activity(
        &mut self,
        source: impl Into<String>,
        kind: impl Into<String>,
        summary: impl Into<String>,
        ok: bool,
        elapsed_us: Option<u64>,
        block_num: Option<u32>,
        payload: Value,
    ) -> ActivityEvent {
        let id = self.next_event_id;
        self.next_event_id = self.next_event_id.saturating_add(1);
        let event = ActivityEvent {
            id,
            timestamp_ms: now_unix_ms(),
            source: source.into(),
            kind: kind.into(),
            summary: summary.into(),
            ok,
            elapsed_us,
            block_num,
            payload,
        };
        if self.activity_log.len() >= MAX_ACTIVITY_LOG {
            self.activity_log.pop_front();
        }
        self.activity_log.push_back(event.clone());
        event
    }

    /// Collects the complete JSON status snapshot for `GET /api/status` and `playground_status`.
    pub fn status_envelope(&self) -> Result<PlaygroundStatusEnvelope> {
        let sandbox = self.sandbox.status()?;
        let snapshots = self.sandbox.list_snapshots();
        let proposals = self.sandbox.list_proposals();
        let pending_proposals = proposals
            .iter()
            .filter(|p| p.status == ProposalStatus::Pending)
            .count();

        let mut deployed_abis = BTreeMap::new();
        for acct in &sandbox.accounts {
            if let Some(abi) = self.sandbox.abi_json(&acct.name) {
                deployed_abis.insert(acct.name.clone(), abi.to_owned());
            }
        }

        let recent_activities: Vec<ActivityEvent> =
            self.activity_log.iter().rev().take(60).cloned().collect();

        Ok(PlaygroundStatusEnvelope {
            sandbox,
            capabilities: self.capabilities.clone(),
            activity_count: self.activity_log.len(),
            pending_proposals,
            snapshots,
            proposals,
            deployed_abis,
            recent_activities,
        })
    }
}

/// Combined status snapshot returned by `GET /api/status`, SSE `init`, and `playground_status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlaygroundStatusEnvelope {
    pub sandbox: SandboxStatus,
    pub capabilities: CompilerCapabilities,
    pub activity_count: usize,
    pub pending_proposals: usize,
    pub snapshots: Vec<SnapshotSummary>,
    pub proposals: Vec<Proposal>,
    pub deployed_abis: BTreeMap<String, String>,
    pub recent_activities: Vec<ActivityEvent>,
}

/// Request payload for resetting the sandbox (`POST /api/reset` & `sandbox_reset`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ResetRequest {
    #[serde(default)]
    pub engine: Option<String>,
    #[serde(default)]
    pub block_interval_ms: Option<u64>,
    #[serde(default)]
    pub chain_name: Option<String>,
}

/// Request payload for creating a sandbox account (`POST /api/account` & `account_create`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateAccountRequest {
    pub name: String,
    #[serde(default)]
    pub ram_bytes: Option<i64>,
}

/// Wire-friendly compilation response returned by `POST /api/compile` & `contract_compile`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompileResponse {
    pub ok: bool,
    pub name: String,
    pub frontend: CompilerFrontend,
    pub code_hash_hex: String,
    pub wasm_bytes_len: usize,
    pub wasm_base64: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub abi_json: Option<String>,
    pub abi_bytes_len: usize,
    pub compile_ms: u64,
    pub mvp_valid: bool,
    pub env_imports: Vec<String>,
    pub uses_floats: bool,
    pub uses_memory_grow: bool,
    pub diagnostics: Vec<CompileDiagnostic>,
}

impl CompileResponse {
    /// Builds a wire-friendly [`CompileResponse`] from a [`CompiledContract`].
    #[must_use]
    pub fn from_compiled(c: &CompiledContract) -> Self {
        Self {
            ok: c.mvp_valid,
            name: c.name.clone(),
            frontend: c.frontend,
            code_hash_hex: c.code_hash_hex.clone(),
            wasm_bytes_len: c.wasm_bytes.len(),
            wasm_base64: BASE64_STANDARD.encode(&c.wasm_bytes),
            abi_json: c.abi_json.clone(),
            abi_bytes_len: c.abi_binary.len(),
            compile_ms: c.compile_ms,
            mvp_valid: c.mvp_valid,
            env_imports: c.env_imports.clone(),
            uses_floats: c.uses_floats,
            uses_memory_grow: c.uses_memory_grow,
            diagnostics: c.diagnostics.clone(),
        }
    }
}

/// Request payload for deploying a contract (`POST /api/deploy` & `contract_deploy`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployRequest {
    pub account: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub frontend: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub wasm_base64: Option<String>,
    #[serde(default)]
    pub wasm_hex: Option<String>,
    #[serde(default)]
    pub abi_json: Option<String>,
    #[serde(default)]
    pub abi_base64: Option<String>,
    #[serde(default)]
    pub auto_create_account: bool,
}

/// Response returned by `POST /api/deploy` & `contract_deploy`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployResponse {
    pub success: bool,
    pub account: String,
    pub code_hash: String,
    pub wasm_bytes: usize,
    pub abi_bytes: usize,
    pub ram_delta_bytes: i64,
    pub tx_id: String,
    pub block_num: u32,
    pub diagnostics: Vec<CompileDiagnostic>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub abi_json: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compile_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env_imports: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl DeployResponse {
    fn from_deploy_result(
        res: DeployResult,
        abi_json: Option<String>,
        compile_ms: Option<u64>,
        env_imports: Option<Vec<String>>,
    ) -> Self {
        Self {
            success: res.success,
            account: res.account,
            code_hash: res.code_hash,
            wasm_bytes: res.wasm_bytes,
            abi_bytes: res.abi_bytes,
            ram_delta_bytes: res.ram_delta_bytes,
            tx_id: res.tx_id,
            block_num: res.block_num,
            diagnostics: res.diagnostics,
            abi_json,
            compile_ms,
            env_imports,
            error: None,
        }
    }
}

/// Flexible action call input accepted by `tx_simulate`, `tx_execute`, `/api/simulate`, and `/api/execute`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionCallInput {
    pub account: String,
    pub action: String,
    #[serde(default)]
    pub actor: Option<String>,
    #[serde(default)]
    pub permission: Option<String>,
    #[serde(default)]
    pub authorization: Vec<ActionAuthorization>,
    #[serde(default)]
    pub args_json: Option<Value>,
    #[serde(default)]
    pub hex_data: Option<String>,
    #[serde(default)]
    pub verify_lockstep: bool,
}

impl ActionCallInput {
    /// Converts this input into the canonical sandbox [`ActionRequest`].
    #[must_use]
    pub fn into_action_request(self) -> ActionRequest {
        let mut authorization = self.authorization;
        if authorization.is_empty()
            && let Some(actor) = self.actor.as_ref().filter(|s| !s.trim().is_empty())
        {
            let perm = self
                .permission
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("active");
            authorization.push(ActionAuthorization::new(actor.trim(), perm));
        }
        ActionRequest {
            account: self.account,
            action: self.action,
            actor: self.actor,
            authorization,
            args_json: self.args_json,
            hex_data: self.hex_data,
            verify_lockstep: self.verify_lockstep,
        }
    }
}

/// Request payload for `POST /api/table` & `table_query`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TableQueryInput {
    pub code: String,
    #[serde(default)]
    pub scope: Option<String>,
    pub table: String,
    #[serde(default)]
    pub limit: Option<u32>,
}

/// Request payload for `POST /api/snapshot`, `POST /api/revert`, `state_snapshot`, `state_revert`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotLabelRequest {
    pub label: String,
}

/// Request payload for `POST /api/fork` & `sandbox_fork_account`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForkRequest {
    pub rpc_url: String,
    pub account: String,
    #[serde(default)]
    pub tables: Vec<String>,
    #[serde(default = "default_fork_max_rows")]
    pub max_rows_per_table: usize,
}

const fn default_fork_max_rows() -> usize {
    100
}

/// Request payload for `POST /api/fuzz` & `invariant_fuzz`.
///
/// Accepts either `"actions"` (MCP schema) or `"action_generators"` ([`FuzzConfig`] schema).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuzzRequest {
    #[serde(default = "default_fuzz_seed")]
    pub seed: u64,
    #[serde(default = "default_fuzz_iterations")]
    pub iterations: usize,
    #[serde(default = "default_fuzz_max_seq_len")]
    pub max_seq_len: usize,
    #[serde(default = "default_fuzz_actors")]
    pub actors: Vec<String>,
    #[serde(default, alias = "action_generators")]
    pub actions: Vec<FuzzActionSpec>,
    #[serde(default)]
    pub invariants: Vec<InvariantRule>,
    #[serde(default = "default_true")]
    pub shrink_counterexample: bool,
}

const fn default_fuzz_seed() -> u64 {
    42
}
const fn default_fuzz_iterations() -> usize {
    50
}
const fn default_fuzz_max_seq_len() -> usize {
    6
}
fn default_fuzz_actors() -> Vec<String> {
    vec!["alice".to_owned(), "bob".to_owned(), "charlie".to_owned()]
}
const fn default_true() -> bool {
    true
}

/// Request payload for `POST /api/proposals` & `proposal_queue`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueProposalRequest {
    pub title: String,
    pub summary: String,
    #[serde(default)]
    pub proposed_by: Option<String>,
    pub target_account: String,
    #[serde(default)]
    pub actions: Vec<ActionRequest>,
    #[serde(default)]
    pub dry_run_report: Option<ExecutionReport>,
    #[serde(default = "default_true")]
    pub auto_dry_run: bool,
    #[serde(default)]
    pub fuzz_summary: Option<Value>,
    #[serde(default)]
    pub metadata: Value,
}

/// Request payload for `POST /api/proposals/{id}/decide`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecideProposalRequest {
    pub approved: bool,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub execute_on_approve: bool,
}

/// Response returned by `POST /api/proposals/{id}/decide`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProposalDecisionResponse {
    #[serde(flatten)]
    pub proposal: Proposal,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub execution_reports: Vec<ExecutionReport>,
}

/// Complete report returned by `POST /api/demo/vault-audit` & `antelope-playground demo`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultAuditDemoReport {
    pub requested_iterations: usize,
    pub frontend_used: CompilerFrontend,
    pub vulnerable_compile_ms: u64,
    pub vulnerable_code_hash: String,
    pub vulnerable_fuzz: FuzzReport,
    pub patched_compile_ms: u64,
    pub patched_code_hash: String,
    pub patched_fuzz: FuzzReport,
    pub deposit_report: ExecutionReport,
    pub proposal: Proposal,
}

/// Cheaply cloneable shared handle coordinating MCP, HTTP/SSE, and CLI access to the
/// single live [`PlaygroundRuntime`] and [`ActivityEvent`] broadcast bus.
#[derive(Clone)]
pub struct PlaygroundHub {
    runtime: Arc<Mutex<PlaygroundRuntime>>,
    events_tx: broadcast::Sender<ActivityEvent>,
}

impl PlaygroundHub {
    /// Boots a new shared [`PlaygroundHub`] from `config`.
    pub fn new(config: SandboxConfig) -> Result<Self> {
        let rt = PlaygroundRuntime::new(config)?;
        let (events_tx, _) = broadcast::channel(ACTIVITY_BROADCAST_CAPACITY);
        Ok(Self {
            runtime: Arc::new(Mutex::new(rt)),
            events_tx,
        })
    }

    /// Wraps an already-constructed `Arc<Mutex<PlaygroundRuntime>>` and broadcast channel.
    #[must_use]
    pub fn from_parts(
        runtime: Arc<Mutex<PlaygroundRuntime>>,
        events_tx: broadcast::Sender<ActivityEvent>,
    ) -> Self {
        Self { runtime, events_tx }
    }

    /// Returns a clone of the shared runtime mutex.
    #[must_use]
    pub fn runtime(&self) -> Arc<Mutex<PlaygroundRuntime>> {
        Arc::clone(&self.runtime)
    }

    /// Returns a clone of the activity broadcast sender.
    #[must_use]
    pub fn events_sender(&self) -> broadcast::Sender<ActivityEvent> {
        self.events_tx.clone()
    }

    /// Subscribes to live [`ActivityEvent`] broadcasts.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<ActivityEvent> {
        self.events_tx.subscribe()
    }

    fn emit_event(&self, event: ActivityEvent) {
        let _ = self.events_tx.send(event);
    }

    /// Returns the full catalog of starter templates (including both patched & vulnerable
    /// `vault_audit_rs` variants).
    #[must_use]
    pub fn catalog_templates() -> Vec<ContractTemplate> {
        let mut list = all_templates();
        list.push(vault_audit_rs_template(true));
        list
    }

    /// Returns the current live sandbox status, compiler capabilities, snapshots, proposals, and recent events.
    pub async fn status(&self) -> Result<PlaygroundStatusEnvelope> {
        let guard = self.runtime.lock().await;
        guard.status_envelope()
    }

    /// Resets the sandbox cleanly, optionally switching execution engine or block interval.
    pub async fn reset(&self, source: &str, req: ResetRequest) -> Result<SandboxStatus> {
        let mut guard = self.runtime.lock().await;
        let current_cfg = guard.sandbox.config().clone();
        let new_tier = match req
            .engine
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(eng) => parse_execution_tier(eng)?,
            None => current_cfg.execution_tier,
        };
        let new_interval = req
            .block_interval_ms
            .unwrap_or(current_cfg.block_interval_ms)
            .clamp(50, 10_000);
        let new_chain_name = req
            .chain_name
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| current_cfg.chain_name.clone());

        let config_changed = new_tier != current_cfg.execution_tier
            || new_interval != current_cfg.block_interval_ms
            || new_chain_name != current_cfg.chain_name;

        let status = if config_changed {
            let new_cfg = SandboxConfig {
                chain_name: new_chain_name,
                block_interval_ms: new_interval,
                execution_tier: new_tier,
                default_ram_bytes: current_cfg.default_ram_bytes,
            };
            guard.sandbox = PlaygroundSandbox::new(new_cfg)?;
            guard.sandbox.status()?
        } else {
            guard.sandbox.reset()?
        };

        let ev = guard.record_activity(
            source,
            "reset",
            format!(
                "Sandbox reset (engine={}, interval={}ms, head=#{})",
                status.engine, status.block_interval_ms, status.head_block_num
            ),
            true,
            None,
            Some(status.head_block_num),
            serde_json::to_value(&status).unwrap_or(Value::Null),
        );
        self.emit_event(ev);
        Ok(status)
    }

    /// Creates a new sandbox account with a deterministic `K1` dev keypair and RAM quota.
    pub async fn create_account(
        &self,
        source: &str,
        req: CreateAccountRequest,
    ) -> Result<AccountSummary> {
        let ram = req.ram_bytes.unwrap_or(DEFAULT_ACCOUNT_RAM_BYTES);
        let mut guard = self.runtime.lock().await;
        let summary = guard.sandbox.create_account(&req.name, ram)?;
        let bn = guard.sandbox.status().ok().map(|s| s.head_block_num);
        let ev = guard.record_activity(
            source,
            "account_create",
            format!(
                "Created account '{}' (RAM quota {} bytes)",
                summary.name, summary.ram_quota_bytes
            ),
            true,
            None,
            bn,
            serde_json::to_value(&summary).unwrap_or(Value::Null),
        );
        self.emit_event(ev);
        Ok(summary)
    }

    /// Compiles and/or validates a smart contract off the async executor without holding the
    /// sandbox lock during subprocess execution.
    pub async fn compile(
        &self,
        source: &str,
        req: CompileRequest,
    ) -> std::result::Result<CompileResponse, CompileError> {
        let compiler = {
            let guard = self.runtime.lock().await;
            guard.compiler.clone()
        };

        let req_clone = req.clone();
        let compile_res = tokio::task::spawn_blocking(move || compiler.compile(&req_clone))
            .await
            .map_err(|e| CompileError {
                code: "COMPILE_TASK_PANIC".to_owned(),
                message: format!("compiler task failed: {e}"),
                diagnostics: Vec::new(),
            })?;

        let mut guard = self.runtime.lock().await;
        let bn = guard.sandbox.status().ok().map(|s| s.head_block_num);

        match compile_res {
            Ok(compiled) => {
                let resp = CompileResponse::from_compiled(&compiled);
                let summary = if resp.mvp_valid {
                    format!(
                        "Compiled '{}' ({:?}) -> {} bytes WASM in {} ms [MVP OK]",
                        resp.name, resp.frontend, resp.wasm_bytes_len, resp.compile_ms
                    )
                } else {
                    format!(
                        "Compiled '{}' ({:?}) -> Spring MVP validation failed ({} diagnostics)",
                        resp.name,
                        resp.frontend,
                        resp.diagnostics.len()
                    )
                };
                let ev = guard.record_activity(
                    source,
                    "compile",
                    summary,
                    resp.mvp_valid,
                    Some(resp.compile_ms.saturating_mul(1_000)),
                    bn,
                    serde_json::to_value(&resp).unwrap_or(Value::Null),
                );
                self.emit_event(ev);
                Ok(resp)
            }
            Err(err) => {
                let ev = guard.record_activity(
                    source,
                    "compile",
                    format!("Compile failed for '{}': {}", req.name, err.message),
                    false,
                    None,
                    bn,
                    serde_json::to_value(&err).unwrap_or(Value::Null),
                );
                self.emit_event(ev);
                Err(err)
            }
        }
    }

    /// Deploys a contract onto `req.account` (auto-compiling `source` + `frontend` when supplied,
    /// or decoding `wasm_base64`/`wasm_hex`).
    pub async fn deploy(&self, source: &str, req: DeployRequest) -> Result<DeployResponse> {
        let mut compile_ms = None;
        let mut env_imports = None;

        let (wasm_bytes, resolved_abi_json, resolved_abi_bin) = if let Some(src) =
            req.source.as_ref().filter(|s| !s.trim().is_empty())
        {
            let frontend = match req.frontend.as_deref() {
                Some(f) if !f.trim().is_empty() => parse_frontend(f)?,
                _ => CompilerFrontend::Rust,
            };
            let name = req
                .name
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| req.account.clone());
            let compile_req = CompileRequest {
                name,
                frontend,
                source: src.clone(),
                abi_json: req.abi_json.clone(),
            };
            let compiler = {
                let guard = self.runtime.lock().await;
                guard.compiler.clone()
            };
            let compile_res = tokio::task::spawn_blocking(move || compiler.compile(&compile_req))
                .await
                .context("compiler worker join failed")?;
            match compile_res {
                Ok(compiled) => {
                    compile_ms = Some(compiled.compile_ms);
                    env_imports = Some(compiled.env_imports.clone());
                    if !compiled.mvp_valid {
                        let mut guard = self.runtime.lock().await;
                        let bn = guard
                            .sandbox
                            .status()
                            .ok()
                            .map(|s| s.head_block_num)
                            .unwrap_or(0);
                        let resp = DeployResponse {
                            success: false,
                            account: req.account.clone(),
                            code_hash: compiled.code_hash_hex.clone(),
                            wasm_bytes: compiled.wasm_bytes.len(),
                            abi_bytes: compiled.abi_binary.len(),
                            ram_delta_bytes: 0,
                            tx_id: String::new(),
                            block_num: bn,
                            diagnostics: compiled.diagnostics,
                            abi_json: compiled.abi_json,
                            compile_ms,
                            env_imports,
                            error: Some(
                                "compiled WASM failed Spring (0, 0) MVP validation".to_owned(),
                            ),
                        };
                        let ev = guard.record_activity(
                            source,
                            "deploy",
                            format!("Deploy '{}' rejected by Spring MVP validator", req.account),
                            false,
                            compile_ms.map(|ms| ms.saturating_mul(1_000)),
                            Some(bn),
                            serde_json::to_value(&resp).unwrap_or(Value::Null),
                        );
                        self.emit_event(ev);
                        return Ok(resp);
                    }
                    (compiled.wasm_bytes, compiled.abi_json, compiled.abi_binary)
                }
                Err(err) => {
                    let mut guard = self.runtime.lock().await;
                    let bn = guard
                        .sandbox
                        .status()
                        .ok()
                        .map(|s| s.head_block_num)
                        .unwrap_or(0);
                    let resp = DeployResponse {
                        success: false,
                        account: req.account.clone(),
                        code_hash: String::new(),
                        wasm_bytes: 0,
                        abi_bytes: 0,
                        ram_delta_bytes: 0,
                        tx_id: String::new(),
                        block_num: bn,
                        diagnostics: err.diagnostics,
                        abi_json: None,
                        compile_ms: None,
                        env_imports: None,
                        error: Some(err.message.clone()),
                    };
                    let ev = guard.record_activity(
                        source,
                        "deploy",
                        format!("Deploy '{}' compile error: {}", req.account, err.message),
                        false,
                        None,
                        Some(bn),
                        serde_json::to_value(&resp).unwrap_or(Value::Null),
                    );
                    self.emit_event(ev);
                    return Ok(resp);
                }
            }
        } else if let Some(b64) = req.wasm_base64.as_deref().filter(|s| !s.trim().is_empty()) {
            let wasm = decode_base64_flexible(b64).context("decoding wasm_base64")?;
            let abi_bin = match req.abi_base64.as_deref().filter(|s| !s.trim().is_empty()) {
                Some(a) => decode_base64_flexible(a).context("decoding abi_base64")?,
                None => Vec::new(),
            };
            (wasm, req.abi_json.clone(), abi_bin)
        } else if let Some(hx) = req.wasm_hex.as_deref().filter(|s| !s.trim().is_empty()) {
            let cleaned: String = hx.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            let trimmed = cleaned
                .strip_prefix("0x")
                .or_else(|| cleaned.strip_prefix("0X"))
                .unwrap_or(&cleaned);
            let wasm = hex::decode(trimmed).context("decoding wasm_hex")?;
            let abi_bin = match req.abi_base64.as_deref().filter(|s| !s.trim().is_empty()) {
                Some(a) => decode_base64_flexible(a).context("decoding abi_base64")?,
                None => Vec::new(),
            };
            (wasm, req.abi_json.clone(), abi_bin)
        } else {
            bail!(
                "contract_deploy requires either `source` (+ `frontend`), `wasm_base64`, or `wasm_hex`"
            );
        };

        let mut guard = self.runtime.lock().await;
        if req.auto_create_account && !guard.sandbox.has_account(&req.account) {
            guard
                .sandbox
                .create_account(&req.account, DEFAULT_ACCOUNT_RAM_BYTES)?;
        }

        let res = guard.sandbox.deploy_contract(
            &req.account,
            &wasm_bytes,
            resolved_abi_json.as_deref(),
            &resolved_abi_bin,
        )?;
        let stored_abi = guard
            .sandbox
            .abi_json(&req.account)
            .map(str::to_owned)
            .or(resolved_abi_json);

        let resp = DeployResponse::from_deploy_result(res, stored_abi, compile_ms, env_imports);
        let summary = if resp.success {
            format!(
                "Deployed '{}' ({} B WASM, {} B ABI, RAM {:+} B) at #{}",
                resp.account, resp.wasm_bytes, resp.abi_bytes, resp.ram_delta_bytes, resp.block_num
            )
        } else {
            format!(
                "Deploy '{}' failed ({} diagnostics)",
                resp.account,
                resp.diagnostics.len()
            )
        };
        let ev = guard.record_activity(
            source,
            "deploy",
            summary,
            resp.success,
            compile_ms.map(|ms| ms.saturating_mul(1_000)),
            Some(resp.block_num),
            serde_json::to_value(&resp).unwrap_or(Value::Null),
        );
        self.emit_event(ev);
        Ok(resp)
    }

    /// Simulates an action speculatively (ZERO persistent state mutation).
    pub async fn simulate(&self, source: &str, req: ActionCallInput) -> Result<ExecutionReport> {
        let action_req = req.into_action_request();
        let label = format!("{}::{}", action_req.account, action_req.action);
        let mut guard = self.runtime.lock().await;
        let report = guard.sandbox.simulate_action(action_req)?;
        let ok = report.status == ExecutionStatus::Executed;
        let summary = format!(
            "Simulate {label} -> {:?} ({} us, {} diffs{})",
            report.status,
            report.elapsed_us,
            report.state_diffs.len(),
            if report.lockstep_verified {
                ", wasmi==winch"
            } else {
                ""
            }
        );
        let ev = guard.record_activity(
            source,
            "simulate",
            summary,
            ok,
            Some(report.elapsed_us),
            Some(report.block_num),
            serde_json::to_value(&report).unwrap_or(Value::Null),
        );
        self.emit_event(ev);
        Ok(report)
    }

    /// Executes an action and commits a deterministic Savanna block.
    pub async fn execute(&self, source: &str, req: ActionCallInput) -> Result<ExecutionReport> {
        let action_req = req.into_action_request();
        let label = format!("{}::{}", action_req.account, action_req.action);
        let mut guard = self.runtime.lock().await;
        let report = guard.sandbox.execute_action(action_req)?;
        let ok = report.status == ExecutionStatus::Executed;
        let summary = format!(
            "Execute {label} -> {:?} at #{} ({} us, {} diffs{})",
            report.status,
            report.block_num,
            report.elapsed_us,
            report.state_diffs.len(),
            if report.lockstep_verified {
                ", wasmi==winch"
            } else {
                ""
            }
        );
        let ev = guard.record_activity(
            source,
            "execute",
            summary,
            ok,
            Some(report.elapsed_us),
            Some(report.block_num),
            serde_json::to_value(&report).unwrap_or(Value::Null),
        );
        self.emit_event(ev);
        Ok(report)
    }

    /// Queries primary-index rows of a contract table.
    pub async fn query_table(
        &self,
        source: &str,
        req: TableQueryInput,
        record_event: bool,
    ) -> Result<TableQueryResult> {
        let scope = req
            .scope
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&req.code)
            .to_owned();
        let limit = req.limit.unwrap_or(100).clamp(1, 1_000);

        let mut guard = self.runtime.lock().await;
        let result = guard
            .sandbox
            .query_table(&req.code, &scope, &req.table, limit)?;
        if record_event {
            let bn = guard.sandbox.status().ok().map(|s| s.head_block_num);
            let ev = guard.record_activity(
                source,
                "table_query",
                format!(
                    "Queried {}::{} (scope '{}') -> {} rows",
                    result.code,
                    result.table,
                    result.scope,
                    result.rows.len()
                ),
                true,
                None,
                bn,
                serde_json::to_value(&result).unwrap_or(Value::Null),
            );
            self.emit_event(ev);
        }
        Ok(result)
    }

    /// Lists saved time-travel snapshots in chronological creation order.
    pub async fn list_snapshots(&self) -> Vec<SnapshotSummary> {
        let guard = self.runtime.lock().await;
        guard.sandbox.list_snapshots()
    }

    /// Captures a named time-travel snapshot of the sandbox.
    pub async fn take_snapshot(&self, source: &str, label: &str) -> Result<SnapshotSummary> {
        let mut guard = self.runtime.lock().await;
        let snap = guard.sandbox.take_snapshot(label)?;
        let ev = guard.record_activity(
            source,
            "snapshot",
            format!(
                "Snapshot '{}' captured at #{} ({} state entries)",
                snap.label, snap.block_num, snap.state_entries
            ),
            true,
            None,
            Some(snap.block_num),
            serde_json::to_value(&snap).unwrap_or(Value::Null),
        );
        self.emit_event(ev);
        Ok(snap)
    }

    /// Reverts the sandbox to a previously captured named snapshot.
    pub async fn revert_snapshot(&self, source: &str, label: &str) -> Result<SandboxStatus> {
        let mut guard = self.runtime.lock().await;
        let status = guard.sandbox.revert_snapshot(label)?;
        let ev = guard.record_activity(
            source,
            "revert",
            format!(
                "Reverted to snapshot '{}' (head #{})",
                label.trim(),
                status.head_block_num
            ),
            true,
            None,
            Some(status.head_block_num),
            serde_json::to_value(&status).unwrap_or(Value::Null),
        );
        self.emit_event(ev);
        Ok(status)
    }

    /// Lazily forks live account code, ABI, permissions, and table rows from an Antelope RPC endpoint.
    pub async fn fork_account(&self, source: &str, req: ForkRequest) -> Result<ForkReport> {
        let max_rows = req.max_rows_per_table.clamp(1, 5_000);
        let mut guard = self.runtime.lock().await;
        let report = fork_account_into_sandbox(
            &mut guard.sandbox,
            &req.rpc_url,
            &req.account,
            &req.tables,
            max_rows,
        )
        .await?;
        let bn = guard.sandbox.status().ok().map(|s| s.head_block_num);
        let ev = guard.record_activity(
            source,
            "fork",
            format!(
                "Forked '{}' from {} (#{}): {} B WASM, {} rows",
                report.account,
                report.rpc_url,
                report.head_block_num,
                report.wasm_bytes,
                report.rows_imported
            ),
            true,
            None,
            bn,
            serde_json::to_value(&report).unwrap_or(Value::Null),
        );
        self.emit_event(ev);
        Ok(report)
    }

    /// Runs the deterministic [`InvariantFuzzer`] off-thread via `spawn_blocking` while preserving
    /// baseline state cleanly upon completion.
    pub async fn fuzz(&self, source: &str, req: FuzzRequest) -> Result<FuzzReport> {
        let cfg = FuzzConfig {
            seed: req.seed,
            iterations: req.iterations.clamp(1, 10_000),
            max_seq_len: req.max_seq_len.min(64),
            actors: req.actors,
            action_generators: req.actions,
            invariants: req.invariants,
            shrink_counterexample: req.shrink_counterexample,
        };

        let owned_guard = Arc::clone(&self.runtime).lock_owned().await;
        let (mut guard, fuzz_res) = tokio::task::spawn_blocking(move || {
            let mut g = owned_guard;
            let r = InvariantFuzzer::run(&mut g.sandbox, &cfg);
            (g, r)
        })
        .await
        .context("fuzzer worker task panicked")?;

        let report = fuzz_res?;
        let bn = guard.sandbox.status().ok().map(|s| s.head_block_num);
        let summary = if report.passed {
            format!(
                "Invariant fuzz PASSED ({} iters, {} actions, {} ms, seed={})",
                report.iterations_run,
                report.total_actions_executed,
                report.elapsed_ms,
                report.seed
            )
        } else {
            let reason = report
                .counterexample
                .as_ref()
                .map(|c| c.violation.reason.as_str())
                .unwrap_or("invariant violated");
            format!(
                "Invariant fuzz CAUGHT EXPLOIT (iter {}, shrunk len {}): {}",
                report
                    .counterexample
                    .as_ref()
                    .map_or(0, |c| c.failing_iteration),
                report
                    .counterexample
                    .as_ref()
                    .map_or(0, |c| c.minimized_sequence_len),
                reason
            )
        };
        let ev = guard.record_activity(
            source,
            "fuzz",
            summary,
            report.passed,
            Some(report.elapsed_ms.saturating_mul(1_000)),
            bn,
            serde_json::to_value(&report).unwrap_or(Value::Null),
        );
        self.emit_event(ev);
        Ok(report)
    }

    /// Lists all queued human-approval gate proposals.
    pub async fn list_proposals(&self) -> Vec<Proposal> {
        let guard = self.runtime.lock().await;
        guard.sandbox.list_proposals()
    }

    /// Looks up a single proposal by ID.
    pub async fn get_proposal(&self, id: &str) -> Option<Proposal> {
        let guard = self.runtime.lock().await;
        guard.sandbox.get_proposal(id).cloned()
    }

    /// Queues a human-approval gate proposal (auto-running a zero-mutation dry-run simulation on
    /// the first action when `dry_run_report` is omitted and `auto_dry_run` is true).
    pub async fn queue_proposal(
        &self,
        source: &str,
        req: QueueProposalRequest,
    ) -> Result<Proposal> {
        let mut guard = self.runtime.lock().await;
        let dry_run_report = if req.dry_run_report.is_some() {
            req.dry_run_report
        } else if req.auto_dry_run
            && let Some(first) = req.actions.first()
        {
            guard.sandbox.simulate_action(first.clone()).ok()
        } else {
            None
        };

        let proposed_by = req
            .proposed_by
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                if source == "mcp" {
                    "ai-agent".to_owned()
                } else {
                    "operator".to_owned()
                }
            });

        let proposal = guard.sandbox.queue_proposal(ProposalInput {
            title: req.title,
            summary: req.summary,
            proposed_by,
            target_account: req.target_account,
            actions: req.actions,
            dry_run_report,
            fuzz_summary: req.fuzz_summary,
            metadata: req.metadata,
        });
        let bn = guard.sandbox.status().ok().map(|s| s.head_block_num);
        let ev = guard.record_activity(
            source,
            "proposal_queue",
            format!(
                "Queued proposal {} '{}' on '{}' (awaiting human approval)",
                proposal.id, proposal.input.title, proposal.input.target_account
            ),
            true,
            None,
            bn,
            serde_json::to_value(&proposal).unwrap_or(Value::Null),
        );
        self.emit_event(ev);
        Ok(proposal)
    }

    /// Records a human operator's approval or rejection decision on a queued proposal.
    pub async fn decide_proposal(
        &self,
        source: &str,
        id: &str,
        req: DecideProposalRequest,
    ) -> Result<ProposalDecisionResponse> {
        let mut guard = self.runtime.lock().await;
        let proposal = guard
            .sandbox
            .decide_proposal(id, req.approved, req.note.clone())?;

        let mut execution_reports = Vec::new();
        if req.approved && req.execute_on_approve {
            for act in &proposal.input.actions {
                let rep = guard.sandbox.execute_action(act.clone())?;
                execution_reports.push(rep);
            }
        }

        let bn = guard.sandbox.status().ok().map(|s| s.head_block_num);
        let verdict = if req.approved { "APPROVED" } else { "REJECTED" };
        let resp = ProposalDecisionResponse {
            proposal: proposal.clone(),
            execution_reports,
        };
        let ev = guard.record_activity(
            source,
            "proposal_decide",
            format!(
                "Proposal {} {} by human operator{}",
                proposal.id,
                verdict,
                req.note
                    .as_deref()
                    .filter(|n| !n.trim().is_empty())
                    .map(|n| format!(": {n}"))
                    .unwrap_or_default()
            ),
            req.approved,
            None,
            bn,
            serde_json::to_value(&resp).unwrap_or(Value::Null),
        );
        self.emit_event(ev);
        Ok(resp)
    }

    /// Executes the full interactive Vault Security Audit Demo:
    /// 1. Resets the sandbox cleanly.
    /// 2. Compiles & deploys the **vulnerable** `vault_audit_rs` contract (missing `require_auth`
    ///    in `withdraw`) — using real `rustc` when `wasm32-unknown-unknown` is ready, or WAT fallback.
    /// 3. Runs `InvariantFuzzer` which catches `bob` stealing `alice`'s deposit and shrinks the
    ///    minimal counterexample!
    /// 4. Captures a pre-patch snapshot, compiles & deploys the **patched** variant enforcing
    ///    `require_auth(owner)`, executes a verified `deposit` with lockstep verification, and
    ///    proves 100% invariant pass!
    /// 5. Queues an audited proposal into the Human Approval Gate with dry-run diffs & fuzz proof.
    pub async fn run_vault_audit_demo(&self, source: &str) -> Result<VaultAuditDemoReport> {
        let rust_ready = {
            let g = self.runtime.lock().await;
            g.capabilities.rust_frontend_ready
        };
        let frontend = if rust_ready {
            CompilerFrontend::Rust
        } else {
            CompilerFrontend::Wat
        };
        let frontend_str = match frontend {
            CompilerFrontend::Rust => "rust",
            CompilerFrontend::Wat => "wat",
            CompilerFrontend::CppCdt => "cpp_cdt",
            CompilerFrontend::RawWasm => "raw_wasm",
        };

        self.reset(source, ResetRequest::default()).await?;

        let (vuln_src, safe_src, abi_json) = if rust_ready {
            let v = vault_audit_rs_template(true);
            let s = vault_audit_rs_template(false);
            (v.source, s.source, v.abi_json)
        } else {
            (
                vault_audit_wat_source(true),
                vault_audit_wat_source(false),
                VAULT_AUDIT_ABI_JSON.to_owned(),
            )
        };

        // Step 1: Compile + deploy vulnerable vault
        let vuln_deploy = self
            .deploy(
                source,
                DeployRequest {
                    account: "dev".to_owned(),
                    name: Some("vault_audit_vulnerable".to_owned()),
                    frontend: Some(frontend_str.to_owned()),
                    source: Some(vuln_src),
                    wasm_base64: None,
                    wasm_hex: None,
                    abi_json: Some(abi_json.clone()),
                    abi_base64: None,
                    auto_create_account: false,
                },
            )
            .await?;
        if !vuln_deploy.success {
            bail!(
                "failed deploying vulnerable vault demo: {:?} {:?}",
                vuln_deploy.error,
                vuln_deploy.diagnostics
            );
        }

        self.take_snapshot(source, "pre-audit-vulnerable").await?;

        let fuzz_req = build_vault_audit_fuzz_request("dev", 42, 40);

        // Step 2: Fuzz vulnerable contract -> MUST catch unauthorized withdraw!
        let vulnerable_fuzz = self.fuzz(source, fuzz_req.clone()).await?;
        let expected_failure = vulnerable_fuzz
            .counterexample
            .as_ref()
            .is_some_and(|example| {
                matches!(&example.violation.invariant,
                InvariantRule::ActionMustReject { account, action, forbidden_actor, .. }
                    if account == "dev" && action == "withdraw" && forbidden_actor == "bob")
            });
        if vulnerable_fuzz.passed || !expected_failure {
            bail!("demo did not reproduce the unauthorized withdrawal");
        }

        // Step 3: Compile + deploy patched vault
        let patched_deploy = self
            .deploy(
                source,
                DeployRequest {
                    account: "dev".to_owned(),
                    name: Some("vault_audit_patched".to_owned()),
                    frontend: Some(frontend_str.to_owned()),
                    source: Some(safe_src),
                    wasm_base64: None,
                    wasm_hex: None,
                    abi_json: Some(abi_json),
                    abi_base64: None,
                    auto_create_account: false,
                },
            )
            .await?;
        if !patched_deploy.success {
            bail!(
                "failed deploying patched vault demo: {:?} {:?}",
                patched_deploy.error,
                patched_deploy.diagnostics
            );
        }

        // Step 4: Execute verified deposit with Wasmi == Winch lockstep check
        let deposit_report = self
            .execute(
                source,
                ActionCallInput {
                    account: "dev".to_owned(),
                    action: "deposit".to_owned(),
                    actor: Some("alice".to_owned()),
                    permission: Some("active".to_owned()),
                    authorization: Vec::new(),
                    args_json: Some(json!({ "owner": "alice", "amount": 250 })),
                    hex_data: None,
                    verify_lockstep: true,
                },
            )
            .await?;

        if deposit_report.status != ExecutionStatus::Executed || !deposit_report.lockstep_verified {
            bail!("demo deposit failed lockstep verification");
        }

        // Step 5: Re-run exact same fuzzer against patched contract -> 100% PASS!
        let requested_iterations = fuzz_req.iterations;
        let patched_fuzz = self.fuzz(source, fuzz_req).await?;
        if !patched_fuzz.passed || patched_fuzz.iterations_run != requested_iterations {
            bail!("patched vault failed or did not complete the requested fuzz iterations");
        }
        self.take_snapshot(source, "post-patch-verified").await?;

        // Step 6: Queue audited release proposal for human sign-off
        let proposal = self
            .queue_proposal(
                source,
                QueueProposalRequest {
                    title: "Promote Patched Vault Contract (CVE-VAULT-AUTH Fix)".to_owned(),
                    summary: format!(
                        "Fixed missing require_auth(owner) in dev::withdraw caught by deterministic InvariantFuzzer (seed=42). Patched build ({}) passed {}/{} fuzz iterations with 0 violations and lockstep Wasmi==Winch parity.",
                        &patched_deploy.code_hash[..12.min(patched_deploy.code_hash.len())],
                        patched_fuzz.iterations_run,
                        requested_iterations
                    ),
                    proposed_by: Some("audit-agent".to_owned()),
                    target_account: "dev".to_owned(),
                    actions: vec![
                        ActionRequest::json(
                            "dev",
                            "withdraw",
                            "alice",
                            json!({ "owner": "alice", "amount": 50 }),
                        )
                        .with_lockstep(),
                    ],
                    dry_run_report: None,
                    auto_dry_run: true,
                    fuzz_summary: Some(json!({
                        "vulnerable_passed": vulnerable_fuzz.passed,
                        "patched_passed": patched_fuzz.passed,
                        "iterations_run": patched_fuzz.iterations_run,
                        "total_actions_executed": patched_fuzz.total_actions_executed,
                        "seed": patched_fuzz.seed,
                    })),
                    metadata: json!({
                        "vulnerable_code_hash": vuln_deploy.code_hash,
                        "patched_code_hash": patched_deploy.code_hash,
                        "frontend": frontend_str,
                    }),
                },
            )
            .await?;

        Ok(VaultAuditDemoReport {
            requested_iterations,
            frontend_used: frontend,
            vulnerable_compile_ms: vuln_deploy.compile_ms.unwrap_or(0),
            vulnerable_code_hash: vuln_deploy.code_hash,
            vulnerable_fuzz,
            patched_compile_ms: patched_deploy.compile_ms.unwrap_or(0),
            patched_code_hash: patched_deploy.code_hash,
            patched_fuzz,
            deposit_report,
            proposal,
        })
    }
}

/// Builds the canonical Vault Security Audit [`FuzzRequest`] checking non-negative balances,
/// unauthorized withdrawal rejection (`bob` stealing `alice`'s balance), and zero WASM traps.
#[must_use]
pub fn build_vault_audit_fuzz_request(account: &str, seed: u64, iterations: usize) -> FuzzRequest {
    let mut deposit_params = BTreeMap::new();
    deposit_params.insert("owner".to_owned(), FuzzParamSpec::Actor);
    deposit_params.insert(
        "amount".to_owned(),
        FuzzParamSpec::IntRange { min: 10, max: 200 },
    );

    let mut withdraw_params = BTreeMap::new();
    withdraw_params.insert("owner".to_owned(), FuzzParamSpec::AnyActor);
    withdraw_params.insert(
        "amount".to_owned(),
        FuzzParamSpec::IntRange { min: 1, max: 100 },
    );

    FuzzRequest {
        seed,
        iterations,
        max_seq_len: 5,
        actors: vec!["alice".to_owned(), "bob".to_owned(), "charlie".to_owned()],
        actions: vec![
            FuzzActionSpec {
                account: account.to_owned(),
                action: "deposit".to_owned(),
                actors: vec!["alice".to_owned(), "bob".to_owned()],
                params: deposit_params,
                weight: 3,
            },
            FuzzActionSpec {
                account: account.to_owned(),
                action: "withdraw".to_owned(),
                actors: vec!["alice".to_owned(), "bob".to_owned()],
                params: withdraw_params,
                weight: 2,
            },
        ],
        invariants: vec![
            InvariantRule::TableFieldNonNegative {
                code: account.to_owned(),
                scope: account.to_owned(),
                table: "balances".to_owned(),
                field: "balance".to_owned(),
            },
            InvariantRule::ActionMustReject {
                account: account.to_owned(),
                action: "withdraw".to_owned(),
                forbidden_actor: "bob".to_owned(),
                args_json: json!({ "owner": "alice", "amount": 10 }),
            },
            InvariantRule::NoUnexpectedTraps,
        ],
        shrink_counterexample: true,
    }
}

/// Parses a CLI/API execution engine string (`"winch"`, `"wasmi"`, `"lockstep"`, `"cranelift"`, `"tiered"`).
pub fn parse_execution_tier(raw: &str) -> Result<ExecutionTier> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "winch" => Ok(ExecutionTier::Winch),
        "wasmi" => Ok(ExecutionTier::Wasmi),
        "lockstep" => Ok(ExecutionTier::Lockstep),
        "cranelift" => Ok(ExecutionTier::Cranelift),
        "tiered" => Ok(ExecutionTier::Tiered),
        other => bail!(
            "unsupported execution engine '{other}' (expected 'winch', 'wasmi', or 'lockstep')"
        ),
    }
}

/// Parses a CLI/API compiler frontend string (`"rust"`, `"wat"`, `"cpp_cdt"` / `"cpp-cdt"`, `"raw_wasm"` / `"raw-wasm"`).
pub fn parse_frontend(raw: &str) -> Result<CompilerFrontend> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "rust" | "rs" => Ok(CompilerFrontend::Rust),
        "wat" => Ok(CompilerFrontend::Wat),
        "cpp_cdt" | "cpp-cdt" | "cpp" | "cdt" => Ok(CompilerFrontend::CppCdt),
        "raw_wasm" | "raw-wasm" | "wasm" => Ok(CompilerFrontend::RawWasm),
        other => bail!(
            "unsupported compiler frontend '{other}' (expected 'rust', 'wat', 'cpp_cdt', or 'raw_wasm')"
        ),
    }
}

fn decode_base64_flexible(input: &str) -> Result<Vec<u8>> {
    let compact: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    BASE64_STANDARD
        .decode(&compact)
        .or_else(|_| STANDARD_NO_PAD.decode(&compact))
        .map_err(|e| anyhow!("invalid base64 payload: {e}"))
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

// ============================================================================
// Pure-Rust Tokio HTTP/1.1 + SSE Server
// ============================================================================

/// Configuration for [`PlaygroundServer::bind`].
#[derive(Debug, Clone)]
pub struct PlaygroundServerConfig {
    /// Local TCP listen address (defaults to `127.0.0.1:8787`).
    pub listen_addr: SocketAddr,
    /// Maximum simultaneous HTTP + SSE connections.
    pub max_connections: usize,
    /// Extra `Host` header values accepted besides the loopback names (`localhost`, `127.0.0.1`,
    /// `[::1]`). An entry without a port (`devbox.example`) is accepted on the bound port; an
    /// entry with a port (`devbox.example:443`) must match exactly. IPv6 literals need brackets.
    pub allowed_hosts: Vec<String>,
    /// Fixed API session token (at least [`MIN_API_TOKEN_LEN`] chars of `[A-Za-z0-9._~-]`).
    /// `None` generates a fresh random token per process.
    pub session_token: Option<String>,
}

impl Default for PlaygroundServerConfig {
    fn default() -> Self {
        Self::new(DEFAULT_LISTEN_ADDR)
    }
}

impl PlaygroundServerConfig {
    /// Creates a [`PlaygroundServerConfig`] bound to `listen_addr`.
    #[must_use]
    pub const fn new(listen_addr: SocketAddr) -> Self {
        Self {
            listen_addr,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            allowed_hosts: Vec::new(),
            session_token: None,
        }
    }
}

/// Running handle for [`PlaygroundServer`].
pub struct PlaygroundServerHandle {
    local_addr: SocketAddr,
    session_token: String,
    shutdown_tx: watch::Sender<bool>,
    accept_task: Option<JoinHandle<()>>,
}

impl PlaygroundServerHandle {
    /// Bound local socket address of the HTTP/SSE server.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// API session token that every `POST` must present in [`API_TOKEN_HEADER`].
    #[must_use]
    pub fn session_token(&self) -> &str {
        &self.session_token
    }

    /// Signals graceful shutdown to the accept loop and all active SSE streams.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Signals shutdown and awaits teardown of the accept loop task.
    pub async fn wait_stopped(mut self) {
        self.shutdown();
        if let Some(task) = self.accept_task.take() {
            let _ = task.await;
        }
    }
}

/// Pure-Rust Tokio HTTP/1.1 + SSE Mission-Control server.
pub struct PlaygroundServer;

impl PlaygroundServer {
    /// Binds the TCP listener and spawns the background HTTP/SSE connection accept loop.
    pub async fn bind(
        config: PlaygroundServerConfig,
        hub: PlaygroundHub,
    ) -> Result<PlaygroundServerHandle> {
        let listener = TcpListener::bind(config.listen_addr)
            .await
            .with_context(|| {
                format!(
                    "failed binding antelope-playground HTTP/SSE server on {}",
                    config.listen_addr
                )
            })?;
        let local_addr = listener.local_addr()?;
        let session_token = match config.session_token {
            Some(t) => {
                validate_session_token(&t)?;
                t
            }
            None => generate_session_token(),
        };
        let policy = Arc::new(HttpAccessPolicy::new(
            local_addr,
            &config.allowed_hosts,
            session_token.clone(),
        )?);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let conn_sem = Arc::new(Semaphore::new(config.max_connections.max(1)));

        let accept_task = tokio::spawn(async move {
            loop {
                let stream = tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    accepted = listener.accept() => match accepted {
                        Ok((s, _)) => s,
                        Err(_) => continue,
                    }
                };

                let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let conn_hub = hub.clone();
                let conn_shutdown = shutdown_rx.clone();
                let conn_policy = Arc::clone(&policy);
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ =
                        handle_http_connection(stream, conn_hub, conn_policy, conn_shutdown).await;
                });
            }
        });

        Ok(PlaygroundServerHandle {
            local_addr,
            session_token,
            shutdown_tx,
            accept_task: Some(accept_task),
        })
    }
}

/// Generates a 256-bit random API session token (lowercase hex) from OS CSPRNG entropy.
fn generate_session_token() -> String {
    // Two independent OS-random X25519 secrets; their public keys are uniformly distributed and
    // hashing both yields 256 bits of token material without adding an RNG dependency.
    let a = MeshEphemeralKeyPair::generate();
    let b = MeshEphemeralKeyPair::generate();
    let mut h = Sha256::new();
    h.update(b"antelope-playground-api-session-token-v1");
    h.update(a.public_bytes());
    h.update(b.public_bytes());
    hex::encode(h.finalize())
}

fn validate_session_token(token: &str) -> Result<()> {
    if token.len() < MIN_API_TOKEN_LEN {
        bail!(
            "API session token must be at least {MIN_API_TOKEN_LEN} characters; omit it to generate a random per-process token"
        );
    }
    if !token
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
    {
        bail!("API session token may only contain ASCII letters, digits, '-', '_', '.' and '~'");
    }
    Ok(())
}

/// Constant-time byte comparison (length is not secret: tokens have a fixed public length).
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

/// Per-server Host/Origin/token access policy (PRR-085).
struct HttpAccessPolicy {
    /// Lowercase `host[:port]` values accepted in the `Host` header.
    allowed_authorities: Vec<String>,
    session_token: String,
    /// `ui.html` with the session token injected.
    ui_html: String,
}

impl HttpAccessPolicy {
    fn new(local_addr: SocketAddr, extra_hosts: &[String], session_token: String) -> Result<Self> {
        let port = local_addr.port();
        let mut names: Vec<String> = vec![
            "localhost".to_owned(),
            "127.0.0.1".to_owned(),
            "[::1]".to_owned(),
        ];
        // A specific (non-wildcard) bind IP is safe to accept as a literal: DNS rebinding always
        // presents the attacker's host name, never the IP literal.
        let ip = local_addr.ip();
        if !ip.is_unspecified() {
            names.push(match ip {
                IpAddr::V4(v4) => v4.to_string(),
                IpAddr::V6(v6) => format!("[{v6}]"),
            });
        }

        let mut allowed_authorities = Vec::new();
        for name in &names {
            allowed_authorities.push(format!("{name}:{port}"));
            if port == 80 {
                allowed_authorities.push(name.clone());
            }
        }
        for raw in extra_hosts {
            let entry = raw.trim().to_ascii_lowercase();
            if entry.is_empty() {
                continue;
            }
            if entry.contains(['/', '*', ' ', '@']) {
                bail!(
                    "invalid allowed host '{raw}': expected a host name or host:port (IPv6 in brackets), without scheme or wildcards"
                );
            }
            if authority_has_port(&entry) {
                allowed_authorities.push(entry);
            } else {
                if port == 80 {
                    allowed_authorities.push(entry.clone());
                }
                allowed_authorities.push(format!("{entry}:{port}"));
            }
        }

        let ui_html = PLAYGROUND_UI_HTML
            .replace("/* PLAYGROUND_FONTS */", UI_FONTS)
            .replace(UI_TOKEN_PLACEHOLDER, &session_token);
        Ok(Self {
            allowed_authorities,
            session_token,
            ui_html,
        })
    }

    fn host_allowed(&self, host: &str) -> bool {
        let host = host.trim().to_ascii_lowercase();
        self.allowed_authorities.contains(&host)
    }

    /// `Origin` must be exactly the origin of the (already validated) `Host`.
    fn origin_allowed(origin: &str, host: &str) -> bool {
        let origin = origin.trim();
        let host = host.trim();
        ["http://", "https://"].iter().any(|scheme| {
            origin
                .get(..scheme.len())
                .is_some_and(|p| p.eq_ignore_ascii_case(scheme))
                && origin[scheme.len()..].eq_ignore_ascii_case(host)
        })
    }

    fn token_valid(&self, presented: Option<&str>) -> bool {
        presented
            .is_some_and(|t| constant_time_eq(t.trim().as_bytes(), self.session_token.as_bytes()))
    }
}

fn authority_has_port(entry: &str) -> bool {
    let tail = if entry.starts_with('[') {
        match entry.split_once("]:") {
            Some((_, p)) => p,
            None => return false,
        }
    } else {
        match entry.rsplit_once(':') {
            Some((_, p)) => p,
            None => return false,
        }
    };
    !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit())
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    query: Option<String>,
    /// `Host` header value (HTTP/1.1 requires exactly one).
    host: Option<String>,
    /// `Origin` header value, if the client sent one.
    origin: Option<String>,
    /// Session token from [`API_TOKEN_HEADER`] or `Authorization: Bearer`.
    api_token: Option<String>,
    body: Vec<u8>,
}

enum HttpParseError {
    Closed,
    BadRequest(String),
    HeadersTooLarge,
    PayloadTooLarge,
    Timeout,
}

async fn read_http_request(
    stream: &mut TcpStream,
) -> std::result::Result<ParsedHttpRequest, HttpParseError> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];

    let header_end = tokio::time::timeout(HTTP_READ_TIMEOUT, async {
        loop {
            if let Some(pos) = find_header_end(&buf) {
                return Ok(pos);
            }
            if buf.len() >= MAX_HTTP_HEADER_BYTES {
                return Err(HttpParseError::HeadersTooLarge);
            }
            let n = stream
                .read(&mut chunk)
                .await
                .map_err(|e| HttpParseError::BadRequest(e.to_string()))?;
            if n == 0 {
                if buf.is_empty() {
                    return Err(HttpParseError::Closed);
                }
                return Err(HttpParseError::BadRequest(
                    "unexpected EOF while reading HTTP headers".to_owned(),
                ));
            }
            buf.extend_from_slice(&chunk[..n]);
        }
    })
    .await
    .map_err(|_| HttpParseError::Timeout)??;

    let header_text = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = header_text.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| HttpParseError::BadRequest("missing HTTP request line".to_owned()))?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| HttpParseError::BadRequest("missing HTTP method".to_owned()))?
        .to_ascii_uppercase();
    let raw_target = parts
        .next()
        .ok_or_else(|| HttpParseError::BadRequest("missing HTTP target".to_owned()))?;
    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_owned(), Some(q.to_owned())),
        None => (raw_target.to_owned(), None),
    };

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut host: Option<String> = None;
    let mut origin: Option<String> = None;
    let mut api_token: Option<String> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("host") {
                if host.replace(val.to_owned()).is_some() {
                    return Err(HttpParseError::BadRequest(
                        "multiple Host headers".to_owned(),
                    ));
                }
            } else if key.eq_ignore_ascii_case("origin") {
                if origin.replace(val.to_owned()).is_some() {
                    return Err(HttpParseError::BadRequest(
                        "multiple Origin headers".to_owned(),
                    ));
                }
            } else if key.eq_ignore_ascii_case(API_TOKEN_HEADER) {
                api_token = Some(val.to_owned());
            } else if key.eq_ignore_ascii_case("authorization") {
                if let Some(t) = val
                    .get(..7)
                    .filter(|p| p.eq_ignore_ascii_case("bearer "))
                    .map(|_| &val[7..])
                    && api_token.is_none()
                {
                    api_token = Some(t.trim().to_owned());
                }
            } else if key.eq_ignore_ascii_case("content-length") {
                let parsed = val.parse::<usize>().map_err(|_| {
                    HttpParseError::BadRequest(format!("invalid Content-Length: {val}"))
                })?;
                if parsed > MAX_HTTP_BODY_BYTES {
                    return Err(HttpParseError::PayloadTooLarge);
                }
                content_length = Some(parsed);
            } else if key.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }

    let body_start = header_end + 4;
    let mut body_buf = buf[body_start..].to_vec();

    if is_chunked {
        let decoded =
            tokio::time::timeout(HTTP_READ_TIMEOUT, read_chunked_body(stream, &mut body_buf))
                .await
                .map_err(|_| HttpParseError::Timeout)??;
        return Ok(ParsedHttpRequest {
            method,
            path,
            query,
            host,
            origin,
            api_token,
            body: decoded,
        });
    }

    let expected = content_length.unwrap_or(0);
    if expected > 0 {
        tokio::time::timeout(HTTP_READ_TIMEOUT, async {
            while body_buf.len() < expected {
                let n = stream
                    .read(&mut chunk)
                    .await
                    .map_err(|e| HttpParseError::BadRequest(e.to_string()))?;
                if n == 0 {
                    return Err(HttpParseError::BadRequest(
                        "unexpected EOF while reading HTTP body".to_owned(),
                    ));
                }
                body_buf.extend_from_slice(&chunk[..n]);
                if body_buf.len() > MAX_HTTP_BODY_BYTES {
                    return Err(HttpParseError::PayloadTooLarge);
                }
            }
            Ok::<(), HttpParseError>(())
        })
        .await
        .map_err(|_| HttpParseError::Timeout)??;
        body_buf.truncate(expected);
    } else {
        body_buf.clear();
    }

    Ok(ParsedHttpRequest {
        method,
        path,
        query,
        host,
        origin,
        api_token,
        body: body_buf,
    })
}

async fn read_chunked_body(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
) -> std::result::Result<Vec<u8>, HttpParseError> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut cursor = 0usize;

    loop {
        let line_end = loop {
            if let Some(rel) = find_crlf(&buf[cursor..]) {
                break cursor + rel;
            }
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| HttpParseError::BadRequest(e.to_string()))?;
            if n == 0 {
                return Err(HttpParseError::BadRequest(
                    "unexpected EOF in chunked body".to_owned(),
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.len() > MAX_HTTP_BODY_BYTES {
                return Err(HttpParseError::PayloadTooLarge);
            }
        };

        let size_line = String::from_utf8_lossy(&buf[cursor..line_end]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| HttpParseError::BadRequest(format!("invalid chunk size '{size_hex}'")))?;
        cursor = line_end + 2;

        if chunk_len == 0 {
            break;
        }
        if out.len().saturating_add(chunk_len) > MAX_HTTP_BODY_BYTES {
            return Err(HttpParseError::PayloadTooLarge);
        }

        let needed = cursor + chunk_len + 2;
        while buf.len() < needed {
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| HttpParseError::BadRequest(e.to_string()))?;
            if n == 0 {
                return Err(HttpParseError::BadRequest(
                    "unexpected EOF in chunk payload".to_owned(),
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        out.extend_from_slice(&buf[cursor..cursor + chunk_len]);
        cursor += chunk_len + 2;
    }

    Ok(out)
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

async fn handle_http_connection(
    mut stream: TcpStream,
    hub: PlaygroundHub,
    policy: Arc<HttpAccessPolicy>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let req = match read_http_request(&mut stream).await {
        Ok(r) => r,
        Err(HttpParseError::Closed) => return Ok(()),
        Err(HttpParseError::Timeout) => {
            write_json_error(&mut stream, "408 Request Timeout", "request timed out").await?;
            return Ok(());
        }
        Err(HttpParseError::HeadersTooLarge) => {
            write_json_error(
                &mut stream,
                "431 Request Header Fields Too Large",
                "HTTP headers exceed maximum size",
            )
            .await?;
            return Ok(());
        }
        Err(HttpParseError::PayloadTooLarge) => {
            write_json_error(
                &mut stream,
                "413 Payload Too Large",
                "HTTP body exceeds maximum size",
            )
            .await?;
            return Ok(());
        }
        Err(HttpParseError::BadRequest(msg)) => {
            write_json_error(&mut stream, "400 Bad Request", &msg).await?;
            return Ok(());
        }
    };

    // 1. Host allow-list: a DNS-rebound page presents its own host name, never a loopback one.
    let Some(host) = req.host.as_deref() else {
        write_json_error(&mut stream, "400 Bad Request", "missing Host header").await?;
        return Ok(());
    };
    if !policy.host_allowed(host) {
        write_json_error(
            &mut stream,
            "421 Misdirected Request",
            &format!(
                "Host '{host}' is not allowed: the playground only answers localhost, 127.0.0.1 and [::1] on its bound port; start it with --allow-host <name> to accept another host name"
            ),
        )
        .await?;
        return Ok(());
    }

    // 2. Browsers send `Origin` on cross-origin requests and on every POST: it must be ours.
    if let Some(origin) = req.origin.as_deref()
        && !HttpAccessPolicy::origin_allowed(origin, host)
    {
        write_json_error(
            &mut stream,
            "403 Forbidden",
            &format!("cross-origin request from '{origin}' rejected"),
        )
        .await?;
        return Ok(());
    }

    // 3. No CORS: same-origin callers never preflight, so OPTIONS grants nothing.
    if req.method == "OPTIONS" {
        let hdr = format!(
            "HTTP/1.1 204 No Content\r\nAllow: GET, HEAD, POST\r\nContent-Length: 0\r\nConnection: close\r\n{SECURITY_HEADERS}\r\n"
        );
        stream.write_all(hdr.as_bytes()).await?;
        stream.flush().await?;
        return Ok(());
    }

    // 4. Every POST mutates state or runs the compiler: require the session token.
    if req.method == "POST" && !policy.token_valid(req.api_token.as_deref()) {
        write_json_error(
            &mut stream,
            "401 Unauthorized",
            &format!(
                "missing or invalid API session token: send it in the `{API_TOKEN_HEADER}` header (or `Authorization: Bearer <token>`); it is printed at startup and embedded in the WebUI served at /"
            ),
        )
        .await?;
        return Ok(());
    }

    let head_only = req.method == "HEAD";
    let method = if head_only {
        "GET"
    } else {
        req.method.as_str()
    };

    match (method, req.path.as_str()) {
        ("GET", "/") | ("GET", "/index.html") => {
            // The page embeds the session token: never cache it.
            write_http_response(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                policy.ui_html.as_bytes(),
                head_only,
                true,
            )
            .await?;
        }
        ("GET", "/dm-sans.woff2") | ("GET", "/instrument-serif.woff2") => {
            let font = if req.path == "/dm-sans.woff2" {
                DM_SANS
            } else {
                INSTRUMENT_SERIF
            };
            write_http_response(&mut stream, "200 OK", "font/woff2", font, head_only, false)
                .await?;
        }
        ("GET", "/healthz") => {
            write_json_value(&mut stream, "200 OK", &json!({ "ok": true }), head_only).await?;
        }
        ("GET", "/api/status") => match hub.status().await {
            Ok(status) => write_json_serialize(&mut stream, "200 OK", &status, head_only).await?,
            Err(e) => {
                write_json_error(&mut stream, "500 Internal Server Error", &e.to_string()).await?;
            }
        },
        ("GET", "/api/stream") => {
            handle_sse_stream(&mut stream, hub, head_only, shutdown_rx).await?;
        }
        ("GET", "/api/templates") => {
            let requested_id = req
                .query
                .as_deref()
                .and_then(|q| extract_query_param(q, "id"));
            if let Some(id) = requested_id {
                match get_template(&id) {
                    Some(tmpl) => {
                        write_json_serialize(&mut stream, "200 OK", &tmpl, head_only).await?;
                    }
                    None => {
                        write_json_error(
                            &mut stream,
                            "404 Not Found",
                            &format!("template '{id}' not found"),
                        )
                        .await?;
                    }
                }
            } else {
                let list = PlaygroundHub::catalog_templates();
                write_json_serialize(&mut stream, "200 OK", &list, head_only).await?;
            }
        }
        ("GET", "/api/snapshots") => {
            let list = hub.list_snapshots().await;
            write_json_serialize(&mut stream, "200 OK", &list, head_only).await?;
        }
        ("GET", "/api/proposals") => {
            let list = hub.list_proposals().await;
            write_json_serialize(&mut stream, "200 OK", &list, head_only).await?;
        }
        ("POST", "/api/compile") => {
            let payload: CompileApiInput = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(msg) => {
                    write_json_error(&mut stream, "400 Bad Request", &msg).await?;
                    return Ok(());
                }
            };
            let frontend = match parse_frontend(&payload.frontend) {
                Ok(f) => f,
                Err(e) => {
                    write_json_error(&mut stream, "400 Bad Request", &e.to_string()).await?;
                    return Ok(());
                }
            };
            let compile_req = CompileRequest {
                name: payload
                    .name
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "contract".to_owned()),
                frontend,
                source: payload.source,
                abi_json: payload.abi_json,
            };
            match hub.compile("http", compile_req).await {
                Ok(resp) => write_json_serialize(&mut stream, "200 OK", &resp, false).await?,
                Err(err) => {
                    write_json_value(
                        &mut stream,
                        "400 Bad Request",
                        &json!({
                            "ok": false,
                            "code": err.code,
                            "error": err.message,
                            "diagnostics": err.diagnostics,
                        }),
                        false,
                    )
                    .await?;
                }
            }
        }
        ("POST", "/api/deploy") => {
            let payload: DeployRequest = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(msg) => {
                    write_json_error(&mut stream, "400 Bad Request", &msg).await?;
                    return Ok(());
                }
            };
            match hub.deploy("http", payload).await {
                Ok(resp) => {
                    let status = if resp.success {
                        "200 OK"
                    } else {
                        "400 Bad Request"
                    };
                    write_json_serialize(&mut stream, status, &resp, false).await?;
                }
                Err(e) => write_json_error(&mut stream, "400 Bad Request", &e.to_string()).await?,
            }
        }
        ("POST", "/api/simulate") => {
            let payload: ActionCallInput = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(msg) => {
                    write_json_error(&mut stream, "400 Bad Request", &msg).await?;
                    return Ok(());
                }
            };
            match hub.simulate("http", payload).await {
                Ok(rep) => write_json_serialize(&mut stream, "200 OK", &rep, false).await?,
                Err(e) => write_json_error(&mut stream, "400 Bad Request", &e.to_string()).await?,
            }
        }
        ("POST", "/api/execute") => {
            let payload: ActionCallInput = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(msg) => {
                    write_json_error(&mut stream, "400 Bad Request", &msg).await?;
                    return Ok(());
                }
            };
            match hub.execute("http", payload).await {
                Ok(rep) => write_json_serialize(&mut stream, "200 OK", &rep, false).await?,
                Err(e) => write_json_error(&mut stream, "400 Bad Request", &e.to_string()).await?,
            }
        }
        ("POST", "/api/table") => {
            let payload: TableQueryInput = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(msg) => {
                    write_json_error(&mut stream, "400 Bad Request", &msg).await?;
                    return Ok(());
                }
            };
            let record_event = req
                .query
                .as_deref()
                .and_then(|q| extract_query_param(q, "record"))
                .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
            match hub.query_table("http", payload, record_event).await {
                Ok(res) => write_json_serialize(&mut stream, "200 OK", &res, false).await?,
                Err(e) => write_json_error(&mut stream, "400 Bad Request", &e.to_string()).await?,
            }
        }
        ("POST", "/api/snapshot") => {
            let payload: SnapshotLabelRequest = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(msg) => {
                    write_json_error(&mut stream, "400 Bad Request", &msg).await?;
                    return Ok(());
                }
            };
            match hub.take_snapshot("http", &payload.label).await {
                Ok(snap) => write_json_serialize(&mut stream, "200 OK", &snap, false).await?,
                Err(e) => write_json_error(&mut stream, "400 Bad Request", &e.to_string()).await?,
            }
        }
        ("POST", "/api/revert") => {
            let payload: SnapshotLabelRequest = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(msg) => {
                    write_json_error(&mut stream, "400 Bad Request", &msg).await?;
                    return Ok(());
                }
            };
            match hub.revert_snapshot("http", &payload.label).await {
                Ok(st) => write_json_serialize(&mut stream, "200 OK", &st, false).await?,
                Err(e) => write_json_error(&mut stream, "400 Bad Request", &e.to_string()).await?,
            }
        }
        ("POST", "/api/fork") => {
            let payload: ForkRequest = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(msg) => {
                    write_json_error(&mut stream, "400 Bad Request", &msg).await?;
                    return Ok(());
                }
            };
            match hub.fork_account("http", payload).await {
                Ok(rep) => write_json_serialize(&mut stream, "200 OK", &rep, false).await?,
                Err(e) => write_json_error(&mut stream, "400 Bad Request", &e.to_string()).await?,
            }
        }
        ("POST", "/api/fuzz") => {
            let payload: FuzzRequest = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(msg) => {
                    write_json_error(&mut stream, "400 Bad Request", &msg).await?;
                    return Ok(());
                }
            };
            match hub.fuzz("http", payload).await {
                Ok(rep) => write_json_serialize(&mut stream, "200 OK", &rep, false).await?,
                Err(e) => write_json_error(&mut stream, "400 Bad Request", &e.to_string()).await?,
            }
        }
        ("POST", "/api/proposals") => {
            let payload: QueueProposalRequest = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(msg) => {
                    write_json_error(&mut stream, "400 Bad Request", &msg).await?;
                    return Ok(());
                }
            };
            match hub.queue_proposal("http", payload).await {
                Ok(prop) => write_json_serialize(&mut stream, "200 OK", &prop, false).await?,
                Err(e) => write_json_error(&mut stream, "400 Bad Request", &e.to_string()).await?,
            }
        }
        ("POST", "/api/reset") => {
            let payload: ResetRequest = if req.body.iter().all(u8::is_ascii_whitespace) {
                ResetRequest::default()
            } else {
                match parse_json_body(&req.body) {
                    Ok(v) => v,
                    Err(msg) => {
                        write_json_error(&mut stream, "400 Bad Request", &msg).await?;
                        return Ok(());
                    }
                }
            };
            match hub.reset("http", payload).await {
                Ok(st) => write_json_serialize(&mut stream, "200 OK", &st, false).await?,
                Err(e) => write_json_error(&mut stream, "400 Bad Request", &e.to_string()).await?,
            }
        }
        ("POST", "/api/account") => {
            let payload: CreateAccountRequest = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(msg) => {
                    write_json_error(&mut stream, "400 Bad Request", &msg).await?;
                    return Ok(());
                }
            };
            match hub.create_account("http", payload).await {
                Ok(acct) => write_json_serialize(&mut stream, "200 OK", &acct, false).await?,
                Err(e) => write_json_error(&mut stream, "400 Bad Request", &e.to_string()).await?,
            }
        }
        ("POST", "/api/demo/vault-audit") => match hub.run_vault_audit_demo("demo").await {
            Ok(rep) => write_json_serialize(&mut stream, "200 OK", &rep, false).await?,
            Err(e) => {
                write_json_error(&mut stream, "500 Internal Server Error", &e.to_string()).await?;
            }
        },
        ("POST", p) if p.starts_with("/api/proposals/") && p.ends_with("/decide") => {
            let id = p
                .trim_start_matches("/api/proposals/")
                .trim_end_matches("/decide");
            if id.is_empty() || id.contains('/') {
                write_json_error(&mut stream, "404 Not Found", "invalid proposal route").await?;
                return Ok(());
            }
            let payload: DecideProposalRequest = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(msg) => {
                    write_json_error(&mut stream, "400 Bad Request", &msg).await?;
                    return Ok(());
                }
            };
            match hub.decide_proposal("http", id, payload).await {
                Ok(resp) => write_json_serialize(&mut stream, "200 OK", &resp, false).await?,
                Err(e) => {
                    let msg = e.to_string();
                    let status = if msg.contains("not found") {
                        "404 Not Found"
                    } else {
                        "400 Bad Request"
                    };
                    write_json_error(&mut stream, status, &msg).await?;
                }
            }
        }
        _ => {
            write_json_error(
                &mut stream,
                "404 Not Found",
                &format!("no route for {} {}", req.method, req.path),
            )
            .await?;
        }
    }

    Ok(())
}

#[derive(Debug, Deserialize)]
struct CompileApiInput {
    #[serde(default)]
    name: Option<String>,
    frontend: String,
    source: String,
    #[serde(default)]
    abi_json: Option<String>,
}

async fn handle_sse_stream(
    stream: &mut TcpStream,
    hub: PlaygroundHub,
    head_only: bool,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    // Subscribe BEFORE taking the initial snapshot so zero events are dropped during handshake.
    let mut rx = hub.subscribe();
    let hdr = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-store\r\nConnection: keep-alive\r\nX-Accel-Buffering: no\r\n{SECURITY_HEADERS}\r\n"
    );
    stream.write_all(hdr.as_bytes()).await?;
    stream.flush().await?;
    if head_only {
        return Ok(());
    }

    if let Ok(init_status) = hub.status().await {
        let json_str = serde_json::to_string(&init_status).unwrap_or_else(|_| "{}".to_owned());
        let frame = format!("event: init\ndata: {json_str}\n\n");
        if stream.write_all(frame.as_bytes()).await.is_err() || stream.flush().await.is_err() {
            return Ok(());
        }
    }

    let mut keepalive = tokio::time::interval(SSE_KEEPALIVE_INTERVAL);
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    keepalive.tick().await;

    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = keepalive.tick() => {
                if stream.write_all(b": keepalive\n\n").await.is_err()
                    || stream.flush().await.is_err()
                {
                    break;
                }
            }
            recv = rx.recv() => match recv {
                Ok(event) => {
                    let data = serde_json::to_string(&event).unwrap_or_else(|_| "{}".to_owned());
                    let frame = format!("id: {}\nevent: activity\ndata: {data}\n\n", event.id);
                    if stream.write_all(frame.as_bytes()).await.is_err()
                        || stream.flush().await.is_err()
                    {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    let frame = format!("event: resync\ndata: {{\"skipped\":{skipped}}}\n\n");
                    if stream.write_all(frame.as_bytes()).await.is_err()
                        || stream.flush().await.is_err()
                    {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    }
    Ok(())
}

fn parse_json_body<T: for<'de> Deserialize<'de>>(body: &[u8]) -> std::result::Result<T, String> {
    if body.is_empty() {
        return Err("empty JSON request body".to_owned());
    }
    serde_json::from_slice::<T>(body).map_err(|e| format!("invalid JSON request body: {e}"))
}

fn extract_query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(percent_decode_simple(v));
        }
    }
    None
}

fn percent_decode_simple(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((h << 4) | l);
            i += 3;
            continue;
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

async fn write_json_serialize<T: Serialize>(
    stream: &mut TcpStream,
    status: &str,
    value: &T,
    head_only: bool,
) -> Result<()> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    write_http_response(
        stream,
        status,
        "application/json; charset=utf-8",
        &body,
        head_only,
        true,
    )
    .await
}

async fn write_json_value(
    stream: &mut TcpStream,
    status: &str,
    value: &Value,
    head_only: bool,
) -> Result<()> {
    write_json_serialize(stream, status, value, head_only).await
}

async fn write_json_error(stream: &mut TcpStream, status: &str, message: &str) -> Result<()> {
    write_json_value(
        stream,
        status,
        &json!({ "ok": false, "error": message }),
        false,
    )
    .await
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    head_only: bool,
    no_store: bool,
) -> Result<()> {
    let cache = if no_store {
        "Cache-Control: no-store\r\n"
    } else {
        "Cache-Control: no-cache\r\n"
    };
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{cache}Connection: close\r\n{SECURITY_HEADERS}\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    if !head_only {
        stream.write_all(body).await?;
    }
    stream.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(port: u16, extra: &[&str]) -> HttpAccessPolicy {
        let extra: Vec<String> = extra.iter().map(|s| (*s).to_owned()).collect();
        HttpAccessPolicy::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            &extra,
            "t".repeat(64),
        )
        .expect("policy")
    }

    #[test]
    fn prr_085_host_allow_list() {
        let p = policy(8787, &["devbox.test", "[2001:db8::1]:9000"]);
        for ok in [
            "localhost:8787",
            "127.0.0.1:8787",
            "[::1]:8787",
            "devbox.test:8787",
            "[2001:db8::1]:9000",
        ] {
            assert!(p.host_allowed(ok), "{ok}");
        }
        for bad in [
            "localhost",
            "localhost:8788",
            "attacker.test:8787",
            "localhost.attacker.test:8787",
            "127.0.0.1.nip.test:8787",
            "devbox.test:9000",
            "",
        ] {
            assert!(!p.host_allowed(bad), "{bad}");
        }
        // Port 80 is omitted by browsers.
        assert!(policy(80, &[]).host_allowed("localhost"));
        // Wildcards and schemes are refused rather than silently widening access.
        let bad_cfg = HttpAccessPolicy::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
            &["*".to_owned()],
            "t".repeat(64),
        );
        assert!(bad_cfg.is_err());
    }

    #[test]
    fn prr_085_origin_must_match_host() {
        assert!(HttpAccessPolicy::origin_allowed(
            "http://127.0.0.1:8787",
            "127.0.0.1:8787"
        ));
        assert!(!HttpAccessPolicy::origin_allowed(
            "http://evil.test",
            "127.0.0.1:8787"
        ));
        assert!(!HttpAccessPolicy::origin_allowed("null", "127.0.0.1:8787"));
        assert!(!HttpAccessPolicy::origin_allowed(
            "http://localhost:8787",
            "127.0.0.1:8787"
        ));
    }

    #[test]
    fn prr_085_token_checks() {
        let p = policy(8787, &[]);
        assert!(p.token_valid(Some(&"t".repeat(64))));
        assert!(!p.token_valid(Some(&"t".repeat(63))));
        assert!(!p.token_valid(Some(&"u".repeat(64))));
        assert!(!p.token_valid(None));
        assert!(p.ui_html.contains(&"t".repeat(64)));
        assert!(!p.ui_html.contains(UI_TOKEN_PLACEHOLDER));

        let a = generate_session_token();
        let b = generate_session_token();
        assert_eq!(a.len(), 64);
        assert_ne!(a, b);
        assert!(validate_session_token(&a).is_ok());
    }

    #[test]
    fn prr_085_ui_template_has_token_placeholder() {
        assert!(PLAYGROUND_UI_HTML.contains(UI_TOKEN_PLACEHOLDER));
        assert!(PLAYGROUND_UI_HTML.contains(API_TOKEN_HEADER));
    }
}
