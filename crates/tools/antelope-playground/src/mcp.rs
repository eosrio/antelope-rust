//! Production Stdio JSON-RPC 2.0 Model Context Protocol (MCP `2024-11-05`) server for
//! `antelope-playground`.
//!
//! Local contract development tools, sandbox state and embedded skill resources.
//! MCP and the optional HTTP/SSE interface share one [`PlaygroundHub`].

use std::io::{self, BufRead, BufReader, Write};

use anyhow::{Context, Result};
use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::rust_sdk::ANTELOPE_RUST_SDK_SOURCE;
use crate::server::{
    ActionCallInput, CreateAccountRequest, DeployRequest, ForkRequest, FuzzRequest, PlaygroundHub,
    QueueProposalRequest, ResetRequest, TableQueryInput, parse_frontend,
};
use crate::templates::{get_template, vault_audit_rs_template};
use crate::types::CompileRequest;

/// Supported MCP protocol version advertised in `initialize`.
pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

const JSONRPC_PARSE_ERROR: i64 = -32700;
const JSONRPC_INVALID_REQUEST: i64 = -32600;
const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
const JSONRPC_INVALID_PARAMS: i64 = -32602;
const MCP_RESOURCE_NOT_FOUND: i64 = -32002;

/// Stdio JSON-RPC 2.0 MCP server backed by a shared [`PlaygroundHub`].
#[derive(Clone)]
pub struct McpServer {
    hub: PlaygroundHub,
}

impl McpServer {
    /// Creates an [`McpServer`] wired to `hub`.
    #[must_use]
    pub const fn new(hub: PlaygroundHub) -> Self {
        Self { hub }
    }

    /// Returns a reference to the shared [`PlaygroundHub`].
    #[must_use]
    pub const fn hub(&self) -> &PlaygroundHub {
        &self.hub
    }

    /// Runs the newline-delimited JSON-RPC 2.0 MCP loop on process `stdin` / `stdout`.
    ///
    /// Never writes non-protocol output to `stdout`; all operational diagnostics belong on `stderr`.
    pub async fn serve_stdio(&self) -> Result<()> {
        let stdin = BufReader::new(io::stdin());
        let stdout = io::stdout();
        self.serve_reader_writer(stdin, stdout).await
    }

    /// Runs the newline-delimited JSON-RPC 2.0 MCP loop over arbitrary `BufRead` / `Write`
    /// streams (ideal for deterministic in-process E2E tests as well as stdio).
    pub async fn serve_reader_writer<R, W>(&self, reader: R, writer: W) -> Result<()>
    where
        R: BufRead + Send + 'static,
        W: Write + Send + 'static,
    {
        let (line_tx, mut line_rx) = mpsc::channel::<std::io::Result<String>>(64);
        let reader_handle = tokio::task::spawn_blocking(move || {
            let mut r = reader;
            loop {
                let mut line = String::new();
                match r.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => {
                        if line_tx.blocking_send(Ok(line)).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = line_tx.blocking_send(Err(e));
                        break;
                    }
                }
            }
        });

        let mut writer_opt = Some(writer);
        while let Some(item) = line_rx.recv().await {
            let line = item.context("reading MCP JSON-RPC line")?;
            if let Some(response_line) = self.handle_line(&line).await
                && let Some(mut w) = writer_opt.take()
            {
                let w = tokio::task::spawn_blocking(move || -> Result<W> {
                    w.write_all(response_line.as_bytes())
                        .context("writing MCP JSON-RPC response")?;
                    w.write_all(b"\n").context("writing MCP JSON-RPC newline")?;
                    w.flush().context("flushing MCP JSON-RPC response")?;
                    Ok(w)
                })
                .await
                .context("MCP writer task join failed")??;
                writer_opt = Some(w);
            }
        }

        let _ = reader_handle.await;
        if let Some(mut w) = writer_opt.take() {
            let _ = w.flush();
        }
        Ok(())
    }

    /// Parses and dispatches a single newline-delimited JSON-RPC 2.0 message line.
    ///
    /// Returns `None` for blank lines or JSON-RPC notifications (messages without an `"id"`).
    pub async fn handle_line(&self, line: &str) -> Option<String> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }
        let parsed: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err = jsonrpc_error(
                    Value::Null,
                    JSONRPC_PARSE_ERROR,
                    &format!("Parse error: {e}"),
                    None,
                );
                return serde_json::to_string(&err).ok();
            }
        };
        let resp = self.handle_value(parsed).await?;
        serde_json::to_string(&resp).ok()
    }

    /// Dispatches a parsed JSON-RPC 2.0 request/notification value.
    pub async fn handle_value(&self, msg: Value) -> Option<Value> {
        let obj = match msg.as_object() {
            Some(o) => o,
            None => {
                return Some(jsonrpc_error(
                    Value::Null,
                    JSONRPC_INVALID_REQUEST,
                    "Invalid Request: JSON-RPC message must be a JSON object",
                    None,
                ));
            }
        };

        let id_opt = obj.get("id").cloned();
        let method = match obj.get("method").and_then(Value::as_str) {
            Some(m) if !m.is_empty() => m,
            _ => {
                return id_opt.map(|id| {
                    jsonrpc_error(
                        id,
                        JSONRPC_INVALID_REQUEST,
                        "Invalid Request: missing string 'method'",
                        None,
                    )
                });
            }
        };

        let params = obj.get("params").cloned().unwrap_or(Value::Null);

        // Notifications (no `id`) MUST NOT produce a JSON-RPC response.
        if method.starts_with("notifications/") {
            return id_opt.map(|id| jsonrpc_result(id, json!({})));
        }

        let id = id_opt?;

        let response = match method {
            "initialize" => jsonrpc_result(id, handle_initialize()),
            "ping" => jsonrpc_result(id, json!({})),
            "tools/list" => jsonrpc_result(id, json!({ "tools": tool_definitions() })),
            "tools/call" => self.handle_tools_call(id, params).await,
            "resources/list" => jsonrpc_result(id, json!({ "resources": resource_definitions() })),
            "resources/read" => self.handle_resources_read(id, params).await,
            other => jsonrpc_error(
                id,
                JSONRPC_METHOD_NOT_FOUND,
                &format!("Method not found: '{other}'"),
                None,
            ),
        };
        Some(response)
    }

    async fn handle_tools_call(&self, id: Value, params: Value) -> Value {
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            return jsonrpc_error(
                id,
                JSONRPC_INVALID_PARAMS,
                "tools/call requires string parameter 'name'",
                None,
            );
        };
        let args = params
            .get("arguments")
            .cloned()
            .filter(|v| !v.is_null())
            .unwrap_or_else(|| json!({}));

        match name {
            "playground_status" => match self.hub.status().await {
                Ok(status) => jsonrpc_result(id, mcp_tool_ok(&status)),
                Err(e) => jsonrpc_result(id, mcp_tool_err(&e.to_string(), None)),
            },
            "sandbox_reset" => {
                let req: ResetRequest = match serde_json::from_value(args) {
                    Ok(v) => v,
                    Err(e) => {
                        return jsonrpc_result(
                            id,
                            mcp_tool_err(&format!("invalid sandbox_reset args: {e}"), None),
                        );
                    }
                };
                match self.hub.reset("mcp", req).await {
                    Ok(st) => jsonrpc_result(id, mcp_tool_ok(&st)),
                    Err(e) => jsonrpc_result(id, mcp_tool_err(&e.to_string(), None)),
                }
            }
            "sandbox_fork_account" => {
                let req: ForkRequest = match serde_json::from_value(args) {
                    Ok(v) => v,
                    Err(e) => {
                        return jsonrpc_result(
                            id,
                            mcp_tool_err(&format!("invalid sandbox_fork_account args: {e}"), None),
                        );
                    }
                };
                match self.hub.fork_account("mcp", req).await {
                    Ok(rep) => jsonrpc_result(id, mcp_tool_ok(&rep)),
                    Err(e) => jsonrpc_result(id, mcp_tool_err(&e.to_string(), None)),
                }
            }
            "account_create" => {
                let req: CreateAccountRequest = match serde_json::from_value(args) {
                    Ok(v) => v,
                    Err(e) => {
                        return jsonrpc_result(
                            id,
                            mcp_tool_err(&format!("invalid account_create args: {e}"), None),
                        );
                    }
                };
                match self.hub.create_account("mcp", req).await {
                    Ok(acct) => jsonrpc_result(id, mcp_tool_ok(&acct)),
                    Err(e) => jsonrpc_result(id, mcp_tool_err(&e.to_string(), None)),
                }
            }
            "contract_templates" => {
                let requested_id = args
                    .get("id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let vulnerable = args
                    .get("vulnerable")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if let Some(tid) = requested_id {
                    let tmpl = if tid.eq_ignore_ascii_case("vault_audit_rs") && vulnerable {
                        Some(vault_audit_rs_template(true))
                    } else {
                        get_template(tid)
                    };
                    match tmpl {
                        Some(t) => jsonrpc_result(id, mcp_tool_ok(&t)),
                        None => jsonrpc_result(
                            id,
                            mcp_tool_err(
                                &format!(
                                    "unknown template '{tid}' (available: hello_wat, counter_rs, vault_audit_rs, vault_audit_rs_vulnerable)"
                                ),
                                None,
                            ),
                        ),
                    }
                } else {
                    let list = PlaygroundHub::catalog_templates();
                    let summaries: Vec<Value> = list
                        .iter()
                        .map(|t| {
                            json!({
                                "id": t.id,
                                "title": t.title,
                                "description": t.description,
                                "frontend": t.frontend,
                                "sample_actions": t.sample_actions,
                                "sample_invariants": t.sample_invariants,
                            })
                        })
                        .collect();
                    jsonrpc_result(id, mcp_tool_ok(&json!({ "templates": summaries })))
                }
            }
            "contract_compile" => {
                let raw_name = args
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("contract")
                    .to_owned();
                let Some(frontend_str) = args.get("frontend").and_then(Value::as_str) else {
                    return jsonrpc_result(
                        id,
                        mcp_tool_err(
                            "contract_compile requires 'frontend' ('rust' | 'wat' | 'cpp_cdt' | 'raw_wasm')",
                            None,
                        ),
                    );
                };
                let frontend = match parse_frontend(frontend_str) {
                    Ok(f) => f,
                    Err(e) => return jsonrpc_result(id, mcp_tool_err(&e.to_string(), None)),
                };
                let Some(source) = args.get("source").and_then(Value::as_str) else {
                    return jsonrpc_result(
                        id,
                        mcp_tool_err("contract_compile requires string parameter 'source'", None),
                    );
                };
                let abi_json = args
                    .get("abi_json")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let req = CompileRequest {
                    name: raw_name,
                    frontend,
                    source: source.to_owned(),
                    abi_json,
                };
                match self.hub.compile("mcp", req).await {
                    Ok(resp) => {
                        if resp.mvp_valid {
                            jsonrpc_result(id, mcp_tool_ok(&resp))
                        } else {
                            jsonrpc_result(
                                id,
                                mcp_tool_err(
                                    "compiled WASM failed Spring (0, 0) MVP validation",
                                    serde_json::to_value(&resp).ok(),
                                ),
                            )
                        }
                    }
                    Err(err) => jsonrpc_result(
                        id,
                        mcp_tool_err(&err.message, serde_json::to_value(&err).ok()),
                    ),
                }
            }
            "contract_deploy" => {
                let req: DeployRequest = match serde_json::from_value(args) {
                    Ok(v) => v,
                    Err(e) => {
                        return jsonrpc_result(
                            id,
                            mcp_tool_err(&format!("invalid contract_deploy args: {e}"), None),
                        );
                    }
                };
                match self.hub.deploy("mcp", req).await {
                    Ok(resp) => {
                        if resp.success {
                            jsonrpc_result(id, mcp_tool_ok(&resp))
                        } else {
                            let msg = resp
                                .error
                                .clone()
                                .unwrap_or_else(|| "contract deployment failed".to_owned());
                            jsonrpc_result(id, mcp_tool_err(&msg, serde_json::to_value(&resp).ok()))
                        }
                    }
                    Err(e) => jsonrpc_result(id, mcp_tool_err(&e.to_string(), None)),
                }
            }
            "tx_simulate" => {
                let req: ActionCallInput = match serde_json::from_value(args) {
                    Ok(v) => v,
                    Err(e) => {
                        return jsonrpc_result(
                            id,
                            mcp_tool_err(&format!("invalid tx_simulate args: {e}"), None),
                        );
                    }
                };
                match self.hub.simulate("mcp", req).await {
                    Ok(rep) => jsonrpc_result(id, mcp_tool_ok(&rep)),
                    Err(e) => jsonrpc_result(id, mcp_tool_err(&e.to_string(), None)),
                }
            }
            "tx_execute" => {
                let req: ActionCallInput = match serde_json::from_value(args) {
                    Ok(v) => v,
                    Err(e) => {
                        return jsonrpc_result(
                            id,
                            mcp_tool_err(&format!("invalid tx_execute args: {e}"), None),
                        );
                    }
                };
                match self.hub.execute("mcp", req).await {
                    Ok(rep) => jsonrpc_result(id, mcp_tool_ok(&rep)),
                    Err(e) => jsonrpc_result(id, mcp_tool_err(&e.to_string(), None)),
                }
            }
            "table_query" => {
                let req: TableQueryInput = match serde_json::from_value(args) {
                    Ok(v) => v,
                    Err(e) => {
                        return jsonrpc_result(
                            id,
                            mcp_tool_err(&format!("invalid table_query args: {e}"), None),
                        );
                    }
                };
                match self.hub.query_table("mcp", req, true).await {
                    Ok(res) => jsonrpc_result(id, mcp_tool_ok(&res)),
                    Err(e) => jsonrpc_result(id, mcp_tool_err(&e.to_string(), None)),
                }
            }
            "state_snapshot" => {
                let Some(label) = args.get("label").and_then(Value::as_str) else {
                    return jsonrpc_result(
                        id,
                        mcp_tool_err("state_snapshot requires string parameter 'label'", None),
                    );
                };
                match self.hub.take_snapshot("mcp", label).await {
                    Ok(snap) => jsonrpc_result(id, mcp_tool_ok(&snap)),
                    Err(e) => jsonrpc_result(id, mcp_tool_err(&e.to_string(), None)),
                }
            }
            "state_revert" => {
                let Some(label) = args.get("label").and_then(Value::as_str) else {
                    return jsonrpc_result(
                        id,
                        mcp_tool_err("state_revert requires string parameter 'label'", None),
                    );
                };
                match self.hub.revert_snapshot("mcp", label).await {
                    Ok(st) => jsonrpc_result(id, mcp_tool_ok(&st)),
                    Err(e) => jsonrpc_result(id, mcp_tool_err(&e.to_string(), None)),
                }
            }
            "invariant_fuzz" => {
                let req: FuzzRequest = match serde_json::from_value(args) {
                    Ok(v) => v,
                    Err(e) => {
                        return jsonrpc_result(
                            id,
                            mcp_tool_err(&format!("invalid invariant_fuzz args: {e}"), None),
                        );
                    }
                };
                match self.hub.fuzz("mcp", req).await {
                    Ok(rep) => jsonrpc_result(id, mcp_tool_ok(&rep)),
                    Err(e) => jsonrpc_result(id, mcp_tool_err(&e.to_string(), None)),
                }
            }
            "proposal_queue" => {
                let req: QueueProposalRequest = match serde_json::from_value(args) {
                    Ok(v) => v,
                    Err(e) => {
                        return jsonrpc_result(
                            id,
                            mcp_tool_err(&format!("invalid proposal_queue args: {e}"), None),
                        );
                    }
                };
                match self.hub.queue_proposal("mcp", req).await {
                    Ok(prop) => jsonrpc_result(id, mcp_tool_ok(&prop)),
                    Err(e) => jsonrpc_result(id, mcp_tool_err(&e.to_string(), None)),
                }
            }
            "proposal_status" => {
                let requested_id = args
                    .get("id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if let Some(pid) = requested_id {
                    match self.hub.get_proposal(pid).await {
                        Some(prop) => jsonrpc_result(id, mcp_tool_ok(&prop)),
                        None => jsonrpc_result(
                            id,
                            mcp_tool_err(&format!("proposal '{pid}' not found"), None),
                        ),
                    }
                } else {
                    let list = self.hub.list_proposals().await;
                    let pending_count = list
                        .iter()
                        .filter(|p| p.status == crate::sandbox::ProposalStatus::Pending)
                        .count();
                    jsonrpc_result(
                        id,
                        mcp_tool_ok(&json!({
                            "pending_count": pending_count,
                            "proposals": list,
                        })),
                    )
                }
            }
            other => jsonrpc_error(
                id,
                JSONRPC_INVALID_PARAMS,
                &format!("Unknown tool '{other}'"),
                None,
            ),
        }
    }

    async fn handle_resources_read(&self, id: Value, params: Value) -> Value {
        let Some(uri) = params.get("uri").and_then(Value::as_str) else {
            return jsonrpc_error(
                id,
                JSONRPC_INVALID_PARAMS,
                "resources/read requires string parameter 'uri'",
                None,
            );
        };

        if let Some(resource) = SKILL_FILES.iter().find(|file| file.uri == uri) {
            return jsonrpc_result(
                id,
                json!({
                    "contents": [{
                        "uri": resource.uri,
                        "mimeType": resource.mime,
                        "text": resource.text
                    }]
                }),
            );
        }

        match uri {
            "playground://status" => match self.hub.status().await {
                Ok(st) => {
                    let text =
                        serde_json::to_string_pretty(&st).unwrap_or_else(|_| "{}".to_owned());
                    jsonrpc_result(
                        id,
                        json!({
                            "contents": [{
                                "uri": uri,
                                "mimeType": "application/json",
                                "text": text,
                            }]
                        }),
                    )
                }
                Err(e) => jsonrpc_error(id, -32603, &e.to_string(), None),
            },
            "playground://templates" => {
                let list = PlaygroundHub::catalog_templates();
                let text = serde_json::to_string_pretty(&list).unwrap_or_else(|_| "[]".to_owned());
                jsonrpc_result(
                    id,
                    json!({
                        "contents": [{
                            "uri": uri,
                            "mimeType": "application/json",
                            "text": text,
                        }]
                    }),
                )
            }
            "playground://proposals" => {
                let list = self.hub.list_proposals().await;
                let text = serde_json::to_string_pretty(&list).unwrap_or_else(|_| "[]".to_owned());
                jsonrpc_result(
                    id,
                    json!({
                        "contents": [{
                            "uri": uri,
                            "mimeType": "application/json",
                            "text": text,
                        }]
                    }),
                )
            }
            "playground://sdk/rust" => jsonrpc_result(
                id,
                json!({
                    "contents": [{
                        "uri": uri,
                        "mimeType": "text/x-rust",
                        "text": ANTELOPE_RUST_SDK_SOURCE,
                    }]
                }),
            ),
            other => jsonrpc_error(
                id,
                MCP_RESOURCE_NOT_FOUND,
                &format!("Resource not found: '{other}'"),
                Some(json!({ "uri": other })),
            ),
        }
    }
}

fn handle_initialize() -> Value {
    json!({
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "capabilities": {
            "tools": {},
            "resources": {}
        },
        "serverInfo": {
            "name": "antelope-playground",
            "version": env!("CARGO_PKG_VERSION")
        },
        "instructions": "Local Antelope smart contract playground. Discover authoring and testing guides, example source and fixtures under `playground://skills/` via resources/list. Read `playground://sdk/rust` for the embedded `#![no_std]` `antelope_sdk` API. Compile contracts with `contract_compile`, deploy via `contract_deploy`, dry-run with `tx_simulate` (zero state mutation) before `tx_execute`, run property checks with `invariant_fuzz`, and queue audited bundles via `proposal_queue` for explicit human sign-off in the Mission-Control WebUI."
    })
}

fn jsonrpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn jsonrpc_error(id: Value, code: i64, message: &str, data: Option<Value>) -> Value {
    let mut err = json!({
        "code": code,
        "message": message
    });
    if let Some(d) = data
        && let Some(map) = err.as_object_mut()
    {
        map.insert("data".to_owned(), d);
    }
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": err
    })
}

fn mcp_tool_ok<T: serde::Serialize>(payload: &T) -> Value {
    let text = serde_json::to_string_pretty(payload).unwrap_or_else(|_| "{}".to_owned());
    json!({
        "content": [
            {
                "type": "text",
                "text": text
            }
        ],
        "isError": false
    })
}

fn mcp_tool_err(message: &str, details: Option<Value>) -> Value {
    let body = match details {
        Some(d) => json!({ "error": message, "details": d }),
        None => json!({ "error": message }),
    };
    let text = serde_json::to_string_pretty(&body).unwrap_or_else(|_| message.to_owned());
    json!({
        "content": [
            {
                "type": "text",
                "text": text
            }
        ],
        "isError": true
    })
}

// Keep discovery and reads on the same list. Only the compiled text is
// accessible, regardless of the current directory or client-supplied URI.
struct SkillFile {
    uri: &'static str,
    name: &'static str,
    description: &'static str,
    mime: &'static str,
    text: &'static str,
}

const SKILL_FILES: &[SkillFile] = &[
    SkillFile {
        uri: "playground://skills/antelope-contracts/SKILL.md",
        name: "Antelope contract development",
        description: "Design Rust actions, ABI layouts, authorization, storage and RAM billing.",
        mime: "text/markdown",
        text: include_str!("../../../../.agents/skills/antelope-contracts/SKILL.md"),
    },
    SkillFile {
        uri: "playground://skills/antelope-contracts/assets/tally.rs",
        name: "Tally contract",
        description: "Owner-authorized Rust example for contract_compile.",
        mime: "text/x-rust",
        text: include_str!("../../../../.agents/skills/antelope-contracts/assets/tally.rs"),
    },
    SkillFile {
        uri: "playground://skills/antelope-contracts/assets/tally.json",
        name: "Tally test case",
        description: "Test inputs, expected rows and payers, rejection reasons and seeded invariants.",
        mime: "application/json",
        text: include_str!("../../../../.agents/skills/antelope-contracts/assets/tally.json"),
    },
    SkillFile {
        uri: "playground://skills/antelope-contract-testing/SKILL.md",
        name: "Antelope contract testing",
        description: "Verify sandbox results and prepare a proposal for human review.",
        mime: "text/markdown",
        text: include_str!("../../../../.agents/skills/antelope-contract-testing/SKILL.md"),
    },
    SkillFile {
        uri: "playground://skills/antelope-contract-testing/scripts/check_contract.py",
        name: "Local contract test runner",
        description: "Python source for running a case in a disposable stdio MCP process.",
        mime: "text/x-python",
        text: include_str!(
            "../../../../.agents/skills/antelope-contract-testing/scripts/check_contract.py"
        ),
    },
];

/// Returns the list of MCP readable resources advertised by `resources/list`.
#[must_use]
pub fn resource_definitions() -> Vec<Value> {
    let mut resources = vec![
        json!({
            "uri": "playground://status",
            "name": "Playground Status",
            "description": "Live Savanna sandbox chain head, accounts, deployed contracts, compiler toolchain capabilities, snapshots, and recent activity count.",
            "mimeType": "application/json"
        }),
        json!({
            "uri": "playground://templates",
            "name": "Starter Contract Templates",
            "description": "Built-in starter Antelope contracts (hello_wat, counter_rs, vault_audit_rs patched & vulnerable) with source code, ABI JSON, sample actions, and invariants.",
            "mimeType": "application/json"
        }),
        json!({
            "uri": "playground://proposals",
            "name": "Human Approval Proposals",
            "description": "Queued AI-agent deployment/action proposals awaiting or completed by human operator approval.",
            "mimeType": "application/json"
        }),
        json!({
            "uri": "playground://sdk/rust",
            "name": "Antelope Rust no_std SDK Reference",
            "description": "Complete embedded zero-dependency `#![no_std]` `antelope_sdk` Rust smart contract API source bundled automatically by `contract_compile` (frontend: rust).",
            "mimeType": "text/x-rust"
        }),
    ];
    resources.extend(SKILL_FILES.iter().map(|file| {
        json!({
            "uri": file.uri,
            "name": file.name,
            "description": file.description,
            "mimeType": file.mime,
        })
    }));
    resources
}

/// Returns the 15 structured JSON-Schema MCP tool definitions advertised by `tools/list`.
#[must_use]
pub fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "playground_status",
            "description": "Inspect live sandbox chain status (head block, engine, accounts, deployed contracts, fork provenance), local compiler capabilities, recent activity count, snapshots, and pending human-approval proposals.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "sandbox_reset",
            "description": "Reset the deterministic local Savanna sandbox back to clean genesis state, optionally switching WASM execution engine ('winch', 'wasmi', 'lockstep') or block interval.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "engine": {
                        "type": "string",
                        "enum": ["winch", "wasmi", "lockstep"],
                        "description": "Optional WASM execution tier override."
                    },
                    "block_interval_ms": {
                        "type": "integer",
                        "minimum": 50,
                        "maximum": 10000,
                        "description": "Optional block interval in milliseconds (e.g. 500 or 200)."
                    },
                    "chain_name": {
                        "type": "string",
                        "description": "Optional synthetic chain name label."
                    }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "sandbox_fork_account",
            "description": "Lazily fork a live Antelope account (permissions, WASM bytecode, ABI, and multi-index table rows) from any chain_api_plugin RPC endpoint directly into the local sandbox.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "rpc_url": {
                        "type": "string",
                        "description": "Base HTTP(S) URL of an Antelope chain_api_plugin RPC node (e.g. https://api.acc.alcor.exchange or http://127.0.0.1:18888)."
                    },
                    "account": {
                        "type": "string",
                        "description": "Antelope account name to fork."
                    },
                    "tables": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Multi-index table names on `account` whose primary rows should be imported."
                    },
                    "max_rows_per_table": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 5000,
                        "default": 100,
                        "description": "Maximum rows fetched per table."
                    }
                },
                "required": ["rpc_url", "account"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "account_create",
            "description": "Create a new sandbox account with a deterministic K1 dev signing keypair and explicit RAM quota via a signed eosio::newaccount transaction.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "Valid Antelope Base32 account name (1-12 chars a-z, 1-5, .)."
                    },
                    "ram_bytes": {
                        "type": "integer",
                        "description": "RAM quota in bytes (-1 for unlimited; defaults to 10 MiB)."
                    }
                },
                "required": ["name"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "contract_templates",
            "description": "List built-in starter smart contract templates or fetch the complete source code, ABI JSON, sample actions, and invariant rules for a specific template ID.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": {
                        "type": "string",
                        "description": "Optional template ID ('hello_wat', 'counter_rs', 'vault_audit_rs', or 'vault_audit_rs_vulnerable'). Omit to list all templates."
                    },
                    "vulnerable": {
                        "type": "boolean",
                        "description": "When `id` is 'vault_audit_rs', set true to fetch the vulnerable mode."
                    }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "contract_compile",
            "description": "Compile and validate an Antelope smart contract against strict Spring (0, 0) WebAssembly 1.0 MVP rules, synthesizing ABI from `//@abi` comments when `abi_json` is omitted.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "Logical contract name." },
                    "frontend": {
                        "type": "string",
                        "enum": ["rust", "wat", "cpp_cdt", "raw_wasm"],
                        "description": "Compiler frontend selector."
                    },
                    "source": {
                        "type": "string",
                        "description": "Contract source code (Rust/WAT/C++) or base64/hex WASM (for raw_wasm)."
                    },
                    "abi_json": {
                        "type": "string",
                        "description": "Optional explicit Antelope ABI JSON (`eosio::abi/1.2`)."
                    }
                },
                "required": ["name", "frontend", "source"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "contract_deploy",
            "description": "Deploy WASM bytecode and optional ABI onto a sandbox account via signed eosio::setcode + eosio::setabi. Accepts either `source` + `frontend` (auto-compiles!) or precompiled `wasm_base64`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "account": { "type": "string", "description": "Target sandbox account name (e.g. 'dev')." },
                    "name": { "type": "string", "description": "Optional logical contract name when auto-compiling." },
                    "frontend": {
                        "type": "string",
                        "enum": ["rust", "wat", "cpp_cdt", "raw_wasm"],
                        "description": "Frontend used when `source` is supplied (defaults to 'rust')."
                    },
                    "source": { "type": "string", "description": "Source code to auto-compile and validate before deployment." },
                    "wasm_base64": { "type": "string", "description": "Base64-encoded WebAssembly binary bytecode (alternative to `source`)." },
                    "wasm_hex": { "type": "string", "description": "Hex-encoded WebAssembly binary bytecode (alternative to `source`)." },
                    "abi_json": { "type": "string", "description": "Optional explicit Antelope ABI JSON." },
                    "auto_create_account": { "type": "boolean", "default": false }
                },
                "required": ["account"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "tx_simulate",
            "description": "Dry-run simulate a contract action with ZERO persistent sandbox state mutation, returning full console output, nested traces, ABI-decoded BEFORE->AFTER table diffs, RAM deltas, diagnostics, and optional `wasmi == winch` lockstep proof.",
            "inputSchema": action_input_schema()
        }),
        json!({
            "name": "tx_execute",
            "description": "Execute a contract action and commit a deterministic Savanna block, returning full ExecutionReport with console output, nested action traces, ABI-decoded BEFORE->AFTER TableRowDiffs, RAM deltas, and structured diagnostics.",
            "inputSchema": action_input_schema()
        }),
        json!({
            "name": "table_query",
            "description": "Query primary-index multi-index table rows for `(code, scope, table)`, returning both raw hex bytes and rs_abieos ABI-decoded JSON objects.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "code": { "type": "string", "description": "Contract account owning the table." },
                    "scope": { "type": "string", "description": "Table scope name or numeric u64 (defaults to `code`)." },
                    "table": { "type": "string", "description": "Table name." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 1000, "default": 100 }
                },
                "required": ["code", "table"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "state_snapshot",
            "description": "Capture a named deterministic time-travel snapshot of the entire Savanna sandbox state for instant rewind or branching experiments.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "label": { "type": "string", "description": "Unique human-readable snapshot label." }
                },
                "required": ["label"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "state_revert",
            "description": "Rewind the sandbox cleanly back to a previously captured named time-travel snapshot.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "label": { "type": "string", "description": "Label of the target snapshot." }
                },
                "required": ["label"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "invariant_fuzz",
            "description": "Run the high-speed deterministic property/invariant fuzzer with snapshot isolation and delta-debugging counterexample shrinking. Restores baseline state automatically after completion.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "seed": { "type": "integer", "default": 42, "description": "Deterministic xorshift64 PRNG seed." },
                    "iterations": { "type": "integer", "minimum": 1, "maximum": 10000, "default": 50 },
                    "max_seq_len": { "type": "integer", "minimum": 0, "maximum": 64, "default": 6 },
                    "actors": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Pool of signing actor accounts."
                    },
                    "actions": {
                        "type": "array",
                        "items": { "type": "object" },
                        "description": "Weighted FuzzActionSpec generator entries (`account`, `action`, `params`, `weight`)."
                    },
                    "invariants": {
                        "type": "array",
                        "items": { "type": "object" },
                        "description": "InvariantRule specifications (`table_sum_lte`, `table_field_non_negative`, `row_count_lte`, `action_must_reject`, `no_unexpected_traps`)."
                    },
                    "shrink_counterexample": { "type": "boolean", "default": true }
                },
                "required": ["invariants"],
                "additionalProperties": true
            }
        }),
        json!({
            "name": "proposal_queue",
            "description": "Queue an audited deployment or action bundle into the Human Approval Gate with dry-run diffs, RAM deltas, and fuzz proof so a human operator can inspect and approve/reject it in the Mission-Control WebUI.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "title": { "type": "string", "description": "Concise proposal headline." },
                    "summary": { "type": "string", "description": "Security audit rationale and change summary." },
                    "proposed_by": { "type": "string", "default": "ai-agent" },
                    "target_account": { "type": "string", "description": "Primary contract account affected." },
                    "actions": {
                        "type": "array",
                        "items": { "type": "object" },
                        "description": "ActionRequest bundle to preview and optionally execute upon approval."
                    },
                    "dry_run_report": { "type": "object", "description": "Optional precomputed dry-run ExecutionReport." },
                    "auto_dry_run": { "type": "boolean", "default": true, "description": "Automatically simulate the first action when `dry_run_report` is omitted." },
                    "fuzz_summary": { "description": "Optional invariant fuzzer scorecard summary JSON." },
                    "metadata": { "description": "Optional arbitrary structured metadata (code hashes, PR links, etc.)." }
                },
                "required": ["title", "summary", "target_account"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "proposal_status",
            "description": "Check the human-approval gate status of a specific proposal by ID, or list all queued/approved/rejected proposals.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string", "description": "Optional proposal ID (e.g. 'prop-0001'). Omit to list all proposals." }
                },
                "additionalProperties": false
            }
        }),
    ]
}

fn action_input_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "account": { "type": "string", "description": "Target contract account." },
            "action": { "type": "string", "description": "Action name to invoke." },
            "actor": { "type": "string", "description": "Signing actor account (e.g. 'alice')." },
            "permission": { "type": "string", "default": "active", "description": "Signing permission level." },
            "authorization": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "actor": { "type": "string" },
                        "permission": { "type": "string" }
                    },
                    "required": ["actor"]
                },
                "description": "Optional explicit multi-signer authorization list."
            },
            "args_json": { "description": "JSON action arguments ABI-encoded via rs_abieos." },
            "hex_data": { "type": "string", "description": "Raw hex payload alternative to `args_json`." },
            "verify_lockstep": { "type": "boolean", "default": false, "description": "When true, verifies bit-exact execution parity between Wasmi and Winch." }
        },
        "required": ["account", "action"],
        "additionalProperties": false
    })
}
