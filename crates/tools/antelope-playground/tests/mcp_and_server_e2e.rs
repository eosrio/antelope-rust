//! End-to-end integration tests for `antelope-playground` Track P3 Wave 2:
//! - Production Stdio JSON-RPC 2.0 MCP Server (`initialize`, `notifications/initialized`, `ping`,
//!   `tools/list` [15 tools], `resources/list` & `resources/read` [`playground://sdk/rust`],
//!   real `counter_rs` compile + deploy + simulate + execute ABI diffs + snapshot/revert +
//!   `invariant_fuzz` + `proposal_queue`/`proposal_status` + `sandbox_reset`)
//! - Pure-Rust Tokio HTTP/1.1 + SSE Server (`GET /` zero-CDN HTML check, `/api/status`,
//!   `/api/templates`, `/api/compile`, `/api/deploy`, `/api/simulate`, `/api/execute`,
//!   `/api/table`, `/api/snapshot`, `/api/snapshots`, `/api/revert`, `/api/fuzz`,
//!   `/api/proposals`, `/api/proposals/{id}/decide`, `/api/account`, `/api/reset`,
//!   `/api/fork`, `/api/demo/vault-audit`, and live `/api/stream` SSE event delivery)
//! - Shared-state proof: MCP tool calls mutate the exact same live sandbox as HTTP and stream
//!   real-time `source: "mcp"` SSE events to connected Mission-Control WebUI subscribers
//! - Full Vault Security Audit Demo (real `rustc` vulnerable exploit caught -> patched 100% pass)

use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use antelope_playground::compiler::probe_capabilities;
use antelope_playground::fuzzer::extract_field_i128;
use antelope_playground::mcp::{MCP_PROTOCOL_VERSION, McpServer};
use antelope_playground::sandbox::{ProposalStatus, SandboxConfig};
use antelope_playground::server::{
    API_TOKEN_HEADER, PlaygroundHub, PlaygroundServer, PlaygroundServerConfig,
};
use antelope_playground::templates::{
    VAULT_AUDIT_ABI_JSON, counter_rs_template, hello_wat_template, vault_audit_wat_source,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

fn parse_tool_json(resp: &Value) -> Value {
    assert!(
        resp.get("error").is_none(),
        "unexpected JSON-RPC error: {resp}"
    );
    let result = resp.get("result").expect("missing JSON-RPC result");
    assert_eq!(
        result.get("isError").and_then(Value::as_bool),
        Some(false),
        "MCP tool returned isError=true: {result}"
    );
    let text = result["content"][0]["text"]
        .as_str()
        .expect("missing content[0].text");
    serde_json::from_str::<Value>(text).expect("tool text content must be valid JSON")
}

#[tokio::test]
async fn mcp_json_rpc_session_full_lifecycle() {
    let hub = PlaygroundHub::new(SandboxConfig::default()).expect("boot PlaygroundHub");
    let mcp = McpServer::new(hub);

    // 1. Verify newline-delimited reader/writer framing with notification silence!
    let handshake_input = concat!(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{},\"clientInfo\":{\"name\":\"test\",\"version\":\"1.0\"}}}\n",
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n"
    );
    let cursor = Cursor::new(handshake_input.as_bytes().to_vec());
    let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
    struct ChannelWriter(std::sync::mpsc::Sender<Vec<u8>>);
    impl std::io::Write for ChannelWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let _ = self.0.send(buf.to_vec());
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    mcp.serve_reader_writer(cursor, ChannelWriter(tx))
        .await
        .expect("serve_reader_writer");

    let mut out_buf: Vec<u8> = Vec::new();
    while let Ok(chunk) = rx.try_recv() {
        out_buf.extend_from_slice(&chunk);
    }
    let out_str = String::from_utf8(out_buf).expect("UTF-8 MCP output");
    let lines: Vec<&str> = out_str.lines().collect();
    assert_eq!(
        lines.len(),
        2,
        "notifications/initialized MUST NOT emit a response frame; got: {lines:?}"
    );

    let init_resp: Value = serde_json::from_str(lines[0]).expect("parse init");
    assert_eq!(init_resp["id"], 1);
    assert_eq!(init_resp["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
    assert!(init_resp["result"]["capabilities"]["tools"].is_object());
    assert!(init_resp["result"]["capabilities"]["resources"].is_object());
    assert_eq!(
        init_resp["result"]["serverInfo"]["name"],
        "antelope-playground"
    );

    let ping_resp: Value = serde_json::from_str(lines[1]).expect("parse ping");
    assert_eq!(ping_resp["id"], 2);
    assert_eq!(ping_resp["result"], json!({}));

    // 2. tools/list: verify all 15 structured JSON-Schema tools.
    let tools_resp = mcp
        .handle_value(json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }))
        .await
        .expect("tools/list response");
    let tools = tools_resp["result"]["tools"]
        .as_array()
        .expect("tools array");
    assert!(
        tools.len() >= 15,
        "expected >= 15 MCP tools, got {}",
        tools.len()
    );
    let tool_names: Vec<&str> = tools
        .iter()
        .filter_map(|t| t.get("name").and_then(Value::as_str))
        .collect();
    for expected in [
        "playground_status",
        "sandbox_reset",
        "sandbox_fork_account",
        "account_create",
        "contract_templates",
        "contract_compile",
        "contract_deploy",
        "tx_simulate",
        "tx_execute",
        "table_query",
        "state_snapshot",
        "state_revert",
        "invariant_fuzz",
        "proposal_queue",
        "proposal_status",
    ] {
        assert!(
            tool_names.contains(&expected),
            "missing required MCP tool '{expected}' in {tool_names:?}"
        );
    }

    // 3. resources/list & resources/read (`playground://sdk/rust` + unknown URI -32002).
    let res_list = mcp
        .handle_value(json!({ "jsonrpc": "2.0", "id": 4, "method": "resources/list" }))
        .await
        .expect("resources/list");
    let resources = res_list["result"]["resources"].as_array().unwrap();
    assert_eq!(resources.len(), 9);
    for (path, mime, source) in [
        (
            "antelope-contracts/SKILL.md",
            "text/markdown",
            include_str!("../../../../.agents/skills/antelope-contracts/SKILL.md"),
        ),
        (
            "antelope-contracts/assets/tally.rs",
            "text/x-rust",
            include_str!("../../../../.agents/skills/antelope-contracts/assets/tally.rs"),
        ),
        (
            "antelope-contracts/assets/tally.json",
            "application/json",
            include_str!("../../../../.agents/skills/antelope-contracts/assets/tally.json"),
        ),
        (
            "antelope-contract-testing/SKILL.md",
            "text/markdown",
            include_str!("../../../../.agents/skills/antelope-contract-testing/SKILL.md"),
        ),
        (
            "antelope-contract-testing/scripts/check_contract.py",
            "text/x-python",
            include_str!(
                "../../../../.agents/skills/antelope-contract-testing/scripts/check_contract.py"
            ),
        ),
    ] {
        let uri = format!("playground://skills/{path}");
        let entry = resources
            .iter()
            .find(|r| r["uri"] == uri)
            .expect("listed skill file");
        assert_eq!(entry["mimeType"], mime);
        let response = mcp
            .handle_value(json!({
                "jsonrpc": "2.0", "id": path, "method": "resources/read", "params": { "uri": uri }
            }))
            .await
            .expect("read skill file");
        assert_eq!(response["id"], path);
        let item = &response["result"]["contents"][0];
        assert_eq!(item["uri"], uri);
        assert_eq!(item["mimeType"], mime);
        assert_eq!(item["text"], source);
    }

    let sdk_res = mcp
        .handle_value(json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "resources/read",
            "params": { "uri": "playground://sdk/rust" }
        }))
        .await
        .expect("resources/read sdk/rust");
    let sdk_text = sdk_res["result"]["contents"][0]["text"]
        .as_str()
        .expect("sdk text");
    assert!(sdk_text.contains("pub struct TableI64"));
    assert!(sdk_text.contains("pub fn require_auth"));
    assert!(sdk_text.contains("pub struct Reader"));

    for uri in [
        "playground://does-not-exist",
        "playground://skills/antelope-contracts/assets/../SKILL.md",
    ] {
        let missing_res = mcp
            .handle_value(json!({
                "jsonrpc": "2.0",
                "id": uri,
                "method": "resources/read",
                "params": { "uri": uri }
            }))
            .await
            .expect("unknown resource");
        assert_eq!(missing_res["id"], uri);
        assert_eq!(missing_res["error"]["code"], -32002);
    }

    // 4. `contract_compile` & `contract_deploy` (real `counter_rs` when rustc+wasm32 available!).
    let caps = probe_capabilities();
    let (action_name, args_inc1, args_inc2, table_name, field_name) = if caps.rust_frontend_ready {
        let counter = counter_rs_template();
        let compiled = parse_tool_json(
            &mcp.handle_value(json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "contract_compile",
                    "arguments": {
                        "name": "counter_rs",
                        "frontend": "rust",
                        "source": counter.source
                    }
                }
            }))
            .await
            .unwrap(),
        );
        assert_eq!(compiled["mvp_valid"], true);
        assert!(compiled["wasm_bytes_len"].as_u64().unwrap() > 0);
        assert!(
            compiled["abi_json"]
                .as_str()
                .is_some_and(|s| s.contains("\"counts\"")),
            "expected synthesized //@abi JSON for counter_rs"
        );

        let deployed = parse_tool_json(
            &mcp.handle_value(json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "contract_deploy",
                    "arguments": {
                        "account": "dev",
                        "wasm_base64": compiled["wasm_base64"],
                        "abi_json": compiled["abi_json"]
                    }
                }
            }))
            .await
            .unwrap(),
        );
        assert_eq!(deployed["success"], true);
        assert_eq!(deployed["account"], "dev");

        (
            "inc",
            json!({ "user": "alice", "delta": 5 }),
            json!({ "user": "alice", "delta": 3 }),
            "counts",
            "count",
        )
    } else {
        let hello = hello_wat_template();
        let deployed = parse_tool_json(
            &mcp.handle_value(json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "contract_deploy",
                    "arguments": {
                        "account": "dev",
                        "name": "hello_wat",
                        "frontend": "wat",
                        "source": hello.source,
                        "abi_json": hello.abi_json
                    }
                }
            }))
            .await
            .unwrap(),
        );
        assert_eq!(deployed["success"], true);
        (
            "hi",
            json!({ "user": "alice" }),
            json!({ "user": "alice" }),
            "greets",
            "count",
        )
    };

    // 5. `tx_simulate` with `verify_lockstep: true` -> ZERO persistent state mutation!
    let sim = parse_tool_json(
        &mcp.handle_value(json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "tx_simulate",
                "arguments": {
                    "account": "dev",
                    "action": action_name,
                    "actor": "alice",
                    "args_json": args_inc1,
                    "verify_lockstep": true
                }
            }
        }))
        .await
        .unwrap(),
    );
    assert_eq!(sim["status"], "executed");
    assert_eq!(sim["simulated"], true);
    assert_eq!(sim["lockstep_verified"], true);
    assert_eq!(sim["state_diffs"][0]["kind"], "inserted");

    let tbl_after_sim = parse_tool_json(
        &mcp.handle_value(json!({
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {
                "name": "table_query",
                "arguments": { "code": "dev", "scope": "dev", "table": table_name }
            }
        }))
        .await
        .unwrap(),
    );
    assert!(
        tbl_after_sim["rows"].as_array().unwrap().is_empty(),
        "tx_simulate must not mutate state"
    );

    // 6. `state_snapshot`, `tx_execute` #1 & #2 asserting BEFORE -> AFTER ABI diffs, then `state_revert`.
    let snap = parse_tool_json(
        &mcp.handle_value(json!({
            "jsonrpc": "2.0",
            "id": 14,
            "method": "tools/call",
            "params": {
                "name": "state_snapshot",
                "arguments": { "label": "clean-deployed" }
            }
        }))
        .await
        .unwrap(),
    );
    assert_eq!(snap["label"], "clean-deployed");

    let exec1 = parse_tool_json(
        &mcp.handle_value(json!({
            "jsonrpc": "2.0",
            "id": 15,
            "method": "tools/call",
            "params": {
                "name": "tx_execute",
                "arguments": {
                    "account": "dev",
                    "action": action_name,
                    "actor": "alice",
                    "args_json": args_inc1,
                    "verify_lockstep": true
                }
            }
        }))
        .await
        .unwrap(),
    );
    assert_eq!(exec1["status"], "executed");
    assert_eq!(exec1["simulated"], false);
    assert_eq!(exec1["lockstep_verified"], true);
    assert_eq!(exec1["state_diffs"][0]["kind"], "inserted");
    let count1 = extract_field_i128(&exec1["state_diffs"][0]["after_json"], field_name)
        .expect("numeric count after exec1");
    assert!(count1 > 0);

    let exec2 = parse_tool_json(
        &mcp.handle_value(json!({
            "jsonrpc": "2.0",
            "id": 16,
            "method": "tools/call",
            "params": {
                "name": "tx_execute",
                "arguments": {
                    "account": "dev",
                    "action": action_name,
                    "actor": "alice",
                    "args_json": args_inc2
                }
            }
        }))
        .await
        .unwrap(),
    );
    assert_eq!(exec2["status"], "executed");
    assert_eq!(exec2["state_diffs"][0]["kind"], "modified");
    let before2 = extract_field_i128(&exec2["state_diffs"][0]["before_json"], field_name).unwrap();
    let after2 = extract_field_i128(&exec2["state_diffs"][0]["after_json"], field_name).unwrap();
    assert_eq!(before2, count1);
    assert!(after2 > before2);

    let _reverted = parse_tool_json(
        &mcp.handle_value(json!({
            "jsonrpc": "2.0",
            "id": 17,
            "method": "tools/call",
            "params": {
                "name": "state_revert",
                "arguments": { "label": "clean-deployed" }
            }
        }))
        .await
        .unwrap(),
    );
    let tbl_after_revert = parse_tool_json(
        &mcp.handle_value(json!({
            "jsonrpc": "2.0",
            "id": 18,
            "method": "tools/call",
            "params": {
                "name": "table_query",
                "arguments": { "code": "dev", "scope": "dev", "table": table_name }
            }
        }))
        .await
        .unwrap(),
    );
    assert!(tbl_after_revert["rows"].as_array().unwrap().is_empty());

    // 7. `invariant_fuzz`: deploy vulnerable vault (fast WAT) and verify MCP catches exploit!
    let _deploy_vuln = parse_tool_json(
        &mcp.handle_value(json!({
            "jsonrpc": "2.0",
            "id": 19,
            "method": "tools/call",
            "params": {
                "name": "contract_deploy",
                "arguments": {
                    "account": "dev",
                    "name": "vault_vuln",
                    "frontend": "wat",
                    "source": vault_audit_wat_source(true),
                    "abi_json": VAULT_AUDIT_ABI_JSON
                }
            }
        }))
        .await
        .unwrap(),
    );

    let fuzz_res = parse_tool_json(
        &mcp.handle_value(json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {
                "name": "invariant_fuzz",
                "arguments": {
                    "seed": 42,
                    "iterations": 32,
                    "max_seq_len": 6,
                    "actors": ["alice", "bob"],
                    "actions": [
                        {
                            "account": "dev",
                            "action": "deposit",
                            "params": {
                                "owner": { "kind": "actor" },
                                "amount": { "kind": "int_range", "min": 10, "max": 100 }
                            },
                            "weight": 3
                        }
                    ],
                    "invariants": [
                        {
                            "kind": "action_must_reject",
                            "account": "dev",
                            "action": "withdraw",
                            "forbidden_actor": "bob",
                            "args_json": { "owner": "alice", "amount": 5 }
                        },
                        { "kind": "no_unexpected_traps" }
                    ]
                }
            }
        }))
        .await
        .unwrap(),
    );
    assert_eq!(fuzz_res["passed"], false);
    assert!(
        fuzz_res["counterexample"]["minimized_sequence_len"]
            .as_u64()
            .unwrap()
            >= 1
    );

    // 8. `proposal_queue` + `proposal_status` (verifying auto-simulated dry-run report!).
    let prop = parse_tool_json(
        &mcp.handle_value(json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": {
                "name": "proposal_queue",
                "arguments": {
                    "title": "Patch Vault Auth Check",
                    "summary": "Restores require_auth(owner) before withdraw",
                    "proposed_by": "audit-agent",
                    "target_account": "dev",
                    "actions": [{
                        "account": "dev",
                        "action": "deposit",
                        "actor": "alice",
                        "args_json": { "owner": "alice", "amount": 50 }
                    }]
                }
            }
        }))
        .await
        .unwrap(),
    );
    let prop_id = prop["id"].as_str().expect("proposal id").to_owned();
    assert_eq!(prop["status"], "pending");
    assert_eq!(prop["input"]["dry_run_report"]["status"], "executed");
    assert_eq!(
        prop["input"]["dry_run_report"]["state_diffs"][0]["kind"],
        "inserted"
    );

    let prop_check = parse_tool_json(
        &mcp.handle_value(json!({
            "jsonrpc": "2.0",
            "id": 22,
            "method": "tools/call",
            "params": {
                "name": "proposal_status",
                "arguments": { "id": prop_id }
            }
        }))
        .await
        .unwrap(),
    );
    assert_eq!(prop_check["status"], "pending");

    // 9. `account_create` & `sandbox_reset` (engine switch to `wasmi` @ 200ms).
    let acct = parse_tool_json(
        &mcp.handle_value(json!({
            "jsonrpc": "2.0",
            "id": 23,
            "method": "tools/call",
            "params": {
                "name": "account_create",
                "arguments": { "name": "treasury", "ram_bytes": 131072 }
            }
        }))
        .await
        .unwrap(),
    );
    assert_eq!(acct["name"], "treasury");

    let reset = parse_tool_json(
        &mcp.handle_value(json!({
            "jsonrpc": "2.0",
            "id": 24,
            "method": "tools/call",
            "params": {
                "name": "sandbox_reset",
                "arguments": { "engine": "wasmi", "block_interval_ms": 200 }
            }
        }))
        .await
        .unwrap(),
    );
    assert_eq!(reset["engine"], "wasmi");
    assert_eq!(reset["block_interval_ms"], 200);
}

#[tokio::test]
async fn http_server_and_sse_shared_state_e2e() {
    let hub = PlaygroundHub::new(SandboxConfig::default()).expect("boot PlaygroundHub");
    let mcp = McpServer::new(hub.clone());

    let listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let server = PlaygroundServer::bind(PlaygroundServerConfig::new(listen), hub)
        .await
        .expect("bind loopback playground HTTP server");
    let addr = server.local_addr();
    let base = format!("http://{addr}");
    // PRR-085: every POST must carry the per-process session token.
    let mut default_headers = reqwest::header::HeaderMap::new();
    default_headers.insert(
        API_TOKEN_HEADER,
        reqwest::header::HeaderValue::from_str(server.session_token()).expect("token header"),
    );
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .default_headers(default_headers)
        .build()
        .expect("reqwest client");

    // 1. `GET /` serves non-empty valid HTML with ZERO external CDN/font/script URLs!
    let html_resp = client.get(format!("{base}/")).send().await.expect("GET /");
    assert_eq!(html_resp.status(), 200);
    let html = html_resp.text().await.expect("read HTML body");
    assert!(html.len() > 2_000, "embedded UI HTML unexpectedly small");
    assert!(html.to_ascii_lowercase().contains("<!doctype html>"));
    assert!(html.contains("antelope-playground"));
    assert!(html.contains("/api/stream"));
    assert!(
        html.contains(server.session_token()),
        "WebUI must embed the API session token"
    );
    for forbidden in [
        "cdn.jsdelivr.net",
        "unpkg.com",
        "cdnjs.cloudflare.com",
        "fonts.googleapis.com",
        "fonts.gstatic.com",
        "<script src=",
        "<link rel=\"stylesheet\"",
    ] {
        assert!(
            !html.contains(forbidden),
            "embedded ui.html must have zero external CDN/script/font references; found '{forbidden}'"
        );
    }

    // The studio uses the website fonts without a CDN or a runtime assets directory.
    assert!(html.contains("@font-face"));
    assert!(!html.contains("/* PLAYGROUND_FONTS */"));
    for name in ["dm-sans.woff2", "instrument-serif.woff2"] {
        assert!(html.contains(name));
        let url = format!("{base}/{name}");
        let response = client.get(&url).send().await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()["content-type"], "font/woff2");
        let bytes = response.bytes().await.unwrap();
        assert!(bytes.starts_with(b"wOF2"));
        let head = client.head(&url).send().await.unwrap();
        assert_eq!(head.status(), 200);
        assert_eq!(head.headers()["content-length"], bytes.len().to_string());
        assert!(head.bytes().await.unwrap().is_empty());
    }

    // 2. Open live SSE stream (`GET /api/stream`) BEFORE mutations and read initial `init` frame!
    let mut sse_stream = TcpStream::connect(addr).await.expect("connect SSE socket");
    let sse_req =
        format!("GET /api/stream HTTP/1.1\r\nHost: {addr}\r\nAccept: text/event-stream\r\n\r\n");
    sse_stream
        .write_all(sse_req.as_bytes())
        .await
        .expect("write SSE request");
    let mut sse_reader = BufReader::new(sse_stream);

    let mut header_block = String::new();
    loop {
        let mut line = String::new();
        sse_reader
            .read_line(&mut line)
            .await
            .expect("read SSE header line");
        header_block.push_str(&line);
        if line == "\r\n" || line.is_empty() {
            break;
        }
    }
    assert!(
        header_block.contains("200 OK"),
        "SSE headers: {header_block}"
    );
    assert!(
        header_block
            .to_ascii_lowercase()
            .contains("text/event-stream"),
        "missing SSE content-type: {header_block}"
    );

    let (init_ev, init_data) = read_next_sse_event(&mut sse_reader).await;
    assert_eq!(init_ev, "init");
    let initial_snap: Value = serde_json::from_str(&init_data).expect("parse SSE init");
    assert_eq!(initial_snap["sandbox"]["head_block_num"], 100);

    // 3. `GET /api/status` & `GET /api/templates`.
    let status: Value = client
        .get(format!("{base}/api/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status["sandbox"]["head_block_num"], 100);
    assert!(
        status["capabilities"]["wat_frontend_ready"]
            .as_bool()
            .unwrap()
    );

    let tmpls: Value = client
        .get(format!("{base}/api/templates"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tmpls.as_array().unwrap().len(), 4);

    // 4. `POST /api/compile` (both success and structured 400 compile error).
    let hello = hello_wat_template();
    let compile_ok: Value = client
        .post(format!("{base}/api/compile"))
        .json(&json!({
            "name": "hello_wat",
            "frontend": "wat",
            "source": hello.source,
            "abi_json": hello.abi_json
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(compile_ok["mvp_valid"], true);
    assert!(compile_ok["wasm_bytes_len"].as_u64().unwrap() > 0);

    let compile_err = client
        .post(format!("{base}/api/compile"))
        .json(&json!({
            "name": "broken",
            "frontend": "wat",
            "source": "(module (invalid syntax"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(compile_err.status(), 400);

    // 5. `POST /api/deploy` -> `POST /api/simulate` (zero mutation) -> `POST /api/snapshot` ->
    //    `POST /api/execute` -> `POST /api/table` -> `POST /api/revert`!
    let deployed: Value = client
        .post(format!("{base}/api/deploy"))
        .json(&json!({
            "account": "dev",
            "name": "vault_vuln",
            "frontend": "wat",
            "source": vault_audit_wat_source(true),
            "abi_json": VAULT_AUDIT_ABI_JSON
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(deployed["success"], true);

    let simulated: Value = client
        .post(format!("{base}/api/simulate"))
        .json(&json!({
            "account": "dev",
            "action": "deposit",
            "actor": "alice",
            "args_json": { "owner": "alice", "amount": 50 },
            "verify_lockstep": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(simulated["status"], "executed");
    assert_eq!(simulated["simulated"], true);
    assert_eq!(simulated["lockstep_verified"], true);

    let snap_created: Value = client
        .post(format!("{base}/api/snapshot"))
        .json(&json!({ "label": "before-deposit" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(snap_created["label"], "before-deposit");

    let snaps_list: Value = client
        .get(format!("{base}/api/snapshots"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(snaps_list.as_array().unwrap().len(), 1);

    let executed: Value = client
        .post(format!("{base}/api/execute"))
        .json(&json!({
            "account": "dev",
            "action": "deposit",
            "actor": "alice",
            "args_json": { "owner": "alice", "amount": 100 },
            "verify_lockstep": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(executed["status"], "executed");
    assert_eq!(executed["lockstep_verified"], true);
    assert_eq!(executed["state_diffs"][0]["kind"], "inserted");

    let table_rows: Value = client
        .post(format!("{base}/api/table"))
        .json(&json!({ "code": "dev", "scope": "dev", "table": "balances", "limit": 10 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(table_rows["rows"].as_array().unwrap().len(), 1);
    assert_eq!(
        extract_field_i128(&table_rows["rows"][0]["json"], "balance"),
        Some(100)
    );

    // 6. `POST /api/fuzz` catches unauthorized withdraw exploit on vulnerable vault!
    let fuzz: Value = client
        .post(format!("{base}/api/fuzz"))
        .json(&json!({
            "seed": 42,
            "iterations": 16,
            "max_seq_len": 4,
            "actors": ["alice", "bob"],
            "actions": [{
                "account": "dev",
                "action": "deposit",
                "params": {
                    "owner": { "kind": "actor" },
                    "amount": { "kind": "int_range", "min": 10, "max": 50 }
                },
                "weight": 1
            }],
            "invariants": [{
                "kind": "action_must_reject",
                "account": "dev",
                "action": "withdraw",
                "forbidden_actor": "bob",
                "args_json": { "owner": "alice", "amount": 10 }
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fuzz["passed"], false);
    assert!(fuzz["counterexample"].is_object());

    // 7. `POST /api/proposals` + `GET /api/proposals` + `POST /api/proposals/{id}/decide`.
    let created_prop: Value = client
        .post(format!("{base}/api/proposals"))
        .json(&json!({
            "title": "Human Gate Deposit Check",
            "summary": "Approve additional deposit after audit",
            "proposed_by": "test-suite",
            "target_account": "dev",
            "actions": [{
                "account": "dev",
                "action": "deposit",
                "actor": "alice",
                "args_json": { "owner": "alice", "amount": 25 }
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let prop_id = created_prop["id"].as_str().unwrap().to_owned();
    assert_eq!(created_prop["status"], "pending");

    let decided: Value = client
        .post(format!("{base}/api/proposals/{prop_id}/decide"))
        .json(&json!({
            "approved": true,
            "note": "Verified ABI diff & RAM cost",
            "execute_on_approve": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(decided["status"], "approved");
    assert_eq!(decided["decision_note"], "Verified ABI diff & RAM cost");
    assert_eq!(decided["execution_reports"][0]["status"], "executed");

    // 8. `POST /api/revert` + `POST /api/account` + SHARED-STATE PROOF via MCP tool call!
    let _reverted: Value = client
        .post(format!("{base}/api/revert"))
        .json(&json!({ "label": "before-deposit" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let created_acct: Value = client
        .post(format!("{base}/api/account"))
        .json(&json!({ "name": "httpuser", "ram_bytes": 65536 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(created_acct["name"], "httpuser");

    let mcp_acct = parse_tool_json(
        &mcp.handle_value(json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": "account_create",
                "arguments": { "name": "mcpagent", "ram_bytes": 65536 }
            }
        }))
        .await
        .unwrap(),
    );
    assert_eq!(mcp_acct["name"], "mcpagent");

    let status_after_mcp: Value = client
        .get(format!("{base}/api/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        status_after_mcp["sandbox"]["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["name"] == "mcpagent"),
        "HTTP /api/status must reflect account created via shared MCP server"
    );

    // Drain SSE events and confirm live delivery of BOTH HTTP execute AND MCP account_create!
    let mut saw_http_exec = false;
    let mut saw_mcp_acct = false;
    for _ in 0..40 {
        let (ev_name, data) = read_next_sse_event(&mut sse_reader).await;
        if ev_name == "activity" {
            let parsed: Value = serde_json::from_str(&data).expect("parse SSE activity");
            if parsed["source"] == "http" && parsed["kind"] == "execute" {
                saw_http_exec = true;
            }
            if parsed["source"] == "mcp"
                && parsed["kind"] == "account_create"
                && parsed["payload"]["name"] == "mcpagent"
            {
                saw_mcp_acct = true;
                break;
            }
        }
    }
    assert!(
        saw_http_exec,
        "SSE stream did not deliver HTTP execute activity"
    );
    assert!(
        saw_mcp_acct,
        "SSE stream did not deliver shared MCP account_create activity"
    );

    server.wait_stopped().await;
}

#[tokio::test]
async fn vault_audit_demo_catches_exploit_and_verifies_patch() {
    let hub = PlaygroundHub::new(SandboxConfig::default()).expect("boot hub");
    let report = hub
        .run_vault_audit_demo("demo")
        .await
        .expect("run vault audit demo");

    assert!(
        !report.vulnerable_fuzz.passed,
        "vulnerable vault MUST fail invariant fuzzing"
    );
    assert!(report.vulnerable_fuzz.counterexample.is_some());
    assert!(
        report.patched_fuzz.passed,
        "patched vault MUST pass 100% of fuzzing iterations"
    );
    assert!(report.deposit_report.lockstep_verified);
    assert_eq!(report.proposal.status, ProposalStatus::Pending);
    assert!(report.proposal.input.dry_run_report.is_some());
    assert!(report.proposal.input.fuzz_summary.is_some());
}

async fn read_next_sse_event(reader: &mut BufReader<TcpStream>) -> (String, String) {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut event_name = String::from("message");
        let mut data_lines = Vec::new();
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).await.expect("read SSE line");
            assert!(n > 0, "SSE stream closed unexpectedly");
            let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
            if trimmed.is_empty() {
                if !data_lines.is_empty() {
                    return (event_name, data_lines.join("\n"));
                }
                continue;
            }
            if trimmed.starts_with(':') {
                continue;
            }
            if let Some(ev) = trimmed.strip_prefix("event:") {
                event_name = ev.trim().to_owned();
            } else if let Some(d) = trimmed.strip_prefix("data:") {
                data_lines.push(d.trim_start().to_owned());
            }
        }
    })
    .await
    .expect("timed out waiting for SSE frame")
}
