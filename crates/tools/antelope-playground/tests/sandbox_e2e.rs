//! End-to-end offline integration tests for `antelope-playground` Track P3 Wave 1:
//! - Deterministic Savanna genesis boot (`Winch` & `Wasmi`, 500ms & 200ms)
//! - Signed `eosio::setcode` + `eosio::setabi` deployment & Spring `(0, 0)` MVP validation
//! - ABI-decoded `execute_action` & zero-mutation `simulate_action` with `wasmi == winch` lockstep
//! - Exact BEFORE -> AFTER `TableRowDiff` (`Inserted`, `Modified`, `Erased`) & `AccountRamDelta`
//! - Structured failure diagnostics (`missing_authority`, `eosio_assert`, RAM quota, WASM trap)
//! - Linear fast-path & non-linear branching time-travel snapshots (`take_snapshot` / `revert_snapshot`)
//! - Lazy live RPC forking (`RpcForkClient` + `fork_account_into_sandbox`) against local mock HTTP server
//! - Deterministic `InvariantFuzzer` catching unauthorized vault withdrawal + shrinking counterexample
//! - Human approval gate `Proposal` lifecycle

use std::collections::BTreeMap;
use std::str::FromStr;

use antelope_chain::ExecutionTier;
use antelope_playground::fork_rpc::fork_account_into_sandbox;
use antelope_playground::fuzzer::{
    FuzzActionSpec, FuzzConfig, FuzzParamSpec, InvariantFuzzer, InvariantRule, extract_field_i128,
};
use antelope_playground::sandbox::{
    ActionAuthorization, ActionRequest, DEFAULT_MAX_TRANSACTION_TIME_MS, DiffKind, ExecutionStatus,
    PlaygroundSandbox, ProposalInput, ProposalStatus, SandboxConfig,
};
use antelope_playground::templates::{
    HELLO_WAT_ABI_JSON, HELLO_WAT_SOURCE, VAULT_AUDIT_ABI_JSON, all_templates, get_template,
    hello_wat_template, vault_audit_wat_source,
};
use antelope_primitives::Name;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use rs_abieos::Abieos;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[test]
fn genesis_boot_accounts_create_reset_and_mvp_rejection() {
    // 1. Default 500ms Winch boot with all 5 pre-funded dev accounts.
    let mut sb = PlaygroundSandbox::new(SandboxConfig::default()).expect("boot default sandbox");
    let st = sb.status().expect("status");
    assert_eq!(st.engine, "winch");
    assert_eq!(st.block_interval_ms, 500);
    assert_eq!(st.head_block_num, 100);
    for acct in ["eosio", "alice", "bob", "charlie", "dev"] {
        assert!(sb.has_account(acct), "missing pre-funded account {acct}");
        assert!(
            sb.account_public_key(acct)
                .is_some_and(|k| k.starts_with("PUB_K1_")),
            "account {acct} missing deterministic K1 dev key"
        );
    }

    // 2. 200ms Alcor-timing sandbox on Wasmi tier also boots cleanly.
    let sb_200 = PlaygroundSandbox::new(SandboxConfig {
        chain_name: "playground-200ms".to_owned(),
        block_interval_ms: 200,
        execution_tier: ExecutionTier::Wasmi,
        default_ram_bytes: 1_048_576,
        ..SandboxConfig::default()
    })
    .expect("boot 200ms sandbox");
    let st200 = sb_200.status().expect("status 200ms");
    assert_eq!(st200.block_interval_ms, 200);
    assert_eq!(st200.engine, "wasmi");

    // 3. Create custom account via signed `eosio::newaccount`.
    let created = sb
        .create_account("myvault", 65_536)
        .expect("create custom account");
    assert_eq!(created.name, "myvault");
    assert_eq!(created.ram_quota_bytes, 65_536);
    assert!(created.has_dev_key);

    // 4. Genuine Spring (0, 0) MVP validation rejects invalid WASM (missing `apply` / post-MVP).
    let bad_wasm = wat::parse_str(r#"(module (func (export "not_apply")))"#).expect("parse bad");
    let bad_res = sb
        .deploy_contract("dev", &bad_wasm, None, &[])
        .expect("deploy_contract returns structured failure");
    assert!(!bad_res.success, "invalid contract must NOT deploy");
    assert!(!bad_res.diagnostics.is_empty());

    // 5. Reset returns cleanly to genesis state without `myvault`.
    let after_reset = sb.reset().expect("reset sandbox");
    assert_eq!(after_reset.head_block_num, 100);
    assert!(!sb.has_account("myvault"));
    assert!(sb.has_account("alice"));
}

#[test]
fn wat_deploy_simulate_isolation_execute_abi_diffs_ram_lockstep_and_diagnostics() {
    let mut sb = PlaygroundSandbox::new(SandboxConfig::default()).expect("boot sandbox");
    let tmpl = hello_wat_template();
    let wasm = wat::parse_str(&tmpl.source).expect("compile hello_wat");

    let deploy = sb
        .deploy_contract("dev", &wasm, Some(&tmpl.abi_json), &[])
        .expect("deploy hello_wat");
    assert!(deploy.success, "deploy failed: {:?}", deploy.diagnostics);
    assert_eq!(deploy.account, "dev");
    assert!(deploy.ram_delta_bytes > 0);
    assert!(!deploy.tx_id.is_empty());
    let post_deploy_block = deploy.block_num;

    // 1. Dry-run `simulate_action` with `verify_lockstep = true` MUST leave persistent state untouched!
    let sim = sb
        .simulate_action(
            ActionRequest::json("dev", "hi", "alice", json!({ "user": "alice" })).with_lockstep(),
        )
        .expect("simulate hi(alice)");
    assert_eq!(sim.status, ExecutionStatus::Executed);
    assert!(sim.simulated);
    assert!(sim.lockstep_verified);
    assert_eq!(sim.console, "Hello from Antelope Playground!\n");
    assert_eq!(sim.action_traces.len(), 1);
    assert_eq!(
        sim.action_traces[0].decoded_json,
        Some(json!({ "user": "alice" }))
    );
    assert_eq!(
        sim.action_traces[0]
            .return_value_json
            .as_ref()
            .and_then(|v| extract_field_i128(&json!({ "v": v }), "v")),
        Some(1)
    );
    assert_eq!(sim.state_diffs.len(), 1);
    assert_eq!(sim.state_diffs[0].kind, DiffKind::Inserted);
    assert!(sim.state_diffs[0].before_json.is_none());
    let sim_after = sim.state_diffs[0].after_json.as_ref().expect("after_json");
    assert_eq!(sim_after["user"], "alice");
    assert_eq!(extract_field_i128(sim_after, "count"), Some(1));
    assert!(
        sim.ram_deltas
            .iter()
            .any(|d| d.account == "alice" && d.delta_bytes > 0),
        "expected positive RAM delta for alice in simulation: {:?}",
        sim.ram_deltas
    );

    // Verify ZERO state mutation after `simulate_action`!
    assert_eq!(sb.status().unwrap().head_block_num, post_deploy_block);
    let rows_after_sim = sb.query_table("dev", "dev", "greets", 10).unwrap();
    assert!(
        rows_after_sim.rows.is_empty(),
        "simulate_action leaked table state!"
    );

    // 2. Real `execute_action` #1 (Insert count = 1) with `verify_lockstep = true`!
    let exec1 = sb
        .execute_action(
            ActionRequest::json("dev", "hi", "alice", json!({ "user": "alice" })).with_lockstep(),
        )
        .expect("execute hi #1");
    assert_eq!(exec1.status, ExecutionStatus::Executed);
    assert!(!exec1.simulated);
    assert!(exec1.lockstep_verified);
    assert_eq!(exec1.block_num, post_deploy_block + 1);
    assert_eq!(exec1.state_diffs.len(), 1);
    assert_eq!(exec1.state_diffs[0].kind, DiffKind::Inserted);
    assert!(exec1.state_diffs[0].before_hex.is_none());
    assert!(exec1.state_diffs[0].after_hex.is_some());
    assert_eq!(
        extract_field_i128(exec1.state_diffs[0].after_json.as_ref().unwrap(), "count"),
        Some(1)
    );

    // 3. Real `execute_action` #2 (Modify count: 1 -> 2) verifying exact BEFORE vs AFTER!
    let exec2 = sb
        .execute_action(ActionRequest::json(
            "dev",
            "hi",
            "alice",
            json!({ "user": "alice" }),
        ))
        .expect("execute hi #2");
    assert_eq!(exec2.status, ExecutionStatus::Executed);
    assert_eq!(exec2.state_diffs.len(), 1);
    assert_eq!(exec2.state_diffs[0].kind, DiffKind::Modified);
    assert_eq!(
        extract_field_i128(exec2.state_diffs[0].before_json.as_ref().unwrap(), "count"),
        Some(1)
    );
    assert_eq!(
        extract_field_i128(exec2.state_diffs[0].after_json.as_ref().unwrap(), "count"),
        Some(2)
    );

    let queried = sb.query_table("dev", "dev", "greets", 10).unwrap();
    assert_eq!(queried.rows.len(), 1);
    assert_eq!(
        extract_field_i128(queried.rows[0].json.as_ref().unwrap(), "count"),
        Some(2)
    );

    // 4. Real `execute_action` #3 (Erase row) verifying `Erased` diff + negative RAM delta!
    let exec3 = sb
        .execute_action(ActionRequest::json(
            "dev",
            "erase",
            "alice",
            json!({ "user": "alice" }),
        ))
        .expect("execute erase");
    assert_eq!(exec3.status, ExecutionStatus::Executed);
    assert_eq!(exec3.state_diffs.len(), 1);
    assert_eq!(exec3.state_diffs[0].kind, DiffKind::Erased);
    assert_eq!(
        extract_field_i128(exec3.state_diffs[0].before_json.as_ref().unwrap(), "count"),
        Some(2)
    );
    assert!(exec3.state_diffs[0].after_json.is_none());
    assert!(
        exec3
            .ram_deltas
            .iter()
            .any(|d| d.account == "alice" && d.delta_bytes < 0),
        "expected RAM refund on erase: {:?}",
        exec3.ram_deltas
    );
    assert!(
        sb.query_table("dev", "dev", "greets", 10)
            .unwrap()
            .rows
            .is_empty()
    );

    // 5. Structured diagnostics: missing authority, eosio_assert, RAM quota exceeded, & WASM trap.
    let unauth = sb
        .execute_action(ActionRequest::json(
            "dev",
            "hi",
            "bob",
            json!({ "user": "alice" }),
        ))
        .expect("unauth execution returns report");
    assert_eq!(unauth.status, ExecutionStatus::Rejected);
    assert_eq!(unauth.diagnostics[0].code, "missing_authority");

    let missing_row = sb
        .execute_action(ActionRequest::json(
            "dev",
            "erase",
            "alice",
            json!({ "user": "alice" }),
        ))
        .expect("missing row returns report");
    assert_eq!(missing_row.status, ExecutionStatus::Rejected);
    assert_eq!(missing_row.diagnostics[0].code, "eosio_assert");
    assert!(
        missing_row.diagnostics[0]
            .message
            .contains("greeting row not found")
    );

    // RAM quota exceeded diagnostic on a tiny-RAM account.
    sb.create_account("tinyram", 32).expect("create tinyram");
    let ooram = sb
        .execute_action(ActionRequest::json(
            "dev",
            "hi",
            "tinyram",
            json!({ "user": "tinyram" }),
        ))
        .expect("ram exceeded returns report");
    assert_eq!(ooram.status, ExecutionStatus::Rejected);
    assert_eq!(ooram.diagnostics[0].code, "ram_usage_exceeded");

    // Hard WASM trap diagnostic (`IntegerDivisionByZero`).
    let div0_wasm = wat::parse_str(
        r#"(module
          (func (export "apply") (param i64 i64 i64)
            (drop (i64.div_s (i64.const 1) (i64.const 0)))
          )
        )"#,
    )
    .expect("parse div0");
    let dep_trap = sb
        .deploy_contract("charlie", &div0_wasm, None, &[])
        .expect("deploy div0");
    assert!(dep_trap.success);
    let trapped = sb
        .execute_action(ActionRequest::raw_hex("charlie", "boom", "charlie", ""))
        .expect("trapped report");
    assert_eq!(trapped.status, ExecutionStatus::Trapped);
    assert_eq!(trapped.trap_kind.as_deref(), Some("IntegerDivisionByZero"));
    assert_eq!(trapped.diagnostics[0].code, "integer_division_by_zero");
}

#[test]
fn time_travel_snapshots_support_linear_rewind_and_non_linear_branch_jumps() {
    let mut sb = PlaygroundSandbox::new(SandboxConfig::default()).expect("boot sandbox");
    let wasm = wat::parse_str(HELLO_WAT_SOURCE).expect("compile hello_wat");
    assert!(
        sb.deploy_contract("dev", &wasm, Some(HELLO_WAT_ABI_JSON), &[])
            .unwrap()
            .success
    );

    let s0 = sb.take_snapshot("s0").expect("snap s0");
    assert_eq!(s0.label, "s0");

    // Branch A: alice greets once -> s1
    sb.execute_action(ActionRequest::json(
        "dev",
        "hi",
        "alice",
        json!({ "user": "alice" }),
    ))
    .unwrap();
    let s1 = sb.take_snapshot("s1").expect("snap s1");
    assert_eq!(s1.block_num, s0.block_num + 1);

    // Branch A continues: alice greets again + bob greets -> s2
    sb.execute_action(ActionRequest::json(
        "dev",
        "hi",
        "alice",
        json!({ "user": "alice" }),
    ))
    .unwrap();
    sb.execute_action(ActionRequest::json(
        "dev",
        "hi",
        "bob",
        json!({ "user": "bob" }),
    ))
    .unwrap();
    let s2 = sb.take_snapshot("s2").expect("snap s2");
    assert_eq!(s2.block_num, s1.block_num + 2);
    assert_eq!(sb.list_snapshots().len(), 3);

    // 1. Linear fast-path rewind: s2 -> s1
    let st_s1 = sb.revert_snapshot("s1").expect("revert s1");
    assert_eq!(st_s1.head_block_num, s1.block_num);
    let q_s1 = sb.query_table("dev", "dev", "greets", 10).unwrap();
    assert_eq!(q_s1.rows.len(), 1);
    assert_eq!(q_s1.rows[0].json.as_ref().unwrap()["user"], "alice");
    assert_eq!(
        extract_field_i128(q_s1.rows[0].json.as_ref().unwrap(), "count"),
        Some(1)
    );

    // 2. Diverge on Branch B: charlie greets instead of bob!
    sb.execute_action(ActionRequest::json(
        "dev",
        "hi",
        "charlie",
        json!({ "user": "charlie" }),
    ))
    .unwrap();
    let q_branch_b = sb.query_table("dev", "dev", "greets", 10).unwrap();
    assert_eq!(q_branch_b.rows.len(), 2);

    // 3. Non-linear branch jump: Branch B -> s2 (restores alice=2 + bob=1, eliminates charlie!)
    let st_s2 = sb.revert_snapshot("s2").expect("jump to s2");
    assert_eq!(st_s2.head_block_num, s2.block_num);
    let q_s2 = sb.query_table("dev", "dev", "greets", 10).unwrap();
    assert_eq!(q_s2.rows.len(), 2);
    let users: Vec<&str> = q_s2
        .rows
        .iter()
        .map(|r| r.json.as_ref().unwrap()["user"].as_str().unwrap())
        .collect();
    assert!(users.contains(&"alice"));
    assert!(users.contains(&"bob"));
    assert!(!users.contains(&"charlie"));

    // 4. Jump back to s0 -> empty table!
    let st_s0 = sb.revert_snapshot("s0").expect("revert s0");
    assert_eq!(st_s0.head_block_num, s0.block_num);
    assert!(
        sb.query_table("dev", "dev", "greets", 10)
            .unwrap()
            .rows
            .is_empty()
    );
}

#[tokio::test]
async fn rpc_fork_imports_live_contract_permissions_and_table_rows_from_local_mock_server() {
    let vault_wasm = wat::parse_str(vault_audit_wat_source(false)).expect("parse safe vault");
    let vault_abi_bin = Abieos::new()
        .abi_json_to_bin(VAULT_AUDIT_ABI_JSON)
        .expect("compile vault ABI");

    // Encode two realistic `balances` table rows: alice=500, bob=250.
    let encode_balance_row = |user: &str, bal: i64| -> String {
        let mut bytes = [0u8; 16];
        bytes[0..8].copy_from_slice(&Name::from_str(user).unwrap().as_u64().to_le_bytes());
        bytes[8..16].copy_from_slice(&bal.to_le_bytes());
        hex::encode(bytes)
    };
    let alice_row_hex = encode_balance_row("alice", 500);
    let bob_row_hex = encode_balance_row("bob", 250);

    // Derive a valid PUB_K1 key string for the mocked remote account permissions.
    let mut sb = PlaygroundSandbox::new(SandboxConfig::default()).expect("boot sandbox");
    let sample_pub = sb.account_public_key("dev").expect("dev pubkey");

    // Start an offline local mock Antelope `chain_api_plugin` HTTP server on 127.0.0.1:0.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind local mock RPC");
    let addr = listener.local_addr().expect("local addr");
    let mock_url = format!("http://{addr}");

    let wasm_b64 = BASE64_STANDARD.encode(&vault_wasm);
    let abi_b64 = BASE64_STANDARD.encode(&vault_abi_bin);

    let server_task = tokio::spawn(async move {
        // Serve up to 16 requests cleanly.
        for _ in 0..16 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let wasm_b64 = wasm_b64.clone();
            let abi_b64 = abi_b64.clone();
            let sample_pub = sample_pub.clone();
            let alice_row_hex = alice_row_hex.clone();
            let bob_row_hex = bob_row_hex.clone();

            tokio::spawn(async move {
                let mut buf = vec![0u8; 16_384];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let req_str = String::from_utf8_lossy(&buf[..n]);
                let first_line = req_str.lines().next().unwrap_or("");
                let path = first_line.split_whitespace().nth(1).unwrap_or("/");

                let body_val = match path {
                    "/v1/chain/get_info" => json!({
                        "server_version_string": "mock-spring-1.2.2",
                        "chain_id": "1064487b3cd1a897ce03ae5b6a865651747e2e152090f99c1d19d44e01aea5a4",
                        "head_block_num": 420_000_000u32,
                        "last_irreversible_block_num": 419_999_990u32,
                        "head_block_id": "1908b1c000000000000000000000000000000000000000000000000000000000",
                        "head_block_time": "2026-12-07T00:00:00.000"
                    }),
                    "/v1/chain/get_account" => json!({
                        "account_name": "forkvault",
                        "privileged": false,
                        "ram_quota": 2_097_152i64,
                        "ram_usage": 16_384i64,
                        "permissions": [
                            {
                                "perm_name": "owner",
                                "parent": "",
                                "required_auth": {
                                    "threshold": 1,
                                    "keys": [{ "key": sample_pub, "weight": 1 }],
                                    "accounts": [],
                                    "waits": []
                                }
                            },
                            {
                                "perm_name": "active",
                                "parent": "owner",
                                "required_auth": {
                                    "threshold": 1,
                                    "keys": [{ "key": sample_pub, "weight": 1 }],
                                    "accounts": [],
                                    "waits": []
                                }
                            }
                        ]
                    }),
                    "/v1/chain/get_raw_code_and_abi" => json!({
                        "account_name": "forkvault",
                        "wasm": wasm_b64,
                        "abi": abi_b64
                    }),
                    "/v1/chain/get_table_by_scope" => json!({
                        "rows": [
                            {
                                "code": "forkvault",
                                "scope": "forkvault",
                                "table": "balances",
                                "payer": "forkvault",
                                "count": 2
                            }
                        ],
                        "more": ""
                    }),
                    "/v1/chain/get_table_rows" => {
                        let is_page2 = req_str.contains("\"lower_bound\":\"bob\"");
                        if is_page2 {
                            json!({
                                "rows": [
                                    { "data": bob_row_hex, "payer": "bob" }
                                ],
                                "more": false,
                                "next_key": ""
                            })
                        } else {
                            json!({
                                "rows": [
                                    { "data": alice_row_hex, "payer": "alice" }
                                ],
                                "more": true,
                                "next_key": "bob"
                            })
                        }
                    }
                    _ => json!({ "error": "not found" }),
                };

                let body = serde_json::to_string(&body_val).unwrap();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    // Fork `forkvault` directly into our offline sandbox!
    let report = fork_account_into_sandbox(
        &mut sb,
        &mock_url,
        "forkvault",
        &["balances".to_owned()],
        100,
    )
    .await
    .expect("fork_account_into_sandbox");

    server_task.abort();

    assert_eq!(report.account, "forkvault");
    assert_eq!(report.head_block_num, 420_000_000);
    assert_eq!(report.wasm_bytes, vault_wasm.len());
    assert_eq!(report.abi_bytes, vault_abi_bin.len());
    assert_eq!(report.permissions_imported, 2);
    assert_eq!(report.rows_imported, 2);
    assert_eq!(report.tables_imported, vec!["balances".to_owned()]);

    // Verify provenance recorded in `status()`.
    let st = sb.status().expect("status after fork");
    let prov = st.fork_source.expect("fork_source recorded");
    assert_eq!(prov.rpc_url, mock_url);
    assert_eq!(prov.head_block_num, 420_000_000);
    assert_eq!(prov.rows_imported, 2);
    assert_eq!(prov.forked_accounts, vec!["forkvault".to_owned()]);

    // Verify forked table rows query & ABI decode cleanly.
    let tbl = sb
        .query_table("forkvault", "forkvault", "balances", 10)
        .expect("query forked balances");
    assert_eq!(tbl.rows.len(), 2);

    // Execute a real action offline against the forked contract + imported rows (`500 -> 350`)!
    let withdraw = sb
        .execute_action(ActionRequest::json(
            "forkvault",
            "withdraw",
            "alice",
            json!({ "owner": "alice", "amount": 150 }),
        ))
        .expect("execute withdraw against forked contract");
    assert_eq!(withdraw.status, ExecutionStatus::Executed);
    assert_eq!(withdraw.state_diffs.len(), 1);
    assert_eq!(withdraw.state_diffs[0].kind, DiffKind::Modified);
    assert_eq!(
        extract_field_i128(
            withdraw.state_diffs[0].before_json.as_ref().unwrap(),
            "balance"
        ),
        Some(500)
    );
    assert_eq!(
        extract_field_i128(
            withdraw.state_diffs[0].after_json.as_ref().unwrap(),
            "balance"
        ),
        Some(350)
    );
}

#[test]
fn invariant_fuzzer_catches_unauthorized_withdraw_shrinks_counterexample_and_verifies_fix() {
    let mut sb = PlaygroundSandbox::new(SandboxConfig::default()).expect("boot sandbox");

    // Verify all 3 starter templates exist in catalog.
    assert_eq!(all_templates().len(), 3);
    assert!(get_template("vault_audit_rs_vulnerable").is_some());

    // Build fuzz config targeting `dev::{deposit, withdraw}`.
    let mut deposit_params = BTreeMap::new();
    deposit_params.insert("owner".to_owned(), FuzzParamSpec::Actor);
    deposit_params.insert(
        "amount".to_owned(),
        FuzzParamSpec::IntRange { min: 10, max: 100 },
    );

    let mut withdraw_params = BTreeMap::new();
    withdraw_params.insert("owner".to_owned(), FuzzParamSpec::AnyActor);
    withdraw_params.insert(
        "amount".to_owned(),
        FuzzParamSpec::IntRange { min: 1, max: 50 },
    );

    let fuzz_cfg = FuzzConfig {
        seed: 0xC0DE_2026,
        iterations: 25,
        max_seq_len: 6,
        actors: vec!["alice".to_owned(), "bob".to_owned()],
        action_generators: vec![
            FuzzActionSpec {
                account: "dev".to_owned(),
                action: "deposit".to_owned(),
                actors: Vec::new(),
                params: deposit_params,
                weight: 2,
            },
            FuzzActionSpec {
                account: "dev".to_owned(),
                action: "withdraw".to_owned(),
                actors: Vec::new(),
                params: withdraw_params,
                weight: 1,
            },
        ],
        invariants: vec![
            InvariantRule::TableFieldNonNegative {
                code: "dev".to_owned(),
                scope: "dev".to_owned(),
                table: "balances".to_owned(),
                field: "balance".to_owned(),
            },
            InvariantRule::TableSumLte {
                code: "dev".to_owned(),
                scope: "dev".to_owned(),
                table: "balances".to_owned(),
                field: "balance".to_owned(),
                max_sum: 1_000_000,
            },
            InvariantRule::RowCountLte {
                code: "dev".to_owned(),
                scope: "dev".to_owned(),
                table: "balances".to_owned(),
                max_rows: 10,
            },
            // Critical security invariant: `bob` MUST NEVER be able to withdraw `alice`'s funds!
            InvariantRule::ActionMustReject {
                account: "dev".to_owned(),
                action: "withdraw".to_owned(),
                forbidden_actor: "bob".to_owned(),
                args_json: json!({ "owner": "alice", "amount": 5 }),
            },
            InvariantRule::NoUnexpectedTraps,
        ],
        shrink_counterexample: true,
    };

    // Part A: Deploy VULNERABLE vault (missing `require_auth(owner)` in `withdraw`)!
    let vuln_wasm = wat::parse_str(vault_audit_wat_source(true)).expect("parse vuln vault");
    assert!(
        sb.deploy_contract("dev", &vuln_wasm, Some(VAULT_AUDIT_ABI_JSON), &[])
            .unwrap()
            .success
    );

    let report1 = InvariantFuzzer::run(&mut sb, &fuzz_cfg).expect("run fuzzer on vulnerable vault");
    assert!(
        !report1.passed,
        "fuzzer MUST catch missing require_auth exploit in vulnerable vault!"
    );
    let ce1 = report1
        .counterexample
        .as_ref()
        .expect("counterexample present");
    assert_eq!(ce1.seed, fuzz_cfg.seed);
    assert!(
        matches!(
            ce1.violation.invariant,
            InvariantRule::ActionMustReject { .. }
        ),
        "expected ActionMustReject violation, got {:?}",
        ce1.violation.invariant
    );
    // Shrunk minimal reproducer should be just 1 deposit by `alice`!
    assert_eq!(
        ce1.minimized_sequence_len, 1,
        "expected minimal 1-step counterexample, got: {:?}",
        ce1.actions
    );
    assert_eq!(ce1.actions[0].action, "deposit");
    assert!(
        !ce1.violation.state_diffs.is_empty(),
        "expected unauthorized balance-drain state diff in violation"
    );

    // Determinism check: identical seed produces bit-identical counterexample actions!
    let report2 =
        InvariantFuzzer::run(&mut sb, &fuzz_cfg).expect("re-run fuzzer deterministically");
    assert_eq!(
        report1.counterexample.as_ref().unwrap().actions,
        report2.counterexample.as_ref().unwrap().actions
    );
    // Sandbox must be restored to clean baseline after fuzzing (zero leftover rows).
    assert!(
        sb.query_table("dev", "dev", "balances", 10)
            .unwrap()
            .rows
            .is_empty()
    );

    // Part B: Deploy PATCHED vault (`require_auth(owner)` restored) -> fuzzer passes 100%!
    let safe_wasm = wat::parse_str(vault_audit_wat_source(false)).expect("parse safe vault");
    assert!(
        sb.deploy_contract("dev", &safe_wasm, Some(VAULT_AUDIT_ABI_JSON), &[])
            .unwrap()
            .success
    );
    let safe_report =
        InvariantFuzzer::run(&mut sb, &fuzz_cfg).expect("run fuzzer on patched vault");
    assert!(
        safe_report.passed,
        "patched vault should pass all invariants, got: {:?}",
        safe_report.counterexample
    );
    assert!(safe_report.counterexample.is_none());
    assert_eq!(safe_report.iterations_run, fuzz_cfg.iterations);
}

#[test]
fn human_approval_gate_proposal_lifecycle() {
    let mut sb = PlaygroundSandbox::new(SandboxConfig::default()).expect("boot sandbox");
    let wasm = wat::parse_str(HELLO_WAT_SOURCE).expect("compile hello_wat");
    assert!(
        sb.deploy_contract("dev", &wasm, Some(HELLO_WAT_ABI_JSON), &[])
            .unwrap()
            .success
    );

    let act = ActionRequest::json("dev", "hi", "alice", json!({ "user": "alice" }));
    let dry_run = sb.simulate_action(act.clone()).expect("dry run");
    assert_eq!(dry_run.status, ExecutionStatus::Executed);

    let p1 = sb.queue_proposal(ProposalInput {
        title: "Greet alice on dev".to_owned(),
        summary: "Audited dry-run produces 1 inserted greet_row with +240 B RAM on alice"
            .to_owned(),
        proposed_by: "ai-agent".to_owned(),
        target_account: "dev".to_owned(),
        actions: vec![act.clone()],
        dry_run_report: Some(dry_run),
        fuzz_summary: Some(json!({ "passed": true, "iterations": 50 })),
        metadata: json!({ "risk": "low" }),
    });
    assert_eq!(p1.id, "prop-0001");
    assert_eq!(p1.status, ProposalStatus::Pending);
    assert_eq!(sb.status().unwrap().pending_proposal_count, 1);

    let approved = sb
        .decide_proposal(
            &p1.id,
            true,
            Some("Verified state diff & RAM delta".to_owned()),
        )
        .expect("approve proposal");
    assert_eq!(approved.status, ProposalStatus::Approved);
    assert_eq!(
        approved.decision_note.as_deref(),
        Some("Verified state diff & RAM delta")
    );
    assert!(approved.decided_at_block.is_some());

    // Double-decision must fail cleanly.
    assert!(sb.decide_proposal(&p1.id, false, None).is_err());

    // Queue a second proposal and reject it.
    let p2 = sb.queue_proposal(ProposalInput {
        title: "Unapproved state wipe".to_owned(),
        summary: "Erase alice greeting".to_owned(),
        proposed_by: "ai-agent".to_owned(),
        target_account: "dev".to_owned(),
        actions: vec![ActionRequest {
            account: "dev".to_owned(),
            action: "erase".to_owned(),
            actor: Some("alice".to_owned()),
            authorization: vec![ActionAuthorization::active("alice")],
            args_json: Some(json!({ "user": "alice" })),
            hex_data: None,
            verify_lockstep: false,
        }],
        dry_run_report: None,
        fuzz_summary: None,
        metadata: Value::Null,
    });
    assert_eq!(p2.id, "prop-0002");
    let rejected = sb
        .decide_proposal(&p2.id, false, Some("Rejected by operator".to_owned()))
        .expect("reject proposal");
    assert_eq!(rejected.status, ProposalStatus::Rejected);

    assert_eq!(sb.list_proposals().len(), 2);
    assert_eq!(sb.status().unwrap().pending_proposal_count, 0);
    assert_eq!(
        sb.get_proposal("prop-0001").unwrap().status,
        ProposalStatus::Approved
    );
}

#[test]
fn nested_notification_traces_and_lockstep_primary_tier_and_rejected_lockstep() {
    // 1. Contract calling `require_recipient(alice)` produces nested `inline_traces`!
    let notify_wat = r#"(module
      (import "env" "read_action_data" (func $read_action_data (param i32 i32) (result i32)))
      (import "env" "require_recipient" (func $require_recipient (param i64)))
      (import "env" "prints" (func $prints (param i32)))
      (memory 1)
      (data (i32.const 0) "notified!\n\00")
      (func (export "apply") (param $receiver i64) (param $code i64) (param $action i64)
        (if (i64.eq (local.get $receiver) (local.get $code))
          (then
            (drop (call $read_action_data (i32.const 64) (i32.const 8)))
            (call $require_recipient (i64.load (i32.const 64)))
            (call $prints (i32.const 0))
          )
        )
      )
    )"#;
    let notify_abi = r#"{
      "version": "eosio::abi/1.2",
      "types": [],
      "structs": [{ "name": "ping", "base": "", "fields": [{ "name": "target", "type": "name" }] }],
      "actions": [{ "name": "ping", "type": "ping", "ricardian_contract": "" }],
      "tables": [], "ricardian_clauses": [], "error_messages": [], "abi_extensions": [], "variants": [], "action_results": []
    }"#;

    // Boot directly on `ExecutionTier::Lockstep`!
    let mut sb = PlaygroundSandbox::new(SandboxConfig {
        execution_tier: ExecutionTier::Lockstep,
        ..SandboxConfig::default()
    })
    .expect("boot lockstep sandbox");
    let wasm = wat::parse_str(notify_wat).expect("parse notify_wat");
    assert!(
        sb.deploy_contract("dev", &wasm, Some(notify_abi), &[])
            .unwrap()
            .success
    );

    let rep = sb
        .execute_action(ActionRequest::json(
            "dev",
            "ping",
            "alice",
            json!({ "target": "alice" }),
        ))
        .expect("execute ping with notification");
    assert_eq!(rep.status, ExecutionStatus::Executed);
    assert_eq!(rep.engine, "lockstep");
    assert!(rep.lockstep_verified);
    assert_eq!(rep.console, "notified!\n");
    assert_eq!(rep.action_traces.len(), 1);
    assert_eq!(rep.action_traces[0].receiver, "dev");
    assert_eq!(rep.action_traces[0].inline_traces.len(), 1);
    assert_eq!(rep.action_traces[0].inline_traces[0].receiver, "alice");
    assert_eq!(rep.action_traces[0].inline_traces[0].account, "dev");
    assert_eq!(rep.action_traces[0].inline_traces[0].action, "ping");

    // 2. Shadow lockstep check on a rejected action on default `Winch` tier!
    let mut sb_winch = PlaygroundSandbox::new(SandboxConfig::default()).expect("boot winch");
    let hello_wasm = wat::parse_str(HELLO_WAT_SOURCE).expect("parse hello");
    assert!(
        sb_winch
            .deploy_contract("dev", &hello_wasm, Some(HELLO_WAT_ABI_JSON), &[])
            .unwrap()
            .success
    );
    let rej_lockstep = sb_winch
        .execute_action(
            ActionRequest::json("dev", "erase", "alice", json!({ "user": "alice" }))
                .with_lockstep(),
        )
        .expect("rejected lockstep report");
    assert_eq!(rej_lockstep.status, ExecutionStatus::Rejected);
    assert!(rej_lockstep.lockstep_verified);
    assert_eq!(rej_lockstep.diagnostics[0].code, "eosio_assert");
}

#[test]
fn invariant_fuzzer_all_rules_traps_sum_rowcount_and_negative_field() {
    let mut sb = PlaygroundSandbox::new(SandboxConfig::default()).expect("boot sandbox");

    // 1. `NoUnexpectedTraps` catches `IntegerDivisionByZero` and shrinks to 1 action!
    let trap_wat = r#"(module
      (import "env" "read_action_data" (func $read_action_data (param i32 i32) (result i32)))
      (memory 1)
      (func (export "apply") (param i64 i64 i64)
        (drop (call $read_action_data (i32.const 0) (i32.const 8)))
        (drop (i64.div_s (i64.const 100) (i64.load (i32.const 0))))
      )
    )"#;
    let trap_abi = r#"{
      "version": "eosio::abi/1.2",
      "types": [],
      "structs": [{ "name": "div", "base": "", "fields": [{ "name": "denom", "type": "int64" }] }],
      "actions": [{ "name": "div", "type": "div", "ricardian_contract": "" }],
      "tables": [], "ricardian_clauses": [], "error_messages": [], "abi_extensions": [], "variants": [], "action_results": []
    }"#;
    let trap_wasm = wat::parse_str(trap_wat).expect("parse trap_wat");
    assert!(
        sb.deploy_contract("charlie", &trap_wasm, Some(trap_abi), &[])
            .unwrap()
            .success
    );

    let mut div_params = BTreeMap::new();
    div_params.insert(
        "denom".to_owned(),
        FuzzParamSpec::IntRange { min: -2, max: 2 },
    );
    let trap_cfg = FuzzConfig {
        seed: 7,
        iterations: 20,
        max_seq_len: 4,
        actors: vec!["alice".to_owned()],
        action_generators: vec![FuzzActionSpec {
            account: "charlie".to_owned(),
            action: "div".to_owned(),
            actors: Vec::new(),
            params: div_params,
            weight: 1,
        }],
        invariants: vec![InvariantRule::NoUnexpectedTraps],
        shrink_counterexample: true,
    };
    let trap_rep = InvariantFuzzer::run(&mut sb, &trap_cfg).expect("fuzz trap contract");
    assert!(!trap_rep.passed);
    let trap_ce = trap_rep.counterexample.expect("trap counterexample");
    assert_eq!(trap_ce.minimized_sequence_len, 1);
    assert_eq!(trap_ce.step_traces[0].status, ExecutionStatus::Trapped);
    assert_eq!(
        trap_ce.step_traces[0].trap_kind.as_deref(),
        Some("IntegerDivisionByZero")
    );

    // 2. `TableSumLte` and `RowCountLte` catch exceeding cap on `vault_audit`!
    let safe_wasm = wat::parse_str(vault_audit_wat_source(false)).expect("parse safe vault");
    assert!(
        sb.deploy_contract("dev", &safe_wasm, Some(VAULT_AUDIT_ABI_JSON), &[])
            .unwrap()
            .success
    );

    let mut dep_params = BTreeMap::new();
    dep_params.insert("owner".to_owned(), FuzzParamSpec::Actor);
    dep_params.insert(
        "amount".to_owned(),
        FuzzParamSpec::Const { value: json!(60) },
    );
    let sum_cfg = FuzzConfig {
        seed: 99,
        iterations: 10,
        max_seq_len: 4,
        actors: vec!["alice".to_owned(), "bob".to_owned()],
        action_generators: vec![FuzzActionSpec {
            account: "dev".to_owned(),
            action: "deposit".to_owned(),
            actors: Vec::new(),
            params: dep_params,
            weight: 1,
        }],
        invariants: vec![InvariantRule::TableSumLte {
            code: "dev".to_owned(),
            scope: "dev".to_owned(),
            table: "balances".to_owned(),
            field: "balance".to_owned(),
            max_sum: 100,
        }],
        shrink_counterexample: true,
    };
    let sum_rep = InvariantFuzzer::run(&mut sb, &sum_cfg).expect("fuzz TableSumLte");
    assert!(!sum_rep.passed);
    assert_eq!(sum_rep.counterexample.unwrap().minimized_sequence_len, 2);

    // 3. `RowCountLte` triggers when 2 distinct actors insert rows with `max_rows = 1`!
    let mut row_params = BTreeMap::new();
    row_params.insert("owner".to_owned(), FuzzParamSpec::Actor);
    row_params.insert(
        "amount".to_owned(),
        FuzzParamSpec::Const { value: json!(10) },
    );
    let row_cfg = FuzzConfig {
        seed: 123,
        iterations: 20,
        max_seq_len: 5,
        actors: vec!["alice".to_owned(), "bob".to_owned()],
        action_generators: vec![FuzzActionSpec {
            account: "dev".to_owned(),
            action: "deposit".to_owned(),
            actors: Vec::new(),
            params: row_params,
            weight: 1,
        }],
        invariants: vec![InvariantRule::RowCountLte {
            code: "dev".to_owned(),
            scope: "dev".to_owned(),
            table: "balances".to_owned(),
            max_rows: 1,
        }],
        shrink_counterexample: true,
    };
    let row_rep = InvariantFuzzer::run(&mut sb, &row_cfg).expect("fuzz RowCountLte");
    assert!(!row_rep.passed);
    assert_eq!(row_rep.counterexample.unwrap().minimized_sequence_len, 2);

    // 4. `TableFieldNonNegative` + Antelope asset string parsing helper check!
    assert_eq!(
        extract_field_i128(&json!({ "bal": "12.3400 EOS" }), "bal"),
        Some(123_400)
    );
    assert_eq!(
        extract_field_i128(&json!({ "bal": "-0.5000 TLOS" }), "bal"),
        Some(-5_000)
    );

    // Contract storing a negative int64 field triggers `TableFieldNonNegative`!
    let neg_wat = r#"(module
      (import "env" "db_store_i64" (func $db_store_i64 (param i64 i64 i64 i64 i32 i32) (result i32)))
      (memory 1)
      (func (export "apply") (param $r i64) (param $c i64) (param $a i64)
        (i64.store (i32.const 0) (local.get $r))
        (i64.store (i32.const 8) (i64.const -42))
        (drop (call $db_store_i64 (local.get $r) (i64.const 0x39a269a158000000) (local.get $r) (local.get $r) (i32.const 0) (i32.const 16)))
      )
    )"#;
    let neg_wasm = wat::parse_str(neg_wat).expect("parse neg_wat");
    assert!(
        sb.deploy_contract("bob", &neg_wasm, Some(VAULT_AUDIT_ABI_JSON), &[])
            .unwrap()
            .success
    );
    let mut neg_params = BTreeMap::new();
    neg_params.insert("owner".to_owned(), FuzzParamSpec::Actor);
    neg_params.insert(
        "amount".to_owned(),
        FuzzParamSpec::Const { value: json!(1) },
    );
    let neg_cfg = FuzzConfig {
        seed: 1,
        iterations: 5,
        max_seq_len: 2,
        actors: vec!["bob".to_owned()],
        action_generators: vec![FuzzActionSpec {
            account: "bob".to_owned(),
            action: "deposit".to_owned(),
            actors: Vec::new(),
            params: neg_params,
            weight: 1,
        }],
        invariants: vec![InvariantRule::TableFieldNonNegative {
            code: "bob".to_owned(),
            scope: "bob".to_owned(),
            table: "balances".to_owned(),
            field: "balance".to_owned(),
        }],
        shrink_counterexample: true,
    };
    let neg_rep = InvariantFuzzer::run(&mut sb, &neg_cfg).expect("fuzz TableFieldNonNegative");
    assert!(!neg_rep.passed);
    let neg_ce = neg_rep.counterexample.expect("neg counterexample");
    assert_eq!(neg_ce.minimized_sequence_len, 1);
    assert!(neg_ce.violation.reason.contains("-42"));
}

#[test]
fn long_sessions_keep_producing_blocks_and_old_snapshots_still_revert() {
    let mut sb = PlaygroundSandbox::new(SandboxConfig::default()).expect("boot sandbox");
    let wasm = wat::parse_str(HELLO_WAT_SOURCE).expect("compile hello_wat");
    assert!(
        sb.deploy_contract("dev", &wasm, Some(HELLO_WAT_ABI_JSON), &[])
            .unwrap()
            .success
    );
    let greet = |sb: &mut PlaygroundSandbox, user: &str| {
        sb.execute_action(ActionRequest::json(
            "dev",
            "hi",
            user,
            json!({ "user": user }),
        ))
        .expect("execute hi")
    };

    assert_eq!(greet(&mut sb, "alice").status, ExecutionStatus::Executed);
    let early = sb.take_snapshot("early").expect("snapshot");
    let rows_early = sb.query_table("dev", "dev", "greets", 10).unwrap().rows;

    // Far more blocks than the sandbox keeps as reversible history: it folds that history into
    // its base state on the way instead of letting it grow until production stops.
    let start = sb.status().unwrap();
    let mut head = start.head_block_num;
    for _ in 0..3 {
        let st = sb.advance_blocks(400).expect("advance 400 blocks");
        assert_eq!(st.head_block_num, head + 400);
        head = st.head_block_num;
        assert_eq!(greet(&mut sb, "bob").status, ExecutionStatus::Executed);
        head += 1;
    }
    let end = sb.status().unwrap();
    assert_eq!(end.head_block_num, start.head_block_num + 1203);
    assert_eq!(
        end.head_block_time_us - start.head_block_time_us,
        1203 * 500_000,
        "chain time moves one block interval per block across folds"
    );

    // State written before the folds is intact, a failed transaction still unwinds cleanly, and
    // simulation still leaves no trace.
    let rows_now = sb.query_table("dev", "dev", "greets", 10).unwrap().rows;
    assert!(rows_now.len() > rows_early.len());
    let simulated = sb
        .simulate_action(ActionRequest::json(
            "dev",
            "hi",
            "alice",
            json!({ "user": "alice" }),
        ))
        .expect("simulate");
    assert_eq!(simulated.status, ExecutionStatus::Executed);
    assert_eq!(sb.status().unwrap().head_block_num, end.head_block_num);

    // A snapshot from before the folds reverts through the full-restore path.
    let back = sb.revert_snapshot("early").expect("revert");
    assert_eq!(back.head_block_num, early.block_num);
    assert_eq!(back.head_block_id, early.block_id);
    let rows_back = sb.query_table("dev", "dev", "greets", 10).unwrap().rows;
    assert_eq!(rows_back.len(), rows_early.len());
    assert_eq!(greet(&mut sb, "alice").status, ExecutionStatus::Executed);
}

#[test]
fn a_time_skip_moves_the_clock_by_days_with_a_single_block() {
    let mut sb = PlaygroundSandbox::new(SandboxConfig::default()).expect("boot sandbox");
    let wasm = wat::parse_str(HELLO_WAT_SOURCE).expect("compile hello_wat");
    assert!(
        sb.deploy_contract("dev", &wasm, Some(HELLO_WAT_ABI_JSON), &[])
            .unwrap()
            .success
    );
    let greet = |sb: &mut PlaygroundSandbox, user: &str| {
        sb.execute_action(ActionRequest::json(
            "dev",
            "hi",
            user,
            json!({ "user": user }),
        ))
        .expect("execute hi")
    };
    assert_eq!(greet(&mut sb, "alice").status, ExecutionStatus::Executed);
    let before = sb.take_snapshot("before").expect("snapshot");
    let rows_before = sb.query_table("dev", "dev", "greets", 10).unwrap().rows;

    // Thirty days pass with one block: the slots in between stay empty.
    let start = sb.status().unwrap();
    let thirty_days: u32 = 30 * 24 * 60 * 60;
    let skipped = sb.advance_time(thirty_days).expect("skip thirty days");
    assert_eq!(skipped.head_block_num, start.head_block_num + 1);
    assert_eq!(
        skipped.head_block_time_us - start.head_block_time_us,
        i64::from(thirty_days) * 1_000_000
    );

    // The chain carries on from the new time: transactions run and the next block is one block
    // interval later.
    assert_eq!(greet(&mut sb, "bob").status, ExecutionStatus::Executed);
    let next = sb.status().unwrap();
    assert_eq!(next.head_block_num, skipped.head_block_num + 1);
    assert_eq!(
        next.head_block_time_us - skipped.head_block_time_us,
        500_000
    );

    // A wait shorter than a block interval still produces the next block; a zero or absurd wait
    // is refused.
    let short = sb.advance_time(1).expect("skip one second");
    assert_eq!(
        short.head_block_time_us - next.head_block_time_us,
        1_000_000
    );
    assert!(sb.advance_time(0).is_err());
    assert!(sb.advance_time(u32::MAX).is_err());

    // Several long skips in a row, then blocks one by one.
    for _ in 0..5 {
        sb.advance_time(365 * 24 * 60 * 60).expect("skip a year");
    }
    let st = sb.advance_blocks(10).expect("ten blocks after the skips");
    assert_eq!(st.head_block_num, short.head_block_num + 15);
    assert_eq!(greet(&mut sb, "alice").status, ExecutionStatus::Executed);

    // A snapshot taken before the skips still reverts.
    let back = sb.revert_snapshot("before").expect("revert");
    assert_eq!(back.head_block_num, before.block_num);
    assert_eq!(back.head_block_id, before.block_id);
    assert_eq!(back.head_block_time_us, start.head_block_time_us);
    let rows_back = sb.query_table("dev", "dev", "greets", 10).unwrap().rows;
    assert_eq!(rows_back.len(), rows_before.len());
}

/// Counts `rounds` down to zero, so a call takes as long as the caller asks.
const SPIN_WAT: &str = r#"(module
  (import "env" "read_action_data" (func $read_action_data (param i32 i32) (result i32)))
  (memory 1)
  (func (export "apply") (param i64 i64 i64)
    (local $n i64)
    (drop (call $read_action_data (i32.const 0) (i32.const 8)))
    (local.set $n (i64.load (i32.const 0)))
    (block $done
      (loop $spin
        (br_if $done (i64.eqz (local.get $n)))
        (local.set $n (i64.sub (local.get $n) (i64.const 1)))
        (br $spin))))
)"#;

const SPIN_ABI: &str = r#"{
  "version": "eosio::abi/1.2",
  "types": [],
  "structs": [{ "name": "spin", "base": "", "fields": [{ "name": "rounds", "type": "uint64" }] }],
  "actions": [{ "name": "spin", "type": "spin", "ricardian_contract": "" }],
  "tables": [], "ricardian_clauses": [], "error_messages": [], "abi_extensions": [], "variants": [], "action_results": []
}"#;

#[test]
fn a_raised_transaction_time_limit_lets_slow_calls_finish() {
    // Out-of-range limits are refused at boot.
    for bad in [0, 30_001] {
        let err = PlaygroundSandbox::new(SandboxConfig {
            max_transaction_time_ms: bad,
            ..SandboxConfig::default()
        })
        .err()
        .expect("out-of-range limit refused");
        assert!(err.to_string().contains("max_transaction_time_ms"), "{err}");
    }

    let wasm = wat::parse_str(SPIN_WAT).expect("parse spin_wat");
    let boot = |max_transaction_time_ms: u64| {
        let mut sb = PlaygroundSandbox::new(SandboxConfig {
            max_transaction_time_ms,
            ..SandboxConfig::default()
        })
        .expect("boot sandbox");
        assert!(
            sb.deploy_contract("charlie", &wasm, Some(SPIN_ABI), &[])
                .unwrap()
                .success
        );
        sb
    };
    let spin = |sb: &mut PlaygroundSandbox, rounds: u64| {
        sb.execute_action(ActionRequest::json(
            "charlie",
            "spin",
            "charlie",
            json!({ "rounds": rounds }),
        ))
        .expect("execute spin")
    };

    let mut patient = boot(30_000);
    assert_eq!(patient.status().unwrap().max_transaction_time_ms, 30_000);
    let mut default = boot(DEFAULT_MAX_TRANSACTION_TIME_MS);
    assert_eq!(
        default.status().unwrap().max_transaction_time_ms,
        DEFAULT_MAX_TRANSACTION_TIME_MS
    );

    // Size the loop to about 750 ms on this machine, five times the default limit. `elapsed_us`
    // includes signing and block production, so time an empty call too and take the difference.
    let empty = spin(&mut patient, 0);
    let probe_rounds: u64 = 20_000_000;
    let probe = spin(&mut patient, probe_rounds);
    assert_eq!(probe.status, ExecutionStatus::Executed, "{probe:?}");
    let loop_us = probe.elapsed_us.saturating_sub(empty.elapsed_us).max(1_000);
    let rounds = probe_rounds * 750_000 / loop_us;

    // The default limit refuses it; the raised limit lets it finish.
    let refused = spin(&mut default, rounds);
    assert_ne!(refused.status, ExecutionStatus::Executed, "{refused:?}");
    let reason = format!("{:?} {:?}", refused.error, refused.diagnostics);
    assert!(
        reason.contains("tx_cpu_usage_exceeded")
            || reason.contains("reached node configured max-transaction-time")
            || reason.contains("CPU limit"),
        "refused for another reason: {reason}"
    );
    let finished = spin(&mut patient, rounds);
    assert_eq!(finished.status, ExecutionStatus::Executed, "{finished:?}");
    assert!(
        finished.elapsed_us > DEFAULT_MAX_TRANSACTION_TIME_MS * 1_000,
        "the call ran in {}us, under the default limit",
        finished.elapsed_us
    );
}
