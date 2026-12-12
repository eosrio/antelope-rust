# AI-Native Smart Contract Playground (`antelope-playground`)

Use the [smart contract tutorial](smart-contracts.md) for a tested Rust example and agent skills. This page covers the local compiler, sandbox, MCP tools and browser interface. The CLI and MCP server can run without the browser.

- **Compile** Rust with the embedded SDK or use WAT, CDT or raw WASM. The compiler validates the result against Spring MVP rules.
- **Inspect** traces, RAM charges and table changes. Compare Wasmi and Winch with lockstep verification.
- **Test** local fixtures or import selected data from a compatible RPC endpoint. Save snapshots and replay seeded invariant checks.
- **Review** a proposed action in the shared browser UI before deciding whether to execute it in the sandbox.

## Quick Start

```bash
# 1. Build the playground binary
cargo build --release -p antelope-playground

# 2. Launch the embedded Human Mission-Control WebUI + HTTP/SSE API
./target/release/antelope-playground serve --listen 127.0.0.1:8787

# 3. Run the end-to-end automated Vault Audit Demo (CLI)
#    (compiles vulnerable Rust vault -> fuzzer catches unauthorized withdraw ->
#     compiles patched build -> proves 40/40 fuzz pass + lockstep parity -> queues proposal)
./target/release/antelope-playground demo

# 4. Run as a stdio MCP server for AI coding agents (optionally paired with the live WebUI!)
./target/release/antelope-playground mcp --ui-listen 127.0.0.1:8787

# 5. Headless compile & Spring (0, 0) MVP validate a Rust, WAT, CDT, or raw WASM contract
./target/release/antelope-playground compile \
  --frontend rust \
  --input my_contract.rs \
  --out-wasm out/my_contract.wasm \
  --json
```

## Explore the playground

Open [the local playground](http://127.0.0.1:8787/) after starting `serve` or `mcp --ui-listen`. The interface and fonts ship in the binary. Use a disposable instance for **Vault Audit Demo**. Confirming the reset clears deployed contracts, table data and snapshots for everyone using that sandbox. A successful demo queues a proposal for review.

- **Trace** shows which table rows changed, how much RAM the action used and which contracts it called.
- **Studio** lets you edit a Rust or WAT template, compile it and run actions in the sandbox.
- **Fuzzer** shows the invariant checks for the patched vault. Change the seed or the number of iterations to try another run.
- **Approvals** lets you inspect a proposed change and its simulated effects before deciding whether to execute it.

Use the left and right arrow keys while focused on a tab. On narrow screens, use the sidebar button next to the engine selector to see agent activity, snapshots and accounts. The sun or moon button switches themes and saves your preference in this browser.

## MCP Server (`antelope-playground mcp`)

Speaks standard JSON-RPC 2.0 MCP (`2024-11-05`) over stdio. When `--ui-listen <ADDR>` is supplied, the MCP server and the Mission-Control WebUI share the exact same live sandbox runtime and stream every agent tool call over SSE (`/api/stream`) in real time.

### MCP Tools (`15`)

| Tool | Purpose |
| --- | --- |
| `playground_status` | Returns sandbox head/engine/accounts/contracts, installed compiler capabilities, and pending proposal counts. |
| `sandbox_reset` | Clears contracts, snapshots and table data and returns to genesis (`winch`, `wasmi`, or `lockstep`). |
| `sandbox_fork_account` | Lazily forks a live account (permissions, WASM, ABI, and multi-index tables) from any Antelope RPC URL. |
| `account_create` | Creates a funded sandbox account with a deterministic `K1` dev key in the sandbox keyring. |
| `contract_templates` | Lists or fetches built-in starter templates (`counter_rs`, `vault_audit_rs`, `hello_wat`) with source, ABI, and invariants. |
| `contract_compile` | Compiles `rust`, `wat`, `cpp_cdt`, or validates `raw_wasm` against Spring `(0, 0)` rules with structured diagnostics. |
| `contract_deploy` | Compiles (optional) and deploys via real signed `eosio::setcode` + `eosio::setabi`, reporting code hash and RAM delta. |
| `tx_simulate` | Dry-runs an action with zero persistent state mutation, returning full trace, ABI-decoded diffs, RAM deltas, and optional lockstep proof. |
| `tx_execute` | Commits an action in a real Savanna block, returning console output, nested action tree, before → after table diffs, and RAM deltas. |
| `table_query` | Queries any multi-index table with both raw hex and `rs_abieos` ABI-decoded JSON rows. |
| `state_snapshot` / `state_revert` | Save or restore a named local checkpoint. |
| `invariant_fuzz` | Runs deterministic property-based fuzzing and returns minimized counterexample traces on invariant failure. |
| `proposal_queue` / `proposal_status` | Queue proposed local actions or query their review status. The automatic dry run covers the first action only. |

### MCP resources

- `playground://status` — Live sandbox JSON snapshot and toolchain probe.
- `playground://templates` — Full built-in starter contract catalog.
- `playground://proposals` — Pending and decided Human Approval Gate proposals.
- `playground://sdk/rust` — Complete embedded `#![no_std]` `antelope_sdk` Rust contract prelude API for AI agents.

The following resources ship with the MCP server. Use `resources/list` to discover them and `resources/read` with the exact URI to fetch their text.

- `playground://skills/antelope-contracts/SKILL.md` — Design Rust actions, ABI layouts, authorization, storage and RAM billing.
- `playground://skills/antelope-contracts/assets/tally.rs` — Owner-authorized Rust example for contract_compile.
- `playground://skills/antelope-contracts/assets/tally.json` — Test inputs, expected rows and payers, rejection reasons and seeded invariants.
- `playground://skills/antelope-contract-testing/SKILL.md` — Verify sandbox results and prepare a proposal for human review.
- `playground://skills/antelope-contract-testing/scripts/check_contract.py` — Python source for running a case in a disposable stdio MCP process.

## Writing Rust contracts with the embedded SDK

The Rust frontend supplies `antelope_sdk` and its panic handler. Read `playground://sdk/rust` in the connected MCP server for the exact API. The [complete tally source](../.agents/skills/antelope-contracts/assets/tally.rs) shows fixed-length action decoding, authorization, checked arithmetic and row encoding. The [development guide](smart-contracts.md) walks through the ABI, table and rejection tests.

## Recording Demos & Automated Visual QA

Two reproducible Playwright scripts under `tools/` drive a pristine ephemeral `antelope-playground` instance for video demos and headless UI regression checks:

```bash
# Prerequisites: Playwright Chromium (and ffmpeg/ffprobe for MP4 recording)
pip install playwright && playwright install chromium
cargo build --release -p antelope-playground

# Record a 6-chapter 1440x954 H.264 MP4 walkthrough with non-overlapping chapter bar
# (auto-probes --rpc-url for live RPC state forking; falls back cleanly to Rust compile if offline)
python tools/record-playground-demo.py \
  --out antelope-playground-demo.mp4 \
  --rpc-url http://127.0.0.1:18888 \
  --keyframes-dir /tmp/playground-keyframes

# Run headless desktop (1440x900) + mobile (320 and 390 px) visual & DOM QA across all 4 tabs
python tools/qa-playground-ui.py --out-dir /tmp/playground-qa
```

