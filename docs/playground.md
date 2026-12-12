# AI-Native Smart Contract Playground (`antelope-playground`)

`antelope-playground` rethinks the traditional smart contract IDE for AI-agent workflows. Built directly on `antelope-rust`'s Layer 4 `SavannaChainController`, `antelope-wasm-frontend` `(0, 0)` Spring validator, `Wasmtime Winch` + `Wasmi` lockstep tiers, and `rs_abieos` ABI codec, it pairs a **machine-first MCP & HTTP control plane** with a **human Mission-Control WebUI**.

- **Zero C++ CDT required:** Ships an embedded `#![no_std]` Rust Antelope SDK (`antelope_sdk`) + `//@abi` ABI 1.2 synthesizer + built-in `.wat` compiler, plus pluggable adapters for external C++ CDT (`cdt-cpp` / Docker) and precompiled raw `.wasm`/`.abi`.
- **Sub-millisecond deterministic execution:** In-process Savanna sandbox with instant time-travel snapshots/reverts, exact before → after ABI-decoded multi-index table diffs, byte-level RAM deltas, console capture, and shadow `Wasmi == Winch` lockstep verification.
- **Lazy live RPC state forking:** Pull live accounts, permissions, WASM bytecode, ABIs, and multi-index tables from any Antelope `chain_api_plugin` RPC endpoint (local node, Alcor Testnet, Vaulta, Telos) directly into the local sandbox for zero-risk integration and exploit testing.
- **In-process property & invariant fuzzer:** Runs randomized multi-actor action sequences at `1,000+` actions/sec, asserting user/agent-declared invariants (`table_sum_lte`, `table_field_non_negative`, `row_count_lte`, `action_must_reject`, `no_unexpected_traps`) and shrinking violations to a minimal reproducible counterexample trace.
- **Human Approval Gate:** AI agents queue audited deployment/action bundles with dry-run state diffs, RAM costs, and fuzz verification summaries via `proposal_queue`; humans inspect and approve/reject in the Mission-Control WebUI before promoting changes.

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
| `sandbox_reset` | Resets sandbox to clean deterministic Savanna genesis (`winch`, `wasmi`, or `lockstep`). |
| `sandbox_fork_account` | Lazily forks a live account (permissions, WASM, ABI, and multi-index tables) from any Antelope RPC URL. |
| `account_create` | Creates a funded sandbox account with a deterministic `K1` dev key in the sandbox keyring. |
| `contract_templates` | Lists or fetches built-in starter templates (`counter_rs`, `vault_audit_rs`, `hello_wat`) with source, ABI, and invariants. |
| `contract_compile` | Compiles `rust`, `wat`, `cpp_cdt`, or validates `raw_wasm` against Spring `(0, 0)` rules with structured diagnostics. |
| `contract_deploy` | Compiles (optional) and deploys via real signed `eosio::setcode` + `eosio::setabi`, reporting code hash and RAM delta. |
| `tx_simulate` | Dry-runs an action with zero persistent state mutation, returning full trace, ABI-decoded diffs, RAM deltas, and optional lockstep proof. |
| `tx_execute` | Commits an action in a real Savanna block, returning console output, nested action tree, before → after table diffs, and RAM deltas. |
| `table_query` | Queries any multi-index table with both raw hex and `rs_abieos` ABI-decoded JSON rows. |
| `state_snapshot` / `state_revert` | Instant O(1) time-travel checkpoint capture and rewind for speculative branching. |
| `invariant_fuzz` | Runs deterministic property-based fuzzing and returns minimized counterexample traces on invariant failure. |
| `proposal_queue` / `proposal_status` | Queues audited deployment/action bundles with dry-run diffs for human review and queries approval state. |

### MCP Resources (`4`)

- `playground://status` — Live sandbox JSON snapshot and toolchain probe.
- `playground://templates` — Full built-in starter contract catalog.
- `playground://proposals` — Pending and decided Human Approval Gate proposals.
- `playground://sdk/rust` — Complete embedded `#![no_std]` `antelope_sdk` Rust contract prelude API for AI agents.

## Writing Zero-Dependency Rust Contracts (`antelope_sdk`)

Contracts compiled with `--frontend rust` automatically receive `mod antelope_sdk` (providing `Name`, `const fn name(&str) -> u64`, `require_auth`, `read_action_data`, `TableI64`, `Reader`/`Writer`, `check`, `print_str`, `set_action_return_value`, and a panic handler forwarding to `env.eosio_assert`) and compile via `rustc --target wasm32-unknown-unknown` with automatic post-link MVP lowering verified strictly by `antelope-wasm-frontend` (`ValidationMode::Setcode`):

```rust
//@abi action inc(user:name, delta:uint64) -> uint64
//@abi table counts i64 { owner:name, count:uint64 }

use antelope_sdk::*;

#[no_mangle]
pub extern "C" fn apply(receiver: u64, code: u64, action: u64) {
    if code != receiver { return; }
    let mut buf = [0u8; 64];
    let n = read_action_data(&mut buf);
    let mut r = Reader::new(&buf[..n]);
    if action == name("inc") {
        let user = r.read_name().unwrap_or(0);
        let delta = r.read_u64().unwrap_or(0);
        require_auth(user);
        let tbl = TableI64::new(receiver, receiver, name("counts"));
        let itr = tbl.find(user);
        let mut cur = 0u64;
        if itr >= 0 {
            let mut row = [0u8; 16];
            let rn = tbl.get(itr, &mut row);
            if rn >= 16 {
                let mut rr = Reader::new(&row[..rn]);
                let _ = rr.read_name();
                cur = rr.read_u64().unwrap_or(0);
            }
        }
        let next = cur.checked_add(delta).unwrap_or_else(|| { check(false, "overflow"); 0 });
        let mut out = [0u8; 16];
        let mut w = Writer::new(&mut out);
        w.write_name(user);
        w.write_u64(next);
        if itr >= 0 { tbl.update(itr, user, w.as_bytes()); } else { tbl.store(user, user, w.as_bytes()); }
        set_action_return_value(&next.to_le_bytes());
    }
}
```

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

# Run headless desktop (1440x900) + mobile (390x844) visual & DOM QA across all 4 tabs
python tools/qa-playground-ui.py --out-dir /tmp/playground-qa
```

