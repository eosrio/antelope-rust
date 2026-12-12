# Build and test an Antelope smart contract with an agent

Build a Rust contract that lets each account increase its own total. You will compile the contract, compare two execution engines, read a table, check three rejected actions and rehearse a proposal for human review. Everything runs in a fresh local sandbox. No chain endpoint, wallet or private key is needed.

**For coding agents** — Start with the [contract skill](../.agents/skills/antelope-contracts/SKILL.md) for implementation or the [testing skill](../.agents/skills/antelope-contract-testing/SKILL.md) for verification. The [plain-text index](../llms.txt) links directly to the sources, fixtures and runner. For a release or fork, use files from the same revision as your binary.

## Run the example

From an antelope-rust checkout, use Python 3.10 or newer, stable Rust and its `wasm32-unknown-unknown` target. With rustup, `rustup target list --installed` lists installed targets. If the target is missing, install it with `rustup target add wasm32-unknown-unknown`.

```sh
cargo build --locked -p antelope-playground
PG=./target/debug/antelope-playground
SKILLS=.agents/skills
EXAMPLE=$SKILLS/antelope-contracts/assets

python3 "$SKILLS/antelope-contract-testing/scripts/check_contract.py" \
  --bin "$PG" "$EXAMPLE/tally.rs" "$EXAMPLE/tally.json"
```

If you use a custom Cargo target directory, set `PG` to its binary. An existing `antelope-playground` on PATH also works with the matching skills.

The runner launches its own stdio MCP process. It waits for results, checks them, prints a JSON report and exits. The sandbox and proposal disappear on exit. A nonzero exit means a check failed or could not finish.

| Check | Expected evidence |
| --- | --- |
| Simulate Alice adding 7 | A new row appears in the preview. Querying the table still returns no rows. |
| Execute 7 and then 5 | Wasmi and Winch agree. The single row has `owner` equal to `alice` and `total` equal to the decimal string `"12"`. Alice pays RAM. |
| Repeat the 7-unit payload with Bob as actor | Adding to Alice’s row fails with `missing authority of alice`. |
| Try zero and an overflowing sum | The two failures say `units must be positive` and `total overflow`. |
| Run seed 42 | All 20 iterations pass. The report includes how many generated actions ran. |
| Rewind and queue one action | The table returns to its baseline and `proposal_before_shutdown` is `pending`. |

Change the first step’s `expected_payers` in a **copy** of [tally.json](../.agents/skills/antelope-contracts/assets/tally.json) to `["dev"]` and run the same command with that copy. It should exit with `Unexpected RAM payers`. This checks a cost that the business value alone cannot reveal.

## Read the bytes before changing the logic

Open [tally.rs](../.agents/skills/antelope-contracts/assets/tally.rs). The playground supplies the `antelope_sdk` module and panic handler. The two annotations declare the action arguments, return type and table row schema.

```rust
//@abi action add(owner:name, units:uint64) -> uint64
//@abi table totals i64 { owner:name, total:uint64 }
```

The ABI packs an eight-byte name followed by an eight-byte unsigned integer. The contract checks the full 16-byte length, reads the fields in order and calls `require_auth(owner)` before writing. An action payload can name Alice even when Bob signs it.

The contract ignores notifications because this example handles only direct calls. It reads `totals` in the receiver’s scope, uses the owner as primary key and charges that owner for the row. To read the deployed example, query code `dev`, scope `dev` and table `totals`. Using `alice` as scope would look in another table.

On the first write the contract inserts the row. On the next write it checks the existing row, adds with `checked_add` and updates the same key. The result is returned as little-endian bytes. The hex value `0c00000000000000` represents 12. The runner reports RAM changes separately for each action.

For a compile-only check, use the same `PG` and `EXAMPLE` variables.

```sh
"$PG" compile --frontend rust --input "$EXAMPLE/tally.rs" --json
```

Inspect `mvp_valid`, `abi_json`, `code_hash_hex` and diagnostics. Retain the exact WASM and ABI together. Rust builds may include temporary source paths, so a new compilation can produce a different hash. Compare the bytes you actually deployed with the artifact you compiled.

## Connect your agent and the browser

In your MCP client, set the command to the absolute path of the playground binary and the arguments to `["mcp", "--ui-listen", "127.0.0.1:8787"]`. Let the client launch it. Open [the local playground](http://127.0.0.1:8787/) to inspect that same process. A separate `serve` process would have its own state. The Vault Audit Demo clears shared sandbox data, including contracts and snapshots. Use a fresh instance for that demo.

Ask the agent to do one specific change.

> Use `$antelope-contracts` and `$antelope-contract-testing`. Adapt the tally to cap each owner at 100 points. Demonstrate Alice reaching 100, rejecting 101 and preserving Bob’s independent total. Check the RAM payer, test the same payload under another signer and report the seed and failing cases. Work locally and leave approval to me.

An agent that supports repository skills can read the two directories in `.agents/skills`. To use them in another project, copy the complete skill folders, including the assets and script, into that client’s skill directory. With a plain chat client, provide the relevant Markdown and example files as context. The Python runner works independently of skill discovery.

## Discover skills from the binary

With a client connected to the playground, call `resources/list`. Read `playground://skills/antelope-contracts/SKILL.md` to author a contract and `playground://skills/antelope-contract-testing/SKILL.md` to test it. The server also lists the Rust file, JSON case and Python runner as text resources. Fetch the files you need. Review the script before running it locally. Older releases may lack these resources.

## Drive the MCP session directly

Use `tools/list` for the installed schemas and `resources/read` with `playground://sdk/rust` for the SDK. Check top-level JSON-RPC errors, then `result.isError`. Successful tool results carry JSON in `result.content[0].text`. An action report has its own `status`.

| Tool | Input and decision |
| --- | --- |
| `playground_status` | Check `capabilities.rust_frontend_ready` and existing sandbox state. Start a fresh process if others are working here. |
| `contract_compile` | Send `name`, `frontend` set to `rust` and the source text. Check the generated ABI against the intended action and row layouts. |
| `contract_deploy` | Send `account` set to `dev` and the exact `wasm_base64` and `abi_json` from compilation. Compare `code_hash`. This affects the sandbox. |
| `state_snapshot` | Save a unique label after deployment. Use `state_revert` only when discarding later changes is intended. |
| `tx_simulate` | Send the arguments below. Require `executed`, `simulated` and `lockstep_verified`. Inspect the row diff and RAM payer. |
| `table_query` | Send `{"code":"dev","scope":"dev","table":"totals"}`. Check `more` before treating the rows as a complete result. |
| `tx_execute` | In the test sandbox use the same arguments. Query again. Compare the persisted row to the preview. |
| `invariant_fuzz` | Use the `fuzz` object from the case file. Keep the original state, seed, generator choices and minimized counterexample with the report. |

Use this object as the arguments to `tx_simulate`.

```json
{
  "account": "dev",
  "action": "add",
  "actor": "alice",
  "args_json": {"owner": "alice", "units": 7},
  "verify_lockstep": true
}
```

Repeat with `actor` set to `bob` while keeping `owner` equal to `alice`. Require `rejected` and the expected authorization diagnostic. A trap, an ABI decoding error or an unavailable tool would leave this test inconclusive.

## Prepare a proposal for a person

For a proposal that remains visible, keep the shared MCP process running. Pass the action to `proposal_queue` in an `actions` array with `title`, `summary` and `target_account`. Include the actual fuzz result and hash when available. Avoid queuing actions already executed unless you intend to repeat them.

The built-in automatic dry run covers only the first action and can be absent. Verify the dry run exists and succeeded. Rehearse dependent actions in order in a disposable copy of the starting state. Query `proposal_status` by ID and give the reviewer the ID, hashes, changed rows, RAM impact and remaining assumptions. A pending proposal has no approval or live-chain effect.

## Take the contract to another chain

Before targeting WAX, Vaulta, Telos or another Antelope network, identify the exact chain ID and protocol features, relevant accounts, token contracts, symbols and precision, permissions, resource limits and deployed ABI. Compare stored rows before an upgrade and test migration against representative data. A partial RPC import covers only the accounts and rows you loaded.

Repeat the contract tests with that chain’s assumptions. Record the target and any gaps separately from the local report. Signing, publishing code, changing permissions and spending resources on a live chain are separate decisions.

See the [playground reference](playground.md) for the complete MCP tool list and the [WASM guide](vm-and-conformance.md) for execution and validation details.
