---
name: antelope-contract-testing
description: Test Antelope smart contracts in a disposable antelope-playground sandbox. Use for action and table regression tests, ABI checks, seeded invariant fuzzing, Wasmi and Winch agreement, and preparing a proposal for human review.
---

# Check an Antelope contract

Use a new local sandbox for tests that write state. In a shared MCP session, inspect `playground_status` first and preserve the user's state. Reverting a snapshot can discard other work. Keep a contract's intended behavior separate from the observed results.

## Repeatable Rust case

Run [check_contract.py](scripts/check_contract.py) with Python 3.10+ and a trusted playground binary. The runner starts a fresh stdio MCP process without a UI. It uses the playground's Rust frontend and built-in accounts. It never contacts a chain. Use reviewed local input files.

```sh
python3 scripts/check_contract.py --bin /path/to/antelope-playground contract.rs case.json
```

Write the case before running it. This example expects an owner-authorized `add` action on `dev`. Adapt the names, arguments and expected output to the contract.

```json
{
  "account": "dev",
  "table": {"code": "dev", "scope": "dev", "table": "totals"},
  "steps": [{"action": "add", "actor": "alice", "args_json": {"owner": "alice", "units": 7}}],
  "expected_rows": [{"owner": "alice", "total": "7"}],
  "expected_payers": ["alice"],
  "reject": [{"action": "add", "actor": "bob", "args_json": {"owner": "alice", "units": 7}, "error_contains": "missing authority of alice"}],
  "fuzz": {
    "seed": 42, "iterations": 12, "max_seq_len": 3, "actors": ["alice"],
    "actions": [{"account": "dev", "action": "add", "weight": 1, "params": {"owner": {"kind": "actor"}, "units": {"kind": "int_range", "min": 1, "max": 5}}}],
    "invariants": [{"kind": "no_unexpected_traps"}]
  }
}
```

The runner compares simulated and committed table diffs for each step, verifies the final decoded rows and RAM payers in primary-key order, and simulates the negative controls against that state. For multi-step cases, set `expected_payers` on each intermediate step in primary-key order. This catches an incorrect RAM charge even if the next write corrects it. The top-level `expected_payers` applies to the final state. Match ABI JSON types exactly, including decimal strings for `uint64` results. Use a small complete table. The runner rejects paginated results. It then runs the fuzz case, rewinds, and rehearses a single pending proposal. Shutdown discards the sandbox and proposal. A nonzero exit indicates a failed or incomplete check.

## Interactive or custom cases

1. Inspect `tools/list`, `playground_status` and the ABI. Check JSON-RPC errors and `result.isError` before parsing `result.content[0].text`. Capture the contract hash and a named `state_snapshot` after fixture setup.
2. Supply an explicit `actor` and `args_json` to `tx_simulate` and set `verify_lockstep` to true. Inspect status, error, state diffs, RAM deltas and traces. A successful RPC can carry a rejected action. A trap or ABI error does not demonstrate correct authorization.
3. Query `table_query` with the actual code, scope and table both before and after simulation. Commit the allowed path with `tx_execute` only in the test sandbox. Check payer, primary key and decoded row. Vary one condition per negative test.
4. Run `invariant_fuzz` with a recorded seed, action generators and at least one business rule where possible. For example, use `action_must_reject` with `forbidden_actor` and a payload known to succeed for the rightful actor. Verify `passed`, iteration count and nonzero activity. Preserve the minimized counterexample on failure. Reproduce from the same starting state.
5. For human review, use the same long-lived MCP process as the UI. The automatic dry run in `proposal_queue` only simulates the first action and can be absent. Check the rest separately, including their order. Inspect `proposal_status` for the pending state and dry run. Leave the decision to the reviewer.

Compare compilation and deployment hashes within one build. Rust compiler output can contain a temporary path, so rebuilding identical source can yield different hashes. Report the artifact hash, environment, inputs, resulting rows, reject reasons, seed and coverage gaps. Sandbox evidence alone does not establish live chain compatibility.
