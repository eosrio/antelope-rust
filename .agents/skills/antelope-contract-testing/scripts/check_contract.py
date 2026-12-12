#!/usr/bin/env python3
"""Run a Rust contract case in a fresh, disposable antelope-playground MCP process."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def require(condition, message):
    if not condition:
        raise ValueError(message)


class Playground:
    def __init__(self, child):
        self.child = child
        self.seq = 0

    def rpc(self, method, params, notify=False):
        request = {"jsonrpc": "2.0", "method": method, "params": params}
        if not notify:
            self.seq += 1
            request["id"] = self.seq
        self.child.stdin.write(json.dumps(request) + "\n")
        self.child.stdin.flush()
        if notify:
            return
        reply = json.loads(self.child.stdout.readline())
        require(reply.get("id") == self.seq, f"{method}: unexpected response ID")
        require("error" not in reply, f"{method}: {reply.get('error')}")
        return reply["result"]

    def call(self, name, /, **arguments):
        result = self.rpc("tools/call", {"name": name, "arguments": arguments})
        text = result["content"][0]["text"]
        require(not result.get("isError"), f"{name}: {text[:800]}")
        return json.loads(text)


def check(pg, path, case):
    hello = pg.rpc("initialize", {
        "protocolVersion": "2024-11-05", "capabilities": {},
        "clientInfo": {"name": "contract-check", "version": "1"},
    })
    pg.rpc("notifications/initialized", {}, notify=True)
    call = pg.call
    status = call("playground_status")
    require(status["capabilities"]["rust_frontend_ready"],
            "Rust frontend unavailable. Check rustc and the wasm32-unknown-unknown target.")
    build = call("contract_compile", frontend="rust", name=path.stem,
                 source=path.read_text(encoding="utf-8"))
    require(build["ok"] and build["mvp_valid"] and build["abi_json"], "Check WASM and ABI")
    account = case["account"]
    deploy = call("contract_deploy", account=account, wasm_base64=build["wasm_base64"],
                  abi_json=build["abi_json"])
    require(deploy["success"] and deploy["code_hash"] == build["code_hash_hex"],
            "Deployed code differs from the validated artifact")

    def read_table():
        page = call("table_query", **case["table"])
        require(not page["more"], "Partial table result. Narrow the fixture.")
        return page["rows"]

    def action(step):
        return dict(account=account, action=step["action"], actor=step["actor"],
                    args_json=step["args_json"], verify_lockstep=True)

    require(case["steps"] and case["reject"], "Include positive and negative controls")
    evidence = []
    rejections = []
    initial = read_table()
    call("state_snapshot", label="baseline")
    rows = initial
    for i, step in enumerate(case["steps"], 1):
        before = rows
        preview = call("tx_simulate", **action(step))
        require(preview["status"] == "executed" and preview["simulated"]
                and preview["lockstep_verified"], f"Simulation {i}: {preview.get('error')}")
        require(read_table() == before, f"Simulation {i} persisted a change")
        committed = call("tx_execute", **action(step))
        require(committed["status"] == "executed" and not committed["simulated"]
                and committed["lockstep_verified"], f"Execution {i}: {committed.get('error')}")
        require(preview["state_diffs"] == committed["state_diffs"], f"Diff mismatch at step {i}")

        rows = read_table()
        payers = [row["payer"] for row in rows]
        if "expected_payers" in step:
            require(payers == step["expected_payers"], f"Unexpected RAM payers at step {i}: {payers}")
        evidence.append({
            "payers": payers,
            "action": step["action"], "actor": step["actor"],
            "return_hex": committed["action_traces"][0]["return_value_hex"],
            "ram_bytes": {d["account"]: d["delta_bytes"] for d in committed["ram_deltas"]},
        })

    decoded = [row["json"] for row in rows]
    require(decoded == case["expected_rows"], f"Unexpected final rows: {decoded}")
    require(payers == case["expected_payers"], f"Unexpected RAM payers: {payers}")
    for step in case["reject"]:
        report = call("tx_simulate", **action(step))
        reason = step["error_contains"]
        require(report["lockstep_verified"] and report["status"] == "rejected"
                and reason and reason in (report.get("error") or ""),
                f"Expected rejection for {reason!r}, got {report['status']} {report.get('error')}")
        require(read_table() == rows, "Table changed after negative control")
        rejections.append({"actor": step["actor"], "reason": report["error"]})

    fuzz = call("invariant_fuzz", **case["fuzz"])
    require(fuzz["passed"] and fuzz["iterations_run"] == case["fuzz"]["iterations"]
            and fuzz["total_actions_executed"] > 0, f"Check fuzz result: {fuzz}")
    call("state_revert", label="baseline")
    require(read_table() == initial, "Rewind did not restore the initial rows")

    # Only the first action gets an automatic dry run. Queue exactly one in this fixture.
    proposal = call("proposal_queue", title=f"Review {path.stem}", target_account=account,
                    summary="Disposable local rehearsal of the first action", proposed_by="contract-check",
                    actions=[action(case["steps"][0])], auto_dry_run=True, fuzz_summary=fuzz)
    pending = call("proposal_status", id=proposal["id"])
    dry_run = pending["input"]["dry_run_report"]
    require(pending["status"] == "pending" and dry_run and dry_run["status"] == "executed"
            and dry_run["simulated"] and read_table() == initial, "Check the pending dry run")
    return {"server": hello["serverInfo"], "code_hash": deploy["code_hash"],
            "rows_before_rewind": decoded, "payers": payers,
            "primary_keys": [str(row["primary_key"]) for row in rows],
            "lockstep_steps": evidence, "rejections": rejections, "fuzz": fuzz,
            "proposal_before_shutdown": pending["status"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", default="antelope-playground")
    parser.add_argument("source", type=Path)
    parser.add_argument("case", type=Path)
    args = parser.parse_args()
    binary = shutil.which(args.bin)
    if not binary:
        parser.error("Build antelope-playground and supply --bin PATH.")
    case = json.loads(args.case.read_text(encoding="utf-8"))
    env = {k: v for k, v in os.environ.items() if not k.startswith("ANTELOPE_PLAYGROUND_")}
    with tempfile.TemporaryDirectory() as tmp, subprocess.Popen(
        [str(Path(binary).resolve()), "mcp"], cwd=tmp, env=env, text=True, encoding="utf-8",
        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
    ) as child:
        try:
            result = check(Playground(child), args.source, case)
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        require(child.returncode == 0, "Playground exited abnormally")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (KeyError, TypeError, ValueError, OSError) as error:
        sys.exit(f"Contract check failed: {error}")
