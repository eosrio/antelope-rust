#!/usr/bin/env python3
"""Run a three-sentry endpoint migration and withdrawal with a fourth public peer.

Usage on macOS/Linux: python3 tools/tests/bp_peering_smoke.py /path/to/antelope-node

The script generates a local Savanna genesis, keys, certificates, and node TOMLs.
The printed fixture directory retains the public evidence and config. Disposable
private keys are removed and all four node processes are stopped on exit.
"""

import argparse
import asyncio
import contextlib
import datetime
import json
import os
import re
import signal
import socket
import struct
import subprocess
import tempfile
import time
import urllib.request
from collections import Counter
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("node", type=Path, help="built antelope-node binary")
BIN = str(parser.parse_args().node.resolve())
REPO = Path(__file__).resolve().parents[2]
OUT = Path(tempfile.mkdtemp(prefix="antelope-bp-mesh-"))
os.umask(0o077)
PUBLISHED = ("proda", "prodb", "prodc")
NAMES = (*PUBLISHED, "ordinary")
processes = {}
logs = []
proxy_errors = []
plain = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def cli(*args):
    p = subprocess.run([BIN, *map(str, args)], capture_output=True, text=True, timeout=25, check=False)
    if p.returncode:
        raise RuntimeError(f"{args[0]} failed: {p.stderr[-1500:]}")
    return p.stdout


def reserve_ports(names):
    with contextlib.ExitStack() as stack:
        result = {}
        for name in names:
            s = stack.enter_context(socket.socket())
            s.bind(("127.0.0.1", 0))
            result[name] = s.getsockname()[1]
        return result


ports = reserve_ports(
    [n + "-" + label for n in NAMES for label in ("pub", "bp", "monitor")] + ["old", "new", "tap", "seed-a"]
)


def addr(label):
    return f"127.0.0.1:{ports[label]}"


def key(label, kind="k1"):
    path = OUT / (label + ".key")
    result = json.loads(cli("keygen", "--type", kind, "--json", "--provider-out", path))
    return result["public_key"]


def seed():
    pubs = {n: key(n + "-issuer") for n in PUBLISHED}
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    doc = {
        "initial_timestamp": now.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "initial_key": pubs["proda"],
        "savanna": {
            "initial_finalizers": [
                {
                    "description": "fixture",
                    "weight": 1,
                    "public_key": key("finalizer", "bls"),
                }
            ],
            "initial_producers": [{"producer_name": n, "block_signing_key": pubs[n]} for n in PUBLISHED],
        },
    }
    (OUT / "genesis.json").write_text(json.dumps(doc))
    result = json.loads(
        cli(
            "init-genesis",
            "--spec",
            REPO / "specs/alcor-testnet.toml",
            "--genesis-json",
            OUT / "genesis.json",
            "--out",
            OUT / "fixture.bin",
            "--json",
        )
    )
    chain = result["chain_id"]
    # Keep protocol/timing settings from the repo fixture and identify our own genesis.
    base = (REPO / "specs/alcor-testnet.toml").read_text()
    (OUT / "chain.toml").write_text(re.sub(r'(?m)^chain_id = "[a-f0-9]+"$', f'chain_id = "{chain}"', base))
    for n in PUBLISHED:
        public = key(n + "-sentry")
        cli(
            "bp-peering",
            "sign-cert",
            "--producer",
            n,
            "--chain-id",
            chain,
            "--sentry-pubkey",
            public,
            "--cert-seq",
            "1",
            "--issuer-key-file",
            OUT / (n + "-issuer.key"),
            "--out",
            OUT / (n + ".cert"),
        )
    return chain


def config(n, advertise):
    q = lambda v: json.dumps(str(v))
    priv = n in PUBLISHED
    peers = {
        "proda": [addr("seed-a")],
        "prodb": [addr("prodc-bp")],
        "prodc": [],
        "ordinary": [addr("tap")],
    }[n]
    out = f"""[chain]
spec = {q(OUT / "chain.toml")}
genesis_json = {q(OUT / "genesis.json")}
[node]
backend = "mem"
data_dir = {q(OUT / (n + "-data"))}
[monitor]
listen = {q(addr(n + "-monitor"))}
[p2p]
listen = {q(addr(n + "-pub"))}
peers = {json.dumps(peers)}
keepalive_interval_ms = 1000
"""
    if priv:
        out += f"""bp_listen = {q(addr(n + "-bp"))}
bp_auth_mode = "prefer"
[p2p.bp_peering]
enabled = true
sentry_cert_path = {q(OUT / (n + ".cert"))}
sentry_peering_key_path = {q(OUT / (n + "-sentry.key"))}
allow_private_cidrs = ["127.0.0.1/32"]
churn_cooldown_secs = 1
migration_verify_timeout_secs = 15
drain_timeout_secs = 1
"""
    if advertise:
        out += f"""[[p2p.bp_peering.advertise_endpoints]]
addr = {q(addr(advertise))}
role = "sentry"
bp_auth_required = true
priority = 0
"""
    tmp = OUT / (n + ".tmp")
    tmp.write_text(out)
    tmp.replace(OUT / (n + ".toml"))


async def wait_for(label, fn, seconds=60):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        dead = {n: p.returncode for n, p in processes.items() if p.returncode is not None}
        if dead:
            raise RuntimeError(f"node stopped during {label}: {dead}")
        value = await fn()
        if value:
            return value
        await asyncio.sleep(0.15)
    raise RuntimeError(f"timed out awaiting {label}")


async def status(n):
    def get():
        try:
            with plain.open(f"http://{addr(n + '-monitor')}/v1/monitor/bp_peering", timeout=0.8) as r:
                return json.load(r)
        except (OSError, ValueError):
            return {}

    return await asyncio.to_thread(get)


class Tap:
    """Forward native loopback frames. Keep only message tags, public node IDs and timing."""

    def __init__(self, listen, upstream):
        self.listen, self.upstream = listen, upstream
        self.sessions = []
        self.server = None
        self.connections = set()

    async def start(self):
        self.server = await asyncio.start_server(self.accept, "127.0.0.1", ports[self.listen])

    async def accept(self, r, w):
        try:
            rr, ww = await asyncio.open_connection("127.0.0.1", ports[self.upstream])
        except OSError:
            w.close()
            return
        self.connections.update((w, ww))
        s = {
            "client": None,
            "server": None,
            "closed": None,
            "start": time.monotonic(),
            "tags": Counter(),
            "subtags": Counter(),
            "proofs": {},
            "ping": None,
            "first_pong": None,
            "last_pong": None,
        }
        self.sessions.append(s)

        async def relay(inp, out, side):
            while True:
                header = await inp.readexactly(4)
                size = struct.unpack("<I", header)[0]
                if size < 1 or size > 8 * 1024 * 1024:
                    raise ValueError("invalid fixture frame size")
                b = await inp.readexactly(size)
                s["tags"][(side, b[0])] += 1
                if b[0] == 0 and len(b) > 67:
                    s[side] = b[35:67].hex()
                if b[0] == 3 and len(b) == 33:
                    org, _, xmt, _ = struct.unpack("<qqqq", b[1:33])
                    if side == "client" and org == 0 and xmt:
                        s["ping"] = xmt
                    if side == "server" and org and org == s["ping"]:
                        s["last_pong"] = time.monotonic()
                        if s["first_pong"] is None:
                            s["first_pong"] = s["last_pong"]
                if b[0] == 16 and len(b) > 1:
                    s["subtags"][(side, b[1])] += 1
                    if b[1] == 1:
                        s["proofs"][side] = time.monotonic()
                out.write(header + b)
                await out.drain()

        tasks = [
            asyncio.create_task(relay(r, ww, "client")),
            asyncio.create_task(relay(rr, w, "server")),
        ]
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for t in tasks:
                t.cancel()
            errs = await asyncio.gather(*tasks, return_exceptions=True)
            proxy_errors.extend(
                repr(e)
                for e in errs
                if isinstance(e, Exception) and not isinstance(e, (asyncio.IncompleteReadError, OSError))
            )
            s["closed"] = time.monotonic()
            for conn in (w, ww):
                conn.close()
                self.connections.discard(conn)

    async def close(self):
        self.server.close()
        await self.server.wait_closed()
        for w in list(self.connections):
            w.close()


async def launch(n):
    f = (OUT / (n + ".log")).open("wb")
    logs.append(f)
    p = await asyncio.create_subprocess_exec(
        BIN,
        "run",
        "--log-filter",
        "antelope_node::bp_peering::reconcile=info",
        "--config",
        str(OUT / (n + ".toml")),
        stdout=f,
        stderr=f,
    )
    processes[n] = p


async def main():
    print(f"fixture directory {OUT}", flush=True)
    taps = {
        label: Tap(label, dest)
        for label, dest in [
            ("old", "prodb-bp"),
            ("new", "prodb-bp"),
            ("tap", "prodc-pub"),
            ("seed-a", "prodc-bp"),
        ]
    }
    try:
        chain = seed()
        print("initialized synthetic genesis", chain, flush=True)
        for t in taps.values():
            await t.start()
        for n in NAMES:
            config(n, "old" if n == "prodb" else None)
        for n in ("prodc", "ordinary", "proda", "prodb"):
            await launch(n)

        async def healthy_mesh():
            a = await status("proda")
            old = taps["old"]
            seeds = taps["seed-a"]
            if not seeds.sessions or not a.get("dynamic_peers") or not a.get("accepted_envelopes"):
                return None
            ids = {s["client"] for s in seeds.sessions if len(s["proofs"]) == 2}
            s = next(
                (
                    s
                    for s in old.sessions
                    if s["client"] in ids and len(s["proofs"]) == 2 and s["closed"] is None
                ),
                None,
            )
            return (a, s) if s and s["first_pong"] else None

        a, old = await wait_for(
            "receiver's authenticated dynamically discovered old endpoint",
            healthy_mesh,
            100,
        )

        async def primary_promoted():
            return b"verified healthy outbound BP endpoint" in (OUT / "proda.log").read_bytes()

        await wait_for("old endpoint promoted by the reconciler", primary_promoted, 10)
        print("old endpoint healthy", a, flush=True)
        async def ordinary_connected():
            return next(
                (
                    s for s in taps["tap"].sessions
                    if s["client"] and s["server"] and s["first_pong"] and s["closed"] is None
                ),
                None,
            )

        # The public listener and ordinary connector start independently. Allow the
        # native connector to redial before using this socket as a rotation witness.
        ordinary = await wait_for("ordinary handshake and matched keepalive before rotation", ordinary_connected, 25)
        receiver_id = old["client"]
        changed = time.monotonic()
        (OUT / "prodb.initial.toml").write_text((OUT / "prodb.toml").read_text())
        config("prodb", "new")
        (OUT / "prodb.rotated.toml").write_text((OUT / "prodb.toml").read_text())
        processes["prodb"].send_signal(signal.SIGHUP)

        async def migrated():
            new = next(
                (
                    s
                    for s in taps["new"].sessions
                    if s["client"] == receiver_id and len(s["proofs"]) == 2 and s["closed"] is None
                ),
                None,
            )
            v = await status("proda")
            return (
                (new, v) if new and new["first_pong"] and old["closed"] and v.get("dynamic_peers") else None
            )

        new, post = await wait_for(
            "new private endpoint ready and old receiver session drained", migrated, 65
        )
        assert max(new["proofs"].values()) <= new["first_pong"] <= old["closed"], (
            "old endpoint closed before new matched keepalive"
        )
        assert old["server"] == new["server"] and old["server"], "remote sentry node ID changed"
        config("prodb", None)
        processes["prodb"].send_signal(signal.SIGHUP)

        async def withdrawn():
            v = await status("proda")
            return (
                v
                if new["closed"]
                and v.get("accepted_envelopes", 0) > post["accepted_envelopes"]
                and v.get("dynamic_peers") == 0
                else None
            )

        final_status = await wait_for("signed withdrawal to drain the dynamic endpoint", withdrawn, 45)
        assert any(
            s["client"] == receiver_id and s["closed"] is None and len(s["proofs"]) == 2
            for s in taps["seed-a"].sessions
        ), "pinned relay disconnected after withdrawal"
        withdrawal_complete = time.monotonic()

        async def ordinary_survived():
            if ordinary["closed"] is not None:
                raise AssertionError("established ordinary peer disconnected during rotation or withdrawal")
            return ordinary["last_pong"] > withdrawal_complete

        await wait_for("same ordinary socket to answer a keepalive after withdrawal", ordinary_survived, 10)
        ordinary16 = sum(n for s in taps["tap"].sessions for (_, tag), n in s["tags"].items() if tag == 16)
        assert ordinary16 == 0, "ordinary peer received tag 16"
        encrypted_frames = sum(
            s["subtags"][("server", 3)] for s in taps["seed-a"].sessions if s["client"] == receiver_id
        )
        assert encrypted_frames, "receiver's pinned relay sent no encrypted endpoint envelopes"
        counts = {n: await status(n) for n in PUBLISHED}
        result = {
            "chain_id": chain,
            "nodes": list(NAMES),
            "counts": counts,
            "post_migration": post,
            "post_withdrawal": final_status,
            "ordinary_frames": sum(ordinary["tags"].values()),
            "ordinary_tag_16": ordinary16,
            "encrypted_envelopes_received_from_pinned_relay": encrypted_frames,
            "old_peer_close_after_new_pong_ms": round((old["closed"] - new["first_pong"]) * 1000),
            "old_peer_close_after_new_proof_ms": round((old["closed"] - max(new["proofs"].values())) * 1000),
            "sighup_to_new_proof_ms": round((max(new["proofs"].values()) - changed) * 1000),
            "process_ids": {n: p.pid for n, p in processes.items()},
        }
        assert not proxy_errors, proxy_errors
        (OUT / "result.json").write_text(json.dumps(result, indent=2))
        print(json.dumps(result), flush=True)
    finally:
        for p in processes.values():
            if p.returncode is None:
                with contextlib.suppress(ProcessLookupError):
                    p.send_signal(signal.SIGTERM)
        for p in processes.values():
            try:
                await asyncio.wait_for(p.wait(), 5)
            except asyncio.TimeoutError:
                p.kill()
                await p.wait()
        for t in taps.values():
            if t.server:
                await t.close()
        for f in logs:
            f.close()
        for f in OUT.glob("*.key"):
            f.unlink()


if __name__ == "__main__":
    asyncio.run(main())
