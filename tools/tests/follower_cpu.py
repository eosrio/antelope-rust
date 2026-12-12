#!/usr/bin/env python3
"""Compare two local antelope-node builds at the same empty-block chain tip.

On Linux or macOS, run
    python3 tools/tests/follower_cpu.py path/to/baseline path/to/candidate

The baseline produces a disposable Savanna chain and serves blocks through
ordinary loopback peers. Two followers see each peer set concurrently. Use
--stationary to measure the same sockets without any block production.
The result is process CPU as a percentage of one core, not system load.
"""

import argparse
import datetime
import json
import os
import re
import signal
import socket
import subprocess
import tempfile
import time
import urllib.request
from contextlib import ExitStack
from pathlib import Path

SPEC = Path(__file__).resolve().parents[2] / "specs/alcor-testnet.toml"
LOCAL = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def seed(binary, root):
    def cli(*args):
        return json.loads(subprocess.check_output([binary, *args], text=True, timeout=30))

    def key(name, kind):
        return cli("keygen", "--type", kind, "--json", "--provider-out", root / name)["public_key"]

    producer = key("producer.key", "k1")
    genesis = {
        "initial_timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000"),
        "initial_key": producer,
        "savanna": {
            "initial_finalizers": [
                {"description": "fixture", "weight": 1, "public_key": key("finalizer.key", "bls")}
            ],
            "initial_producers": [{"producer_name": "proda", "block_signing_key": producer}],
        },
    }
    (root / "genesis.json").write_text(json.dumps(genesis))
    with (root / "keys").open("wb") as keys:
        os.chmod(root / "keys", 0o600)
        for name in ("producer.key", "finalizer.key"):
            keys.write((root / name).read_bytes().rstrip() + b"\n")
    result = cli("init-genesis", "--spec", SPEC, "--genesis-json", root / "genesis.json",
                 "--out", root / "fixture.bin", "--json")
    spec = re.sub(r'(?m)^chain_id = "[a-f0-9]+"$', f'chain_id = "{result["chain_id"]}"', SPEC.read_text())
    (root / "spec.toml").write_text(spec)


def addresses(count):
    with ExitStack() as pool:
        result = []
        for _ in range(count):
            sock = pool.enter_context(socket.socket())
            sock.bind(("127.0.0.1", 0))
            result.append("127.0.0.1:%d" % sock.getsockname()[1])
        return iter(result)


def stop(proc):
    if proc.poll() is None:
        proc.send_signal(signal.SIGINT)
        try:
            proc.wait(timeout=6)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def launch(binary, root, name, ports, peers, cleanup, produce=False):
    addr, monitor = next(ports), next(ports)
    config = root / (name + ".toml")
    text = f"""[chain]
spec = {json.dumps(str(root / "spec.toml"))}
genesis_json = {json.dumps(str(root / "genesis.json"))}
[node]
backend = "mem"
data_dir = {json.dumps(str(root / name))}
[monitor]
listen = "{monitor}"
[p2p]
listen = "{addr}"
peers = {json.dumps(peers)}
"""
    if produce:
        text += f"""[producer]
names = ["proda"]
signature_provider_file = {json.dumps(str(root / "keys"))}
safety_file = {json.dumps(str(root / "safety.dat"))}
enable_stale_production = true
production_pause_vote_timeout_ms = 0
"""
    config.write_text(text)
    log = root / (name + ".log")
    with log.open("wb") as output:
        proc = subprocess.Popen([binary, "run", "--log-filter", "warn", "--config", config],
                                stdout=output, stderr=output)
    cleanup.callback(stop, proc)

    def status():
        if proc.poll() is not None:
            raise RuntimeError(f"{name} stopped: {log.read_text()[-500:]}")
        with LOCAL.open(f"http://{monitor}/metrics", timeout=2) as response:
            body = response.read().decode()
        head = int(re.search(r"(?m)^antelope_head_block_num (\d+)", body)[1])
        outbound = int(re.search(r'(?m)^antelope_p2p_connected_peers\{direction="outbound"\} (\d+)', body)[1])
        return head, outbound

    def height():
        head, outbound = status()
        if outbound != len(peers):
            raise RuntimeError(f"{name} expected {len(peers)} peers, got {outbound}")
        return head

    deadline = time.monotonic() + 25
    while time.monotonic() < deadline:
        try:
            if status()[1] == len(peers):
                return addr, proc, height
        except OSError:
            pass
        time.sleep(0.1)
    raise RuntimeError(f"{name} failed to connect: {log.read_text()[-500:]}")


def cpu(proc):
    # BSD ps reports centiseconds. GNU ps reports whole seconds, so use
    # the kernel tick counters directly on Linux.
    stat = Path(f"/proc/{proc.pid}/stat")
    if stat.exists():
        fields = stat.read_text().rsplit(")", 1)[1].split()
        return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")
    raw = subprocess.check_output(["ps", "-o", "time=", "-p", str(proc.pid)], text=True)
    return sum(float(v) * 60**i for i, v in enumerate(reversed(raw.strip().split(":"))))


def compare(args, root, cleanup):
    seed(args.baseline, root)
    count = max(args.peers)
    ports = addresses(2 * (count + 2 * len(args.peers)))
    source, _, tip = launch(args.baseline, root, "source", ports, [], cleanup, not args.stationary)
    peers = [source]
    for i in range(1, count):
        addr, _, _ = launch(args.baseline, root, f"relay-{i}", ports, [source], cleanup)
        peers.append(addr)
    followers = []
    for n in args.peers:
        for name, binary in [("baseline", args.baseline), ("candidate", args.candidate)]:
            _, proc, height = launch(binary, root, f"{name}-{n}", ports, peers[:n], cleanup)
            followers.append((name, n, proc, height))
    time.sleep(5)
    initial = tip()
    starts = [height() for _, _, _, height in followers]
    if any(abs(initial - head) > 1 for head in starts):
        raise RuntimeError(f"followers have not caught up: {initial=} {starts=}")
    start = time.monotonic()
    before = [cpu(proc) for _, _, proc, _ in followers]
    time.sleep(args.seconds)
    after = [cpu(proc) for _, _, proc, _ in followers]
    elapsed = time.monotonic() - start
    final = tip()
    if not args.stationary and final - initial < 4 * args.seconds:
        raise RuntimeError(f"production stalled: {initial=} {final=}")
    print(f"source={initial}..{final} elapsed_s={elapsed:.2f}")
    for (name, n, _, height), low, high, head in zip(followers, before, after, starts):
        end = height()
        if abs(final - end) > 1:
            raise RuntimeError(f"{name} fell behind: {final=} {end=}")
        print(f"{name:9} peers={n} head={head}..{end} cpu_one_core_pct={(high-low)*100/elapsed:.3f}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--seconds", type=int, default=60)
    parser.add_argument("--peers", type=int, nargs="+", default=[1, 4, 8])
    parser.add_argument("--stationary", action="store_true")
    options = parser.parse_args()
    if options.seconds < 1 or min(options.peers) < 1 or len(set(options.peers)) != len(options.peers):
        parser.error("use a positive duration and unique positive peer counts")
    options.baseline = options.baseline.resolve()
    options.candidate = options.candidate.resolve()
    with tempfile.TemporaryDirectory(prefix="antelope-follower-") as directory, ExitStack() as stack:
        compare(options, Path(directory), stack)
