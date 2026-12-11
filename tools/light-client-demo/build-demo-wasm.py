#!/usr/bin/env python3
"""Build `antelope-light-wasm` for the interactive browser light-client demo.

Compiles `crates/tools/antelope-light-wasm` for `wasm32-unknown-unknown` using
the `wasm-release` profile (with `CARGO_TARGET_DIR` isolated in the OS temp
directory by default so workspace drives stay clean) and runs `wasm-bindgen`
for `--target web` into `tools/light-client-demo/wasm/`.

Usage:
    python3 tools/light-client-demo/build-demo-wasm.py [--out-dir PATH]
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def read_locked_wasm_bindgen_version(repo_root: Path) -> str | None:
    lock_path = repo_root / "Cargo.lock"
    if not lock_path.is_file():
        return None
    text = lock_path.read_text(encoding="utf-8", errors="replace")
    m = re.search(
        r'\[\[package\]\]\s+name\s*=\s*"wasm-bindgen"\s+version\s*=\s*"([^"]+)"',
        text,
    )
    return m.group(1) if m else None


def run_cmd(cmd: list[str], *, cwd: Path, env: dict[str, str]) -> None:
    print(f"+ {' '.join(cmd)}", flush=True)
    proc = subprocess.run(cmd, cwd=str(cwd), env=env)
    if proc.returncode != 0:
        raise SystemExit(proc.returncode)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build antelope-light-wasm into tools/light-client-demo/wasm/"
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Output directory for wasm-bindgen web bundle (default: tools/light-client-demo/wasm)",
    )
    parser.add_argument(
        "--target-dir",
        type=Path,
        default=None,
        help="Override CARGO_TARGET_DIR (default: $CARGO_TARGET_DIR or <temp>/antelope-light-demo-wasm)",
    )
    args = parser.parse_args()

    demo_dir = Path(__file__).resolve().parent
    repo_root = demo_dir.parent.parent
    out_dir = (args.out_dir or (demo_dir / "wasm")).resolve()

    cargo_bin = shutil.which("cargo")
    if not cargo_bin:
        print("ERROR: `cargo` not found on PATH.", file=sys.stderr)
        return 1

    bindgen_bin = shutil.which("wasm-bindgen")
    if not bindgen_bin:
        locked_ver = read_locked_wasm_bindgen_version(repo_root) or "0.2.130"
        print(
            f"ERROR: `wasm-bindgen` CLI not found on PATH.\n"
            f"Install matching Cargo.lock version with:\n"
            f"  cargo install --locked wasm-bindgen-cli --version {locked_ver}",
            file=sys.stderr,
        )
        return 1

    locked_ver = read_locked_wasm_bindgen_version(repo_root)
    ver_proc = subprocess.run(
        [bindgen_bin, "--version"], capture_output=True, text=True, check=False
    )
    installed_ver = ver_proc.stdout.strip()
    if locked_ver and locked_ver not in installed_ver:
        print(
            f"WARNING: Cargo.lock pins wasm-bindgen {locked_ver}, but CLI reports '{installed_ver}'.",
            file=sys.stderr,
        )

    env = os.environ.copy()
    if args.target_dir is not None:
        target_dir = args.target_dir.resolve()
    elif env.get("CARGO_TARGET_DIR"):
        target_dir = Path(env["CARGO_TARGET_DIR"]).resolve()
    else:
        target_dir = Path(tempfile.gettempdir()) / "antelope-light-demo-wasm"
    env["CARGO_TARGET_DIR"] = str(target_dir)

    print(f"Repository root  : {repo_root}")
    print(f"CARGO_TARGET_DIR : {target_dir}")
    print(f"WASM out-dir     : {out_dir}")
    print(f"wasm-bindgen     : {installed_ver or bindgen_bin}")

    run_cmd(
        [
            cargo_bin,
            "build",
            "-p",
            "antelope-light-wasm",
            "--target",
            "wasm32-unknown-unknown",
            "--profile",
            "wasm-release",
        ],
        cwd=repo_root,
        env=env,
    )

    wasm_input = (
        target_dir
        / "wasm32-unknown-unknown"
        / "wasm-release"
        / "antelope_light_wasm.wasm"
    )
    if not wasm_input.is_file():
        print(f"ERROR: expected compiled wasm binary at {wasm_input}", file=sys.stderr)
        return 1

    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    run_cmd(
        [
            bindgen_bin,
            "--target",
            "web",
            "--out-dir",
            str(out_dir),
            str(wasm_input),
        ],
        cwd=repo_root,
        env=env,
    )

    shutil.copy2(repo_root / "packages/antelope-light-client/src/light-stream.js", out_dir)

    wasm_bg = out_dir / "antelope_light_wasm_bg.wasm"
    if not wasm_bg.is_file():
        print(f"ERROR: wasm-bindgen did not emit {wasm_bg}", file=sys.stderr)
        return 1

    raw_bytes = wasm_bg.read_bytes()
    gz_bytes = gzip.compress(raw_bytes, compresslevel=9)
    raw_kib = len(raw_bytes) / 1024.0
    gz_kib = len(gz_bytes) / 1024.0

    # Emit lightweight build metadata so the browser UI displays verified artifact metrics.
    meta = {
        "crate": "antelope-light-wasm",
        "profile": "wasm-release",
        "target": "wasm32-unknown-unknown",
        "wasm_bindgen": installed_ver,
        "raw_bytes": len(raw_bytes),
        "gzip_bytes": len(gz_bytes),
    }
    (out_dir / "build-meta.json").write_text(
        json.dumps(meta, indent=2) + "\n", encoding="utf-8"
    )

    print(
        f"Built {wasm_bg.name}: {len(raw_bytes):,} bytes ({raw_kib:.1f} KiB) raw | "
        f"{len(gz_bytes):,} bytes ({gz_kib:.1f} KiB) gzipped",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
