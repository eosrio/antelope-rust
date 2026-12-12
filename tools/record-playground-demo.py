#!/usr/bin/env python3
"""Record a 6-chapter H.264 demo video of the antelope-playground AI Contract Studio.

Launches a pristine ephemeral ``antelope-playground serve`` instance, drives all
major workflows via Playwright with a smooth animated pointer and a dedicated
non-overlapping 54 px bottom chapter bar, and transcodes the recording to a
shareable H.264 MP4 (``yuv420p``, ``+faststart``) with ``ffmpeg``.

Requirements:
  - ``antelope-playground`` binary (``cargo build --release -p antelope-playground``)
  - Python ``playwright`` package with Chromium installed
    (``pip install playwright && playwright install chromium``)
  - ``ffmpeg`` and ``ffprobe`` on ``PATH``

Example:
  python tools/record-playground-demo.py --out antelope-playground-demo.mp4
  python tools/record-playground-demo.py --rpc-url http://127.0.0.1:18888 --keyframes-dir /tmp/kf
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

from playwright.sync_api import sync_playwright

OVERLAY_INIT_JS = r"""
window.addEventListener("DOMContentLoaded", () => {
  const style = document.createElement("style");
  style.textContent = `
    body {
      padding-bottom: 54px !important;
      height: calc(100vh - 54px) !important;
      box-sizing: border-box !important;
    }
    .shell, main.stage, aside.rail {
      max-height: calc(100vh - 104px) !important;
    }
    #demo-cursor {
      position: fixed;
      top: 0; left: 0;
      width: 22px; height: 22px;
      margin: -11px 0 0 -11px;
      border-radius: 50%;
      border: 2.5px solid #38bdf8;
      background: rgba(56, 189, 248, 0.22);
      box-shadow: 0 0 14px rgba(56, 189, 248, 0.55);
      pointer-events: none;
      z-index: 999999;
      transition: transform 140ms ease, opacity 200ms ease;
      opacity: 0;
    }
    #demo-cursor.clicking {
      transform: scale(0.72);
      background: rgba(56, 189, 248, 0.55);
    }
    #demo-ripple {
      position: fixed;
      width: 44px; height: 44px;
      margin: -22px 0 0 -22px;
      border-radius: 50%;
      border: 2px solid #38bdf8;
      pointer-events: none;
      z-index: 999998;
      opacity: 0;
      transform: scale(0.35);
    }
    @keyframes demoRippleAnim {
      0% { opacity: 0.9; transform: scale(0.35); }
      100% { opacity: 0; transform: scale(1.65); }
    }
    #demo-chapter {
      position: fixed;
      left: 0; right: 0; bottom: 0;
      height: 54px;
      z-index: 999990;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      padding: 0 22px;
      background: linear-gradient(90deg, #0b1120 0%, #0f172a 60%, #0b1324 100%);
      border-top: 1px solid rgba(56, 189, 248, 0.45);
      color: #f8fafc;
      font-family: system-ui, -apple-system, Segoe UI, sans-serif;
      font-size: 13.5px;
      pointer-events: none;
    }
    #demo-chapter .left {
      display: flex;
      align-items: center;
      gap: 12px;
      min-width: 0;
    }
    #demo-chapter .step {
      font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
      font-size: 11.5px;
      font-weight: 700;
      color: #38bdf8;
      background: rgba(56, 189, 248, 0.14);
      border: 1px solid rgba(56, 189, 248, 0.4);
      border-radius: 6px;
      padding: 4px 9px;
      white-space: nowrap;
    }
    #demo-chapter .title {
      font-weight: 600;
      color: #f8fafc;
      white-space: nowrap;
    }
    #demo-chapter .sep {
      color: #475569;
    }
    #demo-chapter .desc {
      font-size: 12.5px;
      color: #cbd5e1;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }
    #demo-chapter .brand {
      font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
      font-size: 11.5px;
      color: #94a3b8;
      white-space: nowrap;
    }
  `;
  document.head.appendChild(style);

  const cur = document.createElement("div");
  cur.id = "demo-cursor";
  const rip = document.createElement("div");
  rip.id = "demo-ripple";
  const chap = document.createElement("div");
  chap.id = "demo-chapter";
  chap.innerHTML =
    '<div class="left">' +
      '<span class="step" id="dc-step">01 / 06</span>' +
      '<span class="title" id="dc-title"></span>' +
      '<span class="sep">·</span>' +
      '<span class="desc" id="dc-desc"></span>' +
    '</div>' +
    '<div class="brand">antelope-rust · MIT · zero unsafe</div>';
  document.body.appendChild(cur);
  document.body.appendChild(rip);
  document.body.appendChild(chap);

  window.__demoSetChapter = (step, title, desc) => {
    document.getElementById("dc-step").textContent = step;
    document.getElementById("dc-title").textContent = title;
    document.getElementById("dc-desc").textContent = desc;
  };
  window.__demoMove = (x, y) => {
    cur.style.opacity = "1";
    cur.style.left = x + "px";
    cur.style.top = y + "px";
  };
  window.__demoClick = (x, y) => {
    cur.style.opacity = "1";
    cur.style.left = x + "px";
    cur.style.top = y + "px";
    cur.classList.add("clicking");
    rip.style.left = x + "px";
    rip.style.top = y + "px";
    rip.style.animation = "none";
    void rip.offsetWidth;
    rip.style.animation = "demoRippleAnim 420ms ease-out forwards";
    setTimeout(() => cur.classList.remove("clicking"), 170);
  };
});
"""


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def find_playground_binary(explicit: str | None) -> Path:
    if explicit:
        p = Path(explicit).expanduser().resolve()
        if not p.is_file():
            raise FileNotFoundError(f"Playground binary not found: {p}")
        return p

    root = repo_root()
    exe_suffix = ".exe" if os.name == "nt" else ""
    candidates = [
        root / "target" / "release" / f"antelope-playground{exe_suffix}",
        root / "target" / "debug" / f"antelope-playground{exe_suffix}",
    ]
    for cand in candidates:
        if cand.is_file():
            return cand

    on_path = shutil.which("antelope-playground")
    if on_path:
        return Path(on_path)

    raise FileNotFoundError(
        "Could not find antelope-playground binary. Build it first with:\n"
        "  cargo build --release -p antelope-playground"
    )


def probe_rpc_endpoint(rpc_url: str, timeout: float = 2.0) -> tuple[bool, int | None]:
    """Return (reachable, head_block_num) for an Antelope chain_api_plugin endpoint."""
    url = rpc_url.rstrip("/") + "/v1/chain/get_info"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            if resp.status != 200:
                return False, None
            info = json.loads(resp.read().decode("utf-8"))
            return True, info.get("head_block_num")
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        return False, None


def wait_for_playground(base_url: str, timeout_s: float = 10.0) -> None:
    deadline = time.monotonic() + timeout_s
    url = base_url.rstrip("/") + "/api/status"
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.0) as resp:
                if resp.status == 200:
                    return
        except (urllib.error.URLError, TimeoutError, OSError):
            time.sleep(0.1)
    raise RuntimeError(f"Timed out waiting for antelope-playground at {url}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Record a 6-chapter H.264 demo video of antelope-playground."
    )
    parser.add_argument(
        "--bin",
        dest="binary",
        default=None,
        help="Path to antelope-playground binary (defaults to target/release or target/debug).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8799,
        help="Ephemeral localhost port for the playground server (default: 8799).",
    )
    parser.add_argument(
        "--rpc-url",
        default="http://127.0.0.1:18888",
        help=(
            "Antelope RPC URL for Chapter 5 live state fork (default: http://127.0.0.1:18888). "
            "Pass --no-rpc-fork or an unreachable URL to fall back to live Rust template compilation."
        ),
    )
    parser.add_argument(
        "--no-rpc-fork",
        action="store_true",
        help="Skip live RPC fork probe and compile/deploy the built-in counter_rs template in Chapter 5.",
    )
    parser.add_argument(
        "--fork-account",
        default="eosio",
        help="Remote account to fork in Chapter 5 when RPC is reachable (default: eosio).",
    )
    parser.add_argument(
        "--fork-tables",
        default="global",
        help="Comma-separated tables to fork in Chapter 5 (default: global).",
    )
    parser.add_argument(
        "--out",
        default="antelope-playground-demo.mp4",
        help="Output MP4 file path (default: antelope-playground-demo.mp4).",
    )
    parser.add_argument(
        "--keyframes-dir",
        default=None,
        help="Optional directory to extract 6 verification keyframes (kf_01.png .. kf_06.png).",
    )
    parser.add_argument(
        "--crf",
        type=int,
        default=18,
        help="ffmpeg x264 CRF quality (lower is sharper, default: 18).",
    )
    parser.add_argument(
        "--fps",
        type=int,
        default=30,
        help="Output video framerate (default: 30).",
    )
    parser.add_argument(
        "--allow-errors",
        action="store_true",
        help="Do not fail if browser console or page errors occur during capture.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    binary = find_playground_binary(args.binary)

    for tool in ("ffmpeg", "ffprobe"):
        if not shutil.which(tool):
            print(f"ERROR: `{tool}` was not found on PATH.", file=sys.stderr)
            return 2

    rpc_reachable = False
    rpc_head: int | None = None
    if not args.no_rpc_fork and args.rpc_url:
        rpc_reachable, rpc_head = probe_rpc_endpoint(args.rpc_url)
        if rpc_reachable:
            print(f"Live RPC detected at {args.rpc_url} (head #{rpc_head}); Chapter 5 will fork '{args.fork_account}'.")
        else:
            print(f"No live RPC at {args.rpc_url}; Chapter 5 will compile & deploy counter_rs in Contract Studio.")

    listen_addr = f"127.0.0.1:{args.port}"
    base_url = f"http://{listen_addr}"
    out_mp4 = Path(args.out).expanduser().resolve()
    out_mp4.parent.mkdir(parents=True, exist_ok=True)

    cur_pos = [720.0, 460.0]

    def smooth_move_and_click(page, locator, pause_after: int = 450, click: bool = True) -> None:
        locator.scroll_into_view_if_needed()
        box = locator.bounding_box()
        if box is None:
            raise RuntimeError("Target element has no visible bounding box")
        tx = box["x"] + box["width"] / 2.0
        ty = box["y"] + box["height"] / 2.0
        steps = 18
        sx, sy = cur_pos
        for i in range(1, steps + 1):
            t = i / steps
            e = t * t * (3.0 - 2.0 * t)
            nx = sx + (tx - sx) * e
            ny = sy + (ty - sy) * e
            page.evaluate("([x, y]) => window.__demoMove(x, y)", [nx, ny])
            page.wait_for_timeout(16)
        cur_pos[0], cur_pos[1] = tx, ty
        page.wait_for_timeout(110)
        if click:
            page.evaluate("([x, y]) => window.__demoClick(x, y)", [tx, ty])
            locator.click()
        if pause_after:
            page.wait_for_timeout(pause_after)

    def set_chapter(page, step: str, title: str, desc: str) -> None:
        page.evaluate("([s, t, d]) => window.__demoSetChapter(s, t, d)", [step, title, desc])

    console_errors: list[str] = []
    page_errors: list[str] = []

    with tempfile.TemporaryDirectory(prefix="antelope-playground-demo-") as tmp_dir:
        srv = subprocess.Popen(
            [str(binary), "serve", "--listen", listen_addr],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            wait_for_playground(base_url)

            with sync_playwright() as p:
                browser = p.chromium.launch()
                context = browser.new_context(
                    viewport={"width": 1440, "height": 954},
                    record_video_dir=tmp_dir,
                    record_video_size={"width": 1440, "height": 954},
                )
                context.add_init_script(OVERLAY_INIT_JS)
                page = context.new_page()
                page.on(
                    "console",
                    lambda m: console_errors.append(m.text) if m.type == "error" else None,
                )
                page.on("pageerror", lambda e: page_errors.append(str(e)))

                # Chapter 1: Pristine Savanna Genesis
                page.goto(base_url + "/", wait_until="domcontentloaded")
                page.wait_for_timeout(900)
                set_chapter(
                    page,
                    "01 / 06",
                    "AI-Native Smart Contract Studio",
                    "Clean Savanna genesis · Zero-CDT Rust & WAT · 15-tool MCP + live SSE Mission Control",
                )
                page.wait_for_timeout(2400)

                # Chapter 2: Automated Vault Audit Demo + State Diffs
                set_chapter(
                    page,
                    "02 / 06",
                    "Automated Vault Audit Demo",
                    "Real rustc compile -> vulnerable deploy -> exploit caught -> patched -> Wasmi == Winch verified",
                )
                smooth_move_and_click(page, page.locator("#btn-demo"), pause_after=350)
                smooth_move_and_click(page, page.locator("#confirm-reset"), pause_after=350)
                page.wait_for_function(
                    "() => document.body.innerText.includes('prop-0001') && document.body.innerText.includes('40/40 PASS')",
                    timeout=30000,
                )
                page.wait_for_timeout(900)
                set_chapter(
                    page,
                    "02 / 06",
                    "Before -> After ABI State Diffs & RAM Deltas",
                    "dev::deposit committed in ~3 ms (Wasmi == Winch lockstep) · +240 B RAM · live table explorer",
                )
                page.wait_for_timeout(3800)

                # Chapter 3: Invariant Fuzzer Exploit -> Patched Pass
                set_chapter(
                    page,
                    "03 / 06",
                    "Invariant Fuzzer Caught Unauthorized Withdraw",
                    "Missing require_auth(owner) exploited by bob -> auto-shrunk to minimal 1-step reproducer",
                )
                vuln_feed = page.locator(".feed-item", has_text="CAUGHT EXPLOIT").first
                smooth_move_and_click(page, vuln_feed, pause_after=3800)

                set_chapter(
                    page,
                    "03 / 06",
                    "Patched Build Verified: 40/40 Invariants Passed",
                    "1,500+ actions/sec deterministic in-process fuzzing with zero exploits or unexpected traps",
                )
                pass_feed = page.locator(".feed-item", has_text="Invariant fuzz PASSED").first
                smooth_move_and_click(page, pass_feed, pause_after=3000)

                # Chapter 4: Human Approval Gate
                set_chapter(
                    page,
                    "04 / 06",
                    "Human Approval Gate (AI Proposes, Human Signs Off)",
                    "Review dry-run diff (balance 250 -> 200), fuzz proof & verify_lockstep: true before executing",
                )
                gate_tab = page.locator(".tab-btn[data-tab='proposals']")
                smooth_move_and_click(page, gate_tab, pause_after=2200)

                note_input = page.locator("#note-prop-0001")
                smooth_move_and_click(page, note_input, pause_after=200)
                note_input.type(
                    "Verified shrunk exploit fix, 40/40 fuzz pass & Wasmi==Winch parity",
                    delay=26,
                )
                page.wait_for_timeout(350)

                approve_exec_btn = page.locator("button[data-decide='prop-0001'][data-exec='true']")
                smooth_move_and_click(page, approve_exec_btn, pause_after=2600)

                # Chapter 5: Contract Studio & Live RPC Fork (or live Rust compile fallback)
                studio_tab = page.locator(".tab-btn[data-tab='studio']")
                if rpc_reachable:
                    set_chapter(
                        page,
                        "05 / 06",
                        "Zero-CDT Rust SDK & Live RPC State Fork",
                        f"Forking live '{args.fork_account}' contract, ABI & tables from {args.rpc_url}",
                    )
                    smooth_move_and_click(page, studio_tab, pause_after=1400)

                    fork_url = page.locator("#fork-rpc")
                    smooth_move_and_click(page, fork_url, pause_after=100)
                    fork_url.fill(args.rpc_url)

                    fork_acct = page.locator("#fork-account")
                    smooth_move_and_click(page, fork_acct, pause_after=100)
                    fork_acct.fill(args.fork_account)

                    fork_tbls = page.locator("#fork-tables")
                    smooth_move_and_click(page, fork_tbls, pause_after=100)
                    fork_tbls.fill(args.fork_tables)

                    fork_btn = page.locator("#btn-fork")
                    smooth_move_and_click(page, fork_btn, pause_after=1200)
                    page.locator("#fork-result-box").scroll_into_view_if_needed()
                    page.wait_for_timeout(2400)
                else:
                    set_chapter(
                        page,
                        "05 / 06",
                        "Zero-CDT Rust SDK & Spring (0, 0) MVP Compiler",
                        "Compiling embedded #![no_std] counter_rs contract directly to verified Antelope WASM",
                    )
                    smooth_move_and_click(page, studio_tab, pause_after=1400)
                    compile_btn = page.locator("#btn-compile")
                    smooth_move_and_click(page, compile_btn, pause_after=2400)

                # Chapter 6: Time-Travel Rewind & Light/Dark Theme
                set_chapter(
                    page,
                    "06 / 06",
                    "Time-Travel Rewind & Dark / Light Mission Control",
                    "Instant ChainState rewind to any checkpoint · 100% self-contained single-file HTML (0 CDNs)",
                )
                rewind_btn = page.locator("button[data-rewind='post-patch-verified']")
                smooth_move_and_click(page, rewind_btn, pause_after=1200)

                trace_tab = page.locator(".tab-btn[data-tab='trace']")
                smooth_move_and_click(page, trace_tab, pause_after=900)

                theme_btn = page.locator("#btn-theme")
                smooth_move_and_click(page, theme_btn, pause_after=2400)
                smooth_move_and_click(page, theme_btn, pause_after=2200)

                raw_webm = page.video.path()
                context.close()
                browser.close()
        finally:
            srv.terminate()
            try:
                srv.wait(timeout=5)
            except subprocess.TimeoutExpired:
                srv.kill()

        subprocess.run(
            [
                "ffmpeg",
                "-y",
                "-i",
                raw_webm,
                "-c:v",
                "libx264",
                "-preset",
                "slow",
                "-crf",
                str(args.crf),
                "-pix_fmt",
                "yuv420p",
                "-r",
                str(args.fps),
                "-movflags",
                "+faststart",
                "-an",
                str(out_mp4),
            ],
            check=True,
            capture_output=True,
        )

    dur_str = subprocess.check_output(
        [
            "ffprobe",
            "-v",
            "error",
            "-show_entries",
            "format=duration",
            "-of",
            "default=noprint_wrappers=1:nokey=1",
            str(out_mp4),
        ],
        text=True,
    ).strip()
    dur = float(dur_str)
    size_mib = out_mp4.stat().st_size / (1024 * 1024)
    print(f"Saved MP4: {out_mp4} ({size_mib:.2f} MiB, {dur:.1f}s)")
    print(f"Console errors: {len(console_errors)} | Page errors: {len(page_errors)}")

    if args.keyframes_dir:
        kf_dir = Path(args.keyframes_dir).expanduser().resolve()
        kf_dir.mkdir(parents=True, exist_ok=True)
        for idx, frac in enumerate([0.04, 0.22, 0.34, 0.56, 0.78, 0.92], start=1):
            ts = max(0.5, min(dur - 0.5, dur * frac))
            out_png = kf_dir / f"kf_{idx:02d}.png"
            subprocess.run(
                [
                    "ffmpeg",
                    "-y",
                    "-ss",
                    f"{ts:.2f}",
                    "-i",
                    str(out_mp4),
                    "-frames:v",
                    "1",
                    str(out_png),
                ],
                check=True,
                capture_output=True,
            )
        print(f"Extracted 6 verification keyframes into {kf_dir}")

    if not args.allow_errors and (console_errors or page_errors):
        for err in console_errors:
            print(f"CONSOLE ERROR: {err}", file=sys.stderr)
        for err in page_errors:
            print(f"PAGE ERROR: {err}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
