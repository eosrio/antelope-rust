#!/usr/bin/env python3
"""Headless Playwright visual & DOM QA check for the antelope-playground WebUI.

Verifies desktop (1440x900) and mobile (320 and 390 px) layouts across all 4 tabs,
dark/light themes, Vault Audit Demo end-to-end execution, zero horizontal
overflow, zero console errors, zero uncaught page errors, and zero failed
HTTP requests.

Example:
  python tools/qa-playground-ui.py --out-dir /tmp/playground-qa
  python tools/qa-playground-ui.py --url http://127.0.0.1:8787
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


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
    for profile in ("release", "debug"):
        cand = root / "target" / profile / f"antelope-playground{exe_suffix}"
        if cand.is_file():
            return cand

    on_path = shutil.which("antelope-playground")
    if on_path:
        return Path(on_path)

    raise FileNotFoundError(
        "Could not find antelope-playground binary. Build it first with:\n"
        "  cargo build --release -p antelope-playground"
    )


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
        description="Run headless Playwright visual & DOM QA checks on antelope-playground."
    )
    parser.add_argument(
        "--url",
        default=None,
        help="Target an already-running playground URL instead of launching an ephemeral server.",
    )
    parser.add_argument(
        "--bin",
        dest="binary",
        default=None,
        help="Path to antelope-playground binary when launching an ephemeral server.",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8798,
        help="Ephemeral localhost port when --url is not set (default: 8798).",
    )
    parser.add_argument(
        "--out-dir",
        default=None,
        help="Optional directory to save verification PNG screenshots.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    out_dir: Path | None = None
    if args.out_dir:
        out_dir = Path(args.out_dir).expanduser().resolve()
        out_dir.mkdir(parents=True, exist_ok=True)

    srv: subprocess.Popen | None = None
    if args.url:
        base_url = args.url.rstrip("/")
    else:
        binary = find_playground_binary(args.binary)
        listen_addr = f"127.0.0.1:{args.port}"
        base_url = f"http://{listen_addr}"
        srv = subprocess.Popen(
            [str(binary), "serve", "--listen", listen_addr],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    console_errors: list[str] = []
    page_errors: list[str] = []
    failed_requests: list[str] = []
    overflow_desktop = False
    overflow_mobile = False

    try:
        wait_for_playground(base_url)

        with sync_playwright() as p:
            browser = p.chromium.launch()
            context = browser.new_context(viewport={"width": 1440, "height": 900})
            page = context.new_page()
            page.on(
                "console",
                lambda m: console_errors.append(f"[{m.type}] {m.text}")
                if m.type == "error"
                else None,
            )
            page.on("pageerror", lambda e: page_errors.append(str(e)))
            page.on(
                "requestfailed",
                lambda r: failed_requests.append(f"{r.method} {r.url} -> {r.failure}")
                if not r.url.endswith("/api/stream")
                else None,
            )

            page.goto(base_url + "/", wait_until="domcontentloaded")
            page.wait_for_timeout(1000)

            print("Title:", page.title())
            overflow_desktop = bool(
                page.evaluate(
                    "document.documentElement.scrollWidth > document.documentElement.clientWidth"
                )
            )
            print("Desktop initial horizontal overflow:", overflow_desktop)

            # A CSS fallback can mask a missing embedded font in screenshots.
            for font in ["16px DM", "italic 24px IS"]:
                if not page.evaluate("async spec => (await document.fonts.load(spec)).length", font):
                    raise RuntimeError(f"Missing embedded font: {font}")

            page.locator("#open-studio").click()
            expect(page.locator("#tab-studio")).to_be_focused()
            page.keyboard.press("ArrowLeft")
            expect(page.locator("#panel-trace")).to_be_visible()

            # Cancelling a demo must leave the shared sandbox alone.
            demo = page.locator("#btn-demo")
            confirm = page.locator("#confirm-reset")
            audit_path = "**/api/demo/vault-audit"
            demo_posts = []
            page.on("request", lambda r: demo_posts.append(r.method)
                    if r.url.endswith("/api/demo/vault-audit") else None)
            demo.click()
            expect(page.locator("#reset-warning")).to_contain_text("snapshots")
            page.get_by_role("button", name="Cancel", exact=True).click()
            expect(page.locator("#reset-dialog")).to_be_hidden()
            with page.expect_response(audit_path, timeout=30000) as response:
                demo.click()
                confirm.click()
            if demo_posts != ["POST"]:
                raise RuntimeError("The demo must only run once after confirmation")
            report = response.value.json()
            banner = page.locator("#global-banner")
            expect(banner).to_contain_text("40/40 PASS", timeout=30000)
            expect(banner).to_contain_text("prop-0001")
            page.wait_for_timeout(1200)

            if out_dir:
                page.screenshot(path=str(out_dir / "pg_tab1_trace_diffs_dark.png"), full_page=False)

            # Tab 3: Invariant Fuzzer
            page.locator(".tab-btn[data-tab='fuzz']").click()
            page.wait_for_timeout(400)
            if out_dir:
                page.screenshot(path=str(out_dir / "pg_tab3_fuzzer_dark.png"), full_page=False)

            # Tab 4: Human Approval Gate
            page.locator(".tab-btn[data-tab='proposals']").click()
            page.wait_for_timeout(400)
            if out_dir:
                page.screenshot(path=str(out_dir / "pg_tab4_approval_dark.png"), full_page=False)

            # Tab 2: Contract Studio & Fork (Light theme)
            page.locator(".tab-btn[data-tab='studio']").click()
            page.wait_for_timeout(300)
            page.locator("#btn-theme").click()
            page.wait_for_timeout(300)
            if out_dir:
                page.screenshot(path=str(out_dir / "pg_tab2_studio_light.png"), full_page=False)

            # Mobile 390x844 responsive check
            page.set_viewport_size({"width": 390, "height": 844})
            page.wait_for_timeout(400)
            scroll_w = page.evaluate("document.documentElement.scrollWidth")
            client_w = page.evaluate("document.documentElement.clientWidth")
            overflow_mobile = bool(scroll_w > client_w)
            print(
                f"Mobile horizontal overflow: {overflow_mobile} "
                f"(scrollWidth={scroll_w}, clientWidth={client_w})"
            )
            if out_dir:
                page.screenshot(path=str(out_dir / "pg_mobile_390x844.png"), full_page=False)

            # No document overflow does not guarantee the toolbar fits. Check
            # for wrapped controls with real audit results in the status banner.
            for width in [390, 320]:
                page.set_viewport_size({"width": width, "height": 844})
                if not page.evaluate(
                    """() => {
                        const box = s => document.querySelector(s).getBoundingClientRect();
                        return box('#btn-theme').top < box('.brand-group').bottom
                            && box('#btn-dismiss-banner').height <= box('#btn-theme').height;
                    }"""
                ):
                    raise RuntimeError(f"Wrapped theme or dismiss control at {width}px")
                for tab in ["trace", "fuzz", "proposals", "studio"]:
                    page.locator(f"#tab-{tab}").click()
                    expect(page.locator(f"#panel-{tab}")).to_be_visible()
                    if page.evaluate("document.documentElement.scrollWidth > innerWidth"):
                        raise RuntimeError(f"Horizontal overflow on {tab} at {width}px")
            page.locator("#btn-dismiss-banner").click()
            expect(page.locator("#global-banner")).to_be_hidden()
            page.locator("#btn-rail").click()
            expect(page.locator("#sidebar")).to_be_visible()
            page.locator("#btn-rail").click()
            expect(page.locator("#sidebar")).to_be_hidden()

            # Reuse the real response and change one verdict at a time. These
            # intercepted requests must never reset the sandbox a second time.
            for key, verdict in [("patched_fuzz", False), ("vulnerable_fuzz", True)]:
                altered = {**report, key: {**report[key], "passed": verdict}}
                page.route(audit_path, lambda route: route.fulfill(json=altered), times=1)
                demo.click()
                confirm.click()
                expect(banner).to_contain_text("Vault audit incomplete")
                expect(banner).not_to_contain_text("PASS")
                page.locator("#btn-dismiss-banner").click()

            context.close()
            browser.close()
    finally:
        if srv is not None:
            srv.terminate()
            try:
                srv.wait(timeout=5)
            except subprocess.TimeoutExpired:
                srv.kill()

    print(f"Console errors: {len(console_errors)}")
    print(f"Page errors: {len(page_errors)}")
    print(f"Failed requests: {len(failed_requests)}")

    failed = False
    if overflow_desktop or overflow_mobile:
        print("FAIL: Horizontal overflow detected.", file=sys.stderr)
        failed = True
    for err in console_errors:
        print(f"FAIL console error: {err}", file=sys.stderr)
        failed = True
    for err in page_errors:
        print(f"FAIL page error: {err}", file=sys.stderr)
        failed = True
    for req in failed_requests:
        print(f"FAIL request error: {req}", file=sys.stderr)
        failed = True

    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
