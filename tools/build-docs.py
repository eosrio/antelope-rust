#!/usr/bin/env python3
"""Zero-dependency static HTML documentation site generator for antelope-rust.

Compiles docs/*.md, docs/research/*.md, specs/README.md, and docs/examples/node-config.example.toml
into a fast, self-contained GitHub Pages HTML documentation portal with:
  - Single-source Markdown fidelity (GFM tables, fenced code blocks, callouts, anchors)
  - Light / dark documentation using the landing page type and palette
  - Interactive 5-layer Architecture Explorer on the home sheet
  - Instant Ctrl+K / '/' client-side full-text search (search-index.json)
  - Automatic internal .md -> .html and repository link resolution + --check link verification

Usage:
  python3 tools/build-docs.py [--out _site] [--check]
"""

from __future__ import annotations

import argparse
import html
import json
import os
import posixpath
import re
import shutil
import sys
from dataclasses import dataclass, field
from pathlib import Path

REPO_URL = "https://github.com/eosrio/antelope-rust"
REPO_BLOB_BASE = f"{REPO_URL}/blob/main"
REPO_TREE_BASE = f"{REPO_URL}/tree/main"


@dataclass
class DocSpec:
    src: str           # repo-relative POSIX path
    out: str           # site-relative POSIX path (e.g. "getting-started.html")
    title: str
    group: str
    summary: str = ""
    raw_code_lang: str | None = None


@dataclass
class Heading:
    level: int
    text: str
    slug: str


@dataclass
class RenderedPage:
    spec: DocSpec
    body_html: str
    headings: list[Heading]
    plain_text: str
    internal_links: list[str] = field(default_factory=list)


# Ordered navigation structure (single source of truth for sidebar, prev/next, and home grid).
CORE_PAGES: list[DocSpec] = [
    DocSpec("docs/getting-started.md", "getting-started.html", "Getting Started", "Start",
            "Build from source, bootstrap from a v8 snapshot, and run a persistent full node."),
    DocSpec("docs/smart-contracts.md", "smart-contracts.html", "Build a Smart Contract", "Start",
            "Build an owner-authorized Rust contract, test it with an agent and review the resulting table and RAM changes."),
    DocSpec("docs/configuration.md", "configuration.html", "Configuration & Specs", "Start",
            "Strict TOML reference, CLI override rules, and built-in chain specifications."),
    DocSpec("docs/block-production.md", "block-production.html", "Block Production & Finalizer", "Operations",
            "Keygen, 30/30 handoff lead offsets, zero-spike LIB commits, and SB-04 safety.dat."),
    DocSpec("docs/apis-and-monitoring.md", "apis-and-monitoring.html", "APIs, SHiP & Monitor", "Operations",
            "38 HTTP Chain, Light-Proof & Producer routes, SHiP v1 WebSockets, Monitor WebUI, and Prometheus metrics."),
    DocSpec("docs/storage.md", "storage.html", "Multi-TB Storage & Efficiency", "Operations",
            "Columnar Zstd stride segments, Spring drop-in compatibility, zero-copy Hybrid migration, offline repack, and RAM/CPU tuning."),
    DocSpec("docs/light-client.md", "light-client.html", "WASM Light Client", "Operations",
            "In-browser WebAssembly Savanna BFT & Post-Quantum light client, TypeScript SDK, action proofs, and live interactive verifier."),
    DocSpec("docs/deep-api.md", "deep-api.html", "Deep API & WormDB", "Operations",
            "ADEP v1 binary MVCC LIB bulk scanner, gapless delta streaming, native WormWire v1 push sink, and state commitments."),
    DocSpec("docs/playground.md", "playground.html", "AI Contract Playground", "Operations",
            "Zero-CDT Rust/WAT smart contract studio, stdio MCP server, live RPC fork, invariant fuzzer, and Mission-Control WebUI."),
    DocSpec("docs/architecture.md", "architecture.html", "Architecture", "Internals",
            "Five-layer crate boundaries, single-writer runtime, MDBX/WAL storage, and Savanna invariants."),
    DocSpec("docs/vm-and-conformance.md", "vm-and-conformance.html", "WASM VM & Conformance", "Internals",
            "Clean-room MVP frontend, Winch/Cranelift/Lockstep tiers, SoftFloat 3e, and 36/36 Spring parity."),
    DocSpec("docs/ARCHITECTURE-RULES.md", "architecture-rules.html", "Architecture Rules", "Internals",
            "Enforced crate dependency matrix, unsafe policy, and consensus safety rules."),
    DocSpec("docs/roadmap.md", "roadmap.html", "Roadmap & Status", "Project",
            "Phase 0 through Phase 5 completed milestones, open release gates, and licensing rules."),
    DocSpec("docs/research.md", "research.html", "Research & Benchmarks", "Project",
            "Index of Phase 0 viability spikes, benchmarks, light-client, shadow, and E2E reports."),
    DocSpec("docs/UPSTREAM-BACKLOG.md", "upstream-backlog.html", "Upstream Backlog", "Project",
            "Changes routed upstream to rs-abieos, hyperion-tools, and fleet-router."),
    DocSpec("docs/SPRING-FORK-BACKPORTS.md", "spring-fork-backports.html", "Spring Fork Backports", "Project",
            "Tracked MIT community fork fixes and compatibility details."),
    DocSpec("specs/README.md", "specs.html", "Chain Specifications", "Reference",
            "Schema and built-in public chain specs for Vaulta, Telos, Jungle4, and Alcor."),
    DocSpec("docs/examples/node-config.example.toml", "node-config-example.html", "Example Node Config", "Reference",
            "Annotated starter TOML configuration for antelope-node run.", raw_code_lang="toml"),
]


def discover_all_pages(repo_root: Path) -> list[DocSpec]:
    pages = list(CORE_PAGES)
    research_dir = repo_root / "docs" / "research"
    if research_dir.is_dir():
        for md_path in sorted(research_dir.glob("*.md")):
            rel = md_path.relative_to(repo_root).as_posix()
            title = extract_first_h1(md_path) or md_path.stem.replace("-", " ").title()
            out = f"research/{md_path.stem}.html"
            pages.append(DocSpec(rel, out, title, "Research Reports"))
    return pages


def extract_first_h1(path: Path) -> str | None:
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            m = re.match(r"^#\s+(.+?)\s*$", line)
            if m:
                clean = re.sub(r"[`*_]", "", m.group(1)).strip()
                return clean
    except OSError:
        return None
    return None


def slugify(text: str, used: set[str]) -> str:
    plain = re.sub(r"<[^>]+>", "", text)
    plain = re.sub(r"[`*_~]", "", plain).lower()
    slug = re.sub(r"[^a-z0-9]+", "-", plain).strip("-") or "section"
    base = slug
    n = 2
    while slug in used:
        slug = f"{base}-{n}"
        n += 1
    used.add(slug)
    return slug


def highlight_code(code: str, lang: str) -> str:
    """Lightweight deterministic syntax highlighter using zero external dependencies."""
    lang_norm = (lang or "").strip().lower()
    escaped = html.escape(code)
    if lang_norm in ("bash", "sh", "shell"):
        out_lines = []
        for line in escaped.splitlines():
            stripped = line.lstrip()
            if stripped.startswith("#"):
                out_lines.append(f'<span class="tok-com">{line}</span>')
            else:
                # Highlight trailing comments, flags, and leading commands
                parts = re.split(r"(\s+#.*)$", line, maxsplit=1)
                head = parts[0]
                tail = f'<span class="tok-com">{parts[1]}</span>' if len(parts) > 1 else ""
                head = re.sub(r"(?<=\s)(--?[a-zA-Z0-9][a-zA-Z0-9_-]*)", r'<span class="tok-flag">\1</span>', head)
                head = re.sub(r"(&quot;[^&]*?&quot;)", r'<span class="tok-str">\1</span>', head)
                head = re.sub(r"^(\s*)(cargo|git|rustup|python3?|./target/release/antelope-node)\b",
                              r'\1<span class="tok-kw">\2</span>', head)
                out_lines.append(head + tail)
        return "\n".join(out_lines)
    if lang_norm == "toml":
        out_lines = []
        for line in escaped.splitlines():
            stripped = line.lstrip()
            if stripped.startswith("#"):
                out_lines.append(f'<span class="tok-com">{line}</span>')
            elif stripped.startswith("["):
                out_lines.append(re.sub(r"(\[[^\]]+\])", r'<span class="tok-sec">\1</span>', line))
            elif "=" in line:
                k, v = line.split("=", 1)
                v_parts = re.split(r"(\s+#.*)$", v, maxsplit=1)
                val = v_parts[0]
                com = f'<span class="tok-com">{v_parts[1]}</span>' if len(v_parts) > 1 else ""
                val = re.sub(r"(&quot;[^&]*?&quot;)", r'<span class="tok-str">\1</span>', val)
                val = re.sub(r"\b(true|false)\b", r'<span class="tok-kw">\1</span>', val)
                val = re.sub(r"(?<![a-zA-Z0-9_-])(-?\d+)\b", r'<span class="tok-num">\1</span>', val)
                out_lines.append(f'<span class="tok-key">{k}</span>={val}{com}')
            else:
                out_lines.append(line)
        return "\n".join(out_lines)
    if lang_norm == "json":
        escaped = re.sub(r"(&quot;[^&]+?&quot;)(\s*:)", r'<span class="tok-key">\1</span>\2', escaped)
        escaped = re.sub(r"(:\s*)(&quot;[^&]*?&quot;)", r'\1<span class="tok-str">\2</span>', escaped)
        escaped = re.sub(r"\b(true|false|null)\b", r'<span class="tok-kw">\1</span>', escaped)
        return escaped
    if lang_norm in ("rust", "rs"):
        out_lines = []
        for line in escaped.splitlines():
            stripped = line.lstrip()
            if stripped.startswith("//"):
                out_lines.append(f'<span class="tok-com">{line}</span>')
            else:
                line = re.sub(r"(&quot;[^&]*?&quot;)", r'<span class="tok-str">\1</span>', line)
                line = re.sub(
                    r"\b(pub|fn|struct|enum|impl|trait|let|mut|const|use|mod|async|await|match|if|else|for|in|return|Result|Option)\b",
                    r'<span class="tok-kw">\1</span>', line,
                )
                out_lines.append(line)
        return "\n".join(out_lines)
    return escaped


def render_math_inline(expr: str) -> str:
    """Convert simple LaTeX expressions used in repo docs into clean HTML typography."""
    s = html.escape(expr.strip())
    s = s.replace(r"\to", "&rarr;").replace(r"\rightarrow", "&rarr;")
    s = re.sub(r"\\text\{([^}]+)\}", r"\1", s)
    s = re.sub(r"([A-Za-z])_([A-Za-z0-9]+)", r"<i>\1</i><sub>\2</sub>", s)
    s = re.sub(r"\bO\(([^)]+)\)", r"<i>O</i>(<i>\1</i>)", s)
    return f'<span class="math">{s}</span>'


class MarkdownRenderer:
    def __init__(self, page: DocSpec, src_to_out: dict[str, str]):
        self.page = page
        self.src_to_out = src_to_out
        self.src_dir = posixpath.dirname(page.src)
        self.out_dir = posixpath.dirname(page.out)
        self.headings: list[Heading] = []
        self.used_slugs: set[str] = set()
        self.internal_links: list[str] = []

    def resolve_href(self, raw_href: str) -> tuple[str, bool]:
        """Return (resolved_href, is_external)."""
        href = raw_href.strip()
        if not href:
            return "#", False
        if href.startswith(("http://", "https://", "mailto:")):
            return href, True
        if href.startswith("#"):
            return href, False

        path_part, frag = (href.split("#", 1) + [""])[:2]
        frag_suffix = f"#{frag}" if frag else ""

        # Site-bundled interactive demos (e.g. light-client-demo/index.html)
        clean_part = path_part.lstrip("./")
        if clean_part == "light-client-demo" or clean_part.startswith("light-client-demo/"):
            target_out = (
                "light-client-demo/index.html"
                if clean_part.rstrip("/") == "light-client-demo"
                else posixpath.normpath(clean_part)
            )
            rel_out = posixpath.relpath(target_out, self.out_dir or ".")
            self.internal_links.append(target_out)
            return f"{rel_out}{frag_suffix}", False

        norm_src = posixpath.normpath(posixpath.join(self.src_dir, path_part))
        if norm_src == "llms.txt":
            self.internal_links.append(norm_src)
            return posixpath.relpath(norm_src, self.out_dir or "."), False
        if norm_src in self.src_to_out:
            target_out = self.src_to_out[norm_src]
            rel_out = posixpath.relpath(target_out, self.out_dir or ".")
            self.internal_links.append(target_out)
            return f"{rel_out}{frag_suffix}", False

        # Fallback: point to GitHub repository blob/tree so zero links 404 on GitHub Pages
        # Preserve dot directories such as .agents in repository links.
        clean_repo_path = posixpath.normpath("/" + norm_src).lstrip("/")
        if clean_repo_path.endswith("/") or "." not in posixpath.basename(clean_repo_path):
            return f"{REPO_TREE_BASE}/{clean_repo_path}{frag_suffix}", True
        return f"{REPO_BLOB_BASE}/{clean_repo_path}{frag_suffix}", True

    def render_inline(self, text: str) -> str:
        placeholders: list[str] = []

        def stash(rendered: str) -> str:
            idx = len(placeholders)
            placeholders.append(rendered)
            return f"\x00PH{idx}\x00"

        # Inline code spans first so nothing inside backticks is transformed
        def repl_code(m: re.Match[str]) -> str:
            return stash(f"<code>{html.escape(m.group(1))}</code>")

        text = re.sub(r"`([^`]+)`", repl_code, text)

        # Inline math ($...$) when it does not look like a currency price
        def repl_math(m: re.Match[str]) -> str:
            return stash(render_math_inline(m.group(1)))

        text = re.sub(r"\$([^\s$][^$]*?)\$", repl_math, text)

        # Explicit line breaks (<br> / <br/>) occasionally used in GFM tables
        text = re.sub(r"<br\s*/?>", lambda _: stash("<br>"), text, flags=re.I)

        # Markdown links [label](href)
        def repl_link(m: re.Match[str]) -> str:
            label_raw, raw_href = m.group(1), m.group(2)
            href, is_ext = self.resolve_href(raw_href)
            label_html = html.escape(label_raw)
            label_html = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", label_html)
            label_html = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"<em>\1</em>", label_html)
            if is_ext:
                return stash(f'<a href="{html.escape(href, quote=True)}" target="_blank" rel="noopener">{label_html}</a>')
            return stash(f'<a href="{html.escape(href, quote=True)}">{label_html}</a>')

        text = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", repl_link, text)

        text = html.escape(text)
        # Bold, italic, strikethrough
        text = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", text)
        text = re.sub(r"~~([^~]+)~~", r"<del>\1</del>", text)
        text = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"<em>\1</em>", text)

        # Restore stashed spans (may nest inside links)
        for _ in range(3):
            if "\x00PH" not in text:
                break
            text = re.sub(r"\x00PH(\d+)\x00", lambda m: placeholders[int(m.group(1))], text)
        return text

    def render(self, markdown_text: str) -> str:
        lines = markdown_text.replace("\r\n", "\n").splitlines()
        out: list[str] = []
        i = 0
        n = len(lines)

        while i < n:
            line = lines[i]
            stripped = line.strip()

            if not stripped:
                i += 1
                continue

            # Fenced code block
            fence_m = re.match(r"^```([a-zA-Z0-9_+-]*)\s*$", stripped)
            if fence_m:
                lang = fence_m.group(1) or "text"
                i += 1
                code_lines: list[str] = []
                while i < n and not lines[i].strip().startswith("```"):
                    code_lines.append(lines[i])
                    i += 1
                if i < n:
                    i += 1
                code_str = "\n".join(code_lines)
                if lang.strip().lower() == "mermaid":
                    escaped_src = html.escape(code_str)
                    out.append(
                        f'<div class="mermaid-card">'
                        f'<div class="mermaid-head"><span class="code-lang">diagram</span></div>'
                        f'<div class="mermaid-stage">'
                        f'<pre class="mermaid" data-mermaid-src="{escaped_src}">{escaped_src}</pre>'
                        f'</div></div>'
                    )
                    continue
                highlighted = highlight_code(code_str, lang)
                lang_label = html.escape(lang)
                out.append(
                    f'<div class="code-block" data-lang="{lang_label}">'
                    f'<div class="code-head"><span class="code-lang">{lang_label}</span>'
                    f'<button type="button" class="copy-btn" aria-label="Copy code">Copy</button></div>'
                    f'<pre><code>{highlighted}</code></pre></div>'
                )
                continue

            # HTML marker comment (e.g. bespoke diagram placeholder)
            if stripped.startswith("<!--") and stripped.endswith("-->"):
                out.append(stripped)
                i += 1
                continue

            # Horizontal rule
            if re.match(r"^([-*_])\1{2,}\s*$", stripped):
                out.append("<hr>")
                i += 1
                continue

            # ATX heading
            hm = re.match(r"^(#{1,4})\s+(.+?)\s*#*\s*$", stripped)
            if hm:
                level = len(hm.group(1))
                raw_title = hm.group(2)
                inner = self.render_inline(raw_title)
                plain_title = html.unescape(re.sub(r"<[^>]+>", "", inner))
                slug = slugify(plain_title, self.used_slugs)
                if level in (2, 3):
                    self.headings.append(Heading(level, plain_title, slug))
                if level == 1:
                    out.append(f'<h1 id="{slug}">{inner}</h1>')
                else:
                    out.append(
                        f'<h{level} id="{slug}">{inner}'
                        f'<a class="anchor" href="#{slug}" aria-label="Link to section">#</a></h{level}>'
                    )
                i += 1
                continue

            # Blockquote
            if stripped.startswith(">"):
                q_lines: list[str] = []
                while i < n and lines[i].strip().startswith(">"):
                    q_lines.append(re.sub(r"^>\s?", "", lines[i].strip()))
                    i += 1
                inner = self.render_inline(" ".join(q_lines))
                out.append(f"<blockquote><p>{inner}</p></blockquote>")
                continue

            # GFM Table
            if "|" in line and i + 1 < n and re.match(r"^\s*\|?[\s:-]+\|[\s|:-]*$", lines[i + 1]):
                header_cells = split_table_row(line)
                i += 2
                rows: list[list[str]] = []
                while i < n and "|" in lines[i] and lines[i].strip():
                    rows.append(split_table_row(lines[i]))
                    i += 1
                ths = "".join(f"<th>{self.render_inline(c)}</th>" for c in header_cells)
                trs = []
                for row in rows:
                    tds = "".join(f"<td>{self.render_inline(c)}</td>" for c in row)
                    trs.append(f"<tr>{tds}</tr>")
                out.append(
                    f'<div class="table-wrap"><table><thead><tr>{ths}</tr></thead>'
                    f'<tbody>{"".join(trs)}</tbody></table></div>'
                )
                continue

            # Unordered or ordered list (supports nested sub-bullets)
            if re.match(r"^(\s*)([-*+]|\d+\.)\s+", line):
                list_html, i = self.render_list(lines, i)
                out.append(list_html)
                continue

            # Paragraph
            para_lines = [stripped]
            i += 1
            while i < n:
                nxt = lines[i]
                ns = nxt.strip()
                if (
                    not ns
                    or ns.startswith(("```", "#", ">"))
                    or re.match(r"^([-*_])\1{2,}\s*$", ns)
                    or re.match(r"^(\s*)([-*+]|\d+\.)\s+", nxt)
                    or ("|" in nxt and i + 1 < n and re.match(r"^\s*\|?[\s:-]+\|[\s|:-]*$", lines[i + 1]))
                ):
                    break
                para_lines.append(ns)
                i += 1
            out.append(f"<p>{self.render_inline(' '.join(para_lines))}</p>")

        return "\n".join(out)

    def render_list(self, lines: list[str], start: int) -> tuple[str, int]:
        n = len(lines)
        m0 = re.match(r"^(\s*)([-*+]|\d+\.)\s+(.*)$", lines[start])
        assert m0 is not None
        base_indent = len(m0.group(1))
        ordered = m0.group(2).endswith(".")
        tag = "ol" if ordered else "ul"
        items: list[str] = []
        i = start

        while i < n:
            line = lines[i]
            if not line.strip():
                # Peek ahead: if next non-empty line continues same list level, keep going
                j = i + 1
                while j < n and not lines[j].strip():
                    j += 1
                if j < n:
                    mj = re.match(r"^(\s*)([-*+]|\d+\.)\s+", lines[j])
                    if mj and len(mj.group(1)) >= base_indent:
                        i = j
                        continue
                break

            m = re.match(r"^(\s*)([-*+]|\d+\.)\s+(.*)$", line)
            if not m:
                break
            indent = len(m.group(1))
            is_ord = m.group(2).endswith(".")
            if indent < base_indent or (indent == base_indent and is_ord != ordered):
                break
            if indent > base_indent:
                sub_html, i = self.render_list(lines, i)
                if items:
                    items[-1] = items[-1][:-5] + sub_html + "</li>"
                continue

            item_text_parts = [m.group(3).strip()]
            i += 1
            nested_chunks: list[str] = []
            while i < n:
                nxt = lines[i]
                ns = nxt.strip()
                if not ns:
                    break
                # Indented fenced code block inside list item
                if ns.startswith("```") and (len(nxt) - len(nxt.lstrip())) > base_indent:
                    lang = ns[3:].strip() or "text"
                    i += 1
                    clines: list[str] = []
                    while i < n and not lines[i].strip().startswith("```"):
                        clines.append(lines[i].strip() if len(lines[i]) <= base_indent + 2 else lines[i][base_indent + 2 :])
                        i += 1
                    if i < n:
                        i += 1
                    highlighted = highlight_code("\n".join(clines), lang)
                    nested_chunks.append(
                        f'<div class="code-block" data-lang="{html.escape(lang)}">'
                        f'<div class="code-head"><span class="code-lang">{html.escape(lang)}</span>'
                        f'<button type="button" class="copy-btn" aria-label="Copy code">Copy</button></div>'
                        f'<pre><code>{highlighted}</code></pre></div>'
                    )
                    continue
                nm = re.match(r"^(\s*)([-*+]|\d+\.)\s+", nxt)
                if nm:
                    if len(nm.group(1)) > base_indent:
                        sub_html, i = self.render_list(lines, i)
                        nested_chunks.append(sub_html)
                        continue
                    break
                if (len(nxt) - len(nxt.lstrip())) > base_indent:
                    item_text_parts.append(ns)
                    i += 1
                else:
                    break

            raw_item = " ".join(item_text_parts)
            task_m = re.match(r"^\[([ xX])\]\s+(.*)$", raw_item)
            if task_m:
                done = task_m.group(1).lower() == "x"
                icon = (
                    '<span class="task-mark task-done" aria-label="Completed">'
                    '<svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">'
                    '<polyline points="3.2 8.4 6.6 11.6 12.8 4.6"/></svg></span>'
                    if done else
                    '<span class="task-mark task-open" aria-label="Open gate">'
                    '<svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.6">'
                    '<circle cx="8" cy="8" r="5.2"/></svg></span>'
                )
                item_html = icon + '<span class="task-body">' + self.render_inline(task_m.group(2)) + "".join(nested_chunks) + '</span>'
                items.append(f'<li class="task-item {"is-done" if done else "is-open"}">{item_html}</li>')
            else:
                item_html = self.render_inline(raw_item) + "".join(nested_chunks)
                items.append(f"<li>{item_html}</li>")

        is_task_list = bool(items) and all('class="task-item' in li for li in items)
        list_cls = ' class="task-list"' if is_task_list else ""
        return f"<{tag}{list_cls}>{''.join(items)}</{tag}>", i


def split_table_row(line: str) -> list[str]:
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|"):
        s = s[:-1]
    return [cell.strip() for cell in s.split("|")]


def html_to_plain_text(fragment: str) -> str:
    txt = re.sub(r'<div class="code-head">.*?</div>', " ", fragment, flags=re.S | re.I)
    txt = re.sub(r"<(pre|style|script)[^>]*>.*?</\1>", " ", txt, flags=re.S | re.I)
    txt = re.sub(r"<[^>]+>", " ", txt)
    txt = html.unescape(txt)
    return re.sub(r"\s+", " ", txt).strip()


CSS = r"""
:root {
  color-scheme: light;
  --bg: #f7f4eb;
  --surface: #faf8f1;
  --surface-alt: #edeae0;
  --surface-code: #f1eee5;
  --border: #d6d2c7;
  --border-strong: #aaa69b;
  --ink: #191a16;
  --ink-soft: #3d3e36;
  --muted: #5e5e53;
  --accent: #ab310c;
  --accent-hover: #802604;
  --accent-soft: rgb(250 80 31 / 9%);
  --ok: #33713e;
  --tok-kw: #a53311;
  --tok-str: #33633d;
  --tok-com: #69695e;
  --tok-key: #12615c;
  --tok-num: #974512;
  --tok-sec: #78438a;
  --tok-flag: #9b3419;

  --font-sans: DM, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  --font-mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;

  /* 3-step body typographic scale (h1 and header brand wordmark exempt) */
  --text-h2: clamp(1.5rem, 2.1vw, 1.94rem);
  --text-body: 1rem;
  --text-sm: 0.84375rem;

  --header-h: 70px;
  --sidebar-w: 240px;
  --toc-w: 208px;
}

[data-theme="dark"] {
  color-scheme: dark;
  --bg: #191a16;
  --surface: #1f201c;
  --surface-alt: #292a24;
  --surface-code: #22231e;
  --border: #414139;
  --border-strong: #747468;
  --ink: #f7f4eb;
  --ink-soft: #e2dfd4;
  --muted: #b9b7aa;
  --accent: #ff8255;
  --accent-hover: #ffab89;
  --accent-soft: rgb(255 114 69 / 12%);
  --ok: #97cb90;
  --tok-kw: #ff916a;
  --tok-str: #a3d697;
  --tok-com: #b1b1a4;
  --tok-key: #8fd5c8;
  --tok-num: #ffcd8d;
  --tok-sec: #dda6ed;
  --tok-flag: #ff9c77;
}

*, *::before, *::after { box-sizing: border-box; }
html {
  scroll-behavior: smooth;
  scroll-padding-top: calc(var(--header-h) + 20px);
  scrollbar-color: var(--border-strong) transparent;
}
.sidebar, .toc, .code-block pre, .table-wrap, .search-results {
  scrollbar-width: thin;
  scrollbar-color: var(--border-strong) transparent;
}
body {
  margin: 0;
  background: var(--bg);
  color: var(--ink);
  font-family: var(--font-sans);
  font-size: var(--text-body);
  line-height: 1.65;
  -webkit-font-smoothing: antialiased;
  overflow-x: clip;
}

a { color: var(--accent); text-decoration: none; transition: color 160ms cubic-bezier(0.22, 1, 0.36, 1); }
a:hover { color: var(--accent-hover); text-decoration: underline; }
a:focus-visible, button:focus-visible, input:focus-visible {
  outline: 2px solid var(--accent);
  outline-offset: 2px;
}

/* Header */
.topbar {
  position: sticky;
  top: 0;
  z-index: 40;
  height: var(--header-h);
  border-bottom: 1px solid var(--ink);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  padding: 0 max(24px, (100vw - 1512px)/2);
  background: var(--bg);
}
.topbar-left { display: flex; align-items: center; gap: 12px; min-width: 0; }
.menu-btn {
  display: none;
  align-items: center;
  justify-content: center;
  width: 34px;
  height: 34px;
  border: 1px solid var(--border);
  border-radius: 6px;
  background: var(--surface);
  color: var(--ink);
  cursor: pointer;
}
.brand {
  display: inline-flex;
  align-items: center;
  gap: 9px;
  font-size: 1.28rem;
  font-weight: 720;
  letter-spacing: -.055em;
  color: var(--ink);
  white-space: nowrap;
}
.brand:hover { text-decoration: none; color: var(--ink); }
.brand svg { width: 20px; height: 20px; color: var(--accent); flex-shrink: 0; }
.brand-logo { width: 35px; height: 35px; flex-shrink: 0; display: block; }

.topbar-right { display: flex; align-items: center; gap: 12px; }
.search-trigger {
  display: inline-flex;
  align-items: center;
  gap: 10px;
  height: 34px;
  padding: 0 10px 0 12px;
  border: 1px solid var(--border);
  border-radius: 6px;
  background: var(--surface-alt);
  color: var(--muted);
  font-family: var(--font-sans);
  font-size: var(--text-sm);
  cursor: pointer;
  min-width: 200px;
  justify-content: space-between;
  transition: border-color 160ms cubic-bezier(0.22, 1, 0.36, 1), color 160ms cubic-bezier(0.22, 1, 0.36, 1);
}
.search-trigger:hover { border-color: var(--border-strong); color: var(--ink); }
.search-trigger kbd {
  font-family: var(--font-mono);
  font-size: 0.75rem;
  padding: 1px 5px;
  border: 1px solid var(--border-strong);
  border-radius: 4px;
  background: var(--surface);
  color: var(--muted);
}
.header-link {
  font-size: var(--text-sm);
  font-weight: 500;
  color: var(--muted);
  white-space: nowrap;
}
.header-link:hover { color: var(--ink); text-decoration: none; }

.theme-switch {
  display: inline-flex;
  border: 1px solid var(--border);
  border-radius: 6px;
  background: var(--surface-alt);
  padding: 2px;
}
.theme-switch button {
  border: 0;
  background: transparent;
  color: var(--muted);
  font-family: var(--font-sans);
  font-size: var(--text-sm);
  font-weight: 500;
  padding: 3px 9px;
  border-radius: 4px;
  cursor: pointer;
  transition: background-color 150ms cubic-bezier(0.22, 1, 0.36, 1), color 150ms cubic-bezier(0.22, 1, 0.36, 1);
}
.theme-switch button[aria-pressed="true"] {
  background: var(--surface);
  color: var(--ink);
  box-shadow: 0 1px 2px rgba(0, 0, 0, 0.08);
}

/* The masthead, type and registration marks follow the landing page. */
.skip { position: fixed; z-index: 50; left: 1rem; top: -6em; background: var(--bg); padding: 12px; }
.skip:focus { top: 1rem; }
[data-theme="dark"] .brand-logo { filter: invert(1); }
.docs-home { border-left: 1px solid var(--border-strong); padding-left: 12px; color: var(--ink-soft); }
.folio, .sidebar .nav-group-title, .toc .toc-title, .code-head .code-lang {
  font: 500 .69rem/1.5 var(--font-mono);
  letter-spacing: .075em;
  text-transform: uppercase;
}
.folio { display: flex; gap: 10px; align-items: center; margin-bottom: 22px; color: var(--muted); }
.folio::before { content: ""; width: 8px; height: 8px; background: #fa501f; }
.folio a { color: var(--ink); }
.cover { display: grid; grid-template-columns: minmax(0, 1fr) 30%; gap: 3%; align-items: center; }
.doc-article .cover h1 { font-size: clamp(3rem,5.3vw,5.65rem); line-height: 1; margin-bottom: .24em; }
.cover h1 i { font: italic 1.05em/1 IS, Georgia, serif; }
.cover h1 span { color: #fa501f; }
.doc-article .cover p { margin: 0; font-size: 1.06rem; line-height: 1.58; }
.cover-print { position: relative; isolation: isolate; }
.cover-print::before { content: ""; position: absolute; inset: 3% auto auto 19%; width: 63%; aspect-ratio: 1; border-radius: 50%; background: #fa501f; z-index: -1; }
.cover-print img { display: block; width: 100%; height: auto; }
.doc-article { overflow-wrap: anywhere; }
.doc-article pre { overflow-wrap: normal; }
.doc-article .arch-tabs { flex-wrap: wrap; }
.sidebar .nav-list a.active { border-radius: 0; border-left-color: #fa501f; }
.sidebar .nav-group-title, .toc .toc-title { color: var(--muted); margin-bottom: 10px; }
.doc-article .guide-title { font-size: 1.08rem; letter-spacing: -.025em; }
.doc-article h3 { letter-spacing: -.015em; }
.doc-article .code-block, .doc-article .arch-explorer, .doc-article .table-wrap { border-radius: 5px; }
.doc-article .primary-btn, .doc-article .secondary-btn { border-radius: 4px; min-height: 42px; }

/* Three-column docs shell */
.shell {
  max-width: 1560px;
  margin: 0 auto;
  display: grid;
  grid-template-columns: var(--sidebar-w) minmax(0, 1fr) var(--toc-w);
  min-height: calc(100vh - var(--header-h));
}

/* Sidebar */
.sidebar {
  position: sticky;
  top: var(--header-h);
  height: calc(100vh - var(--header-h));
  overflow-y: auto;
  padding: 20px 14px 36px 20px;
  border-right: 1px solid var(--border);
  background: var(--bg);
}
.nav-group { margin-bottom: 20px; }
.nav-group-title {
  font-size: var(--text-sm);
  font-weight: 600;
  color: var(--ink);
  margin: 0 0 6px 8px;
}
.nav-list { list-style: none; margin: 0; padding: 0; }
.nav-list li { margin: 1px 0; }
.nav-list a {
  display: block;
  padding: 5px 10px 5px 12px;
  border-left: 2px solid transparent;
  border-radius: 0 5px 5px 0;
  color: var(--muted);
  font-size: var(--text-sm);
  line-height: 1.4;
  transition: color 150ms cubic-bezier(0.22, 1, 0.36, 1), background-color 150ms cubic-bezier(0.22, 1, 0.36, 1);
}
.nav-list a:hover { color: var(--ink); background: var(--surface-alt); text-decoration: none; }
.nav-list a.active {
  color: var(--accent);
  border-left-color: var(--accent);
  background: var(--accent-soft);
  font-weight: 600;
}
.sidebar-details summary {
  list-style: none;
  cursor: pointer;
  font-size: var(--text-sm);
  font-weight: 600;
  color: var(--ink);
  padding: 4px 8px;
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.sidebar-details summary::-webkit-details-marker { display: none; }
.sidebar-details summary::after {
  content: "+";
  font-family: var(--font-mono);
  color: var(--muted);
}
.sidebar-details[open] summary::after { content: "-"; }

/* Main article sheet */
.content {
  min-width: 0;
  padding: 38px clamp(28px,3.4vw,64px) 76px;
}
.doc-article {
  max-width: 980px;
  margin: 0 auto;
}
.doc-article h1 {
  margin: 0 0 14px;
  font-size: clamp(2.25rem, 4vw, 3.8rem);
  line-height: 1.03;
  letter-spacing: -.057em;
  font-weight: 640;
  color: var(--ink);
}
.doc-article h2 {
  margin: 36px 0 12px;
  padding-top: 18px;
  border-top: 1px solid var(--border);
  font-size: var(--text-h2);
  line-height: 1.16;
  letter-spacing: -.04em;
  font-weight: 640;
  color: var(--ink);
}
.doc-article h3 {
  margin: 24px 0 8px;
  font-size: var(--text-body);
  font-weight: 700;
  color: var(--ink);
}
.doc-article h4 {
  margin: 18px 0 6px;
  font-size: var(--text-body);
  font-weight: 600;
  color: var(--ink-soft);
}
.anchor {
  margin-left: 8px;
  color: var(--muted);
  opacity: 0;
  font-weight: 400;
  transition: opacity 150ms cubic-bezier(0.22, 1, 0.36, 1);
}
h2:hover .anchor, h3:hover .anchor, .anchor:focus { opacity: 1; text-decoration: none; }

.doc-article p, .doc-article li {
  font-size: var(--text-body);
  color: var(--ink-soft);
  max-width: 74ch;
}
.doc-article p { margin: 0 0 14px; }
.doc-article ul, .doc-article ol { margin: 0 0 16px; padding-left: 22px; }
.doc-article li { margin-bottom: 6px; }
.doc-article strong { color: var(--ink); font-weight: 600; }
.doc-article hr { border: 0; border-top: 1px solid var(--border); margin: 28px 0; }
.doc-article blockquote {
  margin: 18px 0;
  padding: 12px 16px;
  border-left: 3px solid var(--accent);
  background: var(--surface-alt);
  border-radius: 0 6px 6px 0;
}
.doc-article blockquote p { margin: 0; }

.doc-article code {
  font-family: var(--font-mono);
  font-size: 0.875em;
  padding: 2px 5px;
  border-radius: 4px;
  background: var(--surface-alt);
  color: var(--ink);
}

/* Code blocks */
.code-block {
  margin: 16px 0 20px;
  border: 1px solid var(--border);
  border-radius: 8px;
  background: var(--surface-code);
  overflow: hidden;
}
.code-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 6px 12px;
  border-bottom: 1px solid var(--border);
  background: var(--surface-alt);
}
.code-lang {
  font-family: var(--font-mono);
  font-size: var(--text-sm);
  color: var(--muted);
}
.copy-btn {
  border: 1px solid var(--border-strong);
  border-radius: 5px;
  background: var(--surface);
  color: var(--ink-soft);
  font-family: var(--font-sans);
  font-size: var(--text-sm);
  padding: 2px 9px;
  cursor: pointer;
  transition: color 150ms cubic-bezier(0.22, 1, 0.36, 1), border-color 150ms cubic-bezier(0.22, 1, 0.36, 1);
}
.copy-btn:hover { color: var(--ink); border-color: var(--accent); }
.code-block pre {
  margin: 0;
  padding: 14px 16px;
  overflow-x: auto;
  font-family: var(--font-mono);
  font-size: var(--text-sm);
  line-height: 1.55;
  color: var(--ink);
}
.code-block pre code { padding: 0; background: transparent; font-size: inherit; }
.tok-kw { color: var(--tok-kw); font-weight: 500; }
.tok-str { color: var(--tok-str); }
.tok-com { color: var(--tok-com); }
.tok-key { color: var(--tok-key); }
.tok-num { color: var(--tok-num); }
.tok-sec { color: var(--tok-sec); font-weight: 600; }
.tok-flag { color: var(--tok-flag); }

/* Tables */
.table-wrap {
  margin: 18px 0 26px;
  overflow-x: auto;
  border: 1px solid var(--border);
  border-radius: 10px;
  background: var(--surface);
}
table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.875rem;
  line-height: 1.52;
  font-variant-numeric: tabular-nums;
}
th, td {
  text-align: left;
  padding: 11px 14px;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}
th {
  background: var(--surface-alt);
  color: var(--ink);
  font-weight: 600;
  white-space: nowrap;
  font-size: 0.8125rem;
  letter-spacing: 0.01em;
}
td { color: var(--ink-soft); }
td:first-child { white-space: nowrap; }
td code {
  white-space: nowrap;
  display: inline-block;
  margin: 1px 0;
}
tr:last-child td { border-bottom: 0; }

/* Home page interactive 5-layer explorer & guide directory */
.home-actions {
  margin: 20px 0 28px;
  display: flex;
  align-items: center;
  gap: 18px;
  flex-wrap: wrap;
}
.primary-btn {
  display: inline-flex;
  align-items: center;
  padding: 9px 16px;
  border-radius: 6px;
  background: var(--ink);
  color: var(--bg);
  font-size: var(--text-sm);
  font-weight: 600;
  transition: background-color 160ms cubic-bezier(0.22, 1, 0.36, 1);
}
.primary-btn:hover { background: var(--accent-hover); color: #ffffff; text-decoration: none; }
[data-theme="dark"] .primary-btn { color: #06131f; }
[data-theme="dark"] .primary-btn:hover { color: #06131f; }
.secondary-btn {
  display: inline-flex;
  align-items: center;
  padding: 9px 16px;
  border-radius: 6px;
  border: 1px solid var(--border-strong);
  background: var(--surface-alt);
  color: var(--ink);
  font-size: var(--text-sm);
  font-weight: 600;
  transition: border-color 160ms cubic-bezier(0.22, 1, 0.36, 1), color 160ms cubic-bezier(0.22, 1, 0.36, 1);
}
.secondary-btn:hover { border-color: var(--accent); color: var(--accent); text-decoration: none; }

.arch-explorer {
  margin: 16px 0 28px;
  border: 1px solid var(--border);
  border-radius: 8px;
  background: var(--surface);
  overflow: hidden;
}
.arch-tabs {
  display: flex;
  flex-wrap: nowrap;
  border-bottom: 1px solid var(--border);
  background: var(--surface-alt);
}
.arch-tab {
  flex: 1 1 auto;
  border: 0;
  border-bottom: 2px solid transparent;
  background: transparent;
  color: var(--muted);
  font-family: var(--font-sans);
  font-size: var(--text-sm);
  font-weight: 500;
  padding: 10px 10px;
  cursor: pointer;
  white-space: nowrap;
  text-align: center;
  transition: color 150ms cubic-bezier(0.22, 1, 0.36, 1), border-color 150ms cubic-bezier(0.22, 1, 0.36, 1);
}
.milestones-table td:last-child { white-space: nowrap; }
.arch-tab:hover { color: var(--ink); }
.arch-tab[aria-selected="true"] {
  color: var(--accent);
  border-bottom-color: var(--accent);
  background: var(--surface);
  font-weight: 600;
}
.arch-panel {
  padding: 18px 20px;
}
.arch-panel[hidden] { display: none; }
.arch-crates {
  font-family: var(--font-mono);
  font-size: var(--text-sm);
  color: var(--accent);
  margin: 0 0 10px;
  word-break: break-word;
}
.arch-panel p { margin: 0 0 10px; max-width: 68ch; }
.arch-meta {
  font-size: var(--text-sm);
  color: var(--muted);
  margin: 0;
}

.guide-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  border-top: 1px solid var(--border);
  margin-top: 12px;
}
.guide-item {
  display: block;
  padding: 16px 18px 16px 0;
  border-bottom: 1px solid var(--border);
  color: inherit;
  transition: background-color 150ms cubic-bezier(0.22, 1, 0.36, 1);
}
.guide-item:nth-child(2n) { padding-left: 18px; border-left: 1px solid var(--border); }
.guide-item:hover { text-decoration: none; }
.guide-item:hover .guide-title { color: var(--accent); }
.guide-title {
  display: block;
  font-size: var(--text-body);
  font-weight: 600;
  color: var(--ink);
  margin-bottom: 4px;
  transition: color 150ms cubic-bezier(0.22, 1, 0.36, 1);
}
.guide-desc {
  display: block;
  font-size: var(--text-sm);
  color: var(--muted);
  line-height: 1.5;
}

/* Task checklists & Roadmap visual progress track */
.doc-article ul.task-list {
  list-style: none;
  padding-left: 0;
  margin: 12px 0 20px;
}
.doc-article li.task-item {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  padding: 7px 0;
  margin: 0;
  border-bottom: 1px solid var(--border);
  max-width: none;
}
.doc-article li.task-item:last-child { border-bottom: 0; }
.task-mark {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 20px;
  height: 20px;
  border-radius: 50%;
  flex-shrink: 0;
  margin-top: 2px;
}
.task-done {
  background: rgba(21, 128, 61, 0.12);
  color: var(--ok);
}
[data-theme="dark"] .task-done {
  background: rgba(34, 197, 94, 0.14);
}
.task-open {
  color: var(--muted);
}
.task-body { flex: 1; min-width: 0; color: var(--ink-soft); }
.task-item.is-open .task-body { color: var(--muted); }

.roadmap-track {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 10px;
  margin: 20px 0 28px;
}
.phase-tile {
  display: block;
  padding: 13px 14px;
  border: 1px solid var(--border);
  border-radius: 8px;
  background: var(--surface);
  color: inherit;
  transition: border-color 160ms cubic-bezier(0.22, 1, 0.36, 1);
}
.phase-tile:hover {
  border-color: var(--accent);
  text-decoration: none;
}
.phase-top {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 4px;
}
.phase-num {
  font-size: var(--text-sm);
  font-weight: 700;
  color: var(--ink);
}
.phase-frac {
  font-family: var(--font-mono);
  font-size: var(--text-sm);
  color: var(--ok);
  font-variant-numeric: tabular-nums;
}
.phase-name {
  display: block;
  font-size: var(--text-sm);
  color: var(--muted);
  margin-bottom: 10px;
  line-height: 1.35;
}
.roadmap-summary-table td:first-child { white-space: nowrap; }
.phase-bar {
  height: 5px;
  border-radius: 99px;
  background: var(--surface-alt);
  overflow: hidden;
}
.phase-bar-fill {
  height: 100%;
  border-radius: 99px;
  background: var(--ok);
}

.mermaid-card {
  margin: 22px 0 28px;
  border: 1px solid var(--border);
  border-radius: 10px;
  background: var(--surface);
  overflow: hidden;
}
.mermaid-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 7px 14px;
  border-bottom: 1px solid var(--border);
  background: var(--surface-alt);
}
.mermaid-stage {
  padding: 20px 16px;
  overflow-x: auto;
  display: flex;
  justify-content: center;
}
.mermaid-stage pre.mermaid {
  margin: 0;
  background: transparent;
  border: 0;
  padding: 0;
  width: 100%;
  display: flex;
  justify-content: center;
  font-family: var(--font-sans);
  color: var(--muted);
  font-size: var(--text-sm);
}
.mermaid-stage svg {
  max-width: 100%;
  height: auto;
}

/* Bespoke Architecture Diagrams */
.arch-blueprint {
  margin: 22px 0 30px;
  border: 1px solid var(--border);
  border-radius: 12px;
  background: var(--surface);
  overflow: hidden;
}
.arch-bp-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  padding: 11px 16px;
  border-bottom: 1px solid var(--border);
  background: var(--surface-alt);
}
.arch-bp-title {
  font-size: 0.8125rem;
  font-weight: 650;
  letter-spacing: 0.02em;
  text-transform: uppercase;
  color: var(--ink);
}
.arch-bp-legend {
  display: flex;
  align-items: center;
  gap: 14px;
  font-size: 0.78rem;
  color: var(--muted);
}
.arch-dot {
  display: inline-block;
  width: 8px;
  height: 8px;
  border-radius: 50%;
  margin-right: 5px;
  vertical-align: middle;
}
.arch-dot-safe { background: var(--ok); }
.arch-dot-audited { background: #f59e0b; }
.arch-dot-accent { background: var(--accent); }
.arch-bp-body {
  padding: 18px;
}

/* Diagram 1: Five-Layer Stack */
.arch-stack {
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.arch-tier {
  display: grid;
  grid-template-columns: 136px minmax(0, 1fr);
  gap: 12px;
  padding: 12px 14px;
  border: 1px solid var(--border);
  border-left: 3px solid var(--tier-color, var(--accent));
  border-radius: 9px;
  background: var(--surface-alt);
  align-items: center;
}
.arch-tier-meta {
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.arch-tier-num {
  font-family: var(--font-mono);
  font-size: 0.72rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--tier-color, var(--accent));
}
.arch-tier-name {
  font-size: 0.9375rem;
  font-weight: 700;
  color: var(--ink);
  line-height: 1.25;
}
.arch-tier-sub {
  font-size: 0.76rem;
  color: var(--muted);
  line-height: 1.3;
}
.arch-crates {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(228px, 1fr));
  gap: 9px;
}
.arch-crate {
  padding: 10px 12px;
  border: 1px solid var(--border);
  border-radius: 8px;
  background: var(--surface);
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
}
.arch-crate-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 4px 8px;
}
.arch-crate-name {
  font-family: var(--font-mono);
  font-size: 0.78rem;
  font-weight: 650;
  color: var(--ink);
  white-space: nowrap;
}
.arch-crate-desc {
  font-size: 0.78rem;
  color: var(--muted);
  line-height: 1.4;
}
.arch-pill {
  font-family: var(--font-mono);
  font-size: 0.67rem;
  font-weight: 600;
  padding: 1px 6px;
  border-radius: 99px;
  white-space: nowrap;
  flex-shrink: 0;
}
.arch-pill-safe {
  color: var(--ok);
  background: rgba(34, 197, 94, 0.12);
}
.arch-pill-audited {
  color: #d97706;
  background: rgba(245, 158, 11, 0.14);
}
[data-theme="dark"] .arch-pill-audited {
  color: #fbbf24;
}
.arch-flow-sep {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  font-family: var(--font-mono);
  font-size: 0.72rem;
  color: var(--muted);
  padding: 1px 0;
}
.arch-rail-grid {
  margin-top: 12px;
  padding-top: 12px;
  border-top: 1px dashed var(--border-strong);
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
}
.arch-rail-box {
  padding: 10px 13px;
  border: 1px solid var(--border);
  border-radius: 8px;
  background: var(--surface-alt);
}
.arch-rail-title {
  font-size: 0.75rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--muted);
  margin-bottom: 6px;
}
.arch-chip-row {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}
.arch-chip {
  font-family: var(--font-mono);
  font-size: 0.76rem;
  padding: 3px 8px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--ink-soft);
}

/* Diagram 2: Single-Writer Runtime Flow */
.arch-lanes {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 26px minmax(0, 1.25fr) 26px minmax(0, 1fr);
  gap: 0;
  align-items: stretch;
}
.arch-lane {
  border: 1px solid var(--border);
  border-radius: 10px;
  background: var(--surface-alt);
  padding: 13px;
  display: flex;
  flex-direction: column;
  gap: 9px;
}
.arch-lane-hot {
  border-color: var(--accent);
  box-shadow: 0 0 0 1px var(--accent-soft);
}
.arch-lane-hdr {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 5px;
  padding-bottom: 9px;
  border-bottom: 1px solid var(--border);
}
.arch-lane-title {
  font-size: 0.83rem;
  font-weight: 700;
  color: var(--ink);
  line-height: 1.25;
}
.arch-lane-tag {
  font-family: var(--font-mono);
  font-size: 0.68rem;
  color: var(--muted);
  padding: 2px 7px;
  border-radius: 99px;
  background: var(--surface);
  border: 1px solid var(--border);
  white-space: nowrap;
}
.arch-lane-hot .arch-lane-tag {
  color: var(--accent);
  background: var(--accent-soft);
  border-color: var(--accent);
}
.arch-node {
  padding: 9px 11px;
  border-radius: 7px;
  border: 1px solid var(--border);
  background: var(--surface);
}
.arch-node-title {
  font-size: 0.82rem;
  font-weight: 650;
  color: var(--ink);
  margin-bottom: 2px;
}
.arch-node-sub {
  font-size: 0.75rem;
  color: var(--muted);
  line-height: 1.38;
}
.arch-connector {
  display: flex;
  align-items: center;
  justify-content: center;
  color: var(--muted);
}
.arch-mini-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 7px;
}
.arch-lane .arch-mini-grid {
  grid-template-columns: 1fr;
  gap: 6px;
}
.arch-mini {
  padding: 7px 10px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--surface);
}
.arch-lane .arch-mini {
  display: flex;
  flex-direction: column;
  gap: 1px;
}
.arch-mini strong {
  display: block;
  font-size: 0.78rem;
  color: var(--ink);
}
.arch-mini span {
  display: block;
  font-size: 0.72rem;
  color: var(--muted);
  line-height: 1.35;
}

/* Diagram 3: Undo & MVCC Lifecycle */
.arch-pipeline {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 10px;
  margin-bottom: 12px;
}
.arch-step {
  padding: 11px 13px;
  border: 1px solid var(--border);
  border-radius: 8px;
  background: var(--surface-alt);
  position: relative;
}
.arch-step-badge {
  font-family: var(--font-mono);
  font-size: 0.7rem;
  font-weight: 700;
  color: var(--accent);
  margin-bottom: 3px;
}
.arch-step-title {
  font-size: 0.86rem;
  font-weight: 700;
  color: var(--ink);
  margin-bottom: 3px;
}
.arch-step-desc {
  font-size: 0.77rem;
  color: var(--muted);
  line-height: 1.4;
}
.arch-branches {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(0, 1.55fr);
  gap: 10px;
}
.arch-branch {
  padding: 12px 14px;
  border: 1px solid var(--border);
  border-radius: 8px;
  background: var(--surface-alt);
}
.arch-branch-fork { border-left: 3px solid #f59e0b; }
.arch-branch-lib { border-left: 3px solid var(--ok); }
.arch-branch-label {
  font-family: var(--font-mono);
  font-size: 0.72rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  margin-bottom: 6px;
}
.arch-branch-fork .arch-branch-label { color: #d97706; }
[data-theme="dark"] .arch-branch-fork .arch-branch-label { color: #fbbf24; }
.arch-branch-lib .arch-branch-label { color: var(--ok); }

@media (max-width: 960px) {
  .arch-tier { grid-template-columns: 1fr; }
  .arch-lanes { grid-template-columns: 1fr; gap: 10px; }
  .arch-connector { transform: rotate(90deg); height: 22px; }
  .arch-pipeline, .arch-branches, .arch-rail-grid { grid-template-columns: 1fr; }
}

/* Prev / Next pager & Footer */
.pager {
  margin-top: 44px;
  padding-top: 20px;
  border-top: 1px solid var(--border);
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 16px;
}
.pager a {
  display: block;
  padding: 12px 14px;
  border: 1px solid var(--border);
  border-radius: 6px;
  transition: border-color 150ms cubic-bezier(0.22, 1, 0.36, 1);
}
.pager a:hover { border-color: var(--accent); text-decoration: none; }
.pager .pager-next { text-align: right; grid-column: 2; }
.pager-dir { display: block; font-size: var(--text-sm); color: var(--muted); }
.pager-title { display: block; font-size: var(--text-body); font-weight: 600; color: var(--ink); }

.doc-footer {
  margin-top: 40px;
  padding-top: 18px;
  border-top: 1px solid var(--border);
  display: flex;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 12px;
  font-size: var(--text-sm);
  color: var(--muted);
}

/* Right TOC */
.toc {
  position: sticky;
  top: var(--header-h);
  height: calc(100vh - var(--header-h));
  overflow-y: auto;
  padding: 28px 20px 36px 14px;
}
.toc-title {
  font-size: var(--text-sm);
  font-weight: 600;
  color: var(--ink);
  margin: 0 0 10px;
}
.toc ul { list-style: none; margin: 0; padding: 0; border-left: 1px solid var(--border); }
.toc li { margin: 2px 0; }
.toc a {
  display: block;
  padding: 3px 0 3px 12px;
  font-size: var(--text-sm);
  color: var(--muted);
  border-left: 2px solid transparent;
  margin-left: -1px;
  line-height: 1.4;
}
.toc a.toc-h3 { padding-left: 22px; }
.toc a:hover, .toc a.active { color: var(--accent); border-left-color: var(--accent); text-decoration: none; }

/* Search modal */
.search-backdrop {
  position: fixed;
  inset: 0;
  z-index: 100;
  background: rgba(15, 23, 42, 0.55);
  display: flex;
  align-items: flex-start;
  justify-content: center;
  padding: 72px 16px 24px;
}
.search-backdrop[hidden] { display: none; }
.search-dialog {
  width: 100%;
  max-width: 600px;
  border: 1px solid var(--border-strong);
  border-radius: 10px;
  background: var(--surface);
  overflow: hidden;
  box-shadow: 0 20px 50px rgba(0, 0, 0, 0.25);
}
.search-input-wrap {
  display: flex;
  align-items: center;
  padding: 12px 16px;
  border-bottom: 1px solid var(--border);
  gap: 10px;
}
.search-input {
  width: 100%;
  border: 0;
  background: transparent;
  color: var(--ink);
  font-family: var(--font-sans);
  font-size: var(--text-body);
  outline: none;
}
.search-results {
  max-height: 380px;
  overflow-y: auto;
  list-style: none;
  margin: 0;
  padding: 6px;
}
.search-results a {
  display: block;
  padding: 10px 12px;
  border-radius: 6px;
  color: var(--ink);
}
.search-results a:hover, .search-results a.selected {
  background: var(--accent-soft);
  text-decoration: none;
}
.sr-title { display: block; font-size: var(--text-body); font-weight: 600; color: var(--ink); }
.sr-group { font-size: var(--text-sm); color: var(--accent); font-weight: 500; margin-left: 8px; }
.sr-snippet { display: block; font-size: var(--text-sm); color: var(--muted); margin-top: 2px; }
.search-empty { padding: 18px; text-align: center; font-size: var(--text-sm); color: var(--muted); }

/* Mobile drawer overlay */
.drawer-scrim {
  position: fixed;
  inset: var(--header-h) 0 0 0;
  background: rgba(15, 23, 42, 0.45);
  z-index: 30;
}
.drawer-scrim[hidden] { display: none; }

@media (max-width: 1200px) {
  .shell { grid-template-columns: var(--sidebar-w) minmax(0, 1fr); }
  .toc { display: none; }
}

@media (max-width: 920px) {
  :root { --header-h: 60px; }
  .brand-logo { width: 27px; height: 27px; }
  .topbar { padding: 0 12px; gap: 8px; }
  .topbar-left { gap: 8px; }
  .topbar-right { gap: 8px; }
  .brand { font-size: 0.96875rem; gap: 6px; }
  .theme-switch button { padding: 3px 7px; font-size: 0.8125rem; }
  .menu-btn { display: inline-flex; }
  .shell { grid-template-columns: minmax(0, 1fr); }
  .sidebar {
    position: fixed;
    top: var(--header-h);
    left: 0;
    width: min(290px, 85vw);
    z-index: 35;
    transform: translateX(-100%);
    transition: transform 200ms cubic-bezier(0.22, 1, 0.36, 1);
    visibility: hidden;
  }
  .sidebar.open { visibility: visible; transform: translateX(0); box-shadow: 0 12px 32px rgba(0, 0, 0, 0.25); }
  .content { padding: 24px 18px 56px; }
  .search-trigger { min-width: auto; padding: 0 9px; }
  .search-trigger .search-label, .search-trigger kbd { display: none; }
  .header-link { display: none; }
  .arch-tabs { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .roadmap-track { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .arch-tab { border-bottom: 1px solid var(--border); }
  .arch-tab[aria-selected="true"] { border-bottom-color: var(--accent); }
  .guide-grid { grid-template-columns: minmax(0, 1fr); }
  .guide-item:nth-child(2n) { padding-left: 0; border-left: 0; }
  .pager { grid-template-columns: minmax(0, 1fr); }
  .pager .pager-next { grid-column: 1; text-align: left; }
}

@media (max-width: 540px) {
  .cover { display: block; }
  .cover-print, .docs-home { display: none; }
  .doc-article .cover h1 { font-size: clamp(2.6rem, 12.8vw, 4rem); }
  .home-actions { gap: 8px; }
  .home-actions a { padding-inline: 11px; }
  .topbar-left, .topbar-right { gap: 5px; }
}
@media (max-width: 380px) {
  .brand span { display: none; }
  .docs-home { display: inline; border: 0; padding: 0; }
}
@media (prefers-reduced-motion: reduce) {
  html { scroll-behavior: auto; }
  *, *::before, *::after { transition: none !important; }
}
"""

JS = r"""
(function () {
  const root = document.documentElement;
  const themeBtns = document.querySelectorAll('[data-theme-choice]');

  function applyTheme(t) {
    root.setAttribute('data-theme', t);
    themeBtns.forEach(function (b) {
      b.setAttribute('aria-pressed', b.getAttribute('data-theme-choice') === t ? 'true' : 'false');
    });
  }

  const saved = localStorage.getItem('antelope-docs-theme');
  const initial = saved || (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
  applyTheme(initial);

  themeBtns.forEach(function (btn) {
    btn.addEventListener('click', function () {
      const choice = btn.getAttribute('data-theme-choice');
      localStorage.setItem('antelope-docs-theme', choice);
      applyTheme(choice);
    });
  });

  // Mobile sidebar drawer
  const menuBtn = document.getElementById('menu-toggle');
  const sidebar = document.getElementById('sidebar');
  const scrim = document.getElementById('drawer-scrim');
  function setDrawer(open) {
    if (!sidebar || !scrim || !menuBtn) return;
    sidebar.classList.toggle('open', open);
    scrim.hidden = !open;
    menuBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
  }
  if (menuBtn) {
    menuBtn.addEventListener('click', function () { setDrawer(!sidebar.classList.contains('open')); });
  }
  if (scrim) {
    scrim.addEventListener('click', function () { setDrawer(false); });
  }

  // Copy buttons on code blocks
  document.querySelectorAll('.code-block').forEach(function (block) {
    const btn = block.querySelector('.copy-btn');
    const code = block.querySelector('pre code');
    if (!btn || !code) return;
    btn.addEventListener('click', function () {
      const text = code.textContent || '';
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () {
          btn.textContent = 'Copied';
          setTimeout(function () { btn.textContent = 'Copy'; }, 1400);
        });
      }
    });
  });

  // Interactive 5-layer Architecture Explorer tabs (home page)
  const archTabs = document.querySelectorAll('.arch-tab');
  const archPanels = document.querySelectorAll('.arch-panel');
  archTabs.forEach(function (tab) {
    tab.addEventListener('click', function () {
      const target = tab.getAttribute('aria-controls');
      archTabs.forEach(function (t) { t.setAttribute('aria-selected', t === tab ? 'true' : 'false'); });
      archPanels.forEach(function (p) { p.hidden = p.id !== target; });
    });
  });

  // Scrollspy for right TOC
  const tocLinks = Array.from(document.querySelectorAll('.toc a'));
  if (tocLinks.length > 0 && 'IntersectionObserver' in window) {
    const targets = tocLinks
      .map(function (a) { return document.getElementById(a.getAttribute('href').slice(1)); })
      .filter(Boolean);
    const observer = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (entry.isIntersecting) {
          const id = entry.target.id;
          tocLinks.forEach(function (a) {
            a.classList.toggle('active', a.getAttribute('href') === '#' + id);
          });
        }
      });
    }, { rootMargin: '-70px 0px -70% 0px' });
    targets.forEach(function (el) { observer.observe(el); });
  }

  // Instant full-text search modal (Ctrl+K or '/')
  const backdrop = document.getElementById('search-backdrop');
  const input = document.getElementById('search-input');
  const resultsEl = document.getElementById('search-results');
  const openBtn = document.getElementById('search-open');
  const rootPrefix = root.getAttribute('data-root') || '';
  let indexData = null;
  let selectedIdx = 0;

  function loadIndex() {
    if (indexData) return Promise.resolve(indexData);
    return fetch(rootPrefix + 'search-index.json')
      .then(function (r) { return r.json(); })
      .then(function (d) { indexData = d; return d; })
      .catch(function () { return []; });
  }

  function renderResults(query) {
    if (!resultsEl) return;
    const q = (query || '').trim().toLowerCase();
    const items = indexData || [];
    const matches = [];
    if (!q) {
      items.slice(0, 8).forEach(function (doc) {
        matches.push({ doc: doc, score: 1, snippet: doc.summary || doc.text.slice(0, 120) });
      });
    } else {
      const terms = q.split(/\s+/).filter(Boolean);
      items.forEach(function (doc) {
        const hayTitle = (doc.title + ' ' + doc.headings.join(' ')).toLowerCase();
        const hayText = doc.text.toLowerCase();
        let score = 0;
        for (let i = 0; i < terms.length; i++) {
          const t = terms[i];
          if (doc.title.toLowerCase().indexOf(t) !== -1) score += 10;
          else if (hayTitle.indexOf(t) !== -1) score += 6;
          else if (hayText.indexOf(t) !== -1) score += 2;
          else return;
        }
        const pos = hayText.indexOf(terms[0]);
        let snippet = doc.summary || doc.text.slice(0, 130);
        if (pos !== -1) {
          const start = Math.max(0, pos - 40);
          snippet = (start > 0 ? '...' : '') + doc.text.slice(start, start + 140) + '...';
        }
        matches.push({ doc: doc, score: score, snippet: snippet });
      });
      matches.sort(function (a, b) { return b.score - a.score; });
    }

    selectedIdx = 0;
    resultsEl.innerHTML = '';
    if (matches.length === 0) {
      resultsEl.innerHTML = '<li class="search-empty">No matching pages found.</li>';
      return;
    }
    matches.slice(0, 10).forEach(function (m, idx) {
      const li = document.createElement('li');
      const a = document.createElement('a');
      a.href = rootPrefix + m.doc.url;
      if (idx === 0) a.className = 'selected';
      const t = document.createElement('span');
      t.className = 'sr-title';
      t.textContent = m.doc.title;
      const g = document.createElement('span');
      g.className = 'sr-group';
      g.textContent = m.doc.group;
      t.appendChild(g);
      const s = document.createElement('span');
      s.className = 'sr-snippet';
      s.textContent = m.snippet;
      a.appendChild(t);
      a.appendChild(s);
      li.appendChild(a);
      resultsEl.appendChild(li);
    });
  }

  function openSearch() {
    if (!backdrop || !input) return;
    backdrop.hidden = false;
    input.value = '';
    input.focus();
    loadIndex().then(function () { renderResults(''); });
  }
  function closeSearch() {
    if (!backdrop) return;
    backdrop.hidden = true;
  }

  if (openBtn) openBtn.addEventListener('click', openSearch);
  if (backdrop) {
    backdrop.addEventListener('click', function (e) {
      if (e.target === backdrop) closeSearch();
    });
  }
  if (input) {
    input.addEventListener('input', function () { renderResults(input.value); });
    input.addEventListener('keydown', function (e) {
      const links = Array.from(resultsEl.querySelectorAll('a'));
      if (e.key === 'Escape') { closeSearch(); return; }
      if (!links.length) return;
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        selectedIdx = (selectedIdx + 1) % links.length;
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        selectedIdx = (selectedIdx - 1 + links.length) % links.length;
      } else if (e.key === 'Enter') {
        e.preventDefault();
        links[selectedIdx].click();
        return;
      }
      links.forEach(function (l, i) { l.classList.toggle('selected', i === selectedIdx); });
    });
  }

  document.addEventListener('keydown', function (e) {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      if (backdrop && backdrop.hidden) openSearch(); else closeSearch();
    } else if (e.key === '/' && !e.ctrlKey && !e.metaKey && document.activeElement.tagName !== 'INPUT') {
      e.preventDefault();
      openSearch();
    } else if (e.key === 'Escape' && backdrop && !backdrop.hidden) {
      closeSearch();
    }
  });
})();
"""


def build_sidebar_html(pages: list[DocSpec], current_out: str, root_prefix: str) -> str:
    core_groups = ["Start", "Operations", "Internals", "Project", "Reference"]
    parts: list[str] = []

    home_cls = ' class="active"' if current_out == "docs.html" else ""
    parts.append(
        f'<div class="nav-group"><ul class="nav-list">'
        f'<li><a href="{root_prefix}docs.html"{home_cls}>Overview</a></li>'
        f'</ul></div>'
    )

    for grp in core_groups:
        grp_pages = [p for p in pages if p.group == grp]
        if not grp_pages:
            continue
        lis = []
        for p in grp_pages:
            cls = ' class="active"' if p.out == current_out else ""
            lis.append(f'<li><a href="{root_prefix}{p.out}"{cls}>{html.escape(p.title)}</a></li>')
        parts.append(
            f'<div class="nav-group"><div class="nav-group-title">{html.escape(grp)}</div>'
            f'<ul class="nav-list">{"".join(lis)}</ul></div>'
        )

    research_pages = [p for p in pages if p.group == "Research Reports"]
    if research_pages:
        is_open = " open" if current_out.startswith("research/") else ""
        lis = []
        for p in research_pages:
            cls = ' class="active"' if p.out == current_out else ""
            lis.append(f'<li><a href="{root_prefix}{p.out}"{cls}>{html.escape(p.title)}</a></li>')
        parts.append(
            f'<details class="sidebar-details nav-group"{is_open}>'
            f'<summary>Research Reports ({len(research_pages)})</summary>'
            f'<ul class="nav-list">{"".join(lis)}</ul></details>'
        )

    return "\n".join(parts)


def build_toc_html(headings: list[Heading]) -> str:
    if not headings:
        return ""
    lis = []
    for h in headings:
        cls = ' class="toc-h3"' if h.level == 3 else ""
        lis.append(f'<li><a href="#{h.slug}"{cls}>{html.escape(h.text)}</a></li>')
    return f'<div class="toc-title">On this page</div><ul>{"".join(lis)}</ul>'


def inject_roadmap_progress_track(body_html: str, headings: list[Heading]) -> str:
    """Insert a 6-phase interactive progress grid derived directly from roadmap.md task items."""
    phase_headings = [h for h in headings if h.level == 2 and re.match(r"^Phase \d+\b", h.text)]
    if not phase_headings:
        return body_html

    short_labels = {
        "Phase 0": "Oracle & Spikes",
        "Phase 1": "Light Client",
        "Phase 2": "Validating Node & VM",
        "Phase 3": "Compiled Tiers & DST",
        "Phase 4": "Full Node & Monitor",
        "Phase 5": "Production & Rollout",
    }

    tiles: list[str] = []
    for idx, ph in enumerate(phase_headings):
        start_marker = f'<h2 id="{ph.slug}">'
        start_pos = body_html.find(start_marker)
        if start_pos == -1:
            continue
        if idx + 1 < len(phase_headings):
            end_pos = body_html.find(f'<h2 id="{phase_headings[idx + 1].slug}">', start_pos + 1)
        else:
            end_pos = body_html.find("<hr>", start_pos + 1)
        section = body_html[start_pos : (end_pos if end_pos != -1 else len(body_html))]
        done = section.count('class="task-item is-done"')
        open_cnt = section.count('class="task-item is-open"')
        total = done + open_cnt
        pct = int(round((done / total) * 100)) if total else 0

        parts = re.split(r"\s*[·:]\s*", ph.text, maxsplit=1)
        num_label = parts[0]
        focus_label = short_labels.get(num_label, parts[1] if len(parts) > 1 else "")
        tiles.append(
            f'<a class="phase-tile" href="#{ph.slug}">'
            f'<div class="phase-top"><span class="phase-num">{html.escape(num_label)}</span>'
            f'<span class="phase-frac">{done}/{total}</span></div>'
            f'<span class="phase-name">{html.escape(focus_label)}</span>'
            f'<div class="phase-bar" aria-hidden="true"><div class="phase-bar-fill" style="width:{pct}%"></div></div>'
            f'</a>'
        )

    if not tiles:
        return body_html

    # Prevent first column ("Phase 0" .. "Phase 5") wrapping in the Phase Summary table
    body_html = body_html.replace("<table>", '<table class="roadmap-summary-table">', 1)
    track_html = f'<div class="roadmap-track" aria-label="Phase progress summary">{"".join(tiles)}</div>'
    first_h2 = body_html.find("<h2 ")
    if first_h2 == -1:
        return body_html + track_html
    return body_html[:first_h2] + track_html + body_html[first_h2:]


def build_home_body(pages: list[DocSpec]) -> tuple[str, list[Heading]]:
    headings = [
        Heading(2, "Interactive Five-Layer Architecture", "architecture-layers"),
        Heading(2, "Quickstart", "quickstart"),
        Heading(2, "Documentation Guides", "guides"),
        Heading(2, "Verified Engineering Milestones", "milestones"),
    ]

    layers = [
        (
            "layer-5",
            "L5 · Node",
            "crates/node/antelope-node",
            "CLI (run, light-client, replay, shadow, keygen), strict TOML config, instant MDBX/ForkDB restart, full-duplex binary Antelope P2P client and server, bounded mempool, multi-branch SavannaForkTree, active BLS12-381 FinalizerVoterPool, off-thread rs_abieos HTTP/1.1 API, pure-Rust RFC 6455 SHiP v1 WebSocket server, and embedded Monitor WebUI.",
            "Zero unsafe code. Runs consensus on a single isolated writer thread while serving concurrent reads and streams off-thread.",
        ),
        (
            "layer-4",
            "L4 · Core",
            "crates/core/antelope-finality, crates/core/antelope-chain",
            "Savanna O(N) FinalityCore, crash-safe SB-04 FileSafetyStore (safety.dat), dual-policy BLS12-381 QC aggregation and verification, SavannaChainController, AuthorityChecker, native system actions, and all 23 Spring protocol features.",
            "Verified across 10,000 deterministic 21-finalizer DST fault-injection campaigns with 0 conflicting finalizations.",
        ),
        (
            "layer-3",
            "L3 · Execution",
            "antelope-wasm-frontend, antelope-wasm-engine, antelope-wasm-wasmi, antelope-wasm-wasmtime, antelope-host",
            "Clean-room (0,0) WebAssembly 1.0 MVP validator and collision-free SoftFloat/call_depth rewriter, pluggable wasmi 2.0.5, Wasmtime 51.0 Winch baseline, out-of-process Cranelift optimizing compiler, lockstep mode, and all 197 pure-Rust env.* host intrinsics.",
            "Zero eos-vm linkage. Verified 36/36 live against Spring v1.2.2 and 174/174 against out-of-process eos-vm over ANCR v1.",
        ),
        (
            "layer-2",
            "L2 · Storage",
            "crates/storage/antelope-state, crates/storage/antelope-snapshot",
            "25 chainbase tables with flat reusable 3-level nested RAII undo journal, bounded-RAM WAL reversible overlay, MemBackend, redb 5.0, tuned libmdbx 0.9 with 32-shard pooled RO transactions, and streaming 25-section Spring v8 snapshot read/write/diff.",
            "Byte-identical 1.36 GiB / 17.99M-row mainnet snapshot round-trips at 16.8 MiB peak RSS (0 diffs).",
        ),
        (
            "layer-1",
            "L1 · Foundations",
            "antelope-primitives, antelope-crypto, antelope-softfloat",
            "Name, Checksum256, spec-parameterized BlockSlot, ChainSpec, Spring fc::raw binary codecs, ECDSA K1/R1/WebAuthn/Ed25519 plus BLS12-381 (_NUL_), and #![no_std] zero-dependency SoftFloat 3e (8086-SSE, 92 ops, native and wasm32).",
            "SoftFloat verified against BSD-3 berkeley-softfloat-3 and 45 Berkeley TestFloat suites: 1,534,565 checks, 0 divergences.",
        ),
        (
            "harnesses",
            "Harnesses",
            "antelope-conformance, antelope-vm-suite, tools/softfloat-c-oracle",
            "Out-of-process ANCR v1 conformance protocol, pure-Rust wasm-encoder differential VM suite (vmtest_primary importing 161 intrinsics plus vmtest_peer), and standalone Linux CI C SoftFloat differential runner.",
            "33/33 local triple-tier lockstep (Wasmi == Winch == Cranelift) and 36/36 live Spring differential checks.",
        ),
    ]

    tab_btns = []
    tab_panels = []
    for idx, (lid, label, crates, desc, meta) in enumerate(layers):
        sel = "true" if idx == 0 else "false"
        hid = "" if idx == 0 else " hidden"
        tab_btns.append(
            f'<button type="button" class="arch-tab" role="tab" aria-selected="{sel}" '
            f'aria-controls="panel-{lid}" id="tab-{lid}">{html.escape(label)}</button>'
        )
        tab_panels.append(
            f'<div class="arch-panel" role="tabpanel" id="panel-{lid}" aria-labelledby="tab-{lid}"{hid}>'
            f'<div class="arch-crates">{html.escape(crates)}</div>'
            f'<p>{html.escape(desc)}</p>'
            f'<p class="arch-meta">{html.escape(meta)} '
            f'<a href="architecture.html">Read full architecture guide &rarr;</a></p>'
            f'</div>'
        )

    quickstart_code = highlight_code(
        "cargo build --locked --release -p antelope-node\n"
        "# First configure alcor-testnet.local.toml as described in Getting Started\n"
        "./target/release/antelope-node run --config alcor-testnet.local.toml\n"
        "# Open http://127.0.0.1:9090/ for live Monitor WebUI, latency histograms & VM profiler",
        "bash",
    )

    guide_cards = []
    for p in pages:
        if (p.group in ("Start", "Operations", "Internals", "Project") or p.out == "specs.html") and p.summary:
            guide_cards.append(
                f'<a class="guide-item" href="{p.out}">'
                f'<span class="guide-title">{html.escape(p.title)}</span>'
                f'<span class="guide-desc">{html.escape(p.summary)}</span>'
                f'</a>'
            )

    body = f"""
<div class="cover">
  <div>
    <h1 id="top">Node <i>manual</i><span>.</span></h1>
    <p>Build an Antelope node in Rust, connect to a network, and verify finality. Start with a local node or try the light client in your browser.</p>
  </div>
  <div class="cover-print" aria-hidden="true"><img src="assets/springbok.webp" alt="" width="1536" height="1024"></div>
</div>
<div class="home-actions">
  <a class="primary-btn" href="getting-started.html">Run a node &rarr;</a>
  <a class="secondary-btn" href="light-client-demo/index.html">Open the verifier lab &rarr;</a>
</div>

<h2 id="architecture-layers">Interactive Five-Layer Architecture<a class="anchor" href="#architecture-layers" aria-label="Link to section">#</a></h2>
<p>Workspace dependencies flow strictly top-to-bottom from Node Shell to Foundations with workspace-wide <code>unsafe_code = &quot;deny&quot;</code> and three audited Phase 3 boundaries.</p>
<div class="arch-explorer">
  <div class="arch-tabs" role="tablist" aria-label="Architecture layers">
    {"".join(tab_btns)}
  </div>
  {"".join(tab_panels)}
</div>

<h2 id="quickstart">Quickstart<a class="anchor" href="#quickstart" aria-label="Link to section">#</a></h2>
<p>Build the release binary, follow <a href="getting-started.html">Getting Started</a> to configure a network, and launch with the embedded operator dashboard:</p>
<div class="code-block" data-lang="bash">
  <div class="code-head"><span class="code-lang">bash</span><button type="button" class="copy-btn" aria-label="Copy code">Copy</button></div>
  <pre><code>{quickstart_code}</code></pre>
</div>

<h2 id="guides">Documentation Guides<a class="anchor" href="#guides" aria-label="Link to section">#</a></h2>
<div class="guide-grid">
  {"".join(guide_cards)}
</div>

<h2 id="milestones">Verified Engineering Milestones<a class="anchor" href="#milestones" aria-label="Link to section">#</a></h2>
<div class="table-wrap">
  <table class="milestones-table">
    <thead>
      <tr><th>Verification Gate</th><th>Measured Result</th><th>Reference</th></tr>
    </thead>
    <tbody>
      <tr><td>Live Alcor Testnet (200 ms Savanna)</td><td>30/30 consecutive block production rounds, 0 fork switches, 0.6 to 2.1 ms build latency</td><td><a href="block-production.html">Block Production</a></td></tr>
      <tr><td>Live VM Differential Parity</td><td>36/36 live checks matching Spring v1.2.2 (action_mroot, tables, single-byte RAM, traps)</td><td><a href="vm-and-conformance.html">VM &amp; Conformance</a></td></tr>
      <tr><td>SoftFloat 3e C Oracle</td><td>92/92 ops and 45 Berkeley TestFloat suites (1,534,565 checks, 0 divergences)</td><td><a href="research/phase0-softfloat-oracle.html">SoftFloat Report</a></td></tr>
      <tr><td>Savanna Finality DST</td><td>10,000/10,000 deterministic 21-finalizer fault runs with 0 conflicting finalizations</td><td><a href="roadmap.html">Roadmap</a></td></tr>
      <tr><td>Snapshot Round-Trip</td><td>1.36 GiB / 17.99M-row mainnet v8 snapshot byte-identical at 16.8 MiB peak RSS</td><td><a href="research/phase1-snapshot-roundtrip.html">Snapshot Report</a></td></tr>
      <tr><td>Workspace CI Suite</td><td>476 passing tests (Windows) / 475 (Linux) across 56 suites, 7/7 CI gates green</td><td><a href="getting-started.html">Getting Started</a></td></tr>
    </tbody>
  </table>
</div>
"""
    return body, headings


def render_shell(
    *,
    title: str,
    description: str,
    current_out: str,
    body_html: str,
    headings: list[Heading],
    pages: list[DocSpec],
    prev_page: DocSpec | None,
    next_page: DocSpec | None,
    source_rel: str | None,
) -> str:
    depth = current_out.count("/")
    root_prefix = "../" * depth
    sidebar_html = build_sidebar_html(pages, current_out, root_prefix)
    toc_html = build_toc_html(headings)

    pager_html = ""
    if prev_page or next_page:
        prev_link = (
            f'<a class="pager-prev" href="{root_prefix}{prev_page.out}">'
            f'<span class="pager-dir">&larr; Previous</span>'
            f'<span class="pager-title">{html.escape(prev_page.title)}</span></a>'
            if prev_page else ""
        )
        next_link = (
            f'<a class="pager-next" href="{root_prefix}{next_page.out}">'
            f'<span class="pager-dir">Next &rarr;</span>'
            f'<span class="pager-title">{html.escape(next_page.title)}</span></a>'
            if next_page else ""
        )
        pager_html = f'<nav class="pager" aria-label="Pagination">{prev_link}{next_link}</nav>'

    edit_link = (
        f'<a href="{REPO_BLOB_BASE}/{source_rel}" target="_blank" rel="noopener">View source on GitHub</a>'
        if source_rel else
        f'<a href="{REPO_URL}" target="_blank" rel="noopener">GitHub Repository</a>'
    )

    group = next((p.group for p in pages if p.out == current_out), "Overview")
    page_title = "antelope-rust Documentation" if current_out == "docs.html" else f"{title} | antelope-rust Docs"

    mermaid_script = ""
    if 'class="mermaid"' in body_html:
        mermaid_script = """  <script type="module">
    import mermaid from 'https://cdn.jsdelivr.net/npm/mermaid@11/dist/mermaid.esm.min.mjs';

    async function renderMermaidDiagrams() {
      const dark = document.documentElement.getAttribute('data-theme') === 'dark';
      mermaid.initialize({
        startOnLoad: false,
        securityLevel: 'strict',
        theme: 'base',
        themeVariables: dark ? {
          darkMode: true,
          background: '#191a16',
          primaryColor: '#312b22',
          primaryTextColor: '#e6edf3',
          primaryBorderColor: '#ff8255',
          lineColor: '#7d92ad',
          secondaryColor: '#16202a',
          tertiaryColor: '#1f2937',
          clusterBkg: '#0f141b',
          clusterBorder: '#2d3a4b',
          edgeLabelBackground: '#11161d',
          fontFamily: 'DM, -apple-system, BlinkMacSystemFont, sans-serif',
          fontSize: '13px'
        } : {
          darkMode: false,
          background: '#f7f4eb',
          primaryColor: '#f5e7d8',
          primaryTextColor: '#111827',
          primaryBorderColor: '#ab310c',
          lineColor: '#475569',
          secondaryColor: '#eff6ff',
          tertiaryColor: '#f7f4eb',
          clusterBkg: '#f7f4eb',
          clusterBorder: '#cbd5e1',
          edgeLabelBackground: '#ffffff',
          fontFamily: 'DM, -apple-system, BlinkMacSystemFont, sans-serif',
          fontSize: '13px'
        }
      });
      const nodes = document.querySelectorAll('pre.mermaid');
      for (let i = 0; i < nodes.length; i++) {
        const el = nodes[i];
        const src = el.getAttribute('data-mermaid-src');
        if (!src) continue;
        try {
          const { svg } = await mermaid.render('mermaid-svg-' + i + '-' + (dark ? 'd' : 'l') + '-' + Date.now(), src);
          el.innerHTML = svg;
          el.removeAttribute('data-processed');
        } catch (err) {
          console.error('Mermaid render failed:', err);
        }
      }
    }

    renderMermaidDiagrams();
    new MutationObserver(() => renderMermaidDiagrams()).observe(document.documentElement, {
      attributes: true,
      attributeFilter: ['data-theme']
    });
  </script>
"""

    return f"""<!DOCTYPE html>
<html lang="en" data-theme="light" data-root="{root_prefix}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{html.escape(page_title)}</title>
  <meta name="description" content="{html.escape(description)}">
  <link rel="icon" type="image/svg+xml" href="{root_prefix}assets/mark.svg">
  <link rel="stylesheet" href="{root_prefix}assets/fonts.css">
  <link rel="stylesheet" href="{root_prefix}assets/style.css">
  <script>
    (function(){{
      var s = localStorage.getItem('antelope-docs-theme');
      var t = s || (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
      document.documentElement.setAttribute('data-theme', t);
    }})();
  </script>
</head>
<body>
  <a class="skip" href="#main">Skip to content</a>
  <header class="topbar">
    <div class="topbar-left">
      <button type="button" class="menu-btn" id="menu-toggle" aria-label="Toggle navigation" aria-expanded="false">
        <svg viewBox="0 0 20 20" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M3 5h14M3 10h14M3 15h14"/></svg>
      </button>
      <a class="brand" href="{root_prefix}index.html">
        <img class="brand-logo" src="{root_prefix}assets/mark.svg" width="28" height="28" alt="" aria-hidden="true">
        <span>antelope-rust</span>
      </a>
      <a class="docs-home" href="{root_prefix}docs.html">Docs</a>
    </div>
    <div class="topbar-right">
      <button type="button" class="search-trigger" id="search-open" aria-label="Search documentation">
        <span style="display:inline-flex;align-items:center;gap:7px;">
          <svg viewBox="0 0 20 20" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="9" cy="9" r="6"/><path d="m14 14 4 4"/></svg>
          <span class="search-label">Search docs...</span>
        </span>
        <kbd>Ctrl K</kbd>
      </button>
      <a class="header-link" href="{REPO_URL}" target="_blank" rel="noopener">GitHub</a>
      <div class="theme-switch" role="group" aria-label="Color theme">
        <button type="button" data-theme-choice="light" aria-pressed="true">Light</button>
        <button type="button" data-theme-choice="dark" aria-pressed="false">Dark</button>
      </div>
    </div>
  </header>

  <div class="drawer-scrim" id="drawer-scrim" hidden></div>

  <div class="shell">
    <nav class="sidebar" id="sidebar" aria-label="Documentation navigation">
      {sidebar_html}
    </nav>

    <main class="content" id="main">
      <article class="doc-article">
        <div class="folio"><a href="{root_prefix}docs.html">Documentation</a> / {html.escape(group)}</div>
        {body_html}
        {pager_html}
        <footer class="doc-footer">
          <span>MIT Licensed · EOS Rio · Independent Antelope (Spring / Savanna) Node in Rust</span>
          <span>{edit_link}</span>
        </footer>
      </article>
    </main>

    <aside class="toc" aria-label="Table of contents">
      {toc_html}
    </aside>
  </div>

  <div class="search-backdrop" id="search-backdrop" hidden>
    <div class="search-dialog" role="dialog" aria-modal="true" aria-label="Search documentation">
      <div class="search-input-wrap">
        <svg viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="9" cy="9" r="6"/><path d="m14 14 4 4"/></svg>
        <input type="search" class="search-input" id="search-input" placeholder="Search guides, config keys, API routes, reports..." autocomplete="off">
      </div>
      <ul class="search-results" id="search-results"></ul>
    </div>
  </div>

  <script src="{root_prefix}assets/app.js"></script>
{mermaid_script}</body>
</html>
"""


def inject_architecture_diagrams(body_html: str) -> str:
    """Replace bespoke architecture placeholders on architecture.html with crisp, zero-dep diagrams."""
    arrow_svg = (
        '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" '
        'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        '<path d="M5 12h14"/><path d="m13 6 6 6-6 6"/></svg>'
    )
    down_svg = (
        '<svg viewBox="0 0 20 20" width="14" height="14" fill="none" stroke="currentColor" '
        'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        '<path d="M10 4v12"/><path d="m5 11 5 5 5-5"/></svg>'
    )

    layers_html = f"""
<div class="arch-blueprint" role="region" aria-label="Five-Layer Workspace Architecture">
  <div class="arch-bp-head">
    <span class="arch-bp-title">Five-Layer Crate Dependency Stack</span>
    <div class="arch-bp-legend">
      <span><i class="arch-dot arch-dot-safe"></i>0 unsafe</span>
      <span><i class="arch-dot arch-dot-audited"></i>Audited Phase 3 boundary (3 total)</span>
    </div>
  </div>
  <div class="arch-bp-body">
    <div class="arch-stack">
      <div class="arch-tier" style="--tier-color:#ea580c">
        <div class="arch-tier-meta">
          <span class="arch-tier-num">Layer 5</span>
          <span class="arch-tier-name">Node Shell</span>
          <span class="arch-tier-sub">Networking, APIs &amp; CLI</span>
        </div>
        <div class="arch-crates">
          <div class="arch-crate">
            <div class="arch-crate-top"><span class="arch-crate-name">antelope-node</span><span class="arch-pill arch-pill-safe">0 unsafe</span></div>
            <div class="arch-crate-desc">P2P client/server, BlockLog &amp; fork_db, HTTP/1.1 API (28 routes), SHiP v1 WS, Deep API (ADEP v1) + WormWire push, Monitor WebUI, graceful <code>drain</code>.</div>
          </div>
        </div>
      </div>
      <div class="arch-flow-sep">{down_svg}<span>strict downward dependencies only</span>{down_svg}</div>

      <div class="arch-tier" style="--tier-color:#d97706">
        <div class="arch-tier-meta">
          <span class="arch-tier-num">Layer 4</span>
          <span class="arch-tier-name">Chain Core</span>
          <span class="arch-tier-sub">Consensus &amp; Finality</span>
        </div>
        <div class="arch-crates">
          <div class="arch-crate">
            <div class="arch-crate-top"><span class="arch-crate-name">antelope-chain</span><span class="arch-pill arch-pill-safe">0 unsafe</span></div>
            <div class="arch-crate-desc">SavannaChainController, parallel PreRecoveryPool (ECDSA, tx_mroot, BLS QC), AuthorityChecker, native actions, 23 Spring features.</div>
          </div>
          <div class="arch-crate">
            <div class="arch-crate-top"><span class="arch-crate-name">antelope-finality</span><span class="arch-pill arch-pill-safe">0 unsafe</span></div>
            <div class="arch-crate-desc">Savanna FinalityCore, multi-branch ForkTree, dual-policy BLS12-381 QC verification, crash-safe <code>safety.dat</code> (SB-04).</div>
          </div>
        </div>
      </div>
      <div class="arch-flow-sep">{down_svg}<span>executes contracts &amp; applies deterministic state</span>{down_svg}</div>

      <div class="arch-tier" style="--tier-color:#0284c7">
        <div class="arch-tier-meta">
          <span class="arch-tier-num">Layer 3</span>
          <span class="arch-tier-name">Execution</span>
          <span class="arch-tier-sub">Multi-Tier WASM VM</span>
        </div>
        <div class="arch-crates">
          <div class="arch-crate">
            <div class="arch-crate-top"><span class="arch-crate-name">antelope-wasm-wasmtime</span><span class="arch-pill arch-pill-audited">2 audited</span></div>
            <div class="arch-crate-desc">Winch baseline, OOP Cranelift (.aclr), Pooling allocator, Lockstep verifier.</div>
          </div>
          <div class="arch-crate">
            <div class="arch-crate-top"><span class="arch-crate-name">antelope-wasm-wasmi</span><span class="arch-pill arch-pill-safe">0 unsafe</span></div>
            <div class="arch-crate-desc">Deterministic reference interpreter &amp; lockstep oracle.</div>
          </div>
          <div class="arch-crate">
            <div class="arch-crate-top"><span class="arch-crate-name">antelope-host</span><span class="arch-pill arch-pill-safe">0 unsafe</span></div>
            <div class="arch-crate-desc">197+2 env.* intrinsics via link-time IntrinsicId (u16).</div>
          </div>
          <div class="arch-crate">
            <div class="arch-crate-top"><span class="arch-crate-name">antelope-wasm-frontend</span><span class="arch-pill arch-pill-safe">0 unsafe</span></div>
            <div class="arch-crate-desc">Clean-room MVP (0,0) validator, SoftFloat &amp; Q7 rewriter.</div>
          </div>
          <div class="arch-crate">
            <div class="arch-crate-top"><span class="arch-crate-name">antelope-wasm-engine</span><span class="arch-pill arch-pill-safe">0 unsafe</span></div>
            <div class="arch-crate-desc">Engine-agnostic traits &amp; IntrinsicId registry.</div>
          </div>
        </div>
      </div>
      <div class="arch-flow-sep">{down_svg}<span>reads &amp; mutates chainbase state</span>{down_svg}</div>

      <div class="arch-tier" style="--tier-color:#16a34a">
        <div class="arch-tier-meta">
          <span class="arch-tier-num">Layer 2</span>
          <span class="arch-tier-name">Storage</span>
          <span class="arch-tier-sub">Undo Overlay &amp; MVCC</span>
        </div>
        <div class="arch-crates">
          <div class="arch-crate">
            <div class="arch-crate-top"><span class="arch-crate-name">antelope-state</span><span class="arch-pill arch-pill-audited">1 audited</span></div>
            <div class="arch-crate-desc">25 chainbase tables, 3-level nested RAII undo journal, WAL reversible overlay, MDBX / redb / Mem backends.</div>
          </div>
          <div class="arch-crate">
            <div class="arch-crate-top"><span class="arch-crate-name">antelope-snapshot</span><span class="arch-pill arch-pill-safe">0 unsafe</span></div>
            <div class="arch-crate-desc">Spring v8 streaming comparator &amp; parent-first topological snapshot exporter.</div>
          </div>
        </div>
      </div>
      <div class="arch-flow-sep">{down_svg}<span>wire codecs, crypto &amp; bit-exact floats</span>{down_svg}</div>

      <div class="arch-tier" style="--tier-color:#7c3aed">
        <div class="arch-tier-meta">
          <span class="arch-tier-num">Layer 1</span>
          <span class="arch-tier-name">Foundations</span>
          <span class="arch-tier-sub">Zero-Inverted Core</span>
        </div>
        <div class="arch-crates">
          <div class="arch-crate">
            <div class="arch-crate-top"><span class="arch-crate-name">antelope-primitives</span><span class="arch-pill arch-pill-safe">0 unsafe</span></div>
            <div class="arch-crate-desc">Name, Checksum256, BlockSlot, ChainSpec, Spring fc::raw codecs.</div>
          </div>
          <div class="arch-crate">
            <div class="arch-crate-top"><span class="arch-crate-name">antelope-crypto</span><span class="arch-pill arch-pill-safe">0 unsafe</span></div>
            <div class="arch-crate-desc">libsecp256k1 K1, R1, WebAuthn, Ed25519, BLS12-381 (_NUL_).</div>
          </div>
          <div class="arch-crate">
            <div class="arch-crate-top"><span class="arch-crate-name">antelope-softfloat</span><span class="arch-pill arch-pill-safe">0 unsafe</span></div>
            <div class="arch-crate-desc">#![no_std] SoftFloat 3e (8086-SSE, 92 ops, native + wasm32).</div>
          </div>
        </div>
      </div>
    </div>

    <div class="arch-rail-grid">
      <div class="arch-rail-box">
        <div class="arch-rail-title">Upstream EOS Rio Libraries (Node Edges)</div>
        <div class="arch-chip-row">
          <span class="arch-chip">rs-abieos</span>
          <span class="arch-chip">hyperion-tools</span>
          <span class="arch-chip">fleet-router</span>
        </div>
      </div>
      <div class="arch-rail-box">
        <div class="arch-rail-title">Verification Harnesses &amp; CI Oracle</div>
        <div class="arch-chip-row">
          <span class="arch-chip">antelope-conformance</span>
          <span class="arch-chip">antelope-vm-suite</span>
          <span class="arch-chip">tools/softfloat-c-oracle</span>
        </div>
      </div>
    </div>
  </div>
</div>
"""

    runtime_html = f"""
<div class="arch-blueprint" role="region" aria-label="Single-Writer Pipelined Runtime Architecture">
  <div class="arch-bp-head">
    <span class="arch-bp-title">Single-Writer Consensus &amp; Pipelined Pre-Recovery Flow</span>
    <div class="arch-bp-legend">
      <span><i class="arch-dot arch-dot-accent"></i>Single-writer hot path</span>
      <span><i class="arch-dot arch-dot-safe"></i>Zero-contention MVCC readers</span>
    </div>
  </div>
  <div class="arch-bp-body">
    <div class="arch-lanes">
      <div class="arch-lane">
        <div class="arch-lane-hdr">
          <span class="arch-lane-title">1 · Async Edge &amp; Pre-Recovery</span>
          <span class="arch-lane-tag">Tokio + Pool</span>
        </div>
        <div class="arch-node">
          <div class="arch-node-title">Inbound &amp; Outbound P2P</div>
          <div class="arch-node-sub">SB-06 frame caps, rate limits, source-excluding GossipHub relay.</div>
        </div>
        <div class="arch-node">
          <div class="arch-node-title">PreRecoveryPool (FIFO Depth 8)</div>
          <div class="arch-node-sub">Off-thread parallel ECDSA key recovery, <code>transaction_mroot</code>, and Savanna BLS12-381 QC pairing while writer applies block N.</div>
        </div>
      </div>

      <div class="arch-connector">{arrow_svg}</div>

      <div class="arch-lane arch-lane-hot">
        <div class="arch-lane-hdr">
          <span class="arch-lane-title">2 · Dedicated Consensus Writer</span>
          <span class="arch-lane-tag">1 OS Thread</span>
        </div>
        <div class="arch-node">
          <div class="arch-node-title">SavannaChainController</div>
          <div class="arch-node-sub">Fail-closed QC &amp; header binding check, authority/resource caches, native system actions.</div>
        </div>
        <div class="arch-node">
          <div class="arch-node-title">Tiered WASM VM + IntrinsicId (u16)</div>
          <div class="arch-node-sub">Instant Winch cold start &rarr; background OOP Cranelift (.aclr), Wasmtime Pooling allocator, bit-exact HW float + SoftFloat 3e fallback.</div>
        </div>
        <div class="arch-node">
          <div class="arch-node-title">Reversible Overlay &amp; FinalizerVoterPool</div>
          <div class="arch-node-sub">In-memory 3-level undo journal + persist-before-vote <code>safety.dat</code> (SB-04) &amp; BlockLog append.</div>
        </div>
      </div>

      <div class="arch-connector">{arrow_svg}</div>

      <div class="arch-lane">
        <div class="arch-lane-hdr">
          <span class="arch-lane-title">3 · Storage &amp; Concurrent Readers</span>
          <span class="arch-lane-tag">Lock-Free MVCC</span>
        </div>
        <div class="arch-node">
          <div class="arch-node-title">MDBX CoW B+tree (34 Slots)</div>
          <div class="arch-node-sub">Per-slot sorted LIB flush (WriteMap Linux / NoWriteMap Windows) + 32-shard pooled RO snapshots.</div>
        </div>
        <div class="arch-mini-grid">
          <div class="arch-mini"><strong>HTTP/1.1 API</strong><span>28 routes · off-thread rs-abieos</span></div>
          <div class="arch-mini"><strong>SHiP v1 WS</strong><span>LIFO deltas &amp; finality history</span></div>
          <div class="arch-mini"><strong>Deep API &amp; WormWire</strong><span>ADEP v1 MVCC scan + push</span></div>
          <div class="arch-mini"><strong>Monitor WebUI</strong><span>SSE stream &amp; Prometheus</span></div>
        </div>
      </div>
    </div>
  </div>
</div>
"""

    state_html = f"""
<div class="arch-blueprint" role="region" aria-label="Three-Level Nested Undo Journal and MDBX MVCC Lifecycle">
  <div class="arch-bp-head">
    <span class="arch-bp-title">Three-Level Nested Undo Journal &amp; MDBX MVCC Lifecycle</span>
    <div class="arch-bp-legend">
      <span><i class="arch-dot arch-dot-audited"></i>Reversible fork path</span>
      <span><i class="arch-dot arch-dot-safe"></i>Irreversible LIB path</span>
    </div>
  </div>
  <div class="arch-bp-body">
    <div class="arch-pipeline">
      <div class="arch-step">
        <div class="arch-step-badge">LEVEL 3 · ACTION</div>
        <div class="arch-step-title">Action Savepoint (Gated)</div>
        <div class="arch-step-desc">Inline/receiver scope; skipped when contract cannot trigger negative <code>memory.grow</code> rollback.</div>
      </div>
      <div class="arch-step">
        <div class="arch-step-badge">LEVEL 2 · TRANSACTION</div>
        <div class="arch-step-title">Transaction Session</div>
        <div class="arch-step-desc">Flat reusable undo buffer; failed mempool txs roll back atomically without polluting the block.</div>
      </div>
      <div class="arch-step">
        <div class="arch-step-badge">LEVEL 1 · BLOCK</div>
        <div class="arch-step-title">Reversible Overlay + WAL</div>
        <div class="arch-step-desc">Bounded-RAM live overlay with automatic WAL spillover under <code>max_resident_bytes</code>.</div>
      </div>
    </div>

    <div class="arch-branches">
      <div class="arch-branch arch-branch-fork">
        <div class="arch-branch-label">On Fork Switch (SB-05)</div>
        <div class="arch-node">
          <div class="arch-node-title">Atomic O(&Delta;) Block Pop</div>
          <div class="arch-node-sub">Replays block reverse-ops in memory and drops uncommitted overlay entries; finalized MDBX backend stays untouched.</div>
        </div>
      </div>
      <div class="arch-branch arch-branch-lib">
        <div class="arch-branch-label">On Savanna LIB Advancement</div>
        <div class="arch-mini-grid">
          <div class="arch-mini"><strong>Sorted Per-Slot LIB Flush</strong><span>Deduplicates multi-block writes into one CoW MDBX cursor batch</span></div>
          <div class="arch-mini"><strong>32-Shard RO MVCC &amp; v8 Export</strong><span>Zero-contention HTTP/ADEP scans &amp; parent-first Spring v8 snapshots</span></div>
        </div>
      </div>
    </div>
  </div>
</div>
"""

    return (
        body_html
        .replace("<!-- ARCH_DIAGRAM_LAYERS -->", layers_html)
        .replace("<!-- ARCH_DIAGRAM_RUNTIME -->", runtime_html)
        .replace("<!-- ARCH_DIAGRAM_STATE -->", state_html)
    )


def build_site(repo_root: Path, out_dir: Path, check_links: bool) -> int:
    pages = discover_all_pages(repo_root)
    src_to_out = {p.src: p.out for p in pages}

    if out_dir.exists():
        shutil.rmtree(out_dir)
    (out_dir / "assets").mkdir(parents=True, exist_ok=True)
    (out_dir / "research").mkdir(parents=True, exist_ok=True)

    (out_dir / ".nojekyll").write_text("", encoding="utf-8")
    (out_dir / "assets" / "style.css").write_text(CSS.strip() + "\n", encoding="utf-8")
    (out_dir / "assets" / "app.js").write_text(JS.strip() + "\n", encoding="utf-8")
    docs_assets = repo_root / "docs" / "assets"
    if docs_assets.is_dir():
        for asset in docs_assets.iterdir():
            if asset.is_file():
                shutil.copy2(asset, out_dir / "assets" / asset.name)

    # Copy interactive in-browser WASM light client demo (including compiled wasm/ when built)
    shutil.copyfile(repo_root / "llms.txt", out_dir / "llms.txt")
    static_site_files: set[str] = {"llms.txt"}
    demo_src = repo_root / "tools" / "light-client-demo"
    if demo_src.is_dir():
        demo_dst = out_dir / "light-client-demo"
        ignored_names = {".gitignore", "build-demo-wasm.py", "__pycache__"}
        for root, dirs, files in os.walk(demo_src):
            dirs[:] = [d for d in dirs if d not in ignored_names]
            rel_root = Path(root).relative_to(demo_src)
            for fname in files:
                if fname in ignored_names or fname.endswith(".pyc"):
                    continue
                src_file = Path(root) / fname
                dst_file = demo_dst / rel_root / fname
                dst_file.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src_file, dst_file)
                static_site_files.add(dst_file.relative_to(out_dir).as_posix())

    rendered: list[RenderedPage] = []
    search_index: list[dict[str, object]] = []

    # Keep all guides at their established URLs, including nested research pages.
    site = repo_root / "tools" / "site"
    shutil.copytree(site / "assets", out_dir / "assets", dirs_exist_ok=True)
    landing = (site / "index.html").read_text(encoding="utf-8")
    # A Python-only checkout has the static signature examples. Pages builds
    # the optional verifier explicitly and checks the bundle before upload.
    if (site / "assets" / "pq.js").is_file():
        landing = landing.replace("<!-- pq:bundle -->", '<script defer src="assets/pq.js"></script>')
    (out_dir / "index.html").write_text(landing, encoding="utf-8")

    home_body, home_headings = build_home_body(pages)
    home_html = render_shell(
        title="Overview",
        description="Independent MIT-licensed Antelope (Spring and Savanna) node implementation in Rust.",
        current_out="docs.html",
        body_html=home_body,
        headings=home_headings,
        pages=pages,
        prev_page=None,
        next_page=pages[0] if pages else None,
        source_rel="README.md",
    )
    (out_dir / "docs.html").write_text(home_html, encoding="utf-8")

    # Render every markdown / example page
    for idx, spec in enumerate(pages):
        src_path = repo_root / spec.src
        if not src_path.is_file():
            print(f"ERROR: missing source file {spec.src}", file=sys.stderr)
            return 1
        raw_text = src_path.read_text(encoding="utf-8")

        if spec.raw_code_lang:
            highlighted = highlight_code(raw_text, spec.raw_code_lang)
            body_html = (
                f'<h1 id="top">{html.escape(spec.title)}</h1>'
                f'<p>Source: <code>{html.escape(spec.src)}</code>. Copy to a gitignored '
                f'<code>*.local.toml</code> file and pass via <code>antelope-node run --config &lt;PATH&gt;</code>.</p>'
                f'<div class="code-block" data-lang="{html.escape(spec.raw_code_lang)}">'
                f'<div class="code-head"><span class="code-lang">{html.escape(spec.raw_code_lang)}</span>'
                f'<button type="button" class="copy-btn" aria-label="Copy code">Copy</button></div>'
                f'<pre><code>{highlighted}</code></pre></div>'
            )
            headings: list[Heading] = []
            internal_links: list[str] = []
        else:
            md = MarkdownRenderer(spec, src_to_out)
            body_html = md.render(raw_text)
            if spec.out == "roadmap.html":
                body_html = inject_roadmap_progress_track(body_html, md.headings)
            elif spec.out == "architecture.html":
                body_html = inject_architecture_diagrams(body_html)
            headings = md.headings
            internal_links = md.internal_links

        plain_text = html_to_plain_text(body_html)
        rp = RenderedPage(spec, body_html, headings, plain_text, internal_links)
        rendered.append(rp)

        prev_p = pages[idx - 1] if idx > 0 else None
        next_p = pages[idx + 1] if idx + 1 < len(pages) else None
        page_html = render_shell(
            title=spec.title,
            description=spec.summary or f"{spec.title} documentation for antelope-rust.",
            current_out=spec.out,
            body_html=body_html,
            headings=headings,
            pages=pages,
            prev_page=prev_p,
            next_page=next_p,
            source_rel=spec.src,
        )
        dest = out_dir / spec.out
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(page_html, encoding="utf-8")

        search_index.append({
            "title": spec.title,
            "group": spec.group,
            "url": spec.out,
            "summary": spec.summary,
            "headings": [h.text for h in headings],
            "text": plain_text[:6000],
        })

    (out_dir / "search-index.json").write_text(
        json.dumps(search_index, ensure_ascii=False, separators=(",", ":")),
        encoding="utf-8",
    )

    if check_links:
        missing: list[str] = []
        raw_base = "https://raw.githubusercontent.com/eosrio/antelope-rust/main/"
        for link in re.findall(r"\]\(([^)]+)\)", (out_dir / "llms.txt").read_text(encoding="utf-8")):
            if link.startswith(raw_base) and not (repo_root / link.removeprefix(raw_base)).is_file():
                missing.append(f"llms.txt -> {link}")
        # Cover the hand-authored landing page and navigation as well as Markdown.
        for name, markup in (("index.html", landing), ("docs.html", home_html)):
            ids = set(re.findall(r'\bid="([^"]+)"', markup))
            for href in re.findall(r'\s(?:href|src)="([^"]+)"', markup):
                if href.startswith(("https:", "http:", "data:", "mailto:")):
                    continue
                path, _, fragment = href.partition("#")
                if (path and not (out_dir / path).is_file()) or (not path and fragment and fragment not in ids):
                    missing.append(f"{name} -> {href}")
        valid_outputs = {"index.html", "docs.html"} | {p.out for p in pages} | static_site_files
        for rp in rendered:
            for target in rp.internal_links:
                if target not in valid_outputs or not (out_dir / target).is_file():
                    missing.append(f"{rp.spec.src} -> {target}")
        if missing:
            print("BROKEN INTERNAL DOC LINKS:", file=sys.stderr)
            for m in missing:
                print(f"  {m}", file=sys.stderr)
            return 1

    print(f"Built the landing page and {len(pages) + 1} documentation pages into {out_dir} (search index: {len(search_index)} entries).")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Build antelope-rust static HTML documentation site.")
    parser.add_argument("--out", default="_site", help="Output directory (default: _site)")
    parser.add_argument("--check", action="store_true", help="Verify all internal links resolve")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    out_dir = Path(args.out)
    if not out_dir.is_absolute():
        out_dir = repo_root / out_dir
    return build_site(repo_root, out_dir, check_links=args.check)


if __name__ == "__main__":
    raise SystemExit(main())
