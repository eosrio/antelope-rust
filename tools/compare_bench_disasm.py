#!/usr/bin/env python3
"""Compare normalized disassembly of benchmark hot-path symbols across two binaries.

Disassembles the requested symbol(s) from a base binary and a PR binary using
`llvm-objdump` (preferred) or GNU `objdump`, normalizes link addresses,
PC/RIP-relative displacements, call target addresses (while preserving callee
symbol names and intra-function branch offsets), and trailing alignment padding,
then reports `IDENTICAL` (with alignment offset mod 64B) or `DIFF` (with a
unified diff summary).

Exit codes:
  0  Every requested symbol has IDENTICAL normalized instructions (or --self-test passed)
  1  One or more symbols have normalized instruction DIFFs
  2  Tooling, invocation, or symbol-lookup error
"""

from __future__ import annotations

import argparse
import difflib
import os
import pathlib
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

# Matches `0000000140238910 <symbol_name>:` (LLVM and GNU objdump function headers).
FUNC_HEADER_RE = re.compile(r"^\s*([0-9a-fA-F]+)\s+<(.+)>:\s*$")

# Matches an instruction line with or without raw hex bytes:
#   `  1402389dc:  callq  0x140233710 <HostRuntime::dispatch_id>`
#   `  1402389dc:  e8 2f ad ff ff  callq  0x140233710 <HostRuntime::dispatch_id>`
INSN_LINE_RE = re.compile(r"^\s*([0-9a-fA-F]+):\s*(.*)$")
RAW_HEX_PREFIX_RE = re.compile(r"^(?:[0-9a-fA-F]{2}\s+)+(?=\S)")

# Prefix of an annotated address + `<symbol>` target (matched with balanced `<...>`).
ADDR_ANGLE_PREFIX_RE = re.compile(r"\b(?:0x)?([0-9a-fA-F]+)\s+(?=<)")

# AT&T RIP-relative operand: `0x1234(%rip)` or `-0x42(%rip)`.
ATT_RIP_REL_RE = re.compile(r"(?:-?0x[0-9a-fA-F]+|-?\d+)\(%rip\)")
# Intel RIP-relative operand: `[rip + 0x1234]` or `[rip - 0x42]`.
INTEL_RIP_REL_RE = re.compile(r"\[rip\s*[+-]\s*(?:0x[0-9a-fA-F]+|\d+)\]")
# Trailing `# 0x<hex>` address comment prefix (optional balanced `<...>` handled in code).
TRAILING_HEX_COMMENT_PREFIX_RE = re.compile(r"\s*#\s*(?:0x)?[0-9a-fA-F]+\b")
# Bare branch/jump instruction with a single raw hex address operand.
BRANCH_BARE_HEX_RE = re.compile(
    r"^((?:j[a-z]+|b(?:\.[a-z]+)?|cbn?z|tbn?z|loop[a-z]*)\s+)(?:0x)?([0-9a-fA-F]+)$"
)
# AArch64 `adrp xN, 0x...` or `adr xN, 0x...` page-address target.
AARCH64_ADRP_RE = re.compile(r"^(adrp?\s+[xw]\d+,\s*)(?:0x)?[0-9a-fA-F]+\b")

# Inter-function alignment padding mnemonics stripped from the tail of a symbol.
TRAILING_PADDING_RE = re.compile(
    r"^(?:int3|nop[bwlq]?|data16\s+nop[bwlq]?|cs\s+nop[bwlq]?|xchg[w]?\s+%ax,\s*%ax|udf\b.*)(?:\s+.*)?$"
)


@dataclass(frozen=True)
class ParsedInsn:
    addr: int
    offset: int
    raw_text: str


@dataclass(frozen=True)
class DisasmFunction:
    name: str
    start_addr: int
    insns: Tuple[ParsedInsn, ...]

    @property
    def end_addr(self) -> int:
        if not self.insns:
            return self.start_addr
        return self.insns[-1].addr

    def align_mod(self, line_bytes: int) -> int:
        return self.start_addr % line_bytes


@dataclass
class NormCounts:
    got_refs: int = 0
    anon_refs: int = 0


@dataclass(frozen=True)
class CompareResult:
    query: str
    base_name: str
    pr_name: str
    base_start: int
    pr_start: int
    base_insn_count: int
    pr_insn_count: int
    identical: bool
    diff_lines: Tuple[str, ...]
    line_bytes: int
    base_got_refs: int = 0
    pr_got_refs: int = 0
    base_anon_refs: int = 0
    pr_anon_refs: int = 0

    @property
    def base_mod(self) -> int:
        return self.base_start % self.line_bytes

    @property
    def pr_mod(self) -> int:
        return self.pr_start % self.line_bytes

    @property
    def alignment_shifted(self) -> bool:
        return self.base_mod != self.pr_mod


def _strip_raw_hex_bytes(rest: str) -> str:
    """Strip optional leading hex instruction bytes emitted without `--no-show-raw-insn`."""
    if "\t" in rest:
        parts = rest.split("\t")
        first = parts[0].strip()
        if first and re.fullmatch(r"(?:[0-9a-fA-F]{2}\s*)+", first):
            return "\t".join(parts[1:]).strip()
    m = RAW_HEX_PREFIX_RE.match(rest)
    if m:
        candidate = rest[m.end() :].strip()
        # Avoid stripping a valid mnemonic that starts with two hex letters like `add`/`and`/`adc`.
        prefix_tokens = m.group(0).strip().split()
        if all(len(tok) == 2 for tok in prefix_tokens) and (
            len(prefix_tokens) >= 2 or any(ch.isdigit() for ch in prefix_tokens[0])
        ):
            return candidate
    return rest.strip()


def parse_objdump_functions(text: str) -> List[DisasmFunction]:
    """Parse `llvm-objdump` or GNU `objdump` disassembly text into functions."""
    functions: List[DisasmFunction] = []
    cur_name: Optional[str] = None
    cur_start = 0
    cur_insns: List[ParsedInsn] = []

    def flush() -> None:
        nonlocal cur_name, cur_start, cur_insns
        if cur_name is not None:
            functions.append(
                DisasmFunction(
                    name=cur_name,
                    start_addr=cur_start,
                    insns=tuple(cur_insns),
                )
            )
            cur_name = None
            cur_start = 0
            cur_insns = []

    for line in text.splitlines():
        hdr = FUNC_HEADER_RE.match(line)
        if hdr:
            flush()
            cur_start = int(hdr.group(1), 16)
            cur_name = hdr.group(2).strip()
            continue
        if cur_name is None:
            continue
        m = INSN_LINE_RE.match(line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        raw_insn = _strip_raw_hex_bytes(m.group(2))
        if not raw_insn or raw_insn == "...":
            continue
        cur_insns.append(ParsedInsn(addr=addr, offset=addr - cur_start, raw_text=raw_insn))

    flush()
    return functions


def _strip_rust_hash_suffix(symbol: str) -> str:
    """Strip Rust v0/legacy trailing `::h0123456789abcdef` disambiguator hashes."""
    return re.sub(r"::h[0-9a-fA-F]{16}\b", "", symbol)


def _strip_llvm_local_suffix(symbol: str) -> str:
    """Strip only a trailing LLVM ThinLTO/CGU `.llvm.<digits>` suffix from a symbol label."""
    return re.sub(r"\.llvm\.\d+$", "", symbol)


def _find_balanced_angle_end(text: str, open_idx: int) -> Optional[int]:
    """Return the index of the `>` matching `<` at `open_idx`, supporting nested `<...>`."""
    if open_idx >= len(text) or text[open_idx] != "<":
        return None
    depth = 0
    for idx in range(open_idx, len(text)):
        ch = text[idx]
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth -= 1
            if depth == 0:
                return idx
    return None


def _replace_addr_symbol_annotations(
    text: str,
    func: DisasmFunction,
    func_base: str,
    addr_to_sym: Optional[Dict[int, str]],
    counts: Optional[NormCounts] = None,
) -> str:
    """Replace `0xADDR <sym>` spans using balanced `<...>` matching for nested Rust trait paths."""
    out: List[str] = []
    pos = 0
    while pos < len(text):
        m = ADDR_ANGLE_PREFIX_RE.search(text, pos)
        if not m:
            out.append(text[pos:])
            break
        open_idx = m.end()
        close_idx = _find_balanced_angle_end(text, open_idx)
        if close_idx is None:
            out.append(text[pos : open_idx + 1])
            pos = open_idx + 1
            continue
        out.append(text[pos : m.start()])
        target_addr = int(m.group(1), 16)
        raw_sym = text[open_idx + 1 : close_idx]
        sym = _normalize_target_symbol(
            raw_sym, target_addr, func, func_base, addr_to_sym, counts=counts
        )
        out.append(f"<ADDR> {sym}")
        pos = close_idx + 1
    return "".join(out)


def _replace_trailing_hex_comment(
    text: str,
    func: DisasmFunction,
    func_base: str,
    addr_to_sym: Optional[Dict[int, str]],
    counts: Optional[NormCounts] = None,
) -> str:
    """Strip bare trailing `# 0x<hex>` address comments while keeping normalized `# <sym>` notes."""
    m = TRAILING_HEX_COMMENT_PREFIX_RE.search(text)
    if not m:
        return text
    tail = text[m.end() :]
    tail_stripped = tail.strip()
    if not tail_stripped:
        return text[: m.start()].rstrip()
    if tail_stripped.startswith("<"):
        close_idx = _find_balanced_angle_end(tail_stripped, 0)
        if close_idx is not None and close_idx == len(tail_stripped) - 1:
            raw_sym = tail_stripped[1:close_idx]
            clean = _normalize_target_symbol(
                raw_sym, -1, func, func_base, addr_to_sym, counts=counts
            )
            return f"{text[: m.start()].rstrip()} # {clean}"
    return text


# Linker-generated anonymous rustc `.rodata` symbol (`anon.<32-hex-hash>.<cgu-index>`).
RUSTC_ANON_SYM_RE = re.compile(r"^anon\.[0-9a-fA-F]{32}\.\d+$")


def _normalize_target_symbol(
    raw_sym: str,
    target_addr: int,
    func: DisasmFunction,
    func_base: str,
    addr_to_sym: Optional[Dict[int, str]] = None,
    counts: Optional[NormCounts] = None,
) -> str:
    """Normalize `<sym+0xOFF>` annotations while preserving callee identity & local offsets."""
    # Intra-function branch targets (covers both `<func+0x20>` and COFF `<.text+0xd4b6>`).
    if func.start_addr <= target_addr <= func.end_addr:
        return f"<SELF+0x{target_addr - func.start_addr:x}>"

    # Resolve COFF `<.text+0x...>` external call targets through PDB symbol map when available.
    if addr_to_sym and target_addr in addr_to_sym:
        clean_resolved = _strip_llvm_local_suffix(_strip_rust_hash_suffix(addr_to_sym[target_addr]))
        return f"<{clean_resolved}>"

    m = re.match(r"^(.+?)([+-]0x[0-9a-fA-F]+)$", raw_sym)
    sym_part = m.group(1) if m else raw_sym
    off_part = m.group(2) if m else ""
    sym_clean = _strip_llvm_local_suffix(_strip_rust_hash_suffix(sym_part))
    if sym_part == func.name or sym_clean == func_base:
        return f"<SELF{off_part}>"
    if sym_part.startswith("."):
        return f"<{sym_part}+REL>"
    # GNU objdump ELF GOT/PLT slot offsets (`_DYNAMIC+0x...`) and anonymous rustc `.rodata`
    # pool entries (`anon.<32-hex-hash>.<n>+0x...`) shift whenever unrelated symbols or strings
    # are added to the binary; normalize only those two shapes while keeping named targets exact.
    if off_part and sym_clean == "_DYNAMIC":
        if counts is not None:
            counts.got_refs += 1
        return "<_DYNAMIC+REL>"
    if off_part and RUSTC_ANON_SYM_RE.fullmatch(sym_clean):
        if counts is not None:
            counts.anon_refs += 1
        return "<anon+REL>"
    return f"<{sym_clean}{off_part}>"


def normalize_function_with_counts(
    func: DisasmFunction,
    *,
    keep_nops: bool = False,
    addr_to_sym: Optional[Dict[int, str]] = None,
) -> Tuple[List[str], NormCounts]:
    """Normalize a function's instructions and return `(insns, normalized_ref_counts)`."""
    func_base = _strip_llvm_local_suffix(_strip_rust_hash_suffix(func.name))
    start = func.start_addr
    end = func.end_addr

    normalized_pairs: List[Tuple[str, NormCounts]] = []
    for insn in func.insns:
        insn_counts = NormCounts()
        text = re.sub(r"\s+", " ", insn.raw_text.strip())

        # 1. Normalize `0xADDR <symbol>` call/jump targets (preserving callee name or SELF+offset).
        text = _replace_addr_symbol_annotations(
            text, func, func_base, addr_to_sym, counts=insn_counts
        )

        # 2. Normalize RIP-relative data displacements (AT&T and Intel syntax).
        text = ATT_RIP_REL_RE.sub("<RIP_REL>(%rip)", text)
        text = INTEL_RIP_REL_RE.sub("[rip + <RIP_REL>]", text)

        # 3. Normalize AArch64 PC-relative page loads (`adrp`/`adr`).
        text = AARCH64_ADRP_RE.sub(r"\1<PC_PAGE>", text)

        # 4. Normalize bare hex intra-function branch targets without `<...>` annotations.
        bm = BRANCH_BARE_HEX_RE.match(text)
        if bm:
            target_addr = int(bm.group(2), 16)
            if start <= target_addr <= end:
                text = f"{bm.group(1)}<SELF+0x{target_addr - start:x}>"

        # 5. Strip bare trailing `# 0x<hex>` address comments (keeping any `# <sym>` note).
        text = _replace_trailing_hex_comment(
            text, func, func_base, addr_to_sym, counts=insn_counts
        ).strip()
        normalized_pairs.append((text, insn_counts))

    if not keep_nops:
        while normalized_pairs and TRAILING_PADDING_RE.match(normalized_pairs[-1][0]):
            normalized_pairs.pop()

    total_counts = NormCounts(
        got_refs=sum(c.got_refs for _, c in normalized_pairs),
        anon_refs=sum(c.anon_refs for _, c in normalized_pairs),
    )
    return [t for t, _ in normalized_pairs], total_counts


def normalize_function(
    func: DisasmFunction,
    *,
    keep_nops: bool = False,
    addr_to_sym: Optional[Dict[int, str]] = None,
) -> List[str]:
    """Normalize a disassembled function's instruction sequence for layout-independent diffing."""
    normalized, _ = normalize_function_with_counts(
        func, keep_nops=keep_nops, addr_to_sym=addr_to_sym
    )
    return normalized


def compare_functions(
    query: str,
    base_func: DisasmFunction,
    pr_func: DisasmFunction,
    *,
    line_bytes: int = 64,
    keep_nops: bool = False,
    base_addr_to_sym: Optional[Dict[int, str]] = None,
    pr_addr_to_sym: Optional[Dict[int, str]] = None,
) -> CompareResult:
    """Compare two disassembled functions after normalization."""
    base_norm, base_counts = normalize_function_with_counts(
        base_func, keep_nops=keep_nops, addr_to_sym=base_addr_to_sym
    )
    pr_norm, pr_counts = normalize_function_with_counts(
        pr_func, keep_nops=keep_nops, addr_to_sym=pr_addr_to_sym
    )
    identical = base_norm == pr_norm
    diff_lines: Tuple[str, ...] = ()
    if not identical:
        diff_lines = tuple(
            difflib.unified_diff(
                base_norm,
                pr_norm,
                fromfile=f"base:{base_func.name}",
                tofile=f"pr:{pr_func.name}",
                lineterm="",
            )
        )
    return CompareResult(
        query=query,
        base_name=base_func.name,
        pr_name=pr_func.name,
        base_start=base_func.start_addr,
        pr_start=pr_func.start_addr,
        base_insn_count=len(base_norm),
        pr_insn_count=len(pr_norm),
        identical=identical,
        diff_lines=diff_lines,
        line_bytes=line_bytes,
        base_got_refs=base_counts.got_refs,
        pr_got_refs=pr_counts.got_refs,
        base_anon_refs=base_counts.anon_refs,
        pr_anon_refs=pr_counts.anon_refs,
    )


def discover_objdump(explicit: Optional[str]) -> Tuple[str, bool]:
    """Locate `llvm-objdump` (preferred) or GNU `objdump`. Returns `(path, is_llvm)`."""
    if explicit:
        found = shutil.which(explicit) or (explicit if pathlib.Path(explicit).is_file() else None)
        if not found:
            raise RuntimeError(f"specified --objdump tool not found: {explicit}")
        return found, "llvm-objdump" in pathlib.Path(found).name.lower()

    llvm_path = shutil.which("llvm-objdump")
    if llvm_path:
        return llvm_path, True

    # Check rustc sysroot for rustup's bundled llvm-tools-preview `llvm-objdump`.
    rustc = shutil.which("rustc")
    if rustc:
        try:
            sysroot = subprocess.check_output(
                [rustc, "--print", "sysroot"], text=True, stderr=subprocess.DEVNULL
            ).strip()
            rustlib = pathlib.Path(sysroot) / "lib" / "rustlib"
            if rustlib.is_dir():
                exe = "llvm-objdump.exe" if os.name == "nt" else "llvm-objdump"
                for candidate in sorted(rustlib.glob(f"*/bin/{exe}")):
                    if candidate.is_file():
                        return str(candidate), True
        except OSError:
            pass
        except subprocess.CalledProcessError:
            pass

    gnu_path = shutil.which("objdump")
    if gnu_path:
        return gnu_path, False

    raise RuntimeError(
        "neither `llvm-objdump` nor `objdump` was found on PATH or in the rustc sysroot "
        "(pass --objdump PATH or install llvm-tools-preview / binutils)"
    )


def _select_matching_function(
    functions: Sequence[DisasmFunction], query: str, binary_label: str
) -> DisasmFunction:
    """Pick the single best matching function by exact name, hash-stripped exact name, or substring."""
    query_clean = _strip_rust_hash_suffix(query)
    exact = [f for f in functions if f.name == query or _strip_rust_hash_suffix(f.name) == query_clean]
    if len(exact) == 1:
        return exact[0]
    if len(exact) > 1:
        names = ", ".join(f.name for f in exact[:5])
        raise RuntimeError(f"ambiguous exact match for '{query}' in {binary_label}: {names}")

    sub = [f for f in functions if query in f.name or query_clean in _strip_rust_hash_suffix(f.name)]
    if len(sub) == 1:
        return sub[0]
    if len(sub) > 1:
        names = ", ".join(f.name for f in sub[:5])
        raise RuntimeError(
            f"ambiguous symbol substring '{query}' in {binary_label} ({len(sub)} matches, e.g. {names}); "
            "pass a more specific symbol name"
        )
    raise RuntimeError(f"symbol '{query}' not found in {binary_label}")


def _find_exact_mangled_symbols(
    objdump: str, is_llvm: bool, binary: pathlib.Path, queries: Sequence[str]
) -> Dict[str, str]:
    """Use the symbol table to resolve queries to exact mangled names for fast targeted disassembly."""
    cmd = [objdump, "--syms", str(binary)] if is_llvm else [objdump, "-t", str(binary)]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0 or not proc.stdout.strip():
        return {}

    # Also gather demangled table when supported so substring queries like `HostRuntime::dispatch_id` match.
    demangled_cmd = [objdump, "--syms", "--demangle", str(binary)]
    dem_proc = subprocess.run(demangled_cmd, capture_output=True, text=True, check=False)
    raw_lines = proc.stdout.splitlines()
    dem_lines = dem_proc.stdout.splitlines() if dem_proc.returncode == 0 else raw_lines
    if len(raw_lines) != len(dem_lines):
        return {}

    entries: List[Tuple[str, str]] = []
    for raw_line, dem_line in zip(raw_lines, dem_lines):
        raw_parts = raw_line.strip().split()
        dem_parts = dem_line.strip().split()
        if len(raw_parts) < 2 or len(dem_parts) < 2:
            continue
        mangled = raw_parts[-1]
        # Demangled symbol may contain spaces (e.g. `impl ...`); take everything after the address/flags prefix.
        idx = dem_line.rfind("\t")
        demangled = dem_line[idx + 1 :].strip() if idx != -1 else dem_parts[-1]
        entries.append((mangled, demangled))

    resolved: Dict[str, str] = {}
    for q in queries:
        q_clean = _strip_rust_hash_suffix(q)
        exact = [
            m
            for m, d in entries
            if m == q or d == q or _strip_rust_hash_suffix(d) == q_clean
        ]
        if len(exact) == 1:
            resolved[q] = exact[0]
            continue
        sub = [
            m
            for m, d in entries
            if q in m or q in d or q_clean in _strip_rust_hash_suffix(d)
        ]
        if len(sub) == 1:
            resolved[q] = sub[0]
    return resolved


def _discover_sibling_tool(objdump: str, tool_stem: str) -> Optional[str]:
    """Find a sibling LLVM tool (e.g. `llvm-pdbutil`) next to `objdump` or on PATH."""
    exe = f"{tool_stem}.exe" if os.name == "nt" else tool_stem
    sibling = pathlib.Path(objdump).resolve().parent / exe
    if sibling.is_file():
        return str(sibling)
    return shutil.which(tool_stem)


def _pe_section_vmas(objdump: str, binary: pathlib.Path) -> Dict[int, Tuple[int, int]]:
    """Map 1-based PE section index -> `(vma, size)` via `llvm-objdump --section-headers`."""
    proc = subprocess.run(
        [objdump, "--section-headers", str(binary)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return {}
    sections: Dict[int, Tuple[int, int]] = {}
    sec_re = re.compile(r"^\s*(\d+)\s+\S+\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+\S+")
    for line in proc.stdout.splitlines():
        m = sec_re.match(line)
        if m:
            idx_1based = int(m.group(1)) + 1
            size = int(m.group(2), 16)
            vma = int(m.group(3), 16)
            sections[idx_1based] = (vma, size)
    return sections


# `llvm-pdbutil` record parsing patterns for Windows PE/COFF `.pdb` symbol resolution.
PDB_RECORD_HEADER_RE = re.compile(r"^\s*\d+\s*\|")
PDB_PROC_RE = re.compile(r"\bS_[GL]PROC32(?:_ID)?\s+\[[^\]]+\]\s+`([^`]+)`")
PDB_PUB_RE = re.compile(r"\bS_PUB32\s+\[[^\]]+\]\s+`([^`]+)`")
PDB_ADDR_RE = re.compile(r"\baddr\s*=\s*(\d+):(\d+)")
PDB_CODE_SIZE_RE = re.compile(r"\bcode size\s*=\s*(0x[0-9a-fA-F]+|\d+)")


@dataclass(frozen=True)
class PdbSymbolRange:
    name: str
    aliases: Tuple[str, ...]
    start_va: int
    stop_va: int
    exact_size: bool


def _parse_pdb_proc_symbols(
    text: str, sections: Dict[int, Tuple[int, int]]
) -> List[Tuple[int, int, int, str]]:
    """Parse `S_GPROC32`/`S_LPROC32`/`S_GPROC32_ID`/`S_LPROC32_ID` records with exact `code size`.

    Returns `(sec_idx, start_va, code_size, name)` tuples for records in valid PE sections.
    """
    records: List[Tuple[int, int, int, str]] = []
    pending_name: Optional[str] = None
    pending_sec: Optional[int] = None
    pending_va: Optional[int] = None
    pending_size: Optional[int] = None

    def flush() -> None:
        nonlocal pending_name, pending_sec, pending_va, pending_size
        if (
            pending_name is not None
            and pending_sec is not None
            and pending_va is not None
            and pending_size is not None
            and pending_size > 0
        ):
            records.append((pending_sec, pending_va, pending_size, pending_name))
        pending_name = None
        pending_sec = None
        pending_va = None
        pending_size = None

    for line in text.splitlines():
        if PDB_RECORD_HEADER_RE.match(line):
            flush()
            pm = PDB_PROC_RE.search(line)
            if pm:
                pending_name = pm.group(1)
            continue
        if pending_name is None:
            pm = PDB_PROC_RE.search(line)
            if pm:
                pending_name = pm.group(1)
            continue
        if pending_sec is None:
            am = PDB_ADDR_RE.search(line)
            if am:
                sec_idx = int(am.group(1))
                sec_off = int(am.group(2))
                if sec_idx in sections:
                    pending_sec = sec_idx
                    pending_va = sections[sec_idx][0] + sec_off
        if pending_size is None:
            sm = PDB_CODE_SIZE_RE.search(line)
            if sm:
                pending_size = int(sm.group(1), 0)
        if pending_sec is not None and pending_size is not None:
            flush()

    flush()
    return records


def _parse_pdb_publics(
    text: str, sections: Dict[int, Tuple[int, int]]
) -> List[Tuple[int, int, str]]:
    """Parse `S_PUB32` public symbols from `llvm-pdbutil dump -publics`.

    Returns `(sec_idx, start_va, name)` tuples for records in valid PE sections.
    """
    records: List[Tuple[int, int, str]] = []
    pending_name: Optional[str] = None

    for line in text.splitlines():
        if PDB_RECORD_HEADER_RE.match(line):
            pending_name = None
            pm = PDB_PUB_RE.search(line)
            if pm:
                pending_name = pm.group(1)
            continue
        if pending_name is None:
            pm = PDB_PUB_RE.search(line)
            if pm:
                pending_name = pm.group(1)
            continue
        am = PDB_ADDR_RE.search(line)
        if am:
            sec_idx = int(am.group(1))
            sec_off = int(am.group(2))
            if sec_idx in sections:
                va = sections[sec_idx][0] + sec_off
                records.append((sec_idx, va, pending_name))
            pending_name = None

    return records


def _build_pdb_symbol_index(
    sections: Dict[int, Tuple[int, int]],
    proc_records: Sequence[Tuple[int, int, int, str]],
    pub_records: Sequence[Tuple[int, int, str]],
) -> Tuple[List[PdbSymbolRange], Dict[int, str]]:
    """Combine PDB proc records (exact `code size`) and `S_PUB32` publics into ranges and call map.

    - Symbols with a `S_*PROC32` record get exact `stop_va = start_va + code_size`.
    - Symbols present only in `S_PUB32` fall back to the next symbol VA in the same section.
    - `addr_to_sym` combines both `S_PUB32` and `S_*PROC32` (preferring proc names when present)
      for external call-target resolution.
    """
    proc_by_va: Dict[int, Tuple[int, int, List[str]]] = {}
    pub_by_va: Dict[int, Tuple[int, List[str]]] = {}
    vas_by_sec: Dict[int, set[int]] = {}
    addr_to_sym: Dict[int, str] = {}

    for sec_idx, va, name in pub_records:
        vas_by_sec.setdefault(sec_idx, set()).add(va)
        entry = pub_by_va.get(va)
        if entry is None:
            pub_by_va[va] = (sec_idx, [name])
        elif name not in entry[1]:
            entry[1].append(name)
        addr_to_sym.setdefault(va, name)

    for sec_idx, va, code_size, name in proc_records:
        vas_by_sec.setdefault(sec_idx, set()).add(va)
        entry = proc_by_va.get(va)
        if entry is None:
            proc_by_va[va] = (sec_idx, code_size, [name])
        else:
            prev_sec, prev_size, names = entry
            if name not in names:
                names.append(name)
            if code_size > prev_size:
                proc_by_va[va] = (prev_sec, code_size, names)
        addr_to_sym[va] = name

    sym_ranges: List[PdbSymbolRange] = []
    for sec_idx, va_set in vas_by_sec.items():
        if sec_idx not in sections:
            continue
        sec_vma, sec_size = sections[sec_idx]
        sec_end = sec_vma + sec_size
        sorted_vas = sorted(va_set)
        for i, va in enumerate(sorted_vas):
            next_va = sorted_vas[i + 1] if i + 1 < len(sorted_vas) else sec_end
            if va in proc_by_va:
                _, code_size, proc_names = proc_by_va[va]
                pub_names = pub_by_va[va][1] if va in pub_by_va else []
                aliases = tuple(dict.fromkeys([*proc_names, *pub_names]))
                stop_va = min(va + code_size, sec_end)
                sym_ranges.append(
                    PdbSymbolRange(
                        name=proc_names[0],
                        aliases=aliases,
                        start_va=va,
                        stop_va=stop_va,
                        exact_size=True,
                    )
                )
            elif va in pub_by_va:
                _, pub_names = pub_by_va[va]
                aliases = tuple(dict.fromkeys(pub_names))
                sym_ranges.append(
                    PdbSymbolRange(
                        name=pub_names[0],
                        aliases=aliases,
                        start_va=va,
                        stop_va=next_va,
                        exact_size=False,
                    )
                )

    return sym_ranges, addr_to_sym


def _match_pdb_symbol(
    sym_ranges: Sequence[PdbSymbolRange], query: str, pdb_label: str
) -> PdbSymbolRange:
    """Match a symbol query against combined PDB proc + public symbol ranges."""
    q_clean = _strip_rust_hash_suffix(query)
    q_parts = [p for p in re.split(r"::", q_clean) if p]
    exact = [
        entry
        for entry in sym_ranges
        if any(a == query or _strip_rust_hash_suffix(a) == q_clean for a in entry.aliases)
    ]
    if len(exact) == 1:
        return exact[0]
    if len(exact) > 1:
        names = ", ".join(e.name for e in exact[:5])
        raise RuntimeError(
            f"ambiguous exact PDB symbol '{query}' in {pdb_label} ({len(exact)} matches, e.g. {names})"
        )
    sub = [
        entry
        for entry in sym_ranges
        if any(all(part in a for part in q_parts) for a in entry.aliases)
    ]
    if len(sub) == 1:
        return sub[0]
    if len(sub) > 1:
        names = ", ".join(e.name for e in sub[:5])
        raise RuntimeError(
            f"ambiguous PDB symbol '{query}' in {pdb_label} ({len(sub)} matches, e.g. {names}); "
            "pass a more specific symbol name"
        )
    raise RuntimeError(f"symbol '{query}' not found in {pdb_label}")


def _disassemble_pe_via_pdb(
    objdump: str, binary: pathlib.Path, queries: Sequence[str]
) -> Optional[Tuple[Dict[str, DisasmFunction], Dict[int, str]]]:
    """Windows PE/COFF + adjacent `.pdb` symbol resolution via `llvm-pdbutil` + ranged `llvm-objdump`."""
    pdb_path = binary.with_suffix(".pdb")
    if not pdb_path.is_file():
        return None
    pdbutil = _discover_sibling_tool(objdump, "llvm-pdbutil")
    if not pdbutil:
        return None

    sections = _pe_section_vmas(objdump, binary)
    if not sections:
        return None

    sym_proc = subprocess.run(
        [pdbutil, "dump", "-symbols", str(pdb_path)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    proc_records = (
        _parse_pdb_proc_symbols(sym_proc.stdout, sections) if sym_proc.returncode == 0 else []
    )

    pub_proc = subprocess.run(
        [pdbutil, "dump", "-publics", str(pdb_path)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    pub_records = (
        _parse_pdb_publics(pub_proc.stdout, sections) if pub_proc.returncode == 0 else []
    )

    if not proc_records and not pub_records:
        return None

    sym_ranges, addr_to_sym = _build_pdb_symbol_index(sections, proc_records, pub_records)
    if not sym_ranges:
        return None

    result: Dict[str, DisasmFunction] = {}
    for q in queries:
        matched = _match_pdb_symbol(sym_ranges, q, str(pdb_path))
        sym_name, start_va, stop_va = matched.name, matched.start_va, matched.stop_va
        dproc = subprocess.run(
            [
                objdump,
                "-d",
                "--no-show-raw-insn",
                f"--start-address=0x{start_va:x}",
                f"--stop-address=0x{stop_va:x}",
                str(binary),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if dproc.returncode != 0:
            raise RuntimeError(
                f"{objdump} failed on {binary} range 0x{start_va:x}..0x{stop_va:x}: "
                f"{dproc.stderr.strip()}"
            )
        parsed = parse_objdump_functions(dproc.stdout)
        insns = tuple(
            ParsedInsn(addr=ins.addr, offset=ins.addr - start_va, raw_text=ins.raw_text)
            for fn in parsed
            for ins in fn.insns
        )
        result[q] = DisasmFunction(name=sym_name, start_addr=start_va, insns=insns)

    return result, addr_to_sym


def disassemble_symbols_from_binary(
    objdump: str, is_llvm: bool, binary: pathlib.Path, queries: Sequence[str]
) -> Tuple[Dict[str, DisasmFunction], Dict[int, str]]:
    """Disassemble and extract every requested symbol from `binary`."""
    if not binary.is_file():
        raise RuntimeError(f"binary not found: {binary}")

    if is_llvm:
        pdb_result = _disassemble_pe_via_pdb(objdump, binary, queries)
        if pdb_result is not None:
            return pdb_result

    resolved = _find_exact_mangled_symbols(objdump, is_llvm, binary, queries)
    functions: List[DisasmFunction] = []

    if is_llvm and len(resolved) == len(queries):
        for q in queries:
            mangled = resolved[q]
            cmd = [
                objdump,
                "--disassemble-symbols=" + mangled,
                "--demangle",
                "--no-show-raw-insn",
                str(binary),
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            if proc.returncode == 0:
                functions.extend(parse_objdump_functions(proc.stdout))
    else:
        # Streaming fallback (handles GNU objdump or partial symbol tables).
        cmd = [objdump, "-d", "-C", "--no-show-raw-insn", str(binary)]
        proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
        assert proc.stdout is not None
        assert proc.stderr is not None

        queries_clean = [_strip_rust_hash_suffix(q) for q in queries]
        cur_name: Optional[str] = None
        cur_start = 0
        cur_insns: List[ParsedInsn] = []
        keep_current = False

        def flush_stream() -> None:
            nonlocal cur_name, cur_start, cur_insns, keep_current
            if keep_current and cur_name is not None:
                functions.append(
                    DisasmFunction(name=cur_name, start_addr=cur_start, insns=tuple(cur_insns))
                )
            cur_name = None
            cur_start = 0
            cur_insns = []
            keep_current = False

        for line in proc.stdout:
            hdr = FUNC_HEADER_RE.match(line)
            if hdr:
                flush_stream()
                name = hdr.group(2).strip()
                clean = _strip_rust_hash_suffix(name)
                if any(q in name or qc in clean for q, qc in zip(queries, queries_clean)):
                    cur_name = name
                    cur_start = int(hdr.group(1), 16)
                    keep_current = True
                continue
            if not keep_current:
                continue
            m = INSN_LINE_RE.match(line)
            if not m:
                continue
            addr = int(m.group(1), 16)
            raw_insn = _strip_raw_hex_bytes(m.group(2))
            if not raw_insn or raw_insn == "...":
                continue
            cur_insns.append(ParsedInsn(addr=addr, offset=addr - cur_start, raw_text=raw_insn))

        flush_stream()
        stderr_out = proc.stderr.read()
        rc = proc.wait()
        if rc != 0:
            raise RuntimeError(f"{objdump} failed on {binary} (exit {rc}): {stderr_out.strip()}")

    return {q: _select_matching_function(functions, q, str(binary)) for q in queries}, {}


def format_report(results: Sequence[CompareResult], *, max_diff_lines: int = 80) -> str:
    """Format a concise human-readable report for all compared symbols."""
    out: List[str] = []
    for res in results:
        shift_delta = (res.pr_mod - res.base_mod) % res.line_bytes
        if res.alignment_shifted:
            align_note = (
                f"SHIFTED (mod {res.line_bytes}B: 0x{res.base_mod:02x} -> 0x{res.pr_mod:02x}, "
                f"+0x{shift_delta:02x}B)"
            )
        else:
            align_note = f"same (mod {res.line_bytes}B: 0x{res.base_mod:02x})"

        verdict = "IDENTICAL" if res.identical else "DIFF"
        out.append(f"[{verdict}] {res.query}")
        out.append(
            f"  base: 0x{res.base_start:x} ({res.base_insn_count} insns, "
            f"align_mod_{res.line_bytes}=0x{res.base_mod:02x}) <{res.base_name}>"
        )
        out.append(
            f"  pr:   0x{res.pr_start:x} ({res.pr_insn_count} insns, "
            f"align_mod_{res.line_bytes}=0x{res.pr_mod:02x}) <{res.pr_name}>"
        )
        out.append(f"  alignment: {align_note}")
        if res.base_got_refs == res.pr_got_refs and res.base_anon_refs == res.pr_anon_refs:
            out.append(
                f"  normalized refs: {res.base_got_refs} _DYNAMIC (GOT), "
                f"{res.base_anon_refs} anon (not compared)"
            )
        else:
            out.append(
                f"  normalized refs: _DYNAMIC (GOT) base={res.base_got_refs} "
                f"pr={res.pr_got_refs}, anon base={res.base_anon_refs} "
                f"pr={res.pr_anon_refs} (not compared)"
            )
        if not res.identical:
            shown = res.diff_lines[:max_diff_lines]
            out.append(f"  diff ({len(res.diff_lines)} lines):")
            for line in shown:
                out.append(f"    {line}")
            if len(res.diff_lines) > max_diff_lines:
                out.append(
                    f"    ... ({len(res.diff_lines) - max_diff_lines} more diff lines truncated)"
                )
    if results:
        total_count = len(results)
        ident_count = sum(1 for r in results if r.identical)
        if ident_count == total_count:
            total_got = sum(r.base_got_refs for r in results)
            total_anon = sum(r.base_anon_refs for r in results)
            out.append(
                f"Summary: {ident_count}/{total_count} identical instructions and named targets; "
                f"{total_got} GOT and {total_anon} anonymous-data references not compared"
            )
        else:
            base_got = sum(r.base_got_refs for r in results)
            pr_got = sum(r.pr_got_refs for r in results)
            base_anon = sum(r.base_anon_refs for r in results)
            pr_anon = sum(r.pr_anon_refs for r in results)
            if base_got == pr_got and base_anon == pr_anon:
                out.append(
                    f"Summary: {ident_count}/{total_count} identical instructions and named targets "
                    f"({total_count - ident_count} diff); {base_got} GOT and {base_anon} "
                    "anonymous-data references not compared"
                )
            else:
                out.append(
                    f"Summary: {ident_count}/{total_count} identical instructions and named targets "
                    f"({total_count - ident_count} diff); GOT references not compared "
                    f"(base={base_got}, pr={pr_got}), anonymous-data references not compared "
                    f"(base={base_anon}, pr={pr_anon})"
                )
    return "\n".join(out)


def run_self_test() -> None:
    """Verify parser, normalization, alignment shift detection, and diffing on synthetic samples."""
    base_disasm = """
0000000140238910 <bench_step3_hotpaths::HostCurrentTimeWorkload::run_trial_ns::h1111111111111111>:
140238910:  pushq   %rbp
140238911:  leaq    0x12340(%rip), %rax   # 0x14024ac58 <rodata_const>
140238918:  testq   %rdi, %rdi
14023891b:  je      0x140238930 <bench_step3_hotpaths::HostCurrentTimeWorkload::run_trial_ns::h1111111111111111+0x20>
14023891d:  callq   0x140233710 <antelope_host::HostRuntime::dispatch_id::haaaaaaaaaaaaaaaa>
140238922:  jmp     140238930
140238930:  popq    %rbp
140238931:  retq
140238932:  int3
140238933:  nopw    %cs:(%rax,%rax)
"""

    # Same instructions relocated +0x9aef0 (mod 64B shifted from 0x10 -> 0x20), different hash & padding.
    pr_same_shifted = """
00000001402d37e0 <bench_step3_hotpaths::HostCurrentTimeWorkload::run_trial_ns::h2222222222222222>:
1402d37e0:  55                    pushq   %rbp
1402d37e1:  48 8d 05 99 88 01 00  leaq    0x18899(%rip), %rax   # 0x1402ec081 <rodata_const>
1402d37e8:  48 85 ff              testq   %rdi, %rdi
1402d37eb:  74 13                 je      0x1402d3800 <bench_step3_hotpaths::HostCurrentTimeWorkload::run_trial_ns::h2222222222222222+0x20>
1402d37ed:  e8 fe ad ff ff        callq   0x1402ce5e0 <antelope_host::HostRuntime::dispatch_id::hbbbbbbbbbbbbbbbb>
1402d37f2:  eb 0c                 jmp     1402d3800
1402d3800:  5d                    popq    %rbp
1402d3801:  c3                    retq
1402d3802:  nopl    (%rax)
"""

    # Real code change: extra `addq $0x1, %rax` and different callee symbol.
    pr_changed = """
00000001402d37e0 <bench_step3_hotpaths::HostCurrentTimeWorkload::run_trial_ns::h2222222222222222>:
1402d37e0:  pushq   %rbp
1402d37e1:  leaq    0x18899(%rip), %rax   # 0x1402ec081 <rodata_const>
1402d37e8:  addq    $0x1, %rax
1402d37ec:  testq   %rdi, %rdi
1402d37ef:  je      0x1402d3804 <bench_step3_hotpaths::HostCurrentTimeWorkload::run_trial_ns::h2222222222222222+0x24>
1402d37f1:  callq   0x1402ce999 <antelope_host::HostRuntime::dispatch_slow>
1402d37f6:  jmp     1402d3804
1402d3804:  popq    %rbp
1402d3805:  retq
"""

    base_funcs = parse_objdump_functions(base_disasm)
    pr_same_funcs = parse_objdump_functions(pr_same_shifted)
    pr_diff_funcs = parse_objdump_functions(pr_changed)

    base_fn = _select_matching_function(base_funcs, "HostCurrentTimeWorkload::run_trial_ns", "base")
    pr_same_fn = _select_matching_function(
        pr_same_funcs, "HostCurrentTimeWorkload::run_trial_ns", "pr_same"
    )
    pr_diff_fn = _select_matching_function(
        pr_diff_funcs, "HostCurrentTimeWorkload::run_trial_ns", "pr_diff"
    )

    # 1. Identical instructions with alignment shift (0x10 -> 0x20 mod 64B) must report IDENTICAL + SHIFTED.
    res_same = compare_functions("HostCurrentTimeWorkload::run_trial_ns", base_fn, pr_same_fn)
    assert res_same.identical, f"expected IDENTICAL, got diff:\n{res_same.diff_lines}"
    assert res_same.base_insn_count == 8, f"expected 8 insns, got {res_same.base_insn_count}"
    assert res_same.pr_insn_count == 8
    assert res_same.base_mod == 0x10
    assert res_same.pr_mod == 0x20
    assert res_same.alignment_shifted
    report_same = format_report([res_same])
    assert "[IDENTICAL]" in report_same
    assert "SHIFTED (mod 64B: 0x10 -> 0x20, +0x10B)" in report_same

    # 2. Real instruction / callee diff must report DIFF with unified diff lines.
    res_diff = compare_functions("HostCurrentTimeWorkload::run_trial_ns", base_fn, pr_diff_fn)
    assert not res_diff.identical, "expected DIFF on changed instructions/callee"
    assert any("addq $0x1, %rax" in line for line in res_diff.diff_lines)
    assert any("dispatch_slow" in line for line in res_diff.diff_lines)
    report_diff = format_report([res_diff])
    assert "[DIFF]" in report_diff

    # 3. Trailing alignment padding is kept when --keep-nops is passed.
    norm_with_nops = normalize_function(base_fn, keep_nops=True)
    assert len(norm_with_nops) == 10

    # 4. COFF `<.text+0x...>` intra-function branches and PDB-resolved external calls normalize identically.
    coff_base = DisasmFunction(
        name="_RNvCs1_10bench_demo3foo",
        start_addr=0x14000E470,
        insns=(
            ParsedInsn(0x14000E470, 0x0, "ja 0x14000e47a <.text+0xd47a>"),
            ParsedInsn(0x14000E472, 0x2, "callq 0x140016970 <.text+0x15970>"),
            ParsedInsn(0x14000E47A, 0xA, "retq"),
        ),
    )
    coff_pr = DisasmFunction(
        name="_RNvCs2_10bench_demo3foo",
        start_addr=0x14002E490,
        insns=(
            ParsedInsn(0x14002E490, 0x0, "ja 0x14002e49a <.text+0x2d49a>"),
            ParsedInsn(0x14002E492, 0x2, "callq 0x140036990 <.text+0x35990>"),
            ParsedInsn(0x14002E49A, 0xA, "retq"),
        ),
    )
    coff_res = compare_functions(
        "bench_demo::foo",
        coff_base,
        coff_pr,
        base_addr_to_sym={0x140016970: "antelope_host::dispatch_id"},
        pr_addr_to_sym={0x140036990: "antelope_host::dispatch_id"},
    )
    assert coff_res.identical, f"expected COFF IDENTICAL, got {coff_res.diff_lines}"
    assert coff_res.alignment_shifted

    # 5. Missing symbol raises a clean error.
    try:
        _select_matching_function(base_funcs, "NonExistent::symbol", "base")
    except RuntimeError as exc:
        assert "not found" in str(exc)
    else:
        raise AssertionError("expected RuntimeError for missing symbol")

    # 6. PDB exact `code size` bounds (`S_GPROC32`/`S_LPROC32`/`S_GPROC32_ID`/`S_LPROC32_ID`),
    #    `S_PUB32` fallback, alias deduplication, and combined `addr_to_sym` call resolution.
    pdb_sections = {1: (0x140001000, 0x200000)}
    pdb_symbols_dump = """
   236 | S_GPROC32 [size = 112] `antelope_host::backend::HostBackend::db_get_i64_into<InMemoryHostBackend>`
         parent = 0, end = 968, addr = 0001:4096, code size = 170
         type = `0x1001 (void ())`, debug start = 0, debug end = 0, flags = has fp | opt debuginfo
   972 | S_LPROC32 [size = 88] `bench_step3_hotpaths::static_neighbor_helper`
         parent = 0, end = 1200, addr = 0001:4272, code size = 64
         type = `0x1001 (void ())`, debug start = 0, debug end = 0, flags = none
  1204 | S_GPROC32_ID [size = 96] `antelope_host::dispatch::HostRuntime::dispatch_id<InMemoryHostBackend>`
         parent = 0, end = 1600, addr = 0001:8192, code size = 13744
         type = `0x1002 (void ())`, debug start = 0, debug end = 0, flags = has fp
  1604 | S_LPROC32_ID [size = 84] `antelope_host::backend::local_helper_id`
         parent = 0, end = 1900, addr = 0001:24576, code size = 48
         type = `0x1002 (void ())`, debug start = 0, debug end = 0, flags = none
"""
    pdb_publics_dump = """
  1000 | S_PUB32 [size = 128] `_RNvYNt_13antelope_host7backend19InMemoryHostBackend15db_get_i64_into`
         flags = function, addr = 0001:4096
  1200 | S_PUB32 [size = 64] `pub_only_before_static`
         flags = function, addr = 0001:4200
  1300 | S_PUB32 [size = 48] `memcpy`
         flags = function, addr = 0001:25000
  1400 | S_PUB32 [size = 64] `next_public_far_away`
         flags = function, addr = 0001:26000
"""
    proc_recs = _parse_pdb_proc_symbols(pdb_symbols_dump, pdb_sections)
    pub_recs = _parse_pdb_publics(pdb_publics_dump, pdb_sections)
    assert len(proc_recs) == 4, f"expected 4 proc records, got {len(proc_recs)}"
    assert len(pub_recs) == 4, f"expected 4 pub records, got {len(pub_recs)}"

    sym_ranges, pdb_addr_to_sym = _build_pdb_symbol_index(pdb_sections, proc_recs, pub_recs)

    # Exact `code size = 170` stops strictly at start_va + 170 (not over-reading into adjacent static).
    by_demangled = _match_pdb_symbol(sym_ranges, "HostBackend::db_get_i64_into", "test.pdb")
    by_mangled = _match_pdb_symbol(
        sym_ranges, "_RNvYNt_13antelope_host7backend19InMemoryHostBackend15db_get_i64_into", "test.pdb"
    )
    assert by_demangled == by_mangled, "S_GPROC32 and S_PUB32 at same VA must deduplicate cleanly"
    assert by_demangled.exact_size
    assert by_demangled.start_va == 0x140001000 + 4096
    assert by_demangled.stop_va == by_demangled.start_va + 170

    # `S_GPROC32_ID` and `S_LPROC32_ID` also resolve with exact `code size`.
    dispatch_rng = _match_pdb_symbol(sym_ranges, "HostRuntime::dispatch_id", "test.pdb")
    assert dispatch_rng.exact_size
    assert dispatch_rng.stop_va - dispatch_rng.start_va == 13744
    local_id_rng = _match_pdb_symbol(sym_ranges, "local_helper_id", "test.pdb")
    assert local_id_rng.exact_size
    assert local_id_rng.stop_va - local_id_rng.start_va == 48

    # `S_PUB32`-only symbol falls back to next symbol VA (tightened by adjacent `S_LPROC32`).
    pub_only_rng = _match_pdb_symbol(sym_ranges, "pub_only_before_static", "test.pdb")
    assert not pub_only_rng.exact_size
    assert pub_only_rng.start_va == 0x140001000 + 4200
    assert pub_only_rng.stop_va == 0x140001000 + 4272

    # `addr_to_sym` combines BOTH `S_PUB32` (`memcpy`) and `S_*PROC32` (`static_neighbor_helper`, `local_helper_id`).
    assert pdb_addr_to_sym[0x140001000 + 4096] == (
        "antelope_host::backend::HostBackend::db_get_i64_into<InMemoryHostBackend>"
    )
    assert pdb_addr_to_sym[0x140001000 + 4272] == "bench_step3_hotpaths::static_neighbor_helper"
    assert pdb_addr_to_sym[0x140001000 + 24576] == "antelope_host::backend::local_helper_id"
    assert pdb_addr_to_sym[0x140001000 + 25000] == "memcpy"

    # 7. GNU objdump ELF normalization: `_DYNAMIC+0x...` GOT offsets, anonymous rustc
    #    `anon.<32-hex>.<n>[.llvm.<digits>]+0x...` `.rodata` labels, and balanced nested `<...>`
    #    Rust trait/generic paths, while keeping named targets strictly compared.
    elf_base_disasm = """
0000000000733b60 <<bench_step3_hotpaths::HostCurrentTimeWorkload as bench_step3_hotpaths::BenchWorkload>::run_trial_ns>:
  733b60:	push   %rbp
  733b61:	lea    0x1a010(%rip),%rdi        # 74db78 <anon.f9135d1f20fda632d1cc286862a5b1a7.92.llvm.16888788522136170486+0x19e2>
  733b68:	lea    0x1a020(%rip),%rsi        # 74db90 <named_const_table+0x10>
  733b6f:	call   *0x1200(%rip)             # 734d75 <_DYNAMIC+0x380>
  733b75:	test   %rdi,%rdi
  733b78:	je     733b85 <<bench_step3_hotpaths::HostCurrentTimeWorkload as bench_step3_hotpaths::BenchWorkload>::run_trial_ns+0x25>
  733b7a:	call   1410000 <<antelope_host::dispatch::HostRuntime<antelope_host::backend::InMemoryHostBackend>>::dispatch_id>
  733b85:	pop    %rbp
  733b86:	ret
  733b87:	nopl   0x0(%rax)
"""
    elf_pr_same_disasm = """
0000000000733cb0 <<bench_step3_hotpaths::HostCurrentTimeWorkload as bench_step3_hotpaths::BenchWorkload>::run_trial_ns>:
  733cb0:	push   %rbp
  733cb1:	lea    0x2b120(%rip),%rdi        # 75edd8 <anon.163a614ebc7ac09090d9bfd5ee6bfc53.46.llvm.9858047787445617060+0x28d2>
  733cb8:	lea    0x2b130(%rip),%rsi        # 75edf0 <named_const_table+0x10>
  733cbf:	call   *0x1400(%rip)             # 7350c5 <_DYNAMIC+0x398>
  733cc5:	test   %rdi,%rdi
  733cc8:	je     733cd5 <<bench_step3_hotpaths::HostCurrentTimeWorkload as bench_step3_hotpaths::BenchWorkload>::run_trial_ns+0x25>
  733cca:	call   1420000 <<antelope_host::dispatch::HostRuntime<antelope_host::backend::InMemoryHostBackend>>::dispatch_id>
  733cd5:	pop    %rbp
  733cd6:	ret
  733cd7:	xchg   %ax,%ax
"""
    elf_base_fn = _select_matching_function(
        parse_objdump_functions(elf_base_disasm), "HostCurrentTimeWorkload", "elf_base"
    )
    elf_same_fn = _select_matching_function(
        parse_objdump_functions(elf_pr_same_disasm), "HostCurrentTimeWorkload", "elf_same"
    )
    elf_same_norm = normalize_function(elf_base_fn)
    assert "je <ADDR> <SELF+0x25>" in elf_same_norm, f"nested SELF branch malformed: {elf_same_norm}"
    assert any("# <ADDR> <anon+REL>" in line for line in elf_same_norm), (
        f"anon label not normalized cleanly: {elf_same_norm}"
    )
    assert any("# <ADDR> <_DYNAMIC+REL>" in line for line in elf_same_norm), (
        f"_DYNAMIC offset not normalized cleanly: {elf_same_norm}"
    )
    assert any("# <ADDR> <named_const_table+0x10>" in line for line in elf_same_norm), (
        f"named target must be preserved verbatim: {elf_same_norm}"
    )
    elf_same_res = compare_functions("HostCurrentTimeWorkload", elf_base_fn, elf_same_fn)
    assert elf_same_res.identical, f"expected ELF IDENTICAL, got {elf_same_res.diff_lines}"
    assert elf_same_res.alignment_shifted
    assert elf_same_res.base_mod == 0x20 and elf_same_res.pr_mod == 0x30
    assert elf_same_res.base_got_refs == 1 and elf_same_res.pr_got_refs == 1
    assert elf_same_res.base_anon_refs == 1 and elf_same_res.pr_anon_refs == 1
    elf_report = format_report([elf_same_res])
    assert "normalized refs: 1 _DYNAMIC (GOT), 1 anon (not compared)" in elf_report, elf_report
    assert (
        "Summary: 1/1 identical instructions and named targets; "
        "1 GOT and 1 anonymous-data references not compared" in elf_report
    ), elf_report
    # Multi-function report sums GOT and anonymous-data counts across all compared functions.
    elf_multi_report = format_report([elf_same_res, res_same])
    assert (
        "Summary: 2/2 identical instructions and named targets; "
        "1 GOT and 1 anonymous-data references not compared" in elf_multi_report
    ), elf_multi_report

    # 7a. Negative ELF test: one changed instruction must report DIFF.
    elf_diff_insn_fn = _select_matching_function(
        parse_objdump_functions(elf_pr_same_disasm.replace("test   %rdi,%rdi", "test   %rsi,%rsi")),
        "HostCurrentTimeWorkload",
        "elf_diff_insn",
    )
    assert not compare_functions("HostCurrentTimeWorkload", elf_base_fn, elf_diff_insn_fn).identical

    # 7b. Negative ELF test: different named target in comment must report DIFF.
    elf_diff_named_fn = _select_matching_function(
        parse_objdump_functions(
            elf_pr_same_disasm.replace("<named_const_table+0x10>", "<other_const_table+0x10>")
        ),
        "HostCurrentTimeWorkload",
        "elf_diff_named",
    )
    assert not compare_functions(
        "HostCurrentTimeWorkload", elf_base_fn, elf_diff_named_fn
    ).identical

    # 7c. Negative ELF test: same named target with a different offset must report DIFF.
    elf_diff_named_off_fn = _select_matching_function(
        parse_objdump_functions(
            elf_pr_same_disasm.replace("<named_const_table+0x10>", "<named_const_table+0x20>")
        ),
        "HostCurrentTimeWorkload",
        "elf_diff_named_off",
    )
    assert not compare_functions(
        "HostCurrentTimeWorkload", elf_base_fn, elf_diff_named_off_fn
    ).identical

    # 7d. Negative ELF test: `_DYNAMIC+0x...` replaced by a named symbol must report DIFF.
    elf_diff_dyn_vs_named_fn = _select_matching_function(
        parse_objdump_functions(
            elf_pr_same_disasm.replace("<_DYNAMIC+0x398>", "<custom_got_sym+0x398>")
        ),
        "HostCurrentTimeWorkload",
        "elf_diff_dyn_vs_named",
    )
    elf_diff_dyn_res = compare_functions(
        "HostCurrentTimeWorkload", elf_base_fn, elf_diff_dyn_vs_named_fn
    )
    assert not elf_diff_dyn_res.identical
    assert elf_diff_dyn_res.base_got_refs == 1 and elf_diff_dyn_res.pr_got_refs == 0
    elf_diff_dyn_report = format_report([elf_diff_dyn_res])
    assert "_DYNAMIC (GOT) base=1 pr=0" in elf_diff_dyn_report, elf_diff_dyn_report
    assert "GOT references not compared (base=1, pr=0)" in elf_diff_dyn_report, elf_diff_dyn_report

    # 7e. Negative ELF test: non-32-hex `anon.*` label must NOT be collapsed into `<anon+REL>`.
    elf_diff_fake_anon_fn = _select_matching_function(
        parse_objdump_functions(
            elf_pr_same_disasm.replace(
                "anon.163a614ebc7ac09090d9bfd5ee6bfc53.46.llvm.9858047787445617060+0x28d2",
                "anon.not32hex.46+0x28d2",
            )
        ),
        "HostCurrentTimeWorkload",
        "elf_diff_fake_anon",
    )
    assert not compare_functions(
        "HostCurrentTimeWorkload", elf_base_fn, elf_diff_fake_anon_fn
    ).identical

    # 7f. Negative ELF test: call to a different function whose names differ only inside `<...>` must report DIFF.
    elf_diff_nested_callee_fn = _select_matching_function(
        parse_objdump_functions(
            elf_pr_same_disasm.replace("InMemoryHostBackend", "AltHostBackend")
        ),
        "HostCurrentTimeWorkload",
        "elf_diff_nested_callee",
    )
    elf_diff_nested_res = compare_functions(
        "HostCurrentTimeWorkload", elf_base_fn, elf_diff_nested_callee_fn
    )
    assert not elf_diff_nested_res.identical
    assert any("AltHostBackend" in line for line in elf_diff_nested_res.diff_lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in normalization and diff self-tests and exit.",
    )
    parser.add_argument(
        "--objdump",
        default=None,
        help="Explicit path to llvm-objdump or GNU objdump (auto-discovered if omitted).",
    )
    parser.add_argument(
        "--cache-line-bytes",
        type=int,
        default=64,
        help="Alignment modulus in bytes for shift reporting (default: 64).",
    )
    parser.add_argument(
        "--max-diff-lines",
        type=int,
        default=80,
        help="Maximum unified diff lines printed per differing symbol (default: 80).",
    )
    parser.add_argument(
        "--keep-nops",
        action="store_true",
        help="Do not strip trailing inter-function alignment padding (int3/nop).",
    )
    parser.add_argument("base_bin", nargs="?", help="Path to base compiled binary.")
    parser.add_argument("pr_bin", nargs="?", help="Path to PR compiled binary.")
    parser.add_argument(
        "symbols",
        nargs="*",
        help="One or more exact or substring symbol names to disassemble and compare.",
    )
    args = parser.parse_args(argv)

    if args.cache_line_bytes <= 0:
        print("ERROR: --cache-line-bytes must be > 0", file=sys.stderr)
        return 2

    if args.self_test:
        try:
            run_self_test()
        except AssertionError as exc:
            print(f"compare_bench_disasm self-test FAILED: {exc}", file=sys.stderr)
            return 1
        print("compare_bench_disasm: self-test OK.")
        return 0

    if not args.base_bin or not args.pr_bin or not args.symbols:
        parser.error("BASE_BIN, PR_BIN, and at least one SYMBOL are required (or pass --self-test)")

    try:
        objdump, is_llvm = discover_objdump(args.objdump)
        base_map, base_addr_to_sym = disassemble_symbols_from_binary(
            objdump, is_llvm, pathlib.Path(args.base_bin), args.symbols
        )
        pr_map, pr_addr_to_sym = disassemble_symbols_from_binary(
            objdump, is_llvm, pathlib.Path(args.pr_bin), args.symbols
        )
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    results = [
        compare_functions(
            q,
            base_map[q],
            pr_map[q],
            line_bytes=args.cache_line_bytes,
            keep_nops=args.keep_nops,
            base_addr_to_sym=base_addr_to_sym,
            pr_addr_to_sym=pr_addr_to_sym,
        )
        for q in args.symbols
    ]
    print(format_report(results, max_diff_lines=args.max_diff_lines))
    return 0 if all(r.identical for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
