#!/usr/bin/env python3
"""Offline provenance verification for vendored pq-code-package/mldsa-native v2.1.0.

Checks:
1. Every entry in SHA256SUMS is strictly sorted (ASCII path order), well-formed,
   exists under vendor/mldsa-native/, and matches its exact binary SHA-256 digest.
2. Zero untracked or unexpected files exist under vendor/mldsa-native/.
3. The Git SHA-1 tree object hash of vendor/mldsa-native/mldsa/ matches the pinned
   upstream v2.1.0 tree hash without requiring git or network access.
4. The Git SHA-1 blob object hash of vendor/mldsa-native/LICENSE matches the pinned
   upstream v2.1.0 root LICENSE blob hash.
5. PROVENANCE.md pins the exact tag, commit, and tree hash.
"""

from __future__ import annotations

import hashlib
import pathlib
import sys

EXPECTED_TAG = "v2.1.0"
EXPECTED_COMMIT = "c9999d77599a9f0f0281ad745ad59a83f177b22c"
EXPECTED_MLDSA_TREE_SHA1 = "f332284ede1a3cd8da6cfdbda2e07f06cee136ba"
EXPECTED_LICENSE_BLOB_SHA1 = "85aabdecaabae5367d7c88ed271af4eb9e7a4f9f"
EXPECTED_LICENSE_SHA256 = (
    "22f7173776d0a36d3f13ec1f45d51e0502e67d17e384bddf39690d833974ff93"
)


def git_blob_sha1(path: pathlib.Path) -> bytes:
    data = path.read_bytes()
    header = f"blob {len(data)}\0".encode("ascii")
    return hashlib.sha1(header + data).digest()


def git_tree_sha1(directory: pathlib.Path) -> bytes:
    entries: list[tuple[bytes, bytes, bytes]] = []
    for child in directory.iterdir():
        name_bytes = child.name.encode("utf-8")
        if child.is_dir():
            # Git sorts tree entries as if directory names had a trailing '/'.
            sort_key = name_bytes + b"/"
            mode = b"40000"
            digest = git_tree_sha1(child)
        elif child.is_file():
            sort_key = name_bytes
            mode = b"100644"
            digest = git_blob_sha1(child)
        else:
            raise RuntimeError(f"Unsupported non-file entry in vendor tree: {child}")
        entries.append((sort_key, mode + b" " + name_bytes + b"\0", digest))

    entries.sort(key=lambda item: item[0])
    body = b"".join(prefix + digest for _, prefix, digest in entries)
    header = f"tree {len(body)}\0".encode("ascii")
    return hashlib.sha1(header + body).digest()


def sha256_file(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    crate_dir = repo_root / "crates" / "foundations" / "antelope-mldsa-native"
    vendor_dir = crate_dir / "vendor" / "mldsa-native"
    sums_file = crate_dir / "SHA256SUMS"
    provenance_file = crate_dir / "PROVENANCE.md"

    errors: list[str] = []

    if not vendor_dir.is_dir():
        print(f"ERROR: missing vendor directory: {vendor_dir}", file=sys.stderr)
        return 1
    if not sums_file.is_file():
        print(f"ERROR: missing manifest: {sums_file}", file=sys.stderr)
        return 1
    if not provenance_file.is_file():
        print(f"ERROR: missing provenance file: {provenance_file}", file=sys.stderr)
        return 1

    # 1. Verify PROVENANCE.md pins the exact upstream identifiers.
    prov_text = provenance_file.read_text(encoding="utf-8")
    for token_name, token_val in [
        ("tag", EXPECTED_TAG),
        ("commit", EXPECTED_COMMIT),
        ("mldsa tree hash", EXPECTED_MLDSA_TREE_SHA1),
        ("LICENSE blob hash", EXPECTED_LICENSE_BLOB_SHA1),
    ]:
        if token_val not in prov_text:
            errors.append(f"PROVENANCE.md is missing expected {token_name}: {token_val}")

    # 2. Parse SHA256SUMS and enforce strict sorting + exact formatting.
    manifest: dict[str, str] = {}
    prev_rel: str | None = None
    raw_lines = sums_file.read_bytes().decode("utf-8").splitlines()
    if not raw_lines:
        errors.append("SHA256SUMS is empty")

    for lineno, line in enumerate(raw_lines, start=1):
        parts = line.split("  ", 1)
        if len(parts) != 2:
            errors.append(f"SHA256SUMS:{lineno}: invalid format (expected '<sha256>  <path>')")
            continue
        expected_hash, rel_path = parts
        if len(expected_hash) != 64 or any(c not in "0123456789abcdef" for c in expected_hash):
            errors.append(f"SHA256SUMS:{lineno}: invalid lowercase hex SHA-256: {expected_hash}")
            continue
        if "\\" in rel_path or rel_path.startswith("/") or ".." in pathlib.PurePosixPath(rel_path).parts:
            errors.append(f"SHA256SUMS:{lineno}: invalid relative POSIX path: {rel_path}")
            continue
        if prev_rel is not None and rel_path <= prev_rel:
            errors.append(
                f"SHA256SUMS:{lineno}: paths not strictly sorted ({rel_path!r} after {prev_rel!r})"
            )
        prev_rel = rel_path
        manifest[rel_path] = expected_hash

    # 3. Walk vendor/mldsa-native/ and verify complete 1:1 match with SHA256SUMS.
    actual_files: set[str] = set()
    for path in sorted(vendor_dir.rglob("*")):
        if path.is_dir():
            continue
        rel = path.relative_to(vendor_dir).as_posix()
        actual_files.add(rel)
        if rel not in manifest:
            errors.append(f"Unlisted file in vendor/mldsa-native/: {rel}")
            continue
        actual_hash = sha256_file(path)
        if actual_hash != manifest[rel]:
            errors.append(
                f"SHA-256 mismatch for {rel}: expected {manifest[rel]}, got {actual_hash}"
            )

    for rel in sorted(manifest.keys()):
        if rel not in actual_files:
            errors.append(f"Missing vendored file listed in SHA256SUMS: {rel}")

    # 4. Verify root LICENSE blob + SHA-256.
    license_path = vendor_dir / "LICENSE"
    if not license_path.is_file():
        errors.append("Missing vendored upstream root LICENSE")
    else:
        actual_lic_blob = git_blob_sha1(license_path).hex()
        actual_lic_sha256 = sha256_file(license_path)
        if actual_lic_blob != EXPECTED_LICENSE_BLOB_SHA1:
            errors.append(
                f"LICENSE git blob SHA-1 mismatch: expected {EXPECTED_LICENSE_BLOB_SHA1}, got {actual_lic_blob}"
            )
        if actual_lic_sha256 != EXPECTED_LICENSE_SHA256:
            errors.append(
                f"LICENSE SHA-256 mismatch: expected {EXPECTED_LICENSE_SHA256}, got {actual_lic_sha256}"
            )

    # 5. Verify exact mldsa/ git tree SHA-1.
    mldsa_dir = vendor_dir / "mldsa"
    if not mldsa_dir.is_dir():
        errors.append("Missing vendored vendor/mldsa-native/mldsa/ directory")
    else:
        actual_tree = git_tree_sha1(mldsa_dir).hex()
        if actual_tree != EXPECTED_MLDSA_TREE_SHA1:
            errors.append(
                f"mldsa/ git tree SHA-1 mismatch: expected {EXPECTED_MLDSA_TREE_SHA1}, got {actual_tree}"
            )

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(
        f"mldsa-native {EXPECTED_TAG} ({EXPECTED_COMMIT[:12]}) provenance OK: "
        f"{len(actual_files)} files verified, mldsa/ tree={EXPECTED_MLDSA_TREE_SHA1}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
