# Upstream Provenance: `pq-code-package/mldsa-native`

This crate vendors the Linux Foundation Post-Quantum Cryptography Alliance (PQCA)
`mldsa-native` C and x86-64 AVX2 assembly implementation directly, with **zero local
modifications** to any upstream source, header, assembly, or license file.

## Pinned Upstream Source

| Field | Value |
| --- | --- |
| Repository | `https://github.com/pq-code-package/mldsa-native` |
| Tag | `v2.1.0` |
| Commit | `c9999d77599a9f0f0281ad745ad59a83f177b22c` |
| `mldsa/` Git Tree (SHA-1) | `f332284ede1a3cd8da6cfdbda2e07f06cee136ba` |
| `LICENSE` Git Blob (SHA-1) | `85aabdecaabae5367d7c88ed271af4eb9e7a4f9f` |
| `LICENSE` SHA-256 | `22f7173776d0a36d3f13ec1f45d51e0502e67d17e384bddf39690d833974ff93` |
| Vendored Paths | `vendor/mldsa-native/LICENSE`, `vendor/mldsa-native/mldsa/` (128 files total) |
| Local Modifications | None (verbatim export via `git archive`) |

## Licensing

Upstream `mldsa-native` library files under `vendor/mldsa-native/mldsa/` are triple-licensed
under `Apache-2.0 OR ISC OR MIT`. The full upstream root `LICENSE` file (including MIT
copyright notices for third-party contributions) is vendored verbatim at
`vendor/mldsa-native/LICENSE`.

The `antelope-mldsa-native` crate itself carries SPDX license expression
`MIT AND (Apache-2.0 OR ISC OR MIT)`.

## Stage 1 `v2.1.0` Audit Summary

1. **Zero `abort()` / `assert()` / `exit()` / `fprintf()` / `randombytes()` in release verify path:**
   - All debug assertions (`mld_assert`, `mld_assert_bound*`) compile to no-ops unless
     `MLDSA_DEBUG` or `CBMC` is defined (`mldsa/src/debug.h`, `mldsa/src/debug.c`).
   - `csrc/build_checks.h` enforces `#if defined(MLDSA_DEBUG) #error` at compile time.
   - `MLD_CONFIG_NO_KEYPAIR_API`, `MLD_CONFIG_NO_SIGN_API`, and `MLD_CONFIG_NO_RANDOMIZED_API`
     strip all key-generation, signing, and RNG paths; `randombytes` is never referenced.
   - `MLD_CONFIG_INTERNAL_API_QUALIFIER=static` and `MLD_CONFIG_EXTERNAL_API_QUALIFIER=static`
     keep all C-level internal and upstream helper symbols file-local, so the C archive exports
     only the 3 thin C verify entry points (`antelope_mldsa44_verify`, `antelope_mldsa65_verify`,
     `antelope_mldsa87_verify`). The separately assembled x86-64 AVX2 `.S` kernels remain global
     `ANTELOPE_MLDSA_*_avx2_asm` symbols in the assembly archive so the C unit can link to them.

2. **Runtime capability probe is queried on every verify call (never cached in C):**
   - Under `MLD_CONFIG_CUSTOM_CAPABILITY_FUNC`, every x86-64 AVX2 dispatch wrapper in
     `mldsa/src/native/x86_64/meta.h` and `mldsa/src/fips202/native/x86_64/keccak_f1600_x4_avx2.h`
     calls `mld_sys_check_capability(MLD_SYS_CAP_X86_64_AVX2)` dynamically with no C-side cache.
   - C compilation units are compiled strictly for baseline x86-64 (`-march=x86-64 -mtune=generic
     -mno-avx -mno-avx2 -mno-avx512f`) while defining `MLD_SYS_X86_64_AVX2`, so non-AVX2 CPUs
     never execute VEX/AVX2 or post-baseline ISA instructions in C and fall back cleanly to the
     portable C implementation.
   - AVX-512 is explicitly disabled (`#if defined(MLD_SYS_X86_64_AVX512) #error`) and rejected
     by the Rust capability probe allow-list.

3. **Verify stack frame sizing (`MLD_CONFIG_REDUCE_RAM` not required):**
   - Upstream `mldsa/mldsa_native.h` specifies the exact `MLD_ALLOC` stack totals for verify
     without `MLD_CONFIG_REDUCE_RAM`:
     - `MLD_TOTAL_ALLOC_44_VERIFY = 24,448` bytes (~24 KiB)
     - `MLD_TOTAL_ALLOC_65_VERIFY = 39,872` bytes (~39 KiB)
     - `MLD_TOTAL_ALLOC_87_VERIFY = 68,800` bytes (~67 KiB)
   - Execution threads in `antelope-node` run with at least a 32 MiB OS stack, default Rust/Tokio
     worker threads run with a 2 MiB stack, and the Stage 1 shadow verification worker thread is
     explicitly spawned with a 2 MiB stack — leaving >28x headroom even on 2 MiB threads and
     >450x headroom on execution threads. Unit and integration tests also verify ML-DSA-87 on a
     constrained 256 KiB thread stack.

4. **Process-level fault boundary & Stage 1 operational guidance:**
   - Although Stage 1 runs `antelope-mldsa-native` off-thread in shadow mode without influencing
     the deciding pure-Rust verifier (`ml-dsa 0.1.2`), an unrecoverable C/FFI fault (such as
     `SIGSEGV` or `SIGILL`) on the shadow worker thread would still abort the host process.
     This is a deliberate reason `native-mldsa` (and `antelope-mldsa-native/native`) stays
     disabled by default until Stage 1 shadow validation completes.
   - Collect Stage 1 shadow verification evidence on **non-producing nodes** (not block-producing
     nodes): enqueueing a shadow job copies `pk`, `sig`, `msg`, and `ctx` on the deciding thread
     (~1.8–28 us depending on message size up to the 64 KiB host limit), and a C/FFI fault would
     terminate the node process.
   - Monitor `antelope_mldsa_shadow_dropped_total` (and shutdown `dropped`): any `dropped > 0`
     means the 64-slot bounded queue experienced backpressure and shadow coverage was incomplete.
     Monitor `antelope_mldsa_shadow_worker_active` and `antelope_mldsa_shadow_disconnected_total`
     to distinguish a dead/exited shadow worker from transient full-queue drops.
   - Disagreement reproducer persistence (`mldsa_shadow_disagreements.jsonl`, created only on
     disagreement, owner-only `0600` on Unix, symlink-refusing, capped at 8 samples per run /
     2 MiB total file size):
     - On the first successful disagreement write once per configured capture path, a single
       `tracing::warn!` logs the resolved capture file path (`capture_path`) so operators can
       locate captured samples directly from logs (never repeated on subsequent writes to the same
       path). The 8-sample limit applies per run (not cumulative across an existing file), while
       the 2 MiB hard cap bounds the total capture file size across appends.
     - `antelope-node run`: writes `<data_dir>/mldsa_shadow_disagreements.jsonl`.
     - `antelope-node replay` and `antelope-node shadow`: accept an explicit
       `--mldsa-shadow-capture <FILE>` flag (refusing collisions with input/output paths such as
       `--tx-access-log`, `--snapshot`, `--redb-path`, and paths inside `--mdbx-path`,
       `--temp-dir`, or internal staging scratch directories). If a regular file already exists at
       the capture path, it is kept and appended to (never truncated), unlike `--tx-access-log`
       which refuses existing files. When `--mldsa-shadow-capture` is omitted, falls back to
       `<dir>/mldsa_shadow_disagreements.jsonl` under `--temp-dir`, `--mdbx-path`, or
       `--redb-path`'s parent if configured.
     - Commands without an explicit `--mldsa-shadow-capture` or a configured state/staging
       directory (e.g. `replay --backend mem` without `--temp-dir` or `--mldsa-shadow-capture`,
       or `light-client`) do not write a disk file and report disagreements via the rate-limited
       `SHA-256` `tracing::error!` log and shutdown counters only.

## Offline Verification

Run the offline integrity check (no network access required):

```bash
python3 scripts/verify_mldsa_native_provenance.py
```

This verifies:
- Every file under `vendor/mldsa-native/` matches its pinned SHA-256 digest in `SHA256SUMS`.
- `SHA256SUMS` is strictly sorted with no missing, duplicate, or extra vendored files.
- The recomputed Git tree hash of `vendor/mldsa-native/mldsa/` equals
  `f332284ede1a3cd8da6cfdbda2e07f06cee136ba`.
- The recomputed Git blob hash of `vendor/mldsa-native/LICENSE` equals
  `85aabdecaabae5367d7c88ed271af4eb9e7a4f9f`.
- `PROVENANCE.md` pins the exact upstream tag, commit, and tree hash.

To independently verify the vendored tree against upstream without trusting `SHA256SUMS`,
compare `git ls-tree -r` blob IDs for `crates/foundations/antelope-mldsa-native/vendor/mldsa-native`
against `git ls-tree -r c9999d77599a9f0f0281ad745ad59a83f177b22c -- LICENSE mldsa` in a fresh
clone of `pq-code-package/mldsa-native` (every blob ID and the `mldsa/` tree ID must match identically).
