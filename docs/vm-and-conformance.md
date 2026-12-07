# Deterministic WASM VM & Conformance

Contract execution is consensus-critical: every node must compute identical state transitions, RAM usage, traps, and floating-point bits across CPU architectures. `antelope-rust` achieves this with a clean-room WebAssembly 1.0 MVP frontend, pure-Rust SoftFloat 3e, `197/197` pure-Rust host intrinsics, and pluggable execution tiers verified continuously against Spring.

## Clean-Room `(0,0)` Frontend (`antelope-wasm-frontend`)

- **Zero `eos-vm` code:** Built strictly from the WebAssembly 1.0 MVP specification plus Spring's public validation constraints (`eos-vm` under EOS VM License v1.0 Clause 3 is never ported or linked in-process).
- **Exact validation parity:** Verified `174/174` against an out-of-process `eos-vm` oracle over `ANCR` v1 pipes, including Spring's `call_indirect` arity caps (`<= 1000` parameters), overlapping `elem` segments, relaxed varuint memory flags, reserved exports, and `max_call_depth` rules (`251` standard, `1024` on Vaulta).
- **Collision-free bytecode rewriter:**
  - Injects dynamic `call_depth` tracking (counting WASM + host frames without double-counting SoftFloat helpers).
  - Rewrites IEEE-754 `f32`/`f64` instructions to deterministic SoftFloat calls while preserving exact `call_indirect` type-table signatures.

## Pluggable Execution Tiers

Select the execution tier via `[node].engine` or `--engine`:

| Tier | Crate | Characteristics |
| --- | --- | --- |
| `wasmi` | `antelope-wasm-wasmi` | Pure-Rust `wasmi 2.0.5` reference interpreter with pooled `Store` reuse (`24-70x` VM-entry speedup), fuel-slice deadlines, and zero `unsafe` code. |
| `winch` *(default for `run`)* | `antelope-wasm-wasmtime` | Wasmtime `51.0` Winch single-pass baseline compiler (Approach B in-module `antelope-softfloat`, statically typed `Linker::func_wrap`, per-thread epoch interruption, clean-room zero-`unsafe` `SoftwareBoundsGuard` for signed-negative `memory.grow` shrinking with opt-in `InterpreterFallback`). Compile-DoS immune (`173 KiB` adversarial bombs compile in single-digit ms). |
| `cranelift` | `antelope-wasm-wasmtime` | Out-of-process `antelope-cranelift-compiler` worker (`Inlining::Yes`, compile timeout + automatic Winch fallback, SHA-256/version-keyed `.aclr` disk cache). Up to `10.9x` faster on FP workloads and `6.5x` faster on memory workloads vs `wasmi`. |
| `tiered` | `antelope-wasm-wasmtime` | Non-blocking hybrid tier combining instant linear-time `Winch` cold execution (`< 15 ms`, compile-DoS immune) with asynchronous background OOP `Cranelift` promotion (`15 s` off-thread compile budget, `SoftwareBoundsGuard` native CDT support) and lock-free `OnceLock` hot-swap, persisting verified `.aclr` artifacts under `<data_dir>/cranelift-cache`. |
| `lockstep` | `antelope-wasm-wasmtime` | Runs `wasmi` and `Winch` side-by-side on every action and halts immediately on any outcome, memory, or host-call divergence. Verified bit-for-bit over `2,050` consecutive live `telos-testnet` blocks (`2,149` real actions, `0` divergences). |

## Pure-Rust SoftFloat 3e (`antelope-softfloat`)

- `#![no_std]`, `#![forbid(unsafe_code)]`, zero external dependencies, compiling identically to native targets and `wasm32-unknown-unknown` (for Approach B in-module linking).
- Implements all `92` SoftFloat 3e (`8086-SSE`) `f32`, `f64`, and `f128` operations plus Antelope's `compiler-rt` 128-bit integer helpers (`__ashrti3` exact x86-64 shift-masking parity with Spring `compiler_builtins.cpp`).
- Verified in Linux CI (`tools/softfloat-c-oracle`, non-workspace) against pinned BSD-3 `AntelopeIO/berkeley-softfloat-3` + `45` `berkeley-testfloat-3` suites: **`1,534,565` differential checks, `0` divergences**.

## `197/197` Pure-Rust Host Intrinsics (`antelope-host`)

All `197` Spring `env.*` host functions are implemented in pure Rust with zero `unsafe` code, including:
- All 6 multi-index database families (`i64`, `idx64`, `idx128`, `idx256`, `idx_double`, `idx_long_double`) with shared notification iterator caches and exact Spring RAM billing.
- Full `CRYPTO_PRIMITIVES` (`alt_bn128_add`, `alt_bn128_mul`, `alt_bn128_pair`, `mod_exp` with speculative guards, `blake2_f`, `sha3`, `k1_recover`) and all 10 `BLS_PRIMITIVES2` (G1/G2 add, weighted MSM, 576-byte Fp12 pairing, hash-to-curve, map-to-field).
- Privileged system intrinsics (`set_proposed_producers`, `set_proposed_producers_ex`, `set_finalizers`, `preactivate_feature`, `set_parameters_packed`, `set_blockchain_parameters_packed`).

## Differential VM Test Suite (`antelope-vm-suite`)

`crates/harness/antelope-vm-suite` uses pure-Rust `wasm-encoder` (zero C/C++ or CDT toolchain required) to synthesize two contracts (`vmtest_primary`, `21,403 B` importing `161` Spring `env.*` intrinsics; `vmtest_peer`, `1,101 B`) plus a negative validation/runtime-trap corpus.

### Local Triple-Tier Lockstep (`33/33`)

```bash
# Run all 33 VM cases locally across Wasmi == Wasmtime Winch == Wasmtime Cranelift
cargo run --release -p antelope-vm-suite -- local

# Export generated WebAssembly 1.0 MVP binaries and ABIs for inspection
cargo run --release -p antelope-vm-suite -- dump --out-dir /tmp/vm-suite-artifacts
```

### Live Differential Parity vs. Spring `v1.2.2` (`36/36`)

```bash
cargo run --release -p antelope-vm-suite -- live \
  --local-rpc http://127.0.0.1:18888 \
  --ref-rpc https://api.acc.alcor.exchange \
  --primary-account <acct1> --peer-account <acct2> \
  --key-file /path/to/testnet-key.json
```

Verified live on Alcor Testnet (`200 ms` Savanna) against Spring `v1.2.2` (`eos-vm` / LLVM-18 `eos-vm-oc`):
- **11/11 positive suites** (`wcore`, `float`, `dbprim`, `dbidx`, `crypto1`, `crypto2`, `bls`, `sysinfo`, `exitok`, 4-stage cross-contract `xcall`/`require_recipient`/`ping`/`pong` with bidirectional `eosio.code`, and `cfa` + `packed_context_free_data`) — **100% `action_mroot == Spring`**.
- **3/3 multi-index tables** raw-byte and ABI-decoded identical + **2/2 exact single-byte `ram_usage` parity**.
- **14/14 negative runtime traps** & **6/6 invalid-WASM `setcode` validation rejections** matching Spring.

## Benchmarks, DST & Out-of-Process Oracles

```bash
# Pooled wasmi + HostRuntime CPU-profile micro-benchmark
cargo run --release -p antelope-wasm-wasmi --example bench_cpu_profile

# Wasmtime Winch + OOP Cranelift compiled-tier benchmark
cargo build --release -p antelope-wasm-wasmtime --bin antelope-cranelift-compiler
cargo run --release -p antelope-wasm-wasmtime --example bench_compiled_tiers

# 10,000-run deterministic 21-finalizer Savanna DST campaign
cargo test --release -p antelope-finality --test adversarial_phase3_dst

# Byte-identical 25-section Spring v8 snapshot comparator / round-trip
cargo run --release -p antelope-snapshot --bin antelope-snapshot-diff -- --help

# Fail-closed out-of-process eos-vm oracle (requires local antelope-compat-cpp)
ANTELOPE_COMPAT_CPP_BIN=/path/to/antelope-compat-cpp \
  cargo test --release -p antelope-wasm-frontend --test eos_vm_oracle_diff -- --ignored

# Standalone BSD-3 C SoftFloat + Berkeley TestFloat oracle (Linux)
SOFTFLOAT_C_DIR=/path/to/berkeley-softfloat-3 TESTFLOAT_GEN_BIN=/path/to/testfloat_gen \
  cargo run --release --manifest-path tools/softfloat-c-oracle/Cargo.toml
```
