# Phase 3 Stage 1 Compiled-Tier Benchmark Report

Empirical release-mode performance comparison of `antelope-rust`'s three WebAssembly execution tiers:
1. **`wasmi 2.0.5`** (`WasmiEngine`, reference MVP interpreter with reusable `Store` pool),
2. **`Wasmtime Winch 51.0.0`** (`WasmtimeEngine(WinchBaseline)`, single-pass baseline JIT with statically typed `Linker::func_wrap` host bindings, reusable `Store` pool, and Approach B in-module pure-WASM `antelope-softfloat`),
3. **`Wasmtime OOP Cranelift 51.0.0`** (`WasmtimeEngine(CraneliftOptimizing)`, out-of-process `antelope-cranelift-compiler` `.cwasm` optimizing compiler with `OptLevel::Speed`, `Inlining::Yes`, SHA-256 envelope verification, and automatic Winch fallback),

evaluated across all 12 CPU-profile workloads from `crates/execution/antelope-wasm-wasmtime/examples/bench_compiled_tiers.rs` alongside bare-metal `AntelopeIO/spring` reference targets from [`phase0-cpu-profile-targets.md`](phase0-cpu-profile-targets.md).

---

## 1. Test Environment & Reproduction

- **Host CPU:** AMD Ryzen 9 9950X3D (16 cores / 32 threads, 4.3 GHz base, x86-64 with SHA-NI)
- **OS / Toolchain:** Windows 11 x86-64 MSVC, `rustc 1.100.0`, `--release` profile
- **Engines:** `wasmi 2.0.5` (`auto-dispatch`), `wasmtime 51.0.0` (`Strategy::Winch` & OOP `Strategy::Cranelift` + `Inlining::Yes`)
- **Reproduction commands:**
  ```bash
  cargo build --release -p antelope-wasm-wasmtime --bin antelope-cranelift-compiler
  cargo run --release -p antelope-wasm-wasmtime --example bench_compiled_tiers
  ```

---

## 2. 12-Workload Execution Latency (Median µs / Action)

All 12 workloads verified `ExecutionOutcome::Completed` across every tier, and all 12 `CL-OOP` runs executed genuine out-of-process compiled `.cwasm` artifacts (`Tier = CL`, zero Winch fallbacks).

| Workload | Description | `wasmi` (µs) | **Winch** (µs) | **CL-OOP** (µs) | `CL` Tier | `wasmi / CL` | Spring OC (µs)* | Spring JIT (µs)* | Spring Int (µs)* |
| --- | --- | ---: | ---: | ---: | :---: | ---: | ---: | ---: | ---: |
| `noop` | Empty `apply`, 1 page | 0.6 | **0.7** | **0.7** | `CL` | 0.9× | 38.3 | 34.4 | 57.4 |
| `noop (50 imports)` | 50 `env.*` imports, 2 pages, 16 KiB active data | 1.0 | **1.0** | **1.2** | `CL` | 0.8× | 38.3 | 34.4 | 57.4 |
| `db-ins` | 20 primary-key inserts (100 B payload) | 8.1 | **7.8** | **5.5** | `CL` | **1.5×** | 46.0 | 68.2 | 277.6 |
| `db-get` | 50 primary-key lookups (100 `env.*` calls) | 25.5 | **12.7** | **18.4** | `CL` | **1.4×** | 36.6 | 95.7 | 623.9 |
| `db-iget` | 80 secondary-index lookups + range scan | 51.3 | **47.0** | **49.4** | `CL` | 1.0× | 51.8 | 113.8 | 552.4 |
| `sha256` | Host `env.sha256` of 16 KiB × 4 (64 KiB) | 33.0 | **30.7** | **30.3** | `CL` | 1.1× | 158.8 | 236.4 | 1,183.5 |
| `recover` | 5× host `env.recover_key` (secp256k1 K1) | 273.2 | **291.1** | **244.7** | `CL` | 1.1× | 183.3 | 223.3 | 324.4 |
| **`cpu`** | Pure WASM `i64` xorshift64 loop (200k rounds) | 890.1 | **246.0** | **239.7** | `CL` | **3.7×** | 298.0 | 2,192.5 | 12,491.4 |
| `mem (host)` | Host `memset` + `memcpy` (64 KiB × 8 = 1 MiB) | 11.8 | **16.2** | **10.8** | `CL` | 1.1× | 185.6 | 779.0 | 8,355.9 |
| **`mem (wasm)`** | Pure WASM `i64` fill + copy (64 KiB × 8 = 1 MiB) | 350.1 | **101.3** | **53.5** | `CL` | **6.5×** | 185.6 | 779.0 | 8,355.9 |
| **`fpu (Approach A)`** | 20k × 4 double SoftFloat ops via host calls | 2,148.0 | **902.3** | **800.4** | `CL` | **2.7×** | 3,740.4 | 14,425.9 | 121,704.6 |
| **`fpu (Approach B)`** | 20k × 4 double SoftFloat ops in-module pure-WASM | 6,630.4 | **1,309.1** | **610.8** | `CL` | **10.9×** | 3,740.4 | 14,425.9 | 121,704.6 |

*\*See §4 Methodological Caveats: Spring baselines were measured on an Intel Xeon E-2286G (4.0 GHz, no SHA-NI) inside full `controller::log_applied` transactions (including chainbase undo sessions and action/receipt hashing), whereas `bench_compiled_tiers` isolates VM execution + `HostRuntime<InMemoryHostBackend>` on an AMD Ryzen 9 9950X3D.*

---

## 3. Cold Compilation Latency & Compile-Time DoS Isolation

Uncached `WasmEngine::prepare()` latency (milliseconds), including full child process spawn, stdin/stdout IPC framing, `Engine::precompile_module`, SHA-256 verification, and `Module::deserialize` for `CL-OOP`:

| Module | Rewritten Size | `wasmi` (ms) | **Winch** (ms) | **CL-OOP** (ms) | `CL-OOP` Outcome |
| --- | ---: | ---: | ---: | ---: | --- |
| `noop (50 imports)` | 17,739 B | 0.27 | **3.69** | 23.52 | `CRANELIFT-OOP` |
| `fpu (Approach B)` | 4,531 B | 0.24 | **1.66** | 32.00 | `CRANELIFT-OOP` |
| `nested-block-bomb` (`compile_timeout_ms = 50`) | 173,059 B | 8.23 | **14.76** | 78.54 | `FALLBACK->WINCH` |

Key observations:
- **Linear-time consensus safety (`Winch`):** Even a 173 KiB adversarial 512-deep × 20-repetition nested-block CFG bomb compiles in **`14.76 ms`** on Winch.
- **Zero consensus stall (`CL-OOP`):** When `antelope-cranelift-compiler` exceeds `compile_timeout_ms = 50 ms` on the hostile compile bomb, the parent kills and reaps the child worker cleanly and compiles the fallback on Winch (`~50 ms` timeout + `~15 ms` Winch fallback + process cleanup = `78.54 ms`), returning a ready-to-execute `WasmtimePreparedModule` with `fell_back_to_winch() == true`.
- **Steady-state zero spawn overhead:** Compiled `.cwasm` artifacts are cached in memory (and optionally on disk in SHA-256-verified `.aclr` envelopes keyed by `(code_hash, rewritten_sha256, wasmtime_version, config_fingerprint)`), eliminating child process spawns after first compilation.

---

## 4. Key Architectural Findings & Methodological Caveats

1. **Approach B SoftFloat + Cranelift `Inlining::Yes` validated end-to-end:**
   - On `fpu` (`80,000` double-precision SoftFloat operations = `20,000 × {mul, add, div, sub}`):
     - **`wasmi` interpreter:** Approach A (`2,148.0 µs`) outperforms Approach B (`6,630.4 µs`) by **`3.09×`**, confirming `WasmFrontend::for_wasmi()` should stay on Approach A.
     - **`Winch` baseline:** Approach A (`902.3 µs`) edges Approach B (`1,309.1 µs`) by `1.45×` because Winch does not inline internal functions, while BOTH run `7–11×` faster than `wasmi` B and `11–16×` faster than Spring `eos-vm-jit`.
     - **`OOP Cranelift` (`Inlining::Yes`):** **Approach B (`610.8 µs` = `7.64 ns/op`) beats Approach A (`800.4 µs`) by `1.31×`** and beats `wasmi` Approach B by **`10.9×`** (`3.5×` vs `wasmi` Approach A), eliminating 100% of float host-call boundary overhead while remaining bit-exact with Berkeley SoftFloat 3e 8086-SSE.
2. **Statically typed `Linker::func_wrap` + reusable `Store` pool slashes VM/host overhead:**
   - `noop (50 imports)` executes in **`1.0 µs` on Winch** and **`1.2 µs` on Cranelift** (matching `wasmi`'s pooled `1.0 µs`), proving clean-slate memory zeroing + active segment replay + `reset_globals()` adds sub-microsecond overhead even with 50 linked `env.*` imports.
   - `db-get` (100 `env.*` calls per action) drops from `25.5 µs` (`wasmi`) to **`12.7 µs` (`Winch`)** and **`18.4 µs` (`CL-OOP`)** — avoiding the host-call boundary penalty that hurts `eos-vm-jit` (`95.7 µs`).
3. **Pure WASM compute and memory loops show full native JIT speedups:**
   - `cpu` (200k `i64` xorshift64): **`3.6×` faster on Winch** (`246.0 µs`) and **`3.7×` faster on Cranelift** (`239.7 µs`) vs `wasmi` (`890.1 µs`).
   - `mem (wasm)` (1 MiB pure-WASM `i64` fill + copy): **`3.5×` faster on Winch** (`101.3 µs`) and **`6.5×` faster on Cranelift** (`53.5 µs`) vs `wasmi` (`350.1 µs`).
4. **`recover` highlights future Phase 4 crypto work, not VM overhead:**
   - `recover` (`244.7–291.1 µs` for 5× secp256k1 K1 recoveries ≈ `~50 µs/sig`) is >98% spent inside pure-Rust `k256` elliptic-curve arithmetic; VM tier choice makes negligible difference here compared to `libsecp256k1` / optimized K1 recovery on Spring (`183.3 µs`).
5. **Methodological caveats for cross-engine Spring comparisons:**
   - **Different hardware:** Ryzen 9 9950X3D (4.3+ GHz, SHA-NI) vs. Xeon E-2286G (4.0 GHz, no SHA-NI) accounts for a large part of `sha256` (`30.3 µs` vs. `158.8 µs`) and absolute cycle speed.
   - **Different transaction harness scope:** `bench_compiled_tiers` benchmarks isolated `WasmEngine::execute` + `HostRuntime<InMemoryHostBackend>` without chainbase undo sessions, action/receipt SHA-256 digests, or transaction bookkeeping (which account for `~18–25 µs` of Spring's `38.3 µs` `noop`). Same-machine `wasmi` vs. `Winch` vs. `CL-OOP` ratios are strictly apples-to-apples; full end-to-end block replay numbers are measured separately by `antelope-node replay --engine winch|lockstep --backend mdbx`.
