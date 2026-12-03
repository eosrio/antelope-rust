# Phase 2 Stage 2 Performance Report — `wasmi` Store Reuse & CPU-Profile Benchmarks

This report documents the Phase 2 Stage 2 hot-path optimization of `antelope-wasm-wasmi` (`wasmi 2.0.5` reference MVP interpreter) and publishes verified release-mode micro-benchmark measurements side-by-side against bare-metal `AntelopeIO/spring` baselines from `docs/research/phase0-cpu-profile-targets.md`.

---

## 1. Optimization Summary (`antelope-wasm-frontend` + `antelope-wasm-wasmi`)

Prior to Stage 2, every `WasmiEngine::execute()` call allocated a fresh `wasmi::Store`, constructed a new `wasmi::Linker`, registered every `env.*` and `eosio_injection.*` host import, instantiated linear memory from the OS allocator, performed string export lookups (`apply`, memory, Q7 globals), and dropped the entire instance upon return. On production Antelope contracts with 40–60 `env.*` imports and multi-page linear memory, this VM-entry churn cost `~23–65 µs/action` (plus OS allocator/page-fault tail jitter) before a single contract instruction executed.

Stage 2 eliminates this per-action overhead with **zero `unsafe` code** (`#![forbid(unsafe_code)]`) and **100% deterministic clean-slate isolation**:

1. **Synthesized Global Reset & Active Data Capture (`antelope-wasm-frontend`):**
   - `RewrittenModule` now captures `initial_data_segments: Vec<ActiveDataSegment>` (in original W3C WebAssembly instantiation order) and `has_start: bool`.
   - `InternalExportNames` adds a collision-free `reset_globals: Option<String>` export (`() -> ()`, exempt from Q7 call-depth counting) that resets every mutable global in the module—contract mutable globals (including unexported globals such as `__stack_pointer`), Fork #10 spilled-parameter globals, Q7 call-depth globals, and `memory.grow` shrink-tracking globals—back to their exact constant initializers (`MvpConstExpr`) in one zero-allocation call.
2. **Thread-Safe Reusable `wasmi::Store` Instance Pool (`antelope-wasm-wasmi`):**
   - `WasmiPreparedModule` holds an `Arc<Mutex<Vec<CachedInstance>>>` pool shared transparently across clones (including `antelope-chain`'s `PreparedCache`, requiring zero caller changes).
   - `CachedStoreState` is `'static + Send` and caches resolved `Memory`, `Global` (Q7 depth & `mem_bytes`), and `TypedFunc` handles once at instantiation.
   - `env.*` host calls use `wasmi 2.0.5`'s zero-allocation static `TrapCode` pause into `TypedResumableCall::HostTrap` with a 16-slot inline argument buffer (`HostCallArgs::Inline`), dispatching directly against `&mut dyn HostContext` on the caller's Rust stack and resuming in place without allocating or breaking `'static` store lifetimes.
   - `eosio_injection.*` SoftFloat host calls (Approach A) and `_eosio_memory_grow`/`_eosio_memory_size` run directly inside `wasmi`'s fast `func_wrap` path without pausing.
3. **Clean-Slate Isolation Invariants (Verified Before Every Reused `apply()`):**
   - **Linear memory:** All initial linear memory bytes are zeroed (`data.fill(0)`) and all active data segments are replayed in original order.
   - **Positive `memory.grow` discard:** If an action grows backing linear memory (`mem.size() != declared_initial_pages`, even if it later shrinks back via negative `memory.grow`), the `CachedInstance` is discarded on exit rather than returned to the pool—preventing both stale backing pages and false `ShrunkPageAccess` vs `MemoryOutOfBounds` classification leaks.
   - **Negative `memory.grow` shrink reset:** Shrinking within initial pages resets `logical_pages`, `mem_bytes_global`, `shrunk_page_global = -1`, and memory bytes cleanly before the next action.
   - **Mutable globals, Q7 depth, fuel, traps:** `reset_globals()` + dynamic `set_max_depth(invocation.max_call_depth)` + fresh fuel slice run before every reused invocation, regardless of whether the prior action completed, called `env.eosio_exit`, or trapped (`unreachable`, `CallDepthExceeded`, `ShrunkPageAccess`, `DeadlineExceeded`, `HostAbort`).
   - **`start` section fallback:** Modules declaring WebAssembly section 8 (`has_start == true`) bypass pooling and run fresh instantiation so `start` executes on every `apply()`.
   - **`WasmiEngineConfig::reuse_instances: bool`** (default `true`) allows apples-to-apples before/after benchmarking and differential verification.

---

## 2. Reproduction Command & Test Environment

```bash
cargo run --release -p antelope-wasm-wasmi --example bench_cpu_profile
```

| Parameter | Local Benchmark Host (`antelope-rust`) | Spring Reference Host (`phase0-cpu-profile-targets.md`) |
| --- | --- | --- |
| CPU | AMD Ryzen 9 9950X3D (Zen 5, hardware SHA-NI + AVX-512) | Intel Xeon E-2286G 4.0 GHz (Coffee Lake, no SHA-NI) |
| Compiler / Profile | `rustc 1.100.0`, `--release` | LLVM 18, Release (`1.2.2-alcor-testnet.6`) |
| OS | Windows (x86-64) | Ubuntu 24.04 (bare-metal x86-64) |
| Measurement Scope | Isolated `WasmiEngine::execute` + `HostRuntime<InMemoryHostBackend>` (median µs/action) | Full validating-node `controller::log_applied` wall time (untraced µs/tx, incl. chainbase undo, receipt hashing, bookkeeping) |

> **Methodology caveat:** Because the two hosts differ in CPU microarchitecture (Zen 5 with SHA-NI vs. Xeon E-2286G without SHA-NI) and measurement scope (isolated VM+host execution vs. full validating-node transaction pipeline with chainbase undo and receipt hashing), absolute times across the two tables are **not** direct apples-to-apples node comparisons. The **Before vs. After** columns are measured back-to-back on the exact same machine, binary, and contracts; the Spring columns anchor Phase 2 (`wasmi`) against Phase 3 (`Winch` / `Cranelift` + `MDBX`) execution targets.

---

## 3. Verified Release Measurements (Before vs. After & Spring Baselines)

Measured from `cargo run --release -p antelope-wasm-wasmi --example bench_cpu_profile` (median `µs/action`, 7–15 samples × calibrated inner iterations after warmup):

| Workload | Description | `wasmi` Before (`reuse=false`) (µs) | `wasmi` After (`reuse=true`) (µs) | Reuse Speedup | Spring `eos-vm-oc` (µs) | Spring `eos-vm-jit` (µs) | Spring `eos-vm` Interp (µs) | `wasmi` After / Spring Interp |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `noop` | Empty `apply`, 1 page (64 KiB), 0 imports | 2.9 | **0.6** | **4.94×** | 38.3 | 34.4 | 57.4 | 0.01× |
| `noop (50 imports)` | Empty `apply`, 2 pages (128 KiB), 16 KiB data, 50 `env.*` imports | 65.4 | **0.9** | **70.06×** | 38.3 | 34.4 | 57.4 | 0.02× |
| `db-ins` | 20 primary inserts (100 B payload each, `db_store_i64`) | 27.6 | **8.2** | **3.35×** | 46.0 | 68.2 | 277.6 | 0.03× |
| `db-get` | 50 primary lookups (`db_find_i64` + `db_get_i64`, 100 host calls) | 30.8 | **25.7** | **1.20×** | 36.6 | 95.7 | 623.9 | 0.04× |
| `db-iget` | 80 secondary lookups + range scan (`20 × (lowerbound + 3 × next)`) | 69.0 | **44.1** | **1.57×** | 51.8 | 113.8 | 552.4 | 0.08× |
| `sha256` | Host `env.sha256` of 16 KiB × 4 (64 KiB total) | 33.5 | **28.2** | **1.19×** | 158.8 | 236.4 | 1,183.5 | 0.02× |
| `recover` | Host `env.recover_key` × 5 (pure-Rust `k256` secp256k1) | 235.5 | **231.0** | **1.02×** | 183.3 | 223.3 | 324.4 | 0.71× |
| `cpu` | Pure WASM 64-bit xorshift integer loop (200k rounds) | 1,087.6 | **761.8** | **1.43×** | 298.0 | 2,192.5 | 12,491.4 | 0.06× |
| `mem (host)` | Host `env.memset` + `env.memcpy` 64 KiB × 8 | 16.0 | **13.2** | **1.21×** | 185.6 | 779.0 | 8,355.9 | 0.00× |
| `mem (wasm)` | Pure-WASM `i64` store + load/store copy 64 KiB × 8 | 383.6 | **352.5** | **1.09×** | 185.6 | 779.0 | 8,355.9 | 0.04× |
| `fpu (Approach A)` | 20k rounds × 4 `f64` SoftFloat ops (`SoftFloatPlacement::HostCalls`) | 2,109.2 | **2,080.6** | **1.01×** | 3,740.4 | 14,425.9 | 121,704.6 | 0.02× |
| `fpu (Approach B)` | 20k rounds × 4 `f64` SoftFloat ops (`SoftFloatPlacement::InModulePureWasm`) | 6,253.3 | **5,940.2** | **1.05×** | 3,740.4 | 14,425.9 | 121,704.6 | 0.05× |

*(Across repeated release runs on this host, `Before` exhibits noticeable OS allocator/page-fault variance—e.g. `2.0–14.8 µs` on `noop` and `23.1–65.4 µs` on `noop (50 imports)`—whereas `After` stays tightly clustered around `0.5–0.7 µs` on `noop` and `0.9–1.1 µs` on `noop (50 imports)` because pooled linear memory stays resident in L2 cache.)*

---

## 4. Key Findings & Phase 3 Implications

1. **VM-entry overhead is effectively eliminated on production-shaped contracts:**
   On `noop (50 imports)` (matching real CDT contracts like `eosio.token` and `book.alcor` with ~50 `env.*` imports, 128 KiB memory, and 16 KiB active data), Store/Instance reuse cuts VM entry + clean-slate reset from **`23–65 µs` down to `~1.0 µs`** (**`24–70×` speedup**), eliminating both allocator tail latency and the `6–21%` VM-entry bottleneck identified in `phase0-cpu-profile-targets.md`.
2. **Zero-alloc `HostTrap` resumable dispatch scales cleanly to DB-heavy actions:**
   Even with 100 `env.*` host calls (`db-get`: `25.7 µs`) and 80 secondary-index calls (`db-iget`: `44.1 µs`), pooled execution beats fresh instantiation by **`1.20–1.57×`** (`~250 ns` per primary find+get pair including WASM loop, Q7 depth check, memory bounds validation, and `BTreeMap` lookup).
3. **SoftFloat placement split is empirically validated (`Approach A` for `wasmi`, `Approach B` for compiled tiers):**
   On `wasmi`, Approach A (`HostCalls`, **`2,080.6 µs`** for 80,000 `f64` SoftFloat ops ≈ `26.0 ns/op` including loop overhead) is **`2.86×` faster** than Approach B (`InModulePureWasm`, **`5,940.2 µs`**), confirming why `WasmFrontend::for_wasmi()` defaults to Approach A while Phase 3 Wasmtime Winch/Cranelift defaults to Approach B (which already measured `9.81 ns` `f64.div` on Cranelift in Spike 3).
4. **Pure-Rust crypto is competitive with Spring C++:**
   - `sha256` (64 KiB) runs in **`28.2 µs`** (`~2.27 GB/s`) with hardware SHA-NI enabled via `sha2` runtime CPU feature detection (`~5.6×` faster than Spring's non-SHA-NI Xeon baseline, consistent with the `3–4×` SHA-NI prediction in `phase0-cpu-profile-targets.md` §4).
   - `recover` (5× `recover_key`) runs in **`231.0 µs`** (`46.2 µs/sig`) in 100% safe pure-Rust `k256`, within `1.26×` of bare-metal C `libsecp256k1` on OC (`183.3 µs`) and faster than Spring's interpreter baseline (`324.4 µs`).
5. **Compute loops confirm the Phase 3 Winch + out-of-process Cranelift roadmap:**
   `wasmi 2.0.5`'s register-machine interpreter (`auto-dispatch`) runs 200k integer rounds (`cpu`) in **`761.8 µs`** (`~16×` faster than Spring's legacy stack-based `eos-vm` interpreter, even after accounting for ~`1.5–2×` Zen 5 IPC), yet remains **`2.56×` slower than `eos-vm-oc`** (`298.0 µs` on older Xeon hardware — roughly `~4–5×` slower hardware-normalized). Similarly, pure-WASM memory loops (`mem (wasm)`, `352.5 µs`) remain `~2×` slower than `eos-vm-oc` (`185.6 µs`). Phase 3's **Wasmtime Winch baseline + out-of-process Cranelift + static typed `func_wrap` host bindings + `MDBX` zero-copy state backend** will close this remaining compute and multi-million-row DB gap.
