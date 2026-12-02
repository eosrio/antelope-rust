# Phase 0 Spike 3: SoftFloat Placement & Cross-Engine Empirical Benchmark (`spikes/softfloat-bench`)

- **Date:** 2026-12-01
- **Status:** **COMPLETE — GO (Per-Engine Optimal Placement: Approach B for Wasmtime Winch & Cranelift; Approach A + Inline Bitwise for `wasmi`)**
- **Targets Benchmarked:**
  - **Linux x86-64 (WSL2):** 32 logical CPUs, `rustc 1.100.1` (`--release`)
  - **Windows x86-64:** 32 logical CPUs, `rustc 1.100.0` (`--release`)
- **Engines Evaluated (Exact Crate Versions):**
  - **`wasmi 2.0.5`** (`CompilationMode::Eager`, `stable` + `auto-dispatch`, strict WebAssembly 1.0 MVP + `mutable-global`)
  - **`Wasmtime 51.0.0` (`Strategy::Winch`)** (`signals_based_traps(true)`, `table_lazy_init(true)`)
  - **`Wasmtime 51.0.0` (`Strategy::Cranelift`)** (`OptLevel::Speed`, `compiler_inlining(Inlining::Yes)`)
- **Code & Harness:**
  - [`crates/foundations/antelope-softfloat`](../../crates/foundations/antelope-softfloat/src/lib.rs) (`#![no_std]`, zero external dependencies, 58/58 Antelope WASM float ops + `f128` builtins)
  - [`spikes/softfloat-bench`](../../spikes/softfloat-bench/src/main.rs) (`build.rs`, `rewriter.rs`, `engines.rs`, `bench.rs`, `main.rs`)

---

## 1. Executive Summary & Q5 Architectural Verdict

Spike 3 replaced the Phase 0 scaffolding with a complete, `#![no_std]`, zero-dependency pure-Rust SoftFloat 3e (`8086-SSE`) implementation covering **all 58/58** Antelope `eosio_injection.*` floating-point operators plus `f128` (`__addtf3`/`__multf3`) builtins, a real `wasmparser 0.263` → `wasm-encoder 0.263` WASM module rewriter supporting both **Approach A (`HostCalls`)** and **Approach B (`InModulePureWasm`)** alongside **Q7 dynamic call-depth instrumentation**, and a 3-engine empirical benchmark suite executed on both **Linux x86-64 (WSL2)** and **Windows x86-64**, including **20 real deployed mainnet-class contracts** streamed from Spring v8 portable snapshots (`telos-testnet` and `proton-testnet`).

### Headline Findings

1. **Pure-Register, Zero-Memory 58-Op WASM SoftFloat Library (`18.20 KiB`):**
   - Compiling `crates/foundations/antelope-softfloat` directly to `wasm32-unknown-unknown` (`-C target-cpu=mvp -C opt-level=3 -C strip=symbols -C panic=abort -C codegen-units=1 --cfg feature="wasm-exports"`) produces an **`18,640`-byte** strict WebAssembly 1.0 MVP module containing **62 functions** (`58` exported `_eosio_*` ops + `4` internal helpers).
   - Automated bytecode auditing proves **zero imports**, **zero linear-memory loads/stores**, **zero global accesses**, **zero indirect calls**, and **zero floating-point arithmetic instructions** across every reachable function body.
   - Native unit tests (`25/25` green in `0.05 s`) verify bit-exact IEEE-754 + `8086-SSE` behavior across `100,000` random `f32` vectors, `120,000` random `f64` vectors, `10,000` cross-precision `f128` vectors, subnormals, ties-to-even rounding, exact Antelope truncation bounds, and all 18 unquieted signaling-NaN wrappers.

2. **100% Bit-Exact Cross-Engine Consensus & Q7 Call-Depth Parity (`6/6 PASS` on Both OSes):**
   - Across **all 6 `{wasmi 2.0.5, Winch, Cranelift} × {Approach A, Approach B}`** configurations on both Linux x86-64 and Windows x86-64:
     - Realistic DeFi/AMM swap + price-curve kernel (`2,000` swaps): exact match with native `antelope-softfloat` (**`0xba2e12b04eb83946`**).
     - 14-vector Antelope sNaN / `8086-SSE` NaN-payload / signed-zero edge-case suite: exact match with native `antelope-softfloat` (**`0x0e273b562d4ca270`**).
     - **Hardware `f64` fails Antelope consensus on all 3 engines** *and diverges between engines on the same x86-64 CPU* (`wasmi hw-f64` = `0x0e37bb560e327270` vs. `Winch`/`Cranelift hw-f64` = `0x0e37bb56250eb270`), empirically proving SoftFloat is mandatory.
     - **Q7 call-depth parity (`max_depth = 10`):** **6/6 PASS** — executing SoftFloat ops at `depth == max_depth` succeeds (exempted), `depth == max_depth + 1` traps, calling `env.host_noop` at `depth == max_depth` traps, and calling `env.host_noop` at `depth == max_depth - 1` succeeds. Approach B's injected helpers cause **zero** call-depth divergence.

3. **Q5 Placement Verdict — Per-Engine Optimal Selection (Same Crate, Zero Consensus Risk):**
   - **On Wasmtime Cranelift (`OptLevel::Speed + Inlining::Yes`) — Approach B WINS decisively:**
     - Realistic AMM swap kernel: **Approach B is `1.30×` faster on Linux (`503.81` vs. `657.30 ns/step`) and `1.54×` faster on Windows (`430.95` vs. `664.50 ns/step`)** than Approach A.
     - Per-op latency (Linux): Approach B beats Approach A on `f64.add` (`7.09` vs. `9.68 ns`, `1.37×`), `f64.mul` (`7.33` vs. `9.70 ns`, `1.32×`), `f64.div` (`56.85` vs. `129.21 ns`, `2.27×`), `f64.min` (`4.18` vs. `6.95 ns`, `1.66×`), and inline `f64.abs` (`3.05` vs. `6.17 ns`, `2.02×`).
   - **On Wasmtime Winch (Tier 1 single-pass baseline JIT) — Approach B WINS on realistic workloads with negligible compile overhead:**
     - Realistic AMM swap kernel: **Approach B beats Approach A on both OSes (`706.21` vs. `741.37 ns/step` on Linux [`1.05×`]; `626.25` vs. `757.70 ns/step` on Windows [`1.21×`])** while keeping median Winch compile-time delta across 20 real contracts at only **`+10.21%`** (vs. `+7.11%` for Approach A; max `64.64 ms` on Linux).
   - **On `wasmi 2.0.5` (Tier 0 / Fallback Interpreter) — Approach A WINS decisively (`3.40×–3.62×` faster on AMM):**
     - Interpreting multi-iteration pure-WASM SoftFloat loops (`f64.div` `429.67 ns`, `f64.sqrt` `1,124.49 ns`) inside a bytecode VM is dramatically slower than calling compiled native Rust via host dispatch (`f64.div` `151.49 ns`, `f64.sqrt` `101.73 ns`). On the AMM kernel, **Approach A is `3.62×` faster on Linux (`1,205.19` vs. `4,367.54 ns/step`) and `3.40×` faster on Windows (`1,213.65` vs. `4,131.10 ns/step`)** — while inlining the 6 pure-bitwise ops (`abs`/`neg`/`copysign`) STILL wins **`4.28×–5.59×`** even in `wasmi` (`4.28` vs. `18.35 ns` on Linux).
   - **Recommended Production Policy for `antelope-rust`:** Because the on-chain `code_hash` stores the unrewritten contract and SoftFloat lowering is purely a **local compile-time transform** backed by the exact same `antelope-softfloat` crate (proven 6/6 bit-exact across all modes):
     - **Wasmtime Winch (Tier 1) & Wasmtime Cranelift (Tier 2 async AOT):** Use **`SoftFloatPlacement::InModulePureWasm` (Approach B)** — faster execution, zero host-trampoline overhead on float ops, zero `eosio_injection.*` linker surface, and portable self-contained AOT artifacts.
     - **`wasmi 2.0.5` (Fallback / Audit Interpreter):** Use **`SoftFloatPlacement::HostCalls` (Approach A)** (optionally extending to a hybrid mode that inlines the 6 pure-bitwise sign ops while host-calling the remaining 52 ops) — `3.4×–3.6×` faster than pure-WASM interpretation in `wasmi` with zero parity drift.
     - **128-bit `long double` (`env.__*tf*`):** Keep as direct `env.*` Rust host calls delegating to `antelope-softfloat::f128_*` (`44.7–66.1 ns/op` round-trip including linear-memory pointer write/read, vs. `6.2–8.3 ns/op` native Rust).

4. **Real-Contract Rewriter & Compile-Time Impact (20 Top Float-Heavy Deployed Contracts):**
   - **20/20** real contracts from `telos-testnet` (`843` code objects / `474` float-using) and `proton-testnet` (`762` code objects / `312` float-using) rewrote cleanly under both Approach A and Approach B + Q7 call-depth and passed strict `WasmFeatures::MVP | WasmFeatures::MUTABLE_GLOBAL` validation with **zero fallback imports**.
   - **Incremental byte cost of Approach B over Approach A:** median **`+6,826 bytes`** (range `5,383–10,944 B`), adding only **`+3.14` percentage points** of module size (`+15.39%` median total growth vs. `+12.25%` for Approach A, where most growth comes from Q7 call-depth instrumentation across hundreds of contract functions).
   - **Compile-time overhead (Linux x86-64):** Winch median delta **`+10.21%`** (Approach B) vs. **`+7.11%`** (Approach A), staying under `65 ms` even on the largest 548 KiB contract; Cranelift median delta **`+13.61%`** (Approach B) vs. **`+11.46%`** (Approach A), fully absorbed by Tier 2 async background compilation.

---

## 2. Embedded `antelope_softfloat.wasm` Library Audit

`spikes/softfloat-bench/build.rs` compiles `crates/foundations/antelope-softfloat/src/lib.rs` directly via `$RUSTC` (taking ~0.3 s with zero nested `cargo` lock contention):

| Audit Property | Measured Result |
|---|---|
| Target & flags | `wasm32-unknown-unknown`, `-C target-cpu=mvp -C opt-level=3 -C strip=symbols -C panic=abort -C codegen-units=1` |
| Compiled binary size | **`18,640 bytes`** (`18.20 KiB`) for all 58 operations |
| Total functions | `62` (`58` exported `_eosio_*` symbols + `4` internal helpers) |
| External imports | **`0`** |
| Memory loads/stores (`*.load`/`*.store`/`memory.*`) | **`0`** across all 62 functions |
| Global accesses (`global.get`/`global.set`) | **`0`** across all 62 functions (note: eliminating an unreachable division-by-zero panic path in `f32_div` via normalized leading-bit mask removed LLVM's sole `__stack_pointer` reference) |
| Floating-point arithmetic opcodes inside library | **`0`** (100% scalar integer `i32`/`i64` arithmetic; top-level rewriter adapter adds `reinterpret` at entry/exit) |
| `wasmparser` validation (`MVP \| MUTABLE_GLOBAL`) | **PASS** |

---

## 3. Experiment 1: Per-Op Latency (`ns/op`) Across All 3 Engines

Measured over `100,000` data-dependent non-collapsing finite normal iterations per op (median of 3 timed runs after warm-up). All 9 `{engine} × {hw-f64, Approach A, Approach B}` configurations produced bit-identical final checksums on every op (`f64.add` `0x40e046d2aaaa9348`, `f64.mul` `0x3ff80018c522ff97`, `f64.div` `0x3ff7ffe73af690ea`, `f64.sqrt` `0x400fffffffffffff`, `f64.min` `0x3ff4000000000000`, `f64.abs` `0x3ff8000000000000`).

### 3.1 Linux x86-64 (WSL2) — `ns/op`

| Op | Engine | HW `f64` (unsafe) | Approach A (`HostCalls`) | Approach B (`InModulePureWasm`) | Ratio `A / B` (`>1` = B faster) | Overhead `B / HW` |
|---|---|---:|---:|---:|---:|---:|
| **`f64.add`** | `wasmi 2.0.5` | 2.50 | **25.27** | 60.70 | 0.42× | 24.2× |
| **`f64.add`** | `Winch` | 2.35 | **12.78** | 17.99 | 0.71× | 7.6× |
| **`f64.add`** | `Cranelift` | 0.39 | 9.68 | **7.09** | **1.37×** | 18.2× |
| **`f64.mul`** | `wasmi 2.0.5` | 1.48 | **22.10** | 86.56 | 0.26× | 58.4× |
| **`f64.mul`** | `Winch` | 1.49 | **13.34** | 16.72 | 0.80× | 11.2× |
| **`f64.mul`** | `Cranelift` | 0.58 | 9.70 | **7.33** | **1.32×** | 12.6× |
| **`f64.div`** | `wasmi 2.0.5` | 3.61 | **151.49** | 429.67 | 0.35× | 119.1× |
| **`f64.div`** | `Winch` | 3.40 | 135.63 | **91.55** | **1.48×** | 26.9× |
| **`f64.div`** | `Cranelift` | 2.75 | 129.21 | **56.85** | **2.27×** | 20.6× |
| **`f64.sqrt`** | `wasmi 2.0.5` | 8.51 | **101.73** | 1,124.49 | 0.09× | 132.1× |
| **`f64.sqrt`** | `Winch` | 7.91 | **99.64** | 215.37 | 0.46× | 27.2× |
| **`f64.sqrt`** | `Cranelift` | 5.80 | **69.85** | 98.31 | 0.71× | 17.0× |
| **`f64.min`** | `wasmi 2.0.5` | 3.82 | 22.56 | **19.73** | **1.14×** | 5.2× |
| **`f64.min`** | `Winch` | 4.65 | **10.49** | 10.61 | 0.99× | 2.3× |
| **`f64.min`** | `Cranelift` | 2.31 | 6.95 | **4.18** | **1.66×** | 1.8× |
| **`f64.abs`** *(inline)* | `wasmi 2.0.5` | 2.52 | 18.35 | **4.28** | **4.28×** | 1.7× |
| **`f64.abs`** *(inline)* | `Winch` | 4.23 | 10.57 | **5.75** | **1.84×** | 1.4× |
| **`f64.abs`** *(inline)* | `Cranelift` | 1.89 | 6.17 | **3.05** | **2.02×** | 1.6× |

### 3.2 Windows x86-64 — `ns/op`

| Op | Engine | HW `f64` (unsafe) | Approach A (`HostCalls`) | Approach B (`InModulePureWasm`) | Ratio `A / B` (`>1` = B faster) | Overhead `B / HW` |
|---|---|---:|---:|---:|---:|---:|
| **`f64.add`** | `wasmi 2.0.5` | 2.54 | **29.61** | 63.57 | 0.47× | 25.0× |
| **`f64.add`** | `Winch` | 2.35 | **12.41** | 17.23 | 0.72× | 7.3× |
| **`f64.add`** | `Cranelift` | 0.39 | 8.69 | **6.75** | **1.29×** | 17.5× |
| **`f64.mul`** | `wasmi 2.0.5` | 1.49 | **27.75** | 61.34 | 0.45× | 41.3× |
| **`f64.mul`** | `Winch` | 1.48 | 12.81 | **12.54** | **1.02×** | 8.5× |
| **`f64.mul`** | `Cranelift` | 0.58 | 8.34 | **7.14** | **1.17×** | 12.4× |
| **`f64.div`** | `wasmi 2.0.5` | 3.51 | **153.58** | 403.58 | 0.38× | 114.8× |
| **`f64.div`** | `Winch` | 3.36 | 123.66 | **83.81** | **1.48×** | 24.9× |
| **`f64.div`** | `Cranelift` | 2.49 | 120.74 | **55.99** | **2.16×** | 22.5× |
| **`f64.sqrt`** | `wasmi 2.0.5` | 8.45 | **97.72** | 1,133.30 | 0.09× | 134.1× |
| **`f64.sqrt`** | `Winch` | 7.66 | **77.48** | 151.15 | 0.51× | 19.7× |
| **`f64.sqrt`** | `Cranelift` | 5.56 | **67.31** | 97.12 | 0.69× | 17.5× |
| **`f64.min`** | `wasmi 2.0.5` | 3.60 | 25.94 | **18.28** | **1.42×** | 5.1× |
| **`f64.min`** | `Winch` | 4.44 | **9.86** | 10.07 | 0.98× | 2.3× |
| **`f64.min`** | `Cranelift` | 2.13 | 6.57 | **4.15** | **1.58×** | 1.9× |
| **`f64.abs`** *(inline)* | `wasmi 2.0.5` | 3.02 | 24.30 | **4.35** | **5.59×** | 1.4× |
| **`f64.abs`** *(inline)* | `Winch` | 3.91 | 10.09 | **5.44** | **1.85×** | 1.4× |
| **`f64.abs`** *(inline)* | `Cranelift` | 1.70 | 6.00 | **3.06** | **1.96×** | 1.8× |

**Diagnostic Notes on `f64.div` and `f64.sqrt`:**
- **`f64.div` (`2.16×–2.27×` faster in Approach B on Cranelift):** On native x86-64, LLVM lowered the conditional subtraction inside our 63-step restoring loop to a branch (~30 mispredictions per division ≈ `~120 ns`), whereas on `wasm32-unknown-unknown` LLVM emitted a branchless WASM `select`, which Cranelift lowered to branchless `cmov` (`56.0–56.9 ns`).
- **Phase 1 optimization opportunity:** Replacing 63-step restoring `f64_div` and `f64_sqrt` in `antelope-softfloat` with Berkeley SoftFloat 3e's `u32` reciprocal-estimate (`approxRecip32_1` / `approxRecipSqrt32_1`) + 2-iteration Newton-Raphson refinement will drop both `f64.div` and `f64.sqrt` to `~15–25 ns/op` under Cranelift Approach B (`3×–4×` faster than Spike 3's restoring baseline).

### 3.3 128-Bit `long double` (`env.__addtf3` / `env.__multf3`) — Native Rust vs. WASM Host-Call ABI

Measured over `20,000` iterations using Antelope's exact linear-memory pointer return ABI (`(ret_ptr: i32, la: i64, ha: i64, lb: i64, hb: i64) -> ()` + `i64.load` × 2):

| Op | Execution Path | Linux x86-64 (`ns/op`) | Windows x86-64 (`ns/op`) | Bit-Exact Checksum |
|---|---|---:|---:|---|
| **`f128.add` (`__addtf3`)** | Native Rust (`antelope-softfloat`) | 7.31 | 7.13 | `0xeaa10a6800000978` |
| **`f128.add` (`__addtf3`)** | `wasmi 2.0.5` host call | 46.85 | 45.44 | `0xeaa10a6800000978` |
| **`f128.add` (`__addtf3`)** | `Winch` host call | 50.15 | 49.77 | `0xeaa10a6800000978` |
| **`f128.add` (`__addtf3`)** | `Cranelift` host call | 49.24 | 50.09 | `0xeaa10a6800000978` |
| **`f128.mul` (`__multf3`)** | Native Rust (`antelope-softfloat`) | 8.32 | 6.18 | `0x2d52c7a2c1ea57ce` |
| **`f128.mul` (`__multf3`)** | `wasmi 2.0.5` host call | 44.66 | 45.11 | `0x2d52c7a2c1ea57ce` |
| **`f128.mul` (`__multf3`)** | `Winch` host call | 66.07 | 54.21 | `0x2d52c7a2c1ea57ce` |
| **`f128.mul` (`__multf3`)** | `Cranelift` host call | 50.59 | 58.34 | `0x2d52c7a2c1ea57ce` |

The WASM-to-host transition + guest linear-memory lookup & 16-byte write adds `~39–52 ns` per `f128` call across all three engines. Because `f128` builtins are already `env.*` compiler-runtime imports in Antelope (not WASM opcodes), keeping them as direct Rust host calls into `antelope-softfloat` is optimal.

---

## 4. Experiment 2: Realistic DeFi/AMM Swap Kernel, sNaN Consensus & Q7 Call-Depth Parity

The AMM contract (`937 B` unrewritten; `1,807 B` Approach A + Q7; `10,602 B` Approach B + Q7) executes `2,000` alternating constant-product swaps (`compute_swap_step` internal helper + `f64.load`/`f64.store` reserves + `env.host_noop` + 12 distinct `f64` ops: `add`, `sub`, `mul`, `div`, `sqrt`, `min`, `max`, `abs`, `floor`, `trunc`, `lt`, `i64_to_f64`, `f64_trunc_i64s`) plus the 14-vector sNaN/NaN-payload suite and the recursive Q7 call-depth probe (`max_depth = 10`).

### 4.1 AMM Swap Kernel Throughput & Bit-Exact Parity (`2,000` Swaps)

| Engine | Mode | Module Size | Linux `compile` | Linux `ns/step` | Windows `ns/step` | AMM Checksum (`ref = 0xba2e12b04eb83946`) | sNaN Checksum (`ref = 0x0e273b562d4ca270`) | Q7 Depth Parity |
|---|---|---:|---:|---:|---:|---|---|---|
| `wasmi 2.0.5` | `hw-f64` *(unsafe)* | 937 B | 0.23 ms | 64.16 | 50.70 | MATCH | **FAIL (`0x0e37bb560e327270`)** | n/a |
| `wasmi 2.0.5` | **Approach A (`HostCalls`)** | 1,807 B | 0.14 ms | **1,205.19** | **1,213.65** | **EXACT** | **EXACT** | **PASS (4/4)** |
| `wasmi 2.0.5` | Approach B (`InModule`) | 10,602 B | 0.30 ms | 4,367.54 | 4,131.10 | **EXACT** | **EXACT** | **PASS (4/4)** |
| `Winch` | `hw-f64` *(unsafe)* | 937 B | 1.88 ms | 24.73 | 23.30 | MATCH | **FAIL (`0x0e37bb56250eb270`)** | n/a |
| `Winch` | Approach A (`HostCalls`) | 1,807 B | 2.14 ms | 741.37 | 757.70 | **EXACT** | **EXACT** | **PASS (4/4)** |
| `Winch` | **Approach B (`InModule`)** | 10,602 B | 3.30 ms | **706.21** | **626.25** | **EXACT** | **EXACT** | **PASS (4/4)** |
| `Cranelift` | `hw-f64` *(unsafe)* | 937 B | 1.47 ms | 13.88 | 14.10 | MATCH | **FAIL (`0x0e37bb56250eb270`)** | n/a |
| `Cranelift` | Approach A (`HostCalls`) | 1,807 B | 2.62 ms | 657.30 | 664.50 | **EXACT** | **EXACT** | **PASS (4/4)** |
| `Cranelift` | **Approach B (`InModule`)** | 10,602 B | 26.42 ms | **503.81** | **430.95** | **EXACT** | **EXACT** | **PASS (4/4)** |

**Key Observations:**
- **Cranelift Approach B is the fastest consensus-exact configuration** (`503.81 ns/step` Linux / `430.95 ns/step` Windows — `1.30×–1.54×` faster than Cranelift Approach A, and `2.39×–2.82×` faster than `wasmi` Approach A).
- **Winch Approach B beats Winch Approach A** (`1.05×` Linux / `1.21×` Windows) while compiling the entire 10.6 KiB rewritten module in **`3.30 ms`** (vs. `26.42 ms` for Cranelift), confirming the Tier 1 Winch + Tier 2 Cranelift AOT architecture from Spike 2.
- **Unrewritten hardware `f64` breaks consensus two ways:** (1) hardware quiets sNaNs on `min`/`max`/`ceil`/`floor`/`trunc`/`nearest` where Antelope's `softfloat.cpp` returns them unquieted, and (2) `wasmi` (`0x0e37bb560e327270`) and `Wasmtime` (`0x0e37bb56250eb270`) diverge even from each other on identical x86-64 hardware.

---

## 5. Experiment 3: Real Deployed Contract Rewriter & Compile-Time Overhead

Streamed directly from local Spring v8 portable snapshots using `hyperion-snapshot` (all `eosio::chain::code_object` rows deduplicated by `code_hash`):
- **`telos-testnet`:** `843` unique code objects scanned, `474` float-using (`56.2%`), top 10 float-heaviest benchmarked.
- **`proton-testnet`:** `762` unique code objects scanned, `312` float-using (`40.9%`), top 10 float-heaviest benchmarked.

All **20/20** contracts rewrote with Q7 call-depth enabled and passed strict `WasmFeatures::MVP | WasmFeatures::MUTABLE_GLOBAL` validation under both Approach A and Approach B (**0 failures**, **0 unimplemented-op fallbacks**).

### 5.1 Aggregate Overhead Summary Across All 20 Real Contracts

| Metric | Linux x86-64 (WSL2) | Windows x86-64 |
|---|---|---|
| Module size delta — Approach A (+ Q7) | median **`+12.25%`** (range `+7.52%` to `+30.67%`) | median **`+12.25%`** (identical bytes) |
| Module size delta — Approach B (+ Q7) | median **`+15.39%`** (range `+9.47%` to `+36.33%`) | median **`+15.39%`** (identical bytes) |
| **Incremental bytes of Approach B over Approach A** | median **`+6,826 B`** (range `+5,383 B` to `+10,944 B`) | median **`+6,826 B`** (identical bytes) |
| Winch compile delta — Approach A | median **`+7.11%`** | median **`+11.50%`** |
| **Winch compile delta — Approach B** | median **`+10.21%`** (max **`64.64 ms`**) | median **`+12.16%`** (max **`118.49 ms`**) |
| Cranelift compile delta — Approach A | median **`+11.46%`** | median **`+8.52%`** |
| **Cranelift compile delta — Approach B** | median **`+13.61%`** (max **`1,743.36 ms`**) | median **`+16.29%`** (max **`1,822.50 ms`**) |
| `wasmi 2.0.5` eager compile (orig / A / B median) | `4.48` / `5.68` / `5.40 ms` | `4.28` / `5.60` / `5.45 ms` |

### 5.2 Per-Contract Breakdown — Linux x86-64 (WSL2), Median of 3 Cold Compiles

| Network | `code_hash` (12-hex) | Orig Size | Float Ops (Uniq) | `f128` Imp | A Bytes (`Δ%`) | B Bytes (`Δ%`) | B Funcs (Inline) | Winch Orig / A / B (ms) | Cranelift Orig / A / B (ms) | `wasmi` Orig / A / B (ms) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `telos-testnet` | `c79133b98fbc` | 443,519 | 783 (22) | 0 | 508,547 (+14.7%) | 516,065 (+16.4%) | 22 (76) | 49.5 / 64.6 / **54.5** | 1387.4 / 1430.6 / **1317.5** | 9.3 / 10.1 / 10.5 |
| `telos-testnet` | `daa413353879` | 106,726 | 783 (34) | 14 | 122,723 (+15.0%) | 133,667 (+25.2%) | 35 (34) | 13.5 / 17.1 / **16.7** | 197.6 / 227.7 / **267.8** | 2.0 / 2.5 / 2.9 |
| `telos-testnet` | `9a55dda371b6` | 395,933 | 745 (22) | 0 | 443,819 (+12.1%) | 451,400 (+14.0%) | 22 (72) | 41.9 / 38.4 / **38.7** | 803.2 / 992.5 / **880.1** | 6.9 / 8.2 / 8.0 |
| `telos-testnet` | `2904176ba476` | 216,938 | 595 (39) | 17 | 244,375 (+12.6%) | 255,163 (+17.6%) | 39 (17) | 21.5 / 25.4 / **28.7** | 534.7 / 604.7 / **771.4** | 5.2 / 8.5 / 7.2 |
| `telos-testnet` | `22be3262001e` | 185,776 | 458 (21) | 17 | 208,691 (+12.3%) | 215,050 (+15.8%) | 21 (35) | 25.9 / 29.2 / **27.3** | 391.5 / 419.1 / **463.7** | 3.9 / 4.3 / 5.4 |
| `telos-testnet` | `7b4951107233` | 402,049 | 406 (32) | 14 | 441,348 (+9.8%) | 451,103 (+12.2%) | 32 (12) | 51.5 / 57.5 / **64.6** | 932.8 / 1091.8 / **1134.2** | 7.3 / 8.5 / 8.4 |
| `telos-testnet` | `cd36054427d1` | 112,756 | 398 (29) | 17 | 128,373 (+13.9%) | 137,709 (+22.1%) | 30 (8) | 14.6 / 13.6 / **12.9** | 273.3 / 321.1 / **349.2** | 2.1 / 2.5 / 2.6 |
| `telos-testnet` | `b1a8a96b2919` | 548,517 | 394 (33) | 17 | 592,869 (+8.1%) | 600,449 (+9.5%) | 33 (12) | 56.1 / 68.4 / **63.0** | 1544.0 / 1592.4 / **1518.9** | 11.5 / 11.0 / 11.1 |
| `telos-testnet` | `0590486e024e` | 398,998 | 380 (32) | 0 | 428,997 (+7.5%) | 438,779 (+10.0%) | 34 (8) | 58.5 / 57.8 / **55.0** | 1071.6 / 1232.9 / **1072.3** | 8.3 / 8.7 / 10.3 |
| `telos-testnet` | `ebb06e073d95` | 375,933 | 378 (23) | 17 | 407,715 (+8.5%) | 414,413 (+10.2%) | 23 (18) | 38.5 / 38.4 / **40.6** | 654.7 / 749.2 / **716.3** | 8.1 / 9.6 / 8.4 |
| `proton-testnet` | `a42f32754704` | 156,139 | 775 (24) | 0 | 191,994 (+23.0%) | 200,938 (+28.7%) | 24 (8) | 52.2 / 59.7 / **60.0** | 1477.8 / 1474.5 / **1743.4** | 4.4 / 5.9 / 5.4 |
| `proton-testnet` | `fe35b2e946f4` | 113,972 | 599 (20) | 0 | 148,927 (+30.7%) | 155,373 (+36.3%) | 20 (4) | 24.5 / 25.3 / **26.2** | 738.2 / 842.8 / **858.5** | 2.6 / 3.4 / 3.5 |
| `proton-testnet` | `15809d56fe17` | 366,743 | 451 (22) | 17 | 419,210 (+14.3%) | 425,951 (+16.1%) | 22 (44) | 36.4 / 41.5 / **40.2** | 885.1 / 882.9 / **966.4** | 8.0 / 8.6 / 9.9 |
| `proton-testnet` | `72db6a43929a` | 213,223 | 450 (16) | 0 | 239,698 (+12.4%) | 245,324 (+15.1%) | 16 (27) | 20.3 / 22.0 / **23.1** | 494.6 / 530.8 / **541.4** | 3.9 / 4.5 / 5.1 |
| `proton-testnet` | `bba3fb1c97b7` | 286,639 | 419 (25) | 17 | 319,830 (+11.6%) | 326,740 (+14.0%) | 25 (7) | 29.6 / 31.3 / **34.4** | 649.8 / 593.5 / **634.5** | 4.9 / 8.2 / 7.4 |
| `proton-testnet` | `10605f0097e0` | 177,239 | 408 (20) | 17 | 198,414 (+11.9%) | 204,544 (+15.4%) | 20 (22) | 19.5 / 19.5 / **20.7** | 416.2 / 444.4 / **483.4** | 3.3 / 3.6 / 3.7 |
| `proton-testnet` | `bdf0580713b5` | 183,270 | 400 (20) | 17 | 200,816 (+9.6%) | 206,727 (+12.8%) | 20 (7) | 17.8 / 18.5 / **19.1** | 266.7 / 292.9 / **283.9** | 3.2 / 3.7 / 3.9 |
| `proton-testnet` | `3b8d8e60bbc7` | 170,653 | 385 (16) | 17 | 191,407 (+12.2%) | 196,897 (+15.4%) | 16 (21) | 15.2 / 17.0 / **16.9** | 379.8 / 466.9 / **461.0** | 4.6 / 5.5 / 4.0 |
| `proton-testnet` | `a8b4dcf5ba46` | 96,942 | 358 (16) | 0 | 111,941 (+15.5%) | 117,324 (+21.0%) | 16 (10) | 12.5 / 13.0 / **15.3** | 226.4 / 237.8 / **251.5** | 1.9 / 2.7 / 2.6 |
| `proton-testnet` | `0ad2e13f5b54` | 154,046 | 343 (21) | 17 | 170,281 (+10.5%) | 176,338 (+14.5%) | 21 (4) | 15.6 / 15.7 / **16.4** | 302.9 / 346.0 / **392.8** | 2.8 / 3.3 / 3.6 |

---

## 6. Operational Footguns & Phase 1 Engineering Recommendations

1. **Always Enable `wasmi` `"stable"` + `"auto-dispatch"` Features:** Spike 3 empirically discovered that configuring `wasmi 2.0.5` with `default-features = false` without `"auto-dispatch"` forces LLVM tail-call interpreter dispatch even in unoptimized debug builds (where sibling-call TCO is inactive), causing immediate native stack overflows during `cargo test`. Production `crates/execution/antelope-wasm-wasmi` must always retain `auto-dispatch` so debug builds use the portable dispatch loop while release builds use LLVM tail-call dispatch.
2. **Wasmtime Winch Requires `table_lazy_init(true)` + `signals_based_traps(true)`:** Confirmed during Spike 3 engine initialization on Wasmtime 51.0.0.
3. **Phase 1 `antelope-softfloat` Performance Upgrade (`f64_div` / `f64_sqrt`) & C Oracle Conformance:**
   - Replace the 63-step restoring `f64_div` and `f64_sqrt` loops with Berkeley SoftFloat 3e's `u32` reciprocal-estimate (`approxRecip32_1` / `approxRecipSqrt32_1`) + Newton-Raphson refinement to cut `f64.div` and `f64.sqrt` latency by `3×–4×` in Approach B.
   - Add the remaining `f128` compiler-runtime builtins (`__divtf3`, conversions `__fixtf*`/`__float*tf`/`__extend*`/`__trunc*`) and differentially fuzz all 58 + 26 functions against Spring's compiled `AntelopeIO/berkeley-softfloat-3` C library in `antelope-conformance`.
4. **Hybrid Placement Option for `wasmi`:** In Phase 1, `antelope-wasm-frontend` can expose a 3rd `SoftFloatPlacement::HybridBitwiseHostCalls` (inline the 6 pure-bitwise ops + host-call the remaining 52 ops) specifically for `wasmi`, combining Approach B's `4.3×–5.6×` win on `abs`/`neg`/`copysign` with Approach A's `3.4×–3.6×` win on arithmetic loops.

---

## 7. Reproducibility & Verification Commands

```bash
# Fast parity & unit test gates (all 3 engines, AMM + sNaN + Q7 call-depth, 58/58 SoftFloat audit)
cargo test --release -p antelope-softfloat -p softfloat-bench
cargo test -p antelope-softfloat -p softfloat-bench

# Quick live CLI cross-engine parity check (no long loops)
cargo run --release -p softfloat-bench -- --verify-only

# Full benchmark suite with real Spring v8 snapshots
cargo run --release -p softfloat-bench -- \
  --iterations 100000 --f128-iterations 20000 --amm-steps 2000 \
  --snapshot <path-to-spring-v8-snapshot.bin.zst> --top-contracts 10 --compile-samples 3
```
