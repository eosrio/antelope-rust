# Phase 0 Spike 2: Wasmtime Winch Empirical Viability Report

**Date:** 2026-12-01  
**Target Crate:** `spikes/winch-probe` (`cargo run --release -p winch-probe -- --test all --arch-report --epoch-trials 100`)  
**Engine Tested:** `wasmtime = "51.0.0"` (`winch-codegen v51.0.0`, `cranelift-codegen v0.138.0`, `default-features = false`, features: `std`, `runtime`, `cranelift`, `winch`, `wat`, `anyhow`)  
**Environments Tested (3 OSes × 2 ISAs):**

| Environment | ISA | OS / Kernel | CPU | Logical CPUs | Rust Toolchain |
| :--- | :---: | :--- | :--- | :---: | :--- |
| **Linux x86-64 (WSL2)** | `x86_64` | Linux 6.18.58 (WSL2) | AMD Ryzen 9 9950X3D | 32 | `rustc 1.100.1` |
| **Windows x86-64** | `x86_64` | Windows NT 10.0 | AMD Ryzen 9 9950X3D | 32 | `rustc 1.100.0` |
| **macOS aarch64 (Apple M5)** | `aarch64` | macOS 27.3 | Apple M5 | 10 | `rustc 1.99.1` |

---

## Executive Summary & Go/Pivot Verdicts

Every single empirical probe passed (`all_passed: true`) across **all three platforms** (`Linux x86-64`, `Windows x86-64`, and `macOS aarch64`). Spike 2 settles all four Phase 0 architecture questions for Wasmtime Winch and surfaced **two critical production implementation requirements** (`async_stack_size` coupling and `memory.size` high-water-mark desync) before Phase 1 runtime work starts.

| Probe | Core Phase 0 Question | Empirical Outcome | Verdict |
| :--- | :--- | :--- | :---: |
| **1. `epochs`** | Does Winch support `epoch_interruption` on x86-64 & aarch64 despite stale Wasmtime rustdoc? | **1,200 / 1,200 (100%)** timed interruptions cleanly returned `Trap::Interrupt` on both tight loops and loop-free mutual recursion; **120 / 120 (100%)** concurrent multi-thread isolation pairs had **0 false kills** | **GO** |
| **2. `stack`** | What `max_wasm_stack` prevents premature native stack overflow on Antelope's worst-case legal call chains (`251` and `1024` × `8 KiB` locals)? | Winch uses `~8,289 B/frame` (`x86_64`) and `~8,304 B/frame` (`aarch64`), packing `i32` locals at 4 B/local. Min passing stack: **`2,032 KiB`** (`depth=251`), **`8,288–8,304 KiB`** (`depth=1024`). **Discovered gotcha:** Wasmtime 51.0.0 rejects `max_wasm_stack > 2 MiB` unless `Config::async_stack_size` is raised alongside it (even with `async` feature disabled!) | **GO** *(with mandatory `async_stack_size` sizing)* |
| **3. `compile-dos`** | Does Winch maintain linear compile latency on adversarial CFG / `br_table` / phi-node modules where Cranelift degrades? | Winch compiled every adversarial 152 KiB–1.05 MiB bomb in **`6.8–47.9 ms`**, whereas Cranelift spiked to **`4.55–6.88 seconds`** on a 173 KiB nested-block module (**`240×–473×` slower than Winch**!) | **GO** *(Winch inline; Cranelift strictly out-of-process)* |
| **4. `memory-shrink`** | Can a custom OS-protected `LinearMemory` reproduce Antelope's signed-negative `memory.grow` under Winch (`signals_based_traps=true`)? | **100% functional** across `mmap`/`mprotect(PROT_NONE)` (Linux x86-64 & macOS aarch64) and `VirtualAlloc`/`VirtualProtect(PAGE_NOACCESS)` (Windows x86-64): shrunk loads/stores trap cleanly as `Trap::MemoryOutOfBounds`, re-grown pages zero-fill. **Caveat verified:** Wasmtime's internal `memory.size` stays at the high-water mark (`4` vs. logical `2`), requiring rewriter interception of `memory.size` and host slice clamping | **GO (Conditional on Spike 1 Census)** *(use interpreter fallback if negative `memory.grow` is absent/rare on-chain; custom `LinearMemory` is proven viable if needed)* |

---

## 1. Probe 1 (`epochs`): Winch Epoch Interruption & Multi-Thread Isolation

### Setup
- Engine configured with `Strategy::Winch`, `epoch_interruption(true)`, `signals_based_traps(true)`, `table_lazy_init(true)`.
- Dedicated `1 ms` ticker thread calling `engine.increment_epoch()`.
- Two distinct adversarial workloads tested for `5 ms` and `10 ms` deadlines (`100` trials each = `400` trials per platform):
  1. **`tight_infinite_loop`:** `(loop $l (br $l))` — exercises Winch's loop-header epoch check (`winch-codegen/src/visitor.rs::visit_loop`).
  2. **`mutual_recursion_no_loops`:** binary-branching mutual recursion `$a(30) <-> $b(29)` with **zero loop opcodes** (peak depth 31 frames, ~2.1B function entries) — proves Winch emits epoch checks in function prologues (`maybe_emit_epoch_check`).
- Concurrent isolation: `20` pairs per mode running an overdue infinite-loop contract (`deadline = 5 ms`) concurrently against a healthy finite compute contract (`deadline = 500 ms`, verified deterministic checksum), testing both:
  - **Shared `Engine`** with independent per-`Store` deadlines (`store.set_epoch_deadline(N)`).
  - **Isolated per-thread `Engine`** (independent epoch counters).

### Measured Latency & Interruption Results (`100` trials per cell)

| Platform | Workload | Deadline | Interrupted (`Trap::Interrupt`) | Wall p50 (µs) | Wall p95 (µs) | Wall p99 (µs) | Wall Max (µs) | Overshoot p50 / p95 / p99 (µs) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Linux x86-64 (WSL2)** | `tight_infinite_loop` | 5 ms | **100 / 100** | 4,978 | 5,003 | 5,007 | 5,012 | **0 / 3 / 7** |
| **Linux x86-64 (WSL2)** | `tight_infinite_loop` | 10 ms | **100 / 100** | 9,974 | 9,997 | 10,012 | 10,059 | **0 / 0 / 12** |
| **Linux x86-64 (WSL2)** | `mutual_recursion_no_loops` | 5 ms | **100 / 100** | 4,981 | 5,009 | 5,016 | 5,018 | **0 / 9 / 16** |
| **Linux x86-64 (WSL2)** | `mutual_recursion_no_loops` | 10 ms | **100 / 100** | 9,972 | 18,975 | 27,554 | 27,685 | 0 / 8,975 / 17,554 *(WSL2 host preemption)* |
| **Windows x86-64** | `tight_infinite_loop` | 5 ms | **100 / 100** | 4,985 | 7,673 | 15,620 | 19,121 | 0 / 2,673 / 10,620 |
| **Windows x86-64** | `tight_infinite_loop` | 10 ms | **100 / 100** | 9,970 | 10,571 | 14,709 | 16,820 | 0 / 571 / 4,709 |
| **Windows x86-64** | `mutual_recursion_no_loops` | 5 ms | **100 / 100** | 4,972 | 5,022 | 5,117 | 7,480 | **0 / 22 / 117** |
| **Windows x86-64** | `mutual_recursion_no_loops` | 10 ms | **100 / 100** | 9,969 | 12,283 | 15,856 | 23,484 | 0 / 2,283 / 5,856 |
| **macOS aarch64 (M5)** | `tight_infinite_loop` | 5 ms | **100 / 100** | 4,998 | 5,008 | 9,861 | 18,161 | **0 / 8 / 4,861** |
| **macOS aarch64 (M5)** | `tight_infinite_loop` | 10 ms | **100 / 100** | 9,994 | 10,002 | 11,206 | 22,543 | **0 / 2 / 1,206** |
| **macOS aarch64 (M5)** | `mutual_recursion_no_loops` | 5 ms | **100 / 100** | 4,998 | 5,004 | 5,015 | 20,367 | **0 / 4 / 15** |
| **macOS aarch64 (M5)** | `mutual_recursion_no_loops` | 10 ms | **100 / 100** | 9,996 | 10,003 | 12,197 | 13,854 | **0 / 3 / 2,197** |

*(Measured ticker mean interval: `1,029.9 µs` on Linux WSL2, `1,044.0 µs` on Windows, `1,017.0 µs` on macOS M5. Note that p50 wall time sits just below 5,000 / 10,000 µs because a new `Store` starts mid-tick between ticker increments, while reaction time after the deadline-crossing epoch tick is single-digit microseconds on both Linux x86-64 and macOS aarch64.)*

### Concurrent Multi-Thread Isolation (`20` pairs per mode per platform)

| Platform | Mode | Overdue Interrupted | Healthy Completed | False Kills | Checksum Consistent |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **Linux x86-64 (WSL2)** | Shared `Engine`, per-`Store` deadlines | 20 / 20 | 20 / 20 | **0** | `true` |
| **Linux x86-64 (WSL2)** | Isolated `Engine` per thread | 20 / 20 | 20 / 20 | **0** | `true` |
| **Windows x86-64** | Shared `Engine`, per-`Store` deadlines | 20 / 20 | 20 / 20 | **0** | `true` |
| **Windows x86-64** | Isolated `Engine` per thread | 20 / 20 | 20 / 20 | **0** | `true` |
| **macOS aarch64 (M5)** | Shared `Engine`, per-`Store` deadlines | 20 / 20 | 20 / 20 | **0** | `true` |
| **macOS aarch64 (M5)** | Isolated `Engine` per thread | 20 / 20 | 20 / 20 | **0** | `true` |

### Key Conclusions (`epochs`)
1. **Wasmtime's stale rustdoc is empirically refuted on BOTH x86-64 and aarch64.** Winch in `wasmtime 51.0.0` reliably emits and enforces epoch checks at both loop back-edges and function prologues (`1,200 / 1,200` clean `Trap::Interrupt` outcomes, `0` hangs, `0` misclassified traps).
2. **Per-`Store` deadlines on a shared `Engine` isolate overdue vs. healthy threads cleanly** (`60 / 60` pairs, `0` false kills). This lets read-only RPC worker pools share compiled `Module`s safely with independent per-request epoch deadlines while the block-application thread can still keep its own dedicated `Engine` if desired to avoid sharing an atomic epoch cache line with RPC traffic.
3. Because Wasmtime's upstream test suite still lacks Winch epoch tests, `antelope-wasm-wasmtime` must retain an automated regression test identical to `spikes/winch-probe/src/epochs.rs` on every Wasmtime version bump.

---

## 2. Probe 2 (`stack`): Worst-Case Antelope Native Stack Sizing

### Setup
Mirrors `AntelopeIO/spring` `unittests/wasm_config_tests.cpp:491-545`:
- Depths tested: **`251`** (Antelope default `max_call_depth`) and **`1,024`** (Spring's governance stress test at `wasm_config_tests.cpp:538`).
- Three `8 KiB`-per-frame local layouts:
  1. `1024_x_i64_8192B` (`1,024 × i64` = `8,192 B` locals)
  2. `2046_x_i32_8184B_spring_exact` (`2,046 × i32` = `8,184 B` locals — exact `wasm_config_tests.cpp:504` shape)
  3. `1024_x_i64_all_live_8192B` (all `1,024 × i64` written before recursion and XOR-folded after recursion)
- Swept across `max_wasm_stack` values `[512 KiB, 2 MiB, 4 MiB, 8 MiB, 16 MiB, 32 MiB]` plus binary search to `16 KiB` granularity on a dedicated `48 MiB` OS worker thread.

### Critical Production Gotcha Discovered
Even with Wasmtime's `async` Cargo feature **disabled** (`default-features = false`), `wasmtime 51.0.0` (`config.rs:2729-2730`) unconditionally rejects `Engine::new(&cfg)` with:
```text
max_wasm_stack size cannot exceed the async_stack_size
```
whenever `max_wasm_stack > 2 MiB` (the hardcoded default `async_stack_size = 2 << 20`), unless **`config.async_stack_size(max_wasm_stack)`** is also called! This was verified `true` on all three platforms (`requires_matching_async_stack_size: true`).

### Measured Minimum Passing `max_wasm_stack` (KiB) & Frame Size (Bytes/Frame)

| Engine | Local Shape | Target Depth | Linux x86-64 Min KiB (B/frame) | Windows x86-64 Min KiB (B/frame) | macOS aarch64 Min KiB (B/frame) | `512 KiB` Default | `2 MiB` | `4 MiB` | `8 MiB` | `16 MiB` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Winch** | `1024_x_i64_8192B` | 251 | **2,032** (8,289) | **2,032** (8,289) | **2,032** (8,289) | FAIL (`StackOverflow`) | PASS | PASS | PASS | PASS |
| **Winch** | `2046_x_i32_8184B_spring_exact` | 251 | **2,032** (8,289) | **2,032** (8,289) | **2,032** (8,289) | FAIL (`StackOverflow`) | PASS | PASS | PASS | PASS |
| **Winch** | `1024_x_i64_all_live_8192B` | 251 | **2,032** (8,289) | **2,032** (8,289) | **2,032** (8,289) | FAIL (`StackOverflow`) | PASS | PASS | PASS | PASS |
| **Winch** | `1024_x_i64_8192B` | 1,024 | **8,272** (8,272) | **8,272** (8,272) | **8,288** (8,288) | FAIL | FAIL | FAIL | FAIL | **PASS** |
| **Winch** | `2046_x_i32_8184B_spring_exact` | 1,024 | **8,256** (8,256) | **8,256** (8,256) | **8,272** (8,272) | FAIL | FAIL | FAIL | FAIL | **PASS** |
| **Winch** | `1024_x_i64_all_live_8192B` | 1,024 | **8,288** (8,288) | **8,288** (8,288) | **8,304** (8,304) | FAIL | FAIL | FAIL | FAIL | **PASS** |
| **Cranelift** | *(all 3 shapes)* | 251 / 1,024 | 80 (80–326) | 80 (80–326) | 80 (80–326) | PASS | PASS | PASS | PASS | PASS |

*(Cranelift folded/rematerialized pure-expression locals into `~80 B/frame`, whereas Winch's single-pass register allocator unconditionally materializes every declared local slot in the frame — giving the true upper bound needed for consensus safety.)*

### Key Conclusions (`stack`)
1. **Winch packs `i32` locals at 4 bytes/slot (NOT 8 bytes/slot!)** on both x86-64 and aarch64: `2,046 × i32` (`8,184 B`) uses `8,256–8,272 B/frame`, slightly *less* than `1,024 × i64` (`8,272–8,288 B/frame`). Native prologue/alignment overhead is only **`~72–112 B/frame`** (`+16 B/frame` on `aarch64` for 16-byte SP alignment and saved `x29`/`x30`).
2. **Wasmtime's default `max_wasm_stack` (`512 KiB`) fails at `depth = 251`**, and even `8 MiB` fails at `depth = 1,024` (`8,288–8,304 KiB` required).
3. **Production sizing formula for `antelope-wasm-wasmtime`:**
   - Compute `required = (max_call_depth + 32) * (max_func_local_bytes + 1024)` (accounting for injected SoftFloat leaf helpers + prologue/spill headroom), double for safety margin, and set **both**:
     - `config.max_wasm_stack(stack_bytes)`
     - `config.async_stack_size(stack_bytes)`
     - Dedicated OS execution thread stack `>= stack_bytes + 8 MiB` (e.g., `16 MiB` thread stack for default `depth=251` with `4–8 MiB` `max_wasm_stack`; `32 MiB` thread stack with `16–20 MiB` `max_wasm_stack` if governance raises `max_call_depth` to `1,024`).
   - Re-check this formula whenever governance executes `set_wasm_parameters_packed`.

---

## 3. Probe 3 (`compile-dos`): Winch vs. Cranelift Compile-Time Linearity

### Setup
Programmatically generated five valid single-function WebAssembly modules (`152 KiB` to `1.05 MiB`) via `wasm-encoder` targeting known optimizing-compiler non-linearities while remaining legal under Antelope's `wasm_config` (`max_nested_structures = 1024`, `max_section_elements = 8192`, `max_code_bytes = 20 MiB`):
1. **`deep-nesting-if-block` (`172,844 B`):** nested `if` ladders of depth `512` × `20` repetitions updating `64` locals.
2. **`huge-br-table` (`151,948 B`):** `32` `br_table` switches of `4,096` targets inside `64`-deep block towers.
3. **`phi-diamond-bomb-256k` (`219,538 B`):** `400` chained `if`/`else` diamonds mutating `256` live `i64` locals (SSA phi/regalloc stress).
4. **`phi-diamond-bomb-640k` (`483,090 B`):** `800` chained `if`/`else` diamonds mutating `512` live `i64` locals.
5. **`wide-arith-1mib` (`1,052,539 B`):** straight-line ~1 MiB dense `i64` arithmetic across `256` locals (control baseline).

### Measured Cold Compile Times & Throughput (`--release`)

#### Linux x86-64 (WSL2 — AMD Ryzen 9 9950X3D)
| Case | WASM Bytes | Winch (ms) | Winch (MiB/s) | Cranelift (ms) | Cranelift (MiB/s) | Cranelift / Winch |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `deep-nesting-if-block` | 172,844 | **12.27** | 13.43 | **5,809.12** | 0.028 | **473.3×** |
| `huge-br-table` | 151,948 | **11.21** | 12.93 | **1,949.61** | 0.074 | **174.0×** |
| `phi-diamond-bomb-256k` | 219,538 | **6.75** | 31.00 | 178.09 | 1.18 | **26.4×** |
| `phi-diamond-bomb-640k` | 483,090 | **12.46** | 36.98 | 487.70 | 0.94 | **39.1×** |
| `wide-arith-1mib` | 1,052,539 | **33.44** | 30.02 | 32.53 | 30.86 | 0.97× |

#### Windows x86-64 (AMD Ryzen 9 9950X3D)
| Case | WASM Bytes | Winch (ms) | Winch (MiB/s) | Cranelift (ms) | Cranelift (MiB/s) | Cranelift / Winch |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `deep-nesting-if-block` | 172,844 | **19.50** | 8.45 | **6,876.89** | 0.024 | **352.7×** |
| `huge-br-table` | 151,948 | **22.62** | 6.41 | **2,535.95** | 0.057 | **112.1×** |
| `phi-diamond-bomb-256k` | 219,538 | **7.70** | 27.20 | 206.69 | 1.01 | **26.9×** |
| `phi-diamond-bomb-640k` | 483,090 | **13.19** | 34.93 | 537.95 | 0.86 | **40.8×** |
| `wide-arith-1mib` | 1,052,539 | **33.11** | 30.31 | 36.00 | 27.88 | 1.09× |

#### macOS aarch64 (Apple M5)
| Case | WASM Bytes | Winch (ms) | Winch (MiB/s) | Cranelift (ms) | Cranelift (MiB/s) | Cranelift / Winch |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `deep-nesting-if-block` | 172,844 | **18.99** | 8.68 | **4,552.57** | 0.036 | **239.7×** |
| `huge-br-table` | 151,948 | **11.44** | 12.67 | **1,415.28** | 0.102 | **123.7×** |
| `phi-diamond-bomb-256k` | 219,538 | **10.63** | 19.70 | 256.45 | 0.82 | **24.1×** |
| `phi-diamond-bomb-640k` | 483,090 | **20.98** | 21.96 | 699.71 | 0.66 | **33.3×** |
| `wide-arith-1mib` | 1,052,539 | **47.94** | 20.94 | 36.27 | 27.67 | 0.76× |

### Key Conclusions (`compile-dos`)
1. **Unambiguous empirical vindication of the two-tier Winch + out-of-process Cranelift design:** A `173 KiB` legal Antelope module (`deep-nesting-if-block`, well under `max_nested_structures = 1024` and `max_module_bytes = 20 MiB`) stalls Cranelift for **`4.55–6.88 seconds`** (blowing through 9–34 consecutive Antelope blocks!), while Winch compiles the exact same module in **`12.3–19.5 ms`** (`240×–473×` faster).
2. Winch sustained linear **`6.4–37.0 MiB/s`** across every adversarial structure on both `x86_64` and `aarch64`, with worst-case latency `<= 47.9 ms` even on a `1.05 MiB` single function body.
3. **Hard invariant confirmed:** Cranelift must **never** run inline on the consensus block-application path; it must stay isolated in a bounded-timeout out-of-process compiler worker with automatic fallback to Winch (`CraneliftFallbackConfig`).

---

## 4. Probe 4 (`memory-shrink`): Signed-Negative `memory.grow` Under Winch

### Setup
Implemented a custom `wasmtime::MemoryCreator` + `wasmtime::LinearMemory` (`ShrinkableLinearMemory`) backed directly by OS virtual memory:
- **Linux x86-64 & macOS aarch64:** `mmap(PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS)` reservation + `mprotect(PROT_READ | PROT_WRITE)` on grow + `mprotect(PROT_NONE)` on shrink + zero-fill on re-grow.
- **Windows x86-64:** `VirtualAlloc(MEM_RESERVE, PAGE_NOACCESS)` + `VirtualAlloc(MEM_COMMIT, PAGE_READWRITE)` on grow + `VirtualProtect(PAGE_NOACCESS)` on shrink + zero-fill on re-grow.
- Guest module calls rewriter-style host intrinsics `env.__antelope_memory_grow(delta: i32) -> i32` and `env.__antelope_memory_size() -> i32` alongside a control call to raw stock `memory.grow(-1)` and `memory.size`, executed under both `Strategy::Winch` and `Strategy::Cranelift` with `signals_based_traps(true)`.

### Measured Results Across All 3 Platforms (Winch & Cranelift Identical)

| Check | Linux x86-64 (`mprotect`) | Windows x86-64 (`VirtualProtect`) | macOS aarch64 (`mprotect`) |
| :--- | :---: | :---: | :---: |
| Stock `memory.grow(-1)` fails (`-1`) without shrinking | `true` | `true` | `true` |
| Initial grow `1 -> 4` pages + page 3 write/read | `true` | `true` | `true` |
| Shrink `-2` (`4 -> 2`) returns old page count (`4`) | `4` | `4` | `4` |
| `env.__antelope_memory_size()` after shrink | `2` | `2` | `2` |
| **Raw WASM `memory.size` after shrink (HWM desync!)** | **`4`** | **`4`** | **`4`** |
| Page 0 sentinel preserved after shrink | `true` | `true` | `true` |
| `i32.load` on shrunk page 3 traps cleanly via signal handler | **`Trap::MemoryOutOfBounds`** | **`Trap::MemoryOutOfBounds`** | **`Trap::MemoryOutOfBounds`** |
| `i32.store` on shrunk page 2 traps cleanly via signal handler | **`Trap::MemoryOutOfBounds`** | **`Trap::MemoryOutOfBounds`** | **`Trap::MemoryOutOfBounds`** |
| Re-grow `+2` (`2 -> 4`) returns old (`2`) & **zero-fills** page 3 | `true` | `true` | `true` |
| Underflow shrink `-10` returns `-1` cleanly | `true` | `true` | `true` |

### Architectural Pitfalls & Decision Trade-Off (`CustomMprotectMemory` vs. `InterpreterFallback`)
The probe proved that **`CustomMprotectMemory` works cleanly and deterministically under Wasmtime 51.0.0 Winch (`signals_based_traps=true`) on Linux x86-64, Windows x86-64, and macOS aarch64** — Wasmtime's signal handler traps SIGSEGV/AccessViolation faults on `PROT_NONE`/`PAGE_NOACCESS` pages inside the linear memory reservation and converts them directly into `Trap::MemoryOutOfBounds` with zero process crashes.

However, the probe also exposed **three non-trivial engineering caveats** inherent to Wasmtime's `LinearMemory` trait (which has no `shrink_to` method):
1. **High-water-mark `memory.size` desync (`hwm_desync_observed: true`):** Wasmtime's internal `VMMemoryDefinition.current_length` remains at the high-water mark (`4` pages) after shrinking to `2` pages. Therefore, the front-end rewriter **must** lower **both** `memory.grow` AND `memory.size` to host helpers (or maintain a shadowed logical-page global).
2. **Host-side `memory.data(&store)` safety hazard:** `wasmtime::Memory::data(&store)` returns a Rust slice spanning `0..hwm_bytes`, which includes `PROT_NONE`/`PAGE_NOACCESS` shrunk pages! Every host intrinsic (`antelope-host`) MUST slice linear memory to `&mem.data(&store)[..logical_pages * 65_536]` before touching any byte (or a host read into a shrunk page would raise an uncaught host SIGSEGV outside JIT PC bounds!).
3. **Narrow `unsafe` surface:** Implementing `unsafe trait LinearMemory` + `unsafe trait MemoryCreator` + OS `mmap`/`mprotect` introduces `unsafe` code that must be audited whenever Wasmtime's memory tunables change.

### Recommendation (`memory-shrink`)
- **If Spike 1 (`bytecode-census`) confirms `0` deployed contracts execute negative `memory.grow`:** Default to **`MemoryShrinkStrategy::InterpreterFallback`** (zero `unsafe` in `antelope-wasm-wasmtime`! Intercept `memory.grow` with a tiny rewriter check: non-negative deltas execute native `memory.grow` at full Winch/Cranelift speed, while any negative delta traps with a dedicated sentinel that transparently re-executes the action on the reference interpreter — giving 100% conformance on Spring's `negative_memory_grow` test with zero `unsafe` memory code!).
- **If Spike 1 finds hot production contracts actively shrinking memory:** Adopt **`MemoryShrinkStrategy::CustomMprotectMemory`**, which Spike 2 has now proven works identically on Linux x86-64, Windows x86-64, and macOS aarch64 under Wasmtime 51.0.0 Winch, enforcing both `memory.size` rewriting and `logical_pages * 65_536` host-slice clamping.

---

## 5. Reproducibility

Run the full live suite on any Linux `x86_64`, Linux `aarch64`, macOS `aarch64`, or Windows `x86_64` host:

```bash
cargo run --release -p winch-probe -- --test all --arch-report --epoch-trials 100
```

Individual probes can also be run in isolation (`--test epochs`, `--test stack`, `--test compile-dos`, `--test memory-shrink`) with `--output <PATH>` to emit structured JSON.
