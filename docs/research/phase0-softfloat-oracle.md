# Phase 0 Gate #4: SoftFloat 3e (`8086-SSE`) C Oracle Verification & `f64.div`/`f64.sqrt` Optimization Report

- **Date:** 2026-12-02
- **Status:** **PASS — 0 Mismatches Across 90,209,064,345 Bit-Exact Vectors (All 92 Operations: 58 WASM Ops + 34 Compiler Builtins; Native Rust + `wasm32-unknown-unknown`)**
- **Reference C Oracle Provenance (Compiled Out-of-Tree, Zero C Sources Committed to `antelope-rust`):**
  - **Berkeley SoftFloat 3e (`8086-SSE`):** `AntelopeIO/berkeley-softfloat-3` @ `19cbea6c254cdbb5d539584e5696675de997721d` (BSD-3-Clause, all `302` `.c` translation units listed in `CMakeLists.txt`)
  - **Spring Wrappers & `compiler-rt` Builtins:** `AntelopeIO/spring` @ `e6a99f68b67abc4d89fe716755b2e1394a4991f7` (MIT):
    - `libraries/chain/webassembly/softfloat.cpp` (all `58` `eosio_injection.*` wrappers)
    - `libraries/chain/webassembly/compiler_builtins.cpp` (all `34` floating-point / `f128` builtins registered in `libraries/chain/webassembly/runtimes/eos-vm.cpp:595-628`)
    - `libraries/builtins/{fixtfti,fixunstfti,fixdfti,fixsfti,fixunsdfti,fixunssfti,floattidf,floatuntidf}.c` (all `8` vendored 128-bit float/int C sources)
- **Rust Implementation Verified:**
  - [`crates/foundations/antelope-softfloat`](../../crates/foundations/antelope-softfloat/src/lib.rs) — `#![no_std]`, **0 external dependencies**, **0 `unsafe` blocks** (except Rust 2024 `#[unsafe(no_mangle)]` on `#[cfg(feature = "wasm-exports")] mod wasm_exports`), **0 host `f32`/`f64` CPU arithmetic instructions**, compiling cleanly to both host native targets and strict zero-memory, zero-global WebAssembly 1.0 MVP (`wasm32-unknown-unknown --features wasm-exports`).

---

## 1. Executive Summary

Phase 0 Gate #4 closed all three remaining SoftFloat consensus and performance gates before Phase 1 runtime integration:

1. **Complete 92-Op Antelope Floating-Point Surface:** Implemented all **34/34** floating-point & `f128` compiler builtins registered by Spring (`eos-vm.cpp:595-628`) alongside all **58/58** `eosio_injection.*` WebAssembly float operations in [`crates/foundations/antelope-softfloat`](../../crates/foundations/antelope-softfloat/src/lib.rs).
2. **Real C Oracle Bit-Exact Proof (`0` Mismatches Across `90,209,064,345` Vectors):** Compiled the actual `AntelopeIO/berkeley-softfloat-3` (`8086-SSE`) C library + Spring `libraries/builtins/*.c` + verbatim `softfloat.cpp`/`compiler_builtins.cpp` wrappers (`311` C/C++ object files) and differentially verified **every single one of the 92 operations** on native Rust (`90,207,633,604` vectors — including a **100% exhaustive `2^32` proof** over all `4,294,967,296` possible 32-bit patterns for all `21` unary 32-bit ops!) AND **every single one of the 58 WASM exports** in the compiled production strict-MVP `antelope_softfloat.wasm` (`1,430,741` vectors executed inside `wasmtime`). Result: **0 mismatches**.
3. **5.6×–18.0× `f64.div` / `f64.sqrt` Speedup & 2.6× AMM Kernel Speedup:** Replaced the 63-step restoring `f64_div` and `f64_sqrt` loops with Berkeley SoftFloat 3e's loop-free `approxRecip32_1` / `approxRecipSqrt32_1` + Newton-Raphson refinement using **zero-memory bit-packed `u64` LUTs** (`lut16_u16`). Under Wasmtime Cranelift (`Approach B`), `f64.div` dropped from **`56.85 → 9.81 ns/op` (`5.80×` on Linux)** and **`55.99 → 9.91 ns/op` (`5.65×` on Windows)**; `f64.sqrt` dropped from **`98.31 → 17.50 ns/op` (`5.62×` on Linux)** and **`97.12 → 17.22 ns/op` (`5.64×` on Windows)**; and the realistic DeFi/AMM swap kernel improved **`2.62×` on Linux (`503.81 → 192.66 ns/step`)** and **`2.59×` on Windows (`430.95 → 166.20 ns/step`)** — all while preserving **zero linear-memory loads** and **zero globals** in `antelope_softfloat.wasm` (`19,368` bytes, `+728 B` / `+3.9%` over Spike 3's `18,640` bytes).

---

## 2. Real C Oracle Build Configuration

To eliminate any possibility of host CPU or Rust-only self-consistency bias, the C reference oracle was built directly from unmodified `AntelopeIO/berkeley-softfloat-3` and `AntelopeIO/spring` C sources on Linux x86-64 using the exact `CMakeLists.txt` preprocessor configuration from `AntelopeIO/berkeley-softfloat-3`:

| Parameter | Exact Value |
|---|---|
| `AntelopeIO/berkeley-softfloat-3` commit | `19cbea6c254cdbb5d539584e5696675de997721d` |
| `AntelopeIO/spring` commit | `e6a99f68b67abc4d89fe716755b2e1394a4991f7` |
| C / C++ compiler | `gcc (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0` / `g++ 13.3.0` |
| SoftFloat C compile flags | `-O3 -Wall -Werror-implicit-function-declaration -Wno-conversion -DTHREAD_LOCAL=__thread -DSOFTFLOAT_FAST_INT64 -DSOFTFLOAT_ROUND_EVEN -DINLINE_LEVEL=5 -DSOFTFLOAT_FAST_DIV32TO16 -DSOFTFLOAT_FAST_DIV64TO32` |
| SoftFloat include paths | `source/include`, `source/8086-SSE`, `build/Linux-x86_64-GCC` |
| Compiled translation units | `302` SoftFloat 3e `.c` files + `8` Spring `libraries/builtins/*.c` files + `1` verbatim `softfloat.cpp`/`compiler_builtins.cpp` C++ wrapper unit = **`311` object files** archived into `libantelope_oracle.a` (`554 KiB`) |
| Runtime state assertion at oracle startup | `softfloat_roundingMode == 0` (`softfloat_round_near_even`), `softfloat_detectTininess == 1` (`softfloat_tininess_afterRounding`) |
| ABI sNaN preservation | All FFI signatures pass raw `uint32_t` / `uint64_t` / `{ uint64_t lo, hi }` integer words; C wrappers reconstruct `float`/`double` via `std::memcpy` so x86-64 SysV ABI never quiets signaling NaNs |
| Production WASM artifact verified | `rustc 1.100.1 --edition 2024 --crate-type cdylib --target wasm32-unknown-unknown -C target-cpu=mvp -C opt-level=3 -C strip=symbols -C panic=abort -C codegen-units=1 --cfg 'feature="wasm-exports"'` (`19,368` bytes), executed via `wasmtime 43.0.2` (Cranelift) |

---

## 3. Complete 92-Operation Coverage Matrix

### 3.1 58 `eosio_injection.*` WebAssembly Floating-Point Operations

| Category | Count | Operations (Verified in Both Native Rust & Compiled `antelope_softfloat.wasm`) |
|---|---:|---|
| `f32` arithmetic & bitwise | 14 | `add`, `sub`, `div`, `mul`, `min`, `max`, `copysign`, `abs`, `neg`, `sqrt`, `ceil`, `floor`, `trunc`, `nearest` |
| `f32` comparisons | 6 | `eq`, `ne`, `lt`, `le`, `gt`, `ge` |
| `f64` arithmetic & bitwise | 14 | `add`, `sub`, `div`, `mul`, `min`, `max`, `copysign`, `abs`, `neg`, `sqrt`, `ceil`, `floor`, `trunc`, `nearest` |
| `f64` comparisons | 6 | `eq`, `ne`, `lt`, `le`, `gt`, `ge` |
| Float/int conversions | 18 | `f32_promote`, `f64_demote`, `f{32,64}_trunc_i{32,64}{s,u}` (8 trapping conversions), `{i32,i64,ui32,ui64}_to_f{32,64}` (8 int-to-float) |
| **Subtotal** | **58** | **58 / 58 (100%)** |

### 3.2 34 Spring Floating-Point & `f128` Compiler Builtins (`eos-vm.cpp:595-628`)

| Category | Count | Spring Symbol → `antelope-softfloat` Rust Function |
|---|---:|---|
| `f128` arithmetic | 5 | `__addtf3` (`f128_add`), `__subtf3` (`f128_sub`), `__multf3` (`f128_mul`), `__divtf3` (`f128_div`), `__negtf2` (`f128_neg`) |
| `f128` float-to-float | 4 | `__extendsftf2` (`f32_to_f128`), `__extenddftf2` (`f64_to_f128`), `__trunctfdf2` (`f128_to_f64`), `__trunctfsf2` (`f128_to_f32`) |
| Float-to-int (`f128`/`f64`/`f32`) | 10 | `__fixtfsi` (`f128_to_i32`), `__fixtfdi` (`f128_to_i64`), `__fixtfti` (`f128_to_i128`), `__fixunstfsi` (`f128_to_ui32`), `__fixunstfdi` (`f128_to_ui64`), `__fixunstfti` (`f128_to_ui128`), `__fixsfti` (`f32_to_i128`), `__fixdfti` (`f64_to_i128`), `__fixunssfti` (`f32_to_ui128`), `__fixunsdfti` (`f64_to_ui128`) |
| Int-to-float (`f128`/`f64`) | 7 | `__floatsidf` (`i32_to_f64`), `__floatsitf` (`i32_to_f128`), `__floatditf` (`i64_to_f128`), `__floatunsitf` (`ui32_to_f128`), `__floatunditf` (`ui64_to_f128`), `__floattidf` (`i128_to_f64`), `__floatuntidf` (`ui128_to_f64`) |
| `f128` comparisons | 8 | `__cmptf2` (`f128_cmptf2`), `__eqtf2` (`f128_eqtf2`), `__netf2` (`f128_netf2`), `__getf2` (`f128_getf2`), `__gttf2` (`f128_gttf2`), `__letf2` (`f128_letf2`), `__lttf2` (`f128_lttf2`), `__unordtf2` (`f128_unordtf2`) |
| **Subtotal** | **34** | **34 / 34 (100%)** |
| **Total Floating-Point Ops** | **92** | **92 / 92 (100%)** |

*(The remaining 9 compiler builtins in `eos-vm.cpp:586-594` — `__ashlti3`, `__ashrti3`, `__lshlti3`, `__lshrti3`, `__divti3`, `__udivti3`, `__multi3`, `__modti3`, `__umodti3` — are pure integer 128-bit operations with no SoftFloat involvement.)*

---

## 4. Differential Verification Results (`0` Mismatches)

| Verification Suite | Target | Ops Covered | Total Vectors | Mismatches | Elapsed |
|---|---|---:|---:|---:|---:|
| **1A. Cartesian Corner Matrices + Stratified Random Fuzz** | Native Rust | `92` (58 WASM + 34 builtins) | `11,367,571` | **`0`** | `0.30 s` |
| **1B. Adversarial Torture** *(near-exact `f64_div`/`f64_sqrt`/`f128_div` ±2 ULP, all 16 LUT bucket edges, `f64_trunc_i32s` `(-2^31-1, -2^31)`, `fix{s,d,t}fti` `exp ∈ {125..129}`)* | Native Rust | `10` high-risk ops | `1,366,097` | **`0`** | *(incl. above)* |
| **1C. Deep Exponent & Subnormal Sweep** *(all `2,048` `f64` exponents × 10 mantissa patterns × 7 ops + `300,000` subnormal-output `afterRounding` `f64_div`/`f128_div` pairs)* | Native Rust | `9` ops | `586,720` | **`0`** | *(incl. above)* |
| **1D. 100% Exhaustive `2^32` Domain Proof** *(every `u32` from `0x0000_0000` to `0xFFFF_FFFF` across 32 threads)* | Native Rust | `21` unary 32-bit ops | `90,194,313,216` | **`0`** | `41.62 s` |
| **2. Production `wasm32-unknown-unknown` `antelope_softfloat.wasm` (`19,368 B`)** *(Cartesian corners + `20,000` stratified random vectors/op via `wasmtime 43.0.2`)* | Compiled WASM32 | `58` (all `eosio_injection.*` exports) | `1,430,741` | **`0`** | `0.15 s` |
| **GRAND TOTAL** | **Native + WASM32** | **92 native / 58 WASM32** | **`90,209,064,345`** | **`0`** | **`42.11 s`** |

### 4.1 Consensus-Critical Antelope Quirks Verified Bit-for-Bit Against C

Direct inspection of `AntelopeIO/spring` and `AntelopeIO/berkeley-softfloat-3` uncovered several non-obvious consensus behaviors that standard IEEE-754 / WebAssembly / upstream LLVM implementations get wrong. Every single one was explicitly implemented in `antelope-softfloat` and proved bit-exact against the compiled C oracle:

1. **Spring's `__fixtfsi` / `__fixtfdi` / `__fixunstfsi` / `__fixunstfdi` use `round_near_even`, NOT truncation (`compiler_builtins.cpp:167-186`):**
   - Spring passes `roundingMode = 0` (`softfloat_round_near_even`) instead of `softfloat_round_minMag (1)` to SoftFloat's `f128_to_{i32,i64,ui32,ui64}` and returns non-trapping `8086-SSE` sentinels (`i32::MIN`, `i64::MIN`, `u32::MAX`, `u64::MAX`) on overflow or NaN.
   - Consequence verified against C: `__fixtfsi(1.5L) == 2`, `__fixtfsi(2.5L) == 2`, and `__fixunstfsi(-0.5L) == 0` (rounds to even `0` before the `sign && z` invalid check!), whereas `__fixunstfsi(-0.5L - ε) == u32::MAX`.
2. **Spring's vendored `libraries/builtins/fix{s,d,t}fti.c` wrap at `exponent == 127` instead of saturating:**
   - Spring vendors an older LLVM `compiler-rt` check `if ((unsigned)exponent >= sizeof(__int128) * CHAR_BIT)` (`>= 128`, not `>= 127`). Values with unbiased `exponent == 127` (`[2^127, 2^128)`) fall through to `sign * ((__int128)significand << (127 - significandBits))`, wrapping in two's complement (e.g., `+2^127 -> i128::MIN`).
   - Additionally, NaNs have `exponent >= 128` and saturate **sign-dependently**: `+NaN -> i128::MAX`, `-NaN -> i128::MIN` (and unsigned `fixuns*ti` returns `0` for `-NaN`, `u128::MAX` for `+NaN`). Verified across all `2^32` `f32` inputs plus dedicated `exponent ∈ {125..129}` sweeps for `f32`/`f64`/`f128`.
3. **Antelope `_eosio_f64_trunc_i32s` rejects `(-2147483649.0, -2147483648.0)` (`softfloat.cpp:372`):**
   - Unlike the WebAssembly 1.0 spec (which allows `-2147483648.5` to truncate to `i32::MIN`), Spring checks `_eosio_f64_lt(af, -2147483648.0)` *before* truncating. Verified exhaustively across 4,097 adjacent `f64` bit patterns spanning `-2^31` in both native Rust and compiled `antelope_softfloat.wasm`.
4. **18 unquieted signaling-NaN wrappers + `8086-SSE` CommonNaN bit-shift rules:**
   - `_eosio_f{32,64}_{abs,neg,copysign,min,max,ceil,floor,trunc,nearest}` and `__negtf2` return signaling NaN payloads **unquieted** (preserving bit `22` / `51` / `47` as `0`), whereas arithmetic ops (`add`/`sub`/`mul`/`div`/`sqrt`) and format conversions (`f32`/`f64`/`f128` promote/demote/extend/trunc) quiet sNaNs via `8086-SSE` first-NaN-wins & `commonNaN` bit-shifting rules (`s_f{32,64,128}UIToCommonNaN.c` / `s_commonNaNToF{32,64,128}UI.c`).
5. **Zero discrepancies caught in existing Spike 3 `f32`/`f64`/`f128` code:**
   - All `58` Spike 3 operations and all `34` compiler builtins passed the real C oracle with **0 mismatches on the very first run** (including the newly rewritten reciprocal-estimate `f64_div` and `f64_sqrt`, and four-limb `f128_div`).

---

## 5. `f64.div` & `f64.sqrt` Optimization: Architecture & Before/After Benchmarks

### 5.1 Zero-Memory Bit-Packed Reciprocal-Estimate Algorithm

In Spike 3, `f64_div` and `f64_sqrt` used 63-step bit-by-bit restoring loops (`56–129 ns/op` for `f64.div`; `67–215 ns/op` for `f64.sqrt`; `429–1,133 ns/op` in `wasmi` Approach B). We replaced both in [`crates/foundations/antelope-softfloat/src/f64_ops.rs`](../../crates/foundations/antelope-softfloat/src/f64_ops.rs) with Berkeley SoftFloat 3e's loop-free, zero-`u128` algorithms (`approx_recip32_1` + 2-limb 32-bit quotient estimation for `f64_div`; `approx_recip_sqrt32_1` + 2-step Newton-Raphson refinement for `f64_sqrt`).

**Critical WebAssembly Design Constraint:** Naive static `[u16; 16]` lookup tables cause LLVM on `wasm32-unknown-unknown` to emit `.rodata` linear-memory loads (`i32.load16_u`), which would violate `antelope_softfloat.wasm`'s **zero-memory** contract (breaking contract linear-memory isolation in Approach B!). We solved this with a `const fn lut16_u16([u64; 4], usize) -> u16` helper that packs each 16-entry LUT into four immediate `u64` words using branchless bit-selection. Audited bytecode properties of the optimized `antelope_softfloat.wasm`:

| Audit Property | Spike 3 (Restoring Loops) | Phase 0 Gate #4 (Reciprocal + NR) | Delta |
|---|---:|---:|---:|
| `antelope_softfloat.wasm` size | `18,640 bytes` | **`19,368 bytes`** | `+728 bytes` (`+3.9%`) |
| Functions / exported ops | `62` / `58` | **`62` / `58`** | `0` |
| External imports | `0` | **`0`** | `0` |
| Linear-memory loads/stores | `0` | **`0`** | `0` |
| Global accesses | `0` | **`0`** | `0` |
| Strict WebAssembly 1.0 MVP validation | PASS | **PASS** | — |

### 5.2 Before vs. After Speedups — Linux x86-64 (WSL2, 32 CPUs, `--release`)

Measured with identical `spikes/softfloat-bench` workload (`100,000` data-dependent iterations per op; `2,000` AMM swap steps; bit-exact checksums `0x3ff7ffe73af690ea`, `0x400fffffffffffff`, `0xba2e12b04eb83946`, and sNaN `0x0e273b562d4ca270` verified `6/6` across all engine/mode pairs):

| Benchmark | Engine | Mode | Before (`ns`) | After (`ns`) | Speedup | Ratio vs. HW `f64` (After) |
|---|---|---|---:|---:|---:|---:|
| **`f64.div`** | `Cranelift` | Approach B (`InModulePureWasm`) | `56.85` | **`9.81`** | **`5.80×`** | `4.08×` (`2.40 ns` HW) |
| **`f64.div`** | `Cranelift` | Approach A (`HostCalls`) | `129.21` | **`12.39`** | **`10.43×`** | `5.16×` |
| **`f64.div`** | `Winch` | Approach B (`InModulePureWasm`) | `91.55` | **`16.45`** | **`5.56×`** | `5.08×` (`3.24 ns` HW) |
| **`f64.div`** | `Winch` | Approach A (`HostCalls`) | `135.63` | **`14.79`** | **`9.17×`** | `4.56×` |
| **`f64.div`** | `wasmi 2.0.5` | Approach B (`InModulePureWasm`) | `429.67` | **`77.83`** | **`5.52×`** | `22.45×` (`3.47 ns` HW) |
| **`f64.div`** | `wasmi 2.0.5` | Approach A (`HostCalls`) | `151.49` | **`29.04`** | **`5.22×`** | `8.38×` |
| **`f64.sqrt`** | `Cranelift` | Approach B (`InModulePureWasm`) | `98.31` | **`17.50`** | **`5.62×`** | `3.26×` (`5.36 ns` HW) |
| **`f64.sqrt`** | `Cranelift` | Approach A (`HostCalls`) | `69.85` | **`18.34`** | **`3.81×`** | `3.42×` |
| **`f64.sqrt`** | `Winch` | Approach B (`InModulePureWasm`) | `215.37` | **`24.04`** | **`8.96×`** | `3.10×` (`7.75 ns` HW) |
| **`f64.sqrt`** | `Winch` | Approach A (`HostCalls`) | `99.64` | **`22.19`** | **`4.49×`** | `2.86×` |
| **`f64.sqrt`** | `wasmi 2.0.5` | Approach B (`InModulePureWasm`) | `1,124.49` | **`62.36`** | **`18.03×`** | `7.77×` (`8.03 ns` HW) |
| **`f64.sqrt`** | `wasmi 2.0.5` | Approach A (`HostCalls`) | `101.73` | **`28.72`** | **`3.54×`** | `3.58×` |
| **AMM Kernel** *(ns/step)* | `Cranelift` | Approach B (`InModulePureWasm`) | `503.81` | **`192.66`** | **`2.62×`** | `14.33×` (`13.45 ns` HW) |
| **AMM Kernel** *(ns/step)* | `Cranelift` | Approach A (`HostCalls`) | `657.30` | **`217.01`** | **`3.03×`** | `16.14×` |
| **AMM Kernel** *(ns/step)* | `Winch` | Approach B (`InModulePureWasm`) | `706.21` | **`318.21`** | **`2.22×`** | `13.94×` (`22.82 ns` HW) |
| **AMM Kernel** *(ns/step)* | `Winch` | Approach A (`HostCalls`) | `741.37` | **`260.27`** | **`2.85×`** | `11.40×` |
| **AMM Kernel** *(ns/step)* | `wasmi 2.0.5` | Approach B (`InModulePureWasm`) | `4,367.54` | **`1,586.38`** | **`2.75×`** | `32.28×` (`49.15 ns` HW) |
| **AMM Kernel** *(ns/step)* | `wasmi 2.0.5` | Approach A (`HostCalls`) | `1,205.19` | **`602.69`** | **`2.00×`** | `12.26×` |

### 5.3 Before vs. After Speedups — Windows x86-64 (32 CPUs, `--release`)

| Benchmark | Engine | Mode | Before (`ns`) | After (`ns`) | Speedup | Ratio vs. HW `f64` (After) |
|---|---|---|---:|---:|---:|---:|
| **`f64.div`** | `Cranelift` | Approach B (`InModulePureWasm`) | `55.99` | **`9.91`** | **`5.65×`** | `4.03×` (`2.46 ns` HW) |
| **`f64.div`** | `Cranelift` | Approach A (`HostCalls`) | `120.74` | **`11.93`** | **`10.12×`** | `4.85×` |
| **`f64.div`** | `Winch` | Approach B (`InModulePureWasm`) | `83.81` | **`19.58`** | **`4.28×`** | `6.03×` (`3.25 ns` HW) |
| **`f64.div`** | `Winch` | Approach A (`HostCalls`) | `123.66` | **`14.35`** | **`8.62×`** | `4.42×` |
| **`f64.div`** | `wasmi 2.0.5` | Approach B (`InModulePureWasm`) | `403.58` | **`77.64`** | **`5.20×`** | `23.65×` (`3.28 ns` HW) |
| **`f64.div`** | `wasmi 2.0.5` | Approach A (`HostCalls`) | `153.58` | **`32.04`** | **`4.79×`** | `9.76×` |
| **`f64.sqrt`** | `Cranelift` | Approach B (`InModulePureWasm`) | `97.12` | **`17.22`** | **`5.64×`** | `3.12×` (`5.52 ns` HW) |
| **`f64.sqrt`** | `Cranelift` | Approach A (`HostCalls`) | `67.31` | **`17.89`** | **`3.76×`** | `3.24×` |
| **`f64.sqrt`** | `Winch` | Approach B (`InModulePureWasm`) | `151.15` | **`23.93`** | **`6.32×`** | `3.20×` (`7.49 ns` HW) |
| **`f64.sqrt`** | `Winch` | Approach A (`HostCalls`) | `77.48` | **`21.31`** | **`3.64×`** | `2.85×` |
| **`f64.sqrt`** | `wasmi 2.0.5` | Approach B (`InModulePureWasm`) | `1,133.30` | **`66.64`** | **`17.01×`** | `8.26×` (`8.07 ns` HW) |
| **`f64.sqrt`** | `wasmi 2.0.5` | Approach A (`HostCalls`) | `97.72` | **`31.16`** | **`3.14×`** | `3.86×` |
| **AMM Kernel** *(ns/step)* | `Cranelift` | Approach B (`InModulePureWasm`) | `430.95` | **`166.20`** | **`2.59×`** | `12.22×` (`13.60 ns` HW) |
| **AMM Kernel** *(ns/step)* | `Cranelift` | Approach A (`HostCalls`) | `664.50` | **`231.90`** | **`2.87×`** | `17.05×` |
| **AMM Kernel** *(ns/step)* | `Winch` | Approach B (`InModulePureWasm`) | `626.25` | **`288.90`** | **`2.17×`** | `12.48×` (`23.15 ns` HW) |
| **AMM Kernel** *(ns/step)* | `Winch` | Approach A (`HostCalls`) | `757.70` | **`266.60`** | **`2.84×`** | `11.52×` |
| **AMM Kernel** *(ns/step)* | `wasmi 2.0.5` | Approach B (`InModulePureWasm`) | `4,131.10` | **`1,652.70`** | **`2.50×`** | `33.94×` (`48.70 ns` HW) |
| **AMM Kernel** *(ns/step)* | `wasmi 2.0.5` | Approach A (`HostCalls`) | `1,213.65` | **`691.90`** | **`1.75×`** | `14.21×` |

### 5.4 Architectural Takeaway

- **Under Wasmtime Cranelift (Tier 2 AOT production execution):** Approach B (`InModulePureWasm`) now sweeps **6/6** individual micro-benchmarks — including `f64.div` (`9.81` vs. `12.39 ns/op`) and `f64.sqrt` (`17.50` vs. `18.34 ns/op`) — and beats Approach A on the AMM kernel by **`1.13×` on Linux (`192.66` vs. `217.01 ns/step`)** and **`1.40×` on Windows (`166.20` vs. `231.90 ns/step`)**, coming within **`3.1×–4.1×`** of unsafe hardware `f64.div`/`f64.sqrt`!
- **Under Wasmtime Winch (Tier 1 cold-start baseline) and `wasmi 2.0.5` (Tier 0 audit interpreter):** Eliminating the branch-heavy restoring loops ALSO accelerated native host calls (`Approach A`) by **`3.5×–10.4×`** on `f64.div`/`f64.sqrt` and **`1.75×–3.03×`** on the AMM kernel (`260.27 ns/step` on Winch; `602.69 ns/step` on `wasmi` Linux). Because Approach A and Approach B share the exact same verified `antelope-softfloat` crate and pass `6/6` cross-engine bit-exact parity (`0xba2e12b04eb83946` AMM / `0x0e273b562d4ca270` sNaN / Q7 call-depth), `antelope-rust` can pick the optimal local placement per tier with zero consensus divergence.

---

## 6. Reproducibility & Quality Gates

- **Crate invariants verified:** `#![no_std]`, zero external dependencies, zero `unsafe` blocks outside Rust 2024 `#[unsafe(no_mangle)]` export attributes in `wasm_exports.rs`, zero host `f32`/`f64` instructions in library code, zero C/C++ source files tracked in git (`data/` is gitignored).
- **Local workspace verification:**
  - `cargo fmt --all -- --check`: **PASS**
  - `cargo test -p antelope-softfloat -p softfloat-bench` (debug & `--release`): **PASS (`28 + 4 = 32` passed; `0` failed)**
  - `cargo clippy -p antelope-softfloat -p softfloat-bench --all-targets -- -D warnings`: **PASS (`0` warnings)**
  - `cargo check -p antelope-softfloat --target wasm32-unknown-unknown --features wasm-exports`: **PASS**
  - `cargo deny check`: **PASS**
