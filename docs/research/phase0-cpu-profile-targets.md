# Phase 0 CPU Profile Baselines & Node Execution Targets

Reference profiling baselines from bare-metal `AntelopeIO/spring` (`1.2.2-alcor-testnet.6`, 200 ms blocks, Release LLVM 18, Intel Xeon E-2286G 4.0 GHz without SHA-NI, Ubuntu 24.04) measuring untraced block-application wall time (`controller::log_applied` µs/tx) and main-thread Intel PT call-chain splits across 26 production and micro-benchmark workloads.

This closes the open *"Where the time goes: profiling of real blocks, and the comparison with `eos-vm-jit` and `eos-vm-oc`"* measurement from `PLAN.md` and establishes quantitative targets for Phase 2 (`wasmi`) and Phase 3 (`Winch` / `Cranelift` + `MDBX`).

---

## 1. Headline Findings

1. **Simple transactions barely execute WASM:** A single `eosio.token::transfer` takes **`38.4 µs`** on `eos-vm-oc` (`36.8 µs` on `eos-vm-jit`, `56.1 µs` on the interpreter). Contract WASM accounts for only **`1.6–1.9%`**; **`48%`** goes to chainbase undo sessions (`26%`) and `sha256` of action/receipt digests (`22%`, rising to `36%` on `transfer10`).
2. **Host-call boundary overhead dominates `eos-vm-jit`:** Crossing into host functions (`db_*`, `i128` math, SoftFloat) consumes **`15–59%`** of transaction time on `eos-vm-jit` versus **`5–12%`** on `eos-vm-oc`. Fifty primary-key lookups take `36.6 µs` on OC vs. `95.7 µs` on JIT (`2.6×`).
3. **Runtime tier determines DeFi & compute throughput:** On `book.alcor`, `Alcor AMM`, and `eosio.system`, OC beats JIT by **`1.3–2.5×`** and beats the interpreter by **`4.5–16×`** (up to **`32.5×`** on double-precision SoftFloat loops and **`42×`** on pure integer loops).
4. **Main-thread JSON trace serialization exceeds execution cost:** On a producer accepting `push_transaction`, building the JSON trace response (`abi_serializer` + `to_variant`) costs **`152–177 µs`** on a simple transfer (4× the transfer's execution time) and **`766–893 µs`** on `combo` / `sys-newacct`.

---

## 2. 26-Workload Bare-Metal Baseline Matrix

Absolute times are untraced validating-node wall time in **µs per transaction** (`eos-vm-oc`, `eos-vm-jit`, `eos-vm` interpreter); main-thread percentage splits are from the `eos-vm-oc` Intel PT trace (excluding off-thread signature recovery, compilation, networking, and kernel time).

### Production Contracts

| Workload | Description | OC (µs) | JIT (µs) | Interp (µs) | JIT / OC | Interp / OC | OC Split (Contract / Host / DB / VM / Undo / Hash / Other) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| `transfer` | `eosio.token` transfer | 38.4 | 36.8 | 56.1 | 1.0× | 1.5× | 2% / 5% / 6% / 7% / 26% / 22% / 32% |
| `transfer10` | 10 transfers in one tx | 126.3 | 167.2 | 334.5 | 1.3× | 2.6× | 3% / 8% / 10% / 6% / 12% / 36% / 25% |
| `book-place` | `book.alcor` post-only maker order | 40.9 | 64.2 | 182.9 | 1.6× | 4.5× | 6% / 6% / 14% / 8% / 23% / 16% / 27% |
| `book-take` | `book.alcor` IOC taker filling makers | 51.7 | 91.4 | 310.8 | 1.8× | 6.0× | 7% / 7% / 17% / 10% / 20% / 13% / 25% |
| `book-cancel` | `book.alcor` cancel by client id | 27.8 | 38.6 | 93.8 | 1.4× | 3.4× | 4% / 5% / 8% / 7% / 26% / 14% / 36% |
| `book-place10` | 10 maker orders in one tx | 210.1 | 432.1 | 1,515.8 | 2.1× | 7.2× | 9% / 9% / 18% / 16% / 6% / 22% / 19% |
| `book-cancel10` | Cancel 10 orders in one action | 67.8 | 134.6 | 431.2 | 2.0× | 6.4× | 7% / 8% / 20% / 6% / 17% / 11% / 31% |
| `amm-swap` | Alcor AMM swap (within 1 tick) | 74.5 | 182.5 | 1,196.6 | 2.4× | 16.1× | 22% / 8% / 6% / 10% / 15% / 21% / 18% |
| `amm-swap-big` | Alcor AMM swap (multi-tick) | 87.4 | 186.4 | 1,212.0 | 2.1× | 13.9× | 19% / 7% / 6% / 10% / 14% / 18% / 26% |
| `amm-addliq` | 2 deposits + `addliquid` | 103.0 | 222.8 | 1,341.9 | 2.2× | 13.0× | 15% / 5% / 14% / 13% / 13% / 16% / 25% |
| `combo` | Transfer + maker + swap + 5 reads | 120.9 | 266.4 | 1,423.2 | 2.2× | 11.8× | 17% / 9% / 11% / 11% / 11% / 23% / 19% |
| `sys-newacct` | `newaccount` + `buyrambytes` + `delegatebw` | 150.6 | 292.9 | 1,196.8 | 1.9× | 7.9× | 10% / 12% / 12% / 9% / 10% / 27% / 20% |

### Database, Host Functions & Pure Compute (`pbench`)

| Workload | Description | OC (µs) | JIT (µs) | Interp (µs) | JIT / OC | Interp / OC | Key OC Bottleneck |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| `noop` | Empty action | 38.3 | 34.4 | 57.4 | 0.9× | 1.5× | Undo 23%, Hash 15%, Bookkeeping 49% |
| `db-ins` | 20 row inserts (100 B payload) | 46.0 | 68.2 | 277.6 | 1.5× | 6.0× | DB 28%, Undo 18%, Bookkeeping 30% |
| `db-get` | 50 primary-key lookups | 36.6 | 95.7 | 623.9 | 2.6× | 17.0× | Contract 18%, DB 10%, Undo 18%, Bookkeeping 31% |
| `db-upd` | 20 row updates | 39.4 | 74.0 | 311.2 | 1.9× | 7.9× | DB 22%, Undo 24%, Bookkeeping 29% |
| `db-del` | 20 row erases | 38.7 | 59.9 | 243.6 | 1.5× | 6.3× | DB 13%, Undo 23%, VM 11%, Bookkeeping 37% |
| `db-iins` | 10 inserts × 4 secondary indexes | 57.9 | 74.2 | 162.2 | 1.3× | 2.8× | DB 44%, Undo 14%, Bookkeeping 25% |
| `db-iget` | 80 secondary lookups + range scan | 51.8 | 113.8 | 552.4 | 2.2× | 10.7× | DB 25%, Contract 17%, Undo 14%, Host 10% |
| `db-iupd` | 10 updates changing 4 secondary keys | 48.4 | 81.1 | 305.0 | 1.7× | 6.3× | DB 24%, Undo 19%, Bookkeeping 29% |
| `sha256` | `sha256` of 16 KiB × 4 (host) | 158.8 | 236.4 | 1,183.5 | 1.5× | 7.5× | Crypto 70%, Contract 12% |
| `recover` | `recover_key` × 5 (host) | 183.3 | 223.3 | 324.4 | 1.2× | 1.8× | Crypto 81% |
| `inline` | 10 inline actions | 65.8 | 88.7 | 164.7 | 1.3× | 2.5× | Hash 33%, VM 21%, Undo 12%, Bookkeeping 29% |
| `cpu` | Pure WASM integer loop (200k rounds) | 298.0 | 2,192.5 | 12,491.4 | 7.4× | 41.9× | Contract 90% |
| `mem` | `memset` + `memcpy` 64 KiB × 8 | 185.6 | 779.0 | 8,355.9 | 4.2× | 45.0× | Contract 79%, Host 5% |
| `fpu` | Double SoftFloat math (20k rounds) | 3,740.4 | 14,425.9 | 121,704.6 | 3.9× | 32.5× | Host 53%, Contract 46% |

---

## 3. Concrete Optimization Rules for `antelope-rust` (Phases 2–4)

1. **Keep 3-level nested undo allocation-free (`antelope-state`):** Chainbase spends ~`23–26%` (`~10 µs/tx`) opening and squashing per-tx/per-action undo sessions. Use a reusable flat undo journal / watermark stack in `ChainState` rather than allocating fresh maps per action.
2. **Stream `sha256` directly on digests & leverage SHA-NI (`antelope-primitives`, `antelope-chain`):** Action/receipt hashing is `15–36%` of transaction wall time. Stream fields straight into `Sha256::update` (avoiding intermediate `FcWriter` `Vec<u8>` allocations where hot) and ensure hardware SHA-NI (`sha2` runtime `cpufeatures`) is active in release builds (`3–4×` speedup over non-SHA-NI CPUs).
3. **Eliminate host-call overhead on math & DB paths (`antelope-wasm-frontend`, `antelope-wasm-wasmtime`):**
   - **SoftFloat Approach B validated:** `eos-vm-oc` spends **53%** of `fpu` (`187 ns/round`) in host-call thunks; our Approach B in-module `antelope-softfloat` on Cranelift already measured `9.81 ns` `f64.div` and `192.7 ns/step` AMM (`spike-03-softfloat-bench.md`), positioning Cranelift to beat `eos-vm-oc` on float-heavy code.
   - **Phase 3 `i128` inlining candidate:** Evaluate inlining `i128` compiler-rt intrinsics (`__multi3`, `__divti3`, `__udivti3`, `__modti3`, `__umodti3`, `__ashlti3`) into rewritten WASM alongside SoftFloat for Winch/Cranelift to cut DeFi host calls further.
   - **Static typed host bindings:** In Phase 3 Wasmtime (`Winch`/`Cranelift`), register hot `db_*` and memory intrinsics with statically typed `Linker::func_wrap` (never boxed `Func::new` value slices) to match OC's `5–12%` host overhead rather than JIT's `40–59%`.
   - **Instance & memory reuse:** Reuse compiled modules/stores and fast linear-memory segment resets to minimize the `6–21%` VM entry slice.
4. **Quantifies Phase 3 `memory.grow(-1)` interpreter-fallback DoS exposure:** A `14–16×` slowdown on AMM (`1.2 ms/swap`) and `32.5×` on float loops confirms that forcing a Rust validator onto `wasmi` via adversarial negative `memory.grow` would create a severe timing asymmetry on 200 ms chains. Keep our `CustomMprotectMemory` path ready to benchmark and enable in Phase 3 if adversarial testing warrants it.
5. **Never serialize HTTP/API JSON traces on the execution thread (`antelope-node`):** `152–893 µs/tx` of ABI/JSON response formatting validates `docs/ARCHITECTURE-RULES.md` §2: keep all HTTP/API serialization strictly on async worker pools off the single-threaded state writer.

---

## 4. Methodological Caveats

- **Small tables only (hundreds of rows, CPU-cache resident):** Production mainnet tables with millions of rows will increase the `db` share substantially, making Phase 3 `MDBX` zero-copy read performance even more decisive than these numbers show.
- **Excluded components:** Off-thread K1/R1/WebAuthn/BLS signature recovery, P2P, and heavy crypto host intrinsics (`sha3`, `blake2_f`, `alt_bn128_*`, `mod_exp`, `bls_*`) were not part of the main-thread split.
- **No SHA-NI on test host:** On AMD Zen / Intel Ice Lake+ CPUs with SHA-NI, the `hashing` share drops by ~`3–4×`.
