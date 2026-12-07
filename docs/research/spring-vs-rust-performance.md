# Head-to-Head Performance Report: `antelope-rust` vs. `AntelopeIO/spring` (v1.2.2)

A reproducible, end-to-end empirical comparison between **`antelope-rust`** (pure-Rust 5-layer Antelope / Savanna full node) and original **`AntelopeIO/spring`** (`v1.2.2-alcor-testnet.6`, C++20 / LLVM 18 / `chainbase` / `eos-vm`), covering:

1. **Full End-to-End Transaction Execution (`SavannaChainController`)** across all three Rust WASM tiers (`wasmi`, `Wasmtime Winch`, `Wasmtime OOP Cranelift`) on both RAM-resident `MemBackend` and persistent `MdbxBackend` — closing the isolated-VM measurement caveat of [`phase3-compiled-tiers-bench.md`](phase3-compiled-tiers-bench.md) and matching Spring's `controller::log_applied` scope.
2. **Exact Controller Overhead Decomposition** separating isolated WASM VM execution, `ApplyHostBackend` → `ChainState` database bridging, Level-2 RAII undo / hashing / billing / authority bookkeeping, and inline main-thread K1 ECDSA transaction signature recovery.
3. **Full Savanna Block-Apply & Block-Production Throughput** (`blocks/sec` & `tx/sec`) with and without 21-finalizer (`15-of-21`) BLS12-381 Quorum Certificates on `MemBackend` vs. `MdbxBackend`.
4. **Storage, Multi-Index DB & Snapshot Architecture** synthesizing verified Spike 4, Phase 1, Phase 3, and Phase 4 measurements (`libmdbx 0.9` vs. `redb 5.0` vs. Spring `chainbase`).
5. **Live Alcor Testnet (200 ms Savanna) Operational Telemetry** comparing our production `antelope-rust` validator/producer node against Spring `v1.2.2`, plus a dedicated section reserved for the post-optimization live before-vs-after delta (`perf-storage`, `perf-crypto`, `perf-tiered`).

---

## 1. Executive Scorecard — Brutally Honest Summary

| Dimension | Winner | Measured Evidence & Root Cause |
| :--- | :---: | :--- |
| **Double-precision SoftFloat (`fpu`, 80k `f64` ops)** | **`antelope-rust` (Decisive)** | **611.1 µs** (`CL ex-K1`, `656.2 µs` full) vs. Spring OC **3,740.4 µs** (**`6.1×`** raw, **`~4×`** hardware-normalized), Spring JIT **14,425.9 µs** (**`23.6×`**), Spring Interp **121,704.6 µs** (**`199×`**). Approach B pure-WASM `antelope-softfloat` + Cranelift `Inlining::Yes` eliminates 100% of Spring's host-call thunk overhead (`53%` of Spring OC `fpu` time). |
| **Pure-WASM memory loops (`mem (wasm)`, 1 MiB)** | **`antelope-rust` (Decisive)** | **63.8 µs** (`CL ex-K1`, `108.9 µs` full) vs. Spring OC **185.6 µs** (**`2.9×`** raw) and Spring JIT **779.0 µs** (**`12.2×`**). |
| **Tier-1 baseline JIT host-call boundary (`Winch` vs. `eos-vm-jit`)** | **`antelope-rust` (Decisive)** | Statically typed `Linker::func_wrap` + pooled `Store` avoids `eos-vm-jit`'s `15–59%` host-thunk penalty (`db-get`: `49.4 µs` Winch ex-K1 vs. `95.7 µs` Spring JIT; `db-iget`: `80.9 µs` Winch ex-K1 vs. `113.8 µs` Spring JIT; `cpu`: `281.8 µs` vs. `2,192.5 µs`). |
| **Memory footprint (RSS) & snapshot streaming** | **`antelope-rust` (Decisive)** | **47.75 MiB** live RSS on 200 ms Alcor Testnet (`MDBX` demand-paged OS mmap) vs. multi-GiB pre-allocated `chainbase` `shared_memory.bin`; **16.76 MiB** peak RSS on `1.36 GiB` (`17.99M`-row) byte-exact v8 snapshot round-trips (`70×` smaller than uncompressed state). |
| **Compile-time DoS safety** | **`antelope-rust` (Decisive)** | Linear-time `Winch` compiles a 173 KiB nested-block CFG bomb in **`14.76 ms`**; out-of-process `antelope-cranelift-compiler` enforces hard wall-clock timeouts (`50 ms`), killing/reaping hostile jobs cleanly with automatic Winch fallback and zero consensus stall. |
| **Minimal action controller overhead (`noop` / `noop50`, ex-K1)** | **`antelope-rust`** | **23.0–23.1 µs** (`CL ex-K1`) vs. Spring OC **38.3 µs** / JIT **34.4 µs** (`0.60×` raw; roughly **parity** after Zen 5 vs. Xeon hardware adjustment). *Caveat: including inline K1 recovery brings current Rust total to `68.2 µs`.* |
| **Secondary-index scans (`db-iget`, 80 lookups)** | **Tie (`Mem`) / Spring (`MDBX`)** | **54.7 µs** (`Mem CL ex-K1`) vs. Spring OC **51.8 µs** (`1.06×`), beating Spring JIT (`113.8 µs`) by **`2.08×`**. Persistent `MDBX` adds `~46 µs` (`100.8 µs` ex-K1), still beating Spring JIT. |
| **Small-table primary DB ops (`db-ins`, `db-get`)** | **Spring `eos-vm-oc`** | Spring OC (`46.0 µs` / `36.6 µs`) beats Rust `CL ex-K1` (`55.5 µs` / `57.3 µs`, `1.21–1.57×`) on 200-row RAM-resident tables due to Boost intrusive `multi_index` pointer directness vs. Rust's key-encoded `ChainState` + 3-level undo bridge. Both Rust `Mem` and `MDBX` still beat Spring `eos-vm-jit` (`68.2` / `95.7 µs`). |
| **Raw integer loop codegen (`cpu`, 200k `i64` rounds)** | **Spring `eos-vm-oc` (HW-normalized)** | Raw wall time is **272.1 µs** (`CL ex-K1`) vs. Spring OC **298.0 µs** (`0.91×`), but normalizing for Zen 5 (`4.3+ GHz`) vs. Coffee Lake Xeon (`4.0 GHz`), LLVM-18 (`eos-vm-oc`) still edges Cranelift on tight scalar loop codegen by **`~1.2–1.4×`**. Rust `Winch` and `Cranelift` both crush Spring JIT (`2,192.5 µs`, **`~8×`**) and Interp (`12,491.4 µs`, **`~46×`**). |
| **secp256k1 K1 recovery (`recover` & tx sig verification)** | **Spring (`libsecp256k1`)** | Pure-Rust `k256` takes **`45.1 µs/sig`** (`266.3 µs` ex-K1 / `311.4 µs` full for `recover` 5×) vs. Spring OC **`183.3 µs`** (`~30 µs/sig` in C/asm `libsecp256k1`). Furthermore, `antelope-rust` currently recovers tx signatures **synchronously on the execution thread**, adding `45.1 µs/tx` until off-thread pre-recovery is wired. |
| **Savanna BLS12-381 QC pairing verification** | **Spring (`blst` asm)** | Pure-Rust `bls12_381` (`0 unsafe`) measures **`1.26 ms`** (`1,260.1 µs`) for a 15-of-21 Savanna QC vs. `~0.4–0.6 ms` for hand-tuned x86-64 assembly `blst` in Spring. (The `perf-crypto` `VerifiedQcProof` fast-path eliminates redundant re-verification on aggregated QCs, cutting cache-hit verification to `~2 µs`.) |

---

## 2. Methodology, Hardware Disclosure & Reproduction

### 2.1 Hardware & Toolchain Comparison (Brutally Honest Caveats)

Direct wall-clock comparisons between `antelope-rust` and bare-metal `AntelopeIO/spring` span **two different machines and operating systems**; raw ratios MUST be read with these three caveats in mind:

| Parameter | `antelope-rust` Benchmark Host | `AntelopeIO/spring` Baseline Host ([`phase0-cpu-profile-targets.md`](phase0-cpu-profile-targets.md)) | Impact on Cross-Engine Comparison |
| :--- | :--- | :--- | :--- |
| **CPU** | AMD Ryzen 9 9950X3D (Zen 5, 16C/32T, 4.3 GHz base / 5.7 GHz boost, large L3 V-Cache) | Intel Xeon E-2286G (Coffee Lake, 6C/12T, 4.0 GHz) | Zen 5 holds roughly a **`1.35×–1.60×` single-thread IPC + frequency advantage** on general integer/branch code. Where Rust trails or ties on raw wall time (`cpu`, `db-get`, `recover`), Spring holds a clear hardware-normalized advantage; where Rust wins by `3×–6×` (`fpu`, `mem (wasm)`), the architectural win persists strongly after hardware normalization. |
| **SHA-NI Hardware Acceleration** | **Yes** (`sha2` runtime `cpufeatures` → `2.46 GiB/s` measured) | **No** (Coffee Lake Xeon lacks SHA-NI) | Accounts for **`~3–4×`** of the `sha256` workload gap (`57.2 µs` vs. `158.8 µs`) and lowers Rust's action/receipt hashing share inside `Ctrl Bookkp`. |
| **OS & Filesystem** | Windows 11 x86-64 MSVC (`rustc 1.100.0`, `--release`) | Ubuntu 24.04 x86-64 bare-metal (LLVM 18, Release `1.2.2-alcor-testnet.6`) | Windows NTFS `FlushViewOfFile` penalizes persistent `MDBX` durable/LIB commits (`~3.7–4.5 ms` per flush vs. Linux `ext4` `fdatasync`). See Spike 4 Linux vs. Windows comparisons in §5. |
| **Transaction Signature Recovery Scope** | **Inline on main thread** inside `SavannaChainController::apply_block_detailed` (`45.1 µs/tx`) | **Off-thread** in Spring's background `thread_pool` *before* `controller::log_applied` | To prevent apples-to-oranges distortion, Table 1 reports **BOTH** raw Rust `apply_block_detailed` time (including inline `45.1 µs` K1 recovery) AND **`CL ex-K1`** (subtracting the exact measured `45.1 µs` K1 recovery) to match Spring's `controller::log_applied` scope verbatim. |
| **State Storage Scope** | Both `MemBackend` (in-RAM) AND persistent `MdbxBackend` (`NoMetaSync`, 200 seeded rows committed to disk B+tree) | RAM-resident `chainbase` `shared_memory.bin` (`mmap`) | `MemBackend` isolates execution parity against RAM-resident `chainbase`; `MdbxBackend` measures real persistent zero-copy B+tree overhead (`txns_renewed = 133,981` with `txns_created = 1`). |

### 2.2 Reproduction Commands

All Rust measurements in §3 and §4 are reproduced directly by running the standalone zero-`unsafe` benchmark example in `crates/core/antelope-chain/examples/bench_spring_vs_rust.rs`:

```powershell
# 1. Build the out-of-process Cranelift compiler worker in --release first
cargo build --release -p antelope-wasm-wasmtime --bin antelope-cranelift-compiler

# 2. Run the full end-to-end SavannaChainController vs. Spring benchmark suite
cargo run --release -p antelope-chain --example bench_spring_vs_rust
```

*(Pass `-- --skip-mdbx` to run only the `MemBackend` tiers. The harness deploys all 10 contracts via real signed `eosio::setcode` transactions, seeds 200 rows into `b.dbget` and `b.dbiget` via real signed `seed` actions, advances Savanna 2-chain LIB with 15-of-21 BLS12-381 QCs so seeded data commits irreversibly into persistent MDBX B+tree pages, replays identical wire `SignedBlock` bytes across all 5 validators, and asserts **bit-exact `action_mroot` consensus** across `Wasmi == Winch == Cranelift == MDBX-Winch == MDBX-Cranelift` on every single block.)*

---

## 3. End-to-End `SavannaChainController` Latency vs. Spring v1.2.2

### 3.1 Table 1 — Full End-to-End Transaction Latency (`apply_block_detailed`, median µs / tx)

Measured across warm multi-transaction blocks (`5–25` signed transactions/block, `9–11` timed blocks after 1 warmup block, `100%` WASM `PreparedCache` hit rate, `5,735` hits / `10` cold misses totaling `202.23 ms` cold OOP compile across all 10 contracts).

- **`Wasmi`, `Winch`, `CL`, `MDBX-CL`:** Raw `DetailedBlockOutcome.profile.trx_exec_us / Tx` — includes **everything** on the execution thread: Level-2 RAII undo (`begin_transaction` + `squash`), `PackedTransaction` unpack, `trx.id()` SHA-256, expiration, TaPoS, transaction deduplication, **inline K1 ECDSA signature recovery (`45.1 µs/tx`)**, authority checking, initial NET calculation, WASM execution via `PreparedCache` + `ApplyHostBackend` over `ChainState`, `ActionReceipt` SHA-256 digests, RAM billing + `verify_account_ram_usage`, permission usage update, CPU/NET billing, `process_block_resource_usage`, `action_mroot`, and `SavannaValidState::advance`.
- **`CL ex-K1`:** `CL - 45.1 µs` — exact scope match to bare-metal Spring's `controller::log_applied` (which excludes off-thread signature recovery).

| Workload | Description | Tx/B | `Wasmi` (µs) | `Winch` (µs) | `CL` (µs) | **`CL ex-K1` (µs)** | `MDBX-CL` (µs) | Spring OC (µs) | Spring JIT (µs) | Spring Int (µs) | `CL ex-K1 / OC` |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `noop` | Empty `apply`, 1 page (64 KiB) | 25 | 66.3 | 70.9 | 68.2 | **23.1** | 80.5 | 38.3 | 34.4 | 57.4 | **0.60×** |
| `noop50` | 50 `env.*` imports, 2 pages, 16 KiB active data | 25 | 68.3 | 67.7 | 68.2 | **23.0** | 72.5 | 38.3 | 34.4 | 57.4 | **0.60×** |
| `db-ins` | 20 primary inserts (100 B payload + RAM billing) | 20 | 136.7 | 131.0 | 100.6 | **55.5** | 131.0 | 46.0 | 68.2 | 277.6 | 1.21× |
| `db-get` | 50 primary lookups (100 host calls, 200 rows) | 20 | 106.0 | 94.5 | 102.5 | **57.3** | 126.8 | 36.6 | 95.7 | 623.9 | 1.57× |
| `db-iget` | 80 secondary `idx64` lookups + range scans | 20 | 122.1 | 126.0 | 99.8 | **54.7** | 145.9 | 51.8 | 113.8 | 552.4 | **1.06×** |
| `sha256` | Host `env.sha256` of 16 KiB × 4 (64 KiB) | 20 | 91.6 | 97.4 | 102.3 | **57.2** | 102.9 | 158.8 | 236.4 | 1,183.5 | **0.36×*** |
| `recover` | 5× host `env.recover_key` (secp256k1 K1) | 8 | 295.2 | 295.9 | 311.4 | **266.3** | 311.9 | 183.3 | 223.3 | 324.4 | 1.45× |
| `cpu` | Pure WASM `i64` xorshift64 loop (200k rounds) | 8 | 845.9 | 326.9 | 317.2 | **272.1** | 321.8 | 298.0 | 2,192.5 | 12,491.4 | **0.91×**† |
| `mem (wasm)` | Pure WASM `i64` fill + copy (64 KiB × 8 = 1 MiB) | 10 | 380.5 | 178.7 | 108.9 | **63.8** | 114.2 | 185.6 | 779.0 | 8,355.9 | **0.34×** |
| **`fpu`** | 20k × 4 double SoftFloat (`mul/add/div/sub`) | 5 | 2,147.2 | 1,142.6 | 656.2 | **611.1** | **652.2** | 3,740.4 | 14,425.9 | 121,704.6 | **0.16×** |

*\*`sha256` benefits directly from Zen 5 hardware SHA-NI (`2.46 GiB/s`) vs. Spring's non-SHA-NI Xeon host.*  
*†On `cpu`, Zen 5 IPC/clock offsets LLVM-18's denser integer loop codegen; hardware-normalized, `eos-vm-oc` still leads Cranelift by `~1.2–1.4×`, while both Rust Winch and Cranelift beat `eos-vm-jit` by `~7.8–8.1×`.*

### 3.2 Table 2 — Exact Overhead Decomposition (Isolated VM vs. Full Controller, Cranelift, median µs / tx)

This table directly closes the isolated-VM caveat of [`phase3-compiled-tiers-bench.md`](phase3-compiled-tiers-bench.md) by measuring **all four layers back-to-back in the same binary on the same CPU**:

- **`Iso Wasmi` / `Iso Winch` / `Iso CL`:** Isolated `WasmEngine::execute` over `HostRuntime<InMemoryHostBackend>` (zero controller, zero undo, zero crypto).
- **`Ctrl VM`:** `profile.wasm_exec_us / N` inside `SavannaChainController` (Wasmtime Cranelift + `ApplyHostBackend` bridged to live `ChainState` + `ActionIteratorCaches`).
- **`Ctrl Bookkp`:** `(Controller trx_exec_us / N - 45.1 µs K1) - Ctrl VM` — exact non-VM controller bookkeeping (Level-2 RAII undo, unpack, `trx.id()` SHA-256, TaPoS, dedup, authority verification, `ActionReceipt` SHA-256 digests, RAM/CPU/NET billing, `action_mroot`).
- **`BlkTot CL`:** End-to-end wall-clock `apply_block_detailed` time per tx (adding block header decode, producer ECDSA signature verify, SHiP 19-table delta generation, and `commit_block`).

| Workload | `Iso Wasmi` (µs) | `Iso Winch` (µs) | `Iso CL` (µs) | **`Ctrl VM` CL (µs)** | **`CL ex-K1` (µs)** | **`Ctrl Bookkp` (µs)** | `BlkTot CL` (µs) | `MDBX-Winch` (µs) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `noop` | 0.5 | 0.6 | 0.6 | **2.1** | 23.1 | **+21.0** | 73.6 | 72.2 |
| `noop50` | 1.0 | 1.0 | 1.1 | **2.5** | 23.0 | **+20.5** | 75.1 | 74.3 |
| `db-ins` | 7.5 | 4.6 | 4.6 | **32.0** | 55.5 | **+23.5** | 132.3 | 117.8 |
| `db-get` | 23.2 | 15.0 | 10.9 | **29.1** | 57.3 | **+28.3** | 110.5 | 129.7 |
| `db-iget` | 45.5 | 33.7 | 40.1 | **29.7** | 54.7 | **+25.0** | 109.4 | 145.6 |
| `sha256` | 26.7 | 28.7 | 28.2 | **29.4** | 57.2 | **+27.9** | 114.5 | 99.2 |
| `recover` | 225.8 | 229.2 | 227.4 | **228.0** | 266.3 | **+38.3** | 344.3 | 300.1 |
| `cpu` | 746.2 | 227.9 | 225.2 | **230.2** | 272.1 | **+41.9** | 359.7 | 341.2 |
| `mem (wasm)` | 313.9 | 98.8 | 33.5 | **34.2** | 63.8 | **+29.6** | 134.2 | 168.3 |
| `fpu` | 2,025.0 | 1,081.8 | 601.2 | **572.0** | 611.1 | **+39.1** | 698.4 | 1,156.6 |

**Key Decomposition Findings:**

1. **Fixed non-VM controller bookkeeping is `~21–28 µs/tx` on typical transactions (`~38–42 µs` on smaller 5–8 tx blocks where `onblock` + block-level work amortizes over fewer txs).** Compare this to Spring's `~35 µs` non-VM controller baseline (`noop = 38.3 µs` minus `~3 µs` VM/host): `antelope-rust`'s Level-2 RAII undo journal, `ActionReceipt` SHA-256 hashing, and RAM/CPU/NET billing already match Spring's C++ controller efficiency!
2. **Inline main-thread K1 signature recovery (`45.1 µs/tx`) is currently the single largest non-VM bottleneck on simple transactions:** On `noop`, `45.1 µs` out of `68.2 µs` (**`66.1%`**) is pure-Rust `k256` signature recovery running synchronously inside `execute_packed_input_transaction`. Moving transaction key recovery off-thread onto the P2P/HTTP ingress worker pool (matching Spring's `transaction_metadata::recover_keys` thread pool) will immediately drop simple `noop`/`transfer` validation latency by **`~2.5×–3.0×`** and boost `noop` block-apply throughput from `~12,800 tx/s` toward **`>30,000 tx/s`**.
3. **Database adapter bridge accounts for `+18–27 µs` on DB-intensive contracts:** On `db-ins`, `Ctrl VM` (`32.0 µs`) is `+27.4 µs` above `Iso CL` (`4.6 µs`) because every insert traverses `ApplyHostBackend` → `ActionDbContext` → 3-level undo journal + `table_id_object` counter + `RamDeltaList` billing; on `db-get`, `Ctrl VM` (`29.1 µs`) adds `+18.2 µs` (`~360 ns` per `db_find_i64` + `db_get_i64` pair over `ChainState` vs. `InMemoryHostBackend`). Conversely, on `db-iget`, `ChainState`'s contiguous key-encoded B-tree range scan (`29.7 µs`) actually beats `InMemoryHostBackend` (`40.1 µs`).
4. **Pure-compute and crypto workloads show near-zero VM-to-controller bridge drag:** `sha256` (`28.2 → 29.4 µs`), `recover` (`227.4 → 228.0 µs`), `cpu` (`225.2 → 230.2 µs`), `mem (wasm)` (`33.5 → 34.2 µs`), and `fpu` (`601.2 → 572.0 µs`) execute at full native Cranelift speed inside `SavannaChainController`.

### 3.3 Table 3 — Single-Transaction Speculative RPC Push (`push_transaction_speculative`, median µs / tx)

Measured directly on `SavannaChainController<MemBackend>` (each call opens a fresh Level-1 `BlockSession` + Level-2 `Transaction` undo session, executes, and rolls back completely):

| Workload | Signed `Winch` (µs) | Signed `CL` (µs) | Read-Only `Wasmi` (µs) | Read-Only `Winch` (µs) | Read-Only `CL` (µs) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `noop` | 63.9 | 76.3 | 16.2 | 14.7 | **14.6** |
| `noop50` | 68.4 | 65.7 | 20.6 | 15.8 | **15.7** |
| `db-ins` | 89.9 | 97.5 | *n/a (write)* | *n/a (write)* | *n/a (write)* |
| `db-get` | 108.7 | 85.9 | 49.2 | 37.4 | **37.0** |
| `db-iget` | 90.5 | 89.4 | 50.8 | 40.2 | **40.2** |
| `sha256` | 89.0 | 88.6 | 38.8 | 41.8 | **41.4** |
| `fpu` | 1,133.4 | **638.2** | 2,038.2 | 1,057.8 | **603.2** |

Notice that `Read-Only CL` (`14.6–15.7 µs` on `noop`/`noop50`, `37.0 µs` on `db-get`, `603.2 µs` on `fpu`) closely confirms the `CL ex-K1` decomposition in Table 2 (minus expiration/TaPoS/dedup/auth/CPU-NET billing), and executes completely off the consensus write path with zero state leakage.

---

## 4. Full Savanna Block-Apply & Block-Production Throughput & Crypto Breakdown

### 4.1 Table 4 — Full Savanna Block Throughput (`produce_block` & `apply_block_detailed`, `ExecutionTier::Cranelift`)

Includes complete wire `SignedBlock` decoding, `transaction_mroot` verification, producer ECDSA signature verification, optional **21-finalizer (`15-of-21`) BLS12-381 Quorum Certificate** verification + 2-chain LIB advancement, `eosio::onblock`, all signed user transactions, `action_mroot`, `SavannaValidState` Merkle tree update, Spring-exact 19-table SHiP delta construction, and `commit_block` (+ per-block `MDBX` `commit_irreversible` on the `15/21 QC` scenario):

| Scenario | Tx/Blk | Producer Build (`Winch`, ms) | `MemBackend` Apply (ms) | `Mem` Blk/s | **`Mem` Tx/s** | `MdbxBackend` Apply (ms) | `MDBX` Blk/s | **`MDBX` Tx/s** |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `noop (50 tx, no QC)` | 50 | 4.18 | **3.90** | 256.4 | **12,818** | **3.90** | 256.4 | **12,821** |
| `noop (50 tx, 15/21 QC)` | 50 | 5.79 | **5.02** | 199.3 | **9,963** | 10.79 | 92.7 | **4,635** |
| `db-ins (20 tx, no QC)` | 20 | 2.84 | **2.45** | 408.5 | **8,170** | 2.99 | 334.6 | **6,692** |
| `db-get (50 tx, no QC)` | 50 | 5.21 | **4.88** | 205.0 | **10,252** | 6.66 | 150.2 | **7,508** |
| `fpu (10 tx, no QC)` | 10 | 11.63 | **6.62** | 151.0 | **1,510** | 6.76 | 147.9 | **1,479** |

**Critical Insight — Exact Lab Reproduction of Live Alcor Testnet Bottlenecks:**
Compare `noop (50 tx, no QC)` vs. `noop (50 tx, 15/21 QC)` on `MdbxBackend`:
- On `MemBackend`, adding a 15-of-21 BLS12-381 QC adds **`+1.12 ms`** (`3.90 → 5.02 ms`), matching our standalone `1.26 ms` BLS12-381 pairing measurement.
- On `MdbxBackend` (`DurabilityMode::NoMetaSync`, default `lib_sync_interval = 1`), adding a 15-of-21 QC advances LIB on every single block and adds **`+6.89 ms`** (`3.90 → 10.79 ms` = `~1.26 ms` BLS QC + **`~5.6 ms` NTFS per-block LIB `FlushViewOfFile`**) — reproducing almost identically the `3.71 ms` LIB flush + `1.39 ms` header/QC split measured live on Alcor Testnet (§6)!

### 4.2 Table 5 — Pure-Rust Crypto Primitives on Benchmark Host

| Primitive | Pure-Rust Crate (`0 unsafe`) | Measured Median | Throughput / Notes | Spring C/Asm Comparison |
| :--- | :--- | ---: | :--- | :--- |
| **1× K1 ECDSA tx sig recovery** | `k256 0.14` | **`45.1 µs`** | `~22,170 sig/s` per core | Spring `libsecp256k1` (`~30 µs/sig`, `~1.5×` faster; runs off-thread) |
| **1× SHA-256 (64 KiB)** | `sha2 0.10` (SHA-NI) | **`24.8 µs`** | **`2.46 GiB/s`** | Hardware-accelerated via runtime `cpufeatures`; matches OpenSSL SHA-NI |
| **1× Savanna 15/21 BLS12-381 QC verify** | `bls12_381 0.9` | **`1,260.1 µs`** (`1.26 ms`) | Full subgroup + multi-pairing | Spring `blst` x86-64 asm (`~0.4–0.6 ms`, `~2–3×` faster) |

---

## 5. Storage & Snapshot Architecture (`MDBX` vs. `redb` vs. Spring `chainbase`)

`antelope-rust` replaces Spring's fixed-size, RAM-bound `chainbase` (`shared_memory.bin` mapped eagerly into virtual/resident memory) with a **two-tier architecture**:
1. **Hot Reversible Execution Tier:** In-RAM 3-level nested-undo `BlockSession` (`Block → ScheduledTx → Transaction`) + bounded-RAM `ReversibleOverlay` (`max_ram_blocks = 64`, `max_ram_bytes = 16 MiB`) with automatic sequential disk WAL spillover (eliminating OOM on arbitrary Savanna finality stalls).
2. **Persistent Finalized Tier (`StateStore`):** Pluggable `libmdbx 0.9` (`MdbxBackend` with `prime_for_permaopen` 34-DBI caching + 32-shard parked `RO` transaction `reset`/`renew` pool) or pure-Rust `redb 5.0`.

### 5.1 Multi-Index DB & Commit Latency at Scale (Verified from [`spike-04-storage-bench.md`](spike-04-storage-bench.md))

| Benchmark Metric (Linux x86-64, 500k rows / 256–272 MiB DB) | `MdbxBackend` (`libmdbx 0.9`) | `RedbBackend` (`redb 5.0`) | Spring `chainbase` (Architecture Comparison) |
| :--- | :---: | :---: | :--- |
| **Primary point lookup (`db_find`, p50 / p99)** | **`1.17 / 2.37 µs`** | `2.02 / 7.28 µs` | Sub-µs *only while 100% RAM-resident*; degrades catastrophically if working set swaps. |
| **Secondary `f64` `lower_bound` (p50 / p99)** | **`1.29 / 2.49 µs`** | `1.65 / 3.90 µs` | Exact `-0.0 == +0.0` tie-breaking verified bit-exact across all backends. |
| **16-row reverse scan (`rev16`, p50 / p99)** | **`1.67 / 4.71 µs`** | `2.62 / 10.35 µs` | `MDBX` keeps `3.1×–3.5×` tighter p99 than `redb` once DB exceeds userspace cache. |
| **Durable 5,000-op block commit (~25.8k KV ops, p50 / p99 / max)** | **`150.5 / 176.6 / 190.8 ms`** (fits 200 ms budget!) | `234.0 / 255.8 / 343.1 ms` (misses 200 ms) | `chainbase` has no per-block atomic disk durability (requires clean shutdown or dirty-flag full replay/snapshot reload on `kill -9`). |
| **Disk growth under sustained updates** | **`0%`** (`256 → 256 MiB`) | `0%` (`durable`) / `2.0×` (`deferred`) | Fixed pre-allocated `--chain-state-db-size-mb` file (commonly 32–128 GiB on mainnets). |
| **1,000-block Savanna finality stall (`114.27 MiB` write-sets)** | **`10.50 MiB` Peak RAM** (`23.11 s` catch-up) | **`10.50 MiB` Peak RAM** (`9.67 s` catch-up) | Unbounded undo growth inside fixed `shared_memory.bin` risks `chainbase` full crash. |
| **Concurrent 8-thread MVCC RPC scans** | Parked `RO` `reset`/`renew` pool (`1` txn created / `133,981` renewed in §4) | **`515k–563k` 50-row scans/s** (`p50 = 9–10 µs`) | `nodeos` read-only thread pool requires `read-only-threads` lock coordination against writer. |

### 5.2 Real-Network Portable v8 Snapshot Round-Trip & State Load (Verified from [`phase1-snapshot-roundtrip.md`](phase1-snapshot-roundtrip.md), Phase 3, and [`phase4-shadow-report.md`](phase4-shadow-report.md))

| Network & Snapshot | Rows | Uncompressed Size | `antelope-rust` Streaming Round-Trip | Peak RSS | `MdbxBackend` Load / Export & Parity |
| :--- | ---: | ---: | :---: | ---: | :--- |
| **`ultra-testnet`** (`h347,606,626`, Savanna v8 + fork) | `522,862` | `32.27 MiB` | `0.198 s` (`162.9 MiB/s`, `0` diff) | **`15.59 MiB`** | `25/25` std + fork section byte-identical |
| **`proton-testnet`** (`h419,305,180`, legacy-in-v8) | **`2,321,113`** | `183.10 MiB` | `0.852 s` (`214.9 MiB/s`, `0` diff) | **`15.73 MiB`** | **`MdbxBackend` beats `redb` by `2.54×` faster load, `4.14×` faster export, `24.5%` smaller DB**, `0` diffs |
| **`telos-testnet`** (`h458,493,547`, Savanna v8) | **`15,144,096`** | `1,178.99 MiB` | **`6.116 s`** (`192.8 MiB/s`, `0` diff) | **`16.76 MiB`** | Full 15.14M-row snapshot loaded into persistent `MdbxBackend` in **`50.80 s`**; `550` live Savanna blocks shadowed with **`99/99` RPC checks = `0` divergences** |
| **Combined 3-Chain Total** | **`17,988,071`** | **`1.36 GiB`** | **`7.166 s`** (`3/3` exact SHA-256) | **`<= 16.76 MiB`** | **`70×` lower peak RSS** than uncompressed state; `O(1)` streaming memory regardless of chain size |

---

## 6. Live Alcor Testnet (200 ms Savanna) Operational Telemetry vs. Spring v1.2.2

Captured continuously from a live `antelope-rust` active block producer & Savanna finalizer node (`Wasmtime Winch` + `MdbxBackend`, `DurabilityMode::NoMetaSync`) participating on the 200 ms Savanna Alcor Testnet alongside `AntelopeIO/spring` `v1.2.2` peers:

### 6.1 Pre-Optimization Live Baseline (Verified 3.0-Hour Soak Run)

| Operational Metric | `antelope-rust` Live Baseline (Pre-Opt) | Typical `Spring v1.2.2` Reference Behavior | Engineering Takeaway |
| :--- | :---: | :---: | :--- |
| **Process Resident Memory (RSS / `WorkingSet64`)** | **`47.82 MiB`** | Multi-GiB (`chainbase` `shared_memory.bin` + `eos-vm-oc` code cache) | **Order-of-magnitude lower RAM**; runs comfortably on minimal cloud instances without hugepage/swap tuning. |
| **Continuous Soak Duration & Blocks Applied** | **`47,947+` blocks** over **`3.26 h`** (`1,000`-block rolling steady-state measured at `3.00 h` / `44,107` blocks) | Continuous 200 ms (5 blk/s) cadence | Zero crashes, zero panics, zero memory leak (`47.82 MiB` flat). |
| **Block Production Reliability (30-block rounds)** | **`3,690` produced blocks = `123` consecutive `30/30` rounds**, **`0` fork switches** | Target `30/30` rounds at 200 ms cadence | **100.0% slot delivery** across 123 consecutive scheduled rounds alongside live Spring `v1.2.2` peers. |
| **Local Block Production Build Time** | **`2.24 ms`** avg (`0 µs` LIB flush during production) | `~0.5–3.0 ms` (200 ms slot budget) | Leaves **`>98.8%`** of the 200 ms slot budget free, with `~1.47 ms` spent re-verifying locally aggregated QCs. |
| **Block Apply Latency (1,000-block p50 / avg / p95 / p99 / max)** | **`5.49 ms`** p50 / **`6.42 ms`** avg / `8.69 ms` p95 / `46.50 ms` p99 / `142.8 ms` max | `~1–3 ms` on Linux `ext4` (RAM-only `chainbase`, no per-block disk flush) | Well inside 200 ms cadence (`<3.5%` of block interval), with **88.4%** concentrated in two targets below. |
| ↳ *`lib_flush_us` (per-block MDBX LIB commit)* | **`4.26 ms`** (`66.5%` of avg) | `0 ms` (RAM-only `chainbase`) | **Target #1 (`perf-storage`):** Calling `commit_irreversible` on every received block triggered 5 Hz NTFS `FlushViewOfFile`. Batching up to `lib_sync_interval = 25` coalesces 25 blocks into 1 atomic MDBX write. |
| ↳ *`header_qc_us` (header + BLS12-381 QC verify)* | **`1.41 ms`** (`21.9%` of avg) | `~0.4–0.6 ms` (`blst` asm) | **Target #2 (`perf-crypto`):** Pure-Rust `bls12_381` pairing + redundant re-verification of locally aggregated QCs (`VerifiedQcProof` cuts hit latency to `~2 µs`). |
| ↳ *`trx_exec_us` (transactions + WASM VM)* | **`0.67 ms`** (`avg_wasm_exec_us = 343 µs`) | `~0.4–1.0 ms` (`eos-vm-oc`) | **Target #3 (`perf-tiered` + `SoftwareBoundsGuard`):** Live inspection revealed CDT `memory.grow` contracts (`eosio`) were silently routing through `InterpreterFallback` (`wasmi`). Enabling clean-room `SoftwareBoundsGuard` + non-blocking `Winch → OOP Cranelift` promotes real CDT contracts natively to `.aclr` disk cache. |
| ↳ *`state_commit_us` (staging + SHiP + commit)* | **`0.06 ms`** (`1.0%` of avg) | Included in apply | Virtually zero overhead (`62 µs` per block). |
| ↳ *`wasm_compile_us` (steady-state)* | **`0 µs`** (`100%` `PreparedCache` hit rate) | `0 µs` (steady-state cache hit) | Zero steady-state JIT compilation overhead. |

### 6.2 Post-Optimization Live Alcor Delta (Measured Cold on Live 200 ms Testnet)

Deployed live on Alcor Testnet (`engine = "tiered"`, `backend = "mdbx"`, `lib_sync_interval = 25`, `VerifiedQcProof`, `SoftwareBoundsGuard` + 15 s background OOP Cranelift budget) and measured over a clean, unperturbed **`1,000`-block rolling steady-state window** (`1,254` total blocks applied, `90/90` produced blocks across `3` consecutive `30/30` rounds, `0` fork switches, `1,182` strong QCs formed, `49,706` votes processed, `0` rejected):

| Live Alcor Metric (200 ms Savanna, 1,000-block window) | Pre-Opt Baseline (`winch`, `lib_sync=1`) | Post-Opt Live Measured (`tiered`, `lib_sync=25`) | Speedup / Delta | Primary Driver |
| :--- | :---: | :---: | :---: | :--- |
| **Block Apply Latency `p50` (median)** | `5,486 µs` (`5.49 ms`) | **`1,825 µs` (`1.83 ms`)** *(QC-hit remote blocks: `~0.63–0.80 ms`)* | **`3.01×` faster** (`-66.7%`) | `perf-storage` + `perf-crypto` + `perf-tiered` |
| **Block Apply Latency `avg`** | `6,416 µs` (`6.42 ms`) | **`1,839 µs` (`1.84 ms`)** *(steady-state remote: `1.73 ms`)* | **`3.49×` faster** (`-71.3%`) | `perf-storage` + `perf-crypto` + `perf-tiered` |
| **Block Apply Latency `p95` / `p99`** | `8.69 ms` / `46.50 ms` | **`3.04 ms` / `8.41 ms`** | **`2.86×` / `5.53×` faster** | `perf-storage` (`-81.9%` p99 tail) |
| **Block Apply Latency `max` spike** | `142.8 ms` | **`35.5 ms`** | **`4.02×` tighter** (`-75.1%`) | Eliminated 5 Hz NTFS flush contention |
| **↳ `avg_lib_flush_us` (MDBX LIB commit)** | `4,264 µs` (`4.26 ms`) | **`257 µs` (`0.26 ms`)** *(4 flushes / 90 remote blocks)* | **`16.59×` faster** (`-94.0%`) | `perf-storage` (`lib_sync_interval = 25` deduped batches) |
| **↳ `avg_header_qc_us` (header + BLS QC)** | `1,407 µs` (`1.41 ms`) | **`1,073 µs` (`1.07 ms`)** *(33–66% remote `VerifiedQcProof` hits @ `170–240 µs`)* | **`1.31×` faster** (`-23.7%`) | `perf-crypto` (BLS hot-path + `VerifiedQcProof`) |
| **↳ `avg_trx_exec_us` (`eosio::onblock` + txs)** | `674 µs` (`0.67 ms`) | **`443 µs` (`0.44 ms`)** *(steady-state remote: `341.5 µs`)* | **`1.52×` faster** (`-34.3%`) | `perf-tiered` + `SoftwareBoundsGuard` |
| **↳ `avg_wasm_exec_us` (live `eosio` VM)** | `343 µs` *(wasmi fallback)* | **`212 µs`** *(steady-state remote: **`190.0 µs`**)* | **`1.62×`–`1.81×` faster** | Real 380 KiB `eosio` promoted to **`4.66 MiB` `.aclr`** |
| **Local Block Production (`LOCAL_PROD`, 30-block round)** | `2,240 µs` avg (`2.24 ms`) | **`613 µs` avg / `577 µs` median (`482–942 µs`)** *(all 90 log blocks: `812 µs` median)* | **`3.65×` faster** (`-72.6%`) | `VerifiedQcProof` skips local QC re-verify + Cranelift `onblock` |
| **Steady-State RSS (`WorkingSet64`)** | `47.82 MiB` | **`49.01 MiB`** *(incl. `4.66 MiB` compiled Cranelift `eosio`)* | `+1.19 MiB` (`<50 MiB` total) | `MdbxBackend` + verified `.aclr` cache |
| **Reliability & Live Spring `v1.2.2` Parity** | `123 × 30/30` / `0` forks | **`3 × 30/30` (`90/90` blks) / `0` forks**; **`id` & `action_mroot` 100% exact vs. Spring `v1.2.2`** | **0 divergences** | Crash-safe `BlockLog` + `fork_db` resume verified live mid-batch |

**Key Live-Production Engineering Takeaways:**
1. **Production verification caught two real-world blockers invisible in micro-benchmarks:** On live Alcor Testnet, the `eosio` system contract (`379,664 B` C++ CDT WASM) uses `memory.grow` (via `sbrk()`), which previously routed all CDT contracts silently to `wasmi` under `MemoryShrinkStrategy::InterpreterFallback`, and its rewritten SoftFloat+depth-checked binary exceeded the initial synchronous `2,000 ms` OOP Cranelift timeout. Enabling our zero-`unsafe` clean-room `MemoryShrinkStrategy::SoftwareBoundsGuard` (verified `33/33` bit-exact in `antelope-vm-suite` triple-tier lockstep and live against Spring `v1.2.2` `action_mroot`) plus a `15,000 ms` non-blocking background timeout in `WasmtimeTier::Tiered` immediately promoted `eosio` asynchronously to a SHA-256-verified `4.66 MiB` `.aclr` artifact with zero consensus stall, cutting live `eosio::onblock` WASM execution from **`343 µs` → `190 µs`**.
2. **Mid-batch crash-safe recovery proven on live testnet:** Killing the node mid-batch (`24` finalized blocks buffered past the last MDBX checkpoint) and restarting replayed all `24` blocks cleanly from `BlockLog` + `fork_db.dat` and caught up at `+112 blk/s` in `<1 s` with `0` fork switches.
3. **Sub-millisecond block production at 200 ms cadence:** Every block in the steady-state 30-block production round completed in **`482–942 µs`** (`577 µs` median, `613 µs` avg) with full 15-of-21 Savanna BLS12-381 Quorum Certificates — consuming **`0.31%`** of the 200 ms slot budget.

---

## 7. Track P2 Combined Results (`>38k tx/s`, Sub-ms Remote Alcor, Spring DB & RPC Parity)

Following the §3–§6 baseline above, **Track P2** shipped four zero-`unsafe` architectural optimizations plus empirical crash-recovery hardening:

1. **Zero-Allocation Stack-Key `ChainState` + `ApplyHostBackend` Fast Path (`2876570`):** Replaced heap `Vec<u8>` key encoding with inline `StackKey` (`INLINE_KEY_MAX_LEN = 64`), fixed-size LE codecs for `TableIdRow`/`ResourceUsageRow`, same-frame in-place undo reuse, and strictly action-scoped `InlineTableCache` / `last_kv_raw` / `InlineSecKeyCache` — eliminating redundant backend probes (`1` `TableId` lookup per action instead of `50–80`) with zero RAM/undo divergence.
2. **Off-Thread `PreRecoveryPool` & Opaque `PreRecoveredTx` / `PreRecoveredBlock` (`a39c92d`, `519a0b7`):** Bounded persistent `std::thread` pool (`1..=64` workers, default `min(cpus, 8)`) cryptographically bound to `(chain_id, allow_em_ed_keys, spec_key_types_mask, SHA-256(packed_trx))`, wired into `antelope-node` P2P `ApplyRawBlock`, HTTP/P2P `PushTransaction`, and mempool `produce_block_with_pre_recovered` (fail-closed fallback on any mismatch, tamper, or PQ signature).
3. **BLS12-381 G2 Subset Summation Proof Fast Path (`eb64ac1`, `519a0b7`):** `AggregatingQc::try_verify_incoming_qc_from_votes` caches subgroup-verified per-voter `BlsVerifiedG2Vote` points and proves *any* 15-of-21 remote subset (strong, weak-from-strong, dual-policy) in **`17.66 µs`** (`19.67 µs` end-to-end) vs. **`1,230.7 µs`** full pairing (**`69.7×` faster**), closing the remote Alcor cache-miss gap.
4. **Canonical Spring `fc::exception` RPC Error Parity (`86ec16b`, `58551cc`):** Exhaustive `SpringRpcError` mapping matching upstream `AntelopeIO/spring` `exceptions.hpp` codes (`3000000`–`3200006`) with `HostAbort` anti-spoofing priority and live contract loopback verification.

### 7.1 Track P2 Combined `bench_spring_vs_rust` vs. Spring `v1.2.2` (`eos-vm-oc`)

Measured with `cargo run --release -p antelope-chain --example bench_spring_vs_rust` (8-worker `PreRecoveryPool`, Cranelift, bit-exact `action_mroot` asserted vs. sync on every block):

| Workload | Tx/B | Sync Rust (µs/tx) | **Track P2 `Hints` (µs/tx)** | Spring `eos-vm-oc` (µs/tx) | **`Hints / OC`** | Track P2 Block Throughput (`Hints`) | Speedup vs. Sync |
| :--- | ---: | ---: | ---: | ---: | :---: | ---: | :---: |
| **`noop`** | 25 / 50 | `67.8` | **`21.4`** | `38.3` | **`0.56×` (`1.79×` faster)** | **`38,411 tx/s`** (`1.30 ms/blk`, `768 blk/s`) | **`2.70×`–`3.17×`** |
| **`noop` + 15/21 QC + Proof** | 50 | `101.6` | **`26.0–28.6`** | `38.3` | **`0.68×`** | **`34,919–38,542 tx/s`** (`1.30–1.43 ms/blk`) | **`3.55×`–`3.95×`** |
| **`db-ins`** (20 stores + RAM) | 20 | `90.8–92.9` | **`45.8–47.5`** | `46.0` | **`1.00×`–`1.03×` (parity!)** | **`15,744–16,508 tx/s`** (`1.21–1.27 ms/blk`) | **`1.79×`–`1.98×`** |
| **`db-get`** (50 find+get) | 20 / 50 | `84.5–84.8` | **`37.7–43.3`** | `36.6` | **`1.03×`–`1.18×`** | **`22,644–24,139 tx/s`** (`2.07–2.21 ms/blk`) | **`1.94×`–`2.24×`** |
| **`db-iget`** (80 `idx64` ops) | 20 | `87.3–89.2` | **`41.4–41.6`** | `51.8` | **`0.80×` (`20%` faster)** | — | **`2.11×`–`2.14×`** |
| **`fpu`** (SoftFloat 3e, `0 unsafe`) | 5 / 10 | `661.8` | **`610.6`** | `3,740.4` | **`0.16×` (`6.13×` faster)** | **`1,508–1,531 tx/s`** | **`1.06×`–`1.09×`** |

### 7.2 Live Alcor Testnet Side-by-Side Delta (Pre-Track-P2 vs. Track P2 on Identical Live Blocks)

Measured side-by-side at live Alcor Testnet head `#5,660,947` on the same host (running pre-P2 producer alongside an isolated non-producing Track P2 `mdbx/tiered` full node):

| Live 200 ms Alcor Metric | Pre-Track-P2 (`560aa69`) | **Track P2 (`519a0b7`)** | Improvement |
| :--- | ---: | ---: | :---: |
| **Remote Block Apply `p50` (median)** | `1,892 µs` (`1.89 ms`) | **`666 µs` (`0.67 ms`)** | **`2.84×` faster (`-64.8%`)** |
| **↳ `header_qc` average** | `976 µs` | **`284 µs`** | **`3.44×` faster (`-70.9%`)** |
| **↳ `wasm_exec` average (`eosio` `.aclr`)** | `188 µs` | **`173 µs`** | `-8.0%` |
| **↳ `lib_flush` average (`lib_sync=25`)** | `223 µs` | **`169 µs`** | `-24.2%` |

### 7.3 Empirical Dirty-Kill & Power-Loss Crash Recovery Verification

Unlike Spring's in-place `chainbase` `shared_memory.bin` mmap (where an abrupt crash sets the dirty flag and typically requires a full snapshot restore or replay), `antelope-rust` was stress-tested on an isolated non-producing live Alcor node using hard `TerminateProcess` (`kill -9` equivalent) and injected torn-file corruption:

- **Hard dirty kills (`4×` back-to-back mid-live-sync & mid-LIB-batch):** Cold-resumed directly from atomic CoW `MDBX` (`NoWriteMap` + `NoMetaSync` + periodic `db.sync(true)`) + `BlockLog` + `fork_db.dat` in **`0.51–0.52 s`** with **`0` snapshot repairs** and bit-exact LIB `id`/`action_mroot` parity against the live producer.
- **Injected power-loss torn files (`17 B` garbage appended to `blocks.log` + deleted `blocks.index` + `.aclr` truncated to `1/3` size):** Self-healed automatically (tail truncation, index rebuild, SHA-256 `.aclr` cache-miss fallback) and caught up to live head in **`0.55 s`**.
- **Zero-corrupted `fork_db.dat` (simulated torn rename on power loss):** `ForkDbStore::open_or_recover` quarantines the corrupt file to `fork_db.dat.corrupt`, cleans orphan `fork_db.dat.tmp.*` files, resumes from finalized `MDBX` + `BlockLog`, and caught up `1,343` live blocks at **`455–464 blk/s`** in **`3.48 s`** (`parity = True`). *(By design, finalizer `safety.dat` (`SB-04`) remains strictly fail-closed so a finalizer can never double-vote after disk corruption.)*

---

## 8. Remaining Future Evaluation Items

1. **Bare-Metal Linux x86-64 / `aarch64` Production Profiling:** Confirm `ext4` / NVMe `MdbxBackend` and `PreRecoveryPool` scaling on dedicated Ubuntu Server hardware beside live Spring `v1.2.2` peers.
2. **Optional `libsecp256k1` / `blst` Crypto Feature Flag (Future Evaluation):** Pure-Rust `k256` and `bls12_381` achieve `0 unsafe`, **`38k+ tx/s`** off-thread, and **`0.67 ms` live Alcor `p50`** today; an opt-in audited assembly backend remains an optional future feature flag for ultra-high-TPS sync bursts where cold-miss BLS pairing dominates historical catch-up.
