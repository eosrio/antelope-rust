# Phase 0 Spike 1: Live Antelope Deployed WASM Bytecode Census

**Date:** 2026-12-01  
**Tool:** `spikes/bytecode-census` (backed by `hyperion-snapshot` from `eosrio/hyperion-tools@48d46bfb` and `wasmparser 0.263.0`)  
**Scope:** End-to-end empirical scan of **3 live Antelope v8 snapshots** (`proton-testnet`, `telos-testnet`, `ultra-testnet`) totaling **1,712 unique deployed WASM modules** (**2,171 active contract deployments**, **54,122,562 decoded WASM instructions**).

---

## Executive Verdict & Phase 0 Decisions

| Phase 0 Question | Empirical Finding (3 Live Chains, 1,712 Contracts) | Verdict |
| :--- | :--- | :---: |
| **Negative `memory.grow` shrinking** | **`0 / 4,958`** static negative sites (`0.00%`). All 6 observed dynamic operand patterns (`4,119` sites) correspond to forward-only allocators (`eosio.cdt` `sbrk`, `dlmalloc`/`i32.shr_u`, AssemblyScript `select`, `i32.le_u`-guarded `i32.sub`). | **GO (Fast-Path + Cold Fallback)** |
| **Execution-time parser relaxations & mutable globals (Q8)** | **`0 / 1,712`** contracts use any of the 4 `eos-vm` relaxations (`u32` limits flags, empty local set, zero blocktype, trailing code), **`0 / 1,712`** export mutable globals, **`0 / 1,712`** use post-MVP opcodes; **`1,712 / 1,712` (100.0%)** pass strict WebAssembly 1.0 MVP (`WasmFeatures::MVP`). | **GO (Keep Tiny Pre-Normalizer for Mainnet Legacy Safety)** |
| **Float opcode & 128-bit SoftFloat density (Q5)** | Static `f32`/`f64` density is very low (**`0.1198%`** of instructions; peak **`2.60%`** in a single contract), **but** **`48.07%`** (`823 / 1,712`) of contracts execute float ops, **`779` sites** hit Antelope's unquieted-sNaN `min`/`max`/rounding ops, and **`54.21%`** (`928 / 1,712`; **`77.1%`** on Telos) import **128-bit `f128` SoftFloat builtins** (`28,114` static call sites). | **GO (Pure-Rust `f32`+`f64`+`f128` SoftFloat; Approach B Injected WASM)** |
| **`wasm_config` headroom & fork extensibility** | Real contracts already approach Spring's consensus caps: `max_nested_structures = 1,017 / 1,024`, `max_table_elements = 1,024 / 1,024`, `max_linear_memory_init = 65,484 / 65,536`. Ultra (`v6.2.2-3.0.4`) ships **5** custom `env.*` intrinsics and **1** custom snapshot section (`account_free_actions_object`), validating pluggable `ChainSpec` host registries. | **GO (`ChainSpec` Extensible Intrinsics & Strict Cap Matching)** |

---

## 1. Snapshots Scanned & Streaming Integrity

All three `.bin.zst` snapshots were verified by SHA-256 and streamed end-to-end (including full decompression and zero-allocation skipping of all table/index sections to EOF) using `hyperion-snapshot` (`SnapshotStream::open_path`).

| Chain | Node Software | Consensus Mode | Snapshot Version | Decoded Block Height | Snapshot File Size (`.bin.zst`) | Snapshot SHA-256 | Public Chain ID | Scan Time |
| :--- | :--- | :--- | :---: | :---: | :---: | :--- | :--- | :---: |
| **`proton-testnet`** | Spring `v1.2.3-alpha1` | `legacy` | **8** | `419,305,180` | `20,645,160 B` (19.69 MiB) | `ea0182b26b3a5559770c7432fcb8d1e75b21fe1a92f6a7f3b74379c1fcf68bb5` | `71ee83bcf52142d61019d95f9cc5427ba6a0d7ff8accd9e2088ae2abeaf3d3dd` | `3.28 s` |
| **`telos-testnet`** | Spring `v1.2.3-alpha1` | `savanna` | **8** | `458,493,547` | `254,438,311 B` (242.65 MiB) | `f4e66632c7fc8b0af772b74dd34ceb6e85084a15cef28382e841ba627ba787ee` | `1eaa0824707c8c16bd25145493bf062aecddfeb56c736f6ba6397f3195f33c9f` | `7.08 s` |
| **`ultra-testnet`** | Ultra `v6.2.2-3.0.4` | `savanna` | **8** | `347,606,626`\* | `6,324,096 B` (6.03 MiB) | `0e2d123512759dbb8d05027fa829c20a013e835bced882c479b61274b2060bcc` | `7fc56be645bb76ab9d747b53089f132dcb7681db06f0852cfa03eaf6f7ac80e9` | `0.66 s` |

\*Note on `ultra-testnet`: the snapshot filename references `h347606625` while the decoded Savanna `eosio::chain::block_state` head inside the snapshot is block `347,606,626`.

### Fork & Snapshot Compatibility Observations (`hyperion-snapshot`)
- **`proton-testnet`** and **`telos-testnet`** (Spring `v1.2.3-alpha1`): **24 / 24** post-header sections recognized (`25 / 25` including `chain_snapshot_header`), **0** warnings, **0** parse errors. Both snapshots decoded `block_state`, `account_metadata_object`, `global_property_object` (`154 B`), `protocol_state_object`, and all `code_object` entries cleanly.
- **`ultra-testnet`** (`v6.2.2-3.0.4`, Ultra Savanna fork): **IS a v8 Savanna snapshot** (`snapshot_version = 8`, `consensus_mode = savanna`), with **two honest fork divergences** detected automatically by `hyperion-snapshot`:
  1. **Custom chainbase section:** `eosio::chain::account_free_actions_object` (`7,278` rows, `1,222,704` bytes), gracefully treated as an unrecognized section and skipped cleanly without failing the stream.
  2. **Extended `global_property_object`:** `155` bytes (1 extra trailing byte beyond standard Spring's `154`-byte `snapshot_global_property_object` layout), surfaced as a non-fatal decode warning while `block_state`, `account_metadata_object`, `protocol_state_object`, and all `107` `code_object` rows decoded cleanly with `0` parse errors.

---

## 2. Corpus Overview & Parser Relaxations (Q8)

| Metric | `proton-testnet` | `telos-testnet` | `ultra-testnet` | **Total (3 Chains)** |
| :--- | :---: | :---: | :---: | :---: |
| Unique `code_object` modules | `762` | `843` | `107` | **`1,712`** |
| Total active `code_ref_count` | `1,025` | `1,030` | `116` | **`2,171`** |
| `(vm_type, vm_version)` distribution | `762` × `(0,0)` | `843` × `(0,0)` | `107` × `(0,0)` | **`1,712` × `(0,0)` (100%)** |
| Raw `code_object` section bytes | `39.09 MB` | `76.62 MB` | `7.00 MB` | **`122.71 MB`** |
| Total decoded WASM instructions | `16,292,812` | `34,677,885` | `3,151,865` | **`54,122,562`** |
| `wasmparser` body parse errors | `0` | `0` | `0` | **`0`** |
| Strict MVP valid (`WasmFeatures::MVP`, `mutable-global` OFF) | `762 / 762` | `843 / 843` | `107 / 107` | **`1,712 / 1,712` (100.0%)** |
| WASM1 valid (`WasmFeatures::WASM1`, `mutable-global` ON) | `762 / 762` | `843 / 843` | `107 / 107` | **`1,712 / 1,712` (100.0%)** |
| `allow_u32_limits_flags` triggered | `0` | `0` | `0` | **`0`** |
| `allow_invalid_empty_local_set` triggered | `0` | `0` | `0` | **`0`** |
| `allow_zero_blocktype` triggered | `0` | `0` | `0` | **`0`** |
| `allow_code_after_function_end` triggered | `0` | `0` | `0` | **`0`** |
| Exported mutable globals (`forbid_export_mutable_globals=false`) | `0` | `0` | `0` | **`0`** |
| Modules with post-MVP opcodes (sign-ext, bulk-mem, SIMD, etc.) | `0` | `0` | `0` | **`0`** |

### Q8 Analysis & Mainnet Caveat
1. **100.0% of all 1,712 contracts across all 3 testnets are strictly valid WebAssembly 1.0 MVP** without requiring any of Spring's three execution-time parser relaxations (`apply_options`) or exported mutable globals.
2. **Important caveat for mainnet parity:** These three snapshots are active testnets. Older **2018–2020 mainnet** contracts on **EOS/Vaulta mainnet**, **WAX mainnet**, and **Telos mainnet** (deployed prior to `CONFIGURABLE_WASM_LIMITS2`) may still rely on one of the three `apply_options` relaxations or exported mutable globals.
3. **Recommendation:** Keep our lightweight byte-level pre-normalizer (already implemented and unit-tested in `spikes/bytecode-census/src/relaxations.rs` against Spring's verbatim `varuint_memory_flags` fixture, ~250 LOC of safe Rust) inside `antelope-wasm-frontend` for `(0,0)` execution mode, and re-run `bytecode-census` on EOS/Vaulta, WAX, and Telos **mainnet** snapshots as a follow-up check. Its runtime cost on clean MVP modules is a single linear pass (< 1 ms per module at compile time) and eliminates any risk of rejecting historical pre-CWL2 mainnet bytecode.

---

## 3. `memory.grow` Analysis — Are Any Contracts Shrinking Memory?

| Metric | `proton-testnet` | `telos-testnet` | `ultra-testnet` | **Total (3 Chains)** |
| :--- | :---: | :---: | :---: | :---: |
| Contracts containing `memory.grow` | `756 / 762` (99.2%) | `841 / 843` (99.8%) | `106 / 107` (99.1%) | **`1,703 / 1,712` (99.47%)** |
| Total `memory.grow` sites | `1,586` | `3,229` | `143` | **`4,958`** |
| `const_non_negative` (`i32.const >= 0`) | `0` | `839` (all `i32.const 1`) | `0` | **`839` (16.92%)** |
| **`const_negative` (`i32.const < 0` — explicit shrink)** | **`0`** | **`0`** | **`0`** | **`0` (0.00%)** |
| `dynamic_operand` (non-constant delta) | `1,586` | `2,390` | `143` | **`4,119` (83.08%)** |

### Complete Breakdown of All 4,119 `dynamic_operand` Sites by Preceding Opcode

Every single preceding-opcode family across all 3 snapshots was sampled and inspected:

| Immediately Preceding Opcode | Proton Sites | Telos Sites | Ultra Sites | Total | Representative Preceding 6-Op Sequence (`... -> memory.grow`) | Semantic Origin & Sign Safety |
| :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| `local.get` | `892` | `1,083` | `126` | **`2,101`** | `i32.const 16 -> i32.shl -> local.get 0 -> i32.le_u -> br_if 1 -> local.get 1` | Canonical `eosio.cdt` `sbrk()` growth (`cur_bytes <= target_bytes` guard; grows forward). |
| `i32.add` | `236` | `556` | `17` | **`809`** | `i32.const 1 -> i32.add -> i32.store offset=8204 -> local.get 1 -> i32.const 1 -> i32.add` | Paired second `memory.grow` inside `eosio.cdt` `sbrk()` (`delta_pages + 1`, updating heap slot at `8204`). |
| `i32.shr_u` | `44` | `698` | `0` | **`742`** | `local.get 6 -> i32.const 65535 -> i32.add -> local.tee 3 -> i32.const 16 -> i32.shr_u` | Unsigned page rounding `((bytes + 65535) >>> 16)` in `dlmalloc`/Rust/AS allocators — **mathematically guaranteed in `[0, 65535]` (non-negative)**. |
| `select` | `410` | `8` | `0` | **`418`** | `local.tee 1 -> local.tee 3 -> local.get 2 -> local.get 3 -> i32.gt_s -> select` | AssemblyScript (`as-chain` / `proton-tsc`, e.g., `astest2`, `otctest`, `power2.boid`) `max(requested, min_pages)` forward allocator growth. |
| `i32.sub` | `2` | `38` | `0` | **`40`** | `local.tee 5 -> i32.le_u -> br_if 0 -> local.get 4 -> local.get 5 -> i32.sub` | Guarded page delta (`eosio.amend`, `eosio.arb`, `eosmechanics`, `ibclcontract`): `if (desired <= current) break; grow(desired - current)` — **unsigned `i32.le_u` guard ensures positive delta**. |
| `end` | `2` | `7` | `0` | **`9`** | `local.get 1 -> i32.const 1 -> i32.add -> else -> local.get 1 -> end` | Branch-merged `if/else` form of `eosio.cdt` `sbrk()` choosing `delta + 1` or `delta` (`flexdex`, `flexroute`, `hyphadaotest`, `daotest11111`). |

### Answer: Are Any Deployed Contracts Shrinking Memory?
- **No.** Across all **4,958** `memory.grow` instructions in **1,712** unique deployed contracts, **0** use a negative constant operand and **every observed dynamic pattern** is standard compiler-emitted forward heap growth (`eosio.cdt` `sbrk`, `dlmalloc`/`i32.shr_u`, AssemblyScript `select`, or `i32.le_u`-guarded `i32.sub`).
- **Consensus Implication:** Even though real-world deployed contracts never intentionally shrink memory, Antelope `(0,0)` consensus semantics (and Spring's `negative_memory_grow_wast` unit test) still define negative `memory.grow` as shrinking linear memory, trapping loads/stores to shrunk pages, and zeroing re-grown pages. Because the negative-delta path triggers on **0.00%** of normal execution, **either** a custom Wasmtime `MemoryCreator` (`mprotect`/`VirtualProtect`) validated in Spike 2 **or** an on-demand cold fallback to the clean-room MVP interpreter whenever a rewritten `memory.grow` wrapper sees `delta < 0` gives **100% consensus fidelity with zero hot-path overhead**.

---

## 4. Float Opcode & 128-Bit SoftFloat Density (Q5)

### 4.1 Aggregate Float Breakdown Across All 3 Chains

| Float Category | `proton-testnet` | `telos-testnet` | `ultra-testnet` | **Total (3 Chains)** | Share of SoftFloat Ops |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Contracts using `f32`/`f64` SoftFloat ops | `312 / 762` (40.9%) | `474 / 843` (56.2%) | `37 / 107` (34.6%) | **`823 / 1,712` (48.07%)** | — |
| Contracts using any float op (incl. const/mem) | `342 / 762` (44.9%) | `486 / 843` (57.7%) | `37 / 107` (34.6%) | **`865 / 1,712` (50.53%)** | — |
| Total decoded WASM instructions | `16,292,812` | `34,677,885` | `3,151,865` | **`54,122,562`** | — |
| Total SoftFloat-rewritable ops (`f32` + `f64`) | `23,026` (`0.1413%`) | `37,731` (`0.1088%`) | `4,092` (`0.1298%`) | **`64,849` (`0.1198%`)** | **100.00%** |
| — `f32` computational/conversion ops | `1,695` | `2,928` | `271` | **`4,894`** | `7.55%` |
| — `f64` computational/conversion ops | `21,331` | `34,803` | `3,821` | **`59,955`** | `92.45%` |
| **(a) Sign-bit ops (`abs`/`neg`/`copysign`, 6 ops)** | `610` | `1,371` | `67` | **`2,048`** | `3.16%` |
| **(b) `min`/`max`/rounding (12 unquieted-sNaN ops)** | `368` | `401` | `10` | **`779`** | `1.20%` |
| **(c) Arithmetic, `sqrt`, cmp, conversions (40 ops)** | `22,048` | `35,959` | `4,015` | **`62,022`** | `95.64%` |
| **(d) Float memory loads/stores (`f32`/`f64` load/store)** | `6,811` | `3,859` | `377` | **`11,047`** | *(no SoftFloat)* |
| Bit-level float consts & reinterprets | `13,066` | `21,505` | `2,210` | **`36,781`** | *(no SoftFloat)* |
| **Contracts importing 128-bit SoftFloat (`env.__*tf*`)** | **`253 / 762` (33.2%)** | **`650 / 843` (77.1%)** | **`25 / 107` (23.4%)** | **`928 / 1,712` (54.21%)** | — |
| **Total static `call` sites to 128-bit SoftFloat builtins** | **`8,705`** | **`18,821`** | **`588`** | **`28,114`** | — |

### 4.2 Most Frequently Imported & Called 128-Bit SoftFloat Builtins

Over half of deployed contracts (`928 / 1,712`) import `f128` (`long double`) SoftFloat builtins — primarily pulled in by `eosio.cdt`'s standard C++ numeric formatting (`printf`/`dtoa`) and system/DeFi math (`eosio.system` voting/REX, AMMs, lending):

| Builtin (`env.*`) | Proton Contracts (Calls) | Telos Contracts (Calls) | Ultra Contracts (Calls) | **Total Contracts (Static Calls)** |
| :--- | :---: | :---: | :---: | :---: |
| `__multf3` | `238` (`2,921`) | `649` (`6,331`) | `17` (`175`) | **`904` (`9,427`)** |
| `__addtf3` | `238` (`1,350`) | `649` (`2,921`) | `17` (`80`) | **`904` (`4,351`)** |
| `__floatsitf` | `238` (`1,168`) | `649` (`2,533`) | `17` (`70`) | **`904` (`3,771`)** |
| `__extenddftf2` | `238` (`833`) | `650` (`1,805`) | `17` (`50`) | **`905` (`2,688`)** |
| `__floatunsitf` | `238` (`749`) | `649` (`1,620`) | `17` (`45`) | **`904` (`2,414`)** |
| `__netf2` | `238` (`424`) | `649` (`940`) | `17` (`25`) | **`904` (`1,389`)** |
| `__subtf3` | `238` (`263`) | `649` (`594`) | `17` (`15`) | **`904` (`872`)** |
| `__trunctfdf2` | `238` (`248`) | `650` (`529`) | `17` (`10`) | **`905` (`787`)** |
| `__divtf3` | `238` (`166`) | `649` (`358`) | `17` (`10`) | **`904` (`534`)** |
| `__trunctfsf2` | `237` (`163`) | `642` (`339`) | `14` (`3`) | **`893` (`505`)** |
| `__eqtf2` / `__letf2` / `__getf2` | `238` each (`92`/`85`/`83`) | `649` each (`215`/`182`/`179`) | `17` each (`5`/`5`/`5`) | **`904` each (`312`/`272`/`267`)** |
| `__fixtfsi` / `__fixunstfsi` / `__unordtf2` | `156` each (`6`/`2`/`2`) | `473` each (`27`/`9`/`9`) | `12` each (`0`/`0`/`0`) | **`641` each (`33`/`11`/`11`)** |
| `__floatuntidf` / `__fixunsdfti` | `17` (`40`) / `4` (`20`) | `5` (`10`) / `3` (`13`) | `8` (`29`) / `8` (`50`) | **`30` (`79`) / `15` (`83`)** |

*(Also observed in smaller counts: `__extendsftf2` (`904` contracts / `267` calls), `__fixdfti`, `__fixtfdi`, `__fixunstfdi`, `__floatditf`, `__floattidf`, `__gttf2`, `__lttf2`.)*

### 4.3 Top 15 Float-Heaviest Contracts (Combined Across All 3 Chains)

#### By Absolute SoftFloat Op Count
| Rank | Chain | Account(s) | `code_hash` (prefix) | SoftFloat Ops | Sign-Bit | Min/Max/Round | Arith/Cmp/Conv | Float Mem | Ratio | `f128` Imports |
| :---: | :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 1 | `telos-testnet` | `eosio` | `c79133b98fbc` | **783** | 76 | 6 | 701 | 264 | 0.39% | 0 |
| 2 | `telos-testnet` | `ascensionupp` | `daa413353879` | **783** | 34 | 0 | 749 | 213 | 1.68% | 14 |
| 3 | `proton-testnet` | `madliqtest12` | `a42f32754704` | **775** | 8 | 54 | 713 | 220 | 1.48% | 0 |
| 4 | `telos-testnet` | `jmartineztls` | `9a55dda371b6` | **745** | 72 | 1 | 672 | 240 | 0.42% | 0 |
| 5 | `proton-testnet` | `ac5sarb` | `fe35b2e946f4` | **599** | 4 | 0 | 595 | 115 | 1.18% | 1 |
| 6 | `ultra-testnet` | `1aa2aa3aa4jd` | `1798b4430a0d` | **598** | 3 | 0 | 595 | 122 | 0.81% | 13 |
| 7 | `telos-testnet` | `lyontester12` | `2904176ba476` | **595** | 17 | 4 | 574 | 79 | 0.58% | 17 |
| 8 | `ultra-testnet` | `1aa2aa3aa4or` | `ee3daf32ecc0` | **585** | 3 | 0 | 582 | 122 | 0.67% | 0 |
| 9 | `telos-testnet` | `amm.swaps` | `22be3262001e` | **458** | 35 | 2 | 421 | 9 | 0.54% | 19 |
| 10 | `proton-testnet` | `eosio` | `15809d56fe17` | **451** | 44 | 4 | 403 | 157 | 0.26% | 17 |
| 11 | `proton-testnet` | `lending.loan` | `72db6a43929a` | **450** | 27 | 0 | 423 | 112 | 0.46% | 0 |
| 12 | `proton-testnet` | `newdex` | `bba3fb1c97b7` | **419** | 7 | 3 | 409 | 73 | 0.31% | 18 |
| 13 | `proton-testnet` | `lending` | `10605f0097e0` | **408** | 22 | 2 | 384 | 95 | 0.50% | 17 |
| 14 | `telos-testnet` | `privmtdhotst` | `7b4951107233` | **406** | 12 | 0 | 394 | 26 | 0.22% | 14 |
| 15 | `proton-testnet` | `testbot1` | `bdf0580713b5` | **400** | 7 | 2 | 391 | 6 | 0.46% | 17 |

#### By Float Opcode Ratio (Modules with >= 100 Instructions)
| Rank | Chain | Account(s) | `code_hash` (prefix) | Float Ratio | SoftFloat Ops | Total Instrs | Module Bytes |
| :---: | :--- | :--- | :--- | :---: | :---: | :---: | :---: |
| 1 | `proton-testnet` | `liqexec` | `04fc3e26deec` | **2.60%** | 259 | 9,956 | 26,996 |
| 2 | `ultra-testnet` | `ultra.fctmgr` | `b9606fbc8ea8` | **2.48%** | 158 | 6,364 | 14,706 |
| 3 | `ultra-testnet` | `1aa2aa3aa4ai` | `ac67ffdf35f8` | **2.28%** | 159 | 6,964 | 16,197 |
| 4 | `telos-testnet` | `ascensionupp` | `daa413353879` | **1.68%** | 783 | 46,727 | 106,726 |
| 5 | `proton-testnet` | `madliqtest12` | `a42f32754704` | **1.48%** | 775 | 52,368 | 156,139 |
| 6 | `proton-testnet` | `xmd1` | `d309bc8bb55d` | **1.42%** | 153 | 10,798 | 36,996 |
| 7 | `telos-testnet` | `challs.vxp` | `691b90db6724` | **1.40%** | 149 | 10,681 | 24,135 |
| 8 | `proton-testnet` | `xmd.treasury` | `5c62a69b7069` | **1.39%** | 153 | 10,978 | 37,474 |
| 9 | `proton-testnet` | `testacc` | `c8bb2c145d5c` | **1.39%** | 153 | 10,987 | 37,498 |
| 10 | `telos-testnet` | `power2.boid` | `aea89c82ba11` | **1.36%** | 280 | 20,623 | 64,999 |
| 11 | `telos-testnet` | `domains.vxp` | `1441d8eb0d18` | **1.24%** | 147 | 11,873 | 27,374 |
| 12 | `proton-testnet` | `ac5sarb` | `fe35b2e946f4` | **1.18%** | 599 | 50,914 | 113,972 |
| 13 | `telos-testnet` | `power.boid` | `d4c5fe5ff349` | **1.16%** | 263 | 22,599 | 68,007 |
| 14 | `proton-testnet` | `m.test11223` | `1e9fdb3ec285` | **1.14%** | 148 | 12,931 | 35,805 |
| 15 | `telos-testnet` | `hypa.seedsx` (+3) | `c996f0560c8d` | **1.07%** | 251 | 23,526 | 50,132 |

*(Full per-chain top-15 rankings are preserved in each chain's JSON census output.)*

---

## 5. Observed `wasm_config` Maximums vs. On-Chain Limits

Both `proton-testnet` and `telos-testnet` run Spring's exact default `wasm_config` (verified directly from `eosio::chain::global_property_object`). Several deployed contracts sit **within 0–1% of the consensus limits**, reinforcing that our validator must match `eos-vm` boundary semantics exactly:

| `wasm_config` Parameter | Spring On-Chain Default | `proton-testnet` Max | `telos-testnet` Max | `ultra-testnet` Max | Peak Utilization |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `max_module_bytes` | `20,971,520` (20 MiB) | `486,322` | `869,523` | `472,115` | `4.15%` |
| `max_code_bytes` (single func body) | `20,971,520` (20 MiB) | `120,132` | `184,030` | `41,021` | `0.88%` |
| `max_func_local_bytes` (non-param locals)\* | `8,192` | `588` (`147` locals) | `1,992` (`493` locals) | `664` (`117` locals) | `24.32%` |
| `max_mutable_global_bytes` | `1,024` | `120` | `68` | `4` | `11.72%` |
| `max_table_elements` | `1,024` | **`1,024`** | `784` | `205` | **`100.00%`** |
| `max_section_elements` | `8,192` | `4,363` | `1,704` | `852` | `53.26%` |
| `max_linear_memory_init` | `65,536` | `52,169` | `64,743` | **`65,484`** | **`99.92%`** |
| `max_nested_structures` | `1,024` | `647` | **`1,017`** | `255` | **`99.32%`** |
| `max_symbol_bytes` | `8,192` | `52` | `58` | `35` | `0.71%` |
| `max_pages` (initial memory pages) | `528` | `1` | `1` | `1` | `0.19%` |

\*Note: Spring's `eos-vm` counts `non-parameter locals + peak operand stack bytes` against `max_func_local_bytes`; our static figure reports declared non-parameter local bytes only (including params peaks at `2,004 B` on `telos-testnet`).

---

## 6. Host Function (`env.*`) Import Audit & Fork Intrinsics

- **`proton-testnet`**: `186` whitelisted intrinsics in `protocol_state_object` (all subset of Spring's `197` — Savanna/BLS features not yet activated on this legacy chain); `134` distinct standard `env.*` imports used by deployed contracts; **`0` non-standard imports**.
- **`telos-testnet`**: **`197 / 197`** standard Spring intrinsics whitelisted (Savanna + `CRYPTO_PRIMITIVES` + `BLS_PRIMITIVES2` all active); **`173`** distinct standard `env.*` imports actively used by deployed contracts (including `set_finalizers`, `bls_pairing`, `bls_g1_weighted_sum`, `bls_g2_map`, `alt_bn128_pair`, `blake2_f`, `sha3`, `k1_recover`, `db_idx_long_double_*`); **`0` non-standard imports**.
- **`ultra-testnet`**: **`202`** whitelisted intrinsics in `protocol_state_object` (`197` standard Spring + **`5` Ultra-specific custom intrinsics**); `129` distinct imports observed across the `107` contracts, of which **`4` non-standard Ultra intrinsics are actively imported by deployed contracts**:

| Non-Standard `env.*` Intrinsic (`ultra-testnet`) | Whitelisted? | Deployed Contracts Importing | Sample Accounts |
| :--- | :---: | :---: | :--- |
| `env.string_to_public_key` | Yes | `14` | `eosio`, `eosio.msig`, `eosio.evm`, `eosio.eba`, `mh.uniqs`, `mh.game` |
| `env.eosio_assert_code_name_what_message` | Yes | `4` | `eosio.group`, `eosio.nft.ft`, `ultra.cntmgr`, `ultra.claim` |
| `env.get_account_ram_usage` | Yes | `2` | `eosio`, `eosio.nft.ft` |
| `env.set_tx_ranking_algorithm` | Yes | `1` | `eosio` |
| `env.get_account_power_usage` | Yes | `0` | *(whitelisted in `protocol_state_object`, unused by active code)* |

---

## 7. Concrete Phase 0 GO / PIVOT Recommendations

1. **GO — `hyperion-snapshot` v8 as the Phase 0–1 snapshot layer:** `hyperion-snapshot` (`eosrio/hyperion-tools@48d46bfb`, zero MongoDB deps) streamed 281 MB of live compressed `.bin.zst` snapshots across 3 distinct Antelope networks in **11.0 seconds combined** with zero errors, cleanly skipping unknown fork sections (`ultra-testnet`). Follow-up upstream item already logged: bump `ruzstd` from `0.7` to `>= 0.9.1` in `eosrio/hyperion-tools` to resolve `RUSTSEC-2026-0344`.
2. **GO — Approach B (Injected Pure-WASM SoftFloat) + Full `f128` Day-1 Support (Q5 / Spike 3):**
   - Because **`48.07%`** of contracts use `f32`/`f64` ops (including `eosio`, AMMs, and liquidation engines) while static density averages just **`0.1198%`**, selectively injecting only the `no_std` `antelope-softfloat` WASM helper functions actually referenced by each module (plus inline bitwise `abs`/`neg`/`copysign`) keeps rewritten module growth tiny and avoids host-trampoline overhead on hot DeFi paths.
   - Because **`54.21%`** of contracts (`77.1%` on Telos) import `f128` compiler builtins (`__multf3`, `__addtf3`, `__extenddftf2`, `__trunctfdf2`, etc.), `antelope-softfloat` **must** implement Berkeley SoftFloat 3e `8086-SSE` `f128` alongside `f32`/`f64` from Phase 1.
3. **GO — Fast-Path Positive `memory.grow` with Cold Negative-Delta Handler:**
   - Zero deployed contracts shrink memory (`0 / 4,958` static negative; 100% of sampled dynamic sites are forward allocators).
   - Wrap `memory.grow` in `antelope-wasm-frontend` so positive deltas execute natively at full speed (enforcing dynamic `wasm_config.max_pages`), while negative deltas route either to Spike 2's `MemoryCreator` (`mprotect`/`VirtualProtect`) or a zero-hot-path-cost cold interpreter fallback.
4. **GO — Strict MVP Frontend + Lightweight Legacy Pre-Normalizer (Q8):**
   - `100.0%` of scanned testnet contracts validate under strict `WasmFeatures::MVP`, yet retaining the ~250 LOC pre-normalizer in `antelope-wasm-frontend` guarantees backward compatibility if older 2018–2020 mainnet snapshots (EOS/Vaulta, WAX, Telos mainnet) still hold pre-`CONFIGURABLE_WASM_LIMITS2` contracts.
5. **GO — `ChainSpec` Extension Hooks:**
   - `ultra-testnet` empirically confirms that real Antelope forks add custom `env.*` intrinsics (`5`), custom snapshot sections (`1`), and minor `global_property_object` extensions (`+1 B`). Modeling chain-specific intrinsics and snapshot hooks cleanly via `ChainSpec` keeps core Spring `(0,0)` clean while enabling downstream forks (WAX, Ultra, Telos, XPR/Proton) cleanly.
