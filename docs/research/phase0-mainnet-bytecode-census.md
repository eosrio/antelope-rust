# Phase 0 Mainnet Contract Bytecode Census (Vaulta/EOS, Telos, WAX)

**Date:** 2026-12-02  
**Tool:** `spikes/bytecode-census` (backed by `hyperion-snapshot` from `eosrio/hyperion-tools@e414b60b`, `ruzstd 0.9.1`, `wasmparser 0.263.0`, upgraded with row-streaming `account_metadata_object`/`code_object` decoding, transparent `.tar.gz`/`.tar.zst` unwrapping, and zero-disk stdin streaming via `--snapshot - --stop-after-code`)  
**Scope:** Closes the 2018–2020 legacy contract blind spot noted in `PLAN.md` §"Still open in Phase 0" by scanning **all live deployed `code_object` modules across 3 Antelope mainnets** (**Vaulta/EOS Mainnet**, **Telos Mainnet**, and **WAX Mainnet**) totaling **7,095 unique deployed WASM modules** (**10,879 active contract deployments**, **204,381,402 decoded WASM instructions**). Combined with Spike 1's 3 testnets, **8,807 deployed contracts** (**258.5M instructions**) across **6 public chains** have now been audited.

---

## Executive Verdict & GO/ADJUST Decisions

| Mainnet Question | Empirical Finding (3 Mainnets, 7,095 Unique Modules, 204.38M Instructions) | Verdict |
| :--- | :--- | :---: |
| **2018–2020 execution-time parser relaxations & exported mutable globals (Q8)** | **`0 / 7,095`** (`0.00%`) trigger `allow_u32_limit_flags`, **`0 / 7,095`** trigger `allow_empty_local_set`, **`0 / 7,095`** trigger `allow_zero_block_type`, **`0 / 7,095`** trigger `allow_code_after_function_end`, **`0 / 7,095`** export mutable globals, **`0 / 7,095`** use post-MVP opcodes. **`7,095 / 7,095` (`100.00%`)** pass strict WebAssembly 1.0 MVP (`WasmFeatures::MVP`, `mutable-global` OFF) unmodified with `0` parse errors. | **GO — Keep Tiny `apply`-Mode Pre-Normalizer for Historical Block Logs Only** |
| **Negative `memory.grow` shrinking** | **`0 / 15,304`** static negative sites (`0.00%`; `7,060` contracts with `memory.grow`). All `232` constant sites are `0` or `1`; all `15,072` dynamic sites match 7 standard forward-only allocators (`eosio.cdt` `sbrk`, `dlmalloc`, AssemblyScript `select`, and doubling allocators `memory.grow(memory.size())` / `memory.grow(memory.grow(0))`). | **GO — Native Wasmtime Linear Memory Fast Path + Cold Interpreter Fallback** |
| **Mainnet `f32`/`f64` float density & `f128` SoftFloat builtins** | Static `f32`/`f64` SoftFloat density is **`0.1592%`** (`325,403 / 204,381,402`; peak **`2.69%`** on Vaulta `gyftietokgen`, max **`4,155` ops** on Vaulta `vigorlending`), spanning **`49.85%`** (`3,537 / 7,095`) of contracts with **`3,184`** Antelope unquieted-sNaN `min`/`max`/rounding sites. **`74.70%`** (`5,300 / 7,095`; **`89.29%`** on WAX) import `f128` SoftFloat builtins (**`138,863`** static calls across **`30`** distinct builtins). | **GO — Approach B Injected SoftFloat (`f32`/`f64`) + Host `f128` Builtins** |
| **Governance-raised `wasm_config` caps & non-standard intrinsics** | **CRITICAL FINDING:** Vaulta (EOS) mainnet governance raised `max_call_depth` to **`1,024`** (`4×` default `251`) and `max_linear_memory_init` to **`1,048,576` B** (`16×` default `65,536` B) — and real deployed Vaulta contracts actually reach **`847,660` B** (`16` initial pages)! Telos & WAX contracts reach **`1,017 / 1,024`** nested structures. WAX mainnet whitelists **`env.verify_rsa_sha256_sig`**, imported by **`4`** live contracts (incl. `orng.wax`). | **ADJUST / ENFORCE — Drive Both Validator Caps & Winch Stack Dynamically from On-Chain `wasm_config`; Pluggable `ChainSpec` Intrinsics** |

---

## 1. Public Mainnet Snapshots Scanned & Provenance

All snapshots were sourced exclusively from public community archives (`ops.store.eosnation.io`, `snapshots.eosusa.io`). Large archives (`19.90 GB` Vaulta, `5.21 GB` WAX) were streamed directly through `bytecode-census --snapshot - --stop-after-code` with zero multi-GB disk writes; Telos (`391 MB`) was scanned locally to EOF and deleted immediately after JSON verification.

| Mainnet | Public Archive Source | Full Archive Size | Bytes Scanned (`SHA-256`) | Snapshot Version & Mode | Decoded Block Height | Public Chain ID | Scan Time |
| :--- | :--- | :---: | :--- | :---: | :---: | :--- | :---: |
| **Vaulta (EOS)** | `ops.store.eosnation.io/eos-snapshots-v8/snapshot-2026-12-02-04-eos-v8-0533738828.bin.zst` | `19.90 GB` | `299.0 MiB` streamed to `code_object` (`9a780d871ffebd45...`) | **`v8`** (`savanna`) | `533,738,828` | `aca376f206b8fc25a6ed44dbdc66547c36c6c33e3a119ffbeaef943642f0e906` | `41.01 s` |
| **Telos** | `snapshots.eosusa.io/snapshots/telos/latest.zst` | `372.9 MiB` (`391,002,359 B`) | `372.9 MiB` full EOF (`c49cff6bfbe8bcd5...`) | **`v8`** (`savanna`) | `502,329,276` | `4667b205c6838ef70ff7988f6e8257e8be0e1284a2f59699054a018f743b1d11` | `9.80 s` |
| **WAX**\* | `ops.store.eosnation.io/wax-snapshots-v8/snapshot-2023-09-03-14-wax-v8-0264557046.bin.zst` | `4.86 GiB` (`5.21 GB`) | `440.3 MiB` streamed to `code_object` (`cbc5d97bdedf99bd...`) | **`v8`** (`legacy` inside v8) | `264,557,046` | `1064487b3cd1a897ce03ae5b6a865651747e2e152090f99c1d19d44e01aea5a4` | `25.33 s` |

\* **WAX public snapshot format note:** As of 2026-12-02, live WAX mainnet archives on `snapshots.eosusa.io/snapshots/wax/latest.zst` (`7.42 GB`) and `snapshots-cdn.eossweden.org/wax/5.x/` still publish Leap 5.x **snapshot version 6** (which `bytecode-census` explicitly rejected at header validation with `unsupported snapshot header version 6`). EOS Nation's public `wax-snapshots-v8` archive (`block 264,557,046`, 2023-09-03) provided a genuine Spring v8 WAX snapshot covering 2019–2023 legacy and WAX-specific mainnet deployments (`1,970` unique modules).

---

## 2. Legacy 2018–2020 Parser Relaxations & Exported Mutable Globals (Q8)

| Metric | Vaulta (EOS) | Telos | WAX | **Mainnet Total** |
| :--- | :---: | :---: | :---: | :---: |
| Unique `code_object` modules (`vm_type=0, vm_version=0`) | `4,518` | `607` | `1,970` | **`7,095`** |
| Total active deployments (`sum(code_ref_count)`) | `7,342` | `824` | `2,713` | **`10,879`** |
| `wasmparser` parse errors | `0` | `0` | `0` | **`0`** |
| `allow_u32_limit_flags` hits (sample `code_hash`es) | `0` *(none)* | `0` *(none)* | `0` *(none)* | **`0`** |
| `allow_empty_local_set` hits (sample `code_hash`es) | `0` *(none)* | `0` *(none)* | `0` *(none)* | **`0`** |
| `allow_zero_block_type` hits (sample `code_hash`es) | `0` *(none)* | `0` *(none)* | `0` *(none)* | **`0`** |
| `allow_code_after_function_end` hits (legacy audit) | `0` *(none)* | `0` *(none)* | `0` *(none)* | **`0`** |
| Exported mutable globals (`forbid_export_mutable_globals = false`) | `0` *(none)* | `0` *(none)* | `0` *(none)* | **`0`** |
| Post-MVP opcodes (`sign-ext`, `bulk-memory`, `SIMD`, etc.) | `0` | `0` | `0` | **`0`** |
| Strict WebAssembly 1.0 MVP valid (`WasmFeatures::MVP`) | **`4,518 / 4,518`** | **`607 / 607`** | **`1,970 / 1,970`** | **`7,095 / 7,095` (`100.00%`)** |

**Engineering conclusion:** Even on Vaulta (EOS) mainnet — running continuously since June 2018 with 4,518 live unique contract bytecodes spanning 2018–2026 — **zero** live contracts rely on any of Spring's `apply`-mode parser relaxations or exported mutable globals. Every live mainnet contract passes strict WebAssembly 1.0 MVP (`WasmFeatures::MVP`) unmodified. Retaining our tiny (~150 LOC) `apply`-mode byte pre-normalizer in `antelope-wasm-frontend` remains strictly defensive insurance for replaying historic 2018–2019 pruned/replaced contracts from full block logs, with zero impact on snapshot-forward execution or Wasmtime/wasmi compatibility.

---

## 3. `memory.grow` Static & Dynamic Shrink Audit

| Metric | Vaulta (EOS) | Telos | WAX | **Mainnet Total** |
| :--- | :---: | :---: | :---: | :---: |
| Contracts containing `memory.grow` | `4,486` (`99.29%`) | `607` (`100.00%`) | `1,967` (`99.85%`) | **`7,060` (`99.51%`)** |
| Total `memory.grow` sites | `8,942` | `1,539` | `4,823` | **`15,304`** |
| **Static negative sites (`i32.const < 0`)** | **`0`** | **`0`** | **`0`** | **`0` (`0.00%`)** |
| Static non-negative sites (`i32.const >= 0`) | `0` | `191` (`delta=1`) | `41` (`39×0`, `2×1`) | **`232`** |
| Dynamic delta sites | `8,942` | `1,348` | `4,782` | **`15,072`** |

### Dynamic `memory.grow` Preceding-Operator Audit

All `15,072` dynamic sites across all 3 mainnets reduce to **7** forward-only allocator patterns (zero shrinking idioms observed):

| Preceding Opcode | Vaulta | Telos | WAX | Observed Bytecode Pattern & Shrink Analysis |
| :--- | :---: | :---: | :---: | :--- |
| `local.get` | `3,067` | `705` | `3,082` | `eosio.cdt` `sbrk`: `i32.const 16 -> i32.shl -> local.get 0 -> i32.le_u -> br_if -> local.get 1` (strictly positive page count). |
| `i32.sub` | `3,869` | `118` | `62` | `eosio.cdt` `sbrk` / `dlmalloc`: `local.tee cur -> i32.le_u -> br_if -> local.get target -> local.get cur -> i32.sub` (unsigned-guarded `target > cur`, strictly positive). |
| `i32.add` | `1,939` | `368` | `1,603` | `eosio.cdt` `sbrk` `+1` page bump: `local.get 1 -> i32.const 1 -> i32.add` (strictly positive). |
| `i32.shr_u` | `50` | `145` | `28` | Page rounding `(bytes + 65535) >>> 16` via unsigned shift (`>= 0`). |
| `select` | `3` | `10` | `4` | AssemblyScript `grow`: `i32.shr_u -> local.tee 1 -> local.get 1 -> local.get 2 -> i32.lt_s -> select` (`max(needed, cur) >= 0`). |
| `memory.size` | `10` | `0` | `0` | Doubling allocator (`oldkingtoken`, `odktoken1111/2222/3333`, `mvmtest11111`): `memory.grow(memory.size())` (`memory.size >= 0`). |
| `end` | `4` | `2` | `2` | `if/else` page-bump (`local.get 1 + 1` vs `local.get 1`, strictly non-negative). |
| `memory.grow` | `0` | `0` | `1` | Doubling allocator (`plrr2.wam`, `99912030b60e`): `i32.const 0 -> memory.grow -> memory.grow` (`memory.grow(memory.grow(0))`, strictly non-negative). |

**Verdict:** Confirms **GO** on Wasmtime's zero-overhead native linear memory fast path with a cold `wasmi` interpreter rollback-and-replay fallback only if a runtime `delta < 0` is ever encountered.

---

## 4. Floating-Point Opcode Density & `f128` SoftFloat Builtins

| Metric | Vaulta (EOS) | Telos | WAX | **Mainnet Total** |
| :--- | :---: | :---: | :---: | :---: |
| Total decoded WASM instructions | `99,959,459` | `20,531,700` | `83,890,243` | **`204,381,402`** |
| Contracts using `f32`/`f64` SoftFloat ops | `1,870` (`41.39%`) | `320` (`52.72%`) | `1,347` (`68.38%`) | **`3,537` (`49.85%`)** |
| Contracts using any float op (incl. const/mem) | `1,992` (`44.09%`) | `335` (`55.19%`) | `1,374` (`69.75%`) | **`3,701` (`52.16%`)** |
| SoftFloat `f32` + `f64` ops (`f32` / `f64`) | `183,020` (`6,101` / `176,919`) | `30,945` (`2,084` / `28,861`) | `111,438` (`10,813` / `100,625`) | **`325,403`** (`18,998` / `306,405`) |
| **Static SoftFloat opcode ratio** | **`0.1831%`** | **`0.1507%`** | **`0.1328%`** | **`0.1592%`** |
| — Category (a): sign-bit ops (`abs`/`neg`/`copysign`) | `6,233` | `1,289` | `3,770` | **`11,292`** |
| — Category (b): `min`/`max`/rounding *(unquieted-sNaN)* | **`1,733`** | **`298`** | **`1,153`** | **`3,184`** |
| — Category (c): arith / `sqrt` / cmp / conv | `175,054` | `29,358` | `106,515` | **`310,927`** |
| — Category (d): float load/store + const/reinterpret | `18,797` + `95,739` | `3,567` + `17,299` | `14,455` + `62,237` | `36,819` + `175,275` |
| **Contracts importing `f128` SoftFloat builtins** | **`3,079` (`68.15%`)** | **`462` (`76.11%`)** | **`1,759` (`89.29%`)** | **`5,300` (`74.70%`)** |
| Static `f128` builtin call sites (distinct builtins) | `48,632` (`29`) | `11,916` (`26`) | `78,315` (`30`) | **`138,863` (`30`)** |
| Peak single-contract SoftFloat count | `4,155` (`vigorlending`, `1.87%`) | `784` (`eosio`, `0.39%`) | `1,622` (`kingdomclash`, `0.79%`) | **`4,155`** (`63e8641ffbc2`) |
| Peak single-contract SoftFloat ratio | **`2.69%`** (`gyftietokgen`, `149/5,529`) | `1.85%` (`fuel.gm`, `162/8,765`) | `1.85%` (`fuel.gm`, `162/8,765`) | **`2.69%`** (`0eef77ff8d55`) |

All 30 distinct float/`f128` builtins observed across all three mainnets (including `__fixsfti`, `__fixunssfti`, `__fixtfti`, `__fixunstfti`, `__floattidf`, `__floatuntidf`, and all `__*tf2`/`__*tf3` ops) are already implemented and verified with **0 mismatches across 90.2B C-oracle vectors** in `crates/foundations/antelope-softfloat`.

---

## 5. On-Chain `wasm_config` Caps, Observed Maximums & Non-Standard Host Intrinsics

### Governance `wasm_config` vs. Observed Mainnet Maximums

| `wasm_config` Limit | Spring Default (Telos & WAX On-Chain) | **Vaulta (EOS) On-Chain** | Vaulta Observed Max | Telos Observed Max | WAX Observed Max |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`max_call_depth`** | `251` | **`1,024` (`4.1×`)** | *(dynamic)* | *(dynamic)* | *(dynamic)* |
| **`max_linear_memory_init`** | `65,536 B` | **`1,048,576 B` (`16×`)** | **`847,660 B`** (`12.9×` default!) | `64,663 B` (`98.7%`) | `49,150 B` |
| `max_mutable_global_bytes` | `1,024 B` | **`8,192 B` (`8×`)** | `12 B` | `68 B` | `52 B` |
| `max_table_elements` | `1,024` | **`8,192` (`8×`)** | `533` | `784` | `533` |
| `max_nested_structures` | `1,024` | `1,024` | `986` (`96.3%`) | **`1,017`** (`99.3%`) | **`1,017`** (`99.3%`) |
| `max_section_elements` | `8,192` | `8,192` | `1,141` | `1,019` | `1,021` |
| `max_func_local_bytes` | `8,192 B` | `8,192 B` | `604 B` (`656 B` w/ params) | `1,992 B` (`493` locals) | `1,256 B` (`305` locals) |
| `max_symbol_bytes` | `8,192 B` | `8,192 B` | `276 B` | `125 B` | `104 B` |
| `max_module_bytes` | `20,971,520 B` | `20,971,520 B` | `516,073 B` | `706,145 B` | `521,487 B` |
| `max_code_bytes` | `20,971,520 B` | `20,971,520 B` | `164,252 B` | `122,866 B` | `282,005 B` |
| `max_pages` (initial observed) | `528` | `528` | **`16`** (`1 MiB` init) | `1` | `1` |

**Actionable implementation requirements confirmed by mainnet data:**
1. **Never hardcode Spring's default `wasm_config`:** Vaulta mainnet already deploys live contracts initializing **`847,660` B** (`16` pages) of linear memory under its governance-raised `max_linear_memory_init = 1,048,576` B, and runs with **`max_call_depth = 1,024`**. Both `antelope-wasm-frontend` validation caps and Wasmtime's `max_wasm_stack` / `async_stack_size` / OS execution thread stack MUST be derived dynamically from `global_property_object.wasm_configuration` (per Spike 2: `~8.3 MiB` Winch stack headroom at depth `1,024`).
2. **Pluggable `ChainSpec` host intrinsic registry:**
   - **Vaulta (EOS) Mainnet:** `197 / 197` standard Spring intrinsics whitelisted (`180` distinct imported; **`0`** non-standard). Notably, live Vaulta contracts actively import Spring's BLS12-381 (`bls_pairing`, `bls_g1_weighted_sum`, `bls_g2_weighted_sum`, `bls_g2_add`, `bls_g2_map`, `bls_fp_mod`), Ethereum precompile (`alt_bn128_*`, `blake2_f`, `mod_exp`, `k1_recover`, `sha3`), and Savanna (`set_finalizers`) intrinsics.
   - **Telos Mainnet:** `197 / 197` standard Spring intrinsics whitelisted (`172` distinct imported; **`0`** non-standard; also actively uses `bls_*`, `alt_bn128_*`, `blake2_f`, `mod_exp`, `sha3`, `memcmp`).
   - **WAX Mainnet:** `187` whitelisted intrinsics (`145` distinct imported), including **`1` non-standard WAX-specific intrinsic — `env.verify_rsa_sha256_sig`** — actively imported by **`4`** live WAX mainnet contracts:
     - `81866e9dd4447b12...` (`orng.wax` — WAX RNG oracle)
     - `9536d7d443930d68...` (`gnocitytests`)
     - `100b0fa2932b3787...` (`gnocityteams`)
     - `ff0aa1bf201eb1c6...` (`seabirdrands`)
