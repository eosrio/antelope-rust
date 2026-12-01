# Verification, Baseline Fact-Check & Cross-Review QA Audit

**Reviewed document:** `Antelope in Rust plan for a second node implementation (draft for peer review).md` (414 lines, dated Dec 1, 2026)  
**Audit status:** **COMPLETE** (Stage 1 Baseline Audit + Stage 2 Independent Fact-Check & Cross-Review QA across all 4 specialist reports `01`–`04`)  
**Verification date:** 2026-12-01  
**All 5 review files ready for synthesis:**
- `01-wasm-runtime.md` — **VERIFIED & SIGNED OFF**
- `02-state-and-oracle.md` — **VERIFIED & SIGNED OFF**
- `03-licensing-ecosystem-precedents.md` — **VERIFIED & SIGNED OFF**
- `04-architecture-roadmap-agents.md` — **VERIFIED & SIGNED OFF**
- `05-verification-and-factcheck.md` (this report) — **COMPLETE**

---

## 1. Stage 1 — Baseline Repository & Quantitative Metrics Verification

All counts below were measured directly on disk and via `git ls-tree` / `git cat-file` against the local read-only reference repositories (`.cpp`/`.hpp`/`.h` for Spring; `.rs` for Rust crates; git submodules excluded).

### 1.1 Reference Repository State on Disk

| Repo | Path | Branch / Tag / Commit | Commit Date | License Verified on Disk |
| --- | --- | --- | --- | --- |
| Spring | `spring` | `main` @ `e6a99f68b` (`v1.2.2-899-ge6a99f68b`, `CMakeLists.txt` = **`1.3.0-dev`**) | 2025-11-12 (`Update LICENSE`); last code commit `17ed17f68` on 2025-09-04 | `main`: **MIT**; `v1.2.2`, `origin/release/1.2`, `origin/release-1.2-vaulta-rename`, `origin/release/2.0` (`2.0.0-dev1`): **BSL 1.1** (ENF, 4-yr change date -> `MIT 2.0`, Additional Use Grant pinned to EOS genesis block ID). |
| `rs_abieos` | `rs-abieos` | `master` @ `9216217` (tag `v0.7.0`) | 2026-10-22 | `Cargo.toml` sets `license = "MIT"`, **but NO root `LICENSE` file exists** in `rs-abieos` (only submodule licenses under `lib/abieos/`). |
| `hyperion-tools` | `hyperion-tools` | `main` @ `81da2f2` | — | Root `LICENSE` (**MIT**, Copyright 2026 EOS Rio) + `Cargo.toml` `license = "MIT"`. |

> **Submodule note (`spring`):** `libraries/eos-vm` (`+377c046ec`, 10 commits ahead of `main`'s pinned `e5b1fc79`), `libraries/boost`, `libraries/cli11/cli11`, `libraries/libfc/libraries/boringssl/bssl`, `libraries/libfc/secp256k1/secp256k1`, and `libraries/libfc/include/fc/crypto/webauthn_json` show modified/detached submodule pointers; `libraries/softfloat`, `libraries/rapidjson`, and `libraries/prometheus/prometheus-cpp` are uninitialized in the working tree. All counts below use `git ls-tree -r` excluding mode `160000` (submodules) and match disk counts exactly.

---

### 1.2 C++ Node Line Counts (`spring` vs. Draft Lines 37–47)

| Component | Draft Claim | Spring `v1.2.2` (`.cpp/.hpp/.h`) | Spring `main` (`e6a99f68b`) | Verdict & Explanation |
| --- | ---: | ---: | ---: | --- |
| `libraries/chain` | 51,000 | 50,547 (204 files) | 50,707 (203 files) | **Verified (within 0.9%)** |
| └─ `controller` | 7,000 | 6,920 (2 files: `.cpp` 6,392 + `.hpp` 528) | 6,975 (6,439 + 536) | **Verified (within 1.1%)** |
| └─ WebAssembly glue | 10,200 | 10,053 (`webassembly/` + `include/.../webassembly/`, 53f); 10,458 incl. top-level `wasm_*.cpp`/`wast_to_wasm.cpp` | 10,075 (53f); 10,479 incl. top-level `wasm_*.cpp` | **Verified (~1.5% variance; all `*wasm*`/`*webassembly*` incl. top-level headers = 12,713–12,734L)** |
| `libraries/libfc` | 26,500 | 25,895 excl. `test/` (31,143 incl. `test/` 5,248L, 181f) | 25,592 excl. `test/` (30,892 incl. `test/` 5,300L, 180f) | **Imprecise / Scope unstated:** 26,500 is +2.3% over `libfc` non-test (`v1.2.2`) and -15% below total incl. `test/`. Must clarify `test/` exclusion. |
| `plugins/chain_plugin` | 8,000 | 7,957 (18 files) | 7,964 (18 files) | **Verified (within 0.5%)** |
| `plugins/net_plugin` | 7,200 | 7,210 (11 files) | 7,419 (11 files) | **Verified against `v1.2.2` (7,210)**; `main` is +209L larger. |
| `plugins/producer_plugin` | 4,900 | 4,695 (10 files) | 4,651 (10 files) | **Minor variance (+205L / +4.4% over `v1.2.2`)** — consistent with measuring a downstream `v1.2.2` fork. |
| State history (`libraries/state_history` + `plugins/state_history_plugin`) | 3,600 | 3,597 (2,825 + 772, 14f) | 3,630 (2,858 + 772, 15f) | **Verified (exact rounded match to `v1.2.2`)** |
| **Subtotal (excl. `unittests`)** | **101,200** ("over 100,000") | **100,147** (excl. `libfc/test`) / **105,395** (incl. `libfc/test`) | **100,223** (excl. `libfc/test`) / **105,523** (incl. `libfc/test`) | **Verified ("over 100,000" holds)** |
| `unittests` (lines) | 94,300 | 93,384 (230 files) | 93,757 (230 files) | **Minor variance (+916L over `v1.2.2`, +543L over `main`)** — consistent with a downstream `v1.2.2` fork. |
| `unittests` (test cases) | 1,266 | 1,240 start-of-line `BOOST_*TEST_CASE*` (1,243 incl. inline/comments) | 1,251 start-of-line (1,254 incl. inline/comments) | **Minor variance (+26 over `v1.2.2`, +15 over `main`)**. Breakdown on `main`: 203 `AUTO`, 273 `AUTO_TEMPLATE`, 133 `FIXTURE`, 625 `DATA`, 17 `DATA_F`. |

#### Misclassified & Omitted In-Tree Spring Components
1. **`chainbase` is NOT an excluded submodule** (Draft Line 37 misstates *"submodules excluded (eos-vm, chainbase, BLS, SoftFloat, Boost)"*): on Spring `main`, `chainbase` lives **in-tree** at `libraries/chaindb` (**16 files, 4,895 LOC**, MIT via `libraries/chaindb/LICENSE.md`).
2. **Omitted in-tree code:** `libraries/wasm-jit` (39f / **13,522L** total, 8,264L `.cpp/.hpp/.h` + 5,258L `.c`), `libraries/builtins` (13f / **541L** — 128-bit compiler builtins), `libraries/testing` (8f / **3,449L** — `base_tester` harness required by `unittests`), `libraries/custom_appbase` (1,129L), `programs/` (6,421L), and 16 additional plugins (`http_plugin`, `chain_api_plugin`, `signature_provider_plugin`, `trace_api_plugin`, etc.).

---

### 1.3 Existing Rust Line Counts & Licenses (`rs-abieos` & `hyperion-tools` vs. Draft Lines 35, 49–58)

| Crate / Repo | Draft Claim | Actual `src/` Lines | Actual Total `.rs` (incl. tests/benches/etc.) | Verdict & Explanation |
| --- | ---: | ---: | ---: | --- |
| `rs_abieos` | 4,900 | **6,199** (21f); **`src/backend/rust/` = 4,867** (16f) | **14,140** (43f: `tests/` 6,409, `examples/` 683, `bin-src/` 332, `benches/` 261, `build.rs` 162, `fuzz/` 94) | **Partially accurate (scope unstated):** 4,900 matches `src/backend/rust/` (4,867L) only, omitting `lib.rs`/`bindings.rs` and 6,409L of tests. **Missing root `LICENSE` file.** |
| `hyperion-tools` `core` | 12,200 | **12,172** (22f) | **12,442** (23f; `tests/` 270L) | **Verified (exact match to `src/`)** |
| `hyperion-tools` `ship-archive` | 7,300 | **7,325** (14f) | **15,408** (24f; `tests/` 8,083L) | **Verified (exact match to `src/`)** |
| `hyperion-tools` `log-repair` | 8,500 | **8,520** (13f) | **8,520** (13f) | **Verified (exact match to `src/`)** |
| `hyperion-tools` `snapshot-load` | 5,100 | **5,142** (10f) | **5,142** (10f) | **Verified (exact match to `src/`)** |
| P2P client (in-house) | not counted | N/A | N/A | **Unverifiable** (private/unpublished) |
| **Sum of listed rows** | **38,000** | **38,026** (`rs_abieos/src/backend/rust`) / **39,358** (`rs_abieos/src`) | **55,652** | **ARITHMETIC CONTRADICTION WITH LINE 35!** |
| *9 unlisted `hyperion-tools` crates* | *(omitted)* | **12,954** (`wseg-build` 6,453, `light-api` 2,073, `archive-server` 1,560, `action-proto` 1,332, `delta-proto` 530, `atomicdata` 429, `es-load` 216, `abi-scanner` 209, `slice-log` 152) | **13,064** | Explains **"roughly 46,000"** on Line 35: all 13 `hyperion-tools` `src/` total **46,113L** (which *excludes* `rs_abieos` and *includes* 9 non-node indexer/API crates). |

---

## 2. Draft Internal Consistency, Contradictions & Unverified Items Audit

### 2.1 Internal Contradictions & Missing Content Found in the Draft

1. **CRITICAL — Two load-bearing embedded diagrams are missing placeholders (Lines 214 & 250):**
   - Line 214 (`[embedded content: node architecture · five layers and the replay harness]`): **the 5 layers, crate DAG, and concurrency model are never defined in prose.**
   - Line 250 (`[embedded content: roadmap · six phases, each with a gate]`): **Phases 0–5, their deliverables, and their measured exit gates are never defined in prose.**
2. **FACTUAL ERROR — Q2 (Line 360) mislabels Spring `main` as `(MIT, 2.0 development)`:**
   - Verified directly on `spring`: `main` (`e6a99f68b`, MIT) is **`1.3.0-dev`**, **`v1.2.2` is a direct Git ancestor of `main`** (`main..v1.2.2` = 0 commits), and `libraries/chain/` differs by only 20 files (+324 / -166 LOC) with **zero consensus or protocol-feature diffs**. Actual `2.0.0-dev1` lives on separate BSL 1.1 branch `origin/release/2.0`.
3. **CONTRADICTION — Dependency rule (Line 222) vs. Phase 2 interim `eos-vm` FFI (Lines 11, 194, 205, 252, 256, Q3):**
   - Line 222 unconditionally states *"Native C or C++ is allowed **only as a test oracle**."* That directly contradicts proposing C++ `eos-vm` behind FFI as the Phase 2 interim validating runtime (and ignores `EOS VM LICENSE V1.0` Clause 3 viral copyleft risk).
4. **CONTRADICTION — Line 35 ("roughly 46,000 lines of Rust") vs. Rust table summing to 38,000 lines (Lines 51–58).**
5. **CONTRADICTION — Line 49 ("the two published repositories are MIT licensed") vs. missing root `LICENSE` file in `rs-abieos`.**
6. **CONTRADICTION — Non-Goal #2 (Line 29: *"Changing consensus rules as part of the port"*) & Goal #6 (Line 24) vs. Exec Summary (Line 8), Lines 196–208, and Q14–Q15** introducing a modern execution profile `(0, 1)` as a Release 1 candidate.
7. **CONTRADICTION — Exec Summary (Line 8) & Pipeline (Line 159) commit to 3 tiers and per-contract profiles as settled**, while Line 192 (*"choice of compiler is made after the experiments"*) and Q14–Q16 leave both open.
8. **CONTRADICTION — Verification Layer 2 (Line 231: *"Spring's 1,266 test cases, run against the Rust node"*) vs. Non-Goal #1 (Line 28: *"Replay from genesis / Retired behaviour stays with C++"*):** Tests covering genesis/legacy DPoS/deferred transactions/pre-activation upgrades must be filtered out under snapshot-forward.
9. **UNFRAMED QUESTION — Q4 (Line 362, State Commitment) has zero framing or design tradeoff discussion anywhere in the Architecture section.**
10. **SUBTLE TENSION — Line 238 (*"nearly all of chain state"*) vs. Q9 Line 373 (*"The list looks complete but has not been checked field by field"*),** and **Line 283 (*"port twice"*)** lacking a forward cross-reference to Line 328's N-version common-mode caveat.

### 2.2 Complete Catalog of Unverified Items in the Draft (20 Items)

- **Explicitly listed in "Not verified in this draft" (Lines 389–393):** (1) Line counts from one Spring 1.2.2 tree excl. submodules; (2) Web survey read via summarizing tool (incl. Winch epoch compatibility); (3) No code written/run, Phase 0 experiments unexecuted.
- **Additional 17 inline unverified/unchecked claims scattered through the body:** (4) Unpublished in-house P2P client (L58); (5) Web survey versions/advisories freshness (L116); (6) CosmWasm metering/floats unchecked (L134); (7) Winch epoch docs-vs-code conflict (L142, L187 — **now resolved in v51.0.0 source, runtime test still pending**); (8) No known Rust copy-and-patch WASM engine (L146 — **verified**); (9) Speed prior relies solely on informal chat guess by a core developer on 2026-12-01 (L148); (10) Validator parity over deployed contracts (L183); (11) Rust SoftFloat bit-exactness (L184); (12) Call-depth parity across 3 runtimes (L185, Q7 — **now verified directly in `spring`!**); (13) SoftFloat + frame-counter overhead (L186); (14) Deployed-contract census for parser relaxations (L188, Q8); (15) Real-block CPU profile split WASM vs host vs DB (L190); (16) Second-client precedent sources (L297 — **all 28 URLs now verified**); (17) Absence of formal Savanna spec (L330); (18) Legal stance on Spring 1.2.x BSL / `eos-vm` Clause 3 (L338–339); (19) Field-by-field SHiP completeness (Q9 — **now audited field-by-field across all 25 tables!**); (20) Hidden side effects of `setcode` `vm_type`/`vm_version` (Q17 — **5 Spring bugs now uncovered!**).

---

## 3. Stage 2 — Independent Fact-Check & Cross-Review QA Verdict

### 3.1 Independent Spot-Checks Performed by Lead Verifier

Every surprising or high-impact claim across all four specialist reports was independently verified against `spring`, `hyperion-tools`, `rs-abieos`, live mainnet RPCs, live GitHub source (`wasmtime v51.0.0`, `wasmi v2.0.4`), and live web search on 2026-12-01:

| Claim Audited | Source Report | Independent Verification Method & Exact Evidence | Verdict |
| --- | :---: | --- | :---: |
| **Negative `memory.grow` shrinks linear memory** | `01` | Checked `spring/unittests/wasm_tests.cpp:2250-2291` (`BOOST_AUTO_TEST_CASE_TEMPLATE(negative_memory_grow, ...)`) and `libraries/chain/webassembly/runtimes/eos-vm-oc/gs_seg_helpers.c:18-57` (`int32_t grow_amount`, `mprotect(..., PROT_NONE)` on `grow_amount < 0`, `memset(..., 0)` on re-grow). | **VERIFIED** |
| **255 host functions (197 `env.*` + 58 SoftFloat), NOT 262 / 59** | `01` | Programmatically parsed `spring/libraries/chain/webassembly/runtimes/eos-vm.cpp`: exact count = **255** macro invocations (`197` non-injected + `58` injected SoftFloat) + `6` `#define REGISTER_*` lines (`310,316,323,329,336,343`) + `1` `register_eosvm_oc` (`304`) = `262` case-insensitive grep hits. | **VERIFIED** |
| **Post-`CONFIGURABLE_WASM_LIMITS2` parser flags: `setcode` 0/4 vs `apply` 3/4** | `01` | Checked `eos-vm.cpp:58-121`: `validate(code, wasm_config, intrinsics)` uses `wasm_config` (all 4 relaxations `false`), while `apply_options` sets `allow_code_after_function_end = false` and the other 3 `true` (+ `forbid_export_mutable_globals = false`). | **VERIFIED** |
| **Q7 `eos-vm-oc` depth bugs (`eosio_exit`, const `memcpy`) & `wasm_eosio_injection.hpp:275` typo** | `01` | Checked `executor.cpp:81-88` (`siglongjmp` without depth check), `LLVMEmitIR.cpp:721-739` (const `memcpy` load+store + `check_memcpy_params` without depth check), `wasm_eosio_injection.hpp:275` (`"_eosio_i64_f32"` typo). | **VERIFIED** |
| **Q17 `setcode` & `eos-vm-oc` `vm_type`/`vm_version` bugs** | `01` | Checked `eosio_contract.cpp:158` (`old_code_entry.code_hash != code_hash` ignores `vm_type`/`vm_version`), `eos-vm-oc.cpp:58` (passes `vm_type` into `_vm_version` slot!), `code_cache.cpp:194` (`boost::make_tuple(code_id, 0, vm_version)` hardcodes `0`). | **VERIFIED** |
| **Wasmtime v51.0.0 Winch `epoch_interruption` implemented in code; `wasmi` latest is `v2.0.4`** | `01` | Fetched raw GitHub `bytecodealliance/wasmtime@v51.0.0`: `winch/codegen/src/codegen/mod.rs:401,2329` (`pub fn maybe_emit_epoch_check`), 35 hits; `crates/winch/src/builder.rs` does not reject `epoch_interruption`; `wasmi` GitHub API latest = `v2.0.4` (`2026-11-28T17:45:27Z`). | **VERIFIED** |
| **Wasmtime Oct 2026 CVEs, Wasmer `CWA-2026-006` + BUSL-1.1, CPython PEP 836 withdrawal** | `01` | Live web search confirmed: `CVE-2026-115889` & `CVE-2026-115893` (CVSS 9.9 Cranelift sandbox escapes); Wasmer Singlepass `CWA-2026-006` native code exec on CosmWasm + `wasmer-compiler-singlepass` BUSL-1.1; CPython PEP 836 withdrawn Oct 19, 2026 after June 2026 Steering Council freeze, JIT slated for removal in Python 3.16. | **VERIFIED** |
| **25 chainbase tables vs 19 SHiP tables; partial `include_delta` filters; `index256` half-reversal; Savanna `header.action_mroot`** | `02` | Checked `controller.cpp:55-77,2398-2402`, `create_deltas.cpp:12-58,147-185` (exact 19 tables, `code_object` returns `false`, `table_id_object` only checks `payer`, `protocol_state_object` only checks `activated_protocol_features`), `serialization.hpp:263-271` (reverses each 16B `u128` half), `block_state.cpp:343-352` (`get_finality_mroot_claim`), `state_history_plugin.cpp:245` (`--finality-data-history` default `false`). | **VERIFIED** |
| **`hyperion-tools` & `rs-abieos` actual coverage gaps** | `02` | Checked `delta.rs:25-115` (`v0` only; `if name != b"account" { return Ok(()); }`), `snapshot-load/src/tables.rs:142-143` (drops `_payer`/`_count`), `perms.rs:195` (drops `last_used`), `rs-abieos/src/backend/rust/builtins.rs:230` (hardcodes `946_684_800_000` / `500`). | **VERIFIED** |
| **Spring `main` is `1.3.0-dev` (MIT), `v1.2.2` is ancestor; `eos-vm` Clause 3 viral copyleft** | `03` | Checked `spring` `CMakeLists.txt` (`main` = `1.3.0-dev`, `release/2.0` = `2.0.0-dev1` BSL 1.1), `git rev-list --count HEAD..v1.2.2` = 0, `git diff --shortstat v1.2.2..HEAD -- libraries/chain` = 20 files +324/-166, and `git -C libraries/eos-vm show HEAD:LICENSE` Clause 3 verbatim. | **VERIFIED** |
| **Savanna quorum math + Spring `qc.cpp` & `finalizer_policy.hpp` bugs** | `03` | Checked `privileged.cpp:203`, `finalizer_policy.hpp:45` (`std::accumulate(..., 0)` 32-bit int), `qc.cpp:75-77` (dual-finalizer vote check before `verify_vote_format`), `qc.cpp:157-165`, `qc.cpp:305` (`>`) vs `314` (`>=`) off-by-one, and `finality_core.cpp:220-251`. | **VERIFIED** |
| **Live 2026-12-01 mainnet RPC Savanna split (WAX still Legacy DPoS!)** | `03` | Directly queried live RPCs: `eos.greymass.com` (`v1.0.5`, gap=2, Savanna), `mainnet.telos.net` (`v1.2.2`, gap=2, Savanna), **`wax.greymass.com` (`v1.3.1wax02`, head=469,322,522, lib=469,322,431, gap=91, Legacy DPoS)**. | **VERIFIED** |
| **Precedents (`NEAR` 7.6s/Rayon deadlock, `PulseVM` license/LLVM/softfloat, `ZODL` Apr 2026, `arXiv:2606.20158`)** | `03` | Independently confirmed via `search_web`: Near One July 2026 blog (7.6s Cranelift vs 36ms Winch + nested Rayon-on-Rayon deadlock), `MetalBlockchain/pulsevm` (Wasmer+LLVM, `pulsevm_softfloat`, non-commercial `PULSEVM BUSINESS LICENSE`), ZODL Apr 2026 Zcash disclosure, Ron/Baudry/Monperrus `arXiv:2606.20158`. | **VERIFIED** |
| **`safety.dat` calls `fflush` not `fsync`; `finality_core.refs` $O(N^2)$; `block_timestamp::maximum() = 0xffff`; `eosio.` literal checks; `apply_context` pointer stability** | `04` | Checked `finalizer.cpp:230-271` (`cfile_ds.flush()` at line 267, `cfile.hpp:161` vs `sync()` at `169`), `finality_core.hpp:68-87`, `block_timestamp.hpp:33,62,65-68`, `eosio_contract.cpp:88,264`, `apply_context.cpp:106-155`, `producer_plugin.cpp:2143-2148`, `protocol.hpp:170-183`, `bls_public_key.hpp:18-24`, `protocol_feature_manager.hpp:16-43`. | **VERIFIED** |

---

### 3.2 Cross-Report Issues Caught & Corrected During QA

Every cross-report inconsistency or factual slip discovered during Stage 2 was sent back to the owning reviewer and independently re-verified on disk:

1. **Spring `main` mislabeled as `"2.0-dev"` in `04` (fixed and re-verified):** Corrected `04` lines 189 & 302 to `1.3.0-dev` (MIT `e6a99f68b`, `v1.2.2` direct ancestor; `2.0.0-dev1` on separate BSL 1.1 `origin/release/2.0`), aligning with `03` and Stage 1.
2. **WAX Mainnet contradiction between Savanna-only scope and Q10 corpus in `04` & `02` (fixed and re-verified):** Live RPC verified WAX is still Legacy DPoS (`lib_gap=91`) with custom `verify_rsa_sha256_sig`. Both `04` (Q10) and `02` (Q1) now scope active Savanna mainnets to Vaulta, Telos, and Alcor (plus Ultra with custom features) and condition WAX full-node replay/shadowing on WAX activating Savanna (or an explicit legacy-compat + custom-intrinsic module).
3. **Q11 in-process `dlopen` `.so` vs. `EOS VM LICENSE V1.0` Clause 3 in `04` (fixed and re-verified):** `04` originally allowed `dlopen`-ing `libantelope_compat_cpp.so` (linking `eos-vm`) in-process into a Rust runner. Updated `04` lines 200, 262–286 to mandate an **out-of-process subprocess/IPC boundary** hosted in a separate C++ repo/build—now 100% aligned with `03` and `01`.
4. **Reversible state finality-stall OOM alignment in `02` (fixed and re-verified):** `02` Q4 updated (lines 197, 252) to match `04`'s bounded-RAM disk WAL spillover + structurally shared $O(N)$ `finality_core.refs`.
5. **Wrong draft line-range citations in `02` (fixed and re-verified):** Corrected `02` line 99 (`166–180` → `33–60`) and line 225 (`118–137` → `62–81`).
6. **Stale host-function (`262` → `255` = `197 env.* + 58 SoftFloat`), SoftFloat (`59` → `58`), and unit-test (`1,266` → `1,251`/`1,240`) counts across `03` & `04`, plus missing `rs-abieos` root `LICENSE` note in `03`, NEAR `7.6 s` verification in `01`, and negative `memory.grow` in `04` Layer B synthetic corpus (fixed and re-verified):** All four reports now quote identical, primary-source-verified numbers (and `04` also self-corrected its line 68 `on_activation` intrinsic sum from `25` → `29`, matching `01`).

### 3.3 What Still Remains Genuinely Open (Must Run in Phase 0)

No factual contradictions remain across `01`–`05`. Only **six genuine empirical/legal unknowns** remain—all explicitly routed to Phase 0:
1. **Winch `epoch_interruption` runtime test on Linux x86-64 & aarch64** (code exists in Wasmtime v51.0.0, but upstream `tests/all/epoch_interruption.rs` has zero Winch test cases).
2. **Deployed-contract bytecode census** across Vaulta, Telos, Alcor, WAX, and Libre snapshots for: (a) the 3 execution-time parser relaxations + exported mutable globals, (b) float opcode density, and (c) any `memory.grow` instructions with dynamic/negative deltas.
3. **SoftFloat benchmark (Q5):** Approach A (Wasmtime host calls) vs. Approach B (injected pure-WASM `no_std` Rust SoftFloat + inline bitwise `abs`/`neg`/`copysign`) on Winch and Cranelift vs. `eos-vm-jit`/`eos-vm-oc`.
4. **Real-block CPU profile split** (WASM vs. host functions vs. state DB) + **Phase 0 storage benchmark** (MDBX vs. `redb` on real high-TPS block traces, plus Wasmtime `max_wasm_stack` sizing stress test).
5. **Written Vaulta Foundation confirmation** that Spring `main` (`e6a99f68b`) MIT grant cleanly covers all Spring 1.x code in `main`, plus adding a root `LICENSE` file to `eosrio/rs-abieos`.
6. **In-house P2P client audit** (unpublished; unavailable for inspection in this review).

---

## 4. Consolidated Readiness Checklist Across All 17 Reviewer Questions

| Q# | Reviewer Question | Primary Report(s) | Consensus Verdict Across Swarm | Cross-Report Status |
| :---: | --- | :---: | --- | :---: |
| **Q1** | Snapshot-forward vs. genesis replay | `02`, `03`, `04` | **Approve v8 snapshot-forward** for active Savanna chains (**Vaulta, Telos, Alcor**, plus Ultra w/ custom features), explicitly noting **WAX, XPR, Libre** are excluded until Savanna activation; reject v7 snapshots; guard transition dual-state; **keep ~200 LOC clean genesis bootstrap** for devnets & conformance tests. | **CONSISTENT & VERIFIED** |
| **Q2** | Spring `main` vs. `1.2.x` target line | `03`, `04`, `05` | **False dichotomy (draft error corrected):** `main` (`e6a99f68b`, MIT) is **`1.3.0-dev`**, NOT `2.0`, and strictly contains `v1.2.2` as an ancestor with **0 consensus diffs** in `libraries/chain/` (`2.0.0-dev1` is BSL `release/2.0`). **Anchor on MIT `main` (`e6a99f68b`)** + curated security backports from active MIT forks (`teloszero-core` `v1.4.1`, `antelope_spring_ce` `ce-v1.3.1`, `alcor-chain`). | **CONSISTENT & VERIFIED** |
| **Q3** | Interim `eos-vm` FFI hybrid | `03`, `04`, `01` | **REJECT in-process `eos-vm` FFI** (both Phase 2 interim runtime and in-process Rust test crates). `EOS VM LICENSE V1.0` Clause 3 is a viral copyleft trigger on `"creates or Conveys ... incorporating"`, and bridging 255 host functions + C++ exceptions + guard pages is throwaway complexity. Keep `eos-vm`/Spring strictly **out-of-process over IPC** (separate C++ harness repo); BSD-3-Clause `berkeley-softfloat-3` is safe for C FFI tests. | **CONSISTENT & VERIFIED** |
| **Q4** | Chainbase-compatible store vs. state commitment | `02`, `04` | **Chainbase-compatible store only in v1** (no inline Merkle/Verkle trie—breaks 500ms/200ms block budgets & unstandardized). Use bounded-RAM reversible overlay with disk WAL spillover + $O(N)$ shared `finality_core.refs` + flat ordered finalized store (benchmark MDBX vs `redb` in Phase 0) + post-commit `BlockWriteSet`/`StateCommitmentHook`. | **CONSISTENT & VERIFIED** |
| **Q5** | SoftFloat host-call rewrite performance | `01` | **Refutes draft premise:** Wasmtime host trampoline (~20–50 ns) ≠ `eos-vm-oc` native `call *%gs` (~5–15 ns). **Adopt Approach B:** compile stateless `no_std` Rust SoftFloat 3e (`8086-SSE` + `softfloat.cpp` unquieted-sNaN quirks) to `wasm32-unknown-unknown`, inline `abs`/`neg`/`copysign`, inject used ops as internal WASM functions (exempt from call depth) for full Cranelift inlining. | **CONSISTENT & VERIFIED** |
| **Q6** | Reference interpreter: `wasmi` vs. custom | `01` | **Start Phase 0–1 with `wasmi >= 2.0.4` (MVP-only)** for velocity—**do NOT claim "two audits"** (`2.0.0` Sept 2026 rewrote the core; `2.0.2–2.0.4` had miscompilations/UB/OOM bugs; fuel-only, no epochs, no negative `memory.grow`). Scope a ~3–5k LOC custom MVP interpreter for Phase 3 if negative `memory.grow` or `wasmi 2.0` defects persist. | **CONSISTENT & VERIFIED** |
| **Q7** | Call-depth frame counting across 3 runtimes | `01` | **SOLVED from `spring` source:** Identical across `eos-vm` interp/JIT and `eos-vm-oc` for WASM calls, `call_indirect`, `start`, `env.*` host calls (**counted**!), and SoftFloat (**excluded**!), except 2 `eos-vm-oc` bugs (`env.eosio_exit`, const 1–128B `env.memcpy`). Fixes draft's prologue-only rewriter flaw; must check `env.*` calls and read `max_call_depth` dynamically per `apply()`. | **CONSISTENT & VERIFIED** |
| **Q8** | Deployed contracts relying on parser relaxations | `01`, `04` | **Narrowed by C++ audit + Phase 0 census:** Post-`CONFIGURABLE_WASM_LIMITS2` `setcode` enables **0/4** relaxations and `allow_code_after_function_end` is `false` at execution too, leaving only pre-upgrade contracts relying on the **3** execution relaxations (+ `forbid_export_mutable_globals=false`). Run Phase 0 snapshot census for relaxations, float density, and negative `memory.grow`. | **CONSISTENT & VERIFIED** |
| **Q9** | SHiP field-by-field completeness | `02` | **SHiP deltas alone are NOT complete:** Only 19/25 chainbase tables emitted (6 omitted incl. `permission_usage_object`, `block_summary_object`, `transaction_object`; 8 partial incl. `protocol_state_object`, `code_object::code_ref_count`, `table_id_object::count`, `account_metadata_object` sequences), plus `index256` half-reversal & Savanna `header.action_mroot = finality_mroot_claim`. **Sufficient only when combined with** SHiP v1 (`finality_data_history` + full `trace_history`) + periodic Layer 5 Canonical Logical v8 Snapshot Comparator + Layer 2 negative fixtures. | **CONSISTENT & VERIFIED** |
| **Q10** | Verification corpus & live-shadow duration | `04`, `03`, `02` | **3-layer corpus:** (A) Vaulta (≥5–10M), Telos (≥2–5M), Alcor 200ms (≥1–2M), Jungle4 (≥1M), plus WAX pre-Savanna bytecode/storage traces (full replay once WAX activates Savanna); (B) Synthetic boundary corpus (11 `wasm_config` limits, negative `memory.grow`, parser asymmetry, 58 SoftFloat/NaN/sNaN, Savanna chaos); (C) **≥30d testnet** + **≥60–90d mainnet** live shadow with 0 divergences before canary rollout. | **CONSISTENT & VERIFIED** |
| **Q11** | Cross-client conformance fixture format | `04`, `03` | **Protobuf v3 envelopes + embedded canonical Antelope FC bytes**, 6 layered harnesses (`codec_v1`, `softfloat_v1`, `wasm_validate_v1`, `host_fn_v1`, `trx_v1`, `block_finality_v1`), **mandatory out-of-process IPC** worker binaries (separately hosted `antelope-compat-cpp` binary isolating `eos-vm` Clause 3), plus automated fixture extraction from Spring `base_tester` unit tests. | **CONSISTENT & VERIFIED** |
| **Q12** | Spec & conformance fixture ownership | `03`, `04` | Dedicated neutral MIT/Apache-2.0 repo (`AntelopeIO/antelope-conformance`) under a **Multi-Client Maintainer Council** targeting **active C++ forks first** (`teloszero-core`, `antelope_spring_ce`, `alcor-chain`), seeded with high-value regression fixtures, <2-min C++ CI runner PR, and org-owned mirrored corpora (avoiding PulseVM's 404 corpus loss). | **CONSISTENT & VERIFIED** |
| **Q13** | Finalizer share & rollout governance | `03`, `04` | **Corrected exact Savanna math (`W=21, T=15`):** `≥7/21` (33.33% exact) halts finality & deadlocks policy rotation; `≥9/21` (`2T - W` = 42.86%) equivocates on broken `safety.dat`; `≥15/21` (71.43%, strictly >2/3) finalizes invalid blocks. Staged caps: **`0% → 1–2/21 → 3–4/21 → ≤6/21 → 7–9/21`**, strict BLS key isolation, `fsync`-hardened `safety.dat`, hot-standby Spring failover, public client telemetry. | **CONSISTENT & VERIFIED** |
| **Q14** | Release 1 scope: legacy only vs. modern profile | `01` | Build `ExecutionProfile` + `WasmEngine` traits in Release 1, **ship only `(0,0)` in Release 1**, defer `(0,1)` until post-equivalence (reconciles Non-Goal #2 conflict). | **CONSISTENT & VERIFIED** |
| **Q15** | Modern profile `(0,1)` semantics for new chains | `01` | Single production engine (Wasmtime + Winch default + optional Cranelift) using **WebAssembly `DET` hardware floats (`cranelift_nan_canonicalization`)** + strict Winch x86-64/aarch64 deterministic feature intersection (`MVP`, `mutable-globals`, `sign-extension-ops`, `nontrapping-float-to-int`, `multi-value`, `bulk-memory`, `simd`, `extended-const`; disable `relaxed-simd`, `threads`, `gc`, `reference-types`, `exceptions`, `memory64`) + stack-height metering + CI differential fuzzing. | **CONSISTENT & VERIFIED** |
| **Q16** | Copy-and-patch compiler vs. Winch | `01` | **Decisively REJECT custom copy-and-patch; adopt Wasmtime + Winch.** Contradicts no-LLVM goal, adds massive 2-ISA sandbox/security burden, and CPython's PEP 744 copy-and-patch JIT (cited positively by draft) was frozen June 2026, PEP 836 withdrawn Oct 19, 2026, and slated for removal in Python 3.16. | **CONSISTENT & VERIFIED** |
| **Q17** | `setcode` `(vm_type, vm_version)` as profile hook | `01` | **Yes, viable—after fixing 5 verified Spring bugs/gaps:** already wired through chainbase/snapshots/SHiP/`apply_context`/`get_code_hash`, but must fix `eosio_contract.cpp:158` (`set_exact_code` ignores `vm_type`/`vm_version`), `wasm_interface::validate` dispatch, `eos-vm-oc.cpp:58`/`code_cache.cpp:194` bugs, `chain_plugin.cpp:2363,2399` lookups/JSON, and per-profile `wasm_config`. | **CONSISTENT & VERIFIED** |

---

## 5. Ranked Showstoppers & Must-Fix Edits Before External Peer Review

### P0 — Blockers (Must Fix Before Circulating or Approving Phase 0)

1. **Restore both missing embedded diagrams as inline Mermaid + normative text tables (Draft Lines 214 & 250).** Right now the draft never names its 5 architecture layers, crate DAG, concurrency domains, or any of Phases 0–5 and their exit gates. External reviewers cannot evaluate an invisible roadmap and architecture.
2. **Fix Q2 & Licensing Strategy — eliminate the false `main` vs. `1.2.x` dilemma and reject in-process `eos-vm` FFI (Draft Lines 11, 194, 222, 252, 256, 338–339, 360–361).**
   - Correct Q2: Spring `main` (`e6a99f68b`, MIT) is **`1.3.0-dev`**, strictly contains `v1.2.2` with zero consensus diffs in `libraries/chain/`, and gives 100% `1.2.x` parity under MIT (`2.0.0-dev1` is separate BSL `release/2.0`). Track active MIT forks (`teloszero-core` `v1.4.1`, `antelope_spring_ce` `ce-v1.3.1`, `alcor-chain`) for security backports.
   - Remove in-process `eos-vm` FFI from Phase 2 (and Q11) due to `EOS VM LICENSE V1.0` Clause 3 viral copyleft contamination and throwaway FFI complexity; mandate an out-of-process IPC boundary for the C++ oracle and add a root `LICENSE` file to `eosrio/rs-abieos`.
3. **Design around negative `memory.grow` shrinking semantics (omitted WASM consensus showstopper).** Antelope treats `memory.grow` as signed `i32` (shrinking linear memory, zeroing re-grown pages, trapping shrunk addresses). Stock Wasmtime and `wasmi` cannot shrink linear memory—must specify a Phase 0 census + custom `MemoryCreator` (`mprotect`) or custom-interpreter fallback before claiming "plain MVP WASM on stock engines."
4. **Fix the Verification Oracle architecture (Q9 & Savanna Layer 3) and budget missing Rust codec work (Draft Lines 51–60, 232–240).**
   - Fix Layer 3: on Savanna blocks, `header.action_mroot` is `finality_mroot_claim`, NOT block $N$'s action root; require SHiP `v1` + `--finality-data-history`.
   - Close SHiP's **6 omitted + 8 partial** chainbase tables (`permission_usage_object`, `block_summary_object`, `transaction_object`, `protocol_state_object`, `code_object::code_ref_count`, `table_id_object::count`, `account_metadata_object` sequences) via full `trace_history` comparison, `index256` half-reversal normalization, periodic **Layer 5 Canonical Logical v8 Snapshot Diffs** (normalized for `by_id` order), and Layer 2 negative conformance tests.
   - Correct reuse expectations: `snapshot-load` reads only **7/25** v8 sections (dropping fields in 4), `core/src/delta.rs` parses only `v0` and `account`, and zero consensus write paths exist yet.
5. **Fix the WASM Rewriter design (Q5 & Q7) and Parser Relaxation specification (Draft Lines 87–89, 140, 156–157, 185–186).**
   - Replace naive Wasmtime host-call SoftFloat rewriting with **injected pure-WASM `no_std` Rust SoftFloat** + inline bitwise `abs`/`neg`/`copysign` (eliminating ~20–50 ns trampolines and enabling Cranelift inlining) and capture `softfloat.cpp`'s unquieted-sNaN quirks.
   - Fix the call-depth rewriter to count `env.*` host calls (excluding injected SoftFloat) and read dynamic `wasm_config.max_call_depth` per `apply()`.
   - Correct parser relaxations for snapshot-forward: post-`CONFIGURABLE_WASM_LIMITS2`, `setcode` enables **0/4** relaxations while `apply` keeps **3/4** (`allow_code_after_function_end=false` in both, `forbid_export_mutable_globals=false`, `max_func_local_bytes` = `locals | stack` excluding `params`).

### P1 — High-Impact Architecture, Ecosystem & Risk Corrections

6. **Harden reversible state & Savanna `safety.dat` crash durability (Draft Line 220 & Risk Register).** Add bounded-RAM disk WAL spillover + structurally shared $O(N)$ `finality_core.refs` (preventing fleet-wide OOM during prolonged finality stalls), persist `fork_db`, and require atomic temp-write + `fsync` + rename for `safety.dat` (improving on Spring's `fflush`-only `finalizer.cpp:267`).
7. **Acknowledge the late-2026 Savanna ecosystem split & "chain spec as data" limits (Draft Lines 20, 28, 218, 242).** State explicitly that a Savanna-only client covers **Vaulta, Telos, and Alcor** (plus Ultra with custom features) and **excludes WAX, XPR/Proton, and Libre** until Savanna activation; separate `ChainSpec` into `TimingSpec`/`IdentitySpec`/`GenesisSpec` (making `BlockSlot(u32)` explicitly spec-parameterized and handling hardcoded `"eosio."` checks + pluggable host/key/feature extensions for WAX/Alcor/Ultra).
8. **Scope the ~19.4k LOC of omitted production subsystems & add Phase 0 storage benchmark.** Explicitly plan `net_plugin` (14 P2P messages, Savanna vote gossip, `auto_bp_peering`, `vote_processor_t`), `chain_plugin` (~29 RPCs, concurrent read-only execution, subjective billing DoS protection), `producer_plugin` (`safety.dat`, watermarks, vote-pause tracker), SHiP *output* (all 3 logs), and a **Phase 0 MDBX vs. `redb` benchmark** (and frame Q4 in the Architecture body).
9. **Fix Savanna fault-threshold math (Draft Line 351) & expand the Risk Register (Draft Lines 336–349).** Replace *"more than a third / two thirds"* with exact $W=21, T=15$ thresholds (**`≥7/21` = 33.33% halts/deadlocks policy rotation, `≥9/21` = 42.86% equivocates, `≥15/21` = 71.43% finalizes invalid blocks**); add the 8 missing high-severity risks (`safety.dat` crash durability, stalled-finality OOM, speculative/P2P DoS, storage crash/iterator determinism, BLS 96B LE & ECDSA canonicality parity, post-port bus factor, RPC/SHiP breakage, rollout caps).
10. **Right-size the multi-agent delivery model & resolve Non-Goal tensions.** Reframe "hundreds of agents" into human-frozen golden traits (Phase 0.5) + narrow core (5–15 agents) vs. wide leaf fanout (30–80 agents); add an **Adversarial & Deterministic Simulation Testing (DST) lane** for Savanna/P2P; replace per-function comments with `provenance.toml`; reconcile Non-Goal #2 vs. Q14 (ship `(0,0)` only in Release 1 behind `ExecutionProfile` trait) and Non-Goal #1 vs. Layer 2 unit-test filtering.

### P2 — Quantitative, Engine & Citation Precision Hygiene

11. **Correct quantitative baseline counts across the draft:**
    - Reconcile Line 35 (*"roughly 46,000 lines of Rust"*) with the Rust table summing to **38,000** (note `rs_abieos` 4,900 = `src/backend/rust/` only vs 6,199 `src/` / 14,140 total; all 13 `hyperion-tools` `src/` = 46,113L).
    - Fix host function count **`262` → `255` (`197` `env.*` + `58` SoftFloat)** and SoftFloat count **`59` → `58`**.
    - Fix Line 37 misclassifying in-tree `libraries/chaindb` (`chainbase`, 4,895 LOC, MIT) as an excluded submodule; clarify `libfc/test` exclusion and downstream-fork provenance of `1,266` unit tests (`1,251` on `main`, `1,240` on `v1.2.2`).
12. **Update engine & precedent citations to late-2026 accuracy:**
    - Update Wasmtime Winch epoch status (implemented in v51.0.0 code; stale rustdoc; still needs Phase 0 test) and add Winch's hard `signals_based_traps`/`table_lazy_init` requirements + `max_wasm_stack` sizing rule + multi-threaded `increment_epoch()` isolation.
    - Update `wasmi` to **`v2.0.4`** and remove misleading *"two audits"* claim for the rewritten 2.0 core.
    - Add Wasmer Singlepass's **BUSL-1.1** license disqualifier and **24** Oct–Nov 2026 advisories (`CWA-2026-006`).
    - Remove CPython PEP 744 as a positive copy-and-patch precedent (PEP 836 withdrawn Oct 19, 2026; removal slated for Python 3.16).
    - Tighten precedent caveats: NEAR (`7.6 s` Cranelift vs `36 ms` Winch + **Rayon-on-Rayon deadlock**), PulseVM (hardware `f32`/`f64`, Wasmer+LLVM 22, Nov 2026 404 CI corpus loss → mirror corpora on org-owned storage), `arXiv:2606.20158` (positive triple-voting reduction 387.44 → 130.99), Bun/Anthropic/Ladybird/DMTN-349 boundary caveats, and update the 2 permanently redirected URLs (`paradigm.xyz/writing/reth-prod`, `anthropic.com/research/building-c-compiler`).
