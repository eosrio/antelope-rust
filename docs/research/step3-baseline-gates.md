# Step 3 Baseline Gates: Byte-Identical Spring Fixture Digests & Hot-Path Regression Gates (PR 0)

This report records the pinned pre-refactor Spring regression gates and release-mode hot-path performance baselines for Step 3 before any profile-module extraction or dispatch changes land. The initial fixture digests and standalone numbers below were captured on the pre-PR-0 `main` snapshot (`5ceedf05f3352ced617e1056741343989ef17089`, PR #132 merge); the buildable pinned PR 0 cumulative baseline commit is `3b8de6d6172dc5516b4e18a0f3b32470b2439ed6` (`Merge pull request #134 from eosrio/feat/step3-pr0-spring-gates`; see Section 2.4 for exact provenance and reference binary SHA-256).

Every subsequent Step 3 PR MUST:
1. Keep every pinned SHA-256 digest in both gate suites **100% byte-identical** (zero drift across state, receipts, `action_mroot`, SHiP streams, and deterministic Spring v8 snapshot export).
2. **Never edit any pinned `*_SHA256` constant** in `crates/core/antelope-chain/tests/spring_refactor_gate.rs` or `crates/node/antelope-node/tests/spring_refactor_ship_gate.rs`. If a pinned digest ever has to move, that change MUST land in its own dedicated PR stating the exact reason.
3. Pass the **single-core-pinned** interleaved trial-by-trial A/B hot-path gate on the same host (`--warmup 5 --trials 30 --interleave-base <BASE_BINARY> --cumulative-base <PR0_BINARY>`) within the fixed median regression limits (**`3.0%`** for `host_call_*`, `extension_intrinsic_dispatch`, and `per_tx_apply`; **`5.0%`** for `extension_intrinsic_call`, `state_point_lookup`, `ship_delta_build`, and `snapshot_export`), with a calibrated compile-time **`0.20 ns`** absolute floor applied **strictly below `10.0 ns`** (`base_median_ns < 10.0`, covering sub-10 ns host calls such as `host_call_current_time`). Both `--interleave-base <BASE_BINARY>` and `--cumulative-base <PR0_BINARY>` against the pinned PR 0 merge baseline (`3b8de6d6172dc5516b4e18a0f3b32470b2439ed6`) are **required** for every Step 3 PR where the per-PR benchmark gate is required. Every benchmark at or above `10.0 ns` keeps its exact pure percentage gate with **zero loosening**.

### PR 1a Persisted Identity Placement Rule

PR 1a's persisted chain/profile identity record MUST live **strictly outside every `StorageSlot`** — stored in a dedicated backend metadata DBI, table, or field that is explicitly excluded from `StorageSlot::ALL` (`NUM_STORAGE_SLOTS`), Spring v8 snapshot export (`export_to_v8_snapshot_*`), and SHiP delta streams (`SHIP_TABLE_ORDER`). Settling this boundary up front ensures PR 1a never disturbs `*_STATE_SHA256`, `*_V8_EXPORT_SHA256`, or `*_SHIP_*_SHA256`.

---

## 1. Pinned Byte-Identical Spring Fixture Gates

### 1.1 Chain-Layer Gate Suite (`crates/core/antelope-chain/tests/spring_refactor_gate.rs`)

All four test groups run completely offline in-memory (`MemBackend` + `export_to_v8_snapshot_writer`) in **`~3.1 s`** (debug build) and hash:
- **Canonical final state** across every entry in all `NUM_STORAGE_SLOTS` (`StorageSlot::ALL`),
- **Canonical transaction & action receipts** (excluding non-consensus wall-clock `elapsed_us`),
- **Per-block `action_mroot`s**, and
- **Deterministic 25-section Spring v8 snapshot export** (verified byte-identical across import → re-export round-trips).

| Gate Test | Named Fixtures & Chain Specs | Covered Spring Consensus Features | Pinned SHA-256 Digests (`main` `3b8de6d6`) |
| :--- | :--- | :--- | :--- |
| `gate_telos_testnet_savanna_v8` | `specs/telos-testnet.toml`<br>`telos_testnet_458494128_minimal.bin.gz`<br>`telos_testnet_blocks_458494129_458494130.json` | Spring v8 snapshot import, real `eosio::onblock` + `eosio::claimrewards` -> inline `eosio.token::transfer` + notifications (5 action receipts), BLS12-381 Savanna QC verification, `finality_mroot_claim`, v8 export round-trip | `action_mroot_129`: `5c1c73e022ae81458615738c9ea9b4a75d138cfa028b424c42431c78642dd3cf`<br>`action_mroot_130`: `f0405fda8a2d15a562b4b1405f548afa406215440d171c87e0f08f0eb07f94da`<br>`state_sha256`: `e1cdd637aa410b7cc6a3650118fa555b57d2204ed461bc95d6b8dee3cd7a59f0`<br>`receipts_sha256`: `191835af8c21686b64c4788d3e07f06d7a32a3ff5bec682dcba185f81282003f`<br>`v8_export_sha256`: `eae000b20b1ecaa3ba29d6761f75e199d4aa86fbc91f1726a1752e9099782d0d` |
| `gate_wax_mainnet_testnet_legacy_v6_and_deferred` | `specs/wax.toml`, `specs/wax-testnet.toml`<br>`wax_471480332_v6_block_state.fc` + `wax_471480333.fc`<br>`waxtest_442192036_block_state.fc` + `waxtest_442192037.fc`<br>`wax_deferred_vectors.json` | Legacy v6 & v8 checkpoint loading via `LegacyReplayState::from_chain_state`, DPoS successor authentication, deferred `send_deferred`/`onerror`/`setrand` inline & notification receipts + legacy `action_mroot` parity, Leap v6 snapshot import (`contract_tables` across all 6 table groups) -> v8 snapshot export round-trip | `legacy_ckpt_sha`: `9aa6debd2413f90483132748b5913310f72bb5459a15d29567f9bcd10ffedeb3`<br>`deferred_state_sha256`: `4f7413a7755a87cbdb9c53fd50ef09c7e71ae97a5d8d6408c4acf8e228ce7e08`<br>`deferred_receipts_sha`: `e4dfd2dbbeeeaf7ea4ac2faa0665b51de105d4b4797fddff8da0ca9ef60e09b6`<br>`leap_v6_state_sha256`: `9866a475c205650d7e4edebb5ecff4a6096feae716df18e669c29e1ecb29ab62`<br>`leap_v6_to_v8_export`: `1a0772ef6d21007fff03af69cbcb5fc073d9fa39511162eb77eb96bbedca5659` |
| `gate_alcor_legacy_to_savanna_handoff_and_features` | `specs/alcor-testnet.toml`<br>`alcor_legacy_blocks_1_to_33.fc`<br>`alcor_transition_blocks_34_to_86.fc` | Legacy genesis seeding (`#1`), real `eosio.boot` WASM install (`#17`), protocol-feature activations, IF genesis, Legacy DPoS -> Savanna handoff (`#84`), proper Savanna blocks (`#85..=#86`) with BLS12-381 QC verification (`#86`), v8 export round-trip | `state_sha256`: `a2d2d21db12723635e30957000a5fdeb7e80023879680179b272f6f14f97c235`<br>`receipts_sha256`: `490dbc7b79cf6893af0a96613f330851ec9e05c1e7b6cf3b00dd45c804df663f`<br>`mroots_sha256`: `3b36b626c2cb81225a400d3c2f8dcb4bbc992268bd801a2d34c57a702e8dbf70`<br>`v8_export_sha256`: `1f9f075b98ac759ff13323311d9d8f6317c382186ae29f6bd456f52d3d7f057c` |
| `gate_vaulta_and_jungle4_features_cfa_cfd_deferred` (Vaulta) | `specs/vaulta.toml` | Context-free actions (CFA) + non-empty CFD (`get_context_free_data`), zlib-compressed empty CFD (`78da030000000001`, `#117`) across both direct apply and `PreRecoveryPool` hints, deferred schedule/cancel/execute lifecycle + RAM billing/refunds, live `preactivate_feature` -> header activations (`DisableDeferredTrxsStage1`, `DisableDeferredTrxsStage2`, `Savanna`), v8 export round-trip | `state_sha256`: `51eb75c55163ac5425979a3ca10bfafa6466ac76ec959613862349971e924563`<br>`receipts_sha256`: `e3f4b5255f74643d9d0d4532c61d1c6ed776887693bae013890de7d3179b2ac4`<br>`mroots_sha256`: `a319c2e9f47b33b13893cf38db64e9bc70649003fa1bc1bdee4afd069320d5e6`<br>`v8_export_sha256`: `07f458e004c86e192c4061db377103cf14edc7be1ce2673e1314187918146944` |
| `gate_vaulta_and_jungle4_features_cfa_cfd_deferred` (Jungle4) | `specs/jungle4.toml` | Identical Spring protocol-feature, CFA/CFD, zlib-empty-CFD (`#117`), and deferred lifecycle suite parameterized over Jungle4 `chain_id` | `state_sha256`: `008a3530bcc2d693dad5ca440e03a683525c4d7a548dc20730e4ef04d752a293`<br>`receipts_sha256`: `27625f998d72c3c53cf5162795e76eda8fe8c7044faa4af5a424953b7cab4d60`<br>`mroots_sha256`: `8269fd03d5217559a6810df814eec3c42eb35f7ba54f967381c9e7eb85a55a28`<br>`v8_export_sha256`: `6cd80a76aac4932a3739d14d9a5b032c863a788af6746c1606813f40e9a14e16` |

### 1.2 Node-Layer SHiP Gate Suite (`crates/node/antelope-node/tests/spring_refactor_ship_gate.rs`)

Runs offline in **`~1.7 s`** (debug build) and pins exact binary wire SHA-256 digests of Spring SHiP deltas (`pack_deltas`), traces (`pack_block_ship_traces`, non-debug deterministic mode), Savanna `finality_data_t`, full-state SHiP snapshot deltas, and v8 snapshot export parity at the node layer.

| Gate Test | Named Fixtures & Chain Specs | Covered Node / SHiP Features | Pinned SHA-256 Digests (`main` `3b8de6d6`) |
| :--- | :--- | :--- | :--- |
| `ship_gate_telos_testnet_savanna_v8` | `specs/telos-testnet.toml`<br>`telos_testnet_458494128_minimal.bin.gz`<br>`telos_testnet_blocks_458494129_458494130.json` | Per-block 19-table SHiP delta wire encoding + decode round-trip, SHiP `transaction_trace_v0` + `partial_transaction_v0`, Savanna `finality_data_t`, full-state streaming SHiP deltas (`write_ship_full_state_deltas`), cross-crate v8 snapshot export parity (`eae000b2...`) | `ship_deltas_sha256`: `c0a01136807ce6ae28f148b6b5fb3d18bb095219c4be87df6a014d24e6a28655`<br>`ship_traces_sha256`: `4968aa524f45c43e92813d5207180c492ce378fd41d3ec528d52f3b98670cd51`<br>`ship_finality_sha256`: `9c0efff7eb1944eff652bc89f5111d30fd4d2a188ef174f70086a188f0d36e0c`<br>`ship_full_state_sha256`: `22fb6afa25702ad6a6665ff322cc83c1e589814ed39638b924315156f866c82c`<br>`v8_export_sha256`: `eae000b20b1ecaa3ba29d6761f75e199d4aa86fbc91f1726a1752e9099782d0d` |
| `ship_gate_alcor_legacy_to_savanna_1_to_100` | `specs/alcor-testnet.toml`<br>`alcor_legacy_blocks_1_to_33.fc`<br>`alcor_transition_blocks_34_to_86.fc`<br>`alcor_genesis_blocks_87_to_100.fc` | Full `backfill_ship` native-v2 `BlockLog` -> sealed `ShipDiskStore` across `#1..=#100`, genesis full-state SHiP deltas (`#1`), legacy -> Savanna handoff (`#84`), `finality_data_t` presence strictly on proper Savanna blocks (`#85..=#100`), live vs. backfill SHiP parity (`#85..=#100`), live Spring `v1.2.2-alcor-testnet.5` canonical snapshot root at LIB `#85`, deterministic v8 snapshot export at `#100` | `ship_deltas_sha256`: `2bcde824bfa731e6b5e52ceae37d4a6c56b899a6662766a7f56325ad6ca22a9f`<br>`ship_traces_sha256`: `c78d26575b642a0e451b75ff4686dca6826bfe5274b1a2bc673853baaf0efd97`<br>`ship_finality_sha256`: `0bb2ccec744eb81500c4d77cca7f7604da6d2293e15fee24a67d69ee84ad4733`<br>`alcor_85_spring_root`: `d94594e7b57e82f8c6590ce739a0128e2bdac6ed1ee98cc653844976f7de21c5`<br>`v8_export_100_sha256`: `675918eaeb66a6acc41bec2fa9252c865d8a107d5444d6ebc31ee2881ac46303` |

---

## 2. Step 3 Hot-Path Release Benchmark Methodology & Baselines

### 2.1 Methodology & Fixed Regression Gates

Benchmarks live in `crates/node/antelope-node/examples/bench_step3_hotpaths.rs` and use fixed deterministic seeds (zero randomness).

- **Primary gate (Single-Core-Pinned Interleaved Trial-by-Trial A/B — Per-PR + Cumulative PR 0):**
  - **Unambiguous pinning & posting rule:** **The gate is the single-core-pinned interleaved run, decided before running** (`--warmup 5 --trials 30 --interleave-base <BASE_BINARY> --cumulative-base <PR0_BINARY>`). Any unpinned run is extra diagnostic data only and never replaces or overrides the pinned gate run. **Every run executed for a PR MUST be posted on the PR (failing runs included).**
  - **3-run per-PR & cumulative gating rule:** **Every** gated per-PR benchmark record uses **3 consecutive single-core-pinned runs**, verdict on per-row median, with **all 3 runs posted** on the PR. **Cumulative vs PR 0** also uses **3 runs** whenever any row exceeds half its cumulative gate. Until the `snapshot_export` swapped-path & warmup follow-up resolves the `+1.26%..+5.48%` skew observed in the PR #166 A/A runs, a `snapshot_export` failure under `+6%` on a PR that does not touch snapshot code is recorded as a failure with that note rather than re-run until it passes; a recorded failure still blocks the merge unless the project maintainer explicitly waives it for that PR (the measurer does not waive it).
  - **Worker execution, respawning & binary attestation:** The harness spawns `--ab-worker` child processes for both `<BASE_BINARY>` and the PR binary, hashes every participating binary (`pr_bin_sha256`, `base_bin_sha256`, `cumulative_base_bin_sha256`) and prints the SHA-256 digests and `worker_respawn_every` setting in the table header and JSON report, initializes each benchmark fixture via `PREP`, and alternates round execution order (`base -> pr` on even rounds, `pr -> base` on odd rounds) with a short untimed pre-touch wake loop right before `Instant::now()` so pipe wakeups do not skew cold-cache/P-state latency. By default (`--worker-respawn-every 3`), both worker processes are cleanly shut down (`QUIT` + `wait`) and respawned in alternating order every 3 measured trials (10 independent OS processes per binary across 30 trials, with 1 untimed warmup trial on each respawn) so per-process state (ASLR heap layout, `HashMap` `RandomState`, OS allocator buckets) averages out rather than locking a whole run into one bucket. `worker_respawn_every` MUST remain printed in the run header; passing `--worker-respawn-every 0` disables mid-benchmark respawning for before/after A/A diagnostics only and is **invalid in a gated benchmark record** (every gated record requires `--worker-respawn-every > 0`). Both modes use only the existing `PREP` / `RUN` / `QUIT` protocol and remain 100% compatible with the unmodified pinned PR 0 release binary (`81e62555e5167be91cdf6861cac387af95fe234262a130116d7cc364f181387a`).
  - **Post-PR 0 benchmarks (`NO_BASELINE`) & `REPORT_ONLY` visibility:** If a benchmark present in the PR binary does not exist in `<PR0_BINARY>` (or `<BASE_BINARY>`), the harness still measures the PR binary without respawning the base worker in a loop and emits status **`NO_BASELINE`** (`rule = none`) — never falsely reporting `PASS` and never aborting the run. The verdict footer explicitly lists all `REPORT_ONLY` and `NO_BASELINE` row names alongside the gating result.
- **Quick Check / Report-Only JSON Comparisons (`--compare <BASELINE_JSON>` & `--cumulative-compare <PR0_JSON>`):** Both JSON comparison modes are strictly **QUICK CHECK / REPORT ONLY (non-gating, `gating: false` — never fail the exit code)** because cross-session JSON comparison has the same session-to-session noise and drift (`2.56 -> 3.30 ns`, `0.74 ns` spread, exceeding both the `0.20 ns` per-PR floor and the `0.50 ns` cumulative budget). Only single-core-pinned interleaved A/B (`--interleave-base <BASE_BINARY>` and `--cumulative-base <PR0_BINARY>`) enforces gating.
- **Fixed strict median regression limits (`max_regression_pct`) & sub-10 ns compile-time floor:**
  - **`3.0%` on median:** `host_call_current_time`, `host_call_db_find_i64`, `host_call_sha256_64b`, `host_call_is_feature_activated_known`, `host_call_is_feature_activated_unknown`, `extension_intrinsic_dispatch`, and `per_tx_apply`. Both `host_call_db_get_i64` and `host_call_db_get_i64_zero_copy` are currently **`REPORT_ONLY`** (non-gating; `per_tx_apply` covers the production read path meanwhile — see Section 2.7).
  - **`5.0%` on median:** `extension_intrinsic_call`, `state_point_lookup`, `ship_delta_build`, and `snapshot_export`.
  - **Sub-10 ns absolute floor (`SUB_NS_FLOOR_CUTOFF_NS = 10.0`, `FIXED_NS_FLOOR = 0.20`):** Strictly when `base_median_ns < 10.0 ns` (covering sub-10 ns host calls like `host_call_current_time`), a benchmark passes when `delta_ns <= max(pct_gate_ns, 0.20 ns)` where `pct_gate_ns = base_median_ns * (max_regression_pct / 100.0)`. **No benchmark with `base_median_ns >= 10.0 ns` is loosened** — every benchmark at or above `10.0 ns` enforces its pure `3.0%` / `5.0%` percentage gate (`rule = pct`).
  - **Required cumulative drift gate (`--cumulative-base <PR0_BINARY>`):** Required alongside `--interleave-base <BASE_BINARY>` against the pinned PR 0 merge baseline (`3b8de6d6172dc5516b4e18a0f3b32470b2439ed6`, `Merge pull request #134 from eosrio/feat/step3-pr0-spring-gates`) with compile-time caps `CUMULATIVE_SUB_NS_MAX_DELTA_NS = 0.50 ns` strictly below `10.0 ns` (`cum_floor`) and `2.0x` percentage cap (`6.0%` strict / `10.0%` standard, `cum_pct`) at or above `10.0 ns`.
  - **Decision statistic (difference of medians vs. paired median) & per-benchmark reporting:** The gate decides strictly on the **difference of medians** (`pr_median - base_median`, reported as `delta(%)` and `delta(ns)`), while `paired(%)` and `paired(ns)` (median of per-round `pr_i - base_i` differences) are printed beside it as a round-by-round diagnostic. The two can diverge on sub-ns benchmarks (for example, unpinned A/A Run 2 measured `+0.01 ns` / `+0.07%` difference of medians vs. `+0.136 ns` / `+4.13%` paired median). Difference of medians is the primary decision statistic because it measures the steady-state throughput shift across all trials without being skewed by single-round cross-tick pairing jitter and stays consistent across interleaved and standalone summaries, while `paired(%)`/`paired(ns)` exposes round-level thermal or scheduling drift. Every row also prints both IQRs (`b_iqr%`, `p_iqr%`), active gate ceiling, and the deciding `rule` (`pct`, `floor`, `cum_pct`, `cum_floor`, `none`). `iqr_pct = ((p75 - p25) / median) * 100` and `cv_pct = (stddev / mean) * 100` are dispersion diagnostics only and never widen any gate dynamically.
- **Why `extension_intrinsic_dispatch` passes `sig_len = 63`:** Inspecting `antelope-crypto::verify_ed25519` shows `EdVerifyingKey::from_bytes(&pk)` performs Edwards point decompression *before* `verify_strict` checks canonical `S`. Passing a 63-byte signature exercises the full `HostRuntime::dispatch("ed25519_verify", ...)` -> `lookup_crypto_extension` -> `dispatch_crypto_extension` (deadline, activation gate, context-free/privileged checks) -> `try_dispatch_modern_crypto` (3x `GuardPageSemantics::validate_span` + `check_no_aliasing`) path and returns `-1` strictly before any elliptic-curve math (`~21 ns/op`), keeping dispatch overhead sharply separated from the full `~27.5 us` RFC 8032 verification in `extension_intrinsic_call`.

### 2.2 Measured Standalone 30-Trial Release Baseline (`windows` `x86_64`, `--release`, `warmup = 5`, `trials = 30`)

Captured on the pre-PR-0 `main` snapshot (`5ceedf05f3352ced617e1056741343989ef17089`, PR #132 merge) where the initial standalone numbers were taken, with quick `--compare` self-check verified on the same host (`10/10 PASS`). For cumulative gating, build from the pinned PR 0 merge commit `3b8de6d6172dc5516b4e18a0f3b32470b2439ed6` (see Section 2.4):

| Hot Path | Workload Scope | `ops / trial` | Median (ns/op) | Min (ns/op) | p95 (ns/op) | Max (ns/op) | IQR (%) | CV (%) | Fixed Gate (%) | Quick `--compare` Delta (%) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `host_call_current_time` | `HostRuntime::dispatch_id(IntrinsicId::CurrentTime)` | 15,000,000 | **2.61** | 2.49 | 2.86 | 3.18 | 4.80 | 5.11 | **3.00** | +2.01 (`PASS`) |
| `host_call_db_find_i64` | `HostRuntime::dispatch_id(IntrinsicId::DbFindI64)` (64-row table) | 2,000,000 | **22.13** | 21.49 | 23.06 | 23.29 | 1.20 | 1.81 | **3.00** | -0.38 (`PASS`) |
| `host_call_db_get_i64` | `HostRuntime::dispatch_id(IntrinsicId::DbGetI64)` (32B read) | 1,500,000 | **32.62** | 30.52 | 35.35 | 43.16 | 5.73 | 7.00 | **3.00** | -1.04 (`PASS`) |
| `host_call_sha256_64b` | `HostRuntime::dispatch_id(IntrinsicId::Sha256)` (64B digest) | 800,000 | **63.15** | 58.48 | 74.36 | 76.19 | 8.47 | 6.88 | **3.00** | -3.08 (`FASTER`) |
| `extension_intrinsic_dispatch` | `HostRuntime::dispatch("ed25519_verify")` early return (`sig_len = 63`) | 2,000,000 | **20.83** | 19.55 | 23.43 | 24.47 | 6.57 | 5.64 | **3.00** | +2.98 (`PASS`) |
| `extension_intrinsic_call` | `HostRuntime::dispatch("ed25519_verify")` full RFC 8032 TEST 2 verify | 1,500 | **27,221.13** | 26,487.00 | 28,247.71 | 28,386.00 | 2.66 | 1.90 | **5.00** | +1.26 (`PASS`) |
| `per_tx_apply` | Full `SavannaChainController::apply_block_detailed` (40 blocks x 20 txs) | 800 | **51,008.19** | 48,746.12 | 55,254.86 | 58,356.62 | 4.90 | 4.13 | **3.00** | +2.29 (`PASS`) |
| `state_point_lookup` | `ChainState::kv_get` -> `FinalizedBackend::get` (4,096 KV rows) | 400,000 | **119.50** | 112.63 | 128.71 | 141.40 | 5.34 | 4.92 | **5.00** | -0.95 (`PASS`) |
| `ship_delta_build` | `build_ship_block_deltas_ordered` + `to_ship_bytes` (all 19 SHiP tables) | 1,600 | **23,310.69** | 22,453.12 | 25,151.50 | 26,095.50 | 3.64 | 3.47 | **5.00** | +2.38 (`PASS`) |
| `snapshot_export` | `ChainState::export_to_v8_snapshot_writer` (25 sections) | 25 | **1,734,580.00** | 1,668,072.00 | 1,820,344.20 | 1,865,752.00 | 4.40 | 3.17 | **5.00** | -9.38 (`FASTER`) |

### 2.3 Interleaved A/B Self-vs-Self Verification (`--warmup 5 --trials 30 --interleave-base <SELF>`)

Proves the persistent `--ab-worker` interleaved A/B runner stays cleanly inside every strict `3.0%` / `5.0%` median threshold (`10/10 PASS`):

| Hot Path | Base Median (ns/op) | PR Median (ns/op) | Median Delta (%) | Paired Median Delta (%) | Base IQR (%) | PR IQR (%) | Fixed Gate (%) | Status |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `host_call_current_time` | 2.62 | 2.67 | +1.59 | +0.62 | 4.37 | 8.54 | **3.00** | `PASS` |
| `host_call_db_find_i64` | 21.98 | 21.99 | +0.01 | -0.25 | 1.41 | 2.32 | **3.00** | `PASS` |
| `host_call_db_get_i64` | 32.47 | 32.63 | +0.50 | +0.75 | 6.47 | 5.26 | **3.00** | `PASS` |
| `host_call_sha256_64b` | 61.99 | 63.66 | +2.70 | +2.44 | 5.51 | 4.36 | **3.00** | `PASS` |
| `extension_intrinsic_dispatch` | 21.96 | 21.83 | -0.61 | -1.49 | 12.59 | 13.53 | **3.00** | `PASS` |
| `extension_intrinsic_call` | 27,523.80 | 27,638.00 | +0.41 | -0.19 | 3.11 | 2.33 | **5.00** | `PASS` |
| `per_tx_apply` | 56,303.69 | 56,471.81 | +0.30 | +0.78 | 8.62 | 14.12 | **3.00** | `PASS` |
| `state_point_lookup` | 122.67 | 127.34 | +3.81 | +2.75 | 13.87 | 13.44 | **5.00** | `PASS` |
| `ship_delta_build` | 25,452.94 | 25,583.16 | +0.51 | -0.94 | 12.67 | 13.69 | **5.00** | `PASS` |
| `snapshot_export` | 1,628,504.00 | 1,594,646.00 | -2.08 | -3.09 | 7.18 | 6.68 | **5.00** | `PASS` |

### 2.4 Sub-10 ns Compile-Time Floor Calibration & Cumulative Drift Budget

At `~2.9 ns/op`, a pure `3.0%` gate allows only **`0.087 ns`** (~0.25–0.35 clock cycles), which is smaller than both quiet-host A/A timer/scheduling jitter and zero-instruction-diff 64-byte cache-line alignment shifts. To eliminate sub-nanosecond false positives **without loosening any gate at or above `10.0 ns`**, `bench_step3_hotpaths.rs` enforces a **compile-time constant floor** (`FIXED_NS_FLOOR = 0.20 ns`) **strictly when `base_median_ns < 10.0 ns`** (`SUB_NS_FLOOR_CUTOFF_NS = 10.0`). The floor is never computed dynamically from the run being judged.

#### Calibration Derivation — 5 Unpinned Quiet-Host A/A Runs (`48924745` vs `48924745`, `warmup = 5`, `trials = 30`, release)

Observed `host_call_current_time` rows across 5 consecutive unpinned quiet-host A/A runs on unmodified `48924745`:

| A/A Run | Base (ns) | PR (ns) | `delta(%)` | `delta(ns)` | `paired(%)` | `paired(ns)` | `b_iqr%` | `p_iqr%` | Old Verdict (`3.00%`) | New Rule | New Verdict (`0.20 ns`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: | :---: | :---: |
| Run 1 | 3.13 | 3.27 | +4.41 | +0.14 | +5.61 | +0.176 | 13.96 | 11.74 | `REGRESSION` | `floor` | `PASS` |
| Run 2 | 3.30 | 3.31 | +0.07 | +0.01 | +4.13 | +0.136 | 19.83 | 23.67 | `PASS` | `pct` | `PASS` |
| Run 3 | 2.96 | 3.13 | +5.60 | +0.17 | +5.10 | +0.151 | 15.23 | 17.14 | `REGRESSION` | `floor` | `PASS` |
| Run 4 | 3.15 | 3.01 | -4.44 | -0.14 | -3.59 | -0.113 | 18.21 | 10.65 | `FASTER` | `pct` | `PASS` |
| Run 5 | 2.81 | 2.86 | +1.81 | +0.05 | -0.82 | -0.023 | 11.19 | 8.63 | `PASS` | `pct` | `PASS` |
| **Max `\|delta\|`** | — | — | **5.60%** | **0.17 ns** | **5.61%** | **0.176 ns** | — | — | **2/5 false fail** | **`0.20 ns` ceiling** | **5/5 `PASS`** |

Rounding the largest absolute paired difference across the 5 unpinned quiet-host A/A runs (`0.176 ns`, alongside `max |delta(ns)| = 0.17 ns`) cleanly up yields the compile-time constant **`FIXED_NS_FLOOR = 0.20 ns`**.

#### Pinned Comparison — 5 Single-Core-Pinned Quiet-Host A/A Runs (`48924745` vs `48924745`, `warmup = 5`, `trials = 30`, release)

Pinning the interleaved runner to a single core reduces `host_call_current_time` IQR from `8.63%–23.67%` down to `2.29%–7.93%` and lowers same-binary `max |paired(ns)|` to `0.041 ns` (`max |delta(ns)| = 0.03 ns`), while cross-binary 64-byte cache-line alignment shifts with zero instruction diffs (PR #151) still produce `+0.12 ns`:

| Pinned A/A Run | Base (ns) | PR (ns) | `delta(%)` | `delta(ns)` | `paired(%)` | `paired(ns)` | `b_iqr%` | `p_iqr%` | New Rule | Verdict |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: | :---: |
| Pinned Run 1 | 2.98 | 2.99 | +0.31 | +0.01 | +1.36 | +0.041 | 3.80 | 7.93 | `pct` | `PASS` |
| Pinned Run 2 | 2.88 | 2.89 | +0.40 | +0.01 | +0.67 | +0.019 | 2.29 | 3.14 | `pct` | `PASS` |
| Pinned Run 3 | 2.88 | 2.91 | +0.91 | +0.03 | +0.76 | +0.022 | 3.88 | 4.19 | `pct` | `PASS` |
| Pinned Run 4 | 2.90 | 2.88 | -0.54 | -0.02 | -0.16 | -0.005 | 3.10 | 3.75 | `pct` | `PASS` |
| Pinned Run 5 | 2.99 | 3.00 | +0.18 | +0.01 | +0.50 | +0.015 | 4.45 | 4.70 | `pct` | `PASS` |

Because single-core-pinned same-binary A/A is only `0.041 ns` (`max |delta(ns)| = 0.03 ns`), the **`0.20 ns` floor's real operational basis is absorbing cross-binary zero-instruction-diff 64-byte alignment shifts (`+0.12 ns` on PR #151, `+0.09 ns` on PR #147)** alongside the unpinned quiet-host A/A ceiling (`0.176 ns`, rounding cleanly up to `0.20 ns`). `FIXED_NS_FLOOR` should be revisited if single-core-pinned runs repeatedly land near `0.20 ns`.

**Pinning, Worker Respawn, Median-of-3 & Disassembly Process Rules (Decided Before Running):**
- The gating run is ALWAYS the **single-core-pinned** interleaved run (never decided after seeing results); any unpinned run is extra diagnostic data only.
- **Every run executed for a PR MUST be posted on the PR (failing runs included).**
- **Mandatory disassembly summary & binary provenance (pass or fail):** **Every benchmark record MUST carry the `tools/compare_bench_disasm.py` summary for the measured functions, pass or fail**, so an untouched path showing `DIFF` is visible immediately before anyone argues about noise or layout variance. Every `compare_bench_disasm.py` summary **MUST list the exact binary SHA-256 digests it was run on**. When a separate PDB-enabled build (`CARGO_PROFILE_RELEASE_DEBUG=true`) is used on Windows, those PDB binaries are **not** the measured default-release gate binaries (and changing the debug-info setting can alter timing); therefore that disassembly summary is evidence about how the source compiles rather than about the measured default-release files themselves, and the benchmark record **MUST state that explicitly**.
- **Worker respawning (`--worker-respawn-every`, default `3`):** Interleaved A/B runs default to `--worker-respawn-every 3` (30 measured trials across 10 independent OS processes per binary, symmetrically alternating shutdown/spawn/`PREP` + 1 untimed warmup trial on each respawn) to eliminate single-process ASLR/allocator/`RandomState` bucket bias. `worker_respawn_every` **MUST remain printed in the run header**. Passing `--worker-respawn-every 0` disables mid-benchmark respawning strictly for before/after A/A diagnostics and is **invalid in a gated benchmark record** (a gated record requires `--worker-respawn-every > 0`). Both modes drive the unmodified pinned PR 0 release binary (`81e62555e5167be91cdf6861cac387af95fe234262a130116d7cc364f181387a`) directly using only the existing `PREP` / `RUN` / `QUIT` protocol.
- **Mandatory 3-run per-PR gating rule:** **Every** gated per-PR benchmark record uses **3 consecutive single-core-pinned runs**, verdict on per-row median, with **all 3 runs posted** on the PR (failing runs included).
- **Cumulative vs PR 0 3-run rule:** **Cumulative vs PR 0** (`--cumulative-base <PR0_BINARY>`) also uses **3 consecutive single-core-pinned runs** (verdict on per-row median, all 3 posted) whenever any row exceeds half its cumulative gate.
- **Temporary `snapshot_export` skew recording rule:** Until the `snapshot_export` swapped-path & warmup follow-up resolves the `+1.26%..+5.48%` skew observed in PR #166's A/A runs, a `snapshot_export` failure under `+6%` on a PR that does not touch snapshot code is recorded as a failure with that note rather than re-run until it passes. A recorded failure still blocks the merge unless the project maintainer explicitly waives it for that PR; the measurer does not waive it.

#### Worker-Respawn A/A Verification (`--worker-respawn-every 0` vs `3`, PR #166, 2026-12-16) & `by_digest` Spread Evidence

Captured on `2026-12-16` across 5 consecutive single-core-pinned same-binary A/A runs per mode (PR #166, `#issuecomment-7758045952`, binary SHA-256 `9b27e07641c481b35b080b66fbb641a959ba0d9753f99993b3a5abbf60e08f3b`, `--warmup 5 --trials 30`):

| Hot Path | `--worker-respawn-every 0` Max `\|delta\|` (%) | `--worker-respawn-every 3` Max `\|delta\|` (%) | Max `\|delta\|` (ns): `0 -> 3` | Notes |
| :--- | ---: | ---: | ---: | :--- |
| `host_call_current_time` | 3.04% | 1.40% | `0.09ns -> 0.04ns` | — |
| `host_call_db_find_i64` | 0.54% | 0.85% | `0.12ns -> 0.19ns` | — |
| `host_call_db_get_i64` (`REPORT_ONLY`) | 1.47% | 2.57% | `0.52ns -> 0.89ns` | `REPORT_ONLY` |
| `host_call_db_get_i64_zero_copy` (`REPORT_ONLY`) | 3.11% | 1.81% | `0.31ns -> 0.17ns` | `REPORT_ONLY` |
| `host_call_sha256_64b` | 6.73% | 4.53% | `4.61ns -> 3.04ns` | — |
| `host_call_is_feature_activated_known` | 6.86% (1/5 fail) | 2.59% (0/5) | `1.17ns -> 0.48ns` | Eliminated single-process `RandomState` fail |
| `host_call_is_feature_activated_unknown` | 17.35% (1/5 fail) | 1.99% (0/5) | `2.82ns -> 0.34ns` | Eliminated single-process `RandomState` fail |
| `extension_intrinsic_dispatch` | 4.66% | 1.18% | `0.92ns -> 0.23ns` | — |
| `extension_intrinsic_call` | 0.32% | 1.46% | `90.93ns -> 412.40ns` | — |
| `per_tx_apply` | 3.21% | 2.53% | `1736.25ns -> 1311.31ns` | — |
| `state_point_lookup` | 2.66% | 1.52% | `3.38ns -> 1.88ns` | — |
| `ship_delta_build` | 1.68% | 0.98% | `412.12ns -> 241.62ns` | — |
| `snapshot_export` | 20.16% (1/5 fail) | 5.48% (1/5 fail) | `323060ns -> 100174ns` | All 5 `respawn=3` runs `+1.26%..+5.48%` |

- **Observed `ProtocolFeatureRegistry::by_digest` `RandomState` spread motivating the fixed-hasher fix:** Before replacing `std::collections::hash_map::RandomState` on `ProtocolFeatureRegistry::by_digest`, per-process SipHash bucket-layout randomization caused an **`11.6`-point spread (`-5.37%` to `+6.20%`)** on `host_call_is_feature_activated_known` across runs on a single binary pair in **PR #165 Build 2**, and a **`+5.23%`** spike on `host_call_is_feature_activated_unknown` in **PR #162 Run 2** (consistent with the `6.86%` and `17.35%` single-process A/A swings recorded under `--worker-respawn-every 0` above). Replacing `RandomState` with a fixed-seed deterministic 32-byte digest hasher in `ProtocolFeatureRegistry::by_digest` removes per-process hash-seed variance at the source rather than relying solely on worker respawning to average it out.

#### Re-Evaluation of Recorded Step 3 PR Numbers Under the New Rule

Every benchmark with `base_median_ns >= 10.0 ns` keeps its exact pure `3.0%` / `5.0%` percentage gate — **no gate at or above `10.0 ns` is loosened**:

| PR | Benchmark | Base Scale | Recorded `delta(%)` | Recorded `delta(ns)` | Old Rule Verdict | New Rule | New Verdict | Notes |
| :--- | :--- | ---: | ---: | ---: | :---: | :---: | :---: | :--- |
| **PR #151** (Step 3 PR 7b, 4-run median) | `host_call_current_time` | `~2.9 ns` | +4.02% | +0.12 ns | `REGRESSION` | `floor` (`0.20ns`) | **`PASS`** | Zero instruction diffs across loop (`0/116`) & callee (`0/2,894`); pure 64B alignment shift (`0x10 -> 0x20`). |
| **PR #151** (4-run median) | `per_tx_apply` | `>= 10 ns` | -1.73% | — | `PASS` | `pct` (`3.00%`) | **`PASS`** | Modified hot path; pure percentage gate unchanged. |
| **PR #151** (4-run median) | All 8 other `>= 10 ns` paths | `>= 10 ns` | `-1.03%..+1.81%` | — | `PASS` | `pct` (`3%`/`5%`) | **`PASS`** | Pure percentage gate unchanged. |
| **PR #151** (single-run `>= 10 ns` outliers) | Run 0 `per_tx_apply` / Run 1 `extension_intrinsic_dispatch` / Run 3 `host_call_sha256_64b` | `>= 10 ns` | +5.40% / +5.20% / +5.36% | — | `REGRESSION` | `pct` (`3.00%`) | **`REGRESSION`** | Confirms zero loosening at or above `10.0 ns`. |
| **PR #152** (Step 3 PR 4, `8b741e20` vs `53ee7168`) | `host_call_current_time` | `2.76 ns` | -0.12% | 0.00 ns | `PASS` | `pct` (`3.00%`) | **`PASS`** | Paired `-0.52%`; passed pure `3.00%` gate without leaning on the floor. |
| **PR #152** (`8b741e20` vs `53ee7168`) | `per_tx_apply` | `53,503.25 ns` | +0.98% | +524.81 ns | `PASS` | `pct` (`3.00%`) | **`PASS`** | Paired `-0.10%`; pure percentage gate unchanged (`>= 10 ns`). |
| **PR #152** (`8b741e20` vs `53ee7168`) | All 8 other `>= 10 ns` paths | `>= 10 ns` | `-2.89%..+2.77%` | — | `PASS` | `pct` (`3%`/`5%`) | **`PASS`** | `db_find` `+0.98%`, `db_get` `-2.89%`, `sha256` `+0.58%`, `ext_dispatch` `-0.58%`, `ext_call` `-0.02%`, `state_lookup` `+1.63%`, `ship_delta` `+2.77%`, `snapshot` `+0.94%` (10/10 PASS; zero loosening). |
| **PR #147** (Step 3 PR 7a, Run 3) | `host_call_current_time` | `2.56 ns` | +3.62% | +0.09 ns | `REGRESSION` | `floor` (`0.20ns`) | **`PASS`** | All 9 `>= 10 ns` paths in Run 3 remain `PASS` under pure `pct`. |
| **PR #154** (Step 3 PR 8, pinned) | `host_call_current_time` | `2.92 ns` | +2.28% | +0.07 ns | `PASS` | `pct` (`3.00%`) | **`PASS`** | Passed pure `3%` gate without leaning on the floor; all 9 `>= 10 ns` paths `PASS`/`FASTER` (`pct`). |
| **PR #154** (unpinned default run) | `per_tx_apply` | `52,929.62 ns` | +3.87% | +2,050.94 ns | `REGRESSION` | `pct` (`3.00%`) | **`REGRESSION`** | Confirms zero loosening at or above `10.0 ns`. |

#### Cumulative Drift Budget vs. Pinned PR 0 Baseline (`3b8de6d6172dc5516b4e18a0f3b32470b2439ed6`)

A per-PR `0.20 ns` floor cannot be allowed to hide slow creep across many PRs (e.g., 10 PRs at `+0.20 ns` each = `+2.00 ns`). The harness therefore enforces a cumulative gate against the pinned PR 0 merge baseline (`3b8de6d6172dc5516b4e18a0f3b32470b2439ed6`):

- **Pinned PR 0 Baseline Provenance & Reference Binary SHA-256:**
  - **Pinned cumulative baseline commit:** `3b8de6d6172dc5516b4e18a0f3b32470b2439ed6` (`Merge pull request #134 from eosrio/feat/step3-pr0-spring-gates`).
  - **Reference release binary SHA-256 (`bench_step3_hotpaths` built from `3b8de6d6172dc5516b4e18a0f3b32470b2439ed6`):** `81e62555e5167be91cdf6861cac387af95fe234262a130116d7cc364f181387a` (recorded runs can check `cumulative_base_bin_sha256` against this digest).
  - **Post-PR 0 row (`host_call_db_get_i64_zero_copy`):** Introduced after PR 0 (`3b8de6d6`) so `--cumulative-base` against `3b8de6d6` reports `NO_BASELINE` (`rule = none`). Currently **`REPORT_ONLY`** (non-gating) until the ~6 ns per-process additive stall in Section 2.7 is diagnosed and removed; its gated cumulative baseline commit and reference binary SHA-256 will be recorded once gating is re-enabled.
  - **Relationship to `5ceedf05f3352ced617e1056741343989ef17089`:** `5ceedf05f3352ced617e1056741343989ef17089` (PR #132 merge) was the pre-PR-0 snapshot where the initial standalone numbers in Section 2.2 were taken and does not contain `bench_step3_hotpaths.rs`. Five commits (including PR #133, non-Step-3 production changes) sit between `5ceedf05` and the PR 0 merge (`3b8de6d6172dc5516b4e18a0f3b32470b2439ed6`). The cumulative baseline is `main` at the PR 0 merge (`3b8de6d6172dc5516b4e18a0f3b32470b2439ed6`, PR #133 included) so nobody tries to rebuild from `5ceedf05` + a copied benchmark file and gets a different base.
- **Required Interleaved A/B Gate (`--cumulative-base <PR0_BINARY>`):** **Required** alongside `--interleave-base <BASE_BINARY>` for every Step 3 PR where the per-PR benchmark gate is required. Both binaries are executed interleaved on the same host (single-core-pinned), eliminating cross-session drift; SHA-256 digests (`pr_bin_sha256`, `base_bin_sha256`, `cumulative_base_bin_sha256`) are printed in the header and recorded in `--json-out`. Benchmarks added after PR 0 that `<PR0_BINARY>` does not know are reported as **`NO_BASELINE`** (`rule = none`) rather than `PASS` or an error.
- **Report-Only JSON Diagnostics (`--compare <BASELINE_JSON>` & `--cumulative-compare <PR0_JSON>`):** **QUICK CHECK / REPORT ONLY (non-gating, `gating: false` — never fail the exit code)**. Cross-session drift (`2.56 -> 3.30 ns`, `0.74 ns` spread) exceeds both the `0.20 ns` per-PR floor and the `0.50 ns` cumulative budget, so JSON comparison cannot gate; use single-core-pinned `--interleave-base <BASE_BINARY>` and `--cumulative-base <PR0_BINARY>` for gating.
- **Compile-time cumulative caps:**
  - Strictly below `10.0 ns`: `CUMULATIVE_SUB_NS_MAX_DELTA_NS = 0.50 ns` (`rule = cum_floor` when `delta_ns > cum_pct_gate_ns`). Drift of `+0.60 ns` (3x per-PR floor) or `+2.00 ns` (10x per-PR floor) fails loudly even if every individual PR passed per-PR.
  - At or above `10.0 ns`: `2.0x` percentage cap (`6.0%` strict / `10.0%` standard, `rule = cum_pct`) with **zero sub-ns floor**.

### 2.5 Code-Layout Exception Procedure

When an untouched hot path regresses purely due to binary link layout or 64-byte cache-line alignment shift, the PR cannot be silently marked `PASS`. Merging under a code-layout exception requires **all five** elements below:

1. **Default release gate failure recorded:** The default release gate build fails on the benchmark (`--warmup 5 --trials 30 --interleave-base <BASE_BINARY> --cumulative-base <PR0_BINARY>`, single-core-pinned).
2. **Independent default-release rebuild reverses or removes the slowdown:** An independent rebuild (clean clone / fresh build) using the gate's own **default release build setting** reverses or removes the slowdown. Builds using a different build setting (for example, `CARGO_PROFILE_RELEASE_DEBUG=line-tables-only`) are **supporting evidence only and never sufficient** to grant an exception.
3. **Identical measured path:** The whole measured path is verified **`IDENTICAL`** (identical normalized instructions and direct call targets, differing only in link addresses / `mod 64B` alignment, verified with `tools/compare_bench_disasm.py`). Showing that a crate was not recompiled (zero source diff / unchanged compiled artifact) is one accepted way to establish that part of the measured path is identical, not an alternative to verifying the measured path.
4. **Complete transparency in the PR comment:** **Every run executed (failing runs included)** is posted in the PR comment, including all participating binary SHA-256 digests (`pr_bin_sha256`, `base_bin_sha256`, `cumulative_base_bin_sha256`).
5. **Explicit `exception` verdict:** The PR verdict line MUST explicitly state **`exception`** (never `PASS`).

### 2.6 Gate Platform, Linux `x86_64` Calibration & Pre-Release Cumulative Check

- **Per-PR gate platform transition (effective PR #171 onward):**
  - **PR #171 onward:** Per-PR Step 3 benchmark gates measure **Linux `x86_64`** default-release builds using single-core-pinned interleaved A/B execution (`taskset -c 0 ... --warmup 5 --trials 30 --worker-respawn-every 3 --interleave-base <BASE_BINARY> --cumulative-base <LINUX_PR0_BINARY>`).
  - **Historical Windows records preserved:** All Windows `x86_64` MSVC gate records through **PR #169** (including the Windows PR 0 reference binary SHA-256 `81e62555e5167be91cdf6861cac387af95fe234262a130116d7cc364f181387a`) stand as measured and are not rewritten.
  - **Single-host & host-replacement invariant:** For every gated PR record from PR #171 onward, the `base`, `PR`, and pinned `PR 0` binaries MUST all be built and timed on the same Linux `x86_64` host with the same toolchain; Windows and Linux numbers are never mixed inside one record, and all remaining PRs in the active release queue (PRs #171 through #175) are measured on this single host. Whenever the gate host is replaced, a fresh five-run single-core-pinned A/A calibration and the new environment MUST be recorded in Section 2.6 before the next gated record is used, and no record may mix hosts.
  - **Linux `x86_64` reference environment & PR 0 binary provenance:**
    - **OS / arch:** `os=linux, arch=x86_64` (`Linux 6.6.159+ x86_64`).
    - **Toolchain:** `rustc 1.100.1 (20ddd0171 2026-11-25)` / `cargo 1.100.1 (3acc79c0c 2026-11-05)`.
    - **CPU class & count:** `Intel(R) Xeon(R) CPU @ 2.00GHz` (`nproc = 8`).
    - **Frequency governor / turbo controls:** `/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor` and turbo sysfs (`intel_pstate/no_turbo`, `cpufreq/boost`) are unavailable (virtualized host).
    - **Pinned Linux PR 0 reference release binary (`3b8de6d6172dc5516b4e18a0f3b32470b2439ed6`) SHA-256:** `d4708040586982ee83f3b971f9f4eb9620e44ed93c22303848c9e4ecc86d227b`.
- **Linux `x86_64` 5-Run Pinned A/A Calibration (`56d54767` vs self, `taskset -c 0`, `--warmup 5 --trials 30 --worker-respawn-every 3`):**
  - Calibration binary SHA-256 (`56d54767a455fb794d5627a19443e249be1aa7ad`): `94262d39f48977bc21d6005ce2a668b2803a34e093149d9a8de80148b931ebd7`.
  - Pre-window 10-second host CPU load: `0.83%`; `/proc/stat` CPU steal ticks: `0 -> 0` (`delta = 0`) across all 5 runs (`5/5 PASS`, `11/11` gated rows passed in every run).

| Benchmark | Gate | Half-Gate | Cal Base Median (ns) | Run 1 | Run 2 | Run 3 | Run 4 | Run 5 | Worst `\|delta\|` | 5-Run Median | Under Half-Gate? |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `host_call_current_time` | `0.20 ns` | `0.10 ns` | `5.47` | `-0.76% (-0.04ns)` | `+0.23% (+0.01ns)` | `+0.09% (+0.01ns)` | `-0.37% (-0.02ns)` | `+1.08% (+0.06ns)` | `0.060 ns` | `+0.09%` | `YES` |
| `host_call_db_find_i64` | `3.00%` | `1.50%` | `52.02` | `+0.78%` | `+0.14%` | `-0.45%` | `+0.03%` | `+1.18%` | `1.18%` | `+0.14%` | `YES` |
| `host_call_sha256_64b` | `3.00%` | `1.50%` | `711.17` | `-0.43%` | `-0.06%` | `+0.18%` | `+0.23%` | `+0.25%` | `0.43%` | `+0.18%` | `YES` |
| `host_call_is_feature_activated_known` | `3.00%` | `1.50%` | `14.36` | `-1.09%` | `+0.39%` | `+1.38%` | `-0.52%` | `+1.35%` | `1.38%` | `+0.39%` | `YES` |
| `host_call_is_feature_activated_unknown` | `3.00%` | `1.50%` | `12.54` | `+1.10%` | `+0.32%` | `+0.46%` | `+0.40%` | `-1.19%` | `1.19%` | `+0.40%` | `YES` |
| `extension_intrinsic_dispatch` | `3.00%` | `1.50%` | `35.79` | `-0.17%` | `+0.28%` | `+0.04%` | `-0.34%` | `+1.23%` | `1.23%` | `+0.04%` | `YES` |
| `extension_intrinsic_call` | `5.00%` | `2.50%` | `56,449.77` | `-6.21%` | `+2.03%` | `-2.48%` | `+0.31%` | `+0.56%` | `6.21%` | `+0.31%` | `NO (Run 1)` |
| `per_tx_apply` | `3.00%` | `1.50%` | `89,493.77` | `-0.78%` | `-0.08%` | `-0.41%` | `-0.19%` | `-0.08%` | `0.78%` | `-0.19%` | `YES` |
| `state_point_lookup` | `5.00%` | `2.50%` | `190.22` | `+0.30%` | `+0.50%` | `-0.51%` | `+0.08%` | `-0.49%` | `0.51%` | `+0.08%` | `YES` |
| `ship_delta_build` | `5.00%` | `2.50%` | `32,294.69` | `+0.51%` | `+0.29%` | `-0.02%` | `+0.03%` | `-0.02%` | `0.51%` | `+0.03%` | `YES` |
| `snapshot_export` | `5.00%` | `2.50%` | `13,668,451.78` | `+0.11%` | `-0.00%` | `+0.04%` | `-0.46%` | `+0.59%` | `0.59%` | `+0.04%` | `YES` |
| `host_call_db_get_i64` (`REPORT_ONLY`) | — | — | `52.48` | `-0.78%` | `+0.30%` | `+0.16%` | `-0.75%` | `+0.11%` | `0.78%` | `+0.11%` | `N/A` |
| `host_call_db_get_i64_zero_copy` (`REPORT_ONLY`) | — | — | `23.87` | `+0.06%` | `-0.05%` | `+0.60%` | `+0.09%` | `+0.26%` | `0.60%` | `+0.09%` | `N/A` |

- **VM Telemetry & Host-Wide Shift Invalidation Rule (No Gate Loosening):**
  - Ten of eleven gated rows stayed well inside half their gate across all 5 A/A runs (including `per_tx_apply` worst `0.78%`, `ship_delta_build` worst `0.51%`, `state_point_lookup` worst `0.51%`, and `snapshot_export` worst `0.59%`). Run 1's same-binary difference on `extension_intrinsic_call` (`6.21%`) is larger than the row's `5.00%` gate (paired `-5.41%`, `steal_delta = 0`; Runs 2–5 were `-2.48%..+2.03%`, 5-run median `+0.31%`). A single run of this row on this host can therefore pass or fail by noise alone, in either direction; only the three-run median carries the verdict for it. **All gate percentages and the `0.20 ns` sub-10 ns floor are unchanged** — every gated PR record continues to use the **3-run median** (all 3 runs posted).
  - **Pre-decided host-wide shift rule:** One wobbled run in three cannot move a 3-run median, whereas two can. A run is **shifted** when, on **at least 9 of the 13 rows**, both binaries' absolute medians are more than **`3.0%` above that row's lowest median among the three runs of the same record** (evaluated strictly on both binaries' absolute times before examining `delta(%)`, so the criterion never goes stale as `main` evolves). If **2 or more runs** in a 3-run record are shifted, the record is marked **unusable due to host-wide shift**: post it transparently, state why, and take 3 fresh consecutive runs. One shifted run changes nothing.
  - **Required per-run VM telemetry:** Because CPU governor and turbo sysfs controls are unavailable on the virtualized Linux host, every gated Linux benchmark record MUST report `nproc`, the `/proc/stat` CPU `steal` tick delta before and after each run, and the 10-second pre-window total host CPU load (refusing to start a timing window above `25%`).
  - **Section 2.5 unchanged:** Code-layout exceptions on Linux follow the exact five-element procedure in Section 2.5 (independent default-release rebuild, verified ELF `IDENTICAL` path via `tools/compare_bench_disasm.py`, all runs and digests posted, explicit `exception` verdict).
- **Pre-release Linux cumulative check:** Production node releases target **Linux**, where ELF/LLVM code layout, symbol alignment, and heap allocation behavior differ from Windows MSVC. Running the full single-core-pinned cumulative check against the Linux PR 0 binary (`d4708040586982ee83f3b971f9f4eb9620e44ed93c22303848c9e4ecc86d227b`) on this Linux host also satisfies the required pre-release Linux cumulative check; state this explicitly in the release-candidate record.

### 2.7 Known Variance: `host_call_db_get_i64` & `host_call_db_get_i64_zero_copy` (`REPORT_ONLY`)

**Root-cause diagnosis:**
- `HostDbGetWorkload` (`crates/node/antelope-node/examples/bench_step3_hotpaths.rs`) dispatches `IntrinsicId::DbGetI64` against `HostRuntime<InMemoryHostBackend>`, which calls `HostBackend::db_get_i64_into(itr, &mut mem[buf_r])`.
- Unlike production `ApplyHostBackend::db_get_i64_into` (`crates/core/antelope-chain/src/host_adapter.rs`), which copies directly from `ChainState::with_kv_value_bytes` with zero heap allocation, the test double `InMemoryHostBackend` (`crates/execution/antelope-host/src/backend.rs`) does **not** override `db_get_i64_into`. It inherits the allocating trait default, which calls `InMemoryHostBackend::db_get_i64` (`v.clone()`), executing a 32-byte heap allocation (`___rust_alloc` -> Windows NT `HeapAlloc`/Low-Fragmentation Heap), two 32-byte `memcpy`s, and a heap deallocation (`___rust_dealloc` -> `HeapFree`) on **every single op** (`1,500,000` ops/trial × `35` trials = `52.5M` alloc/free cycles per run).
- `HashMap` / `RandomState` is ruled out: `InMemoryHostBackend`, `SimpleItrCache`, and `HostDbGetWorkload` use deterministic `BTreeMap` / `BTreeSet` / `Vec` structures only.
- **Test-double allocation audit:** Checking the `InMemoryHostBackend` benchmark rows shows `host_call_current_time`, `host_call_db_find_i64`, `host_call_sha256_64b`, and `extension_intrinsic_dispatch` are verified zero-alloc per call, leaving `host_call_db_get_i64` as the sole test-double row performing per-call heap allocation; any future test-double benchmark row should be audited for per-call allocations before gating.
- **Zero-copy isolation result (`host_call_db_get_i64_zero_copy`):** Adding a zero-copy `HostBackend` wrapper (`ZeroCopyDbGetBackend`) strictly inside `bench_step3_hotpaths.rs` (zero changes to `crates/execution/`) dropped the fast-bucket median from `~35 ns` to `~9.6 ns` and reduced in-run IQR, confirming the `~25 ns` allocator overhead — **but did not eliminate the two-bucket shift**: in the same worker process where legacy `host_call_db_get_i64` shifted `+6.85 ns` (`34.80 -> 41.65 ns`), `host_call_db_get_i64_zero_copy` also shifted `+6.16 ns` (`9.58 -> 15.74 ns`). That matching `~6 ns` per-process additive stall points to a per-process memory-layout effect (candidate cause: x86_64 4K-aliasing `mod 4096` between source row payload and destination linear memory buffer from per-process heap placement) rather than per-call allocation alone.

**Current gating status:**
- **Both `host_call_db_get_i64` and `host_call_db_get_i64_zero_copy` are `REPORT_ONLY` (non-gating, `report_only: true`):** Both rows remain in the benchmark catalog and output tables for diagnostics and historical visibility, emitting `gating: false`, `rule: none`, `status: REPORT_ONLY`, and never failing `--interleave-base` or `--cumulative-base`.
- **Standalone `db_get` gate paused; production reads covered by `per_tx_apply`:** The standalone `db_get` host call has no gate until the `~6 ns` per-process additive stall (candidate: source/destination 4K-aliasing `mod 4096` from per-process heap layout) is diagnosed and removed. **`per_tx_apply` covers the production read path meanwhile.**

---

## 3. Exact Reproduction Commands

### 3.1 Run Both Pinned Spring Refactor Gate Suites

```bash
# Chain-layer pinned Spring fixture gates (Telos v8, WAX v6/deferred/Leap v6->v8, Alcor #1..#86, Vaulta & Jungle4)
cargo test --locked -p antelope-chain --test spring_refactor_gate

# Node-layer pinned Spring SHiP gates (Telos v8 SHiP + Alcor #1..#100 backfill & v8 export parity)
cargo test --locked -p antelope-node --test spring_refactor_ship_gate
```

### 3.2 Required Gate: Single-Core-Pinned Interleaved A/B (Per-PR + Cumulative PR 0)

```bash
# 1. Build the unmodified base commit (`main`) and pinned PR 0 (`3b8de6d6172d`) binaries aside
cargo build --release --locked -p antelope-node --example bench_step3_hotpaths
cp target/release/examples/bench_step3_hotpaths ./bench_step3_base
# (Build ./bench_step3_pr0 once from commit 3b8de6d6172dc5516b4e18a0f3b32470b2439ed6;
#  reference release binary SHA-256: 81e62555e5167be91cdf6861cac387af95fe234262a130116d7cc364f181387a)

# 2. Check out the Step 3 PR branch and run the REQUIRED single-core-pinned per-PR + cumulative check
#    (e.g., `taskset -c 0 ...` on Linux; post every run executed on the PR, failing runs included.
#    Defaults to `--worker-respawn-every 3` [10 OS processes/binary across 30 trials; compatible
#    with the unmodified PR 0 binary `81e62555...`]; `worker_respawn_every` MUST remain printed in
#    the run header, and `--worker-respawn-every 0` is for before/after A/A diagnostics ONLY and
#    is INVALID in a gated benchmark record [a gated record requires `--worker-respawn-every > 0`].
#    Every gated per-PR record runs 3 consecutive single-core-pinned runs (verdict on per-row
#    median, all 3 posted); cumulative vs PR 0 also uses 3 runs whenever any row exceeds half
#    its cumulative gate.)
taskset -c 0 cargo run --release --locked -p antelope-node --example bench_step3_hotpaths -- \
  --warmup 5 --trials 30 --worker-respawn-every 3 \
  --interleave-base ./bench_step3_base \
  --cumulative-base ./bench_step3_pr0
```

### 3.3 Quick Check / Report-Only: Standalone JSON Baseline (`--compare` + `--cumulative-compare`)

```bash
# 1. Capture baseline JSON on base commit (`main`)
cargo run --release --locked -p antelope-node --example bench_step3_hotpaths -- \
  --warmup 5 --trials 30 --json-out step3-baseline.json

# 2. Quick check on the same host (BOTH --compare and --cumulative-compare are
#    QUICK CHECK / REPORT ONLY, non-gating; use single-core-pinned --interleave-base
#    and --cumulative-base for gating)
cargo run --release --locked -p antelope-node --example bench_step3_hotpaths -- \
  --warmup 5 --trials 30 --compare step3-baseline.json --cumulative-compare step3-pr0-baseline.json
```

### 3.4 Mechanical Disassembly & 64-Byte Alignment Verification (`tools/compare_bench_disasm.py`)

**Mandatory process rule & binary provenance:** Every benchmark record MUST carry the `tools/compare_bench_disasm.py` summary for the measured functions, **pass or fail**, so an untouched path showing `DIFF` is visible before anyone argues about noise or layout variance. Every summary **MUST list the exact binary SHA-256 digests it was run on**. On Windows, when a separate PDB-enabled build (`CARGO_PROFILE_RELEASE_DEBUG=true`) is used to supply symbols, those PDB binaries are **not** the measured default-release gate binaries (and a debug-info setting can alter timing); therefore that disassembly summary is evidence about how the source compiles rather than about the measured default-release files themselves, and the benchmark record **MUST state that explicitly**. On Linux ELF builds disassembled with GNU `objdump`, `_DYNAMIC+0x...` (GOT slots) and rustc anonymous `.rodata` labels (`anon.<32-hex>.<n>[.llvm.<digits>]+0x...`) are normalized across builds because those slot offsets and anonymous names shift on unrelated edits; the tool reports per-function counts and ends with `identical instructions and named targets; N GOT and M anonymous-data references not compared` so every record that cites the tool carries that caveat explicitly. Verify normalized instruction equality and alignment offset (`mod 64B`) mechanically with `tools/compare_bench_disasm.py`. On Windows PE/COFF builds with adjacent `.pdb` files, the tool reads exact `S_GPROC32`/`S_LPROC32`/`S_GPROC32_ID`/`S_LPROC32_ID` `code size` bounds from `llvm-pdbutil dump -symbols` (falling back to `S_PUB32` next-symbol ranges only when a symbol has no proc record) and combines both symbol tables for external call-target resolution:

```bash
# Self-test the normalizer and diff logic
python3 tools/compare_bench_disasm.py --self-test

# Compare one or more hot-path symbols across base and PR release binaries
python3 tools/compare_bench_disasm.py ./bench_step3_base ./bench_step3_pr \
  "HostCurrentTimeWorkload::run_trial_ns" "HostRuntime::dispatch_id"
```
