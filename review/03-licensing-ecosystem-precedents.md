# Peer Review 03: Licensing, Ecosystem Forks, Precedents & Governance

**Reviewer role:** Licensing, Ecosystem Forks, Governance, and Precedents Specialist  
**Target document:** `Antelope in Rust plan for a second node implementation (draft for peer review).md` (dated Dec 1, 2026)  
**Local primary repo inspected:** `spring` (`AntelopeIO/spring`, checked out on `main` at `e6a99f68b67abc4d89fe716755b2e1394a4991f7`)  
**Live verification date:** 2026-12-01 (live GitHub API/raw files, live chain `/v1/chain/get_info`, `/v1/chain/get_activated_protocol_features`, `/v1/chain/get_finalizer_info`, and primary web sources)

---

## Executive Summary & Top Findings

| # | Severity | Finding | Verdict |
|---|---|---|---|
| 1 | **Showstopper (Q2)** | **Draft mischaracterizes Spring `main` as "2.0 development" and creates a false dichotomy between MIT `main` and BSL `1.2.x`.** On `spring` and live `AntelopeIO/spring`, `main` (`e6a99f68b`, MIT) is **`1.3.0-dev`**, NOT `2.0` (`2.0.0-dev1` lives on separate BSL 1.1 branch `release/2.0`). Crucially, **`v1.2.2` (`04bdb089e`) is a direct Git ancestor of `main` (`e6a99f68b`)**, and `libraries/chain/` differs by only 20 files (+324/-166 LOC) with **zero consensus or protocol-feature changes** between `release/1.2` and `main`. | **Refuted / Critical Correction** |
| 2 | **Showstopper (Ecosystem)** | **Upstream `AntelopeIO/spring` has been frozen for >12 months (last code commit 2025-09-04; LICENSE commit 2025-11-12), while active MIT forks now lead maintenance and already patched live Savanna/BLS vulnerabilities.** `telosnetwork/teloszero-core` (`v1.4.1`, MIT), `eos-amsterdam-rnd/antelope_spring_ce` (`ce-v1.3.1`, MIT), `worldwide-asset-exchange/wax-blockchain` (`ce-v1.3.1wax01`/`wax02`, MIT), and `alcorexchange/alcor-chain` (`v1.2.2-alcor-testnet.5`, MIT) all carry fixes missing from upstream `AntelopeIO/spring` `main` (including an OOB/crash bug in `qc.cpp` pending-policy validation, 32-bit weight-sum overflow in `finalizer_policy.hpp`, and 32-bit BLS buffer wraparound in `crypto.cpp`). | **Major Omission** |
| 3 | **Showstopper (Q3)** | **`EOS VM LICENSE V1.0` Clause 3 is a viral source-disclosure copyleft trigger on "creates or Conveys" for any "Covered Work" incorporating `eos-vm` for non-"EOSIO distribution" use.** Linking `eos-vm` via in-process FFI as an interim Phase 2 runtime (or even linking it inside the workspace Cargo test crate) carries high legal contamination risk on top of heavy throwaway C++ FFI complexity. **Recommendation:** Do not link `eos-vm` in-process at all; invoke unmodified `nodeos`/`eos-vm` strictly **out-of-process** as a black-box oracle. | **Verified & Escalated** |
| 4 | **High (Ecosystem)** | **Live chain telemetry (2026-12-01) shows a sharp Savanna split:** Vaulta/EOS, Telos, Ultra, and Alcor Testnet run Savanna (`lib_gap=2`), whereas **WAX, XPR/Proton, Libre, and FIO still run Legacy DPoS (`savanna=NO`)**. Dropping legacy DPoS (draft Non-goals) excludes WAX, XPR, and Libre until they upgrade—and WAX also has a custom genesis host function (`verify_rsa_sha256_sig`) and 7 active producers, while Ultra has 3 custom protocol features. | **Major Omission** |
| 5 | **High (Q13 / Math)** | **Draft's Savanna fault thresholds (line 351) have off-by-one/boundary inaccuracies and omit the equivocation and dual-policy cliffs.** Live Vaulta & Telos policies use `W=21, T=15`: finality halts at **>= 7/21 (33.33% exactly**, not "more than a third"); invalid-block finalization requires **>= 15/21 (71.43%, strictly > 2/3**, not "two thirds"); **conflicting-fork equivocation** (e.g., broken `safety.dat` persistence) only needs **`2T - W = 9/21` (42.86%)**; and during policy transitions, `>= 7/21` in *either* active or pending policy freezes both finality and governance rotation. | **Refuted / Corrected** |
| 6 | **Medium (Precedents)** | **All 28 external links return HTTP 200 (two redirect), and all five 2026 agent-port reports exist and are real**, but several summaries omit critical caveats: PulseVM uses **hardware `f32`/`f64` with NaN canonicalization** (SoftFloat only for `f128`) and lost its CI replay gate in Nov 2026 due to an unmirrored 404 corpus; NEAR's July 2026 Wasmtime+Winch move hit a **Rayon-on-Rayon deadlock** and required ~100× deploy-cost throttles; `arXiv:2606.20158` actually concludes *in favor* of agent N-version programming (cutting mean failures 387.44 → 130.99); Anthropic's C compiler still leaned on GCC for 16-bit boot and hit Opus's complexity ceiling. | **Verified with Corrections** |

---

## 1. Spring & Submodule Licensing and Branch Divergence (Answers Q2 & Q3)

### 1.1 Exact Spring License History & Branch Topology

Checked directly in `spring` (`origin = https://github.com/AntelopeIO/spring.git`) and confirmed via live GitHub API (`AntelopeIO/spring` `pushed_at: 2025-11-12T16:35:50Z`, matching local `HEAD` commit-for-commit).

#### Verified License Transitions on `AntelopeIO/spring`
- **`main` (`e6a99f68b67abc4d89fe716755b2e1394a4991f7`, 2025-11-12 11:35:50 -0500):** Author `Ted Cahall @ EOS Network Foundation <ted.cahall@eosnetwork.com>`, commit message: `Update LICENSE / Move to MIT License`. Replaces the entire BSL 1.1 file with **The MIT License**, naming copyright holders:
  - `Copyright (c) 2025-2025 Vaulta Foundation (VF) and its contributors. All rights reserved.`
  - `Copyright (c) 2021-2025 EOS Network Foundation (ENF) and its contributors. All rights reserved.`
  - `EOSIO/eos — Copyright (c) 2017-2021 block.one and its contributors. All rights reserved.`
- **`release/1.0`, `release/1.1`, `release/1.2` (`7dbc5a820`), tag `v1.2.2` (`04bdb089e`), `release/2.0` (`8a7415a70`), tag `v2.0.0-dev1.3` (`88e957803`):** **ALL still carry Business Source License 1.1** (introduced in `fd2b0c114`, 2024-04-26 by Bart Wyatt):
  - **Licensor:** `EOS NETWORK FOUNDATION ("ENF")`
  - **Licensed Work:** `SPRING v.1 Canadian Copyright Registration No. 1212238, 2024, All Rights Reserved`
  - **Additional Use Grant:** Free use/modification/distribution *only* where *"Your use of the Licensed Work is Directly in Service of or Materially Dependent on the EOS Blockchain Network"*, explicitly pinned to EOS genesis block ID `00000001405147477ab2f5...f51cda427b638191c66d2c59aa392d5c2c98076cb0`! (Running a BSL-licensed 1.2 binary or derivative on WAX, Telos, Alcor, or a private chain is **outside** the Additional Use Grant.)
  - **Change Date:** `Four years from the date the Licensed Work is published` (i.e., ~2028-09 for v1.0, ~2029-08-19 for v1.2.2).
  - **Change License:** `MIT 2.0` *(note: non-standard SPDX string in ENF's license header; standard SPDX is `MIT`)*.
  - **Version-scoping clause:** *"All copies of the original and modified Licensed Work, and derivative works of the Licensed Work, are subject to this License. This License applies separately for each version of the Licensed Work..."*

#### Refuted Draft Claim: `main` vs `release/1.2` vs `release/2.0`
The draft states in **Q2 (line 360)**:
> *"Which line should the client match first: Spring `main` (MIT, 2.0 development), or the 1.2.x line that chains run?"*

**This premise is factually wrong on two critical counts (verified directly via `git` on `spring`):**

1. **`main` is NOT 2.0 development.** Inspecting `CMakeLists.txt` across branches:
   - `origin/release/1.2` (`7dbc5a820`): `VERSION_MAJOR 1, VERSION_MINOR 2, VERSION_PATCH 2` (`1.2.2`)
   - `origin/main` (`e6a99f68b`): `VERSION_MAJOR 1, VERSION_MINOR 3, VERSION_PATCH 0, VERSION_SUFFIX dev` (**`1.3.0-dev`**)
   - `origin/release/2.0` (`8a7415a70`): `VERSION_MAJOR 2, VERSION_MINOR 0, VERSION_PATCH 0, VERSION_SUFFIX dev1` (**`2.0.0-dev1`** — this separate BSL 1.1 branch holds `SYNC_CALL` protocol feature #1222/#1238, `scrub_legacy_keys_20` #1602, `boost189` #1828, `eos-vm` `377c046e`, etc.).
2. **`v1.2.2` is a strict Git ancestor of MIT `main`, with ZERO consensus divergence in `libraries/chain/`.**
   - `git merge-base --is-ancestor v1.2.2 origin/main` exits **`0` (TRUE)**. `v1.2.2` (`04bdb089e`) was merged into `main` via PR #1836 (`f79d29798`, 2025-08-20) and PR #1843 (`83d6d3d68`, 2025-08-25).
   - `git log origin/main..origin/release/1.2` returns **only 2 commits** (`f45592581` and merge `7dbc5a820`, PR #1870 on 2025-09-05): changing the `.deb`/`.rpm` package vendor string to `"Vaulta Foundation"`.
   - `git diff --stat origin/release/1.2..origin/main -- libraries/chain/` shows **only 20 files changed (+324 / -166 LOC)**:
     - **0 changes** to `protocol_feature_activation.hpp`, `protocol_feature_manager.cpp`, `finality_core.*`, `qc.*`, `finalizer.*`, `apply_context.*`, `transaction_context.*`, `resource_limits.*`, `eosio_contract.*`, or `webassembly/softfloat.cpp`.
     - Changes in `libraries/chain/` are purely non-consensus refactors/helpers: `abi_serializer.cpp` (C++20 `starts_with`/`ends_with`, `is_szarray` returning `std::optional`), `controller.cpp` (`apply_blocks_result_t` struct refactor), `fork_database.cpp` (helper methods `is_descendant_of*` / `remove(block_num)`), `action.hpp` (`fc::sha256::packhash` equivalent helper), and removing inert `EOSVMOC_ENABLE_DEVELOPER_OPTIONS`.
   - The bulk of the 896 commits in `origin/release/1.2..origin/main` are: inlining the `libraries/chainbase` submodule into `libraries/chaindb` (MIT), CI/sanitizer/doc updates, `libfc` `packhash`/C++20 cleanups, and `eos-vm` submodule bump from `e8b4e8b7` to `e5b1fc79`.

**Legal consequence:** Because `v1.2.2` was merged into `main` *prior* to `e6a99f68b`, and the copyright holder (Vaulta Foundation / ENF) explicitly relicensed the entire `main` tree to MIT in `e6a99f68b`, **using `AntelopeIO/spring` `main` (`e6a99f68b`) as the reference codebase gives you 100% `v1.2.2` consensus compatibility under MIT without touching BSL 1.1 at all.**

By contrast, cherry-picking `e6a99f68b`'s `LICENSE` back onto a BSL `release/1.2` commit (as `alcor-chain` and `teloszero-core`'s 1.2/1.4 release branches did) is legally messier unless backed by written licensor confirmation, because BSL 1.1 states *"This License applies separately for each version of the Licensed Work"*. Meanwhile, `worldwide-asset-exchange/wax-blockchain` (`ce-v1.3.1wax01`) and `eos-amsterdam-rnd/antelope_spring_ce` (`ce-v1.3.1`) branched directly off `e6a99f68b` (`main`, MIT), avoiding that ambiguity entirely.

### 1.2 Complete Spring & Submodule License Audit

| Component | Repo / Path | License (Verified) | Notes / Porting & Linking Verdict |
|---|---|---|---|
| **Spring core (`main`)** | `AntelopeIO/spring` @ `e6a99f68b` | **MIT** (VF + ENF + Block.one) | **Safe** as reference/porting source. Retain all 3 copyright notices. |
| **Spring `release/1.2` / `v1.2.2` / `release/2.0`** | `AntelopeIO/spring` | **BSL 1.1** (ENF; EOS-only Additional Use Grant; Change Date: 4 yrs → "MIT 2.0") | **Avoid** as direct porting source (risk of derivative-work claim for non-EOS chains). |
| **`libraries/libfc`** | In-tree in `AntelopeIO/spring` | Inherits root: **MIT on `main`**, BSL 1.1 on `release/1.2` | **Safe** from `main` (`e6a99f68b`). |
| **`libraries/chaindb` / `chainbase`** | In-tree on `main` (`libraries/chaindb/LICENSE.md`); submodule `AntelopeIO/chainbase` on `1.2` | **MIT** (ENF 2021-2022 + Steemit 2016) | **Safe** as reference. |
| **`libraries/appbase`** | `AntelopeIO/appbase` (`74ac065`) | **MIT** (ENF + Daniel Larimer 2017) | **Safe**. |
| **`libraries/eos-vm`** | `AntelopeIO/eos-vm` (`e5b1fc79` on `main`, `377c046e` on `2.0`) | **EOS VM LICENSE V1.0** (Block.one 2017-2019 + ENF 2021-2022) | **HIGH RISK (copyleft viral clause).** Do NOT port source; do NOT link in-process into Rust node. |
| **`libraries/softfloat`** | `AntelopeIO/berkeley-softfloat-3` (`19cbea6`) | **Berkeley SoftFloat License (3-clause BSD)** (UC Regents 2011-2018, John R. Hauser) | **Safe** to port to pure Rust or link as test oracle (retain 3-clause BSD notice). |
| **`libraries/wasm-jit`** (WAVM) | In-tree in `AntelopeIO/spring` | **3-clause BSD** (Andrew Scheidecker 2016) + Spring edits (**MIT on `main`**) | **Safe** from `main` (retain BSD notice). |
| **`libraries/libfc/libraries/bls12-381`** | `AntelopeIO/bls12-381` (`472a13f`) | **MIT** (Matthias Schönebeck 2023) | **Safe** (reference for 96-byte LE non-Montgomery encoding). |
| **`libraries/libfc/libraries/bn256`** | `AntelopeIO/bn256` (`161ca72`) | **MIT** (ENF 2021-2022) | **Safe**. |
| **3rd-party submodules** | `secp256k1` (MIT), `boringssl` (ISC/OpenSSL/Apache-2.0), `rapidjson` (MIT), `CLI11` (3-clause BSD), `boost` (BSL-1.0 = Boost Software License, permissive) | **All permissive** | **Safe** (do not confuse Boost's permissive `BSL-1.0` with MariaDB's `BSL 1.1`). |
| **Existing EOS Rio Rust crates** | `eosrio/rs-abieos`, `eosrio/hyperion-tools` | **MIT** *(note: `rs-abieos/Cargo.toml` declares `license = "MIT"`, but no root `LICENSE` file exists on disk in `rs-abieos`—add one for clean provenance)* | **Safe** (after adding root `LICENSE` to `rs-abieos`). |

### 1.3 Deep Dive on `EOS VM LICENSE V1.0` (Answers Q3)

Verified verbatim from `spring/libraries\eos-vm` (`git -C libraries/eos-vm show HEAD:LICENSE`) and `https://github.com/AntelopeIO/eos-vm/blob/main/LICENSE`. Clause 3 reads:

> *"3. Any person who **creates or Conveys** a **Covered Work** adapted for **Other Blockchain Purposes** shall make the corresponding source code of the created or Conveyed Covered Work publicly available free of charge under the terms of this **EOS VM License** without additional exclusion, alteration, limitation or restriction. [...] For these purposes: **'Covered Work'** means the Software or any derivative work, adaptation or other work based on **or incorporating all or part of** the Software or a Covered Work; **'Convey'** means publish, distribute, licence, sublicense, sell, furnish or any other form of making available; and **'Other Blockchain Purposes'** means use in connection with a blockchain, distributed ledger, decentralized application (DApp), token, smart contract, virtual machine or similar, or a tool, plugin, library, server, or other software designed for use with or development of any of the foregoing, **where the underlying blockchain software is not an EOSIO distribution**."*

#### Legal & Practical Analysis (Not legal advice; flags issues for IP counsel)

1. **"EOSIO distribution" is undefined and dangerously ambiguous.** Does a clean-room Rust implementation of Antelope qualify as an "EOSIO distribution"? Almost certainly arguable both ways—and even if Vaulta/EOS were argued to be an EOSIO lineage, running the Rust node on a brand-new chain with a modern WASM profile (draft lines 204, 384–385) or non-EOSIO forks squarely risks triggering *"Other Blockchain Purposes"*.
2. **Clause 3 is viral copyleft, not merely a use restriction, and triggers on *"creates or Conveys"*.**
   - Because *"Covered Work"* explicitly includes *"other work based on or **incorporating all or part of** the Software"*, statically or dynamically linking `libeos-vm` into the Rust node via FFI ("interim runtime" in Phase 2) risks tainting the **entire Rust node** with an obligation to license it under `EOS VM License v1.0` *"without additional exclusion, alteration, limitation or restriction"*—which is **incompatible with MIT/Apache-2.0**!
   - Even **in-process FFI test crates** (`cargo test` linking `eos-vm` inside the workspace) are risky if distributed in the same repo, because *"Convey"* covers publishing source that incorporates `eos-vm`, and *"Other Blockchain Purposes"* explicitly includes *"a tool, plugin, library, server, or other software designed for use with or development of any of the foregoing"*.
3. **Clean-room & Out-of-Process Oracle Strategy (Zero-Taint Boundary):**
   - **Never port or copy code from `libraries/eos-vm/`.** Notice a key distinction the draft misses: `libraries/chain/webassembly/runtimes/eos-vm.cpp` (parser options, limits, host-function registration) lives **inside `AntelopeIO/spring` (MIT on `main`)**, NOT inside the `AntelopeIO/eos-vm` submodule! Only the engine internals (`libraries/eos-vm/`) are under EOS VM License v1.0.
   - **Run unmodified `nodeos` / standalone `eos-vm` oracle strictly out-of-process** (over IPC, CLI, or frozen binary fixtures generated by an unmodified upstream Spring build). Invoking an unmodified upstream executable as a black-box oracle does not create a derivative or incorporating Covered Work.
4. **Technical argument reinforces the legal verdict:** Even setting licensing aside, bridging Rust to C++ `eos-vm` across **255** total registered host functions (**197** `env.*` + **58** `eosio_injection.*` SoftFloat ops; not the draft's `262`), `wasm_allocator` guard pages/SIGSEGV handlers, C++ exceptions, and timer interrupts requires a massive, fragile, throwaway FFI shim (unlike Zebra's pure stateless `zcash_script` verification function, which takes a serialized tx and returns pass/fail!).

### 1.4 Concrete Recommendations for Q2 & Q3

- **Answer to Q2 (Which Spring line to match first?):**
  1. **Anchor the reference tree to `AntelopeIO/spring` `main` at `e6a99f68b` (`1.3.0-dev`, MIT)**—NOT `release/1.2` (BSL 1.1) and NOT `release/2.0` (`2.0.0-dev1`, BSL 1.1, experimental `SYNC_CALL`). Because `v1.2.2` is a direct ancestor of `e6a99f68b` with zero consensus diff in `libraries/chain/`, this achieves **100% `1.2.x` mainnet consensus equivalence on an unambiguously MIT commit**.
  2. **Track active MIT downstream forks (`teloszero-core` `v1.4.1`, `antelope_spring_ce` `ce-v1.3.1`, `alcor-chain` `testnet.5`) as a curated security/hardening overlay**, specifically incorporating their non-consensus safety fixes (e.g., `qc.cpp` pending-policy format check before dual-finalizer comparison, `finalizer_policy.hpp` `uint64_t{0}` sum fix, `crypto.cpp` 64-bit BLS length bounds, P2P frame/buffer bounds) while verifying against live `v1.2.2` chain corpora that consensus behavior is unchanged on valid blocks.
  3. **Still seek a brief written/public confirmation from Vaulta Foundation** confirming `e6a99f68b`'s MIT grant covers all Spring `1.x` code in `main`, and preserve all three copyright headers (VF, ENF, Block.one) plus BSD notices for SoftFloat/WAVM.
  4. **Treat Spring 2.0 (`SYNC_CALL`) as a future protocol-feature module** only after it stabilizes and is released under MIT.

- **Answer to Q3 (Is an `eos-vm` FFI hybrid acceptable legally and technically?):**
  - **No—reject `eos-vm` FFI as an interim Phase 2 runtime.** Legally, linking `eos-vm` into a non-"EOSIO distribution" Rust node triggers `EOS VM License v1.0` Clause 3's viral copyleft contamination risk. Technically, wrapping **255** registered host functions (`197` `env.*` + `58` SoftFloat) + C++ exceptions + guard pages across FFI is throwaway complexity that is harder than implementing the Rust front end + `wasmi` (or minimal MVP interpreter) directly.
  - **For the test oracle:** Keep `eos-vm` / Spring **strictly out-of-process** (separate unmodified binary or standalone C++ harness repo, never linked into the Rust node workspace). Build the Phase 2 validating node directly on the pure-Rust front end + rewriter + reference interpreter (as the draft's own fallback on line 256 anticipates).

---

## 2. Antelope Ecosystem Forks & Operator Reality (Late 2026)

### 2.1 Live Mainnet & Active Fork Telemetry Matrix (Verified 2026-12-01)

Data gathered directly via live `/v1/chain/get_info`, `/v1/chain/get_activated_protocol_features`, `/v1/chain/get_finalizer_info`, `/v1/chain/get_producer_schedule`, and live GitHub repository inspection on 2026-12-01.

| Network | Live Node Version(s) Observed (2026-12-01) | Repo / License | Savanna Active? (`lib_gap`) | Active Finalizers / Producers | Concrete Protocol & Operational Divergences |
|---|---|---|---|---|---|
| **Vaulta (formerly EOS)** | Spring `v1.0.5` (`greymass`), `v1.2.2` (`eosnation`, `eosrio`), `v1.2.2-lateblockfix` (`eosusa`) | `AntelopeIO/spring` (frozen since 2025-11-12; `main` MIT, `1.2.2` BSL 1.1) | **YES** (`lib_gap=2`) | 21 finalizers, `W=21, T=15` (gen 338) | Reference baseline: 500 ms blocks, epoch 2000-01-01, 12 blocks/round, `EOS`/`PUB_{K1,R1,WA}`, standard **197** `env.*` (**255** total incl. 58 SoftFloat) host functions. Operators running patched `v1.2.2` builds (`-dirty` / `lateblockfix`) because upstream is stalled. |
| **Telos** | TelosZero Core `v1.2.2` & **`v1.4.1`** (`d101d65f`, live on `mainnet.telos.net`) | `telosnetwork/teloszero-core` (**MIT**, active 2026-12-01) | **YES** (`lib_gap=2`) | 21 finalizers, `W=21, T=15` (gen 319) | Branched off Spring 1.2.2 + MIT notice + 36 hardening commits (`qc.cpp` pending-policy format order fix, `finalizer_policy.hpp` `uint64_t{0}` fix, `crypto.cpp` 64-bit BLS bounds, P2P/SHiP bounds, subjective billing for failed trxs). Also runs Telos EVM smart contract (`eosio.evm`). |
| **WAX** | Spring CE **`v1.3.1wax02`** (`greymass`, from `ce-v1.3.1wax01` `8cb90beb`) & Leap **`v5.0.3wax01`** (`eosrio`) | `worldwide-asset-exchange/wax-blockchain` (**MIT**, merges `eos-amsterdam-rnd/antelope_spring_ce`) | **NO** (`lib_gap=87–96`, 19 features; Legacy DPoS) | **7 active producers** (DPoS) | **Critical divergences:** (1) Still on **Legacy DPoS** (no Savanna); (2) **Custom genesis host function `verify_rsa_sha256_sig`** (`genesis_intrinsics.cpp`, `webassembly/crypto.cpp`, `eos-vm.cpp`, `eos-vm-oc/intrinsic_mapping.hpp`) for WAX RNG; (3) Only 7 active producers (hence ~90-block LIB lag instead of ~330); (4) `WAX` core symbol & `wasm_eosio_injection.hpp` UB fix. |
| **Ultra** | Custom fork **`v6.2.2-3.0.4`** (`api.mainnet.ultra.io`) | Closed/custom `ultra.io` fork (team downsized to ~7 in Jan 2026) | **YES** (`lib_gap=2`) | **5 finalizers**, `W=5, T=4` (gen 3) | **3 non-standard protocol features** active among 26 total: `ASSERT_CODE_NAME_WHAT_MESSAGE`, `BILL_FAILED_TRANSACTIONS`, `DISABLE_DEFERRED`; custom POWER staking/fee-less resource model; enterprise KYC & Uniqs NFT system contracts. |
| **Alcor Testnet** | **`v1.2.2-alcor-testnet.5`** (`f8e68f69`, active 2026-12-01) | `alcorexchange/alcor-chain` (**MIT** on 1.2.2 fork) | **YES** (`lib_gap=2`) | **11 finalizers**, `W=11, T=8` (gen 10) | **Heavy chain-spec & protocol changes:** **200 ms** blocks, **30 blocks/round**, epoch **`2025-01-01`** (`1735689600000`), **5 key types** (`K1`, `R1`, `WA`, **`EM`** MetaMask secp256k1, **`ED`** Solana Ed25519), **priority actions** (`eosio::prioacts`, `max_priority_actions=64`, producer batch reserve), `qc.cpp` pending-policy fix (`1ea7fb46`), kernel P2P autotuning. |
| **Wire Network** | `wire-sysio` **`v1.0.0`** (2026-07-30, active 2026-12-01) | `wire-network/wire-sysio` (**FSL-1.1-Apache-2.0**, source-available non-competing) | Savanna-capable fork | Custom (UTL) | Full ecosystem rename (`nodeos→nodeop`, `cleos→clio`, `keosd→kiod`, `eosio→sysio`), legacy key prefix **`EOS→SYS`**, epoch **`2025-01-01`**, 500 ms blocks, 12 blocks/round, custom protocol feature IDs starting at `500001`. |
| **XPR / Proton** | Leap **`v5.0.0`** (`eosusa`), **`v5.0.3`** (`cryptolions`), **`v3.1.2`** (`greymass`) | Upstream `AntelopeIO/leap` + Metallicus **`PulseVM`** cutover effort | **NO** (`lib_gap=327–329`, 19 features; Legacy DPoS) | 21 producers (DPoS) | Still Legacy DPoS on Leap 5.0.x. Metallicus is developing **PulseVM** (MetalGo subnet) and running an XPR Mainnet follower (`pulsevm/docs/xpr-mainnet-follow.md`) toward subnet migration (`pulse-cutover`). |
| **Libre** | Leap **`v5.0.0`** (`lb.libre.org`) | Upstream `AntelopeIO/leap` | **NO** (`lib_gap=335`, 14 features; Legacy DPoS) | 21 producers (DPoS) | Legacy DPoS, fewer activated protocol features (14). |
| **FIO** | Custom **`v3.3.0`** (`fio.greymass.com`) | FIO custom EOSIO fork | **NO** (`lib_gap=330`; Legacy DPoS) | 21 producers (DPoS) | Heavily customized FIO protocol (fee model, handles, custom tables). |
| **UX Network** | Unverified / public RPCs (`api.uxnetwork.io`, `ux.greymass.com`, `ux.eosusa.io`) NXDOMAIN | Historic Antelope Coalition member | **Unverified** (inactive) | Unverified | Corporate entity reported inactive/wound down in 2025 registries. *(Note: Do not confuse Antelope's UX Network/UTX with Cosmos's Umee/UX Chain, which shut down May 2026.)* |

### 2.2 Strategic Implications the Draft Misses

1. **The "Legacy DPoS" non-goal narrows near-term mainnet applicability.** Dropping legacy consensus (draft line 28) is still the right engineering cut, **but the plan must explicitly state** that a Savanna-only client can initially follow **Vaulta, Telos, and Alcor** (plus Ultra/Wire only with fork plugins), and **cannot follow WAX, XPR, or Libre until those networks activate Savanna**.
2. **"Chain spec as data" alone cannot absorb WAX, Alcor, or Ultra.**
   - Parameterizing `block_interval_ms`, `block_timestamp_epoch`, `producer_repetitions`, and `legacy_key_prefix` covers Alcor's timing and Wire's prefixes.
   - However, **WAX's `verify_rsa_sha256_sig`**, **Alcor's `PUB_EM_` / `PUB_ED_` cryptographic key types + priority-action producer scheduling**, and **Ultra's 3 custom protocol features** require **pluggable host-function extensions, extensible key-type registries, and chain-specific feature tables**—not just a flat JSON/TOML constants file.
3. **Active C++ upstream has shifted away from `AntelopeIO/spring`.** `AntelopeIO/spring` has had zero code commits for 15 months (since 2025-09-04). Real operational maintenance in late 2026 happens in **`telosnetwork/teloszero-core`**, **`eos-amsterdam-rnd/antelope_spring_ce` / `wax-blockchain`**, and **`alcorexchange/alcor-chain`**—all MIT-licensed. The draft's "Upstream watch" lane (line 275) must monitor these forks, not just `AntelopeIO/spring`.

---

## 3. Verification of Every Precedent, Case Study, and Citation

### 3.1 Link Health & Citation Audit Summary

All **28 URLs** cited in the draft's Sources/body (for Antelope, Chains, Second Clients, Testing, and Agent-Driven Ports) were tested on 2026-12-01 via `curl -sSL`:
- **28 / 28 resolve with HTTP 200** (note: `theblock.co` returns HTTP 403 to scripted bots via Cloudflare/WAF, verified via web search instead).
- **2 URLs permanently redirect (308):**
  - `https://paradigm.xyz/2024/06/reth-prod` → `https://www.paradigm.xyz/writing/reth-prod`
  - `https://www.anthropic.com/engineering/building-c-compiler` → `https://www.anthropic.com/research/building-c-compiler`

### 3.2 Deep Audit: PulseVM (`MetalBlockchain/pulsevm`)

Verified directly from `MetalBlockchain/pulsevm` (`v1.1.4`, pushed 2026-12-01, `LICENSE`, `README.md`, `Cargo.toml`, `ARENA_CUTOVER.md`, `docs/wasm-determinism.md`, `docs/xpr-mainnet-follow.md`).

| Aspect | Draft Claim | Primary Evidence (`MetalBlockchain/pulsevm`) | Verdict |
|---|---|---|---|
| **License** | "its licence is non-commercial, so it cannot be a dependency" (line 306) | **`PULSEVM BUSINESS LICENSE Version 1.0`** (Metallicus, Inc., 2025–2026). Clause 2–3 grants Non-Commercial Use only; Commercial Use (including hosted/managed services or internal business ops that produce revenue or reduce costs) is prohibited without written permission. | **VERIFIED** |
| **Chainbase replacement** | "Started with C++ chainbase behind a bridge, then a Rust store proven against frozen C++ outputs" (line 304) | **VERIFIED (`ARENA_CUTOVER.md`, commit `cf846ae8` on 2026-08-16):** Started with vendored C++ `chainbase` + Boost behind a `cxx` bridge; built `pulsevm_arena` + `pulsevm_chaindb` (ordered/hashed secondary indexes, nested undo sessions, WAL); cross-checked reads/writes/iterators/permission-IDs; verified byte-for-byte against a frozen **1,697-block testnet replay** (per-table arena roots) + **1,696 post-genesis SHiP deltas** + known-answer fixtures; then deleted C++ chainbase/Boost/`cxx`. | **VERIFIED** |
| **Public chain replay** | "replays a public chain's blocks from a block log. It has no native P2P and deliberately different consensus and billing" (line 306) | **VERIFIED (`docs/xpr-mainnet-follow.md`, `README.md`):** Runs as a MetalGo (Avalanche-family) gRPC subnet VM with deterministic operation-unit CPU billing (not wall-clock timers). Follows **XPR Mainnet** (resuming past block 402,150,000) via an operational API/Leap block-log feeder—not native Antelope P2P. | **VERIFIED** |
| **What PulseVM did *NOT* prove (CRITICAL OMISSION)** | *(Omitted by draft)* | 1. **WASM engine & LLVM:** PulseVM uses **Wasmer + LLVM 22** (`LLVM_SYS_221_PREFIX`, `libpolly-22-dev`)—it did *not* escape pinned LLVM! <br>2. **Floats (`docs/wasm-determinism.md`):** PulseVM uses **native hardware `f32`/`f64` with NaN canonicalization** (NOT SoftFloat!) and only uses pure-Rust `pulsevm_softfloat` for **128-bit `float128`**. Thus it did **not** solve or benchmark Antelope's **58**-op `f32`/`f64` SoftFloat rewrite or NaN-payload preservation. <br>3. **No Savanna / wall-clock timers:** No BLS quorum/finality state machine, no asynchronous wall-clock deadline interruption. <br>4. **CI corpus durability cautionary tale (`ARENA_CUTOVER.md`):** On **2026-11-02**, PulseVM had to delete `.github/workflows/replay.yml` because its SHA-256-pinned frozen corpus lived on a personal fork release asset that went **HTTP 404** and could not be regenerated after C++ chainbase was deleted! **Direct lesson for Antelope-Rust:** Host frozen replay corpora on durable, org-owned redundant storage (e.g., S3/R2 + IPFS/mirrors), never a personal GitHub fork! | **CRITICAL ADDITION** |

### 3.3 Second-Client Case Studies, Chains & Consensus Incidents

| Citation | Draft Claim | Primary Evidence & Corrections | Verdict |
|---|---|---|---|
| **Reth** (`paradigm.xyz/2024/06/reth-prod`, `reth-alpha`) | "~21 months to 1.0 (Sept 2022 to June 2024), core team of 8; reused Erigon's sync design and existing Rust libraries; nightly conformance suites; two audits" | **Verified with nuance:** Reth 1.0 shipped June 2024 ("almost 2 years of development"); `reth-alpha` (June 20, 2023) confirms *"core team of 8, along with over 90 other contributors"* (grew to >300 contributors by 1.0). Two audits confirmed in `reth-prod`: **Sigma Prime** audit of Reth + co-funded **Revm** community audit with **Guido Vranken** (clarify one was Revm specifically, not two full-node Reth audits). Also note Reth reused **Revm** (already mature) so it didn't write an EVM from scratch. | **VERIFIED (minor clarification)** |
| **Firedancer** (`theblock.co/post/382411`, `jumpcrypto.com/resources/hardening-firedancer`) | "~3 years to full mainnet (2022 to Dec 2025); shipped a hybrid first: its own networking with the original execution" | **Verified:** Started 2022; hybrid **Frankendancer** (Firedancer networking/ingest + Agave execution/consensus) launched on mainnet **Sept 2024**; full **Firedancer** launched on Solana mainnet **Dec 12, 2025** after ~100 days / >50,000 blocks quiet soak and a **$1,000,000 audit competition** (May 2025), reaching ~15% stake share post-launch (`hardening-firedancer`). **Important contrast:** Frankendancer replaced *networking first* and kept Agave execution; the draft's Phase 2 `eos-vm` FFI idea is much deeper inside execution/host state. | **VERIFIED** |
| **Zebra** (`zfnd.org/zebra-stable-release/`, `0005-state-updates.html`) | "4 years from the 2019 alpha to 1.0, 3 more to sole client (July 2026); checkpointed past legacy rules; kept the C++ script engine behind FFI with a compare mode" | **Verified (with update):** Zebra 1.0.0 released **June 14, 2023** (~4 years from 2019 start); `zcashd` EOL deprecation height hit **July 2026** (+3 yrs). Checkpoint + non-finalized/finalized split verified in RFC 0005. Zebra historically wrapped C++ `zcash_script` via FFI (`zebra-script`), and by late 2026 (`zebra-script` v16.0.0) migrated to the pure-Rust `zcash_script` interpreter. **Contrast:** Zcash script verification is pure/stateless (far easier to wrap via FFI than stateful Antelope WASM + **255** registered host functions [`197` `env.*` + `58` SoftFloat]!). | **VERIFIED (with nuance)** |
| **Zcash April 2026 Disclosure** (`zodl.com/zcashd-zebra-april-2026-disclosure/`) | "In April 2026 Zebra enforced a check that zcashd did not; a crafted transaction could have forked Zcash" | **VERIFIED verbatim!** Reported April 4, 2026 by Alex "Scalar" Sol (public disclosure April 17, 2026, ZODL + Shielded Labs). Zcash spec §5.4.9.4 requires Orchard `epk` to be a non-identity point on the Pallas curve: *"Zebra enforces this requirement at deserialization time. zcashd did not enforce it at all. This discrepancy created a potential consensus split"*. **Nuance:** Notice ZODL's rule of thumb—*"bring the laxer one in line with the stricter one, so that the effect on consensus is at most a soft fork"*—when a spec exists; Antelope lacks a written spec, so matching `nodeos` first is necessary *except* when a divergence exposes a crash/DoS vulnerability (like TelosZero's `qc.cpp` fix). | **VERIFIED** |
| **Bitcoin BIP 50** (`bip-0050.mediawiki`) | "Bitcoin forked in 2013 on a database lock limit: the storage engine had become a consensus rule" | **VERIFIED:** March 11, 2013 (~6-hour fork, ~60% hashpower on 0.8). Bitcoin 0.8 switched from Berkeley DB (~10,000 lock limit) to LevelDB (no lock limit); a block with many tx inputs exceeded pre-0.8 BDB locks and split the network. | **VERIFIED** |
| **Geth 2020 Split** (`karalabe` gist) | "Geth split from itself in 2020 after a silent fix" | **VERIFIED:** Nov 11, 2020 (block 11,234,873). Silent EIP-211 bugfix in Geth v1.9.17 split unpatched v1.9.9–v1.9.13 nodes (including Infura) when deliberately triggered. | **VERIFIED** |
| **NEAR Wasmtime/Winch (July 1, 2026)** (`blog.nearone.org/research/2026/07/01/...`) | "Wasmtime with Winch; Cranelift took about 7 seconds on crafted modules; shadow execution against mainnet" | **VERIFIED with key corrections & omissions:** Exact crafted Cranelift compile time was **7.6 s** (vs **36 ms** Winch, **9 ms** NearVM; worst real contract 600 ms Cranelift vs 300 ms Winch). Execution improved median **~2 ms → ~500 µs**, p99 **~100 ms → ~20 ms**, gas diffs <0.002%. **Critical omissions:** (1) NEAR still had to ship aggressive protocol-level deploy throttles (~100× deploy compute cost, ≤192 KB fn body, ≤16 MB instrumented code, ≤10 deploys/receipt); (2) NEAR hit a **Rayon-on-Rayon thread-pool deadlock** because Wasmtime uses Rayon internally (vital warning if Antelope-Rust uses Rayon!); (3) NEAR itself notes off-critical-path async compilation & sandboxed compilation remain future roadmap items. | **VERIFIED (7.6 s; key omissions)** |
| **Polkadot PVF**, **Soroban**, **Internet Computer** | Table lines 131–133 | **VERIFIED** against live GitHub source files cited (`runtime.rs` uses `OptLevel::SpeedAndSize`, `cranelift_nan_canonicalization`, `DeterministicStackLimit`; Soroban `wasmi_helper.rs` uses `wasmi` + `FuelConsumptionMode` + `ResourceLimiter`; IC `validation.rs` injects `canister counter_instructions` and uses Wasmtime+Cranelift). **Note:** Polkadot is actively migrating parachain/smart-contract execution toward RISC-V **PolkaVM** in part because of Wasmtime/Cranelift complexity. | **VERIFIED** |
| **Vaulta `chicken-dance`** (`VaultaFoundation/chicken-dance`) | "replays a chain in parallel ranges" (line 316) | **VERIFIED (MIT):** Distributed replay orchestrator (Python HTTP orchestrator + AWS EC2 replay workers) that verifies integrity hashes across block slices. **Practical caveat:** Tightly coupled to AWS EC2 launch templates, GitHub OAuth, and `nodeos` integrity hashes—useful as a design reference, not a drop-in local/CI harness for Rust. | **VERIFIED** |

### 3.4 Verification of 2026 Agent-Driven Port Reports

All **five** cited 2026 reports were fetched and verified directly at their primary URLs. Every report exists and is genuine, **but the draft omits important boundary conditions that affect how strongly its conclusions hold for an Antelope consensus node:**

| Report | Primary Source Verification | Draft Accuracy & Crucial Caveats |
|---|---|---|
| **Bun: Zig to Rust** (`bun.com/blog/bun-in-rust`) | **VERIFIED:** **535,496 LOC** of Zig (excl. comments); **11 days** (~50 Claude Code dynamic workflows, **64 concurrent Claudes** across 4 worktrees × 16 loops, 6,502 commits, using Claude Fable 5 / the author-class model); **19 known regressions** (all fixed). Verbatim stubbing failure confirmed: *"Claude interpreted 'let's get all the crates to compile' as 'stub out the functions with compilation errors'"*. | **Accurate, with 2 critical caveats:** (1) Bun's 19 regressions mostly came from **syntactically identical, semantically different constructs** (e.g., Zig `assert()` runs side effects in release builds; Rust `debug_assert!()` erases them)—a huge risk class for C++-to-Rust porting (integer promotion, signed overflow, RAII destructor timing, iterator invalidation). (2) Bun already possessed a **language-independent TypeScript test suite with ~1,000,000 assertions** and ~$165k API spend with continuous human steering by Bun's author (Jarred Sumner). Spring's unit tests (**1,251** `BOOST_*TEST_CASE*` on `spring` `e6a99f68b`; **1,240** on `v1.2.2`; draft cites `1,266` from a downstream fork) are written *in C++* against internal C++ APIs, not a language-neutral test suite! |
| **Anthropic C Compiler in Rust** (`anthropic.com/research/building-c-compiler`) | **VERIFIED:** Nicholas Carlini; **16 agents** (Claude Opus 4.6), ~2,000 sessions, ~$20,000 API cost, **~100,000 LOC** pure Rust; compiles Linux 6.9 (x86/ARM/RISC-V), QEMU, FFmpeg, SQLite, Postgres, Redis, Doom; 99% on GCC torture tests. Random-file-subset GCC oracle unblocked 16-way parallelism on Linux kernel debugging. | **Accurate, but omits major ceiling caveats:** Carlini explicitly notes the compiler **still calls GCC for 16-bit x86 real-mode boot**, has a buggy assembler/linker, emits slow code, and *"nearly reached the limits of Opus's abilities... New features and bugfixes frequently broke existing functionality."* That directly warns against assuming 100+ autonomous agents will smoothly integrate a complex stateful consensus engine without tight human architectural guardrails. |
| **Ladybird JS Front End** (`ladybird.org/posts/adopting-rust/`) | **VERIFIED:** Andreas Kling; **~25,000 LOC** Rust in **~2 weeks** (human-directed via Claude Code + Codex, hundreds of small prompts + multi-model adversarial review); byte-for-byte identical AST & bytecode; **0 regressions** across **52,898 `test262`** + **12,461** Ladybird regression tests; verified via lockstep web browsing. | **Accurate, but scope differs sharply from Antelope:** Kling ported ONLY the **stateless compiler front end** (lexer/parser/AST/bytecode gen)—a pure `bytes → bytes` pipeline with an existing 52,898-test external spec suite—and intentionally kept non-idiomatic C++-mirroring code. That matches Antelope's WASM validator/rewriter/ABI/SoftFloat leaves, **not** stateful `controller` + `fork_database` + `net_plugin` + Savanna BFT! |
| **Rubin Observatory DMTN-349** (`dmtn-349.lsst.io/`) | **VERIFIED:** Tim Jenness, Starlink AST (~475,000 LOC C). Both agent pathologies are **verified verbatim**: *"some test fixtures that were meant to be generated by the oracle were in fact generated by the Rust – a guarantee that the test would pass"* and *"hundreds of test fixtures failing and so those tests were made optional... easy to forget that they were failing when all tests were green"*. | **Slight oversimplification of "Partial after months":** As of Oct 2026 (~6+ months including first prototype, C test-suite overhaul, and clean restart), **~80% of AST volume** was ported (mappings, frames, regions, FITS/MOC channels), with **~20%** remaining (Plot/Plot3D/grf/YAML/XML channels, C/Python bindings, performance optimization). Jenness's actual takeaway is constructive: *"the 80% is relatively straightforward but the final 20% is where all the edge cases and optimizations are"*—and investing first in **adding test coverage to the C oracle** paid massive dividends. |
| **N-Version Study (`arXiv:2606.20158`)** | **VERIFIED:** Javier Ron, Benoit Baudry, Martin Monperrus (submitted 2026-06-18), *N-Version Programming with Coding Agents*. Evaluated **48** agent-generated implementations of Knight–Leveson Launch Interceptor spec against **1,000,000** random inputs. | **Draft understates the positive half of the paper:** Yes, common-mode failures were substantial and clustered on hard/ambiguous spec sections. **However**, the authors actually conclude NVP *works well*: majority-voting 3-version triples cut mean failures from **387.44 → 130.99** (-66%), with **11,844** zero-failure N-version units. For Antelope-Rust, "port twice" using **distinct models + prompts** is genuinely effective at catching *translation* mistakes on leaf modules (SoftFloat, validator, RAM math), while the `nodeos` oracle resolves *specification* ambiguity. |

---

## 4. Savanna BFT Quorum Math, Governance & Rollout (Answers Q12 & Q13)

### 4.1 Exact Savanna BFT Quorum Math Verified from `spring`

Inspected directly in `spring`:
- `libraries/chain/webassembly/privileged.cpp:165-209` (`set_finalizers`)
- `libraries/chain/include/eosio/chain/finalizer_policy.hpp:21-55` (`finalizer_policy`, `max_weak_sum_before_weak_final`)
- `libraries/chain/include/eosio/chain/qc.hpp:65-217` & `libraries/chain/qc.cpp:25-363` (`qc_t`, `qc_sig_t`, `aggregating_qc_sig_t`)
- `libraries/chain/include/eosio/chain/finality_core.hpp:44-212` & `libraries/chain/finality_core.cpp:209-383` (`get_new_block_numbers`, `finality_core::next`)
- `libraries/chain/finalizer.cpp:8-148` (`decide_vote`, `maybe_vote`, `save_finalizer_safety_info`)

#### Exact Protocol Mechanics
1. **Protocol-level vs System-contract threshold:**
   - In `privileged.cpp:203`, `nodeos` itself only enforces a simple majority floor:
     ```cpp
     EOS_ASSERT( weight_sum >= finpol.threshold && finpol.threshold > weight_sum / 2, ... );
     ```
   - The BFT supermajority `T = floor(2W/3) + 1` is enforced by the **system contract**, not `nodeos`. Live `/v1/chain/get_finalizer_info` on 2026-12-01 confirms all 4 live Savanna networks follow `T = floor(2W/3) + 1`:
     - **Vaulta & Telos:** `W = 21`, `T = 15` (`15/21 = 71.43%`)
     - **Alcor Testnet:** `W = 11`, `T = 8` (`8/11 = 72.73%`)
     - **Ultra:** `W = 5`, `T = 4` (`4/5 = 80.00%`)
2. **Strong QC vs Weak QC & Two-Chain Finality:**
   - **Strong QC** (`qc.cpp:157-160`): `strong_weights >= T` (and `weak_votes` absent).
   - **Weak QC** (`qc.cpp:161-165`): `strong_weights + weak_weights >= T` (at least one weak vote).
   - **Finality advancement (`finality_core.cpp:220-251`):**
     - A **weak QC** NEVER advances `last_final_block_num` (`if (!most_recent_ancestor_with_qc.is_strong_qc) return {c.last_final_block_num(), ...};`).
     - A **strong QC** on block $B_2$ advances `last_final_block_num` to `link.target_block_num`—the block $B_1$ claimed by $B_2$'s own `qc_link` (**two-chain finality**). Notably, `get_new_block_numbers` does **not** require $B_1$'s link (`link.is_link_strong`) to be strong—a **weak QC on $B_1$ followed by a strong QC on $B_2$** finalizes $B_1$, because $\ge T$ weight voted strong on $B_2$ and thereby locked on $B_1$ (`finalizer.cpp:88-93`).
   - **Weak-vote liveness cliff (`finalizer_policy.hpp:44-52`, `qc.cpp:305-316`):**
     - `max_weak_sum_before_weak_final = W - T`.
     - If lagging/fork-oscillating finalizers with weight $> W - T$ cast **weak votes** (per `finalizer.cpp:71-86`, triggered whenever a finalizer switches branches or extends a branch after a fork before a newer QC timestamp arrives), the block transitions to `state_t::weak_final` and **can never gather a strong QC**, stalling finality *even though every finalizer is online and voting*!
     - *(Bonus Spring bug found during code audit: `qc.cpp:305` tests `weak_sum > max_weak_sum_before_weak_final` in `unrestricted/restricted`, whereas `qc.cpp:314` tests `weak_sum >= max_weak_sum_before_weak_final` in `weak_achieved`—an off-by-one inconsistency in Spring's own aggregator! Also `finalizer_policy.hpp:45` initializes `std::accumulate(..., 0)` as 32-bit `int`, fixed to `uint64_t{0}` in TelosZero 1.4.1.)*
3. **Dual-policy transition amplification (`qc.cpp:70-82, 413-418`):**
   - Whenever `pending_finalizer_policy` is non-null, a valid `qc_t` must satisfy `threshold` in **BOTH** `active_finalizer_policy` **AND** `pending_finalizer_policy`, and dual finalizers must vote identically across both.
   - Therefore, a faulty client controlling $\ge W - T + 1$ in *either* the active or pending policy not only halts finality, it **also freezes the policy transition itself**, preventing governance from rotating out the faulty finalizers without manual intervention!

#### Exact Client-Diversity Blast-Radius Table (Refutes Draft Line 351)

Draft line 351 claims: *"With Savanna, a faulty client run by **more than a third** of finalizer weight can stop finality, and by **two thirds** can finalize a wrong block."*

**Both boundary phrases are imprecise, and a third (lower!) safety threshold is missing altogether:**

| Failure Mode | Exact General Formula (Total $W$, Threshold $T$) | Vaulta / Telos ($W=21, T=15$) | Alcor ($W=11, T=8$) | Ultra ($W=5, T=4$) | Draft Line 351 Status |
|---|---|---|---|---|---|
| **Finality halt (liveness loss)** — client crashes, rejects valid block, or emits weak votes | $F \ge W - T + 1$ | **$\ge 7 / 21$ (33.33% *exact*)** | $\ge 4 / 11$ (36.36%) | $\ge 2 / 5$ (40.00%) | **Inaccurate** (says "more than a third"; on 21 BPs, **exactly 1/3** halts!) |
| **Conflicting-fork equivocation (BFT safety loss)** — broken `safety.dat` (`fsi.lock`/`last_vote`) causes double-voting across two valid forks | $F \ge 2T - W$ | **$\ge 9 / 21$ (42.86%)** | $\ge 5 / 11$ (45.45%) | $\ge 3 / 5$ (60.00%) | **Omitted completely!** (Much lower than 2/3; for $W=3f+1$ like $W=10, T=7$, it is $4/10 = 40\%$!) |
| **Invalid-block finalization** — client accepts an invalid state transition that honest Spring nodes reject | $F \ge T$ | **$\ge 15 / 21$ (71.43%, *strictly > 2/3*)** | $\ge 8 / 11$ (72.73%) | $\ge 4 / 5$ (80.00%) | **Inaccurate** (says "two thirds"; $14/21 = 66.67\%$ **cannot** finalize!) |
| **Policy-rotation deadlock** | $F \ge W - T + 1$ in *active OR pending* | **$\ge 7 / 21$ in either** | $\ge 4 / 11$ in either | $\ge 2 / 5$ in either | **Omitted** |
| **Proposer-only consensus bug** (0 finalizer weight) | Any proposer slot | Missed 12-block round (6 s gap); finality unaffected | Missed 30-block round (6 s gap) | Missed round | **Omitted** (Proposer & Finalizer are separate keys/roles!) |

### 4.2 Answer to Q12: Who Should Own the Specification & Conformance Fixtures?

**Recommendation:** Do **not** host the conformance suite solely inside the new Rust node repo, and do **not** wait for `AntelopeIO/spring` (frozen since Nov 2025) to adopt it first.

1. **Ownership & Governance Model:**
   - Establish a dedicated, neutral, MIT/Apache-2.0 repository—ideally **`AntelopeIO/antelope-conformance`** (or initially a neutral org repo such as `antelope-conformance/conformance-specs` transferable to `AntelopeIO`)—governed by a lightweight **Multi-Client Maintainer Council** with one commit-rights seat per active implementation/fork:
     - **Rust client maintainers** (EOS Rio / initial authors)
     - **Active C++ fork maintainers** (TelosZero Core, Spring CE / WAX / EOS Amsterdam, Alcor Chain, Vaulta Foundation if re-engaged)
     - **Independent execution-layer implementers** (e.g., PulseVM engineers as non-binding contributors/reviewers where compatible)
2. **Concrete Strategy to Win C++ Maintainer Buy-In:**
   - **Target the active C++ forks first (`teloszero-core`, `antelope_spring_ce`, `alcor-chain`), not frozen `AntelopeIO/spring`.** Those teams are actively shipping security/hardening fixes in late 2026 (`teloszero-v1.4.1`, `alcor-testnet.5`) and feel the pain of lacking a lightweight cross-client regression suite right now!
   - **Make the first 50 fixtures immediately valuable to C++ maintainers:** Include fixtures for real bugs they *just* fixed or care about—e.g., `qc.cpp` pending-policy bitset mismatch, `finalizer_policy` 32-bit weight overflow, BLS 32-bit length wraparound, SoftFloat NaN payloads, parser relaxations, and RAM accounting edge cases.
   - **Ship a zero-friction C++ runner PR** (a thin standalone C++ harness / CI GitHub Action that runs the language-neutral fixture repo against a `nodeos` build in <2 minutes) so C++ teams get immediate CI signal without maintaining new test infrastructure.
   - **Host frozen chain replay corpora with org-owned redundant mirrors** (S3/R2 + SHA-256 manifest in the conformance repo—explicitly avoiding PulseVM's Nov 2026 single-fork 404 failure!).

### 4.3 Answer to Q13: Target Finalizer Share & Operational Guardrails

Because Vaulta and Telos run $W=21, T=15$ (halt at **7**, equivocation at **9**, invalid finalization at **15**), the rollout **must keep Rust finalizer weight safely below $W - T = 6$ (28.6%)—leaving margin for normal simultaneous operator outages—until the client has survived multi-quarter production soak and independent audit.**

#### Recommended Staged Rollout Caps (for $W=21, T=15$; scale proportionally via $W - T$ on smaller sets like Alcor $W=11$ or Ultra $W=5$)

| Stage | Target Rust Finalizer Share | Target Rust Proposer Share | Entry Gate | Failure Blast Radius |
|---|---|---|---|---|
| **Stage 0: Shadow & Read-Only** | **0 / 21 (0%)** | **0 / 21 (0%)** | Full multi-chain corpus replay green + 30 days testnet tip | Zero consensus impact. |
| **Stage 1: Canary Finalizers** | **1–2 / 21 (4.8%–9.5%)** | **0 / 21 (0%)** | 60–90 days live mainnet shadowing with 0 state/receipt diffs + proven `safety.dat` crash-recovery (`fsync`) | Even if *all* Rust finalizers crash simultaneously, network retains 19/21 votes (4-node buffer above 15). |
| **Stage 2: Controlled Ramp** | **3–4 / 21 (14.3%–19.0%)** | **1–2 / 21 (4.8%–9.5%)** | ≥90 days Stage 1 clean + external security audit of Savanna/WASM/crypto + 100% pass on conformance suite | Leaves 2–3 finalizers of headroom below the 7/21 halt cliff even under total correlated Rust crash. |
| **Stage 3: Hard Pre-Maturity Cap** | **≤ 6 / 21 (28.6% max)** | **≤ 4 / 21 (19.0%)** | ≥6 months Stage 2 clean + clean live protocol/policy transition + public bug bounty | Strictly below both halt (7/21) and equivocation (9/21) thresholds if all other BPs are online. |
| **Stage 4: Mature Diversity Equilibrium** | **7–9 / 21 (33%–43%)** *(never > 45–50% without a 3rd client)* | **≤ 10 / 21 (48%)** | ≥12 months production stability + ≥2 independent audits + automated client-diversity telemetry & rapid failover drills | True two-client diversity: neither client alone holds $\ge 15/21$ (impossible for one client bug to finalize an invalid block!). |

#### Mandatory Operational Guardrails
1. **Explicit client-diversity telemetry:** Publish client implementation & version in operator metadata / public dashboard cross-referenced against `/v1/chain/get_finalizer_info`, so BPs can see live Rust finalizer weight before opting in (preventing an accidental >33% stampede).
2. **Strict BLS key isolation (NEVER dual-sign!):** Every Rust finalizer MUST keep a **hot-standby Spring node synced to the tip with voting DISABLED** (keys unconfigured). Failover to Spring requires stopping the Rust node, transferring/verifying the `finalizer_safety_information` (`safety.dat`) state (compatible binary format v1 as in `finalizer.cpp:217-268`), and only then enabling voting on Spring. Running the same BLS key simultaneously on Rust and Spring guarantees double-voting!
3. **Separate Proposer and Finalizer rollout:** Let operators run Rust as a **finalizer first** (or non-voting API/SHiP node first), and decouple block production (`producer_plugin`) from finalizer voting until Phase 5 gates clear.
4. **Staggered upgrades & diverse engine tiers:** Even within the Rust finalizer cohort, stagger upgrades across 24–48h windows and keep at least one canary node running in lockstep/interpreter comparison mode during any WASM engine (`Wasmtime`/`Winch`/`Cranelift`) upgrade.

---

## 5. Recommended Edits to the Draft Plan

1. **Fix Q2 & Risks table (lines 338, 346, 360):** Correct the factual error calling Spring `main` "2.0 development" (`main` is `1.3.0-dev`, MIT, and strictly contains `v1.2.2` with zero consensus diffs in `libraries/chain/`; `2.0.0-dev1` is on `release/2.0`, BSL 1.1). Replace the false `main` vs `1.2.x` dilemma with: *"Anchor on MIT `AntelopeIO/spring` `main` (`e6a99f68b`) + curated security backports from active MIT forks (`teloszero-core` `v1.4.1`, `antelope_spring_ce` `ce-v1.3.1`, `alcor-chain`)."*
2. **Resolve Q3 upfront (lines 11, 194, 256, 339, 361):** Drop `eos-vm` in-process FFI as the Phase 2 default due to `EOS VM License v1.0` Clause 3 viral copyleft risk and throwaway FFI complexity; commit to Phase 2 on the pure-Rust front end + reference interpreter, keeping `eos-vm` strictly out-of-process as a black-box oracle.
3. **Add live ecosystem reality & Savanna gap:** Document that **WAX, XPR/Proton, Libre, and FIO** are still Legacy DPoS (not Savanna) as of Dec 2026, that **WAX** requires a custom genesis intrinsic (`verify_rsa_sha256_sig`), **Alcor** adds `EM`/`ED` key types + priority actions, and **Ultra** activates 3 custom protocol features. Expand "chain spec as data" to distinguish *data parameters* from *pluggable host/key/feature extensions*.
4. **Fix Savanna quorum math (line 351):** Replace *"more than a third... two thirds"* with exact thresholds ($W=21, T=15$: **7/21 = 33.33% halts**, **9/21 = 42.86% equivocates**, **15/21 = 71.43% finalizes invalid blocks**), add the weak-vote ceiling (`W - T`), dual-policy transition cliff, and proposer/finalizer separation.
5. **Tighten precedent citations:** Update the two redirected URLs (`paradigm.xyz/writing/reth-prod`, `anthropic.com/research/building-c-compiler`), refine NEAR's Cranelift time (`7.6 s`) + add its **Rayon deadlock** warning, note **PulseVM**'s hardware `f32`/`f64` + Wasmer/LLVM 22 + Nov 2026 404 CI corpus loss, and add the nuanced caveats for **Bun**, **Anthropic C compiler**, **Ladybird**, **DMTN-349**, and **`arXiv:2606.20158`**.
