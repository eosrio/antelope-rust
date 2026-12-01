# v2 Delta Verification Pass (`PLAN.md` vs. `PLAN-REVIEW.md` & `spring`)

**Audited file:** `PLAN.md` (544 lines, v2 revision post-first-review)  
**Verified against:** `PLAN-REVIEW.md`, `spring` (`e6a99f68b`), `wasmi v2.0.1`–`v2.0.4` GitHub releases, `python/peps` `pep-0836.rst`, `discuss.python.org/t/108010`, and `python/cpython` + `python/steering-council` on 2026-12-01.

---

## 1. P0 / P1 / P2 Absorption Scorecard

Overall, v2 (`PLAN.md`) absorbed the peer review **exceptionally cleanly and transparently**—even adding a candid *"What the first review changed"* audit table (L467–486) distinguishing what the author independently re-verified from what remains attributed to the review.

| Priority | Review Item | Status in `PLAN.md` | Delta Notes |
| :---: | --- | :---: | --- |
| **P0-1** | Restore both missing diagrams + normative layer/phase tables | **Absorbed & Adapted** (L230–283, L324–359) | Clean inline Mermaid + layer/concurrency, Phase 0–5 gate, and 8-package Phase 0 tables. Intentionally kept Phase 1 = *Finality light client* and folded Interface Freeze into Phase 0 (documented at L486). |
| **P0-2** | Fix Q2 (`main` = MIT `1.3.0-dev` containing `v1.2.2`), drop `eos-vm` in-process FFI, fix L222 C/C++ contradiction, add `rs-abieos` `LICENSE` note | **Fully Absorbed** (L11, L49, L209, L296, L304, L352, L443–445, L473–474, L496) | Cleanly resolved; BSD-3-Clause C SoftFloat permitted in tests only, `eos-vm`/Spring strictly separate process. |
| **P0-3** | Negative `memory.grow` shrinking semantics | **Fully Absorbed** (L113, L131–132, L161, L181, L197, L203, L337, L358, L475, L501) | Accurately described with census + custom-memory vs. interpreter-fallback experiment and Q5. |
| **P0-4** | SHiP 19/25 gaps, Savanna `header.action_mroot = finality_mroot_claim`, `--finality-data-history` default `false`, `hyperion-tools` 7/25 snapshot & 1-table delta reality | **Absorbed** (L9, L60, L68, L306–314, L357, L448, L480–481) | All core oracle fixes landed. *(Implementation-level omissions: snapshot v7 rejection and `index256` SHiP per-half byte reversal stay in `02-state-and-oracle.md`, not named in `PLAN.md`.)* |
| **P0-5** | Pure-WASM in-module SoftFloat + unquieted sNaN; Q7 host-call depth + dynamic limit + 2 `eos-vm-oc` bugs; parser relaxations 0/4 `setcode` vs. 3/4 `apply` + `forbid_export_mutable_globals` + `max_func_local_bytes` | **Fully Absorbed** (L92, L94, L111, L115, L121, L165–167, L179, L198–200, L476–479) | Every technical detail is accurate and matches `spring`. |
| **P1-1** | Bounded-RAM reversible overlay + disk spill + persisted `fork_db` + atomic `fsync` `safety.dat` | **Fully Absorbed** (L289–290, L337, L453–454) | Cleanly integrated into Architecture, Phase 3 simulation, and Risk Register. |
| **P1-2** | Late-2026 Savanna split (WAX/XPR/Libre/FIO out of scope); `ChainSpec` 3-part split | **Mostly Absorbed — 1 Subtle Residual Overstatement** (L20, L28, L287, L316, L446, L459) | Legacy-DPoS exclusions are crisp. **Residual slip:** L20, L287, L459 still imply brand-new cryptographic *key types* (e.g., Alcor's `EM`/`ED`) are pure spec data (*"a different spec file, not a different build"*), whereas new curves/variant tags and host intrinsics require compiled-in Rust modules *selected* by the spec. |
| **P1-3** | Omitted subsystems (`net`/`chain`/`producer`/SHiP out), Q4 framed in Architecture, MDBX vs. `redb` Phase 0 benchmark, expanded consensus table | **Fully Absorbed** (L72–79, L278–282, L292, L294, L356) | Cryptography, Decoding, System actions, rounding, Node shell (~24k LOC), and storage benchmark all added cleanly. |
| **P1-4** | Exact Savanna `W=21, T=15` math (`7 / 9 / 15` + policy-rotation deadlock) & 8 missing Risk Register rows | **Fully Absorbed** (L441–465) | Risk Register expanded from 12 → 21 rows; exact `W − T`, `2T − W`, `T` formulas and `7, 9, 15` thresholds verified. |
| **P1-5** | Tiered agent concurrency (5–15 core / 30–80 leaf), Adversarial lane, provenance manifest, Phase 0 interface freeze, Release 1 `(0,0)`-only, Layer 2 unit-test filtering | **Absorbed** (L8, L10, L31, L219, L305, L344, L367, L377, L388–389, L396) | *(Minor vestige: L363 heading still says `## Working with hundreds of agents` right above L367's 5–15 / 30–80 walk-back.)* |
| **P2-1** | Baseline metrics (38k vs. 46k Rust, `chaindb` 4,900, `255 = 197 + 58`, `1,251` tests on `main`) | **Mostly Absorbed** (L35–53, L71, L190, L477) | Cleanly reconciled; minor slips on L209 (`255 host functions`), L53 (`rs_abieos` 4,900 scope unstated), and L42 (`libfc/test` exclusion unstated). |
| **P2-2** | Wasmtime v51 Winch epochs, `wasmi 2.0.4`, Wasmer BUSL-1.1 + 24 advisories, CPython PEP 836 | **Absorbed — 2 Tiny Slips + 1 Valid Pushback** (L131–133, L150–151, L155, L172, L187, L484, L536) | the author's CPython pushback is **correct** (§2); tiny slips remain on L150 (`2.0.1–2.0.3` omitting `2.0.4`) and L536 (missing Oct 2026 Wasmtime CVE link). |
| **P2-3** | Precedent caveats (NEAR 7.6s/36ms/deadlock, PulseVM hw floats & 404 corpus, `arXiv:2606.20158` 2/3 reduction) & 2 redirected URLs | **Fully Absorbed** (L148, L314, L406, L411, L428, L431, L538, L540) | All verified and cleanly updated. |

---

## 2. Verification of the Plan Author's Pushback on CPython PEP 836 / JIT Removal (L155, L484)

**Verdict: The plan's author caught a real overstatement in our review—`PLAN.md` L155 & L484 are MORE accurate than `01-wasm-runtime.md` / `PLAN-REVIEW.md` as of 2026-12-01.**

Primary-source verification directly from `python/peps` (`peps/pep-0836.rst`), `discuss.python.org/t/108010`, and `python/cpython` + `python/steering-council`:
- **PEP 836 withdrawal is verified (`pep-0836.rst`, Post #57 `savannahostrowski`, 2026-10-19):** `Status: Withdrawn`, `Resolution: 19-Oct-2026`; authors cited changed personal bandwidth and funding rather than a Steering Council rejection.
- **Formal removal was NOT decided as of 2026-12-01:**
  - Steering Council's June 2026 6-month window expires **December 5, 2026** (4 days *after* 2026-12-01; Post #62).
  - **Brandt Bucher (Post #71, 2026-10-29):** *"it sort of feels inappropriate to write a post-mortem **before the deadline has even passed and the JIT has actually been removed**."*
  - **Pablo Galindo Salgado (Steering Council, Post #75, 2026-10-29):** *"The SC has not killed the JIT. The SC has not rejected PEP 836. **The SC has not made any decision on PEP 836 at all**..."*
  - **Savannah Ostrowski (PEP author & SC member, Post #76, 2026-10-29):** *"**the Steering Council has made no additional decisions or proclamations about the JIT since we've withdrawn our PEP. It hasn't been 6 months.** ... **No further decisions have been made.**"*
  - GitHub API search of `python/cpython` and `python/steering-council` confirms **zero JIT-removal PRs or Steering Council removal decisions** as of 2026-12-01.
- **Why our review overstated it:** Secondary tech press (`InfoWorld`, `dev.to`, `lavx.hu`) paraphrased Brett Cannon's informal comment (Post #61: *"withdrawal of the PEP means it will come out"*) as *"slated for removal in Python 3.16."* The plan revision checked the primary sources and rightly softened it to *"removing the JIT from CPython's main branch is under discussion, though not decided."* The engineering conclusion against owning copy-and-patch still stands just as strongly; `PLAN.md`'s phrasing should be kept as-is.

---

## 3. Audit of Phase 1 ("Finality Light Client", L326, L335) Against `spring`

### 3.1 Feasibility of Header/QC/Policy Verification Without Phase 2 Execution — **VERIFIED FEASIBLE**
Direct inspection of `spring/libraries/chain/block_header.hpp`, `block_header_state.cpp:10-71, 250-543`, and `block_state.cpp:14-97, 269-284` confirms **Savanna was explicitly designed to support header-only light-client verification** (note `block_header_state.cpp:10-12`: *"a versioning scheme ... that only gets updated if a protocol feature causes a breaking change to light block header validation"*):

- **What Phase 1 CAN verify purely from a v8 snapshot's `block_state` header state + P2P `signed_block`s (zero WASM/transaction execution):**
  1. **Block linkage & producer authority (`block_header_state.cpp:493-504`, `block_state.cpp:50-57`):** `previous == block_id`, scheduled producer slot math (`get_producer_for_block_at`), ECDSA/WTMsig `producer_signature` + `additional_block_signatures_extension` against `active_proposer_policy`.
  2. **Header extensions & `finality_core` transitions (`block_header_state.cpp:329-437, 508-537`):** `finality_extension` (`qc_claim`, `new_finalizer_policy_diff`, `new_proposer_policy_diff`), `protocol_feature_activation` extension, `finality_core::next()`, proposer and finalizer policy promotions (`proposed → pending → active`), and empty-vs-nonempty `header.action_mroot` genesis check (`524-535`).
  3. **Exact `strong_digest`, `weak_digest`, and BLS12-381 QC verification (`block_header_state.cpp:15-71`, `block_state.cpp:280-284`):** `compute_base_digest()` and `compute_finality_digest()` depend **strictly** on `block_header_state` fields (`header`, `core.pack_for_digest()`, policies, `activated_protocol_features`, and `finality_mroot()` = `header.action_mroot`). Thus Phase 1 can verify every `quorum_certificate_extension` BLS aggregate signature, dual-policy weight threshold, and LIB advancement without executing a single transaction!
  4. **Transaction Merkle root (optional on full `signed_block`):** `header.transaction_mroot` over the block's `transactions` array.

- **What Phase 1 CANNOT verify without Phase 2 execution (slight overstatement on L335):**
  1. **`header.action_mroot` (`finality_mroot_claim`) contents:** Phase 1 cannot compute per-block `action_mroot` or maintain `valid_t` (`validation_tree` / `validation_mroots`); it trusts the producer + ≥T BLS finalizer quorum that signed `header.action_mroot`.
  2. **State provenance of policy & feature diffs:** Phase 1 verifies that `new_finalizer_policy_diff`, `new_proposer_policy_diff`, and `protocol_feature_activation` are validly signed and promoted under BFT finality rules, **not** that a valid system-contract transaction (`set_finalizers` / `set_proposed_producers_ex` / `preactivate_feature`) actually authorized them.
  3. **Transaction execution validity:** Authorizations, WASM traps, RAM/CPU/NET limits, and state transitions remain unverified until Phase 2.
  - **Recommended wording tweak (L335):** Change *"verifies every block and quorum certificate"* → *"verifies every block header, producer signature, quorum certificate and policy transition"* (distinguishing finality light verification from Phase 2 full validation).

### 3.2 Phase 1 Snapshot Round-Trip Gate (L335) — **SOUND AS A PURE CODEC GATE, NEEDS 4 WORDS OF CLARITY**
Because the 25-table state store is built in Phase 2 (L336), *"snapshots round-trip to identical content"* in Phase 1 only makes sense as a **streaming codec round-trip** (`Spring v8 snapshot bytes → deserialize all 25 section schemas → re-serialize → byte-identical output`, plus explicit **v7 rejection** per `controller.cpp:2398-2402`). That is actually an ideal Phase 1 milestone—it proves all 25 binary schemas and `fc::raw::pack` encoders before Phase 2 wires them to storage—just clarify *"snapshot codecs round-trip all 25 v8 sections byte-identically (and reject v7)"* on L335 so external reviewers don't flag a Phase 1/Phase 2 ordering contradiction.

---

## 4. Subtle Details, Minor Slips & Mermaid Verification

1. **L209 (`Wrapping 255 host functions`) vs. L71/L190 (`197` contract-callable + `58` internal soft floats):** **Minor slip.** Under an `eos-vm` FFI bridge, `eos-vm` already handles its 58 internal soft-float calls on the C++ side; the Rust `HostContext` FFI boundary is the **197** contract-callable host functions (or phrase L209 as *"Wrapping 197 host functions (255 registered including soft floats)"* for consistency with L71 & L190).
2. **L150 (`wasmi's releases 2.0.1 to 2.0.3`) vs. L132 (`wasmi 2.0.4`):** **Minor slip.** Verified live via GitHub API: `wasmi v2.0.4` (2026-11-28) fixed **two SRLabs-reported bugs**—`#2129` (active element segment bounds check order before evaluation) and `#2130` (6× memory-blowup DoS on function-index element segments, 24B → 4B). Update L150 to **`2.0.1 to 2.0.4`**.
3. **L536 (Missing Oct 2026 Wasmtime CVE link):** L150 and L451 cite *"two batches of critical Wasmtime advisories in 2026"*, while L536 only links `[Wasmtime advisories of April 2026]` (`bytecodealliance.org/articles/wasmtime-security-advisories`). Add `[Wasmtime security advisories](https://github.com/bytecodealliance/wasmtime/security/advisories)` (covers both April and October 2026 CVEs `CVE-2026-115889`/`CVE-2026-115893`).
4. **L20, L287, L459 (`key types` as spec data vs. compiled-in code invariants):** Clarify that `ChainSpec` selects among compiled-in key types (e.g., K1/R1/WA/EM/ED) and string prefixes, whereas adding a brand-new curve or custom host intrinsic (Alcor `EM`/`ED`, WAX `verify_rsa_sha256_sig`) is a pluggable Rust code module enabled by the spec—not a zero-code spec file alone.
5. **Mermaid syntax (L230–270 & L324–328):** **Both diagrams are syntactically valid Mermaid v10+ (`flowchart TB` and `flowchart LR`),** with all labels cleanly quoted and zero HTML tags. *(Tiny visual polish only: on L236/L256, `ship["State history"]:::have` and `snaps["Snapshots"]:::have` have thick borders—L272 accurately qualifies them as readers/codecs only, which avoids misleading anyone who reads the caption.)*
6. **Optional cosmetic nits (non-blocking):**
   - L53 (`rs_abieos` 4,900): note `(pure-Rust backend; 6,200 across src/)` so readers running `wc -l` aren't tripped up.
   - L363 heading (`## Working with hundreds of agents`): softly clashes with L367 (*"5 to 15 on the core and 30 to 80 on the leaves"*); `## Working with many agents` fits better.

---

## 5. Final Sign-Off Verdict

**READY FOR EXTERNAL PEER REVIEW — YES (with 4 quick 2-minute last-mile text polish items strongly recommended before sending).**

Zero architectural, legal, or consensus blockers remain in `PLAN.md`. The draft is tight, honest, internally consistent, and well-grounded in `spring` and late-2026 reality. Before circulating externally, apply these **4 surgical one-line tweaks** (all mechanical, zero re-architecting):
1. **L335 (Phase 1 gate):** Tighten *"verifies every block and quorum certificate"* → *"verifies every block header, producer signature, quorum certificate and policy transition"*, and clarify *"snapshot codecs round-trip all 25 v8 sections byte-identically (and reject v7)."*
2. **L209 & L150 & L536 (Consistency nits):** Change L209 `"Wrapping 255 host functions"` → `"Wrapping 197 host functions"`, L150 `"2.0.1 to 2.0.3"` → `"2.0.1 to 2.0.4"`, and add the Wasmtime GitHub security advisories link on L536 alongside April 2026.
3. **L20 & L287 (ChainSpec precision):** Clarify that `ChainSpec` selects compiled-in key types/prefixes and enables fork plugins (new curves like Alcor's `EM`/`ED` or host functions like WAX's RSA intrinsic are pluggable modules enabled by spec, not data-only files).
4. **L363 (Optional heading match):** Rename `## Working with hundreds of agents` → `## Working with many agents` (and optionally note `rs_abieos` `src/backend/rust` scope on L53).
