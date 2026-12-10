# Spring Fork Security & Hardening Backport Ledger

**Phase 0 Deliverable (Package #1 — Licence & Upstream Hygiene)**  
**Reference baseline:** `AntelopeIO/spring` `main` at **`e6a99f68b67abc4d89fe716755b2e1394a4991f7`** (`1.3.0-dev`, MIT; last code commit `17ed17f682`, 2025-09-04)  
**Audit date:** 2026-12-02  
**Scope:** Verified security, safety, liveness, and operational fixes carried by actively maintained MIT Spring forks (plus latent upstream hazards verified in `e6a99f68b` and unmerged upstream maintenance patches) that `e6a99f68b` lacks.

---

## 1. Executive Summary & Legal Provenance Policy

1. **Reference Anchor (`AntelopeIO/spring` `main` @ `e6a99f68b`, MIT):**
   - `AntelopeIO/spring` `main` was relicensed from BSL 1.1 to **The MIT License** on 2025-11-12 in commit `e6a99f68b67abc4d89fe716755b2e1394a4991f7` (`Update LICENSE / Move to MIT License`, copyright Vaulta Foundation, EOS Network Foundation, and Block.one).
   - `v1.2.2` (`04bdb089ed`) is a strict Git ancestor of `e6a99f68b` with **zero consensus or protocol-feature differences** in `libraries/chain/`. Anchoring `antelope-rust` to `e6a99f68b` gives 100% `v1.2.2` mainnet consensus equivalence under MIT without relying on BSL 1.1 branches (`release/1.2`, `release/2.0`).
   - Upstream `AntelopeIO/spring` has received **zero code commits since 2025-09-04** (`17ed17f682`), while active maintenance shifted to downstream MIT forks and unmerged community patches.

2. **Active Fork Provenance Matrix (Verified 2026-12-02):**

| Fork Repository | Latest Audited Ref / Date | Root License | Git Lineage vs. `e6a99f68b` | Provenance Caveat for Clean-Room Rust |
|---|---|---|---|---|
| **`eos-amsterdam-rnd/antelope_spring_ce`** | `ce-v1.3.1` (`8f93fe1634`, 2026-01-24) | **MIT** | Branched **directly off `e6a99f68b`** (MIT) | Cleanest MIT lineage; merges community maintenance, UB, replay, and P2P sync fixes (`a14681822c`, `b7a734cdee`, `1a63ffeee2`, `8f93fe1634`). |
| **`worldwide-asset-exchange/wax-blockchain`** | `ce-v1.3.1wax01` (`8cb90beb3d`, 2026-01-24; release 2026-09-15) | **MIT** | Merges `antelope_spring_ce` (`e6a99f68b` MIT lineage) | Clean MIT lineage; carries WAX-specific extensions (`verify_rsa_sha256_sig`, Legacy DPoS). |
| **`telosnetwork/teloszero-core`** | `teloszero-v1.4.1` (`d101d65fd5`, 2026-11-24); `main` (`a16ef6eb88`, 2026-05-18) | **MIT** (`Copyright (c) 2026 Telos Foundation` + VF/ENF/Block.one) | `main` branches off `e6a99f68b`; `teloszero-v1.4.1` branches off `v1.2.2` + cherry-picked MIT `LICENSE` (`935aa4e6f5`) | **Important:** Commits `cc933e52c7`, `6e0201c742`, `8431dae63e`, `6b911723d9`, and `148b842365` note *"Adapted from Wire ..."* (`wire-network/wire-sysio` uses **FSL-1.1-Apache-2.0**). `antelope-rust` **MUST NEVER copy Wire C++ code**—re-implement strictly clean-room in idiomatic Rust directly from the verified bug mechanics in MIT `e6a99f68b`. |
| **`alcorexchange/alcor-chain`** | `v1.2.2-alcor-testnet.5` (`f8e68f69e8`, 2026-12-01) | **MIT** | Branched off `v1.2.2` + MIT `LICENSE` | Carries MIT `qc.cpp` fix (`1ea7fb4629`), P2P TCP autotuning (`09d2e4208a`), batch reserve (`ae52c4002f`), plus Alcor-only protocol extensions (`EM`/`ED` keys, `ed25519_verify`, 200 ms / 2025-01-01 epoch). |
| **`VaultaFoundation/*`** | No active Spring fork repository | N/A | Only legacy `mandel-*` repos (2022–2023) | Vaulta operators run `AntelopeIO/spring` `v1.2.2` (plus ad-hoc operator builds) while community maintenance patches remain unmerged upstream. |

3. **Match-`nodeos`-First Rule vs. Hardening:**
   - **Rule:** Never silently tighten a consensus validity rule that could reject a block accepted by mainnet `nodeos` (`v1.2.2` / `e6a99f68b`), or accept a block rejected by mainnet `nodeos` (the April 2026 Zcash `zcashd`/Zebra lesson).
   - **Result of audit:** Every item in **§2 (Mandatory Backports & Hardening)** is **non-consensus-changing on valid blocks**—each prevents remote OOM/UB crashes, eliminates Savanna equivocation/liveness bugs in local aggregation/persistence, or closes P2P/SHiP/producer DoS vectors without altering state transitions on any valid historical or live block.
   - Chain-specific protocol divergences (`EM`/`ED` keys, `ed25519_verify`, `verify_rsa_sha256_sig`, Ultra custom protocol features) are strictly isolated in **§4** and MUST remain gated behind `ChainSpec` / extension traits.

---

## 2. Master Security, Safety & Liveness Backport Ledger

| ID | Category | Upstream `e6a99f68b` Location | Verified Fork Commit(s) | Consensus Impact (Match-`nodeos`-First) | Target `antelope-rust` Crate(s) | Priority |
|---|---|---|---|---|---|---|
| **SB-01** | Savanna QC Security (OOB Crash) | `libraries/chain/qc.cpp:74-78, 86-98` | `teloszero-core@dee4c6e5a9`, `alcor-chain@1ea7fb4629` | **Non-consensus-changing on valid blocks** (invalid QCs are already invalid; prevents OOB read / `assert()` abort on crafted `pending_policy_sig`) | `antelope-finality` | **P0 (Critical)** |
| **SB-02** | Savanna Aggregator Liveness & Weight Overflow | `libraries/chain/include/eosio/chain/finalizer_policy.hpp:45`, `libraries/chain/qc.cpp:314` | `teloszero-core@cc933e52c7` *(clean-room Rust only; do not copy Wire C++)* | **Local aggregator only** (`verify_qc` unchanged; fixes 32-bit `int` weight truncation & premature `weak_final` lock-out at `weak_sum == W - T`) | `antelope-finality` | **P0 (Critical)** |
| **SB-03** | BLS Host Function 32-bit Length Wraparound (OOM/OOB DoS) | `libraries/chain/webassembly/crypto.cpp:288, 323, 358` | `teloszero-core@6e0201c742` *(clean-room Rust `checked_mul`)* | **Non-consensus-changing on valid blocks** (triggers only when `n >= 2^32 / 192`, where `e6a99f68b` attempts multi-GB `reserve(n)` OOM / heap OOB read) | `antelope-host`, `antelope-crypto` | **P0 (Critical)** |
| **SB-04** | Finalizer `safety.dat` Crash-Durability Gap (Equivocation Risk) | `libraries/chain/finalizer.cpp:230-271` | **Latent in `e6a99f68b` AND all forks** (audited directly in `AntelopeIO/spring@e6a99f68b`) | **Node-local persistence only** (no wire/consensus change; prevents post-crash Savanna double-voting / torn CRC) | `antelope-finality` | **P0 (Critical)** |
| **SB-05** | Mid-Slot Fork Switch on Strong-QC Branch Lockout | `libraries/chain/include/eosio/chain/block_handle.hpp`, `plugins/producer_plugin/producer_plugin.cpp:919-935` | `teloszero-core@f36f91f389` | **Producer scheduling / liveness only** (stops signing doomed orphan blocks when competing head carries a Strong QC outside head's ancestry) | `antelope-finality`, `antelope-node` | **P1 (High)** |
| **SB-06** | Unbounded P2P Frame Decoding & Buffer Pointer Underflow | `libraries/libfc/include/fc/io/datastream.hpp`, `message_buffer.hpp:156`, `plugins/net_plugin/net_plugin.cpp:2988-3075` | `teloszero-core@148b842365` *(clean-room Rust slice framing)* | **P2P transport security only** (prevents malformed frames reading past `message_length` into subsequent frames) | `antelope-node` | **P1 (High)** |
| **SB-07** | Unbounded SHiP Status Request Queue & Empty Blob Write UB | `plugins/state_history_plugin/include/eosio/state_history_plugin/session.hpp:152, 240`, `libraries/state_history/include/eosio/state_history/serialization.hpp:148` | `teloszero-core@6b911723d9` *(clean-room Rust bounded queue)* | **SHiP RPC DoS hardening only** (caps pending status FIFO at `1,024` and closes abusive WebSocket clients) | `antelope-node` (`ship`), `hyperion-ship` | **P1 (High)** |
| **SB-08** | Subjective Failure Billing Griefing Without Verified Auth | `libraries/chain/controller.cpp:3038, 3104`, `transaction_metadata.hpp:37`, `plugins/producer_plugin/producer_plugin.cpp:2628` | `telosnetwork/teloszero-core@8431dae63e` *(clean-room Rust flag)* | **Local producer policy only** (prevents unauthenticated attackers from exhausting a victim account's subjective CPU quota) | `antelope-chain`, `antelope-node` | **P1 (High)** |
| **SB-09** | Background Tier-Up Interrupt During Replay & P2P Sync Stall | `libraries/chain/include/eosio/chain/wasm_interface_private.hpp:171`, `plugins/net_plugin/net_plugin.cpp:2124` | `antelope_spring_ce@1a63ffeee2`, `antelope_spring_ce@b7a734cdee`, `teloszero-core@4ba1ff1de7`, `85d6f0f5f3`, `wax-blockchain@8cb90beb3d` | **Replay determinism & sync liveness only** (never interrupt deterministic replay for Cranelift tier-up; re-kick block application after sync interrupt) | `antelope-wasm-wasmtime`, `antelope-node` | **P1 (High)** |
| **SB-10** | P2P TCP Socket Buffer Autotuning on High-RTT Links | `plugins/net_plugin/net_plugin.cpp` (`start_session`) | `alcor-chain@09d2e4208a` | **P2P transport performance only** (avoids disabling Linux kernel TCP window autotuning post-connect; prevents ~64 KiB cap / late blocks on WAN peers) | `antelope-node` | **P2 (Medium)** |
| **SB-11** | SHA-3 Uninitialized Loop / Big-Endian Stack Overflow, Base58 Null Guard, WASM Injector Strict-Aliasing UB | `libraries/libfc/src/crypto/sha3.cpp:15-24, 74, 126`, `base58.cpp:616`, `libraries/chain/include/eosio/chain/wasm_eosio_injection.hpp:154` | `teloszero-core@6e0201c742`, `a4bf221ade`, `5d2e87fcf2`; `antelope_spring_ce@a14681822c`; `wax-blockchain@8cb90beb3d` | **C++ memory-safety / UB only** (eliminated automatically by safe Rust crates, explicit endian conversions, and `#![forbid(unsafe_code)]`) | `antelope-crypto`, `antelope-wasm-frontend` | **P2 (Prevented by Rust)** |

---

## 3. Detailed Technical Mechanics & Implementation Requirements

### SB-01: QC Pending-Policy Validation Order & Out-of-Bounds Bitset Read
- **Verified vulnerable code (`AntelopeIO/spring@e6a99f68b`, `libraries/chain/qc.cpp:70-98`):**
  - `qc_t::verify_basic` invokes `verify_dual_finalizers_votes(policies, active_policy_sig, *pending_policy_sig, block_num)` on line 75 **before** invoking `pending_policy_sig->verify_vote_format(policies.pending_finalizer_policy)` on line 77.
  - Inside `qc_sig_t::vote_same_at` (lines 86–98), only `my_vote_index` (active policy) is even `assert()`-checked (and compiled out in release builds); `other_vote_index` (pending policy) is indexed unchecked into `(*other.strong_votes)[other_vote_index]` / `(*other.weak_votes)[other_vote_index]`.
  - A peer sending a crafted `qc_t` during a finalizer policy transition with an undersized `pending_policy_sig` bitset triggers a heap OOB read or debug `assert()` crash before format validation rejects it.
- **Fork fix (`teloszero-core@dee4c6e5a9`, `alcor-chain@1ea7fb4629`):**
  1. Call `pending_policy_sig->verify_vote_format(...)` and `pending_policy_sig->verify_weights(...)` **before** `verify_dual_finalizers_votes(...)`.
  2. Replace `assert(...)` in `vote_same_at` with runtime `EOS_ASSERT` bounds checks on all four bitsets (active strong/weak, pending strong/weak).
- **`antelope-rust` requirement (`antelope-finality`):**
  - Validate both active and pending bitset exact lengths (`bitset.len() == policy.finalizers.len()`), mutual exclusivity (`strong & weak == 0`), and weight thresholds **before** cross-policy dual-finalizer consistency checks, using safe checked indexing (`Option` / `Result`, never panicking `[]`).
  - Add a conformance regression fixture in `block_finality_v1` testing undersized and oversized pending bitsets during dual-policy transitions.

### SB-02: Savanna Weak-Vote `>=` vs. `>` Boundary & 32-Bit Weight-Sum Truncation
- **Verified vulnerable code (`AntelopeIO/spring@e6a99f68b`):**
  1. `libraries/chain/include/eosio/chain/finalizer_policy.hpp:45`:
     `uint64_t sum = std::accumulate(finalizers.begin(), finalizers.end(), 0, ...)` passes literal `0` (`int`, 32-bit signed) as the initial accumulator, truncating total policy weight modulo $2^{32}$ if total weights exceed `i32::MAX` (`2,147,483,647`).
  2. `libraries/chain/qc.cpp:305` vs `qc.cpp:314`:
     In `aggregating_qc_sig_t::add_weak_vote`, states `unrestricted`/`restricted` check `weak_sum > max_weak_sum_before_weak_final` (`W - T`), whereas state `weak_achieved` checks `weak_sum >= max_weak_sum_before_weak_final`. When `weak_sum == W - T`, the remaining unvoted finalizers still hold total weight $W - (W - T) = T$ and can still reach Strong Quorum—yet `qc.cpp:314` prematurely freezes the aggregator into `state_t::weak_final`, discarding subsequent strong votes!
- **Fork fix (`teloszero-core@cc933e52c7`):** Uses `uint64_t{0}` in `std::accumulate` and changes line 314 to strict `weak_sum > max_weak_sum_before_weak_final`.
- **`antelope-rust` requirement (`antelope-finality`):**
  - Compute policy weight sums with `u64::checked_add` (rejecting overflow at `set_finalizers` / policy validation) and strictly require `weak_sum > max_weak_sum_before_weak_final` across **all** aggregator states (`Unrestricted`, `Restricted`, `WeakAchieved`).
  - Include unit tests covering 40-bit finalizer weights (`1u64 << 40`) and the exact boundary `weak_sum == W - T` followed by remaining strong votes reaching `T`.

### SB-03: BLS Host Function 32-Bit Unsigned Length Wraparound
- **Verified vulnerable code (`AntelopeIO/spring@e6a99f68b`, `libraries/chain/webassembly/crypto.cpp:287-360`):**
  - `bls_g1_weighted_sum` (line 288): `points.size() != n*96 || scalars.size() != n*32`
  - `bls_g2_weighted_sum` (line 323): `points.size() != n*192 || scalars.size() != n*32`
  - `bls_pairing` (line 358): `g1_points.size() != n*96 || g2_points.size() != n*192`
  - Because `n` is `const uint32_t`, `n * 96`, `n * 192`, and `n * 32` wrap modulo $2^{32}$ in C++! For example, `n = 0x0800_0001` (`134,217,729`) wraps `n * 32 == 32`, `n * 96 == 96`, `n * 192 == 192`, passing the length guard on 1-element buffers and immediately invoking `pv.reserve(134_217_729)` (multi-GB OOM crash or heap OOB read inside the loop).
- **Fork fix (`teloszero-core@6e0201c742`):** Casts `n` to `uint64_t` before multiplying (`static_cast<uint64_t>(n) * 96u`, `* 192u`, `* 32u`).
- **`antelope-rust` requirement (`antelope-host`, `antelope-crypto`):**
  - Always perform expected-buffer-size calculations with `u64::from(n).checked_mul(...)` (or `usize::checked_mul`) and validate exact slice lengths (`points.len() as u64 == expected`) **before** any allocation.
  - Because WASM linear memory is capped far below 4 GiB (33 MiB default), any `n` that overflows 32-bit multiplication is impossible in a valid non-crashing transaction; returning `return_code::failure` (`-1`) matches patched forks and prevents remote OOM/DoS with zero consensus divergence on valid chains.
  - Add a negative conformance vector in `host_fn_v1` with `n = 0x0800_0001`, 96-byte `points`, and 32-byte `scalars` asserting `-1` return without allocation.

### SB-04: Finalizer `safety.dat` Crash-Durability Gap (Latent Upstream Hazard)
- **Verified vulnerable code (`AntelopeIO/spring@e6a99f68b`, `libraries/chain/finalizer.cpp:230-271`):**
  - `my_finalizers_t::save_finalizer_safety_info()` overwrites `safety.dat` in place via `cfile_ds` (opened with `truncate_rw_mode`), seeks to `inactive_safety_info_written_pos`, writes active finalizer records + trailing CRC32, and calls `cfile_ds.flush()`—which flushes only the userspace stdio buffer (**no `fsync`/`fdatasync`**, **no atomic temp-file + `rename`**, **no parent directory `fsync`**).
  - Under sudden power loss or kernel panic after a BLS vote is transmitted over P2P, either (a) the OS drops dirty page-cache buffers so the restarted finalizer forgets its `last_vote`/`lock` and **equivocates on a conflicting fork** (recall that only `2T - W = 9/21` equivocating finalizers can finalize conflicting blocks!), or (b) the in-place write tears the file and bricks restart with a CRC mismatch.
- **`antelope-rust` requirement (`antelope-finality`):**
  - Persist finalizer safety state (`last_vote`, `lock`, `other_branch_latest_time`) **before** releasing any signed BLS vote to the P2P layer, using strict crash-safe durability: write full serialized payload + CRC32/checksum to `safety.dat.tmp`, call `file.sync_all()`, atomically `rename` over `safety.dat`, and `sync_all()` the parent directory (matching our Phase 5 durability & remote-signer design).
  - Test with simulated crash-before-rename and torn-temp-file recovery unit tests.

### SB-05: Mid-Slot Fork Switch on Strong-QC Branch Lockout
- **Verified behavior (`teloszero-core@f36f91f389`):**
  - While `in_producing_mode()`, `producer_plugin::on_incoming_block` previously deferred `apply_blocks` until the end of the slot. If a competing fork already carried a Strong QC on a block outside our applied head's ancestry, Savanna's strong-vote locking rule permanently prevented our branch from ever forming a winning QC—yet the producer wasted the entire slot signing doomed blocks.
- **`antelope-rust` requirement (`antelope-finality`, `antelope-node`):**
  - Expose `FinalityCore::locks_out_branch_of(&self, other_head: &FinalityCore) -> bool` in `antelope-finality` (returns `true` iff `self.latest_qc_claim().is_strong_qc` and the QC target block is not in `other_head`'s ancestry).
  - In `antelope-node`'s producer loop, abort in-progress speculative block production and switch immediately whenever `fork_db_head.locks_out_branch_of(applied_head)` is true.

### SB-06, SB-07, SB-08, SB-09, SB-10: Transport, SHiP, Billing & Replay Hardening
- **SB-06 (Bounded P2P frames — `teloszero-core@148b842365`):** Decode every P2P message strictly from an immutable `&[u8]` slice of exact declared `message_length` (never reading directly off an unbounded ring buffer), verify `remaining() == 0` or explicitly discard trailing bytes within that frame slice, and enforce `max_frame_bytes` before allocation.
- **SB-07 (Bounded SHiP status queue — `teloszero-core@6b911723d9`):** Bound per-connection pending SHiP status requests to `<= 1,024` (disconnecting clients on overflow) and handle zero-length blobs safely without null-pointer writes.
- **SB-08 (Subjective failure billing guard — `teloszero-core@8431dae63e`):** Reset `authorization_verified = false` at the start of every non-read-only transaction attempt in `antelope-chain`, set it `true` only after `check_authorization` succeeds, and require `authorization_verified == true` before charging subjective failure CPU or incrementing failure-rate throttles in `antelope-node`.
- **SB-09 (Replay tier-up guard & sync kick — `antelope_spring_ce@1a63ffeee2`, `b7a734cdee`):** Never interrupt transactions for background Cranelift compilation while replaying from block log/snapshot; re-signal the block-application loop when P2P sync hits backpressure after an interrupt.
- **SB-10 (P2P TCP autotuning — `alcor-chain@09d2e4208a`):** Do **not** call `setsockopt(SO_RCVBUF / SO_SNDBUF)` on already-connected P2P TCP sockets in `antelope-node`, allowing Linux kernel TCP window autotuning to scale cleanly over high-RTT international BP links.
- **SB-11 (C++ UB fixes — `teloszero-core@6e0201c742`, `a4bf221ade`, `5d2e87fcf2`; `antelope_spring_ce@a14681822c`):** Uninitialized loop variable and big-endian stack overflow in `fc::sha3`, null-pointer guard in `fc::to_base58`, and strict-aliasing UB in `wasm_eosio_injection.hpp` are structurally eliminated by safe Rust (`unsafe_code = "deny"`), explicit byte-order APIs, and slice-checked decoders.

---

## 4. Fork-Specific Protocol Divergences (NOT General Backports)

The following commits exist in active MIT forks but **alter chain consensus or host-function surfaces** for specific networks. They MUST NOT be enabled on the Vaulta/Telos baseline and MUST stay gated behind `ChainSpec` / extension traits:

| Fork | Verified Commit(s) | Consensus Divergence | `antelope-rust` Integration Mechanism |
|---|---|---|---|
| **Alcor Testnet** (`alcorexchange/alcor-chain`) | `dfbe6ebec2`, `1c863b1e0e`, `33adb45095`, `bf5746a8b1`, `ae52c4002f`, `boni1000/alcor-chain@9dd6d9740c` | 200 ms slots, 30 blocks/round, epoch `2025-01-01`; `EM` (MetaMask secp256k1 EIP-191) & `ED` (Solana Ed25519) key/sig types (variant indices 3 & 4, tx-only); genesis `ed25519_verify` host fn (64 KiB max msg, `0/-1` return, `core_precondition` no-aliasing); protocol-feature-gated `MLDSA_VERIFY` (`alcor_mldsa_verify`, digest `322e3f07e8951a5508ced293aa585632bee482a423c26c2ac00cf8d846e896be`, raw FIPS 204 ML-DSA-44/65/87 `mldsa_verify`); `eosio::prioacts` priority-action batch scheduling (`ae52c4002f`). | `specs/alcor-testnet.toml` + `antelope-crypto` extended key & FIPS 204 ML-DSA registry + `antelope-host` / `antelope-chain` `ChainSpec` extension gates + `rs_abieos::CodecOptions::alcor_testnet()` (`eosrio/rs-abieos@ae1249cc`). |
| **WAX** (`worldwide-asset-exchange/wax-blockchain`) | `ce-v1.3.1wax01` (`8cb90beb3d`) | Legacy DPoS (7 active producers, Savanna not yet activated); custom genesis host function `verify_rsa_sha256_sig`; `WAX` core symbol. | `specs/wax-mainnet.toml` + `antelope-host` `ChainExtension` (WAX following activates once WAX upgrades to Savanna). |
| **Ultra** (closed `v6.2.2-3.0.4`) | Observed live on `ultra-testnet` (Spike 1) | 3 custom protocol features (`ASSERT_CODE_NAME_WHAT_MESSAGE`, `BILL_FAILED_TRANSACTIONS`, `DISABLE_DEFERRED`), custom snapshot sections/fields, custom host functions. | `antelope-snapshot` tolerant fork section handling + chain-specific feature table (if Ultra support is prioritized later). |

---

## 5. Open Upstream `AntelopeIO/spring` Maintenance Watch Queue

Unmerged operational/networking enhancements proposed upstream on `AntelopeIO/spring` (`main` @ `e6a99f68b`) to track during Phases 1–4:

| Topic | Date / Author | Summary | Relevance to `antelope-rust` |
|---|---|---|---|
| Duplicate-peer connection guard | 2026-01-05 (`heifner`) | P2P: Do not attempt to establish a connection if a duplicate is already connected | Implement duplicate-peer connection deduplication in `antelope-node` P2P manager. |
| BP peer gossip disconnect | 2026-01-12 (`heifner`) | P2P: BP peer gossip disconnect | Review BP peer isolation policy in Phase 4 networking. |
| Separate transaction queue | 2026-02-02 (`heifner`) | Separate transaction queue | Design inspiration for separating incoming P2P trx queues from block/vote paths in `antelope-node`. |
| Paginated authorizer queries | 2026-07-21 (`pur3miish`) | Limit and paginate `get_accounts_by_authorizers` results | Apply pagination bounds on `chain_api` RPC queries to prevent memory spikes. |
| SHiP log repair tooling | 2026-08-26 (`heifner`) | `spring-util`: SHiP log inspection/repair/split/merge + `state-history-force-write` | Useful cross-reference for `hyperion-tools` SHiP log repair interoperability. |
