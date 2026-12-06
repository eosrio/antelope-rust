# Phase 5 Stage 1 — Block Production, Active Savanna Finalizer Voting & Multi-Node Testnet Verification

**Scope:** `eosrio/antelope-rust` Phase 5 Stage 1 (`main` @ `7abd1fd` + Phase 5 Stage 1, `0` new `unsafe`) anchored on pinned MIT `AntelopeIO/spring` `main` (`e6a99f68b67abc4d89fe716755b2e1394a4991f7`).

---

## 1. Architecture Delivered (Zero New `unsafe`)

| Crate / Module | Scope Delivered | Spring Reference (`e6a99f68b`) |
| --- | --- | --- |
| `crates/foundations/antelope-crypto/src/signer.rs` | Pure-Rust Base58 codec, `PrivateKey` (`K1`/`R1`, WIF `5...`, `PVT_K1_`, `PVT_R1_`), `SignatureProviderEntry` parser (`PUB=KEY:...` for ECDSA & `PUB_BLS_`, verifying `derived_pub == declared_pub`), line-oriented `--signature-provider-file` loader, redacted `Debug`, extensible `BlockSigner` trait + `LocalKeyStore` (single-key & multi-sig WTMsig `BlockSigningAuthority::V0`, rejecting wallet-only `EM`/`ED` keys). | `libraries/libfc/src/crypto/`, `plugins/signature_provider_plugin/` |
| `crates/core/antelope-finality/src/{qc.rs, header_state.rs, voting.rs}` | Dual-policy `AggregatingQc` (verify-before-aggregate, dual-voter alignment across active-Strong/pending-Weak transitions, atomic `received_qc` upgrades, 0-weight strong-voter bitset preservation); `SavannaBlockHeaderState::build_next_header_state`, `is_qc_claim_needed`, `finality_mroot_claim_for`, `fork_choice_key` (`(latest_qc_block_timestamp, timestamp, block_id)`), `is_better_fork_than`; `SB-04` restart FSI fast-forward (`has_voted = false` on startup). | `libraries/chain/qc.cpp:365-532`, `block_header_state.cpp:439-515`, `block_state.cpp:328-352`, `fork_database.cpp:68-75`, `finalizer.cpp:150-191` |
| `crates/core/antelope-chain/src/{exec.rs, host_adapter.rs, features.rs}` | `SavannaChainController::produce_block` (mandatory preactivated features, `onblock`, Level-2 RAII mempool packing under CPU/NET/deadline caps, `set_proposed_producers*` / `set_finalizers` diff emission, verified QC embedding, WTMsig `AdditionalBlockSignatures` ID 2 < `QuorumCertificate` ID 3 extension ordering, SHiP LIFO deltas, `BlockFinalityData`); `pop_head_block` reversible rollback; incoming header policy-diff verification; parent-timestamp & branch-strict protocol feature validation (`validate_header_activations_strict_set`, `validate_protocol_features_to_schedule`, `verify_block_body_integrity`); `commit_irreversible` failure rollback. | `libraries/chain/controller.cpp:489-515, 673-699, 3429-3496, 3942-3950, 4278-4304, 5382-5386, 5720-5730`, `transaction_context.cpp:883-900`, `webassembly/privileged.cpp:46-89` |
| `crates/node/antelope-node/src/{producer.rs, block_log.rs}` | `ProducerNodeConfig` (redacted `Debug`), `ProducerRuntimeOptions` / `ProducerRuntimeOptionsUpdate` (`#[serde(deny_unknown_fields)]`), bounded `PendingTrxPool` (count/byte caps, dedup, expiration pruning, popped-block reinsertion), bounded `SavannaForkTree` (body/header/feature pre-validation, `2,048` node / `128 MiB` cap, `get_qc_data` ancestor traversal, `SB-05` branch lockout, $O(N)$ `prune_irreversible`), `FinalizerVoterPool<FileSafetyStore>` + `SharedSafetyStore` (`SB-04` persist-before-vote & non-head strong-QC FSI fast-forward), `ForkDbStore::remove`. | `libraries/chain/controller.cpp:673-699, 4318-4324`, `fork_database.cpp:68-75`, `plugins/producer_plugin/producer_plugin.cpp:1875-1890` |
| `crates/node/antelope-node/src/{p2p.rs, p2p_server.rs, http_api.rs, node_runtime.rs, main.rs}` | Cancel-safe / timeout-resumable `P2pReadHalf` + full-duplex `P2pWriteHalf`; `GossipHub` unifying inbound + outbound peers with source-peer exclusion (zero gossip echo loops) and outbound `writer_task` death detection; pre-execution mempool dedup on writer thread; verified-only BLS vote relay (zero forged-vote amplification); atomic multi-block fork switching with per-block snapshotted `header_state`/`valid_state`, canonical-ancestry `BlockLog` flushing, and abandoned `fork_db` cleanup; opt-in `--enable-producer-api` (`403` default before `405` check, omitted from `get_supported_apis`, 6 `/v1/producer/*` endpoints); `antelope-node run` producer/finalizer CLI flags with redacted `Debug`. | `plugins/net_plugin/`, `plugins/producer_api_plugin/`, `plugins/producer_plugin/` |

---

## 2. Independent Adversarial Testing & Cold Verifier Findings Closed

Strict lane separation was maintained throughout verification: an isolated adversarial test agent (`0` `src/` edits) authored two new integration suites (`10` tests total), and an independent read-only Cold Verifier audited all modified/new files against `p:\spring` (`e6a99f68b`) across two full passes until reaching **`CLEAN — READY TO SHIP`**.

### Consensus, Safety, Security & Networking Defects Caught and Fixed Before Sign-Off
1. **Savanna `set_proposed_producers_ex` consensus fork** (caught by adversarial test `on_chain_set_finalizers_and_set_proposed_producers_ex_dual_policy_rotation`): `apply_block_with_sink` read post-header `applied.state.last_proposed_proposer_policy()` instead of pre-header `self.header_state`, and `host_adapter.rs` returned `-1` on duplicate schedule under Savanna instead of Spring's `u32::MAX` (`transaction_context.cpp:883-895`) with block-assembly deduplication (`controller.cpp:491-515, 3469-3479`). Also added incoming header `new_proposer_policy_diff` / `new_finalizer_policy_diff` validation (`controller.cpp:3942-3950`), verified against cryptographically signed forged-diff attack tests.
2. **Protocol feature `earliest_allowed_activation_time` timestamp fork** (Cold Verifier A1): switched `header_state.rs:1034`, `apply_block_with_sink`, and `produce_block` from child timestamp to parent block timestamp (`block_header_state.cpp:514`, `controller.cpp:5382-5386`), and isolated off-head fork feature validation from canonical reversible state via `FeatureSet::validate_header_activations_strict_set`.
3. **`SB-04` restart FSI fast-forward disabled after first restart** (Cold Verifier B1): `SavannaFinalityEngine::init_inner` previously initialized `has_voted = true` from disk; fixed to always initialize `has_voted = false` on startup (`finalizer.hpp:100`, `finalizer.cpp:167`) and invoke `maybe_update_fsi_from_block_qc` on accepted non-head blocks (`controller.cpp:4318-4324`). Pinned by `sb04_restart_fast_forwards_stale_safety_dat_from_strong_qc`.
4. **Fork-cache poisoning & non-atomic fork switching** (Cold Verifier A2/A3): `SavannaForkTree::insert_fork_candidate_checked` now verifies `verify_block_body_integrity` (`transaction_mroot` + wallet-key ban) and branch-local protocol feature activations strictly before caching; `SwitchRequired` snapshots per-block `(header_state, valid_state)`, removes abandoned blocks from `ForkDbStore`, walks canonical ancestry for `BlockLog` flushing, preserves atomic rollback if LIB did not advance, and gossips valid-prefix votes if LIB advanced before a failing suffix block. Pinned by `fork_cache_rejects_poisoned_body_and_config_redacts_secrets`.
5. **Dual-policy `AggregatingQc` received-QC mixing & 0-weight strong-voter BLS corruption** (Cold Verifier A4): stored `received_qc: Option<Qc>` atomically and gated `strong_votes` on non-zero `strong_bits`. Pinned by `zero_weight_strong_voter_and_atomic_dual_policy_received_qc`.
6. **Additional safety, hygiene, and DoS fixes** (Cold Verifier A5/A6/B2/C1–C5): `commit_irreversible` failure pops the reversible block; `/v1/producer/schedule_protocol_feature_activations` validates per `producer_plugin.cpp:1875-1890` and prunes peer-activated features before production; `ProducerNodeConfig` & `RunNodeArgs` redact `signature_providers` in `Debug`; `P2pReadHalf` tracks incremental header/payload offsets for true cancel/timeout safety; outbound `writer_task` death tears down and reconnects immediately; `GossipHub` excludes source peers; duplicate P2P/HTTP txs are filtered against `PendingTrxPool` before speculative WASM execution; `SavannaForkTree` bounds nodes/bytes (`2,048` / `128 MiB`), cleans `early_vote_order`, and prunes in $O(N)$.

---

## 3. Verification Summary

- **4-Node Live Loopback TCP P2P Savanna Testnet E2E (`adversarial_phase5_testnet_e2e.rs`, 5/5 PASS in 2.72s):**
  - 3 rotating scheduled producers + 3 active BLS12-381 finalizers + 1 SHiP v1 / HTTP observer connected over real loopback TCP P2P.
  - Verified end-to-end HTTP `POST /v1/chain/push_transaction` -> P2P gossip -> producer mempool inclusion -> block production -> peer consensus apply -> SHiP v1 WebSocket `get_blocks_result_v1` streaming (`block`, `traces`, LIFO `deltas`, `finality_data`).
  - Verified live wall-clock automatic slot production loop, real BLS12-381 voting -> strong/weak QCs -> 2-chain LIB advancement across all 4 nodes.
  - Verified competing fork switching, `SB-05` strong-QC branch lockout, zero forged-vote amplification, `safety.dat` crash-restart `SB-04` zero equivocation, and `--enable-producer-api` `403` default gating + `schedule_protocol_feature_activations` validation.
- **Core Production & Dual-Policy Rotation (`adversarial_phase5_production_and_qc.rs`, 5/5 PASS in 0.69s):**
  - WTMsig multi-sig (`K1` + `R1`) signing, extension ordering (ID 2 < ID 3), mandatory preactivated protocol feature activation, mempool failure isolation + CPU/NET budget deferrals + `pop_head_block`, mixed active-Strong/pending-Weak dual-policy QC alignment, full on-chain `set_finalizers` + `set_proposed_producers_ex(1, ...)` dual-policy & round-boundary rotation, and rejection of cryptographically signed forged header policy diffs.
- **Workspace Gates (all passing):**
  - `cargo fmt --all -- --check` — PASS
  - `cargo clippy --workspace --all-targets -- -D warnings` — PASS (`0` warnings)
  - `cargo check -p antelope-softfloat --target wasm32-unknown-unknown --features wasm-exports` — PASS
  - `cargo deny --all-features check` — PASS (`advisories ok, bans ok, licenses ok, sources ok`; `wasmtime` updated `51.0.0 -> 51.0.1`)
  - `cargo test --workspace --no-fail-fast` — **462 passed, 0 failed, 3 ignored across 72 suites** on Windows (`136` independent adversarial tests across `25` suites; `461` on Linux CI)
  - CI `privacy-scan` regex — `0` hits; `0` new `unsafe` code occurrences.

---

## 4. Remaining Open Gates Before Mainnet Production Rollout (Stage 2)

- **Multi-week real-network testnet block-production & finalizer soak** alongside Spring `nodeos` producers/finalizers (including mixed Rust/C++ BLS12-381 QC aggregation and live proposer/finalizer policy rotations).
- **External independent security & cryptography audit** (including zeroize-on-drop hardening for in-memory secret key buffers, format-0 `set_proposed_producers` key-point validation, speculative mid-slot `SB-05` abort, and end-of-slot production offset tuning).
- **KMS / HSM / NEAR MPC `BlockSigner` backend integration** and staged mainnet rollout strictly capped at `< 7/21` (`< 1/3`) finalizer stake share during initial production deployment.
