# Roadmap & Verification Status

See [`PLAN.md`](../PLAN.md) for the full design rationale, verification strategy, and six-phase engineering specification, plus independent audits [`review/07-progress-review.md`](../review/07-progress-review.md) and [`review/08-phase2-audit.md`](../review/08-phase2-audit.md).

## Phase Summary

| Phase | Focus | Stage | Key Verified Proof |
| --- | --- | --- | --- |
| **Phase 0** | Oracle & Viability Spikes | Core Complete | `8,807` mainnet contracts scanned; `1,534,565` SoftFloat C oracle checks (`0` diffs) |
| **Phase 1** | Finality Light Client | Code Complete · Soak Open | `4,900` live Savanna blocks / `4,841` BLS QCs across 3 chains; `1.36 GiB` snapshot `0` diffs |
| **Phase 2** | Validating Node & WASM VM | Core Complete · Corpus Open | `197/197` intrinsics, `174/174` vs. `eos-vm`, `5,000` live blocks replayed (`0` errors) |
| **Phase 3** | Compiled Tiers & DST | Stage 1 Complete | Wasmtime `Winch` + OOP `Cranelift` (`10.9x`), `MDBX`, `10,000/10,000` Savanna DST runs |
| **Phase 4** | Full Node, SHiP & Monitor | Live on Testnets | Live Alcor 200 ms & Telos shadowing (`550` blocks, `99` RPC checks, `0` diffs) |
| **Phase 5** | Block Production & Finalizer | Live 30/30 on Alcor | `30/30` consecutive rounds (`6,980+` produced blocks, `0` fork switches, `0.6–2.1 ms` build), live zero-missed-blocks hot-swap via `antelope-node drain`, 4-node Savanna E2E |

## Current Verification Snapshot

- **Live 200 ms Alcor Testnet:** Continuously syncing, finalizing, and producing **30/30 consecutive rounds** (`6,980+` locally produced blocks, `87,300+` strong QCs, `0.61 ms` avg local block production, **`0.67 ms` (`666 µs`) Track P2 remote block apply `p50`**, `4.66 MiB` live OOP Cranelift `.aclr` `eosio` contract) alongside Spring `v1.2.2`, plus **36/36** live VM differential checks matching Spring bit-for-bit (`action_mroot`, tables, single-byte `ram_usage`, runtime traps, and invalid-WASM rejections), verified `0.5s` dirty-kill / torn-file crash recovery, and live zero-missed-blocks binary hot-swap via `antelope-node drain`.
- **Workspace Test Suite:** `750+` passing tests across `100+` suites in the `22`-crate workspace (`0` failures), including Track P7 `antelope-light-wasm` & HTTP->WASM light-proof E2E, Track P6 Modern Profile `(0, 1)` `ed25519_verify`/`schnorr_bip340_verify`/`p256_verify` host intrinsics plus hardened companion `antelope-mpc` multi-process threshold signing (2-round Pedersen DKG, proactive resharing, 3-round OT ECDSA with active identifiable abort, 2-round FROST Ed25519, 1-round BLS12-381 CKD, encrypted `ChaCha20-Poly1305` vaults, forward-secret `AMPC01` TCP mesh, and Spring `(0, 0)` `mpc.signer.wasm` verified live on Alcor Testnet + Ethereum Sepolia + Solana Devnet), multi-TB stride-segmented & Spring-compatible storage (`native-v2` 64-block columnar Zstd, drop-in `spring` `blocks.log` v1–v3 + 3-catalog `state-history/`, zero-copy `hybrid`, offline SHA-256-verified `blocks repack` / `ship repack`, and zero-RAM `BlockLog` index; see [`docs/storage.md`](./storage.md)), RAM/CPU optimization surge (`256 MiB -> 33 MiB` `Tiered` Wasmtime pooling, immediate Winch drop on Cranelift promotion, bounded `128`-cap `O(1)` LRU contract cache, coalesced 25-block `fork_db.persist()`, 64-block disk-backed SHiP hot RAM, and off-thread `antelope-ship-writer`), Track P4 MVCC watermark scanning, `RollingSha256CommitmentHook`, `ADEP` v1 `[deep_api]` server/client, pipelined native `[wormdb]` `WormWire v1` push sink, graceful producer drain & finalizer pause E2E, Track P2 DB fast-path, off-thread `PreRecoveryPool`, BLS12-381 G2 subset proof, Spring RPC error parity, `ForkDbStore` crash-recovery suites, CNSA 2.0 PQC crypto/transport/finality/authority suites, `29` `antelope-playground` E2E tests, and `33`-case triple-tier local VM lockstep (`Wasmi == Winch == Cranelift`).
- **CI Gates (8/8):** `fmt`, `clippy -D warnings`, `test --workspace`, `wasm32-softfloat`, `wasm32-light-client`, `SoftFloat C Oracle & Berkeley TestFloat`, `cargo-deny` (`0` advisory ignores, `eos-vm`/`wasmer`/`openssl-sys` banned), and `privacy-scan`.

---

## Strategic Feature Tracks

In accordance with [`PLAN.md`](../PLAN.md) **Non-Goal #2**, no consensus rules diverge on existing Antelope chains before Phase 2–5 Spring equivalence gates close. Non-fork operational features ship immediately; chain-level protocol extensions remain cleanly gated behind `ChainSpec::extensions`, versioned `ProtocolFeature` digests, and Modern Execution Profile `(0, 1)`.

| Track | Strategic Track | Status | Scope & Key Deliverables | Reference |
| --- | --- | --- | --- | --- |
| **Track P1** | **Post-Quantum Crypto-Agility (CNSA 2.0)** | **Shipped** *(on `pq-devnet`)* | Stage 0 zero-fork pure-Rust `rustls` hybrid `X25519MLKEM768` TLS 1.3 + `ML-DSA-87` signed artifact manifests (`antelope-node snapshot sign/verify`) + `keygen --type mldsa/lms`; Stage 1 `PUB_MLDSA_`/`PUB_LMS_` primitives, `PQ_SIGNATURES` hybrid `K1 + ML-DSA-87` & 2-of-3 WTMsig authorities, and gated `mldsa_verify`/`lms_verify` host intrinsics; Stage 2 `PQ_SAVANNA_FINALITY` (`SB-04` `safety.dat` v2 monotonic LMS leaf tracking, `PqQc` `SB-01`/`SB-02` verification, BLS→ML-DSA-87 & BLS→LMS dual-policy hot-swap + 21-finalizer DST on isolated `specs/pq-devnet.toml`). | [PQC CNSA 2.0 Migration Architecture](./research/pqc-cnsa2-migration.md) |
| **Track P2** | **Performance & Spring Parity** | **Shipped** | Batched/deduped `MDBX` LIB commits (`-94%` flush), `engine = "tiered"` + `SoftwareBoundsGuard`, zero-alloc stack-key `ChainState` + `ApplyHostBackend` (`45.8 µs` `db-ins` parity / `41.4 µs` `db-iget` `20%` faster vs. Spring OC), off-thread `PreRecoveryPool` (**`38,411–38,542 tx/s`**), BLS12-381 G2 subset proof (**`17.7 µs`**, **`69.7×`** speedup, live Alcor remote `p50` **`1.89 → 0.67 ms`** & `header_qc` **`976 → 284 µs`**), canonical Spring `exceptions.hpp` RPC error codes (`3000000`–`3200006`), and self-healing dirty-kill / torn-file crash recovery (`ForkDbStore::open_or_recover`). | [Head-to-Head vs. Spring v1.2.2](./research/spring-vs-rust-performance.md) · [Compiled Tiers Benchmark](./research/phase3-compiled-tiers-bench.md) |
| **Track P2.5** | **Multi-TB Storage & RAM/CPU Surge** | **Shipped** | Four zero-`unsafe` storage modes (`native-v2` 64-block columnar Zstd stride segments achieving ~11–12× block and ~21–30× SHiP shrinkage vs. uncompressed / ~4–6× vs. single-block zlib, drop-in `spring` `blocks.log` v1–v3 + 3-catalog `state-history/` with `zlib_level 0..=9`, zero-copy `hybrid` migration via `hybrid_cutoff.toml`, and `native-v1`), `O(1)` startup & segment pruning, cross-FS `archive_dir` cold tiering, `.antelope.lock` single-writer guard, zero-RAM `BlockLog` index (`block_id[0..4]` BE), offline SHA-256-verified `blocks repack` & `ship repack` CLIs, lean `Tiered` Wasmtime pooling (`256 MiB → 33 MiB` slab cap, `-87.1%`), immediate Winch drop on Cranelift promotion, bounded `128`-cap `O(1)` LRU contract cache, coalesced 25-block `fork_db.persist()`, `64`-block disk-backed SHiP hot RAM, and off-thread `antelope-ship-writer`. | [Multi-TB Storage & Efficiency Guide](./storage.md) · [APIs, SHiP & Monitor](./apis-and-monitoring.md) |
| **Track P3** | **AI-Native Smart Contract Playground** | **Shipped** | Zero-CDT `#![no_std]` Rust SDK + `//@abi` ABI 1.2 synthesizer + `.wat` / C++ CDT / raw WASM compiler, deterministic Savanna sandbox with instant time-travel snapshots, ABI-decoded before→after state diffs, lazy live RPC state forking, in-process invariant fuzzer with counterexample shrinking, 15-tool stdio MCP server, and embedded Human Mission-Control WebUI (`serve`, `mcp`, `compile`, `demo`). | [AI Contract Playground Guide](./playground.md) · [WASM VM & Conformance](./vm-and-conformance.md) |
| **Track P4** | **WormDB Deep API & `DeltaSink` Pipeline** | **Shipped** | Zero-contention single-RO-txn MVCC watermark bulk scanning (`scan_prefix_at_watermark` / `scan_contract_kv_at_watermark` on `MdbxBackend`/`RedbBackend`/`MemBackend` via `Arc<B>`), composable Layer-2 `DeltaFilter` / `FanoutDeltaSink` / `RollingSha256CommitmentHook`, rollback-aware Layer-4 `DeepBlockEvent` hooks with zero hot-path overhead when disabled, generic `ADEP` v1 binary TCP server + async `DeepApiClient` SDK (`[deep_api]` with gapless LIB → `lib + 1` handoff, credit backpressure, and optional `rs_abieos` ABI decoding), pipelined native non-blocking `WormWire v1` (`"WW"`) push sink (`[wormdb]` in `kv`/`exec`/`kv_and_exec` modes), live browser showcase console, and 13 Prometheus `/metrics` series. | [Deep API & WormDB Guide](./deep-api.md) · [Architecture](./architecture.md) |
| **Track P4.5** | **Zero-Missed-Blocks Graceful Drain & Finalizer Pause** | **Shipped & Live** | Schedule-aware `/v1/producer/{drain,drain_status,pause_finalizer,resume_finalizer}` HTTP endpoints and `antelope-node drain` CLI enabling clean round-end draining, quiet-window detection, live BLS finalizer vote suppression with FSI QC fast-forward, and zero-missed-blocks rolling upgrades. | [Block Production & Finalizer Guide](./block-production.md) |
| **Track P5** | **Native `[ha_mesh]` Producer/Finalizer Failover & Threshold BLS (DVT)** | **Shipped** *(Phase 1 & 2)* | **Phase 1:** WireGuard-style pinned-Ed25519 + ephemeral-X25519 ChaCha20-Poly1305 `[ha_mesh]` connecting same-account nodes (`2` producers + `1` ~8 MiB stateless `antelope-node witness`, or `3` producers) with NAT/firewall bidirectional dial fallback & deterministic link deduplication, atomic-`fsync` `ha_state.dat` monotonic epoch fencing + lock-free hardware-clock `HaSigningGate` (`HA-01`/`HA-02`), synchronous quorum-ACK `safety.dat` (`SB-04`) replication (`HA-03`), `GET /v1/ha/status`, `POST /v1/ha/handoff`, Prometheus `antelope_ha_*` metrics, and `antelope-node ha keygen/status/handoff`. **Phase 2:** Horcrux-style `t-of-n` Threshold BLS12-381 DVT (`bls_threshold.rs` Shamir/Feldman split, dealerless 2-round DKG, Lagrange G2 combination, Spring-exact `PUB_BLS_`/`SIG_BLS_` PoP, `FinalizerVoteSigner` seam, per-cosigner independent `SB-04` `safety.dat` enforcement on standbys & witness making single-node equivocation cryptographically impossible, and `ha threshold-keygen/threshold-verify`). | [Block Production & Finalizer Guide](./block-production.md) |
| **Track P6** | **NEAR MPC / Chain Signatures** | **Shipped** *(TDX Enclave Attestation Pending)* | **Shipped (Modern Profile `(0, 1)` intrinsics + hardened `antelope-mpc` companion network + Spring `(0, 0)` `mpc.signer.wasm`):** Feature-gated (`ModernCryptoV1`) `ed25519_verify` (RFC 8032), `schnorr_bip340_verify` (BIP-340), and `p256_verify` (NIST P-256, either `s`; also enabled by an exact `custom_intrinsics` entry, see [`p256-verify.md`](./p256-verify.md)) intrinsics; zero-fork `contracts/mpc-signer` (`21.6 KiB` Spring `(0, 0)` WASM with dual `env.k1_recover` verification, `OnChainSignReceipt` return values, Mode 1 inline callback & Mode 2 off-chain fetch); hardened multi-process `antelope-mpc` (`peer-keygen` / `node --config`) with mutually authenticated forward-secret `AMPC01` TCP mesh, encrypted `ChaCha20-Poly1305` share vaults, 2-round Pedersen DKG + proactive refresh (`GHSA-wgq8-vr6r-mqxm` guarded), single-use pairwise 1-of-16 OT Beaver triples + 3-round ECDSA with active identifiable abort, 2-round FROST Ed25519, 1-round BLS12-381 CKD, embedded `SavannaMpcObserver`, and Ethereum EIP-1559 / Solana tx builders — verified live on Alcor Testnet (`sign` -> `SavannaActionProof` -> `respond` dual `k1_recover` + `cancelreq`), Ethereum Sepolia RPC, and Solana Devnet (`sigVerify: true` under live 2-of-3 node-kill failover + vault restart + refresh). **Pending (mainnet enclave hardening):** Intel TDX / `dstack` remote hardware attestation & enclave provisioning for production committees. | [NEAR MPC Integration Study](./research/near-mpc-integration.md) |
| **Track P7** | **In-Browser WASM Light Client** | **Shipped** | Zero-`unsafe` `antelope-light-wasm` compiling `antelope-primitives`, `antelope-crypto`, and `antelope-finality` to `wasm32-unknown-unknown` (`1,005.1 KiB` raw / `354.8 KiB` gzipped `wasm-release`), typed `@eosrio/antelope-light-client` TypeScript/ESM SDK (Browser/Node/Bun), lock-minimal `antelope-node` light-proof HTTP routes (`/v1/chain/{get_block_header,get_light_bootstrap,get_action_proof}` backed by 512-block `LightProofCache`), two-step `SavannaActionProof` + Track P1 `ML-DSA-87`/`LMS` verification, and 4-view interactive browser verifier published on GitHub Pages. | [WASM Light Client Guide](./light-client.md) · [Phase 1 Light Client Report](./research/phase1-light-client.md) |

---

## Pending Mainnet-Readiness & Verification Gates

Before staged `< 7/21` mainnet rollout, remaining verification, bare-metal hardening, and audit gates are grouped into four workstreams:

1. **Cross-Chain Equivalence & Replay Corpus:** Live `nodeos` snapshot-to-snapshot ($S_1 \to \text{replay} \to S_2'$ vs. `nodeos` $S_2$) and live SHiP stream byte comparison across Vaulta, Telos, and Alcor (paired with `eosrio/fleet-router` dual-client shadow hooks in [`UPSTREAM-BACKLOG.md`](./UPSTREAM-BACKLOG.md)); project-hosted `--finality-data-history` multi-million-block historical replay corpus & triple-tier lockstep (`wasmi == Winch == Cranelift`) gate; multi-week continuous tip & finalizer-policy-rotation soak across 2+ public chains.
2. **Bare-Metal Linux & Network Hardening:** Bare-metal Linux `x86_64` & `aarch64` Winch/Cranelift + mainnet-scale MDBX profiling (`200 ms` / `500 ms`); multi-day production HTTP/P2P/SHiP load soak (adversarial P2P duplicate-peer `PeerRegistry` dedup, priority consensus/tx queues, BP tx isolation, crash-safe on-disk SHiP archive `[ship].dir`, paginated `get_accounts_by_authorizers`, and HTTP abuse hardening suites are shipped & passing).
3. **High-Availability Signing & Rollout:** Track P5 `[ha_mesh]` quorum failover + Threshold BLS12-381 (`2-of-3`) / KMS `BlockSigner` integration, followed by staged `< 7/21` mainnet producer rollout.
4. **Security & Governance Sign-Off:** Human review of the 3 narrowly scoped Phase 3 `unsafe` boundaries (`oop_compiler.rs`, `scoped_host.rs`, `mdbx_backend.rs`), formal trait-freeze sign-off, and external independent security & cryptography audit.

---

## Detailed Phase Checklists

### Phase 0 · Oracle & Viability Spikes

- [x] Mainnet bytecode census across 6 public chains (`8,807` contracts, `258.5M` instructions; [census report](./research/phase0-mainnet-bytecode-census.md))
- [x] Wasmtime Winch viability probe (`1,200/1,200` epoch interrupts across Linux, Windows & macOS `aarch64`; [probe report](./research/spike-02-winch-probe.md))
- [x] Pure-Rust SoftFloat 3e verified in Linux CI against pinned BSD-3 `berkeley-softfloat-3` + `45` Berkeley TestFloat suites (`1,534,565` checks, `0` divergences; [oracle report](./research/phase0-softfloat-oracle.md))
- [x] `Mem` vs. `redb 5.0` vs. `MDBX` hybrid storage benchmarks ([storage report](./research/spike-04-storage-bench.md)) and bare-metal Spring CPU profile targets ([profile report](./research/phase0-cpu-profile-targets.md))
- [ ] Formal human Phase 0.5 trait-freeze sign-off and Linux `aarch64` bare-metal Winch run
- [ ] Project-hosted replay corpus archive with `--finality-data-history`

### Phase 1 · Finality Light Client

- [x] Spring-exact `fc::raw` codecs, ECDSA K1/R1/WebAuthn/Ed25519 + BLS12-381 `_NUL_` cryptography
- [x] $O(N)$ `FinalityCore`, dual-policy QC verifier (`SB-01`/`SB-02`/`SB-05`), and crash-safe `FileSafetyStore` (`SB-04`)
- [x] Strict 25-section Spring v8 snapshot comparator & streaming writer (`1.36 GiB` / `17.99M` rows byte-identical round-trip at `16.8 MiB` peak RSS; [round-trip report](./research/phase1-snapshot-roundtrip.md))
- [x] Pure-Rust `rustls` fork-aware P2P `light-client` (`4,900` live blocks / `4,841` real BLS12-381 QCs across Vaulta, Telos & Telos Testnet, `0` errors; [light-client report](./research/phase1-light-client.md))
- [ ] Multi-week continuous tip soak across 2+ public chains covering live finalizer policy rotations

### Phase 2 · Validating Node & Deterministic VM

- [x] 25-table `ChainState` (`MemBackend`, `RedbBackend`, `MdbxBackend`) with flat 3-level nested RAII undo, bounded WAL spillover, exact Spring RAM billing, and `diffs = 0` live snapshot load/export
- [x] Clean-room `(0,0)` WebAssembly 1.0 MVP validator (`0` `eos-vm` code, `174/174` vs. out-of-process `eos-vm` over `ANCR` v1), collision-free rewriter, and pooled `wasmi 2.0.5` (`24–70x` VM-entry speedup; [perf report](./research/phase2-stage2-perf-report.md))
- [x] `197/197` pure-Rust `env.*` host intrinsics (`0` `unsafe`), streaming `FcSha256Writer`, Layer 4 `DeltaSink` (`19` SHiP tables in exact Spring 3-phase LIFO order + `index256` half-reversal), and `ChainSpec`-gated Alcor 200 ms / 30-round `EM`/`ED` keys
- [x] Live `telos-testnet` replay verified over `2,050–5,000` consecutive Savanna blocks (`0` errors) + `203.1 KiB` offline CI golden fixture; all validated findings from Audits #07 and #08 closed
- [ ] Live `nodeos` snapshot-to-snapshot ($S_1 \to \text{replay} \to S_2'$ vs. `nodeos` $S_2$) and live SHiP stream byte comparison across Vaulta, Telos, and Alcor
- [ ] Multi-million-block historical corpus replay gate

### Phase 3 · Compiled Tiers, MDBX & Savanna DST

- [x] Wasmtime `51.0` Winch baseline (Approach B in-module `antelope-softfloat`, pooled `Store`, per-thread epoch interruption, `wasmi` `memory.grow(-1)` fallback)
- [x] Out-of-process Cranelift optimizing compiler (`antelope-cranelift-compiler`, `.aclr` cache, automatic Winch fallback; `10.9x` FP / `6.5x` memory speedup over `wasmi`; [bench report](./research/phase3-compiled-tiers-bench.md))
- [x] `LockstepEngine` parity (`wasmi == Winch` across `2,050` live `telos-testnet` blocks / `2,149` actions, `0` divergences; `antelope-vm-suite` `33/33` triple-tier local & `36/36` live Alcor Testnet vs. Spring `v1.2.2`)
- [x] Tuned `MdbxBackend` (`2.54x` faster load, `4.14x` faster export, `24.5%` smaller than `redb` on `2.32M`-row `proton-testnet`, `0` diffs)
- [x] Concrete `SavannaFinalityEngine` verified over `10,000/10,000` deterministic 21-finalizer DST fault campaigns (`0` conflicting finalizations)
- [ ] Multi-million-block lockstep corpus replay and bare-metal Linux 200 ms / 500 ms mainnet-scale MDBX profiling
- [ ] Human security review of the 3 narrowly scoped Phase 3 `unsafe` boundaries (`oop_compiler.rs`, `scoped_host.rs`, `mdbx_backend.rs`)

### Phase 4 · Full Node, SHiP v1 & Operator Monitor

- [x] Zero-RAM-index multi-TB `BlockLog` (`native-v2` 64-block columnar Zstd stride segments, drop-in `spring` `blocks.log` v1–v3, zero-copy `hybrid`, and `native-v1`), `O(1)` startup & cross-FS `archive_dir` cold tiering, `.antelope.lock` single-writer safety, offline SHA-256-verified `blocks repack` / `ship repack` CLIs, coalesced 25-block `ForkDbStore` persistence, and strict TOML `--config` ([storage guide](./storage.md))
- [x] Rate-limited `SB-06`-capped Antelope binary P2P server + full-duplex sync-to-live handshake, shared inbound/outbound `PeerRegistry` duplicate-`node_id` deduplication, priority consensus vs. bounded tx outbound queues, and BP tx gossip isolation (`[p2p].suppress_tx_gossip` / `tx_isolated_peers`)
- [x] Off-thread `rs_abieos` HTTP/1.1 Chain & Producer API (38 endpoints including light-proof `/v1/chain/{get_block_header,get_light_bootstrap,get_action_proof}`, paginated `/v1/chain/get_accounts_by_authorizers`, graceful drain & finalizer pause, plus hardened HTTP abuse guards) and pure-Rust RFC 6455 SHiP v1 WebSocket server (off-thread `antelope-ship-writer`, `64`-block disk-backed hot RAM window, selective `ShipStreamMask` reads, `BlockLookup` fallback for Spring mode, per-stream hot-path toggles, `native-v2`/`spring`/`hybrid`/`native-v1` on-disk archives, and `retain_blocks = "unlimited"`)
- [x] Embedded read-only Monitor WebUI (`/` + SSE + `/api/snapshot` + 41 Prometheus `/metrics` series)
- [x] Live verification on `telos-testnet` (`shadow`: `550` consecutive Savanna blocks, `99` RPC cross-checks vs. Spring `v1.4.1`, `0` divergences; [shadow report](./research/phase4-shadow-report.md)) and continuous live Alcor Testnet (`200 ms`) operation
- [x] Full Spring-compatible RPC error-code fidelity (`3000000`–`3200006` `fc::exception` parity) and empirical dirty-kill / torn-write crash recovery (`ForkDbStore::open_or_recover` + `BlockLog` + atomic CoW `MDBX`)
- [ ] Multi-month continuous tip shadowing beside `nodeos` across multiple public chains with daily snapshot & SHiP byte comparison
- [ ] Multi-day production bare-metal HTTP/P2P/SHiP soak (adversarial unit/integration abuse suites complete)

### Phase 5 · Production & Staged Rollout

- [x] Trait-based `BlockSigner`, redacted `LocalKeyStore` (`WIF`, `PVT_K1_`, `PVT_R1_`, `PVT_BLS_`, WTMsig multi-sig), and pure-Rust CSPRNG `antelope-node keygen`
- [x] Dual-policy `AggregatingQc`, `SavannaChainController::produce_block` with zero-spike deferred LIB commits, and Spring-exact `produce_time_offset_us` / `last_block_time_offset_us` (`5 ms` scheduler tick)
- [x] Multi-branch `SavannaForkTree` (`SB-05`), `FinalizerVoterPool<FileSafetyStore>` with live-only voting guard (`SB-04`), source-excluding `GossipHub`, opt-in `/v1/producer/*` control APIs, and zero-missed-blocks `antelope-node drain` graceful upgrade
- [x] 4-node live loopback TCP P2P Savanna testnet E2E ([production report](./research/phase5-production-report.md)) and live mixed Rust/Spring Alcor Testnet (`200 ms`) block production & Savanna BLS finalizer voting achieving **30/30 consecutive rounds** (`6,980+` blocks produced, `0` fork switches)
- [ ] Multi-week mixed Rust/Spring Savanna finalizer voting & policy-rotation soak across 2+ public testnets
- [ ] External independent security & cryptography audit
- [ ] Track P5 `[ha_mesh]` DVT / KMS `BlockSigner` integration and staged `< 7/21` mainnet rollout

---

## Safety, Privacy & Licensing Rules

- **License & Provenance:** MIT ([`LICENSE`](../LICENSE)). Reference C++ provenance is pinned exclusively to MIT-licensed `AntelopeIO/spring` `main` (`e6a99f68b`) plus MIT-licensed community fork fixes ([`provenance.toml`](../provenance.toml)). Required BSD-3-Clause (Berkeley SoftFloat 3e) and NCSA/Apache-2.0-with-LLVM-exception (`compiler-rt`) notices are preserved in [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md).
- **Banned Dependencies:** `eos-vm*`, Wasmer, `openssl-sys`, and BUSL-1.1/BSL crates are banned in [`deny.toml`](../deny.toml).
- **No Private Infrastructure Data:** Never commit private hostnames, RFC1918/Tailscale IPs, internal ports, local filesystem paths, snapshots, or signing keys (enforced in CI by `privacy-scan`).
