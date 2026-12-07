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
| **Phase 5** | Block Production & Finalizer | Live 30/30 on Alcor | `30/30` consecutive rounds (`0` fork switches, `0.6–2.1 ms` build), 4-node Savanna E2E |

## Current Verification Snapshot

- **Live 200 ms Alcor Testnet:** Continuously syncing, finalizing, and producing **30/30 consecutive rounds** (`0` fork switches, `0.6–2.1 ms` per-block build latency) alongside Spring `v1.2.2`, plus **36/36** live VM differential checks matching Spring bit-for-bit (`action_mroot`, tables, single-byte `ram_usage`, runtime traps, and invalid-WASM rejections).
- **Workspace Test Suite:** `476` passing tests on Windows (`475` on Linux; 1 Windows-only durability test) across `56` suites, including `136+` adversarial tests and `33`-case triple-tier local VM lockstep (`Wasmi == Winch == Cranelift`).
- **CI Gates (7/7):** `fmt`, `clippy -D warnings`, `test --workspace`, `wasm32-softfloat`, `SoftFloat C Oracle & Berkeley TestFloat`, `cargo-deny` (`0` advisory ignores, `eos-vm`/`wasmer`/`openssl-sys` banned), and `privacy-scan`.

---

## Phase 0 · Oracle & Viability Spikes

- [x] Mainnet bytecode census across 6 public chains (`8,807` contracts, `258.5M` instructions; [census report](./research/phase0-mainnet-bytecode-census.md))
- [x] Wasmtime Winch viability probe (`1,200/1,200` epoch interrupts across Linux, Windows & macOS `aarch64`; [probe report](./research/spike-02-winch-probe.md))
- [x] Pure-Rust SoftFloat 3e verified in Linux CI against pinned BSD-3 `berkeley-softfloat-3` + `45` Berkeley TestFloat suites (`1,534,565` checks, `0` divergences; [oracle report](./research/phase0-softfloat-oracle.md))
- [x] `Mem` vs. `redb 5.0` vs. `MDBX` hybrid storage benchmarks ([storage report](./research/spike-04-storage-bench.md)) and bare-metal Spring CPU profile targets ([profile report](./research/phase0-cpu-profile-targets.md))
- [ ] Formal human Phase 0.5 trait-freeze sign-off and Linux `aarch64` bare-metal Winch run
- [ ] Project-hosted replay corpus archive with `--finality-data-history`

## Phase 1 · Finality Light Client

- [x] Spring-exact `fc::raw` codecs, ECDSA K1/R1/WebAuthn/Ed25519 + BLS12-381 `_NUL_` cryptography
- [x] $O(N)$ `FinalityCore`, dual-policy QC verifier (`SB-01`/`SB-02`/`SB-05`), and crash-safe `FileSafetyStore` (`SB-04`)
- [x] Strict 25-section Spring v8 snapshot comparator & streaming writer (`1.36 GiB` / `17.99M` rows byte-identical round-trip at `16.8 MiB` peak RSS; [round-trip report](./research/phase1-snapshot-roundtrip.md))
- [x] Pure-Rust `rustls` fork-aware P2P `light-client` (`4,900` live blocks / `4,841` real BLS12-381 QCs across Vaulta, Telos & Telos Testnet, `0` errors; [light-client report](./research/phase1-light-client.md))
- [ ] Multi-week continuous tip soak across 2+ public chains covering live finalizer policy rotations

## Phase 2 · Validating Node & Deterministic VM

- [x] 25-table `ChainState` (`MemBackend`, `RedbBackend`, `MdbxBackend`) with flat 3-level nested RAII undo, bounded WAL spillover, exact Spring RAM billing, and `diffs = 0` live snapshot load/export
- [x] Clean-room `(0,0)` WebAssembly 1.0 MVP validator (`0` `eos-vm` code, `174/174` vs. out-of-process `eos-vm` over `ANCR` v1), collision-free rewriter, and pooled `wasmi 2.0.5` (`24–70x` VM-entry speedup; [perf report](./research/phase2-stage2-perf-report.md))
- [x] `197/197` pure-Rust `env.*` host intrinsics (`0` `unsafe`), streaming `FcSha256Writer`, Layer 4 `DeltaSink` (`19` SHiP tables in exact Spring 3-phase LIFO order + `index256` half-reversal), and `ChainSpec`-gated Alcor 200 ms / 30-round `EM`/`ED` keys
- [x] Live `telos-testnet` replay verified over `2,050–5,000` consecutive Savanna blocks (`0` errors) + `203.1 KiB` offline CI golden fixture; all validated findings from Audits #07 and #08 closed
- [ ] Live `nodeos` snapshot-to-snapshot ($S_1 \to \text{replay} \to S_2'$ vs. `nodeos` $S_2$) and live SHiP stream byte comparison across Vaulta, Telos, and Alcor
- [ ] Multi-million-block historical corpus replay gate

## Phase 3 · Compiled Tiers, MDBX & Savanna DST

- [x] Wasmtime `51.0` Winch baseline (Approach B in-module `antelope-softfloat`, pooled `Store`, per-thread epoch interruption, `wasmi` `memory.grow(-1)` fallback)
- [x] Out-of-process Cranelift optimizing compiler (`antelope-cranelift-compiler`, `.aclr` cache, automatic Winch fallback; `10.9x` FP / `6.5x` memory speedup over `wasmi`; [bench report](./research/phase3-compiled-tiers-bench.md))
- [x] `LockstepEngine` parity (`wasmi == Winch` across `2,050` live `telos-testnet` blocks / `2,149` actions, `0` divergences; `antelope-vm-suite` `33/33` triple-tier local & `36/36` live Alcor Testnet vs. Spring `v1.2.2`)
- [x] Tuned `MdbxBackend` (`2.54x` faster load, `4.14x` faster export, `24.5%` smaller than `redb` on `2.32M`-row `proton-testnet`, `0` diffs)
- [x] Concrete `SavannaFinalityEngine` verified over `10,000/10,000` deterministic 21-finalizer DST fault campaigns (`0` conflicting finalizations)
- [ ] Multi-million-block lockstep corpus replay and bare-metal Linux 200 ms / 500 ms mainnet-scale MDBX profiling
- [ ] Human security review of the 3 narrowly scoped Phase 3 `unsafe` boundaries (`oop_compiler.rs`, `scoped_host.rs`, `mdbx_backend.rs`)

## Phase 4 · Full Node, SHiP v1 & Operator Monitor

- [x] Crash-safe indexed `BlockLog` + `ForkDbStore` with instant persistent resume and strict TOML `--config`
- [x] Rate-limited `SB-06`-capped Antelope binary P2P server + full-duplex sync-to-live handshake
- [x] Off-thread `rs_abieos` HTTP/1.1 Chain & Producer API (28 endpoints) and pure-Rust RFC 6455 SHiP v1 WebSocket server (`finality_data_history`)
- [x] Embedded read-only Monitor WebUI (`/` + SSE + `/api/snapshot` + 28 Prometheus `/metrics` series)
- [x] Live verification on `telos-testnet` (`shadow`: `550` consecutive Savanna blocks, `99` RPC cross-checks vs. Spring `v1.4.1`, `0` divergences; [shadow report](./research/phase4-shadow-report.md)) and continuous live Alcor Testnet (`200 ms`) operation
- [ ] Multi-month continuous tip shadowing beside `nodeos` across multiple public chains with daily snapshot & SHiP byte comparison
- [ ] Full Spring-compatible RPC error-code fidelity polish and HTTP/P2P load & abuse testing

## Phase 5 · Production & Staged Rollout

- [x] Trait-based `BlockSigner`, redacted `LocalKeyStore` (`WIF`, `PVT_K1_`, `PVT_R1_`, `PVT_BLS_`, WTMsig multi-sig), and pure-Rust CSPRNG `antelope-node keygen`
- [x] Dual-policy `AggregatingQc`, `SavannaChainController::produce_block` with zero-spike deferred LIB commits, and Spring-exact `produce_time_offset_us` / `last_block_time_offset_us` (`5 ms` scheduler tick)
- [x] Multi-branch `SavannaForkTree` (`SB-05`), `FinalizerVoterPool<FileSafetyStore>` with live-only voting guard (`SB-04`), source-excluding `GossipHub`, and opt-in `/v1/producer/*` control APIs
- [x] 4-node live loopback TCP P2P Savanna testnet E2E ([production report](./research/phase5-production-report.md)) and live Alcor Testnet (`200 ms`) block production achieving **30/30 consecutive rounds** alongside Spring `v1.2.2` with `0` fork switches
- [ ] Live mixed Rust/Spring Savanna finalizer voting & QC aggregation soak on public testnet
- [ ] External independent security & cryptography audit
- [ ] KMS / MPC `BlockSigner` integration and staged `< 7/21` mainnet rollout

---

## Post-Equivalence Priority Tracks

In accordance with [`PLAN.md`](../PLAN.md) **Non-Goal #2**, no consensus rules diverge on existing Antelope chains before Phase 2–5 Spring equivalence gates close. Once production equivalence is verified (and immediately for zero-fork operational hardening such as Stage 1 post-quantum TLS and artifact signing), roadmap execution advances across six prioritized strategic tracks gated cleanly behind `ChainSpec::extensions`, versioned `ProtocolFeature` digests, and Modern Execution Profile `(0, 1)`:

| Priority | Strategic Track | Scope & Key Deliverables | Reference |
| --- | --- | --- | --- |
| **Track P1** | **Post-Quantum Crypto-Agility (CNSA 2.0)** | Immediate Stage 1 zero-fork hardening (`rustls` hybrid `X25519MLKEM768`, `ML-DSA-87` release/snapshot signing), followed by `PQ_SIGNATURES` (`PUB_MLDSA_`/`SIG_MLDSA_`, `mldsa_verify`, hybrid `K1 + ML-DSA-87` `updateauth` & 2-of-3 WTMsig BP headers), `PQ_SAVANNA_FINALITY` (CNSA 2.0 `LMS/HSS`/`XMSS` over `SB-04` `safety.dat` v2 or stateless `ML-DSA-87` via zero-pause dual-policy hot-swap), and Stage 4 classical deprecation — driven by the Dec 2, 2026 CISA/NSA/ONCD Joint Statement and NSA Article 4662430 (2027 CNSA 2.0 targets). | [PQC CNSA 2.0 Migration Architecture](./research/pqc-cnsa2-migration.md) |
| **Track P2** | **Performance & Spring Parity** | Head-to-head bare-metal Linux benchmarking against Spring (`eos-vm-jit`, `eos-vm-oc`, `chainbase`), multi-million-block replay & MDBX commit optimization on `500 ms` and `200 ms` chains, parallel signature/QC verification tuning, and full Spring-compatible RPC error-code fidelity. | [Compiled Tiers Benchmark](./research/phase3-compiled-tiers-bench.md) · [Shadow Report](./research/phase4-shadow-report.md) |
| **Track P3** | **AI-Native Smart Contract Playground** | Zero-setup deterministic local simulation sandbox (`MemBackend` + instant snapshot fork + `LockstepEngine` trace/RAM diffing + ABI/agent tooling) allowing developers and AI coding workflows to author, fuzz, and verify Antelope WASM contracts in milliseconds without operating a C++ `nodeos` cluster. | [WASM VM & Conformance](./vm-and-conformance.md) |
| **Track P4** | **WormDB Deep API & `DeltaSink` Pipeline** | High-throughput direct state streaming from Layer 2 `DeltaSink` / `StateCommitmentHook` and pooled `MDBX` MVCC readers into analytical, archival, and Hyperion-class indexing engines without HTTP/JSON serialization bottlenecks. | [Architecture](./architecture.md) · [APIs, SHiP & Monitor](./apis-and-monitoring.md) |
| **Track P5** | **NEAR MPC / Chain Signatures** | Separate MIT-licensed `antelope-mpc` companion network reusing `near/mpc`'s `threshold-signatures` inside Intel TDX + `dstack` enclaves with Phase 1's `antelope-finality` light client, plus Modern Profile `(0, 1)` verification intrinsics (`ed25519_verify`, `schnorr_bip340_verify`, `p256_verify`) and per-BP DVT threshold signing. | [NEAR MPC Integration Study](./research/near-mpc-integration.md) |
| **Track P6** | **In-Browser WASM Light Client** | Compiling `antelope-primitives`, `antelope-crypto`, and `antelope-finality` to `wasm32-unknown-unknown` so browser wallets, explorers, and dApps trustlessly verify Savanna QCs (BLS12-381 today and PQ QCs under Track P1) and `action_mroot` inclusion proofs locally with zero trusted RPC assumptions. | [Savanna Light Client Report](./research/phase1-light-client.md) |

---

## Safety, Privacy & Licensing Rules

- **License & Provenance:** MIT ([`LICENSE`](../LICENSE)). Reference C++ provenance is pinned exclusively to MIT-licensed `AntelopeIO/spring` `main` (`e6a99f68b`) plus MIT-licensed community fork fixes ([`provenance.toml`](../provenance.toml)). Required BSD-3-Clause (Berkeley SoftFloat 3e) and NCSA/Apache-2.0-with-LLVM-exception (`compiler-rt`) notices are preserved in [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md).
- **Banned Dependencies:** `eos-vm*`, Wasmer, `openssl-sys`, and BUSL-1.1/BSL crates are banned in [`deny.toml`](../deny.toml).
- **No Private Infrastructure Data:** Never commit private hostnames, RFC1918/Tailscale IPs, internal ports, local filesystem paths, snapshots, or signing keys (enforced in CI by `privacy-scan`).
