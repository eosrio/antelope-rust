# Roadmap & Verification Status

See [`PLAN.md`](../PLAN.md) for the full architectural rationale, verification strategy, and six-phase engineering specification, and [`review/07-progress-review.md`](../review/07-progress-review.md) / [`review/08-phase2-audit.md`](../review/08-phase2-audit.md) for the independent code audits that shaped our hardening and oracle gates.

## Live Status Summary

- **Live Testnet Operations:** Continuously syncing, finalizing, and producing **30/30** consecutive rounds (`0` fork switches, `0.6-2.1 ms` block build time) on **Alcor Testnet (200 ms Savanna)** alongside Spring `v1.2.2`, plus **36/36** live VM differential checks bit-for-bit against Spring `v1.2.2`.
- **Workspace Test Suite:** `476` passing tests on Windows (`475` on Linux; 1 Windows-only `#[cfg(not(unix))]` durability test) across `56` test suites, including `136+` independent adversarial tests and `33`-case triple-tier local VM lockstep (`Wasmi == Winch == Cranelift`).
- **CI Pipeline (7/7 jobs):** `fmt`, `clippy -D warnings`, `test --workspace`, `wasm32-softfloat`, `SoftFloat C Oracle & Berkeley TestFloat` (`1,534,565` checks, `0` divergences), `cargo-deny` (`0` advisory ignores, `openssl-sys`/`eos-vm`/`wasmer` banned), and `privacy-scan`.

## Six-Phase Progress Matrix

### Phase 0 · Oracle & Experiments *(Mostly complete)*

- **Completed:**
  - Bytecode census across 6 public chains (`8,807` contracts, `258.5M` instructions; [report](./research/phase0-mainnet-bytecode-census.md)).
  - Wasmtime Winch probe (`1,200/1,200` epoch interrupts across Linux/Windows/macOS `aarch64`; [report](./research/spike-02-winch-probe.md)).
  - SoftFloat 3e `92/92` ops verified in Linux CI against pinned BSD-3 `berkeley-softfloat-3` + `45` Berkeley TestFloat suites (`1,534,565` checks, `0` divergences; [report](./research/phase0-softfloat-oracle.md)).
  - `Mem` vs. `redb 5.0` vs. `MDBX` hybrid storage benchmarks ([report](./research/spike-04-storage-bench.md)) and bare-metal Spring CPU profile targets ([report](./research/phase0-cpu-profile-targets.md)).
- **Remaining Open Gates:**
  - Formal human Phase 0.5 trait-freeze sign-off, Linux `aarch64` Winch probe run, and project-hosted replay corpus archive with `--finality-data-history`.

### Phase 1 · Finality Light Client *(Code complete · Calendar soak open)*

- **Completed:**
  - Spring-exact `fc::raw` codecs, ECDSA K1/R1/WebAuthn/Ed25519 + BLS12-381 `_NUL_`, $O(N)$ `FinalityCore` + dual-policy QC verifier (`SB-01`/`SB-02`/`SB-05`), crash-safe `FileSafetyStore` (`SB-04`), strict 25-section v8 snapshot comparator & streaming writer (`1.36 GiB` / `17.99M` rows byte-identical round-trip at `16.8 MiB` peak RSS; [report](./research/phase1-snapshot-roundtrip.md)).
  - Pure-Rust `rustls` fork-aware P2P `light-client` (`4,900` live blocks / `4,841` real BLS12-381 QCs across Vaulta, Telos, and Telos Testnet, `0` errors; [report](./research/phase1-light-client.md)).
- **Remaining Open Gates:**
  - Multi-week continuous tip soak across 2+ chains covering live finalizer policy rotations.

### Phase 2 · Validating Node *(Core complete · External `nodeos` corpus open)*

- **Completed:**
  - 25-table `ChainState` (`MemBackend`, `RedbBackend`, `MdbxBackend`), flat 3-level RAII undo journal, bounded WAL spillover, exact Spring RAM billing, `diffs = 0` live snapshot load/export.
  - Clean-room `(0,0)` WebAssembly 1.0 MVP validator (`174/174` vs. out-of-process `eos-vm` over `ANCR` v1), collision-free rewriter, pooled `wasmi 2.0.5` (`24-70x` VM-entry speedup; [perf report](./research/phase2-stage2-perf-report.md)).
  - `197/197` pure-Rust `env.*` intrinsics (`0` `unsafe`), streaming `FcSha256Writer`, Layer 4 `DeltaSink` (`19` SHiP tables in exact Spring 3-phase LIFO order + `index256` half-reversal), `ChainSpec`-gated Alcor 200 ms / 30-round `EM`/`ED` keys & non-UTF-8 WebAuthn `rpid`.
  - Live `telos-testnet` replay verified over `2,050-5,000` consecutive real Savanna blocks (`0` errors) + `203.1 KiB` offline CI golden fixture; all validated findings from Audits #07 and #08 closed.
- **Remaining Open Gates:**
  - Live `nodeos` snapshot-to-snapshot ($S_1 \to \text{replay} \to S_2'$ vs. `nodeos` $S_2$) & live SHiP stream comparison across Vaulta, Telos, and Alcor, plus multi-million-block corpus gate.

### Phase 3 · Compiled Tiers *(Stage 1 complete · Full corpus lockstep & Linux perf open)*

- **Completed (Stage 1):**
  - Wasmtime `51.0` **Winch** baseline (Approach B in-module `antelope-softfloat`, pooled `Store`, per-thread epoch interruption, `wasmi` `memory.grow(-1)` fallback) + **out-of-process Cranelift** (`antelope-cranelift-compiler`, `.aclr` cache, `10.9x` FP / `6.5x` memory speedup over `wasmi`; [bench report](./research/phase3-compiled-tiers-bench.md)).
  - `LockstepEngine` (`wasmi == Winch` across `2,050` live `telos-testnet` blocks / `2,149` real actions, `0` divergences; `antelope-vm-suite` `33/33` triple-tier local & `36/36` live Alcor Testnet vs. Spring `v1.2.2`).
  - Tuned `MdbxBackend` (`2.54x` faster load / `4.14x` faster export / `24.5%` smaller than `redb` on `2.32M`-row `proton-testnet`, `0` diffs), concrete `SavannaFinalityEngine`, and `10,000/10,000` deterministic 21-finalizer DST runs (`0` conflicting finalizations).
- **Remaining Open Gates:**
  - Multi-million-block lockstep corpus replay, bare-metal Linux 200 ms / 500 ms mainnet-scale MDBX profiling, and human review of the 3 audited `unsafe` boundaries.

### Phase 4 · Full Node *(Operational on live testnets · Multi-month soak open)*

- **Completed (`0` new `unsafe`):**
  - Crash-safe indexed `BlockLog` + `ForkDbStore` with instant persistent resume, strict TOML `--config`, rate-limited `SB-06`-capped Antelope P2P server + sync-to-live handshake.
  - Off-thread `rs_abieos` HTTP/1.1 Chain API (28 endpoints), pure-Rust RFC 6455 SHiP v1 WebSocket server, and embedded Monitor WebUI (`/` + SSE + JSON + 28 Prometheus metrics).
  - Verified live on `telos-testnet` (`shadow`: `550` consecutive Savanna blocks, `99` RPC cross-checks vs. Spring `v1.4.1`, `0` divergences; [report](./research/phase4-shadow-report.md)) and continuously live on Alcor Testnet (`200 ms`).
- **Remaining Open Gates:**
  - Multi-month continuous tip shadowing beside `nodeos` across multiple chains, RPC error-code fidelity polish, and load/abuse testing.

### Phase 5 · Production *(Live testnet producing 30/30 · Independent audit & staged rollout open)*

- **Completed:**
  - Trait-based `BlockSigner`, redacted `LocalKeyStore` (`WIF`, `PVT_K1_`, `PVT_R1_`, `PVT_BLS_`, WTMsig multi-sig), `antelope-node keygen`, dual-policy `AggregatingQc`, `SavannaChainController::produce_block` with deferred zero-spike LIB commits, Spring-exact `produce_time_offset_us` / `last_block_time_offset_us` handoff timing (`5 ms` tick), bounded `PendingTrxPool`, multi-branch `SavannaForkTree` (`SB-05`), `FinalizerVoterPool<FileSafetyStore>` with live-only voting guard (`SB-04`), cancel-safe full-duplex P2P + source-excluding `GossipHub`, and opt-in `/v1/producer/*` APIs.
  - Verified via 4-node live loopback TCP P2P Savanna testnet E2E ([report](./research/phase5-production-report.md)) AND live on Alcor Testnet (`200 ms` Savanna) producing **30/30 consecutive rounds** alongside Spring `v1.2.2` with `0` fork switches.
- **Remaining Open Gates:**
  - Live mixed Rust/Spring Savanna finalizer QC aggregation soak once promoted into a live testnet policy, external independent security & cryptography audit, KMS/MPC `BlockSigner` integration, and staged `< 7/21` mainnet rollout.

## Privacy, Safety & Licensing Rules

- **License & Provenance:** MIT (`LICENSE`). Reference C++ provenance is pinned exclusively to MIT-licensed `AntelopeIO/spring` `main` (`e6a99f68b`) plus MIT-licensed community fork fixes ([`provenance.toml`](../provenance.toml)). BSD-3-Clause (Berkeley SoftFloat 3e) and NCSA/Apache-2.0-with-LLVM-exception (`compiler-rt`) notices live in [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md).
- **Banned Dependencies:** `eos-vm*`, Wasmer, `openssl-sys`, and BUSL-1.1/BSL crates are banned in [`deny.toml`](../deny.toml).
- **No Private Infrastructure Data:** Never commit private hostnames, RFC1918/Tailscale IPs, internal ports, local filesystem paths, snapshots, or signing keys. Enforced in CI by `privacy-scan`.
