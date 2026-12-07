# Research, Benchmarks & Reports

Every major architectural choice in `antelope-rust` was validated with standalone viability spikes, cross-engine benchmarks, live testnet experiments, and independent audits before moving to the next phase.

## Architecture & Upstream Governance

- [Architecture Rules & Crate Boundaries](./ARCHITECTURE-RULES.md) — Enforced 5-layer dependency matrix, `unsafe` policy, and consensus invariants.
- [Upstream Library Backlog](./UPSTREAM-BACKLOG.md) — Enhancements routed directly upstream to `rs-abieos`, `hyperion-tools`, and `fleet-router`.
- [Spring Fork Backports](./SPRING-FORK-BACKPORTS.md) — Tracked MIT community fork fixes and compatibility notes.

## Phase 0 · Viability Spikes & Baselines

| Report | Scope & Key Finding |
| --- | --- |
| [Phase 0 Summary Briefing](./research/phase0-summary-briefing.md) | Executive synthesis of all Phase 0 viability findings and Phase 0.5 architecture decisions. |
| [Mainnet Bytecode Census](./research/phase0-mainnet-bytecode-census.md) · [Spike 01](./research/spike-01-bytecode-census.md) | Scanned `8,807` live contracts (`258.5M` instructions) across 6 public Antelope chains (`Vaulta`, `Telos`, `WAX`, and testnets). |
| [Wasmtime Winch Probe](./research/spike-02-winch-probe.md) | Verified `1,200/1,200` epoch interrupts, native stack bounds, compile-time DoS resistance, and `memory.grow` semantics across Linux, Windows, and macOS `aarch64`. |
| [SoftFloat C Oracle](./research/phase0-softfloat-oracle.md) · [Spike 03 Bench](./research/spike-03-softfloat-bench.md) | Evaluated Approach A (host calls) vs. Approach B (in-module `wasm32` SoftFloat) and verified `92/92` ops against BSD-3 C SoftFloat & Berkeley TestFloat (`1,534,565` checks, `0` divergences). |
| [Storage Engine Benchmarks](./research/spike-04-storage-bench.md) | Benchmarked `Mem`, `redb 5.0`, and `MDBX` with 3-level nested RAII undo, MVCC readers, and bounded WAL spillover. |
| [CPU Profile Targets](./research/phase0-cpu-profile-targets.md) | Bare-metal Spring OC / JIT / Interpreter baselines across 26 contract workloads. |
| [Snapshot Comparator Design](./research/phase0-snapshot-comparator.md) | Canonical 25-section Spring v8 snapshot layout and diff verification methodology. |

## Phase 1–5 · Verification & Performance Reports

| Report | Scope & Key Finding |
| --- | --- |
| [Phase 1 · Snapshot Round-Trip](./research/phase1-snapshot-roundtrip.md) | Byte-identical `1.36 GiB` / `17.99M`-row mainnet v8 snapshot read/write/diff at `16.8 MiB` peak RSS. |
| [Phase 1 · Savanna Light Client](./research/phase1-light-client.md) | Live P2P light-client verification across `4,900` blocks and `4,841` real BLS12-381 QCs (`Vaulta`, `Telos`, `Telos Testnet`, `0` errors). |
| [Phase 2 · Stage 2 Perf Report](./research/phase2-stage2-perf-report.md) | Pooled `wasmi 2.0.5` + `HostRuntime` optimization delivering `24-70x` VM-entry speedup. |
| [Phase 3 · Compiled Tiers Benchmark](./research/phase3-compiled-tiers-bench.md) | Wasmtime `Winch` and out-of-process `Cranelift` (`10.9x` FP / `6.5x` memory speedup over `wasmi`) plus `LockstepEngine` parity. |
| [Phase 4 · Full-Node Shadow Report](./research/phase4-shadow-report.md) | Live `Winch` + `MDBX` shadowing on `telos-testnet` (`550` consecutive Savanna blocks, `99` RPC cross-checks vs. Spring `v1.4.1`, `0` divergences). |
| [Phase 5 · Production & 4-Node Savanna E2E](./research/phase5-production-report.md) | Block production, dual-policy QC aggregation, `SB-04`/`SB-05` fault recovery, and 4-node live TCP P2P Savanna testnet verification. |
| [Head-to-Head vs. Spring v1.2.2](./research/spring-vs-rust-performance.md) | End-to-end `SavannaChainController` latency, throughput, storage, and live 200 ms Alcor Testnet telemetry benchmarked directly against `AntelopeIO/spring` `v1.2.2`. |

## Strategic & Post-Equivalence Architecture Studies

| Study | Scope & Key Finding |
| --- | --- |
| [Post-Quantum Cryptography (CNSA 2.0) Migration](./research/pqc-cnsa2-migration.md) | Track P1 architecture memo: Dec 2, 2026 CISA/NSA/ONCD advisory response, complete Antelope cryptographic inventory, 4-stage zero-downtime migration blueprint (`rustls` `X25519MLKEM768`, `PQ_SIGNATURES`, `PQ_SAVANNA_FINALITY` with `LMS/HSS`/`XMSS` over `SB-04` `safety.dat` v2 or `ML-DSA-87`), and crate-by-crate implementation plan. |
| [NEAR MPC Integration Study](./research/near-mpc-integration.md) | Track P5 companion study for threshold-signing `antelope-mpc` over Intel TDX + `antelope-finality` light client and per-BP DVT signing. |
