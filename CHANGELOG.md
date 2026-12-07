# Changelog

All notable changes to **`antelope-rust`** are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [0.1.0-beta.1] - 2026-12-07

First public beta release of **`antelope-rust`** — an independent, MIT-licensed Antelope (Spring / Savanna) full node, block producer, Savanna finalizer, and AI-native smart contract playground in Rust.

### Highlights

- **Sub-Millisecond Remote Block Acceptance & Live 30/30 Alcor Testnet Production:**
  - Live-verified alongside `AntelopeIO/spring` `v1.2.2` on **Alcor Testnet (200 ms Savanna)** producing consecutive `30/30` block rounds (`~0.61 ms` avg local block build, **`0.55 ms` median remote block apply**, **`0.18 ms` median `header_qc`**, `< 50 MiB` steady-state RSS).
  - **BLS12-381 G2 Subset Proof Fast Path (`69.7×` speedup):** Verifies any `15-of-21` remote Savanna QC subset from cached P2P votes in **`17.7 µs`** instead of `1.23 ms` full pairing.
  - **Off-Thread `PreRecoveryPool` + Zero-Alloc `ChainState` Fast Path:** Reaches **`38,411–38,542 tx/s`** in full `SavannaChainController` block-apply benchmarks (`21.4 µs/tx` `noop`, `45.8 µs/tx` `db-ins` matching Spring `eos-vm-oc`, `41.4 µs/tx` `db-iget` `20%` faster than Spring `eos-vm-oc`, and `6.1×` faster SoftFloat 3e `fpu`).
  - **Tiered Execution (`engine = "tiered"`):** Instant `Wasmtime Winch` readiness with non-blocking out-of-process `Cranelift` promotion (`antelope-cranelift-compiler`) and SHA-256-verified `.aclr` disk caching plus zero-`unsafe` `SoftwareBoundsGuard` for real CDT `memory.grow` contracts (`eosio`).
- **Crash-Resilient Zero-Snapshot Power-Loss Recovery:**
  - Atomic Copy-on-Write `MDBX` (`NoWriteMap` + `NoMetaSync` + coalesced `lib_sync_interval = 25` durable barriers), CRC-32 `BlockLog` with automatic torn-tail truncation and `blocks.index` rebuild, SHA-256 `.aclr` cache-miss fallback, and self-healing `ForkDbStore::open_or_recover` (quarantines torn/zeroed `fork_db.dat` and resumes seamlessly from MDBX + `BlockLog` + P2P in `< 1 s`).
  - Finalizer `safety.dat` (`SB-04`) remains strictly fail-closed to prevent double-voting after storage faults.
- **Canonical Spring RPC Parity, SHiP v1 & Operator Monitor:**
  - 28 off-thread `rs_abieos` HTTP/1.1 Chain & Producer API endpoints with exact upstream `AntelopeIO/spring` `exceptions.hpp` error codes (`3000000`–`3200006`) and `HostAbort` anti-spoofing priority.
  - Pure-Rust RFC 6455 SHiP v1 WebSocket server (`finality_data_history`) and embedded read-only Monitor WebUI (`/` + SSE + `/api/snapshot` + Prometheus `/metrics`).
- **CNSA 2.0 Post-Quantum Foundations (Track P1):**
  - Pure-Rust `rustls` hybrid `X25519MLKEM768` TLS 1.3 transport, `ML-DSA-87` signed artifact manifests (`antelope-node snapshot sign|verify`), `antelope-node keygen --type mldsa|lms`, and opt-in isolated `specs/pq-devnet.toml` PQ signatures & Savanna PQ finality (`ML-DSA-87` & `LMS/HSS`, `safety.dat` v2) with zero consensus drift on existing chains.
- **AI-Native Smart Contract Playground (`antelope-playground`):**
  - Zero-CDT embedded `#![no_std]` Rust SDK + `//@abi` ABI 1.2 synthesizer + `.wat`/CDT/raw-WASM Spring `(0, 0)` compiler, instant time-travel snapshots, ABI-decoded state diffs, lazy live RPC account forking, shrinking `InvariantFuzzer`, 15-tool stdio MCP server, and embedded Human Mission-Control WebUI (`serve`, `mcp`, `compile`, `demo`).
- **Verification & Brand:**
  - `593/593` passing workspace tests across `95` suites (`0` clippy warnings, `0` advisory ignores in `cargo-deny`, `1,534,565` SoftFloat C oracle & Berkeley TestFloat checks with `0` divergences).
  - Official **Antelope Gear** vector brand identity (`docs/assets/logo.svg`).
