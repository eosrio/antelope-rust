# Architecture

`antelope-rust` is organized into five strict layers flowing top-to-bottom (`Layer 5 -> Layer 4 -> Layer 3 -> Layer 2 -> Layer 1`) with zero inverted dependencies and workspace-wide `#![deny(unsafe_code)]`.

See [`docs/ARCHITECTURE-RULES.md`](./ARCHITECTURE-RULES.md) for the full enforced dependency matrix and engineering invariants.

## Five-Layer Workspace Map

| Layer | Crates | Responsibility |
| --- | --- | --- |
| **5 · Node Shell** | `crates/node/antelope-node` | CLI (`run`, `light-client`, `replay`, `shadow`, `keygen`), strict TOML `--config`, instant persistent resume, pure-Rust `rustls` HTTPS + full-duplex binary Antelope P2P client & server, `BlockLog` + `ForkDbStore`, bounded mempool, multi-branch `SavannaForkTree` + active BLS12-381 `FinalizerVoterPool`, off-thread `rs_abieos` HTTP/1.1 Chain & opt-in Producer API, pure-Rust RFC 6455 SHiP v1 WebSocket server, embedded read-only Monitor WebUI, atomic v8 snapshot export. |
| **4 · Chain Core** | `crates/core/antelope-finality`, `crates/core/antelope-chain` | Savanna `FinalityCore`, crash-safe `safety.dat` voting store (`SB-04`), dual-policy BLS12-381 QC aggregation & verification, `SavannaChainController`, `AuthorityChecker`, native system actions, and 23 Spring protocol features. |
| **3 · Contract Execution** | `crates/execution/antelope-wasm-frontend`, `antelope-wasm-engine`, `antelope-wasm-wasmi`, `antelope-wasm-wasmtime`, `antelope-host` | Clean-room `(0,0)` WebAssembly 1.0 MVP validator & collision-free SoftFloat/`call_depth` rewriter, engine-agnostic execution traits, `wasmi 2.0.5` reference interpreter, Wasmtime `51.0` Winch / OOP Cranelift / Lockstep tiers, and all `197` pure-Rust `env.*` host functions. |
| **2 · State & Storage** | `crates/storage/antelope-state`, `antelope-snapshot` | 25 chainbase tables with 3-level nested RAII undo journal, bounded-RAM WAL reversible overlay, `MemBackend` + `redb 5.0` + `libmdbx 0.9` (`MdbxBackend`), strict 25-section Spring v8 snapshot comparator & streaming writer. |
| **1 · Foundations** | `crates/foundations/antelope-primitives`, `antelope-crypto`, `antelope-softfloat` | `Name`, `Checksum256`, spec-parameterized `BlockSlot`, `ChainSpec`, Spring `fc::raw` binary codecs, ECDSA K1/R1/WebAuthn/Ed25519 + BLS12-381 (`_NUL_`), `#![no_std]` zero-dep SoftFloat 3e (`8086-SSE`, `92` ops, native + `wasm32`). |
| **Harnesses** | `crates/harness/antelope-conformance`, `crates/harness/antelope-vm-suite` | Out-of-process `ANCR` v1 conformance protocol (`antelope-conformance`) and pure-Rust `wasm-encoder` VM differential suite (`antelope-vm-suite`). |
| **CI Oracle (non-workspace)** | `tools/softfloat-c-oracle` | Standalone Linux CI differential runner linking pinned BSD-3 `berkeley-softfloat-3` (`8086-SSE`) + `berkeley-testfloat-3` with zero workspace C dependencies. |

## Single-Writer Runtime & Concurrency Model

`antelope-node run` runs a **single-writer consensus loop** on a dedicated OS thread (with a 16 MiB stack to accommodate deep contract execution on Windows) isolated from async network and RPC tasks:

- **Inbound & outbound P2P** tasks (`p2p.rs`, `p2p_server.rs`) parse length-prefixed frames under `SB-06` size caps, validate signatures/headers before relaying via the source-excluding `GossipHub`, and forward blocks, transactions, and BLS votes into bounded writer channels.
- **Off-thread HTTP/1.1 API** (`http_api.rs`) serves read queries concurrently against pooled `MDBX` read-only transactions (`32`-shard `reset`/`renew` pool) and performs ABI JSON/binary serialization off-thread via `rs_abieos` under strict body, concurrency, and deadline caps.
- **SHiP v1 WebSocket server** (`ship_server.rs`) streams finalized and reversible blocks, traces, Spring 3-phase LIFO table deltas, and `finality_data_history` from an in-memory archive ring.
- **Embedded Monitor** (`monitor.rs`) maintains lock-free / short-locked telemetry snapshots pushed over SSE (`/api/stream`) and Prometheus (`/metrics`) without ever blocking block application or production.

## State Store & Reversible Overlay (`antelope-state`)

- **25 chainbase tables** matching Spring v8 portable snapshot layouts bit-for-bit (`diffs = 0` on `1.36 GiB` / `17.99M`-row mainnet snapshot round-trips at `16.8 MiB` peak RSS).
- **Three-level nested RAII undo journal:** Action-level rollback, transaction-level rollback, and block-level fork pop compose cleanly via flat reusable undo buffers.
- **Bounded-RAM reversible overlay:** Unfinalized blocks sit in an in-memory overlay with automatic WAL spillover under `max_resident_bytes` and atomic short-write recovery.
- **Finalized backends:**
  - `MdbxBackend` (`libmdbx 0.9`, default for `run`): `prime_for_permaopen`, pooled RO transactions, coalesced durable LIB syncs, and deferred LIB commit during local block production (`2.54x` faster load, `4.14x` faster export, and `24.5%` smaller on disk than `redb`).
  - `RedbBackend` (`redb 5.0`): pure-Rust persistent alternative.
  - `MemBackend`: fast in-memory `BTreeMap` backend for tests and ephemeral replays.

## Savanna Finality & Safety Invariants (`SB-01` through `SB-06`)

| Invariant | Guarantee |
| --- | --- |
| `SB-01` | Monotonicity & strict 2-chain Savanna finality rules verified in $O(N)$ `FinalityCore` across 10,000 deterministic 21-finalizer DST fault-injection campaigns (`0` conflicting finalizations). |
| `SB-02` | Dual-policy QC verification (verify-before-aggregate, exact active/pending policy weight thresholds, 0-weight strong-voter bitsets). |
| `SB-04` | Persist-before-vote crash safety via atomic `FileSafetyStore` (`safety.dat`) rejecting same-slot equivocation across crashes and restarts. |
| `SB-05` | Multi-branch `SavannaForkTree` lockout & atomic fork switching with full state rollback and `O(N)` irreversible pruning. |
| `SB-06` | Hard P2P frame-size caps, rate limiting, and post-validation gossip relay. |

## Audited `unsafe` Boundaries

The workspace sets `unsafe_code = "deny"`. Only **three** narrowly scoped Phase 3 boundaries carry audited `#[allow(unsafe_code)]` annotations:

1. `crates/execution/antelope-wasm-wasmtime/src/oop_compiler.rs` — deserializing locally cached `.aclr` precompiled artifacts keyed by SHA-256 + Wasmtime version.
2. `crates/execution/antelope-wasm-wasmtime/src/scoped_host.rs` — scoped host state lifetime bridge across Wasmtime `Linker` callbacks.
3. `crates/storage/antelope-state/src/mdbx_backend.rs` — `libmdbx` FFI environment open and memory-mapped read/write transactions.

All other crates (including `antelope-softfloat`, `antelope-crypto`, `antelope-host`, `antelope-wasm-frontend`, `antelope-finality`, `antelope-chain`, and `antelope-node`) contain **zero `unsafe` code**.

## Upstream Library Policy

Existing EOS Rio Rust libraries sit at the edges of the node and receive improvements upstream instead of being forked or vendored:

- `eosrio/rs-abieos` — pure-Rust ABI codec (MIT, 500 ms / 200 ms timestamps, `EOS`/`SYS`/`EM`/`ED` keys, strict/lenient modes)
- `eosrio/hyperion-tools` — portable v8 snapshot (`hyperion-snapshot`) and SHiP v1 + `finality_data_history` (`hyperion-ship`) codecs
- `eosrio/fleet-router` — SHiP v1 and `finality_data_history` routing codecs

See [`docs/UPSTREAM-BACKLOG.md`](./UPSTREAM-BACKLOG.md) and [`docs/SPRING-FORK-BACKPORTS.md`](./SPRING-FORK-BACKPORTS.md).
