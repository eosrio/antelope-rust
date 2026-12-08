# Architecture

`antelope-rust` is organized into five strict layers flowing top-to-bottom (`Layer 5 -> Layer 4 -> Layer 3 -> Layer 2 -> Layer 1`) with zero inverted dependencies and workspace-wide `#![deny(unsafe_code)]`.

See [`docs/ARCHITECTURE-RULES.md`](./ARCHITECTURE-RULES.md) for the full enforced dependency matrix and engineering invariants.

## Five-Layer Workspace Map

<!-- ARCH_DIAGRAM_LAYERS -->

| Layer | Crates | Key Responsibilities |
| --- | --- | --- |
| **5 · Node Shell** | `antelope-node` | CLI (`run`, `drain`, `light-client`, `replay`, `shadow`, `keygen`), full-duplex P2P, `BlockLog` + `fork_db.dat`, Savanna finalizer pool, off-thread `rs-abieos` HTTP/1.1 API, SHiP v1 WS, Deep API (`ADEP v1`) + WormWire push, Monitor WebUI. |
| **4 · Chain Core** | `antelope-finality`, `antelope-chain` | Savanna `FinalityCore` + `safety.dat` (`SB-04`), dual-policy BLS12-381 QC verification, `SavannaChainController`, `PreRecoveryPool`, `AuthorityChecker`, native actions, and 23 Spring protocol features. |
| **3 · Execution** | `antelope-wasm-frontend`, `antelope-wasm-engine`, `antelope-wasm-wasmi`, `antelope-wasm-wasmtime`, `antelope-host` | Clean-room `(0,0)` WebAssembly 1.0 MVP validator & SoftFloat/`call_depth` rewriter, `wasmi` interpreter, Wasmtime Winch / OOP Cranelift / Pooling / Lockstep tiers, and `197+2` pure-Rust `env.*` host intrinsics via `IntrinsicId` (`u16`). |
| **2 · Storage** | `antelope-state`, `antelope-snapshot` | 25 chainbase tables with 3-level RAII undo journal, bounded-RAM WAL reversible overlay, `MdbxBackend` / `RedbBackend` / `MemBackend`, and Spring v8 streaming comparator & topological snapshot exporter. |
| **1 · Foundations** | `antelope-primitives`, `antelope-crypto`, `antelope-softfloat` | `Name`, `Checksum256`, `BlockSlot`, `ChainSpec`, `fc::raw` codecs, `libsecp256k1` K1 + R1/WA/Ed25519 + BLS12-381 (`_NUL_`), and `#![no_std]` SoftFloat 3e (`8086-SSE`, `92` ops). |
| **Harnesses & Oracle** | `antelope-conformance`, `antelope-vm-suite`, `tools/softfloat-c-oracle` | Out-of-process `ANCR` v1 conformance runner, pure-Rust VM differential test suite, and standalone Linux CI C SoftFloat / Berkeley TestFloat oracle. |

## Single-Writer Runtime & Concurrency Model

`antelope-node run` isolates a **single-writer consensus loop** on a dedicated OS thread (16 MiB stack on Windows) from async networking and concurrent read APIs:

<!-- ARCH_DIAGRAM_RUNTIME -->

- **Inbound & outbound P2P** (`p2p.rs`, `p2p_server.rs`) enforce `SB-06` frame caps, pipeline blocks through the bounded FIFO `PreRecoveryPool` (pre-recovering ECDSA keys, `transaction_mroot`, and Savanna BLS12-381 QC pairings off-thread), and relay validated traffic via `GossipHub`.
- **Off-thread HTTP/1.1 API** (`http_api.rs`) serves queries concurrently against `MDBX`'s 32-shard pooled RO MVCC transactions and runs `rs-abieos` JSON/binary encoding off-thread under strict body, concurrency, and deadline caps.
- **SHiP v1 & Deep API (`ADEP v1`)** (`ship_server.rs`, `deep_api.rs`, `wormwire.rs`) stream gapless blocks, traces, Spring 3-phase LIFO table deltas, `finality_data_history`, and direct WormWire push events with zero writer-thread blocking.
- **Embedded Monitor** (`monitor.rs`) publishes lock-free / short-locked telemetry over SSE (`/api/stream`) and Prometheus (`/metrics`).

## State Store & Reversible Overlay (`antelope-state`)

<!-- ARCH_DIAGRAM_STATE -->

- **25 chainbase tables** matching Spring v8 portable snapshot layouts bit-for-bit (`diffs = 0` on `1.36 GiB` / `17.99M`-row mainnet snapshot round-trips at `16.8 MiB` peak RSS, with parent-before-child topological `permission_object` export).
- **Three-level nested RAII undo journal:** Action-level rollback, transaction-level rollback, and block-level fork pop compose via flat reusable undo buffers (with root `BlockSession` journal bypass and gated per-action savepoints).
- **Bounded-RAM reversible overlay:** Unfinalized blocks live in memory with automatic WAL spillover under `max_resident_bytes` and atomic short-write recovery.
- **Finalized backends:**
  - `MdbxBackend` (`libmdbx 0.9`, default for `run`): 34 perma-opened DBI slots, 32-shard pooled RO transactions, platform-tuned `WriteMap` (Linux) / `NoWriteMap` (Windows) + sorted per-slot cursor LIB flush.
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
