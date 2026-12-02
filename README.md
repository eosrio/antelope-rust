# antelope-rust

An independent, MIT-licensed Antelope (Spring / Savanna) node implementation in Rust.

See [`PLAN.md`](./PLAN.md) for the full design rationale, verification strategy, and six-phase roadmap, and [`docs/ARCHITECTURE-RULES.md`](./docs/ARCHITECTURE-RULES.md) for enforced crate boundaries and engineering invariants.

## Architecture Map (5 Layers + Conformance Harness)

Crates strictly flow top-to-bottom (`Layer 5 → Layer 4 → Layer 3 → Layer 2 → Layer 1`) with zero inverted dependencies:

| Layer | Crates | Responsibility |
| --- | --- | --- |
| **5 · Node Shell** | `crates/node/antelope-node` | CLI entrypoint, P2P + Savanna vote gossip, Chain API, SHiP output, block production & finalizer orchestration |
| **4 · Chain Core** | `crates/core/antelope-finality`, `crates/core/antelope-chain` | Savanna `finality_core`, atomic `safety.dat` voting store, quorum math, block/tx pipeline, protocol feature rules |
| **3 · Contract Execution** | `crates/execution/antelope-wasm-frontend`, `antelope-wasm-engine`, `antelope-wasm-wasmi`, `antelope-wasm-wasmtime`, `antelope-host` | Consensus-critical WASM parser/validator/rewriter, engine-agnostic traits, `wasmi` & Wasmtime (Winch/Cranelift) backends, `197` `env.*` host functions |
| **2 · State & Storage** | `crates/storage/antelope-state`, `antelope-snapshot` | 25 chainbase tables with 3-level nested undo, bounded-RAM reversible store with disk spillover, v8 snapshot codec & comparator |
| **1 · Foundations** | `crates/foundations/antelope-primitives`, `antelope-crypto`, `antelope-softfloat` | `Name`, `Checksum256`, spec-parameterized `BlockSlot`, `ChainSpec`, FC codecs, ECDSA/WebAuthn/BLS12-381, `#![no_std]` SoftFloat 3e (`8086-SSE`) |
| **Harness** | `crates/harness/antelope-conformance` | Language-neutral Protobuf/IPC conformance traits across 6 test harnesses (out-of-process C++ oracle) |

## Phase 0 Viability Spikes (`spikes/`)

Before porting chain logic at scale, four targeted experiments answer the open technical questions in `PLAN.md`:

| Spike | Crate | Purpose |
| --- | --- | --- |
| **Spike 1** | `spikes/bytecode-census` | Scan deployed contracts across live snapshots for parser relaxations, exported mutable globals, float density, and `memory.grow` usage |
| **Spike 2** | `spikes/winch-probe` | Verify Wasmtime Winch epoch interruption, native stack bounds, compile-time DoS, and negative `memory.grow` handling on `x86-64` and `aarch64` |
| **Spike 3** | `spikes/softfloat-bench` | Measure in-module pure-WASM `antelope-softfloat` (`wasm32-unknown-unknown`) vs. host-call SoftFloat overhead |
| **Spike 4** | `spikes/storage-bench` | Benchmark state store backends (in-memory baseline, MDBX, `redb`) under 200 ms / 500 ms budgets with 3-level nested undo |

## Upstream Library Policy

Existing EOS Rio Rust libraries sit at the edges of the node and receive improvements **directly upstream** rather than being forked or vendored into this repository:

- `eosrio/rs-abieos` — pure-Rust ABI codec
- `eosrio/hyperion-tools` — block log, state-history, and portable snapshot codecs
- `eosrio/fleet-router` — SHiP v1 and `finality_data_history` routing codecs

See [`docs/UPSTREAM-BACKLOG.md`](./docs/UPSTREAM-BACKLOG.md) for the tracked upstream work items.

## Privacy & Licensing Rules

- **License:** MIT (`LICENSE`). Reference C++ provenance is pinned exclusively to MIT-licensed `AntelopeIO/spring` `main` (`e6a99f68b`) plus MIT-licensed community fork security fixes (see [`provenance.toml`](./provenance.toml)).
- **No `eos-vm` or Wasmer linkage:** `eos-vm` (`EOS VM License v1.0` Clause 3) is **never** linked in-process—differential checks against C++ Spring run strictly out-of-process over IPC in a separate conformance repository. Wasmer crates and BUSL-1.1/BSL dependencies are banned in [`deny.toml`](./deny.toml).
- **No private infrastructure data:** Never commit private hostnames, RFC1918/Tailscale IPs, internal ports, local filesystem paths, snapshots, or signing keys. All data, snapshot, and spec paths are supplied via CLI flags or environment variables.

## Quickstart

```bash
# Check formatting, lints, and all unit/integration tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Verify no_std pure-WASM SoftFloat compilation for in-module injection
cargo check -p antelope-softfloat --target wasm32-unknown-unknown

# Inspect node CLI and Phase 0 spikes
cargo run -p antelope-node -- --help
cargo run -p bytecode-census -- --help
cargo run -p winch-probe -- --help
cargo run -p softfloat-bench -- --help
cargo run -p storage-bench -- --help
```
