# Architecture Rules & Engineering Invariants

Normative structural rules governing `antelope-rust`. All pull requests and automated agent lanes are validated against these invariants in CI.

## 1. Strict 5-Layer Crate DAG

Dependencies flow **strictly downward** (`5 → 4 → 3 → 2 → 1`). Inverted edges, cross-layer bypasses that create cycles, and upward dependencies are forbidden.

```text
Layer 5 · Node Shell        antelope-node
                                 │
Layer 4 · Chain Core        antelope-chain ──► antelope-finality
                                 │                    │
Layer 3 · Execution         antelope-host ──► antelope-wasm-engine ◄── antelope-wasm-{wasmi,wasmtime}
                                 │                    │
                                 │            antelope-wasm-frontend
                                 │                    │
Layer 2 · Storage           antelope-snapshot ──► antelope-state
                                 │                    │
Layer 1 · Foundations       antelope-crypto ──► antelope-primitives    antelope-softfloat (#![no_std], 0 deps)
```

- **Special invariant — `antelope-softfloat`:** MUST remain `#![no_std]` with **zero external dependencies** so the exact same crate compiles for both native host targets and `wasm32-unknown-unknown` (in-module pure-WASM SoftFloat injection).
- **Harness (`crates/harness/antelope-conformance`):** Sits beside the five layers; defines wire-level IPC request/response contracts without coupling any consensus crate to test tooling.
- **Spikes (`spikes/*`):** Temporary Phase 0 experiment binaries; no library crate under `crates/` may depend on a spike crate.

## 2. Concurrency Domains

Each layer runs under a clearly bounded concurrency contract (matching `PLAN.md`):

| Layer | Concurrency Model | Hard Invariant |
| --- | --- | --- |
| **Node Shell** | Async I/O (`net`, HTTP API, SHiP streaming) + bounded read-only API pool with per-request deadlines | Read-only queries and P2P bursts never block the state writer |
| **Chain Core** | Single-threaded state writer; dedicated pools for ECDSA signature recovery and Savanna BLS vote verification (`vote_processor`) | Zero concurrent mutations to chain state; vote floods cannot starve block application |
| **Contract Execution** | Dedicated execution thread(s), **never** a nested work-stealing Rayon pool inside Wasmtime; optimizing Cranelift tier compiles out-of-process | Deterministic execution; compile-time DoS cannot stall block validation |
| **State & Storage** | Single writer with 3-level nested undo (block / tx / action) + non-blocking MVCC readers | Bounded RAM for reversible blocks with automatic disk WAL spillover during finality stalls; `fork_db` persisted across restarts; `finality_core.refs` structurally shared ($O(N)$, never $O(N^2)$) |
| **Foundations** | Pure, stateless value types and cryptographic primitives | Zero global mutable state; `BlockSlot(u32)` time conversion always requires `&TimingSpec` |

## 3. Licensing & No-`eos-vm`-Linkage Rule

- **Workspace license:** MIT only. `deny.toml` enforces a strict permissive allowlist (`MIT`, `Apache-2.0`, `BSD-2/3-Clause`, `ISC`, `Unicode-3.0`, `Zlib`, `CC0-1.0`) and bans `wasmer*`, `eos-vm`, `eos-vm-sys`, BUSL-1.1, and BSL crates.
- **Out-of-process C++ oracle only:** Because linking or `dlopen`-ing `eos-vm` in-process risks triggering `EOS VM License v1.0` Clause 3's viral source-disclosure obligations on non-EOSIO distributions, **no crate or test in this repository may link `eos-vm` or Spring C++ in-process**. The C++ conformance worker (`antelope-compat-cpp`) lives in a separate repository and communicates strictly across an OS process boundary using the `ANCR` v1 length-prefixed framing over stdin/stdout pipes (`codec = 1` canonical UTF-8 JSON with lowercase-hex raw bytes; `codec = 2` reserved for Protobuf/binary — see `crates/harness/antelope-conformance/PROTOCOL.md`).
- **C SoftFloat exception (tests only):** BSD-3-Clause Berkeley SoftFloat 3e may be linked strictly as an opt-in test oracle in differential test suites, never in production node binaries.

## 4. Safety & Consensus Invariants

- **Durable finalizer voting record (`safety.dat`):** Every vote decision MUST persist updated `FinalizerSafetyInfo` via **write-temp → `fsync` → atomic rename → directory `fsync`** strictly *before* gossiping the BLS vote signature over P2P. Flushing libc stdio buffers alone (as in Spring `finalizer.cpp:267`) is forbidden.
- **Snapshot-forward baseline:** v1 targets post-Savanna v8 snapshots (rejecting v7 and older) and enforces exact Savanna `W=21, T=15` quorum thresholds (`halt >= 7/21`, `equivocate >= 9/21`, `finalize >= 15/21`).
- **Unsafe code policy:** Workspace sets `unsafe_code = "deny"`. Any narrowly scoped `unsafe` required later (e.g., custom `mprotect` memory-shrink handler in `antelope-wasm-wasmtime`) requires an explicit crate-level opt-in, documented safety invariants, and human architect review.

## 5. Phase 0.5 Trait-Freeze Policy

At the end of Phase 0, human architects review and freeze the core cross-layer traits before agent fan-out begins:

- `ChainSpec` / `TimingSpec` / `FcEncode` / `FcDecode` (`antelope-primitives`)
- `CryptoBackend` / `MerkleTree` (`antelope-crypto`)
- `StateStore` / `UndoSession` / `DeltaSink` / `StateCommitmentHook` (`antelope-state`)
- `LogicalSnapshotComparator` (`antelope-snapshot`)
- `ExecutionProfile` / `ModuleRewriter` (`antelope-wasm-frontend`)
- `WasmEngine` / `PreparedModule` / `HostContext` (`antelope-wasm-engine`)
- `FinalityEngine` / `SafetyStore` (`antelope-finality`)
- `ChainController` (`antelope-chain`)
- `ConformanceOracle` (`antelope-conformance`)

Once frozen, any breaking change to a frozen trait requires explicit human-architect approval and a coordinated update across the Integration lane.

## 6. Agent Lane Separation

Work is organized into six strictly separated lanes (per `PLAN.md`):

| Lane | Owns | Prohibited From |
| --- | --- | --- |
| **Port** | Implementing Rust crates against frozen traits & `provenance.toml` | Editing tests, conformance fixtures, or oracles |
| **Test** | Writing conformance fixtures, unit tests, and property tests from C++ & traits | Editing port implementations |
| **Adversarial** | Deterministic simulation testing (DST), fuzzing, partition/crash/equivocation attacks | Editing port implementations or weakening tests |
| **Triage** | Minimizing replay/DST divergences into minimal `.pb` conformance fixtures | Patching code directly |
| **Integration** | Merge queue coherence, interface compatibility, CI health | Changing consensus semantics |
| **Upstream watch** | Tracking `AntelopeIO/spring` `main` and active MIT forks (`teloszero-core`, `antelope_spring_ce`, `alcor-chain`) via `provenance.toml` | — |

Concurrency scales in two tiers: **5–15 agents + human architects** on coupled core crates (Layers 2 & 4) and **30–80 agents** on independent leaf packages (host functions, SoftFloat ops, RPC endpoints, unit-test vectors, replay triage).
