# antelope-rust

An independent, MIT-licensed Antelope (Spring / Savanna) node implementation in Rust.

See [`PLAN.md`](./PLAN.md) for the full design rationale, verification strategy, and six-phase roadmap, [`docs/ARCHITECTURE-RULES.md`](./docs/ARCHITECTURE-RULES.md) for enforced crate boundaries and engineering invariants, and [`review/07-progress-review.md`](./review/07-progress-review.md) / [`review/08-phase2-audit.md`](./review/08-phase2-audit.md) for the independent code audits that shaped our hardening and oracle gates.

---

## Current Progress

> **Status:** `main` @ `c34f29b` + Audit #08 follow-up verified locally · **Tests:** `352` passing on Linux CI / `353` on Windows (`1` Windows-only `#[cfg(not(unix))]` durability test) across `61` suites (incl. `88` independent adversarial tests across `15` suites) · **CI:** 7/7 jobs (`fmt`, `clippy -D warnings`, `test --workspace`, `wasm32-softfloat`, `SoftFloat C Oracle & Berkeley TestFloat`, `cargo-deny` with `0` advisory ignores & `openssl-sys` banned, `privacy-scan`).

| Phase | Scope | Status | Verified Milestones & Remaining Open Gates |
| --- | --- | --- | --- |
| **Phase 0 · Oracle & Experiments** | Bytecode census, Winch probe, SoftFloat oracle, storage bench, CPU profile baselines, interface scaffold | **Mostly complete** | **Done:** 8,807 contracts / 258.5M instructions scanned across 6 chains incl. Vaulta, Telos & WAX mainnets ([census](./docs/research/phase0-mainnet-bytecode-census.md)); Winch `1,200/1,200` epoch interrupts across Linux/Windows/macOS aarch64 ([probe](./docs/research/spike-02-winch-probe.md)); SoftFloat `92/92` ops verified in Linux CI against pinned BSD-3 `berkeley-softfloat-3` + `45` Berkeley TestFloat suites (`1,534,565` checks, `0` divergences); `redb 5.0` / `MDBX` hybrid benchmarked ([storage](./docs/research/spike-04-storage-bench.md)); bare-metal Spring CPU profile targets recorded ([profile](./docs/research/phase0-cpu-profile-targets.md)).<br>**Open:** Written MIT confirmation from licensor, formal human Phase 0.5 trait-freeze sign-off, Linux `aarch64` Winch run, project-hosted corpus archive with `--finality-data-history`. |
| **Phase 1 · Finality Light Client** | Primitives, crypto, Savanna finality core, atomic `safety.dat`, 25-section v8 snapshot read/write/diff, fork-aware P2P light client | **Code complete · Calendar soak open** | **Done:** Spring-exact `fc::raw` (`varuint32`/`varint32`, extensions), ECDSA K1/R1/WebAuthn/Ed25519 + BLS12-381 `_NUL_`, $O(N)$ `FinalityCore` + dual-policy QC verifier (`SB-01`/`SB-02`/`SB-05`), crash-safe `FileSafetyStore` (`SB-04` with strict same-slot equivocation rejection & honest Windows `UnsupportedDurability`), strict 25-section v8 snapshot comparator & streaming writer (`1.36 GiB` / `17.99M` rows byte-identical round-trip at `16.8 MiB` peak RSS; [roundtrip](./docs/research/phase1-snapshot-roundtrip.md)), pure-Rust `rustls` fork-aware P2P `light-client` (`4,900` live blocks / `4,841` real BLS12-381 QCs across Vaulta, Telos & Telos Testnet, `0` errors; [report](./docs/research/phase1-light-client.md)).<br>**Open:** Multi-week continuous tip soak across 2+ chains covering live policy rotations. |
| **Phase 2 · Validating Node** | 25-table state store + 3-level undo, clean-room `(0,0)` WASM frontend, `wasmi 2.0.5`, `197/197` host functions, transaction/action/authority pipeline, `replay` CLI, Layer 4/5 oracles, corpus replay | **In progress (Stages 1, 2 & Audit #08 full closure complete · External `nodeos` replay diff open)** | **Done (Stage 1 + Hardening + Stage 2 + Audit #08 Full Closure):** 25-table `ChainState` (`MemBackend` + `redb 5.0`, atomic `commit_block` / hook-first & forced-`Durable` `commit_irreversible_with_hook` / atomic WAL reset & short-write truncation, bounded `live_overlay_bytes`, flat reusable 3-level RAII undo journal, WAL spillover, exact Spring RAM billing, `diffs=0` live snapshot load/export); clean-room WebAssembly 1.0 MVP validator (`0` `eos-vm` code, `174/174` vs. local out-of-process `eos-vm` over `ANCR` v1), collision-free rewriter preserving exact high-arity `call_indirect` signature identity + pooled `wasmi 2.0.5` (`24–70×` VM-entry speedup; [perf report](./docs/research/phase2-stage2-perf-report.md)); **197/197** pure-Rust `env.*` intrinsics (`0` `unsafe`, incl. Spring `chain_config` validation, full `preactivate_feature` + block-header `protocol_feature_activation` enforcement, and speculative `mod_exp` guards); streaming zero-alloc `FcSha256Writer`; Layer 4 `DeltaSink` (`19` SHiP tables in exact Spring 3-phase `modified (LIFO) → removed (LIFO) → created (ascending)` order + `index256` 16-byte half-reversal + `BlockFinalityData`); `ChainSpec`-gated Alcor 200 ms / 30-round `EM`/`ED` keys & raw non-UTF-8 WebAuthn `rpid`; `antelope-node replay` CLI (`--export-snapshot`, `--compare-snapshot`, `--strict-code-meta`, `--deltas-out`, `--verify-ship-deltas`); live `telos-testnet` replay verified over **`2,050–5,000`** consecutive real Savanna blocks (`208–238 blk/s`, `0` errors, deterministic 25-section post-replay v8 snapshot export) + `203.1 KiB` offline CI Golden Real Block fixture; all validated findings from Audits #07 & #08 (incl. follow-up verification) closed and covered by `88` independent adversarial tests.<br>**Open:** Live `nodeos` snapshot-to-snapshot ($S_1 \to \text{replay} \to S_2'$ vs. `nodeos` $S_2$) & live SHiP stream comparison across Vaulta, Telos & Alcor 200 ms, BN254/BLS differential vectors against Spring C++, and multi-million-block corpus gate. |
| **Phase 3 · Compiled Tiers** | Wasmtime Winch baseline, out-of-process Cranelift tier, lockstep mode, `MDBX` Linux backend, DST finality/network fault simulation | **Planned** | Crate skeleton (`antelope-wasm-wasmtime`) and Phase 0 spikes (`winch-probe`, `softfloat-bench`, `storage-bench`) complete; implementation begins after Phase 2 replay gates pass. |
| **Phase 4 · Full Node** | P2P serving, Chain API (off-thread JSON/ABI), SHiP output, snapshot export, multi-month live shadowing beside `nodeos` | **Planned** | — |
| **Phase 5 · Production** | Block production & active Savanna finalizer voting (`decide_vote`), independent audit, staged rollout (`< 7/21` share) | **Planned** | — |

---

## Architecture Map (5 Layers + Conformance Harness + C SoftFloat CI Oracle)

Crates strictly flow top-to-bottom (`Layer 5 → Layer 4 → Layer 3 → Layer 2 → Layer 1`) with zero inverted dependencies and workspace-wide `unsafe_code = "deny"`:

| Layer | Crates | Responsibility |
| --- | --- | --- |
| **5 · Node Shell** | `crates/node/antelope-node` | CLI entrypoint (`light-client`, `replay`), pure-Rust `rustls` HTTPS + binary Antelope P2P, fork-aware header verification, Layer 4/5 replay verification, Chain API & SHiP output |
| **4 · Chain Core** | `crates/core/antelope-finality`, `crates/core/antelope-chain` | Savanna `finality_core`, atomic `safety.dat` voting store, dual-policy BLS12-381 QCs, `SavannaChainController`, `AuthorityChecker`, native system actions & protocol features |
| **3 · Contract Execution** | `crates/execution/antelope-wasm-frontend`, `antelope-wasm-engine`, `antelope-wasm-wasmi`, `antelope-wasm-wasmtime`, `antelope-host` | Clean-room `(0,0)` WebAssembly 1.0 MVP validator & collision-free SoftFloat/`call_depth` rewriter, engine-agnostic traits, `wasmi 2.0.5` reference interpreter, Wasmtime Winch/Cranelift tier, all `197` pure-Rust `env.*` host functions |
| **2 · State & Storage** | `crates/storage/antelope-state`, `antelope-snapshot` | 25 chainbase tables with 3-level nested RAII undo, bounded-RAM WAL reversible overlay, `redb 5.0` backend, strict v8 snapshot comparator & streaming writer |
| **1 · Foundations** | `crates/foundations/antelope-primitives`, `antelope-crypto`, `antelope-softfloat` | `Name`, `Checksum256`, spec-parameterized `BlockSlot`, `ChainSpec`, Spring `fc::raw` codecs, ECDSA K1/R1/WebAuthn/Ed25519 + BLS12-381, `#![no_std]` zero-dep SoftFloat 3e (`8086-SSE`, `92` ops, native + `wasm32`) |
| **Harness** | `crates/harness/antelope-conformance` | `ANCR` v1 length-prefixed binary/JSON IPC conformance traits across 6 harnesses (92-op `SoftFloatV1`, `WasmValidateV1`, etc.) for out-of-process C++ workers |
| **CI Oracle (non-workspace)** | `tools/softfloat-c-oracle` | Standalone test-only differential runner linking pinned BSD-3 `berkeley-softfloat-3` (`8086-SSE`) + `berkeley-testfloat-3` in Linux CI (zero workspace C deps, zero `eos-vm`) |

---

## Phase 0 Viability Spikes & Research (`spikes/`, `docs/research/`)

| Artifact | Purpose |
| --- | --- |
| `spikes/bytecode-census` · [mainnet census](./docs/research/phase0-mainnet-bytecode-census.md) | Bytecode scan across 6 public chains (`8,807` contracts, `258.5M` instructions) |
| `spikes/winch-probe` · [winch report](./docs/research/spike-02-winch-probe.md) | Wasmtime Winch epoch interrupts, native stack bounds, compile-time DoS & `memory.grow` |
| `spikes/softfloat-bench` · [softfloat oracle](./docs/research/phase0-softfloat-oracle.md) | In-module `wasm32` SoftFloat vs. host calls & C SoftFloat bit-exactness |
| `spikes/storage-bench` · [storage bench](./docs/research/spike-04-storage-bench.md) | `Mem` vs. `redb 5.0` vs. `MDBX` with 3-level undo & reversible spillover |
| [CPU profile targets](./docs/research/phase0-cpu-profile-targets.md) · [Stage 2 perf](./docs/research/phase2-stage2-perf-report.md) | Bare-metal Spring `eos-vm-oc` / `eos-vm-jit` / interpreter 26-workload µs baselines & pooled `wasmi 2.0.5` micro-benchmarks |
| [Snapshot comparator](./docs/research/phase0-snapshot-comparator.md) · [round-trip](./docs/research/phase1-snapshot-roundtrip.md) | 25-section canonical v8 snapshot comparator & byte-identical writer proofs |
| [Light client report](./docs/research/phase1-light-client.md) · [NEAR MPC study](./docs/research/near-mpc-integration.md) | Live P2P Savanna verification & post-equivalence companion threshold-signing study |

---

## Upstream Library Policy

Existing EOS Rio Rust libraries sit at the edges of the node and receive improvements **directly upstream** rather than being forked or vendored into this repository:

- `eosrio/rs-abieos` — pure-Rust ABI codec (MIT license, 500 ms / 200 ms timestamps, `EOS`/`SYS`/`EM`/`ED` keys, strict/lenient modes)
- `eosrio/hyperion-tools` — portable v8 snapshot (`hyperion-snapshot`) and SHiP v1 + `finality_data_history` (`hyperion-ship`) codecs
- `eosrio/fleet-router` — SHiP v1 and `finality_data_history` routing codecs

See [`docs/UPSTREAM-BACKLOG.md`](./docs/UPSTREAM-BACKLOG.md) and [`docs/SPRING-FORK-BACKPORTS.md`](./docs/SPRING-FORK-BACKPORTS.md).

---

## Privacy, Safety & Licensing Rules

- **License & Third-Party Notices:** MIT (`LICENSE`). Reference C++ provenance is pinned exclusively to MIT-licensed `AntelopeIO/spring` `main` (`e6a99f68b`) plus MIT-licensed community fork fixes (see [`provenance.toml`](./provenance.toml)). Required BSD-3-Clause (Berkeley SoftFloat 3e) and NCSA/Apache-2.0-with-LLVM-exception (`compiler-rt`) notices are preserved in [`THIRD_PARTY_NOTICES.md`](./THIRD_PARTY_NOTICES.md).
- **No `eos-vm`, Wasmer, or `openssl-sys` linkage:** `eos-vm` (`EOS VM License v1.0` Clause 3) is **never** ported or linked in-process — differential checks run strictly out-of-process over `ANCR` v1 pipes in a separate local oracle repository. Wasmer, `eos-vm*`, `openssl-sys`, and BUSL-1.1/BSL crates are banned in [`deny.toml`](./deny.toml).
- **No private infrastructure data:** Never commit private hostnames, RFC1918/Tailscale IPs, internal ports, local filesystem paths, snapshots, or signing keys. Enforced in CI by `privacy-scan`.

---

## Quickstart

```bash
# Run all local formatting, lint, workspace test (incl. adversarial + Golden Real Block), and wasm32 gates
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo check -p antelope-softfloat --target wasm32-unknown-unknown --features wasm-exports
cargo deny --all-features check

# Follow a live public Savanna chain over P2P from a local v8 snapshot
cargo run --release -p antelope-node -- light-client --help

# Replay blocks from a v8 snapshot (P2P, RPC, or offline block file) with Layer 4 SHiP & Layer 5 snapshot diff
cargo run --release -p antelope-node -- replay --help

# Run the pooled wasmi + HostRuntime CPU-profile micro-benchmark
cargo run --release -p antelope-wasm-wasmi --example bench_cpu_profile

# Compare or byte-identical round-trip a Spring v8 portable snapshot (all 25 sections)
cargo run --release -p antelope-snapshot --bin antelope-snapshot-diff -- --help

# Run the fail-closed out-of-process eos-vm differential test (requires local antelope-compat-cpp)
ANTELOPE_COMPAT_CPP_BIN=/path/to/antelope-compat-cpp \
  cargo test --release -p antelope-wasm-frontend --test eos_vm_oracle_diff -- --ignored

# Run the standalone BSD-3 C SoftFloat + Berkeley TestFloat oracle (Linux)
SOFTFLOAT_C_DIR=/path/to/berkeley-softfloat-3 TESTFLOAT_GEN_BIN=/path/to/testfloat_gen \
  cargo run --release --manifest-path tools/softfloat-c-oracle/Cargo.toml
```
