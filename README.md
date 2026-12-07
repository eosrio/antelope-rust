# antelope-rust

An independent, MIT-licensed Antelope (Spring / Savanna) node implementation in Rust.

See [`PLAN.md`](./PLAN.md) for the full design rationale, verification strategy, and six-phase roadmap, [`docs/ARCHITECTURE-RULES.md`](./docs/ARCHITECTURE-RULES.md) for enforced crate boundaries and engineering invariants, and [`review/07-progress-review.md`](./review/07-progress-review.md) / [`review/08-phase2-audit.md`](./review/08-phase2-audit.md) for the independent code audits that shaped our hardening and oracle gates.

---

## Current Status

> **State:** Live **Alcor Testnet (200 ms Savanna)** full-node sync, transaction submission, embedded monitoring WebUI, and **36/36** live VM differential checks verified bit-for-bit against Spring `v1.2.2` · **Tests:** `470` passing on Linux CI / `471` on Windows (`1` Windows-only `#[cfg(not(unix))]` durability test) across `56` suites (incl. `136` independent adversarial tests across `25` suites + `33`-case triple-tier local VM lockstep) · **CI:** 7/7 jobs (`fmt`, `clippy -D warnings`, `test --workspace`, `wasm32-softfloat`, `SoftFloat C Oracle & Berkeley TestFloat`, `cargo-deny` with `0` advisory ignores & `openssl-sys` banned, `privacy-scan`).

### What Works Today

- **Live Full Node (`antelope-node run`):**
  - Declarative strict TOML configuration (`--config <path.toml>` with CLI overrides) and **instant persistent restart** from `MDBX` / `redb` + `fork_db.dat` without re-importing snapshots.
  - Full-duplex binary Antelope P2P client & server with automatic sync-to-live catchup, real-time Savanna block & BLS12-381 QC verification, and multi-branch fork switching (`SB-05`).
  - Off-thread HTTP/1.1 Chain API (`rs_abieos`) supporting read queries (`/v1/chain/get_info`, `get_block`, `get_account`, `get_table_rows`, `get_abi`, `get_code_hash`, `abi_*`), live signed transaction submission (`/v1/chain/push_transaction`, `/v1/chain/send_transaction`, `/v1/chain/send_read_only_transaction`), and opt-in `/v1/producer/*` control & atomic v8 snapshot APIs.
  - Pure-Rust RFC 6455 **SHiP v1 WebSocket server** streaming blocks, traces, Spring LIFO table deltas, and `finality_data_history`.
  - Opt-in **block production & active Savanna finalizer voting** (`LocalKeyStore`, `SB-04` persist-before-vote `FileSafetyStore`, WTMsig multi-sig authority, dual-policy QC aggregation).
- **Embedded Read-Only Operator WebUI (`--monitor-listen`):**
  - Zero-dependency single-binary live dashboard (`/`), Server-Sent Events stream (`/api/stream`), JSON telemetry (`/api/snapshot`), and Prometheus `/metrics`.
  - Real-time head/LIB/finality lag, block/QC/WASM/commit/LIB-flush latency percentiles (`p50`/`p95`/`p99`/`max`), WASM module cache hit rate, per-action contract execution profiler (`calls`, `avg_us`, `max_us`), MDBX/overlay storage usage, and per-peer RTT/sync state.
- **Multi-Tier Deterministic WASM VM & `197/197` Pure-Rust Host Intrinsics:**
  - Clean-room `(0,0)` WebAssembly 1.0 MVP validator & collision-free SoftFloat/`call_depth` rewriter (`antelope-wasm-frontend`).
  - Pluggable execution tiers: **`wasmi 2.0.5`** reference interpreter, **Wasmtime `51.0` Winch** single-pass baseline compiler (default for `run`), **out-of-process Cranelift** optimizing compiler with automatic Winch fallback, and **`lockstep`** (`wasmi == Winch`).
  - Pure-Rust `#![forbid(unsafe_code)]` SoftFloat 3e (`92/92` ops verified against BSD-3 `berkeley-softfloat-3` + `45` Berkeley TestFloat suites, `1,534,565` checks, `0` divergences) and all `197` Spring `env.*` host functions.
- **Live Alcor Testnet (200 ms Savanna) End-to-End & Differential VM Parity (`antelope-vm-suite`):**
  - Continuously syncing and finalizing live 200 ms Savanna blocks (`Winch` + `MDBX`), with live signed transactions pushed through our local HTTP RPC landing finalized across independent BPs.
  - Pure-Rust `wasm-encoder` VM differential suite (`crates/harness/antelope-vm-suite`, zero C/C++ toolchain) deploying two contracts (`vmtest_primary`, `21,403 B` importing `161` Spring `env.*` intrinsics; `vmtest_peer`, `1,101 B`) and proving **36/36 live differential checks** against Spring `v1.2.2` (`eos-vm` / LLVM-18 `eos-vm-oc`):
    - **11/11 positive suites** (`wcore`, `float` SoftFloat/`i128`/`f128`, `dbprim`, `dbidx` across all 5 secondary index families, `crypto1`, `crypto2` all 7 `CRYPTO_PRIMITIVES`, `bls` all 10 `BLS_PRIMITIVES2` incl. 576 B Fp12 pairing, `sysinfo`, `exitok`, 4-stage cross-contract `xcall`/`require_recipient`/`ping`/`pong` with bidirectional `eosio.code`, and `cfa` + `packed_context_free_data`) — **100% `action_mroot == Spring`**.
    - **3/3 multi-index tables** raw-byte & ABI-decoded identical + **2/2 byte-exact RAM usage parity** (`ram_usage` exact to the single byte vs Spring `v1.2.2`).
    - **14/14 negative runtime traps** & **6/6 invalid-WASM `setcode` validation cases** rejected by both our Rust node and Spring `v1.2.2`.
    - Live testing already paid off: caught and fixed a real consensus edge case on Alcor `#5,418,634` (`__ashrti3` `shift >= 128` x86-64 `wrapping_shr` parity with Spring `compiler_builtins.cpp:17-23`) verified by Savanna `finality_mroot_claim` healing on replay.

---

## Roadmap Progress

| Phase | Scope | Status | Verified Milestones & Remaining Open Gates |
| --- | --- | --- | --- |
| **Phase 0 · Oracle & Experiments** | Bytecode census, Winch probe, SoftFloat oracle, storage bench, CPU profile baselines, interface scaffold | **Mostly complete** | **Done:** 8,807 contracts / 258.5M instructions scanned across 6 chains incl. Vaulta, Telos & WAX mainnets ([census](./docs/research/phase0-mainnet-bytecode-census.md)); Winch `1,200/1,200` epoch interrupts across Linux/Windows/macOS aarch64 ([probe](./docs/research/spike-02-winch-probe.md)); SoftFloat `92/92` ops verified in Linux CI against pinned BSD-3 `berkeley-softfloat-3` + `45` Berkeley TestFloat suites (`1,534,565` checks, `0` divergences); `redb 5.0` / `MDBX` hybrid benchmarked ([storage](./docs/research/spike-04-storage-bench.md)); bare-metal Spring CPU profile targets recorded ([profile](./docs/research/phase0-cpu-profile-targets.md)).<br>**Open:** Written MIT confirmation from licensor, formal human Phase 0.5 trait-freeze sign-off, Linux `aarch64` Winch run, project-hosted corpus archive with `--finality-data-history`. |
| **Phase 1 · Finality Light Client** | Primitives, crypto, Savanna finality core, atomic `safety.dat`, 25-section v8 snapshot read/write/diff, fork-aware P2P light client | **Code complete · Calendar soak open** | **Done:** Spring-exact `fc::raw` (`varuint32`/`varint32`, extensions), ECDSA K1/R1/WebAuthn/Ed25519 + BLS12-381 `_NUL_`, $O(N)$ `FinalityCore` + dual-policy QC verifier (`SB-01`/`SB-02`/`SB-05`), crash-safe `FileSafetyStore` (`SB-04` with strict same-slot equivocation rejection & honest Windows `UnsupportedDurability`), strict 25-section v8 snapshot comparator & streaming writer (`1.36 GiB` / `17.99M` rows byte-identical round-trip at `16.8 MiB` peak RSS; [roundtrip](./docs/research/phase1-snapshot-roundtrip.md)), pure-Rust `rustls` fork-aware P2P `light-client` (`4,900` live blocks / `4,841` real BLS12-381 QCs across Vaulta, Telos & Telos Testnet, `0` errors; [report](./docs/research/phase1-light-client.md)).<br>**Open:** Multi-week continuous tip soak across 2+ chains covering live policy rotations. |
| **Phase 2 · Validating Node** | 25-table state store + 3-level undo, clean-room `(0,0)` WASM frontend, `wasmi 2.0.5`, `197/197` host functions, transaction/action/authority pipeline, `replay` CLI, Layer 4/5 oracles, corpus replay | **Core complete · External `nodeos` replay corpus open** | **Done:** 25-table `ChainState` (`MemBackend` + `redb 5.0` + `MdbxBackend`, atomic `commit_block` / hook-first & forced-`Durable` `commit_irreversible_with_hook` / atomic WAL reset & short-write truncation, bounded `live_overlay_bytes`, flat reusable 3-level RAII undo journal, exact Spring RAM billing, `diffs=0` live snapshot load/export); clean-room WebAssembly 1.0 MVP validator (`0` `eos-vm` code, `174/174` vs. local out-of-process `eos-vm` over `ANCR` v1), collision-free rewriter preserving exact high-arity `call_indirect` signature identity + pooled `wasmi 2.0.5` (`24–70×` VM-entry speedup; [perf report](./docs/research/phase2-stage2-perf-report.md)); **197/197** pure-Rust `env.*` intrinsics (`0` `unsafe`, incl. Spring `chain_config` validation, full `preactivate_feature` + block-header `protocol_feature_activation` enforcement, speculative `mod_exp` guards, verbatim MIT Spring BN254 & BLS12-381 vectors, and Spring-exact `__ashrti3` shift masking); streaming zero-alloc `FcSha256Writer`; Layer 4 `DeltaSink` (`19` SHiP tables in exact Spring 3-phase `modified (LIFO) → removed (LIFO) → created (ascending)` order + `index256` 16-byte half-reversal + `BlockFinalityData`); `ChainSpec`-gated Alcor 200 ms / 30-round `EM`/`ED` keys & raw non-UTF-8 WebAuthn `rpid`; `antelope-node replay` CLI; live `telos-testnet` replay verified over **`2,050–5,000`** consecutive real Savanna blocks (`0` errors) + `203.1 KiB` offline CI Golden Real Block fixture; all validated findings from Audits #07 & #08 closed.<br>**Open:** Live `nodeos` snapshot-to-snapshot ($S_1 \to \text{replay} \to S_2'$ vs. `nodeos` $S_2$) & live SHiP stream comparison across Vaulta, Telos & Alcor 200 ms, and multi-million-block corpus gate. |
| **Phase 3 · Compiled Tiers** | Wasmtime Winch baseline, out-of-process Cranelift tier, lockstep mode, `MDBX` backend, Savanna voting engine & 10,000-run DST fault simulation | **Stage 1 complete · Full corpus lockstep & Linux perf open** | **Done (Stage 1):** Real Wasmtime `51.0.0` **Winch baseline** (Approach B in-module `antelope-softfloat`, statically typed `Linker::func_wrap`, pooled `Store` reset, per-thread epoch interruption, transparent `wasmi` `memory.grow(-1)` fallback), **out-of-process Cranelift** (`antelope-cranelift-compiler` worker, `Inlining::Yes`, compile timeout + Winch fallback, SHA-256/version-keyed `.aclr` cache; `fpu` Approach B `610.8 µs` = `10.9×` over `wasmi`, `mem (wasm)` `53.5 µs` = `6.5×`; [compiled bench](./docs/research/phase3-compiled-tiers-bench.md)), **`LockstepEngine`** (`wasmi == Winch` bit-for-bit across **`2,050`** consecutive live `telos-testnet` blocks / `2,149` real actions incl. `cloakzoracle::push` >191k `__udivti3` calls, `0` divergences + **`antelope-vm-suite` 33/33 triple-tier `Wasmi == Winch == Cranelift`** & **36/36 live Alcor Testnet vs. Spring `v1.2.2`**), Spike-4-tuned **`MdbxBackend`** (`prime_for_permaopen`, 32-shard `reset`/`renew` RO pool, forced-`Durable` LIB commits, `2.54×` faster load / `4.14×` faster export / `24.5%` smaller than `redb` on `proton-testnet` `2.32M` rows, `0` diffs), `antelope-node replay --backend mdbx --engine wasmi\|winch\|cranelift\|lockstep`, concrete **`SavannaFinalityEngine`** (`decide_vote` + `SB-04` persist-before-vote + BLS signing), and **10,000/10,000 deterministic 21-finalizer DST runs** (partitions, drops, Byzantine equivocators, mid-`safety.dat` crashes, policy rotations, stalls) with **`0` conflicting finalizations**.<br>**Open:** Multi-million-block lockstep corpus replay, bare-metal Linux 200 ms / 500 ms budget profiling on mainnet-scale MDBX, and human review of the 3 narrowly scoped `unsafe` boundaries (`oop_compiler.rs`, `scoped_host.rs`, `mdbx_backend.rs`). |
| **Phase 4 · Full Node** | P2P serving, off-thread Chain API (`rs_abieos`), SHiP v1 WebSocket output, snapshots out, TOML config, instant restart, embedded monitoring WebUI, live shadowing beside `nodeos` | **Operational on live testnets · Multi-month soak open** | **Done (`0` new `unsafe`):** Crash-safe indexed `BlockLog` + `ForkDbStore` with **instant persistent resume** (no snapshot re-import on restart) + strict TOML `--config`; rate-limited `SB-06`-capped Antelope binary `net_plugin` P2P server (`p2p_server.rs`, post-validation relay only) + P2P sync-to-live handshake; pure-Rust off-thread HTTP/1.1 Chain API (`http_api.rs` — `/v1/chain/*`, `/v1/chain/push_transaction`, `/v1/chain/send_transaction`, `/v1/node/get_supported_apis`, opt-in `--enable-admin-snapshot-api` `/v1/producer/create_snapshot`, powered off-thread by `rs_abieos v0.7.0` with hard body/concurrency/deadline limits); pure-Rust RFC 6455 **SHiP v1 WebSocket server** (`ship_server.rs`); **embedded read-only Monitor WebUI** (`monitor.rs`, `monitor_ui.html` — live SSE stream, JSON snapshot, Prometheus `/metrics`, latency percentiles, WASM cache & per-action profiler); single-writer full node runtime (`antelope-node run`, 16 MiB writer stack for deep contracts on Windows); verified live on **`telos-testnet`** (`shadow`: **`550`** consecutive Savanna blocks, `99` RPC cross-checks vs Spring `v1.4.1`, `0` divergences; [shadow report](./docs/research/phase4-shadow-report.md)) AND continuously live on **Alcor Testnet (200 ms Savanna)** (live tx submission + **36/36** VM differential parity vs Spring `v1.2.2`).<br>**Open:** Multi-month continuous tip shadowing beside `nodeos` across multiple chains (with live `nodeos` daily snapshot & live SHiP stream byte comparison), RPC error-code fidelity polish, and load/abuse testing. |
| **Phase 5 · Production** | Block production, mempool scheduling, active Savanna finalizer voting (`decide_vote`), multi-branch fork switching (`SB-05`), producer APIs, independent audit, staged rollout (`< 7/21` share) | **Stage 1 complete · Independent audit & staged rollout open** | **Done (Stage 1 — `0` new `unsafe`):** Trait-based `BlockSigner` + redacted `LocalKeyStore` supporting Spring `--signature-provider PUB=KEY:...` (WIF, `PVT_K1_`, `PVT_R1_`, `PVT_BLS_`), `--signature-provider-file`, and WTMsig multi-sig `BlockSigningAuthority::V0`; dual-policy `AggregatingQc` (verify-before-aggregate, mixed active-Strong/pending-Weak dual-voter alignment, atomic received QCs, 0-weight strong-voter bitsets); `SavannaBlockHeaderState::build_next_header_state` & Spring Savanna fork choice (`fork_choice_key`); `SavannaChainController::produce_block` (mandatory preactivated features, `onblock`, Level-2 RAII mempool packing, `set_proposed_producers*` / `set_finalizers` diff emission & incoming header policy-diff validation, reversible `pop_head_block`); bounded `PendingTrxPool`, bounded body-verified `SavannaForkTree` (`SB-05` branch lockout, $O(N)$ pruning), `FinalizerVoterPool<FileSafetyStore>` (`SB-04` persist-before-vote + startup FSI fast-forward), cancel-safe full-duplex `P2pReadHalf`/`P2pWriteHalf`, source-excluding `GossipHub` with verified-only BLS vote relay, atomic multi-block fork switching, opt-in `--enable-producer-api` (`403` default, 6 `/v1/producer/*` endpoints); verified via **4-node live loopback TCP P2P Savanna testnet E2E** (rotating producers, HTTP->P2P->block->SHiP v1, real BLS12-381 voting & 2-chain LIB, competing fork switching + `SB-05`, `safety.dat` crash-restart `SB-04`, on-chain dual-policy rotation) + two-pass Cold Verifier sign-off (`CLEAN`; [production report](./docs/research/phase5-production-report.md)).<br>**Open:** Multi-week mixed Rust/Spring testnet producer & finalizer soak, external independent security & cryptography audit, KMS/MPC `BlockSigner` integration, and staged `< 7/21` mainnet rollout. |

---

## Architecture Map (5 Layers + Conformance & VM Harnesses + C SoftFloat CI Oracle)

Crates strictly flow top-to-bottom (`Layer 5 → Layer 4 → Layer 3 → Layer 2 → Layer 1`) with zero inverted dependencies and workspace-wide `unsafe_code = "deny"`:

| Layer | Crates | Responsibility |
| --- | --- | --- |
| **5 · Node Shell** | `crates/node/antelope-node` | CLI (`light-client`, `replay`, `run`, `shadow`), strict TOML `--config`, instant persistent resume, pure-Rust `rustls` HTTPS + full-duplex binary Antelope P2P client & server, `BlockLog` + `ForkDbStore`, bounded mempool, multi-branch `SavannaForkTree` + active BLS12-381 `FinalizerVoterPool`, off-thread `rs_abieos` HTTP/1.1 Chain + opt-in Producer API, pure-Rust RFC 6455 SHiP v1 WebSocket server, embedded read-only Monitor WebUI (`/` + SSE + `/api/snapshot` + `/metrics`), atomic snapshot export |
| **4 · Chain Core** | `crates/core/antelope-finality`, `crates/core/antelope-chain` | Savanna `finality_core`, atomic `safety.dat` voting store, dual-policy BLS12-381 QCs, `SavannaChainController`, `AuthorityChecker`, native system actions & protocol features |
| **3 · Contract Execution** | `crates/execution/antelope-wasm-frontend`, `antelope-wasm-engine`, `antelope-wasm-wasmi`, `antelope-wasm-wasmtime`, `antelope-host` | Clean-room `(0,0)` WebAssembly 1.0 MVP validator & collision-free SoftFloat/`call_depth` rewriter, engine-agnostic traits, `wasmi 2.0.5` reference interpreter, Wasmtime Winch/Cranelift/Lockstep tiers, all `197` pure-Rust `env.*` host functions |
| **2 · State & Storage** | `crates/storage/antelope-state`, `antelope-snapshot` | 25 chainbase tables with 3-level nested RAII undo, bounded-RAM WAL reversible overlay, `MemBackend` + `redb 5.0` + `libmdbx 0.9` (`MdbxBackend`), strict v8 snapshot comparator & streaming writer |
| **1 · Foundations** | `crates/foundations/antelope-primitives`, `antelope-crypto`, `antelope-softfloat` | `Name`, `Checksum256`, spec-parameterized `BlockSlot`, `ChainSpec`, Spring `fc::raw` codecs, ECDSA K1/R1/WebAuthn/Ed25519 + BLS12-381, `#![no_std]` zero-dep SoftFloat 3e (`8086-SSE`, `92` ops, native + `wasm32`) |
| **Harnesses** | `crates/harness/antelope-conformance`, `crates/harness/antelope-vm-suite` | `ANCR` v1 binary/JSON IPC conformance traits for out-of-process C++ workers (`antelope-conformance`); pure-Rust `wasm-encoder` VM contract suite (`vmtest_primary` + `vmtest_peer` + negative corpus) with triple-tier local lockstep & live Spring differential runner (`antelope-vm-suite`) |
| **CI Oracle (non-workspace)** | `tools/softfloat-c-oracle` | Standalone test-only differential runner linking pinned BSD-3 `berkeley-softfloat-3` (`8086-SSE`) + `berkeley-testfloat-3` in Linux CI (zero workspace C deps, zero `eos-vm`) |

---

## Phase 0 Viability Spikes & Research (`spikes/`, `docs/research/`)

| Artifact | Purpose |
| --- | --- |
| `spikes/bytecode-census` · [mainnet census](./docs/research/phase0-mainnet-bytecode-census.md) | Bytecode scan across 6 public chains (`8,807` contracts, `258.5M` instructions) |
| `spikes/winch-probe` · [winch report](./docs/research/spike-02-winch-probe.md) | Wasmtime Winch epoch interrupts, native stack bounds, compile-time DoS & `memory.grow` |
| `spikes/softfloat-bench` · [softfloat oracle](./docs/research/phase0-softfloat-oracle.md) | In-module `wasm32` SoftFloat vs. host calls & C SoftFloat bit-exactness |
| `spikes/storage-bench` · [storage bench](./docs/research/spike-04-storage-bench.md) | `Mem` vs. `redb 5.0` vs. `MDBX` with 3-level undo & reversible spillover |
| [CPU profile targets](./docs/research/phase0-cpu-profile-targets.md) · [Stage 2 perf](./docs/research/phase2-stage2-perf-report.md) · [Phase 3 compiled tiers](./docs/research/phase3-compiled-tiers-bench.md) | Bare-metal Spring OC/JIT/Interp 26-workload baselines, pooled `wasmi 2.0.5`, and Wasmtime Winch / OOP Cranelift benchmarks |
| [Snapshot comparator](./docs/research/phase0-snapshot-comparator.md) · [round-trip](./docs/research/phase1-snapshot-roundtrip.md) | 25-section canonical v8 snapshot comparator & byte-identical writer proofs |
| [Light client report](./docs/research/phase1-light-client.md) · [Phase 4 shadow report](./docs/research/phase4-shadow-report.md) · [Phase 5 production report](./docs/research/phase5-production-report.md) · [NEAR MPC study](./docs/research/near-mpc-integration.md) | Live P2P Savanna verification, `Winch` + `MDBX` full-node shadowing vs. Spring `v1.4.1`, Phase 5 block production & 4-node Savanna testnet E2E, & companion threshold-signing study |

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

### 1. Local CI Gates

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo check -p antelope-softfloat --target wasm32-unknown-unknown --features wasm-exports
cargo deny --all-features check
```

### 2. Run a Live Full Node with TOML Config & Embedded Monitor WebUI

Create a local config file (e.g., `node.local.toml`, ignored by `.gitignore`) referencing one of the built-in network specs in [`specs/`](./specs) (`alcor-testnet.toml`, `telos-testnet.toml`, `telos.toml`, `vaulta.toml`, `jungle4.toml`):

```toml
[chain]
spec = "specs/alcor-testnet.toml"
snapshot = "snapshots/latest.bin" # only needed on initial bootstrap; subsequent starts resume MDBX + ForkDB directly

[node]
backend = "mdbx"
engine = "winch"
data_dir = "data/node-run"

[p2p]
listen = "127.0.0.1:19876"
peers = ["<public-p2p-peer-host:port>"]

[http]
listen = "127.0.0.1:18888"

[ship]
listen = "127.0.0.1:18080"

[monitor]
listen = "127.0.0.1:9090" # read-only operator WebUI (/), SSE (/api/stream), JSON (/api/snapshot), /metrics
```

```bash
cargo build --release -p antelope-node
./target/release/antelope-node run --config node.local.toml
# Open http://127.0.0.1:9090/ for live telemetry, latency histograms, peer sync, and per-action VM profiling.
# Pass --reset-from-snapshot to wipe persisted state and re-import [chain].snapshot.
# For block production & active Savanna voting, add [producer] (prefer signature_provider_file over inline keys).
```

### 3. Run the Pure-Rust VM Differential Suite (`antelope-vm-suite`)

```bash
# Run all 33 VM cases locally in triple-tier lockstep (Wasmi == Wasmtime Winch == Wasmtime Cranelift)
cargo run --release -p antelope-vm-suite -- local

# Inspect the generated WebAssembly 1.0 MVP binaries & binary ABIs on disk
cargo run --release -p antelope-vm-suite -- dump --out-dir /tmp/vm-suite-artifacts

# Deploy & run all 36 live differential checks against a live Spring nodeos RPC through your local Rust node
cargo run --release -p antelope-vm-suite -- live \
  --local-rpc http://127.0.0.1:18888 \
  --ref-rpc https://api.acc.alcor.exchange \
  --primary-account <acct1> --peer-account <acct2> \
  --key-file /path/to/testnet-key.json
```

### 4. Light Client, Replay, Shadow, Benchmarks, DST & Oracles

```bash
# Follow a live public Savanna chain over P2P from a local v8 snapshot
cargo run --release -p antelope-node -- light-client --help

# Replay blocks from a v8 snapshot (P2P, RPC, or offline block file) with Layer 4 SHiP & Layer 5 snapshot diff
cargo run --release -p antelope-node -- replay --help

# Shadow a live public Savanna chain beside a reference nodeos RPC endpoint
cargo run --release -p antelope-node -- shadow --help

# Run the pooled wasmi + HostRuntime CPU-profile micro-benchmark
cargo run --release -p antelope-wasm-wasmi --example bench_cpu_profile

# Run the Wasmtime Winch + OOP Cranelift compiled-tier benchmark (build worker binary first)
cargo build --release -p antelope-wasm-wasmtime --bin antelope-cranelift-compiler
cargo run --release -p antelope-wasm-wasmtime --example bench_compiled_tiers

# Run the full 10,000-run deterministic 21-finalizer Savanna DST campaign
cargo test --release -p antelope-finality --test adversarial_phase3_dst

# Compare or byte-identical round-trip a Spring v8 portable snapshot (all 25 sections)
cargo run --release -p antelope-snapshot --bin antelope-snapshot-diff -- --help

# Run the fail-closed out-of-process eos-vm differential test (requires local antelope-compat-cpp)
ANTELOPE_COMPAT_CPP_BIN=/path/to/antelope-compat-cpp \
  cargo test --release -p antelope-wasm-frontend --test eos_vm_oracle_diff -- --ignored

# Run the standalone BSD-3 C SoftFloat + Berkeley TestFloat oracle (Linux)
SOFTFLOAT_C_DIR=/path/to/berkeley-softfloat-3 TESTFLOAT_GEN_BIN=/path/to/testfloat_gen \
  cargo run --release --manifest-path tools/softfloat-c-oracle/Cargo.toml
```
