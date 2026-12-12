<div align="center">

<img src="./docs/assets/logo-alpha.svg" alt="antelope-rust logo" width="120" height="120">

# antelope-rust

**An independent, MIT-licensed Antelope (Spring / Savanna) full node, block producer, and BLS12-381 finalizer written in Rust.**

[![CI](https://github.com/eosrio/antelope-rust/actions/workflows/ci.yml/badge.svg)](https://github.com/eosrio/antelope-rust/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/static/v1?label=License&message=MIT&color=f97316)](./LICENSE)
[![Rust](https://img.shields.io/static/v1?label=Rust&message=2024+Edition&color=ea580c)](https://www.rust-lang.org/)
[![Consensus](https://img.shields.io/static/v1?label=Consensus&message=Savanna+200ms+BLS12-381&color=38bdf8)](./docs/getting-started.md)

[Website](https://eosrio.github.io/antelope-rust/) · [Documentation](https://eosrio.github.io/antelope-rust/docs.html) · [Deep API & WormDB](./docs/deep-api.md) · [Engineering Plan](./PLAN.md) · [Architecture Rules](./docs/ARCHITECTURE-RULES.md) · [Roadmap](./docs/roadmap.md)

</div>

---

## Current Status

- **Live Testnet Verified:** Continuously syncing, finalizing, and producing **30/30 consecutive rounds** (`0` fork switches, `~0.56 ms` p50 apply latency) on **Alcor Testnet (200 ms Savanna)** alongside Spring `v1.2.2`, with **36/36** live VM differential checks matching Spring bit-for-bit (`action_mroot`, multi-index tables, exact single-byte `ram_usage`, runtime traps, and invalid-WASM rejections).
- **Deterministic Multi-Tier WASM VM:** Clean-room WebAssembly 1.0 MVP frontend (`0` `eos-vm` code), pure-Rust `#![forbid(unsafe_code)]` SoftFloat 3e (`92/92` ops, `1,534,565` C SoftFloat & Berkeley TestFloat checks, `0` divergences), `197/197` pure-Rust `env.*` host intrinsics, and pluggable `wasmi`, Wasmtime `Winch`, out-of-process `Cranelift`, and `lockstep` tiers.
- **Full Operator Node & Binary Deep API:** Persistent `MDBX` / `redb` state with instant restart (`fork_db.dat`), full-duplex Antelope P2P client & server, off-thread `rs_abieos` HTTP/1.1 Chain & Producer API (with zero-missed-blocks `antelope-node drain` graceful upgrade & finalizer pause), pure-Rust RFC 6455 SHiP v1 WebSocket server (`finality_data_history`), binary `ADEP v1` Deep API (zero-contention MDBX MVCC scans + credit-paced delta streams), pipelined native `WormWire v1` push sink, Savanna BLS12-381 finalizer (`SB-04` `safety.dat` + `antelope-node keygen`), and an embedded Monitor WebUI (`/` + SSE + JSON + 41 Prometheus metrics).
- **CI & Verification:** `650+` passing workspace tests across `20` crates · **7/7 CI jobs** (`fmt`, `clippy -D warnings`, `test --workspace`, `wasm32-softfloat`, `SoftFloat C Oracle & Berkeley TestFloat`, `cargo-deny` with `0` advisory ignores, `privacy-scan`).

---

## Quickstart

### 1. Build

```bash
cargo build --release -p antelope-node
```

On x86-64 and AArch64, add `--features native-blst` for faster Savanna vote verification.
Default and WebAssembly builds use pure Rust.

### 2. Configure

Copy [`docs/examples/node-config.example.toml`](./docs/examples/node-config.example.toml) to a gitignored `node.local.toml` and point it at one of the built-in chain specs in [`specs/`](./specs/README.md) (`alcor-testnet.toml`, `telos-testnet.toml`, `telos.toml`, `vaulta.toml`, `jungle4.toml`):

```toml
[chain]
spec = "specs/alcor-testnet.toml"
snapshot = "snapshots/latest.bin" # only used on initial bootstrap; restarts resume MDBX directly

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

### 3. Run

```bash
./target/release/antelope-node run --config node.local.toml
# Open http://127.0.0.1:9090/ for live telemetry, latency histograms, peer sync, and per-action VM profiling.
```

---

## Documentation

| Guide | Topics Covered |
| --- | --- |
| [Build a smart contract](./docs/smart-contracts.md) | Rust example, [coding skills](./.agents/skills/), local MCP tests, RAM payers and [LLM index](./llms.txt) |
| [Getting Started](./docs/getting-started.md) | Prerequisites, building from source, persistent restarts, CLI subcommands (`run`, `light-client`, `replay`, `shadow`, `keygen`), and local CI gates. |
| [Configuration & Chain Specs](./docs/configuration.md) | Complete strict TOML reference (`[chain]`, `[node]`, `[p2p]`, `[http]`, `[ship]`, `[monitor]`, `[snapshots]`, `[producer]`), CLI precedence, and built-in `specs/*.toml`. |
| [Block Production & Finalizer](./docs/block-production.md) | `antelope-node keygen` (`bls` / `k1` / `r1`), Spring-exact `produce_time_offset_us` / `last_block_time_offset_us`, zero-spike deferred LIB commit, `SB-04` `safety.dat`, live-only voting guard, and on-chain registration. |
| [Architecture](./docs/architecture.md) | Five-layer crate map (`Layer 5 -> Layer 1`), single-writer runtime, `MDBX`/`redb` 3-level RAII undo & WAL spillover, Savanna `SB-01`..`SB-06` invariants, 3 audited `unsafe` boundaries, and upstream library policy. |
| [Deterministic WASM VM & Conformance](./docs/vm-and-conformance.md) | Clean-room `(0,0)` MVP frontend, `wasmi` / `Winch` / OOP `Cranelift` / `lockstep` tiers, SoftFloat 3e C oracle, `197/197` host intrinsics, `antelope-vm-suite` (`33/33` local & `36/36` live Spring parity), and DST/oracle commands. |
| [APIs, SHiP v1 & Operator Monitor](./docs/apis-and-monitoring.md) | All 28 HTTP/1.1 Chain, Node & opt-in Producer endpoints, RFC 6455 SHiP v1 WebSocket server, embedded Monitor WebUI, and all 28 Prometheus `/metrics` series. |
| [Roadmap & Verification Status](./docs/roadmap.md) | Phase 0 through Phase 5 completed milestones, open release gates, independent audit references, and licensing/privacy rules. |
| [Research, Benchmarks & Reports](./docs/research.md) | Index of Phase 0 viability spikes, mainnet bytecode census, Winch/Cranelift/storage benchmarks, light-client, shadow, and production E2E reports. |

### Build the website locally

The Python generator combines the landing page in `tools/site/`, the [node manual](https://eosrio.github.io/antelope-rust/docs.html), and the light client demo into a single Pages artifact. Guide and report URLs stay at their original paths.

```bash
python3 tools/build-docs.py --out _site --check
python3 -m http.server -d _site 8000
```

For the interactive signature check and live light client, run the following before generating the site. Pages runs both builds. The signature bundle uses Node.js 22 and the public test fixture. The WASM build needs the `wasm32-unknown-unknown` target and the `wasm-bindgen-cli` version in `Cargo.lock`.

```bash
(cd tools/site && npm ci --ignore-scripts && npm run build)
python3 tools/light-client-demo/build-demo-wasm.py
```

---

## Safety, Privacy & Licensing

- **License & Provenance:** MIT ([`LICENSE`](./LICENSE)). Reference C++ provenance is pinned exclusively to MIT-licensed `AntelopeIO/spring` `main` (`e6a99f68b`) plus MIT-licensed community fork fixes ([`provenance.toml`](./provenance.toml)). Required third-party notices (BSD-3-Clause Berkeley SoftFloat 3e, LLVM `compiler-rt`) live in [`THIRD_PARTY_NOTICES.md`](./THIRD_PARTY_NOTICES.md).
- **Banned Dependencies:** `eos-vm*` (`EOS VM License v1.0` Clause 3), Wasmer, `openssl-sys`, and BUSL-1.1/BSL crates are strictly prohibited and enforced by [`deny.toml`](./deny.toml).
- **No Private Infrastructure Data:** Never commit private hostnames, RFC1918/Tailscale IPs, internal ports, local filesystem paths, snapshots, or signing keys (enforced in CI by `privacy-scan`).
