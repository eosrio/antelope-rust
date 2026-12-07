# Getting Started

This guide covers building `antelope-rust` from source, running a persistent full node on a public Savanna network, and using the included CLI tools.

## Prerequisites

- **Rust toolchain:** Stable Rust matching [`rust-toolchain.toml`](../rust-toolchain.toml) (`cargo`, `rustc`, `rustfmt`, `clippy`)
- **WebAssembly target** (optional, required for the SoftFloat `wasm32` build check):
  ```bash
  rustup target add wasm32-unknown-unknown
  ```
- **Supported platforms:** Linux (`x86_64`, `aarch64`), macOS (`aarch64`), and Windows (`x86_64`). Production Savanna finalizer voting with full directory-level `fsync` durability (`SB-04`) targets POSIX systems (Linux/macOS); Windows development runs support opt-in non-durable `safety.dat` via `allow_non_durable_safety_store = true`.
- **Bootstrap snapshot:** A Spring v8 portable snapshot (`.bin`, `.bin.gz`, or `.bin.zst`) for your target chain on initial bootstrap. Subsequent restarts resume directly from persisted `MDBX` or `redb` state plus `fork_db.dat` without re-importing a snapshot.

## Build from Source

```bash
git clone https://github.com/eosrio/antelope-rust.git
cd antelope-rust
cargo build --release -p antelope-node
```

If you plan to use the out-of-process Cranelift execution tier (`engine = "cranelift"`), also build the isolated compiler worker binary:

```bash
cargo build --release -p antelope-wasm-wasmtime --bin antelope-cranelift-compiler
```

## Run a Full Node

1. Copy [`docs/examples/node-config.example.toml`](./examples/node-config.example.toml) to a local, gitignored config file such as `alcor-testnet.local.toml`:

```toml
[chain]
spec = "specs/alcor-testnet.toml"
snapshot = "snapshots/latest.bin"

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
listen = "127.0.0.1:9090"
```

2. Start the node:

```bash
./target/release/antelope-node run --config alcor-testnet.local.toml
```

3. Open `http://127.0.0.1:9090/` in a browser to inspect live sync progress, finality lag, latency histograms, P2P peer status, active producer health, and per-action WASM profiling.

### Persistent Restarts & Snapshot Reset

- **Normal restart:** Stop the node cleanly (`Ctrl+C` / `SIGTERM`) so any deferred irreversible blocks flush durably to `MDBX`/`redb` and `fork_db.dat` persists. Starting the same command again resumes directly from persisted state without touching `[chain].snapshot`.
- **Reset from snapshot:** Pass `--reset-from-snapshot` to wipe persisted state and re-import `[chain].snapshot` cleanly:

```bash
./target/release/antelope-node run --config alcor-testnet.local.toml --reset-from-snapshot
```

## CLI Subcommands

`antelope-node` ships five subcommands:

| Subcommand | Purpose |
| --- | --- |
| `antelope-node run` | Full validating node with P2P client/server, off-thread HTTP Chain API, SHiP v1 WebSocket server, Monitor WebUI, and optional block production / Savanna finalizer voting. |
| `antelope-node light-client` | Fork-aware Savanna finality light client following a live chain over P2P and verifying every BLS12-381 QC from a v8 snapshot. |
| `antelope-node replay` | Deterministic block replay from a v8 snapshot (over P2P, RPC, or offline block files) with Layer 4 SHiP delta verification and Layer 5 snapshot diffing. |
| `antelope-node shadow` | Follow a live public Savanna chain beside a reference `nodeos` RPC endpoint and continuously cross-check block headers, state queries, and finality. |
| `antelope-node keygen` | Generate OS CSPRNG keys (`bls` with self-verified Proof of Possession, `k1`, or `r1`) with optional direct append to a provider file. |

Inspect all options for any subcommand with `--help`:

```bash
./target/release/antelope-node run --help
./target/release/antelope-node keygen --help
./target/release/antelope-node light-client --help
./target/release/antelope-node replay --help
./target/release/antelope-node shadow --help
```

## Local CI Verification

Run the same workspace gates enforced in GitHub Actions:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo check -p antelope-softfloat --target wasm32-unknown-unknown --features wasm-exports
cargo deny --all-features check
```

## Next Steps

- Review every TOML section and CLI override in [Configuration & Chain Specs](./configuration.md).
- Configure block production and Savanna BLS12-381 voting in [Block Production & Finalizer](./block-production.md).
- Explore HTTP RPC, SHiP v1, and Prometheus endpoints in [APIs, SHiP & Monitoring](./apis-and-monitoring.md).
