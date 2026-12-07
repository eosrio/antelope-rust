# Configuration & Chain Specs

`antelope-node run` uses strict TOML configuration (`--config <PATH>`) paired with data-driven public chain specifications in [`specs/`](../specs/README.md).

## Strict Parsing & Precedence

- Every configuration section enforces `#[serde(deny_unknown_fields)]`: typos or unsupported keys fail fast at startup instead of silently falling back to defaults.
- **Scalar precedence:** Explicit CLI flags override scalar values from `--config`.
- **List precedence:** Repeatable flags (`--p2p-peer`, `--producer-name`, `--signature-provider`) append after entries in the config file with order-preserving deduplication.
- **Relative paths:** Resolve against the current working directory, matching CLI flags verbatim.
- **Secret redaction:** `signature_providers` entries are redacted in all `Debug` output and TOML parse errors omit raw source lines so secrets never leak to logs.
- **Local configs:** Name environment-specific configs `*.local.toml` (ignored by `.gitignore`). Start from [`docs/examples/node-config.example.toml`](./examples/node-config.example.toml).

## TOML Configuration Reference

### `[chain]`

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `spec` | Path | Required | Path to a public chain specification TOML file (e.g. `specs/alcor-testnet.toml`). |
| `chain_id` | String | From spec | Optional 64-char hex chain ID override. |
| `snapshot` | String | None | Local Spring v8 snapshot path (`.bin`, `.bin.gz`, `.bin.zst`) or `https://` URL. Used only on initial bootstrap or with `--reset-from-snapshot`. |
| `snapshot_sha256` | String | None | Optional 64-char hex SHA-256 digest pinning `snapshot`. |
| `allow_insecure_http` | Bool | `false` | Explicitly allow plain `http://` URLs for `snapshot`. |

### `[node]`

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `data_dir` | Path | `node-data` | Root directory for `blocks/`, `fork_db.dat`, default state DB, `safety.dat`, and snapshots. |
| `backend` | String | `mdbx` | Finalized state backend: `"mem"`, `"redb"`, or `"mdbx"`. |
| `engine` | String | `winch` | WASM execution tier: `"wasmi"`, `"winch"`, `"cranelift"`, `"tiered"` (Winch cold start + background OOP Cranelift promotion cached in `<data_dir>/cranelift-cache`), or `"lockstep"`. |
| `redb_path` | Path | `<data_dir>/state.redb` | Explicit file path when `backend = "redb"`. |
| `mdbx_path` | Path | `<data_dir>/state-mdbx` | Explicit directory path when `backend = "mdbx"`. |
| `timeout_secs` | Integer | `15` | Per-socket network I/O timeout in seconds. |
| `contracts_console` | Bool | `false` | Capture contract `prints*` debug console output. |

### `[p2p]`

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `listen` | SocketAddr | None | Optional local TCP address for inbound Antelope binary P2P connections (e.g. `"0.0.0.0:9876"`). |
| `peers` | Array of String | `[]` | Outbound Antelope P2P peers (`"host:port"`) to sync and follow. |
| `max_frame_bytes` | Integer | `33554432` | Maximum accepted incoming P2P message frame in bytes (`SB-06`). |
| `sync_batch_size` | Integer | `50` | Maximum consecutive blocks requested per P2P `sync_request_message` batch. |
| `pq_tls` | Bool | `false` | Enable opt-in Stage 0 hybrid post-quantum TLS 1.3 (`X25519MLKEM768`) on P2P transport. |
| `tls_cert` | Path | None | PEM certificate chain path when `pq_tls = true` (must be paired with `tls_key`). |
| `tls_key` | Path | None | PEM private key path when `pq_tls = true` (must be paired with `tls_cert`). |

### `[http]`

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `listen` | SocketAddr | None | Optional local TCP address for the off-thread HTTP/1.1 Chain API server (e.g. `"127.0.0.1:8888"`). |
| `enable_admin_snapshot_api` | Bool | `false` | Enable `POST /v1/producer/create_snapshot` over HTTP. Returns `403` when disabled. |
| `enable_producer_api` | Bool | `false` | Enable `/v1/producer/*` pause, resume, runtime option, and protocol activation endpoints. Returns `403` when disabled. |

### `[ship]`

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `listen` | SocketAddr | None | Optional local TCP address for the pure-Rust RFC 6455 SHiP v1 WebSocket server. |
| `finality_data_history` | Bool | `true` | Serve Savanna `finality_data` on SHiP v1 `get_blocks_request_v1`. |
| `retain_blocks` | Integer | `4096` | Maximum recent blocks retained in memory by the SHiP archive ring. |

### `[monitor]`

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `listen` | SocketAddr | None | Optional isolated local TCP address for the read-only Monitor WebUI (`/`), SSE stream (`/api/stream`), JSON snapshot (`/api/snapshot`), and Prometheus `/metrics`. Bind to loopback (`127.0.0.1`). |

### `[snapshots]`

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `dir` | Path | `<data_dir>/snapshots` | Directory for periodic and on-demand atomic Spring v8 snapshot exports. |
| `interval_blocks` | Integer | None | Automatically export an atomic v8 snapshot every `N` applied blocks. |

### `[producer]`

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `names` | Array of String | `[]` | Scheduled producer account name(s) authorized to produce blocks on this node. |
| `signature_provider_file` | Path | None | Preferred: line-oriented file containing `PUB=KEY:<SECRET>` entries (`#` comments allowed). |
| `signature_providers` | Array of String | `[]` | Inline Spring-compatible `PUB=KEY:<SECRET>` block-signing or BLS12-381 finalizer keys. |
| `safety_file` | Path | `<data_dir>/safety.dat` | Path to Savanna finalizer `SB-04` persist-before-vote safety database. |
| `allow_non_durable_safety_store` | Bool | `false` | Allow `FileSafetyStore` on platforms without parent-directory `fsync` (for Windows dev/test runs only). |
| `start_paused` | Bool | `false` | Start block production paused until resumed via `POST /v1/producer/resume`. |
| `max_mempool_trxs` | Integer | `4096` | Maximum pending transactions retained in the mempool. |
| `cpu_effort_percent` | Integer | `80` | Percentage (`1..=100`) of the block interval spent packing transactions. |
| `produce_time_offset_us` | Integer | `0` | Block production finish offset in microseconds (negative leads slot boundary; clamped `>= -450000`). |
| `last_block_time_offset_us` | Integer | `0` | Final round-block finish offset in microseconds (negative leads handoff block; clamped `>= -450000`). |

## Built-In Chain Specifications (`specs/`)

Timing, identity, and compiled-in fork extensions are loaded at runtime from TOML specs under [`specs/`](../specs/README.md):

| Spec File | Network | Block Time | Blocks / Round | Epoch (UTC) | Extensions |
| --- | --- | --- | --- | --- | --- |
| `specs/vaulta.toml` | Vaulta (formerly EOS) Mainnet | 500 ms | 12 | `2000-01-01` | Standard Savanna (`K1`, `R1`, `WA`, `BLS`) |
| `specs/telos.toml` | Telos Mainnet | 500 ms | 12 | `2000-01-01` | Standard Savanna (`teloszero-core`) |
| `specs/telos-testnet.toml` | Telos Testnet | 500 ms | 12 | `2000-01-01` | Standard Savanna public testnet |
| `specs/jungle4.toml` | Jungle4 Public Testnet | 500 ms | 12 | `2000-01-01` | Standard Savanna testing & upgrade drills |
| `specs/alcor-testnet.toml` | Alcor Testnet | 200 ms | 30 | `2025-01-01` | `EM`/`ED` keys, 200 ms timing, priority actions |
| `specs/pq-devnet.toml` | Post-Quantum Savanna Devnet | 500 ms | 12 | `2026-01-01` | Isolated CNSA 2.0 devnet (`MLDSA`, `LMS`, `mldsa_verify`, `lms_verify`, `pq_signatures`, `pq_savanna_finality`) |

Never place private peer endpoints, RFC1918/Tailscale IPs, internal ports, or signing keys inside `specs/`.
