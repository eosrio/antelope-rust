# APIs, SHiP v1 & Operator Monitor

`antelope-node run` exposes four independently configurable interfaces: an off-thread HTTP/1.1 Chain API, opt-in Producer control APIs, a pure-Rust SHiP v1 WebSocket server, and an isolated read-only Operator Monitor WebUI + Prometheus exporter.

## HTTP/1.1 Chain & Node API (`[http].listen`)

Powered off-thread by `rs_abieos` with concurrent pooled `MDBX` read-only transactions and hard body, concurrency, and deadline caps.

### Chain Read & ABI Endpoints

| Endpoint | Description |
| --- | --- |
| `/v1/chain/get_info` | Chain ID, head block, LIB, head producer, fork DB / timing metadata. |
| `/v1/chain/get_block` | Decoded block with transactions, actions, and Savanna QC metadata. |
| `/v1/chain/get_raw_block` | Raw serialized `signed_block` payload. |
| `/v1/chain/get_block_header` | Compact `signed_block_header` for light clients; pass `"include_extensions": true` to include `block_extensions` (Savanna BLS12-381 QC) with zero transaction body overhead. |
| `/v1/chain/get_block_info` | Compact block summary without full transaction body expansion. |
| `/v1/chain/get_block_header_state` | Active/pending schedule and finality header state for a block. |
| `/v1/chain/get_light_bootstrap` | (`GET` / `POST`) Lock-minimal portable Savanna light-client bootstrap (`LightBootstrapResponse`) from `LightProofCache` (defaults to latest cached LIB else head; also accepts `block_num_or_id` or `blocks_behind_head`). |
| `/v1/chain/get_action_proof` | (`POST`) Lock-minimal two-step Savanna action inclusion proof (`ActionProofResponse`) for `block_num_or_id` by `action_index` (default `0`) or `receipt_digest` (mutually exclusive), verifiable directly in `antelope-light-wasm`. |
| `/v1/chain/get_account` | Account permissions, RAM quota/usage, CPU/NET limits, and core balance. |
| `/v1/chain/get_abi` / `get_raw_abi` | JSON or raw base64 contract ABI. |
| `/v1/chain/get_raw_code_and_abi` / `get_code_hash` | Contract WASM/ABI bytes and SHA-256 code digest. |
| `/v1/chain/get_table_rows` | Primary and secondary multi-index table queries (`i64`, `i128`, `i256`, `float64`, `float128`, `ripemd160`, `sha256`) with bounds, reverse, and JSON ABI decoding. |
| `/v1/chain/get_producers` | Active producer list sorted by vote weight. |
| `/v1/chain/get_currency_balance` / `get_currency_stats` | Token balance and supply queries. |
| `/v1/chain/get_required_keys` | Minimal signing key subset for a transaction given available public keys. |
| `/v1/chain/get_accounts_by_authorizers` | Reverse-lookup of account permissions authorized by specified accounts and/or public keys with deterministic sorting and cursor pagination (`limit`, `lower_bound`, `more`). |
| `/v1/chain/abi_json_to_bin` / `abi_bin_to_json` | Off-thread ABI action packing and unpacking. |
| `/v1/node/get_supported_apis` | Enumerates enabled HTTP API paths on this instance. |

### Transaction Submission Endpoints

| Endpoint | Description |
| --- | --- |
| `/v1/chain/push_transaction` | Validates, executes speculatively, enqueues in mempool, and gossips over P2P. |
| `/v1/chain/send_transaction` | Spring v1 transaction submission alias. |
| `/v1/chain/send_read_only_transaction` | Executes a read-only transaction against current state without mutating state or gossiping. |

### Opt-In Producer & Admin Endpoints (`403` by Default)

Always bind `[http].listen` to loopback or behind an authenticated reverse proxy when enabling these flags:

- Gated by `[http].enable_admin_snapshot_api = true`:
  - `POST /v1/producer/create_snapshot` — Exports an atomic 25-section Spring v8 snapshot to `[snapshots].dir`.
- Gated by `[http].enable_producer_api = true`:
  - `POST /v1/producer/pause` / `POST /v1/producer/resume` / `GET /v1/producer/paused`
  - `GET /v1/producer/get_runtime_options` / `POST /v1/producer/update_runtime_options`
  - `POST /v1/producer/schedule_protocol_feature_activations`

## SHiP v1 WebSocket Server (`[ship].listen`)

Pure-Rust RFC 6455 WebSocket implementation streaming State History Protocol v1 payloads (`hyperion-ship` compatible):

- Serves `get_status_request_v0` / `get_status_request_v1` and `get_blocks_request_v0` / `get_blocks_request_v1` with credit-based `max_messages_in_flight` backpressure and `have_positions` fork reconciliation.
- Emits all `19` SHiP tables in exact Spring 3-phase delta order (`modified` LIFO, `removed` LIFO, `created` ascending) including `index256` 16-byte half-reversal.
- Supports per-stream hot-path toggles (`[ship].trace_history`, `[ship].chain_state_history`, `[ship].finality_data_history`), selective-stream `ShipStreamMask` reads (skipping unread streams on columnar Zstd frames), transparent `BlockLookup` fallback for `fetch_block = true` in Spring `state-history/` mode, off-thread `antelope-ship-writer` persistence with a bounded `64`-block hot RAM cache when disk-backed (`4,096` blocks when RAM-only), and four pluggable on-disk storage formats (`native-v2` 64-block columnar Zstd stride segments, drop-in `spring` 3-catalog `state-history/`, zero-copy `hybrid`, and legacy `native-v1`). Set `[ship].retain_blocks = "unlimited"` (or `"all"`, `-1`, or `--ship-retain-blocks unlimited|-1|<N>`) for unbounded disk history; omitting `retain_blocks` when `[ship].dir` is set defaults to unlimited on disk, and numeric `0` remains accepted for backwards compatibility. See [`docs/storage.md`](./storage.md) for stride rotation, `archive_dir` cold tiering, offline `repack`, and tuning details.

## Embedded Operator Monitor (`[monitor].listen`)

Zero-dependency, single-binary read-only operator dashboard served directly from `antelope-node`. Bind to loopback (`127.0.0.1:9090`) so internal profiler telemetry is never exposed publicly.

| Route | Format | Description |
| --- | --- | --- |
| `/` | HTML | Live four-tab WebUI (`Overview`, `Profiler`, `Network`, `Storage`) with real-time throughput & phase latency charts, missing-BP gap highlighting, active producer schedule health, P2P peer RTT/delta table, and Savanna vote/QC counters. |
| `/api/stream` | SSE (`text/event-stream`) | 1 Hz live telemetry stream powering the dashboard. |
| `/api/snapshot` | JSON | Full point-in-time telemetry snapshot (head/LIB, percentiles, schedule health, peers, storage, Savanna votes, recent blocks, and top contract actions). |
| `/metrics` | Prometheus text | Scrapable Prometheus exposition format with 28 native metrics. |

### Prometheus Metrics Reference (`/metrics`)

- **Chain & Finality:** `antelope_head_block_num`, `antelope_lib_block_num`, `antelope_finality_lag_blocks`, `antelope_block_age_seconds`, `antelope_blocks_applied_total`, `antelope_blocks_per_sec`, `antelope_transactions_applied_total`, `antelope_actions_executed_total`, `antelope_fork_switches_total`, `antelope_strong_qcs_total`, `antelope_weak_qcs_total`
- **Savanna Voting & QCs:** `antelope_savanna_votes_received_total`, `antelope_savanna_votes_accepted_total`, `antelope_savanna_votes_emitted_total`, `antelope_savanna_qcs_formed_total`, `antelope_savanna_last_qc_block_num`
- **Producers & P2P:** `antelope_active_producers`, `antelope_missing_producers`, `antelope_producer_missed_blocks_total`, `antelope_p2p_connected_peers`, `antelope_mempool_transactions`
- **Execution & Storage:** `antelope_block_apply_microseconds`, `antelope_block_phase_avg_microseconds`, `antelope_wasm_cache_hits_total`, `antelope_wasm_cache_misses_total`, `antelope_wasm_cache_modules`, `antelope_storage_bytes` (aggregates multi-segment `blocks` and `ship` active/rotated `.zblk`/`.zseg`/`.zidx`/`.log`/`.index`/`*_tip.wal` totals; see [`docs/storage.md`](./storage.md)), `antelope_reversible_overlay_bytes`
