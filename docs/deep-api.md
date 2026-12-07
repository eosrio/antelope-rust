# Deep API, MVCC Bulk Scanner & WormDB Pipeline

`antelope-node` provides a high-throughput, zero-`unsafe`, 100% domain-agnostic state and delta streaming pipeline engineered for analytical databases, archival engines, and Hyperion-class indexers that need direct binary access to Antelope state without HTTP/JSON serialization bottlenecks.

All Deep API and WormDB components are **strictly opt-in**: when `[deep_api]`, `[wormdb]`, and `[node].state_commitment_hook` are disabled, `SavannaChainController` installs zero hooks, allocates zero `DeepActionEvent` / `BlockWriteSet` buffers, and adds **zero hot-path overhead** to block validation and production.

---

## Architecture Overview

Track P4 composes cleanly across Layers 2, 4, and 5 without violating crate boundaries or consensus isolation:

1. **Layer 2 (`antelope-state`) — Zero-Contention MVCC Watermark Scanning & Delta Pipeline:**
   - `FinalizedBackend::scan_prefix_at_watermark(slot, prefix, after_key, limit)` reads `META_CHECKPOINT_KEY` (`lib_block_num`, `lib_block_id`) and scans an ordered prefix page **inside a single atomic MVCC read transaction** (`MdbxBackend` reuses its sharded parked `RO` pool via `mdbx_txn_reset`/`mdbx_txn_renew` with zero reader-slot leaks; `RedbBackend` uses one `db.begin_read()`; `MemBackend` uses one `RwLock::read()`).
   - `scan_contract_kv_at_watermark(backend, code, scope, table, after_key, limit)` builds canonical 8-, 16-, or 24-byte big-endian prefixes matching `StorageSlot::KeyValue` ordering `(code, scope, table, primary_key)` and fails closed if `table` is specified without `scope`.
   - `Arc<B>` implements `FinalizedBackend`, allowing `DeepApiServer` to share the exact live `MdbxBackend` / `RedbBackend` / `MemBackend` directly off-thread (`tokio::task::spawn_blocking`) without contending on the single-writer chain thread.
   - Composable primitives: `DeltaFilter`, `FanoutDeltaSink`, and deterministic `RollingSha256CommitmentHook` (domain-separated `SHA256("ANTELOPE_STATE_COMMIT_V1" || prev || block_num || block_id || mutations)` bit-exact across `Mem`, `Redb`, and `MDBX`).

2. **Layer 4 (`antelope-chain`) — Rollback-Aware `DeepBlockEvent` & Deferred-LIB `StateCommitmentHook`:**
   - `SavannaChainController` exposes opt-in `set_deep_event_sink` and `set_commitment_hook`.
   - Emits `DeepBlockEvent::BlockApplied`, `DeepBlockEvent::BlockReverted` (in exact reverse order during Savanna fork switches), and `DeepBlockEvent::IrreversibleAdvanced` (including the commitment digest when enabled).
   - Buffers reversible `BlockWriteSet`s in a height-indexed ring so even under batched `lib_sync_interval = 25`, `commitment_hook.on_irreversible_write_set` runs in strict ascending order for every finalized block (`old_lib + 1 ..= new_lib`) and never sees reverted fork blocks or failed block applications.

3. **Layer 5 (`antelope-node`) — Dual Integration Surfaces:**
   - **`[deep_api]` (`ADEP` v1 Binary TCP Server + Async Rust `DeepApiClient` SDK):** Generic pull/stream server supporting pinned-LIB bulk pagination followed by gapless live delta streaming (`start_block_num = scan.lib_block_num + 1`), credit-based flow control, and optional per-subscription `rs_abieos` ABI decoding.
   - **`[wormdb]` (Native `WormWire v1` Push Sink):** Non-blocking, auto-reconnecting TCP push worker speaking native WormWire v1 (`"WW"` `0x57 0x57`) directly to WormDB (`port 6389`) in `kv`, `exec`, or `kv_and_exec` delivery modes.

---

## `[deep_api]` — `ADEP` v1 Binary TCP Protocol

Enable the server in `node-config.toml` or via `--deep-api-listen 127.0.0.1:9091`:

```toml
[node]
state_commitment_hook = true   # Optional rolling SHA-256 commitment at LIB

[deep_api]
listen = "127.0.0.1:9091"
auth_token = "replace-with-strong-secret"
max_clients = 64
max_frame_bytes = 16777216     # 16 MiB hard ceiling
retain_blocks = 4096           # Bounded in-memory delta archive window
io_timeout_secs = 15
max_scan_limit = 10000
```

### Wire Framing & Handshake

- **Prologue:** Immediately upon TCP connect, the client sends the 6-byte magic + version header `[b'A', b'D', b'E', b'P', 0x00, 0x01]`. The server validates it within `io_timeout` and echoes the exact 6 bytes.
- **Frames:** Every message is `[1B msg_type][4B BigEndian payload_len][payload]`. Payload length is validated against `max_frame_bytes` (default `16 MiB`) **before** allocating receive buffers.
- **Authentication:** When `auth_token` is configured, the first client frame MUST be `AUTH (0x01)` within a pinned `io_timeout` deadline (mitigating unauthenticated slowloris permit exhaustion) and is checked with `constant_time_eq`. Tokens are redacted as `[REDACTED]` in all `Debug` output and never appear in logs, `/api/snapshot`, or `/metrics`.

### Message Opcodes

| Direction | Opcode | Name | Description |
| --- | --- | --- | --- |
| Client → Server | `0x01` | `AUTH` | Bearer token authentication (required first when `auth_token` is set) |
| Client → Server | `0x02` | `GET_STATUS` | Query `chain_id`, head/LIB watermarks, latest state commitment, and archive bounds |
| Client → Server | `0x03` | `SCAN_PREFIX` | Paginated MVCC prefix scan on any `StorageSlot` at pinned LIB (`decode_abi` optional) |
| Client → Server | `0x04` | `SCAN_CONTRACT_ROWS` | Paginated MVCC scan of `StorageSlot::KeyValue` by `(code, scope?, table?)` at pinned LIB |
| Client → Server | `0x05` | `SUBSCRIBE_DELTAS` | Open a server-side filtered, credit-paced delta stream starting at `start_block_num` |
| Client → Server | `0x06` | `ACK_CREDITS` | Replenish subscriber flow-control credit window (`u32`) |
| Client → Server | `0x07` | `UNSUBSCRIBE` | Cancel active delta subscription cleanly |
| Client → Server | `0x08` | `PING` | Liveness probe (echoes up to 1 KiB payload) |
| Server → Client | `0x80` | `OK` | Positive control acknowledgement |
| Server → Client | `0x81` | `ERROR` | Structured `[2B BE code][4B BE len][utf8 msg]` (`400`, `401`, `410 LAGGED`, `413`, `500`) |
| Server → Client | `0x82` | `STATUS` | `DeepApiStatus` response |
| Server → Client | `0x83` | `SCAN_PAGE` | `DeepScanResult` (`lib_block_num`, `lib_block_id`, ordered rows, `next_cursor`, `has_more`) |
| Server → Client | `0x84` | `BLOCK_APPLIED` | Filtered `BlockApplied` mutations and/or executed actions |
| Server → Client | `0x85` | `BLOCK_REVERTED` | Reversible Savanna fork rollback (`block_num`, `block_id`, `new_head_*`) |
| Server → Client | `0x86` | `LIB_ADVANCED` | Finality progression (`lib_block_num`, `lib_block_id`, optional `state_commitment`) |
| Server → Client | `0x87` | `PONG` | Echo response to `PING` |

### Gapless LIB Bulk Scan → Live Delta Handoff

Because every `SCAN_PREFIX` / `SCAN_CONTRACT_ROWS` page executes inside a single MVCC read snapshot and returns its exact `lib_block_num` watermark, indexers bootstrap with zero gaps and zero missed updates:

1. Paginate `scan_contract_rows` (or `scan_prefix`) until `has_more == false`, tracking the **minimum** `lib_block_num` observed across all pages (if LIB advances mid-scan, starting the stream at `min_lib + 1` replays any intervening finalized blocks idempotently).
2. Call `subscribe` with `start_block_num = min_lib + 1` and an initial credit window (e.g. `initial_credits = 128`).
3. If `start_block_num` has already been evicted from `DeepDeltaArchive` (`retain_blocks`), the server **fails closed** with `ERR_LAGGED (410)` so the indexer knows to re-scan rather than silently dropping blocks.
4. Process incoming `DeepStreamEvent`s (`BlockApplied`, `BlockReverted`, `LibAdvanced`) and periodically call `ack_credits(n)`. When credits reach `0`, the server pauses delivery to that slow client without ever blocking consensus or other subscribers.

### Async Rust `DeepApiClient` Example

```rust
use std::net::SocketAddr;
use std::str::FromStr;

use antelope_node::deep_api::{DeepApiClient, DeepStreamEvent, DeepSubscriptionFilter};
use antelope_primitives::Name;

async fn sync_contract(addr: SocketAddr, token: Option<&str>) -> anyhow::Result<()> {
    let mut client = DeepApiClient::connect(addr, token).await?;
    let status = client.get_status().await?;
    println!("connected: head={} lib={}", status.head_block_num, status.lib_block_num);

    // 1. Consistent MVCC bulk scan at pinned LIB (decode_abi = false for raw zero-copy bytes,
    //    or true for server-side off-reactor rs_abieos JSON decoding).
    let code = Name::from_str("eosio.token")?.as_u64();
    let mut cursor: Option<Vec<u8>> = None;
    let mut min_watermark_lib = u32::MAX;

    loop {
        let page = client
            .scan_contract_rows(code, None, None, cursor.as_deref(), 5_000, false)
            .await?;
        min_watermark_lib = min_watermark_lib.min(page.lib_block_num);
        for row in &page.rows {
            // Canonical KeyValue key: 32B BE (code, scope, table, primary_key)
            // Canonical KeyValue value: [8B LE payer][raw contract row bytes]
            let _ = (&row.key, &row.value, &row.decoded_json);
        }
        if !page.has_more {
            break;
        }
        cursor = page.next_cursor;
    }

    // 2. Gapless live handoff at min_watermark_lib + 1 with credit backpressure.
    let filter = DeepSubscriptionFilter {
        start_block_num: min_watermark_lib.saturating_add(1),
        initial_credits: 128,
        contract_codes: vec![code],
        include_mutations: true,
        include_actions: true,
        irreversible_only: false,
        decode_abi: false,
        ..DeepSubscriptionFilter::default()
    };
    client.subscribe(&filter).await?;

    let mut received: u32 = 0;
    loop {
        match client.next_event().await? {
            DeepStreamEvent::BlockApplied { block_num, mutations, actions, .. } => {
                println!("applied #{block_num}: {} mutations, {} actions", mutations.len(), actions.len());
            }
            DeepStreamEvent::BlockReverted { block_num, new_head_block_num, .. } => {
                println!("reverted #{block_num} -> head #{new_head_block_num}");
            }
            DeepStreamEvent::LibAdvanced { lib_block_num, state_commitment, .. } => {
                println!("LIB #{lib_block_num} commitment={state_commitment:?}");
            }
        }
        received += 1;
        if received >= 64 {
            client.ack_credits(received).await?;
            received = 0;
        }
    }
}
```

---

## `[wormdb]` — Native `WormWire v1` Push Sink

For deployments pushing state deltas and actions directly into **WormDB** without an intermediate adapter process, enable `[wormdb]` in `node-config.toml` or pass `--wormdb-endpoint 127.0.0.1:6389`:

```toml
[wormdb]
endpoint = "127.0.0.1:6389"
auth_token = "replace-with-wormdb-secret"
# auth_opcode = 12             # Default 0x0C (AUTH)
key_prefix = "antelope:"
mode = "kv"                    # "kv" | "exec" | "kv_and_exec"
# exec_proc = "ingest_block"   # Required when mode is "exec" or "kv_and_exec"
# pub_channel = "antelope:events"
tables = ["key_value", "account"]
contract_codes = ["eosio.token"]
action_filters = ["eosio.token::transfer", "eosio::*"]
irreversible_only = false      # true holds reversible blocks until LIB and drops reverted forks
set_worm_flag = false          # true sets SET_FLAG_WORM (0x01) on row/action writes (watermarks stay mutable)
queue_capacity = 512           # Bounded non-blocking channel capacity in blocks
connect_timeout_ms = 5000
io_timeout_ms = 5000
initial_backoff_ms = 100
max_backoff_ms = 5000
```

### Native WormWire v1 Wire Layout

- **Handshake:** 2-byte magic `[0x57, 0x57]` (`"WW"`) immediately after TCP connect.
- **Frames:** `[1B CommandID][4B BigEndian payload_len][payload]` (`MAX_WORMWIRE_FRAME_BYTES = 16 MiB` ceiling on both send and receive).
- **Supported Commands:** `GET (0x01)`, `SET (0x02)` (with `SET_FLAG_WORM = 0x01`), `DEL (0x03)`, `STATUS (0x04)`, `PUB (0x08)`, `EXEC (0x09)`, `SAVE (0x0B)`, `AUTH (0x0C)`.
- **Responses:** `OK (0x00)`, `VALUE (0x01)`, `NULL (0x02)`, `ERR (0x03)`, `EVENT (0x04)`.

### Delivery Modes & Generic Key Layout

- **`mode = "kv"` (default):**
  - Contract / chainbase row puts → `SET` `<key_prefix>row:<table_id>:<key_hex>` = `<raw_value_bytes>` (deletes → `DEL`).
  - Executed actions → `SET` `<key_prefix>action:<block_num>:<global_sequence>` = `<canonical binary action record>`.
  - Mutable watermarks (always written with `flags = 0x00`, even when `set_worm_flag = true`):
    - `<key_prefix>meta:head` (JSON `WormDbHeadWatermark`, updated on `BlockApplied` and `BlockReverted`)
    - `<key_prefix>meta:lib` (JSON `WormDbLibWatermark`, updated on `LibAdvanced` with optional `state_commitment`)
  - Optional `PUB <pub_channel>` JSON lifecycle event after each block / revert / LIB transition.
- **`mode = "exec"`:**
  - Invokes `EXEC <exec_proc>` with 4 canonical binary arguments `[event_kind, block_num_be, block_id_32b, payload_bytes]` (`BlockApplied`, `BlockReverted`, `LibAdvanced`), letting custom WormDB server-side procedures index any schema with zero domain coupling inside `antelope-node`.
- **`mode = "kv_and_exec"`:** Executes both KV writes (plus optional `PUB`) and `EXEC <exec_proc>`.

### Non-Blocking Consensus Isolation & Recovery

- `NodeDeepEventSink` enqueues events into `WormDbPushWorker` via bounded `tokio::sync::mpsc::Sender::try_send`. If WormDB stalls or disconnects, `antelope-node` **never** slows down block application or misses a producer slot; overflow is accounted in `antelope_wormdb_events_dropped_total`.
- On any transport error, `WormDbPushWorker` closes the poisoned socket, reconnects with capped exponential backoff (`initial_backoff_ms` → `max_backoff_ms`), automatically re-sends `"WW"` + `AUTH`, and resumes pushing.
- When `irreversible_only = true`, reversible blocks are buffered in height order (bounded at `4,096` blocks), purged immediately on `BlockReverted`, and drained strictly in ascending order once confirmed irreversible.

---

## Prometheus Telemetry (`/metrics`)

When `[monitor].listen` is enabled, `/metrics` exports 13 dedicated Track P4 series (and `/api/snapshot` reports listener/endpoint metadata with zero token leakage):

| Metric | Type | Description |
| --- | --- | --- |
| `antelope_deep_api_active_clients` | gauge | Current connected `ADEP` v1 clients |
| `antelope_deep_api_scans_total` | counter | Completed MVCC bulk scan pages served |
| `antelope_deep_api_events_sent_total` | counter | Total delta frames delivered to subscribers |
| `antelope_deep_api_auth_failures_total` | counter | Rejected or timed-out `AUTH` attempts |
| `antelope_deep_api_lagged_disconnects_total` | counter | Subscribers rejected/disconnected with `ERR_LAGGED` |
| `antelope_wormdb_connected` | gauge | `1` when WormWire TCP session is connected, `0` otherwise |
| `antelope_wormdb_blocks_pushed_total` | counter | Blocks successfully pushed to WormDB |
| `antelope_wormdb_ops_pushed_total` | counter | Total mutations + actions pushed to WormDB |
| `antelope_wormdb_events_dropped_total` | counter | Events dropped due to full bounded push queue |
| `antelope_wormdb_reconnects_total` | counter | Automatic WormWire reconnect attempts |
| `antelope_wormdb_errors_total` | counter | WormDB transport or server-side write errors |
| `antelope_wormdb_last_pushed_block` | gauge | Highest block height pushed to WormDB |
| `antelope_state_commitment_lib_block` | gauge | Highest LIB block committed by `RollingSha256CommitmentHook` |
