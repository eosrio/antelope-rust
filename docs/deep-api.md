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
   - Emits `DeepBlockEvent::BlockApplied`, `DeepBlockEvent::BlockReverted` (in exact reverse order during Savanna fork switches, carrying exact row pre-image restore lists for opt-in subscribers and the WormDB undo journal), and `DeepBlockEvent::IrreversibleAdvanced` (including the commitment digest when enabled).
   - Buffers reversible `BlockWriteSet`s in a height-indexed ring so even under batched `lib_sync_interval = 25`, `commitment_hook.on_irreversible_write_set` runs in strict ascending order for every finalized block (`old_lib + 1 ..= new_lib`) and never sees reverted fork blocks or failed block applications.

3. **Layer 5 (`antelope-node`) — Dual Integration Surfaces:**
   - **`[deep_api]` (`ADEP` v1 Binary TCP Server + Async Rust `DeepApiClient` SDK):** Generic pull/stream server supporting byte-bounded pinned-LIB bulk pagination followed by anchored, gapless live delta streaming (`start_block_num = scan.lib_block_num + 1`), credit-based flow control, global/per-client outbound byte budgets, and optional per-subscription `rs_abieos` ABI decoding (bounded by `[chain].abi_serializer_max_time_ms`).
   - **`[wormdb]` (Native `WormWire v1` Push Sink):** Non-blocking, fail-visible, auto-reconnecting TCP push worker speaking native WormWire v1 (`"WW"` `0x57 0x57`) directly to WormDB (`port 6389`) in `kv`, `exec`, or `kv_and_exec` delivery modes, with gap latching, byte budgets, and an optional reversible-block undo journal.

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
max_frame_bytes = 16777216           # 16 MiB hard ceiling
retain_blocks = 4096                 # Bounded in-memory delta archive window
io_timeout_secs = 15
max_scan_limit = 10000
scan_page_max_bytes = 4194304        # Default: min(4 MiB, max_frame_bytes)
# scan_slots = ["account", "code"]   # Default: contract-table slots only; or ["*"] for all slots
max_buffered_bytes_per_client = 8388608   # Default: 2 * scan_page_max_bytes
max_total_buffered_bytes = 268435456      # Default: max(256 MiB, max_frame_bytes), <= u32::MAX
allow_unauthenticated_remote = false
```

### Exposure Hardening & Access Policy

- **Non-loopback refusal:** Binding `[deep_api].listen` (or `--deep-api-listen`) to any non-loopback address (`0.0.0.0`, `::`, or a LAN IP) without `auth_token` **refuses to start** unless `allow_unauthenticated_remote = true` is set explicitly. IPv4-mapped IPv6 loopback (`::ffff:127.0.0.1`) counts as loopback.
  - Opting in with `allow_unauthenticated_remote = true` logs a startup `ERROR` security warning.
  - Binding non-loopback with `auth_token` logs a startup `WARN` because the bearer token crosses plaintext TCP; place the listener behind TLS or a private encrypted network.
- **Slot allowlist (`scan_slots`):** By default, `SCAN_PREFIX` may read only contract-table slots (`table_id`, `key_value`, `index64`, `index128`, `index256`, `index_double`, `index_long_double`, and their `*_by_secondary` indexes). `SCAN_CONTRACT_ROWS` is always allowed. Deployments scanning system slots (`account`, `code`, `permission`, `permission_link`, resource state, etc.) via `SCAN_PREFIX` must explicitly list those storage table names (or SHiP aliases) in `scan_slots`, or set `scan_slots = ["*"]` alone. Disallowed slots return `403 FORBIDDEN`; unknown slot IDs return `400 BAD_REQUEST`.
- **ABI decoding deadline:** When `decode_abi = true` is requested on a scan or subscription, `rs_abieos` decoding obeys `[chain].abi_serializer_max_time_ms` (default `15 ms`).

### Wire Framing, Budgets & Handshake

- **Prologue:** Immediately upon TCP connect, the client sends the 6-byte magic + version header `[b'A', b'D', b'E', b'P', 0x00, 0x01]`. The server validates it within `io_timeout` and echoes the exact 6 bytes.
- **Frames:** Every message is `[1B msg_type][4B BigEndian payload_len][payload]`. Payload length is validated against `max_frame_bytes` (default `16 MiB`) **before** allocating receive buffers.
- **Authentication:** When `auth_token` is configured, the first client frame MUST be `AUTH (0x01)` within a pinned `io_timeout` deadline (mitigating unauthenticated slowloris permit exhaustion) and is checked with `constant_time_eq`. Tokens are redacted as `[REDACTED]` in all `Debug` output and never appear in logs, `/api/snapshot`, or `/metrics`.
- **Byte-bounded scans & outbound budgets:**
  - Each `SCAN_PAGE` is capped at `scan_page_max_bytes` (default `min(4 MiB, max_frame_bytes)`). A page may therefore return fewer rows than `limit` with `has_more = true`; clients must always paginate on `has_more` and `next_cursor`.
  - If a single row exceeds `max_frame_bytes`, the server returns `413` (`ERR_FRAME_TOO_LARGE`) with the offending row key in hex so the client can skip it by resuming with `after_key`.
  - Outbound queued scan pages, stream events, and in-flight scan reservations are bounded per connection by `max_buffered_bytes_per_client` (default `2 * scan_page_max_bytes`) and globally across all clients by `max_total_buffered_bytes` (default `max(256 MiB, max_frame_bytes)`). A scan that cannot acquire global outbound budget within `io_timeout` fails with `503` (`ERR_BUSY`).
  - Clients that pipeline requests without reading are throttled by TCP backpressure rather than dropped for control-reply backlog; stalled readers that stop draining sockets are still dropped after the whole-frame `io_timeout` write cap.
  - **In-flight scan teardown:** If a client disconnects while a scan is executing on the blocking pool, the server closes the TCP socket immediately (so the peer sees the disconnect promptly) and holds the connection's `max_clients` slot and its global outbound byte reservation until that in-flight scan finishes (bounded by one scan page). Concurrently running blocking scans therefore never exceed `max_clients`.

### Message Opcodes

| Direction | Opcode | Name | Description |
| --- | --- | --- | --- |
| Client → Server | `0x01` | `AUTH` | Bearer token authentication (required first when `auth_token` is set) |
| Client → Server | `0x02` | `GET_STATUS` | Query `chain_id`, head/LIB watermarks, latest state commitment, and archive bounds |
| Client → Server | `0x03` | `SCAN_PREFIX` | Paginated MVCC prefix scan on allowed `StorageSlot`s at pinned LIB (`decode_abi` optional) |
| Client → Server | `0x04` | `SCAN_CONTRACT_ROWS` | Paginated MVCC scan of `StorageSlot::KeyValue` by `(code, scope?, table?)` at pinned LIB |
| Client → Server | `0x05` | `SUBSCRIBE_DELTAS` | Open a server-side filtered, credit-paced delta stream starting at `start_block_num` |
| Client → Server | `0x06` | `ACK_CREDITS` | Replenish subscriber flow-control credit window (`u32`) |
| Client → Server | `0x07` | `UNSUBSCRIBE` | Cancel active delta subscription cleanly |
| Client → Server | `0x08` | `PING` | Liveness probe (echoes up to 1 KiB payload) |
| Server → Client | `0x80` | `OK` | Positive control acknowledgement |
| Server → Client | `0x81` | `ERROR` | Structured `[2B BE code][4B BE len][utf8 msg]` (`400`, `401`, `403`, `410 LAGGED`, `413`, `500`, `503 BUSY`) |
| Server → Client | `0x82` | `STATUS` | `DeepApiStatus` response |
| Server → Client | `0x83` | `SCAN_PAGE` | `DeepScanResult` (`lib_block_num`, `lib_block_id`, ordered rows, `next_cursor`, `has_more`) |
| Server → Client | `0x84` | `BLOCK_APPLIED` | Filtered `BlockApplied` mutations and/or executed actions |
| Server → Client | `0x85` | `BLOCK_REVERTED` | Reversible Savanna fork rollback (`block_num`, `block_id`, `new_head_*`, plus optional pre-image restore rows when subscribed with flag `0x20`) |
| Server → Client | `0x86` | `LIB_ADVANCED` | Finality progression (`lib_block_num`, `lib_block_id`, optional `state_commitment`) |
| Server → Client | `0x87` | `PONG` | Echo response to `PING` |

### `SUBSCRIBE_DELTAS` Flag Bits

| Bit | Name | Meaning |
| --- | --- | --- |
| `0x01` | `INCLUDE_MUTATIONS` | Emit state table row mutations in `BLOCK_APPLIED` |
| `0x02` | `INCLUDE_ACTIONS` | Emit executed actions in `BLOCK_APPLIED` |
| `0x04` | `IRREVERSIBLE_ONLY` | Hold reversible blocks until confirmed irreversible and drop reverted forks |
| `0x08` | `DECODE_ABI` | Decode action/row payloads via off-reactor `rs_abieos` (bounded by `abi_serializer_max_time_ms`) |
| `0x10` | `ANCHOR` | Trailing `(anchor_block_num: u32, anchor_block_id: Checksum256)` where `anchor_block_num == start_block_num - 1`. Enforces strict hash-chain continuity across reconnects (accepted even when the archive is empty right after restart; first delivered `BlockApplied` must still have `previous_id == anchor_block_id` or the stream aborts with `410`) |
| `0x20` | `INCLUDE_RESTORE` | Opt in to exact pre-image row restore lists appended to `BLOCK_REVERTED` frames (legacy 72-byte `BLOCK_REVERTED` frames are unchanged when unset; older servers reject `0x20` with `400`) |

### Gapless LIB Bulk Scan → Live Delta Handoff & Continuity Rules

Because every `SCAN_PREFIX` / `SCAN_CONTRACT_ROWS` page executes inside a single MVCC read snapshot and returns its exact `lib_block_num` watermark, indexers bootstrap with zero gaps and zero missed updates:

1. Paginate `scan_contract_rows` (or `scan_prefix`) until `has_more == false`, tracking the **minimum** `lib_block_num` observed across all pages (if LIB advances mid-scan, starting the stream at `min_lib + 1` replays any intervening finalized blocks idempotently).
2. Call `subscribe` (or `subscribe_anchored` with `(anchor_block_num, anchor_block_id)`) at `start_block_num = min_lib + 1` with an initial credit window (e.g. `initial_credits = 128`).
3. **Archive floor & continuity enforcement:**
   - If `start_block_num` lies below the archive's gapless floor (`antelope_deep_api_archive_floor_block`), or if the next delivered block's `previous_id` does not link to the anchor or previously delivered block, the server **fails closed** with `ERR_LAGGED (410)` so the indexer knows to re-scan rather than silently dropping blocks.
   - **Genesis:** Core emits no `BlockApplied` event for genesis block `1`, so on a node started from genesis the archive floor is `2`. Clients requesting `start_block_num = 1` receive `410` (`below archive floor 2`); use `start_block_num = 0`, start at the floor, or subscribe anchored at `(1, genesis_id)`.
   - **After restart or snapshot bootstrap:** The archive floor is the first block applied after startup; positive `start_block_num` values below that floor return `410`.
   - **Idempotent `LibAdvanced` on resume:** Re-subscribing after a reconnect may re-deliver `LibAdvanced` events that follow the resumed tip. Applications must treat `LibAdvanced` as idempotent (the Rust SDK's `DeepStreamPosition.last_lib` moves forward monotonically).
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
irreversible_only = true       # Default true; set false explicitly for reversible delivery + undo journal
set_worm_flag = false          # Refused with irreversible_only = false in kv / kv_and_exec modes
queue_capacity = 65536         # Bounded non-blocking channel capacity in events
queue_max_bytes = 268435456    # 256 MiB approximate byte budget
on_gap = "halt"                # "halt" (default in kv / kv_and_exec) | "continue" (default in exec)
overflow = "latch"             # "latch" (default, never blocks) | "block" (refused on producers)
block_timeout_ms = 2000
clear_gap_on_start = false
exec_notify_gap = false
connect_timeout_ms = 5000
io_timeout_ms = 5000
initial_backoff_ms = 100
max_backoff_ms = 5000
max_frame_bytes = 16777216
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
  - Mutable watermarks and gap/undo metadata (always written with `flags = 0x00`, even when `set_worm_flag = true`):
    - `<key_prefix>meta:head` — JSON `WormDbHeadWatermark`, updated on `BlockApplied` and `BlockReverted`.
    - `<key_prefix>meta:lib` — JSON `WormDbLibWatermark`, updated on `LibAdvanced` with optional `state_commitment`.
    - `<key_prefix>meta:gap` — JSON `WormDbGapMarker` (`reason`, `first_missing_block`, `last_good_block`, `latched_at_unix_ms`, `gaps_total`, `on_gap`), written whenever a gap latches.
    - `<key_prefix>meta:gaps` — JSON list of gap markers (capped at `64` entries) maintained in `on_gap = "continue"` mode.
    - `<key_prefix>undo:<block_num>` — Per-block reversible undo journal records maintained only when `irreversible_only = false` and deleted once the block becomes irreversible.
  - Optional `PUB <pub_channel>` JSON lifecycle event after each block / revert / LIB transition and on gap latch.
  - Note on `set_worm_flag = true`: in KV modes with `irreversible_only = true`, the sink logs a startup warning because WormDB refuses subsequent updates or deletes to immutable keys and the first refusal latches a `row_rejected` gap.
- **`mode = "exec"`:**
  - Invokes `EXEC <exec_proc>` with 4 canonical binary arguments `[event_kind, block_num_be, block_id_32b, payload_bytes]` (`0x01 = BlockApplied`, `0x02 = BlockReverted`, `0x03 = LibAdvanced`, and `0x04 = Gap` when `exec_notify_gap = true`, carrying `[0x04, first_missing_block_be, 32 zero bytes, JSON WormDbGapMarker]`), letting custom WormDB server-side procedures index any schema with zero domain coupling inside `antelope-node`.
- **`mode = "kv_and_exec"`:** Executes both KV writes (plus optional `PUB`) and `EXEC <exec_proc>`.

### Fail-Visible Gap Latches, Byte Budgets & Consensus Isolation

- **Never stalls producers:** With the default `overflow = "latch"`, `NodeDeepEventSink` never blocks block application or misses a producer slot. Setting `overflow = "block"` waits up to `block_timeout_ms` (default `2000 ms`) for queue space before latching a gap; it is **refused at startup on producer nodes** (and degrades to `"latch"` with a warning on a current-thread runtime).
- **Queue count & byte budgets:** Events are bounded by both `queue_capacity` (default `65,536` events) and `queue_max_bytes` (default `256 MiB`). Fixed-size control events (`BlockReverted`, `IrreversibleAdvanced`) may exceed `queue_max_bytes` by a headroom of `max(queue_max_bytes / 8, 64 KiB)` so LIB advances can drain a full irreversible gate; past that headroom they drop with reason `queue_bytes`. During WormDB outages, consecutive undelivered `LibAdvanced` events collapse into the newest one.
- **Gap policies (`on_gap`):**
  - `on_gap = "halt"` (default in `kv` and `kv_and_exec`): on any lost event, discontinuity, or write rejection, the worker persists `<prefix>meta:gap` and stops pushing all subsequent events (including watermarks), so readers observe staleness rather than silently corrupted latest state. In `irreversible_only` mode, `first_missing_block` accounts for gated reversible blocks discarded at halt. Across restarts, a persisted `meta:gap` keeps the sink halted until the operator re-seeds the namespace and starts once with `clear_gap_on_start = true`.
  - `on_gap = "continue"` (default in `exec`): records the gap in `meta:gap` and `<prefix>meta:gaps` (capped at `64`) and resumes pushing subsequent events.
- **Reconnects:** On any transport error, `WormDbPushWorker` closes the poisoned socket, reconnects with capped exponential backoff (`initial_backoff_ms` → `max_backoff_ms`), automatically re-sends `"WW"` + `AUTH`, and resumes. If the worker exits with an unpersisted gap marker at shutdown, it logs an `ERROR` (KV modes can still detect the gap via `meta:head` on next startup; `exec` mode cannot).

### Reversible KV Delivery & Bounded Undo Journal (`irreversible_only = false`)

- `[wormdb].irreversible_only` defaults to `true` in `antelope-node run` (both TOML config and `--wormdb-endpoint` CLI; holding up to `4,096` reversible blocks until LIB and purging reverted forks in memory). Library callers using `WormDbPushConfig::default()` keep `false`.
- To stream reversible blocks, set `irreversible_only = false` explicitly:
  - `set_worm_flag = true` combined with `irreversible_only = false` is **refused at startup** in `kv` and `kv_and_exec` modes because immutable WORM rows cannot be rolled back (`exec`-only mode still permits it).
  - In `exec` / `kv_and_exec` modes, reversible delivery logs a startup warning that the server-side `EXEC` procedure must undo `BlockReverted` events itself. At startup, `kv_and_exec` also sends an at-least-once `EXEC` `BlockReverted` for each abandoned-fork block unwound from persisted undo records.
  - In `kv` and `kv_and_exec` modes, the push worker persists per-block `<prefix>undo:{block_num}` records in WormDB and deletes them once finalized. The in-memory undo cache is capped at `min(queue_max_bytes, 64 MiB)` (including at startup); older records keep only small headers in RAM and are re-read from WormDB (newest first, up to 256 keys per round trip) when a revert or startup unwind needs them.
  - **Fail-closed conditions:**
    - An undo record larger than `max_frame_bytes` is kept in memory only (with a warning). At startup, the worker follows chained `<prefix>undo:{n}` records upward past `meta:head` (within the startup window) so reversible blocks from a previous run remain unwindable after a crash mid-replay. If a block in `(meta:lib, meta:head]` has no persisted `undo:{n}` record at startup (too large to persist, or more than `4,096` blocks below `meta:head`), if a startup fork diverges below the first replayed block, or if a re-probe after an interrupted unwind cannot read `meta:head`, the sink fails closed by latching a `startup_divergence` gap (at `meta:lib + 1` on lost `meta:head`) and stays halted until cleared.
    - If WormDB answers `ERR` to an undo-journal or pre-image `GET`, the sink latches an `event_rejected` gap at the first block needing that read instead of reconnecting forever.
    - A `BlockReverted` whose core restore list would exceed the control-event byte headroom is enqueued without the restore list (with a warning) and rolled back from the undo journal or persisted `undo:{n}`.

---

## Prometheus Telemetry (`/metrics`)

When `[monitor].listen` is enabled, `/metrics` exports the full Deep API, WormDB, and state commitment series (and `/api/snapshot` reports listener/endpoint metadata with zero token leakage).

### Deep API Metrics

| Metric | Type | Description |
| --- | --- | --- |
| `antelope_deep_api_active_clients` | gauge | Current connected `ADEP` v1 clients |
| `antelope_deep_api_scans_total` | counter | Completed MVCC bulk scan pages served |
| `antelope_deep_api_events_sent_total` | counter | Total delta frames delivered to subscribers |
| `antelope_deep_api_auth_failures_total` | counter | Rejected or timed-out `AUTH` attempts |
| `antelope_deep_api_lagged_disconnects_total` | counter | Subscriptions rejected or aborted due to archive eviction (client-triggerable; do not alert on raw rate alone) |
| `antelope_deep_api_continuity_aborts_total` | counter | Streams aborted because the next event did not extend the delivered chain (client-triggerable via bad anchors; do not alert on raw rate alone) |
| `antelope_deep_api_archive_floor_block` | gauge | Lowest block the in-memory delta archive serves gaplessly (`0` while empty) |
| `antelope_deep_api_buffered_bytes` | gauge | Outbound bytes (scan pages, stream events, in-flight scan reservations) currently queued across all connections |
| `antelope_deep_api_buffered_bytes_high_water` | gauge | Highest `antelope_deep_api_buffered_bytes` observed since startup |
| `antelope_deep_api_client_buffered_bytes_high_water` | gauge | Highest outbound bytes observed queued on a single connection |
| `antelope_deep_api_scan_bytes_total` | counter | Total encoded `SCAN_PAGE` payload bytes served |
| `antelope_deep_api_scan_pages_truncated_total` | counter | Scan pages stopped early by `scan_page_max_bytes` |
| `antelope_deep_api_scan_denied_total` | counter | `SCAN_PREFIX` requests refused (`403`) by `scan_slots` |
| `antelope_deep_api_busy_rejections_total` | counter | Scans refused (`503`) because global outbound byte budget stayed exhausted |
| `antelope_deep_api_revert_restore_rows_total` | counter | Row pre-images sent in `BLOCK_REVERTED` restore lists |

### WormDB & State Commitment Metrics

| Metric | Type | Description |
| --- | --- | --- |
| `antelope_wormdb_connected` | gauge | `1` when WormWire TCP session is connected, `0` otherwise |
| `antelope_wormdb_blocks_pushed_total` | counter | Blocks successfully pushed to WormDB |
| `antelope_wormdb_ops_pushed_total` | counter | Total WormWire v1 commands transmitted to WormDB |
| `antelope_wormdb_events_dropped_total` | counter | Total WormDB push events dropped (unlabeled, alone in its metric family so `sum()` never double-counts) |
| `antelope_wormdb_events_dropped_by_reason_total` | counter | WormDB push events dropped, broken down by `{reason="queue_full\|queue_bytes\|worker_closed\|gap_halted\|gate_overflow\|lib_id_mismatch"}` |
| `antelope_wormdb_reconnects_total` | counter | Automatic WormWire reconnect attempts |
| `antelope_wormdb_errors_total` | counter | WormDB transport, auth, or server-side write errors |
| `antelope_wormdb_last_pushed_block` | gauge | Highest block height pushed to WormDB |
| `antelope_wormdb_gap_latched` | gauge | `1` while the push stream has a latched gap (**alert on `1`**) |
| `antelope_wormdb_gap_first_missing_block` | gauge | Earliest block missing from WormDB across latched gaps (`0` = none) |
| `antelope_wormdb_gaps_total` | counter | Total push stream gaps latched by this process |
| `antelope_wormdb_queued_bytes` | gauge | Approximate bytes of events queued, gated, or awaiting delivery |
| `antelope_wormdb_reverts_pushed_total` | counter | Fork reverts rolled back in WormDB by the push worker |
| `antelope_wormdb_revert_rows_restored_total` | counter | Rows restored to prior values (or deleted) while rolling back reverted blocks |
| `antelope_wormdb_undo_commands_total` | counter | Undo-journal commands (`SET`/`DEL`/`GET`) sent to WormDB |
| `antelope_wormdb_undo_records` | gauge | Persisted `<prefix>undo:{n}` records currently held in WormDB |
| `antelope_wormdb_undo_journal_bytes` | gauge | Approximate bytes of undo records currently held in memory |
| `antelope_wormdb_undo_journal_peak_bytes` | gauge | Highest `antelope_wormdb_undo_journal_bytes` since push worker start |
| `antelope_wormdb_undo_journal_evictions_total` | counter | Undo records evicted from memory by the journal byte cap |
| `antelope_wormdb_startup_unwound_blocks_total` | counter | Abandoned-fork blocks unwound at startup from persisted undo records |
| `antelope_state_commitment_lib_block` | gauge | Highest LIB block committed by `RollingSha256CommitmentHook` |
