# fleet-router SHiP shadow: Spring primary, antelope-node shadow

Status: research spec, written for upstream `eosrio/fleet-router`. Nothing in that repo has been changed.
Inputs: `eosrio/fleet-router` v0.10.0 at `6a432d4` and `eosrio/hyperion-tools` `origin/main` at `e414b60b`
(pinned by antelope-rust). Both were read only.
Citation format: paths are relative to each repo's root. They are prefixed **FR:** (fleet-router) or **HT:**
(hyperion-tools), and line numbers refer to those commits. Paths without a prefix belong to this repo (antelope-rust).

Goal: put a Spring `nodeos` (the **primary**) and an `antelope-node` (the **shadow**) side by side behind
fleet-router. Production SHiP consumers keep reading from the primary exactly as they do today. The shadow's
results are only *compared* against the primary's, block by block and byte by byte. Divergences show up in the
router's existing metrics, event log and dashboard, and they use the same JSON schema as the offline tool
`antelope-node ship diff`.

---

## 0. Verified facts about fleet-router

### 0.1 Stack and dependencies

| Fact | Evidence |
|---|---|
| Rust crate `fleet-router` 0.10.0, edition 2021, MSRV 1.99, workspace `[".", "mock-ship"]` | FR: `Cargo.toml:2`, `:6-8` |
| Pins `rs_abieos = "=0.7.0"`, `default-features = false`, `rust-backend` (pure Rust, no C++) | FR: `Cargo.toml:41` |
| `tokio` 1.37 `full`, `tokio-tungstenite` 0.30 (rustls with native roots), `bytes` 1, `axum` 0.8.9 | FR: `Cargo.toml:51`, `:56`, `:37`, `:65` |
| `mock-ship` is a dev-dependency (path crate) | FR: `Cargo.toml:70` |
| The hot data path skips tungstenite's frame codec once the 101 Upgrade completes. It runs a custom zero-copy RFC 6455 stream that reads into `BytesMut` and writes with vectored I/O | FR: `src/ws_fast.rs:1-8` |
| Module map: `abi`, `api`, `chain_api`, `fleet`, `health`, `http`, `models`, `runtime`, `session`, `ship`, `tasks`, `telemetry`, `tls`, `ws_fast`, `zcd` | FR: `src/main.rs:42-60` |

### 0.2 How SHiP frames are proxied and patched

- **Reassembly.** `FastWs::read_message` (FR: `src/ws_fast.rs:245`) reassembles fragmented data messages
  (FR: `src/ws_fast.rs:108`, `:287-301`) and enforces `max_message_size` (FR: `src/ws_fast.rs:269-301`).
  Spring sends each result piece as its own frame and closes the message with an empty final frame
  (HT: `crates/core/src/protocol.rs:25-29`). The router therefore always sees **one whole `state_result` message**
  as one `Bytes`.
- **Batching.** `Session::on_upstream_batch` (FR: `src/session/mod.rs:1570`) drains up to 32 buffered frames or
  64 KiB before it does a single coalesced client flush. `on_upstream` (FR: `src/session/mod.rs:1600`) handles
  control frames: an upstream Close is never forwarded (FR: `src/session/mod.rs:1634-1641`).
- **Classification.** `wire::classify_upstream` (FR: `src/ship/wire.rs:266`) reads only the result index byte:
  `0`/`3` is status, `1`/`2` is `get_blocks_result_v0/v1` (constants at FR: `src/ship/wire.rs:40-44`). It decodes
  a `ResultHead` (`v1`, `head`, `lib`, `this_block?`, `prev_block?`, `fields_at`) through `prev_block`
  (FR: `src/ship/wire.rs:232-243`, `:277-292`). `result_presence` walks `block` (varuint32 length) and then
  `traces`, `deltas` and, for v1, `finality_data` (varuint64 lengths). It returns **booleans only**
  (FR: `src/ship/wire.rs:294-327`).
- **Head/LIB patching.** `head` and `last_irreversible` sit at the fixed offsets `[1..37)` and `[37..73)` of every
  block or status result (FR: `src/ship/wire.rs:5-9`, `HEAD_LIB_END` at `:49-51`). In the hot path the patch is
  applied **on write**, with no payload copy: `queue_binary_patched` writes the rewritten 73-byte head and then
  `payload[73..]`, either coalesced or vectored (FR: `src/ws_fast.rs:445-500`). The patch values come from
  `compute_head_lib_patch` (FR: `src/session/mod.rs:2118-2151`), which uses `head_lib_for` (FR:
  `src/session/client.rs:262`). Pool topology always patches; stitched topology patches when
  `stitching.patch_head_lib` is set (FR: `src/session/mod.rs:2130-2131`). There is also an in-place helper
  `patch_head_lib` (FR: `src/ship/wire.rs:375-388`), now test-only (`cfg_attr(not(test), allow(dead_code))`).
- **Frozen `prev_block` fill.** For frozen links, `fill_prev_block` and `insert_prev_block` add a missing
  `prev_block` (FR: `src/session/mod.rs:2060-2080`, `src/ship/wire.rs:397-422`).
- **Forward point.** On the block-result forward path, `queue_binary_patched(&frame, patch)` is followed
  immediately by `drop(frame)`, "so `link.ws.in_buf` reclaims its backing capacity"
  (FR: `src/session/mod.rs:2000-2010`). **This matters for teeing** (§b.4): a single-frame message still shares
  the read buffer (FR: `src/ship/wire.rs:379-381`), so if a tee holds a `Bytes` clone, the reader's buffer
  stays pinned.
- **`zcd.rs`** is a separate decoder: a `HashMap<String, ZCDField>` view over a buffer
  (FR: `src/zcd.rs:1-5`, `ZCD` at `:248`). In production it is used only by the **monitor** to decode
  status results: `apply_status_update` calls `deserialize_result`, then `deserialize_status_result(_v1)`
  (FR: `src/tasks.rs:688-720`, `src/zcd.rs:473-485`). Block results never go through it. Elsewhere `wire.rs` uses
  it in tests only (FR: `src/ship/wire.rs:573`, `:1450-1546`).

### 0.3 Routing, failover and health checks

- **Session actor.** There is one task per client. It runs a single `biased` `select!` over the client socket,
  the upstream link, the dial task and the fleet view. It mirrors what one Spring node would hold for that client
  (request, credit, cursor) and rebuilds every upstream request from that mirror, so failover resumes at the
  client's cursor. Duplicates replayed inside the resume window are dropped by number and id. Fork re-deliveries
  are forwarded. Topologies are **pool** (identical full nodes) and **stitched** (frozen range servers plus live
  nodes) (FR: `src/session/mod.rs:1-53`). Each result is checked by `judge` and recorded by `commit` (FR:
  `src/session/client.rs:401`, `:500`).
- **Failover.** `failover::classify(UpEnd, EndFacts, cursor, now) -> EndAction` (FR:
  `src/session/failover.rs:266`). `UpEnd` and `ViolationKind` are at FR: `src/session/failover.rs:186`, `:153`.
  The planner (`pool_pick`, `pool_rank`, `next_step`, …) is imported from FR: `src/fleet/planner.rs`
  (FR: `src/session/mod.rs:84-87`).
- **Health model.** Each upstream gets one persistent **monitor connection** (`tasks::monitoring_connection`,
  FR: `src/tasks.rs:365`, spawned at FR: `src/runtime.rs:161`). It sends `get_status_request_v1` (index 4), falls
  back to v0 after 2 misses (FR: `src/tasks.rs:30-35`), and stores head, LIB, log ranges and `chain_id`
  (FR: `src/tasks.rs:688-720`). `state_monitoring_loop` (FR: `src/tasks.rs:39`, spawned at FR:
  `src/runtime.rs:168`) flags an upstream stale after 12 intervals without progress (FR: `src/tasks.rs:26-28`).
  Session links also have liveness pings and silence timeouts (FR: `src/session/mod.rs:31-36`).
- **HTTP surface.** `/health`, `/ready`, `/ready/{name}`, `/coverage`, `/metrics`, the dashboard under `/ui/`, and
  `/api/v1/*` (FR: `src/http.rs:114-130`). Metrics are rendered by `health::render_metrics` (FR:
  `src/health.rs:626`), with series helpers such as `render_listener_series` (FR: `src/health.rs:1158`). Readiness
  deliberately leaves out non-tip concerns such as history coverage (FR: `src/health.rs:12-22`).
- **Telemetry.** `telemetry::Telemetry::global()` (FR: `src/telemetry.rs:300`) keeps an event log (`emit`,
  `events_after`, `subscribe` broadcast, FR: `src/telemetry.rs:368-384`) and 1 Hz samples. `EventKind` is a closed
  enum: `Started`, `UpstreamUp/Down/Stale/Fresh/Quarantined`, `SessionFailover`, `SessionFailed`, `Control`
  (FR: `src/telemetry.rs:47-59`). Counters live in `fleet::ListenerStats` and `UpstreamStats` (FR:
  `src/fleet/mod.rs:334-378`).
- **Control API.** `/api/v1` routes include `status`, `sessions`, `history`, `events`, `stream`,
  `dashboard/stream`, per-upstream `disable/drain/enable/reset/clear-quarantine`, and `sessions/{id}/move|close`
  (FR: `src/api.rs:1165-1189`). The dashboard push feed is at FR: `src/api/dashboard.rs:67`, `:214`, `:300`.

### 0.4 What `src/session/lockstep.rs` is (and is not)

**It is not a dual-upstream comparator and is not compiled into the binary.** It is declared `#[cfg(test)] mod
lockstep;` (FR: `src/session/mod.rs:59-60`). Its module doc reads "L2: a lockstep property test of the session's
pure helpers" (FR: `src/session/lockstep.rs:1`). It drives `judge`, `commit`, `head_lib_for`, `build_request`,
`quiescent` and the credit ledger against *simulated* Spring, EOSIO 2.0, Leap 4 and frozen upstreams
(FR: `src/session/lockstep.rs:3-12`), with random acks, forks, failovers and handoffs (FR: `:14-18`). It checks
invariants (a)–(d): the Spring window is respected, the delivered `(num,id)` sequence is valid, the credit
ledger `U <= C` holds, and the cursor is consistent (FR: `:20-29`). The single test is
`credit_and_cursor_stay_in_lockstep_with_simulated_upstreams` (FR: `src/session/lockstep.rs:660`). The name
means "the router's credit and cursor stay in lockstep with the upstream". It does not compare two nodes'
payloads. **Nothing in fleet-router today compares result payloads across upstreams.** The only cross-upstream
checks cover `chain_id` and ABI fingerprints (FR: `src/tasks.rs:676-687`, `:267`).

What we can reuse from it: its `Chain`/fork-seed model (FR: `src/session/lockstep.rs:80-107`) is a good pattern
for a pure-function **alignment property test** of the shadow comparator (PR 2).

---

## a. Sharing canonical SHiP codecs with hyperion-tools

### a.1 What hyperion-tools exposes at `e414b60b` (verified)

Crate `hyperion-ship` (HT: `crates/core/Cargo.toml:2`, lib `hyperion_ship` `:13`, edition 2024, MSRV 1.95 at
HT: `Cargo.toml:7-8`) already implements both the typed Savanna `FinalityData` codec and a zero-copy
`get_blocks_result_v0`/`v1`/`v2` envelope parser in `crates/core/src/finality.rs`, re-exported from `delta.rs`:

| Item | Feature | Evidence | Notes |
|---|---|---|---|
| `FinalityData` (+ `FinalizerPolicyWithStringKey`, `FinalizerAuthorityWithStringKey`) | default | HT: `crates/core/src/finality.rs:21-53` | typed Spring 1.x `finality_data_t` (verified against Spring `e6a99f68b`, `:5-11`) |
| `FinalityData::compute_finality_digest` | `archive` | HT: `crates/core/src/finality.rs:60-98` | Savanna 3-level commitment SHA-256 digest |
| `decode_finality_data` / `encode_finality_data` | default | HT: `crates/core/src/finality.rs:102`, `:167` | canonical `fc::raw` codec; rejects trailing bytes (`:143-147`) |
| `BlocksResultVersion` (`V0`=1, `V1`=2, `V2`=4) | default | HT: `crates/core/src/finality.rs:198-205` | `V2` is forward-compat reserved; Spring ABI has no v2 (see risk R6) |
| `BlockPosition`, zero-copy `BlocksResultEnvelope<'a>` (`block`, `traces`, `deltas`, `finality_data: Option<&'a [u8]>`) | default | HT: `crates/core/src/finality.rs:209-237` | borrowed slices + `decode_finality_data()` helper (`:231`) |
| `parse_blocks_result(bin: &[u8]) -> Result<BlocksResultEnvelope<'_>>` | default | HT: `crates/core/src/finality.rs:242-284` | re-exported at HT: `crates/core/src/delta.rs:14` (legacy v0-only `parse_result` remains at `:41`) |
| `ShipLog::read_finality_data` (`LogKind::Finality`) | `archive` | HT: `crates/core/src/shiplog.rs:78`, `:333-345` | inflates and decodes `finality_data_history.log` directly from disk |
| `protocol::SPRING_SHIP_ABI` + sha256 pin, `RESULT_*`, `STATUS_V0/V1_LEN`, `MAX_BLOCK_BYTES` | `archive` | HT: `crates/core/src/protocol.rs:35-63` | constants match FR: `src/ship/wire.rs:40-64`; ABI `result` variant ends at v1 (HT: `crates/core/src/ship_abi.json:682`) |
| `protocol::{decode_request, encode_request, encode_status, encode_result_base, encode_opt_len}` | `archive` | HT: `crates/core/src/protocol.rs:115-299` | fc-lenient request decode + canonical status/result encoders |
| `trace::parse_block`, `binio::FcReader`, `ship::build_get_blocks_request` | default / `archive` / `ship` | HT: `crates/core/src/trace.rs:127`, `binio.rs:264`, `ship.rs:28` | trace hand-walk, archive reader, deltas-only WS client |

**Dependency weight and publishability (verified against `Cargo.toml`):**

- **Zero MongoDB** in `hyperion-ship`: `mongodb = "3.7"` (HT: `Cargo.toml:25`) is used only by `snapshot-load`
  and `light-api`.
- **Zero Tokio/tungstenite by default**: `default = []` (HT: `crates/core/Cargo.toml:37`); `tokio`,
  `tokio-tungstenite` and `futures` are gated behind `ship` (`:27-29`, `:38`), `sha2` behind `archive` (`:31`,
  `:41`), and `bs58`/`ripemd` behind `chain-api` (`:33-34`, `:44`).
- **No `rs_abieos` version skew**: both repos pin `rs_abieos = { version = "=0.7.0", default-features = false,
  features = ["rust-backend"] }` (HT: `Cargo.toml:15`, FR: `Cargo.toml:41`), and `fleet-router` MSRV 1.99
  comfortably builds HT's edition 2024 crate (MSRV 1.95).
- **Remaining adoption blockers for `fleet-router`**: `hyperion-ship` has **always-on** dependencies on
  `rs_abieos`, `flate2`, `hex`, `serde`, `serde_json` (with `preserve_order`, pulling `indexmap`), `anyhow`, and
  an **unpublished git dependency `hyperion-wire-protocol`** (HT: `crates/core/Cargo.toml:16-25`, HT:
  `Cargo.toml:47`). Because `fleet-router` is a published crates.io crate (FR: `Cargo.toml:16-30`), it cannot
  depend on a git crate or unpublished path crate directly, and pulling `flate2` + `serde_json/preserve_order` +
  `hyperion-wire-protocol` adds avoidable compile weight to a lean proxy binary.

### a.2 Wire-codec comparison and consumption plan

Comparing HT: `crates/core/src/finality.rs` against FR: `src/ship/wire.rs` + `src/zcd.rs`:

| Dimension | FR: `src/ship/wire.rs` (+ `zcd.rs`) | HT: `crates/core/src/finality.rs` (+ `protocol.rs`) |
|---|---|---|
| Result envelope payloads | `classify_upstream` (`:266`) decodes `ResultHead`; `result_presence` (`:311`) walks lengths and returns **booleans only** | `parse_blocks_result` (`:242`) returns borrowed `Option<&[u8]>` slices for `block`, `traces`, `deltas`, `finality_data` |
| Variant byte width | Requires 1-byte result variant (`:261-267`) so `head`/`lib` stay at fixed `[1..37)`/`[37..73)` for zero-copy write patching | Reads `varuint32` (`:244`); also accepts variant `4` (`V2`) |
| `block` length width | Distinguishes `varuint32` for `block` vs `varuint64` for `traces`/`deltas`/`finality_data` (`:313-317`) | Uses `varuint64` (`opt_bytes`, `:378-385`) for all four fields (identical bytes below 2^32) |
| Request varuint32 | Rejects >32-bit truncating varuint32 (`:19-21`) | `protocol::decode_request` matches `fc::raw::unpack` leniency; `finality::SliceCursor::varuint32` rejects overflow (`:357-360`) |
| `finality_data` body | Not decoded (opaque bytes) | Typed `FinalityData` + `decode_finality_data` + `compute_finality_digest` |
| Status decode | `src/zcd.rs:473-485` (`HashMap<String, ZCDField>`, used only in monitor `src/tasks.rs:693-703`) | Encoders only (`protocol::encode_status`, `:213`); no status decoder |

**Recommendation — consume `hyperion-ship` via a slim feature or split leaf crate, keep `wire.rs` on the hot path:**

| Option | Pros | Cons |
|---|---|---|
| A. Depend on `hyperion-ship` as-is (git dep) | Immediate access to `parse_blocks_result` + `FinalityData` with `rs_abieos =0.7.0` aligned | Breaks `cargo publish` for `fleet-router` (unpublished crate + `hyperion-wire-protocol` git dep) and adds `flate2` / `serde_json(preserve_order)` |
| **B. Slim upstream `hyperion-ship` (feature-gate `flate2`/`rs_abieos`/`wire` off a default-empty `codec` feature, or extract a zero-dep `hyperion-ship-codec` crate published to crates.io) and consume `parse_blocks_result` + `FinalityData` in `src/shadow/`** | Single canonical SHiP v0/v1 + `finality_data` codec across `hyperion-tools`, `fleet-router` and `antelope-node ship diff`; zero Mongo/tokio/flate2/git-dep weight; keeps `fleet-router` publishable | Needs one small upstream PR in `hyperion-tools`; while that is in flight, `wire::result_fields` provides an identical borrowed-slice adapter in `fleet-router` |

**What to keep vs replace in `fleet-router`:**

- **Keep** FR: `src/ship/wire.rs` on the **hot proxy path** (`decode_client`, `classify_upstream`,
  `encode_blocks_request`, `encode_status`, `insert_prev_block`). The hot path depends on the 1-byte variant
  guarantee for `[1..37)`/`[37..73)` inline head/LIB patching and strict `block` varuint32 validation.
- **Consume** `hyperion_ship::finality::{parse_blocks_result, BlocksResultEnvelope, FinalityData,
  decode_finality_data}` in the **shadow comparator** (and, until `hyperion-ship-codec` is published, mirror its
  borrowed-slice view with `wire::result_fields(b, &h)` so `src/shadow/compare.rs` swaps with a one-line
  import change). Keep `finality_data` comparison byte-for-byte on the comparator hot path, and call
  `decode_finality_data` only on divergence to annotate which Savanna field (`action_mroot`,
  `reversible_blocks_mroot`, QC claim, `base_digest`, policy) differed.
- **Replace** FR: `src/zcd.rs` (currently `#![allow(dead_code)]`, FR: `src/zcd.rs:5`, used in production only by
  the monitor at FR: `src/tasks.rs:693-703`) with a typed `wire::decode_status(&[u8]) -> Result<StatusBody,
  DecodeError>` inverse of `wire::encode_status` (FR: `src/ship/wire.rs:343`). This drops per-status `HashMap`
  and `String` allocations and can move into the shared codec crate too.

---

## b. Non-blocking dual-client shadow design

### b.1 Invariants (acceptance-level)

1. **Primary is untouched.** Production sessions keep the existing pick, failover and patch logic. A shadow
   upstream is never in `servers`, so the planner can never route to it.
2. **No backpressure.** Every primary-to-comparator hand-off is `try_send` on a bounded channel. A full channel
   means *drop and count*. The session never `await`s on the shadow.
3. **Bounded memory.** Limit by frame count *and* byte budget. Pending unmatched blocks are evicted
   oldest-first, with a counter.
4. **Same schema as `antelope-node ship diff`**, so reports are interchangeable.
5. **Never part of `/ready`**, following the history-readiness rationale (FR: `src/health.rs:12-17`). A broken
   shadow must not take the router out of a load balancer.

### b.2 Two modes (recommend shipping `probe` first)

| Mode | Primary frames come from | Hot-path change | Fidelity | Default |
|---|---|---|---|---|
| **`probe`** | a dedicated comparator-owned link to the primary server (like the monitor connection, FR: `src/tasks.rs:365`), not a client session | **none** | the same nodes and payloads; request flags are chosen by config (all fetch flags, `irreversible_only`) | **yes (PR 3)** |
| `tee` | one *sampled* production session per listener; its forwarded results are copied into the comparator, and the comparator dials a shadow link that mirrors that session's request | one `try_send` at FR: `src/session/mod.rs:2000-2002` | the exact bytes production clients received (before patching) | opt-in (PR 5) |

A per-session tee for *every* client was rejected: it opens N shadow links and multiplies the load on
antelope-node.

### b.3 Comparator task (shared by both modes)

New module FR: `src/shadow/mod.rs` (plus `compare.rs`, `report.rs`). One task per listener with `shadow.enabled`,
spawned next to the monitor tasks (FR: `src/runtime.rs:161-168`).

```text
            primary frames (probe link | tee try_send)        shadow frames (own link)
                          │  mpsc(cap=queue_frames)                    │ read loop
                          ▼  + byte budget (AtomicUsize)               ▼
                 ┌───────────────────────── Comparator ─────────────────────────┐
                 │ pending_p: BTreeMap<u32, Side>   pending_s: BTreeMap<u32, Side> │
                 │ finalize n when both present AND n <= min(lib_p, lib_s)        │
                 │ → FieldDiff[] → counters, Event, ring buffer, report JSON      │
                 └────────────────────────────────────────────────────────────────┘
```

- **Decode.** `classify_upstream` returns `Blocks(h)`, then `result_fields(frame,&h)`. Results without
  `this_block` (head keep-alives, id-less) are counted in `shadow_skipped_total{reason="no_this_block"}` and not
  compared.
- **Alignment key.** `h.this_block.num`, already decoded by `decode_result_head` (FR:
  `src/ship/wire.rs:282`). `Side = { id: [u8;32], prev: Option<BlockPos>, frame: Bytes, spans: ResultFields,
  lib: u32, recv: Instant }`.
- **Fields compared** (configurable, default all): `this_block` (`present‖num‖id`, 37 B when present), `prev_block` (`present‖num‖id`),
  `block`, `traces`, `deltas`, `finality_data` (payload bytes only, without length prefixes; presence is part of
  the diff). `head` and `last_irreversible` are **never** compared: they differ legitimately between nodes, and
  the router rewrites them anyway.
- **Per field.** If `p == s` (`memcmp`), it is equal and costs no hashing. Otherwise compute
  `first_diff_offset = first i with p[i]!=s[i]`, or `min(len)` when one is a prefix of the other, plus
  `sha256(p)` and `sha256(s)` (lowercase hex). Hashing happens **only on mismatch**, so the steady-state CPU cost
  is a `memcmp` per field. That needs the `sha2` crate. It is pure Rust and already in hyperion-tools'
  `archive` feature (HT: `crates/core/Cargo.toml:31`); otherwise `aws-lc-rs`, already in the tree
  (FR: `Cargo.toml:52-55`, `:57`), exposes SHA-256.
- **Absent vs empty.** An absent field reports `len = null` in the report and `sha256 = null`. A present but
  empty field has `len = 0` and the sha256 of the empty string. This is the same convention `result_presence`
  already uses ("present even when its length is 0", FR: `src/ship/wire.rs:308-309`).

### b.4 Teeing without pinning buffers (tee mode)

At FR: `src/session/mod.rs:2000`, before `queue_binary_patched`:

```rust
if let Some(tee) = self.shadow_tee.as_ref() {          // Some only for the sampled session
    let owned = if frame.len() <= TEE_COPY_MAX {        // small: single-frame, shares in_buf
        Bytes::copy_from_slice(&frame)                  // copy so in_buf can reclaim (mod.rs:2003-2005)
    } else { frame.clone() };                           // large: reassembled, owns its Vec (wire.rs:379-381)
    tee.offer(owned, h);                                // budget check + try_send; never awaits
}
```

`offer` reserves `len` from an `AtomicUsize` budget (`queue_bytes`). If the budget or the channel is full, it
increments `shadow_dropped_total{reason="queue_full"|"byte_budget"}` and returns. The comparator releases the
budget when it drops the frame. The tee captures the frame **before** `fill_prev_block` / head-LIB patching
(FR: `src/session/mod.rs:1996-1999`), so the comparator sees what the primary node sent. In stitched topology,
only a live-role leg is teed: frozen legs are not a Spring node.

Session sampling: the first session on the listener whose `get_blocks` has `end == u32::MAX` claims the tee
through a per-listener `AtomicBool`. On that session's end the flag is released and the shadow link re-dials at
the next sampled session's cursor (§b.6). The control API may move the tee (`POST /api/v1/shadow/{listener}/resample`).

### b.5 Fork / reorg handling

- **Default (`irreversible_only: true` in probe mode).** Both links request `irreversible_only`. Spring then
  sends only blocks at or below LIB, so no fork re-deliveries are possible and every finalized comparison is
  final.
- **Reversible comparison (`irreversible_only: false`, and always in tee mode).**
  - Track `lib_p` and `lib_s` from each frame's `last_irreversible` (`read_head_lib`, FR:
    `src/ship/wire.rs:363`, before any patch).
  - A block `n` is **finalized** only when both sides hold it and `n <= min(lib_p, lib_s)`. Above that line,
    pending entries may be replaced.
  - When a side delivers a `num` it already holds with a different `this_block.id` (a fork re-delivery, the
    same notion as `fork_redeliveries`, FR: `src/fleet/mod.rs:365`), the comparator replaces that side's entry
    and drops that side's pending entries `> num`, since Spring rewinds and re-sends from there. It counts
    `shadow_rewinds_total{side}`.
  - If the ids at a finalized `n` differ, this is a **fork divergence** (reported as a `this_block` field
    diff) even if the payloads match.
- **Gaps / lag.** If one side is more than `max_pending_blocks` ahead, the oldest unmatched entries are evicted
  (`shadow_evicted_total{side}`). If the primary jumps (Leap-4 first-available jump, handled in sessions by
  `log_jump`, FR: `src/session/mod.rs:2097`), the shadow link is re-requested at the new start.

### b.6 Shadow link lifecycle

The shadow link reuses the dial and TLS code in FR: `src/session/link.rs` (the `DialTask` and `FastWs` client
role, FR: `src/session/link.rs:43-44`). It must accept the shadow's ABI text frame
(`accept_upstream_abi`, FR: `src/abi.rs:259`) and compare the ABI fingerprint with the primary's. A mismatch
emits a warning but does not stop the comparison, because antelope-node may serve a byte-identical ABI with
different whitespace. Then:

- It sends `get_blocks_request_v1` with `start = max(primary cursor, lib)`, `end = u32::MAX`, and the fetch flags
  from config (probe) or mirrored from the sampled session (tee).
- Credit is acked as frames arrive. The comparator owns the ack loop, so a slow comparator throttles **only**
  the shadow.
- Reconnect uses jittered backoff (`shadow.reconnect_ms`, same shape as `backoff_delay`, FR:
  `src/tasks.rs:285`). On reconnect, it resumes at the last finalized block + 1, with `have_positions`
  `[last finalized]` so Spring-style fork detection works.
- `chain_id` check: the comparator issues one `get_status_request_v1` per link at start. If the shadow's
  `chain_id` differs from the primary's (or from the listener's pinned `chain_id`, FR: `src/models.rs:470`),
  comparison is refused with an `Error` event.

### b.7 Alerting, metrics and API (reusing existing surfaces)

- **Events.** Add `EventKind::ShadowDivergence`, `ShadowUp` and `ShadowDown` to FR: `src/telemetry.rs:47-59`.
  `Event::new(Level::Error, EventKind::ShadowDivergence, "block 1234: traces differ at offset 812")
  .listener(name).upstream(shadow_endpoint)` is delivered through `Telemetry::emit` (FR: `src/telemetry.rs:368`).
  It then appears automatically in `/api/v1/events`, `/api/v1/stream` and the dashboard feed. Events are
  rate-limited to one per block and at most 1 per second per listener, with the rest counted.
- **Prometheus** (new `render_shadow_series`, called from `render_metrics`, FR: `src/health.rs:626`; labels via
  `listener_labels`, FR: `src/health.rs:1058`):
  `fleet_router_shadow_up`, `fleet_router_shadow_blocks_compared_total`,
  `fleet_router_shadow_divergences_total{field}`, `fleet_router_shadow_last_divergence_block`,
  `fleet_router_shadow_dropped_total{reason}`, `fleet_router_shadow_evicted_total{side}`,
  `fleet_router_shadow_rewinds_total{side}`, `fleet_router_shadow_skipped_total{reason}`,
  `fleet_router_shadow_lag_blocks` (primary head minus shadow head),
  `fleet_router_shadow_head_block{side}`, `fleet_router_shadow_frame_latency_seconds{side}` (histogram, reusing
  `Histogram`, FR: `src/fleet/mod.rs:222`), `fleet_router_shadow_bytes_total{side}`.
- **Control API** (added to `router()`, FR: `src/api.rs:1165-1189`):
  `GET /api/v1/shadow` returns a per-listener summary. `GET /api/v1/shadow/{listener}/report` returns the
  **`ship diff` JSON** (§b.8) built from the divergence ring buffer (`report_divergences` entries).
  `POST /api/v1/shadow/{listener}/reset` clears counters and the ring. `POST .../resample` is tee mode only.
  POST routes use the same auth as the other control routes.
- **Dashboard.** Add a "Shadow" card fed by the existing `Feed` (FR: `src/api/dashboard.rs:67`): compared,
  divergent, lag, and the last 10 divergences.

### b.8 Report schema (identical to `antelope-node ship diff`)

`antelope-node ship diff --spring ws://127.0.0.1:18080 --rust ws://127.0.0.1:28080`
(`crates/node/antelope-node/src/ship_diff.rs:22-23`, `:421-434`) exits `0` when zero divergences are found, `1`
when any divergence (including unmatched blocks) is found, and `2` on any operational error. Its JSON report
(`ShipDiffReport`, `ship_diff.rs:292-421`, schema `"antelope-ship-diff/v1"`) is the exact contract. The router
comparator emits the same top-level keys (mapping primary -> `spring` and shadow -> `rust`; additive `shadow`
metadata is optional and ignored by `ship diff` consumers):

```json
{
  "schema": "antelope-ship-diff/v1",
  "chain_id": "<64 hex>",
  "abi_identical": true,
  "protocol": "v1",
  "overlap": { "begin": 1000, "end": 121000 },
  "range": { "begin": 1000, "end": 121000 },
  "irreversible_only": true,
  "fetch_block": true,
  "fetch_traces": true,
  "fetch_deltas": true,
  "fetch_finality_data": true,
  "blocks_compared": 120000,
  "blocks_identical": 119999,
  "divergent_blocks": 1,
  "unmatched_blocks": 0,
  "divergences": [
    {
      "block_num": 1234,
      "spring_block_id": "<64 hex>",
      "rust_block_id": "<64 hex>",
      "missing_on": null,
      "fields": [
        { "field": "traces", "spring_len": 4096, "rust_len": 4096, "len_delta": 0,
          "first_diff_offset": 812, "spring_sha256": "<64 hex>", "rust_sha256": "<64 hex>" }
      ]
    }
  ],
  "divergences_truncated": false,
  "field_divergence_counts": { "traces": 1 },
  "bytes_compared": 987654321,
  "aborted_fail_fast": false,
  "arrival_skew_ms_mean": 4.2,
  "arrival_skew_ms_max_abs": 18.5,
  "spring": {
    "url": "ws://127.0.0.1:18080", "resolved_addr": "127.0.0.1:18080",
    "connect_ms": 1.4, "status_rtt_ms": 0.9, "abi_sha256": "<64 hex>",
    "head_block_num": 121050, "head_block_id": "<64 hex>", "last_irreversible_block_num": 121000,
    "available": { "begin": 1, "end": 121051 }, "messages": 120000, "payload_bytes": 493827160,
    "rewinds": 0, "first_block_ms": 2.1, "mean_inter_arrival_ms": 0.4, "max_inter_arrival_ms": 9.8,
    "stream_secs": 48.0, "blocks_per_sec": 2500.0, "mib_per_sec": 9.81
  },
  "rust": { "...": "same EndpointTelemetry shape" },
  "elapsed_ms": 48012.3
}
```

Field contract (`crates/node/antelope-node/src/ship_diff.rs:60-95`, `:292-418`):
- `field` is one of `this_block`, `prev_block`, `block`, `traces`, `deltas`, `finality_data` in wire order.
- `missing_on` is `null`, `"spring"`, or `"rust"` (`ShipDiffSide`, lowercase).
- `spring_len` / `rust_len` / `*_sha256` are `null` when absent; `len_delta` is `rust_len - spring_len` (absent
  counts as `0`); `first_diff_offset` is `null` when exactly one side is absent.
- `overlap`, `range`, and `available` are half-open `{ "begin", "end" }` ranges (`BlockRange`).
- For live streaming shadow reports (`GET /api/v1/shadow/{listener}/report`), `range` spans `[first_compared,
  last_compared + 1)` since start or last reset, `aborted_fail_fast` is `false`, and `elapsed_ms` is time since
  the comparator window started. PR 4 adds a golden round-trip test against a fixture emitted by `ship diff`.

### b.9 Config schema

The new optional `shadow` object goes on `ListenerConfig` (FR: `src/models.rs:456`) and, for single-listener
mode, on `ServerConfig` (FR: `src/models.rs:528`). This mirrors how `stitching` and `chain_api` appear in both
places. Validation goes in `ServerConfig::validate` (FR: `src/models.rs:1543`) and in the runtime prepare path
(FR: `src/runtime/config.rs:264`).

```json
{
  "listen_address": "0.0.0.0",
  "listen_port": 17000,
  "servers": [
    { "name": "spring-1", "endpoint": "127.0.0.1:18080", "enabled": true }
  ],
  "metrics_port": 9100,
  "shadow": {
    "enabled": true,
    "mode": "probe",
    "primary": "spring-1",
    "name": "antelope-node",
    "endpoint": "ws://127.0.0.1:28080",
    "start_block": null,
    "irreversible_only": true,
    "fetch": { "block": true, "traces": true, "deltas": true, "finality_data": true },
    "fields": ["this_block", "prev_block", "block", "traces", "deltas", "finality_data"],
    "queue_frames": 256,
    "queue_bytes": 268435456,
    "max_pending_blocks": 4096,
    "report_divergences": 1000,
    "reconnect_ms": 3000
  }
}
```

| Key | Default | Rule |
|---|---|---|
| `enabled` | `false` | absent `shadow` means feature off |
| `mode` | `"probe"` | `probe` \| `tee` |
| `primary` | first enabled live server | must name a live server in this listener (probe) |
| `endpoint` | — (required) | `host:port`, `ws://`, `wss://`. **Must not** equal any `servers[].endpoint` |
| `start_block` | `null`, meaning the primary's LIB at start | probe only |
| `irreversible_only` | `true` | forced to `false` in tee mode (mirrors client) |
| `queue_frames` / `queue_bytes` | 256 / 256 MiB | `>= 1`; `queue_bytes >= max_message_bytes` (FR: `src/models.rs:604`) |
| `max_pending_blocks` | 4096 | `>= 16` |
| `report_divergences` | 1000 | ring size for `/report` |

Hot reload: a change to `shadow` restarts only the comparator task. Sessions are unaffected.

---

## c. PR breakdown for `eosrio/fleet-router`

Every PR keeps `cargo test --workspace`, `cargo clippy -D warnings` and the existing `mock-ship` fidelity suite
(FR: `mock-ship/tests/fidelity.rs`) green.

### PR 1: `wire::result_fields` + typed status decode

- **Files:** FR: `src/ship/wire.rs` (add `ResultFields` and `result_fields`; `result_presence` becomes a
  wrapper; add `decode_status`), FR: `src/tasks.rs` (use `decode_status` in `apply_status_update`), FR:
  `src/zcd.rs` (delete, or keep as test-only).
- **Tests:** unit round-trips against mock-ship's `encode_blocks_result` (FR: `mock-ship/src/protocol.rs:197`)
  for v0/v1 × each presence combination × varuint length boundaries (127/128/16383/16384). Truncation and
  hostile-length cases. Extend the existing wire fuzz-style tests.
- **Accept:** spans index exactly the payload bytes; there are zero panics on arbitrary input; `/metrics` and
  status behaviour are unchanged (`tests/monitor_limits.rs`, `tests/control_api.rs` pass).

### PR 2: comparator core (pure, no I/O)

- **Files:** new FR: `src/shadow/compare.rs` (`Comparator::{offer_primary, offer_shadow, finalize}`, field diff,
  rewind and eviction), FR: `src/shadow/report.rs` (serde types matching §b.8), FR: `src/main.rs`
  (`mod shadow;`), FR: `Cargo.toml` (`sha2`, or use `aws-lc-rs` digest).
- **Tests:** a lockstep-style property test that reuses the fork-seed `Chain` idea from FR:
  `src/session/lockstep.rs:80-107`. Two simulated sides with independent lag, forks above LIB, drops and
  reconnects. Invariants: (i) no finalized block above `min(lib_p, lib_s)`; (ii) identical streams give zero
  divergences; (iii) a single-byte tamper in any one field at block N gives exactly one divergence with the
  correct `field`, `first_diff_offset` and sha256s; (iv) memory stays at or below the budget.
- **Accept:** the property test runs over 5 seeds × 20k steps, and every path (rewind, eviction, prefix diff,
  absent-vs-empty) is exercised at least once (assert counters > 0, as at FR: `src/session/lockstep.rs:690-700`).

### PR 3: probe mode, config, metrics, events

- **Files:** FR: `src/models.rs` (`ShadowConfig`, validation), FR: `src/runtime.rs` (spawn per listener),
  FR: `src/runtime/config.rs` (reload), new FR: `src/shadow/mod.rs` (probe link + shadow link, reusing
  FR: `src/session/link.rs` dial), FR: `src/telemetry.rs` (`EventKind::Shadow*`), FR: `src/health.rs`
  (`render_shadow_series`), FR: `docs/configuration.md`, FR: `docs/observability.md`, `example.shadow.config.json`.
- **mock-ship:** add `MockShipConfig::tamper_at_block: Option<(u32, TamperField, usize)>`, which XORs one byte of
  the chosen payload at an offset. Payloads are produced by `generate_fake_data` (FR:
  `mock-ship/src/server.rs:719-720`) and encoded by `encode_blocks_result` (FR: `mock-ship/src/server.rs:733`).
  Also add a knob for `finality_data` payloads on v1.
- **Tests (new `tests/shadow.rs`):** two `MockShipConfig::live` servers. (1) Identical: after N blocks,
  `fleet_router_shadow_blocks_compared_total >= N` and divergences are 0 (`wait_metric`, FR:
  `tests/common/mod.rs:282`). (2) For each field, a tamper gives a divergence counter of 1 and an `Error` event
  in `/api/v1/events`. (3) The shadow is down: `/ready` stays 200 and `fleet_router_shadow_up 0`. (4) The shadow
  is not routable: a client session against the listener never hits the shadow mock
  (`MockShipHandle::sessions_accepted() == 1`, the comparator link only; FR: `mock-ship/src/server.rs:1476`).
  (5) A fork above LIB on one mock (`MockShipHandle::fork`, FR: `mock-ship/src/server.rs:1508`) with
  `irreversible_only: false` gives no false divergence once both sides converge.
- **Accept:** zero changes under FR: `src/session/`. All tests pass. A shadow endpoint duplicated in `servers` is
  rejected at config load.

### PR 4: control API + report interop + dashboard

- **Files:** FR: `src/api.rs` (`/shadow`, `/shadow/{listener}/report`, `/reset`), FR: `src/api/dashboard.rs`
  (Shadow card data), the `ui/` card, FR: `docs/api.md`, and a golden fixture
  `tests/fixtures/ship_diff_report.json` matching `SHIP_DIFF_REPORT_SCHEMA = "antelope-ship-diff/v1"`
  (`crates/node/antelope-node/src/ship_diff.rs:421`).
- **Tests:** `tests/shadow.rs` extended: after a tamper, `GET /report` emits `"schema": "antelope-ship-diff/v1"`
  with exact field parity (`len_delta`, `missing_on`, `field_divergence_counts`, `spring`/`rust`
  `EndpointTelemetry`, arrival skew) and deserializes cleanly into the fixture's schema; a real `ship diff`
  fixture round-trips through the router's serde types without loss. `tests/control_api.rs`: POST routes require
  the control token.
- **Accept:** zero missing or mismatched keys against `ShipDiffReport` (`ship_diff.rs:367-418`); optional
  additive `shadow` metadata sits outside the shared fields so `ship diff` tooling parses `/report` directly.

### PR 5: tee mode (opt-in, touches the hot path)

- **Files:** FR: `src/session/mod.rs` (`shadow_tee: Option<TeeHandle>` field; `offer` call before
  `queue_binary_patched` at `:2000-2002`; claim and release of the sampled session), FR: `src/shadow/mod.rs`
  (`TeeHandle`, mirrored shadow request, `resample`), FR: `src/api.rs` (`POST .../resample`).
- **Tests:** (1) A **backpressure test**: a shadow mock with `throttle_bytes_per_sec` (FR:
  `mock-ship/src/server.rs` config) set very low and `queue_frames: 1`. The production client's throughput and
  latency stay within 5% of a no-shadow run (compare with `tests/stress_test.rs`), and
  `shadow_dropped_total{reason="queue_full"} > 0`. (2) A tamper is detected on bytes production actually
  forwarded. (3) Failover of the sampled session (`drop_sessions`, FR: `mock-ship/src/server.rs:1464`) re-aligns
  with no false divergence. (4) The in-buf reclaim behaviour is unchanged (existing `ws_fast` tests).
- **Accept:** with `shadow` absent, the session hot path has one `Option::is_none` branch (bench parity in
  `tests/stress_test.rs`). There is never an `.await` on the tee.

### PR 6 (optional, cross-repo): slim/publish `hyperion-ship` codec and unify consumers

In `eosrio/hyperion-tools`, split `crates/core/src/finality.rs` + `protocol.rs` into a publishable,
zero-git-dep `hyperion-ship-codec` leaf crate (or feature-gate `flate2`/`rs_abieos`/`serde_json(preserve_order)`/
`hyperion-wire-protocol` off a slim `codec` feature in `hyperion-ship`, with zero Mongo/tokio deps), and add
`decode_status` + optional strict-varuint32 mode. Wire `fleet-router`'s `src/shadow/` to consume
`parse_blocks_result` and `decode_finality_data` directly (replacing the interim `wire::result_fields` adapter in
the comparator and unlocking structured Savanna `FinalityData` diff annotations on mismatch), and share the same
crate with `antelope-node ship diff`. Accept when all three repos' test suites pass against the published crate,
`cargo publish --dry-run` succeeds in `fleet-router`, and the vendored-ABI sha256 pin
(HT: `crates/core/src/protocol.rs:41`) still matches.

---

## Open questions / risks

- **Q1. Is byte equality the right bar for every field?** `traces` contain `elapsed` (`i64`) and console output
  (HT: `crates/core/src/trace.rs:12-19`), which can differ between two *Spring* nodes because of wall-clock
  timing. Before treating them as consensus bugs, baseline Spring against Spring. We may need a `normalize`
  option (zeroing `elapsed`) or a per-field `severity`. (Report schema interop is already resolved against
  `crates/node/antelope-node/src/ship_diff.rs:292-434`.)
- **Q2. `block` field encoding.** On Spring 1.x, `block` is a packed `signed_block` with a varuint32 length (HT:
  `crates/core/src/protocol.rs:234-237`). antelope-node must use the same packing, including extension ordering,
  or every block diverges.
- **R1. Config forward-compatibility.** No `deny_unknown_fields` was found in FR: `src/models.rs`, so an older
  router silently ignores `shadow`. Operators may believe the shadow is on. Mitigation: `fleet_router_shadow_up`
  is absent, and the release notes say so.
- **R2. Memory.** `queue_bytes` plus `max_pending_blocks × max frame` bounds the worst case. With
  `max_message_bytes` frames (FR: `src/models.rs:604`), 4096 pending can be large. Recommend storing pending
  entries as digest-plus-retained-bytes only for the *older* side, and documenting the sizing.
- **R3. Shadow load on the primary.** Probe mode adds one more full-flag SHiP stream on the primary. Point
  `primary` at a node with headroom, or use tee mode.
- **R4. ABI text differences.** antelope-node's ABI text frame may not be byte-identical to Spring's (HT pins
  sha256 `f17a3b…`, HT: `crates/core/src/protocol.rs:41-42`). The comparator records `abi_identical` and
  `abi_sha256` per side but does not fail on ABI formatting differences.
- **R5. `hyperion-ship` publishability & always-on deps.** `rs_abieos` is already aligned (`=0.7.0` in both
  repos), and `hyperion-ship` has zero Mongo/tokio deps by default, so consumption is viable — **except** that
  `crates/core/Cargo.toml:16-25` unconditionally depends on `flate2`, `serde_json` (`preserve_order`) and the
  unpublished git crate `hyperion-wire-protocol` (HT: `Cargo.toml:47`), which blocks `cargo publish` in
  `fleet-router`. Gate or extract the codec first (PR 6).
- **R6. `BlocksResultVersion::V2` variant index 4 collision risk.** HT: `crates/core/src/finality.rs:203-204`,
  `:248` maps result variant index `4` to forward-compatible `V2` (skipping index `3`, which is
  `get_status_result_v1` in Spring's ABI at HT: `crates/core/src/ship_abi.json:682`). Spring currently defines
  no `get_blocks_result_v2`; if a future Spring release assigns result variant `4` to a non-block message or a
  different layout, unconditionally accepting variant `4` without checking the upstream's negotiated SHiP ABI
  would misparse it. In `fleet-router`, restrict the shadow comparator to `V0` (1) and `V1` (2) unless the
  upstream ABI explicitly declares `get_blocks_result_v2` at index `4`.
