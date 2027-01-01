# Configuration & Chain Specs

`antelope-node run` uses strict TOML configuration (`--config <PATH>`) paired with data-driven public chain specifications in [`specs/`](../specs/README.md).

## Strict Parsing & Precedence

- Every configuration section enforces `#[serde(deny_unknown_fields)]`: typos or unsupported keys fail fast at startup instead of silently falling back to defaults.
- **Scalar precedence:** Explicit CLI flags override scalar values from `--config`.
- **List precedence:** Repeatable flags (`--finalizer-key`, `--p2p-peer`, `--p2p-tx-isolated-peer`, `--producer-name`, `--signature-provider`) append after entries in the config file with order-preserving deduplication.
- **CLI-only destructive flags:** `--reset-from-snapshot` and `--delete-state-history` are command-line only (matching Spring) and are rejected in TOML so a config file cannot wipe state or SHiP history on every restart.
- **Relative paths:** Resolve against the current working directory, matching CLI flags verbatim.
- **Secret redaction:** `signature_providers`, `[deep_api].auth_token`, and `[wormdb].auth_token` are redacted in all `Debug` output and TOML parse errors omit raw source lines so secrets never leak to logs.
- **Local configs:** Name environment-specific configs `*.local.toml` (ignored by `.gitignore`). Start from [`docs/examples/node-config.example.toml`](./examples/node-config.example.toml).

## Structured Logging & Native File Rotation

`antelope-node` routes all runtime lifecycle, sync status, block production, HA mesh, finalizer, and storage logs through a unified `tracing` subscriber (bridging `log`-crate records from dependencies too). Logs go to `stderr` (leaving `stdout` clean for CLI command output and JSON reports) and optionally tee to a native cross-platform rolling file (`[node].log_file`, ANSI-free):

- **Filter precedence:** `--log-filter` > `RUST_LOG` environment variable > `[node].log_filter` > default `info,libmdbx=warn` (silences repetitive `libmdbx` steady-meta `INFO` messages while keeping `libmdbx` warnings/errors). An invalid directive falls back to `info,libmdbx=warn` with a startup `WARN`.
- **Formats (`[node].log_format` / `--log-format`):**
  - `"compact"` (default): UTC millisecond timestamp (`2026-12-10T03:15:05.002Z`), level, target, structured fields, periodic `LIVE`/`SYNC`/`IDLE` status lines (`status_interval_secs`, default `5s`, including live HA `role/epoch` when `[ha_mesh]` is enabled), and one crisp `PROD round` summary per completed round (per-block details at `DEBUG`, or at `INFO` with `log_produced_blocks = "block"`).
  - `"json"`: newline-delimited JSON objects with UTC timestamps and typed fields for Loki, Datadog, Vector, or Elasticsearch.
  - `"spring"`: Spring `nodeos`-compatible timestamp prefix (`info  2026-12-10T03:15:05.002 ... ]`) with `Produced block ...` and `Received block ...` lines for drop-in compatibility with existing BP log parsers and alerting rules.
- **Native rolling files (`[node].log_file` / `--log-file`):** Rotates cleanly on both Linux and Windows (closing the active handle before rename) on time boundaries (`log_rotation = "daily" | "hourly" | "never"`) and/or file size (`log_max_size_mb`, default `100` MiB), automatically pruning archives beyond `log_max_files` (default `14`).

## TOML Configuration Reference

### `[chain]`

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `spec` | Path | Required | CLI `--spec`. Path to a public chain specification TOML file (e.g. `specs/alcor-testnet.toml`). |
| `chain_id` | String | From spec | CLI `--chain-id`. Optional 64-char hex chain ID override. |
| `snapshot` | String | None | CLI `--snapshot`. Local Spring v8 or Leap v6 snapshot path (`.bin`, `.bin.gz`, `.bin.zst`) or `https://` URL. Used only on initial bootstrap or with `--reset-from-snapshot` (which preserves SHiP history through the snapshot head and fails closed if the stored block ID at that height disagrees). Mutually exclusive with `genesis_json`. |
| `genesis_json` | Path | None | CLI `--genesis-json`. A plain Spring genesis replays the original chain from block 1. A `"savanna"` section or explicit finalizer keys select Savanna genesis for a new chain. Startup verifies the chain ID against the packed Spring genesis. Mutually exclusive with `snapshot`, `snapshot_sha256`, and `--reset-from-snapshot`. |
| `genesis_finalizer_keys` | Array of String | `[]` | CLI `--finalizer-key <PUB_BLS_...>` (repeatable). Initial BLS12-381 finalizers for a new Savanna chain, each with weight 1. Omit these keys when replaying an original legacy genesis. |
| `snapshot_sha256` | String | None | CLI `--snapshot-sha256`. Optional 64-char hex SHA-256 digest pinning `snapshot` (cannot be combined with `genesis_json`). |
| `allow_insecure_http` | Bool | `false` | CLI `--allow-insecure-http[=true\|false]`. Explicitly allow plain `http://` URLs for `snapshot`. |
| `abi_serializer_max_time_ms` | Integer (`u64`) | `15` | CLI `--abi-serializer-max-time-ms <MS>`. Per-call ABI (de)serialization deadline in milliseconds for all HTTP API endpoints and Deep API `decode_abi` (Spring `abi-serializer-max-time-ms`; must be `>= 1`, `0` fails startup). |

For a pre-Savanna chain, use `--snapshot` with a trusted **Leap v6** or
**legacy-only Spring v8** snapshot, the matching `--spec`, and `--p2p-peer`. The same binary selects the
legacy DPoS follower from the snapshot, not the network name. Use `mdbx` or `redb`
to restart without the snapshot. The node saves reversible forks before acknowledging
blocks and verifies them again on restart. If a nonempty block log ends below the
legacy checkpoint, restore the matching log or move the old log aside before restart.
Use a separate data directory for a legacy snapshot; it cannot replace Savanna state,
even with `--reset-from-snapshot`.

For WAX, use `--spec specs/wax.toml` on mainnet or `--spec specs/wax-testnet.toml`
on Testnet. Pin the archive with `--snapshot-sha256`. Both `run` and `replay`
read v6 directly. Allow space for compressed sort runs in `snapshot_temp_dir`:
v6 interleaves contract data and indexes, even in an uncompressed `.bin`.
Exports and `--compare-snapshot` references use Spring v8. To normalize a trusted
v6 archive without fetching blocks, run `antelope-node replay --spec specs/wax.toml
--snapshot wax.bin.zst --max-blocks 0 --temp-dir scratch --export-snapshot wax-v8.bin`.
Spring v7 is not supported.

For an independent replay check, keep the native Leap reference at the **target**
height untouched. Compare it directly to the Rust export at that same block:

```sh
antelope-snapshot-diff --leap-reference --lhs native-H.bin.zst --rhs rust-H.bin --require-all-25 --json
```

Check both block numbers and IDs, `sections_matched: 25`, equal canonical roots
and empty `diffs` and `unknown_section_diffs`. This checks logical state, not
byte identity. The comparator streams the 19 Leap sections without importing
them, splits `contract_tables` into seven logical sections, wraps legacy block
state and omits the obsolete KV limits. It normalizes the schema header and
row order. Add `--strict-code-meta` to include `code.first_block_used`.

The follower verifies the finalizer policy against the executed `set_finalizers`
action. Once DPoS makes the first transition block irreversible, the same process
starts verifying Savanna QCs. Keep `fork_db.dat` and the block log with the state
directory: until a proper Savanna block is irreversible, restart replays the
transition from the last legacy checkpoint. Manual and periodic snapshot exports
resume once the first proper Savanna checkpoint commits.

HTTP `head` mode (all backends, including `mem`, served from reversible head on the
chain writer's query lane), opt-in `speculative` mode (all backends, keeping accepted
pending writes in the pending speculative block), `irreversible` mode (`mdbx`/`redb`,
served off-writer at LIB), and opt-in `[http].enable_account_queries = true` (all
backends, serving `/v1/chain/get_accounts_by_authorizers` from the off-writer finalized
authorizer index with seamless continuity across the Savanna handoff) all work before
the handoff
(see [APIs & Monitoring](./apis-and-monitoring.md#writer-api-queue-abi-deadlines--finalized-read-mode)).
Starting from a plain legacy `genesis.json` or resuming with an existing populated
on-disk SHiP archive records legacy DPoS SHiP history immediately (published at head on
`native-v1`, `native-v2`, and `hybrid` archives and at LIB on `spring` archives) and
continues across the Savanna handoff. Starting from a legacy snapshot with an empty or
RAM-only SHiP store begins recording only once the node hands off to Savanna (writing
`initial_state` on disk when `[ship].initial_state = "full"` and `chain_state_history = true`;
bootstrap an indexer from a snapshot if the stream has no initial state). Do not configure
production (`[producer].names`, `[http].enable_producer_api`), finalizer keys, `[ha_mesh]`,
`[deep_api]`, `[wormdb]`, `[node].state_commitment_hook`, or `[light_webtransport]` on a
legacy start.

### `[node]`

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `data_dir` | Path | `node-data` | CLI `--data-dir`. Root directory for `blocks/`, `fork_db.dat`, `reversible-wal/`, default state DB, `safety.dat`, and snapshots. |
| `backend` | String | `mdbx` | CLI `--backend`. Finalized state backend: `"mem"`, `"redb"`, or `"mdbx"`. |
| `engine` | String | `winch` | CLI `--engine`. WASM execution tier: `"wasmi"`, `"winch"`, `"cranelift"`, `"tiered"` (Winch cold start + background OOP Cranelift promotion cached in `<data_dir>/cranelift-cache`), or `"lockstep"`. |
| `redb_path` | Path | `<data_dir>/state.redb` | CLI `--redb-path`. Explicit file path when `backend = "redb"`. |
| `mdbx_path` | Path | `<data_dir>/state-mdbx` | CLI `--mdbx-path`. Explicit directory path when `backend = "mdbx"`. |
| `mdbx_max_size_gb` | Integer (`u64`) | `1024` (64-bit) / `1` (32-bit) | TOML-only. Maximum MDBX virtual memory-map ceiling in GiB (`>= 1`). Virtual address space consumes zero RAM or disk until pages are allocated, allowing Vaulta-scale (~150+ GiB) state databases to grow cleanly. |
| `mdbx_growth_step_mb` | Integer (`u64`) | `64` | TOML-only. Incremental MDBX file growth step in MiB during normal runtime (`>= 1`; must not exceed `mdbx_max_size_gb`). During bulk snapshot import, MDBX progressively ramps growth step up to 2 GiB (on 64-bit, clamped to headroom) and restores it on completion or error. |
| `snapshot_sort_memory_mb` | Integer (`u64`) | `2048` (64-bit) / `256` (32-bit) | CLI `--snapshot-sort-memory-mb <MB>`. Working-buffer RAM budget in MiB for sorting/bucketing each snapshot section before spilling compressed runs or buckets during import (`>= 16`; no low artificial cap — raise to e.g. `32768`–`98304` on high-RAM hosts for zero-spill imports). Note: this bounds primary sort/spill working buffers, not total process `MaxRSS` — pipelined bucket preparation (up to 1 draining + 1 preparing), `table_id` rank metadata, seekable `.bin` chunk index tables, and `MDBX_WRITEMAP` OS page-cache resident pages use additional memory. |
| `snapshot_temp_dir` | Path | `<state_dir>/.snapshot-sort-tmp` | TOML-only. Optional dedicated temporary spill directory for external merge sorting of large snapshot sections (unique `0o700` leaf subdirs deleted automatically after each section and on error; stale `antelope-snap-sort-*` dirs from prior crashes are swept on startup). |
| `timeout_secs` | Integer (`u64`) | `30` | CLI `--timeout-secs`. Per-socket network I/O timeout in seconds (`>= 1`). |
| `contracts_console` | Bool | `false` | CLI `--contracts-console[=true\|false]`. Capture contract `prints*` debug console output. |
| `state_commitment_hook` | Bool | `false` | CLI `--state-commitment-hook[=true\|false]`. Enable deterministic rolling SHA-256 finalized state commitments at LIB. |
| `allocator_trim_enabled` | Bool | `false` | CLI `--allocator-trim-enabled[=true\|false]` (`=` required for explicit value). Opt-in background Linux/glibc `malloc_trim(0)` executed strictly off the chain writer thread (`tokio::task::spawn_blocking`) only after a `60s` quiet dwell following burst drain (with empty mempool) and rate-limited to `>= 60s` intervals (never during active bursts, block apply, or block production). Off by default (including on producers) because `malloc_trim(0)` acquires glibc arena locks and can momentarily contend with concurrent allocations. Exposes `antelope_allocator_trim_{runs_total,last_duration_us,max_duration_us,slow_total}` on `/metrics` and emits a `warn` log if a trim exceeds `5 ms`. No-op on non-glibc platforms. |
| `reversible_wal_dir` | Path | `<data_dir>/reversible-wal` | TOML-only. Directory for unfinalized reversible-block WAL spillover (must be private to this node). WAL spillover is always active so finality stalls never halt validation. |
| `reversible_max_in_memory_blocks` | Integer (`u32`) | `3600` | TOML-only. Maximum unfinalized reversible blocks kept hot in RAM before older blocks spill to the WAL (`>= 1`). Validation never stops at this limit. |
| `reversible_max_resident_bytes` | Integer (`u64`) | `0` | TOML-only. Optional resident RAM byte cap for hot reversible blocks before spilling (`0` = no byte cap, spill by block count only). A non-zero value must be `>= 16777216` (16 MiB) and re-enables the state layer's `4x` live-overlay hard error guard. |
| `vote_threads` | Integer (`u16`) | `4` (producers/finalizers) / `0` (followers) | CLI `--vote-threads <N>`. Off-writer threads verifying peer Savanna BLS12-381 votes (Spring `vote-threads` / `default_vote_thread_pool_size = 4`). Defaults to `4` when `[producer].names`, `signature_providers`, `signature_provider_file`, or `[ha_mesh].enabled = true` is configured, and `0` on pure follower nodes so non-voting nodes do not burn CPU verifying peer votes. `0` disables peer vote processing: incoming peer votes are dropped on arrival and never relayed. |
| `log_format` | String | `"compact"` | CLI `--log-format <compact\|json\|spring>`. Operator log format: `"compact"` (UTC ms human-readable with HA role/epoch), `"json"` (NDJSON), or `"spring"` (Spring `nodeos`-compatible `Produced block` / `Received block` lines). |
| `log_filter` | String | `"info,libmdbx=warn"` | CLI `--log-filter <DIRECTIVES>`. Optional `tracing` `EnvFilter` directive string. Precedence: `--log-filter` > `RUST_LOG` > `[node].log_filter` > default. |
| `log_file` | Path | None | CLI `--log-file <PATH>`. Optional native rolling log file path (teed alongside `stderr` with ANSI escape codes disabled; creates parent directories automatically). |
| `log_rotation` | String | `"daily"` | CLI `--log-rotation <daily\|hourly\|never>`. Time-based rolling cadence for `log_file` (`"never"` disables time rotation while preserving size-based rotation). |
| `log_max_size_mb` | Integer (`u64`) | `100` | CLI `--log-max-size-mb <MB>`. Size threshold in MiB before rotating `log_file` (`0` disables size-based rotation). |
| `log_max_files` | Integer (`usize`) | `14` | CLI `--log-max-files <COUNT>`. Maximum rotated archive files retained on disk (`0` disables archive pruning). |
| `status_interval_secs` | Integer (`u64`) | `5` | CLI `--status-interval-secs <SECS>`. Periodic `LIVE`/`SYNC` status log interval in seconds (`0` disables periodic heartbeats while keeping state transitions and lifecycle logs active). |
| `log_produced_blocks` | String | `"round"` (`"block"` in `spring`) | CLI `--log-produced-blocks <round\|block>`. Locally produced block verbosity: `"round"` logs one `INFO` summary per round (per-block at `DEBUG`); `"block"` logs every produced block at `INFO`. |
| `durability` | String | `"strict"` | CLI `--durability <strict\|checkpoint\|periodic\|none>` (case-insensitive in TOML and CLI). Filesystem `fsync` durability cadence for block log, SHiP, `fork_db.dat`, and finalized state commits. Optional equal-or-stricter per-store overrides are available in `[blocks]` and `[ship]`. **Never** relaxes Savanna `FileSafetyStore` (`safety.dat`, `SB-04`) or `[ha_mesh]` `ha_state.dat`. |
| `sync_interval_blocks` | Integer (`u32`) | `1000` (in `periodic`) | CLI `--sync-interval-blocks <N>`. Finalized-block interval between unified durable `fsync` barriers when `durability = "periodic"`. Omitting this key keeps the default (`1000`) active even if `sync_interval_ms` is set; setting `0` explicitly disables the block-count trigger (requires `sync_interval_ms >= 1`). |
| `sync_interval_ms` | Integer (`u64`) | `5000` (in `periodic`) | CLI `--sync-interval-ms <MS>`. Elapsed-time interval in milliseconds between unified durable `fsync` barriers when `durability = "periodic"`, evaluated on block apply (not a wall-clock idle timer). Omitting this key keeps the default (`5000`) active even if `sync_interval_blocks` is set; setting `0` explicitly disables the time trigger (requires `sync_interval_blocks >= 1`). |

#### Snapshot staging permissions

For remote snapshots, the node stages downloads in `.snapshot-downloads` under `[node].snapshot_temp_dir` or, if unset, `[node].data_dir`. Replay uses `.replay-tmp` for downloads and comparison exports. Shadow mode uses `.shadow-downloads`. Pass `--temp-dir` to choose the base for replay or shadow.

On Unix, both the selected base and the staging subdirectory must be real directories owned by the node's effective user. Neither can be writable by the group or others. The node checks before cleaning up stale files and requests mode `0700` for new directories. It leaves existing permissions unchanged. Use a dedicated directory under a trusted parent if your usual storage location is shared.

#### Storage Durability Cadence

On hosts sharing disks with write-heavy services, per-checkpoint and per-chunk `fsync` barriers can stall the chain and SHiP writers on kernel journal commits. Operators of API/SHiP followers or initial catch-up syncs can tune `[node].durability` (with optional equal-or-stricter overrides in `[blocks]` and `[ship]`):

| Mode | Default? | Live `fsync` Cadence | `PRR-054`/`PRR-055`/`PRR-074` Ordering | MDBX Mode | Clean Shutdown & Snapshots | Unclean Crash / Power-Loss Recovery |
| --- | --- | --- | --- | --- | --- | --- |
| `"strict"` | **Yes** (all nodes, including producers/finalizers) | Every 25 finalized blocks + per-64-block chunk seal + stride rotation + `fork_db.dat` | Strict logs-before-state & chunk-before-WAL-trim | `NoMetaSync` (crash-safe) | Full flush + `sync_all()` | Zero data loss through last durable checkpoint; resumes automatically from MDBX/`fork_db.dat`. |
| `"checkpoint"` | No | Zero per-append `fsync`; synced on 64-block LIB checkpoints (aligned with Zstd chunks), stride rotations, and `fork_db.dat` | Strict (preserved) | `NoMetaSync` (crash-safe) | Full flush + `sync_all()` | Resumes automatically from last LIB checkpoint + block-log replay. |
| `"periodic"` | No | Zero hot-path `fsync` between barriers; unified BlockLog + SHiP + state barrier at `sync_interval_blocks` (default `1000`), `sync_interval_ms` (default `5000`, checked on block apply), or `reversible_max_in_memory_blocks` cap; Zstd chunks batch up to `1024` blocks / `64 MiB` per `PRR-055` barrier; stride rotations always `fsync` | Strict (preserved per unified barrier; state never outruns durable logs) | `NoMetaSync` (crash-safe) | Full flush + `sync_all()` | Resumes automatically from last periodic barrier + durable block-log replay; at most one periodic window of blocks needs P2P resync. |
| `"none"` | No | Zero live `fsync` on block append/chunk flush/`fork_db.dat`/state (Spring-like OS page-cache writes); stride rotations still `fsync` sealed segments before rename | Relaxed during live sync (clean shutdown calls `sync_all()` + dir sync) | `Deferred` (`SafeNoSync`, NOT power-loss safe) | Full flush + `sync_all()` | Clean restarts lose zero blocks; an unclean power loss may leave state corrupt and require `--reset-from-snapshot` (and `--delete-state-history` if SHiP is enabled). |

> **Per-Store Override Hierarchy (`strict > checkpoint > periodic > none`):** `[blocks].durability` and `[ship].durability` must be **equal to or stricter than** `[node].durability` (for example, `[node] = "periodic"` with `[blocks] = "strict"` is valid, whereas `[node] = "strict"` with `[ship] = "none"` is rejected at startup so durable finalized state can never outrun durable logs). When CLI `--durability <MODE>` tightens `[node].durability`, any weaker TOML `[blocks]`/`[ship]` override is tightened to match unless an explicit weaker `--blocks-durability`/`--ship-durability` CLI flag was passed (which fails validation).
>
> **Producer & Finalizer Safety (`SB-04`):** `strict` is always the default. If a producer or active Savanna finalizer explicitly configures `"checkpoint"`, `"periodic"`, or `"none"`, startup emits a `WARN` describing crash-recovery implications. **`FileSafetyStore` (`safety.dat`, `SB-04` Savanna equivocation protection) and `[ha_mesh]` epoch fencing (`ha_state.dat`) are NEVER relaxed by `durability`** and always perform strict atomic `write-temp -> fsync -> rename -> parent-dir fsync` before every vote or block signature.

### `[storage]`

Storage caching, proactive disk free-space protection, and Linux OS page-cache eviction controls (see [`docs/storage.md`](./storage.md) for detailed behavior and tuning guidance).

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `hot_row_cache_mb` | Integer (`u64`) | `0` | CLI `--hot-row-cache-mb`. Hard RAM budget in MiB for the opt-in read-tier L1 hot-row cache (`0` = disabled; refused on producers/finalizers). |
| `hot_row_cache_max_entry_bytes` | Integer (`usize`) | `65536` | CLI `--hot-row-cache-max-entry-bytes`. Maximum `key.len() + value.len()` in bytes eligible for L1 caching (`>= 1`). |
| `hot_row_cache_negative_pct` | Integer (`u8`) | `15` | CLI `--hot-row-cache-negative-pct`. Maximum percentage (`0..=50`) of shard data budget usable for Ghost-gated negative entries (`0` disables). |
| `max_disk_usage_pct` | Float / Int (`0.0..<100.0`) | `98.0` | CLI `--max-disk-usage-pct`. Maximum filesystem usage percentage before clean flush and non-zero shutdown (`0` disables). |
| `min_free_disk_gb` | Float / Int (`>= 0.0`) | `4.0` | CLI `--min-free-disk-gb`. Minimum unprivileged free filesystem space floor in GiB before clean flush and non-zero shutdown (`0` disables). |
| `disk_check_interval_secs` | Integer (`1..=3600`) | `10` | CLI `--disk-check-interval-secs`. Background polling interval in seconds for the disk free-space guard. |
| `evict_sealed_page_cache` | Bool | `false` | TOML-only (opt-in, Linux-only). When `true`, issue best-effort `POSIX_FADV_DONTNEED` strictly after durable `sync_data()`/`sync_all()` on: (1) the already-synced, page-aligned immutable prefix of active block-log and SHiP data files behind `keep_recent_page_cache_bytes`, (2) the remaining unadvised suffix of sealed archive segments older than `keep_recent_sealed_segments`, and (3) cold cross-filesystem archive copies after `sync_all()`. Never touches `*_tip.wal`, tiny index files, state databases, or in-progress snapshots. Compiled zero-syscall no-op on non-Linux targets; errors are debug-logged and ignored. |
| `keep_recent_sealed_segments` | Integer (`usize`) | `2` | TOML-only. Number of most recently sealed archive segments per store whose remaining unadvised suffix stays warm in Linux page cache (`0` advises the remaining suffix immediately upon sealing after `sync_all()`). |
| `keep_recent_page_cache_bytes` | Integer (`u64`, `>= 1048576`) | `67108864` (`64 MiB`) | TOML-only. Trailing byte window at the tip of each active block-log and SHiP data file kept warm in Linux page cache so SHiP clients reading recent history behind tip avoid cold disk reads (minimum `1 MiB` / `1048576` bytes). |

### `[blocks]`

Multi-format on-disk block log storage (see [`docs/storage.md`](./storage.md) for format migration, cold tiering, and `antelope-node blocks repack` / `blocks repair`).

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `dir` | Path | `<data_dir>/blocks` | CLI `--blocks-dir`. Optional explicit directory for on-disk block log storage (Spring `blocks-dir`), allowing operators to keep finalized state on SSD (`[node].data_dir` / `mdbx_path`) and block logs on separate storage (e.g., SAS/HDD). |
| `format` | String | `"auto"` | CLI `--blocks-format`. `"auto"`, `"native-v2"`, `"spring"`, `"hybrid"`, or `"native-v1"`. Auto-detects existing directories and defaults empty directories to `"native-v2"`. |
| `stride` | Integer (`u32`) | `1000000` | CLI `--blocks-stride`. Segment rotation stride in blocks (`0` disables automatic rotation). |
| `max_retained_files` | Integer (`u32`) | None | CLI `--blocks-max-retained-files`. Optional cap on locally retained rotated segments (`None` = unlimited). |
| `archive_dir` | Path | None | CLI `--blocks-archive-dir`. Optional cold archive directory for evicted rotated segments (omit for `O(1)` unlink). |
| `genesis_block_log` | Path | None | CLI `--genesis-block-log`. Read-only original Spring archive directory or its `blocks.log`, starting at block 1. Requires a plain legacy genesis. A configured hybrid `spring_dir` can supply the archive instead. |
| `spring_dir` | Path | None | CLI `--blocks-spring-dir`. Existing Spring `blocks/` directory mounted strictly read-only (`hybrid` only). |
| `spring_retained_dir` | Path | None | CLI `--blocks-spring-retained-dir`. Optional Spring retained-segment directory override (`hybrid` only). |
| `hybrid_cutoff_block` | Integer (`u32`) | None | CLI `--blocks-hybrid-cutoff-block`. Optional explicit inclusive cutoff block (`>= 1`) for initial `hybrid` mount. |
| `durability` | String | Inherits `[node].durability` | CLI `--blocks-durability <strict\|checkpoint\|periodic\|none>` (case-insensitive). Optional per-store `fsync` durability override for the block log (must be equal to or stricter than `[node].durability`). |
| `sync_interval_blocks` | Integer (`u32`) | Inherits `[node]` | TOML-only. Optional block-count `fsync` interval override for `[blocks]` when its durability is `"periodic"` (`0` disables block trigger). |
| `sync_interval_ms` | Integer (`u64`) | Inherits `[node]` | TOML-only. Optional millisecond `fsync` interval override for `[blocks]` when its durability is `"periodic"` (`0` disables time trigger; evaluated on block apply). |

### `[p2p]`

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `listen` | SocketAddr | None | CLI `--p2p-listen`. Optional local TCP address for inbound Antelope binary P2P connections (e.g. `"0.0.0.0:9876"`). |
| `peers` | Array of String | `[]` | CLI `--p2p-peer` (repeatable). Outbound Antelope P2P peers (`"host:port"`) to sync and follow. |
| `max_frame_bytes` | Integer (`usize`) | `33554432` | CLI `--max-frame-bytes`. Maximum accepted incoming P2P message frame in bytes (`SB-06`, `>= 1024`). |
| `sync_batch_size` | Integer (`u32`) | `50` | CLI `--sync-batch-size`. Maximum consecutive blocks requested per P2P `sync_request_message` batch (`>= 1`). |
| `keepalive_interval_ms` | Integer (`u64`) | `10000` | CLI `--p2p-keepalive-interval-ms <MS>`. Interval in milliseconds of `time_message` keepalive pings (Spring `p2p-keepalive-interval-ms`; must be `> 0`). Peers silent for twice this interval are disconnected. |
| `max_messages_per_sec_per_peer` | Integer (`u32`) | `500` | CLI `--p2p-max-messages-per-sec-per-peer <N>`. Inbound per-peer token-bucket message rate limit (`msg/s`, burst equal to the rate). Solicited sync blocks are exempt; every other message consumes a token. A handshaked peer over the limit stays connected: its transactions are dropped without being executed (counted in `antelope_p2p_inbound_trx_dropped_rate_limit_total`), and its other messages wait for the next token, during which nothing more is read from it (counted in `antelope_p2p_inbound_rate_limit_waits_total`). A connection over the limit before its handshake is closed with `go_away(benign_other)`. Raise the limit on busy chains if honest peers' transactions show up in the drop counter. `0` disables the limit for every inbound peer on the listener (logs a startup warning); use `0` only for private or trusted peering (such as a sentry-to-producer link). |
| `max_peers_per_host` | Integer (`usize`) | `8` | Simultaneous inbound connections allowed from one host, where a host is an IPv4 address or an IPv6 `/64`. `0` removes the cap. Loopback is exempt. Raise it or set `0` when inbound peers reach this node through a proxy or NAT on another host. The count is kept per listener. Refusals are counted in `antelope_p2p_inbound_refused_host_limit_total`. |
| `misbehavior_cooldown_secs` | Integer (`u64`) | `10` | Seconds a host is refused new inbound connections after one of its connections is closed for misbehavior (invalid blocks or votes, a malformed request, an oversized frame, a frame before the handshake, a failed private-peering proof or frame, a malformed topology report, or advertising blocks it did not serve). Doubles with each further strike. Strikes are kept per listener. `0` disables the cooldown. Open connections are never closed by it, outbound peers are not affected, and loopback is exempt. Refusals are counted in `antelope_p2p_inbound_refused_cooldown_total`. |
| `misbehavior_cooldown_max_secs` | Integer (`u64`) | `600` | Upper bound of the doubling cooldown; must not be less than `misbehavior_cooldown_secs` nor more than `2592000` (30 days). A host's strikes are forgotten once it has gone twice this long without a new one. |
| `failed_trx_budget_ms` | Integer (`u64`) | `250` | Milliseconds of chain-writer time that one inbound host's gossiped transactions may use in a burst without being queued (a host is an IPv4 address or an IPv6 `/64`; loopback is exempt). A transaction that fails is billed to no account, so the time it ran is taken from its sender's budget; queued transactions and duplicates cost nothing. While a host has none left its transactions are dropped without being executed, and counted in `antelope_p2p_inbound_trx_dropped_failure_budget_total`; the connection stays open. A transaction from such a host gets what the host has left as its deadline, so a value below `max_transaction_time_ms` shortens what gossiped transactions may use. The deadline is checked before a contract is compiled, and with `engine = "cranelift"` a transaction stops waiting for the compiler at its deadline while the compilation goes on for later transactions. The other engines compile on the chain writer itself and are not interrupted once they have started; that overrun stays as debt of the host. To bound a sender that keeps changing address, hosts with no record also share one budget of four times this value, and are refused while it is used up. A host gets a record by delivering transactions that are queued: the time those ran is its credit (at most this value; unused credit halves every minute). Its unqueued time is set against that credit first, and while the shared budget is used up it is admitted for as much as its credit, so a peer whose transactions are mostly good is not refused because of what other hosts send. The budget is one for the whole node, across all its P2P listeners. Outbound sessions (configured peers, and authenticated BP sessions the node dials itself) and the HTTP API are not limited. `0` turns the limit off. At most `3600000`. |
| `failed_trx_refill_ms_per_sec` | Integer (`u64`) | `50` | Milliseconds of `failed_trx_budget_ms` returned per second: the share of the chain writer that one host's unqueued transactions can hold over time (`50` is 5%). The shared budget refills at five times this rate (25% by default). At least `1`, at most `3600000`. |
| `pq_tls` | Bool | `false` | CLI `--p2p-pq-tls[=true\|false]`. Enable opt-in hybrid post-quantum TLS 1.3 (`X25519MLKEM768`) on P2P transport. |
| `tls_cert` | Path | None | CLI `--p2p-tls-cert`. PEM certificate chain path when `pq_tls = true` (must be paired with `tls_key`). |
| `tls_key` | Path | None | CLI `--p2p-tls-key`. PEM private key path when `pq_tls = true` (must be paired with `tls_cert`). |
| `suppress_tx_gossip` | Bool | `false` | CLI `--p2p-suppress-tx-gossip[=true\|false]`. Suppress outbound `packed_transaction` gossip to all peers while blocks and Savanna votes keep full priority. |
| `tx_isolated_peers` | Array of String | `[]` | CLI `--p2p-tx-isolated-peer` (repeatable). Peer IPv4/IPv6 addresses or CIDR ranges isolated from outbound `packed_transaction` gossip (e.g. `["198.51.100.0/24", "203.0.113.10"]`). |

**Linux host TCP tuning:** Under Linux CUBIC, set `net.ipv4.tcp_slow_start_after_idle = 0` — or switch to BBR (`net.core.default_qdisc = fq` and `net.ipv4.tcp_congestion_control = bbr`, which is unaffected by `tcp_slow_start_after_idle`). Otherwise CUBIC shrinks a peer connection's congestion window after idling past RTO, adding slow-start ramp-up delay when a large block arrives after quiet intervals — especially on dedicated block-only (`:blk` or `tx_isolated_peers` / `suppress_tx_gossip`) BP-to-BP links lacking continuous transaction chatter.

### Private producer peering

Use private peering to let a producer's sentry authenticate with a disposable key and exchange its TCP endpoints with other eligible sentries. The node reads the active and pending producer authorities from its chain state. It accepts a delegated certificate when the issuer keys meet the weighted threshold of **one** of those authorities. Both sentries also prove possession of their delegated keys on the live connection. The handshake and certificate signatures bind the full chain ID.

A node restarting from an older checkpoint can authenticate an operator-pinned required peer against its last completed canonical producer schedule and use that connection to sync signed blocks. A required listener can likewise accept a block-sync connection. Both sides still verify delegated credentials, expiry and revocation. Endpoint publication, dynamic dialing and transaction relay on the BP link require a completed canonical tip within the last 30 seconds, with up to five seconds of forward clock skew. During a fork switch the node pauses private traffic and reconciliation. It may retain an existing healthy connection for up to two seconds while the writer determines the canonical authority. Check `authority_fresh` at `/v1/monitor/bp_peering` to see when private operation can resume.

Set `[p2p].bp_auth_mode` to `"off"` (default), `"prefer"`, or `"required"`. The setting applies to the ordinary listener and operator-pinned outbound peers. With `prefer`, a Spring peer can continue ordinary block and vote exchange. A required listener admits only peers that complete mutual authentication. Set `[p2p].bp_listen` to a separate socket address for a dedicated required listener. A dedicated sentry may omit `[p2p].listen`. Static `[p2p].peers` supply the initial route to other sentries and stay under operator control through migrations.

In the authentication exchange the dialing side proves first. A listener sends its own proof, which names its producer and carries its certificate, only to a dialer whose proof it has verified, so a peer without a credential cannot learn which producer a listener belongs to. A dialer proves to any peer it connects to that advertises the capability; with `prefer`, that is every configured outbound peer that does. A peer on a release in which both sides proved at once still completes the exchange in either role.

Each listener holds at most 32 handshakes that have not authenticated yet, and one host (an IPv4 address or an IPv6 `/64`) at most four of them. Eight of the 32 are kept for hosts that have completed BP authentication with this node since it started, on any listener or on a connection it dialed, so that peers it already knows can reconnect while other hosts keep the rest occupied. This is a priority for pending slots only: every session still authenticates. The node remembers the address, not the credential, and the record does not expire, so it outlives a producer's place in the schedule and passes to whoever holds the address next. The node forgets these hosts when it restarts. `antelope_p2p_bp_preauth_refused_total` counts the handshakes refused by this budget.

#### Issue the sentry credential

On the sentry, generate its disposable key in a new provider file. Give the offline issuer the printed public key.

```sh
umask 077
antelope-node keygen --type k1 --provider-out ./sentry-17.key
```

On the offline signing host, set `CHAIN_ID` to the intended chain's full 64-character hexadecimal ID and `SENTRY_PUBLIC_KEY` to that public key. This example delegates for the synthetic producer `examplebp` and advances its revocation floor to 17.

```sh
antelope-node bp-peering sign-cert \
  --chain-id "$CHAIN_ID" --producer examplebp \
  --sentry-pubkey "$SENTRY_PUBLIC_KEY" --cert-seq 17 \
  --revoked-before-seq 17 --valid-days 30 \
  --issuer-key-file /offline/keys/examplebp-issuer.key \
  --out ./examplebp-sentry-17.cert
```

Repeat `--issuer-key-file` for each distinct key needed to satisfy the threshold (up to eight). Each file holds one private key or one provider entry. The signer accepts K1, R1 and Ed25519 authority and sentry keys. The Ed25519 file format is `ed25519-priv:<32-byte seed in hex>` and its public form is `PUB_ED_<32-byte key in hex>`. The CLI writes a new binary certificate, with a default lifetime of 90 days and a maximum of 365 days. Install that certificate beside the matching disposable key on the sentry. Keep the issuer key files on the offline host.

Certificate sequences are positive and increase when credentials change. A floor of 17 invalidates **all** this producer's certificates below 17, including certificates on other sentries. Coordinate their rollout first. Advancing the issuer-signed floor starts a new generation for endpoint announcements and recipient keys. Publishers need a certificate carrying the current floor. Sequence and revocation state survive restart in the node data directory.

#### Publish and migrate endpoints

Under `[p2p.bp_peering]`, enable encrypted announcements and dynamic connections with `enabled = true` and supply the credential paths. Configure up to eight `[[p2p.bp_peering.advertise_endpoints]]` entries. Each needs `addr = "host:port"`, or an IPv4 or bracketed IPv6 socket. Optional fields are `role` (`producer`, `sentry`, `finalizer`, `backup_sentry`), `priority` (0–255, lower first), `region_hint` (up to eight printable non-space ASCII bytes) and `bp_auth_required` (true). The default role is `sentry` and the default priority is 0. The sender encrypts endpoints for eligible producers whose peering encryption keys it has learned. Each producer has one current recipient encryption key and a monotonic announcement sequence. Designate one publishing instance per producer identity when advertising several sentry addresses. Membership comes from the active and pending schedules. Authentication, endpoint exchange and topology reports are independently configured.

| `[p2p.bp_peering]` field | Default | Operator use |
| --- | --- | --- |
| `enabled` | `false` | Publish and receive signed, encrypted endpoint announcements and run the outbound reconciler. |
| `sentry_cert_path`, `sentry_peering_key_path` | unset | Binary certificate and matching local private-key file. Required for BP authentication. |
| `advertise_endpoints` | empty | Endpoints to publish privately. |
| `allow_private_cidrs`, `deny_cidrs` | empty | Allow specified LAN ranges or exclude address ranges from dynamic dials. Deny rules take precedence. DNS names are checked after resolution and on each reconnect. |
| `deny_producers` | empty | Exclude the listed producer account names from BP peering. |
| `bp_mesh_tx_policy` | `"validated_only"` | Use `"blocks_and_votes_only"` to suppress transaction relay on authenticated BP links. |
| `rank_by_topology` | `false` | Prefer measured paths for vacant slots. Requires both encrypted BP peering and `[topology].enabled`. |
| `fast_peers`, `diversity_peers` | 4, 3 | Preferred low-cost and path-diverse peers, each 0–64. At least one count must be positive when ranking is on. The dynamic cap always wins. |
| `max_diversity_rtt_ms` | 280 | Maximum local median RTT for a diversity choice (1–65,534 ms). |
| `max_dynamic_peers` | 21 | Maximum producers with managed connections (1–64). A migration temporarily overlaps two connections for one producer. |
| `churn_cooldown_secs` | 600 | Minimum time between successful dynamic rotations (1–86,400 seconds). |
| `migration_verify_timeout_secs` | 30 | Allow 1–300 seconds for a candidate to authenticate, answer a matched keepalive and demonstrate chain health. |
| `drain_timeout_secs` | 15 | Local cap on retiring a healthy primary after a successful handoff (0–300 seconds). The publisher may request a shorter drain. |
| `dns_recheck_interval_secs` | 300 | Refresh the preferred destination of a healthy connection (1–86,400 seconds). |
| `endpoint_refresh_grace_secs` | 600 | Maximum time to keep a healthy, authorized primary while waiting for a decryptable endpoint refresh (0–86,400 seconds). The last signed endpoint lease must still be valid. An authenticated withdrawal or schedule exit releases the connection immediately. The previous TOML name `schedule_exit_grace_secs` is accepted. |
| `key_rotation_secs`, `envelope_ttl_secs` | 86,400 each | Rotation of ephemeral X25519 peering keys and lifetime of announcements (1–604,800 seconds each). Certificate expiration can shorten publication lifetime. |

With ranking enabled, the node consults the latest closed topology graph for its active schedule. The local BP needs corroborated paths, so an observer with no bilateral measurements keeps the normal round-robin order. Preference requires a fresh report, at most two blocks of head lag, loss below 2%, a known propagation sample and no triangle anomaly on the candidate. Lower median RTT, tail spread, block propagation time and loss improve the fast score. A subsequent diversity choice maximizes the minimum measured RTT to the preferred set and known healthy pinned producers. Missing links cannot establish diversity. Producer names break score ties.

The reconciler tries remaining producers in turn if preferred dials fail. Only authenticated, locally decrypted announcements can supply destinations. Private region hints can break ties between sentries with equal priority and role. The node keeps that order for one pass through the endpoints unless the signed announcement changes. A change in score does not evict a healthy connection. Operator pins, address policy, health checks and migration limits still apply.

If `max_dynamic_peers` is smaller than the active schedule, keep trusted peers pinned alongside ranked connections. Producers report their own head lag, and two producers can agree on a misleading RTT between them.

For rotation on Unix, update the TOML credential paths or advertised endpoints, then send `SIGHUP` to the running node that loaded that file. A new credential must name the same producer, satisfy a current authority and advance its certificate sequence. The node checks the new key and certificate before replacing the running identity. Restart to change listeners, filters or connection policy. A recipient dials the highest-priority eligible endpoint, checks the expected producer and connection health, then drains its previous managed session. An unsuccessful address migration leaves the working primary available. When a signed update requires blocks-and-votes-only on the **same socket address**, the node closes the existing managed session and reconnects with that restriction before resuming traffic.

Read `GET /v1/monitor/bp_peering` on the monitor listener. It returns `{"enabled":false}` when the service is off. When running, `encrypted_peering` indicates whether endpoint exchange is enabled. The response reports `verified_sessions`, `block_sync_only_sessions`, `healthy_outbound`, `dynamic_peers`, `known_recipient_keys`, `accepted_envelopes`, `announcements` and `membership_epoch`. These aggregates let an operator check discovery and migration without exposing endpoint addresses, certificate bytes or keys. For example, a positive `verified_sessions` count with zero `dynamic_peers` can describe a healthy pinned connection while the node waits for an eligible advertisement.

### `[topology]`

Set `enabled = true` on a full node to receive, verify and relay signed topology reports on existing P2P connections. Both endpoints must advertise `+topo1`. An observer needs no signing keys. Ordinary Spring connections continue to exchange their usual blocks, votes and keepalives.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | Bool | `false` | Advertise and negotiate topology gossip. |
| `epoch_duration_secs` | Integer | `120` | Reporting epoch in seconds, from `60` to `300`. Use the same duration across participating nodes so their UTC epoch numbers agree. |
| `export_edge_metrics` | Bool | `false` | Export p50 and p95 RTT gauges for corroborated producer pairs on the [monitor](./apis-and-monitoring.md#topology-and-bp-peering). |
| `gossip_ttl` | Integer | `6` | Starting hop limit for local reports, from `1` to `8`. A receiving peer can record a report at TTL 1. Further relay requires a higher TTL. |
| `sign_with` | String | `"none"` | Use `"none"` for an observer. Use `"producer_block_key"` to publish reports from a node already configured with the producer’s signing keys. |
| `reporter` | Producer name | Unset | Required for `"producer_block_key"`. The name must appear in the current active schedule and the configured signer must satisfy its weighted authority. |
| `peer_labels` | Table | `{}` | Up to 256 mappings from exact configured outbound endpoints or dedicated inbound source IP literals to producer names. Add labels only for identities known to the operator. Only producer names and measurements appear in reports. |

For example, an observer can opt in with just `[topology]` and `enabled = true`. On a producer host, add `sign_with = "producer_block_key"` and `reporter = "myproducer"` to that section. The node uses the existing producer signature providers. It verifies incoming K1, R1 and ED signatures against the reporter’s active authority, including the threshold for multiple keys. To attribute direct RTT samples, add entries such as `"peer.example:9876" = "otherbp"` under `[topology.peer_labels]`. For inbound connections, use a bare IP literal such as `"192.0.2.17" = "otherbp"`. The node matches the source IP of the accepted TCP connection. Assign an inbound label only when that address is dedicated to the named producer. A shared NAT address cannot distinguish its producers. Matched keepalive RTT includes the peer’s response time and uses the local monotonic clock. Replacing an unanswered ping counts as a miss. Labels are local to each observer.

Query the read-only monitor listener with `curl -s http://127.0.0.1:9090/v1/monitor/topology`. A disabled service returns `{"enabled":false}`. On startup, `awaiting_schedule` means the node is waiting for an active producer schedule. Once reports arrive, the graph summarizes the five most recent closed epochs. The graph incorporates a report after its epoch and a further one-epoch grace period have elapsed. Check producer coverage and corroboration before interpreting RTTs or a schedule recommendation. The advisor presents a candidate ordering for operator review. Changes to the on-chain schedule still use the chain’s governance process.

`latest_reports` updates with each reporter’s most recent signed measurements during the grace period. Use `graph.nodes` and `graph.edges` for the closed-epoch summary. Direct-link loss is the fraction of sampled keepalives that timed out, expressed in basis points (100 means 1%). A propagation-only observation has no direct RTT or loss measurement. An unavailable self metric in a raw report uses the maximum value of its integer width. The graph exposes missing measurements as `null`. Each producer has a different publication slot derived from the chain, epoch and active producer names. A report summarizes samples collected by its slot. The receiver accepts at most two increasing sequence numbers from a producer per epoch and keeps a sequence watermark across epochs. The monitor’s `/metrics` endpoint exposes the closed epoch, reporter coverage, and counts of verified, rejected and queue-dropped reports. Vote latency, finalizer participation and per-producer missed slots appear as unavailable until a collector can attribute them.

A signed edge’s `vote_latency_p50_ms` is the median time between receiving an accepted live block and receiving a verified peer Savanna vote for that block. Both times are recorded locally before queueing. The active finalizer policy for the block must identify the voter with a unique, canonical producer name on the active schedule. The relay’s identity does not count. Votes received before their block, duplicates, pending-only keys and unverifiable votes do not contribute. The node remembers at most 128 recent blocks in the current epoch and resets the window on schedule changes. A vote-only edge implies no direct connection. Missing latency remains `65535` in signed reports and `null` in the graph.

#### `[topology.schedule_optimizer]`

The read-only advisor compares the current producer order with candidate cyclic orders for 4–42 active producers. Its integer cost combines median RTT, p95 tail latency, measured loss and a penalty for hops above half a block interval. The final hop back to the starting producer counts in both rings.

| Key | Default | Effect |
| --- | ---: | --- |
| `enabled` | `true` | Compute recommendations while the topology service is enabled. |
| `min_improvement_bps` | `1000` | Minimum reduction in total handoff cost in basis points. The default requires a 10% reduction. Valid range is 0–10,000. |
| `min_abs_saving_ms` | `150` | Minimum reduction in summed median RTT around the full ring, alongside the cost reduction. |
| `hysteresis_epochs` | `6` | Consecutive evaluated epochs in which the same candidate must qualify. Minimum is 1. |
| `schedule_cooldown_secs` | `3600` | Minimum elapsed time after an observed schedule change or an actionable recommendation before another can become actionable. |

A candidate also qualifies when it cuts the worst p95 by at least 25 ms, that hop previously exceeded half a block interval, and total RTT does not increase. Both gain rules require corroborated direct RTT and loss on every hop in both rings. At least 75% of producers must have fresh reciprocal observations, and each added or removed hop must have fresh bilateral observations in the evaluated epoch. Other shared hops can use evidence from the five-epoch window. A triangle anomaly or insufficient evidence withholds the candidate.

The monitor reports the candidate, its per-hop evidence, signed savings, consecutive qualifying epochs and remaining cooldown. `hold_hysteresis` and `hold_cooldown` identify the gate still pending. With the default cadence, six qualifying epochs span 12 minutes. Restarting the observer clears its local streak and cooldown history. Comparing recommendations across observers requires the same input evidence, active schedule, thresholds and observation history.

The deterministic three-region simulation assigns every within-region RTT 6 ms and every cross-region RTT 110 ms. Grouping same-region handoffs reduces the synthetic cycle from 2,310 to 438 ms with 21 producers and from 4,620 to 564 ms with 42. These numbers describe summed fixture RTTs. Actual block propagation and missed slots require separate measurement on the network.

### `[http]`

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `listen` | SocketAddr | None | CLI `--http-listen`. Optional local TCP address for the off-thread HTTP/1.1 Chain API server (e.g. `"127.0.0.1:8888"`). |
| `light_stream_allowed_origin` | String | None | Additional browser origin allowed to subscribe and read light stream discovery, for example `"https://eosrio.github.io"`. Use the origin without a path or trailing slash. Same-origin browser clients work by default. |
| `enable_admin_snapshot_api` | Bool | `false` | CLI `--enable-admin-snapshot-api[=true\|false]`. Enable `POST /v1/producer/create_snapshot` over HTTP. Returns `403` when disabled. Refuses startup on non-loopback `listen` addresses unless `allow_remote_producer_api = true`. |
| `enable_producer_api` | Bool | `false` | CLI `--enable-producer-api[=true\|false]`. Enable `/v1/producer/*` and `/v1/ha/*` control endpoints over HTTP. Returns `403` when disabled. Refuses startup on non-loopback `listen` addresses unless `allow_remote_producer_api = true`. |
| `allow_remote_producer_api` | Bool | `false` | CLI `--allow-remote-producer-api[=true\|false]`. Explicitly permit `/v1/producer/*` and `/v1/ha/*` on non-loopback `listen` bindings and non-loopback socket peer addresses (default `false` enforces socket loopback and returns `403` for remote peers; `X-Forwarded-For` is never trusted). **Same-host reverse-proxy caveat:** a local reverse proxy (nginx/Caddy/HAProxy) forwards external requests from `127.0.0.1`, which satisfies the loopback check — block `/v1/producer/*` and `/v1/ha/*` at the proxy and configure `producer_api_token` whenever a proxy fronts the node. |
| `producer_api_token` | String | None | Optional Bearer token (also configurable via env `ANTELOPE_PRODUCER_API_TOKEN`, which overrides TOML; empty/whitespace values are rejected; redacted in `Debug` output and never logged). When set, all `/v1/producer/*` and `/v1/ha/*` routes require `Authorization: Bearer <token>` verified in constant time (`401`/`403` on missing/invalid token), while `/v1/chain/*` remains unaffected. Recommended whenever a reverse proxy fronts the node. |
| `enable_account_queries` | Bool | `false` | CLI `--enable-account-queries[=true\|false]` (`=` required for explicit value). Enable `POST /v1/chain/get_accounts_by_authorizers` backed by an off-writer finalized (LIB) authorizer index (Spring `enable-account-queries`). Returns `404` and is omitted from `get_supported_apis` when `false`; returns `503` while seeding or rebuilding. |
| `read_only_threads` | Integer (`u32`) | `3` (API non-producer) / `0` (otherwise) | CLI `--read-only-threads <N>`. Spring `read-only-threads` (max `128`; non-zero rejected on producer nodes). `0` keeps `/v1/chain/send_read_only_transaction` listed but returns HTTP `500` error `3100008` (`unsupported_feature`). Values `> 0` enable read-only execution in Spring-style read windows (executed serially on the chain writer; `read_only` lane capacity `4 * read_only_threads`). |
| `read_only_write_window_time_us` | Integer (`u32`) | `200000` | CLI `--read-only-write-window-time-us <US>`. Spring `read-only-write-window-time-us` write window between read-only windows. |
| `read_only_read_window_time_us` | Integer (`u32`) | `60000` | CLI `--read-only-read-window-time-us <US>`. Spring `read-only-read-window-time-us` (must be `> 10000` when `read_only_threads > 0`). Read-only transaction execution limit is computed once at startup as `min(max_transaction_time_ms, read_window - 10 ms)`. |
| `max_response_time_ms` | Integer (`i64`) | `15` | CLI `--http-max-response-time-ms <MS>`. Spring `http-max-response-time-ms` (`-1` = unlimited, `0` accepted, `< -1` rejected). Bounds the row walk of `get_table_rows` and `get_producers`; in `read_mode = "head"` and `"speculative"` it also bounds chain-writer time for `get_currency_balance` and `get_currency_stats`, floored at `15 ms` so `max_response_time_ms = 0` still answers them as Spring does (`> 15 ms` is kept, `-1` remains unlimited; `max_scanned_rows` and the request deadline still apply). |
| `max_scanned_rows` | Integer (`u64`) | `100000` | CLI `--http-max-scanned-rows <ROWS>`. Maximum rows `get_currency_balance` and `get_currency_stats` may scan in one request (`>= 1`). |
| `read_mode` | String | `"head"` | CLI `--http-read-mode <head\|speculative\|irreversible>`. Matches Spring `read-mode`: `"head"` (default) serves HTTP chain reads from canonical reversible head on the chain writer's API query lane and rolls back every speculative transaction on non-producing nodes, paused/gated producers, HA standbys, and producing nodes outside their active production window (and on producing nodes when `[producer].speculative_pending_writes = false`, the default); when `[producer].speculative_pending_writes = true`, strictly inside an active local production window (local producer with the wall-clock production loop enabled, unpaused, HA signing lease active, no production gate holding, and the pending slot scheduled to a local producer beyond startup ceiling / HA floor / watermark), accepted signed non-dry-run transactions keep their writes in a single pending block session so dependent pending transactions enter the pool and chain-state reads (`get_account`, `get_table_rows`, `get_currency_balance`, `get_abi`, `get_required_keys`, etc.) on that producer return unconfirmed state inside its active production window (while `/v1/chain/get_info` stays on canonical head), aborting immediately on leaving the window, pause, HA demotion/lease expiry, block apply, local block production, fork switch, LIB/finalize commit, snapshot export, or shutdown; `"speculative"` (strictly opt-in, works on `mdbx`, `redb`, and `mem`; not recommended on producers, and keeps pending writes on producers regardless of `[producer].speculative_pending_writes`) keeps accepted signed non-dry-run transactions squashed into a single pending speculative block session across non-producing and producing nodes alike until aborted by a block apply, local block production, fork switch, LIB/finalize, snapshot export, pause/HA demotion, shutdown, or pool expiry/eviction (with bounded 64-tx / 25 ms rebuild passes that skip or cap whenever a local production slot is due or imminent, HTTP deadlines armed before rebuild while P2P deadlines are armed after, and rolled-back full-block fallback queueing/relay without erroring the sender) — allowing dependent pending transactions (e.g., an action by an account created in an earlier pending transaction) to succeed and allowing HTTP chain reads on the writer query lane to see those pending writes (while `/v1/chain/get_info` continues reporting canonical head, and `compute_transaction` / `send_read_only_transaction` / failed transactions never mutate pending state); `"irreversible"` serves chain reads off-writer from pinned finalized (committed LIB) MVCC snapshots (requires `mdbx` or `redb`; rejected with `mem`) and never opens a speculative pending block even when `[producer].speculative_pending_writes = true`. Never alters canonical block validation or replay. |
| `read_view_concurrency` | Integer (`u32`) | `8` | TOML-only (`1..=31`). Maximum concurrent HTTP reads holding a pinned finalized MVCC snapshot in `read_mode = "irreversible"` (caps pinned MDBX reader slots so page reuse is not starved). |
| `light_proof_cache_blocks` | Integer (`usize`) | `18000` | CLI `--light-proof-cache-blocks <BLOCKS>` (`0..=100000`). Maximum history for `/v1/chain/get_light_bootstrap` and `/v1/chain/get_action_proof` (~1 hour at 200 ms or ~2.5 hours at 500 ms). Each cache also has an independent 32 MiB payload budget. Heavy traffic shortens the available history, oldest first. Set to `0` on pure producers or nodes that do not serve light-client proofs to disable the cache completely (saving up to 64 MiB of retained payload memory): light-proof and light-stream routes are omitted from `/v1/node/get_supported_apis`, `/v1/chain/get_light_stream_info` and `/v1/chain/light_stream` return `404`, `/v1/chain/get_light_bootstrap` and `/v1/chain/get_action_proof` return `unsupported_feature` (`3100008`), and enabling `[light_webtransport]` with `light_proof_cache_blocks = 0` is rejected at startup. |
| `transaction_retry_max_storage_size_gb` | Integer (`u64`) | `0` | CLI `--transaction-retry-max-storage-size-gb <GB>`. Spring `transaction-retry-max-storage-size-gb`: maximum in-memory storage budget in GiB for `POST /v1/chain/send_transaction2` with `retry_trx = true` (`0` disables the feature and returns `3100008` `unsupported_feature`; max `1024`). When `> 0`, refused at startup on producer nodes (`[producer].names` non-empty) and when `[http].read_mode = "irreversible"`. **Spring difference:** setting `transaction_retry_max_storage_size_gb = 0` is treated as disabled (skipping companion validation and permitted on producer nodes), whereas Spring rejects the option on producers if present even at `0`. |
| `transaction_retry_interval_sec` | Integer (`u32`) | `20` | CLI `--transaction-retry-interval-sec <SEC>`. Spring `transaction-retry-interval-sec`: minimum interval in seconds between P2P re-broadcasts of unseen tracked retry transactions. Validated only when `transaction_retry_max_storage_size_gb > 0` (`>= 20`, at least twice Spring's default `10 s` `p2p-dedup-cache-expire-time-sec` so remote Spring peers do not drop retried broadcasts). |
| `transaction_retry_max_expiration_sec` | Integer (`u32`) | `120` | CLI `--transaction-retry-max-expiration-sec <SEC>`. Spring `transaction-retry-max-expiration-sec`: maximum allowed transaction expiration horizon ahead of wall-clock time (`now + max_expiration + 999_999 us`) for `retry_trx = true`. Validated only when `transaction_retry_max_storage_size_gb > 0` (must be strictly greater than `transaction_retry_interval_sec`). |
| `transaction_retry_included_stall_timeout_sec` | Integer (`u32`) | `300` | CLI `--transaction-retry-included-stall-timeout-sec <SEC>`. Maximum time in seconds an **already-included** retry transaction waits for LIB or `retry_trx_num_blocks` confirmation before timing out with HTTP `408` `deadline_exception` naming the reversible block (never `3040005` `expired_tx_exception`, which applies strictly to unseen transactions via LIB timestamp or the `30 s` wall-clock grace). Validated only when `transaction_retry_max_storage_size_gb > 0` (`>= 30`; default `300` comfortably exceeds legacy DPoS ~165 s LIB lag). |
| `transaction_retry_max_waiters` | Integer (`usize`) | `1024` | CLI `--transaction-retry-max-waiters <N>`. Maximum concurrently held async HTTP retry waiters and tracked retry transactions (separate from regular HTTP concurrency so held retry requests never starve normal RPCs). Enforced before speculative execution, tracking, or P2P gossip (`500` `3080000` `tx_resource_exhaustion`). Validated only when `transaction_retry_max_storage_size_gb > 0` (`>= 1`). **Reverse-proxy timeout guidance (Spring difference):** disconnecting or closing an HTTP request untracks the entry and stops further re-broadcasts so disconnected clients cannot pin waiter slots; behind a reverse proxy, set upstream read/idle timeouts above `transaction_retry_max_expiration_sec + transaction_retry_included_stall_timeout_sec + 15 s` (up to `435 s` at default settings). |
| `transaction_retry_max_waiters_per_ip` | Integer (`usize`) | `0` | CLI `--transaction-retry-max-waiters-per-ip <N>`. Optional opt-in cap on concurrently held async HTTP retry waiters per canonical socket peer IP (`0` = disabled / bounded only by `transaction_retry_max_waiters`). Leave `0` behind a reverse proxy (where all traffic arrives from proxy IPs; `X-Forwarded-For` is never trusted) and set a positive value only when clients connect directly. Enforced before speculative execution, tracking, or P2P gossip (`500` `3080000` `tx_resource_exhaustion`). |
| `transaction_finality_status_max_storage_size_gb` | Integer (`u64`) | `0` | CLI `--transaction-finality-status-max-storage-size-gb <GB>`. Spring `transaction-finality-status-max-storage-size-gb`: in-memory storage budget in GiB for `POST /v1/chain/get_transaction_status`, counted as an estimated 448 bytes per tracked transaction. The oldest entries are evicted at the limit. Real memory use can briefly exceed the budget while the table grows, so leave some headroom (`0` disables the route with `404` and omits it from `/v1/node/get_supported_apis`; `> 0` enables on any node role including block producers and `read_mode = "irreversible"`). Values that overflow byte multiplication fail cleanly at startup. |
| `transaction_finality_status_success_duration_sec` | Integer (`u64`) | `180` | CLI `--transaction-finality-status-success-duration-sec <SEC>`. Spring `transaction-finality-status-success-duration-sec`: retention duration in seconds for tracked in-block transactions (`IN_BLOCK` / `IRREVERSIBLE`). Values that overflow microsecond conversion fail cleanly at startup. |
| `transaction_finality_status_failure_duration_sec` | Integer (`u64`) | `180` | CLI `--transaction-finality-status-failure-duration-sec <SEC>`. Spring `transaction-finality-status-failure-duration-sec`: retention duration in seconds for tracked non-in-block transactions (`LOCALLY_APPLIED` / `FORKED_OUT` / `FAILED`). Values that overflow microsecond conversion fail cleanly at startup. |

The 32 MiB proof window holds roughly eight consecutive blocks with close to
4 MiB of [action details](./apis-and-monitoring.md#action-proof-coverage) each.
Receipt digests and Merkle data count too: at a full 4 MiB of details, at most
seven blocks fit, and large receipt sets can reduce coverage further. Increasing
`light_proof_cache_blocks` does not raise this byte limit or extend proof history
under that load. The bootstrap window is unaffected.

Recent signed blocks have a separate 32 MiB in-memory payload budget. Finalized
blocks remain available from the block log. Additional reversible blocks are
read from the existing fork database without copying them into the cache or
writing scratch files. `antelope_recent_block_borrowed_bytes` measures the
canonical payload indexed this way. Monitor `antelope_cache_payload_bytes`
and `antelope_cache_payload_cap_bytes` by `cache` (`light_bootstrap`, `action_proof`,
`recent_block`). These measure retained cache contents, not total process RSS:
indexes, allocator overhead, in-flight responses and consensus state are separate.
`antelope_recent_block_missing_backing_total` counts missing or mismatched
fork database entries on cache overflow or during a branch switch. If the
ancestor walk reaches a gap (for example at a snapshot), the node publishes
the reachable suffix. Peers may need another source for earlier blocks.

### Browser light stream

Expose `/v1/chain/light_stream` with WebSocket upgrades on the node's public HTTPS reverse proxy. For EOS Rio's GitHub Pages demo, set `light_stream_allowed_origin = "https://eosrio.github.io"` under `[http]`. A second, optional listener accepts WebTransport over HTTP/3. Route UDP traffic to this listener.

By default, WebTransport uses operator-provided PEM files. Use a certificate trusted by the intended clients and restart the node after replacing the files:

```toml
[light_webtransport]
listen = "0.0.0.0:4433"
certificate = "/etc/antelope/tls/fullchain.pem"
private_key = "/etc/antelope/tls/privkey.pem"
public_url = "https://node.example.org:4433/v1/chain/light_stream"
```

Omitting **both** PEM paths selects automatic self-signed WebTransport. Setting only one path is an error. To let browsers discover the certificate pin, set `public_url` and enable the HTTP API (`[http].listen` or `--http-listen`):

```toml
[http]
listen = "127.0.0.1:8888"

[light_webtransport]
listen = "0.0.0.0:4433"
public_url = "https://node.example.org:4433/v1/chain/light_stream"
```

The certificate uses the `public_url` hostname or IP address. Without a public URL, it uses the listen IP (or `localhost` for a wildcard bind) and no URL is advertised. The certificate is valid for at most 14 days and its private key stays in memory. The node installs a replacement every seven days without rebinding the UDP port or interrupting established sessions; restarting the node also creates a new identity. Clients should fetch fresh discovery before connecting rather than saving a pin.

`GET /v1/chain/get_light_stream_info` returns `websocket_path` and `webtransport_url` (or `null`). Only self-signed mode also returns `webtransport_certificate_sha256`, the active leaf certificate's 64-character lowercase SHA-256 digest. In self-signed mode, serve discovery directly over **CA-trusted HTTPS** via the public reverse proxy, separately from the self-signed UDP listener. Do not redirect or cache discovery responses. Clients must only trust a digest from that HTTPS endpoint after confirming the advertised WebTransport URL exactly matches the endpoint they intend to connect to.

Serve enough finalized block history to replay from your users' pinned checkpoint. See the [browser subscription and wire format](light-client.md#subscribe-to-finalized-headers).

### `[ship]`

See [`docs/storage.md`](./storage.md) and [`docs/apis-and-monitoring.md`](./apis-and-monitoring.md) for format details, durability guarantees, and `antelope-node ship repair` / `repack` / `diff`. Passing `--delete-state-history` (CLI-only, matching Spring; rejected in TOML) is the only full wipe of stored SHiP history.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `listen` | SocketAddr | None | CLI `--ship-listen`. Optional local TCP address for the pure-Rust RFC 6455 SHiP v1 WebSocket server. |
| `dir` | Path | None | CLI `--ship-dir`. Optional persistent crash-safe indexed on-disk SHiP archive directory (omit for RAM-only ring). |
| `format` | String | `"auto"` | CLI `--ship-format`. `"auto"`, `"native-v2"`, `"spring"`, `"hybrid"`, or `"native-v1"`. |
| `stride` | Integer (`u32`) | `1000000` | CLI `--ship-stride`. Segment rotation stride in blocks (`0` disables automatic rotation). |
| `max_retained_files` | Integer (`u32`) | None | CLI `--ship-max-retained-files`. Optional cap on locally retained rotated segments (`None` = unlimited). |
| `archive_dir` | Path | None | CLI `--ship-archive-dir`. Optional cold archive directory for evicted rotated segments. |
| `zlib_level` | Integer (`u32`) | `1` | CLI `--ship-zlib-level`. RFC 1950 zlib compression level (`0..=9`) for `"spring"` SHiP writes. |
| `trace_history` | Bool | `true` | CLI `--no-ship-trace-history` disables. Capture and serve SHiP transaction/action traces. |
| `trace_history_debug_mode` | Bool | `false` | CLI `--trace-history-debug-mode`. Spring `trace-history-debug-mode`: write measured `elapsed` times, action console output, full exception text, and uncapped error codes into SHiP traces (when `false`, matches Spring defaults: `elapsed = 0`, empty console, `except = "Y"`, `error_code` capped at `10000000000000000000`). |
| `chain_state_history` | Bool | `true` | CLI `--no-ship-chain-state-history` disables. Capture and serve SHiP chain state table deltas. |
| `initial_state` | String | `"full"` | CLI `--ship-initial-state <full\|none>` (case-insensitive). Controls whether an empty `chain_state_history` log writes the initial full-state entry of committed state at the startup head (Spring parity): `"full"` streams every SHiP table row into entry `0` of `chain_state_history` (`spring` format) or a zlib sidecar `ship_initial_state-<block>-<nonce>.bin` + `ship_initial_state.toml` (`native-v1`/`native-v2`/`hybrid`); `"none"` skips it with a `WARN` (`antelope_ship_chain_state_missing_base = 1`). |
| `finality_data_history` | Bool | `true` | CLI `--finality-data-history[=true\|false]`. Serve Savanna `finality_data` on SHiP v1 `get_blocks_request_v1`. |
| `retain_blocks` | String or Integer | `"unlimited"` (disk) / `4096` (RAM) | CLI `--ship-retain-blocks`. `"unlimited"`, `"all"`, `-1`, legacy `0` (all unlimited on disk), or positive block count `N` (`<= u32::MAX` on disk). |
| `compaction_min_interval_secs` | Integer (`u64`) | `300` | CLI `--ship-compaction-min-interval-secs <SECS>`. Minimum seconds between two background `native-v1` retention compactions (capped at 10 years; `0` compacts as soon as retention slack is reached). |
| `max_concurrent_reads` | Integer (`usize`) | `0` (`min(CPUs, 4)`) | CLI `--ship-max-concurrent-reads <N>`. Maximum concurrent SHiP session read batches running across all clients on the blocking pool (`0` = automatic `min(available CPUs, 4)`). |
| `read_batch_max_blocks` | Integer (`u32`) | `16` | CLI `--ship-read-batch-max-blocks <N>`. Maximum `get_blocks_result` frames built per session read batch (`>= 1`; lower for tighter `get_status` latency). |
| `read_batch_max_bytes` | Integer (`usize`) | `8388608` | CLI `--ship-read-batch-max-bytes <BYTES>`. Byte cap (default `8 MiB`, `>= 1`) at which a session read batch stops adding frames (always emits at least one frame). |
| `spring_dir` | Path | None | CLI `--ship-spring-dir`. Existing Spring `state-history/` directory mounted strictly read-only (`hybrid` only). |
| `spring_retained_dir` | Path | None | CLI `--ship-spring-retained-dir`. Optional Spring retained-segment directory override (`hybrid` only). |
| `hybrid_cutoff_block` | Integer (`u32`) | None | CLI `--ship-hybrid-cutoff-block`. Optional explicit inclusive cutoff block (`>= 1`) for initial `hybrid` mount. |
| `durability` | String | Inherits `[node].durability` | CLI `--ship-durability <strict\|checkpoint\|periodic\|none>` (case-insensitive). Optional per-store `fsync` durability override for SHiP disk storage (must be equal to or stricter than `[node].durability`). |
| `sync_interval_blocks` | Integer (`u32`) | Inherits `[node]` | TOML-only. Optional block-count `fsync` interval override for `[ship]` when its durability is `"periodic"` (`0` disables block trigger). |
| `sync_interval_ms` | Integer (`u64`) | Inherits `[node]` | TOML-only. Optional millisecond `fsync` interval override for `[ship]` when its durability is `"periodic"` (`0` disables time trigger; evaluated on block apply). |

### `[monitor]`

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `listen` | SocketAddr | None | CLI `--monitor-listen`. Optional isolated local TCP address for the read-only Monitor WebUI (`/`), SSE stream (`/api/stream`), JSON snapshot (`/api/snapshot`), health probe (`/healthz`), and Prometheus `/metrics`. Bind to loopback (`127.0.0.1`). |

### `[snapshots]`

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `dir` | Path | `<data_dir>/snapshots` | CLI `--snapshot-dir`. Directory for periodic and on-demand atomic Spring v8 snapshot exports. |
| `interval_blocks` | Integer (`u64`) | None | CLI `--snapshot-interval-blocks`. Automatically export an atomic v8 snapshot every `N` applied blocks. |

### `[producer]`

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `names` | Array of String | `[]` | CLI `--producer-name` (repeatable). Scheduled producer account name(s) authorized to produce blocks on this node. |
| `signature_provider_file` | Path | None | CLI `--signature-provider-file`. Preferred: line-oriented file containing `PUB=KEY:<SECRET>` entries (`#` comments allowed). |
| `signature_providers` | Array of String | `[]` | CLI `--signature-provider` (repeatable). Inline Spring-compatible `PUB=KEY:<SECRET>` block-signing or BLS12-381 finalizer keys. |
| `safety_file` | Path | `<data_dir>/safety.dat` | CLI `--safety-file`. Path to Savanna finalizer `SB-04` persist-before-vote safety database. |
| `allow_non_durable_safety_store` | Bool | `false` | CLI `--allow-non-durable-safety-store[=true\|false]`. Allow `FileSafetyStore` on platforms without parent-directory `fsync` (for Windows dev/test runs only). |
| `start_paused` | Bool | `false` | CLI `--start-paused[=true\|false]`. Start block production paused until resumed via `POST /v1/producer/resume`. |
| `enable_stale_production` | Bool | `false` | CLI `--enable-stale-production[=true\|false]`. Spring `enable-stale-production` (`-e`). Allow producing without first observing a live network block (required for single-BP devnets and cold network restarts). |
| `speculative_pending_writes` | Bool | `false` | CLI `--producer-speculative-pending-writes[=true\|false]` (`=` required for explicit value). Keep accepted signed non-dry-run transaction writes in a single pending block session (`undo_depth == 1`) strictly inside an active local production window so dependent pending transactions enter `PendingTrxPool` even in default `[http].read_mode = "head"` (never active in `read_mode = "irreversible"`). When enabled, chain-state reads (`get_account`, `get_table_rows`, `get_currency_balance`, `get_abi`, `get_required_keys`, etc.) on that producer return unconfirmed state inside its active production window while `/v1/chain/get_info` stays on canonical head. Note that `[http].read_mode = "speculative"` on a producer keeps pending writes regardless of `[producer].speculative_pending_writes` and is still not recommended on producers. While a bounded rebuild pass is incomplete (for example under sustained slow candidates `>= 25 ms`), incoming pushes run rolled back and queue in FIFO order until rebuild completes. Idle producers outside their round, paused/gated producers, and HA standbys remain on per-transaction rollback, and any open pending block aborts immediately on leaving the window, pause, HA demotion/lease expiry, or before block apply/production/fork switch/LIB commit/snapshot export/shutdown. |
| `max_mempool_trxs` | Integer (`usize`) | `4096` | CLI `--max-mempool-trxs`. Maximum pending transactions retained in the mempool. |
| `max_reversible_blocks` | Integer (`u32`) | `3600` | TOML-only. Spring `max-reversible-blocks` (`0` disables). Pause local block production (never validation) while `head - LIB` exceeds this many blocks. While paused, the node still makes an occasional block without transactions for finalizers to vote on; see [Production Gates](block-production.md#production-gates-watermarks--future-block-protection). |
| `max_block_cpu_usage_threshold_us` | Integer (`u32`) | `5000` | TOML-only. Spring `max-block-cpu-usage-threshold-us` (`0` disables). Local block production only: once a transaction could not fit in the block being produced (stopped by the block CPU limit, or needing more NET than the block has left) and less than this much block CPU is left, the block is treated as full and no further transaction is started in it; the ones left stay in the mempool for the next block. With more left, a smaller transaction may still fit, so production goes on. Must be below one block interval (`block_interval_ms * 1000`), checked against the chain spec at startup. The library struct `ProducerNodeConfig::default()` is `0`. |
| `max_block_net_usage_threshold_bytes` | Integer (`u32`) | `1024` | TOML-only. Spring `max-block-net-usage-threshold-bytes` (`0` disables). The same rule for block NET: the block is treated as full once less than this many bytes of block NET are left. Either threshold ends the block. The library struct `ProducerNodeConfig::default()` is `0`. |
| `max_transaction_time_ms` | Integer (`i32`) | `30` | CLI `--max-transaction-time <MS>`. Speculative transaction time limit in milliseconds (Spring `max-transaction-time`, whose default is `block_interval_ms - 1` = `499` ms; `antelope-node` keeps `30` ms until subjective billing lands). Negative means unlimited (still bounded by chain `max_transaction_cpu_usage` and block deadline); `0` is rejected. |
| `produce_block_offset_ms` | Integer (`u32`) | `450` | CLI `--produce-block-offset-ms <MS>`. Spring `produce-block-offset-ms`: release the last block of a round this many milliseconds before its timestamp. Must be in `[0, blocks_per_round * block_interval_ms)`, validated against the chain spec at startup. |
| `production_pause_vote_timeout_ms` | Integer (`u32`) | `6000` | CLI `--production-pause-vote-timeout-ms <MS>`. Spring `production-pause-vote-timeout-ms` (`0` disables; defaults to `6000 ms` in `antelope-node run`, while the library struct `ProducerNodeConfig::default()` is `0`). Pause block production when no validated vote from the relevant finalizers arrived within this many milliseconds of a block received after the last vote. While paused, the node still makes an occasional block without transactions for finalizers to vote on; see [Production Gates](block-production.md#production-gates-watermarks--future-block-protection). |
| `cpu_effort_percent` | Integer (`u32`) | `80` | **Deprecated** (CLI `--cpu-effort-percent`). Still parsed (`1..=100`) with a startup `WARN` when non-default, but no longer affects timing. |
| `produce_time_offset_us` | Integer (`i32`) | `0` | **Deprecated** (CLI `--produce-time-offset-us`). Still parsed (`>= -450000`) with a startup `WARN` when non-default, but no longer affects timing; use `produce_block_offset_ms`. |
| `last_block_time_offset_us` | Integer (`i32`) | `0` | **Deprecated** (CLI `--last-block-time-offset-us`). Still parsed (`>= -450000`) with a startup `WARN` when non-default, but no longer affects timing; use `produce_block_offset_ms`. |
| `actor_whitelist` | Array of String | `[]` | CLI `--actor-whitelist <ACCOUNT>` (repeatable; also accepted in `[node]`). Spring `actor-whitelist`: when non-empty, only listed authorizing actors are permitted during speculative admission and local production (takes precedence over `actor_blacklist` when both are non-empty). Never applied to peer blocks, fork switches, replay, or `/v1/chain/*` reads. |
| `actor_blacklist` | Array of String | `[]` | CLI `--actor-blacklist <ACCOUNT>` (repeatable; also accepted in `[node]`). Spring `actor-blacklist`: deny listed authorizing actors during speculative admission and local production (ignored when `actor_whitelist` is non-empty). |
| `contract_whitelist` | Array of String | `[]` | CLI `--contract-whitelist <ACCOUNT>` (repeatable; also accepted in `[node]`). Spring `contract-whitelist`: when non-empty, only listed contracts/receivers with a native handler or deployed code may execute during speculative admission and local production (takes precedence over `contract_blacklist` when both are non-empty). Codeless notification receivers are not checked. |
| `contract_blacklist` | Array of String | `[]` | CLI `--contract-blacklist <ACCOUNT>` (repeatable; also accepted in `[node]`). Spring `contract-blacklist`: deny listed contracts/receivers with a native handler or deployed code during speculative admission and local production (ignored when `contract_whitelist` is non-empty). |
| `action_blacklist` | Array of String | `[]` | CLI `--action-blacklist <CONTRACT::ACTION>` (repeatable; also accepted in `[node]`). Spring `action-blacklist`: deny listed `"contract::action"` pairs during speculative admission and local production. |
| `key_blacklist` | Array of String | `[]` | CLI `--key-blacklist <PUBLIC_KEY>` (repeatable; also accepted in `[node]`). Spring `key-blacklist`: deny writing listed public keys into account authorities via `eosio::newaccount` or `eosio::updateauth` (`EOS...`, `PUB_K1_...`, `PUB_R1_...`, `PUB_WA_...`, fork/PQ keys; `EOS...` and `PUB_K1_...` match the same canonical key). |
| `resource_greylist` | Array of String | `[]` | CLI `--resource-greylist <ACCOUNT>` (repeatable; also accepted in `[node]`). Spring `resource-greylist`: accounts always capped at greylist multiplier `1` (strict non-elastic base capacity, even when `greylist_limit = 1000`) during speculative admission and local production. Never applied to peer blocks, replay, or `/v1/chain/*` reads. |
| `greylist_limit` | Integer (`u32`) | `1000` | CLI `--greylist-limit <1..=1000>` (also accepted in `[node]`). Spring `greylist-limit`: virtual resource multiplier cap (`1..=1000`, default `1000` = uncapped) for **non-greylisted** accounts (accounts in `resource_greylist` are always capped at `1`). Live-updatable via `POST /v1/producer/update_runtime_options`. |
| `disable_subjective_billing` | Bool | `false` | CLI `--disable-subjective-billing[=true\|false]` (also accepted in `[node]`). Master kill switch disabling subjective CPU billing across all lanes (API, P2P, and local block production). Note that matching Spring `producer_plugin`, when both `disable_subjective_api_billing` and `disable_subjective_p2p_billing` remain `true` (the defaults), subjective billing is effectively disabled across all lanes including production until at least one lane is enabled. Live-updatable via `POST /v1/producer/set_subjective_billing`. |
| `disable_subjective_api_billing` | Bool | `true` | CLI `--disable-subjective-api-billing[=true\|false]` (also accepted in `[node]`). Spring `disable-subjective-api-billing`: skips subjective billing on HTTP API pushed transactions (both at speculative admission and when subsequently included/retried during local block production) when `true`. Live-updatable via `POST /v1/producer/set_subjective_billing`. |
| `disable_subjective_p2p_billing` | Bool | `true` | CLI `--disable-subjective-p2p-billing[=true\|false]` (also accepted in `[node]`). Spring `disable-subjective-p2p-billing`: skips subjective billing on P2P gossiped transactions (both at speculative admission and during local block production) when `true`. Live-updatable via `POST /v1/producer/set_subjective_billing`. |
| `disable_subjective_account_billing` | Array of String | `[]` | CLI `--disable-subjective-account-billing <ACCOUNT>` (repeatable; also accepted in `[node]`). Per-account subjective billing whitelist exempt from subjective CPU deduction, failure charging, and failure-count throttling. Live-updatable via `POST /v1/producer/set_subjective_billing` without wiping unrelated accounts' live bills. |
| `subjective_cpu_leeway_us` | Integer (`i32`) | `31000` | CLI `--subjective-cpu-leeway-us <US>` (also accepted in `[node]`). Spring `subjective-cpu-leeway-us` (`>= 0`, default `31000` us = 31 ms): leeway added to `(available_cpu - subjective_bill + leeway)` (clamped by the account's objective CPU limit) so accounts with a subjective bill can still execute small powerup transactions, matching Spring `transaction_context.cpp`. Live-updatable via `POST /v1/producer/update_runtime_options` or `POST /v1/producer/set_subjective_billing`. |
| `subjective_account_max_failures` | Integer (`u32`) | `3` | CLI `--subjective-account-max-failures <N>` (also accepted in `[node]`). Maximum verified transaction failures per account within `subjective_account_max_failures_window_size` blocks before throttling with `tx_cpu_usage_exceeded` (`3080004`; `0` disables failure throttling). Protected by the SB-08 verified-authorization guard so unauthenticated transactions and node-caused deadline/cancellation aborts never increment failure counts. |
| `subjective_account_max_failures_window_size` | Integer (`u32`) | `1` | CLI `--subjective-account-max-failures-window-size <BLOCKS>` (also accepted in `[node]`). Failure-throttle window length in blocks (`>= 1`). |
| `subjective_account_decay_time_minutes` | Integer (`u32`) | `1440` | CLI `--subjective-account-decay-time-minutes <MINUTES>` (also accepted in `[node]`). Decay horizon in minutes (`>= 1`, default `1440` = 24 hours) for per-account subjective CPU bills. Memory is bounded at `65,536` concurrently tracked accounts (evicting fully-decayed entries first, then the oldest tracked account—lossy past `65,536` concurrently billed accounts) and `65,536` pending speculative transactions (pruning expired entries first, then refusing new speculative admissions rather than admitting them unbilled). |

**Leeway debt (local policy, not in Spring).** The leeway lets an account with too little CPU start a transaction so that it can rent CPU in that same transaction. On a lane where subjective billing is on, a failed attempt is billed and the account's next attempt is refused up front. On a lane where it is off, which is the default for both lanes, nothing is billed, so every failed attempt would get the full leeway again. The node therefore keeps a per-account *leeway debt* on those lanes: the CPU a failed transaction ran beyond its billed account's own CPU limit. The debt is subtracted from that account's leeway on later transactions, never exceeds one leeway, and decays over `subjective_account_decay_time_minutes`. With the defaults, an account with no CPU gets about 31 ms of failed execution per 24 hours, after which its transactions are refused before any contract code runs until the debt decays. Transactions that succeed are never counted, and neither are failures within the CPU an account already has. An account that used up its leeway can still have CPU rented for it by another account.

- It applies to speculative execution and to local block production only. It is never part of block validation or replay.
- `disable_subjective_billing = true` turns it off, and so does listing an account in `disable_subjective_account_billing`. The per-lane switches do not.
- `get_subjective_billing` with `{ "account": "..." }` reports the current value as `leeway_debt_us`, and `clear_accounts` resets it together with the account's other state.

**Cold WASM compile pause exclusion (local policy, differs from Spring).** Spring passes raw wall-clock `trace->elapsed` (including WASM instantiation/compilation pauses) into subjective billing. `antelope-rust` deliberately excludes paused cold-compile windows (cold bytecode storage reads, initial module compilation, software-bounds fallback recompilation, and first-use `wasmi` fallback preparation) from both subjective success billing and subjective failure billing (including leeway debt). This prevents locking out the first caller after a node restart or `setcode`, while bounding unbilled compilation to at most one compile per code hash. Consensus block validation and replay are unaffected.

### `[producer.priority_lane]`

Opt-in producer priority lane, Phase 1 (see [priority-lane.md](priority-lane.md)). The section's presence turns it on; without it block production is plain FIFO. Local production policy only: never consensus, P2P relay or API admission. TOML-only.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `contract` | String | Required | Account whose `priorules` table (scope = the account) holds the rules. |
| `max_rules` | Integer (`u32`) | `256` | `1..=1000`. A table with more rows is ignored and blocks are produced in FIFO order until it changes. |
| `cpu_share_pct` | Integer (`u8`) | `25` | `1..=50`. Share of each produced block's CPU budget the lane may take, failed and deferred attempts included. |
| `net_share_pct` | Integer (`u8`) | `25` | `1..=50`. Share of each produced block's NET limit the lane may take. |
| `max_trx_cpu_us` | Integer (`u64`) | `5000` | `>= 500`. CPU cap of one lane transaction; running past it undoes the transaction, charges the attempt to its accounts' subjective CPU where the node bills it, and sends it to FIFO for good, without failing it. A lane transaction starts only with this much lane CPU left, so keep it well below `cpu_share_pct` of the block CPU budget. |
| `max_trxs_per_account` | Integer (`u32`) | `16` | `>= 1`. Lane transactions one authorizing account may have in one block. |

### `[deep_api]`

Opt-in `ADEP` v1 binary TCP server for pinned-LIB MVCC scans and gapless live delta streaming (see [`docs/deep-api.md`](./deep-api.md)). All keys except `listen` (CLI `--deep-api-listen`) are TOML-only.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `listen` | SocketAddr | None | CLI `--deep-api-listen`. Local TCP bind address (e.g. `"127.0.0.1:9091"`). Non-loopback binds (`0.0.0.0`, `::`, LAN IP) without `auth_token` fail startup unless `allow_unauthenticated_remote = true`. |
| `auth_token` | String | None | Bearer token required in the initial `AUTH` frame (non-empty; redacted in `Debug`). |
| `max_clients` | Integer (`usize`) | `64` | Maximum simultaneous connected `ADEP` v1 clients (`>= 1`). A client slot and its scan byte reservation stay held after disconnect until any in-flight blocking scan finishes. |
| `max_frame_bytes` | Integer (`usize`) | `16777216` | Hard frame payload ceiling in bytes (`16 MiB`, `>= 1024`). |
| `retain_blocks` | Integer (`usize`) | `4096` | Maximum canonical blocks retained in the in-memory delta archive (`>= 1`). |
| `io_timeout_secs` | Integer (`u64`) | `15` | Handshake and per-frame I/O timeout in seconds (`>= 1`). |
| `max_scan_limit` | Integer (`usize`) | `10000` | Server-side upper bound on rows returned per scan page (`>= 1`). |
| `scan_page_max_bytes` | Integer (`usize`) | `min(4 MiB, max_frame_bytes)` | Upper bound on encoded `SCAN_PAGE` bytes (`1..=max_frame_bytes`). |
| `scan_slots` | Array of String | Contract tables only | Extra storage slots `SCAN_PREFIX` may read, by storage table name (e.g. `["account", "code", "permission_link"]`), SHiP aliases, or `["*"]` alone. Contract-table slots and `SCAN_CONTRACT_ROWS` are always allowed. |
| `max_buffered_bytes_per_client` | Integer (`usize`) | `2 * scan_page_max_bytes` | Outbound bytes queued per connection (`>= scan_page_max_bytes`). |
| `max_total_buffered_bytes` | Integer (`usize`) | `max(256 MiB, max_frame_bytes)` | Global outbound byte budget across all connections (`max_frame_bytes..=u32::MAX`). |
| `allow_unauthenticated_remote` | Bool | `false` | Explicitly allow a non-loopback `listen` bind without `auth_token` (logs a startup `ERROR` security warning). |

### `[wormdb]`

Opt-in native `WormWire v1` asynchronous push sink (see [`docs/deep-api.md`](./deep-api.md)). All keys except `endpoint` (CLI `--wormdb-endpoint`) are TOML-only.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `endpoint` | String | None | CLI `--wormdb-endpoint`. WormDB TCP endpoint (`"host:port"`, e.g. `"127.0.0.1:6389"`). |
| `auth_token` | String | None | Optional WormWire authentication token (non-empty; redacted in `Debug`). |
| `auth_opcode` | Integer (`u8`) | `12` | Optional WormWire `AUTH` command opcode (`0x0C`). |
| `key_prefix` | String | `"antelope:"` | Key namespace prefix written in `kv` and `kv_and_exec` modes. |
| `mode` | String | `"kv"` | Delivery mode: `"kv"`, `"exec"`, or `"kv_and_exec"`. |
| `exec_proc` | String | None | Stored procedure name required when `mode` is `"exec"` or `"kv_and_exec"`. |
| `pub_channel` | String | None | Optional `PUB` channel for block, revert, LIB, and gap JSON notifications. |
| `tables` | Array of String | `[]` | Optional table allowlist (canonical snake_case chainbase names or SHiP aliases; empty = all). |
| `contract_codes` | Array of String | `[]` | Optional contract code account allowlist (e.g. `["eosio.token"]`). |
| `action_filters` | Array of String | `[]` | Optional action filter allowlist (`"account::action"`, `"account::*"`, or `"*::action"`). |
| `irreversible_only` | Bool | `true` | Hold reversible blocks until LIB before pushing. Defaults to `true` in `antelope-node run` (both TOML config and `--wormdb-endpoint` CLI; the Rust library `WormDbPushConfig::default()` remains `false`). Set `false` explicitly for reversible delivery (KV modes then maintain `<prefix>undo:{n}` rollback records; `exec` procedures must handle `BlockReverted`). |
| `set_worm_flag` | Bool | `false` | Set `SET_FLAG_WORM (0x01)` on row/action `SET` commands. Refused at startup with `irreversible_only = false` in `kv` / `kv_and_exec` modes. |
| `queue_capacity` | Integer (`usize`) | `65536` | Bounded async push queue capacity in events. |
| `queue_max_bytes` | Integer (`usize`) | `268435456` | Approximate byte budget (`256 MiB`, `>= 1`) for queued, gated, and undelivered events. |
| `on_gap` | String | `"halt"` (`kv`/`kv_and_exec`) / `"continue"` (`exec`) | Gap handling policy: `"halt"` writes `<prefix>meta:gap` and stops pushing; `"continue"` records in `<prefix>meta:gaps` (capped at `64`) and resumes. |
| `overflow` | String | `"latch"` | Queue overflow behavior: `"latch"` (never blocks consensus) or `"block"` (waits up to `block_timeout_ms`; refused at startup on producer nodes). |
| `block_timeout_ms` | Integer (`u64`) | `2000` | Maximum wait in milliseconds for queue space when `overflow = "block"`. |
| `clear_gap_on_start` | Bool | `false` | Delete a persisted `<prefix>meta:gap` at startup instead of staying halted (set only after re-seeding). |
| `exec_notify_gap` | Bool | `false` | Invoke `EXEC` with event kind `0x04` on gap latch (valid only in `exec` / `kv_and_exec` modes). |
| `connect_timeout_ms` | Integer (`u64`) | `5000` | TCP connect + `"WW"` handshake timeout in milliseconds. |
| `io_timeout_ms` | Integer (`u64`) | `5000` | Per-frame socket read/write timeout in milliseconds. |
| `initial_backoff_ms` | Integer (`u64`) | `100` | Initial exponential reconnect backoff in milliseconds. |
| `max_backoff_ms` | Integer (`u64`) | `5000` | Maximum capped exponential reconnect backoff in milliseconds. |
| `max_frame_bytes` | Integer (`usize`) | `16777216` | Maximum WormWire frame payload size in bytes (`16 MiB`). |

### `[ha_mesh]`

Opt-in encrypted active/standby failover mesh, witness, and Threshold BLS12-381 DVT (see [`docs/block-production.md`](./block-production.md)). All keys are TOML-only (also accepted flat or under `[ha_mesh]` by `antelope-node witness --config`).

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | Bool | `false` | Enable the `[ha_mesh]` service. When `false`, node runs standalone with zero HA overhead. |
| `cluster_id` | String | `"antelope-ha"` | Shared cluster identifier bound into handshake transcripts. |
| `node_id` | String | Required | Unique identifier of this node within the HA cluster. |
| `role` | String | `"producer"` | Static node role: `"producer"` or `"witness"`. |
| `listen` | String | Required | TCP bind address for inbound encrypted `[ha_mesh]` connections (e.g. `"0.0.0.0:19443"`). |
| `identity_key_file` | Path | Required | Path to this node's Ed25519 identity secret file (`ed25519-priv:<64-hex>`). |
| `state_file` | Path | Required | Durable atomic-`fsync` epoch/vote fence state file (`ha_state.dat`). |
| `safety_mirror_file` | Path | None | Path where a witness or standby mirror stores replicated `safety.dat` bytes. |
| `priority` | Integer (`u32`) | `100` | Election preference priority (lower value = preferred primary). |
| `heartbeat_interval_ms` | Integer (`u64`) | `150` | Active leader heartbeat cadence in milliseconds. |
| `lease_ttl_ms` | Integer (`u64`) | `1200` | Quorum lease TTL in milliseconds (`<= 60000`). Must be identical on every node in the cluster. |
| `election_timeout_ms` | Integer (`u64`) | `1500` | Standby election timeout in milliseconds (`>= lease_ttl_ms + heartbeat_interval_ms`). Must be identical on every node. |
| `lease_safety_margin_ms` | Integer (`u64`) | `heartbeat_interval_ms` | Base safety margin subtracted from `lease_ttl_ms` when computing the leader's signing deadline; effective margin adds `ceil(2 * lease_ttl_ms * max_clock_drift_ppm / 1e6)`. |
| `max_clock_drift_ppm` | Integer (`u64`) | `1000` | Assumed worst-case clock-rate drift between mesh hosts in ppm (`<= 100000`). |
| `fsi_sync_mode` | String | `"quorum"` | Savanna `safety.dat` replication mode: `"quorum"` (synchronous quorum `fsync` before vote) or `"async"`. |
| `fsi_sync_timeout_ms` | Integer (`u64`) | `120` | Synchronous timeout (`>= 10 ms`) waiting for quorum `safety.dat` ACKs in `"quorum"` mode. |
| `max_head_lag_ms` | Integer (`u64`) | `5000` | Maximum local chain head age in milliseconds eligible for automatic standby promotion. |
| `allow_non_durable_state` | Bool | `false` | Allow non-durable `ha_state.dat` / `safety.dat` directory sync on Windows dev/test hosts. |
| `threshold_bls_share_file` | Path | None | Optional Feldman-verified Threshold BLS12-381 share JSON file (`share-i.json`). |
| `threshold_sign_timeout_ms` | Integer (`u64`) | `0` (derived) | Leader-side timeout for collecting `t - 1` remote cosigner partial shares. `0` (default) derives `threshold_cosign_wait_ms + 200 ms` (two `100 ms` RTT hops); an explicit non-zero value must be `>= 10 ms`. Logs a startup `WARN` if `<= threshold_cosign_wait_ms`. |
| `threshold_cosign_wait_ms` | Integer (`u64`) | `2 * block_interval_ms` | How long a validating cosigner (standby producer) waits for the requested block to be validated locally before refusing (`1..=60000`; defaults to `min(2 * chain_timing.block_interval_ms, 60000)`, or `1000 ms` without `chain_timing`). |
| `chain_timing` | Table | Auto on producer / None on witness | `{ block_timestamp_epoch_ms, block_interval_ms }` (`block_interval_ms` in `1..=60000`). Auto-filled from the chain spec on producers (an explicit value must match the spec); **required** on a witness holding `threshold_bls_share_file`. |
| `max_future_vote_ms` | Integer (`u64`) | `5000` | Maximum distance (`1..=600000`, and `>= 2 * block_interval_ms` when `chain_timing` is set) a cosigned or replicated vote timestamp may lie ahead of local wall-clock time. |
| `peers` | Array of Table (`[[ha_mesh.peers]]`) | `[]` | Pinned peer list excluding self (`id`, `address`, `public_key = "ed25519:<64-hex>"`, `role`). |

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
