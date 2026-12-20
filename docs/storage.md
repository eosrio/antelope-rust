# Multi-TB Storage, Spring Compatibility & Runtime Efficiency

`antelope-node` ships a zero-`unsafe`, multi-TB storage architecture for both block logs (`[blocks]`) and State History (`[ship]`), paired with deep RAM and CPU optimizations across the WASM VM and consensus writer loop. Operators can start fresh with ultra-compact 64-block columnar Zstandard stride segments (`native-v2`), mount existing `AntelopeIO/spring` multi-TB directories directly (`spring`), migrate without copying a single terabyte (`hybrid`), or convert archives offline with cryptographic SHA-256 verification (`repack`).

---

## Storage Modes at a Glance

Both `[blocks].format` and `[ship].format` accept `"auto"` (default), `"native-v2"`, `"spring"`, `"hybrid"`, or `"native-v1"`.

| Mode | Blocks Layout | SHiP Layout | Storage behavior | Best For |
| --- | --- | --- | --- | --- |
| **`native-v2`** | `ANTBLKZ2` 64-block columnar Zstd stride `.zblk`/`.zidx` + `blocks_tip.wal` | `ANTSHPZ2` 64-block columnar Zstd stride `.zseg`/`.zidx` + `ship_tip.wal` | Zstd across a chunk of blocks. See the repack samples below. | New full nodes, archival/SHiP nodes, minimum NVMe footprint and fast selective queries |
| **`spring`** | Drop-in `AntelopeIO/spring` `blocks.log` (`v1`/`v2`/`v3` + pruned RO, `v3` RW) & 8B `.index` | 3 independent catalogs (`trace_history`, `chain_state_history`, `finality_data_history`), RFC 1950 zlib `0..=9` | Uncompressed block log and configurable zlib compression for SHiP | Instant two-way interoperability and zero-copy rollback with Spring `nodeos` |
| **`hybrid`** | Strictly RO Spring `<= cutoff_block` + RW `native-v2` `> cutoff_block` (`hybrid_cutoff.toml`) | Strictly RO Spring `state-history/` `<= cutoff_block` + RW `native-v2` `> cutoff_block` | Existing Spring history stays in place. New writes use native-v2. | Zero-downtime, zero-copy migration from multi-TB Spring archives with instant rollback to cutoff |
| **`native-v1`** | Monolithic `blocks.log` (`ANTBLKLG`) + 44B `blocks.index` (CRC-32, no per-block ID map) | Monolithic `ship_history.log` (`ANTSHIPL`) + 80B `ship_history.index` (per-block zlib + atomic compaction) | Independent zlib streams per block for SHiP | Small rolling retention windows and seamless reopening of pre-v2 `antelope-rust` data directories |

### Startup Format Detection (`format = "auto"`)

When `format = "auto"` (the default):

- Existing directories are detected automatically from on-disk artifacts: `hybrid_cutoff.toml` selects `hybrid`; `ANTBLKZ2` / `ANTSHPZ2` / `*_tip.wal` / rotated `.zblk` or `.zseg` files select `native-v2`; Spring `blocks.log` or `trace_history.log` / `chain_state_history.log` / `finality_data_history.log` (or rotated segments) select `spring`; `ANTBLKLG` or `ANTSHIPL` select `native-v1`.
- Empty directories initialize as `native-v2` when opened with storage options (`open_with_config` / `open_with_options`).
- **Fail-fast mismatch protection:** If an explicit `format` contradicts on-disk magic headers, or if Hybrid-only keys (`spring_dir`, `spring_retained_dir`, `hybrid_cutoff_block`) are configured for a non-Hybrid resolved format (including `auto` resolving to an empty or non-Hybrid directory), `antelope-node` refuses to start before mutating disk.

---

## Inside the Four Storage Backends

### 1. `native-v2` — 64-Block Columnar Zstd Stride Segments

`native-v2` eliminates the historical tradeoff between fork-safe single-block writes and high-ratio cross-block compression via a two-tier pipeline:

```mermaid
flowchart LR
  W["Consensus Writer"] --> WAL["Hot Reversible Tail (blocks_tip.wal / ship_tip.wal)"]
  WAL -->|"64 irreversible blocks (<= LIB)"| CHUNK["Columnar Zstd Chunk (CHNK: meta, raw, traces, deltas, finality)"]
  CHUNK --> ACTIVE["Active Segment (*.zblk / *.zseg + 16B .zidx)"]
  ACTIVE -->|"block_num % stride == 0"| ROT["Sealed Stride Segment (ENDZ footer)"]
  ROT -->|"exceeds max_retained_files"| ARCH["archive_dir (NVMe -> HDD) or O(1) unlink"]
```

- **Hot reversible tail (`blocks_tip.wal` / `ship_tip.wal`, magic `ANTTIPW2`):** Reversible blocks (`> LIB`) and up to `frame_blocks - 1` (`63`) finalized blocks awaiting the next chunk boundary live in a small, CRC-32-protected sequential WAL. Savanna fork rewinds (`truncate_from`) touch only this tiny tail — never rewriting compressed history.
- **Immutable columnar Zstd chunks (`ANTBLKZ2` / `ANTSHPZ2`):** Every `64` irreversible blocks seal into one self-contained chunk (`CHNK` 32B header + up to 5 independent standard RFC 8878 Zstd frames `[meta_zstd][raw_zstd][trace_zstd][delta_zstd][finality_zstd]` + 8B CRC-32/length trailer).
- **Selective-stream decompression:** Grouping 64 consecutive `traces`, `deltas`, and `finality_data` payloads into separate Zstd frames exploits cross-block structural repetition **and** lets SHiP consumers skip unread streams completely. When a WebSocket client requests `fetch_traces = true` and `fetch_deltas = false`, `ShipServer` constructs an exact `ShipStreamMask` and calls `get_block_filtered`, seeking directly to and inflating **only** `meta_zstd` and `trace_zstd` (zero delta, finality, or raw-block frames decompressed).
- **Chunk index and cache.** A `.zidx` entry uses 16 bytes per chunk. A bounded, stream-aware cache holds decoded chunks for sequential reads (defaults of 8 chunks and 32 MiB).

#### Index sizing

For 400 million blocks, one [Spring block index](https://github.com/eosrio/antelope-rust/blob/34b79b8b715f87cc41a0755208a7df996fab5376/crates/node/antelope-node/src/block_log_spring.rs#L71-L72) uses 400,000,000 × 8 bytes = **3.2 GB**. With [64 blocks per chunk](https://github.com/eosrio/antelope-rust/blob/34b79b8b715f87cc41a0755208a7df996fab5376/crates/node/antelope-node/src/zstd_segment.rs#L132-L142), the native-v2 block index uses 6,250,000 × 16 bytes = **100 MB**. This **32×** ratio compares index entries only and assumes full chunks and decimal units. Partial chunks, other indexes, headers and block payloads are separate.

The legacy native-v1 SHiP index stores 80 bytes per record. At 400 million records those entries occupy 32 GB.

#### Lossless repack samples

The [repack tests](https://github.com/eosrio/antelope-rust/blob/34b79b8b715f87cc41a0755208a7df996fab5376/crates/node/antelope-node/src/repack.rs) use small, repetitive synthetic inputs. Each ratio divides the source directory size by the native-v2 directory size, including index files.

| Input | Count | Source | Native-v2 | Ratio |
| --- | ---: | ---: | ---: | ---: |
| Spring block log | 160 blocks | 198,272 B | 17,152 B | 11.56× |
| Native-v1 block log | 140 blocks | 183,416 B | 14,804 B | 12.39× |
| Spring SHiP, zlib level 0, no raw blocks | 192 records | 830,400 B | 27,417 B | 30.29× |
| Native-v1 SHiP, retain raw blocks in native-v2 | 130 records | 68,804 B | 19,955 B | 3.45× |
| Native-v1 SHiP, omit raw blocks in native-v2 | 130 records | 68,804 B | 19,131 B | 3.60× |

Zlib level 0 stores data without compression. The tests check restored block bytes or SHiP traces, deltas and finality data after converting back. For capacity planning, measure a representative sample with the same streams and compression settings as the intended archive.

### 2. `spring` — Drop-In `AntelopeIO/spring` Compatibility

Designed for operators who need direct file-level compatibility with existing `AntelopeIO/spring` (`v1.x`) deployments or instant two-way rollback to `nodeos`:

- **Blocks (`blocks.log` / `blocks.index`):**
  - Reads Spring `v1`, `v2`, and `v3` preambles (Spring has no `v4`) as well as read-only pruned logs (`ver | 0x8000_0000`, sparse hole-punched prefix, and trailing `u32 LE num_blocks_in_log` at `EOF - 4`).
  - Writes Spring `v3` (`48`-byte `chain_id` preamble with two-phase `ver = 0 -> sync -> ver = 3 -> sync` when `first_block_num > 1`, or `genesis_state` preamble when `first_block_num == 1`), `[fc::raw(signed_block)][u64 LE record_start_offset]` records, 8-byte `u64 LE` `.index` entries, and `blocks-<start>-<end>.log/.index` stride segments.
- **SHiP (`state-history/`):**
  - Implements all three independent Spring catalogs (`trace_history`, `chain_state_history`, `finality_data_history`, rotating into `retained/<stream>-<start>-<end>.log/.index` by default).
  - Reads all three historical payload sub-header generations: Leap 4.0+/Spring (`tag == 1` + `u64` uncompressed size), Leap 3.x (`tag == 0`), and EOSIO 2.0 (`tag > 1`), plus read-only pruned SHiP logs (`magic = 0xC35D_5000_0001_0000` on Entry 0).
  - Writes Leap 4.0+/Spring format (`tag == 1`) with configurable RFC 1950 `[ship].zlib_level` (`0..=9`, default `1`). Upstream Spring writes level `0` (stored blocks), but reads **any** RFC 1950 zlib stream (`0..=9`): keeping the default `zlib_level = 1` cuts Spring SHiP disk usage by **~5–8×** (`7.73×` measured in round-trip tests) while remaining 100% readable by `nodeos`. Set `zlib_level = 0` for byte-for-byte Spring stored-block output.
  - **Zero duplicate block storage:** Spring `state-history/` never stores `signed_block` (`raw_block` is absent). When a SHiP WebSocket client requests `fetch_block = true`, `ShipServer` transparently resolves the signed block via `BlockLookup` (`RuntimeBlockProvider` backed by `BlockLog` + `ReversibleBlockCache`), matching Spring `session.hpp`.
  - Handles Spring fork rewinds safely, including cross-stride unrotation back to the active segment if a fork spans a stride boundary.

### 3. `hybrid` — Zero-Downtime, Zero-Copy Migration

`hybrid` lets an operator switch an existing multi-TB Spring node to `antelope-node` with **zero terabytes copied** and immediate Zstd shrinkage on all future blocks:

1. Point `[blocks].spring_dir` (and/or `[ship].spring_dir`) at the existing Spring directory and set `format = "hybrid"`.
2. On first mount, `antelope-node` opens `spring_dir` **strictly read-only** (`File::open`, never acquiring `.antelope.lock` or writing a single byte into `spring_dir`), verifies that `cutoff_block <= committed_lib`, and atomically writes `hybrid_cutoff.toml` (`version`, `chain_id`, `cutoff_block`, `cutoff_block_id`, `spring_dir`, and optional `spring_retained_dir`) in the node's own writable storage directory.
3. All reads `<= cutoff_block` route to the read-only Spring catalog; all writes and reads `> cutoff_block` use `native-v2` columnar Zstd stride segments.
4. **Immutable safety boundaries:** On every restart, `antelope-node` validates `hybrid_cutoff.toml` against the configured paths, `cutoff_block_id`, and `committed_lib`. Any fork rewind attempting to cross `<= cutoff_block` fails fast (`RewindBelowCutoff`) before mutating either backend.

### 4. `native-v1` — Legacy Monolithic Format

Retained for seamless upgrades of existing `antelope-rust` nodes and lightweight rolling-window deployments:

- `blocks.log` (`ANTBLKLG`) + 44-byte `blocks.index` now benefits from the zero-RAM `block_id[0..4]` index and `O(1)` startup verification.
- `ship_history.log` (`ANTSHIPL`) + 80-byte `ship_history.index` stores per-block RFC 1950 zlib records protected by trailing IEEE 802.3 CRC-32, with crash-safe atomic `*.compact.tmp` physical compaction when `retain_blocks` is exceeded.

---

## Multi-TB Operations & Safety Invariants

### Stride Rotation, Cold NVMe-to-HDD Archival & `O(1)` Pruning

- **Stride rotation (`stride`, default `1_000_000`):** After appending a block where `block_num % stride == 0`, the active segment flushes (`sync_all()`), seals its `ENDZ` footer (`native-v2`), closes the writer handles, and renames the `.zblk`/`.zseg`/`.log` and `.zidx`/`.index` pair into `<prefix>-<start>-<end>.*`. Set `stride = 0` to disable automatic rotation.
- **Concurrent block reads.** Each runtime block provider admits up to 8 historical reads at a time. Extra requests wait before taking the block log lock. A read pins at most two file handles, so at most 16 handles can be held by these readers, even across rotations. This limit is in addition to the writer and cache budgets. Reversible cache hits and appends do not take a slot. Startup replay and fork switches may still need a historical read.
  - Peer sync and fork checks run on blocking workers, with at most 6 such jobs across the process. Peers alone therefore leave at least 2 slots available for HTTP and writer reads. HTTP workers waiting for a read slot stop at the original request deadline. Expiry returns HTTP 408 for `get_block`. A read already in the filesystem can finish after the HTTP response.
  - **File descriptor budget.** Allow at least 32 descriptors for one block provider with one default sealed cache (16 cached handles plus up to 16 pinned handles that have left the cache). Add 16 per additional default block cache, then budget separately for active files, rotation, SHiP, the database, listeners and each open connection. Check the process soft limit with `ulimit -Sn` in the launch environment. Start with at least 1,024 for a full node and raise it for the configured connection and storage limits. Linux CI exercises isolated block rotation with 8 active readers and a 48-descriptor soft limit. That test excludes the rest of the node.
  - A read pins the published files under the lock, then releases the lock before index reads, payload verification and Zstd decompression. Reads already in progress can finish after rotation or pruning. New readers see the current retention window. Rewindable SHiP records cannot use detached block reads.
  - A failed open or read emits a warning with the block number, operation and storage error. Each provider emits at most one warning per 30 seconds and reports the suppressed count on the next warning. Blocks outside retention and requests for a different fork are ordinary misses.
  - On Windows filesystems such as exFAT, a reader can prevent replacement of an open `blocks_tip.wal`. The writer then moves the old generation aside before installing the synced replacement. If interrupted, reopen the directory writable to recover. Keep `blocks_tip.wal.previous` with the data directory until recovery finishes.
- **Cold archival (`archive_dir`, cross-FS safe):** When rotated segments exceed `max_retained_files`, evicted segments move into `archive_dir` instead of being deleted. Moves on the same mount use an atomic `rename()`. When `archive_dir` resides on a separate mount (for example, moving sealed segments from hot NVMe `/var/lib/antelope/...` to a cold HDD array `/srv/cold-archive/antelope/...`), `antelope-node` detects `EXDEV` / `CrossesDevices` and automatically executes a crash-safe fallback: stream copy into `<archive_dir>/.tmp-*` -> `sync_all()` -> atomic `rename()` -> `unlink()` source.
- **`O(1)` segment pruning (`max_retained_files` & `retain_blocks`):** When `archive_dir` is unset, expired segments are removed in `O(1)` via `unlink()` without sparse hole-punching or multi-GB rewrite stalls. In `[ship]`, `retain_blocks` accepts a positive block count `N`, `"unlimited"`, `"all"`, `-1`, or legacy `0` (omitting `retain_blocks` when `[ship].dir` is set defaults to unlimited disk history; RAM-only SHiP without `dir` defaults to `4096` blocks).

### Zero-RAM `BlockLog` Index, `O(1)` Startup & Single-Writer Safety

- **Zero-RAM `BlockLog` `id` lookup:** Earlier single-file logs loaded an unbounded `HashMap<Checksum256, u32>` in RAM (~20–25 GB at 400M blocks). Because Antelope encodes the big-endian `block_num` in the first 4 bytes of every `block_id`, `get_raw_block_by_id(id)` extracts `block_num = u32::from_be_bytes(id[0..4])`, performs an `O(1)` segment and index seek, and verifies `stored_id == id` in **0 bytes of per-block RAM**.
- **`O(1)` startup & crash recovery:**
  - Sealed `native-v2` segments validate only their 32B header, 32B `ENDZ` footer CRC-32, and `.zidx` alignment (`< 5 ms` across 400 segments). Active segments validate only the trailing chunk CRC-32 and small `*_tip.wal` (`< 2 ms`).
  - Active `spring` logs validate only the tail entry via its trailing `u64` offset pointer (`< 1 ms`), auto-truncating torn tails from `.index` or rebuilding a missing/corrupt `.index` via backward `u64` jump pointers without decompressing payloads.
  - Active `native-v1` logs validate header + entry 0 + tail CRC-32 in `O(1)`, falling back to a bounded 64 KiB streaming index rebuild only if `.index` is missing or corrupt.
- **Exclusive `.antelope.lock` single-writer guard:** Writable directories acquire a non-blocking exclusive OS lock on `<dir>/.antelope.lock` via `std::fs::File::try_lock()` (`flock(2)` on Unix, `LockFileEx` on Windows; zero `unsafe`, zero extra crates). Concurrent `antelope-node` processes fail immediately instead of corrupting files. Read-only directories (`hybrid` `spring_dir`, `repack --src`) are never locked or modified.
- **Bounded file handles & decompression-bomb defense:** Sealed reads share the existing LRU caches. The default Spring block log cache holds 16 handles per catalog. A native-v2 store caches 8 pairs of data and index handles. Both release their cached references before removing a segment. All Zstd and zlib decoders enforce strict inflation limits (`64 MiB` per block record, `256 MiB` per SHiP record) via `Read::take(limit + 1)`, exact length verification, and CRC-32 / Zstd xxHash64 checks.

### Fail-Closed Persisted Chain & Profile Identity (`block_identity.bin` & `fork_db.dat` v2)

Every persistent store stamps a canonical binary `PersistedIdentity` (`ANTIDENT` v1: `profile_id`, `module_name`, `module_version`, `interface_version`, `storage_schema_version`, non-zero `chain_id`, and trailing IEEE 802.3 CRC-32) so pointing a node at the wrong chain, wrong protocol profile, or incompatible storage schema fails closed before any write occurs:

- **Co-located read-only preflight:** On startup, `antelope-node` verifies all co-located stores (`BlockLog`, `fork_db.dat`, `ShipDiskStore`, and existing persistent MDBX/Redb state) strictly read-only **before** opening any store read-write or writing any identity stamp. Destructive `--reset-from-snapshot` verifies identity first and refuses to wipe on mismatch. `blocks repair` always refuses a corrupt `block_identity.bin` before creating backups or truncating, and refuses wrong chain/profile identity before touching disk whenever `--spec <PATH>` or `--chain-id <HEX>` is provided. Read-only tooling (`replay`, `repack`, `blocks repair`, `ship backfill`, `--genesis-block-log`) verifies existing identity without stamping unstamped directories.
- **`BlockLog` (`block_identity.bin` sidecar):**
  - Written atomically (in-directory temp file -> `sync_all` -> `rename` + Unix parent-dir `fsync`) **only inside writable `blocks_dir`** at creation (before the first append) and on eligible Spring migration of unstamped pre-Step-3 logs. Never written inside a `hybrid` read-only `spring_dir`, `retained_dir`, or `archive_dir`.
  - **Retained & archive segment binding:** `spring` segments carry per-segment preamble `chain_id`s reconciled on open; across all rotating backends (`native-v2`, `spring`, `hybrid`), every adjacent segment boundary (`retained -> retained`, `retained -> active/tip.wal`, and `hybrid` RO Spring cutoff `->` RW `native-v2`) is checked at open for cryptographic hash-chain continuity (`next_block.header.previous == prev_block_id`), and co-located startup preflight additionally binds the block log against the finalized state checkpoint and SHiP archive. Note: `native-v2` (`.zblk`) segments do not embed a `chain_id` in their file headers; while adjacent segments are cryptographically bound across every contiguous boundary, native segments separated by a height gap carry no embedded `chain_id` and are not cryptographically bound across the gap.
  - `blocks repack` fails closed on a corrupt source `block_identity.bin` and atomically preserves a valid `block_identity.bin` in `--dst`.
- **`ForkDbStore` (`fork_db.dat`, `ANTFRKDB` v2):**
  - Binary layout: `[8B "ANTFRKDB"][u32 LE ver=2][u32 LE identity_len][PersistedIdentity::encode()][u32 LE count][entries...][u32 LE crc32_ieee]`, with pre-allocation bounds on `identity_len` and `count` and exact trailing-byte consumption.
  - Check order: `magic -> version == 0 -> outer CRC-32 -> future version (> 2) -> embedded PersistedIdentity decode & match`. Only genuinely torn, truncated, bad-magic, `version == 0`, or outer-CRC-failing files are quarantined to `fork_db.dat.corrupt` (followed by stamping a fresh empty v2 file). A valid-CRC v2 file with a mismatched or invalid embedded identity, a future format `version > 2`, or a legacy v1 file opened by a non-Spring profile **refuses to start** and is never quarantined.
  - **Spring-only v1 -> v2 migration:** Existing unstamped `ANTFRKDB` v1 (`v0.2.0-beta.2`) files are migrated atomically in-directory to v2 only under the built-in Spring profile, and only after verifying read-only that the v1 root links to the co-located finalized state block (or bridging co-located `BlockLog`).
  - **Downgrade note (`v2 -> v0.2.0-beta.2`):** An older binary that only understands `ANTFRKDB` v1 treats a v2 `fork_db.dat` as corrupt and quarantines it via `open_or_recover` (`fork_db.dat.corrupt`), discarding only reversible blocks above LIB (which automatically re-sync from peers). Newer builds never quarantine `version > 2`.

---

## Configuration & CLI Reference

### `[storage]`, `[blocks]` & Extended `[ship]` TOML Schema

All configuration sections enforce `#[serde(deny_unknown_fields)]`. See [`docs/examples/node-config.example.toml`](./examples/node-config.example.toml) for a copy-paste starter template and [`docs/configuration.md`](./configuration.md) for general TOML precedence rules.

#### `[storage]`

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `hot_row_cache_mb` | Integer (MiB) | `0` | Hard RAM budget in MiB for the scan-resistant 64-shard S3-FIFO L1 hot-row cache over finalized read-only state (`0` = disabled with zero wrapper, CPU, or RAM overhead). Read-tier only; startup fails closed on block producers and Savanna finalizers. |
| `hot_row_cache_max_entry_bytes` | Integer (bytes) | `65536` (`64 KiB`) | Maximum `key.len() + value.len()` in bytes eligible for L1 hot-row caching (`>= 1`). Larger rows bypass L1 directly to the backend. |
| `hot_row_cache_negative_pct` | Integer (`0..=50`) | `15` | Maximum percentage of shard data budget reserved for Ghost-gated negative (`Absent`) entries (`0` disables negative caching; hard cap `50`). |
| `max_disk_usage_pct` | Float / Int (`0.0..<100.0`) | `98.0` | Maximum filesystem usage percentage before clean flush and non-zero shutdown (`0` disables). Matches GNU `df` `Use%` including ext4 root reserve. |
| `min_free_disk_gb` | Float / Int (`>= 0.0`) | `4.0` | Minimum unprivileged free filesystem space floor in GiB (`2×` MDBX bulk growth step) before clean flush and non-zero shutdown (`0` disables). |
| `disk_check_interval_secs` | Integer (`1..=3600`) | `10` | Background polling cadence in seconds for the proactive disk free-space shutdown guard. |
| `evict_sealed_page_cache` | Bool | `false` | Opt-in, Linux-only. When `true`, advise `POSIX_FADV_DONTNEED` strictly after durable sync on the immutable synced prefix of active data files (behind `keep_recent_page_cache_bytes`), the remaining unadvised suffix of sealed segments (past `keep_recent_sealed_segments`), and cold cross-filesystem archive copies. Compiled zero-syscall no-op on non-Linux targets; failures are debug-logged and ignored. |
| `keep_recent_sealed_segments` | Integer (`usize`) | `2` | Number of most recently sealed archive segments per store whose remaining suffix stays warm in Linux page cache before eviction (`0` advises immediately upon sealing after `sync_all()`). |
| `keep_recent_page_cache_bytes` | Integer (`u64`, `>= 1048576`) | `67108864` (`64 MiB`) | Trailing byte window at the tip of each active block-log or SHiP data file kept warm in Linux page cache before incrementally advising older durably synced pages (minimum `1 MiB`). |

##### L1 Hot-Row Cache (`[storage].hot_row_cache_mb`)

`[storage].hot_row_cache_mb` enables an opt-in, zero-`unsafe`, 64-shard S3-FIFO L1 cache (`antelope-state`) over finalized read-only point lookups (`FinalizedReadView`, `DeepApiServer`, `AccountQueryIndex`, and SHiP delta read scopes):

- **Disabled by default (`0`):** Leaving `hot_row_cache_mb = 0` skips constructing `CachedFinalizedBackend` altogether — zero wrapper allocations, zero extra CPU, and zero extra RAM.
- **Read-tier only (fail-closed on BPs & finalizers):** Phase 1 serves off-writer finalized reads while consensus execution (`WriterFinalizedHandle`) bypasses L1 directly to the inner store. Startup refuses `[storage].hot_row_cache_mb > 0` whenever block producer or Savanna finalizer signing is configured.
- **Automatic catch-up sync bypass & scan resistance:** Catch-up sync and bulk snapshot loading bypass L1 so bulk replay never thrashes warm entries; range/prefix/full-slot scans always bypass L1; and 1-hit absent lookups only enter the bounded Ghost FIFO so public miss sprays never evict live rows.
- **Honest Warm OS Page Cache Tradeoff:**
  - **When to enable (`hot_row_cache_mb > 0`):** Multi-node servers, co-located chains, or memory-constrained read/API hosts where Linux OS page cache is cold or heavily contended by sibling processes. Verified on a 63 GiB WAX Mainnet MDBX state under cold/contended page-cache replay: **6.16× lower p99 latency** and **1.59× read throughput**, with zero torn reads across 9.09M concurrent reads during 1,000-block write-through and RSS strictly within budget.
  - **When to keep `0`:** Dedicated single-node hosts with ample RAM where the hot state working set already sits 100% resident in warm Linux OS page cache. In that regime, direct MDBX `mmap` lookups already hit RAM without paying for an extra user-space cache layer or duplicating pages.
- **CLI overrides:** `--hot-row-cache-mb <MB>`, `--hot-row-cache-max-entry-bytes <BYTES>`, `--hot-row-cache-negative-pct <PCT>`.

##### Proactive Disk Free-Space Shutdown Guard (`[storage].max_disk_usage_pct`, `min_free_disk_gb`, `disk_check_interval_secs`)

Enabled by default on `antelope-node run` (`max_disk_usage_pct = 98.0`, `min_free_disk_gb = 4.0` GiB, `disk_check_interval_secs = 10`; set either threshold to `0` to disable it independently):

- **Coverage & safety:** Monitors all 7 configured storage roles (`data_dir`, `state`, `blocks`, `ship`, `reversible_wal`, `snapshot_dir`, `snapshot_temp`), deduplicated per filesystem mount. Probes run on bounded detached OS threads (`30 s` timeout) so a hung NFS/iSCSI mount cannot stall sibling mounts or shutdown. When either threshold trips, `/healthz` flips to `503`, the node performs a clean flush, and exits non-zero before hitting 100% full (`ENOSPC`).
- **Degraded probe health & operator alerting:** After `3` consecutive probe failures or timeouts on a mount (`consecutive_probe_errors >= 3`), that mount is marked **degraded** (`antelope_storage_disk_guard_degraded == 1`). While a mount is degraded, the disk guard is **not protecting that mount**, yet `/healthz` intentionally remains `200 OK` (adding `"degraded": true`, `"disk_guard_degraded_roles"`, and `"degraded_reasons"`) so load balancers do not eject a live serving node over a stalled auxiliary mount. Operators should alert on `antelope_storage_disk_guard_degraded == 1` or `antelope_storage_disk_last_good_probe_age_secs > <threshold>`. In addition, because `antelope_storage_disk_used_pct`, `antelope_storage_disk_free_bytes`, and `antelope_storage_disk_total_bytes` are intentionally omitted (never fabricated as `0`) for mounts that have never completed a successful probe, capacity threshold alerts on those series should be paired with an `absent()` rule.
- **GNU `df` ext4 root-reserve parity:** Unix probes (`rustix::fs::statvfs`, zero `unsafe`) compute unprivileged available space (`f_bavail * f_frsize`) and `Use% = used / (used + available)`, matching GNU `df` including ext4's 5% root reserve (Windows uses `GetDiskFreeSpaceExW` `free_bytes_available_to_caller`).
- **ZFS & thin-provisioned LVM caveat:** On ZFS datasets, `statvfs` reports dataset-visible capacity (pool + quota/reservation), which can shift as sibling datasets grow — keeping `min_free_disk_gb` enabled protects against sudden pool shrinkage. On thin-provisioned LVM (`dm-thin`), backing thin-pool over-allocation is invisible to guest `statvfs` and must be monitored externally at the LVM thin-pool layer.
- **CLI overrides & offline bulk commands:** `--max-disk-usage-pct <PCT>`, `--min-free-disk-gb <GB>`, and `--disk-check-interval-secs <SECS>` (same defaults: `98.0%`, `4.0 GiB`, `10s`; `0` disables a threshold) also guard `antelope-node replay`, `antelope-node ship backfill`, `antelope-node ship repack`, `antelope-node blocks repack`, and `antelope-node snapshot sign` — running bounded pre-flight before creating or truncating outputs and aborting cleanly mid-run if a destination mount fills up. Note that `antelope-node replay --export-snapshot` is checked immediately before export starts (and cannot be pre-empted mid-export), so operators must ensure the export destination volume has enough free space for a full snapshot before running.

##### Linux Page-Cache Eviction for Synced Block-Log & SHiP Segments (`[storage].evict_sealed_page_cache`, `keep_recent_page_cache_bytes`, `keep_recent_sealed_segments`)

Opt-in (`evict_sealed_page_cache = false` by default) and Linux-only (compiled zero-syscall no-op on non-Linux targets):

- **Bounded page-cache footprint during long active strides:** Because default stride rotation occurs every `1,000,000` blocks, write-once block-log and SHiP segment writes can accumulate tens of gigabytes of Linux `file` page cache inside the active segment long before rotation, pushing cgroup v2 `MemoryMax` limits into direct reclaim and evicting hot MDBX/redb state pages.
- **Post-durable-sync incremental range advice:** After each durable `sync_data()` or `sync_all()` on an active data file, the store advances a monotonic page-aligned watermark and advises only the newly aged delta (`[last_advised .. synced_len - keep_recent_page_cache_bytes)`), keeping the trailing `keep_recent_page_cache_bytes` (default `64 MiB`, minimum `1 MiB`) warm at tip so SHiP clients reading recent history behind tip continue hitting warm page cache. Zstd (`.zblk` / `.zseg`) and Spring `blocks.log` additionally keep page 0 (file header / V3 preamble) warm until rotation; headerless Spring SHiP `.log` files have no file header (`protected_prefix = 0`), so page 0 is advised once it ages behind `keep_recent_page_cache_bytes`. Unsynced writes are never advised.
- **Bounded rotation suffix & sealed recency window:** On rotation, only the small remaining unadvised suffix (`<= keep_recent_page_cache_bytes`, plus the protected header page when present) is advised — immediately when `keep_recent_sealed_segments = 0`, or after `keep_recent_sealed_segments` (default `2`) newer segments seal — avoiding multi-GB whole-file `fadvise` stalls under the writer lock. Cold cross-filesystem archive copies are advised after `sync_all()`. Tiny index files (`.zidx` / `.index`), `*_tip.wal`, MDBX/redb state files, and in-progress snapshots are never advised.
- **Relaxed sync, reopen & unrotate behavior:** Under relaxed durability modes where active appends skip `sync_data()` (such as `ZstdChunkSyncMode::None` without periodic `sync_all()`), no active-prefix advice fires prior to rotation, so rotation still advises the full sealed segment after its mandatory pre-rename `sync_all()`. On reopen or after unrotating a sealed segment back to active, the first durable sync on the active file starts its watermark at the protected prefix and covers the existing active prefix behind `keep_recent_page_cache_bytes`. Pre-restart sealed segments seeded into the recency FIFO on reopen carry a bounded remaining range reconstructed from each segment's file length and `keep_recent_page_cache_bytes` (protected header page if present + trailing `<= keep_recent_page_cache_bytes` suffix), avoiding multi-GB whole-file `fadvise` stalls after restart.
- **Fail-open:** Any open or `fadvise` failure (such as `ESPIPE` or `EINVAL` on unsupported descriptors or filesystems) is logged at `debug` and ignored without affecting writes, syncs, or durability.

#### `[blocks]`

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `dir` | Path | `<data_dir>/blocks` | CLI `--blocks-dir`. Optional explicit block-log directory (Spring `blocks-dir`) for splitting SSD state and SAS/HDD blocks. |
| `format` | String | `"auto"` | Storage backend: `"auto"`, `"native-v1"`, `"native-v2"`, `"spring"`, or `"hybrid"`. |
| `stride` | Integer | `1000000` | Rotate active block log every `N` blocks (`0` disables automatic rotation). |
| `max_retained_files` | Integer | Unlimited | Maximum rotated stride segments retained locally before archival or `O(1)` deletion. |
| `archive_dir` | Path | None | Optional cold archive directory for evicted segments (cross-FS safe); omitted = `O(1)` `unlink()`. |
| `genesis_block_log` | Path | None | Original read-only Spring block directory or `blocks.log` for plain legacy genesis replay. |
| `spring_dir` | Path | None | **Hybrid only:** existing Spring `blocks/` directory mounted strictly read-only. |
| `spring_retained_dir` | Path | None | Optional override for Spring rotated block segments directory (default: `spring_dir`). |
| `hybrid_cutoff_block` | Integer | Auto | **Hybrid only:** explicit cutoff block number (must satisfy `cutoff_block <= committed_lib`). |

#### `[ship]`

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `listen` | SocketAddr | None | Optional TCP bind address for the pure-Rust RFC 6455 SHiP v1 WebSocket server. |
| `dir` | Path | None | Optional persistent on-disk SHiP directory (omitted = bounded in-memory ring only). |
| `retain_blocks` | Int / String | Unlimited on disk (`4096` in RAM) | Retained history window: positive integer `N`, `"unlimited"`, `"all"`, `-1`, or legacy `0`. |
| `finality_data_history` | Bool | `true` | Record and serve Savanna `finality_data` stream; set `false` to skip packing on the hot path. |
| `trace_history` | Bool | `true` | Record and serve transaction/action `traces` stream; set `false` to skip packing on the hot path. |
| `chain_state_history` | Bool | `true` | Record and serve table `deltas` stream; set `false` to skip packing on the hot path. |
| `format` | String | `"auto"` | Storage backend: `"auto"`, `"native-v1"`, `"native-v2"`, `"spring"`, or `"hybrid"`. |
| `stride` | Integer | `1000000` | Rotate active SHiP segments every `N` blocks (`0` disables automatic rotation). |
| `max_retained_files` | Integer | Unlimited | Maximum rotated SHiP stride segments retained locally before archival or `O(1)` deletion. |
| `archive_dir` | Path | None | Optional cold archive directory for evicted SHiP segments (cross-FS safe). |
| `zlib_level` | Integer | `1` | RFC 1950 zlib level (`0..=9`) for `spring` format writes (`0` = Spring verbatim, `1` = ~5–8× smaller Spring-readable). |
| `spring_dir` | Path | None | **Hybrid only:** existing Spring `state-history/` directory mounted strictly read-only. |
| `spring_retained_dir` | Path | None | Optional override for Spring rotated SHiP segments directory (Spring default: `retained`). |
| `hybrid_cutoff_block` | Integer | Auto | **Hybrid only:** explicit cutoff block number (must satisfy `cutoff_block <= committed_lib`). |

### Example TOML Recipes

#### Fresh High-Efficiency `native-v2` Archival Node with NVMe-to-HDD Tiering

```toml
[blocks]
format = "native-v2"
stride = 1_000_000
max_retained_files = 10
archive_dir = "/srv/cold-archive/antelope/blocks"

[ship]
listen = "127.0.0.1:8080"
dir = "/var/lib/antelope/ship"
format = "native-v2"
stride = 1_000_000
max_retained_files = 10
archive_dir = "/srv/cold-archive/antelope/ship"
retain_blocks = "unlimited"
trace_history = true
chain_state_history = true
finality_data_history = true
```

#### Zero-Copy `hybrid` Migration from an Existing Spring Node

```toml
[blocks]
format = "hybrid"
stride = 1_000_000
spring_dir = "/var/lib/spring/data/blocks"
# Optional if Spring rotated segments live in a separate directory:
# spring_retained_dir = "/var/lib/spring/data/blocks/retained"
# Optional explicit cutoff (must be <= committed LIB):
# hybrid_cutoff_block = 420_000_000

[ship]
listen = "127.0.0.1:8080"
dir = "/var/lib/antelope/ship-v2"
format = "hybrid"
stride = 1_000_000
retain_blocks = "unlimited"
spring_dir = "/var/lib/spring/data/state-history"
spring_retained_dir = "/var/lib/spring/data/state-history/retained"
```

### `antelope-node run` Storage CLI Flags

Explicit CLI flags override scalar TOML values:

- **Storage:** `--hot-row-cache-mb <MB>`, `--hot-row-cache-max-entry-bytes <BYTES>`, `--hot-row-cache-negative-pct <PCT>`, `--max-disk-usage-pct <PCT>`, `--min-free-disk-gb <GB>`, `--disk-check-interval-secs <SECS>`
- **Blocks:** `--blocks-format <auto|native-v1|native-v2|spring|hybrid>`, `--blocks-stride <N>`, `--blocks-max-retained-files <N>`, `--blocks-archive-dir <DIR>`, `--blocks-spring-dir <DIR>`
- **SHiP:** `--ship-format <auto|native-v1|native-v2|spring|hybrid>`, `--ship-stride <N>`, `--ship-max-retained-files <N>`, `--ship-archive-dir <DIR>`, `--ship-zlib-level <0..9>`, `--ship-spring-dir <DIR>`, `--no-ship-trace-history`, `--no-ship-chain-state-history`

---

## Offline Lossless `repack` Workflows

`antelope-node blocks repack` and `antelope-node ship repack` convert multi-TB archives offline in **`O(1)` RAM** across every format combination (`spring`, `native-v2`, `native-v1`), with optional block-range slicing and cryptographic SHA-256 read-back verification.

### Command Reference

```bash
# Convert block logs (Spring <-> native-v2 <-> native-v1)
antelope-node blocks repack \
  --src <DIR> --dst <DIR> \
  --to <native-v2|spring|native-v1> \
  [--from <auto|native-v1|native-v2|spring>] \
  [--from-block <N>] [--to-block <N>] \
  [--stride <N>] [--max-retained-files <N>] \
  [--archive-dir <DIR>] [--chain-id <HEX>] [--verify[=digest|full]] [--resume]

# Convert SHiP archives (Spring <-> native-v2 <-> native-v1)
antelope-node ship repack \
  --src <DIR> --dst <DIR> \
  --to <native-v2|spring|native-v1> \
  [--from <auto|native-v1|native-v2|spring>] \
  [--from-block <N>] [--to-block <N>] \
  [--stride <N>] [--max-retained-files <N>] \
  [--archive-dir <DIR>] [--zlib-level <0..9>] \
  [--no-raw-block] [--verify[=digest|full]] [--resume]
```

### Common Operator Recipes

```bash
# 1. Shrink a multi-TB Spring blocks/ archive into native-v2 Zstd segments and SHA-256 verify
antelope-node blocks repack \
  --src /var/lib/spring/data/blocks \
  --dst /var/lib/antelope/blocks-v2 \
  --to native-v2 \
  --stride 1000000 \
  --verify

# 2. Shrink a Spring L0 state-history/ archive into native-v2 (omitting duplicate raw_block)
antelope-node ship repack \
  --src /var/lib/spring/data/state-history \
  --dst /var/lib/antelope/ship-v2 \
  --to native-v2 \
  --stride 1000000 \
  --no-raw-block \
  --verify

# 3. Recompress an existing Spring L0 state-history/ into Spring L1 (still 100% nodeos-readable)
antelope-node ship repack \
  --src /var/lib/spring/data/state-history \
  --dst /var/lib/spring/data/state-history-l1 \
  --to spring \
  --zlib-level 1 \
  --stride 1000000 \
  --verify

# 4. Export a native-v2 slice back to Spring format for nodeos rollback or forensics
antelope-node blocks repack \
  --src /var/lib/antelope/blocks-v2 \
  --dst /var/lib/antelope/blocks-spring-export \
  --to spring \
  --from-block 400000000 \
  --to-block 401000000 \
  --verify
```

### Built-In Safety Guarantees

- **Strictly read-only source:** `--src` is opened read-only and never mutated or locked.
- **No accidental overwrites:** Refuses `--src == --dst` (after canonicalization), overlapping nested directories (including `--archive-dir`), and any non-empty `--dst` directory.
- **Cryptographic `--verify` read-back:** Flushes and closes destination handles (Windows-safe), then checks the destination. Bare `--verify` (and `--verify=digest`) hashes `(block_num, block_id, canonical payload)` during conversion into stride-clipped windows of at most 16,384 blocks and phase 2 reads only `--dst`, comparing those window digests plus per-block header/id and SHiP metadata checks. Digest checks the destination against what was read; it does not re-read `--src`, so a bad SHiP source read can be copied and then match. A digest mismatch names the lowest failing window; `--verify=full` names the exact block. `--verify=full` keeps today's independent `--src` + `--dst` re-read, including for archive copies where the source will be deleted. When combined with `--resume`, `--verify=digest` verifies every kept pre-crash block against `--src` (so earlier segments are never skipped) and uses this run's phase-1 window digests for the newly written suffix. Both modes still compare `block_identity.bin` / `ship_identity.bin` when the source had one, and both skip blocks already evicted by `--max-retained-files`.
- **Offline sync policy & crash-safe `--resume`:** `native-v2` repack sinks skip per-chunk `fsync`s during conversion (`ZstdChunkSyncMode::None`), while segment-rotation syncs, periodic durable checkpoints (~60s at committed chunk boundaries), and the final `sync_all()` stay enabled; the command prints `syncing ... destination to disk` before that final barrier, which can take time on spinning disks. Until the final sync succeeds (and `--verify` passes, if requested), the destination carries a structured v2 `.antelope.repack.incomplete` marker (checksummed TOML recording source cryptographic identity, output settings, and exact per-backend durable file watermarks). A completed destination has no marker; a fresh repack refuses a directory that still carries one, while `--resume` validates the marker, truncates strictly back to the last durable watermark (failing closed on legacy v1 markers, absent markers, foreign files/symlinks, shorter files, or mismatched source/settings), verifies the open tail segment against `--src` before appending, and produces byte-identical output even if `--jobs` changed. On shared spinning HDDs, run `blocks repack` and `ship repack` sequentially rather than concurrently to avoid seek contention.
- **Structured summary output:** Prints `blocks_processed`, `src_bytes -> dst_bytes`, `compression_ratio`, `verified_blocks`, and `elapsed_ms`.
- **Parallel offline repack (`--jobs N`):** `blocks repack` and `ship repack` accept `--jobs N` (default: `1`; `0` = auto `available_parallelism`, clamped to 64). NativeV2 destinations always use the bulk write path: a single writer thread commits chunks directly into the active segment (no `tip.wal` round-trip), while read/decompress/validate and Zstd compression run in worker threads within a byte-bounded pipeline (`512 MiB` to `2 GiB` of records charged until commit, plus compressed chunks bounded by roughly the same budget, not multiplied by `--jobs`). Output is byte-identical for every `--jobs` value, including PRR-056 early-split chunks. The disk free-space guard is checked after each committed chunk (once per record in that chunk) rather than before each read. `--verify` uses the same worker count, compares every block, reports the lowest failing block, and converts verify worker panics into errors naming the block.
- **Periodic progress on `stderr`:** Every 5 seconds (plus an immediate first line per pass), `blocks repack`, `ship repack`, and `ship backfill` print the block range completion (`block/total`, percentage), throughput (`blocks/s`), ETA, destination bytes written, and current compression ratio (for repack; the `--verify` read-back pass is reported separately). ETA assumes a constant throughput for the rest of the pass, so early empty blocks can make it optimistic. `stdout` stays clean for `--json` summaries and final output.

---

## RAM & CPU Optimization Overview

Alongside multi-TB storage, `antelope-node` and the execution crates eliminate unnecessary memory pinning, background cache retention, and writer-thread I/O blocking:

| Optimization | Crate / Component | Impact & Mechanism |
| --- | --- | --- |
| **Lean `Tiered` Wasmtime pooling** | `antelope-wasm-wasmtime` | Lowered primary `POOL_LINEAR_MEMORY_KEEP_RESIDENT` (`4 MiB -> 1 MiB`, `32 × 1 MiB = 32 MiB`) and shrunk the fallback Winch pool to `4 × 256 KiB = 1 MiB` (`max_cached = 2`), cutting the combined `Tiered` / `Cranelift` pooling slab ceiling from **`256 MiB -> 33 MiB`** (`-87.1%`, `-223 MiB` RSS ceiling, `64 -> 36` slots / `-112 GiB` virtual reservation) while keeping `POOL_MAX_MEMORY_BYTES = 4 GiB` intact. |
| **Immediate Winch drop on Cranelift promotion** | `antelope-wasm-wasmtime` | Cold `Tiered` contracts hold Winch behind `PreparedBackend::TieredCold(Arc<TieredWinchHolder>)`; once background OOP Cranelift promotes a contract, hot calls take a zero-lock `OnceLock` path and `reap_promoted_winch_backends` immediately drops superseded Winch `InstancePre`, `Module`, linker closures, and pooled instances (`Weak::strong_count == 0`). |
| **Bounded `O(1)` LRU contract cache** | `antelope-chain` (`exec.rs`) | Replaced unbounded `HashMap` across `Wasmi`, `Wasmtime`, and `Lockstep` with a safe, zero-`unsafe` `O(1)` arena doubly-linked-list `PreparedModuleLru` (**`128`** module default cap), collapsing 3 SipHash lookups per action into 1 `FastBuildHasher` lookup + direct arena index and eliminating redundant per-block/per-action clones. |
| **Coalesced 25-block `fork_db.persist()`** | `antelope-node` (`node_runtime.rs`) | Removed unconditional per-LIB-block `fork_db.persist()` double-`fsync` on the writer hot path while still pruning irreversible branches in memory on every block. `fork_db.persist()` now runs on durable checkpoints (`25` blocks), canonical fork switches, snapshot exports, and clean shutdown. **`SB-04` `safety.dat` remains strictly synchronous (persist-before-vote).** |
| **64-block disk-backed SHiP hot RAM** | `antelope-node` (`ship_server.rs`) | When `[ship].dir` is enabled, hot in-memory `ShipArchive` caching is capped at **`64`** blocks (`DEFAULT_SHIP_DISK_HOT_RAM_CAPACITY`, or `retain_blocks.min(64)` when finite), preventing multi-GB RAM growth while RAM-only SHiP preserves its `4,096`-block default. |
| **Off-thread `antelope-ship-writer`** | `antelope-node` (`node_runtime.rs`, `ship_server.rs`) | Offloaded `pack_ship_traces`, delta & finality serialization, compression, and `ShipDiskStore` writes onto a bounded (`128`-item), strictly-ordered OS worker thread with a lock-minimal sync/async `ShipWriteBarrier`, freeing the consensus writer thread while keeping live WebSocket streaming sub-millisecond and crash-consistent across checkpoints, forks, snapshots, and shutdown. |
| **Zero-RAM `BlockLog` `id` lookup & shared `Arc<[u8]>`** | `antelope-node` (`block_log.rs`, `node_runtime.rs`) | Eliminated the unbounded `id_to_num` `HashMap` via `block_id[0..4]` big-endian lookup (`0` bytes per-block RAM) and deduplicated `ReversibleBlockCache` buffers via `Arc<[u8]>` (halving reversible block cache RAM and cutting writer copies from 5 to 2 per block). |
| **Opt-in 64-shard S3-FIFO L1 hot-row cache** | `antelope-state` (`l1_cache.rs`) | Zero-`unsafe`, byte-budgeted read-tier cache (`[storage].hot_row_cache_mb`, default `0`) with per-shard cache-line-padded slot hit/miss counters, 1-in-64 `WarmContractSketch` sampling, Ghost-gated negative caching, and MVCC seqlock watermark isolation — delivering **6.16× lower p99 latency** and **1.59× throughput** under cold/contended OS page cache while adding zero overhead when disabled. |

---

## Monitoring Storage Health

When `[monitor].listen` is enabled (see [`docs/apis-and-monitoring.md`](./apis-and-monitoring.md)), the embedded Monitor WebUI (`Storage` tab), `/api/snapshot`, and Prometheus `/metrics` (`antelope_storage_bytes`, `antelope_reversible_overlay_bytes`, `antelope_wasm_cache_modules`) automatically aggregate multi-segment byte totals across active logs, rotated stride segments (`.zblk`, `.zseg`, `.zidx`, `.log`, `.index`), and `*_tip.wal`.

### `[storage]` Prometheus Metrics

- **L1 Hot-Row Cache (`antelope_state_l1_*`, exported when `[storage].hot_row_cache_mb > 0`):**
  - `antelope_state_l1_hits_total{slot}`, `antelope_state_l1_negative_hits_total{slot}`, `antelope_state_l1_misses_total{slot}` — per-slot hit, negative-hit, and miss counters aggregated lock-free across all 64 shards.
  - `antelope_state_l1_bypasses_total{reason}` (`mvcc_stale`, `scan`, `oversize`, `bulk`, `slot_excluded`, `poisoned`), `antelope_state_l1_evictions_total{queue}` (`small`, `main`, `negative_cap`), `antelope_state_l1_invalidations_total{op}` (`put_update`, `delete`, `clear_all`, `error_purge`).
  - `antelope_state_l1_resident_bytes`, `antelope_state_l1_capacity_bytes`, `antelope_state_l1_entries{kind}` (`live`, `absent`, `ghost`), and `antelope_state_l1_poisoned` (`1` if a mid-commit panic latched permanent fail-safe bypass, `0` healthy).
- **Proactive Disk Free-Space Shutdown Guard (`antelope_storage_disk_*`, bounded to the 7 `role` labels `data_dir`, `state`, `blocks`, `ship`, `reversible_wal`, `snapshot_dir`, `snapshot_temp`):**
  - `antelope_storage_disk_used_pct{role}`, `antelope_storage_disk_free_bytes{role}`, `antelope_storage_disk_total_bytes{role}` — current mount utilization and unprivileged available/total bytes. Intentionally omitted (not emitted as `0`) for mounts that have never succeeded a probe; pair capacity threshold alerts on these series with an `absent()` rule.
  - `antelope_storage_disk_last_good_probe_age_secs{role}` — seconds elapsed since the last successful probe on that mount (or since startup registration if no probe has succeeded yet).
  - `antelope_storage_disk_consecutive_probe_errors{role}` — consecutive failed or timed-out probes for that mount (resets to `0` on recovery; `>= 3` marks the mount degraded).
  - `antelope_storage_disk_guard_degraded` (`1` = at least one mount has `consecutive_probe_errors >= 3`, `0` = healthy). Note: while degraded, the disk guard is **not protecting that mount**, yet `/healthz` remains `200 OK` (with `"degraded": true`, `"disk_guard_degraded_roles"`, and `"degraded_reasons"`) so load balancers do not eject a live serving node; alert on `antelope_storage_disk_guard_degraded == 1` or `antelope_storage_disk_last_good_probe_age_secs > <threshold>`.
  - `antelope_storage_disk_guard_tripped` (`1` = tripped clean shutdown + `/healthz` `503`, `0` = healthy) and `antelope_storage_disk_probe_errors_total` (cumulative transient OS probe errors and timeouts).

### Replaying an original Spring genesis

For an established chain, use its original three-field `genesis.json` and matching chain spec. An empty data directory starts at the synthetic Spring block 1. The node verifies and executes the subsequent signed blocks through the historical change from DPoS to Savanna. It hands state to the regular writer once a proper Savanna block has finalized. Further archived blocks are replayed through that writer. An archive ending before this checkpoint cannot bootstrap the validating node by itself.

```sh
antelope-node run --spec specs/alcor-testnet.toml \
  --genesis-json /archives/alcor/genesis.json \
  --genesis-block-log /archives/alcor/blocks \
  --data-dir /var/lib/antelope-alcor
```

`--genesis-block-log` also accepts the path to the archive's `blocks.log`. Spring v1, v2 and v3 logs are supported. The archive must cover the requested heights continuously from block 1 and contain the matching packed genesis. Keep the node's writable block storage separate. For a hybrid mount use `[blocks].spring_dir` with its optional `spring_retained_dir` as the source and omit `genesis_block_log`. A configured Spring TCP peer with the required history can supply the blocks for network bootstrap. An encrypted-only peer policy requires an archive for this step.

On restart, keep the same chain spec, genesis and persistent MDBX or Redb data directory. The node resumes from the verified checkpoint and checks the link before applying later blocks. The archive tip measures available history. Finality is determined by replaying the chain's consensus evidence.

The Alcor regression replays signed blocks 1–100 and compares the resulting state at blocks 85 and 98 with snapshots produced by Alcor's Spring release. To reproduce the reference, replay a Spring block log ending at the desired height with the original genesis and no peers, then call `/v1/producer/create_snapshot`. Compare the resulting file with the Rust export using `antelope-snapshot-diff --lhs spring.bin --rhs rust.bin --require-all-25 --strict-code-meta`. The comparison covers every snapshot section and normalizes chainbase row order. [Alcor Spring v1.2.2-alcor-testnet.5](https://github.com/alcorexchange/alcor-chain/releases/tag/v1.2.2-alcor-testnet.5).

### WAX mainnet state comparison

Starting from an [EOS Nation](https://snapshots.eosnation.io/) Leap v6 snapshot at block **471,494,746**, [the node](https://github.com/eosrio/antelope-rust/commit/5ceedf05f3352ced617e1056741343989ef17089) replayed 21,624 signed blocks offline with MDBX and the tiered runtime. The range covered 480,483 transactions and 1,395,843 actions. The Spring v8 export and an independent native Leap v6 snapshot at **471,516,370** had the same block ID: `1c1ac4d28250d83f18cdc3f94078852c775b97de7c8a5f069b3417cff81a2d2c`.

The [direct comparator](https://github.com/eosrio/antelope-rust/pull/133) matched **25 of 25 logical sections and 700,147,783 rows** with zero differences in both modes. Neither input had trailing section bytes. The roots cover normalized state, not the differently encoded archive bytes.

| Comparison | Canonical root on both sides |
|---|---|
| Standard | `d25b8958078ede8eda58ddd0affbeeb7021a7f8eeff94785ad4f862529274094` |
| `--strict-code-meta` (includes `code.first_block_used`) | `6e441ebb172a0241b1be148d77596d9f3fb3835ce62c3cb679fdc4a95666a389` |

| Replay input | SHA-256 |
|---|---|
| `snapshot-2026-12-14-08-wax-v6-0471494746.bin.zst` | `4a52715be2601269075aaf0e0da5093e48f8094de2b4b1ad05c5d2f8bd46560c` |
| `wax-471494747-471516370.ablg` | `5c63100936db4c9d3e7c5a19a7b82abd3c869fcf985d26c4a7e4c7673d8d2a2f` |
| Reference `snapshot-2026-12-14-11-wax-v6-0471516370.bin.zst` | `00fbd47369da3b240155aefe39404096bd0b244fb345f9f9916a9c176a50e112` |

**Separate live sync:** Winch followed 7,711 consecutive blocks (471,494,747–471,502,457) to the network head across two clean restarts. Block IDs matched at 471,495,324, 471,498,278 and irreversible block 471,502,366. Neither run tested the light client or block production.
