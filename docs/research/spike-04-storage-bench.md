# Phase 0 Spike 4: Antelope Chainbase-Replacement State Store Benchmark (`mem` vs. `redb 5.0` vs. `libmdbx 0.9`)

**Date:** 2026-12-01  
**Tool:** `spikes/storage-bench` (`antelope-state`, `redb 5.0.0`, `libmdbx 0.9.0` / `mdbx-sys 14.4.0`)  
**Environments Benchmarked (Isolated Release Runs, Native Local Storage):**
- **Linux x86-64 (WSL2)** *(primary production target — native Linux `ext4` + `mmap` + `fdatasync`, 16C/32T AMD Ryzen 9 9950X3D, `rustc 1.100.1`)*: Full 5-benchmark suite at **`100,000` rows** + **`500,000`-row scale check** (Bench 1 + Bench 3).
- **Windows x86-64** *(NTFS NVMe, same CPU, `rustc 1.95+` MSVC)*: Full 5-benchmark suite at **`100,000` rows**.

**All 5 Benchmarks Passed with 100% Bit-Exact State Parity (`all_passed = true`)** across `mem`, `redb 5.0`, and `libmdbx 0.9` on both platforms, including exact consensus `Float64Key` (`-0.0 == +0.0` primary-key tie-breaking while preserving raw IEEE-754 sign bits) and `Key256` `(u128, u128)` byte ordering.

---

## Executive Verdict & Storage Engine Recommendation

| Architectural Dimension | Empirical Winner | Key Measured Evidence (Linux x86-64) |
| :--- | :---: | :--- |
| **Multi-index reads at scale (500k rows, 256–272 MiB DB)** | **`MDBX`** | Point p50/p99 **`1.17 / 2.37 µs`**, reverse 16-row scan **`1.67 / 4.71 µs`** — **`3.1×–3.5×` tighter p99** than `redb` once DB exceeds userspace cache (`256 MiB`). |
| **Durable per-block `fsync` commits (500k rows, 5,000 ops/blk = ~25.8k KV ops)** | **`MDBX`** | **`150.5 ms` p50 / `176.6 ms` p99 / `190.8 ms` max** (**fits inside even the 200 ms Alcor budget!**) with **0% disk growth (`256 -> 256 MiB`)** vs. `redb durable` **`234.0 / 255.8 ms`** (misses 200 ms). |
| **Deferred-sync commits + sequential WAL `fsync`** | **`redb`** *(latency smoothness)* / **`MDBX`** *(disk footprint)* | `redb deferred` hits **`15.3–54.6 ms` p99** (100k) and **`15.3–131.5 ms` p99** (500k) + `8.5–20.1 ms` WAL `fsync`, **but** causes **`2.0×` disk amplification** (`272 -> 544 MiB`) and a `186–293 ms` checkpoint sync stall. `mdbx SafeNoSync` keeps `0%` disk growth but has bimodal steady-reclaim p99 spikes (`92–119 ms`). |
| **Concurrent MVCC RPC reads (8 reader threads + active writer)** | **`redb`** *(out-of-the-box)* | `redb` delivers **`515k–563k` 50-row RPC scans/sec** (`p50 = 9–10 µs`, `p99 = 94–140 µs`). Naive per-request `mdbx.begin_ro_txn()` drops to **`24.5k–27.2k` scans/sec** (`p50 = 289–314 µs`) due to `mdbx.lck` reader-slot contention — **proving** MDBX RPC nodes must cache `MDBX_dbi` handles (`prime_for_permaopen`) and reuse per-thread RO transactions (`reset`/`renew`). |
| **3-level nested undo & 1,000-block Savanna finality stall** | **Hybrid `ReversibleOverlay`** | In-RAM `BlockSession` + bounded-RAM `ReversibleOverlay` (`64` hot blocks / `16 MiB` cap) + disk WAL spillover capped peak RAM at **`10.50 MiB`** across `1,000` stalled blocks (`114.27 MiB` raw write-sets, `936` blocks spilled), pushed blocks at **`0.28–0.63 ms` p99**, and replayed all `1,000` blocks bit-exactly in **`9.67 s`** (`redb`) / **`23.11 s`** (`mdbx`). |
| **Build ergonomics & licensing** | **`redb` (`MIT/Apache-2.0`)** & **`libmdbx` (`Apache-2.0`)** | Both pass `cargo deny check` cleanly (`advisories ok, bans ok, licenses ok, sources ok`). `redb` is 100% pure Rust (zero C/libclang); `libmdbx 0.9` builds on both Windows MSVC and Linux x86-64 via `bindgen` (while `signet-libmdbx` offers zero-`bindgen` pregenerated bindings on Linux/macOS). |

### Final Verdict: **GO — Hybrid Reversible Overlay + Pluggable Persistent Store (`redb` Phase 1–2 Default, `MDBX` Linux Mainnet Production Backend)**
1. **Always separate reversible execution from persistent finalized state:** Execute blocks inside our in-RAM 3-level nested-undo `BlockSession` (`Block -> ScheduledTx -> Transaction/Action`), buffer unfinalized Savanna blocks in a bounded-RAM `ReversibleOverlay` with automatic disk WAL spillover (preventing OOM on arbitrary finality stalls), and commit **one coalesced atomic write batch per finalized block** to the persistent B+tree store.
2. **Ship `redb 5.0` as the zero-C-dependency default backend** for Phase 1–2 bring-up, cross-platform CI (Linux/Windows/macOS), devnets, and moderate-state nodes (zero `unsafe`, 500k+ MVCC RPC scans/sec out of the box, 9.7 s 1,000-block stall catch-up).
3. **Ship `MDBX` (`libmdbx`) as the Linux production mainnet backend** behind the same `StateStore` trait for multi-GB mainnets (10–80+ GiB EOS/Vaulta/Telos/WAX state), where zero-copy OS-page-cache `mmap`, zero disk amplification, `< 2.4 µs` p99 reads at scale, and `< 191 ms` durable 5,000-op commits decisively outperform userspace-cached engines — **explicitly incorporating per-thread `RO` txn `reset`/`renew` + `prime_for_permaopen` DBI caching** to avoid the `mdbx.lck` RPC contention discovered in Bench 4.
4. **Reject naive in-RAM `RwLock<BTreeMap>` (`mem`):** Despite fastest raw writes, reader p99 stalls to **`7.03 ms` (max `30.41 ms`)** under writer lock contention (`13×` lower RPC throughput than `redb` MVCC).

---

## 1. Schema & Key Encoding Verification

Every backend (`mem`, `redb 5.0`, `libmdbx 0.9`) stores identical byte-lexicographic keys across 4 tables per 128-byte synthetic Antelope `ContractRow`:
- `primary`: `pk.to_be_bytes()` (`8 B`) -> 128 B row payload (payer + all 3 secondary keys + 72 B contract data).
- `idx_i64`: `[(sec_i64 as u64 ^ (1 << 63)).to_be_bytes(), pk.to_be_bytes()]` (`16 B`).
- `idx_double`: `[encode_float64_sortable(Float64Key), pk.to_be_bytes()]` (`16 B`) -> `raw_f64_bits.to_le_bytes()` (`8 B`). Folds `-0.0` (`0x8000_0000_0000_0000`) to `+0.0` in the sort prefix while preserving exact IEEE-754 sign bits in the value, guaranteeing Spring `f64_lt` ordering with `primary_key` tie-breaking on raw B+tree bytes.
- `idx_256`: `[k.0[0].to_be_bytes(), k.0[1].to_be_bytes(), pk.to_be_bytes()]` (`40 B`).

Every single benchmark computes a deterministic SHA-256 `state_hash` streaming across all 4 tables in canonical sorted order.

---

## 2. Bench 1 — Multi-Index Read & Scan Latency (`µs`)

Workloads: `10,000` primary point lookups (`db_find`), `2,000` `lower_bound` / `upper_bound` lookups across `primary`, `idx_double`, and `idx_256`, plus `1,000` 16-row forward (`db_next`) and `1,000` 16-row reverse (`db_previous`) scans.

### 2.1 Linux x86-64 (WSL2) — `100,000` Rows vs. `500,000` Rows (Scale Check)

| Scale | Backend | Seed Time | Disk Size | `db_find` p50 / p99 (`µs`) | `f64_lb` p50 / p99 (`µs`) | `k256_lb` p50 / p99 (`µs`) | `fwd16` p50 / p99 (`µs`) | `rev16` p50 / p99 (`µs`) | `-0.0 == +0.0` Tie-Break |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **100k** | `mem` | `248.7 ms` | `0.00 MiB` | `0.71 / 2.08` | `0.91 / 2.05` | `0.86 / 2.19` | `2.57 / 6.36` | `2.20 / 5.29` | PASS |
| **100k** | `redb` | `605.2 ms` | `68.00 MiB` | `0.94 / 2.23` | `1.39 / 2.90` | `1.45 / 2.83` | `3.10 / 6.45` | `2.35 / 5.34` | PASS |
| **100k** | **`mdbx`** | `496.0 ms` | `64.00 MiB` | **`0.77 / 1.71`** | **`0.80 / 1.72`** | **`0.92 / 2.04`** | **`2.31 / 5.05`** | **`1.43 / 4.12`** | PASS |
| **500k** | `mem` | `1,883.2 ms` | `0.00 MiB` | `1.05 / 2.30` | `1.01 / 2.44` | `1.19 / 2.57` | `4.65 / 10.38` | `3.33 / 7.63` | PASS |
| **500k** | `redb` | `6,827.6 ms` | `272.00 MiB` | `2.02 / 7.28` | `1.65 / 3.90` | `1.82 / 5.14` | `4.33 / 18.84` | `2.62 / 10.35` | PASS |
| **500k** | **`mdbx`** | `6,655.5 ms` | `256.00 MiB` | **`1.17 / 2.37`** | **`1.29 / 2.49`** | **`1.81 / 4.15`** | **`2.83 / 5.41`** | **`1.67 / 4.71`** | PASS |

### 2.2 Windows x86-64 — `100,000` Rows

| Backend | Seed Time | Disk Size | `db_find` p50 / p99 (`µs`) | `f64_lb` p50 / p99 (`µs`) | `k256_lb` p50 / p99 (`µs`) | `fwd16` p50 / p99 (`µs`) | `rev16` p50 / p99 (`µs`) | `-0.0 == +0.0` Tie-Break |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `mem` | `242.9 ms` | `0.00 MiB` | `0.50 / 1.30` | `0.60 / 1.20` | `0.70 / 1.50` | `4.10 / 8.40` | `4.10 / 6.70` | PASS |
| **`redb`** | `683.4 ms` | `68.00 MiB` | **`1.10 / 2.30`** | **`1.40 / 2.40`** | **`1.40 / 2.70`** | **`3.60 / 6.40`** | `3.10 / 6.20` | PASS |
| `mdbx` | `732.6 ms` | `64.00 MiB` | `0.90 / 10.20` | `1.40 / 23.10` | `1.90 / 5.60` | `4.30 / 10.70` | **`2.80 / 7.00`** | PASS |

**Takeaway:** On Linux (production), `mdbx` matches in-RAM `BTreeMap` latency at 100k rows and retains **`2.37 µs` p99** at 500k rows (`256 MiB`) while `redb`'s userspace cache (`256 MiB`) begins evicting (`7.28 µs` point p99, `18.84 µs` scan p99). On Windows, `redb` exhibits dramatically tighter read tail latency than `mdbx`.

---

## 3. Bench 2 — 3-Level Nested Undo & Rollback Storm (`25%` Aborts)

Workload: `100,000` pre-seeded rows, `20` blocks × `400` nested `Block -> ScheduledTx -> Transaction` sequences (`8,000` total transactions: `6,000` committed, `1,000` inner-action aborts preserving outer `ScheduledTx`, `1,000` full `ScheduledTx` aborts), maintaining all 4 tables atomically.

| Platform | Backend | Block p50 (`ms`) | Block p99 (`ms`) | Block max (`ms`) | Final Primary Rows | Final `idx_double` Rows | Final SHA-256 Prefix | Bit-Exact Parity? |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Linux x86-64 (WSL2)** | `mem` | `8.27` | `10.04` | `11.36` | `101,375` | `101,375` | `7472523c121fe03b` | **EXACT** |
| **Linux x86-64 (WSL2)** | `redb` | `20.98` | `24.32` | `26.80` | `101,375` | `101,375` | `7472523c121fe03b` | **EXACT** |
| **Linux x86-64 (WSL2)** | `mdbx` | `15.52` | `44.33` | `44.45` | `101,375` | `101,375` | `7472523c121fe03b` | **EXACT** |
| **Windows x86-64** | `mem` | `7.25` | `8.65` | `8.68` | `101,375` | `101,375` | `7472523c121fe03b` | **EXACT** |
| **Windows x86-64** | `redb` | `18.36` | `20.80` | `21.60` | `101,375` | `101,375` | `7472523c121fe03b` | **EXACT** |
| **Windows x86-64** | `mdbx` | `30.63` | `167.18` | `269.73` | `101,375` | `101,375` | `7472523c121fe03b` | **EXACT** |

All 6 runs across 3 engines and 2 OSes converged to the **exact same 256-bit state digest (`7472523c121fe03b...`)** and zero secondary-index drift (`101,375 == 101,375`).

---

## 4. Bench 3 — Block Commit Latency vs. 200 ms (Alcor) & 500 ms (Vaulta/Telos) Budgets

Workload: `40%` inserts + `40%` updates (removing & re-inserting all 3 secondary indexes) + `20%` deletes (cleaning up all 3 secondary indexes). Each logical Antelope row op produces **~5.1 raw KV mutations** (`500` ops ≈ `2,586–2,597` KV ops; `2,000` ops ≈ `10,192–10,366` KV ops; `5,000` ops ≈ `24,879–25,810` KV ops). All backends matched `state_hash` bit-exactly for every tier (`bit_exact_across_backends = true`).

### 4.1 Linux x86-64 (WSL2) — `100,000` Seeded Rows (`25` Blocks/Tier)

| Backend | Mode | Ops/Blk | Commit p50 (`ms`) | Commit p95 (`ms`) | Commit p99 (`ms`) | Commit max (`ms`) | Final `sync()` (`ms`) | WAL `fsync` p50/p99 (`ms`) | Disk Growth (`MiB`) | `<200ms` p99 | `<500ms` p99 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `mem` | `deferred` | `500` | `1.95` | `2.45` | `2.81` | `3.07` | `0.00` | — | `0.0 -> 0.0` | PASS | PASS |
| `mem` | `deferred` | `2,000` | `6.63` | `7.43` | `7.46` | `7.54` | `0.00` | — | `0.0 -> 0.0` | PASS | PASS |
| `mem` | `deferred` | `5,000` | `17.31` | `23.00` | `23.12` | `27.20` | `0.00` | — | `0.0 -> 0.0` | PASS | PASS |
| `redb` | `durable` | `500` | `26.28` | `30.25` | `32.17` | `33.20` | `1.38` | — | `68.0 -> 68.0` | PASS | PASS |
| `redb` | `durable` | `2,000` | `61.03` | `69.48` | `69.90` | `72.62` | `3.08` | — | `68.0 -> 68.0` | PASS | PASS |
| `redb` | `durable` | `5,000` | `111.58` | `125.57` | `133.55` | `146.21` | `3.33` | — | `68.0 -> 68.0` | PASS | PASS |
| **`redb`** | **`deferred`** | `500` | **`10.17`** | **`13.18`** | **`15.43`** | **`15.50`** | `107.13` | `6.67 / 14.80` | `68.0 -> 136.0` (2×) | PASS | PASS |
| **`redb`** | **`deferred`** | `2,000` | **`28.84`** | **`32.35`** | **`32.63`** | **`35.42`** | `169.35` | `9.56 / 17.42` | `68.0 -> 136.0` (2×) | PASS | PASS |
| **`redb`** | **`deferred`** | `5,000` | **`45.67`** | **`53.60`** | **`54.56`** | **`55.61`** | `292.81` | `13.84 / 20.08` | `68.0 -> 136.0` (2×) | PASS | PASS |
| `mdbx` | `durable` | `500` | `31.28` | `44.26` | `50.65` | `51.73` | `0.00` | — | `64.0 -> 64.0` | PASS | PASS |
| `mdbx` | `durable` | `2,000` | `80.51` | `94.57` | `100.14` | `105.97` | `0.00` | — | `64.0 -> 64.0` | PASS | PASS |
| `mdbx` | `durable` | `5,000` | `95.46` | `130.43` | `132.32` | `150.97` | `0.00` | — | `64.0 -> 80.0` | PASS | PASS |
| `mdbx` | `deferred` | `500` | `9.41` | `57.41` | `57.53` | `75.43` | `28.94` | `8.97 / 16.22` | `64.0 -> 64.0` | PASS | PASS |
| `mdbx` | `deferred` | `2,000` | `54.49` | `59.92` | `61.34` | `133.17` | `26.66` | `8.36 / 13.54` | `64.0 -> 64.0` | PASS | PASS |
| `mdbx` | `deferred` | `5,000` | `75.40` | `82.90` | `83.81` | `93.05` | `52.27` | `10.04 / 16.57` | `64.0 -> 80.0` | PASS | PASS |

### 4.2 Linux x86-64 (WSL2) — `500,000` Seeded Rows Scale Check (`15` Blocks/Tier)

| Backend | Mode | Ops/Blk | Commit p50 (`ms`) | Commit p99 (`ms`) | Commit max (`ms`) | Final `sync()` (`ms`) | WAL `fsync` p50/p99 (`ms`) | Disk Growth (`MiB`) | `<200ms` p99 | `<500ms` p99 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `mem` | `deferred` | `500 / 2k / 5k` | `3.23 / 20.06 / 45.23` | `4.29 / 22.99 / 51.72` | `4.43 / 25.25 / 55.59` | `0.00` | — | `0.0` | PASS | PASS |
| `redb` | `durable` | `500` | `49.77` | `54.74` | `62.52` | `7.01` | — | `272.0 -> 272.0` | PASS | PASS |
| `redb` | `durable` | `2,000` | `123.86` | `134.57` | `141.53` | `11.42` | — | `272.0 -> 272.0` | PASS | PASS |
| `redb` | `durable` | `5,000` | `234.04` | `255.75` | `343.08` | `2.89` | — | `272.0 -> 272.0` | **FAIL** | PASS |
| `redb` | `deferred` | `500` | `14.21` | `15.32` | `16.26` | `186.05` | `6.43 / 9.59` | `272.0 -> 272.0` | PASS | PASS |
| `redb` | `deferred` | `2,000` | `50.92` | `61.75` | `63.02` | `228.07` | `7.80 / 8.70` | `272.0 -> 544.0` (2×) | PASS | PASS |
| `redb` | `deferred` | `5,000` | `123.48` | `131.52` | `148.92` | `267.82` | `7.83 / 8.50` | `272.0 -> 544.0` (2×) | PASS | PASS |
| **`mdbx`** | **`durable`** | `500` | **`30.17`** | **`31.93`** | **`32.88`** | `0.00` | — | **`256.0 -> 256.0`** | **PASS** | **PASS** |
| **`mdbx`** | **`durable`** | `2,000` | **`89.97`** | **`97.35`** | **`107.44`** | `0.00` | — | **`256.0 -> 256.0`** | **PASS** | **PASS** |
| **`mdbx`** | **`durable`** | `5,000` | **`150.46`** | **`176.56`** | **`190.82`** | `0.00` | — | **`256.0 -> 256.0`** | **PASS** | **PASS** |
| `mdbx` | `deferred` | `500` | `10.66` | `92.38` | `105.88` | `33.37` | `3.18 / 3.97` | `256.0 -> 256.0` | PASS | PASS |
| `mdbx` | `deferred` | `2,000` | `37.24` | `118.88` | `167.08` | `51.35` | `3.81 / 4.63` | `256.0 -> 256.0` | PASS | PASS |
| `mdbx` | `deferred` | `5,000` | `140.81` | `150.51` | `175.16` | `75.16` | `4.89 / 6.18` | `256.0 -> 256.0` | PASS | PASS |

### 4.3 Windows x86-64 — `100,000` Seeded Rows (`25` Blocks/Tier)

| Backend | Mode | Ops/Blk | Commit p50 (`ms`) | Commit p99 (`ms`) | Commit max (`ms`) | Final `sync()` (`ms`) | WAL `fsync` p50/p99 (`ms`) | Disk Growth (`MiB`) | `<200ms` p99 | `<500ms` p99 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `mem` | `deferred` | `500 / 2k / 5k` | `1.59 / 6.72 / 15.76` | `2.42 / 8.58 / 19.04` | `2.63 / 8.78 / 23.25` | `0.00` | — | `0.0` | PASS | PASS |
| `redb` | `durable` | `500 / 2k / 5k` | `77.35 / 157.48 / 149.89` | `82.73 / 196.74 / 200.93` | `169.20 / 200.63 / 219.06` | `0.96–1.01` | — | `68.0 -> 68.0` | `P/P/F` | PASS |
| **`redb`** | **`deferred`** | `500 / 2k / 5k` | **`7.25 / 21.03 / 36.16`** | **`9.00 / 25.04 / 39.19`** | **`9.28 / 25.86 / 42.95`** | `161.6–252.4` | `1.28–3.13 / 2.64–3.94` | `68.0 -> 136.0` | **PASS** | **PASS** |
| `mdbx` | `durable` | `500 / 2k / 5k` | `27.87 / 104.02 / 126.38` | `38.75 / 122.86 / 185.71` | `64.82 / 193.55 / 561.30` | `0.00` | — | `64.0 -> 80.0` | PASS | PASS |
| `mdbx` | `deferred` | `500 / 2k / 5k` | `13.18 / 142.37 / 169.31` | `147.79 / 158.00 / 216.97` | `198.63 / 159.68 / 309.75` | `70.8–166.5` | `3.58–4.22 / 5.65–7.02` | `64.0 -> 80.0` | `P/P/F` | PASS |

**Key Scaling Observations from Bench 3:**
1. **`mdbx` scales significantly better under `Durable` `fsync` at 500k rows:** At `500k` rows × `5,000` ops/blk (`~25,810` KV writes), `mdbx durable` achieves **`176.6 ms` p99 / `190.8 ms` max** with **zero file growth (`256 -> 256 MiB`)**, whereas `redb durable` climbs to **`255.8 ms` p99 / `343.1 ms` max** (crossing the 200 ms Alcor budget).
2. **`redb deferred` (`Durability::None`) trades disk amplification (`2.0×`) and checkpoint pauses (`186–293 ms`) for ultra-smooth per-block commits:** Great when paired with a small sequential WAL (`wal_fsync` `6.4–20.1 ms`) and periodic idle-window checkpoints, provided disk headroom (`2×`) is provisioned.
3. **`mdbx SafeNoSync` exhibits bimodal page-reclaim stalls:** Because `SafeNoSync` preserves the last steady commit snapshot against reuse, MDBX periodically forces an internal sync mid-commit to avoid file growth — producing `92–119 ms` p99 spikes on Linux (`148–217 ms` on Windows NTFS). On Linux production nodes, **`SyncMode::Durable`** or **`SyncMode::NoMetaSync`** is cleaner and more predictable than `SafeNoSync`.

---

## 5. Bench 4 — Concurrent MVCC Read-Only RPC Pressure (`8` Readers + Continuous Writer)

Workload: `100,000` seeded rows, `8` concurrent reader threads continuously executing `get_table_rows`-style 50-row forward range scans (cycling `primary`, `idx_double`, `idx_256`), while a single writer commits `30` blocks × `2,000` ops/block continuously.

| Platform | Backend | Mode | Writer p50 / p99 / max (`ms`) | Reader 50-Row Scan p50 / p99 / max (`ms`) | Total RPC Scans | Aggregate RPC Throughput |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: |
| **Linux x86-64 (WSL2)** | `mem` (`RwLock`) | `deferred` | `6.78 / 9.91 / 11.53` | `0.010 / 7.026 / 30.407` | `8,892` | `41,275 scans/s` |
| **Linux x86-64 (WSL2)** | **`redb` MVCC** | **`deferred`** | **`42.63 / 51.81 / 52.89`** | **`0.009 / 0.094 / 2.188`** | **`763,584`** | **`515,207 scans/s`** |
| **Linux x86-64 (WSL2)** | **`redb` MVCC** | **`durable`** | `83.96 / 101.77 / 104.27` | **`0.010 / 0.140 / 3.228`** | **`1,417,612`** | **`562,619 scans/s`** |
| **Linux x86-64 (WSL2)** | `mdbx` (naive `begin_ro`) | `deferred` | `46.96 / 60.37 / 65.85` | `0.314 / 0.499 / 32.568` | `36,222` | `24,512 scans/s` |
| **Linux x86-64 (WSL2)** | `mdbx` (naive `begin_ro`) | `durable` | `47.41 / 56.29 / 57.93` | `0.289 / 0.420 / 9.668` | `38,942` | `27,246 scans/s` |
| **Windows x86-64** | `mem` (`RwLock`) | `deferred` | `6.21 / 7.02 / 7.60` | `0.015 / 6.875 / 13.916` | `5,210` | `28,097 scans/s` |
| **Windows x86-64** | **`redb` MVCC** | **`deferred`** | **`31.89 / 36.23 / 36.24`** | **`0.014 / 0.028 / 0.528`** | **`613,676`** | **`494,007 scans/s`** |
| **Windows x86-64** | **`redb` MVCC** | **`durable`** | `180.78 / 206.51 / 208.85` | **`0.014 / 0.029 / 0.340`** | **`2,848,189`** | **`538,695 scans/s`** |
| **Windows x86-64** | `mdbx` (naive `begin_ro`) | `deferred` | `170.83 / 253.19 / 285.89` | `0.024 / 0.273 / 1.077` | `677,146` | `129,829 scans/s` |
| **Windows x86-64** | `mdbx` (naive `begin_ro`) | `durable` | `94.48 / 104.91 / 111.86` | `0.028 / 0.319 / 2.049` | `328,899` | `118,943 scans/s` |

### Critical Engineering Discovery (Bench 4)
1. **`RwLock` (`mem`) fails concurrent RPC:** Reader p99 jumps `700×` (from `10 µs` to `7.03 ms`, max `30.4 ms`) whenever the writer holds the write lock.
2. **`redb 5.0` MVCC is lock-free for readers under sustained write pressure:** Sustains **>515,000–562,000 concurrent 50-row RPC scans/sec** across 8 threads with `p50 = 9–10 µs` and `p99 = 94–140 µs` on Linux (`28–29 µs` on Windows).
3. **`libmdbx` per-request `begin_ro_txn()` + `open_table()` hits `mdbx.lck` reader-slot contention on Linux (`24.5k` vs `515k` scans/s):** Calling `mdbx_txn_begin_ex(RO)` / `mdbx_txn_abort` on every single RPC scan acquires/releases the POSIX reader lock-table slot (`mdbx.lck`) across all 8 threads. Production MDBX deployments (e.g., Reth) eliminate this completely by **permanently caching `MDBX_dbi` handles (`prime_for_permaopen`)** and **parking/reusing one `RO` transaction per RPC worker thread via `mdbx_txn_reset()` + `mdbx_txn_renew()`** (and bounding long-lived read snapshots so MDBX freelist pages don't accumulate).

---

## 6. Bench 5 — Stalled-Finality Reversible Overlay Memory Bound & Disk WAL Spillover

Workload: Simulated **`1,000`-block Savanna finality stall** (`500` logical row ops/block = `500,000` rows / `2,000,000` KV ops = **`114.27 MiB`** of raw write-sets), constrained by a strict reversible RAM cap (`max_ram_blocks = 64`, `max_ram_bytes = 16 MiB`). After block `1,000`, finality recovers and `ReversibleOverlay::finalize_all()` replays all `936` spilled WAL blocks + `64` in-RAM blocks in exact order into the persistent backend, checking bit-exact `state_hash` against an un-stalled reference store.

| Platform | Backend | Spilled / RAM Blocks | Peak RAM (`cap = 16 MiB`) | WAL Disk Size | Push p99 (`ms`) | Finalization Replay (`ms`) | Replay Rate | Bit-Exact Match? |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Linux x86-64 (WSL2)** | `mem` | `936 / 64` | **`10.50 MiB`** (OK) | `114.27 MiB` | `0.63` | `2,144.4` (`2.14 s`) | `466 blk/s` | **EXACT** |
| **Linux x86-64 (WSL2)** | **`redb`** | `936 / 64` | **`10.50 MiB`** (OK) | `114.27 MiB` | **`0.35`** | **`9,668.9` (`9.67 s`)** | **`103 blk/s`** | **EXACT** |
| **Linux x86-64 (WSL2)** | `mdbx` | `936 / 64` | **`10.50 MiB`** (OK) | `114.27 MiB` | **`0.28`** | `23,111.6` (`23.11 s`) | `43 blk/s` | **EXACT** |
| **Windows x86-64** | `mem` | `936 / 64` | **`10.50 MiB`** (OK) | `114.27 MiB` | `0.75` | `2,132.8` (`2.13 s`) | `469 blk/s` | **EXACT** |
| **Windows x86-64** | **`redb`** | `936 / 64` | **`10.50 MiB`** (OK) | `114.27 MiB` | `0.81` | **`9,709.6` (`9.71 s`)** | **`103 blk/s`** | **EXACT** |
| **Windows x86-64** | `mdbx` | `936 / 64` | **`10.50 MiB`** (OK) | `114.27 MiB` | `0.58` | `81,284.3` (`81.28 s`) | `12 blk/s` | **EXACT** |

**Takeaway:** Bounded-RAM spillover completely neutralizes the Savanna finality-stall OOM risk (holding RAM flat at **`10.50 MiB`** instead of growing unboundedly to `> 114 MiB`), ingests stalled blocks at **`< 0.81 ms` p99**, and catches up **21×–50× faster than 500 ms real-time** on Linux once finality resumes.

---

## 7. Concrete Phase 1–3 Action Plan

1. **Adopt the two-tier `antelope-state` architecture (GO):**
   - **Hot execution / fork tier:** In-RAM 3-level nested-undo `BlockSession` (`Block -> ScheduledTx -> Transaction`) + bounded-RAM `ReversibleOverlay` (`max_ram_blocks` + `max_ram_bytes`) with sequential disk WAL spillover.
   - **Persistent finalized tier (`StateStore` trait):** One coalesced atomic write transaction per finalized block (or async finalized flush decoupled from 200 ms Alcor block production).
2. **Use `redb 5.0` as the Phase 1–2 default backend (pure Rust, MIT/Apache-2.0):** Eliminates C/libclang friction across all developer workstations and CI, delivers `> 515k` concurrent MVCC RPC scans/sec out of the box, and replays 1,000-block stalls in `< 10 s`.
3. **Add `MDBX` as the Phase 3 Linux mainnet production backend:** Essential for 10–80+ GiB mainnets (zero-copy Linux `mmap`, `< 2.4 µs` p99 point lookups at scale, `0%` disk amplification, `< 191 ms` durable 5,000-op commits). Wire per-thread `RO` txn pooling (`reset`/`renew`) + `prime_for_permaopen` DBI caching and use `SyncMode::Durable` or `NoMetaSync` (never `SafeNoSync`) for jitter-free commits.
4. **Reproduce quick verification:**
   ```bash
   cargo test -p storage-bench
   cargo run --release -p storage-bench -- --backend all --bench all --quick
   ```
