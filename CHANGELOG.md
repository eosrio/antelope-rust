# Changelog

All notable changes to **`antelope-rust`** are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed

- A chain that lost finality for so long that every producer paused (`max_reversible_blocks`, `production_pause_vote_timeout_ms`) now starts again by itself once enough finalizers are back (`#293`). A producer paused by either gate still makes a block without mempool transactions when more than a whole turn has passed without a block on its chain, or when the block would carry a newer QC than the head, so finalizers have a recent block to vote on. `POST /v1/producer/pause`, `max_irreversible_block_age`, the `enable_stale_production` latch, and explicit-slot production are unchanged.

## [0.2.0-beta.11] - 2026-12-31

This release enables `[http].enable_account_queries = true` (`POST /v1/chain/get_accounts_by_authorizers`) on legacy DPoS followers with seamless handoff into Savanna and clearer legacy startup config errors (`#296`, closes `#294`), adds Spring-compatible opt-in `POST /v1/chain/get_transaction_status` finality tracking across both Savanna and legacy DPoS with estimated storage-budget accounting (`#297`, `#298`, closes `#295`), and shrinks `HostError` and host-dispatch `Result` to `<= 32` bytes with a compile-time layout guard (`#186`).

### Upgrade & Operator Notes

- **Drop-in upgrade from `v0.2.0-beta.10`:** No storage format changes were introduced. Legacy DPoS followers can now leave `[http].enable_account_queries = true` enabled cleanly across startup and the live Savanna handoff (`#296`).
- **Opt-in `POST /v1/chain/get_transaction_status` & rollback (`#297`, `#298`, closes `#295`):**
  - Enable on any node role (including block producers and `[http].read_mode = "irreversible"`) by setting `[http].transaction_finality_status_max_storage_size_gb = 1` (or higher; `0` disables the endpoint with `404` and omits it from `/v1/node/get_supported_apis`), with optional `transaction_finality_status_success_duration_sec` (default `180`) and `transaction_finality_status_failure_duration_sec` (default `180`).
  - **Rollback:** `v0.2.0-beta.10` and earlier enforce `deny_unknown_fields` on `[http]`, so remove all `transaction_finality_status_*` keys from `node-config.toml` before rolling back to `v0.2.0-beta.10` or earlier.

### Features

- Legacy DPoS followers now support `[http].enable_account_queries = true` (`--enable-account-queries` / `POST /v1/chain/get_accounts_by_authorizers`), serving finalized (LIB) authorizer queries off-writer with fail-closed `503` seeding and finality-stall buffer bounds, live updates on legacy LIB advancement without leaking abandoned forks, and seamless handoff into Savanna with zero missed or double-applied finalized blocks (`#296`, closes `#294`).
- Spring-compatible `POST /v1/chain/get_transaction_status` and in-memory transaction finality status tracking (`#297`, `#298`, closes `#295`): opt-in via `[http].transaction_finality_status_max_storage_size_gb` (`--transaction-finality-status-max-storage-size-gb`, default `0` = off), `transaction_finality_status_success_duration_sec` (`--transaction-finality-status-success-duration-sec`, default `180`), and `transaction_finality_status_failure_duration_sec` (`--transaction-finality-status-failure-duration-sec`, default `180`), permitted on any node role and `[http].read_mode`. Serves status lookups off the chain writer (`RwLock`-backed `TrxFinalityStatusTracker`) across both Savanna and legacy DPoS (retaining tracked state seamlessly across the live Savanna handoff), derives exact Spring states (`LOCALLY_APPLIED`, `IN_BLOCK`, `IRREVERSIBLE`, `FORKED_OUT`, `FAILED`, `UNKNOWN`) and wire fields (preserving `block_*` on `FORKED_OUT` and expired-after-forked-out `FAILED` while omitting them on `LOCALLY_APPLIED`, expired-while-speculative `FAILED`, and `UNKNOWN`), enforces strict Spring request body/ID validation (`400` `3200006`), sweeps expired entries by success/failure duration, and evicts oldest block groups down to 90% under storage pressure. The storage budget counts an estimated 448 bytes per tracked transaction and covers all tracked state including while no blocks arrive; real memory use can briefly exceed the budget while the hash table grows, so leave headroom.

### Changed

- Legacy DPoS startup validation (`ensure_legacy_follower_config`) now names the exact enabled offending configuration option(s) (such as `[producer].names`, `[http].enable_producer_api`, finalizer keys, `[ha_mesh]`, `[deep_api]`, `[wormdb]`, `[node].state_commitment_hook`, and `[light_webtransport]`) instead of emitting a generic rejection message (`#296`, `#294`).

### Performance

- Boxed cold `HostError` payloads (`PrivilegedRequired`, `ProtocolFeatureInactive`) and added a 64-bit compile-time size assertion so `HostError` and `Result<Option<u64>, HostError>` stay `<= 32` bytes across host-call dispatch, with unchanged error conditions and messages (`#186`).

## [0.2.0-beta.10] - 2026-12-30

This release lowers per-action WASM and host-call overhead by executing short (1–64 byte) `memcpy`, `memmove`, and `memset` calls inside the contract module (`#282`) and reducing deadline clock reads on cheap host calls during local block production and speculative execution (`#287`), fixes HTTP API acceptance and block formatting for wire-form post-quantum signatures (`#290`, closes `#286`), and keeps the build clean on Rust 1.101 Clippy (`#289`).

### Upgrade & Operator Notes

- **Drop-in upgrade and clean rollback from `v0.2.0-beta.9`:** No new `node-config.toml` keys or storage format changes were introduced in this release.
- **One-time compiled contract cache rebuild (`#282`):** Because the WASM frontend rewriter now inlines short (1–64 byte) `memcpy`, `memmove`, and `memset` calls inside contract modules, cached `.aclr` compiled contract artifacts are invalidated by the rewriter fingerprint and rebuilt automatically on first use after upgrading. No manual cache purge is required.
- **Pre-release public-network replay gate (`#282`):** Verified with zero snapshot diffs (25/25 Spring v8 canonical sections matched, byte-identical exports across `winch`, `cranelift`, and `tiered`) against independent Spring v8 snapshots across both **Vaulta mainnet** (`538,637,628` → `538,659,250`: 21,622 blocks, 64,350 txs, 512,118 actions, plus 2,000-block `lockstep` `wasmi == Winch` with 0 divergences) and **WAX mainnet** (`474,301,039` → `474,322,603`: 21,564 blocks, 588,152 txs, 1,695,300 actions).

### Fixed

- HTTP API transaction submission and block formatting now accept and emit wire-form post-quantum signatures (`SIG_MLDSA_`, `SIG_MLDSA65_`, `SIG_FNDSA512_`, `SIG_FNDSA1024_`, `SIG_LMS_` carrying the 32-byte `key_hint`, `#290`, closes `#286`). Raw hintless PQ signature strings remain rejected with HTTP `400` / `3010010` (`packed_transaction_type_exception`), and PQ signatures returned by `get_block` now round-trip back through `push_transaction`, `send_transaction`, and `send_transaction2`.
- Satisfied Rust 1.101 Clippy lints in the P2P peer read loop (`#289`).

### Performance

- Short `memcpy`, `memmove`, and `memset` calls (1 to 64 bytes, in bounds, not overlapping) now run inside the contract module instead of crossing into the host; every other call still goes to the host import (`#282`). Results and traps are unchanged. Cached compiled contracts are rebuilt once after the upgrade.
- Host functions that read tables, action data or the time, assert, or check authorization now read the deadline clock on the first call of an action and then on every 16th; host functions that write state or notify accounts still read it on every call (`#287`). `memcpy`, `memmove`, `memset`, and `memcmp` calls of up to 4 KiB leave the deadline to the engine's epoch interruption. Local block production and speculative execution only: block validation is unchanged.

## [0.2.0-beta.9] - 2026-12-24

This release adds Spring-compatible opt-in `POST /v1/chain/send_transaction2` transaction retry (`retry_trx` / `retry_trx_num_blocks`) across both Savanna and legacy DPoS writers, ends full blocks early during block production once remaining CPU or NET drops below Spring's default thresholds, adds per-chain opt-in Tron `TR` wallet keys (`PUB_TR_` / `SIG_TR_`), and introduces an experimental opt-in pure-Rust `fast-mldsa` verification backend (`fast-ml-dsa 0.1.1`, compiled off by default). Block-exhaustion early termination applies to every producing node by default; transaction retry, `TR` keys, and `fast-mldsa` default to off.

### Upgrade & Operator Notes

- **Opt-in `send_transaction2` transaction retry & reverse-proxy timeouts (`#285`, closes `#284`):**
  - Enable on **non-producing** API nodes (`read_mode` != `"irreversible"`) by setting `[http].transaction_retry_max_storage_size_gb = 1` (or higher; `0` disables the feature and is permitted on producers).
  - **Reverse-proxy guidance:** Disconnecting or closing an HTTP retry request untracks the entry and stops further re-broadcasts so disconnected clients cannot pin waiter slots. Behind a reverse proxy, set upstream read/idle timeouts above `transaction_retry_max_expiration_sec + transaction_retry_included_stall_timeout_sec + 15 s` (**`> 435 s`** at default settings for wait-for-LIB holds) and leave `transaction_retry_max_waiters_per_ip = 0` so all proxied clients do not share a single proxy-IP bucket.
  - **Rollback:** `v0.2.0-beta.8` and earlier enforce `deny_unknown_fields` on `[http]`, so remove all `transaction_retry_*` keys from `node-config.toml` before rolling back to `v0.2.0-beta.8`.
- **Block-exhaustion early termination & rollback (`#283`, closes `#281`):** Every producing node now applies Spring's defaults (`max_block_cpu_usage_threshold_us = 5000`, `max_block_net_usage_threshold_bytes = 1024`; `0` disables either). Local production only; block validation and billing are unchanged. Because `v0.2.0-beta.8` and earlier reject unknown `[producer]` keys, remove both lines from `node-config.toml` before rolling back.
- **Per-chain `TR` key type (`#276`):** No shipped spec enables `"TR"`. Adding `"TR"` to a running chain's `[extensions].key_types` enables `PUB_TR_` / `SIG_TR_` in authorities and transaction signatures; host functions that take keys (`recover_key`, `assert_recover_key`, `check_transaction_authorization`, `check_permission_authorization`, `set_proposed_producers`) now require the chain spec to name the key type and remain genesis-only for `TR` unless `protocol_state.num_supported_key_types` is raised. See [`docs/tron-keys.md`](docs/tron-keys.md).
- **Experimental opt-in `fast-mldsa` (`#280`, part of `#265`):** The Cargo feature `fast-mldsa` is **off by default**. Standard release binaries remain on pure-Rust `ml-dsa 0.1.2`. Operators testing `fast-mldsa` on Linux x86-64 can combine `--features fast-mldsa,native-mldsa` to run off-thread shadow comparison against `pq-code-package/mldsa-native`.

### Known Limitations

- **`send_transaction2` `retry_trx` deliberate differences from Spring (`#285`):** Duplicate tracked IDs return immediate `409` `tx_duplicate` (`3040008`) instead of dropping the first callback; `transaction_retry_max_storage_size_gb = 0` is allowed on producers; LIB and wall-clock `3040005` `expired_tx_exception` apply strictly to unseen entries (already-included entries use `transaction_retry_included_stall_timeout_sec` and return HTTP `408` `deadline_exception` naming the reversible block); client disconnects (including TCP write half-close `FIN`) untrack the entry; and multi-block apply batches format traces against post-batch state.
- **Unmeasured opt-in runtime controls:** `[producer].speculative_pending_writes` (`#263`), `[storage].evict_sealed_page_cache` (`#261`, `#257`), and `[node].allocator_trim_enabled` (`#260`) remain opt-in (`default = false`) and unmeasured under live production load.
- **ML-DSA verification backends (`#265`):** Default builds remain pure-Rust `ml-dsa 0.1.2`; `fast-mldsa` (`fast-ml-dsa 0.1.1`) and Stage 1 `native-mldsa` (`pq-code-package/mldsa-native` `v2.1.0`, Linux x86-64 GNU shadow-only) remain opt-in; ARM64 NEON is not yet exercised in CI.
- **Chains still on legacy DPoS (before the Savanna switch):** The node does not produce legacy DPoS blocks.

### Features

- Spring-compatible `POST /v1/chain/send_transaction2` transaction retry (`retry_trx` / `retry_trx_num_blocks`, `#285`, closes `#284`): opt-in via `[http].transaction_retry_max_storage_size_gb` (`--transaction-retry-max-storage-size-gb`, default `0` = off), `transaction_retry_interval_sec` (`--transaction-retry-interval-sec`, default `20`, minimum `20` when enabled), `transaction_retry_max_expiration_sec` (`--transaction-retry-max-expiration-sec`, default `120`, must be `> interval` when enabled), `transaction_retry_included_stall_timeout_sec` (`--transaction-retry-included-stall-timeout-sec`, default `300`, minimum `30` when enabled), `transaction_retry_max_waiters` (`--transaction-retry-max-waiters`, default `1024`, minimum `1` when enabled), and `transaction_retry_max_waiters_per_ip` (`--transaction-retry-max-waiters-per-ip`, default `0` = disabled / bounded by `transaction_retry_max_waiters`; opt-in for direct non-proxied deployments). Companion bounds and producer / `[http].read_mode = "irreversible"` startup refusals apply only when `transaction_retry_max_storage_size_gb > 0` (`0` is treated as disabled and permitted on producer nodes). Acquires global and per-IP async waiter slots before speculative execution, tracking, or gossip (returning `500` `tx_resource_exhaustion` on saturation with zero side effects), holds `retry_trx = true` requests asynchronously off the blocking worker pool and outside `max_concurrent_requests`, formats `{ transaction_id, processed }` against live state ABIs on block application across both Savanna and legacy DPoS writers (post-batch state on multi-block apply batches), resets rolled-back entries on fork switches with Spring's 10 s settle grace, re-broadcasts unseen transactions over P2P after `transaction_retry_interval_sec`, expires **unseen** entries on LIB timestamp or a 30 s wall-clock grace (`3040005` `expired_tx_exception`) while timing out **already-included** entries only after `transaction_retry_included_stall_timeout_sec` with HTTP `408` `deadline_exception` naming the reversible block (never `3040005`), rejects duplicate tracked IDs immediately with `409` `tx_duplicate` (`3040008`) instead of hanging, automatically untracks abandoned waiters (client disconnect, timeout, shutdown, or late-reply, while still relaying late-accepted signed transactions), and exports `antelope_trx_retry_*` Prometheus metrics.
- Experimental opt-in `fast-mldsa` verification backend (`fast-ml-dsa = "=0.1.1"`, off by default, `#280`, part of `#265`): pure Rust with zero C/assembly FFI, zero heap allocations, and runtime-dispatched AVX-512 / AVX2 / NEON / scalar verification across Linux, Windows, macOS, ARM64 (NEON is not yet exercised in CI), and `wasm32-unknown-unknown` (CI Linux x86-64 release benchmarks measure `7.63×–8.11×` faster verification on short valid messages and `1.96×–2.75×` on 64 KiB messages over `ml-dsa 0.1.2`). Default builds remain on `ml-dsa 0.1.2` (which also continues to back key generation and signing), and provisional `native-mldsa` remains intact and composable (`--features fast-mldsa,native-mldsa`, where `fast-mldsa` is the deciding verifier and `native-mldsa` runs off-thread shadow checks).
- `TR` key type for Tron wallets (TronLink `signMessageV2`, `#276`): accounts can hold `PUB_TR_` keys and sign transactions with `SIG_TR_` signatures on chains that name `TR` in `[extensions].key_types`. Only genesis (`genesis.rs`) sets `protocol_state.num_supported_key_types = 11`: adding `"TR"` to a running chain's spec accepts `TR` keys in authorities and transaction signatures, whereas host functions (`recover_key`, `assert_recover_key`, `check_transaction_authorization`, `check_permission_authorization`, `set_proposed_producers`) remain genesis-only unless `protocol_state.num_supported_key_types` is raised. No shipped spec names it. See [`docs/tron-keys.md`](docs/tron-keys.md).

### Changed

- Host functions that take keys (`recover_key`, `assert_recover_key`, `check_transaction_authorization`, `check_permission_authorization`, `set_proposed_producers`) now require the chain spec to name a key type, as well as its tag being below `num_supported_key_types` (`#276`). On `specs/pq-devnet.toml` they now refuse `EM` and `ED` keys, which its spec does not name.

### Fixed

- Block production now ends a full block early, as Spring does (`#283`, closes `#281`). When a transaction could not fit in the block being produced (stopped by the block CPU limit, or needing more NET than the block has left) and the block has less CPU or NET left than a threshold, no further transaction is started in it: the ones left stay in the mempool for the next block. Before, every waiting transaction was started and stopped in turn until the production deadline, so full blocks were finished only at their block time. Two new `[producer]` settings carry Spring's names and defaults: `max_block_cpu_usage_threshold_us` (default `5000`, must be below one block interval) and `max_block_net_usage_threshold_bytes` (default `1024`); `0` disables either. With more than both thresholds left a smaller transaction may still fit, so production goes on, and a priority lane attempt stopped by the lane's own cap never ends the block. Local production only: block validation, billing and subjective billing are unchanged.

## [0.2.0-beta.8] - 2026-12-22

This release fixes compiled-engine WASM deadline timing and CPU-limit classification during block production, adds the opt-in producer priority lane (Phase 1), enables per-chain opt-in `p256_verify` with WebAuthn high-`s` support, completes four Spring HTTP API JSON/integer parity updates, and adds opt-in Stage 1 `native-mldsa` differential shadow verification (compiled off by default). The priority lane, `p256_verify`, and `native-mldsa` are off by default. The HTTP parsing changes and the two CPU-limit fixes apply to every node; read the upgrade notes before updating API clients.

### Upgrade & Operator Notes

- **HTTP JSON client compatibility (`#268`, `#269`, `#271`, `#273`):**
  - Transaction submission endpoints now use Spring integer conversions, require `expiration` as a UTC ISO-8601 string (not Unix seconds or `null`), and require `compression` alongside `packed_trx` (`#271`).
  - `POST /v1/producer/update_runtime_options` now converts Spring fields to 32-bit integers before validation (for example, `max_transaction_time: 4294967295` wraps to `-1` / unlimited), preserves the offending unknown or duplicate key name in HTTP `400` / `3200006` details, and returns HTTP `400` for an empty body or `{}` instead of succeeding as a no-op (`#273`).
  - Chain read endpoints honor Spring FC boolean conversions on eight query flags and reject malformed values with `invalid_http_request` instead of silently defaulting to `false` (`#268`); `POST /v1/chain/get_block_info` parses `block_num` as Spring `uint32_t` without accepting block IDs or `block_num_or_id` (`#269`).
- **Opt-in producer priority lane & rollback (`#264`):** `[producer.priority_lane]` in `node-config.toml` defaults to off and affects local block production only (validation, P2P relay, and API admission are unchanged). Because `v0.2.0-beta.7` enforces `deny_unknown_fields` on `[producer]` and has no `priority_lane` section, remove `[producer.priority_lane]` before rolling back to `v0.2.0-beta.7` or earlier. See [`docs/priority-lane.md`](docs/priority-lane.md).
- **Per-chain `p256_verify` rollout & rollback (`#275`):** Adding `"p256_verify"` to `[extensions].custom_intrinsics` is a consensus change. `v0.2.0-beta.7` and earlier refuse any contract that imports `p256_verify` on every spec, so every validating node must run `v0.2.0-beta.8` or later with the matching spec before any contract using `p256_verify` is deployed, and nodes must not roll back below `v0.2.0-beta.8` afterwards. See [`docs/p256-verify.md`](docs/p256-verify.md).
- **Opt-in Stage 1 `native-mldsa` shadow verification (`#270`, `#274`, closes `#272`, part of `#265`):** The Cargo feature `native-mldsa` is **off by default** and compiles only on Linux x86-64 GNU (`gcc` + GNU `as`). In Stage 1, pure-Rust `ml-dsa 0.1.2` remains the sole deciding verifier while `pq-code-package/mldsa-native` `v2.1.0` runs off-thread for differential shadow comparison. Because shadow enqueue adds calling-thread overhead, Stage 1 shadow builds are intended strictly for **non-producing** Linux x86-64 nodes until production soak completes.
- **Rollback note for `[http].light_proof_cache_blocks = 0`:** Setting `light_proof_cache_blocks = 0` (introduced in `v0.2.0-beta.7`) is rejected by `v0.2.0-beta.6` (which required `1..=100000`). Remove that line before rolling back to `v0.2.0-beta.6` or earlier.

### Known Limitations

- **Unmeasured opt-in runtime controls:** `[producer].speculative_pending_writes` (`#263`), `[storage].evict_sealed_page_cache` (`#261`, `#257`), and `[node].allocator_trim_enabled` (`#260`) remain opt-in (`default = false`) and unmeasured under live production load.
- **Stage 1 `native-mldsa` (`#265`):** Opt-in shadow mode only (not yet deciding verifier); Linux x86-64 GNU only; default builds remain 100% pure-Rust `ml-dsa 0.1.2`.
- **Producer runtime options (`#273`):** `max_transaction_time: 0` and negative `subjective_cpu_leeway_us` remain rejected at apply time (deliberate safer difference from Spring; open for review).
- **Chains still on legacy DPoS (before the Savanna switch):**
  - The node does not produce legacy DPoS blocks.
- **Transactions, on every chain:**
  - `[http].read_mode = "speculative"` remains not recommended on producing or HA standby nodes, and on producing nodes it keeps pending writes regardless of `[producer].speculative_pending_writes`. A dependent of a transaction queued through full-block fallback is still rejected until its predecessor lands in a block (`#254`, `#263`).
  - **Deliberate difference from Spring (`#250`, `#237`):** subjective CPU billing excludes paused cold-compile windows (whereas Spring bills raw `trace->elapsed` including cold compilation), so a contract's first uncached run after a restart or `setcode` does not lock out the first caller.

### Features

- Opt-in producer priority lane, Phase 1 (`[producer.priority_lane]`, [`docs/priority-lane.md`](docs/priority-lane.md), `#264`): a producer orders the blocks it produces by `(contract, action)` rules read from one contract's `priorules` table. Lifted transactions go first within bounded CPU and NET shares (at most 50% each, also bounded by remaining wall time to the production deadline, undone attempts included) and a per-transaction CPU cap (`max_trx_cpu_us >= 500`). Any lane attempt that the lane cannot admit, that is stopped by the armed lane cap (`BlockCpuUsageExceeded`), or that fails is undone and demoted to FIFO at its arrival rank, where FIFO alone decides whether it fails, failure-bills, or evicts. Failed or lane-cap-stopped attempts record a decaying subjective CPU charge (zero failures counted) and are never lifted again; FIFO keeps its own candidate window apart from the lane's; every top-level action must match a rule; unauthorized transactions, context-free actions, `delay_sec`, and extensions are never lifted; an account lifts at most `max_trxs_per_account` transactions per block and never overtakes its own earlier transaction; and an unusable or oversized table falls back to plain FIFO via a byte-bounded scan. Local production policy only; default off.
- Per-chain opt-in `p256_verify` (`#275`, [`docs/p256-verify.md`](docs/p256-verify.md)): the exact entry `"p256_verify"` in `[extensions].custom_intrinsics` enables `p256_verify` under the Legacy profile across deployment, apply, and dispatch, matching `"ed25519_verify"` (naming one never enables the other; no bundled spec enables it). Accepts high-`s` signatures (matching RIP-7212 / EIP-7951 for WebAuthn/Passkey authenticators) and returns `0` on a valid signature and `-1` otherwise, matching `ed25519_verify` and ModernCryptoV2. No chain could call it before, so no deployed contract sees a change, and `R1`/`WA` transaction signature recovery is unchanged.
- Opt-in Stage 1 `native-mldsa` differential shadow verification (`#270`, `#274`, closes `#272`, part of `#265`): direct vendored Linux Foundation / PQCA `pq-code-package/mldsa-native` `v2.1.0` (`antelope-mldsa-native`, verify-only, off by default, Linux x86-64 GNU only, baseline `-march=x86-64` C with runtime-dispatched AVX2 assembly verified zero-SIGILL under `qemu-x86_64 -cpu qemu64`). Keeps `ml-dsa 0.1.2` as the sole deciding verifier in Stage 1 while running `mldsa-native` off-thread for differential shadow comparison (standalone AVX2 microbenchmarks measure ~`4.7×–7.5×` faster verification on short valid messages across ML-DSA-44/65/87 depending on CPU — e.g. `7.47×` ML-DSA-44, `6.71×` ML-DSA-65, `6.94×` ML-DSA-87 in `#265` — and ~`1.4×–2.0×` on 64 KiB messages). Includes Prometheus shadow metrics, owner-only no-symlink 2 MiB-capped JSONL disagreement capture with newline-safe appending, explicit `--mldsa-shadow-capture <FILE>` on `replay` and `shadow` (with collision, staging/scratch directory, symlink, and ancestor guards), and a one-time `tracing::warn!` logging the resolved `capture_path` after the first successful persist.

### Changed

- HTTP chain read endpoints now use Spring FC boolean conversion for eight query flags (including numeric inputs and exact lowercase boolean strings) and reject invalid values with `invalid_http_request` instead of silently treating them as `false` (`#268`).
- `POST /v1/chain/get_block_info` now parses `block_num` through Spring FC `uint32_t` conversion without accepting block IDs or `block_num_or_id`, separating invalid requests from valid height lookups that miss (`#269`).
- HTTP transaction JSON now uses Spring integer conversions for transaction headers and extension IDs; send `expiration` as a UTC ISO-8601 string (for example `"2026-12-20T12:00:00"`), not Unix seconds or `null`, and include `compression` with `packed_trx`. Invalid inputs return HTTP `400` or an item error in `push_transactions` (`#271`).
- `POST /v1/producer/update_runtime_options` now converts Spring fields to 32 bits before validation (for example, `max_transaction_time: 4294967295` means unlimited), preserves the offending unknown or duplicate key name in HTTP `400` / `3200006` details, and returns HTTP `400` on an empty body or `{}` instead of succeeding without changes (`#273`).

### Fixed

- Block production now classifies CPU/time stops from the armed limit rather than elapsed wall-clock time, failing (and recording as failed) transactions stopped by a compiled WASM engine at the transaction's own CPU or time limit instead of misreporting them as deferred (`#277`).
- Compiled WASM engines (Winch, Cranelift, and tiered) no longer stop a transaction before its armed time limit; the epoch callback now checks the monotonic deadline when ticks expire and interrupts at the first 1 ms tick at or after the limit (`#278`).

## [0.2.0-beta.7] - 2026-12-20

This release adds opt-in kept pending writes inside an active local production window, speculative pending-block rebuild fairness and error parity, opt-in Linux page-cache eviction for synced archive segments, steady-state anonymous RSS tightening with clean light-proof cache disable, and Linux producer host tuning documentation. All new runtime tuning switches default to `false` so existing node behavior is unchanged unless explicitly enabled.

### Upgrade & Operator Notes

- **Opt-in active production-window speculative writes (`#263`, closes `#255`):** `[producer].speculative_pending_writes` / `--producer-speculative-pending-writes[=true|false]` defaults to `false` and is untested under load on a live producer. When enabled, a producer in default `[http].read_mode = "head"` keeps accepted pending writes inside its active local production window so dependent pending transactions enter the pool, and chain-state API reads on that producer (`get_account`, `get_table_rows`, `get_currency_balance`, `get_abi`, `get_required_keys`, and similar) return **unconfirmed state** during that window while `/v1/chain/get_info` stays on canonical head. `read_mode = "irreversible"` is excluded and never opens a speculative pending block even when `[producer].speculative_pending_writes = true`. `[http].read_mode = "speculative"` on a producer keeps pending writes regardless of `[producer].speculative_pending_writes` and remains not recommended on producers.
- **Opt-in Linux archive page-cache eviction (`#261`, part of `#257`):** `[storage].evict_sealed_page_cache` defaults to `false` (Linux-only; compiled zero-syscall no-op off Linux) and is unmeasured under live Linux load; `#257` stays open until Linux cgroup `file` memory and recent-history read latency numbers are observed. Even with incremental post-sync active-prefix advice, a larger `fadvise` call can still run under the write lock in three cases: relaxed sync modes that skip per-append `sync_data()` until rotation, the first durable sync after reopen or unrotating a sealed segment back to active, and cross-filesystem cold archive copies.
- **Opt-in off-writer allocator trimming (`#260`, closes `#258`):** `[node].allocator_trim_enabled` / `--allocator-trim-enabled[=true|false]` defaults to `false`, is unmeasured on production-size heaps, and is **not recommended on producing nodes** until real `antelope_allocator_trim_max_duration_us` numbers are observed on non-producing nodes.
- **Disabling the light-proof cache (`#260`):** setting `[http].light_proof_cache_blocks = 0` (`--light-proof-cache-blocks 0`) disables light-proof caching cleanly (saving up to 64 MiB of retained payload memory on nodes that do not serve light-client proofs): light-proof and light-stream routes are omitted from `get_supported_apis`, light-stream endpoints return `404`, light-proof endpoints return `unsupported_feature` (`3100008`), and enabling `[light_webtransport]` with `light_proof_cache_blocks = 0` is rejected at startup.

### Known Limitations

- **Unmeasured opt-in runtime controls:** `[producer].speculative_pending_writes` (`#263`), `[storage].evict_sealed_page_cache` (`#261`, `#257`), and `[node].allocator_trim_enabled` (`#260`) are opt-in (`default = false`) and have not yet been benchmarked under live production load. Keep them off on production nodes until validated in staging.
- **Chains still on legacy DPoS (before the Savanna switch):**
  - The node does not produce legacy DPoS blocks.
- **Transactions, on every chain:**
  - `[http].read_mode = "speculative"` remains not recommended on producing or HA standby nodes, and on producing nodes it keeps pending writes regardless of `[producer].speculative_pending_writes`. A dependent of a transaction queued through full-block fallback is still rejected until its predecessor lands in a block (`#254`, `#263`).
  - **Deliberate difference from Spring (`#250`, `#237`):** subjective CPU billing excludes paused cold-compile windows (whereas Spring bills raw `trace->elapsed` including cold compilation), so a contract's first uncached run after a restart or `setcode` does not lock out the first caller.

### Features

- Active production-window kept pending writes (`[producer].speculative_pending_writes`, default `false`): strictly inside an active local production window (wall-clock production loop enabled, unpaused, valid HA signing lease, no production gate holding, and pending slot assigned to a local producer), accepted signed non-dry-run transactions stay in a single pending block session in `read_mode = "head"` (excluded in `read_mode = "irreversible"`). Aborts immediately on leaving the window, pause, HA demotion/lease expiry, block apply, local block production, fork switch, LIB/finalize commit, snapshot export, or shutdown; enforces a 50 ms `production_rebuild_headroom` guard on speculative rebuilds and preserves FIFO non-overtaking rollback while an incomplete rebuild is in progress (`#263`, closes `#255`).

### Performance

- Opt-in Linux `POSIX_FADV_DONTNEED` page-cache eviction for block-log and SHiP archive files (`[storage].evict_sealed_page_cache`, default `false`; `[storage].keep_recent_page_cache_bytes`, default `64 MiB`, minimum `1 MiB`; `[storage].keep_recent_sealed_segments`, default `2`): incrementally advises aged, durably synced active-file prefixes behind the warm tip window, advises only the bounded remaining suffix after sealing/recency eviction (skipping WALs, tiny index files, state DBs, and in-progress snapshots), and fails open on `fadvise` errors (`#261`, part of `#257`).
- Steady-state anonymous RSS tightening (`#260`, closes `#258`): commit-only hysteresis shrinking of transient buffers across `ChainState`, `PendingTrxPool`, and `SubjectiveBillingEngine`; clean disable of light-proof caching via `[http].light_proof_cache_blocks = 0` (stopping light-stream advertisement and rejecting `[light_webtransport]` at startup); and opt-in off-writer Linux/glibc `malloc_trim(0)` (`[node].allocator_trim_enabled`, default `false`) after quiet dwell with Prometheus metrics `antelope_allocator_trim_{runs_total,last_duration_us,max_duration_us,slow_total}`.

### Fixes

- Speculative pending-block rebuild polish (`#262`, part of `#255`): fair FIFO rebuild cursor pinned to a pending-block generation counter so multi-pass rebuilds resume without starving tail entries; narrowed permanent eviction after a transient skip to state-independent failures (unpack failures, disallowed extensions, delay rules, malformed/invalid classical signatures, and past expiration), keeping duplicate, invalid TaPoS, and expiration-too-far-in-future failures as state-dependent; shared precheck error helpers with `exec.rs` for identical HTTP error payloads; and one bounded idle post-block rebuild pass gated on writer idleness.
- Chain and node cleanup (`#259`): removed dead execution-deadline setters and propagated `ApiQueryHost::any_permission` lookup errors instead of falling back silently.

### Documentation

- Added Linux `performance` CPU frequency governor and deep C-state guidance in `docs/block-production.md`, and updated legacy DPoS and SHiP configuration notes in `docs/configuration.md` (`#259`).

## [0.2.0-beta.6] - 2026-12-20

This release closes most of the remaining chain-API and transaction-execution gaps listed in `v0.2.0-beta.5`. Legacy DPoS `head`-mode reads now answer from the canonical reversible head (including on the `mem` backend) and support speculative `--contracts-console`, nodes gain an opt-in `read_mode = "speculative"` pending block for dependent pending transactions, CPU-limit stops return Spring v1.2.2 error codes at HTTP `500`, and cold WASM code reads and `wasmi` fallback compiles pause billing consistently across success and failure paths.

### Upgrade & Operator Notes

- **Legacy DPoS `head`-mode reads moved to the writer query lane (#251):** `head`-mode chain-state reads before the Savanna switch now serve canonical reversible head (matching Savanna) through the chain writer's API query lane across `mdbx`, `redb`, and `mem`, instead of off-writer LIB snapshots. Operators needing off-writer finalized concurrency should configure `[http] read_mode = "irreversible"`.
- **Opt-in `read_mode = "speculative"` (#254):** strictly opt-in via `[http] read_mode = "speculative"` or `--http-read-mode speculative` (supported on `mdbx`, `redb`, and `mem`, on both Savanna and legacy DPoS). Default `read_mode = "head"` is unchanged on all nodes, including producing and HA nodes. When enabled, chain-state reads on that node (`get_account`, `get_table_rows`, `get_currency_balance`, and similar) return unconfirmed pending state that may never reach a block, while `get_info` still reports the canonical head.
- **CPU-limit HTTP status & error codes (#252):** transactions stopped by chain, account, leeway, greylist, or block CPU limits now answer HTTP `500` with Spring's exact codes (`3080004` `tx_cpu_usage_exceeded`, `3080005` `block_cpu_usage_exceeded`, `3080008` `greylist_cpu_usage_exceeded`, `3081001` `leeway_deadline_exception`) and billed execution time. HTTP `408` / `3080006` (`deadline_exception`) is now reserved for node deadlines, cooperative cancellation, HTTP timeouts, and compiler busy/wait.

### Known Limitations

- **Chains still on legacy DPoS (before the Savanna switch):**
  - The node does not produce legacy DPoS blocks.
- **Transactions, on every chain:**
  - `read_mode = "speculative"` is new in `v0.2.0-beta.6`. Do not enable it on producing or HA standby nodes in this release; keep those nodes on default `read_mode = "head"`. The node does not refuse the combination at startup. Spring-like kept writes inside an active production window are tracked in #255. Producing nodes in default `read_mode = "head"` still roll back speculative transactions, and on non-producing/API nodes with `read_mode = "speculative"` enabled, a dependent of a transaction queued through full-block fallback is still rejected until its predecessor lands in a block (#254, #255).
  - **Deliberate difference from Spring (#250, #237):** subjective CPU billing excludes paused cold-compile windows (whereas Spring bills raw `trace->elapsed` including cold compilation), so a contract's first uncached run after a restart or `setcode` does not lock out the first caller.

### Features

- Opt-in speculative pending block (`[http] read_mode = "speculative"` / `--http-read-mode speculative`): accepted signed non-dry-run transactions are kept in a single pending speculative block session across `mdbx`, `redb`, and `mem` on both Savanna and legacy DPoS, so dependent pending transactions succeed and writer-lane HTTP reads observe pending writes while `get_info` continues reporting canonical head. Includes bounded yielding pending-block rebuilds without subjective double-billing, rolled-back queueing and P2P relay when the pending block is full, and rollback-only `compute_transaction` / `send_read_only_transaction` execution (#254).
- Legacy DPoS chain API parity before the Savanna switch: `head`-mode chain-state reads now serve canonical reversible head (with atomic fork-switch visibility and live decayed `subjective_cpu_bill_limit.used`), the `mem` storage backend serves all chain-state read endpoints without `503`, and `--contracts-console` captures console output on legacy speculative transactions without affecting block replay or SHiP traces (#251).

### Fixes

- CPU-limit and execution-deadline error classification now matches Spring v1.2.2 `transaction_context::checktime()`: chain/account/user/node transaction CPU limits report `3080004` (`tx_cpu_usage_exceeded`), upgrading to `3080008` (`greylist_cpu_usage_exceeded`) when `cpu_limit_due_to_greylist` applies; block CPU exhaustion reports `3080005` (`block_cpu_usage_exceeded`); and account or greylist-capped leeway cutoffs report `3081001` (`leeway_deadline_exception`), all at HTTP `500` with billed time, while `3080006` (`deadline_exception`, HTTP `408`) is reserved for node deadlines, cooperative cancellation, and compiler busy/wait (#252).
- Cold WASM compile billing: cold `state.get_code` bytecode reads and Wasmtime `wasmi` fallback compiles (short-stack and nested pool-exhaustion fallbacks) now run inside the billing pause window with deadline refresh, and subjective failure billing plus leeway debt now use the same pause-excluded elapsed time as subjective success billing; the remaining difference from Spring is documented above as deliberate (#250).

### Tests

- Legacy DPoS / Savanna transition coverage: end-to-end test verifying that pending transactions and per-account subjective billing ledgers survive the Savanna switch and settle cleanly on the first post-switch Savanna block, plus a spin-loop ordering assertion proving `db_store_i64` executes before deadline rollback (closes #233) (#249).

## [0.2.0-beta.5] - 2026-12-19

Chains still on legacy DPoS (before the Savanna switch) now get a working chain API: state reads are served from the last irreversible block, and transactions are executed, answered and relayed as on a Savanna chain. An inbound peer that goes over the P2P message rate limit is now slowed down instead of disconnected, and a stopped node releases its data directory before it reports shutdown.

### Upgrade & Operator Notes

- **Legacy DPoS chains no longer need a Spring node for the chain API.** State reads, transaction pushes and P2P transaction relay work before the Savanna switch (#225, #232). Read the Known Limitations below before moving public traffic.
- **`read_mode = "irreversible"`** is now accepted on legacy DPoS chains; the startup refusal is gone (#225).
- **P2P rate limit behaviour changed.** A handshaken peer that goes over `[p2p].max_messages_per_sec_per_peer` stays connected: its transactions over the limit are dropped and its other messages wait for the next token. Two new Prometheus counters show this: `antelope_p2p_inbound_trx_dropped_rate_limit_total` and `antelope_p2p_inbound_rate_limit_waits_total`. A connection that goes over the limit before its handshake is still closed (#236).
- **Shutdown can take up to 10 seconds longer.** The HTTP server now waits for open connections and in-flight requests to release the chain state before the node reports it has stopped. After a 10 second grace period it logs what is still held and stops anyway (#239).

### Known Limitations

- **Chains still on legacy DPoS (before the Savanna switch):**
  - In `head` mode, chain-state reads (`get_account`, `get_abi`, `get_table_rows`, `get_currency_balance` and similar) answer from the last irreversible block, not from head, until the switch. `get_info` reports head.
  - The node does not produce legacy DPoS blocks.
  - The `mem` storage backend still answers `503` for chain-state reads.
  - Speculative transaction traces carry no console output.
  - A transaction still pending across the Savanna switch is not yet covered by a test (#233).
- **Transactions, on every chain:**
  - A transaction that depends on an earlier one that is accepted but not yet in a block is rejected, as on a Spring node in its default `read-mode = head` while that node is not producing. A Spring node running `read-mode = speculative`, and a Spring node while it is producing a block, accept it; there is no equivalent here yet. Send the second transaction once the first is in a block (#235).
  - A transaction stopped by its CPU limit is answered with `408` `deadline_exception` (`3080006`); Spring answers `500` `tx_cpu_usage_exceeded` (`3080004`). Clients that tell the two apart will see the difference (#241).
  - CPU billed for a contract's first, uncached run can differ from Spring: the subjective bill for a successful transaction and the time of a fallback compile are counted differently (#237).

### Features

- Chain-state reads on legacy DPoS chains: in `head` mode the 14 reads that `irreversible` mode serves (`get_account`, `get_abi`, `get_raw_abi`, `get_code_hash`, `get_raw_code_and_abi`, `get_table_rows`, `get_table_by_scope`, `get_currency_balance`, `get_currency_stats`, `get_producers`, `get_producer_schedule`, `get_finalizer_info`, `get_activated_protocol_features`, `get_consensus_parameters`) answer from the last irreversible block until a Savanna head is published, then from head. `get_producer_schedule` reports the legacy active, pending and proposed schedules, and `get_finalizer_info` is empty, as with Spring (#225).
- Transactions on legacy DPoS chains: `push_transaction`, `send_transaction`, `send_transaction2`, `compute_transaction`, `send_read_only_transaction` and `get_required_keys` are served before the Savanna switch, with the same error codes as after it. Transactions gossiped over P2P are admitted and relayed. Each transaction runs on the head state and is always rolled back, so nothing speculative reaches block application. The pending pool follows applied blocks and fork switches and is handed over at the switch (#232).

### Fixes

- P2P: a handshaken inbound peer over the message rate limit is slowed instead of disconnected, which ends the reconnect loop a busy peer could fall into (#236).
- `get_required_keys` checks only the declared authorizations, as Spring does. It no longer fails with `action_validate_exception` for transactions containing `updateauth`, `deleteauth`, `linkauth`, `unlinkauth` or `canceldelay`, so cleos can sign permission changes through the node. An empty actor or permission name answers `invalid_permission` (`3090007`) (#227).
- Stopping a node now waits for keep-alive HTTP connections and in-flight requests to release the chain state. A restart on the same data directory could previously fail with `Database already open. Cannot acquire lock.` (#239).
- Legacy DPoS: a block whose traces and receipts disagree in count is refused, and its reversible record removed, instead of settling the pool from a truncated list (#243).

### Performance

- Legacy DPoS: the pending pool is settled from the applied block's traces, so each block's transactions are no longer unpacked a second time (#240).

### Tests & CI

- Legacy speculative execution: rollback of state writes and of WASM runs, the Savanna switch, read-only and fork cases (#238).
- `produce_block` tests that run uncached contracts have a higher per-transaction time limit (#229); the repack slow-commit budget test no longer depends on timers or machine load (#244).
- CI: `Test Workspace` runs as six parallel shards with a pinned `rust-cache` action; required check names are unchanged (#230). The wasm-bindgen 0.2.130 download is pinned by SHA-256 in CI and Pages (#226).

## [0.2.0-beta.4] - 2026-12-18

Security upgrade to Wasmtime 51.0.2. This release also brings legacy DPoS SHiP sessions to the chain head as Spring does, Savanna genesis fixes that let Spring apply the generated chain, and Spring-compatible handling of negative `limit` values in the chain API. Repack gains crash-safe `--resume`, single-pass verification and faster `NativeV2` output, and Winch fallbacks are now visible to operators.

### Security

- Wasmtime and its Cranelift, Pulley and Winch crates are updated from 51.0.1 to 51.0.2, which fixes RUSTSEC-2026-0691, RUSTSEC-2026-0692 and RUSTSEC-2026-0693. RUSTSEC-2026-0692 is in the Winch compiler, which the node uses in tiered mode and whenever the Cranelift compiler is unavailable. All operators should upgrade, together with the matching `antelope-cranelift-compiler` (see Upgrade & Operator Notes) (#209).

### Upgrade & Operator Notes

- **Upgrade `antelope-node` and `antelope-cranelift-compiler` together.** The node now rejects artifacts from a compiler built for a different Wasmtime version and runs those contracts on the slower Winch compiler instead. That is safe but costs performance (#213). The node warns about this at startup and counts it in `antelope_wasm_winch_fallbacks_total` (#214).
- **Repack markers:** interrupted repacks now leave a checksummed v2 marker (`.antelope.repack.incomplete`). `--resume` refuses a v1 marker left by an earlier build: delete that destination directory and start the repack again (#198, #210).
- **Bundled libzstd:** `antelope-node` now bundles libzstd by default for `NativeV2` storage and repack. Building with `--no-default-features` still works, on the pure-Rust `ruzstd` backend. The on-disk format is unchanged (#201).

### Known Limitations

- **Chains still on legacy DPoS (before the Savanna switch):** the node follows the chain and serves `get_info`, blocks, P2P and SHiP. Chain-state reads (`get_abi`, `get_account`, `get_table_rows`, `get_currency_balance` and similar) and transaction pushes return `503` "this request requires Savanna", and `read_mode = "irreversible"` is refused at startup on such chains. Serve the chain API for these chains from Spring until this is lifted in a later release. Chains running Savanna are unaffected.

### Fixes

- Legacy DPoS SHiP sessions now receive blocks at the chain head instead of a full confirmation window behind it, as with Spring. A fork rewrites the archive from the fork point, and a restart drops the reversible records above the last final block before serving. Spring-format archives keep writing at LIB for now (#215).
- The chain API accepts negative integers in `uint32` request fields the way Spring does (`"limit": -1` means no client limit; the server cap still applies). This covers `limit` on `get_table_rows`, `get_table_by_scope`, `get_producers` and `get_activated_protocol_features`, that endpoint's `lower_bound` and `upper_bound`, and `time_limit_ms`. These requests previously returned `400` (#222).
- `linkauth` before `ONLY_LINK_TO_EXISTING_PERMISSION` is active now resolves the required permission the way Spring does, so replaying history from before that feature's activation no longer diverges from Spring. Behavior after activation is unchanged (#204).
- Savanna genesis v8 snapshots now include the reserved permission row 0, so Spring accepts the genesis (#207).
- Savanna genesis now seeds `eosio.prods@prod.major` and `prod.minor` and charges genesis accounts RAM for their accounts and authorities, so Spring can apply block 2 and `updateauth` does not underflow (#212).
- `POST /v1/chain/get_finalizer_info` now returns `last_tracked_votes` as Spring v1.2.2 does (#208).
- SHiP replay no longer drops inline `raw_block` when the source archive requires it, falls back to verified `blocks/` where applicable, and fails closed on missing streams instead of rewinding history (#200).
- `ExecutionTier::Lockstep` reports a deadline timeout as `DeadlineExceeded` instead of a false `EngineError::LockstepDivergence` (#195).

### Features

- P2P: the inbound per-peer message rate limit (default 500 messages per second) is now configurable with `[p2p].max_messages_per_sec_per_peer` or `--p2p-max-messages-per-sec-per-peer`. Solicited sync blocks don't count toward it. `0` turns the limit off; keep it on for any P2P port reachable from the internet (#206).
- `blocks repack` and `ship repack` support crash-safe `--resume` across `NativeV1`, `NativeV2` and `Spring` destinations (#198).
- Repack `--verify` defaults to a single-pass window digest checked against `--dst`; `--verify=full` keeps the independent `--src` + `--dst` re-read (#197).
- Repack `--jobs N` (default 1, `0` = auto) parallelizes conversion to `NativeV2` destinations (#188).
- `NativeV2` repack is faster: hardware CRC-32, bundled libzstd with pooled contexts, SIMD zlib-rs and batched slab I/O (#201).
- Operators get a rate-limited warning and the `antelope_wasm_winch_fallbacks_total` Prometheus counter when a contract falls back to Winch, plus a startup self-check that warns when the Cranelift compiler binary is missing or mismatched. Legacy DPoS nodes are covered too (#214).
- Light client: `RpcHttpError` now parses the node's JSON error body into `errorCode`, `errorName` and `errorWhat` (`null` when the body is not a structured error), and exports the `RpcFcError` interface. Existing fields and signatures are unchanged (#220).

### Docs

- The light-client action-proof trust model is documented, and the receipt-digest formula in the docs, the TypeScript client and code comments now matches the Savanna action leaf the node actually computes (#217).
- Contract-facing `sync_call` spec amendments recorded: in an action, `get_call_ram_allowance` returns `0`. Docs only; not implemented yet (#196).

### Tests & CI

- `antelope-wasm-wasmtime`: `WASMTIME_VERSION` pinned to `Cargo.lock` with a drift test (#213); out-of-process compiler startup probe and missing-compiler coverage (#214).
- `antelope-chain` / `antelope-node`: Winch fallback rate-limit test (#214); repack mid-segment checkpoint abort-and-resume test (#210); repack handoff lock retry in test builds for forked compiler children (#216).
- Legacy DPoS SHiP coverage for head publishing, fork rewrite, restart trim and a crash between the block log append and the SHiP rewrite (#215); legacy block telemetry reports the executor's real WASM cache statistics (#221).
- Light-proof cache coverage for unaligned traces stopping at the first gap and for a zero detail budget, with exact proof lookups still verifying (#219).
- `sync_call` nested-frame timeout recovery and cross-transaction RAM billing parity tests (#193).
- `antelope-mpc` e2e HTTP client read timeouts aligned with `ceremony_io_timeout_secs` (#205).
- Genesis snapshot tests for reserved permission 0 and Spring genesis parity (#207, #212).
- CI: Windows now runs the `ship_store` and `repack` suites with required regression tests (#218, #223), and a new Light Client Package job builds the package WASM and runs its tests and type check on every PR (#223).

## [0.2.0-beta.3] - 2026-12-17

Recommended upgrade delivering WebAuthn `recover_key` packing parity, Spring host-function buffer-overlap and BLS count-check alignment, complete Step 3 Spring-profile modularity with persisted store identity stamps, offline `blocks`/`ship` repack throughput and progress reporting, zero-CPU self-powerup & subjective leeway fixes, P2P keepalive for `antelope-node replay`, and expanded host-function vector coverage independently verified against Spring.

### Upgrade & Operator Notes

- **Recommended Upgrade — WebAuthn `recover_key` Fix (#170):** `v0.2.0-beta.1` and `v0.2.0-beta.2` contain a WebAuthn `recover_key` packing bug fixed in `#170` (verified across 50 new WebAuthn vectors on Spring `eos-vm`, `eos-vm-jit`, and `eos-vm-oc`). Upgrading is recommended for all nodes.
- **Unactivated Buffer-Overlap Precondition Check (#172):** Aligns 10 newer host functions (`fndsa_verify`, `lms_verify`, `bip340_verify`, `ed25519_verify_batch`, `schnorr_bip340_verify`, `p256_verify`, and the 4 `ed25519` / `secp256k1` `point_add` and `weighted_sum` functions) with Spring's buffer-aliasing trap. **This fix has no activation gate:** networks that have activated any of these 10 functions must upgrade all nodes together (`pq-devnet` requires a reset); Vaulta, Telos, WAX, and Jungle4 are unaffected.
- **Offline Repack Sync & Crash-Safety (#185):** Removes redundant per-64-block-chunk `fsync` calls during offline `blocks repack` and `ship repack` while preserving segment-rotation, archive, and final durability barriers plus crash-safe `.antelope.repack.incomplete` markers (retrying into an interrupted destination directory is refused until the directory is deleted). On non-rotational SSD, measured 2.0x faster on 100k WAX `spring -> native-v2` (`95.44s -> 47.58s`, 100% SHA-256 identical to `v0.2.0-beta.2`) and completed a full 3,000,000-block WAX Spring repack (`--stride 1000000 --verify`, `23.74 GB -> 14.37 GB`, `1.652x`) in `23m 50s`.
- **Seamless `v0.2.0-beta.2 -> v0.2.0-beta.3` Migration & Downgrade Note (#136, #138, #142):** Existing `v0.2.0-beta.2` Spring data directories migrate atomically in place to canonical `PersistedIdentity` (`ANTIDENT` v1) stamps and `ANTFRKDB` v2 `fork_db.dat`. Non-`spring` chain profiles fail closed at startup (only `spring` is compiled in). If downgrading a `v0.2.0-beta.3` data directory back to `v0.2.0-beta.2`, the older binary treats `ANTFRKDB` v2 `fork_db.dat` as corrupt and quarantines it (`fork_db.dat.corrupt`), discarding only reversible blocks above LIB which automatically re-sync from peers.
- **Known Issue (#190):** Issue `#190` is under investigation and was seen on a `v0.1.0-beta.7` producer.

### Highlights

- **Consensus, Host-Function & Replay Parity (#127, #135, #137, #146, #170, #172, #173, #175):**
  - Fixes WebAuthn `recover_key` packing (#170), adds Spring-matching buffer-overlap precondition checks across 10 host functions (#172), and adds per-chain `bls_count_size_check` (`checked_u64` / `wrapping_u32`) matching `SB-03` (#173).
  - Allows zero-CPU accounts to renew CPU (`eosio::powerup`) within their own transaction, hardens zero-CPU leeway accounting, and fixes subjective failure-throttle leeway handling (#127, #137, #175).
  - Adds out-of-band P2P `time_message` keepalives during `antelope-node replay --p2p-peer` so heavy blocks no longer trigger peer heartbeat timeouts (#135), and preserves accurate block-production deadline causes (#146).
- **Step 3 Spring-Profile Modularity & Persisted Store Identity (#134, #136, #138, #142, #143, #145, #147–#154, #157–#163, #165, #166, #169, #171, #176, #177, #184, #187):**
  - Completes the Step 3 internal registry architecture (`ProfileRegistry`, `HostFunctionRegistry`, `.aclr` / `cwasm` profile binding, slot map, snapshot/feature/rule-flag/SHiP/native-action/action-admission/HTTP-route registries) with zero shipped non-Spring modules and canonical `PersistedIdentity` preflight across state, block log (`block_identity.bin`), SHiP, and `fork_db.dat` (`ANTFRKDB` v2).
  - Verified against pinned Spring refactor golden gates and Linux cumulative Step 3 hot-path benchmarks (`3/3` pass on the Section 2.6 JCC-padded gating build).
- **Storage, Repack & Disk Guard Hardening (#129, #131, #132, #183, #185):**
  - Removes per-chunk `fsync` overhead in offline `blocks`/`ship` repack with crash-safe incomplete-destination markers (#185) and adds live progress reporting and `--json` summary output (#183).
  - Hardens disk free-space guard probe health (#131), extends disk-guard protection to bulk commands (`repack`, `replay`, `snapshot`) (#132), and adds sharded L1 hot-row cache counters and documentation (#129).
- **Shared Host-Function Vectors & Multi-Network Verification (#133, #139, #140, #141, #144, #156, #167, #168, #174):**
  - Expands shared host-function vector suites (hashes, key/curve recovery, WebAuthn including empty `rpId`, BLS, `mod_exp` in signed blocks, and overlap traps), with **827/827** applicable vectors and **373/373** overlap/range trap cases independently confirmed across Spring `eos-vm`, `eos-vm-jit`, and `eos-vm-oc`.
  - Adds WAX Mainnet state parity verification and evidence (#133, #139), plus CI and test-harness stability fixes (#130, #178, #179, #181).

### Release Candidate Verification

- **In-Place `v0.2.0-beta.2 -> v0.2.0-beta.3` Upgrades + 2x Clean Restarts (15/15 boots, 0 errors):** Verified across Jungle4, WAX Testnet (`spring/spring`), Telos, Vaulta, and 63 GB WAX Mainnet (`native-v2`, warm restarts in `6.0s`), with SHiP WebSocket block-ID parity and `.aclr` cache reuse.
- **Mainnet Replays (`winch`, `mdbx`, 0 diffs):** Verified Telos, Vaulta, and WAX Mainnet replays agreeing identically between live P2P and offline block-log sources.
- **Repack Identity vs `v0.2.0-beta.2`:** 100% SHA-256 byte-for-byte identical across `native-v1 -> native-v2`, `native-v2 -> native-v2`, `--max-retained-files` / `--archive-dir` eviction, `SIGKILL` recovery, 100k WAX `spring -> native-v2`, and full 3,000,000-block WAX `--stride 1000000 --verify`.
- **macOS `arm64` Verification:** Verified clean release build, live Vaulta Savanna mainnet snapshot sync (`110s` import, `+11,574` blocks in `37s`), and `1s` warm restart at `119 MiB` live RSS with `62` `.aclr` cached contracts.

## [0.2.0-beta.2] - 2026-12-15

Proactive disk free-space shutdown guard enabled by default on `antelope-node run`, opt-in Phase 1 scan-resistant 64-shard S3-FIFO L1 hot-row cache for finalized read tiers, Spring WebAuthn and legacy signature decoding parity, Operator Fleet Mesh & Tiered Storage RFC, and deterministic MPC E2E test harness hardening.

### Upgrade & Operator Notes

- **Proactive Disk Free-Space Shutdown Guard Enabled by Default (#126):** Enabled by default on `antelope-node run` with `max_disk_usage_pct = 98.0` (matching GNU `df` `Use%` including ext4 root reserve), `min_free_disk_gb = 4.0` GiB (`2x` MDBX bulk growth step), and `disk_check_interval_secs = 10` (`0` disables either threshold) across all 7 configured storage roles (`data_dir`, `state`, `blocks`, `ship`, `reversible_wal`, `snapshot_dir`, `snapshot_temp`, deduplicated per filesystem mount). Probes run on bounded detached OS threads so hung NFS/iSCSI mounts never stall sibling mounts, `wait_stopped()`, or Tokio runtime drop; when either threshold trips, the node reports `/healthz` `503`, performs a clean flush, and exits non-zero before hitting 100% full. Note: on ZFS datasets and thin-provisioned LVM volumes, `statvfs` reports dataset-visible or logical volume capacity rather than underlying pool exhaustion (monitor thin pools externally).
- **Opt-In L1 Hot-Row Cache (`[storage].hot_row_cache_mb`) (#124):** Defaults to `0` (disabled with zero overhead). Phase 1 is read-tier only—startup fails closed on block producers and Savanna finalizers, and catch-up sync automatically bypasses L1. Recommended for multi-node or memory-constrained hosts with cold or contended OS page cache; hosts where the hot working set fits entirely in the OS page cache can leave it disabled.
- **Spring Decoding Parity (#123):** Aligns WebAuthn `client_json` lone low-surrogate handling and legacy additional block signature prefix decoding / canonical re-encoding with Spring.

### Highlights

- **Proactive Disk Free-Space Shutdown Guard (#126):** Zero new external crates (`rustix::fs::statvfs` on Unix + `GetDiskFreeSpaceExW`/`GetVolumePathNameW` on Windows), `[storage]` TOML and CLI overrides (`--max-disk-usage-pct`, `--min-free-disk-gb`, `--disk-check-interval-secs`), `/api/snapshot` status, and 5 bounded-label Prometheus series (`antelope_storage_disk_*`).
- **Scan-Resistant 64-Shard S3-FIFO L1 Hot-Row Cache — Phase 1 (#124):** `#![forbid(unsafe_code)]` `CachedFinalizedBackend` with MVCC-pinned snapshot safety, Ghost-gated negative caching, strict RSS-bounded accounting, and 10 Prometheus series (`antelope_state_l1_*`), verified on a 63 GiB WAX Mainnet MDBX state under cold/contended page-cache replay (6.16x lower p99 latency, 1.59x read throughput, zero torn reads across 9.09M concurrent reads during 1,000-block write-through, and RSS strictly within configured budget).
- **Spring Decoding Parity (#123):** Matches Spring's WebAuthn `client_json` lone low-surrogate handling and legacy additional block signature prefix decoding and canonical re-encoding.
- **Operator Fleet Mesh & Tiered Storage RFC (#122):** Publishes `docs/research/operator-fleet-mesh-rfc.md` defining phased L1 hot-row caching, dynamic `fleet-router` capability discovery, distributed block/SHiP tiering, and security/MVCC/prune-gate invariants.
- **MPC Test Harness Hardening (#125):** Eliminates ephemeral-port bind races in `antelope-mpc` `networked_3node_e2e` with deterministic port reservation, child stderr diagnostics, and bounded `AddrInUse` retry.

## [0.2.0-beta.1] - 2026-12-14

Major milestone bump marking Spring-family MIT core consolidation, WAX Mainnet Leap v6 snapshot import & live DPoS validation, a recommended consensus parity fix for zlib-compressed empty `packed_context_free_data`, Topology Gossip Phase 2 completion, per-transaction replay access logging, and independent Vaulta + Jungle4 live field verification.

### Breaking Changes & Upgrade Notes

- **Consensus Parity Fix — Recommended Upgrade (#117):** Accepts zlib-compressed empty `packed_context_free_data` (`78 da 03 00 00 00 00 01`) to match Spring `libraries/chain/transaction.cpp`, resolving replay and live sync validation failures on mainnet transactions carrying compressed empty context-free data payloads.
- **MIT Core Boundary — Spring-Family Core (#116):** Removes the Wire protocol profile from the MIT core repository. `ProtocolProfile` is now Spring-family only; non-Spring chain specifications fail cleanly before touching disk, and MDBX slot IDs `34–35` remain reserved with reopen coverage. Non-Spring chain profiles will live in external modules outside MIT core.

### Highlights

- **WAX Mainnet & Legacy DPoS Leap v6 Parity (#109, #115):**
  - Adds full Leap v6 snapshot import and authenticated legacy DPoS validation in `antelope-node replay` (#109).
  - Hardens Leap v6 decoding with strict singleton tail validation, `Result`-propagating `Legacy -> Savanna` replay handoff, a unified `decode_varuint32` with a 5th-byte `<= 0x0f` guard, and negative/MDBX cross-run & P2P/RPC parity tests (#115).
- **Topology Gossip Phase 2 & BP Peering Resilience (#110, #111, #112, #113, #114):**
  - Measures Savanna vote latency (`vote_latency_p50_ms`) from verified peer votes in signed topology reports (#110).
  - Exposes aggregate BP peering session/health Prometheus metrics (`antelope_bp_peering_*`) and bounded opt-in topology graph metrics (`export_edge_metrics = false` by default) (#111).
  - Adds opt-in deterministic BP peer ranking (`rank_by_topology = false` by default; never uses vote latency or evicts healthy peers) (#112).
  - Preserves stable per-pass BP sentry retry order (`VecDeque`), fixes the first-observe cursor, and enforces a compile-time voter mask bound (#113).
  - Tracks outbound BP health on verified canonical delivered tips between handshakes (#114).
- **Workload Analysis & Host-Vector Maintenance (#119, #120):**
  - Adds opt-in `--tx-access-log <PATH>` on `antelope-node replay` to stream canonical per-transaction contract-table read/write/scan NDJSON records with zero overhead when disabled, covering Savanna, Legacy DPoS, and handoff runs with fail-fast no-overwrite and input/state-dir collision guards (#120).
  - Updates `fndsa_verify.json` vector metadata (`fn-dsa 0.4.0` pre-draft best guess, experimental/testnet-only until NIST publishes an official FIPS 206 draft) and pins its LF SHA-256 (#119).
- **CI & Test Harness Hardening (#103, #104, #105, #106, #107):**
  - Checks snapshot staging ownership and permissions before cleanup and enforces the OS-temp path guardrail in CI (#103).
  - Stabilizes deterministic test port/socket reservations and fallback compiler deadline calibration across HA mesh, WormWire outage, Alcor MPC, and WASM fallback tests (#104–#107).

### Field Verification

- **Jungle4 Shadow Verification (#118):** Independently verified 31,213 blocks to live head against Spring v1.2.2 with zero divergences.
- **WAX Mainnet Verification:** Verified Leap v6 snapshot import and live legacy DPoS catch-up on WAX Mainnet.

## [0.1.0-beta.16] - 2026-12-14

Persistent Legacy Genesis Sync & Zero OS Temp Directory Usage, BP Operator Controls (Filter Lists, Resource Greylist & Subjective CPU Billing), Jungle4 Genesis Compatibility & Legacy DPoS LIB-Stall Resilience, Spring v1.0.3 Chain HTTP API & WebAuthn Authority RAM Billing Parity, `sync_call` Stage 1 Iterator Frame Retirement, and Playground SDK & Release-Aware Network Compatibility Matrix release of **`antelope-rust`**.

### Upgrade & Operator Notes

- **Zero OS Temp Directory Usage (#97 / #99):** All runtime staging, snapshot download, SHiP WebSocket spill, reversible WAL, bulk-sort, and playground scratch paths now require explicit operator-mapped directories (defaulting under `[node].data_dir`, `[node].snapshot_temp_dir`, or `[ship].dir`) using `O_EXCL` unpredictable filenames with prefix-scoped startup cleanup; unconfigured temp paths (for example `antelope-node replay --backend mem` without `--temp-dir`) now fail closed instead of silently writing to OS `/tmp`.
- **Persistent Legacy Genesis Sync (#97 / #101):** Legacy Spring `--genesis-json` sync now writes directly to persistent MDBX, `[blocks].dir`, and `[ship].dir` with resumable checkpoints instead of staging in RAM and OS `/tmp`. For long legacy chains (such as Jungle4, Vaulta, or WAX), booting from a recent Spring snapshot remains the recommended fast path until release-build multi-million-block archive throughput is benchmarked.
- **WebAuthn Authority RAM Billing Parity — Forward-Only Fix (#84 / #88):** Fixes `shared_public_key` (`shared_string` length-prefix `varuint32(L)`) RAM billing for WebAuthn (`WA`) keys to match Spring byte-for-byte. This fix is forward-only: existing nodes whose state previously applied any `WA` permission change under `<= v0.1.0-beta.15` should restore from a fresh Spring snapshot (or verify state parity with `antelope-snapshot-diff`).
- **Producer, HA & Admin Snapshot HTTP API Exposure Hardening (#93 / #95):** Binding `[http].listen` to a non-loopback address with `enable_producer_api` or `enable_admin_snapshot_api` enabled now fails closed at startup unless `[http].allow_remote_producer_api = true` is explicitly configured; runtime checks inspect socket `peer_addr` directly (ignoring `X-Forwarded-For`), and optional constant-time Bearer token auth (`[http].producer_api_token` or `ANTELOPE_PRODUCER_API_TOKEN`) is supported across `/v1/producer/*` and `/v1/ha/*` (recommended behind proxies).
- **Subjective CPU Billing Pending-Ledger Cap (#94 / #96):** Both `disable_subjective_api_billing` and `disable_subjective_p2p_billing` default to `true` (matching Spring). When subjective billing is enabled on a lane and the 65,536-entry pending billing ledger is full, billed admission on that lane is refused fail-closed until pending entries expire or land in a block.

### Highlights

- **Persistent Legacy Genesis Sync & Zero OS Temp Directories (#97 / #99, #101):** Routes legacy Spring `--genesis-json` (live P2P, `--genesis-block-log`, and `Hybrid` Spring archives) through persistent MDBX + `LegacyWriter` (`#92` semantics) + `[blocks].dir` + live `[ship].dir` continuity across Savanna handoff with batched archive durability syncs; eliminates every remaining production OS temp directory write across `node_runtime`, `ship_server`, `replay`, `shadow`, `reversible_wal`, `antelope-state`, and `antelope-playground` with a brace-aware CI guardrail (`tools/check_no_os_temp_dir.py`).
- **BP Operator Controls — Filter Lists, Resource Greylist & Subjective CPU Billing (#93 / #95, #94 / #96):** Full Spring-compatible actor/contract/action/key filter lists (`contract_list` coded/native-only, `key_blacklist` on `newaccount`/`updateauth`, simultaneous whitelist+blacklist with whitelist precedence, Spring error codes `3130001..=3130006`), resource greylist & live `greylist_limit` (`1..=1000`, `3080007`/`3080008`), Spring subjective CPU billing with per-tx API/P2P origin tracking into production, `subjective_cpu_leeway_us` powerup allowance, verified-authority `SB-08` guard, live `/v1/producer/*` control endpoints, and live `subjective_cpu_bill_limit` in `/v1/chain/get_account`.
- **Jungle4 Genesis Compatibility & Legacy DPoS LIB-Stall Resilience (#86, #92):** Ignores legacy unknown fields such as Jungle4's `max_ram_size` in Spring `genesis.json` with a startup warning while keeping Savanna genesis strict; fixes legacy DPoS followers so the selected branch is never capped during a LIB stall while bounding losing side branches (`SideBudget`) and refusing over-budget resends cleanly.
- **Spring v1.0.3 Chain HTTP API & WebAuthn State Parity (#84 / #88, #90):** Fixes WebAuthn authority RAM billing parity and aligns all remaining Chain HTTP API formatting differences (`bool` `0`/`1` ABI decode & `0`/`1`/`bool` encode, `float64` `next_key` formatting, idle account `last_usage_update_time` fallback to `creation_date`, and all 14 live Spring Savanna `get_block_header_state` fields).
- **`sync_call` Stage 1 Iterator Frame Retirement (#87, #91):** Retires caller iterators cleanly on nested frame commit across all five execution tiers (Wasmi, Winch, Cranelift, Tiered, and host tests), with full 25-case secondary-index family rollback coverage.
- **Playground SDK, Docs Site & Network Compatibility Matrix (#85, #89, #100):** Adds `U256`, `mul_div`, `isqrt_u128`, `sqrt_f64`, full-length abort messages, reproducible Rust-to-WASM builds, `chain_advance` time skips, `account_grant_code` for other accounts, configurable per-transaction time limits, and 192 MiB size-based history folds, plus a release-aware landing page and Network Compatibility Matrix with reviewed evidence on GitHub Pages showcasing the Contract SDK and Wire testnet.

## [0.1.0-beta.15] - 2026-12-13

Vaulta-Scale 1 TiB MDBX Geometry & Sorted `MDBX_APPEND` Bulk Snapshot Loader, Configurable Storage Durability Cadence, Wire Network `S4` Parity & Native Governance Parameters, P2P & BP Peering Hardening, Bounded Cranelift Compile Deadlines, Multi-Tier Host-Function Vectors, `topology recommend-schedule` CLI, Playground `#![no_std]` Contract SDK, and `sync_call` Stage 0 Appendices release of **`antelope-rust`**.

### Upgrade & Operator Notes

- **MDBX 1 TiB Virtual Geometry Adoption (#66 / #78):** Existing MDBX state databases automatically adopt the new 1 TiB virtual map ceiling and 64 MiB default growth step on open—no manual migration or snapshot re-import is required.
- **Configurable Storage Durability Cadence (#63 / #77):** Adds `[node].durability` (`strict` [default: sync every 25 finalized blocks, 64-block chunk seals, segment rotations, and `fork_db.dat`], `checkpoint`, `periodic` with `sync_interval_blocks` / `sync_interval_ms`, and `none`) with equal-or-stricter `[blocks]` and `[ship]` overrides. Savanna `safety.dat` (`SB-04`) and `ha_state.dat` are never relaxed.
- **Wire-Compatible `bpauth2` BP Listener Upgrade (#79):** BP listeners now prove their identity only after verifying the dialer's proof while preserving `bpauth2` wire compatibility, so `v0.1.0-beta.15` producers peer seamlessly with `v0.1.0-beta.14` peers in either role.

### Highlights

- **Vaulta-Scale 1 TiB MDBX Geometry & Sorted `MDBX_APPEND` Bulk Snapshot Loader (#66 / #78):** Loads full Vaulta-scale snapshots in 5m 42s (32 GiB) / 9m 11s (2 GiB default) with 0.99x write amplification, Linux GNU `malloc_trim(0)` arena reclaim (~63 MiB post-import `RssAnon`), and a verified 668.5M-row 25/25-section 0-diff round-trip (2m 15s export).
- **Configurable Storage Durability Cadence (#63 / #77):** Unified fail-closed durability hierarchy across block log, SHiP, and state with batched zstd sync hardening and strict Savanna safety preservation.
- **Wire Network `S4` Parity & Native Governance Parameters (#70, #71, #76, #82):** Completes `sysio` authorization sites and the Wire protocol feature registry, adds the Wire KV storage engine + 29 intrinsics across Wasmi/Winch/Cranelift with 16 KiB `for_wire_profile()`, implements `wire_v1` trust-anchored snapshot import, Wire KV state commitment + SHiP full-state/deltas, and native 19-field Wire `chain_config_v0` layouts (`0..=18` indexed + 76-byte whole-struct).
- **P2P & BP Peering Hardening (#72, #75, #79):** Drops peer post-quantum votes at P2P intake rather than on the chain writer, keys per-listener BP pre-authentication budgets by host while reserving slots for known peers, and requires BP listeners to prove last (`bpauth2`-compatible with `beta.14` in either role).
- **Execution, Host Vectors & Topology CLI (#69, #73, #74):** Bounds Cranelift compiler wait and fallback recompile to transaction hard deadlines, adds shared multi-tier host-function vectors for FN-DSA, LMS/HSS, BIP-340, and Ed25519 batch, and ships the `topology recommend-schedule` CLI with cross-node determinism vectors.
- **Playground Contract SDK & `sync_call` Stage 0 Specs (#80, #81):** Adds a heap-backed `#![no_std]` Rust contract SDK with multi-action transactions, index queries, and 256-block sandbox fold fixes, and adopts `sync_call` Appendices B–E.

## [0.1.0-beta.14] - 2026-12-13

Coordinated `bpauth2` BP Peering Security Upgrade, Per-Host P2P Admission & Gossiped-Transaction DoS Caps, Bounded RSS & Zero-Scratch Fork-DB, Windows exFAT/NTFS/ReFS WAL Rollover + Hosted Windows CI, Live Legacy DPoS -> Savanna Follower Transition, Spring Consensus & Chain API Parity, Independent Alcor Finalizer Cross-Check, Playground & Agent Skills, Wire/`sysio` `S1`-`S4` Foundation, `sync_call` v1 Spec + Stage 1, and Multi-Tier Host-Function Vectors (`mldsa_verify` + `ed25519_verify`) release of **`antelope-rust`**.

### Breaking Changes & Operator Notes

- **Coordinated `bpauth1` -> `bpauth2` BP Peering Upgrade (#42):** Binds BP peering auth proofs to connection role (`Dialer`/`Listener`) under `antelope-bp-auth-v2`. `v0.1.0-beta.14` nodes advertise and accept only `bpauth2`; upgrade peering nodes together.
- **Per-Host P2P Admission Caps & Misbehavior Cooldown (#48):** Adds `[p2p]` `max_peers_per_host = 8`, `misbehavior_cooldown_secs = 10`, `misbehavior_cooldown_max_secs = 600` (per IPv4 or IPv6 `/64`, loopback exempt; raise or disable behind external NAT/proxies).
- **Gossiped-Transaction Failure Budgets & Hard Deadlines (#68):** Adds `[p2p]` `failed_trx_budget_ms = 250` and `failed_trx_refill_ms_per_sec = 50`, a shared node-wide `FailedTrxBudget` across public and BP listeners, hard deadlines on non-HTTP push lanes, and full-pool pre-check after deduplication.

### Highlights

- **RSS Memory Cap, Zero-Scratch Fork-DB & Bounded Cold Reads (#34, #36, #38, #39, #41, #51):** Bounds PQ action-proof payloads (4 MiB/block, 32 MiB/window, `details_omitted` + code `3990001`), zero-scratch fork-DB branch switches, off-lock cold block reads, 8-handle runtime cap, and 6-slot P2P sync cap with HTTP 408 admission deadlines.
- **Windows exFAT / NTFS / ReFS WAL Rollover & Hosted Windows CI (#40, #44, #46, #47):** Atomic `blocks_tip.wal.previous` fallback with delete-shared detached readers, hardened recovery/cleanup, and hosted `Windows Storage` CI job.
- **Live Legacy DPoS -> Savanna Follower Transition (#57, #31):** Legacy DPoS snapshot followers cross `switchtosvnn` live with restart/snapshot parity and zero chain-name special cases.
- **P2P Intake & DoS Hardening (#42, #48, #54, #58, #68):** `bpauth2`, per-host limits & cooldowns, side-branch producer-signature-first validation, progressive 64 KiB->2x frame buffer sizing with 16 KiB pre-handshake cap, and gossiped-transaction failure budgets.
- **Spring Consensus & Chain API Parity (#32, #33, #35, #64):** Native auth action parity, hard-fail scheduled tx billing, 5 new Spring chain routes, and `get_account` `cpu_limit.available` / `net_limit.available` parity (`max - used`).
- **Alcor Light-Client Finalizer Cross-Check (#52) & Docs/Pages (#37):** Opt-in snapshot verifier cross-checks WASM finalizer policy against Spring `get_finalizer_info` before reporting ready.
- **Smart Contract Playground, MCP Resources & Agent Skills (#43, #45, #49):** Theme refresh, keyboard nav, bundled `playground://skills/` MCP resources, and portable `.agents/skills` contract guides.
- **Wire / `sysio` Single-Binary Parity (`S1`-`S4` Foundation: #50, #56, #59, #61):** Parity spec, `wire_sysio_v1` codecs & finality hashes, `nodeop` P2P catch-up & capture CLI, indexed WIRE v1 BLAKE3 snapshot reader library, and profile-tied `eosio`/`sysio` identity validation.
- **`sync_call` v1 Spec & Stage 1 Preconditions (#55, #53, #62):** Locked `docs/research/sync-call-invariants.md`, iterator parity characterization, three-scope host context split, `FrameSavepoint`, `Arc`-pinned modules, nested-only `PoolExhausted` fallback, and depth-16 multi-tier tests.
- **Cross-Implementation Host-Function Vectors (#60, #65):** Draft-1 JSON schema, 71 `mldsa_verify` + 58 `ed25519_verify` vectors, and 32 MiB native multi-tier runner asserting zero stack/pool/Winch fallbacks.

## [0.1.0-beta.13] - 2026-12-12

SHiP Genesis Block `#1` + Offline Backfill, Spring 1.2.2 P2P Catch-Up Parity, `ModernCryptoV2`, Topology Gossip Phase 2 Encrypted BP Auto-Peering, Quiet Follower `-65%` CPU Optimization, and One-Binary Legacy DPoS / WAX Core (`W1`–`W4`) release of **`antelope-rust`**.

### Highlights

- **SHiP Genesis Block `#1` Emission & Offline Single-Segment Backfill (#28):**
  - Wires `ShipWriter` through legacy `genesis_replay` so fresh genesis syncs emit contiguous SHiP blocks, action traces, and state deltas from block `#1` through the Savanna handoff (`#85` -> `#86`) with zero gaps or duplicates.
  - Adds `antelope-node ship backfill --stop-block <N>` so already-synced `native-v2` archives (`ship-86-1000000.{zseg,zidx}`) can regenerate only segment 1 (`ship-1-1000000.{zseg,zidx}`) and swap in place while safely superseding the `#85` full-state sidecar.
- **P2P Catch-Up Live-Block Gating & Handshake Refresh (#30):**
  - Matches Spring 1.2.2 `net_plugin` behavior by suppressing unsolicited live `SignedBlock` broadcasts to peers actively draining a sync range or lagging `> 10` blocks behind, preventing Spring `rejected_block ... max violations reached` disconnects while automatically refreshing handshakes and resuming live delivery on catch-up.
- **One-Binary Legacy DPoS & WAX Core (`W1`–`W4`: #22, #25, #26, #27):**
  - Ships `specs/wax.toml` and `specs/wax-testnet.toml` plus runtime-gated `env.verify_rsa_sha256_sig` (`custom_intrinsics`, zero per-chain builds).
  - Adds generic legacy DPoS v8 `bs_l` snapshot restore, durable DPoS checkpoints, persistent legacy DPoS follower (fork choice, rollback, restart, P2P), and full deferred transaction lifecycle (`create`/`replace`/`cancel`/`onerror`/RAM).
- **`ModernCryptoV2` Host Intrinsics (#21):**
  - Adds 7 runtime-gated crypto host intrinsics (`ed25519_point_add`, `ed25519_scalar_mult_base`, `ed25519_weighted_sum`, `ed25519_verify_batch`, `secp256k1_point_add`, `secp256k1_weighted_sum`, `bip340_verify`) with unified `0/-1` ABI and Winch -> Wasmi parity.
- **Topology Gossip Phase 2 — Encrypted BP Auto-Peering (#18):**
  - Adds opt-in `+bpauth1` encrypted BP auto-peering (`SentryPeeringCert`, `NetMessage 16`, `LivePeerReconciler`) with full Spring `v1.2.2` interop.
- **Quiet Follower `-65%` CPU Optimization (#23) & Clean Shutdown (#24):**
  - Eliminates redundant BLS point decompression on quiet followers (cutting 8-peer follower CPU by ~65% with zero validation removed) and joins vote-verification worker threads cleanly on shutdown.
- **Storage Guide Precision (#29):**
  - Clarifies `native-v2` 400M-block `.zidx` index sizing (`3.2 GB` vs `100 MB`, `32×`) and labels synthetic `repack` fixtures accurately.

## [0.1.0-beta.12] - 2026-12-11

Full Block `#1` Plain Spring `genesis.json` -> Savanna Replay, Opt-In `native-blst` BLS12-381 Verification, P2P Topology Gossip Phase 1, Domain 3 Taproot MPC Verification, WebTransport Hot Cert Rotation, and Live Alcor Browser Light-Client Demo Polish release of **`antelope-rust`**.

### Highlights

- **Full Block `#1` Plain Spring `genesis.json` -> Savanna Replay (#11, #14, #15):**
  - Bootstraps and replays legacy Spring chains from block `#1` using a plain Spring `genesis.json` through legacy DPoS two-stage LIB (`proposed -> pending`), protocol feature preactivations (`PREACTIVATE_FEATURE`, `WTMSIG_BLOCK_SIGNATURES`, `SAVANNA`), and the live `SAVANNA` BLS finality handoff with 25/25 Spring v8 snapshot section parity and live Alcor P2P sync.
- **Opt-In `native-blst` BLS12-381 Vote Verification (#12):**
  - Adds opt-in `--features native-blst` assembly-accelerated BLS12-381 verification in `antelope-finality` (~25% faster vote verification on x86_64) while keeping `wasm32-unknown-unknown` 100% pure Rust with zero `blst` dependencies.
- **P2P Topology Gossip & Schedule Advisor Phase 1 (#17):**
  - Adds opt-in `+topo1` signed bilateral P2P latency/propagation telemetry on the existing P2P socket, deterministic integer TSP/2-opt schedule recommendations, and read-only `GET /v1/monitor/topology` with zero impact on Spring peers.
- **Domain 3 BIP-340 Schnorr & BIP-341 Taproot MPC Verification (#13) & Mode 2 Signature Replication:**
  - Adds on-chain Domain 3 BIP-340 Schnorr + BIP-341 key-path Taproot verification in `contracts/mpc-signer` with zero ABI change, plus committee-wide P2P `SignedResponse` cache replication and `offchain_only_domains` / Mode 2 relayer fallback in `antelope-mpc`.
- **WebTransport Short-Lived Certificate Rotation (#16) & Live Alcor Browser Demo (#7, #8, #9, #10):**
  - Adds 14-day self-signed ECDSA P-256 WebTransport hot certificate rotation (7-day swap without dropping sessions) and SHA-256 leaf pinning via `/v1/chain/get_light_stream_info`.
  - Moves Alcor browser demo verification into a Web Worker (smooth UI responsiveness), adds live sync timeline + explicit near-live start, and fixes single-step reconnect intent.
- **Shadow Per-Table Moving-Head Breakdown:**
  - Adds `moving_head_skips_by_table` (`code::table` map) to `antelope-node shadow` JSON reports and summary logs alongside the existing `moving_head_skips` total.

## [0.1.0-beta.11] - 2026-12-11

Browser Light Stream (WebSocket + HTTP/3 QUIC `WebTransport`), Live Alcor Testnet Light-Client Demo, macOS MDBX Startup Fix, and `antelope-mpc` WAN & Relayer Hardening release of **`antelope-rust`**.

### Highlights

- **Native Zero-Polling Browser Light Stream (WebSocket & HTTP/3 QUIC `WebTransport`, #6):**
  - Adds native finalized-header push streaming over WebSocket (`GET /v1/chain/light_stream`) and HTTP/3 QUIC `WebTransport` (`[light_webtransport]`), plus capability discovery via `/v1/chain/get_light_stream_info`.
  - Ships a multi-source browser SDK (`@eosrio/antelope-light-client/stream`) with automatic `WebTransport` -> WebSocket fallback and origin-validated streaming.
- **Live Alcor Testnet Browser Light-Client Demo & Cross-Origin Browser RPC (#4, #5):**
  - Adds the interactive live Alcor Testnet Savanna light-client demo (`tools/light-client-demo/alcor.html`) verifying live finality headers directly in the browser via WASM.
  - Hardens cross-origin browser RPC reads with CORS-preflight-free simple-POST requests and sticky HTTP `415 Unsupported Media Type` fallback.
- **macOS MDBX 64-Bit Mach Memory Sizing Fix (#3):**
  - Vendors `mdbx-sys` 14.4.0 with the upstream Darwin `host_statistics64` count backport, eliminating `mdbx_get_sysraminfo() rc 45` startup errors on macOS.
- **`antelope-mpc` WAN & Relayer Hardening:**
  - Makes `observe_and_sign` idempotent with an RAII `InFlightGuard`, automatic state rollback on failure, and alternate `t`-subset fallback.
  - Adds deterministic `request_id % N` leader stagger (`20 s`), configurable `mpc_http_timeout_secs = 300`, `15 s` TCP connect timeouts with 3 retries, and an isolated observer mutex with unlocked OT cryptography to avoid blocking concurrent requests over WAN links.

## [0.1.0-beta.10] - 2026-12-10

Live Alcor Testnet Chain Signatures & Savanna Action-Proof hardening release of **`antelope-rust`**, expanding the node's bounded `LightProofCache` to a 1-hour Alcor window (`18,000` blocks), enriching `/v1/chain/get_action_proof` with zero-extra-roundtrip action/receipt envelopes and filter-based leaf discovery, and shipping WAN-resilient `antelope-mpc` relayer, O(1) same-generation Savanna observer jump proofs, and incremental per-pair OT triple generation.

### Highlights

- **Configurable 1-Hour `LightProofCache` (`antelope-node`):**
  - Expands the default `LightProofCache` window to **`18,000` blocks** (≈ 1 h on Alcor 200 ms Savanna; ~24.8 MiB idle / ~40.4 MiB active via `Arc`-deduplicated finalizer/proposer policies and sparse non-`onblock` action detail retention), configurable via `[storage].light_proof_cache_blocks` / `--light-proof-cache-blocks` (up to `100,000` blocks).
- **Enriched `/v1/chain/get_action_proof` & Filter-Based Leaf Discovery:**
  - Enriches `ActionProofResponse` with backwards-compatible optional `chain_id`, `action`, `return_value`, and `receipt` fields so MPC/IBC relayers can assemble verified proof envelopes in a single HTTP roundtrip without breaking existing `SavannaActionProof` consumers.
  - Adds action-leaf discovery filters (`account`, `action_name`, `receiver`, `data_prefix_hex`, `data_contains_hex`, `occurrence`) so callers locate exact `mpc.signer::sign` receipts while skipping `eosio::onblock` at `leaf_index = 0`.
- **`antelope-mpc` Relayer Alignment & O(1) Same-Generation Observer Jump:**
  - Hardens `antelope-mpc relayer` with string-or-number `u64`/`u32`/`u8` table-row deserialization (matching live Spring/Alcor JSON), full `use_action_proofs = true` `SignRequestProofEnvelope` assembly from enriched `antelope-node` responses, and strict `block_num_or_id` + `receiver` action-proof filtering.
  - Adds O(1) same-generation Savanna finality jumps (`SavannaMpcObserver::apply_same_gen_jump_proof` / `sync_to_finalized_block_from_http`) verifying 2-chain BLS12-381 Strong QC finality across multi-thousand-block gaps against the observer's pinned active `FinalizerPolicy` in 3 RPC calls (`get_light_bootstrap` + follow-up `get_block_header`s).
- **WAN-Resilient Ceremony Timeouts, Incremental Triples & Runbook:**
  - Splits peer transport timeouts into configurable `peer_io_timeout_secs` (`60 s` default) and `ceremony_io_timeout_secs` (`300 s` default) for wide-area DKG/triples/refresh/reshare ceremonies.
  - Supports incremental per-pair `POST /v1/mpc/triples` generation (`pair_index` / multi-pair batching) and updates `docs/mpc-alcor-committee.md` with a copy-pasteable secret-generation snippet.

## [0.1.0-beta.9] - 2026-12-10

Alcor Testnet field-hardening, Savanna Genesis Bootstrap, and Spring v1.2.2 HTTP/ABI Parity release of **`antelope-rust`**, shipping FIPS 204 `env.mldsa_verify` (`ML-DSA-44/65/87`) & genesis `env.ed25519_verify` alignment, Savanna genesis chain creation (`init-genesis` / `--genesis-json`), separate block-log storage (`[blocks].dir`), all **12** fixes from Alcor Testnet `v0.1.0-beta.8` operator field testing & cross-wave audit, `antelope-mpc` observer bootstrap fallback hardening, and the P2P topology gossip & encrypted BP auto-peering RFC.

### Highlights

- **Alcor Testnet Field Report & Cross-Wave Hardening (12 Fixes):**
  - **Core, P2P, RPC & Replay Ops:** Hardens `[ha_mesh]` / `[node]` `vote_threads` configuration and clamping, RPC `TransactionReceiptTrx` variant handling, P2P reconnect backoff / protocol v11 handshake / dial timeouts, and accurate `tx_us_avg` replay reporting.
  - **Shadow Comparator Hardening (`antelope-node shadow`):** Adds resilient P2P keepalives, automatic HTTP RPC retries with crash-safe periodic report flushes, moving-head `onblock` system-table tolerance, and Alcor chain timing/key decoding alignment.
  - **Spring v1.2.2 HTTP Chain API & ABI Parity:** Adds `/v1/chain/get_table_by_scope` (with bounded deadline enforcement), `/v1/chain/get_producer_schedule`, `/v1/chain/get_finalizer_info`, and `/v1/chain/get_activated_protocol_features` (including off-writer `read_mode = "irreversible"` support); expands `/v1/chain/get_block` with decoded Savanna header/block extensions (`new_protocol_features`, `new_producer_schedule`, `finality_extension`, `additional_signatures`, `qc_extension`); and aligns `get_table_rows` JSON ABI formatting (`TimingSpec` `block_timestamp_type`, lowercase hex, 64-bit integer thresholds, fixed-17 floats, and legacy `EOS...` K1 keys).
- **Alcor Post-Quantum & Genesis Crypto Intrinsic Parity:**
  - Aligns `env.mldsa_verify` across FIPS 204 **`ML-DSA-44`**, **`ML-DSA-65`**, and **`ML-DSA-87`** gated by protocol feature `MLDSA_VERIFY` (`500001`), alongside genesis-enabled `env.ed25519_verify`, verified across `wasmi`, `winch`, and `cranelift` against a 60-case oracle corpus.
- **Savanna Genesis Bootstrap & Separate Blocks Directory:**
  - Ships `antelope-node init-genesis` and `--genesis-json` / `[chain].genesis_json` for bootstrapping new Savanna networks directly from genesis without a snapshot.
  - Adds `[blocks].dir` / `--blocks-dir` so block logs can live on a separate volume from MDBX/redb state storage.
- **Threshold MPC Observer Resilience (`antelope-mpc`):**
  - Prefers and falls back to `bootstrap_json_path` in `init_observer` when the RPC node head has already advanced past `trust_anchor`.
- **Research & Architecture (`docs/research/p2p-topology-gossip.md`):**
  - Publishes the draft RFC for P2P topology gossip, encrypted `+bpauth1` / `SentryPeeringCert` zero-restart BP auto-peering, `validated_only` BP transaction relay, post-resolution DNS SSRF protection, and deterministic producer schedule latency optimization.
- **CI Reliability:**
  - Stabilizes `validate_receipt_block_apply_ignores_local_wall_clock_deadline` under contended debug CI runners and keeps the Privacy & Secret Leak Scan green without RFC 1918 false positives.

## [0.1.0-beta.8] - 2026-12-10

Production Readiness, Post-Quantum Wave 3, and Dynamic MPC Committee milestone release of **`antelope-rust`**, closing all **88/88** Phase 0 production readiness findings with **43,199-block** bit-exact Spring `v1.2.3-alpha1` replay parity (`0` snapshot diffs, `0` delta diffs), shipping live Post-Quantum Savanna & `AMPC02` (`ML-DSA-65`, experimental `FN-DSA-512`/`1024`), verifiable `2-of-3 ↔ 3-of-5` MPC committee resharing with native Bitcoin Taproot & Reference Relayer, and unified operator logging (`compact`/`json`/`spring` + native rolling files).

### Highlights

- **Phase 0 Production Readiness Hardening (`PRR-001`–`PRR-088`, 88/88 Closed & Bit-Exact Spring Parity):**
  - **Empirical Consensus Parity (`telos-testnet`, Spring `v1.2.3-alpha1`):** Replayed **`43,199`** consecutive live blocks (`15,150,410` state rows, `2,053` transactions, `47,982` actions, `43,191` Savanna QCs on native Winch + MDBX) with **`0`** snapshot diffs and **`0`** SHiP delta diffs across all **25/25** snapshot sections.
  - **Core Consensus, WASM & Codec Hardening:** Full Spring `onblock` classification and `TransactionReceiptTrx::Id` state machine (`Expired`/`Executed`/`SoftFail`/`HardFail`, `eosio::onerror`, RAM refund); upstream `rs-abieos` `CodecLimits`/`DecodeBudget` with cancelable JSON/binary conversion; strict FC extension caps (`MAX_*_EXTENSIONS = 64`); governance-aware OS execution thread stack sizing (`32 MiB` baseline + transparent `wasmi` fallback); and deterministic subjective/objective transaction CPU deadlines (`max-transaction-time`, `read-only-trx`).
  - **Storage, SHiP, HA & Fail-Stop Reliability:** Strict block-log-and-SHiP-before-state durability ordering (`PRR-054`/`074`), MDBX `DurabilityMode` (`NoMetaSync`/`Deferred`/`Durable` avoiding `MDBX_UTTERLY_NOSYNC`, pinned RO snapshot scans, Checkpoint v2), O(1)-RAM SHiP full-state delta streaming (`PRR-061`), `PRR-069` reply-then-vote P2P broadcast, `PRR-041` producer watermarks & restart signing ceilings, `PRR-062`/`078` fail-stop `CriticalFailureSlot` supervision, and `BlockReverted` Deep API restore diffs.
- **Track P1 Wave 3 — Post-Quantum Savanna & Hybrid PQ MPC (#2):**
  - **Expanded PQ Cryptography (`ML-DSA-65` & Experimental `FN-DSA-512`/`1024`):** Adds FIPS 204 Level-3 `ML-DSA-65` and experimental FIPS 206 Falcon `FN-DSA-512`/`1024` alongside `ML-DSA-87` and `LMS`, exposing `env.fndsa_verify` and dual `ML-DSA-65`/`87` verification in Modern Execution Profile `(0, 1)`.
  - **Live PQ Savanna Consensus, Mesh & Light Client Proofs:** Adds `VerifiedPqQcProof`, parallel PQ QC verification, off-thread PQ tx prechecking across all 5 PQ schemes (`block_gate`), live Header Extension ID 4, `safety.dat v2` voters, `AHAM02` hybrid PQ HA mesh, `PqSavannaMpcObserver`, `AMPC02` hybrid PQ MPC transport, `wasm32` PQ action proofs, and cryptographic binding of `finality_mroot_claim` to the QC-signed `finality_digest_data_v1` preimage.
- **Track P6 Phase 2 — Dynamic Committee Resharing, Bitcoin Taproot & Reference Relayer (`antelope-mpc`):**
  - **Zero-Key-Rotation Committee Resharing (`2-of-3 ↔ 3-of-5`):** Verifiable live threshold resharing across all domains (`secp256k1`, `Ed25519`, `BLS12-381`) keeping bit-identical root public keys and derived EVM/Solana/Antelope/BTC addresses while locking out removed operators and persisting updated committee metadata in encrypted vaults.
  - **Domain 3 Native Bitcoin Taproot (BIP-340 / BIP-341 / BIP-350) & EOSIO-Canonical K1:** Adds 2-round FROST Schnorr signing with proof-gated key-path tweaking and `eosio_canonical` retry support for direct Antelope K1 transaction signing.
  - **Reference Relayer & Control API Hardening:** Ships `antelope-mpc relayer` (LIB-gated chunked reader + broadcast), mandatory Bearer token auth on HTTP control endpoints, `CeremonyAbort` authentication, and the multi-operator committee runbook (`docs/mpc-alcor-committee.md`).
- **Unified Structured Operator Logging (`[node].log_format`, Rolling Files & Live Alcor Proof):**
  - Adds `[node].log_format = "compact" | "json" | "spring"` with UTC-millisecond timestamps, per-round `PROD` summary tracking, configurable `status_interval_secs`, default `libmdbx=warn,info` filtering, and pure-Rust cross-platform `[node].log_file` daily/hourly/size rolling archives (verified live on 3-node Alcor Testnet HA DVT with `30/30` zero-missed-blocks `rioblocks` rounds, avg `1.33 ms`, bit-exact with Spring `nodeos`).

## [0.1.0-beta.7] - 2026-12-09

Track P6 Chain Signatures / Threshold MPC beta release of **`antelope-rust`**, shipping the hardened multi-process `antelope-mpc` companion network, zero-fork `#![no_std]` Rust `mpc.signer` contract (verified live on Alcor Testnet -> Ethereum Sepolia & finalized on Solana Devnet), the dual-client SHiP v1 shadow comparator (`antelope-node ship diff`), and the zero-dependency programmatic release video generator (`tools/release-video`).

### Highlights

- **Track P6 — Hardened Multi-Process Threshold MPC / Chain Signatures (`antelope-mpc`):**
  - **Presignature-Free Threshold Cryptography Across 3 Domains:**
    - **Domain 0 (`secp256k1` ECDSA):** Dealerless 2-round Pedersen DKG + proactive refresh (`GHSA-wgq8-vr6r-mqxm` threshold-change guard), compile-time single-use pairwise 1-of-16 OT Beaver triples (`BeaverTripleShare` non-`Clone`, verified public shares & `triple_id`), presignature-free 3-round ECDSA with **active identifiable abort** in Round 2/3 before revealing `s_i`, and strict `R.x < n` enforcement for Ethereum `ecrecover` / EIP-1559 (`recovery_id ∈ {0, 1}`).
    - **Domain 1 (`Ed25519` FROST):** 2-round threshold Schnorr/Ed25519 supporting arbitrary-length cross-chain messages (such as native Solana wire transactions) bound on-chain via `SHA-256(ed25519_message) == payload_hash`, with strict subgroup/small-order torsion validation on all commitments.
    - **Domain 2 (`BLS12-381` CKD):** 1-round publicly verifiable blinded Confidential Key Derivation with Spring `BLS_PRIMITIVES2` LE wire output.
    - **Memory & Protocol Hardening:** Volatile `zeroize` scalar scrubbing across DKG, refresh, OT, ECDSA, FROST, and CKD; non-identity high-degree checks preventing degree collapse; strict `OnChainSignReceipt` `fc::raw` verification & atomic replay protection in `SavannaMpcObserver`; RFC 3986 URL percent-decoding and bounded FIFO caching (`4096`) on the HTTP API.
  - **Multi-Process Encrypted Mesh, Vaults & Parallel Fan-Out (`antelope-mpc peer-keygen` / `antelope-mpc node --config <toml>`):**
    - Mutually authenticated, forward-secret `AMPC01` encrypted TCP peer transport (pinned Ed25519 allowlist + ephemeral X25519 + `±30s` anti-replay + transcript-bound `HKDF-SHA256` + directional monotonic `ChaCha20-Poly1305`).
    - Encrypted per-node share vaults (`ChaCha20-Poly1305` + `PBKDF2-HMAC-SHA256`, atomic tmp+fsync+rename, Feldman-verified on reload).
    - Bounded TCP connect timeouts (`2s` RPC / `350ms` probe), parallel scoped-thread RPC fan-out across liveness discovery, `sync_block`, and ECDSA/FROST/CKD signing rounds, plus 5s dead-peer backoff on `sync_block`.
    - Pure-Rust Ethereum EIP-55 / EIP-1559 Type-2 RLP and Solana Base58 / `SystemProgram::Transfer` transaction builders (`cross_chain.rs`).
- **Zero-Fork Spring `(0, 0)` `mpc.signer` Contract (`contracts/mpc-signer`):**
  - `#![no_std]` Rust smart contract compiling via `antelope-playground` (zero CDT) to **`21.6 KiB`** strict Spring `(0, 0)` MVP WASM + ABI 1.2 (`1,856 B` packed).
  - Dual `env.k1_recover` verification (`derived_pubkey == root_pubkey + tweak*G` + `k1_recover(sig, payload_hash) == derived_pubkey`) with low-S enforcement, `OnChainSignReceipt` action return values committed into `action_mroot`, Mode 1 inline callback dispatch, Mode 2 off-chain fetch, zero-RAM-delta `respond`, `cancelreq` RAM reclamation, and zero-`chain_id` / self-reentrant callback guards.
- **Live Multi-Chain Testnet Proof (Alcor Testnet -> Ethereum Sepolia & Solana Devnet):**
  - Deployed `mpc.signer.wasm` on live Alcor Testnet (`antrusttest1`, block `#6175215`), ran 3-process networked DKG + encrypted vault reload + proactive refresh (`epoch 0 -> 1`).
  - **Alcor Testnet ECDSA + Ethereum Sepolia:** `antrusttest1::sign` (`#6176383`) -> Savanna LIB `SavannaActionProof` -> 2-of-3 OT ECDSA -> live Alcor BPs verified both `env.k1_recover` checks and finalized `antrusttest1::respond` (`#6176395`, tx `000ce6595a19bd0ae1845e021dc5854162fb1915f0f47c1efc73cc4a027dfade`), and public Sepolia RPC `eth_sendRawTransaction` parsed the EIP-1559 tx and passed `ecrecover` to `0x3AbCb45F09aAee51B0D11B1B2A5F4ab1D4f4dCF1`.
  - **Alcor Testnet -> Finalized Solana Devnet (Live 2-of-3 Kill Failover):** Triggered by live Alcor `antrusttest1::sign` (`#6203883`, tx `7ec9727e11de8ad4091153886cdc618d92594716c245ab4910ecfb4cf60b9248`), killed Node 3 live, signed with surviving `{1, 2}` on post-refresh `epoch 1` shares, and finalized on public **Solana Devnet** slot `531112852` (`64WrZ6TSK6nRyQJNuM8aw7snZkER2LXWiiQMBd4hXdHwWBmb9mWxxpX14qfRVmBc8By2etFczMu8aS9PAMypjhQn`, `3.83s` end-to-end, `SystemProgram::Transfer` + SPL Memo v2).
- **Dual-Client SHiP v1 Shadow Comparator (`antelope-node ship diff`) & Fleet-Router Spec:**
  - Compares live SHiP v1 streams from two endpoints (`antelope-rust` vs. `nodeos`) across blocks, traces, and deltas with canonical parity diagnostics and a `fleet-router` shadow integration specification.
- **Programmatic Release Video Generator (`tools/release-video`):**
  - Zero-dependency WebGL2 + Chrome CDP + `ffmpeg` animated release intro generator (`MP4` + budgeted `GIF`) parsed straight from `CHANGELOG.md`.
- **Release Packaging & CI Ergonomics:**
  - Release tarball now ships **`antelope-mpc`** alongside `antelope-node`, `antelope-cranelift-compiler`, and `antelope-playground`.
  - Enabled `[profile.dev.package.{bls12_381,curve25519-dalek,k256}] opt-level = 2` (~4× faster debug ECC tests) and shared `OnceLock` compilation + Winch JIT warmup in `mpc_signer_e2e`.

## [0.1.0-beta.6] - 2026-12-08

Major performance and multi-terabyte storage beta release of **`antelope-rust`**, cutting live RSS and writer-thread CPU sharply while introducing 4-mode stride-segmented storage (`native-v2` 64-block columnar Zstd, drop-in `AntelopeIO/spring` compatibility, zero-downtime `hybrid` migration, and legacy `native-v1`) plus offline streaming `repack` CLI tooling.

### Highlights

- **RAM & Writer-Thread CPU Optimization Surge (Live-Verified on Alcor Testnet 200 ms Savanna):**
  - **Eliminated Duplicate Wasmtime Pooling Slabs (`engine = "tiered"`):** Lowered `cranelift_engine` linear-memory keep-resident from `4 MiB` to `1 MiB` and replaced `Tiered` mode's duplicate `32 × 4 MiB` `winch_engine` pool with a lean cold-miss pool (`4 × 256 KiB`), dropping the combined pinned linear-memory ceiling from **`256 MiB → 33 MiB` (`-87.1%`)** and virtual address reservations by **`-112 GiB`**. Superseded Winch modules and pools are now dropped immediately upon Cranelift promotion.
  - **Bounded O(1) LRU Contract Cache & Hot-Path Clone Reduction:** Replaced unbounded prepared-module `HashMap` caches across `Wasmi`, `Wasmtime`, and `Lockstep` with a zero-`unsafe` O(1) arena doubly-linked-list `PreparedModuleLru` (`128`-module default cap with transparent sub-ms `.aclr` disk reload on miss), collapsed 3 SipHash lookups per action into 1 `FastBuildHasher` slot lookup, and removed redundant per-block/per-action clones.
  - **Coalesced `fork_db.persist()`, 64-Block Disk-Backed SHiP RAM Cap & Off-Thread `antelope-ship-writer`:** Fixed an every-block `fork_db.dat` double-`fsync` bypass so reversible persistence properly coalesces onto the 25-block durable checkpoint, fork switches, and clean shutdown (keeping `SB-04` `safety.dat` strictly synchronous); capped disk-backed `ShipArchive` hot RAM at **`64` blocks** (down from `4,096`); and offloaded SHiP packing, compression, and disk writes off `antelope-chain-writer` onto a bounded ordered `antelope-ship-writer` thread with deterministic flush barriers.
  - **Zero-RAM `BlockLog` Index & O(1) Startup:** Removed `BlockLog`'s unbounded in-RAM `id_to_num` `HashMap` and `Vec<IndexEntry>` completely (`get_raw_block_by_id` extracts `block_num` from big-endian `block_id[0..4]` for O(1) disk lookup in `0 B` of per-block RAM) and switched startup validation to O(1) tail checks.
  - **Live Alcor Testnet Results (200 ms Savanna / 5 blk/s, `mdbx`/`tiered`, 60 consecutive zero-missed-blocks `PROD`):** `VmRSS` dropped **`208.9 MiB → 56.2 MiB`** (`RssAnon` `55.1 MiB → 27.8 MiB`), `VmSize` dropped **`326.2 GiB → 212.4 GiB`**, `antelope-chain-writer` CPU **`5.0%`**, median block apply **`287 µs`** (`p99 = 747 µs`, `lib_flush = 9 µs`).
- **Multi-TB Stride-Segmented & Drop-In Spring-Compatible Storage (`[blocks]` & `[ship]`):**
  - **4 Unified Storage Formats (`format = "auto" | "native-v2" | "spring" | "hybrid" | "native-v1"`):**
    - **`native-v2` (`ANTBLKZ2` / `ANTSHPZ2`):** Pure-Rust (`ruzstd`, zero `unsafe`) 64-block columnar Zstd stride segments with independent per-stream frames (`ShipStreamMask` skips decompressing unrequested streams), 16-byte `.zidx` O(1) chunk index, crash-safe `*_tip.wal`, bounded LRU decoded-chunk cache, and `Read::take(limit + 1)` decompression-bomb guards — achieving **`11.5×–12.4×`** block shrinkage and **`21.8×–30.3×`** SHiP shrinkage vs uncompressed (`3.9×–6.3×` smaller than single-block zlib).
    - **`spring`:** Byte-exact `AntelopeIO/spring` `blocks.log`/`blocks.index` (v1/v2/v3 + pruned RO + v3 RW) and 3-catalog `state-history/` (`trace_history`, `chain_state_history`, `finality_data_history`, all 3 payload sub-header generations, zlib `0..=9`, pruned RO) with automatic `BlockLog` fallback in `ship_server` so `fetch_block = true` works seamlessly.
    - **`hybrid`:** Zero-downtime migration reading existing Spring directories strictly read-only up to `hybrid_cutoff.toml` while writing all new blocks in `native-v2` (with startup `cutoff <= committed_lib` guard).
  - **Multi-TB Operations & Offline Streaming `repack` CLI:** Shared `segment_catalog` stride rotation (`stride`, `max_retained_files`, cross-FS `archive_dir` NVMe → HDD archival, exclusive `.antelope.lock`, bounded 8-FD LRU cache, Windows-safe close-before-rename rotation), per-stream `[ship]` toggles (`trace_history`, `chain_state_history`, `finality_data_history`), `antelope-node blocks repack` & `antelope-node ship repack` (`--verify` SHA-256 read-back), multi-segment Prometheus `antelope_storage_bytes` metrics, and full documentation in `docs/storage.md` & `docs/examples/node-config.example.toml`.
- **Startup & Dependency Hardening:**
  - Joins `antelope-chain-writer` and drops `OpenedChainState::shared_backend` cleanly before returning bootstrap errors (fixing a Linux `libmdbx` retry lock race) and updates yanked `serde`/`serde_core`/`serde_derive` `1.0.229 → 1.0.230`.

## [0.1.0-beta.5] - 2026-12-08

Beta release of **`antelope-rust`**, shipping the Track P7 In-Browser WebAssembly Savanna & Post-Quantum Light Client (WASM engine, TypeScript SDK, node light-proof RPCs, and interactive GitHub Pages browser verifier), backwards-compatible SHiP v1 per-record Zlib compression with crash-safe physical compaction and explicit unlimited retention UX, and Track P6 Modern Execution Profile `(0, 1)` cross-chain signature verification intrinsics.

### Highlights

- **Track P7 — In-Browser WebAssembly Light Client (`antelope-light-wasm` & `@eosrio/antelope-light-client`):**
  - Compiles `antelope-primitives`, `antelope-crypto` (pure-Rust `k256` fallback on `wasm32` verified bit-for-bit against `libsecp256k1` with `getrandom` `wasm_js`), and `antelope-finality` cleanly to `wasm32-unknown-unknown` with zero `unsafe`, exposing `SavannaLightClient`, `PqSavannaLightClient`, standalone BLS12-381 & PQ QC verifiers, and Spring v8 snapshot prefix extraction (explicitly rejecting v7) in a ~355 KiB gzipped WASM module (`[profile.wasm-release]`).
  - Adds two-step `SavannaActionProof` verification (`verify_savanna_action_proof`) cryptographically binding action receipts through the `action_mroot` Merkle branch and Savanna finality leaf digest into a BLS12-381 finalized block.
  - Wires lock-minimal, fork-switch-safe `LightProofCache` (`512`-block sliding window) and light-proof HTTP endpoints (`/v1/chain/get_block_header`, `/v1/chain/get_light_bootstrap`, `/v1/chain/get_action_proof`) into `antelope-node` with mock-free loopback HTTP-to-light-client E2E tests.
  - Ships the zero-dependency TypeScript/ESM SDK (`packages/antelope-light-client`), an interactive dual-mode browser verifier (`tools/light-client-demo` deployed on GitHub Pages with real 16-block `telos-testnet` Savanna v8 verification, 6 live tamper-rejection tests, `SavannaActionProof`, and `ML-DSA-87`/`LMS` PQ verification), full Light Client documentation (`docs/light-client.md`), and a dedicated `wasm32-light-client` CI gate.
- **SHiP v1 Per-Record Zlib Compression, Physical Compaction & Retention UX (`[ship]`):**
  - Adds backwards-compatible per-record Zlib compression (`FLAG_COMPRESSED_ZLIB`, pure-Rust `flate2`) to `ShipDiskStore` with bounded decompression, Adler-32 integrity checks, and trailing-byte rejection while seamlessly reading uncompressed v1 records.
  - Adds crash-safe atomic physical log compaction (`*.compact.tmp`) whenever finite `[ship].retain_blocks` prunes aged blocks, reclaiming real disk space safely across restarts.
  - Improves `[ship].retain_blocks` / `--ship-retain-blocks` ergonomics to accept `"unlimited"`, `"all"`, `-1`, or omission when `[ship].dir` is configured while keeping `0` backwards-compatible as unlimited.
- **Track P6 — Modern Execution Profile `(0, 1)` Cross-Chain Verification Intrinsics:**
  - Adds pure-Rust BIP-340 Schnorr (`verify_schnorr_bip340` via `k256`, verified against official Taproot vectors) and RFC 6979 low-S NIST P-256 ECDSA (`verify_p256_ecdsa`) verification in `antelope-crypto`.
  - Exposes `ed25519_verify`, `schnorr_bip340_verify`, and `p256_verify` in `antelope-wasm-frontend` and `antelope-host` strictly behind `FEAT_MODERN_CRYPTO_V1` / `ActivationGate::ModernCryptoV1`, keeping legacy Spring `(0, 0)` consensus and its 197 intrinsics completely untouched.
- **CI & Test Hardening:**
  - Replaces documentation CIDR examples with RFC 5737 test ranges in `config.rs` and hardens loopback ephemeral port reservation in `ha_mesh` tests.

## [0.1.0-beta.4] - 2026-12-08

Mainnet Hardening Sprint beta release of **`antelope-rust`**, adding crash-safe persistent on-disk SHiP v1 history storage, P2P priority queuing & duplicate-peer deduplication, NAT-friendly `[ha_mesh]` fallback dialing, and Spring-exact paginated `get_accounts_by_authorizers` RPC parity.

### Highlights

- **Persistent On-Disk SHiP v1 Archive (`[ship].dir` / `--ship-dir`):**
  - Introduces zero-`unsafe`, crash-safe `ShipDiskStore` (`ship_history.log` + fixed 80-byte `ship_history.index`, per-record IEEE CRC-32) with automatic startup torn-tail truncation, missing-index rebuild, atomic fork-rewind `truncate_from`, optional `retain_blocks` sliding-window pruning, and O(1) disk reads keeping historical payloads out of RAM.
  - Fails fast on startup with actionable guidance if an existing `ship_dir` has a non-contiguous gap behind the committed chain head (`--reset-from-snapshot` or a fresh `--ship-dir`).
- **P2P Networking Hardening (`[p2p].suppress_tx_gossip` / `tx_isolated_peers`):**
  - Shared inbound+outbound `PeerRegistry` `node_id` deduplication returning `GoAway(Duplicate)` (distinct from `SelfConnect`) and enforcing re-handshake identity/policy checks.
  - Biased priority P2P queues separating consensus frames (blocks, Savanna votes, sync/control) from bounded transaction traffic so transaction bursts never delay or drop blocks or votes.
  - Configurable BP peer transaction isolation via listener-wide `suppress_tx_gossip`, IP/CIDR allowlists (`tx_isolated_peers`), `node_id`, and `:blk` handshake hints.
- **NAT/Firewall-Friendly `[ha_mesh]` Bidirectional Dial Fallback:**
  - Adds fallback dialing for larger-`node_id` peers (`1.5 s` grace + exponential backoff) with symmetric deterministic duplicate-link tie-breaking and stale zombie-socket healing, automatically closing full 3-node meshes even when a peer sits behind an inbound firewall or NAT.
- **Paginated `POST /v1/chain/get_accounts_by_authorizers` & HTTP Abuse Hardening:**
  - Implements Layer-4 + HTTP Spring-exact `get_accounts_by_authorizers` supporting `{actor, permission}`, `"actor"`, `"actor@perm"`, and `PUB_K1_`/`PUB_R1_`/`PUB_WA_`/legacy `EOS` keys with deterministic sorting and lossless cursor pagination (`limit`, `lower_bound`, `more`).
  - Hardens HTTP request concurrency (keeping semaphore permits scoped to `spawn_blocking` across timeouts), framing (`413`/`431`/`400`/smuggling rejection), and `403` isolation on disabled `/v1/producer/*` and `/v1/ha/*` endpoints.

## [0.1.0-beta.3] - 2026-12-08

Patch beta release of **`antelope-rust`** hardening P2P fork recovery and live block-producer sync gating based on Alcor Testnet high-load testing.

### Fixes & Improvements

- **P2P Minority-Fork Recovery Re-Sync from `LIB + 1` (#1, thanks `@avral`):**
  - Introduces typed `UnlinkableBlockError` so outbound P2P sessions distinguish off-branch blocks from consensus validation errors.
  - Tracks per-session side-branch progress (`synced_to`), cancels in-flight Spring `net_plugin` sync ranges (`SyncRequest { start: 0, end: 0 }`) before re-requesting from `LIB + 1`, and grows the peer's canonical branch until Savanna fork choice switches head.
  - Compares exact `applied_block_id` against canonical `outcome.block_id` (preventing premature recovery exit on same-height `AddedNonHead` collisions), exits stale recovery automatically when another peer advances LIB past `synced_to`, clears stale `pending` entries on reset, and logs recovery transitions via `tracing::warn!`.
- **Stale-Head Producer Sync Gate (Spring `producer_plugin` parity):**
  - Gates automatic wall-clock block production so producers never build blocks on a stale head while catching up from old snapshots or lagging under load.
  - Suppresses local block building when replaying startup `fork_db`, trailing any connected P2P peer by `> 2` blocks (`TelemetryHub::max_connected_peer_head`), awaiting initial live sync (`> 15 s` head age), or stalled beyond `30 s` head age (still tolerating `1–4` consecutive offline preceding BPs once live).
  - Adds opt-in `[producer].enable_stale_production` / `--enable-stale-production` (default `false`) for isolated or single-node devnets.
- **Linux `[ha_mesh]` Durability & CI Fix:**
  - Honors `allow_non_durable` consistently on Unix parent-directory `fsync` in `HaFenceStore::write_atomic`, clearing the Linux-only Clippy `dead_code` lint.

## [0.1.0-beta.2] - 2026-12-08

Second public beta release of **`antelope-rust`**, adding native Active/Standby High Availability + Horcrux-style `t-of-n` Threshold BLS12-381 Distributed Validator Technology (Track P5), high-load execution Waves 1–6 (`24.7k tx/s` warm replay on real Alcor load blocks), Spring v8 topological snapshot interoperability, and Track P4 Deep API / WormDB streaming.

### Highlights

- **Track P5 — Native Active/Standby HA Mesh & `t-of-n` Threshold BLS12-381 DVT (`[ha_mesh]`):**
  - **Zero-Cert Encrypted Peer Mesh (`AHAM01`):** Pure-Rust WireGuard-style transport using pinned Ed25519 node identities, ephemeral X25519 key exchange, HKDF-SHA256 session keys, and ChaCha20-Poly1305 framing with zero new external crates and zero `unsafe`.
  - **Sub-2s Quorum Failover & `antelope-node witness`:** Built-in Raft-style quorum lease election, hardware monotonic-clock `HaSigningGate`, stateless ~8 MiB `antelope-node witness` tie-breaker daemon, synchronous quorum-ACK `safety.dat` (`SB-04`) replication before every BLS vote, Prometheus `antelope_ha_*` metrics, and `/v1/ha/status` + `/v1/ha/handoff` APIs.
  - **Zero-Missed-Blocks Graceful Drain & Coordinated Handoff:** `antelope-node drain --wait` and `antelope-node ha handoff` wait for active block rounds to complete, revoke signing, transfer monotonic `safety.dat`, and promote the standby cleanly with zero missed blocks (live-verified on Alcor Testnet).
  - **Horcrux-Style `t-of-n` Threshold BLS12-381 DVT:** Spring-exact Shamir/Feldman VSS splitting of existing on-chain `PVT_BLS_` keys (zero on-chain key rotation) plus dealerless 2-round Pedersen/Feldman DKG (`BlsDkgParticipant`) and 1-RTT `ThresholdSignRequest` signing. Every remote cosigner (standby producers and `witness`) independently persists strict monotonic local `safety.dat` (`SB-04`) before emitting its partial G2 signature, making single-node double-voting cryptographically impossible while outputting standard 96-byte `PUB_BLS_` and 192-byte `SIG_BLS_` signatures bit-for-bit identical to single-key Spring. Includes `antelope-node ha keygen|status|handoff|threshold-keygen|threshold-verify`.
- **Waves 1–6 High-Load Execution & Savanna Pipeline:**
  - Off-thread BLS QC verification, zero-`mprotect` Cranelift instance pooling with restored hardware guard traps, SoftFloat/FPU hot-path optimizations, host dispatch & MDBX `WriteMap` tuning.
  - Verified end-to-end across `997` real Alcor Testnet load blocks (`359,675` transactions, `0` divergences): **`24,697 tx/s`** warm on Linux x86_64 (`27.4k tx/s` ex-LIB, `0.2–0.3 ms` empty blocks, `0.5 µs/tx` `header_qc`) and **`18,480 tx/s`** warm on Apple Silicon M5.
- **Spring v8 Topological Snapshot Interoperability:**
  - Atomic v8 snapshot export with topologically-sorted table ordering verified directly in `AntelopeIO/spring v1.2.2` (`99 ms` snapshot load, zero errors, full `2,014`-block / `359k`-tx replay).
- **Track P4 — Deep API (`ADEP v1`) & WormDB Push Pipeline:**
  - Binary `ADEP v1` Deep API server with auth deadlines, bounded delta archive, fork-churn lag tracking, and async client SDK.
  - Native `WormWire v1` TCP client with buffered pipelining, burst coalescing, irreversible-only revert buffering, MVCC watermark prefix scanning, `StateCommitmentHook`, and live WormWire showcase console.
- **Documentation, CI & Security Hygiene:**
  - Bespoke Five-Layer Architecture SVG diagram and responsive documentation site with automated GitHub Pages deployment, transparent Antelope Gear README hero, `serde_json` advisory patch (`1.0.157`), and zero advisory ignores in `cargo-deny`.

## [0.1.0-beta.1] - 2026-12-07

First public beta release of **`antelope-rust`** — an independent, MIT-licensed Antelope (Spring / Savanna) full node, block producer, Savanna finalizer, and AI-native smart contract playground in Rust.

### Highlights

- **Sub-Millisecond Remote Block Acceptance & Live 30/30 Alcor Testnet Production:**
  - Live-verified alongside `AntelopeIO/spring` `v1.2.2` on **Alcor Testnet (200 ms Savanna)** producing consecutive `30/30` block rounds (`~0.61 ms` avg local block build, **`0.55 ms` median remote block apply**, **`0.18 ms` median `header_qc`**, `< 50 MiB` steady-state RSS).
  - **BLS12-381 G2 Subset Proof Fast Path (`69.7×` speedup):** Verifies any `15-of-21` remote Savanna QC subset from cached P2P votes in **`17.7 µs`** instead of `1.23 ms` full pairing.
  - **Off-Thread `PreRecoveryPool` + Zero-Alloc `ChainState` Fast Path:** Reaches **`38,411–38,542 tx/s`** in full `SavannaChainController` block-apply benchmarks (`21.4 µs/tx` `noop`, `45.8 µs/tx` `db-ins` matching Spring `eos-vm-oc`, `41.4 µs/tx` `db-iget` `20%` faster than Spring `eos-vm-oc`, and `6.1×` faster SoftFloat 3e `fpu`).
  - **Tiered Execution (`engine = "tiered"`):** Instant `Wasmtime Winch` readiness with non-blocking out-of-process `Cranelift` promotion (`antelope-cranelift-compiler`) and SHA-256-verified `.aclr` disk caching plus zero-`unsafe` `SoftwareBoundsGuard` for real CDT `memory.grow` contracts (`eosio`).
- **Crash-Resilient Zero-Snapshot Power-Loss Recovery:**
  - Atomic Copy-on-Write `MDBX` (`NoWriteMap` + `NoMetaSync` + coalesced `lib_sync_interval = 25` durable barriers), CRC-32 `BlockLog` with automatic torn-tail truncation and `blocks.index` rebuild, SHA-256 `.aclr` cache-miss fallback, and self-healing `ForkDbStore::open_or_recover` (quarantines torn/zeroed `fork_db.dat` and resumes seamlessly from MDBX + `BlockLog` + P2P in `< 1 s`).
  - Finalizer `safety.dat` (`SB-04`) remains strictly fail-closed to prevent double-voting after storage faults.
- **Canonical Spring RPC Parity, SHiP v1 & Operator Monitor:**
  - 28 off-thread `rs_abieos` HTTP/1.1 Chain & Producer API endpoints with exact upstream `AntelopeIO/spring` `exceptions.hpp` error codes (`3000000`–`3200006`) and `HostAbort` anti-spoofing priority.
  - Pure-Rust RFC 6455 SHiP v1 WebSocket server (`finality_data_history`) and embedded read-only Monitor WebUI (`/` + SSE + `/api/snapshot` + Prometheus `/metrics`).
- **CNSA 2.0 Post-Quantum Foundations (Track P1):**
  - Pure-Rust `rustls` hybrid `X25519MLKEM768` TLS 1.3 transport, `ML-DSA-87` signed artifact manifests (`antelope-node snapshot sign|verify`), `antelope-node keygen --type mldsa|lms`, and opt-in isolated `specs/pq-devnet.toml` PQ signatures & Savanna PQ finality (`ML-DSA-87` & `LMS/HSS`, `safety.dat` v2) with zero consensus drift on existing chains.
- **AI-Native Smart Contract Playground (`antelope-playground`):**
  - Zero-CDT embedded `#![no_std]` Rust SDK + `//@abi` ABI 1.2 synthesizer + `.wat`/CDT/raw-WASM Spring `(0, 0)` compiler, instant time-travel snapshots, ABI-decoded state diffs, lazy live RPC account forking, shrinking `InvariantFuzzer`, 15-tool stdio MCP server, and embedded Human Mission-Control WebUI (`serve`, `mcp`, `compile`, `demo`).
- **Verification & Brand:**
  - `593/593` passing workspace tests across `95` suites (`0` clippy warnings, `0` advisory ignores in `cargo-deny`, `1,534,565` SoftFloat C oracle & Berkeley TestFloat checks with `0` divergences).
  - Official **Antelope Gear** vector brand identity (`docs/assets/logo.svg`).
