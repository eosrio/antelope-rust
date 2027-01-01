# Block Production & Savanna Finalizer

`antelope-node` supports active block production (single-key and WTMsig multi-sig `BlockSigningAuthority::V0`) and active Savanna BLS12-381 finality voting with `SB-04` persist-before-vote crash safety.

## 1. Generating Keys (`antelope-node keygen`)

Generate OS CSPRNG keys directly with `antelope-node keygen`. Passing `--provider-out <PATH>` appends `PUB=KEY:<SECRET>` directly to your provider file and omits the private key from stdout:

```bash
# Generate a secp256k1 (K1) block-signing keypair
./target/release/antelope-node keygen \
  --type k1 \
  --provider-out keys/signing_providers.txt \
  --json

# Generate a BLS12-381 Savanna finalizer keypair + self-verified Proof of Possession
./target/release/antelope-node keygen \
  --type bls \
  --provider-out keys/signing_providers.txt \
  --json
```

Supported key algorithms:
- `--type bls` — BLS12-381 Savanna finalizer key (`PUB_BLS_` / `PVT_BLS_`) plus Proof of Possession (`SIG_BLS_`), self-verified via `bls_verify_pop` before output.
- `--type k1` — secp256k1 block-signing or account key (`PUB_K1_` / `PVT_K1_`).
- `--type r1` — NIST P-256 block-signing or account key (`PUB_R1_` / `PVT_R1_`).

Restrict permissions on `keys/signing_providers.txt` (`chmod 600` on POSIX) and never commit key files to Git.

## 2. Configuring `[producer]`

Add a `[producer]` section to your local config file:

```toml
[producer]
names = ["myproducer"]
signature_provider_file = "keys/signing_providers.txt"
safety_file = "data/node-run/safety.dat"
max_mempool_trxs = 4096
max_reversible_blocks = 3600
max_transaction_time_ms = 30
produce_block_offset_ms = 450
production_pause_vote_timeout_ms = 6000
```

### Spring-Parity Production Timing, `onblock` & Fork-Switch Deferral

Wall-clock production follows Spring `producer_plugin`'s round schedule:

- **Round schedule (`produce_block_offset_ms`):** Mirrors Spring `produce-block-offset-ms` (default `450 ms`; CLI `--produce-block-offset-ms <MS>`). Must lie in `[0, blocks_per_round * block_interval_ms)` and is validated against the chain spec at startup even when production is disabled.
  - The pending block slot is `max(wall_clock_slot, head_slot) + 1`.
  - Block #1 of a round starts one block interval before its timestamp; every block receives `block_interval - produce_block_offset_ms / blocks_per_round` of wall-clock production budget, so the final block of a round is released `produce_block_offset_ms` ahead of its timestamp for clean handoff to the next scheduled producer.
  - **Documented deviation from Spring:** `antelope-node` waits for the start time of every subsequent block in a round rather than racing ahead of wall-clock time.
  - A block that starts late shrinks against its round-anchored deadline rather than delaying the rest of the round. A block that starts after its deadline is still produced without packing candidate transactions (incrementing `antelope_produced_blocks_past_deadline_total`).
- **No node CPU clamp & `eosio::onblock` isolation:** Block CPU is bounded only by the chain's `max_block_cpu_usage` and the block deadline (there is no 80% node clamp). Implicit `eosio::onblock` is never cut off by the production deadline; if `eosio::onblock` is rejected, it is rolled back while the block is still produced (Spring parity; matching Spring `trace_converter`, a rejected `onblock` has no transaction receipt and is omitted from SHiP `trace_history` while the block's remaining transactions are kept), logging an `ERROR` (`WARN` for peer blocks) and incrementing `antelope_producer_onblock_failures_total`.
- **Full blocks end early (`max_block_cpu_usage_threshold_us`, `max_block_net_usage_threshold_bytes`):** Mirrors Spring `max-block-cpu-usage-threshold-us` (default `5000`) and `max-block-net-usage-threshold-bytes` (default `1024`), `0` disables either. When a transaction could not fit in the block being produced (it was stopped by the block CPU limit, or it needs more NET than the block has left), the block is treated as full if less block CPU or less block NET than the threshold is left: no further transaction is started, the ones left stay in the mempool for the next block, and the block is finished without waiting for its deadline. With more than both thresholds left, a smaller transaction may still fit, so production goes on. A priority lane attempt stopped by the lane's own cap never ends the block. Local production only: validation, billing and subjective billing are unchanged.
- **Mid-round fork-switch deferral (Spring parity):** While producing its own round, if a better branch arrives whose last final block descends from the current head, it is retained as a relayable candidate and re-evaluated once the round finishes (`antelope_deferred_fork_switches_total`). A branch whose last final block is not an ancestor of the head switches immediately. Non-producers, paused/gated producers, and HA standbys never defer.
- **Active-window kept pending writes & production-deadline priority (Spring parity, opt-in via `[producer].speculative_pending_writes = true` / `--producer-speculative-pending-writes`):** Off by default (`false`) so operators can toggle active-window pending writes independently without changing binaries. When enabled (never active in `read_mode = "irreversible"`), strictly inside an active local production window (wall-clock production loop enabled, unpaused, HA signing lease valid if managed, no production gate holding, and the pending slot scheduled to a local producer beyond startup ceiling, HA production floor, and watermarks), accepted signed non-dry-run transactions keep their writes in a single pending block session (`undo_depth == 1`) so dependent pending transactions (for example, an action authorized by an account created in an earlier uncommitted transaction) succeed and enter `PendingTrxPool` even in default `read_mode = "head"`; chain-state reads (`get_account`, `get_table_rows`, `get_currency_balance`, `get_abi`, `get_required_keys`, etc.) on that producer return unconfirmed pending state while inside its active production window, whereas `/v1/chain/get_info` continues reporting canonical head. Outside the local production window, when paused or gated, on HA standbys or expired leases, and before every block apply, local block production, fork switch, LIB/finalize commit, snapshot export, or shutdown, any open pending block is aborted immediately (`undo_depth == 0`). Local block production always aborts the pending block first and re-executes `PendingTrxPool` in canonical FIFO order (producing byte-identical blocks; with the opt-in [priority lane](priority-lane.md), in lane order first, where a lane attempt that fails because it ran ahead of a pending transaction it depends on goes back to FIFO behind it), and speculative pending-block rebuilds (both push-triggered and `read_mode = "speculative"` idle rebuilds) are skipped within `50 ms` of a scheduled local production slot or capped to remaining headroom so rebuild work never delays block production.
- **Deprecated timing options:** `cpu_effort_percent`, `produce_time_offset_us`, and `last_block_time_offset_us` (plus their CLI flags and `/v1/producer/update_runtime_options` fields) still parse with a `WARN` for backwards compatibility, but no longer affect production timing. Use `produce_block_offset_ms` instead.

### Candidate Order & Opt-In Priority Lane

A producer tries up to 512 pending transactions per block in arrival (FIFO) order. With the opt-in `[producer.priority_lane]` section, up to 256 transactions lifted by a contract's `priorules` table go first, within a bounded CPU and NET share of the block, and up to 512 others follow in FIFO order; a lane transaction the lane cannot take, or whose lane attempt is stopped or fails, goes back to FIFO at its arrival position, and only FIFO fails or drops a transaction. Validation is unchanged. See [priority-lane.md](priority-lane.md).

### Production Gates, Watermarks & Future-Block Protection

Multiple safety gates protect active producers from equivocation, stale forks, and runaway partitions:

- **Live-block production latch (`enable_stale_production`):** Matches Spring `_production_enabled`. A restarted producer does **not** begin producing on its local head; it waits until one live network block (not locally produced and not replayed from `fork_db.dat`) is applied with `now <= block_timestamp + block_interval + 500 ms` (`LIVE_LATCH_CLOCK_SKEW_US = 500 ms`, a documented skew allowance over Spring's strict `head.timestamp().next() >= now`). Once latched, production remains enabled for the process lifetime. Single-BP devnets and cold network restarts MUST configure `enable_stale_production = true` (CLI `--enable-stale-production`). Peer-advertised head suppression and hard head-age stops are not used (matching Spring, so an untrusted peer cannot silence a BP).
- **Vote-timeout pause (`production_pause_vote_timeout_ms`):** Mirrors Spring `production-pause-vote-timeout-ms` (default `6000 ms`, `0` disables; CLI `--production-pause-vote-timeout-ms <MS>`). Production pauses automatically when a Savanna block received after the latest validated vote of the checked finalizer class (derived from the head's finalizer policies) is older than the timeout. Startup-replayed blocks are never recorded, so restarted producers resume normally. `/v1/producer/paused` reports `true` for both explicit and vote-timeout pauses; `/v1/producer/resume` lifts a vote-timeout pause until the timeout elapses again (Spring `force_unpause`).
- **Max reversible blocks gate (`max_reversible_blocks`):** Mirrors Spring `max-reversible-blocks` (default `3600`, `0` disables). Pauses local production (never validation) while `head - LIB` exceeds this threshold; validation continues uninterrupted using on-disk reversible WAL spillover.
- **Restart blocks while finality is missing (deliberate difference from Spring):** Finalizers do not vote on another producer's block that lags the wall clock by more than `15 s` (`vote_only_when_live`). Once every producer has paused, no recent block is left to vote on, and the chain would stay stopped even after all finalizers are back. A producer paused by the vote timeout or by `max_reversible_blocks` therefore still makes a block in its own slot when more than a whole turn (`blocks_per_round` slots) has passed without a block on its chain, or when the block would carry a newer QC than the head. Such a block takes nothing from the mempool; pending transactions wait until the pause is over. The gate metrics keep reporting the pause. `POST /v1/producer/pause`, `max_irreversible_block_age`, and the live-block production latch still stop production completely, so if all producers of a chain go down at the same moment, one of them still needs `enable_stale_production = true`.
- **Max irreversible block age gate (`max_irreversible_block_age`):** Runtime option (default `-1`, set via `POST /v1/producer/update_runtime_options`, matching Spring `max-irreversible-block-age`). Pauses local production once LIB age reaches the threshold, compared in microseconds (`age_us >= max_irreversible_block_age * 1_000_000`, clamping a LIB timestamp ahead of the local clock to age `0`): negative values disable the gate and `0` always pauses.
- **Gate observability:** All six gate reasons (`paused`, `max_reversible`, `replaying_fork_db`, `stale_not_enabled`, `irreversible_age`, `vote_timeout`) are exposed via `antelope_production_gate{reason}` and `antelope_production_enabled` (plus JSON fields `production_gate` and `production_enabled` on `/api/snapshot`).
- **Double-signing watermarks & restart signing ceiling:** Always enabled for producer nodes (in memory, matching Spring):
  - A producer never signs a block at a slot `<=` the highest slot already signed for that producer name (counting locally signed blocks and validated network blocks across all fork branches), nor a block claiming a QC older than one it already signed.
  - At startup, the node records a restart signing ceiling `slot(now + block_interval + produce_block_offset_ms)` and skips wall-clock slots at or below it (`antelope_producer_watermark_skips_total{producer,reason="watermark|qc_claim|restart_ceiling"}`).
- **Block-from-the-future rejection:** Producer nodes (any `[producer].names` configured) reject inbound/outbound P2P and HTTP blocks whose timestamp is at least `15 s` ahead of the local clock (Spring `def_allowed_clock_skew` / `block_from_the_future`), disconnecting the sending peer and incrementing `antelope_blocks_from_future_rejected_total`. Non-producer nodes and startup `fork_db.dat` replay are unaffected. Note that a valid block signed with a local producer key up to `15 s` in the future still advances the watermark and suppresses local production until that slot passes.

### Zero-Spike Production Commit

When `MDBX` uses coalesced LIB syncing (`lib_sync_interval > 1`) and reversible depth stays below `64` blocks, `SavannaChainController::produce_block` defers `commit_irreversible` during local production rounds so OS `FlushViewOfFile` / `fsync` stalls never occur mid-round. The very next non-local block commits all newly finalized blocks atomically in a single batched write transaction, and clean shutdown always calls `flush_irreversible()` unconditionally.

### Linux Host TCP Tuning for Production P2P Links

Linux's default CUBIC congestion controller shrinks a TCP connection's congestion window after idling past RTO (`net.ipv4.tcp_slow_start_after_idle = 1`), causing slow-start ramp-up delays when a large block follows quiet intervals — especially on dedicated block-only (`:blk` or `suppress_tx_gossip` / `tx_isolated_peers`) BP-to-BP links without continuous transaction chatter. On Linux producer and relay hosts, either disable CUBIC slow-start after idle or enable BBR (which is unaffected by `tcp_slow_start_after_idle`):

```ini
# Option A — keep Linux CUBIC without idle congestion-window collapse:
net.ipv4.tcp_slow_start_after_idle = 0

# Option B — use BBR with Fair Queueing (unaffected by tcp_slow_start_after_idle):
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
```

### Linux Host CPU Frequency Governor & Deep C-State Latency

Block producers often run at a low average duty cycle between scheduled rounds and between blocks. Under power-saving frequency scaling (`powersave`, `ondemand`, or `schedutil`) and deep processor sleep states (such as `C6`), idle cores drop to low clock frequencies and enter deep sleep between slots; waking a core for a scheduled block, inbound peer block, or finalizer vote can introduce sporadic multi-millisecond scheduling and execution spikes that cut into the per-block budget (`produce_block_offset_ms`) and add vote jitter.

On dedicated Linux producer hosts, lock the CPU frequency governor to `performance` and cap deep C-states:

```bash
# Lock all cores to the performance frequency governor (persist via cpupower/systemd):
sudo cpupower frequency-set -g performance

# Inspect idle states and disable deep C-states with exit latency above 10 us at runtime:
cpupower idle-info
sudo cpupower idle-set -D 10
```

To cap deep C-states persistently across reboots, add kernel boot parameters in GRUB (`GRUB_CMDLINE_LINUX_DEFAULT`) and regenerate the boot configuration:

```text
# Intel CPUs (limits both intel_idle and ACPI C-states to C1):
intel_idle.max_cstate=1 processor.max_cstate=1

# AMD / ACPI-idle CPUs:
processor.max_cstate=1
```

Capping C-states increases idle power consumption and can reduce single-core boost headroom on some processors; verify cooling and monitor `antelope_produced_block_lead_ms` and `antelope_produced_blocks_past_deadline_total` before and after tuning.

## 3. Savanna Finalizer Safety (`SB-04`), Live-Only Guard & Async Finalizer Worker

Savanna finality requires strict equivocation prevention: a finalizer must never cast conflicting votes across restarts or forks.

- **Persist-before-vote (`SB-04`):** `FileSafetyStore` writes and durably flushes `safety.dat` (file + parent directory `fsync` on POSIX) *before* any BLS12-381 vote is emitted onto the network. On Windows, where parent-directory `fsync` is unavailable, `FileSafetyStore` fails closed with `UnsupportedDurability` unless `allow_non_durable_safety_store = true` is explicitly configured for dev/test use.
- **Dedicated async finalizer worker (`antelope-finalizer`):** Local finalizer voting runs off the chain writer on a dedicated `antelope-finalizer` thread (Spring `async_voting` parity) backed by a 64-job queue (`antelope_finalizer_vote_queue`, `antelope_finalizer_vote_latency_ms`). If the queue fills, the oldest vote job is dropped (`antelope_finalizer_vote_jobs_dropped_total`), while fast-forward-only jobs coalesce by keeping, per local key, the job with the highest `(lock, last_vote)` (executed highest first) and safety reloads coalesce cleanly.
  - A local vote failure (closed HA gate, voting paused mid-round, quorum/cosign timeout, monotonicity refusal, or I/O error) never fails block application; it logs a rate-limited warning and increments `antelope_finalizer_vote_failures_total{kind="gate|quorum_timeout|cosign_timeout|monotonicity|io"}`.
  - A panic of the `antelope-finalizer` thread is reported as a critical runtime failure (`antelope_critical_failure = 1`, `/healthz` returns `503`).
  - Applied-block voting runs before periodic `snapshot_interval_blocks` export.
  - **Fail-closed voting pause (`pause_finalizer`, drain, and HA handoff):** Every `FinalizerVoterPool` engine signs through a pause-checked signer that re-checks the pause flag immediately before signing (after `SB-04` safety persistence) and again before the signature leaves the signer (catching pauses set during a threshold cosign round trip; wrapped `[ha_mesh]` signers still re-check their lease). Persisting `safety.dat` without emitting a signature is always the safe direction. On graceful drain or coordinated HA handoff ending on the last block of a round, that final block's local vote is cast (and replicated in `quorum` mode) *before* pausing the finalizer. `pause_finalizer`, drain, and HA handoff wait up to `2 s` for queued votes, set the hard pause under the worker queue lock, and wait for any running vote round to finish; if a round is still running at the deadline (e.g. blocked in `fsync`, quorum replication, or cosigning), the pause **fails closed**:
    - `POST /v1/producer/pause_finalizer` returns HTTP `503` while voting remains paused — do not copy or hand off `safety.dat`; retry `pause_finalizer` until it returns `200`.
    - A graceful drain stays `armed` instead of exiting, reporting `exit_waiting` in `GET /v1/producer/drain_status` (and `antelope-node drain --status`) and retrying on subsequent idle ticks until the running round completes; on a node without a production loop, repeat the drain request once the round ends. Cancelling a held-back drain (`--cancel` / `cancel: true`) undoes only the production and local-voting pauses that the drain itself set — never lifting an explicit operator `pause`/`pause_finalizer`, HA role change, or HA handoff pause.
    - A coordinated HA handoff stays `armed` without revoking the signing gate, signalling handoff-ready, or handing off `safety.dat`, retrying until the running round completes.
    - HA promotion reloads `safety.dat` on the worker with a `5 s` timeout and fails closed if it does not finish in time.
- **Live-only voting guard (`vote_only_when_live = true`):** During startup `fork_db.dat` replay or historical catch-up sync (when the block timestamp lags wall-clock time by more than `15 s`), `antelope-node run` suppresses stale vote emission while still fast-forwarding `safety.dat` from verified strong QCs (`antelope_ha_fsi_fast_forward_total{mode="ungated"}`).
- **Startup & first-vote telemetry:** Startup logs `READY ... producers=N finalizers=M`, the Monitor WebUI exposes active finalizer key count and emitted votes, and the node logs a clear `VOTE` event when its first live Savanna vote is emitted.
- **Dual-policy rotations:** `FinalizerVoterPool` and `AggregatingQc` handle both active and pending finalizer policies simultaneously during policy transitions (including mixed active-Strong / pending-Weak dual-voter alignment).

## 4. On-Chain Registration Workflow

1. **Register block producer:** Push `eosio::regproducer` (single key) or `eosio::regproducer2` (WTMsig multi-sig authority) with your block-signing public key (`PUB_K1_...` or `EOS...`).
2. **Register Savanna finalizer key:** Push `eosio::regfinkey` with your account name, `PUB_BLS_...` public key, and `SIG_BLS_...` Proof of Possession from `antelope-node keygen --type bls`. If needed on your target network, activate it with `eosio::actfinkey`.
3. **Policy promotion:** Once the network's system contract (or testnet governance contract) proposes a new finalizer policy generation containing your `PUB_BLS_...` key and it becomes active, your running node detects the new generation automatically and begins emitting BLS12-381 votes without requiring a restart.

## 5. Runtime Producer Control API

Enable `[http].enable_producer_api = true` (loopback only by default!) to inspect or control production without restarting:

- **Security & Access Boundary (`/v1/producer/*` and `/v1/ha/*`):**
  - Startup refuses `enable_producer_api = true` or `enable_admin_snapshot_api = true` on any non-loopback `[http].listen` address (`0.0.0.0`, `::`, LAN/public IPs) unless `[http].allow_remote_producer_api = true` (`--allow-remote-producer-api`) is explicitly set.
  - Every `/v1/producer/*` and `/v1/ha/*` request checks the actual TCP socket peer IP (`!peer_addr.ip().is_loopback()` returns `403 Forbidden` unless `allow_remote_producer_api = true`; `X-Forwarded-For` is never trusted).
  - Set `[http].producer_api_token` (or env `ANTELOPE_PRODUCER_API_TOKEN`) to require constant-time `Authorization: Bearer <token>` on all `/v1/producer/*` and `/v1/ha/*` endpoints while leaving `/v1/chain/*` unaffected.
  - **Same-host reverse-proxy caveat:** A reverse proxy (nginx, Caddy, HAProxy) running on the same host forwards external traffic from `127.0.0.1`, which satisfies the loopback check. Always block `/v1/producer/*` and `/v1/ha/*` at the proxy **and** set `producer_api_token` whenever a reverse proxy fronts the node.
- `POST /v1/producer/pause` / `POST /v1/producer/resume` / `GET /v1/producer/paused`
  - `/v1/producer/paused` returns `true` when paused explicitly **or** by `production_pause_vote_timeout_ms`.
  - `/v1/producer/resume` also lifts a vote-timeout pause until the timeout elapses again.
- `GET /v1/producer/get_runtime_options` / `POST /v1/producer/update_runtime_options`
  - Send a JSON object. An empty body or `{}` returns `400` (`invalid_http_request`, `3200006`); omitted and `null` fields leave the current values unchanged. Spring's empty-body check ignores surrounding spaces and spaces or tabs inside the braces, but not newlines.
  - `max_transaction_time`, `max_irreversible_block_age`, `produce_block_offset_ms`, `subjective_cpu_leeway_us` (signed) and `greylist_limit` (unsigned) use Spring's 64-bit integer conversions, then keep the low 32 bits **before** range checks. For example, `4294967295` sets `max_transaction_time` to `-1` (unlimited), and `4294967297` sets `greylist_limit` to `1`. Prefer in-range integers. Booleans mean `0`/`1`, fractions truncate toward zero, and decimal integer strings accept one optional sign but no whitespace. Exponents, invalid strings and out-of-range 64-bit conversions return `400`. The other options still require JSON integers.
  - Unlike Spring, updates are **atomic**: unknown keys or any invalid setting return `400` and apply nothing. This node rejects zero `max_transaction_time` and negative `subjective_cpu_leeway_us` even though Spring accepts both at runtime. Spring can apply earlier fields before an invalid offset or greylist limit returns `500`.
  - Accepts `produce_block_offset_ms` (range-checked against round length; recomputes production effort), `max_transaction_time` (negative = unlimited; updates speculative limit only), `max_irreversible_block_age` (seconds, default `-1` = disabled; pauses at `age >= max` in microseconds with LIB ahead of local clock clamped to `0`, so `0` always pauses, matching Spring), `max_scheduled_transaction_time_per_block_ms`, `subjective_cpu_leeway_us` (`>= 0`, default `31000` us = 31 ms), and `greylist_limit` (`1..=1000`, default `1000`).
  - Updates carrying deprecated timing keys (`cpu_effort_percent`, `last_block_cpu_effort_percent`, `produce_time_offset_us`, `last_block_time_offset_us`) log a `WARN`.
- `GET/POST /v1/producer/get_subjective_billing` / `POST /v1/producer/set_subjective_billing`
  - Inspect and live-update Spring-compatible subjective CPU billing (`disable_subjective_billing`, `disable_subjective_api_billing`, `disable_subjective_p2p_billing`, `disable_subjective_account_billing`, `add_exempt_accounts`, `remove_exempt_accounts`, `subjective_cpu_leeway_us`, `subjective_account_max_failures`, `subjective_account_max_failures_window_size`, `subjective_account_decay_time_minutes`, and selective `clear_accounts`) without restarting.
  - Pass `{ "account": "alice" }` to `get_subjective_billing` to inspect a specific account's decayed subjective bill, active-window failure count, and leeway debt (`leeway_debt_us`, see [configuration](./configuration.md)).
  - Updates are partial and **atomic** (empty `{}` returns `400`) and strictly preserve unrelated accounts' live accrued subjective CPU bills and failure counts.
  - **SB-08 Verified-Authorization Guard & Consensus Safety:** Subjective failure billing and failure-rate throttling (`tx_cpu_usage_exceeded`, `3080004`, permanent mempool drop during production) apply **only** to speculative signed admission and local block production when `authorization_verified == true` and the transaction failed due to a permanent transaction error (unauthenticated/unsigned transactions and node-caused deadline/cancellation/block-budget aborts never charge or penalize victim accounts), and **never** apply to peer-received blocks, fork switches, replay, `eosio::onblock`, `send_read_only_transaction`, or `/v1/chain/*` reads (except `/v1/chain/get_account` reporting live `subjective_cpu_bill_limit.used`).
  - **Cold WASM Compile Pause Exclusion (deliberate difference from Spring):** Both subjective success billing and subjective failure billing (including leeway debt) use pause-excluded execution time (`tx_deadline.billed_elapsed_us`), excluding cold bytecode reads, cold WASM compilation, software-bounds fallback recompilation, and first-use `wasmi` fallback preparation. Spring instead passes raw wall-clock `trace->elapsed` (including instantiation pauses) to subjective billing. Excluding cold compile pauses avoids penalizing or locking out the innocent first caller after a node restart or `setcode`, while bounding unbilled compilation work to one compile per code hash. Block validation and replay are unaffected.
  - **Lane Defaults & Memory Bounds:** Matching Spring `producer_plugin`, each transaction carries its originating lane (`api` vs `p2p`) into block production, so with both `disable_subjective_api_billing = true` and `disable_subjective_p2p_billing = true` (the defaults), subjective billing is disabled across API, P2P, and local block production until at least one lane is enabled. To bound memory under spam, the per-account subjective bill table is capped at `65,536` concurrently tracked accounts (evicting fully-decayed entries first, then the oldest tracked account—lossy past `65,536` concurrently billed accounts) and the pending speculative-transaction ledger is capped at `65,536` entries (pruning expired entries first, then refusing speculative admission rather than admitting unbilled transactions).
- `GET/POST /v1/producer/get_whitelist_blacklist` / `POST /v1/producer/set_whitelist_blacklist`
  - Manage Spring-compatible `actor_whitelist`, `actor_blacklist`, `contract_whitelist`, `contract_blacklist` (checked only on native handlers and receivers with deployed code, matching Spring `apply_context.cpp`), `action_blacklist` (`[["contract", "action"], ...]`), and `key_blacklist` (checked on public keys written into authorities by `eosio::newaccount` / `eosio::updateauth`; accepts `EOS...`, `PUB_K1_...`, `PUB_R1_...`, `PUB_WA_...`, fork/PQ keys; `EOS...` and `PUB_K1_...` canonicalize to the same key) live without restarting.
  - Updates are partial and **atomic**: omitted fields stay unchanged, empty `{}` returns `400`, invalid names/keys fail with zero state changes, and non-empty whitelists take precedence over the corresponding blacklists (matching Spring).
  - **Consensus safety:** Filter lists apply **only** to speculative signed transaction admission (HTTP RPC, P2P gossip) and local block production — never to peer-received blocks, fork switches, replay, read-only transactions, or `/v1/chain/*` reads.
- `GET/POST /v1/producer/get_greylist` / `POST /v1/producer/add_greylist_accounts` / `POST /v1/producer/remove_greylist_accounts`
  - Manage accounts on `resource_greylist` live. Matching Spring (`transaction_context.cpp:688-692`), accounts in `resource_greylist` are always capped at multiplier `1` (strict non-elastic base capacity, even when `greylist_limit == 1000`), while every other account is capped at `greylist_limit` whenever `greylist_limit < 1000` (returning Spring `greylist_net_usage_exceeded` / `greylist_cpu_usage_exceeded`), while peer block validation, replay, and `/v1/chain/*` reads remain strictly unaffected.
- `POST /v1/producer/schedule_protocol_feature_activations`
- `POST /v1/producer/pause_finalizer` / `POST /v1/producer/resume_finalizer`
  - `pause_finalizer` fails closed with HTTP `503` if an in-flight local vote round is still running past the `2 s` flush timeout (voting stays paused; retry before copying or handing off `safety.dat`).
- `POST /v1/producer/drain` / `GET /v1/producer/drain_status` (schedule-aware zero-missed-blocks drain; own-round detection starts one block interval before the round's first slot timestamp and ends when its last block is produced; stays `armed` with `exit_waiting` set if an in-flight vote round has not finished yet, and `--cancel` / `cancel: true` lifts only pauses set by the drain itself)
- `GET /v1/ha/status` / `POST /v1/ha/handoff` (`[ha_mesh]` quorum status & live coordinated handoff; stays `armed` without revoking the signing gate or handing off `safety.dat` until any running vote round completes)
- `POST /v1/producer/create_snapshot` (separately gated by `[http].enable_admin_snapshot_api = true`)

## 6. Native `[ha_mesh]` High-Availability Failover, Witness & Threshold BLS12-381 DVT (Track P5)

`antelope-rust` includes a built-in, zero-certificate encrypted HA mesh connecting same-account nodes (`2` producers + `1` lightweight stateless `antelope-node witness`, or `3` producers) with optional `t-of-n` Threshold BLS12-381 distributed signing:

- **Authenticated Encrypted Transport (`AHAM01`):** WireGuard-style pinned Ed25519 peer identities (`antelope-node ha keygen --out mesh.key`) + ephemeral X25519 forward secrecy + HKDF-SHA256 + ChaCha20-Poly1305 framed TCP with monotonic nonces and cluster binding.
- **Zero Split-Brain Quorum & Echo-Anchored Monotonic Lease Self-Fencing (`HA-01` / `HA-02`):**
  - Universal majority quorum (`floor(N/2) + 1`) backed by durable atomic-`fsync` + CRC-32 epoch fencing (`ha_state.dat`). `N = 2` fails closed on partition while supporting live coordinated handoff.
  - Lease, heartbeat, election, and gate timing run on a **process-monotonic clock** (`MonotonicClock`), so NTP or manual wall-clock steps cannot extend or shorten a signing lease (transport handshake skew and chain-time checks still use wall-clock time).
  - The leader's signing lease is anchored to the **send time** of the heartbeat (or `RequestVote`) that a quorum acknowledged and ends `lease_ttl_ms - effective_lease_safety_margin_ms` later, where `effective_lease_safety_margin_ms = lease_safety_margin_ms (default heartbeat_interval_ms) + ceil(2 * lease_ttl_ms * max_clock_drift_ppm / 1e6)`. A startup `WARN` is logged if the effective margin is `< heartbeat_interval_ms / 2` or the signing window is `< 2 * heartbeat_interval_ms`.
  - `HaSigningGate` is checked when production or voting starts **and** again immediately before each block signature, local BLS vote signature, and combined threshold signature (`antelope_ha_signing_refused_total{kind="block|vote|threshold"}`).
  - **Cluster timing invariant:** `lease_ttl_ms` (`<= 60000`) and `election_timeout_ms` (`>= lease_ttl_ms + heartbeat_interval_ms`) **must be identical on every mesh node**. Alert on `antelope_ha_peer_lease_ttl_mismatch > 0`. To change `lease_ttl_ms` by `D` on a live cluster, first increase `lease_safety_margin_ms` by at least `D` on every node, roll the new `lease_ttl_ms`, then restore the margin.
- **Synchronous `SB-04` `safety.dat` Replication (`HA-03`):** In default `fsi_sync_mode = "quorum"`, `HaSafetyStore` replicates CRC-32-verified `safety.dat` to a quorum of peers before signing any BLS12-381 vote (fail-closed on timeout), with optional `fsi_sync_mode = "async"` for high-RTT links. Inbound `FsiReplicate`, `HandoffTransfer`, and `VoteResponse` safety bytes are merged only from the recognized leader at the current epoch (never raising local epoch) and only after wall-clock and lock-order bounds checks (`antelope_ha_fsi_merge_rejected_total{reason}`). When granting a higher-epoch vote, a node attaches its `safety.dat` snapshot only after stepping down and revoking its signing gate.
- **Threshold BLS12-381 DVT (`HA-04` — Validating Cosigners & Honest Fault-Tolerance Scope):**
  - Set `threshold_bls_share_file = "keys/share-i.json"` on every producer and witness (removing `PVT_BLS_` from `signature_provider_file`). Lagrange interpolation in `G2` yields a standard 192-byte Spring `SIG_BLS_` vote signature for one standard `PUB_BLS_` on-chain finalizer key with zero chain fork.
  - Every cosigner enforces leader, epoch, state, and wall-clock bounds on `ThresholdSignRequest`: it accepts requests **only** from the producer recognized as leader at its exact current epoch, refuses while itself Active, Draining, or Candidate, and bounds proposed timestamps to `local_wall_clock + max_future_vote_ms` (`default 5000 ms`, `1..=600000`, `>= 2 * block_interval_ms`) with `lock <= last_vote` and `other_branch_latest_time <= last_vote`.
  - **Standby producers are validating cosigners (`threshold_validating_cosigner = true`):** like a Spring finalizer, a standby producer signs a share **only** if: (1) its own chain writer has validated the block (`HaValidatedBlockIndex`, 4,096-entry ring populated on apply and startup `fork_db.dat` replay), (2) the requested digest equals that block's strong digest, (3) the block has a non-zero QC claim and is no older than `15 s` on the cosigner's wall clock (`COSIGN_MAX_BLOCK_AGE_MS = 15 s`, matching `vote_only_when_live` and stricter than Spring's `30 s` `is_recent`), and (4) its own Savanna vote decision (`decide_vote_for_core`) on its own `safety.dat` matches the requested strong/weak vote. It persists the `SB-04` record it derives itself, never the leader's `proposed_fsi`.
  - **Raw-block trailers & bounded ingest:** `ThresholdSignRequest` carries the raw signed block trailer to producer peers (up to `MAX_MESH_FRAME_BYTES - 64 KiB`) so a lagging standby can apply and validate it before cosigning, waiting up to `threshold_cosign_wait_ms` (default `2 * block_interval_ms`, `1..=60000`). Each mesh link tracks queued outbound bytes; if queueing a trailer would exceed `2 * MAX_MESH_FRAME_BYTES` (`8 MiB`), the leader sends the request without the trailer and the standby resolves the block over P2P instead. At most `2` trailer ingests run concurrently per standby (`16` pending cosign resolutions max); trailers whose header is undecodable or does not hash to the requested `block_id` are ignored with a `WARN` and refused as `unknown_block`.
  - **Stateless witnesses (`threshold_validating_cosigner = false`):** a witness does not run a chain writer; it persists the leader's wall-clock-bounded `proposed_fsi` with `SB-04` monotonicity. `chain_timing` (`block_timestamp_epoch_ms`, `block_interval_ms`) is auto-filled from the chain spec on producers (an explicit mismatch fails startup) and is **required** on any witness holding `threshold_bls_share_file`. Hosts must stay NTP-synchronized well within `max_future_vote_ms`.
  - **Timeouts & finalizer queue behavior:** `threshold_sign_timeout_ms` defaults to `0`, which derives `threshold_cosign_wait_ms + 200 ms` (`1200 ms` on 500 ms chains, `600 ms` on 200 ms chains). Cosigning runs serially on the `antelope-finalizer` worker; if standbys cannot answer and no witness signs, each vote can take up to that timeout and `antelope_finalizer_vote_queue` may grow on fast chains. All 12 rejection causes are tracked in `antelope_ha_cosign_rejected_total{reason="non_leader|epoch|local_state|future_slot|lock_order|binding|monotonicity|no_share|unknown_block|digest_mismatch|not_recent|decision_mismatch"}`.
  - **Fault-tolerance scope:** A compromised leader can still route conflicting blocks to disjoint cosigner sets unless every pair of threshold-sized sets shares an honest validating cosigner: `2t > n + 1 + (n - V)`, where `V` counts validating share holders (mesh producers, capped at `n`; witnesses never validate). Note that `threshold_compromise_tolerant` counts configured mesh producers and may be optimistic if a configured producer holds no share or runs an older non-validating build. Accordingly:
    - `2` producers + `1` witness (`t = 2`, `n = 3`, `V = 2`) and `3` producers (`t = 2`, `n = 3`, `V = 3`) are **crash-fault tolerant (`n - t = 1`) with the key split at rest**, NOT compromise tolerant (`n = 3` cannot be both compromise tolerant and live).
    - The smallest layout that is both compromise tolerant and live (`crash_tolerance >= 1`) is **`4` validating producers at `t = 3`**; **`4` producers + `1` witness** requires **`t = 4` of `5`**.
- **CLI & Witness Commands:**
  - `antelope-node ha keygen --out <PATH>` — generate pinned Ed25519 node identity (`chmod 600`)
  - `antelope-node ha threshold-keygen --threshold 2 --shares 3 --out-dir <DIR> [--split-existing-key-file <PATH>]` — generate a fresh `t-of-n` Threshold BLS12-381 keyset or split an existing on-chain `PVT_BLS_` with zero key rotation (outputs `PUB_BLS_` + `SIG_BLS_` PoP)
  - `antelope-node ha threshold-verify --share <PATH>` — verify Feldman VSS commitments & Proof of Possession
  - `antelope-node witness --config witness.toml [--http-status-listen 127.0.0.1:19480]` — ~8 MiB stateless tie-breaker, `safety.dat` mirror, and Threshold BLS cosigner
  - `antelope-node ha status --endpoint http://127.0.0.1:18888` — live quorum, lease, RTT, `fsi_seq`, `lease_safety_margin_ms`, `lease_anchor_age_ms`, `heartbeats_refused`, `cosign_requests_rejected`, `fsi_merges_rejected`, `threshold_validating_cosigner`, `threshold_compromise_tolerant`, and `threshold_crash_tolerance`
  - `antelope-node ha handoff --endpoint http://127.0.0.1:18888 --target <NODE_ID> --wait` — zero-missed-blocks round-end leadership transfer without restarting either node

```toml
[ha_mesh]
enabled = true
cluster_id = "alcor-prod-ha"
node_id = "prod-primary"
role = "producer"
listen = "0.0.0.0:19443"
identity_key_file = "keys/mesh.key"
state_file = "data/ha_state.dat"
priority = 10
heartbeat_interval_ms = 150
lease_ttl_ms = 1200
election_timeout_ms = 1500
lease_safety_margin_ms = 150
max_clock_drift_ppm = 1000
fsi_sync_mode = "quorum"
max_future_vote_ms = 5000
# Optional Phase 2 DVT (no node holds the full PVT_BLS_ key):
threshold_bls_share_file = "keys/share-1.json"
threshold_sign_timeout_ms = 0    # 0 = derived (threshold_cosign_wait_ms + 200 ms)
# threshold_cosign_wait_ms = 400 # Default: 2 * block_interval_ms (400 ms on 200 ms chains)

# Auto-filled from the chain spec on producers; REQUIRED on witnesses with `threshold_bls_share_file`:
# [ha_mesh.chain_timing]
# block_timestamp_epoch_ms = 1735689600000
# block_interval_ms = 200

[[ha_mesh.peers]]
id = "prod-standby"
address = "standby.example.net:19443"
public_key = "ed25519:<64-hex>"
role = "producer"

[[ha_mesh.peers]]
id = "witness-1"
address = "witness.example.net:19443"
public_key = "ed25519:<64-hex>"
role = "witness"
```

## 7. Starting a New Savanna Chain from Genesis

`antelope-node` supports bootstrapping a brand-new Savanna chain directly at block `#1` via two zero-drift workflows built on the exact same deterministic Spring v8 state seeder:

- **`antelope-node init-genesis`**: offline generator that validates `genesis.json`, emits an atomic Spring v8 Savanna snapshot (`.bin` or `.bin.gz`), and prints `chain_id`, `genesis_block_id`, `initial_key`, finalizer policy summary, and the on-disk `snapshot_sha256` (ready to pin in `[chain].snapshot_sha256`).
- **`antelope-node run --genesis-json <PATH>`** with a `"savanna"` section or explicit finalizer keys boots an empty `data_dir` directly into Savanna block `#1`, propagates packed `SpringGenesisState` bytes to the block log, and resumes persisted `mdbx` / `redb` state on subsequent restarts without ever wiping it.

### `genesis.json` Schema (Spring-Compatible + Optional `"savanna"` Extension)

The canonical `chain_id = SHA-256(fc::raw::pack(genesis_state))` is derived **strictly** from the three standard Spring fields (`initial_timestamp`, `initial_key`, `initial_configuration`) and is completely unaffected by the optional `"savanna"` block, matching Spring `nodeos` bit-for-bit:

```json
{
  "initial_timestamp": "2026-12-10T00:00:00.000",
  "initial_key": "PUB_K1_...",
  "initial_configuration": {
    "max_block_net_usage": 1048576,
    "target_block_net_usage_pct": 1000,
    "max_transaction_net_usage": 524288,
    "base_per_transaction_net_usage": 12,
    "net_usage_leeway": 500,
    "context_free_discount_net_usage_num": 20,
    "context_free_discount_net_usage_den": 100,
    "max_block_cpu_usage": 200000,
    "target_block_cpu_usage_pct": 1000,
    "max_transaction_cpu_usage": 150000,
    "min_transaction_cpu_usage": 100,
    "max_transaction_lifetime": 3600,
    "deferred_trx_expiration_window": 600,
    "max_transaction_delay": 3888000,
    "max_inline_action_size": 524288,
    "max_inline_action_depth": 4,
    "max_authority_depth": 6
  },
  "savanna": {
    "initial_finalizers": [
      {
        "description": "fin-0",
        "weight": 1,
        "public_key": "PUB_BLS_..."
      }
    ],
    "finalizer_threshold": 1,
    "initial_producers": [
      {
        "producer_name": "eosio",
        "block_signing_key": "PUB_K1_..."
      }
    ],
    "activated_features": "all_spring"
  }
}
```

Key schema rules:
- **Finalizer keys (fail closed):** At least one BLS12-381 finalizer key must be supplied either via `savanna.initial_finalizers` or via repeatable `--finalizer-key <PUB_BLS_...>` (`[chain].genesis_finalizer_keys` in TOML). If neither is present, `init-genesis` and `run` fail closed and never fabricate random keys. Generate keys with `antelope-node keygen --type bls`.
- **Threshold (`savanna.finalizer_threshold`):** Optional; defaults to standard BFT quorum (`floor(2 * total_weight / 3) + 1`).
- **Producers (`savanna.initial_producers`):** Optional; defaults to the chain spec's system account (`eosio`) using `initial_key`. Distinct initial producer accounts are seeded automatically alongside `eosio` (privileged), `eosio.prods`, and `eosio.null`.
- **Protocol features (`savanna.activated_features`):** Optional; defaults to `"all_spring"` (all 23 standard Spring builtin protocol features and the 197 whitelisted WASM intrinsics plus any spec `custom_intrinsics`). May also be an explicit array of feature codenames or 64-char hex digests (must include `SAVANNA` and `PREACTIVATE_FEATURE`).

### Option A: Pre-Generate a Pinned Spring v8 Genesis Snapshot (`init-genesis`)

Recommended for multi-node testnets so every validator pins the exact same snapshot digest:

```bash
# 1. Generate K1 block-signing key + BLS12-381 finalizer key
./target/release/antelope-node keygen --type k1  --provider-out keys/signing_providers.txt
./target/release/antelope-node keygen --type bls --provider-out keys/signing_providers.txt

# 2. Build an atomic Spring v8 Savanna genesis snapshot (.bin or .bin.gz)
./target/release/antelope-node init-genesis \
  --spec specs/telos-testnet.toml \
  --genesis-json genesis.json \
  --out snapshots/genesis-v8.bin.gz

# 3. Boot a producer from the generated snapshot (pinning printed chain_id & snapshot_sha256)
./target/release/antelope-node run \
  --spec specs/telos-testnet.toml \
  --chain-id <PRINTED_CHAIN_ID> \
  --snapshot snapshots/genesis-v8.bin.gz \
  --snapshot-sha256 <PRINTED_SNAPSHOT_SHA256> \
  --data-dir data/genesis-node \
  --producer-name eosio \
  --signature-provider-file keys/signing_providers.txt \
  --enable-stale-production
```

### Option B: Boot Directly from `genesis.json` (`run --genesis-json`)

For single-node devnets and local testnets, select Savanna genesis with a `"savanna"` section or explicit finalizer keys. For existing chains, see [Replaying an original Spring genesis](storage.md#replaying-an-original-spring-genesis). `--genesis-json` is strictly mutually exclusive with `--snapshot`, `--snapshot-sha256`, and `--reset-from-snapshot`, derives `chain_id` automatically from `genesis.json` (failing closed if an explicit `--chain-id` disagrees), and resumes cleanly from MDBX/Redb on restart:

```bash
# Works with either a Savanna-extended genesis.json or a plain Spring genesis.json + --finalizer-key
./target/release/antelope-node run \
  --spec specs/telos-testnet.toml \
  --genesis-json genesis.json \
  --finalizer-key PUB_BLS_... \
  --data-dir data/genesis-node \
  --producer-name eosio \
  --signature-provider-file keys/signing_providers.txt \
  --enable-stale-production
```

On Windows development hosts without POSIX parent-directory `fsync`, add `--allow-non-durable-safety-store` for `safety.dat`.
