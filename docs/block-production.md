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
cpu_effort_percent = 80
max_mempool_trxs = 4096

# Spring-compatible lead offsets for clean handoff with remote Spring BPs:
produce_time_offset_us = -150000
last_block_time_offset_us = -250000
```

### Handoff Lead Timing (`produce_time_offset_us` & `last_block_time_offset_us`)

In mixed Rust + Spring `v1.2.2` networks (especially 200 ms chains with 30-block rounds), Spring producers build and broadcast blocks ahead of the slot boundary so the final block of a round reaches the next scheduled producer before its first slot begins.

- `produce_time_offset_us` (CLI `--produce-time-offset-us`): shifts every produced slot finish time earlier when negative.
- `last_block_time_offset_us` (CLI `--last-block-time-offset-us`): shifts the final block of each round earlier when negative, ensuring the next BP builds directly on block #30 instead of micro-forking block #29.
- Both values are clamped to `>= -450_000` µs (safely within Spring's `500 ms` future-block tolerance).
- `next_production_slot` never leads block #1 of a round ahead of an online predecessor, avoiding premature takeover during healthy handoffs.
- The production scheduler polls at `(block_interval_ms / 40).clamp(5, 25)` (`5 ms` on 200 ms chains, `12 ms` on 500 ms chains).

### Zero-Spike Production Commit

When `MDBX` uses coalesced LIB syncing (`lib_sync_interval > 1`) and reversible depth stays below `64` blocks, `SavannaChainController::produce_block` defers `commit_irreversible` during local production rounds so OS `FlushViewOfFile` / `fsync` stalls never occur mid-round. The very next non-local block commits all newly finalized blocks atomically in a single batched write transaction, and clean shutdown always calls `flush_irreversible()` unconditionally.

On live 200 ms Alcor Testnet rounds against Spring `v1.2.2`, this delivered **30/30 consecutive rounds with `0` fork switches** and **`0.6–2.1 ms` per-block build latency** (`lib_flush_us = 0`).

## 3. Savanna Finalizer Safety (`SB-04`) & Live-Only Voting Guard

Savanna finality requires strict equivocation prevention: a finalizer must never cast conflicting votes across restarts or forks.

- **Persist-before-vote (`SB-04`):** `FileSafetyStore` writes and durably flushes `safety.dat` (file + parent directory `fsync` on POSIX) *before* any BLS12-381 vote is emitted onto the network. On Windows, where parent-directory `fsync` is unavailable, `FileSafetyStore` fails closed with `UnsupportedDurability` unless `allow_non_durable_safety_store = true` is explicitly configured for dev/test use.
- **Live-only voting guard (`vote_only_when_live = true`):** During startup `fork_db.dat` replay or historical catch-up sync (when the block timestamp lags wall-clock time by more than `15 s`), `antelope-node run` suppresses stale vote emission while still calling `maybe_update_fsi_from_block_qc` so `safety.dat` fast-forwards cleanly to the latest observed QC.
- **Startup & first-vote telemetry:** Startup logs `READY ... producers=N finalizers=M`, the Monitor WebUI exposes active finalizer key count and emitted votes, and the node logs a clear `VOTE` event when its first live Savanna vote is emitted.
- **Dual-policy rotations:** `FinalizerVoterPool` and `AggregatingQc` handle both active and pending finalizer policies simultaneously during policy transitions (including mixed active-Strong / pending-Weak dual-voter alignment).

## 4. On-Chain Registration Workflow

1. **Register block producer:** Push `eosio::regproducer` (single key) or `eosio::regproducer2` (WTMsig multi-sig authority) with your block-signing public key (`PUB_K1_...` or `EOS...`).
2. **Register Savanna finalizer key:** Push `eosio::regfinkey` with your account name, `PUB_BLS_...` public key, and `SIG_BLS_...` Proof of Possession from `antelope-node keygen --type bls`. If needed on your target network, activate it with `eosio::actfinkey`.
3. **Policy promotion:** Once the network's system contract (or testnet governance contract) proposes a new finalizer policy generation containing your `PUB_BLS_...` key and it becomes active, your running node detects the new generation automatically and begins emitting BLS12-381 votes without requiring a restart.

## 5. Runtime Producer Control API

Enable `[http].enable_producer_api = true` (loopback only!) to inspect or pause/resume production without restarting:

- `POST /v1/producer/pause` / `POST /v1/producer/resume` / `GET /v1/producer/paused`
- `GET /v1/producer/get_runtime_options` / `POST /v1/producer/update_runtime_options`
- `POST /v1/producer/schedule_protocol_feature_activations`
- `POST /v1/producer/pause_finalizer` / `POST /v1/producer/resume_finalizer`
- `POST /v1/producer/drain` / `GET /v1/producer/drain_status` (schedule-aware zero-missed-blocks drain)
- `GET /v1/ha/status` / `POST /v1/ha/handoff` (`[ha_mesh]` quorum status & live coordinated handoff)
- `POST /v1/producer/create_snapshot` (separately gated by `[http].enable_admin_snapshot_api = true`)

## 6. Native `[ha_mesh]` High-Availability Failover, Witness & Threshold BLS12-381 DVT (Track P5)

`antelope-rust` includes a built-in, zero-certificate encrypted HA mesh connecting same-account nodes (`2` producers + `1` lightweight stateless `antelope-node witness`, or `3` producers) with optional Horcrux-style `t-of-n` Threshold BLS12-381 distributed signing:

- **Authenticated Encrypted Transport (`AHAM01`):** WireGuard-style pinned Ed25519 peer identities (`antelope-node ha keygen --out mesh.key`) + ephemeral X25519 forward secrecy + HKDF-SHA256 + ChaCha20-Poly1305 framed TCP with monotonic nonces and cluster binding.
- **Zero Split-Brain Quorum (`HA-01` / `HA-02`):** Universal majority quorum (`floor(N/2) + 1`) backed by durable atomic-`fsync` + CRC-32 epoch fencing (`ha_state.dat`) and a lock-free hardware-clock `HaSigningGate` (`signing_lease_window_ms < election_timeout_ms`). `N = 2` fails closed on partition while supporting live coordinated handoff.
- **Synchronous `SB-04` `safety.dat` Replication (`HA-03`):** In Phase 1 single-key mode, default `fsi_sync_mode = "quorum"` replicates CRC-32-verified `safety.dat` to a quorum of peers before signing any BLS12-381 vote (fail-closed if quorum ACK times out), with optional `fsi_sync_mode = "async"` for high-RTT links.
- **Horcrux-Style `t-of-n` Threshold BLS12-381 DVT (`HA-04`):** Set `threshold_bls_share_file = "keys/share-i.json"` on every producer and witness (removing `PVT_BLS_` from `signature_provider_file`). Each cosigner independently enforces local `SB-04` `safety.dat` monotonicity before computing its partial share, and Lagrange interpolation in `G2` yields a standard 192-byte Spring `SIG_BLS_` vote signature for a single standard `PUB_BLS_` on-chain finalizer key — zero chain fork and cryptographically impossible single-node equivocation.
- **CLI & Witness Commands:**
  - `antelope-node ha keygen --out <PATH>` — generate pinned Ed25519 node identity (`chmod 600`)
  - `antelope-node ha threshold-keygen --threshold 2 --shares 3 --out-dir <DIR> [--split-existing-key-file <PATH>]` — generate a fresh `t-of-n` Threshold BLS12-381 keyset or split an existing on-chain `PVT_BLS_` with zero key rotation (outputs `PUB_BLS_` + `SIG_BLS_` PoP)
  - `antelope-node ha threshold-verify --share <PATH>` — verify Feldman VSS commitments & Proof of Possession
  - `antelope-node witness --config witness.toml [--http-status-listen 127.0.0.1:19480]` — ~8 MiB stateless tie-breaker, `safety.dat` mirror, and Threshold BLS cosigner
  - `antelope-node ha status --endpoint http://127.0.0.1:18888` — live quorum, lease, RTT, `fsi_seq`, and DVT share status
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
fsi_sync_mode = "quorum"
# Optional Phase 2 DVT (no node holds the full PVT_BLS_ key):
threshold_bls_share_file = "keys/share-1.json"
threshold_sign_timeout_ms = 120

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
