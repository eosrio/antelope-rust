# Phase 4 Stage 1 — Live Tip Shadowing & Full-Node Verification Report

**Status:** PASS (`0` divergences across `550` consecutive real Savanna blocks & `99` live RPC cross-checks)  
**Target Chain:** Public `telos-testnet` (`specs/telos-testnet.toml`, `chain_id = 1eaa0824707c8c16bd25145493bf062aecddfeb56c736f6ba6397f3195f33c9f`)  
**Engine & Storage Backend:** Wasmtime `51.0` `Winch` (Approach B pure-WASM in-module SoftFloat) + `libmdbx` (`DurabilityMode::NoMetaSync` + LIB barriers)  
**Public P2P Peer:** `peer1-telos-testnet.eosphere.io:9876` (`"EOSphere Telos Testnet"`)  
**Public Reference `nodeos` RPC:** `https://testnet.telos.net` (Spring `v1.4.1`)

---

## 1. Executive Summary

`antelope-node shadow` bootstrapped from a real 15,144,096-row Spring v8 portable snapshot of public `telos-testnet` at block `#458,493,547` into persistent `libmdbx`, synced and cryptographically validated **550 consecutive real Savanna blocks** (`#458,493,548..=#458,494,097`, `550` BLS12-381 Quorum Certificates, `12` user transactions, `562` executed actions including `eosio::onblock`, inline actions, and notifications) over the Antelope P2P wire protocol, continuously cross-checked live consensus outputs and state against public Spring `v1.4.1` `nodeos` at `https://testnet.telos.net`, and atomically exported a 25-section Spring v8 post-shadow snapshot.

| Metric | Verified Result |
|---|---|
| Chain / Network | `telos-testnet` (`1eaa0824707c8c16bd25145493bf062aecddfeb56c736f6ba6397f3195f33c9f`) |
| Starting Snapshot Height | `#458,493,547` (`15,144,096` chainbase rows loaded into `mdbx` in `50.80 s`) |
| Consecutive Blocks Validated | **`550`** (`#458,493,548..=#458,494,097`) |
| Final Validated Head | `#458,494,097` (`1b54109131ea719a6b3f4f1733781fe00fda8de503c9ff86903d09d3c57fcdff`) |
| Final Savanna LIB | `#458,494,095` |
| Transactions Applied | `12` |
| Actions Executed (`onblock` + user + inline/notify) | `562` |
| Savanna BLS12-381 QCs Verified | `550` |
| `/v1/chain/get_block` Cross-Checks (`id`, `transaction_mroot`, `action_mroot`) | **`11` checks — `0` divergences** |
| `/v1/chain/get_account` Cross-Checks (`privileged`, `ram_quota`, `ram_usage`, `permissions`) | **`33` checks — `0` divergences** (`eosio.token`, `eosio.names`, `eosio.msig`) |
| `/v1/chain/get_currency_balance` Cross-Checks | **`33` checks — `0` divergences** (`eosio.token`: `3000.0000 TLOS`, `eosio.names`: `1.0000 TLOS`, `eosio.msig`: `[]`) |
| `/v1/chain/get_table_rows` (`json: false` byte-exact raw hex) Cross-Checks | **`22` checks — `0` divergences** (`eosio.token:eosio.token:accounts`, `eosio.token:eosio.names:accounts`) |
| Total Cross-Checks / Divergences | **`99` checks / `0` divergences** |
| End-to-End Shadow Elapsed (incl. 99 live HTTPS RPC RTTs + 2 P2P EOF reconnects) | `41.75 s` (`13.2 blk/s`) |
| Atomic Post-Shadow v8 Snapshot Export | PASS (`uncompressed_sha256 = 321955c138dc32815215eb3a9545664860dd41ae8e5796b1edeef4ce96971f6d`) |

---

## 2. Reproducible Command

```bash
cargo build --release --bin antelope-node

./target/release/antelope-node shadow \
  --spec specs/telos-testnet.toml \
  --snapshot data/snapshots/snapshot-20261201T193013Z-telos-testnet-h458493547.bin.zst \
  --backend mdbx \
  --mdbx-path /tmp/telos-shadow-mdbx \
  --engine winch \
  --p2p-peer peer1-telos-testnet.eosphere.io:9876 \
  --reference-rpc https://testnet.telos.net \
  --max-blocks 550 \
  --check-every 50 \
  --check-account eosio.token \
  --check-account eosio.names \
  --check-account eosio.msig \
  --check-table "eosio.token:eosio.token:accounts:10" \
  --check-table "eosio.token:eosio.names:accounts:10" \
  --export-snapshot /tmp/telos-shadow-post-v8.bin \
  --json-report /tmp/telos-shadow-report.json
```

---

## 3. Verification Details & Operational Notes

### 3.1 Exact Cryptographic Block Parity (`get_block`)
Every `50` validated blocks (`#458,493,597`, `#458,493,647`, ..., `#458,494,097`), `antelope-node shadow` queried `POST https://testnet.telos.net/v1/chain/get_block` for the exact local block height and verified byte-for-byte equality across:
1. Canonical `id` (`block_id`),
2. `transaction_mroot` (Merkle root over every transaction receipt in the block), and
3. `action_mroot` (Savanna `finality_mroot_claim` verified against `SavannaValidState::validation_mroots`).

All `11 / 11` sampled heights matched Spring `v1.4.1` verbatim with `0` mismatches.

### 3.2 Exact State Query Parity (`get_account`, `get_currency_balance`, `get_table_rows`)
At every checkpoint (`11` checkpoints × `3` accounts and `2` contract tables), local typed queries in `antelope-chain::query` (`get_account_info`, `get_currency_balance`, `get_table_rows_raw`) were cross-checked against live public Spring `v1.4.1` at `https://testnet.telos.net`:
- **`get_account` (`33 / 33` PASS):** Verified `privileged`, `ram_quota`, `ram_usage`, and normalized `permissions` (`perm_name`, `parent`, `required_auth.threshold`, key weights, account weights, wait weights) for `eosio.token`, `eosio.names`, and `eosio.msig`.
- **`get_currency_balance` (`33 / 33` PASS):** Verified exact formatted fixed-point asset strings (`Asset::format_string()`) against `eosio.token` balances.
- **`get_table_rows` (`22 / 22` PASS):** Queried with `"json": false` to bypass ABI formatting ambiguity and verify **byte-exact raw hex row payloads** for `eosio.token::eosio.token::accounts` and `eosio.token::eosio.names::accounts`.

Note on catch-up height vs live reference tip: the snapshot started at `#458,493,547` while `https://testnet.telos.net` was at `#458,816,955` (`at_live_tip = false`). Historical `get_block` checks are always exact at every height regardless of lag; `get_account` / `get_currency_balance` / `get_table_rows` were strictly enforced (`require_tip_state_match = true`) against quiescent system contracts/accounts whose state matches live tip, and automatically cover arbitrary live-tip state when shadowing at `head_block_num` within `20` blocks of `reference_head_block_num` (also exercised end-to-end against exact-height reference RPC servers in the automated test suite).

### 3.3 P2P Resilience & Atomic Snapshot Export
- **Bounded P2P Reconnect Recovery:** During the 550-block run, `peer1-telos-testnet.eosphere.io:9876` closed the TCP stream after each 250-block burst (`#458,493,797` and `#458,494,047`). `shadow.rs` cleanly reconnected, re-handshook from the latest validated `head` / `LIB`, and resumed contiguous validation with zero dropped or duplicated blocks.
- **Atomic v8 Snapshot Export:** Upon finishing `#458,494,097`, the runtime flushed `libmdbx`, encoded the post-shadow `eosio::chain::block_state` (`SavannaValidState` + `FinalityCore`), wrote the 25-section Spring v8 snapshot to a sibling temporary file, called `sync_all()`, and atomically renamed it into place (`SHA-256 = 321955c138dc32815215eb3a9545664860dd41ae8e5796b1edeef4ce96971f6d`).

---

## 4. Machine-Readable Shadow Report (Sanitized)

```json
{
  "network": "telos-testnet",
  "chain_id": "1eaa0824707c8c16bd25145493bf062aecddfeb56c736f6ba6397f3195f33c9f",
  "backend": "mdbx",
  "engine": "winch",
  "p2p_peer": "peer1-telos-testnet.eosphere.io:9876",
  "reference_rpc": "https://testnet.telos.net",
  "snapshot_block_num": 458493547,
  "blocks_applied": 550,
  "txs_applied": 12,
  "actions_executed": 562,
  "qcs_verified": 550,
  "head_block_num": 458494097,
  "head_block_id": "1b54109131ea719a6b3f4f1733781fe00fda8de503c9ff86903d09d3c57fcdff",
  "lib_final": 458494095,
  "reference_head_block_num": 458816955,
  "at_live_tip": false,
  "block_checks": 11,
  "account_checks": 33,
  "currency_balance_checks": 33,
  "table_rows_checks": 22,
  "divergences": [],
  "elapsed_s": 41.7523693,
  "blk_per_s": 13.172905136188284,
  "exported_snapshot_sha256": "321955c138dc32815215eb3a9545664860dd41ae8e5796b1edeef4ce96971f6d"
}
```
