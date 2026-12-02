# Upstream Library Backlog

EOS Rio maintains existing Rust Antelope libraries at the edges of the node. Rather than forking or vendoring modified copies inside `antelope-rust`, improvements are tracked here and landed **directly upstream**, then consumed via versioned releases.

---

## 1. `eosrio/rs-abieos` (Pure-Rust ABI Codec)

- [x] **Add root `LICENSE` file (MIT):** Merged in [`eosrio/rs-abieos#9`](https://github.com/eosrio/rs-abieos/pull/9) (`ae1249cc`). Added canonical root MIT `LICENSE` matching `Cargo.toml` for clean compliance and `cargo-deny` provenance.
- [x] **Parameterized `BlockTimestamp` codec:** Merged in [`eosrio/rs-abieos#9`](https://github.com/eosrio/rs-abieos/pull/9) (`ae1249cc`). Added `BlockTimestampConfig { block_interval_ms, epoch_ms }` (`ANTELOPE_DEFAULT` 500 ms / 2000-01-01, `ALCOR_200MS` 200 ms / 2025-01-01, `WIRE_2025_500MS` 500 ms / 2025-01-01) so ABI JSON↔binary encoding works identically for 200 ms / 2025-epoch forks such as Alcor Testnet (`specs/alcor-testnet.toml`) while preserving 100% `0.7.0` defaults.
- [x] **Configurable key string prefixes:** Merged in [`eosrio/rs-abieos#9`](https://github.com/eosrio/rs-abieos/pull/9) (`ae1249cc`). Added `KeyFormatConfig`, `ExtendedKeyType`, and `ExtendedKeyEncoding` supporting custom legacy/modern prefixes (`"EOS"`, `"SYS"`, custom, or disabled `""`) and extended key variants (`EM`, `ED`) without recompiling.
- [x] **Consensus-strict write path vs. lenient read path:** Merged in [`eosrio/rs-abieos#9`](https://github.com/eosrio/rs-abieos/pull/9) (`ae1249cc`). Added `CodecOptions` (`default`, `consensus_strict`, `consensus_replay`, `alcor_testnet`, `wire_sysio`) and `AbiHandle::{json_to_bin_strict, bin_to_json_strict}` alongside existing lenient decoding for replay/API use.

---

## 2. `eosrio/hyperion-tools` (Block Log, SHiP & Snapshot Tooling)

- [x] **Extract zero-Mongo `hyperion-snapshot` library crate:** Merged in [`eosrio/hyperion-tools#109`](https://github.com/eosrio/hyperion-tools/pull/109) (`48d46bfb`). Extracted `crates/hyperion-snapshot` (`flate2`, `ruzstd`, `serde` only — zero MongoDB/tokio/indexer dependencies) for direct consumption by `antelope-snapshot` and `spikes/bytecode-census`.
- [x] **Cover all 25 v8 snapshot sections (and reject v7 and older):** Merged in [`eosrio/hyperion-tools#109`](https://github.com/eosrio/hyperion-tools/pull/109) (`48d46bfb`). Decodes/encodes all 25 Spring v8 snapshot sections (including streaming zero-alloc `for_each_code_object` for `code_object`, `permission_usage_object`, `block_summary_object`, `transaction_object`, `protocol_state_object`, `global_property_object`, `dynamic_global_property_object`, `wasm_config`, and Savanna `block_state`) and rejects snapshot version `<= 7` with `SnapshotError::UnsupportedVersion`.
- [x] **SHiP v1 + `finality_data_history` support:** Merged in [`eosrio/hyperion-tools#109`](https://github.com/eosrio/hyperion-tools/pull/109) (`48d46bfb`). Added `FinalityData`, `FinalityData::compute_finality_digest`, `ShipLog::read_finality_data`, and zero-copy `parse_blocks_result` for `get_blocks_result_v0`/`v1`/`v2`.
- [x] **Complete 19-table SHiP delta codec & `index256` normalization:** Merged in [`eosrio/hyperion-tools#109`](https://github.com/eosrio/hyperion-tools/pull/109) (`48d46bfb`). Decodes/encodes all 19 SHiP delta tables (`v0` & `v1`) with `normalize_index256_from_ship` / `encode_index256_for_ship` matching Spring `libraries/state_history/serialization.hpp:263-271`.
- [x] **Decode Savanna block extensions:** Merged in [`eosrio/hyperion-tools#109`](https://github.com/eosrio/hyperion-tools/pull/109) (`48d46bfb`). Added typed header and signed-block extension codecs (`finality_extension`, `protocol_feature_activation`, `producer_schedule_change_extension`, `additional_block_signatures_extension`, `quorum_certificate_extension`) while preserving raw `kind`/`data`.
- [x] **Upgrade `rs_abieos` dependency to `0.7.x`:** Confirmed on `origin/main` and verified in [`eosrio/hyperion-tools#109`](https://github.com/eosrio/hyperion-tools/pull/109) (`48d46bfb`) — workspace already pins `rs_abieos = "=0.7.0"` (`rust-backend`, pure Rust). (Follow-up: bump to `rs_abieos` `0.8.0` / post-`ae1249cc` release once published.)
- [ ] **Upgrade `ruzstd` dependency to `>= 0.9.1` (`RUSTSEC-2026-0344`):** Workspace currently pins `ruzstd = "0.7"` (resolving `0.7.3`), which is affected by `RUSTSEC-2026-0344` (`.zst` decompression bomb / OOM DoS, no memory corruption; fixed in `>= 0.9.1`). Bump workspace `ruzstd` to `>= 0.9.1` before consuming `hyperion-snapshot` on untrusted network inputs and remove the temporary ignore in `antelope-rust/deny.toml`.

---

## 3. `eosrio/fleet-router` (SHiP & Node Stream Routing)

- [ ] **Share SHiP v1 & `finality_data_history` wire codecs:** Reuse the unified `hyperion-tools` SHiP v1 / `finality_data_history` message codecs across `fleet-router` and `antelope-rust` so live shadowing and multi-node SHiP diffing share a single canonical wire implementation.
- [ ] **Dual-client shadow comparator hooks:** Support teeing live SHiP streams from a Spring `nodeos` peer and an `antelope-node` peer for automated Phase 4 tip-shadowing divergence alerts.
