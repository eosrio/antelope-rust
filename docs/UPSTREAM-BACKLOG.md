# Upstream Library Backlog

EOS Rio maintains existing Rust Antelope libraries at the edges of the node. Rather than forking or vendoring modified copies inside `antelope-rust`, improvements are tracked here and landed **directly upstream**, then consumed via versioned releases.

---

## 1. `eosrio/rs-abieos` (Pure-Rust ABI Codec)

- [x] **Add root `LICENSE` file (MIT):** Landed upstream in `eosrio/rs-abieos` (`ae1249cc`). Added canonical root MIT `LICENSE` matching `Cargo.toml` for clean compliance and `cargo-deny` provenance.
- [x] **Parameterized `BlockTimestamp` codec:** Landed upstream in `eosrio/rs-abieos` (`ae1249cc`). Added `BlockTimestampConfig { block_interval_ms, epoch_ms }` (`ANTELOPE_DEFAULT` 500 ms / 2000-01-01, `ALCOR_200MS` 200 ms / 2025-01-01, `WIRE_2025_500MS` 500 ms / 2025-01-01) so ABI JSON↔binary encoding works identically for 200 ms / 2025-epoch forks such as Alcor Testnet (`specs/alcor-testnet.toml`) while preserving 100% `0.7.0` defaults.
- [x] **Configurable key string prefixes:** Landed upstream in `eosrio/rs-abieos` (`ae1249cc`). Added `KeyFormatConfig`, `ExtendedKeyType`, and `ExtendedKeyEncoding` supporting custom legacy/modern prefixes (`"EOS"`, `"SYS"`, custom, or disabled `""`) and extended key variants (`EM`, `ED`) without recompiling.
- [x] **Consensus-strict write path vs. lenient read path:** Landed upstream in `eosrio/rs-abieos` (`ae1249cc`). Added `CodecOptions` (`default`, `consensus_strict`, `consensus_replay`, `alcor_testnet`, `wire_sysio`) and `AbiHandle::{json_to_bin_strict, bin_to_json_strict}` alongside existing lenient decoding for replay/API use.

---

## 2. `eosrio/hyperion-tools` (Block Log, SHiP & Snapshot Tooling)

- [x] **Extract zero-Mongo `hyperion-snapshot` library crate:** Landed upstream in `eosrio/hyperion-tools` (`48d46bfb`). Extracted `crates/hyperion-snapshot` (`flate2`, `ruzstd`, `serde` only — zero MongoDB/tokio/indexer dependencies) for direct consumption by `antelope-snapshot` and `spikes/bytecode-census`.
- [x] **Cover all 25 v8 snapshot sections (and reject v7 and older):** Landed upstream in `eosrio/hyperion-tools` (`48d46bfb`). Decodes/encodes all 25 Spring v8 snapshot sections (including streaming zero-alloc `for_each_code_object` for `code_object`, `permission_usage_object`, `block_summary_object`, `transaction_object`, `protocol_state_object`, `global_property_object`, `dynamic_global_property_object`, `wasm_config`, and Savanna `block_state`) and rejects snapshot version `<= 7` with `SnapshotError::UnsupportedVersion`.
- [x] **SHiP v1 + `finality_data_history` support:** Landed upstream in `eosrio/hyperion-tools` (`48d46bfb`). Added `FinalityData`, `FinalityData::compute_finality_digest`, `ShipLog::read_finality_data`, and zero-copy `parse_blocks_result` for `get_blocks_result_v0`/`v1`/`v2`.
- [x] **Complete 19-table SHiP delta codec & `index256` normalization:** Landed upstream in `eosrio/hyperion-tools` (`48d46bfb`). Decodes/encodes all 19 SHiP delta tables (`v0` & `v1`) with `normalize_index256_from_ship` / `encode_index256_for_ship` matching Spring `libraries/state_history/serialization.hpp:263-271`.
- [x] **Decode Savanna block extensions:** Landed upstream in `eosrio/hyperion-tools` (`48d46bfb`). Added typed header and signed-block extension codecs (`finality_extension`, `protocol_feature_activation`, `producer_schedule_change_extension`, `additional_block_signatures_extension`, `quorum_certificate_extension`) while preserving raw `kind`/`data`.
- [x] **Upgrade `rs_abieos` dependency to `0.7.x`:** Confirmed on `origin/main` and verified in `eosrio/hyperion-tools` (`48d46bfb`) — workspace already pins `rs_abieos = "=0.7.0"` (`rust-backend`, pure Rust). (Follow-up: bump to `rs_abieos` `0.8.0` / post-`ae1249cc` release once published.)
- [x] **Upgrade `ruzstd` dependency to `>= 0.9.1` (`RUSTSEC-2026-0344`):** Landed upstream in `eosrio/hyperion-tools` (`e414b60b`). Bumped workspace `ruzstd` to `0.9.1`, updated `hyperion-snapshot` and `snapshot-load`, repinned `antelope-rust` to `e414b60b`, and removed the temporary `RUSTSEC-2026-0344` ignore in `antelope-rust/deny.toml`.

---

## 3. `eosrio/fleet-router` (SHiP & Node Stream Routing)

> **Ready for upstream implementation:** In-repo dual-client comparator landed as `antelope-node ship diff` (`crates/node/antelope-node/src/ship_diff.rs`, schema `"antelope-ship-diff/v1"`, CI soak-gate exit codes `0` = identical / `1` = divergence / `2` = operational error), and the full source-cited upstream architecture & 6-PR integration spec is documented in [`docs/research/fleet-router-ship-shadow.md`](research/fleet-router-ship-shadow.md) (inspected against `eosrio/fleet-router` `v0.10.0` `6a432d4` and `eosrio/hyperion-tools` `origin/main` `e414b60b`).

- [ ] **Share SHiP v1 & `finality_data_history` wire codecs:** Both `fleet-router` and `hyperion-tools` already pin `rs_abieos = "=0.7.0"` (`rust-backend`) and `hyperion-ship` (`crates/core/src/finality.rs`) already ships zero-copy `parse_blocks_result` + `FinalityData` with zero Mongo/tokio defaults. Remaining upstream prerequisite: feature-gate `flate2`/`rs_abieos`/`serde_json(preserve_order)` and the unpublished `hyperion-wire-protocol` git dep off a slim `codec` feature (or publish a leaf `hyperion-ship-codec` crate) so `fleet-router` stays publishable on crates.io, while keeping `fleet-router`'s `src/ship/wire.rs` 1-byte-variant hot path for zero-copy head/LIB write patching (`docs/research/fleet-router-ship-shadow.md` §a, PR 1 & PR 6).
- [ ] **Dual-client shadow comparator hooks:** Implement non-blocking dual-client shadow comparison (`Spring` primary + `antelope-node` shadow, starting with zero-hot-path `probe` mode and opt-in bounded-`try_send` `tee` mode) emitting the identical `"antelope-ship-diff/v1"` JSON report schema as `antelope-node ship diff` via `GET /api/v1/shadow/{listener}/report`, Prometheus `fleet_router_shadow_*` metrics, and `EventKind::ShadowDivergence` alerts without ever affecting `/ready` or production client latency (`docs/research/fleet-router-ship-shadow.md` §b–§c, PR 2–PR 5).
