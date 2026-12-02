# Phase 0 Package #6: Layer 5 Canonical Logical v8 Snapshot Comparator

**Date:** 2026-12-02  
**Crate & CLI:** `crates/storage/antelope-snapshot` (`antelope-snapshot` library + `antelope-snapshot-diff` CLI)  
**Upstream Codec Pin:** `hyperion-snapshot` from `eosrio/hyperion-tools@e414b60b42e29a874373672b313e77a744424644` (`ruzstd 0.9.1`, `RUSTSEC-2026-0344` cleared, zero `cargo-deny` exceptions)  
**Scope:** Closes Phase 0 Package #6 ("Oracle") with a bounded-RAM, streaming 25-section Spring v8 canonical snapshot comparator, verified by full scrambling zero-false-positive proofs, 24 / 24 1-bit fault-injection proofs (including all 6 SHiP-omitted tables), and live `.bin.zst` runs up to 1.18 GiB uncompressed (`telos-testnet`).

---

## Executive Verdict & Pass Criteria

| Package #6 Pass Criterion (`PLAN.md`) | Verification Evidence | Status |
| :--- | :--- | :---: |
| **All 25 Spring v8 sections covered; v7 & older explicitly rejected** | `SnapshotSection::ALL` (25 sections) decoded via streaming readers; versions `0..=7` (explicit Spring 1.0.0 v7 snapshot defect message) and `>= 9` rejected with `SnapshotError::UnsupportedVersion`. | **PASS** |
| **Zero false differences between independent runs with differing internal storage order** | Full 25-section synthetic `.bin` and `.bin.zst` pair with reversed `by_id` row orders, permuted `table_id_object` (remapping every `t_id`), split non-contiguous chunks, and mutated `code_object::first_block_used` reports **`0` diffs** (`25/25` matched, identical `canonical_root_hash`); `--strict-code-meta` catches `first_block_used` on demand. | **PASS** |
| **1-bit perturbation detected across every consensus table (24 / 24 post-header sections + header + fork extensions)** | **`24 / 24`** post-header sections (**30** single-bit perturbation cases covering all 6 SHiP-omitted tables, IEEE-754 `+0.0` vs `-0.0` sign bits, `table_id.payer`/`count`, WASM bytecode + `code_ref_count`, Savanna `finality_core` / `latest_qc_claim_block_active_finalizer_policy`, plus header version, trailing fork bytes, and unknown fork sections) detected with exact section + logical key (`100%`). | **PASS** |
| **Graceful fork-extension handling without crashing** | Live `ultra-testnet` snapshot (`v6.2.2-3.0.4`, 26 sections) decodes, hashes, and compares both `eosio::chain::account_free_actions_object` (`7,278` rows) and the 1-byte trailing extension on `eosio::chain::global_property_object` with zero errors; 1-bit flips in either are detected. | **PASS** |
| **Bounded-RAM streaming at multi-hundred-MB compressed / >1 GiB uncompressed scale** | Live `telos-testnet` self-diff (`242.65 MiB` `.bin.zst`, `1,178.99 MiB` uncompressed per side = **`2.36 GiB`** total streamed, `~15.5M` logical rows) completes in **`7.601 s`** at **`29.66 MiB`** Peak RSS; cross-chain `proton` vs `telos` diff completes in **`7.567 s`** at **`112.85 MiB`** Peak RSS. | **PASS** |

---

## 1. Architecture: Bounded-RAM Two-Pass Streaming Comparator

Naive snapshot comparators materialize an entire `eosio::chain::key_value_object` section payload (750 MiB uncompressed on `telos-testnet`, multi-GiB on mainnets) and all decoded rows into `BTreeMap`s simultaneously, causing multi-gigabyte RSS spikes. `antelope-snapshot` eliminates whole-section buffering via three mechanisms:

1. **Zero-Section-Buffer Streaming (`src/stream.rs`):**
   - `SnapshotFrameReader` wraps a `256 KiB` buffered stream (`.bin`, `.bin.gz`, `.bin.zst`, or compressed/uncompressed `&[u8]` slices via magic-byte and extension sniffing).
   - `SectionStream` strictly bounds reads to `frame.payload_len` and decodes multi-row and chunked contract tables one row at a time into reusable scratch buffers (`0` per-row heap allocations across `key_value_object`, `index*_object`, `permission_object`, `account_object`, etc.).
   - Singleton sections (`<= 20 MiB`, in practice 8 B – 6 KiB) reuse `hyperion_snapshot::types::*` decoders directly while capturing any fork-specific trailing bytes (`allow_trailing_bytes = true`).
2. **Cryptographic Order-Independent Multiset Accumulator (`src/digest.rs`):**
   - Each logical `(key, value)` row is domain-separated and hashed with `SHA-256` (`"antelope-snapshot-row-v1" || section_tag || len(K) || K || len(V) || V`).
   - Row digests are accumulated into **`LtHash256`**, an exact 256-bit wrapping little-endian sum modulo `2^256`. Unlike XOR-only hashes, addition mod `2^256` forms an abelian group that is strictly order-independent (`A + B == B + A`) while preserving multiplicities (`A + A = 2A != 0`), so duplicate rows never cancel.
   - Each section maintains 256 deterministic key-hash buckets (`SectionAccumulator`: `10.3 KiB` per section, `~248 KiB` total across all 25 sections).
   - Pass 1 streams LHS completely, drops its decompression reader and `table_id_map`, then streams RHS — bounding Pass 1 RAM to `1x` stream state.
3. **Targeted Pass 2 Pinpoint Diffing (`src/comparator.rs`):**
   - If all section accumulators match in Pass 1 (the common case for two equivalent nodes), Pass 2 is skipped completely.
   - Only when a multi-row section's accumulator differs does Pass 2 re-stream that section, skipping matched sections via zero-allocation `skip_remaining()` and buffering only rows in up to `max_pinpoint_buckets` (default `4 / 256 = 1.56%`) of the differing buckets to emit exact sorted `RowDiff` diagnostics (`OnlyInLhs`, `OnlyInRhs`, `ValueMismatch`, `DuplicateKeyCountMismatch`, `TrailingBytesMismatch`, `MissingSection`).

---

## 2. Canonicalization Rules (All 25 Standard Sections + Fork Extensions)

| # | Spring v8 Section | Natural Canonical Key `K` | Canonical Value `V` & Normalization Rule |
| :-: | :--- | :--- | :--- |
| 0 | `chain_snapshot_header` | `singleton` | Exact `version = 8`; rejects `<= 7` (explicit v7 rejection) and `> 8`; rejects trailing bytes. |
| 1 | `block_state` | `singleton` | Full `BlockStateDataV8` (`legacy` + Savanna `block_id`, `header`, `finality_core`, policies incl. `latest_qc_claim_block_active_finalizer_policy`, `valid`) + exact trailing bytes. |
| 2 | `account_object` | `name: u64` | `creation_date`, `abi` bytes. Normalizes out `by_id` order. |
| 3 | `account_metadata_object` | `name: u64` | `recv_sequence`, `auth_sequence`, `code_sequence`, `abi_sequence`, `code_hash`, `last_code_update`, `flags`, `vm_type`, `vm_version`. Normalizes out `by_id` order. |
| 4 | `account_ram_correction_object` *(SHiP-omitted)* | `name: u64` | `ram_correction: u64`. Normalizes out `by_id` order. |
| 5 | `global_property_object` | `singleton` | `proposed_schedule_block_num`, `proposed_schedule`, `configuration`, `chain_id`, `wasm_configuration` + exact trailing fork bytes (e.g. Ultra's 1B extension). |
| 6 | `protocol_state_object` | `singleton` | `activated_protocol_features`, `preactivated_protocol_features`, `whitelisted_intrinsics`, `num_supported_key_types` (exact order preserved). |
| 7 | `dynamic_global_property_object` *(SHiP-omitted)* | `singleton` | `global_action_sequence: u64`. |
| 8 | `block_summary_object` *(SHiP-omitted)* | Non-zero: `slot = block_num & 0xffff` (`u16`); zero slots counted in `zero_rows` | `block_id: [u8; 32]`. Order-invariant across non-zero & zero slots while detecting any 1-bit flip in either populated or uninitialized slots. |
| 9 | `transaction_object` *(SHiP-omitted)* | `trx_id: [u8; 32]` | `expiration: u32`. Normalizes out `by_id` order. |
| 10 | `generated_transaction_object` | `trx_id: [u8; 32]` | `sender`, `sender_id`, `payer`, `delay_until`, `expiration`, `published`, `packed_trx`. Normalizes out `by_id` order. |
| 11 | `table_id_object` | `(code, scope, table)` | `payer`, `count` *(count omitted by SHiP)*. Builds 0-based `flattened_table_id -> (code, scope, table)` map (`controller.cpp:2192-2209`). |
| 12 | `code_object` | `(code_hash, vm_type, vm_version)` | `code_ref_count`, exact WASM `code` bytes. Ignores non-consensus `first_block_used` by default; includes it with `--strict-code-meta`. |
| 13 | `key_value_object` | `(code, scope, table, primary_key)` *(remapped from `t_id`)* | `payer`, exact `value` bytes. Normalizes out `t_id` numbering, chunk splitting/headers, and row order. |
| 14 | `index64_object` | `(code, scope, table, primary_key)` | `payer`, `secondary_key: u64`. Remaps `t_id`, normalizes chunks & order. |
| 15 | `index128_object` | `(code, scope, table, primary_key)` | `payer`, `secondary_key: u128`. Remaps `t_id`, normalizes chunks & order. |
| 16 | `index256_object` | `(code, scope, table, primary_key)` | `payer`, raw `[u128; 2]` chainbase bits. Remaps `t_id`, normalizes chunks & order. |
| 17 | `index_double_object` | `(code, scope, table, primary_key)` | `payer`, raw 64-bit IEEE-754 `secondary_key_bits` (`-0.0` `0x8000...` != `+0.0` `0x0000...`, NaN payloads preserved). |
| 18 | `index_long_double_object` | `(code, scope, table, primary_key)` | `payer`, raw 128-bit IEEE-754 `secondary_key_bits` (sign bit & NaN payloads preserved). |
| 19 | `permission_object` *(inlines SHiP-omitted `permission_usage_object`)* | `(owner, name)` (incl. reserved `(0,0)` sentinel) | `parent`, `last_updated`, **`last_used`**, exact canonical `authority` bytes (preserving consensus key/account/wait ordering). |
| 20 | `permission_link_object` | `(account, code, message_type)` | `required_permission`. Normalizes out `by_id` order. |
| 21 | `resource_limits_object` | `owner: u64` | `net_weight`, `cpu_weight`, `ram_bytes`. Normalizes out `by_id` order. |
| 22 | `resource_usage_object` | `owner: u64` | `net_usage`, `cpu_usage`, `ram_usage`. Normalizes out `by_id` order. |
| 23 | `resource_limits_state_object` | `singleton` | All 9 elastic resource state fields. |
| 24 | `resource_limits_config_object` | `singleton` | `cpu_limit_parameters`, `net_limit_parameters`, account average windows. |
| 25+ | Fork-specific unknown sections | Section `name` | Streamed in 64 KiB chunks into `(rows, payload_len, sha256)`; reported in `unknown_sections` and diffed in `unknown_section_diffs`. |

---

## 3. Automated Proof Test Suite (`cargo test -p antelope-snapshot`)

All **9** tests (`3` unit + `6` integration proof tests in `tests/comparator_proof.rs`) pass in `~0.30 s`:

1. **`snapshot_version_accepts_v8_and_rejects_v7_and_older` & `rejects_v7_and_legacy_and_future_snapshots`:** Confirms `v8` acceptance and explicit `SnapshotError::UnsupportedVersion` rejection for versions `0, 1, 2, 3, 4, 5, 6, 7, 9, 12` (explicitly rejecting Spring 1.0.0 `v7`).
2. **`lthash256_is_commutative_associative_and_does_not_cancel_duplicates`:** Proves carry propagation across all four 64-bit limbs, exact commutativity/associativity, and non-cancellation on duplicate digests.
3. **`zero_false_positives_under_full_scrambling_raw_and_zstd`:** Reverses all multi-row tables, permutes `table_id_object` (`[0,1,2] -> [2,0,1]`), remaps all `t_id` fields across all 6 contract table sections, splits table chunks non-contiguously (altering raw `declared_rows`), and mutates `code_object::first_block_used`. Proves **`0` diffs** (`25/25` matched, raw SHA-256 differs while canonical root hash matches) on both raw `.bin` and `.bin.zst`, and confirms `--strict-code-meta` catches `first_block_used`.
4. **`detects_single_bit_flip_across_all_24_post_header_sections`:** Injects a 1-bit flip across **all 24 / 24 post-header sections** (**30** total mutation cases, including SHiP's omitted `account_ram_correction`, `dynamic_global_property`, `block_summary` [both populated and zero slots], `transaction`, `permission.last_used`, and `table_id.count`; plus `index_double` `+0.0 -> -0.0`, `index_long_double` `+0.0 -> -0.0`, `code` bytecode + `code_ref_count`, `table_id.payer`, and Savanna `latest_qc_claim_block_active_finalizer_policy`). Asserts `100%` (`24 / 24`) detection, exact section match, exact logical key substring, `24 / 25` unchanged sections, and changed `canonical_root_hash`.
5. **`handles_fork_unknown_sections_and_trailing_extension_bytes_gracefully`:** Tests Ultra-style 1-byte `global_property_object` trailing extension + `account_free_actions_object` unknown section (0 diffs when equal; 1-bit flip caught in `TrailingBytesMismatch` and `unknown_section_diffs`; strict disable flags return `MalformedSection`).
6. **`detects_missing_section_row_deletion_insertion_and_duplicate_keys` & `cli_antelope_snapshot_diff_exit_codes_json_and_strict_code_meta`:** Verifies `MissingSection`, `OnlyInLhs`, `DuplicateKeyCountMismatch`, and end-to-end `antelope-snapshot-diff` CLI exit codes (`0` equivalent + valid `--json`, `1` `--strict-code-meta` mismatch, `2` v7 rejection).

---

## 4. Live Real-Snapshot Benchmarks (`antelope-snapshot-diff --release`)

Measured on Windows x86-64 (`cargo build --release -p antelope-snapshot --bin antelope-snapshot-diff`) against three live compressed Spring v8 testnet snapshots (gitignored local test corpus):

| Run | Compressed Size (`.bin.zst`) | Uncompressed Size (per side) | Sections & Fork Extensions | Result & Exit | Comparator Elapsed | Process Wall Time | Peak RSS (`PeakWorkingSet64`) |
| :--- | :---: | :---: | :--- | :---: | :---: | :---: | :---: |
| **`ultra-testnet` self-diff** (`h347606626`) | `6.03 MiB` | `32.27 MiB` | `25/25` std + `1` fork section (`account_free_actions_object`, `7,278` rows) + `1 B` `global_property_object` trailing extension | **`EQUIVALENT (0 diffs)`**, `exit=0` | `0.290 s` | `0.530 s` | **`16.50 MiB`** |
| **`proton-testnet` self-diff** (`h419305180`) | `19.69 MiB` | `183.10 MiB` | `25/25` std (`852,432` logical `key_value` rows; `legacy` block_state inside v8 wrapper) | **`EQUIVALENT (0 diffs)`**, `exit=0` | `1.321 s` | `1.437 s` | **`17.82 MiB`** |
| **`telos-testnet` self-diff** (`h458493547`) | `242.65 MiB` | **`1,178.99 MiB`** (`2.36 GiB` total streamed) | `25/25` std (`4,810,809` `key_value`, `4,056,506` `index64`, `2,468,746` `index128`, `1,425,410` `index256`, `581,028` `permission`, `572,470` `table_id`, `290,285` accounts) | **`EQUIVALENT (0 diffs)`**, `exit=0` | `7.601 s` | `7.731 s` | **`29.66 MiB`** |
| **Cross-chain `ultra` vs `proton`** | `6.03` vs `19.69 MiB` | `32.27` vs `183.10 MiB` | `4/25` matched, `21` std diffs (incl. `global_property` 1B `TrailingBytesMismatch`) + `1` unknown section diff | **`MISMATCH`**, `exit=1` | `1.251 s` | `1.379 s` | **`28.72 MiB`** |
| **Cross-chain `proton` vs `telos`** | `19.69` vs `242.65 MiB` | `183.10` vs `1,178.99 MiB` | `4/25` matched, `21` std diffs (2-pass pinpoint across `4.81M` `key_value` + `7.95M` secondary index rows) | **`MISMATCH`**, `exit=1` | `7.567 s` | `7.703 s` | **`112.85 MiB`** |

**Canonical root commitments computed during live runs:**
- `ultra-testnet` (`h347606626`): `a37b4843d3081b75b06c559a024a397a8465b817fad919b81c267e522bbf7d14`
- `proton-testnet` (`h419305180`): `13a5a4ddfda3d1f3d1450d5665dc3e58d87f452bf04275c8f86ba1c89c27643e`
- `telos-testnet` (`h458493547`): `54fc12a9f3051727fb4abb54e4f777bb750b67880d02d9a1a7dd73e1cfe8c52e`

### Key Takeaways for Mainnet Replay Gates
1. **38x RAM reduction on self-diff:** Streaming row-by-row with `LtHash256` kept `telos-testnet` (`1.18 GiB` uncompressed per snapshot, `750 MiB` `key_value_object` section alone) to **`29.66 MiB` Peak RSS** (~13.7 MiB `table_id_map` + zstd frame decoder window + 256 KiB I/O buffer), scaling cleanly to 10+ GiB mainnet snapshots.
2. **Bounded Pass 2 even on total divergence:** Capping Pass 2 bucket materialization to `max_pinpoint_buckets = 4` (`1.56%`) held Peak RSS on a 21-section cross-chain mismatch (`proton` vs `telos`) to **`112.85 MiB`** while pinpointing exact human-readable logical keys (`table(code=apx, scope=apx, table=tokenswaps) pk=...`, `q@owner`, `slot=51`, etc.) in **`7.57 s`**.
3. **Fork-readiness verified empirically:** Both Ultra's custom section (`account_free_actions_object`) and 1-byte `global_property_object` extension are surfaced transparently in human and `--json` outputs and verified bit-for-bit without breaking standard Spring v8 compatibility.
