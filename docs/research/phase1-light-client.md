# Phase 1 Live P2P Savanna Finality Light Client Verification

**Date:** 2026-12-02  
**Crate:** `crates/node/antelope-node` (backed by `antelope-finality`, `antelope-crypto`, `antelope-primitives`, `antelope-snapshot`)  
**Exit Gate (`PLAN.md` §Phase 1):** *"Follows a chain over P2P and verifies every block header, producer signature, quorum certificate and policy transition."*  
**Security & Isolation Invariants:** `0` `unsafe` blocks, `0` C/C++ or `eos-vm` linkage, `cargo deny check` clean (`0` advisory ignores), strict `SB-06` P2P frame-size & timeout ceilings, `SB-04` atomic-`fsync` `FileSafetyStore` validation, and `0` private/internal endpoints anywhere in source or config.

---

## 1. Executive Summary

`antelope-node light-client` implements the complete Antelope Savanna `net_plugin` TCP binary P2P protocol (plus an auxiliary public HTTP/HTTPS RPC transport) and wires every received `signed_block` directly into `antelope-finality::SavannaBlockHeaderState::apply_block_header(...)` for full cryptographic verification:

- **Block header & chain linkage:** `block_num == prev + 1`, `previous == prev_block_id`, monotonic `BlockSlot`, `Proper Savanna Block` invariants (`schedule_version == 1 << 31`).
- **Producer scheduling & ECDSA recovery:** Parameterized proposer scheduling via `TimingSpec::blocks_per_round` + `active_proposer_policy`, recovering and verifying K1/R1/WebAuthn producer signatures (`EnforceCanonical`, plus `additional_block_signatures_extension`).
- **Dual-policy BLS12-381 Quorum Certificate verification:** Exact `base_digest` / `finality_digest` (`strong_digest` 32 B and `weak_digest = strong_digest || b"WEAK"` 36 B), verified via pure-Rust `bls12_381` (`_NUL_` DST, 96 B LE affine G1, 192 B LE affine G2, on-curve + prime-order subgroup checks, clean-room `SB-01` & `SB-02`).
- **Two-chain finality LIB advancement & policy transitions:** Structurally shared $O(N)$ `FinalityCore` advancing `last_irreversible_block_num` and promoting proposed/pending proposer & finalizer policies.

Verified **live** against **3 distinct public Savanna networks** (**Vaulta/EOS Mainnet**, **Telos Mainnet**, and **Telos Testnet**) totaling **4,900 distinct live P2P blocks** (`1,000` Vaulta Mainnet + `3,700` Telos Mainnet + `200` Telos Testnet), **4,841 distinct live BLS12-381 Quorum Certificates** (`4,833` strong + **8 real mainnet weak QCs**!), **4,817 LIB advances**, **7,331 structurally skipped transaction receipts**, plus an additional **20-block auxiliary HTTPS RPC cross-verification** on Telos Testnet and a dedicated **1,000-block Telos Mainnet P2P throughput run** — with **0 valid blocks rejected** across every run.

---

## 2. Architecture & Wire Fidelity

| Module | Responsibility | Spring Reference (`e6a99f68b`) |
| :--- | :--- | :--- |
| `src/p2p.rs` | Full `fc::raw` Antelope P2P binary framing (`[u32 LE len][varuint32 variant][body]`) across all 14 `net_message` variants (`0..=13`), blocks-only (`:blk`) Savanna handshake (`network_version = 0x04c1`), 4-byte LE unreflected C++ enums (`go_away_reason`, `id_list_modes`), `sync_request_message` batching, `time_message` heartbeats, `SignedBlock` header + extension decoding with bounded `transaction_receipt` skipping, and strict `SB-06` frame caps (`default 8 MiB`). | `plugins/net_plugin/include/eosio/net_plugin/protocol.hpp`, `net_plugin.cpp`, `libraries/chain/include/eosio/chain/{block,transaction,vote_message}.hpp`, `libraries/libfc/include/fc/io/raw.hpp` |
| `src/bootstrap.rs` | Streaming Spring v8 portable snapshot bootstrap loader (`SnapshotFrameReader`, explicit v7 rejection). Reads only Section #1 (`chain_snapshot_header`) and Section #2 (`eosio::chain::block_state`) and delegates to `SavannaBootstrapState::from_snapshot_v8_section_bytes` + `SavannaBlockHeaderState::from_bootstrap`. Supports both local `.bin`/`.bin.gz`/`.bin.zst` files (`--snapshot`) and zero-disk 512 KiB HTTP `Range` prefix streaming (`--snapshot-url`). | `libraries/chain/include/eosio/chain/snapshot_detail.hpp:99-222` |
| `src/rpc.rs` | Auxiliary public HTTP/HTTPS transport (`--rpc-url`) using `/v1/chain/get_info` + compact `/v1/chain/get_block_header` (`include_extensions: true`) with automatic fallback to `/v1/chain/get_raw_block`, ISO-8601-to-`BlockSlot` conversion, and pure-Rust `SIG_K1_`/`SIG_R1_`/`SIG_WA_` Base58 decoding. | `plugins/chain_plugin/chain_plugin.cpp:1952-2010` |
| `src/light_client.rs` | End-to-end catch-up + live-tip verification loop, `SB-04` `FileSafetyStore::open` validation (`--safety-file`), duplicate/gap recovery, and structured JSON summary reporting (`--json-report`). | `libraries/chain/block_header_state.cpp`, `finality_core.cpp`, `qc.cpp` |

---

## 3. Live Public Savanna Chain Verification Results (`--release`)

All runs executed with `target/release/antelope-node light-client` on 2026-12-02 with `--safety-file` (`SB-04`) enabled and `0` valid blocks rejected:

| Chain | Chain ID | Transport & Public Endpoint | Peer Agent / Proto | Snapshot Block (`LIB`) | Verified Block Range | Blocks Verified | BLS12-381 QCs (`Strong` / `Weak`) | LIB Advancement | Tx Receipts Skipped | Elapsed (`Throughput`) | Errors |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Vaulta (EOS) Mainnet** | `aca376f2...0e906` | **P2P** `eos.seed.eosnation.io:9876` | `EOS Nation - HEAD` (`v11`) | `533,738,828` (`533,738,826`) | `533,738,829..=533,739,828` *(4 full 21-BP rounds)* | **`1,000`** | **`1,000`** (`999` / **`1`**) | `533,738,826 -> 533,739,826` (`+999`) | `4,630` | `3.36 s` (**`297.8 blk/s`**) | **`0`** |
| **Telos Mainnet** *(1,000-block sync)* | `4667b205...b1d11` | **P2P** `peer1-telos.eosphere.io:9876` | `"EOSphere Telos Public Node"` (`v11`) | `502,336,449` (`502,336,447`) | `502,336,450..=502,337,449` *(4 full 21-BP rounds)* | **`1,000`** | **`983`** (`981` / **`2`**) | `502,336,447 -> 502,337,447` (`+976`) | `774` | `5.53 s` (**`180.8 blk/s`**) | **`0`** |
| **Telos Mainnet** *(full catch-up + live real-time tip)* | `4667b205...b1d11` | **P2P** `peer1-telos.eosphere.io:9876` | `"EOSphere Telos Public Node"` (`v11`) | `502,336,449` (`502,336,447`) | `502,336,450..=502,340,149` *(caught up to connect head `502,340,058` + **91 live real-time tip blocks**)* | **`3,700`** | **`3,641`** (`3,634` / **`7`**) | `502,336,447 -> 502,340,147` (`+3,618`) | `2,696` | `46.20 s` (`80.1 blk/s` incl. real-time tip wait) | **`0`** |
| **Telos Testnet** *(local `.bin.zst` snapshot)* | `1eaa0824...33c9f` | **P2P** `peer1-telos-testnet.eosphere.io:9876` | `"EOSphere Telos Testnet"` (`v11`) | `458,493,547` (`458,493,545`) | `458,493,548..=458,493,747` | **`200`** | **`200`** (`200` / `0`) | `458,493,545 -> 458,493,745` (`+200`) | `5` | `2.25 s` (**`88.7 blk/s`**) | **`0`** |
| **Telos Testnet** *(auxiliary HTTPS RPC)* | `1eaa0824...33c9f` | **RPC** `https://testnet.telos.net` | `v1.4.1` | `458,493,547` (`458,493,545`) | `458,493,548..=458,493,567` | **`20`** | **`20`** (`20` / `0`) | `458,493,545 -> 458,493,565` (`+20`) | `0` | `3.87 s` (`5.2 blk/s`) | **`0`** |

### Notable Empirical Observations

1. **Real Mainnet Weak BLS12-381 QCs Verified Live:** Both Vaulta Mainnet (`1` weak QC in 1,000 blocks) and Telos Mainnet (`7` weak QCs in 3,700 blocks) produced genuine live weak QCs (voting over the 36-byte `strong_digest || b"WEAK"` domain) plus occasional un-QC'd block gaps (`3,641` QCs across `3,700` Telos Mainnet blocks). Every strong QC, weak QC, and two-chain finality LIB catch-up verified cleanly with zero divergences.
2. **Real-Time Tip Transition Over P2P:** On Telos Mainnet, the client bootstrapped at `#502,336,449` (`3,609` blocks behind peer head `#502,340,058`), caught up through 15 batched `sync_request_message` requests, transitioned seamlessly into live tip reception via updated `handshake_message` / `block_notice_message` handling, and verified **91 newly produced live mainnet blocks** (`#502,340,059..=#502,340,149`) arriving at 500 ms cadence.
3. **Final Verified Block IDs (Audit Trail):**
   - Vaulta Mainnet `#533,739,828`: `1fd0393411d68be5d12f5a861d608b52cea0c81725b66e6adc31051c3d24cec2`
   - Telos Mainnet `#502,340,149`: `1df11a35fff6748eab8ca9bd5a5013c3d3a569121dd630b98440ebde6db99458`
   - Telos Testnet P2P `#458,493,747`: `1b540f333cdbe1430b7755bf5af16e5c3a1e3efd3a74eb3b089d42f96a85d604`
   - Telos Testnet RPC `#458,493,567`: `1b540e7f640726430145f7a4455c5eed2adf5676ee50ff348672e5b324b9bcf7`
4. **Honest Scope Caveat on Policy Transitions:** Neither Vaulta Mainnet (`gen=338, ver=2543`) nor Telos Mainnet (`gen=320, ver=8069`) executed an on-chain proposer schedule or finalizer policy rotation during the sampled ~30-minute windows (`finalizer_policy_transitions = 0`, `proposer_policy_transitions = 0` live). Dual-policy BLS12-381 QC transitions (`pending -> active`) and proposer schedule promotions are covered deterministically by `antelope-finality`'s unit/integration tests.

---

## 4. Reproducible Public CLI Commands

```bash
# 1. Vaulta (EOS) Mainnet over live P2P (zero-disk 512 KiB v8 snapshot prefix)
cargo run --release -p antelope-node -- light-client \
  --chain-spec specs/vaulta.toml \
  --snapshot-url https://ops.store.eosnation.io/eos-snapshots-v8/snapshot-2026-12-02-04-eos-v8-0533738828.bin.zst \
  --peer eos.seed.eosnation.io:9876 \
  --max-blocks 50

# 2. Telos Mainnet over live P2P (zero-disk 512 KiB v8 snapshot prefix)
cargo run --release -p antelope-node -- light-client \
  --chain-spec specs/telos.toml \
  --snapshot-url https://snapshots.eosusa.io/snapshots/telos/latest.zst \
  --peer peer1-telos.eosphere.io:9876 \
  --max-blocks 50

# 3. Telos Testnet over live P2P from a local Spring v8 .bin.zst snapshot
cargo run --release -p antelope-node -- light-client \
  --chain-spec specs/telos.toml \
  --chain-id 1eaa0824707c8c16bd25145493bf062aecddfeb56c736f6ba6397f3195f33c9f \
  --snapshot /path/to/telos-testnet-v8.bin.zst \
  --peer peer1-telos-testnet.eosphere.io:9876 \
  --max-blocks 50
```

---

## 5. Offline Automated Test & QA Gate Coverage

- **Unit & Integration Suite (`cargo test -p antelope-node`): `15/15 PASS`**
  - `lib` unit tests (`8`): `fc::raw` `HandshakeMessage` round-trip, 4-byte LE `GoAwayReason` encoding, `SyncRequestMessage`/`NoticeMessage` round-trip, `SignedBlock` header + receipt skipping + Savanna extension decoding, `SB-06` oversized frame rejection, real Spring v8 `.bin.zst` snapshot bootstrap decode, ISO-8601-to-`BlockSlot` (500 ms & 200 ms), and pure-Rust `SIG_K1_` Base58 decoding.
  - `bin` CLI unit tests (`3`): backward-compatible top-level flags, `light-client` subcommand flag parsing, and public `specs/vaulta.toml` + `specs/alcor-testnet.toml` validation.
  - Loopback & security integration tests (`4` in `tests/light_client_p2p.rs`): full loopback TCP P2P handshake + `TimeMessage` heartbeat + `SyncRequestMessage` -> `SignedBlock` stream, `GoAway(Forked)` & `ChainIdMismatch` rejection, Spring 1.0.0 v7 snapshot explicit rejection, and `SB-04` corrupt `safety.dat` rejection before any network I/O.
- **Static & Supply-Chain Gates:** `cargo fmt -p antelope-node -- --check` PASS | `cargo clippy -p antelope-node --all-targets -- -D warnings` 0 warnings | `cargo check --workspace` PASS | `cargo deny check` PASS (`advisories ok, bans ok, licenses ok, sources ok`, `0` advisory ignores) | `unsafe` scan `0` blocks | privacy scan `0` hits.
