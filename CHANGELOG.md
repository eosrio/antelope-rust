# Changelog

All notable changes to **`antelope-rust`** are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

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
