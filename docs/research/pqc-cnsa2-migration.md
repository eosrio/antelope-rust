# Post-Quantum Cryptography (CNSA 2.0) Migration Architecture for Antelope & `antelope-rust`

**Status:** Priority Architecture & Migration Blueprint (Track P1 — Post-Equivalence)  
**Date:** 2026-12-07  
**Scope:** End-to-end cryptographic inventory, consensus tradeoff analysis, 4-stage zero-downtime migration blueprint, and crate-by-crate implementation plan for migrating Antelope Savanna chains and `antelope-rust` to NIST Post-Quantum Cryptography / CNSA 2.0.  
**Non-Modification Guarantee:** Strictly preserves [`PLAN.md`](../../PLAN.md) Non-Goal #2 — **zero consensus divergence on existing chains before full Spring equivalence is achieved**. Stage 1 transport/supply-chain hardening is zero-fork; all consensus changes (Stages 2–4) are gated exclusively behind `ChainSpec::extensions`, versioned `ProtocolFeature` activation digests, and Modern Execution Profile `(0, 1)`.

---

## Executive Summary

1. **The December 2, 2026 Inflection Point:** On December 2, 2026, CISA, NSA, and the White House Office of the National Cyber Director (ONCD) issued the **Joint Statement on Recent Advances in Cryptographic and Cybersecurity Capabilities** alongside **NSA Press Release Article 4662430** (*"NSA Advises Immediate Transition to Post-Quantum Cryptography to Protect National Security Systems"*) and technical guidance **PP-26-4956**. Frontier AI models independently uncovered mathematical breakthroughs affecting classical RSA and elliptic-curve / discrete-logarithm families (P-256, secp256k1, Curve25519, and pairing-friendly curves such as BLS12-381). While agencies assessed no immediate widespread break in production today, NSA and major cloud/AI providers accelerated **CNSA 2.0** migration deadlines into **2027**, while affirming that NIST-standardized post-quantum primitives — **ML-KEM** (FIPS 203), **ML-DSA** (FIPS 204), stateful hash-based **LMS/HSS & XMSS** (SP 800-208), and **SLH-DSA** (FIPS 205) — remain unaffected.
2. **Why Antelope Chains Must Prioritize Crypto-Agility Immediately After Equivalence:** Unlike hashed-address UTXO systems that conceal unused public keys until first spend, Antelope publishes raw classical ECC keys in cleartext chain state (`permission_object`, `ProducerAuthoritySchedule`, `FinalizerPolicy`). Breaking discrete-log security on BLS12-381 or K1/R1/ED would allow forging Savanna Quorum Certificates (finalizing conflicting forks) and hijacking `eosio` / BP authorities. Waiting until a practical exploit lands leaves zero safe migration window.
3. **Antelope + `antelope-rust` Holds Four Structural Advantages Over Other L1s:**
   - **Native `Name`-based account abstraction:** Rotating an account from `K1` to hybrid `K1 + ML-DSA-87` or pure `ML-DSA-87` is a single atomic `eosio::updateauth` action — **zero address migration**, zero token sweep, and zero broken DeFi references.
   - **Native weighted multi-sig (`Authority` & `WTMSIG_BLOCK_SIGNATURES`):** Enables immediate cryptographically conservative **hybrid `K1 + ML-DSA-87` (`threshold = 2`)** custody and **2-of-3 WTMsig PQ BP block signing** without waiting for experimental, high-round threshold-lattice MPC.
   - **Small 21-finalizer Savanna committee + mandatory crash-durable monotonic `SB-04` `safety.dat`:** Makes *both* CNSA 2.0 stateful hash-based **LMS/HSS & XMSS** (`56–68 B` pubkey, `~2.5 KiB` typical sig, pure SHA-256, **`~29–42 KiB` for a 15-of-21 QC**, zero leaf-reuse risk via `safety.dat` v2) *and* stateless **ML-DSA-87** (`2,592 B` pubkey, `4,627 B` sig, **`~67.8 KiB` for a 15-of-21 QC**) practical right inside Antelope's `1 MiB` block budget — beating current STARK aggregation on latency and simplicity while preserving a clean future path to STARK/lattice-folding compression for multi-epoch light clients and IBC bridges.
   - **Data-driven `specs/*.toml` `[extensions]` + zero-`unsafe` pure-Rust `antelope-crypto`:** New key algorithms, host intrinsics, and protocol features slot cleanly behind existing `ChainSpec`, `CryptoBackend`, `BlockSigner`, and `SafetyStore` traits with zero C/OpenSSL dependencies (`deny.toml` MIT/Apache-2.0/BSD compliant).
4. **Four-Stage Zero-Downtime Rollout:** Start immediately with **Stage 1** zero-fork transport (`rustls` hybrid `X25519MLKEM768`) and `ML-DSA-87` artifact/snapshot signing; follow post-equivalence with **Stage 2** (`PQ_SIGNATURES` for accounts, contracts, and BP headers), **Stage 3** (`PQ_SAVANNA_FINALITY` replacing BLS12-381 QCs via Savanna's native dual-policy hot-swap with zero finality pause), and **Stage 4** (mandatory PQ system/BP thresholds, commit-reveal legacy sunset, and an explicit classical signing boundary for external BTC/ETH/SOL MPC bridges until destination chains migrate).

---

## 1. Executive Context: The December 2, 2026 Advisory & CNSA 2.0

### 1.1 Authoritative Advisories and Accelerated 2027 Targets

On **December 2, 2026**, three primary U.S. cybersecurity authorities — **CISA**, **NSA**, and the **White House ONCD** — published the **Joint Statement on Recent Advances in Cryptographic and Cybersecurity Capabilities**, paired with **NSA Press Release Article 4662430** (*"NSA Advises Immediate Transition to Post-Quantum Cryptography to Protect National Security Systems"*) and NSA technical guidance **PP-26-4956** (*Immediate Actions to Push Toward Post-Quantum*).

The catalyst was a coordinated responsible disclosure from frontier AI laboratories demonstrating that advanced AI/reasoning models uncovered novel mathematical methods impacting classical public-key hardness assumptions — specifically integer factorization (RSA) and elliptic-curve / discrete-logarithm families (NIST P-256, Curve25519, secp256k1, and pairing-friendly curves). Even though the agencies assessed that these advances do not constitute an immediate, widespread operational break of deployed internet cryptography today, they materially compress the historical safety margin that assumed classical ECC would remain safe into the 2030s.

In response, NSA and major cloud/AI ecosystem participants reaffirmed and accelerated **Commercial National Security Algorithm Suite 2.0 (CNSA 2.0)** compliance gates — anchored on the **2027 new-acquisition / software-readiness threshold** — while explicitly confirming that standardized NIST post-quantum algorithms remain unaffected:

| CNSA 2.0 / NIST Standard | Primitive Family | Target Security Level | Primary Role in Antelope / `antelope-rust` |
| --- | --- | --- | --- |
| **ML-KEM-1024** (FIPS 203) / Hybrid **`X25519MLKEM768`** | Module-Lattice KEM | Category 5 (CNSA 2.0) / Cat 3 hybrid | Stage 1 `rustls` TLS 1.3 (RPC, SHiP, Monitor) and authenticated P2P/BP mesh links |
| **ML-DSA-87** (FIPS 204) | Module-Lattice Signature (stateless) | Category 5 (AES-256 eq.) | Release/snapshot signing (Stage 1), account/tx & WTMsig BP signing (Stage 2), stateless Savanna QCs (Stage 3 option) |
| **LMS / HSS** (SP 800-208 / RFC 8554) & **XMSS** (RFC 8391) | Stateful Hash-Based Signature (SHA-256) | 256-bit hash security (zero lattice assumptions) | Ultra-compact Savanna finalizer QCs backed by `SB-04` `safety.dat` v2 (Stage 3) and firmware/release roots |
| **SLH-DSA** (FIPS 205, e.g. `SLH-DSA-SHA2-256s`) | Stateless Hash-Based Signature | Category 5 (hash-only) | Optional emergency/cold-storage fallback key type (large sigs ~29.8 KiB, tiny 64 B pubkey, zero lattice/state risk) |
| **SHA-256 / SHA3-256** (on-chain) · **SHA-384 / SHA-512** (CNSA 2.0 NSS) | Cryptographic Hash | 128-bit PQ collision / 256-bit preimage (SHA-256) | Existing Antelope consensus Merkle roots & tx digests remain sound; SHA-384/512 used in CNSA 2.0 TLS/manifests |

### 1.2 Why Classical ECC Blockchains Face Asymmetric Urgency

For public Layer-1 blockchains built on classical elliptic curves — including Antelope's `secp256k1` (`K1`/`EM`), `secp256r1` (`R1`/`WA`), `Ed25519` (`ED`), and `BLS12-381` (Savanna finality) — cryptographic migration has a **multi-year operational lead time** (protocol specification, multi-client implementation, security audit, testnet soak, wallet/HSM updates, and account-holder key rotation). Four properties make delaying crypto-agility unacceptable:

1. **Cleartext Public-Key Exposure in Live State:** Every Antelope account's `owner` and `active` public keys live in cleartext inside `permission_object`; every block producer's keys live in `ProducerAuthoritySchedule`; every Savanna finalizer's 96-byte BLS12-381 G1 key lives in `FinalizerPolicy`. An adversary does not have to wait for a transaction to observe target keys.
2. **Pairing-Friendly Curves Carry Tighter Discrete-Log Margins:** BLS12-381 relies on pairing-friendly elliptic curves embedded in finite extension fields (`F_{p^12}`), exposing both elliptic-curve discrete-log and finite-field tower-NFS attack surfaces. Compromising 9 of 21 finalizer BLS keys (`equivocation_weight = 2T - W = 9` in `antelope-finality/src/quorum.rs`) enables double-finalizing conflicting forks; compromising 15 of 21 (`invalid_finalization_weight = 15`) finalizes arbitrary invalid blocks.
3. **Mempool Front-Running During a Live Break:** If classical ECC is broken *before* accounts rotate, an attacker watching mempool `updateauth` transactions can extract the classical private key and front-run the victim's migration transaction within a single 500 ms (or 200 ms) slot. Migration must happen **before** classical hardness collapses.
4. **Harvest-Now, Decrypt-Later Already Applies to Operator Infrastructure:** Classical TLS handshakes on private RPCs, SHiP streams, BP monitoring links, and unencrypted P2P traffic can be recorded today and decrypted retroactively.

---

## 2. Complete Antelope / `antelope-rust` Cryptographic Inventory

Every cryptographic surface in the current `antelope-rust` workspace (`Cargo.lock`, `antelope-primitives`, `antelope-crypto`, `antelope-finality`, `antelope-host`, `antelope-chain`, `antelope-wasm-wasmtime`, and `antelope-node`) was audited directly from source:

| Surface / Subsystem | Current Primitive & Wire Format | Workspace Location & Crate | Threat Status (Classical AI / Quantum) | Target PQ Replacement & Stage |
| --- | --- | --- | --- | --- |
| **Account & Transaction Signatures (`K1`, `R1`, `WA`)** | `secp256k1` (`33 B` pk / `65 B` sig, tag `0`), `P-256` (`33 B` / `65 B`, tag `1`), WebAuthn P-256 (tag `2`) | `antelope-primitives/src/block.rs`, `antelope-crypto/src/ecdsa.rs` (`k256 0.14`, `p256 0.14`) | **Vulnerable** (ECDLP) | Hybrid `K1/R1 + ML-DSA-87` → pure `ML-DSA-87` (`PUB_MLDSA_` / `SIG_MLDSA_`), **Stage 2** |
| **Fork Account Key Extensions (`EM`, `ED`)** | Ethereum `secp256k1` (`33 B` / `65 B`, tag `3`), Alcor `Ed25519` (`32 B` pk / `96 B` wire `pk + sig`, tag `4`) | `antelope-crypto/src/ecdsa.rs` (`ed25519-dalek 3`), gated by `specs/alcor-testnet.toml` | **Vulnerable** (ECDLP) | Coexists in Profile `(0, 0)`; hybrid/PQ rotation via `updateauth`, **Stage 2 / Stage 4** |
| **Block Producer Headers (WTMsig)** | `BlockSigningAuthority::V0` weighted `K1`/`R1` keys + `AdditionalBlockSignaturesExtension` (ID `2`) | `antelope-primitives/src/block.rs`, `antelope-crypto/src/signer.rs` (`BlockSigner`) | **Vulnerable** (ECDLP) | Hybrid `K1 + ML-DSA-87` (`threshold = 2`) and 2-of-3 WTMsig `ML-DSA-87`, **Stage 2** |
| **Savanna Instant Finality QCs** | `BLS12-381` (`96 B` uncompressed LE affine G1 pk, `192 B` LE affine G2 agg sig, `_NUL_` & `_POP_` DSTs, `QuorumCertificateExtension` ID `3`) | `antelope-crypto/src/bls.rs` (`bls12_381 0.9`), `antelope-finality/src/{qc,quorum,voting}.rs` | **Vulnerable** (Pairing ECDLP; highest consensus blast radius) | `LMS/HSS` (over `SB-04` `safety.dat` v2) and/or `ML-DSA-87` via dual-policy hot-swap (`PQ_SAVANNA_FINALITY`), **Stage 3** |
| **WASM Crypto Host Intrinsics** | `recover_key`, `assert_recover_key`, `k1_recover`, `alt_bn128_*`, `bls_*` (`BLS_PRIMITIVES2`), `mod_exp` | `antelope-host/src/registry.rs` (`197` Spring intrinsics) | **Classical** (must stay frozen in Profile `(0, 0)` for historical replay) | Add `mldsa_verify` (+ optional `lms_verify` / `slhdsa_verify`) under `ActivationGate::PqSignatures` / Profile `(0, 1)`, **Stage 2** |
| **Consensus Hashing & Merkle Trees** | `SHA-256` (`sha2 0.10`), `SHA3-256` / `Keccak-256` (`sha3 0.10`), `BLAKE2b`, `LegacyMerkle`, `SavannaMerkle` (`transaction_mroot`, `action_mroot`, `finality_mroot_claim`) | `antelope-crypto/src/{keys,merkle}.rs`, `antelope-primitives/src/transaction.rs` | **Already Quantum-Safe** (128-bit PQ collision / 256-bit preimage against Grover; no urgent consensus change) | Keep `SHA-256`/`SHA3-256` for consensus; use `SHA-384`/`SHA-512` where CNSA 2.0 NSS requires ≥384-bit off-chain digests |
| **Legacy Key String Checksums** | `RIPEMD-160` (`4`-byte truncated Base58 checksum for `EOS`/`PUB_K1_`/`PUB_R1_`) | `antelope-crypto/src/signer.rs` (`ripemd 0.2`) | **Non-security typo check** (error detection only, not collision-critical) | Use `SHA-256` (or `BLAKE3` / `Bech32m`-style checksum) for new `PUB_MLDSA_` / `PUB_LMS_` human-readable encodings, **Stage 2** |
| **HTTPS / RPC / SHiP / Monitor TLS** | `rustls 0.23.46` + `ring 0.17.14` (via `reqwest 0.12` `rustls-tls-native-roots`); classical `X25519` / `P-256` ECDHE | `antelope-node/Cargo.toml`, `rpc.rs`, reverse-proxied `http_api.rs` / `ship_server.rs` | **Vulnerable to Harvest-Now, Decrypt-Later** | Hybrid **`X25519MLKEM768`** (and `SecP384r1MLKEM1024` for CNSA 2.0 NSS) in `rustls`, **Stage 1 (Zero-Fork)** |
| **Binary Antelope P2P (`net_plugin`)** | Cleartext TCP frames (`SB-06` `8 MiB` cap) with optional classical K1 handshake peer authentication | `antelope-node/src/{p2p,p2p_server}.rs` | **Unencrypted + Classical Peer Auth** | Optional hybrid TLS 1.3 (`X25519MLKEM768` + `ML-DSA-87` peer certs) / PQ-Noise tunnel for BP & peer mesh, **Stage 1** |
| **Releases, Snapshots & `.aclr` Cache** | Local `SHA-256` integrity envelope on `.aclr` Cranelift artifacts (`oop_compiler.rs`); portable v8 snapshots (`antelope-snapshot`); CI release artifacts | `antelope-wasm-wasmtime/src/oop_compiler.rs`, `antelope-snapshot` | **Integrity-only / Classical GPG** (vulnerable to supply-chain forgery if classical signing keys are broken) | Detached **`ML-DSA-87`** (or CNSA 2.0 `LMS/XMSS`) release & snapshot manifest signatures, **Stage 1** |
| **Cross-Chain MPC Bridges** | `CaitSith` (`secp256k1`), `FROST` (`Ed25519`), `BLS12-381` CKD, Intel TDX DCAP (`P-256`) | Companion architecture ([`near-mpc-integration.md`](./near-mpc-integration.md)) | **Externally constrained classical leg** | Migrate Antelope-side auth & light-client QC checks to PQ in Stages 2–3; keep destination-chain signing classical until BTC/ETH/SOL migrate, **Stage 4** |

---

## 3. Why Antelope + `antelope-rust` Has a Structural Advantage

Most Layer-1 blockchains face severe architectural friction when migrating off classical ECC. Antelope's protocol model — combined with `antelope-rust`'s clean crate boundaries — removes four of the hardest migration blockers by design.

### 3.1 Native `Name`-Based Account Abstraction (Zero Address Migration)

On Bitcoin, Ethereum EOAs, and Solana, a user's on-chain identifier is cryptographically derived from a single classical public key (or key hash). Moving to post-quantum security forces users to generate brand-new addresses, transfer every token/NFT/LP position, update smart-contract allowlists, and abandon historical identities.

On Antelope, every account is a fixed 64-bit base32 `Name` (`alice`, `eosio.token`, `myproducer`) whose signing keys live in a mutable `permission_object` table decoupled from the account name. Once `PQ_SIGNATURES` activates:

- Rotating `alice@active` and `alice@owner` from classical `K1` to hybrid `K1 + ML-DSA-87` or pure `ML-DSA-87` requires **one atomic `eosio::updateauth` transaction**.
- Balances, staked resources, RAM, smart-contract tables, DEX orders, multi-sig delegations, and `linkauth` rules remain **100% untouched**.
- Smart contracts authorize actors by `require_auth(account)` — zero contract redeployment is needed for user-facing dApps to become post-quantum safe.

### 3.2 Native Weighted Multi-Sig Thresholds (Hybrid Custody & PQ BP Signing Without Lattice MPC)

Antelope's `Authority` (`antelope-chain/src/authority.rs`) and WTMsig `BlockSigningAuthority::V0` (`antelope-primitives/src/block.rs`) evaluate arbitrary weighted combinations of heterogeneous public keys directly inside `AuthorityChecker`. This solves two critical PQC engineering problems immediately:

1. **Zero-Regret Hybrid Custody (`threshold = 2`):** During the transition period, prudent operators and treasuries should not rely solely on a newer lattice primitive (guarding against implementation bugs or unexpected cryptanalysis) nor solely on classical ECC. With Antelope's native weighted keys, an account simply sets `threshold: 2` with `PUB_K1_... (weight: 1)` and `PUB_MLDSA_... (weight: 1)`. Forging a transaction requires breaking **both** `secp256k1` **and** NIST FIPS 204 `ML-DSA-87`.
2. **Distributed PQ Block Production Without Experimental Threshold Lattice MPC:** Threshold variants of Dilithium/ML-DSA remain research-grade (complex multi-round rejection-sampling aborts, transcript-leakage pitfalls, and high communication overhead). Because Antelope already supports `WTMSIG_BLOCK_SIGNATURES` (`AdditionalBlockSignaturesExtension`, ID `2`), a block producer can deploy a **2-of-3 WTMsig PQ signing authority** across three independent HSMs or enclaves holding standard, FIPS-204-compliant `ML-DSA-87` keys — gaining Byzantine key-theft and hardware-failover resilience on day one with zero experimental MPC protocols.

### 3.3 Savanna's 21-Finalizer Committee + Mandatory `SB-04` `safety.dat`

The biggest challenge in post-quantum consensus is signature aggregation: BLS12-381 collapses 15–21 finalizer votes into one 192-byte aggregate signature, whereas NIST PQC signatures (`ML-DSA-87`, `LMS`, `XMSS`) do not natively support non-interactive pairing aggregation. On chains with tens of thousands of active validators per slot, raw PQ votes overwhelm block bandwidth.

Antelope Savanna has **two structural properties** that completely change the math:

1. **Compact 21-Finalizer Committee ($W = 21, T = 15$) Inside a `1 MiB` Block Budget:**
   - **CNSA 2.0 Stateful Hash-Based LMS/XMSS:** `56–68 B` public key, `~1.9–3.0 KiB` signature (`~2.5 KiB` representative), pure SHA-256 (zero lattice assumptions). A full **15-of-21 Quorum Certificate is only `~29–42 KiB` (`~37 KiB` typical)** — just **2.8–4.0%** of Antelope's `1 MiB` (`1,048,576 B`) block budget!
   - **CNSA 2.0 Stateless ML-DSA-87:** `2,592 B` public key, `4,627 B` signature. A full **15-of-21 Quorum Certificate is `~69.4 KB` (`~67.8 KiB`)** — just **6.6%** of the `1 MiB` block budget!
   - Both schemes verify in **milliseconds** on commodity CPUs — leaving a clean, unhurried path to optional STARK/lattice-folding compression later for historical light-client and IBC proofs.
2. **`SB-04` `FileSafetyStore` (`safety.dat`) Eliminates the Stateful Hash-Based Footgun:**
   - Stateful hash-based signatures (**LMS / HSS**, **XMSS**) are NIST SP 800-208 and CNSA 2.0 approved, rely *exclusively* on SHA-256 (conservative cryptographic security with 40+ years of study), and are half the size of ML-DSA-87. Their notorious operational hazard in general-purpose wallets is **leaf-index reuse** after a VM snapshot rollback or crash without disk sync, which immediately compromises the one-time signing key.
   - **Savanna finalizers ALREADY solve this exact state problem!** Under invariant `SB-04` (`antelope-finality/src/safety.rs`), `FileSafetyStore` already enforces **write-temp → `File::sync_all()` (`fsync`) → atomic `rename` → parent-directory `fsync`** strictly *before* emitting any Savanna vote, failing closed (`SafetyStoreError::UnsupportedDurability`) on platforms without durable directory sync and rejecting any timestamp regression via `validate_monotonicity`.
   - Persisting the monotonic LMS/XMSS leaf counter (`next_leaf_index: u64`) atomically inside `safety.dat` v2 alongside `(last_vote, lock, other_branch_latest_time)` binds one-time-key advancement to the exact same crash-safe BFT durability barrier that already protects Savanna against equivocation!

### 3.4 Data-Driven `specs/*.toml` & Pure-Rust Zero-`unsafe` Crate Boundaries

- **`ChainSpec` as Data (`antelope-primitives/src/spec.rs`):** Key types (`extensions.key_types`), fork intrinsics (`extensions.custom_intrinsics`), and custom protocol features (`extensions.custom_features`) are loaded from `specs/*.toml` at runtime — already proven on Alcor Testnet (`EM`/`ED` keys). Existing public specs (`vaulta.toml`, `telos.toml`, `jungle4.toml`, `alcor-testnet.toml`) remain bit-identical until a chain activates PQ features.
- **Zero-`unsafe` Cryptographic Layer:** `antelope-primitives`, `antelope-crypto`, `antelope-finality`, `antelope-host`, `antelope-chain`, and `antelope-node` all enforce workspace-wide `unsafe_code = "deny"` with zero `unsafe` blocks, clean `CryptoBackend::verify_signature` (already non-recoverable!) and `BlockSigner` traits, and strict MIT/Apache-2.0/BSD license enforcement in `deny.toml` (`openssl-sys` and `native-tls` permanently banned).

---

## 4. The Ideal 4-Stage Zero-Downtime Antelope Chain Migration Blueprint

Once `antelope-rust` reaches production equivalence across Phases 2–5, an Antelope Savanna network can execute a complete CNSA 2.0 transition with **zero chain halt, zero address migration, and zero finality pause**:

```text
+-----------------------------------------------------------------------------+
| STAGE 1: ZERO-FORK IMMEDIATE HARDENING (No Consensus Changes)               |
|  - rustls hybrid X25519MLKEM768 (+ SecP384r1MLKEM1024 NSS) on RPC/SHiP/TLS  |
|  - Authenticated hybrid TLS/PQ-Noise tunnels for BP-to-BP P2P vote/block    |
|  - Detached ML-DSA-87 signing for releases, v8 snapshots, specs & .aclr     |
|  - Live cryptographic inventory & Prometheus PQ readiness telemetry         |
+--------------------------------------+--------------------------------------+
                                       |  (Zero fork; deployable immediately)
                                       v
+-----------------------------------------------------------------------------+
| STAGE 2: PROTOCOL FEATURE `PQ_SIGNATURES` (Accounts, Contracts, BP Headers) |
|  - KeyType::MlDsa (PUB_MLDSA_ / SIG_MLDSA_ with 32B key_hint)               |
|  - Host intrinsic `mldsa_verify` (+ optional `lms_verify`/`slhdsa_verify`)  |
|  - Hybrid custody via updateauth (threshold=2: K1[1] + ML-DSA-87[1])        |
|  - Hybrid/PQ WTMsig BP block headers via regproducer2 (2-of-3 ML-DSA-87)    |
|  - Wallet/SDK (rs-abieos, WharfKit) & HSM FIPS 204 coordination             |
+--------------------------------------+--------------------------------------+
                                       |  (Feature activation; zero downtime)
                                       v
+-----------------------------------------------------------------------------+
| STAGE 3: PROTOCOL FEATURE `PQ_SAVANNA_FINALITY` (Replacing BLS12-381 QCs)   |
|  - Support LMS/HSS (SB-04 safety.dat v2) & ML-DSA-87 in FinalizerPolicyV1   |
|  - Dual-policy hot-swap: active BLS + pending PQ verified in parallel QCs   |
|  - 2-chain strong dual-policy promotion -> PQ active with 0 finality pause  |
|  - Full 10,000-run DST + crash-recovery & rollback drills prior to mainnet  |
+--------------------------------------+--------------------------------------+
                                       |  (Dual-policy hot-swap; 0 slot loss)
                                       v
+-----------------------------------------------------------------------------+
| STAGE 4: CLASSICAL DEPRECATION & LEGACY ACCOUNT SUNSET                      |
|  - Mandatory PQ threshold on eosio/* system accounts & all BP authorities   |
|  - Phased dormant-account migration window + commit-reveal front-run guard  |
|  - Classical tx/block signing sunset (historical replay verifier retained)  |
|  - Explicit classical boundary on outbound BTC/ETH/SOL MPC bridge legs      |
+-----------------------------------------------------------------------------+
```

### 4.1 Stage 1 — Zero-Fork Immediate Hardening

Stage 1 modifies **zero consensus rules** and can ship in parallel with production rollout:

1. **Hybrid Post-Quantum TLS in `rustls`:**
   - Today `antelope-node` resolves `rustls 0.23.46` with `ring 0.17.14` (`reqwest 0.12`).
   - Enable hybrid **`X25519MLKEM768`** key exchange as the highest-priority group in `rustls` (either via a pure-Rust `ml-kem` `SupportedKxGroup` provider keeping the default build 100% C-free, or via an opt-in `pqc-aws-lc` feature using `aws-lc-rs` `prefer-post-quantum` where FIPS-validated native assembly is desired). For strict CNSA 2.0 NSS operators, expose `SecP384r1MLKEM1024` (`ML-KEM-1024` + `P-384`) as a strict-mode TOML config profile.
   - Apply across outbound HTTPS (`rpc.rs` / snapshot fetchers) and recommended reverse-proxy / native TLS configurations for `http_api.rs`, `ship_server.rs`, and Monitor SSE endpoints.
2. **Authenticated Hybrid P2P & BP Mesh Links:**
   - Upstream Antelope `net_plugin` runs cleartext TCP. Keep cleartext interoperability for public peering while adding an opt-in **`[p2p.tls]` mutual-authenticated hybrid TLS 1.3** (`X25519MLKEM768` + `ML-DSA-87` peer identity certificates) transport option between cooperating BPs, relays, and finalizer peers — protecting block-header gossip and vote traffic from harvest-now-decrypt-later and active MITM injection without breaking `SB-06` frame framing.
3. **PQ Supply-Chain, Snapshot & `.aclr` Manifest Signing:**
   - Sign every `antelope-node` release binary, `specs/*.toml` release bundle, and portable v8 snapshot (`antelope-snapshot`) with a detached **ML-DSA-87** (and optional CNSA 2.0 `LMS/HSS`) manifest alongside its SHA-256/SHA-384 digest.
   - Extend `VerifiedCwasmEnvelope` (`antelope-wasm-wasmtime/src/oop_compiler.rs`) to support optional local operator-keyed `ML-DSA-87` signatures when precompiled `.aclr` caches are distributed across a fleet of identical hosts (while preserving local SHA-256 verification for single-host caches).
4. **Automated Cryptographic Inventory & Telemetry:**
   - Expose read-only Monitor & Prometheus series reporting the live percentage of active accounts, top-21 BPs, and finalizers enrolled with PQ keys, plus TLS handshake key-exchange counters (`antelope_tls_kex_group_total`).

### 4.2 Stage 2 — Protocol Feature `PQ_SIGNATURES` (Accounts, Smart Contracts & BP Headers)

Stage 2 activates a versioned builtin protocol feature `PQ_SIGNATURES` (requiring `PREACTIVATE_FEATURE` + `SAVANNA`) enabling post-quantum keys across accounts, transactions, smart contracts, and WTMsig block headers.

#### Wire Design & Non-Recoverability Optimization (`key_hint`)

Unlike ECDSA (`K1`, `R1`, `EM`), **ML-DSA-87 does not support public-key recovery** from `(digest, signature)`. Naively embedding the 2,592-byte public key inside every signature (as Alcor does with 32-byte Ed25519 keys in `WireSignature::Ed`) would bloat every transaction signature from `4,627 B` to `7,219 B` (+56%).

Because Antelope's `AuthorityChecker` (`antelope-chain/src/authority.rs`) and block-header verifier (`ProducerAuthority`) **already read the authorized public keys from chain state** (`permission_object` and `ProducerAuthoritySchedule`), `WireSignature::MlDsa` carries only a compact **32-byte key identifier (`key_hint = SHA-256(pubkey)`)** alongside the raw 4,627-byte FIPS 204 signature:

- **Wire public key (`PUB_MLDSA_...`):** `2,592` raw bytes (FIPS 204 ML-DSA-87), encoded with a SHA-256 checksummed human-readable prefix (`PUB_MLDSA_`) — zero RIPEMD-160 dependency for new PQ key encodings.
- **Wire signature (`SIG_MLDSA_...`):** `32 B` `key_hint` (`SHA-256(pk_bytes)`) `||` `4,627 B` ML-DSA-87 signature = **`4,659 B`** total (saving `2,560 B` per signature on the wire and in block logs!).
- **Verification flow in `AuthorityChecker`:** Match `sig.key_hint` in $O(1)$ against `SHA-256(key)` across the candidate `Authority.keys` resolved for the transaction's declared `authorization` levels (bounded by a strict max PQ verifications per transaction cap to prevent CPU DoS), then invoke `CryptoBackend::verify_signature(pk, &signing_digest, sig)`. Duplicate `key_hint` signatures within one transaction are rejected cleanly.
- **Deterministic Seed Compatibility:** Derive ML-DSA-87 keypairs from a standard 32-byte seed `xi` per FIPS 204 `ML-DSA.KeyGen_internal(xi)` via HKDF-SHA-512 from existing BIP-39 / wallet mnemonics so users and hardware wallets retain familiar 12/24-word recovery workflows.

#### Smart Contract Host Intrinsics & Resource Calibration

- **New Host Intrinsic (`ActivationGate::PqSignatures` / Alcor `MLDSA_VERIFY`):**
  ```rust
  // Cross-client Spring C++ (alcor-chain) & antelope-rust FIPS 204 ABI:
  // Available in Modern Profile (0, 1) under PQ_SIGNATURES, or on Legacy Profile (0, 0)
  // chains that opt in via protocol feature MLDSA_VERIFY (e.g. specs/alcor-testnet.toml,
  // digest 322e3f07e8951a5508ced293aa585632bee482a423c26c2ac00cf8d846e896be).
  // Standard Spring chains (vaulta.toml, telos.toml, jungle4.toml) keep Legacy (0, 0)
  // locked to the exact 197 upstream intrinsics.
  fn mldsa_verify(
      msg_ptr: *const u8, msg_len: u32,
      ctx_ptr: *const u8, ctx_len: u32,
      sig_ptr: *const u8, sig_len: u32,
      pub_ptr: *const u8, pub_len: u32,
  ) -> i32; // 0 = valid, -1 = invalid; raw FIPS 204 ML-DSA-44/65/87 bytes; ctx <= 255, msg <= 64 KiB; traps on OOB or overlapping non-empty spans
  ```
  *(Optional companion intrinsics: `lms_verify` for verifying SP 800-208 proofs on-chain and `fndsa_verify` for Falcon/FN-DSA verification.)*
- **NET & Block-Budget Calibration:** A single ML-DSA-87 signature is `4,659 B` (~71× a 65 B K1 signature) and lattice signatures are cryptographically uniform (incompressible under zlib). Chains activating `PQ_SIGNATURES` should:
  - Keep `MAX_DECOMPRESSED_TRX_BYTES` (`1 MiB`) and default `max_block_net_usage` (`1 MiB`) unchanged — a `1 MiB` block comfortably holds ~190–200 ML-DSA-87 signed user transactions (380–400 TPS on 500 ms chains, 950–1,000 TPS on 200 ms chains) even before any batching/aggregation.
  - Apply an explicit **PQ signature NET weight discount** (or raise per-account free NET / `target_block_net_usage_pct`) via `set_parameters_packed` (`BLOCKCHAIN_PARAMETERS`) so migrating users are not penalized 70× in NET fees for adopting quantum-safe signatures.

#### Hybrid Account Custody & WTMsig BP Block Header Rollout

1. **User / Treasury Hybrid `updateauth` (zero address change):**
   ```json
   {
     "account": "treasuryacct",
     "permission": "active",
     "parent": "owner",
     "auth": {
       "threshold": 2,
       "keys": [
         { "key": "PUB_K1_...",    "weight": 1 },
         { "key": "PUB_MLDSA_...", "weight": 1 }
       ],
       "accounts": [],
       "waits": []
     }
   }
   ```
2. **Block Producer Hybrid → Pure-PQ WTMsig (`eosio::regproducer2`):**
   - **Step 2a (Hybrid Transition):** Register `BlockSigningAuthority::V0` with `threshold: 2`, `PUB_K1_... (1)` + `PUB_MLDSA_... (1)`. `antelope-node` signs the block header with `K1` in `producer_signature` and appends the `ML-DSA-87` co-signature in `AdditionalBlockSignaturesExtension` (ID `2`).
   - **Step 2b (Pure-PQ Redundant 2-of-3):** Once PQ signing stability is proven, upgrade `regproducer2` to `threshold: 2` across three independent `PUB_MLDSA_...` HSM/enclave keys — eliminating classical ECC from block headers entirely.
3. **Ecosystem Coordination:** Ship `PUB_MLDSA_` / `SIG_MLDSA_` codecs upstream in `eosrio/rs-abieos`, `hyperion-tools`, WharfKit/Antelope JS SDKs, and hardware-signer firmware before announcing the Stage 4 classical cutoff.

### 4.3 Stage 3 — Protocol Feature `PQ_SAVANNA_FINALITY` (Replacing BLS12-381 QCs)

Replacing Savanna's BLS12-381 Quorum Certificates is the most consequential protocol upgrade in the migration. Because Savanna's active committee is compact ($W = 21$, quorum $T = 15$ strong/weak votes per block), **non-aggregated PQ QCs are already small and fast enough for production**, making the primary engineering choice **LMS/HSS (stateful hash-based)** vs. **ML-DSA-87 (stateless lattice-based)** vs. **future STARK/lattice-folding compression**.

#### Engineering Tradeoff Matrix ($W = 21, T = 15$ Savanna Committee; `1 MiB` Block Budget)

| Metric (15-of-21 Single-Policy QC) | Baseline: BLS12-381 (Current) | Option 3A-1: `LMS_SHA256_M32_H25` (`W4` / `W8`) | Option 3A-2: `HSS L=2 (H15×2, W8)` / `XMSS-SHA2_20_256` | Option 3B: `ML-DSA-87` (FIPS 204) | Option 3C: STARK / Lattice-Folding PQ QC (Future) |
| --- | --- | --- | --- | --- | --- |
| **Hardness Assumption** | Pairing ECDLP (**Broken by Quantum/AI DL**) | **Pure SHA-256** (CNSA 2.0 / SP 800-208) | **Pure SHA-256** (CNSA 2.0 / SP 800-208) | **Module-LWE / Module-SIS** (CNSA 2.0 / FIPS 204) | Hash-based FRI / Lattice folding (post-quantum) |
| **Public Key Size** | `96 B` | **`56 B`** | **`60 B`** (`HSS`) / `68 B` (`XMSS`) | `2,592 B` | Policy Merkle root (`32 B`) |
| **Single Vote Signature Size** | `192 B` | `2,988 B` (`W4`) / `1,932 B` (`W8`) | `3,284 B` (`HSS`) / `2,820 B` (`XMSS`) | `4,627 B` | Individual votes off-block; proof on-block |
| **15-of-21 QC Wire Size (approx.)** | **`~0.20 KiB`** (1 agg sig) | **`43.8 KiB`** (`W4`) / **`28.4 KiB`** (`W8`) *(~37 KiB mid)* | **`48.2 KiB`** (`HSS`) / **`41.4 KiB`** (`XMSS`) | **`67.8 KiB`** (`69.4 KB`) | `~35–110 KiB` (constant/polylog in $N$) |
| **Share of `1 MiB` Block Budget** | `0.02%` | **`2.8% – 4.3%`** | **`4.0% – 4.7%`** | **`6.6%`** | `~3.5% – 10.5%` |
| **QC Bandwidth @ `500 ms` (Vaulta/Telos, 2 blk/s)** | `0.4 KB/s` | `58 – 90 KB/s` (`0.46 – 0.72 Mbps`) | `85 – 99 KB/s` (`0.68 – 0.79 Mbps`) | `139 KB/s` (`1.11 Mbps`) | `70 – 220 KB/s` |
| **QC Bandwidth @ `200 ms` (Alcor, 5 blk/s)** | `1.0 KB/s` | `145 – 224 KB/s` (`1.16 – 1.79 Mbps`) | `212 – 247 KB/s` (`1.70 – 1.98 Mbps`) | `347 KB/s` (`2.78 Mbps`) | `175 – 550 KB/s` |
| **15-Sig Verify Latency (1 core / 4–8 cores)** | `~1.5–3.0 ms` (pairing) | **`~0.3–1.2 ms`** (`W4` SHA-NI) / `~1–4 ms` (`W8`) | `~0.6–2.0 ms` (4 cores, SHA-NI) | `~2.3–4.5 ms` (1c) / **`< 1.0 ms`** (4–8c) | `~2–10 ms` verify; **`150–800 ms` prover!** |
| **Key Lifetime Before Rotation** | Unlimited | `2^25` = **194 days** (`500 ms`) / **77.7 days** (`200 ms`) | `HSS 2^30` = **17.0 yrs** (`500 ms`) / **6.8 yrs** (`200 ms`); `XMSS H20` = `6.1 d` / `2.4 d` | **Unlimited (Stateless)** | Depends on inner vote scheme |
| **Stateful Signing Risk** | None | **Managed by `SB-04` `safety.dat` v2** | **Managed by `SB-04` `safety.dat` v2** | **Zero** (stateless) | Inherits inner vote scheme |
| **Consensus Readiness (2026–2027)** | Legacy (retiring) | **High** (RFC 8554, pure SHA-256, simple verifier) | **High** (`HSS` avoids frequent key rotation) | **High** (FIPS 204, zero state ops risk) | **Future** (prover latency too tight for `200 ms` critical path; complex ZK circuit audit) |

> **Key Engineering Finding:** At Savanna's committee size ($N = 21, T = 15$), **direct hash-based LMS/HSS (`28.4–48.2 KiB`) already matches or beats current STARK proof sizes with ~100× lower proving latency and zero ZK-circuit soundness risk**. STARK / lattice-folding aggregation is therefore *not* a prerequisite for PQ Savanna finality — it belongs as an optional later layer for compressing *multi-epoch historical light-client / IBC bridge proofs* (verifying thousands of consecutive QCs in one proof).

#### Recommended Savanna PQ Finality Strategy

Support a tagged **`FinalizerKeyScheme`** enum inside `FinalizerAuthorityV1` (`Bls12381`, `MlDsa87`, `LmsHss`) so the `PQ_SAVANNA_FINALITY` protocol feature cleanly accommodates both CNSA 2.0 profiles without a second consensus fork:

- **Default Operational Profile (`ML-DSA-87`):** Zero stateful-index operational risk (safe for operators using cloud block storage or rapid failover), `< 1 ms` parallel verification across 4–8 cores, `6.6%` of the `1 MiB` block budget, and `139 KB/s` (`500 ms`) / `347 KB/s` (`200 ms`) steady-state QC overhead.
- **Ultra-Compact Hash-Only CNSA 2.0 Profile (`LMS_SHA256_M32_H25` `W4`/`W8` or `HSS L=2 H15×2 W8`):** Half the QC wire size (`~28–48 KiB`), pure SHA-256 security with zero lattice assumptions, and sub-millisecond SHA-NI verification — backed directly by `SB-04` `safety.dat` v2. *(Note: single-tree `XMSS-SHA2_20_256` at `h = 20` yields only `2^20` (`1,048,576`) votes — 6.07 days at `500 ms` or 2.43 days at `200 ms` — so multi-month/multi-year Savanna operation should use `LMS H25` [194 days @ `500 ms`] or 2-level `HSS L=2 H15×2` [17 years @ `500 ms`, 6.8 years @ `200 ms`], with automated rotation alerts.)*

#### `SB-04` `safety.dat` v2 Leaf-Index Management (Zero Leaf-Reuse Guarantee)

To make stateful `LMS/HSS` fail-safe on production Savanna finalizers, `antelope-finality/src/safety.rs` introduces `SAFETY_FILE_VERSION_2`:

1. **Atomic Monotonic Record:** Each finalizer record in `safety.dat` v2 stores `(key_id, last_vote, lock, other_branch_latest_time, pq_next_leaf_index: u64, pq_max_leaves: u64)` protected by the trailing IEEE CRC-32 (or SHA-256 integrity tag) and the existing `SB-04` write-temp → `fsync` → atomic `rename` → parent-dir `fsync` barrier.
2. **Strict Persist-Before-Sign Invariant:** Before invoking the LMS/HSS signing function for vote leaf $q$, `FileSafetyStore::persist_before_vote` atomically commits `pq_next_leaf_index = q + 1` to disk and enforces `next.pq_next_leaf_index > prev.pq_next_leaf_index` inside `validate_monotonicity`. If `fsync` fails — or if the platform lacks parent-directory `fsync` (`UnsupportedDurability`) — the signer refuses to compute the OTS signature at all.
3. **Crash-Jump Stride & Exhaustion Guards:** On startup after an unclean shutdown (detected via lockfile marker), the signer advances `pq_next_leaf_index` by a configurable safety stride (e.g., `+16` leaves) and persists before voting. Monitor alerts fire at **75% utilization** (warning) and **90% utilization** (critical) via `antelope_finalizer_pq_leaves_remaining`, and voting halts cleanly at `pq_next_leaf_index >= pq_max_leaves` rather than wrapping.
4. **Anti-Cloning Operational Rule:** Active-active hot-standby nodes MUST NEVER share the same stateful LMS/HSS private key. High-availability finalizers either use **stateless `ML-DSA-87`** or maintain a **pre-registered backup LMS/HSS key** promoted via `eosio::actfinkey` during failover.

#### Dual-Policy Hot-Swap Activation (Zero Finality Pause)

Savanna already implements **dual-policy Quorum Certificates** (`Qc.active_policy_sig` + `Qc.pending_policy_sig`, validated under `SB-01` and `SB-02` in `antelope-finality/src/qc.rs`) so finalizer committees can rotate cleanly across generations without pausing finality. Stage 3 reuses this exact state machine for the BLS12-381 → PQ cutover:

1. **Activate `PQ_SAVANNA_FINALITY`:** Nodes recognize `FinalizerPolicyV1` (tagged per-authority key schemes) and `BlockExtension::PqQuorumCertificate` (ID `4`) while continuing to finalize blocks on the existing BLS12-381 active policy (generation $G$).
2. **PQ Key Registration & Shadow Dry-Run:** All 21+ candidate finalizers generate PQ finalizer keys (`antelope-node keygen --type mldsa` or `--type lms`), register them on-chain via `eosio::regfinkey2` with a PQ Proof of Possession, and verify non-consensus shadow vote gossip across the P2P mesh.
3. **Propose PQ Pending Policy (Generation $G+1$):** The system contract proposes generation $G+1$ containing the 21 PQ finalizer keys (`threshold = 15`). Savanna enters its standard dual-policy transition state:
   - `active_policy` = generation $G$ (**BLS12-381**).
   - `pending_policy` = generation $G+1$ (**PQ: ML-DSA-87 or LMS/HSS**).
   - Every QC produced during the transition window carries **both** `active_policy_sig` (BLS12-381 aggregate) **and** `pending_policy_sig` (15-of-21 PQ vote bundle).
   - If the PQ pending policy encounters a client bug or falls below 15-of-21 votes, **active BLS finality never stalls** — the chain can safely abort or supersede the pending proposal.
   - As soon as two consecutive strong dual-policy QCs finalize (normal 2-chain Savanna rule, ~1–2 seconds), generation $G+1$ promotes atomically to `active_policy`, BLS12-381 votes stop, and the chain runs **100% post-quantum Savanna finality with zero missed blocks and zero finality pause**.
4. **Dual-Finalizer Signature Deduplication:** For *subsequent* PQ-to-PQ policy rotations (generation $G+1 \to G+2$), most of the 21 finalizers appear in both policies and `verify_dual_finalizers_votes` (`SB-01`) guarantees they cast identical votes. Storing each distinct voter's PQ signature **once** in a shared signature table referenced by both `active_policy_sig` and `pending_policy_sig` bitsets keeps dual-policy transition QCs around `~72–95 KiB` instead of `~136 KiB` (for ML-DSA-87) or `~40–55 KiB` instead of `~75 KiB` (for LMS).

#### Pre-Mainnet Safety & Rollback Drills

Before any public mainnet activates `PQ_SAVANNA_FINALITY`, every client must pass four mandatory verification gates:

- **10,000-Run PQ Savanna DST:** Extend `antelope-finality/src/dst.rs` to run `10,000` deterministic 21-finalizer fault-injection campaigns covering live BLS→PQ dual-policy hot-swaps, equivocation attempts, network partitions, and `SB-01`/`SB-02` adversarial malformed PQ QCs (`0` conflicting finalizations).
- **Crash-Kill `safety.dat` v2 Recovery Drill:** Repeated `SIGKILL` injection between `write_atomic` steps verifying zero LMS leaf reuse across restarts and honest `CorruptedChecksum` / `UnsupportedDurability` fail-closed behavior.
- **Mixed-Client Testnet Soak (500 ms + 200 ms):** Continuous multi-week shadow and active finalizer voting on both `500 ms` (Telos/Jungle4-class) and `200 ms` (Alcor-class) testnets verifying P99 block propagation and QC verify latency stays comfortably inside the slot budget.
- **Aborted-Cutover Rollback Drill:** Deliberately withhold 7 of 21 pending PQ finalizers during a simulated BLS→PQ transition, confirming active BLS finality continues uninterrupted and a replacement policy cleanly supersedes the stalled transition.

### 4.4 Stage 4 — Classical Deprecation & Legacy Account Sunset

Once Stages 2 and 3 are live and stable across wallets, exchanges, and BPs, governance executes a disciplined classical sunset:

1. **Mandatory PQ Authority Policy on Critical System & BP Accounts:**
   - System contract / protocol policy requires at least one PQ key (`ML-DSA-87` or `SLH-DSA`) with sufficient weight to satisfy `threshold` on `eosio`, `eosio.prods`, `eosio.msig`, `eosio.token`, `eosio.stake`, `eosio.rex`, and all active/standby `ProducerAuthority` schedules.
   - Block producers attempting classical-only `regproducer2` updates after the Stage 4a cutoff height are rejected.
2. **Dormant Account Migration Window & Mempool Front-Running Protection:**
   - **Window A (Incentivized Migration, e.g. 6–12 months):** Wallet prompts, RPC warnings on classical-only accounts, and discounted NET billing for `updateauth` PQ rotations.
   - **Window B (Soft Freeze + Quantum-Safe Commit-Reveal Recovery):** At the governance-ratified classical sunset height (or earlier via emergency 15-of-21 BP activation if a practical ECC break emerges), direct classical-only `K1`/`R1`/`WA`/`EM`/`ED` transactions are frozen. To prevent an adversary who can crack ECC keys in seconds from front-running a dormant user's recovery transaction in the mempool, dormant accounts migrate via a **2-step hash-based commit-reveal protocol**:
     1. *Commit (block $N$):* User submits `SHA-256(account || new_pq_pubkey || salt || secret_proof)` from any funded PQ relayer account (revealing nothing the attacker can forge).
     2. *Reveal (after Savanna LIB finalizes block $N$, e.g. $N + 6$):* User reveals `new_pq_pubkey`, `salt`, and ownership proof (e.g., ZK-STARK proof of BIP-39 / key-derivation preimage for hardware/mnemonic wallets, or approved multisig/social recovery path for institutional accounts) to atomically swap `owner`/`active` to `new_pq_pubkey`.
   - **Window C (Classical Verification Sunset):** Disable classical transaction and block-header signature acceptance at tip while retaining read-only legacy verification routines exclusively for historical block replay and archival proofs.
3. **Explicit Classical Boundary for Legacy-Chain Cross-Chain Bridges (NEAR MPC / Chain Signatures):**
   - As documented in [`./near-mpc-integration.md`](./near-mpc-integration.md), an Antelope companion MPC network (`antelope-mpc`) has **two distinct cryptographic legs**:
     - **Antelope-Side Leg (Migrates to PQ in Stages 2–3):** User authorization calling `mpc.signer::reqsign` uses PQ `Authority` (`ML-DSA-87`), and the Intel TDX enclave's embedded `antelope-finality` light client verifies `PQ_SAVANNA_FINALITY` QCs and SHA-256 `action_mroot` inclusion proofs — **100% quantum-safe end-to-end on Antelope**.
     - **External Destination-Chain Leg (Explicit Classical Boundary):** Outbound threshold signatures produced by `antelope-mpc` for Bitcoin (`secp256k1` ECDSA / BIP-340), Ethereum (`secp256k1`), and Solana (`Ed25519`) **must continue emitting classical signatures** until those destination L1s activate post-quantum transaction verification. Because `antelope-mpc` runs as a domain-keyed companion network, adding PQ destination domains later (e.g., for future PQ-enabled Ethereum/Bitcoin opcodes) requires zero Antelope L1 consensus changes.

---

## 5. Concrete `antelope-rust` Crate-by-Crate Implementation Plan

Every change below strictly obeys [`docs/ARCHITECTURE-RULES.md`](../ARCHITECTURE-RULES.md) (top-to-bottom 5-layer DAG, workspace-wide `unsafe_code = "deny"`, `deny.toml` permissive-license allowlist) and [`PLAN.md`](../../PLAN.md) **Non-Goal #2** (zero consensus changes on existing chains until Spring equivalence is proven; all PQ consensus rules gated behind `ChainSpec::extensions`, `ProtocolFeature` digests, and Modern Profile `(0, 1)`).

### 5.1 Workspace Crate Map

| Layer & Crate | Concrete Modifications & New Modules | Non-Goal #2 & Safety Guardrail |
| --- | --- | --- |
| **L1 · `antelope-primitives`** | - `spec.rs`: Extend `ForkExtensions::supports_key_type` to recognize `"MLDSA"`, `"LMS"`, `"XMSS"`, `"SLHDSA"` **only** when explicitly declared in `[extensions].key_types` (empty default stays strictly `K1/R1/WA/BLS`).<br>- `block.rs`: Add `WirePublicKey::MlDsa([u8; 2592])`, `WireSignature::MlDsa { key_hint: [u8; 32], sig: Box<[u8; 4627]> }`, `WireFinalizerPublicKey` (`Bls` / `MlDsa87` / `LmsHss`), `PqQcSig` / `PqQc` (with dual-policy voter deduplication), and `BlockExtension::PqQuorumCertificate` (ID `4`). | Existing variant tags `0..=4` and `BlockExtension` IDs `2..=3` remain bit-identical; PQ tags rejected unless feature active. |
| **L1 · `antelope-crypto`** | - `Cargo.toml`: Add pure-Rust, MIT/Apache-2.0 `ml-dsa`, `ml-kem`, and optional `slh-dsa` (RustCrypto), plus zero-dep `src/lms.rs` implementing RFC 8554 / SP 800-208 LMS/HSS atop existing `sha2 0.10`.<br>- `keys.rs`: Add `KeyType::{MlDsa, Lms, SlhDsa}` and wire `PublicKey` / `Signature` variants into `DefaultCryptoBackend::verify_signature` (already non-recoverable — **zero breaking trait change**).<br>- `signer.rs`: Extend `PrivateKey` (redacted `Debug`, zeroize-on-drop), `LocalKeyStore`, and `BlockSigner` for `PUB_MLDSA_`/`PVT_MLDSA_` and `PUB_LMS_`/`PVT_LMS_` (`SHA-256`-checksummed string codecs). | Zero `unsafe` code; zero C/OpenSSL dependencies; `cargo-deny` stays 100% green. |
| **L3 · `antelope-host` & `antelope-wasm-frontend`** | - `antelope-host/src/registry.rs`: Add `ActivationGate::PqSignatures` exposing `mldsa_verify` (+ optional `lms_verify`, `slhdsa_verify`) with strict pointer/length bounds checks matching existing crypto intrinsics.<br>- `antelope-wasm-frontend/src/profile.rs`: Keep Legacy Profile `(0, 0)` locked to the exact `197` Spring intrinsics; enable PQ intrinsics strictly via `PQ_SIGNATURES` / Modern Profile `(0, 1)`. | Zero effect on `(0, 0)` validator/rewriter or Spring VM differential parity (`36/36`). |
| **L4 · `antelope-finality`** | - `safety.rs`: Add `SAFETY_FILE_VERSION_2` persisting monotonic `pq_next_leaf_index` and `pq_max_leaves` per finalizer key under `SB-04` temp+`fsync`+rename+dir-`fsync`; preserve full read compatibility with v0/v1 BLS `safety.dat`.<br>- `quorum.rs` & `qc.rs`: Generalize `FinalizerPolicy` / `QcVerifier` across `Bls12381`, `MlDsa87`, and `LmsHss` while enforcing `SB-01` (pending format/weight validation before dual-finalizer checks) and `SB-02` (checked `u64` weights & strict `weak_sum > W - T`).<br>- `dst.rs`: Add BLS→PQ dual-policy hot-swap and crash-restart leaf-monotonicity scenarios to the 10,000-run DST harness. | BLS12-381 finality core and `SB-01`..`SB-05` guarantees remain strictly preserved. |
| **L4 · `antelope-chain`** | - `features.rs`: Add `ProtocolFeature::PqSignatures` and `ProtocolFeature::PqSavannaFinality` (each depending on `ProtocolFeature::Savanna`, `preactivation_required = true`), plus `FeatureSet` custom specs for early testnets.<br>- `authority.rs`: Extend `AuthorityChecker` to resolve non-recoverable PQ signatures via `key_hint = SHA-256(pk)` lookup against candidate `Authority.keys` + bounded verification caps.<br>- `controller.rs` / `native.rs`: Gate PQ keys in `updateauth` / `regproducer2` / `regfinkey2` on active `FeatureSet` + `ChainSpec::supports_key_type`. | `FeatureSet::all_savanna_active` keeps existing 23 Spring features unchanged; PQ features activate only via on-chain governance digests. |
| **L5 · `antelope-node`** | - `Cargo.toml` / `rpc.rs` / `p2p.rs` / `p2p_server.rs`: Stage 1 `rustls` hybrid `X25519MLKEM768` (+ `SecP384r1MLKEM1024` strict option) and opt-in mutual-authenticated hybrid P2P TLS.<br>- `main.rs` (`KeygenKind`): Add `antelope-node keygen --type mldsa` and `--type lms` (or `--type xmss`), self-verifying generated keys/PoP and writing secrets directly to `--provider-out` without printing private material to stdout.<br>- `monitor.rs`: Add Prometheus series for TLS kex group, PQ QC verification latency, and `antelope_finalizer_pq_leaves_remaining`. | Stage 1 is zero-fork and opt-in; existing `run`/`shadow`/`replay` CLI flows remain backward-compatible. |
| **Chain Specs (`specs/*.toml`)** | - Keep `vaulta.toml`, `telos.toml`, `telos-testnet.toml`, `jungle4.toml`, and `alcor-testnet.toml` completely unmodified until those networks govern PQ activation.<br>- Add a dedicated `specs/pq-devnet.toml` test specification for Stage 2/3 integration & 4-node Savanna PQ E2E testing. | Strict data-driven gating; zero accidental activation on live networks. |
| **Upstream Companion Crates** | - `eosrio/rs-abieos`: Add `PUB_MLDSA_` / `SIG_MLDSA_` / `PUB_LMS_` ABI binary & JSON codecs.<br>- `eosrio/hyperion-tools`: Add `PqQuorumCertificate` block/SHiP `finality_data_history` decoders. | Follows `docs/UPSTREAM-BACKLOG.md` (zero vendored forks). |

### 5.2 Data-Driven Devnet Specification (`specs/pq-devnet.toml` Example)

```toml
# Dedicated Post-Quantum Savanna Devnet — strictly isolated from mainnet specs
[network]
name = "pq-devnet"
chain_id = "0000000000000000000000000000000000000000000000000000000000000001"

[timing]
block_interval_ms = 500
epoch_ms = 1767225600000
blocks_per_round = 12

[identity]
system_account = "eosio"
system_account_prefix = "eosio."
default_key_prefix = "PUB_"

[extensions]
key_types = ["K1", "R1", "WA", "BLS", "MLDSA", "LMS"]
custom_intrinsics = ["mldsa_verify", "lms_verify"]
custom_features = ["pq_signatures", "pq_savanna_finality"]
```

### 5.3 Operator Keygen CLI Ergonomics (Planned Stage 2/3)

```bash
# Stage 2: Generate a FIPS 204 ML-DSA-87 account or WTMsig BP block-signing keypair
./target/release/antelope-node keygen \
  --type mldsa \
  --provider-out keys/signing_providers.txt \
  --json

# Stage 3: Generate a CNSA 2.0 stateful hash-based Savanna finalizer keypair + PoP
# (`--type xmss` or `--type lms`, bound to SB-04 safety.dat v2 monotonic leaf tracking;
# private key omitted from stdout when --provider-out is set)
./target/release/antelope-node keygen \
  --type xmss \
  --provider-out keys/signing_providers.txt \
  --json

./target/release/antelope-node keygen \
  --type lms \
  --provider-out keys/signing_providers.txt \
  --json
```

---

## 6. Authoritative References & Standards Matrix

| Reference | Scope & Relevance |
| --- | --- |
| **CISA, NSA & White House ONCD (2026-12-02)** | *Joint Statement on Recent Advances in Cryptographic and Cybersecurity Capabilities* — frontier AI mathematical disclosures impacting classical cryptography and coordinated PQC transition guidance. |
| **NSA Press Release Article 4662430 & PP-26-4956 (2026-12-02)** | *NSA Advises Immediate Transition to Post-Quantum Cryptography to Protect National Security Systems* & *Immediate Actions to Push Toward Post-Quantum* — accelerated CNSA 2.0 transition and 2027 compliance gates. |
| **NSA CNSA 2.0 Suite** | Mandated post-quantum targets: `ML-KEM-1024`, `ML-DSA-87`, `LMS`/`XMSS`, `SHA-384`/`SHA-512`, `AES-256`. |
| **NIST FIPS 203 (ML-KEM)** | Standardized Module-Lattice Key-Encapsulation Mechanism (`ML-KEM-768` in `X25519MLKEM768`; `ML-KEM-1024` for CNSA 2.0). |
| **NIST FIPS 204 (ML-DSA)** | Standardized Module-Lattice Digital Signature Algorithm (`ML-DSA-87`: `2,592 B` pubkey, `4,627 B` sig, Category 5). |
| **NIST FIPS 205 (SLH-DSA)** | Standardized Stateless Hash-Based Digital Signature Algorithm (optional zero-lattice emergency fallback). |
| **NIST SP 800-208 / RFC 8554 (LMS/HSS) / RFC 8391 (XMSS)** | Standardized Stateful Hash-Based Signatures (`LMS_SHA256_M32_H25`, `HSS L=2`, `XMSS-SHA2_20_256`) paired with `SB-04` `safety.dat` v2. |
| [`PLAN.md`](../../PLAN.md) & [`docs/ARCHITECTURE-RULES.md`](../ARCHITECTURE-RULES.md) | Non-Goal #2 (zero consensus divergence before equivalence), Modern Execution Profile `(0, 1)`, 5-layer crate DAG, and `unsafe_code = "deny"` policy. |
| [`docs/architecture.md`](../architecture.md) & [`docs/block-production.md`](../block-production.md) | Current Savanna `SB-01`–`SB-06` invariants, `FileSafetyStore` (`safety.dat`), `WTMsig`, and `antelope-node keygen`. |
| [`docs/research/near-mpc-integration.md`](./near-mpc-integration.md) | Companion cross-chain MPC architecture defining the Stage 4 classical outbound signing boundary for external BTC/ETH/SOL chains. |
| [`docs/roadmap.md`](../roadmap.md) | Phase 0–5 equivalence checklist and Track P1 prioritization. |

---

## 7. Track P1 Wave 3 Implementation Status & Verified `--release` Savanna Benchmarks

Track P1 Wave 3 ships the full end-to-end post-quantum Savanna + MPC devnet stack strictly isolated behind `specs/pq-devnet.toml`, `PQ_SIGNATURES` / `PQ_SAVANNA_FINALITY`, and Modern Profile `(0, 1)` (preserving Non-Goal #2 with zero changes to `vaulta.toml`, `telos.toml`, `telos-testnet.toml`, `jungle4.toml`, `alcor-testnet.toml`, or Legacy Profile `(0, 0)`):

### 7.1 Expanded Algorithm Suite (Zero `unsafe`, Pure Rust)

| Scheme | Standard / Status | Public Key | Signature (`key_hint(32) \|\| sig`) | Wire Tag (Acct / Finalizer) | Host Intrinsic |
| --- | --- | --- | --- | --- | --- |
| **`ML-DSA-87`** | NIST FIPS 204 / CNSA 2.0 (Cat 5) | `2,592 B` | `4,659 B` (`4,627 B` raw) | `5` / `1` | `env.mldsa_verify` |
| **`ML-DSA-65`** | NIST FIPS 204 (Cat 3) | `1,952 B` | `3,341 B` (`3,309 B` raw) | `7` / `3` | `env.mldsa_verify` |
| **`FN-DSA-512`** | Draft FIPS 206 (`fn-dsa` v0.4, **devnet-only**) | `897 B` | `698 B` (`666 B` raw) | `8` / `4` | `env.fndsa_verify` |
| **`FN-DSA-1024`** | Draft FIPS 206 (`fn-dsa` v0.4, **devnet-only**) | `1,793 B` | `1,312 B` (`1,280 B` raw) | `9` / `5` | `env.fndsa_verify` |
| **`LMS / HSS`** | RFC 8554 / SP 800-208 (SHA-256) | `56 B` (`LMS`) | `1,964–3,020 B` (`H25 W8/W4`) | `6` / `2` | `env.lms_verify` |

> **Experimental Guardrail for `FN-DSA` (`Falcon`):** `FN-DSA-512` and `FN-DSA-1024` are enabled **exclusively** on `specs/pq-devnet.toml` for Savanna fast-finality R&D and cross-ecosystem interoperability benchmarking until NIST finalizes FIPS 206.

### 7.2 Measured `--release` 15-of-21 Savanna `PqQc` Performance (`antelope-finality`)

Measured with `cargo test --release -p antelope-finality --test pqc_savanna_finality measure_15_of_21_pq_qc_sequential_parallel_and_gossip_cache_timings -- --nocapture` (20-iteration mean, full `fc::raw` `PqQc` encoding, `W = 21, T = 15`):

| Scheme (15-of-21 `PqQc`) | Wire Size (`%` of `1 MiB`) | Cold Verify (1 core) | Cold Verify (Adaptive Parallel) | Live Hot Path (100% Gossip Cache Hit) | Pre-Verified `VerifiedPqQcProof` |
| --- | --- | --- | --- | --- | --- |
| **`FN-DSA-512`** | **`10,529 B`** (`10.28 KiB`, `1.00%`) | **`0.251 ms`** | **`0.258 ms`** | **`141.1 µs`** | **`95.7 µs`** |
| **`FN-DSA-1024`** | **`19,739 B`** (`19.28 KiB`, `1.88%`) | **`0.521 ms`** | **`0.543 ms`** | **`254.2 µs`** | **`166.0 µs`** |
| **`LMS H25 W8`** | **`29,549 B`** (`28.86 KiB`, `2.82%`) | `2.600 ms` | **`1.263 ms`** | **`37.4 µs`** | **`30.1 µs`** |
| **`LMS H25 W4`** | **`45,389 B`** (`44.33 KiB`, `4.33%`) | **`0.345 ms`** | **`0.377 ms`** | **`42.9 µs`** | **`28.7 µs`** |
| **`ML-DSA-65`** | **`50,174 B`** (`49.00 KiB`, `4.78%`) | `3.510 ms` | **`1.637 ms`** | **`165.9 µs`** | **`71.4 µs`** |
| **`ML-DSA-87`** | **`69,944 B`** (`68.30 KiB`, `6.67%`) | `5.276 ms` | **`2.072 ms`** | **`222.8 µs`** | **`94.6 µs`** |

### 7.3 Live Stack Components Delivered in Wave 3

- **Finality & Chain Hot Path:** Opaque `VerifiedPqQcProof`, gossip-vote cache verification (`try_verify_incoming_pq_qc_from_votes` & `verify_incoming_pq_qc_using_cache`), cost-aware `verify_pq_qc_parallel` (`std::thread::scope`, zero nested Rayon), sound off-thread PQ tx verification (`PreRecoveryPool::pre_verify_*_with_pq` with live `eosio::updateauth` authority re-validation), and live `BlockExtension::PqQuorumCertificate` (ID `4`) production/apply/rollback in `SavannaChainController`.
- **Node & Browser Light Client:** `CorePqSavannaLightClient` (`antelope-light-wasm`, `1.11 MiB` raw `wasm32` release binary) with two-step `SavannaActionProof` verification; `antelope-node keygen --type mldsa65|fndsa512|fndsa1024`; `NetMessage::PqVote` (variant `14`, gated on `PQ_SAVANNA_FINALITY`), `PqFinalizerVoterPool<FileSafetyStore>` (`safety.dat` v2 `SB-04`), `PqSavannaForkTracker`, and `AHAM02` hybrid `X25519MLKEM768` `[ha_mesh]` transport (auto-negotiating with `AHAM01`).
- **MPC Companion (`antelope-mpc`):** `AMPC02` hybrid `X25519MLKEM768` + pinned Ed25519 forward-secret peer transport (default outbound in `net_node`, auto-negotiating with `AMPC01`) and `PqSavannaMpcObserver` (backed by `CorePqSavannaLightClient` alongside untouched classical BLS `SavannaMpcObserver`).
