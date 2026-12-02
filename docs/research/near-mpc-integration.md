# NEAR MPC (Chain Signatures) State of the Art & Integration Analysis for `antelope-rust`

**Status:** Research & Architecture Memo  
**Date:** 2026-12-01  
**Scope:** Primary-source audit of `near/mpc` (`v3.19.1`, released 2026-11-26) and architectural mapping of a modern threshold MPC layer onto Antelope Savanna and the `antelope-rust` workspace (`PLAN.md`, `docs/ARCHITECTURE-RULES.md`).  
**Non-Modification Guarantee:** Research deliverable only; proposes **zero** changes to `PLAN.md` Non-Goal #2 (zero consensus changes before equivalence) and **zero breaking edits** to Phase 0.5 frozen traits.

---

## Executive Summary

1. **What NEAR MPC actually runs in late 2026 (`near/mpc` `v3.19.1`, MIT license):**
   - Live mainnet `v1.signer` (`epoch_id = 16`, queried 2026-12-01) operates an **11-of-16** independent operator committee (completely decoupled from NEAR's validator set) inside **Intel TDX** Confidential VMs orchestrated by **Phala `dstack`**, running **8 active domains** across three curves (`Secp256k1`, `Edwards25519`, `Bls12381`) and three purposes: **`Sign`** (`CaitSith` ECDSA & `Frost` Ed25519), **`CKD`** (BLS12-381 Confidential Key Derivation for TEE apps), and **`ForeignTx`** (Read RPC oracle verifying transactions across 15+ external chains).
   - **Two major 2026 protocol pivots verified directly from `near/mpc` source:**
     - **Stored presignatures were removed from OT-based ECDSA (`CaitSith`)** in late 2026 (PRs #5026, #5071, #5072). Nonce generation (2 rounds) is now folded directly into a **3-round online `sign`** protocol consuming two precomputed Beaver triples on demand (`300.31 ms` virtual latency at $n=15, t=8$, 100 ms RTT), trading +2 RTTs (~200 ms) to eliminate distributed presignature store consistency, migration purges, and Groth–Shoup presignature-AKD forgery risk.
     - **Robust ECDSA (`robust_ecdsa`) is NOT deployed.** After Trail of Bits' February 2026 audit uncovered two High-severity split-view key-extraction attacks ($3t+2$ and $2t+3$ signers), NEAR removed the implementation and left an explicitly insecure compile-plumbing stub (`TODO(#4383)`) while designing a Pedersen-committed ZK replacement.
   - **High-leverage reuse opportunity:** `near/mpc` is **MIT-licensed, Rust edition 2024**, and its `crates/threshold-signatures` crate has **zero NEAR dependencies** — making it a directly auditable, license-clean foundation (`deny.toml`-compatible) for an Antelope MPC companion network.

2. **Why Antelope Savanna has a structural advantage over NEAR:**
   - **No embedded 1 TB full node inside TEEs:** NEAR MPC nodes must embed a full `neard` indexer inside every Intel TDX CVM (`64 GB RAM`, `8 vCores`, `1 TB NVMe`) to trustlessly observe `v1.signer`. Under **Antelope Savanna (~1.0–1.5 s instant BLS12-381 finality, 2–3 block LIB gap)**, block headers commit to the finality tree over every block's `action_receipt_digest`. An Antelope MPC node inside a TDX CVM only needs **Phase 1's `antelope-finality` light client** (~50 MB RAM) verifying Savanna QCs plus compact Merkle inclusion proofs for `mpc.signer` action receipts supplied by an external SHiP/P2P relay.
   - **Zero-fork on-chain cryptographic verification today:** Existing Spring host intrinsics (`CRYPTO_PRIMITIVES` + `BLS_PRIMITIVES2`) already enable native on-chain SHA3-256 tweak derivation (`sha3`), native secp256k1 additive key derivation *and* signature verification (two `k1_recover` calls using the non-canonical `k1_recover` algebraic trick), and native verification of publicly verifiable BLS12-381 CKD (`bls_pairing`, `bls_g1_*`, `bls_g2_*`).

3. **Top Architectural Recommendation:**
   - Adopt **Option A (Zero-Consensus-Change Companion MPC Network)** in a **separate companion repository (`antelope-mpc`)** consuming `antelope-primitives`, `antelope-crypto`, and `antelope-finality` as library crates, paired with an explicit request/callback `mpc.signer` contract (plus off-chain signature fetch for low-latency wallet UX) and an **independent opt-in TEE committee** (never coupled to all 21 Savanna BPs).
   - Defer **Option B (native `ed25519_verify`, `schnorr_bip340_verify`, `secp256k1_add/mul`, `p256_verify` intrinsics and optional Q4 state-root proofs)** strictly until post-equivalence Modern Profile `(0, 1)`, honoring `PLAN.md` Non-Goal #2.
   - Treat **internal threshold BLS signing** (2-of-3 / 3-of-5 DVT cluster *within* a single BP's infrastructure) as a separate, consensus-invisible operational hardening track for Savanna finalizer keys.

4. **Phase 0.5 Frozen Trait Verdict:**
   - **Zero breaking changes** are required to any Phase 0.5 frozen trait (`CryptoBackend`, `MerkleTree`, `FinalityEngine`, `SafetyStore`, `StateStore`, `DeltaSink`, `StateCommitmentHook`, `ExecutionProfile`, `ChainSpec`). Two small, strictly additive post-Phase-0.5 helpers are recommended (`SavannaMerkle::verify_inclusion` in Phase 1 and non-recoverable signature verification for `KeyType::Ed` fork support).

---

## 1. NEAR MPC / Chain Signatures State of the Art (2024–2026)

All facts below were verified on **2026-12-01** against the primary `near/mpc` repository (`v3.19.1`, released 2026-11-26), `near/NEPs`, and a live read-only mainnet RPC query against `v1.signer`.

### 1.1 Live Mainnet Deployment Snapshot (`v1.signer`, 2026-12-01)

A live `state` view query against `v1.signer` on NEAR mainnet reports:

| Parameter | Verified Live Value (2026-12-01) | Notes |
| --- | --- | --- |
| Contract state | `Running`, `epoch_id: 16` | Active since 2024; 16 completed epochs/reshares |
| Committee size & threshold | **16 participants, `t = 11` (11-of-16)** | Independent infrastructure/staking operators, distinct from NEAR's validator set |
| Active domains (`next_domain_id = 8`) | **8 domains (`0..=7`)** | Two parallel sets of 4 domains across curves/purposes |
| `domain_id` 0, 4 | `CaitSith` (`Secp256k1`), `t = 11`, `Sign` | ECDSA signing for EVM, Bitcoin, etc. |
| `domain_id` 1, 5 | `Frost` (`Edwards25519`), `t = 11`, `Sign` | Ed25519 signing for Solana, NEAR, Aptos, etc. |
| `domain_id` 2, 6 | `ConfidentialKeyDerivation` (`Bls12381` G2 PK), `t = 11`, `CKD` | Deterministic private key derivation for TEE apps |
| `domain_id` 3, 7 | `CaitSith` (`Secp256k1`), `t = 11`, `ForeignTx` | Read RPC / verified foreign chain transaction attestations |
| `RobustEcdsa` domains | **0 (none)** | Disabled/stubbed in codebase (see §1.2) |

### 1.2 Cryptographic Protocols in `crates/threshold-signatures`

`near/mpc` isolates all threshold cryptography in `crates/threshold-signatures` — a pure-Rust, MIT-licensed crate with **zero `near-*` dependencies** (using `k256`, `frost-core`, `frost-ed25519`, `frost-secp256k1`, `blstrs`, `pairing`, `reddsa`, `sha2`, `sha3`, `zeroize`).

| Protocol (`Protocol` enum) | Curve (`Curve` enum) | Status in `v3.19.1` | Signers Required | Communication Rounds & Offline Precomputation | Audit Status |
| --- | --- | --- | --- | --- | --- |
| **`CaitSith`** (`ot_based_ecdsa`) | `Secp256k1` | **Production (Mainnet)** | $N \ge t$ (`ReconstructionThreshold`) | **Offline:** 2 Beaver triples via OT (9+ rounds). **Online:** 3-round `sign` (nonce gen folded into online phase; **no stored presignatures** as of late 2026 PRs #5026/#5071/#5072). | Audited by Trail of Bits (2025-03-06) |
| **`RobustEcdsa`** (`robust_ecdsa`) | `Secp256k1` | **Removed / Insecure Stub** (`TODO(#4383)`) | $N = 2t + 1$ (`MaxMalicious`, or $2t-1$ active signers for `ReconstructionThreshold`) | Previously [DJNPO21]-based honest-majority ECDSA. Removed after audit; current stub intentionally leaks key to keep node plumbing compiling. | Trail of Bits (2026-02-10): **2 High-severity split-view key-extraction attacks** ($3t+2$ and $2t+3$ signers) |
| **`Frost`** (`frost/eddsa`) | `Edwards25519` | **Production (Mainnet)** | $N \ge t$ | RFC 9591 FROST over Ed25519. Supports 3-round coordinator-mediated or 2-round symmetric presign + sign. Omits identifiable-abort blame round (relying on TEE integrity). | Audited by Trail of Bits (2025-03-06) |
| **`ConfidentialKeyDerivation`** (`confidential_key_derivation`) | `Bls12381` | **Production (Mainnet)** | $N \ge t$ | **1-round online**, zero precomputation. Threshold BLS signature over $H(\text{pk} \parallel \text{app\_id}) \in \mathbb{G}_1$, blinded with EC-ElGamal using caller's ephemeral key $A = a \cdot G_1$ (`s = C - a * Y`). Supports privately & publicly verifiable (`protocol_pv.rs`) variants. | Audited by Trail of Bits (2025-12-23) |
| **`ForeignTx`** (Read RPC, uses `CaitSith` domain) | `Secp256k1` | **Production (Mainnet)** | $N \ge t$ supporting target chain | Nodes independently query whitelisted external RPCs (`ethereum`, `arbitrum`, `base`, `avalanche`, `bnb`, `polygon`, `hyperevm`, `abstract_chain`, `adi`, `bitcoin`, `svm`/Solana, `sui`, `aptos`, `starknet`), agree on `verified`/`negative` outcome, and threshold-sign it back on-chain. | NEAR One Security Review (2026-06-01) |
| `frost::redjubjub` | Jubjub (Blake2b512) | **Library-only** (not in `Protocol` enum) | $N \ge t$ | Zcash ZIP-312 Spend Authorization RedDSA inside `threshold-signatures`; not yet wired into `v1.signer`. | **Open / Unverified** |
| `secp256r1` / `BIP-340` Schnorr | P-256 / Secp256k1 | **Not shipped** | — | Absent from `crates/primitives/src/domain.rs` (`Curve` enum) as of `v3.19.1`. | N/A |

#### Critical Cryptographic Lesson from Late 2026: Why NEAR Dropped Stored Presignatures

In 2024–2025, Cait-Sith ran a 3-stage pipeline: `Triple Gen (offline) -> Presignature Gen (offline) -> 1-round Online Sign`. Maintaining a distributed presignature store across 16 nodes proved to be a chronic operational and security burden:
- Every participant migration required purging all stored triples and presignatures referencing the departed node (`#1032`).
- Combining precomputed presignatures with additive key derivation (AKD) triggers the **Groth–Shoup cube-root forgery attack** ([ePrint 2021/1330](https://eprint.iacr.org/2021/1330)), requiring careful presignature rerandomization and strict domain separation.
- Trail of Bits' February 2026 audit of `robust_ecdsa` flagged missing presignature memory zeroization and noted rerandomization still did not provably prevent Wagner's attack.

In late 2026 (PRs `#5026`, `#5071`, `#5072`), NEAR simplified OT-based ECDSA to **offline Beaver triples + 3-round online `sign`** (computing nonce rounds on-demand after the message hash arrives). Per `crates/threshold-signatures/docs/benches/results.md`, this adds only **~200 ms** at 100 ms RTT (`300.31 ms` total virtual time at 15 parties) while deleting the entire distributed presignature state machine. **Antelope should adopt this presignature-free 3-round pattern from day one.**

#### Key Derivation (KDF) and Proactive Resharing (`PedPop+`)

- **Deterministic Caller-Isolated Derivation (`crates/near-mpc-crypto-types/src/kdf.rs`):**
  $$\text{tweak} = \mathrm{SHA3\text{-}256}\bigl(\text{"near-mpc-recovery v0.1.0 epsilon derivation:"} \parallel \text{predecessor\_id} \parallel \text{","} \parallel \text{path}\bigr)$$
  $$\text{app\_id} = \mathrm{SHA3\text{-}256}\bigl(\text{"near-mpc v0.1.0 app\_id derivation:"} \parallel \text{predecessor\_id} \parallel \text{","} \parallel \text{path}\bigr)$$
  - `Secp256k1`: $\text{child\_pk} = \text{root\_pk} + \text{tweak}_{\text{BE}} \cdot G$
  - `Edwards25519`: $\text{child\_pk} = \text{root\_pk} + (\text{tweak}_{\text{LE}} \bmod L) \cdot B$
  - The `,` delimiter is illegal in NEAR account IDs (`ACCOUNT_DATA_SEPARATOR`), preventing prefix-extension collisions across callers. On Antelope, `Name` is a fixed 64-bit base32 identifier (`[a-z1-5.]`, max 12 chars), so `:` or `,` is strictly non-colliding.
- **DKG, Resharing, and Refresh (`PedPop+`, audited 2025-05-15):**
  - Uses reliable echo broadcast over **11.5 communication rounds** (`~1.1 s` network overhead at 100 ms RTT) with fixed BFT tolerance $\text{MaxFaulty} = (N-1)/3$ and configurable cryptographic `ReconstructionThreshold` per domain.
  - `refresh()` explicitly locks `new_threshold == old_threshold`, citing Zcash Foundation advisory `GHSA-wgq8-vr6r-mqxm` (changing thresholds during refresh without full resharing breaks secrecy).
  - **Scaling wall (cubic in $N$):** Measured per-participant DKG CPU + inbound bytes (`docs/benches/results.md`, Oct 2026, Intel Core Ultra 9 288V, 0 ms RTT):

| Curve | $N = 8$ ($t \le 7$) | $N = 16$ ($t \le 15$) | $N = 41$ ($t \le 40$) |
| --- | --- | --- | --- |
| `secp256k1` | `28.96 ms` / `135 KB` | `132.71 ms` / `875 KB` | `2.08 s` / `12.34 MB` |
| `ed25519` | `67.22 ms` / `134 KB` | `351.50 ms` / `863 KB` | `8.83 s` / `12.16 MB` |
| `bls12381` | `135.94 ms` / `285 KB` | `717.46 ms` / `2.07 MB` | `17.08 s` / `32.12 MB` |

  - At 16 parties and 100 ms RTT, `Two Triples Gen` (OT-ECDSA offline) takes `1.344 s` and `2.09 MB/participant`; online `Ed25519 FROST` takes `301.74 ms` (`3.82 KB`); `CKD` takes `101.47 ms` (`2.89 KB`).
  - **Proactive refresh nuance:** While `refresh` is implemented and documented (`docs/proactive-security.md`), security analyses note that NEAR historically relied on membership-change reshares (~monthly) rather than an automatically enforced periodic refresh schedule, leaving mobile-adversary exposure open between reshares unless operationally scheduled.

### 1.3 On-Chain Execution Mechanics & Chain Observation

1. **NEP-519 Yield/Resume (`promise_yield_create` / `promise_yield_resume`):**
   - When a contract calls `v1.signer::sign(request)`, the contract checks domain purpose, prepaid gas ($\ge 15\text{ TGas}$; $7\text{ TGas}$ callback; $2\text{ TGas}$ timeout handler), and **`SIGN_DEPOSIT_YOCTONEAR = 1`** (not a service fee — a NEAR-specific security guard forcing full-access-key signatures because restricted function-call access keys cannot attach deposits; excess deposit is refunded).
   - The contract invokes `env::promise_yield_create` targeting `return_signature_and_clean_state_on_success`, stores the returned `CryptoHash` (`data_id` / `YieldIndex`) in `LookupMap<SignatureRequest, Vec<YieldIndex>>` (supporting duplicate-request fan-out since PR #3187), and returns the suspended promise.
   - If MPC nodes fail to answer within **200 blocks** (~2–4 minutes on NEAR), the protocol automatically fires a timeout receipt, popping the oldest `YieldIndex` and panicking via `fail_on_timeout`.
2. **Chain Observation & Response Path:**
   - Every `mpc-node` runs an **embedded full `near_indexer` (`neard`)** inside its Intel TDX CVM (`crates/node/src/indexer/real.rs`). It verifies the chain's **`genesis_hash`** against the contract's `genesis_hash` (`chain_binding.rs`) so a compromised host cannot feed a spoofed fork to the enclave.
   - Upon observing a finalized request, the leader coordinates P2P signing over mutual-TLS (`ed25519` TLS identity keys registered on-chain), then submits a signed NEAR transaction calling `v1.signer::respond(request, response)`.
   - `v1.signer` **verifies the signature on-chain** against the derived public key (`near-mpc-signature-verifier`), then calls `env::promise_yield_resume` to wake all queued callers for that `SignatureRequest`.

### 1.4 Security, TEE (Intel TDX / `dstack`), and Operational Architecture

NEAR's 2025–2026 security posture combines threshold cryptography with **hardware-enforced TEEs** (`docs/design/securing-mpc-with-tee/securing-mpc-with-tee.md`, `docs/design/tee-lifecycle.md`):

- **Why TEE + MPC together:** Pure MPC cannot guarantee *backward secrecy* if departed operators secretly retain old shares and collude later. Intel TDX CVMs prevent operators from extracting plaintext shares and allow relaxing malicious-abort overhead (e.g., skipping FROST's blame round).
- **The Launcher Pattern & `dstack`:**
  1. Nodes run inside **Intel TDX CVMs** managed by [Phala `dstack`](https://github.com/Dstack-TEE/dstack).
  2. A **Gramine Sealing Key Provider** derives the CVM's disk encryption key from the *Launcher's* compose measurements (excluding the MPC binary hash), so encrypted keyshares survive approved MPC container upgrades.
  3. On boot, `tee-launcher` verifies the MPC Docker image digest against governance-approved hashes, extends **RTMR3** (via sysfs under dstack 0.6 following kernel security updates such as CVE-2026-98432), and launches `mpc-node`.
  4. Nodes submit TDX quotes on-chain. To avoid hitting NEP-509's `1.5 MiB` WASM contract-size cap (`dcap-qvl` + `ring`/`webpki`/`x509-cert` added **309 KB**), NEAR broke DCAP quote verification out into a **standalone stateless `tee-verifier` contract** (`docs/design/attestation-verifier-contract.md`), with certificate-derived attestation expiry.
  5. **Encrypted CVM Migration (`node_migrations.rs`):** Operators can migrate a node to new TDX hardware via an operator-endorsed, mutually-attested AES transport key without forcing a network-wide epoch reshare.
- **Operational footprint & bottlenecks:**
  - Minimum node hardware (`docs/guide/node-requirements.md`): **64 GB RAM, 8 vCores, 1 TB NVMe SSD, 1 Gbps committed symmetric network** — dominated by embedding `neard` inside the TDX CVM.
  - Shard congestion sensitivity on response landing (required making `tx_sender` shard-aware) and Beaver triple pool replenishment rate (`~2.09 MB` per pair at $N=16$).
- **Public Audit Trail (`near/mpc/audits/`):**
  1. [Chain Signatures — Trail of Bits (2025-03-06)](https://github.com/near/mpc/blob/main/audits/2025-03-06-trail-of-bits-chain-signatures.pdf)
  2. [PedPop+ DKG/Resharing — Trail of Bits (2025-05-15)](https://github.com/near/mpc/blob/main/audits/2025-05-15-trail-of-bits-pedpop-plus.pdf)
  3. [Confidential Key Derivation — Trail of Bits (2025-12-23)](https://github.com/near/mpc/blob/main/audits/2025-12-23-trail-of-bits-confidential-key-derivation.pdf)
  4. [Robust ECDSA — Trail of Bits (2026-02-10)](https://github.com/near/mpc/blob/main/audits/2026-02-10-trail-of-bits-robust-ecdsa.pdf)
  5. [Foreign Transaction Validation — NEAR One Security Review (2026-06-01)](https://github.com/near/mpc/blob/main/audits/2026-06-nearone-foreigntransactionvalidation-securityreview.pdf)

### 1.5 Comparison with Other 2025–2026 Chain-Integrated MPC Designs

Copying NEAR verbatim would import NEAR-specific compromises (embedded full node inside CVM, NEP-519 protocol coupling). Comparing against two leading 2025–2026 alternatives clarifies the design space:

| Dimension | NEAR MPC (`near/mpc` `v3.19`) | Ika / dWallet Network (Sui, 2PC-MPC) | Internet Computer (ICP Chain-Key) | Standalone MPC Networks (Lit / Axelar / ZetaChain) |
| --- | --- | --- | --- | --- |
| **Trust & Custody Model** | $t$-of-$n$ TEE-attested independent committee (`11-of-16`); network can sign solely on on-chain policy | **2PC-MPC** ([ePrint 2024/253](https://eprint.iacr.org/2024/253)): user share + $2/3$ validator network must both participate (non-collusive) | Dedicated high-replication validator subnet ($>2/3$ honest); NNS governance | Independent PoS validator/TEE set with cross-chain gateway contracts |
| **Committee Scaling** | ~16–32 nodes ($O(n^3)$ DKG, $O(n^2)$ OT triples) | Hundreds–thousands of validators ($O(n)$ broadcast over Mysticeti DAG) | ~13–40 nodes per signing subnet with automated subnet resharing | ~20–100 validators |
| **Supported Schemes (2026)** | `secp256k1` (Cait-Sith), `ed25519` (FROST), `BLS12-381` (CKD) + Read RPC | `secp256k1` ECDSA, `EdDSA`, `Schnorr` | `secp256k1` + `secp256r1` ECDSA, `BIP-340` + `Ed25519` Schnorr, `vetKeys` (BLS12-381) | Varies (mostly `secp256k1` / `ed25519`, PKP/TSS) |
| **On-Chain UX Primitive** | NEP-519 `promise_yield_create` / `resume` (200-block timeout) | Sui Move `DWalletCap` object + async state machine | Native async inter-canister calls to Management Canister (`sign_with_ecdsa`, `sign_with_schnorr`) | Gateway message/callback transactions |
| **Chain-Observation Cost** | High — embeds full `neard` inside every TDX CVM (64 GB / 1 TB) | Native — runs directly atop Mysticeti DAG consensus | Native — subnet validators *are* the signing nodes | Relayers + light clients / multisig attestations |
| **Key Lesson for Antelope** | Reuse MIT `threshold-signatures`, presign-free 3-round ECDSA, TDX Launcher + separate DCAP verifier, Read RPC | Optional future user-co-signed 2PC mode for non-custodial high-value vaults; don't adopt DAG-coupled consensus | Don't couple MPC to L1 consensus until post-equivalence; DO plan `BIP-340` + `secp256r1` + `Ed25519` verify intrinsics later | Keep key derivation natively bound to Antelope account permissions (`require_auth` / `get_sender`), not generic bridge accounts |

---

## 2. Mapping Modern MPC onto Antelope & `antelope-rust`

### 2.1 Critical VM & Consensus Differences: NEAR vs. Antelope

| Architectural Axis | NEAR Protocol | Antelope (Savanna / Spring & `antelope-rust`) | Design Consequence for Antelope MPC |
| --- | --- | --- | --- |
| **Execution Model** | Sharded, asynchronous receipts with native **NEP-519 `yield/resume`** | **Single-block synchronous, atomic execution**; **no `yield/resume`**; deferred transactions **permanently retired** (`DISABLE_DEFERRED_TRXS_STAGE_1/2` are hard dependencies of `SAVANNA`) | Must use an explicit on-chain request/callback state machine OR off-chain signature delivery — **do not** resurrect deferred-tx-like protocol queues |
| **Finality Latency** | ~1–2 s Doomslug + multi-block cross-shard receipt propagation | **~1.0–1.5 s instant BLS12-381 finality** (2–3 blocks on 500 ms Vaulta/Telos; **0.4–0.6 s** on 200 ms Alcor) | MPC nodes can wait for **100% mathematical finality (LIB)** in ~1 second before signing, eliminating reorg/equivocation key-usage risk |
| **Header Commitments** | Block/chunk headers commit to Merkle-Patricia state root | Headers commit to **`transaction_mroot`** and Savanna's **`finality_mroot_claim`** (`validation_mroots` over per-block `action_mroot` / `action_receipt_digest`), **NOT** contract table state (`PLAN.md` §What must match) | TDX MPC nodes can verify finalized `mpc.signer` **action receipts** (including `return_value`) using only the **Phase 1 `antelope-finality` light client** — no 1 TB full node inside the CVM! |
| **Authorization & Spam Control** | Account access keys require 1 yoctoNEAR deposit hack to block restricted function-call keys | Native fine-grained **hierarchical multisig permissions (`require_auth`, `linkauth`, `get_sender`)** + **RAM-payer model** | Caller pays RAM for pending request rows (refunded on completion/expiry); zero fake-deposit hacks needed; native weighted multisig/WebAuthn accounts can directly control BTC/ETH/SOL wallets! |
| **Native Crypto Intrinsics Today** | `ecrecover`, `ed25519_verify`, `alt_bn128_*`, `bls12381_*` | 197 Spring intrinsics (`antelope-host/src/registry.rs`): `sha256`, **`sha3`**, **`k1_recover`** (non-canonical K1 allowed), **`recover_key` (K1, R1, WebAuthn)**, `alt_bn128_*`, and **10 `BLS_PRIMITIVES2` intrinsics** (`bls_g1_*`, `bls_g2_*`, `bls_pairing`, `bls_fp_*`) | **Zero-fork on-chain verification works today** for secp256k1 ECDSA (including additive key derivation!) and BLS12-381 CKD! Only `Ed25519` and `BIP-340` need WASM verification until Modern Profile `(0, 1)`. |

#### How Antelope Handles Async MPC Cleanly Without NEP-519

Because Antelope intentionally retired deferred transactions (and `yield/resume` would re-introduce protocol-level deferred-execution queues, timeout scheduling, and CPU/RAM accounting hazards), Antelope contracts should support **two complementary request modes** on `mpc.signer`:

```mermaid
sequenceDiagram
    participant Caller as User / DeFi Contract
    participant Signer as mpc.signer (Antelope L1)
    participant Relay as Untrusted SHiP / Proof Relay
    participant MPC as TDX MPC Nodes (Phase 1 Light Client)

    Note over Caller,Signer: Mode 1: On-Chain Composable Callback (DeFi / Cross-Chain Intents)
    Caller->>Signer: reqsign(domain_id, payload, path, cb_contract, cb_action, expiry)
    Note right of Signer: Caller pays ~150B RAM;<br/>emits canonical action receipt + return_value
    Note over Signer,Relay: ~1.0s Savanna Instant Finality (2-3 blocks, BLS QC)
    Relay->>MPC: Finalized Savanna QC + Header Chain + Action-Receipt Merkle Proof
    MPC->>MPC: Verify BLS QC + Proof + ChainID -> 3-round Cait-Sith / 2-round FROST
    MPC->>Signer: respond(request_id, sig) [on-chain k1_recover / BLS / WASM verify]
    Signer->>Caller: send_inline(cb_contract::cb_action, request_id, sig)
    Note right of Signer: Deletes pending row -> refunds Caller's RAM

    Note over Caller,MPC: Mode 2: Ephemeral / Off-Chain Delivery (Wallet / Solver Fast Path)
    Caller->>Signer: reqsign_offchain(domain_id, payload, path) [0 persistent RAM!]
    Relay->>MPC: Finalized Savanna QC + Action-Receipt Proof (~1.0s)
    MPC-->>Caller: Threshold signature served via P2P/HTTP API (~1.5-2.0s end-to-end)
```

- **Timeout & RAM Reclamation (Mode 1):** Any account (caller, relayer, or keeper) can call `mpc.signer::expire(request_id)` once `get_block_num() > expiry_block`. `mpc.signer` deletes the pending row (refunding RAM to the original payer) and fires an optional `send_inline` timeout callback to `cb_contract` so escrowed funds are never stuck.
- **Zero-Fork On-Chain Secp256k1 Additive Key Derivation via `k1_recover`:**
  Spring does not expose a `secp256k1_add` host function, yet `mpc.signer` does **not** need expensive pure-WASM `k256` scalar multiplication to verify `respond()`. Because Spring's `k1_recover` runs with `CanonicalCheckMode::AllowNonCanonicalK1` (`antelope-crypto/src/lib.rs`, disabling canonical/low-S checks), `mpc.signer` can compute $\text{child\_pk} = \text{root\_pk} + \varepsilon \cdot G$ in **one native `k1_recover` call** using the standard ECDSA-recovery algebraic identity:
  - Given $\text{root\_pk} = (r, y)$ with parity $v = y \bmod 2$ (and $r < n$, checked once at domain registration; fails with probability $< 2^{-128}$) and tweak scalar $\varepsilon = \mathrm{SHA3\text{-}256}(\text{"antelope-mpc v1:"} \parallel \text{chain\_id} \parallel \text{":"} \parallel \text{caller} \parallel \text{":"} \parallel \text{path}) \bmod n$:
  - Set $s = r$ and $z = (-\varepsilon \cdot r) \bmod n$.
  - Call `k1_recover(z, (v, r, s))` $\implies Q = r^{-1}\bigl(r \cdot \text{root\_pk} - (-\varepsilon \cdot r)\cdot G\bigr) = \text{root\_pk} + \varepsilon \cdot G$.
  - Call `k1_recover(payload_hash, mpc_sig)` and assert equality with $Q$.
  - Total on-chain CPU cost: **two native `k1_recover` calls + one `sha3` call (< 150 µs)** — zero consensus fork required.
- **Zero-Fork On-Chain BLS12-381 CKD Verification:**
  Spring's `BLS_PRIMITIVES2` provides all 10 pairing/curve intrinsics (`bls_pairing`, `bls_g1_add`, `bls_g1_weighted_sum`, `bls_g1_map`, `bls_g2_add`, `bls_g2_weighted_sum`, `bls_fp_*`). Publicly verifiable CKD outputs $(Y, C)$ can be verified natively on-chain by pairing check, with a thin byte-order conversion layer translating between IETF big-endian compressed points (used by `blstrs` / `near/mpc`) and Spring's **uncompressed little-endian non-Montgomery affine** format (`G1 = 96` bytes, `G2 = 192` bytes, verified in `antelope-crypto/src/keys.rs`).
- **Light-Client State Verification Caveat (Action Log vs. Table State):**
  Because Savanna headers commit to `action_mroot` (action receipts + return values) and **not** to multi-index table state, a light client running inside a TDX enclave cannot prove an arbitrary table lookup directly. The clean solution is **event-sourced governance receipts**: every governance state change on `mpc.signer` (adding/removing participants, updating approved TDX image hashes, registering domains/keys) emits a self-dispatched canonical receipt action (e.g., `mpc.signer::loggov(epoch, state_hash, diff)`) verified in the Savanna finality tree. The TDX enclave maintains a tiny deterministic replica of `mpc.signer`'s governance state by replaying only those cryptographically proven receipts since deployment (or a finalized governance checkpoint), while ignoring the other 99.99% of chain state.

---

### 2.2 Evaluation of Three Integration Architectures

#### Option A — Zero-Consensus-Change Companion MPC Network (**Recommended Primary Path**)

- **Architecture:**
  - An Antelope smart contract (`mpc.signer` + optional standalone `tee.verifier` contract for DCAP quote verification) deployed on any Savanna chain (Vaulta, Telos, Alcor, Jungle4).
  - A standalone Rust MPC node fleet (`antelope-mpc`, separate repository) running inside Intel TDX + `dstack` CVMs, embedding:
    - `near/mpc`'s MIT-licensed **`threshold-signatures`** crate (`CaitSith` 3-round presign-free ECDSA, `FROST` Ed25519, `BLS12-381` CKD, `PedPop+` DKG/resharing),
    - `antelope-rust`'s **`antelope-primitives`**, **`antelope-crypto`**, and **`antelope-finality`** (Phase 1 light client!),
    - External (untrusted) **SHiP v1 + `finality_data_history`** feed (`eosrio/hyperion-tools`) supplying finalized headers, BLS QCs, and `action_mroot` Merkle inclusion proofs.
- **Pros:**
  - **100% compatible with `PLAN.md` Non-Goal #2:** zero consensus changes; works identically on **Spring C++ today** and on **`antelope-rust` Phase 4/5** with zero migration friction.
  - **10× lighter TDX footprint than NEAR:** Light-client proof verification inside the CVM requires ~2–4 GB RAM (for MPC + triples + TLS) instead of 64 GB RAM + 1 TB NVMe for an embedded full node.
  - **Sub-2-second end-to-end signing latency:** ~1.0 s Savanna finality + ~0.3 s 3-round ECDSA / FROST + ~0.5 s response block (or ~1.4 s via Mode 2 off-chain fetch).
  - **Clean risk isolation:** An MPC bug, TDX vulnerability, or committee reshare stall can never halt or fork L1 block production or finality.
- **Cons & Risks:**
  - No native `ed25519_verify` or `bip340_schnorr_verify` host intrinsic on Spring today (must verify Ed25519/Schnorr in WASM inside `mpc.signer::respond`, costing ~0.5–1.5 ms CPU per response, OR rely on attested committee threshold consensus + off-chain verification for Mode 2).
  - DCAP quote verification (`dcap-qvl`) in WASM is CPU-heavy on Spring's legacy soft-float/MVP VM unless P-256 verification uses `recover_key(R1)` hints or verification is split across a dedicated `tee.verifier` contract action.
  - Action-receipt light-client proofs require a finalized `action_mroot` -> `finality_tree` proof builder in the SHiP relay (straightforward using `finality_data_history.log` already tracked in `docs/UPSTREAM-BACKLOG.md`).

#### Option B — Consensus-Aware Protocol Hooks (Post-Equivalence / Modern Profile `(0, 1)`)

- **Architecture:**
  - Activated strictly **after** `antelope-rust` achieves full Phase 4/5 equivalence with Spring, introduced via a versioned `ProtocolFeature` and/or `ExecutionProfile` (`ProfileId::new(0, 1)`).
  - **Targeted protocol enhancements:**
    1. **Crypto Intrinsic Bundle (`MPC_CRYPTO_PRIMITIVES`):** Native `ed25519_verify`, `schnorr_bip340_verify`, `p256_verify` (direct NIST P-256 verification without recovery hints — accelerates Intel TDX DCAP and WebAuthn/passkeys), and `secp256k1_point_add` / `secp256k1_scalar_mul` (clean ergonomic replacement for the `k1_recover` trick).
    2. **Q4 Authenticated State Commitment (`StateCommitmentHook`):** If Antelope later standardizes an out-of-band or header-committed state root (tracked in `PLAN.md` Q2 and `antelope-state::StateCommitmentHook`), TDX light clients can prove arbitrary contract table state directly without event-sourced governance replay.
    3. **Layer 5 Finalized Action Event Stream:** Native finalized-action subscription hook in `antelope-node` (alongside SHiP v1) that automatically generates `action_receipt_digest` Merkle proofs against the latest Savanna QC.
  - **Explicitly NOT recommended even in Option B:** Porting NEAR's NEP-519 `yield/resume` into Antelope consensus. Antelope's synchronous atomic VM + Mode 1 explicit callback state machine achieves full composability without resurrecting deferred-transaction state-machine complexity.
- **Pros:**
  - Sub-100 µs on-chain verification for Ed25519, Bitcoin Taproot (BIP-340), and Intel TDX DCAP quotes.
  - Unlocks full trustless table-state proofs if paired with Q4 state commitments.
- **Cons & Risks:**
  - Requires multi-client governance activation (both Spring C++ forks and `antelope-rust` must agree on exact byte semantics and conformance vectors).
  - Must never be started before Phase 4/5 equivalence (`PLAN.md` Non-Goal #2).

#### Option C — Validator/Finalizer-Coupled MPC (ICP-Style) vs. Independent Opt-In + TEE Committee

Let's evaluate binding MPC directly to Antelope's **Savanna finalizer set (`W = 21, T = 15`)** using the exact BFT fault thresholds codified in `antelope-finality/src/quorum.rs`:

| Savanna Quorum Metric (`W = 21, T = 15`) | Exact Weight | Share | Impact if Coupled Directly to MPC |
| --- | --- | --- | --- |
| `halt_weight = W - T + 1` | **7** | 33.33% | **7 faulty/crashed finalizers halt L1 finality AND block finalizer policy changes** (`PLAN.md` §Risks) |
| `equivocation_weight = 2T - W` | **9** | 42.86% | 9 colluding/double-voting finalizers can finalize conflicting forks |
| `invalid_finalization_weight = T` | **15** | 71.43% | 15 finalizers can finalize an invalid block |

**Why ICP-style direct coupling to all 21 Antelope BPs is dangerous:**
1. **Common-Mode TEE Hardware Risk Hits L1 Finality:** Requiring all 21 Savanna finalizers to run inside Intel TDX CVMs (with `dstack` + Intel DCAP collateral) introduces a single hardware/firmware vendor dependency across L1 consensus. A single TDX microcode revocation, kernel regression (cf. CVE-2026-98432), or CVM upgrade bug hitting $\ge 7$ of 21 BPs would **halt L1 finality and lock out policy updates**.
2. **Dynamic BP Churn vs. Cubic DKG Resharing:** Top-21 Antelope BPs rotate via continuous token-holder voting. Coupling the MPC root key to the exact top-21 set means every BP rank swap triggers an $O(n^3)$ `PedPop+` reshare across 21 nodes (multi-second ceremony + strict online unanimity among old threshold + new set), turning routine BP rotation into a fragile multi-chain custody event.
3. **Hot-Path Latency & Attack Surface Contention:** Running 3-round ECDSA P2P meshes, background OT Beaver triple generation (`> 2 MB` per pair), and outbound foreign-chain RPC probing (15+ external chains) inside or alongside 500 ms (or 200 ms Alcor) block-production/finalization hosts increases jitter and expands the consensus host's network attack surface.
4. **Economic & Jurisdictional Mismatch:** Not every elected BP wants custody liability for bridged BTC/ETH/SOL assets or has bare-metal Intel TDX hardware in all jurisdictions.

**Recommended Committee Model — Independent Opt-In TEE Committee (NEAR-Style, Antelope-Governed):**
- Run an **independent opt-in MPC committee** (e.g., **11-of-16** or **10-of-15** to start; bounded $\le 25$ for fast `PedPop+` reshares), where BPs *may* participate on **physically separate TDX hosts** alongside dedicated institutional/security operators.
- Membership, approved TDX image hashes, and threshold parameters are governed on-chain in `mpc.signer` (combining committee supermajority voting with optional L1 BP/DAO veto or staked bond slashing).
- L1 finality liveness (`W = 21, T = 15`) and MPC signing liveness remain **completely fault-isolated**.

**Crucial Complementary Opportunity — Internal Threshold BLS MPC for a Single BP's Savanna Finalizer Key (DVT):**
- While coupling *cross-chain* MPC to the 21-BP set is hazardous, applying **threshold BLS12-381 signing internally within a single BP's own cluster** (e.g., 2-of-3 or 3-of-5 distributed shares across separate HSMs/TEEs, each enforcing atomic-fsync `SafetyStore` monotonicity!) is **100% invisible to Savanna consensus**:
  - The cluster's combined public key is a single standard 96-byte `BlsPublicKey` registered in `FinalizerPolicy`.
  - Its combined vote is a single standard 192-byte `BlsSignature` (non-interactive 1-round Lagrange aggregation of BLS partial signatures — no Beaver triples, no nonce reuse hazard!).
  - Eliminates single-machine finalizer key theft and prevents accidental double-voting during hot-standby failover (`antelope-finality/src/safety.rs`).

### 2.3 Comparative Summary of Integration Options

| Criterion | Option A: Companion MPC Network | Option B: Protocol Hooks (`Profile (0,1)`) | Option C: 21-BP Coupled MPC |
| --- | --- | --- | --- |
| **Consensus fork required?** | **No (zero changes)** | Yes (post-equivalence feature) | Yes (deep consensus coupling) |
| **Works on Spring C++ AND `antelope-rust`?** | **Yes — immediately** | Only after both clients activate | No (massive Spring rewrite) |
| **Preserves `PLAN.md` Non-Goal #2?** | **Yes** | Yes (strictly post-Phase 5) | **Violates Non-Goal #2** |
| **Blast radius on Savanna `W=21, T=15`?** | **Zero** | Minimal (pure crypto intrinsics) | **Severe** ($\ge 7$ TDX faults halt L1) |
| **On-chain ECDSA & CKD verification** | **Native today** (`k1_recover` + `BLS_PRIMITIVES2`) | Native + ergonomic `secp256k1` ops | Native |
| **On-chain Ed25519 / BIP-340 / DCAP** | WASM (or `R1` hint for DCAP) | **Native host intrinsics** | Native |
| **Verdict** | **Ship First (Primary Path)** | **Ship Second (Post-Equivalence)** | **Reject for cross-chain MPC** (use DVT BLS internally per-BP only) |

---

## 3. Concrete Impact on `PLAN.md` & Current Monorepo (`antelope-rust`)

### 3.1 Phase 0 / Phase 0.5 Frozen Trait Audit

Every Phase 0.5 frozen trait listed in `docs/ARCHITECTURE-RULES.md` §5 was inspected directly in the workspace. **None require breaking changes to remain MPC-ready:**

| Crate & Frozen Trait | Current Contract (Verified in Source) | Breaking Change Needed? | MPC-Readiness Assessment & Additive Post-Freeze Notes |
| --- | --- | --- | --- |
| `antelope-primitives::ChainSpec` (`spec.rs`) | Carries `network.chain_id: Checksum256`, `timing`, `identity`, `extensions.{key_types, custom_intrinsics, custom_features}` | **No** | `network.chain_id` already serves as the exact Antelope equivalent of NEAR's `genesis_hash` chain-binding check (`chain_binding.rs`), preventing cross-chain replay of TDX MPC nodes. |
| `antelope-crypto::CryptoBackend` & `MerkleTree` (`keys.rs`, `merkle.rs`) | `KeyType::{K1, R1, WebAuthn, Bls, Em, Ed}`; `recover_key`, `validate_bls_public_key`, `verify_bls_aggregate`; `SavannaMerkle::root` | **No** | Stays strictly aligned with Spring v1.3.0-dev. **Two purely additive post-Phase-0.5 helpers** make Phase 1 immediately MPC-usable: (1) `SavannaMerkle::verify_inclusion(leaf, idx, len, proof, root)` for light-client action-receipt proofs inside TDX enclaves; (2) a non-recoverable `verify_signature` method (or extension trait) when implementing `KeyType::Ed` fork support. |
| `antelope-finality::FinalityEngine` & `SafetyStore` (`engine.rs`, `quorum.rs`, `safety.rs`) | `last_final_block_num`, `latest_qc_claim`, `active_policy`, `pending_policy`, `evaluate_vote`, `advance_finality`; atomic-fsync `persist_before_vote` | **No** | Directly reusable as the **in-enclave Savanna light client** for Option A MPC nodes! `SafetyStore` is also directly reusable for DVT per-BP threshold BLS finalizer nodes. |
| `antelope-state::DeltaSink` & `StateCommitmentHook` (`store.rs`) | `DeltaSink::on_block_deltas(&BlockWriteSet)` (reversible); `StateCommitmentHook::on_irreversible_write_set(&BlockWriteSet)` (finalized) | **No** | Do **not** overload Layer 2 `DeltaSink` with MPC logic or action traces. MPC nodes require *finalized* action receipts (`block_num <= LIB`), which belong at Layer 5 (`antelope-node` SHiP v1 + `finality_data_history` / future `IrreversibleBlockSink`). `StateCommitmentHook` already preserves the clean Q4 hook for future state-root proofs. |
| `antelope-wasm-frontend::ExecutionProfile` (`profile.rs`) | `ProfileId { vm_type, vm_version }`, `validate(..., whitelisted_intrinsics)` | **No** | Already cleanly parameterized for a post-equivalence Modern Profile `(0, 1)` adding Option B crypto intrinsics (`ed25519_verify`, `schnorr_bip340_verify`, `p256_verify`, `secp256k1_add/mul`) without reshaping the front end or engines. |
| `antelope-host::HostServices` & `registry.rs` | 197 exact Spring `env.*` intrinsics across 11 `ActivationGate` features | **No** | Must stay locked to exact 197 Spring intrinsics for equivalence; future `MPC_CRYPTO_PRIMITIVES` enters as a new `ActivationGate` / `ChainSpec::extensions.custom_intrinsics` entry after Phase 5. |

### 3.2 Workspace Boundary & `PLAN.md` Non-Goal #2 Compliance

- **Strict Compliance with `PLAN.md` Non-Goal #2:** No consensus changes, new host intrinsics, or protocol features are introduced before full snapshot-forward equivalence is proven in Phases 2–5.
- **Separate Companion Repository (`antelope-mpc`), NOT a Workspace Member:**
  - `docs/ARCHITECTURE-RULES.md` §1 enforces a strict 5-layer node DAG (`Node Shell -> Chain Core -> Execution -> Storage -> Foundations`) with minimal dependencies (`deny.toml` MIT/Apache-2.0/BSD allowlist).
  - Putting MPC networking, Intel TDX `dstack`/DCAP crates, 15 foreign-chain RPC inspectors, and Beaver-triple storage inside `antelope-rust` would bloat compile times, expand the node's dependency/audit surface, and mix non-consensus MPC releases with consensus node releases.
  - Instead, **`antelope-mpc` lives in its own MIT-licensed repository** and imports `antelope-primitives`, `antelope-crypto`, and `antelope-finality` (plus `hyperion-tools` SHiP codecs) as versioned Cargo library dependencies.
  - **License Hygiene Verified:** `near/mpc` (`v3.19.1`) and its `crates/threshold-signatures` crate are **MIT-licensed** (`Copyright (c) 2025 NEAR One Limited`), matching `antelope-rust`'s MIT-only policy cleanly.

### 3.3 Concrete Staged MPC Integration Roadmap

```mermaid
flowchart LR
    S0["Stage 0 (Now / Phase 0)<br/>No trait changes;<br/>lock MIT crypto reuse plan"] -->
    S1["Stage 1 (Phase 1 Light Client)<br/>Add SavannaMerkle proof helper;<br/>mpc.signer + antelope-mpc MVP<br/>on Savanna testnet"] -->
    S2["Stage 2 (Phases 2-3)<br/>Intel TDX + dstack Launcher;<br/>tee.verifier DCAP contract;<br/>Read RPC (ForeignTx) + Audit"] -->
    S3["Stage 3 (Mainnet, Pre-Phase 5)<br/>Opt-in 11-of-16 TEE committee<br/>live on Spring & Phase 4<br/>antelope-node"] -->
    S4["Stage 4 (Post-Equivalence)<br/>Modern Profile (0,1) intrinsics:<br/>Ed25519, BIP-340, P-256, k256;<br/>Optional BP DVT BLS hardening"]
```

1. **Stage 0 — Alignment Only (Parallel to `PLAN.md` Phase 0):**
   - Keep `PLAN.md` and Phase 0.5 frozen traits untouched.
   - Track `SavannaMerkle::verify_inclusion` as a small additive Phase 1 task alongside `antelope-finality` light-client header/QC verification, and ensure `hyperion-tools` `finality_data_history` support (already in `docs/UPSTREAM-BACKLOG.md`) exposes the leaf hashes needed to build `action_mroot` -> `finality_tree` inclusion proofs.
2. **Stage 1 — Companion MVP on Savanna Testnet (Parallel to Phase 1 Light Client):**
   - Stand up a separate `antelope-mpc` repo depending on `near/mpc::threshold-signatures` (pinned audited commit, **excluding** `robust_ecdsa` stub) + `antelope-primitives` + `antelope-crypto` + `antelope-finality`.
   - Deploy `mpc.signer` (supporting Mode 1 callback + Mode 2 off-chain fetch, `k1_recover` additive key derivation + ECDSA verify, `BLS_PRIMITIVES2` CKD verify, and event-sourced governance receipts) on Jungle4 and/or Alcor testnet (testing both 500 ms and 200 ms Savanna chains!).
   - Validate end-to-end signing latency (< 2 s on 500 ms chains; < 1 s on 200 ms Alcor) using Phase 1's light client inside the MPC node to verify finalized action receipts from a SHiP v1 relay.
3. **Stage 2 — TEE Hardening, Read RPC, and Security Audit (Parallel to Phases 2–3):**
   - Adopt NEAR's Intel TDX + `dstack` + `tee-launcher` pattern (RTMR3 measurement + `chain_id` binding + encrypted CVM migration) and deploy a standalone `tee.verifier` contract (using `recover_key(R1)` hints or split verification to fit comfortably inside Spring's WASM limits).
   - Enable `ForeignTx` (Read RPC) domains so Antelope contracts can natively react to finalized Bitcoin, Ethereum, and Solana transactions without centralized bridges.
   - Commission an independent cryptography & contract audit covering the Antelope KDF (`chain_id`-bound), `k1_recover` derivation edge cases ($x < n$), event-sourced light-client replay, and `tee.verifier`.
4. **Stage 3 — Production Mainnet Launch (Zero Consensus Fork; Parallel to Phase 4 Shadowing):**
   - Launch an opt-in **11-of-16** (or 10-of-15) Intel TDX MPC committee on Spring mainnet (Vaulta / Telos) with scheduled periodic proactive key refresh (addressing NEAR's historical manual-reshare gap).
   - Run Phase 4 `antelope-node` alongside Spring `nodeos` as redundant SHiP/proof relays for the MPC fleet, proving real-world dual-client interoperability before Phase 5 block production.
5. **Stage 4 — Post-Equivalence Protocol Enhancements (Phase 5+):**
   - Propose a coordinated Antelope protocol feature (`MPC_CRYPTO_PRIMITIVES`) and Modern Profile `(0, 1)` adding native `ed25519_verify`, `schnorr_bip340_verify`, `p256_verify`, and `secp256k1_point_add`/`mul`, plus optional `BIP-340` Taproot and `secp256r1` domains once audited threshold implementations exist.
   - Independently offer a consensus-invisible **DVT threshold BLS12-381 finalizer signer** package for individual BPs wishing to protect their Savanna finalizer keys against single-host compromise or failover equivocation.

---

## 4. Verification Status: Verified vs. Open Items

### Verified (Primary Sources Checked Directly on 2026-12-01)
- `near/mpc` latest release (`v3.19.1`, 2026-11-26), MIT license, Rust edition 2024, and zero-NEAR-dependency `crates/threshold-signatures`.
- Live NEAR mainnet `v1.signer` state (`epoch_id = 16`, 16 participants, `t = 11`, 8 active domains across `CaitSith`/`Sign`, `Frost`/`Sign`, `ConfidentialKeyDerivation`/`CKD`, and `CaitSith`/`ForeignTx`; zero `RobustEcdsa` domains).
- Removal of stored Cait-Sith presignatures in favor of 3-round online `sign` (`crates/threshold-signatures/src/ecdsa/ot_based_ecdsa/README.md`, `docs/benches/results.md`, `CHANGELOG.md` PRs #5026/#5071/#5072).
- Removal and insecure-stub status of `robust_ecdsa` following Trail of Bits' 2026-02-10 audit (`src/ecdsa/robust_ecdsa/README.md`, issue `#4383`).
- Exact `derive_tweak` / `derive_app_id` SHA3-256 KDF formulas (`crates/near-mpc-crypto-types/src/kdf.rs`), NEP-519 `promise_yield_create`/`resume` 200-block timeout (`nep-0519.md`), `SIGN_DEPOSIT_YOCTONEAR = 1` full-access-key rationale (`crates/contract/src/api/common.rs`, `deposits.rs`), and embedded `neard` hardware footprint (`docs/guide/node-requirements.md`: 64 GB RAM / 8 vCores / 1 TB NVMe).
- Intel TDX + `dstack` + Gramine sealing key provider + Launcher RTMR3 pattern + standalone `tee-verifier` DCAP contract breakout (`docs/design/securing-mpc-with-tee/`, `docs/design/attestation-verifier-contract.md`).
- All Phase 0.5 frozen traits, 197 host intrinsics (`CRYPTO_PRIMITIVES` + `BLS_PRIMITIVES2`), Savanna `W=21, T=15` quorum math (`halt=7`, `equivocate=9`, `finalize=15`), and `AllowNonCanonicalK1` rules in `antelope-rust`.

### Open / Needs Experimental Verification Before Stage 1–2 Implementation
1. **Exact WASM CPU cost on Spring `eos-vm-oc` / `antelope-wasm-wasmtime` for:**
   - Pure-WASM `ed25519-dalek` verification inside `mpc.signer::respond` (until Stage 4 native `ed25519_verify`).
   - Standalone `tee.verifier` Intel TDX DCAP X.509/ASN.1 + P-256 quote verification (testing `recover_key(R1)` hint acceleration vs. pure-WASM `p256` against Antelope's per-transaction CPU deadline).
2. **Exact Savanna `action_mroot` -> `finality_mroot_claim` inclusion-proof byte format:** Needs a concrete conformance vector generated against Spring `finality_data_history.log` during Phase 1 (`hyperion-tools` SHiP v1 extension).
3. **Replacement Robust ECDSA scheme (`near/mpc#4383`):** Still open/unimplemented upstream; evaluate only after an independent cryptography audit passes.
4. **FROST RedJubjub (`frost/redjubjub`) & BIP-340 Taproot:** `redjubjub` is library-only and unaudited in `near/mpc/audits/`; BIP-340 Taproot Schnorr is not yet in `near/mpc` (would require adding `frost-secp256k1-tr` and auditing it separately, or adopting an audited BIP-340 FROST crate).
5. **Proactive refresh automation & economic slashing design:** Defining automated refresh cadence (e.g., weekly/monthly) and Antelope-native operator bonding/slashing mechanics for the opt-in committee remains an open governance/product design question.

---

## 5. Primary Sources

### NEAR MPC & NEPs (Opened / Verified 2026-12-01)
- Repository & releases (`v3.19.1`, MIT): [https://github.com/near/mpc](https://github.com/near/mpc) | [LICENSE](https://github.com/near/mpc/blob/main/LICENSE) | [CHANGELOG.md](https://github.com/near/mpc/blob/main/CHANGELOG.md)
- Threshold cryptography crate & protocols:
  - [crates/threshold-signatures/Cargo.toml](https://github.com/near/mpc/blob/main/crates/threshold-signatures/Cargo.toml)
  - [crates/threshold-signatures/src/ecdsa/README.md](https://github.com/near/mpc/blob/main/crates/threshold-signatures/src/ecdsa/README.md)
  - [crates/threshold-signatures/src/ecdsa/ot_based_ecdsa/README.md](https://github.com/near/mpc/blob/main/crates/threshold-signatures/src/ecdsa/ot_based_ecdsa/README.md)
  - [crates/threshold-signatures/src/ecdsa/robust_ecdsa/README.md](https://github.com/near/mpc/blob/main/crates/threshold-signatures/src/ecdsa/robust_ecdsa/README.md) | [Issue #4383](https://github.com/near/mpc/issues/4383)
  - [crates/threshold-signatures/docs/eddsa/signing.md](https://github.com/near/mpc/blob/main/crates/threshold-signatures/docs/eddsa/signing.md)
  - [crates/threshold-signatures/docs/confidential_key_derivation/confidential-key-derivation.md](https://github.com/near/mpc/blob/main/crates/threshold-signatures/docs/confidential_key_derivation/confidential-key-derivation.md)
  - [crates/threshold-signatures/docs/dkg.md](https://github.com/near/mpc/blob/main/crates/threshold-signatures/docs/dkg.md) | [proactive-security.md](https://github.com/near/mpc/blob/main/crates/threshold-signatures/docs/proactive-security.md)
  - [crates/threshold-signatures/docs/benches/results.md](https://github.com/near/mpc/blob/main/crates/threshold-signatures/docs/benches/results.md)
- Contract, KDF, and Indexer:
  - [crates/primitives/src/domain.rs](https://github.com/near/mpc/blob/main/crates/primitives/src/domain.rs)
  - [crates/near-mpc-crypto-types/src/kdf.rs](https://github.com/near/mpc/blob/main/crates/near-mpc-crypto-types/src/kdf.rs)
  - [crates/contract/src/api/sign.rs](https://github.com/near/mpc/blob/main/crates/contract/src/api/sign.rs) | [api/common.rs](https://github.com/near/mpc/blob/main/crates/contract/src/api/common.rs) | [config.rs](https://github.com/near/mpc/blob/main/crates/contract/src/config.rs)
  - [crates/node/src/indexer/real.rs](https://github.com/near/mpc/blob/main/crates/node/src/indexer/real.rs) | [chain_binding.rs](https://github.com/near/mpc/blob/main/crates/node/src/indexer/chain_binding.rs)
- TEE, Read RPC, and Operations:
  - [docs/design/securing-mpc-with-tee/securing-mpc-with-tee.md](https://github.com/near/mpc/blob/main/docs/design/securing-mpc-with-tee/securing-mpc-with-tee.md)
  - [docs/design/tee-lifecycle.md](https://github.com/near/mpc/blob/main/docs/design/tee-lifecycle.md)
  - [docs/design/attestation-verifier-contract.md](https://github.com/near/mpc/blob/main/docs/design/attestation-verifier-contract.md)
  - [docs/design/signed-foreign-transaction-outcomes.md](https://github.com/near/mpc/blob/main/docs/design/signed-foreign-transaction-outcomes.md)
  - [docs/guide/node-requirements.md](https://github.com/near/mpc/blob/main/docs/guide/node-requirements.md)
- Security Audits ([audits/README.md](https://github.com/near/mpc/blob/main/audits/README.md)):
  - Trail of Bits: [Chain Signatures (2025-03-06)](https://github.com/near/mpc/blob/main/audits/2025-03-06-trail-of-bits-chain-signatures.pdf), [PedPop+ (2025-05-15)](https://github.com/near/mpc/blob/main/audits/2025-05-15-trail-of-bits-pedpop-plus.pdf), [CKD (2025-12-23)](https://github.com/near/mpc/blob/main/audits/2025-12-23-trail-of-bits-confidential-key-derivation.pdf), [Robust ECDSA (2026-02-10)](https://github.com/near/mpc/blob/main/audits/2026-02-10-trail-of-bits-robust-ecdsa.pdf)
  - NEAR One: [Foreign Transaction Validation Security Review (2026-06-01)](https://github.com/near/mpc/blob/main/audits/2026-06-nearone-foreigntransactionvalidation-securityreview.pdf)
- Protocol Specification: [NEP-519: Yield Execution](https://github.com/near/NEPs/blob/master/neps/nep-0519.md)
- Live Mainnet State: `v1.signer::state` queried via NEAR mainnet JSON-RPC (`epoch_id = 16`, 2026-12-01).

### Comparative MPC & Cryptographic References
- Groth & Shoup (2021/2022), *"On the Security of ECDSA with Additive Key Derivation and Presignatures"*: [https://eprint.iacr.org/2021/1330](https://eprint.iacr.org/2021/1330)
- Ika / dWallet Labs (2024), *"2PC-MPC: Emulating Two Party ECDSA in Large-Scale MPC"*: [https://eprint.iacr.org/2024/253](https://eprint.iacr.org/2024/253) | [https://docs.ika.xyz/](https://docs.ika.xyz/)
- Internet Computer (ICP) Chain-Key Cryptography & vetKeys: [https://internetcomputer.org/docs/current/concepts/chain-key-cryptography](https://internetcomputer.org/docs/current/concepts/chain-key-cryptography) | [https://internetcomputer.org/docs/current/concepts/vetkeys](https://internetcomputer.org/docs/current/concepts/vetkeys)
- RFC 9591 (FROST): [https://datatracker.ietf.org/doc/html/rfc9591](https://datatracker.ietf.org/doc/html/rfc9591) | Zcash Foundation Advisory [GHSA-wgq8-vr6r-mqxm](https://github.com/ZcashFoundation/frost/security/advisories/GHSA-wgq8-vr6r-mqxm)
- Phala `dstack` (Intel TDX orchestrator): [https://github.com/Dstack-TEE/dstack](https://github.com/Dstack-TEE/dstack)

### `antelope-rust` Workspace Files Audited (Read-Only)
- [PLAN.md](../../PLAN.md)
- [docs/ARCHITECTURE-RULES.md](../ARCHITECTURE-RULES.md)
- [docs/UPSTREAM-BACKLOG.md](../UPSTREAM-BACKLOG.md)
- [crates/foundations/antelope-primitives/src/spec.rs](../../crates/foundations/antelope-primitives/src/spec.rs)
- [crates/foundations/antelope-crypto/src/lib.rs](../../crates/foundations/antelope-crypto/src/lib.rs), [keys.rs](../../crates/foundations/antelope-crypto/src/keys.rs), [merkle.rs](../../crates/foundations/antelope-crypto/src/merkle.rs)
- [crates/storage/antelope-state/src/store.rs](../../crates/storage/antelope-state/src/store.rs)
- [crates/execution/antelope-wasm-frontend/src/profile.rs](../../crates/execution/antelope-wasm-frontend/src/profile.rs)
- [crates/execution/antelope-wasm-engine/src/lib.rs](../../crates/execution/antelope-wasm-engine/src/lib.rs)
- [crates/execution/antelope-host/src/lib.rs](../../crates/execution/antelope-host/src/lib.rs), [registry.rs](../../crates/execution/antelope-host/src/registry.rs)
- [crates/core/antelope-finality/src/engine.rs](../../crates/core/antelope-finality/src/engine.rs), [quorum.rs](../../crates/core/antelope-finality/src/quorum.rs), [safety.rs](../../crates/core/antelope-finality/src/safety.rs)
- [crates/core/antelope-chain/src/controller.rs](../../crates/core/antelope-chain/src/controller.rs), [features.rs](../../crates/core/antelope-chain/src/features.rs)
