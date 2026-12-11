# `mpc.signer` — Antelope Savanna MPC / Chain-Signatures Contract

Zero-CDT `#![no_std]` Rust smart contract implementing the **Option A (Zero-Consensus-Change Companion MPC Network)** on-chain request/response state machine from `docs/research/near-mpc-integration.md`.

Compiles directly via `antelope-playground`'s Rust frontend (bundled `antelope_sdk` prelude + `//@abi` synthesizer) into strict **Spring `(0, 0)` WebAssembly 1.0 MVP** bytecode with an **`eosio::abi/1.2`** ABI — zero C++ CDT, zero consensus fork, and bit-exact determinism across `wasmi` and `winch`.

## Architecture & Modes

Because Antelope permanently retired deferred transactions and executes actions synchronously, `mpc.signer` provides two complementary signing modes:

- **Mode 1 — On-Chain Composable Callback (`callback_contract != ""`):**
  1. Caller invokes `sign(caller, domain_id, path, payload_hash, callback_contract, callback_action)` and pays RAM for the pending row (including pre-allocated `derived_pubkey` and `signature` slots).
  2. `mpc.signer` computes the deterministic `chain_id`-bound SHA3-256 tweak using Spring's native `env.sha3` (`CRYPTO_PRIMITIVES`), persists the pending request, and emits a canonical `sign_receipt` via `set_action_return_value` (committed into Savanna's finalized `action_mroot`).
  3. Independent opt-in TEE MPC nodes verify the finalized `SavannaActionProof` with a ~50 MB `antelope-finality` light client, run threshold signing, and submit `respond(responder, request_id, derived_pubkey, signature)`.
  4. `mpc.signer` verifies the signature on-chain with **zero consensus changes**, updates the request row in-place (zero RAM delta), and dispatches an inline callback (`send_inline` with empty authorization; the receiver authenticates `get_sender() == name("mpc.signer")` without needing `eosio.code`).
- **Mode 2 — Off-Chain Fetch (`callback_contract == ""` & `callback_action == ""`):**
  - Emits the canonical `sign_receipt` for all registered curves (`Secp256k1`, `Ed25519`, `Bls12381Ckd`). Off-chain MPC nodes observe the finalized receipt and serve the threshold signature directly over HTTP/P2P (or optionally land `respond` on-chain for `Secp256k1`).
  - Callers reclaim 100% of their RAM via `cancelreq` once a request is fulfilled or timed out.

## Zero-Fork On-Chain Verification (Spring `(0, 0)`)

For ECDSA `Secp256k1` domains (`curve == 0`, `purpose == 0` or `2`), `respond` verifies on legacy Spring `(0, 0)` using two native `env.k1_recover` calls (`CRYPTO_PRIMITIVES`, per `docs/research/near-mpc-integration.md` §2.1):

1. **Low-S Canonicality Guard:** Rejects zero or malleable high-S signatures ($s > \lfloor n/2 \rfloor$).
2. **Additive Key Derivation (`root_pubkey + tweak * G`) via 1st `env.k1_recover`:**
   Given compressed `root_pubkey = (v, r)` (with $1 \le r < n$, validated once at `adddomain`) and tweak scalar $\varepsilon = \mathrm{SHA3\text{-}256}(\text{preimage}) \bmod n$:
   - Set $s = r$ and $z = (-\varepsilon \cdot r) \bmod n$.
   - Call `env.k1_recover((27 + v, r, s), z)` (`AllowNonCanonicalK1`), recovering $Q = r^{-1}(r \cdot \text{root\_pk} - (-\varepsilon r) G) = \text{root\_pk} + \varepsilon G$.
   - Assert `derived_pubkey == compress(Q)`.
3. **Signature Recovery via 2nd `env.k1_recover`:**
   - Call `env.k1_recover(signature, payload_hash)` and assert the full 65-byte uncompressed recovered point equals $Q$ in constant time. Using `k1_recover` returns `-1` cleanly on malformed signatures (clean `eosio_assert` rejection, zero WASM traps).

### Domain 3: Bitcoin Taproot

Domain 3 is reserved for Taproot. Register with `adddomain(domain_id=3, curve=0, purpose=3, threshold, root_pubkey)`, using the committee's **33-byte compressed secp256k1 root**. Requests bind the 32-byte Bitcoin sighash and use the Taproot-specific derivation prefix below.

`respond` accepts the **32-byte x-only BIP-341 output key** and the **64-byte BIP-340 Schnorr signature**, without a trailing sighash byte. Like the MPC coordinator, the contract requires a nonzero signature scalar `s < n`. It verifies the exact request digest and supports Mode 1 callbacks and Mode 2 delivery. Untweaked and script-tree keys do not match the on-chain derivation.

## KDF Domain Separation

All tweaks are deterministically bound to the chain's `chain_id`, caller Antelope `name`, and user derivation `path` using NIST FIPS-202 SHA3-256 (`env.sha3(..., keccak = 0)`):

- **`Sign` (`0`) & `ForeignTx` (`2`):**
  `SHA3-256("antelope-mpc v0.1.0 epsilon derivation:" || hex_lower(chain_id) || ":" || caller || ":" || path)`
- **`Ckd` (`1`):**
  `SHA3-256("antelope-mpc v0.1.0 app_id derivation:" || hex_lower(chain_id) || ":" || caller || ":" || path)`
- **`Taproot` (`3`):**
  `SHA3-256("antelope-mpc v0.1.0 taproot derivation:" || hex_lower(chain_id) || ":" || caller || ":" || path)`

## `Bls12381Ckd` Request Binding

For confidential key derivation (`Bls12381Ckd`) the requester supplies a blinding public key off-chain, and the MPC nodes return the derived key encrypted to it. To stop anyone who replays a public finalized request from getting the key encrypted to their own blinding key, the request must commit to the blinding key on-chain: `sign` for a `Bls12381Ckd` domain must set

`payload_hash = SHA-256("antelope-mpc/ckd-request-binding/v1" || A_g1 || A_g2)`

where `A_g1` is the compressed G1 blinding public key (48 bytes) and `A_g2` the compressed G2 blinding public key (96 bytes). MPC nodes refuse a CKD request whose blinding key does not hash to the finalized `payload_hash`. The contract records `payload_hash` as given (`sign` is authorized by `caller`), so no contract change is involved.

## State Tables (`eosio::abi/1.2`)

| Table | Primary Key | Fields |
| --- | --- | --- |
| `config` | `name("config")` (singleton) | `admin`, `chain_id`, `epoch`, `min_timeout_blocks`, `paused`, `next_request_id` |
| `domains` | `domain_id` (`u64`) | `domain_id`, `curve` (`0=Secp256k1`, `1=Ed25519`, `2=Bls12381Ckd`), `purpose` (`0=Sign`, `1=Ckd`, `2=ForeignTx`, `3=Taproot`), `threshold`, `root_pubkey`, `epoch` |
| `committee` | `account` (`name`) | `account`, `enclave_measurement` (`checksum256`), `active`, `joined_epoch` |
| `requests` | `request_id` (`u64`) | `request_id`, `caller`, `domain_id`, `path`, `payload_hash`, `tweak`, `callback_contract`, `callback_action`, `status` (`0=Pending`, `1=Fulfilled`, `2=Cancelled`), `created_time`, `created_block`, `responder`, `derived_pubkey`, `signature` |

## Actions

| Action | Auth | Description |
| --- | --- | --- |
| `init(admin, chain_id, min_timeout_blocks)` | `mpc.signer` | One-time singleton initialization |
| `setpaused(paused)` | `config.admin` | Pause/unpause new `sign` requests (in-flight `respond`/`cancelreq` remain open) |
| `adddomain(domain_id, curve, purpose, threshold, root_pubkey)` | `config.admin` | Register an MPC domain and validate its root public key |
| `setmember(account, enclave_measurement, active) -> uint64` | `config.admin` | Add/update/deactivate TEE committee member; bumps `config.epoch` on change |
| `sign(caller, domain_id, path, payload_hash, callback_contract, callback_action) -> sign_receipt` | `caller` | Persist request, compute native `sha3` tweak, emit `sign_receipt` |
| `respond(responder, request_id, derived_pubkey, signature) -> respond_receipt` | `responder` (active member) | Verify derived key + signature on-chain, store result, dispatch Mode 1 inline callback |
| `cancelreq(caller, request_id) -> cancel_receipt` | `caller` | Remove timed-out pending (or already fulfilled) request and refund 100% of caller RAM |

## Verification & Measured Artifacts

Run the full Savanna E2E test suite (compilation, strict Spring `(0, 0)` validation, lockstep `wasmi == winch`, Mode 1/2 lifecycle, adversarial rejections, RAM reclamation, and latency benchmark):

```bash
cargo test -p antelope-playground --test mpc_signer_e2e -- --nocapture
```

Baseline measurements before Taproot support (`rustc` `--target wasm32-unknown-unknown -C opt-level=z -C lto=fat`):

- **Compiled WASM size:** `21,436` bytes (`0` Spring `(0, 0)` validator errors, `0` floats, `0` `memory.grow`, `16` `env.*` imports)
- **Compiled ABI 1.2 binary size:** `1,856` bytes
- **Warm Mode 1 WASM action latency (Winch, unoptimized debug host build):** `~224 µs` for `sign`, `~749 µs` for `respond` (including dual `k1_recover` + inline callback dispatch)
