# P-256 signature verification (`p256_verify`)

`env.p256_verify` lets a contract check a NIST P-256 (secp256r1) ECDSA signature
against a public key it already holds. Passkeys and other WebAuthn authenticators,
the Apple Secure Enclave, Android Keystore and hardware security keys sign with P-256.
It is the Antelope counterpart of [RIP-7212](https://github.com/ethereum/RIPs/blob/master/RIPS/rip-7212.md)
and [EIP-7951](https://eips.ethereum.org/EIPS/eip-7951).

Transactions signed with R1 and WebAuthn keys need none of this: Antelope verifies
them through key recovery. Use `p256_verify` when the contract itself checks a
signature: a smart-wallet authorization, a device attestation, a message from
another system that signs with P-256.

## Activation

Only the exact entry `"p256_verify"` in `[extensions].custom_intrinsics` enables the import.
No spec in [`specs/`](../specs) names it.
The Wasm frontend checks the import at deployment and apply time, and the host checks the chain spec again at dispatch.
Naming `ed25519_verify` does not enable it, and naming `p256_verify` does not enable `ed25519_verify`.

On a new chain, list it in the genesis spec. On a running chain the entry is a consensus
change: every validating node must run `v0.2.0-beta.8` or later with the same spec before
any contract deploys or calls it (older versions refuse the import on every spec, so nodes
must not roll back below `v0.2.0-beta.8` afterwards), and Spring nodes do not implement
the function.

## Contract ABI

```c
int32_t p256_verify(const char* digest, uint32_t digest_len,
                    const char* sig, uint32_t sig_len,
                    const char* pub, uint32_t pub_len);
```

| Buffer | Encoding |
| --- | --- |
| Digest | 32 bytes: the hash of the signed message. The function does not hash it again. |
| Signature | 64 bytes: `r ‖ s`, each 32 bytes big-endian. Not DER. |
| Public key | SEC1: 33 bytes compressed (`02`/`03`) or 65 bytes uncompressed (`04`). |

It returns `0` for a valid signature and `-1` otherwise, like `ed25519_verify` and
[ModernCryptoV2](./modern-crypto-v2.md). `-1` covers wrong lengths, `r` or `s` equal to zero
or not below the curve order `n`, a key that is not on the curve, the identity or hybrid
(`06`/`07`) key encodings, and a signature that does not verify.
Out-of-bounds memory, two overlapping non-empty buffers and the transaction deadline trap.

### High `s` is accepted

The function accepts both `s` and `n − s`, as RIP-7212 and EIP-7951 do. WebAuthn
authenticators do not normalize `s`, so about half of their signatures have a high `s`.
The cost is ordinary ECDSA malleability: whenever `(r, s)` is valid, so is `(r, n − s)`.
Never use the signature bytes as a nonce or a replay key. Base replay protection on what
was signed, such as a counter or a challenge inside the digest.

### WebAuthn assertions

For a WebAuthn assertion the digest is `SHA-256(authenticatorData ‖ SHA-256(clientDataJSON))`.
Authenticators return the signature in DER: convert it to `r ‖ s` with each integer
left-padded to 32 bytes. `p256_verify` checks only the signature. The contract must
also check the challenge in `clientDataJSON`, and the RP ID hash and flags in `authenticatorData`.

CDT does not declare the import yet.

## Reproduce the local checks

```sh
cargo test --locked -p antelope-crypto --lib p256
cargo test --locked -p antelope-host -p antelope-wasm-frontend --lib modern_crypto_v1
cargo test --locked -p antelope-chain --tests p256_verify
```

The integration test runs the [RFC 6979 A.2.5](https://www.rfc-editor.org/rfc/rfc6979#appendix-A.2.5)
P-256 vectors inside Wasm with both key encodings: the low-`s` signature over `"test"`, the
high-`s` signature over `"sample"` and its low-`s` twin all return `0`. A wrong digest, a
changed signature byte, `s = n`, an off-curve key and each wrong length return `-1`.
Deploying the contract fails on every shipped spec and on a spec that names only
`ed25519_verify`. With the entry added to the Vaulta spec, alone and next to
`ed25519_verify`, a local Winch producer and a Wasmi peer must agree on the block ID.
