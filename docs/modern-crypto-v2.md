# ModernCryptoV2

ModernCryptoV2 adds seven optional `env` imports to the common node binary.
Every shipped chain spec leaves them off. The Spring registry still contains
197 entries. Existing Alcor deployments keep their standalone
`ed25519_verify`. VM version `(0, 1)` alone does not enable V2.

## Activation

For a coordinated upgrade, include `"modern_crypto_v2"` in the existing
`extensions.custom_features` list on every participating node. This registers
the feature. Preactivate its digest on chain and activate it in a block header
before deploying a contract that imports it. The proposed private-fork
identifier and digest are for committee review.

| Field | Value |
| --- | --- |
| Codename | `MODERN_CRYPTO_V2` |
| ID | `500003` |
| Description | SHA-256 of the ASCII bytes of `ANTELOPE_MODERN_CRYPTO_V2_PROTOCOL_FEATURE_V1` |
| Dependencies | None |
| Feature digest | `612e2fcaefed30d702e8404a052ae2c11c373fecc9ac65384fdfa23f0d67ad8a` |

The digest uses the Spring builtin layout
`SHA256(u32_le(0) || description_digest || 0x00 || u32_le(500003))`.
The zero byte encodes an empty dependency vector.

For a new private network, `extensions.custom_intrinsics` can instead
list individual symbols at genesis, such as `"ed25519_point_add"`.
This immediately enables exactly the listed symbols. Leave those names out
of the genesis list when testing a coordinated upgrade. An explicit Savanna
genesis activation of the entire feature requires the custom feature gate.

## Contract ABI

Each buffer in the table expands to two Wasm `i32` arguments, pointer then
length **in bytes**. Every function returns `i32`. Success is `0`, and
invalid encodings, lengths, sums, signatures or limits return `-1`.
Out-of-bounds memory, missing memory, an overlapping output and input, or a
transaction deadline cause a trap. Read-only inputs can share a buffer.
Failures leave the output unchanged.

| Symbol | Buffers in order | Result |
| --- | --- | --- |
| `ed25519_point_add` | A, B, out | A + B |
| `ed25519_scalar_mult_base` | scalar, out | scalar times the Ed25519 base point |
| `ed25519_weighted_sum` | scalars, points, out | Sum of paired scalar multiples |
| `secp256k1_point_add` | A, B, out | A + B |
| `secp256k1_weighted_sum` | scalars, points, out | Sum of paired scalar multiples |
| `ed25519_verify_batch` | messages, lengths, signatures, public keys | Verify all signatures |
| `bip340_verify` | message, signature, public key | Verify a raw BIP-340 message |

Edwards points use 32-byte canonical compressed encodings and permit the
identity in arithmetic. Encode scalars in 32 bytes, little-endian, reduced
modulo the subgroup order. Secp256k1 points use compressed SEC1 (33 bytes).
Encode scalars in 32 bytes, big-endian, reduced modulo the curve order.
A secp256k1 result at infinity fails. Weighted sums require 1–128 terms,
with contiguous, equally sized arrays by element count.

`bip340_verify` takes up to 65,536 bytes of message data, a 64-byte
signature and a 32-byte x-only public key. The existing
`schnorr_bip340_verify` keeps its original `1`/`0` convention and
oversize trap.

## Ed25519 batch transcript

Concatenate 1–128 messages in order. Encode their lengths as little-endian
`u32` values. The lengths must consume the whole message buffer, with at most
65,536 bytes per item and 262,144 bytes in total. Empty messages are valid.
The other two buffers hold exactly N 64-byte signatures and N 32-byte public
keys in the same order.

```text
seed = SHA512("antelope:ed25519_verify_batch:v1" || u32_le(N) ||
              public_keys || signatures || lengths || messages)
z[i] = u128_le(SHA512(seed || u32_le(i))[0..16]) | 1
```

The index starts at zero. No OS random source is used. Each signature
requires canonical S, R and public key encodings. Both R and the public key
must pass the small-order checks. Batch parity with the existing single
verifier applies to canonical RFC 8032 inputs. V2 rejects noncanonical public
keys before any fallback. The deployed single verifier remains unchanged.
Canonical mixed-order points use the strict single verifier. For the remaining prime-order terms it
checks the weighted sum of the Ed25519 verification equations against the
identity. This is a deterministic Fiat–Shamir batch check and warrants
independent cryptographic review before activation.

The unit tests pin the transcript and coefficients for [RFC 8032 §7.1](https://www.rfc-editor.org/rfc/rfc8032#section-7.1)
vectors 1 and 2, and cover [BIP-340](https://github.com/bitcoin/bips/blob/master/bip-0340/test-vectors.csv)
and [BIP-341](https://github.com/bitcoin/bips/blob/master/bip-0341/wallet-test-vectors.json)
examples. Run the focused checks from the workspace root.

```sh
cargo test --locked -p antelope-crypto --lib -- curve_ops ed25519_batch
cargo test --locked -p antelope-host -p antelope-wasm-frontend -p antelope-node --lib modern_crypto_v2
cargo test --locked -p antelope-chain --lib modern_crypto_v2
cargo test --locked -p antelope-chain --test alcor_mldsa_ed25519_parity modern_crypto_v2
```
