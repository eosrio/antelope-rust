# WAX RSA compatibility testing

The same node binary loads [WAX](../specs/wax.toml) and [WAX Testnet](../specs/wax-testnet.toml).
These specs exercise the RSA extension. Full historical WAX replay and production deployment require separate validation.

## Activation and ABI

Only the exact entry `"verify_rsa_sha256_sig"` in `[extensions].custom_intrinsics` enables the import.
The Wasm frontend checks the import at deployment and apply time. The host checks the chain configuration again at dispatch.
Chain IDs, network names, modern crypto features and the 197 Spring intrinsics remain independent of this opt-in.

`env.verify_rsa_sha256_sig` takes four pairs of i32 pointers and lengths in this order.

| Field | Encoding |
| --- | --- |
| Message | Raw nonempty bytes |
| Signature | Nonempty ASCII hex, same character count as the modulus |
| Exponent | Nonempty ASCII hex, including odd lengths such as `10001` |
| Modulus | Even-length ASCII hex, at least 62 encoded bytes |

It returns i32 `1` on a match and `0` for an invalid signature or malformed value. The four read-only input spans may overlap. Out-of-bounds access and deadline failures trap.
The [Spring WAX module](https://github.com/eosrio/spring/blob/v1.2.3-alpha1-wax1-experimental.2/consensus_modules/wax/verify_rsa_sha256_sig.cpp)
uses the supplied modulus width for [EMSA-PKCS1-v1_5 SHA-256](https://www.rfc-editor.org/rfc/rfc8017#section-9.2)
and compares the encoded integer with the modular exponentiation result.
The reference passes integers through Boost's [C string conversion](https://github.com/boostorg/multiprecision/blob/boost-1.83.0/include/boost/multiprecision/number.hpp#L2121).
An embedded NUL terminates integer parsing, while the hash covers the full message span.

The host reuses transaction deadline checks during hashing and exponentiation.
As in [Spring's module notes](https://github.com/eosrio/spring/blob/v1.2.3-alpha1-wax1-experimental.2/consensus_modules/wax/README.md),
large operands require resource review before production use. A new hard size limit could change consensus results.

## Reproduce the local checks

```sh
cargo test --locked -p antelope-host -p antelope-wasm-frontend --lib rsa_sha256
cargo test --locked -p antelope-chain --test alcor_mldsa_ed25519_parity rsa_sha256
```

The integration test mirrors the [upstream return-value cases](https://github.com/eosrio/spring/blob/v1.2.3-alpha1-wax1-experimental.2/unittests/wax_rsa_tests.cpp)
with public fixtures and checks the recorded WAX Testnet ORNG inputs from blocks
`419439156` and `419806003` (setrand request `3642`). It also changes one byte in each message and requires rejection.
A local Winch producer and Wasmi peer must agree on the block ID for both WAX specs and a local opt-in control.
The test uses synthetic local blocks and submits no transactions to WAX.
