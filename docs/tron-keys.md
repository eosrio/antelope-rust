# Tron wallet keys (`TR`)

`TR` lets an account hold a Tron key and sign transactions with TronLink or any Tron
wallet that implements `signMessageV2`. It is a key type like `EM` (Ethereum
`personal_sign`): a secp256k1 key, a 65-byte recoverable signature, and the same signed
text. Only the envelope prefix differs.

| | `EM` | `TR` |
| --- | --- | --- |
| Wire tag | `3` | `10` |
| Envelope prefix | `"\x19Ethereum Signed Message:\n"` | `"\x19TRON Signed Message:\n"` |
| Wallet call | `personal_sign` | `tronWeb.trx.signMessageV2` |
| Public key | `PUB_EM_` + hex | `PUB_TR_` + hex |
| Signature | `SIG_EM_0x` + hex | `SIG_TR_0x` + hex |

The wallet signs `keccak256(prefix || decimal byte length of text || text)`, where the text
is the one `EM` and `ED` wallets sign (`alcor_transaction_signing_text` in
`antelope-crypto/src/ecdsa.rs`): a fixed two-line header followed by the lowercase hex of the
transaction signature digest. The signature is `r || s || v`, `v` is `27` or `28`, and `s`
must be low, as for `EM`. The old TronLink `signMessage` (v1) signs differently and is not
accepted.

## Strings

- Public key: `PUB_TR_` followed by the hex of the uncompressed point (`04…`, as the node
  prints it). The compressed form (`PUB_TR_0x02…`/`03…`) is accepted as input.
- Signature: `SIG_TR_0x` followed by 130 hex digits (`r || s || v`).

A Tron address is derived from the same key (`keccak256` of the uncompressed point, last
20 bytes, version byte `0x41`, Base58Check). The chain stores the key, not the address: a
wallet front end recovers the key from one signature and writes `PUB_TR_…` into the
account's authority with `updateauth` or at account creation.

## Activation

A chain enables `TR` by naming it in `[extensions].key_types`:

```toml
[extensions]
key_types = ["K1", "R1", "WA", "BLS", "TR"]
```

No spec in [`specs/`](../specs) names it. With `TR` named:

- Authorities may hold `TR` keys, and transactions may carry `TR` signatures.
- `TR` keys cannot sign blocks or be proposed as producer keys.
- **Genesis-only host functions:** only genesis (`genesis.rs`) sets
  `protocol_state.num_supported_key_types` to `11`. On a chain started from genesis with `"TR"`
  in `[extensions].key_types`, the host functions that take keys (`recover_key`,
  `assert_recover_key`, `check_transaction_authorization`, `check_permission_authorization`,
  `set_proposed_producers`) accept tag `10`. Adding `"TR"` to a running chain's spec accepts
  `TR` keys in authorities and transaction signatures, whereas those host functions remain
  genesis-only unless `protocol_state.num_supported_key_types` is raised to at least `11`.

### Host functions check the spec too

Spring enables a key type for those host functions when its tag is below
`num_supported_key_types`. `TR` is tag `10`, past the post-quantum tags `5..=9`, so the count
alone would also enable post-quantum types the spec does not name. The node therefore
requires both: the tag is below the count and the spec names the type
(`HostBackend::is_key_type_enabled`).

This also changes chains whose spec names a post-quantum type without `EM` or `ED`, such as
`specs/pq-devnet.toml`: before, its count of `10` let contracts pass `EM` and `ED` keys to
these host functions; now they are refused there, as they already were in transactions.

## Compatibility

Spring does not implement `TR`. Every validating node of a chain that names it must run
this node. On a running chain, adding `"TR"` to the spec is a consensus change: it enables
`TR` keys in authorities and transaction signatures, while host functions (`recover_key`,
`assert_recover_key`, `check_transaction_authorization`, `check_permission_authorization`,
`set_proposed_producers`) still reject tag `10` unless `protocol_state.num_supported_key_types`
is raised (currently set to `11` only at genesis in `genesis.rs`).

## Tests

```bash
cargo test -p antelope-crypto --lib personal_sign_wallet
cargo test -p antelope-chain --lib -- key_types_need_the_count_and_the_spec wallet_keys_cannot_produce_blocks wallet_key_mask_covers_em_ed_and_tr
cargo test -p antelope-chain --test adversarial_stage2_ship_and_forks tron_keys
cargo test -p antelope-node --lib tron_
cargo test -p antelope-state --lib tr_permission_snapshot_export_import_rewrite_and_compare_roundtrip
cargo test -p antelope-snapshot --lib typed_read_permission_row_decodes_non_utf8_webauthn_rpid_and_fork_keys
```

The crypto test checks a signature made by Foundry `cast` (alloy) with the public Anvil
test key 0: the hash, the recovered key, and that the node's signer reproduces it. A
signature captured from TronLink itself is not in the test suite yet.
