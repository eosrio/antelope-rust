# WAX Testnet deferred transaction vectors

Run the [two tests](../crates/core/antelope-chain/tests/wax_deferred_vectors.rs) with dependencies cached.

```sh
cargo test --offline --locked -p antelope-chain --test wax_deferred_vectors
```

The [fixture](../crates/core/antelope-chain/tests/fixtures/wax_deferred_vectors.json) holds three FC-encoded signed blocks, their preceding headers and nine action receipts in global sequence order. These are legacy DPoS blocks on WAX Testnet, chain ID `f16b1833c747c43682f4386fca9cbb327929334a762755ebec17f6f23c9b8a12`. Each test checks the block ID, previous header ID, transaction root, each action digest and the legacy action root, including the implicit `eosio::onblock`.

| Block | Action observed in history | Block receipt | CPU in µs | NET in 8-byte words |
| --- | --- | --- | ---: | ---: |
| 433160684 | [chickandland::timers](https://test.wax.eosusa.io/v2/history/get_transaction?id=4b009a0ebe3825f281d3d144ff9a97e7ad77bd47633f27bb02fb39a9e5c7e947) | ID, executed | 100 | 6 |
| 433167884 | [eosio::onerror](https://test.wax.eosusa.io/v2/history/get_transaction?id=9c717f245007f483af79016d806b209085d26bf929decdcb64c4c03ee53f39b4) | ID, soft_fail | 1243 | 0 |
| 433356714 | [orng.wax::submitpart](https://test.wax.eosusa.io/v2/history/get_transaction?id=75d7a087a2bd1d49190f2e8a4686d6235f9a89ff177ecbf02541c768615f735f) | Packed, executed | 100 | 142 |
| 433356714 | [orng.wax::setrand](https://test.wax.eosusa.io/v2/history/get_transaction?id=1860a5e5dc8c7d526bdec7054eee6e5aaedca0bb4550b43ff337fdbee4a8e7e7) | Packed, executed | 310 | 142 |

## Scheduled timer and failure handler

The ID in block 433167884 is `8e908eb75bdb2eab17efb0a0351dc932a9670f067f85dd7f0334387c4307e454`. History indexes the handler under a different transaction ID, `9c717f24…`. Its `sent_trx` contains the 110-byte failed transaction. Extension 0 contains the ID of the parent in block 433160684, sender ID `4853904145419708048` and sender `chickandland`.

The test reconstructs the parent by substituting the [preceding timer's ID](https://test.wax.eosusa.io/v2/history/get_transaction?id=afcf1932067ce9a5ccddc542d84b7ff5e43922a9c64ab437e8219a1475591919) in the same extension. Its transaction hash matches the parent's block receipt. The test then removes the extension from the child and calls `send_deferred`. The host regenerates the exact bytes in `sent_trx`, bills 382 RAM bytes and charges 44 NET bytes, rounded up to six words. This explains why a scheduled transaction can have nonzero NET. The child had a delay of 3,568 seconds and retired 3,600 seconds after publication. The chain's `build_onerror_transaction` reproduces the handler ID and action digest for delivery to `chickandland`.

## Inline oracle notification

Block 433356714 contains two packed inputs for request 5063, version 3. The [request in block 433356710](https://test.wax.eosusa.io/v2/history/get_transaction?id=17e439677566ff0b6f8f4745352d08edfafb0cad89ab6f31cd5b4a1c7f61f0a7) identifies `rhythmfarmer` and association ID `13835058055282163801`. Hashing the ASCII hex signature from `setrand` yields the observed random value `119cf4aea721c81bad86b92762d04b8f2c864169dbf895bd6d4d6164e11ccb0a`. Using that value in `randnotify` with request ID 0 reproduces the action digest for both the inline receiver and the notified application. The test calls `send_inline` and `require_recipient` and checks both receipts. This block has no scheduled receipt.

## Capture and limits

Read each height and its predecessor with `POST /v1/chain/get_block` on [WAX Sweden Testnet](https://testnet.waxsweden.org). The fixture uses FC field order, 500 ms slots, K1 signatures, and the original packed transaction bytes or ID variant. The [EOS USA history endpoint](https://test.wax.eosusa.io/v2/history/get_actions?after=433167883&before=433167885) supplies the action transaction IDs. Fetch each with `/v2/history/get_transaction`, check the matching block ID, expand each action's receipts and retain the code, ABI, authorization, receive and global sequences. The feature heights used in the tests come from `/v1/chain/get_activated_protocol_features`.

For an independent check, the last indexed `eosio::setcode` actions before the target blocks give these Wasm imports. The hashes are SHA-256 of the decoded code bytes.

- [chickandland at 433061439](https://test.wax.eosusa.io/v2/history/get_transaction?id=8c55a6aa5a957e5ecbd55c94a19bd8d48e726ee09547a898d031575380666d77) imported `send_deferred`. Code hash `930960cb37e483cd1bf8a83076284f2ed35f1c1213bb52bdda61773b834ec82f`.
- [orng.wax at 409056282](https://test.wax.eosusa.io/v2/history/get_transaction?id=eb7ea45bc98e734fad28816f5c1cffec18ec6659e60fb33473493388831ce221) imported `send_inline`, `require_recipient` and `verify_rsa_sha256_sig`. Neither deferred intrinsic appears in its imports. Code hash `c913ee95943be5d02a321069238eb57816d7319acd763d174b7ca494b7c021ea`.

The tests invoke host methods directly with minimal account, permission and billing state. They use recorded sequence numbers and CPU charges. They do not run the deployed Wasm, reproduce the original timer exception, verify the oracle's RSA signature, authenticate producer signatures or replay a full historical snapshot.
