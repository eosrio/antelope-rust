# Chain Specifications (`specs/`)

Public, data-driven chain specification files loaded at runtime via `--chain-spec <PATH>`.

## Design Rule

- **Timing & identity constants** (`block_interval_ms`, `epoch_ms`, `blocks_per_round`, `system_account`, `system_account_prefix`, `default_key_prefix`) are loaded purely from TOML.
- **Fork extensions** (`[extensions]`) select among **compiled-in** key types, custom host intrinsics, and fork protocol feature modules. Adding a brand-new cryptographic curve or host function requires implementing its Rust module and enabling it here.
- **Public data only:** Never place private peer endpoints, IP addresses, ports, API secrets, or signing keys in `specs/`.

## Schema

```toml
[network]
name = "network-slug"
chain_id = "<64-char lowercase hex SHA-256 of genesis_state>"

[timing]
block_interval_ms = 500
epoch_ms = 946684800000 # 2000-01-01T00:00:00.000Z
blocks_per_round = 12

[identity]
system_account = "eosio"
system_account_prefix = "eosio."
default_key_prefix = "EOS"

[extensions]
profile = "spring" # default when omitted
key_types = ["K1", "R1", "WA", "BLS"]
custom_intrinsics = []
custom_features = []
```

## Included Specs

| File | Network | Block Time | Blocks/Round | Epoch (UTC) | Notes |
| --- | --- | --- | --- | --- | --- |
| `vaulta.toml` | Vaulta (formerly EOS) Mainnet | 500 ms | 12 | `2000-01-01` | Reference Savanna baseline (`W=21, T=15`) |
| `telos.toml` | Telos Mainnet | 500 ms | 12 | `2000-01-01` | Savanna active (`teloszero-core`) |
| `jungle4.toml` | Jungle4 Public Testnet | 500 ms | 12 | `2000-01-01` | Public Savanna testing & upgrade drills |
| `alcor-testnet.toml` | Alcor Testnet | 200 ms | 30 | `2025-01-01` | Non-500 ms fork: `EM`/`ED` keys, priority actions |
| `wax.toml` | WAX Mainnet | 500 ms | 12 | `2000-01-01` | [RSA compatibility testing](../docs/wax-rsa.md) |
| `wax-testnet.toml` | WAX Testnet | 500 ms | 12 | `2000-01-01` | [RSA compatibility testing](../docs/wax-rsa.md) |
| `wire-testnet.toml` | Wire Testnet | 500 ms | 12 | `2025-01-01` | [Native sysio v1](wire-sysio-parity.md) inspection and P2P capture, not execution |
| `ultra.toml` | Ultra Mainnet | 500 ms | 12 | `2000-01-01` | Experimental (`ultra_v1` profile, in-progress until Stage 3 live testnet replay verification) |
| `ultra-testnet.toml` | Ultra Testnet | 500 ms | 12 | `2000-01-01` | Experimental (`ultra_v1` profile, in-progress until Stage 3 live testnet replay verification) |

## Inspecting signed blocks

`antelope-node blocks inspect --chain-spec specs/wire-testnet.toml block.bin` reads one binary FC signed block, without log or network framing. It reports the block ID and checks the transaction root, not the producer signatures or QC against a trusted schedule. An individual block does not authenticate the chain ID.

`extensions.profile = "wire_sysio_v1"` selects the native layout, with key tags `K1, R1, WA, EM, ED, BLS` in that order. Do not mix Spring feature or intrinsic lists into this profile. `run`, replay, genesis import and light-client operations reject it rather than opening Spring state. The [public network directory](https://docs.wire.network/docs/introduction/network-information) lists RPC services, not P2P seeds. Keep operational peer settings outside consensus specs.

## Collecting Wire blocks

```sh
antelope-node blocks sync --chain-spec specs/wire-testnet.toml \
  --peer "$NODEOP_PEER" --from-id "$TRUSTED_IRREVERSIBLE_ID" \
  --to "$END_HEIGHT" --output-dir ./wire-capture
```

Supply a trusted **parent** block ID, or 64 zeros to request genesis. `--to` is inclusive; omit it to follow live blocks indefinitely. Set an end height unless you intend to allow unbounded capture and disk use. A peer must have history back to the requested start. `--listen IP:PORT` accepts one connection and requires `--peer-key`; a failed handshake ends that session.

`--peer-key` requires a matching K1/R1 identity proof before sync. With `--auth-key-file` the dialer sends its proof on the first valid handshake, **before** the remote identity is verified. Use only a dedicated authentication key and an operator-selected endpoint. The listener sends its proof only after verifying the caller. For two pinned instances, give each its own authentication key and pin the other instance’s public key.

The [native proof](https://github.com/Wire-Network/wire-sysio/blob/6508c9e8f4044df8d5acb082a7af3be6a80cd9a0/plugins/net_plugin/include/sysio/net_plugin/peer_auth.hpp#L72-L82) signs only the two node IDs and chain ID. Pinning authenticates the peer key but provides **no encryption or integrity for captured blocks**: an intermediary can relay the proof and substitute blocks.

Each `0000000001.bin`-style file contains one unframed signed block. The command checks linkage, transaction roots, recoverable signatures and QC structure, **not** schedule authorization, QC votes, execution or finality. It checks increasing slots between consecutive downloads, not against a wall clock or a parent supplied only as an ID. It never overwrites existing files or imports them into node state. A fork, gap, stalled request or disconnect ends the session. Restart from an independently trusted anchor, not an unverified download.

By default no history is served. Only point `--serve-dir` at a separate trusted sequence from `--serve-from` through the anchor, inclusive. The command checks that sequence before connecting and refuses changes while serving it. It rejects directories marked `.nodeop-unverified` by capture. The marker prevents accidental reuse; its absence does not prove trust.
