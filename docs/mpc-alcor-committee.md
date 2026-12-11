# Multi-Operator `antelope-mpc` Committee Guide (Alcor Testnet)

This guide covers end-to-end operator setup, `peer-keygen` key exchange, TOML configuration, bearer-token admin authentication, initial `2-of-3` DKG bootstrap, live **zero-address-change dynamic committee resharing** (`2-of-3 -> 3-of-5` expansion and `3-of-5 -> 2-of-3` operator removal), **Domain 3 Native Bitcoin Taproot (BIP-340 FROST + BIP-341 TapTweak + Bech32m `bc1p...`/`tb1p...`)**, and the **Reference Relayer (`antelope-mpc relayer`)** for a multi-operator committee (for example, **Alcor + EOS Rio + 3 Block Producers** on Alcor Testnet).

> **Note:** Every hostname (`*.example.net`), chain ID, and key hex in this document is a synthetic example placeholder. Never reuse example keys or tokens.

---

## 1. Architecture & Ceremony Types

Each operator runs an independent `antelope-mpc node` OS process with:

- **Mutually authenticated, forward-secret P2P transport (`AMPC01`):** Static pinned Ed25519 peer identities (`ed25519:<64-hex>`), ephemeral X25519 Diffie-Hellman per connection, `±30 s` anti-replay window, and directional `ChaCha20-Poly1305` AEAD.
- **Encrypted per-node key-share vault:** `ChaCha20-Poly1305` + `PBKDF2-HMAC-SHA256` (`100,000` iterations) storing **only** that node's threshold shares across all four active domains plus the authenticated committee peer directory:
  - **Domain 0 (`0_secp256k1`):** Presignature-free 3-round `t-of-n` ECDSA (EVM, Antelope K1 with `eosio_canonical`, legacy Bitcoin).
  - **Domain 1 (`1_ed25519`):** RFC 9591 2-round `t-of-n` FROST Ed25519 (Solana, Ed25519 chains).
  - **Domain 2 (`2_bls12381_g2`):** 1-round `t-of-n` publicly verifiable BLS12-381 Confidential Key Derivation (CKD).
  - **Domain 3 (`3_taproot_bip340`):** Native Bitcoin Taproot 2-round `t-of-n` BIP-340 Schnorr / FROST on `secp256k1` with BIP-341 `TapTweak` and BIP-350 Bech32m (`bc1p...` / `tb1p...`), sharing the `secp256k1` threshold root key with strict KDF domain isolation (`"antelope-mpc v0.1.0 taproot derivation:"`).
- **Embedded Savanna light client:** Verifies finalized Savanna BLS12-381 QCs and `SavannaActionProof` action receipts from a pinned `[trust_anchor]`.
- **Two-phase epoch commit with echo broadcast:** Every relayed round is signed by its sender's pinned identity key, echo-confirmed committee-wide before any secret share leaves a process, staged in `<vault_path>.pending`, and switched atomically only on a commit certificate signed by all target committee members.

### Choosing the Right Key Ceremony

| Ceremony | HTTP Endpoint / CLI | Root Public Keys & Derived Addresses | Threshold / Membership Change? | Beaver Triples |
| --- | --- | --- | --- | --- |
| **Initial DKG** | `POST /v1/mpc/dkg` (`{}`) | Creates new root keys (epoch `0`) | Initial committee | Empty (generate after DKG) |
| **Proactive Refresh** | `POST /v1/mpc/refresh` | **Preserved bit-for-bit** | **No** (`GHSA-wgq8-vr6r-mqxm`: threshold & members fixed) | Preserved |
| **Dynamic Reshare** | `reshare-arm` + `reshare-exec` (`POST /v1/mpc/reshare/arm` + `/v1/mpc/reshare`) | **Preserved bit-for-bit** | **Yes** (add/remove operators, change `t` e.g. `2-of-3 -> 3-of-5` or `3-of-5 -> 2-of-3`) | Purged automatically (regenerate after reshare) |
| **Deliberate Re-Key** | `POST /v1/mpc/rekey/arm` + `POST /v1/mpc/dkg` (`{"rekey": true}`) | **Replaced** (new custody addresses; archives prior vault to `.epoch-<n>`) | Same committee | Purged automatically |

---

## 2. Step 1 — Generating & Exchanging Peer Identities (`peer-keygen`)

Every operator generates a static Ed25519 peer identity keypair on their own machine:

```bash
antelope-mpc peer-keygen
```

Exact output format:

```json
{
  "public_key": "ed25519:0101010101010101010101010101010101010101010101010101010101010101",
  "secret_key": "ed25519-priv:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
}
```

### `pubkeys` / `addrs` Exchange Format

- Keep **`secret_key`** (`ed25519-priv:<64-hex>`) strictly private on the owning node (`identity_secret` in `node.toml`, file mode `0600`).
- Publish **only** your triple `(participant_id, addr, public_key)` to the committee channel (and verify out-of-band / on-chain):
  - `participant_id`: Unique 1-based non-zero `u16` (`1..=255`), strictly ascending across `[[peers]]`.
  - `addr`: Reachable `host:port` TCP endpoint for the `AMPC01` encrypted peer listener (DNS hostname or public IPv4/IPv6 + port).
  - `public_key`: Exact `ed25519:<64-hex>` string printed by `antelope-mpc peer-keygen`.

Example initial 3-operator Alcor Testnet directory (`2-of-3`):

| `participant_id` | Operator | `addr` | `public_key` |
| --- | --- | --- | --- |
| `1` | Alcor | `mpc-alcor.example.net:19101` | `ed25519:1111...1111` |
| `2` | EOS Rio | `mpc-eosrio.example.net:19102` | `ed25519:2222...2222` |
| `3` | BP 1 | `mpc-bp1.example.net:19103` | `ed25519:3333...3333` |

---

## 3. Step 2 — Pinning the Savanna `[trust_anchor]`

When `antelope_rpc_url` is configured, `antelope-mpc node` refuses to start without a pinned `[trust_anchor]` (preventing an untrusted RPC endpoint from feeding a forged genesis/finality state).

Fetch `/v1/chain/get_light_bootstrap` from an independently verified Alcor Testnet `antelope-node` (or Spring node), inspect its `chain_id` and block ID, and generate the TOML table:

```bash
curl -fsS https://alcor-rpc.example.net/v1/chain/get_light_bootstrap -o bootstrap.json
antelope-mpc trust-anchor --bootstrap-json bootstrap.json
```

Output:

```toml
[trust_anchor]
block_num = 12345678
block_id = "00bc614e..."
finalizer_policy_digest = "4f8a..."
finality_digest = "9c3d..."
```

All operators verify and embed the identical `[trust_anchor]` table in their node configs — and **keep/distribute the verified `bootstrap.json` file** alongside it (configured via `bootstrap_json_path`). Because an `antelope-node`'s `LightProofCache` only serves the most recent ~512 blocks (~100 s on 200 ms Alcor Testnet), a committee member starting minutes later will otherwise see an RPC `get_light_bootstrap` mismatch against the shared older `[trust_anchor]`.

### Observer Bootstrap Precedence (`init_observer`)

On startup, `antelope-mpc node` initializes the embedded Savanna light client in the following order (while always requiring `[trust_anchor]` whenever `antelope_rpc_url` is configured):

1. **Persisted verified state (`observer_state_path`):** Resumes from `<vault_path>.observer.json` if present (refusing any state whose head is older than `trust_anchor.block_num`).
2. **Local `bootstrap_json_path` (when configured and present on disk):** Loads the initial bootstrap locally and **strictly verifies it against `[trust_anchor]`** (if set). This lets late-starting nodes bootstrap cleanly against a shared older anchor and then catch up to chain head over `antelope_rpc_url`.
3. **HTTP RPC (`antelope_rpc_url`):** Fetches `/v1/chain/get_light_bootstrap` at `trust_anchor.block_num` and strictly verifies every `[trust_anchor]` field (used when `bootstrap_json_path` is unset or not present on disk).

---

## 4. Step 3 — Node TOML Configuration & Bearer-Token Auth

### Admin Bearer-Token & Vault Passphrase Setup

Every mutating HTTP route (`POST /v1/mpc/dkg`, `/v1/mpc/rekey/arm`, `/v1/mpc/refresh`, `/v1/mpc/reshare/arm`, `/v1/mpc/reshare`, `/v1/mpc/triples`, `/v1/mpc/sync_block`, `/v1/mpc/sign`, and `/v1/mpc/observe_and_sign` unless `public_observe_and_sign = true`) requires:

```text
Authorization: Bearer <admin_token>
```

Security rules enforced by `antelope-mpc node`:

- `admin_token` MUST be at least **32 characters** (`MIN_ADMIN_TOKEN_LEN = 32`) and is verified in constant time (SHA-256 digest fold).
- Generate high-entropy secrets per operator host with `umask 077` so the environment file is created mode `0600` from the start (each operator manages their own local vault passphrase and admin token independently!):
  ```bash
  (
    umask 077
    cat <<EOF > /etc/antelope-mpc/node1.env
  ANTELOPE_MPC_VAULT_PASSPHRASE=$(openssl rand -hex 32)
  ANTELOPE_MPC_ADMIN_TOKEN=$(openssl rand -hex 32)
  EOF
  )
  ```
- Leave `admin_token = ""` and `vault_passphrase = ""` in TOML and inject both via `EnvironmentFile=/etc/antelope-mpc/node1.env` (systemd) or your secret manager.
- Bind `http_listen = "127.0.0.1:8787"` on loopback. `antelope-mpc node` refuses to start without an admin token (`insecure_unauthenticated_admin = true` is a devnet-only escape hatch rejected on non-loopback listeners).
- If you want external relayers to submit finalized `SavannaActionProof` envelopes without holding your admin token, set `public_observe_and_sign = true` and reverse-proxy only `GET /v1/mpc/status`, `GET /v1/mpc/public_key`, `GET /v1/mpc/signature/*`, and `POST /v1/mpc/observe_and_sign`. Every peer still verifies the finalized Savanna proof independently before releasing a signing share.

### Complete `node1.toml` Schema Reference (Alcor Testnet, 200 ms Savanna Blocks)

```toml
# Identity of this node inside the committee (1-based, matches its entry in [[peers]])
participant_id = 1

# Initial reconstruction threshold t (1 <= threshold <= peers.len())
threshold = 2

# Cluster identifier bound into every AMPC01 P2P handshake & round signature
cluster_id = "alcor-testnet-mpc-v1"

# Pinned 64-hex Antelope chain_id (Alcor Testnet)
chain_id = "0000000000000000000000000000000000000000000000000000000000000000"

# On-chain MPC signer contract account
mpc_contract = "mpc.signer"

# Savanna block interval: 200 ms on Alcor Testnet (500 ms on standard Antelope chains)
block_interval_ms = 200

# Production proof-gating flags
require_sign_receipt = true
allow_direct_sign = false

# Listeners: expose P2P only to committee peers (firewall-restricted); keep HTTP on loopback
p2p_listen = "0.0.0.0:19101"
http_listen = "127.0.0.1:8787"

# Private Ed25519 peer identity secret from `antelope-mpc peer-keygen` (keep chmod 0600!)
identity_secret = "ed25519-priv:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

# Encrypted ChaCha20-Poly1305 vault file path
vault_path = "/var/lib/antelope-mpc/node1.vault.json"

# Leave empty in TOML and inject via ANTELOPE_MPC_VAULT_PASSPHRASE
vault_passphrase = ""

# Leave empty in TOML and inject via ANTELOPE_MPC_ADMIN_TOKEN (>= 32 chars)
admin_token = ""
insecure_unauthenticated_admin = false

# Optional: allow untrusted relayers to call POST /v1/mpc/observe_and_sign without admin token
public_observe_and_sign = true

# Optional: peer socket I/O timeouts for cross-continent WAN committees (seconds)
# Standard peer RPCs (ping, signing, block sync) default to 60 s; heavy interactive ceremonies
# (dkg, triples, refresh, reshare) default to 300 s so multi-continent 1-of-16 OT rounds never hit
# premature read timeouts.
peer_io_timeout_secs = 60
ceremony_io_timeout_secs = 300

# Optional: verified light-client head persistence path (defaults to <vault_path>.observer.json)
observer_state_path = "/var/lib/antelope-mpc/node1.observer.json"

# Savanna HTTP RPC for block header sync & fallback light-client bootstrap (requires [trust_anchor])
antelope_rpc_url = "https://alcor-rpc.example.net"

# Recommended: shared verified bootstrap JSON matching [trust_anchor] (preferred over RPC on cold
# start so late-starting nodes bootstrap cleanly even after the RPC LightProofCache rolls past it)
bootstrap_json_path = "/var/lib/antelope-mpc/bootstrap.json"

[trust_anchor]
block_num = 12345678
block_id = "00bc614e00000000000000000000000000000000000000000000000000000000"
finalizer_policy_digest = "4f8a000000000000000000000000000000000000000000000000000000000000"
finality_digest = "9c3d000000000000000000000000000000000000000000000000000000000000"

# Full committee peer directory in strictly ascending participant_id order
[[peers]]
participant_id = 1
addr = "mpc-alcor.example.net:19101"
public_key = "ed25519:1111111111111111111111111111111111111111111111111111111111111111"

[[peers]]
participant_id = 2
addr = "mpc-eosrio.example.net:19102"
public_key = "ed25519:2222222222222222222222222222222222222222222222222222222222222222"

[[peers]]
participant_id = 3
addr = "mpc-bp1.example.net:19103"
public_key = "ed25519:3333333333333333333333333333333333333333333333333333333333333333"
```

---

## 5. Step 4 — Starting the Initial `2-of-3` Committee & Bootstrapping DKG

1. **Start all 3 operator nodes** (Alcor = 1, EOS Rio = 2, BP1 = 3):

   ```bash
   export ANTELOPE_MPC_VAULT_PASSPHRASE="<strong-unique-passphrase>"
   export ANTELOPE_MPC_ADMIN_TOKEN="<unique-32plus-char-admin-token>"
   antelope-mpc node --config /etc/antelope-mpc/node1.toml
   ```

2. **Verify full mesh reachability** on every node before running DKG:

   ```bash
   curl -fsS http://127.0.0.1:8787/v1/mpc/status
   ```

   Confirm `"has_keys": false`, `"threshold": 2`, `"participants": [1, 2, 3]`, and `"reachable_peers": [1, 2, 3]`.

3. **Run dealerless 2-round Pedersen DKG** from any one node (e.g., Operator 1) with its bearer admin token:

   ```bash
   curl -fsS -X POST http://127.0.0.1:8787/v1/mpc/dkg \
     -H "Authorization: Bearer ${ANTELOPE_MPC_ADMIN_TOKEN}" \
     -H "Content-Type: application/json" \
     -d '{}'
   ```

   Expected response:

   ```json
   {
     "dkg": true,
     "epoch": 0,
     "threshold": 2,
     "participants": [1, 2, 3],
     "key_fingerprint": "e4c1...",
     "commit_pending_on": [],
     "domains": {
       "0_secp256k1": "02a1b2...",
       "1_ed25519": "7f3c9d...",
       "2_bls12381_g2": "8b4e10..."
     }
   }
   ```

4. **Verify unanimous root keys & vaults on all 3 nodes:**
   - Every operator queries their own `GET /v1/mpc/status` and confirms `"has_keys": true`, `"epoch": 0`, and identical `root_public_key_hex` across all three domains.
   - Re-calling `POST /v1/mpc/dkg` now fails closed (`400`) on every peer so an accidental or compromised admin call can never overwrite custody keys.

5. **Precompute offline Beaver triple pairs** for Domain 0 ECDSA (`POST /v1/mpc/triples` generates and commits pairs incrementally using `ceremony_io_timeout_secs`, default `300 s`, so already-committed pairs are never lost across WAN links):

   ```bash
   curl -fsS -X POST http://127.0.0.1:8787/v1/mpc/triples \
     -H "Authorization: Bearer ${ANTELOPE_MPC_ADMIN_TOKEN}" \
     -H "Content-Type: application/json" \
     -d '{"pairs": 8}'
   ```

---

## 6. Step 5 — Live Dynamic Reshare: Expanding `2-of-3 -> 3-of-5`

Suppose the Alcor Testnet committee expands from **3 operators (`2-of-3`)** to **5 operators (`3-of-5`)** by onboarding **BP 2 (`participant_id = 4`)** and **BP 3 (`participant_id = 5`)**.

All three group root public keys — and therefore **every derived Ethereum EIP-55, Solana Base58, Antelope K1, Bitcoin, and BLS12-381 CKD key** — stay **bit-for-bit identical** while all newly issued epoch-1 shares lie on a brand-new degree-2 polynomial incompatible with epoch-0 shares.

### 6.1 Onboarding the Brand-New Operators (Nodes 4 & 5)

1. BP 2 and BP 3 each run `antelope-mpc peer-keygen` and publish their `(participant_id, addr, public_key)`.
2. BP 2 and BP 3 configure their `node4.toml` / `node5.toml` with:
   - `participant_id = 4` (or `5`), `threshold = 3`, matching `cluster_id`, `chain_id`, `mpc_contract`, `block_interval_ms = 200`, and `[trust_anchor]`.
   - All 5 `[[peers]]` entries (`1..=5`) in ascending order.
   - Fresh non-existent `vault_path` (no vault on disk yet).
3. BP 2 and BP 3 start their `antelope-mpc node` processes (existing Nodes `1, 2, 3` stay **online with zero restart required**!).

### 6.2 Shared Reshare Plan (`reshare-epoch1.toml`)

Every participating operator reviews and pins the exact same `reshare-epoch1.toml` file (notice `[expected_root_keys]` pins the invariant epoch-0 root public keys — **required** on brand-new joining nodes so they can never be fed a spoofed root key!):

```toml
# Epoch guard: MUST equal current_epoch + 1 (prevents replay)
target_epoch = 1

# Current committee threshold t_old (required for joining nodes; checked on existing nodes)
old_threshold = 2

# Qualifying subset of old committee members dealing sub-shares (|dealers| >= old_threshold)
dealers = [1, 2, 3]

# Target threshold t_new
new_threshold = 3

# Keep false in the shared file; pass --confirm on the CLI (or set true explicitly)
confirm = false

# Pinned invariant root public keys from GET /v1/mpc/status (epoch 0)
[expected_root_keys]
0_secp256k1 = "02a1b2..."
1_ed25519 = "7f3c9d..."
2_bls12381_g2 = "8b4e10..."

# Full target 5-operator committee in ascending participant_id order
[[new_peers]]
participant_id = 1
addr = "mpc-alcor.example.net:19101"
public_key = "ed25519:1111111111111111111111111111111111111111111111111111111111111111"

[[new_peers]]
participant_id = 2
addr = "mpc-eosrio.example.net:19102"
public_key = "ed25519:2222222222222222222222222222222222222222222222222222222222222222"

[[new_peers]]
participant_id = 3
addr = "mpc-bp1.example.net:19103"
public_key = "ed25519:3333333333333333333333333333333333333333333333333333333333333333"

[[new_peers]]
participant_id = 4
addr = "mpc-bp2.example.net:19104"
public_key = "ed25519:4444444444444444444444444444444444444444444444444444444444444444"

[[new_peers]]
participant_id = 5
addr = "mpc-bp3.example.net:19105"
public_key = "ed25519:5555555555555555555555555555555555555555555555555555555555555555"
```

### 6.3 Arming Every Participating Node (Authenticated, One-Shot, 10-Minute TTL)

Within the 10-minute arm window, **each of the 5 operators** arms their **own** node locally using their own bearer admin token:

```bash
ANTELOPE_MPC_ADMIN_TOKEN="<operator-local-admin-token>" \
  antelope-mpc reshare-arm \
    --node-url http://127.0.0.1:8787 \
    --plan reshare-epoch1.toml \
    --confirm
```

- Existing Nodes `1, 2, 3` report `"role": "dealer_and_recipient"` and temporarily authorize peers `4, 5` in their `AMPC01` allowlist for this ceremony.
- New Nodes `4, 5` report `"role": "recipient_only"` and pin `[expected_root_keys]` for Round 1 & finalize verification.
- *(Equivalent raw HTTP call: `POST /v1/mpc/reshare/arm` with `Authorization: Bearer <token>` and the JSON representation of `ResharePlan` with `"confirm": true`.)*

### 6.4 Executing the Live Reshare from the Coordinator

Once all 5 operators confirm `"armed": true`, one existing committee operator (e.g., Operator 1) triggers the ceremony:

```bash
ANTELOPE_MPC_ADMIN_TOKEN="<operator-1-admin-token>" \
  antelope-mpc reshare-exec \
    --node-url http://127.0.0.1:8787 \
    --plan reshare-epoch1.toml \
    --confirm
```

What executes over `AMPC01` encrypted TCP:

1. **Round 1 (`ReshareStart`):** Every old dealer `i ∈ dealers` builds a fresh degree-`(t_new - 1)` polynomial with constant term `λ_i^D(0) · s_i`, computes Feldman commitments `C_{i,0..t_new-1}` plus a Schnorr PoK bound to `(target_epoch, old_group_pk, dealers, new_threshold, new_participants)`, signs the bundle with its pinned `AMPC01` key, and returns it.
2. **Echo Broadcast (`ReshareDistribute`):** Every node in `dealers ∪ new_participants` verifies all dealer signatures, checks `C_{i,0} == λ_i^D(0) · Y_i`, verifies PoKs and non-collapse, and returns a signed echo of the transcript digest.
3. **Direct P2P Sub-Share Delivery (`ReshareEchoConfirm` -> `DeliverReshareShare`):** Only after all `|dealers ∪ new_participants|` echoes agree identically does each dealer deliver private sub-shares `g_i(j)` directly peer-to-peer to each new participant `j ∈ new_participants`.
4. **Phase 1 Prepare (`ReshareFinalize`):** Every new participant Feldman-verifies every dealer's sub-share (`g_i(j) · G == eval(C_i, j)`), verifies bit-for-bit root public key equality across all 3 domains, stages the new encrypted vault (including `committee_peers`) to `<vault_path>.pending`, and signs a `WirePrepareAck`. If **any** dealer cheated, verification fails closed blaming that dealer and **no vault is modified**.
5. **Phase 2 Commit (`CeremonyCommit`):** Once all 5 new members return matching `WirePrepareAck`s, the coordinator broadcasts the commit certificate; every node atomically swaps `<vault_path>.pending` into `<vault_path>`, zeroizes old secret shares, purges stale `2-of-3` Beaver triples, and switches its active `AMPC01` committee view to `3-of-5`.

### 6.5 Post-Reshare Verification & Triple Replenishment

1. Confirm `"commit_pending_on": []` in the `reshare-exec` response, and on **all 5 nodes** (`GET /v1/mpc/status`):
   - `"epoch": 1`, `"threshold": 3`, `"participants": [1, 2, 3, 4, 5]`, `"reachable_peers": [1, 2, 3, 4, 5]`.
   - `domains` root public keys match epoch `0` bit-for-bit.
2. Confirm derived addresses match epoch `0` bit-for-bit on a brand-new node (e.g., Node 4):
   ```bash
   curl -fsS "http://127.0.0.1:8787/v1/mpc/public_key?domain_id=0&caller=alice&path=evm%2F0"
   curl -fsS "http://127.0.0.1:8787/v1/mpc/public_key?domain_id=1&caller=alice&path=sol%2F0"
   ```
3. **Replenish `3-of-5` Beaver triples** (old `2-of-3` triples were purged automatically on commit):
   ```bash
   curl -fsS -X POST http://127.0.0.1:8787/v1/mpc/triples \
     -H "Authorization: Bearer ${ANTELOPE_MPC_ADMIN_TOKEN}" \
     -H "Content-Type: application/json" \
     -d '{"pairs": 8}'
   ```
4. *(Operational housekeeping)* Update `threshold = 3` and `[[peers]]` in Nodes `1, 2, 3`'s TOML files during your next maintenance window. Note that even before editing those files, the encrypted vault already persists the authenticated `3-of-5` committee metadata so restarts recover cleanly at `3-of-5`.

---

## 7. Step 6 — Removing Operators / Shrinking (`3-of-5 -> 2-of-3`)

Dynamic resharing supports removing operators **even when departing operators are offline or uncooperative**, as long as at least `t_old` (`3`) honest old operators are available to act as dealers.

Create `reshare-epoch2.toml` with `target_epoch = 2`, `old_threshold = 3`, `dealers = [1, 2, 3]`, `new_threshold = 2`, and `[[new_peers]]` listing only `[1, 2, 3]`:

```toml
target_epoch = 2
old_threshold = 3
dealers = [1, 2, 3]
new_threshold = 2
confirm = false

[expected_root_keys]
0_secp256k1 = "02a1b2..."
1_ed25519 = "7f3c9d..."
2_bls12381_g2 = "8b4e10..."

[[new_peers]]
participant_id = 1
addr = "mpc-alcor.example.net:19101"
public_key = "ed25519:1111111111111111111111111111111111111111111111111111111111111111"

[[new_peers]]
participant_id = 2
addr = "mpc-eosrio.example.net:19102"
public_key = "ed25519:2222222222222222222222222222222222222222222222222222222222222222"

[[new_peers]]
participant_id = 3
addr = "mpc-bp1.example.net:19103"
public_key = "ed25519:3333333333333333333333333333333333333333333333333333333333333333"
```

1. Operators `1, 2, 3` each run `antelope-mpc reshare-arm --node-url http://127.0.0.1:8787 --plan reshare-epoch2.toml --confirm`.
2. Coordinator runs `antelope-mpc reshare-exec --node-url http://127.0.0.1:8787 --plan reshare-epoch2.toml --confirm`.
3. Immediately on commit:
   - Nodes `1, 2, 3` drop Nodes `4` and `5` from their `AMPC01` allowlist (any inbound peer connection from `4` or `5` is rejected at handshake).
   - Removed operators `4` and `5` hold no epoch-2 share; their old epoch-1 shares (`2 < 3`) reveal zero information about the root secret even if they collude offline, and cannot be combined with any epoch-2 share.
   - If a departing operator *did* participate cooperatively as a `dealer_only` (`id ∈ dealers \ new_peers`), it verifies the new committee's full commit certificate and automatically zero-wipes its local vault upon commit.
4. Replenish `2-of-3` Beaver triples via `POST /v1/mpc/triples`.

---

## 8. Quick Local Dry-Run (`reshare-demo`)

Operators can verify the resharing math offline before touching a live committee:

```bash
antelope-mpc reshare-demo \
  --old-threshold 2 --old-total 3 \
  --new-threshold 3 --new-total 5
```

This runs an offline 3-curve / 4-domain DKG, reshares `2-of-3 -> 3-of-5`, asserts bit-for-bit root public key equality across `Secp256k1`, `Ed25519`, and `Bls12381G2`, and prints sample derived EVM EIP-55, Solana Base58, Antelope K1, and Bitcoin Taproot (`bc1p...` / `tb1p...`) addresses.

---

## 9. Domain 3 — Native Bitcoin Taproot (BIP-340 FROST + BIP-341 TapTweak + Bech32m)

Domain 3 (`domain_id = 3`) produces standard 64-byte **BIP-340 Schnorr** signatures (`r_x || s`) over `secp256k1` using 2-round threshold FROST with:

- **Strict cryptographic domain isolation:** Derives the internal key with `"antelope-mpc v0.1.0 taproot derivation:"` so Domain 3 Taproot keys never reuse Domain 0 ECDSA keys for the same `(chain_id, caller, path)`.
- **Full even-Y parity normalization:** Handles even-Y lifting on the internal key `P`, the BIP-341 tweaked output key `Q`, and the aggregated nonce `R`, using BIP-340 tagged hashes (`BIP0340/aux`, `BIP0340/nonce`, `BIP0340/challenge`, and `TapTweak`).
- **Zero-change compatibility with dynamic resharing:** Because Domain 3 re-uses the shared `secp256k1` threshold root key, every derived `bc1p...` / `tb1p...` Taproot deposit address stays **bit-for-bit identical** across `2-of-3 -> 3-of-5` and `3-of-5 -> 2-of-3` resharing ceremonies, and requires **no Beaver triples**.

### 9.1 Deriving Taproot Addresses (`GET /v1/mpc/derive` or `antelope-mpc derive`)

Query any node over HTTP (`GET /v1/mpc/derive` is an alias for `GET /v1/mpc/public_key`) or via the CLI:

```bash
# Default: BIP-341 key-path-only spend (TapTweak with empty script tree)
antelope-mpc derive \
  --node-url http://127.0.0.1:8787 \
  --domain-id 3 \
  --caller alice \
  --path btc/0

# Optional: commit to a 32-byte Tapscript Merkle root
antelope-mpc derive \
  --node-url http://127.0.0.1:8787 \
  --domain-id 3 \
  --caller alice \
  --path btc/0 \
  --merkle-root-hex <64-hex-merkle-root>

# Optional: raw untweaked BIP-340 internal key (no BIP-341 TapTweak)
antelope-mpc derive \
  --node-url http://127.0.0.1:8787 \
  --domain-id 3 \
  --caller alice \
  --path btc/0 \
  --untweaked
```

Example JSON response:

```json
{
  "chain_id": "0000...",
  "domain_id": 3,
  "curve": "secp256k1",
  "caller": "alice",
  "path": "btc/0",
  "derivation_digest_hex": "...",
  "derived_public_key_hex": "<32-byte-tweaked-xonly-pubkey>",
  "internal_public_key_hex": "<32-byte-internal-xonly-pubkey>",
  "output_y_is_odd": false,
  "taproot_address_mainnet": "bc1p...",
  "taproot_address_testnet": "tb1p...",
  "taproot_script_pubkey_hex": "5120<32-byte-tweaked-xonly-pubkey>"
}
```

### 9.2 Signing a 32-Byte Taproot Sighash (`POST /v1/mpc/sign` or `/v1/mpc/observe_and_sign`)

```bash
curl -fsS -X POST http://127.0.0.1:8787/v1/mpc/sign \
  -H "Authorization: Bearer ${ANTELOPE_MPC_ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "domain_id": 3,
    "caller": "alice",
    "path": "btc/0",
    "payload_hex": "<64-hex-taproot-sighash>"
  }'
```

Optional Domain 3 request fields (admin-authenticated `POST /v1/mpc/sign` **only**):
- `"taproot_merkle_root_hex": "<64-hex>"` — spend key-path of a Tapscript-committed output.
- `"taproot_untweaked": true` — sign raw untweaked BIP-340 Schnorr against `internal_public_key_hex`.

> **Proof-Gated Security Rule:** `POST /v1/mpc/observe_and_sign` strictly enforces canonical BIP-341 `KeyPathOnly` mode and fails closed if `"taproot_merkle_root_hex"` or `"taproot_untweaked": true` is supplied, because the on-chain `mpc.signer::sign` action does not commit to custom TapTweak overrides.

Every signature is verified fail-closed by `verify_schnorr_bip340` (`k256::schnorr::VerifyingKey::verify_raw`) before the MPC coordinator returns `output.kind = "taproot_bip340"`.

---

## Mode 2 off-chain signature delivery

Submit `mpc.signer::sign` with an empty `callback_contract`. After the finalized
request is signed through the proof-gated flow, fetch its `SignedResponse` with
unauthenticated `GET /v1/mpc/signature/<block_num>:<global_sequence>` on any
committee node that received the cached response. The key uses the block number
and the action receipt's global sequence. The orchestrator shares the response
over authenticated peer connections. Each node keeps a bounded in-memory cache,
and propagation to unreachable peers is best effort.

With `public_observe_and_sign = true`, a dApp can also submit the finalized
`SignRequestProofEnvelope` to `POST /v1/mpc/observe_and_sign` without an admin
token. The node verifies the proof and returns the cached response if available
or coordinates signing for a new request.

## 10. Reference Relayer Deployment (`antelope-mpc relayer`)

The built-in reference relayer (`antelope-mpc relayer`) closes the on-chain request/response loop for `mpc.signer`:

1. Polls `/v1/chain/get_info` and `/v1/chain/get_table_rows` (`mpc.signer::requests`, `status == 0`) with pagination.
2. Enforces Savanna finality (`created_block <= last_irreversible_block_num` when `require_irreversible = true`) and persists an atomic JSON cursor/dedup state file (`state_path`) so restarts never double-submit or stall.
3. Calls the local MPC node's authenticated `POST /v1/mpc/sign` with `Authorization: Bearer <token>` (or, when `use_action_proofs = true`, syncs the committee's embedded Savanna observer to `created_block` in **O(1)** across same-generation block gaps, fetches the enriched `/v1/chain/get_action_proof` filtered to `mpc.signer::sign` skipping `eosio::onblock`, and calls `POST /v1/mpc/observe_and_sign`). HTTP `401`/`403` auth errors fail closed immediately without mutating cursor state.
4. Packs exact `fc::raw` bytes for `mpc.signer::respond(responder, request_id, derived_pubkey, signature)`, signs with a dedicated relayer key loaded strictly from file or environment variable, and pushes `/v1/chain/push_transaction` with bounded exponential-backoff retry on transient `5xx`/`429`/network errors.
5. Defaults safely to **Antelope `respond`-only mode**; optional `[target_chain]` broadcasters can forward signed foreign transactions to EVM (`eth_sendRawTransaction`), Solana (`sendTransaction`), Bitcoin (`sendrawtransaction`), or a custom webhook.

Set `use_action_proofs = true` for Mode 2 so the relayer signs under the
`<block_num>:<global_sequence>` cache key. Set `offchain_only_domains = [1]` to
sign Ed25519 requests and skip the on-chain `respond` transaction for the whole
domain. The list defaults to empty.

If a Mode 2 request reaches `respond` on Legacy Profile `(0,0)` and the
contract reports that Modern Profile `(0,1)` is required for on-chain
verification, the relayer automatically completes it off-chain. Both paths
advance the relayer's persisted cursor, invoke the configured broadcaster hook,
and increment `antelope_mpc_relayer_requests_offchain_delivered_total`. The
Antelope request remains pending until handled on-chain.

### 10.1 Provisioning Dedicated Relayer Credentials

1. Create a dedicated Antelope account/permission registered as an active member in `mpc.signer::committee` (`setmember`).
2. Store its private key (`PVT_K1_...`, `PVT_R1_...`, or legacy WIF) in a `chmod 0600` file (e.g., `/etc/antelope-mpc/relayer.key`) OR inject via `ANTELOPE_MPC_RELAYER_KEY`. **Never commit or hardcode private keys in TOML or source code.**
3. Inject the local MPC node's admin bearer token via `ANTELOPE_MPC_ADMIN_TOKEN` (or `mpc_admin_token_file` with mode `0600`).

### 10.2 Example `relayer.toml` Schema

```toml
antelope_rpc_url = "http://127.0.0.1:8888"
mpc_node_url = "http://127.0.0.1:8787"
mpc_contract = "mpc.signer"

# Optional: pin 64-hex Alcor Testnet chain_id (checked against /v1/chain/get_info)
chain_id = "0000000000000000000000000000000000000000000000000000000000000000"

# Active committee responder account submitting mpc.signer::respond
responder = "relayer.mpc"
responder_permission = "active"

# Dedicated relayer key file (chmod 0600); omit to read ANTELOPE_MPC_RELAYER_KEY env var
relayer_key_file = "/etc/antelope-mpc/relayer.key"
relayer_key_env = "ANTELOPE_MPC_RELAYER_KEY"

# MPC bearer token loaded from env var ANTELOPE_MPC_ADMIN_TOKEN (or set mpc_admin_token_file)
mpc_admin_token_env = "ANTELOPE_MPC_ADMIN_TOKEN"

# Atomic cursor & dedup persistence path (prevents duplicate responds across restarts)
state_path = "/var/lib/antelope-mpc/relayer.state.json"

poll_interval_ms = 500
table_batch_limit = 100
require_irreversible = true
use_action_proofs = false
# Domain IDs to deliver off-chain after signing. Use [1] for off-chain-only Ed25519.
offchain_only_domains = []
eosio_canonical = false
tx_expiration_secs = 60

# Bounded retry with exponential backoff on transient 5xx/429/409/network faults
max_retries = 3
initial_backoff_ms = 250
max_backoff_ms = 5000

# Companion MPC HTTP timeout (seconds; matches ceremony_io_timeout_secs while fast RPC polls stay at 30 s)
mpc_http_timeout_secs = 300

# Deterministic per-request leader stagger across active mpc.signer::committee responders
# (rank 0 acts immediately; backup rank k waits k * leader_failover_delay_secs; 0 disables stagger)
leader_failover_delay_secs = 20

# Optional loopback Prometheus /metrics and /healthz server
metrics_listen = "127.0.0.1:9109"

# Optional target-chain broadcasters (omit all keys for safe Antelope respond-only mode)
[target_chain]
# evm_rpc_url = "http://127.0.0.1:8545"
# solana_rpc_url = "http://127.0.0.1:8899"
# bitcoin_rpc_url = "http://127.0.0.1:8332"
# webhook_url = "http://127.0.0.1:9000/hook"
```

### 10.3 Running the Relayer & Scraping Metrics

```bash
# Single poll cycle dry-run (prints JSON PollCycleReport and exits)
export ANTELOPE_MPC_ADMIN_TOKEN="<operator-local-admin-token>"
antelope-mpc relayer --config /etc/antelope-mpc/relayer.toml --once

# Continuous daemon mode (emits structured JSON logs to stderr)
antelope-mpc relayer --config /etc/antelope-mpc/relayer.toml
```

Verify liveness and Prometheus counters (including `antelope_mpc_relayer_polls_total`, `antelope_mpc_relayer_mpc_sign_ok_total`, `antelope_mpc_relayer_mpc_auth_err_total`, `antelope_mpc_relayer_respond_push_ok_total`, `antelope_mpc_relayer_retries_total`, and `antelope_mpc_relayer_last_processed_request_id`):

```bash
curl -fsS http://127.0.0.1:9109/healthz
curl -fsS http://127.0.0.1:9109/metrics
```
