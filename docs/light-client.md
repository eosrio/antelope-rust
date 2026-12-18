# In-Browser WASM Savanna Light Client (Track P7)

> **Try it live in your browser:** [Launch Interactive Savanna WASM Light Client Demo](light-client-demo/index.html) — verifies 16 real Telos Testnet Savanna blocks (21 finalizers, 15/21 BLS12-381 QCs), runs live cryptographic tamper attacks, proves two-step `SavannaActionProof` inclusion and Track P1 Post-Quantum (`ML-DSA-87` + `LMS`) QCs, and connects to any CORS-enabled `antelope-node` or Spring `nodeos` endpoint. Everything after the starting checkpoint is verified client-side; the checkpoint itself must come from a source you trust (see [Trust model](#trust-model)).

[Open the Alcor Testnet light client](light-client-demo/alcor.html) to verify consecutive blocks from the pinned EOS Rio checkpoint using the EOS Rio node’s push stream. The page shows locally verified finality and which transport delivered the latest verified header.

Track P7 compiles `antelope-rust`'s Layer-1 and Layer-4 consensus cryptography (`antelope-primitives`, `antelope-crypto`, and `antelope-finality`) directly to **`wasm32-unknown-unknown`** inside the zero-`unsafe` crate [`crates/tools/antelope-light-wasm`](../crates/tools/antelope-light-wasm/src/lib.rs), paired with a typed TypeScript/ESM SDK (`@eosrio/antelope-light-client`), lock-minimal `antelope-node` light-proof HTTP endpoints, and a standalone interactive browser verifier.

---

## Architecture Overview

Traditional Antelope browser wallets, explorers, and dApps trust HTTP RPC servers blindly for block finality, producer schedules, and action inclusion. `antelope-light-wasm` moves the full Savanna cryptographic trust anchor directly into the browser or Node/Bun runtime:

- **Zero `unsafe`, pure Rust on `wasm32-unknown-unknown`:** Compiles the exact same `SavannaBlockHeaderState`, dual-policy BLS12-381 `_NUL_` pairing verifier, secp256k1/P-256/WebAuthn/Ed25519 producer signature recovery (`k256` / `p256` / `ed25519-dalek` pure-Rust backend on `wasm32`), Spring `fc::raw` binary decoders, Spring v8 snapshot prefix parser, Savanna `bit_floor` Merkle tree, and Track P1 Post-Quantum (`ML-DSA-87` FIPS 204 & `LMS`/`HSS` RFC 8554) verifiers that run inside native `antelope-node`.
- **Single-crate dual target (`cdylib` + `rlib`):** Native workspace tests and `antelope-node` integration tests link `antelope-light-wasm` directly as an `rlib`, while `--target wasm32-unknown-unknown --profile wasm-release` emits a compact browser/Node/Bun `.wasm` module via `wasm-bindgen`.
- **Portable checkpoints & Spring v8 bootstrap:** Clients can bootstrap from:
  1. Compact JSON returned by `antelope-node`'s `/v1/chain/get_light_bootstrap` endpoint,
  2. Leading prefix bytes of any uncompressed Spring v8 portable snapshot (explicitly rejecting legacy v7 and older pre-Savanna snapshots), or
  3. A previously exported `exportBootstrapJson()` checkpoint stored in `localStorage` / IndexedDB for instant resume.

### Measured Artifact Footprint (`wasm-release`)

Built via `cargo build -p antelope-light-wasm --target wasm32-unknown-unknown --profile wasm-release` (`opt-level = "s"`, `lto = true`, `codegen-units = 1`, `strip = true`) and `wasm-bindgen --target web`:

| Artifact | Size | Contents |
| --- | --- | --- |
| `antelope_light_wasm_bg.wasm` (raw) | **`1,005.1 KiB`** (`1,029,254 B`) | Full Savanna BFT + BLS12-381 + ECDSA K1/R1/WA/Ed25519 + FIPS 204 `ML-DSA-87` + RFC 8554 `LMS`/`HSS` + Savanna Merkle + Spring v8 framing |
| `antelope_light_wasm_bg.wasm` (gzip -9) | **`354.8 KiB`** (`363,265 B`) | Over-the-wire browser transfer footprint |
| `unsafe` blocks | **`0`** | Workspace-wide `unsafe_code = "deny"` |

### Measured Browser WASM Verification Latency (Chromium)

Measured directly inside headless Chromium running `antelope-light-wasm` (`wasm-release`) against real Telos Testnet Savanna blocks (`telos_savanna_v8.json`) and deterministic Track P1 / action proof fixtures:

| Operation | Measured Latency | Notes |
| --- | --- | --- |
| WASM module load & instantiation | **`~15 ms`** | Cold fetch + `WebAssembly.instantiateStreaming` (`354.8 KiB` gzipped) |
| Full Savanna block verify (`applyHeaderAndExtensionsBytes`) | **`~8.9–10.4 ms` / block** | Real 21-finalizer BLS12-381 `_NUL_` pairing + secp256k1 producer recovery + two-chain LIB advancement (`16` blocks in `~143–166 ms`) |
| Portable checkpoint resume (`fromBootstrapJson`) | **`~5.0 ms`** | Restores head, active/pending finalizer policies, and `FinalityCore` |
| Two-step `SavannaActionProof` verify | **`~0.1–0.5 ms`** | Full `Receipt -> bit_floor Merkle -> FinalityLeafNode -> validation_tree -> finality_mroot` |
| Track P1 `ML-DSA-87` PQ QC (3-of-4, FIPS 204) | **`~5.6–6.8 ms` / block** | Warm stateful replay advancing LIB (`~13 ms` cold standalone) |
| Track P1 `LMS` PQ QC (2-of-3, RFC 8554 SHA-256) | **`~1.1–1.4 ms`** | Pure hash-based verification (zero elliptic curves, zero lattices) |

---

## Trust model

The light client verifies everything *after* its starting checkpoint: block headers, producer signatures, BLS12-381 QCs, policy transitions, LIB advancement and action inclusion proofs. It cannot verify the checkpoint itself, so every result is only as trustworthy as that checkpoint:

- **Pinned anchor (recommended):** `bootstrapFromNode({ trustedAnchor: { blockId, stateDigest, chainId? } })` fetches the checkpoint from the RPC and rejects it unless both the block ID and the canonical state digest (`computeBootstrapStateDigest`) match the pin. The block ID alone binds only the header; the state digest also binds the finality core and the active/pending finalizer and proposer policies. Obtain the pin from a channel you already trust (your own node, a checkpoint shipped with your application), never from the endpoint being verified.
- **Caller-supplied checkpoint:** snapshot prefixes, `fromBootstrapJson` and `fromClient` trust whatever checkpoint you pass in.
- **Server-trusted (development only):** `bootstrapFromNode({ trustServerBootstrap: true })` trusts the RPC server being verified for the checkpoint; a malicious or intercepted server can feed a fake chain.

`bootstrapFromNode` refuses to run unless exactly one of `trustedAnchor` or `trustServerBootstrap: true` is given.

Action proofs are bound to the action the caller asked about: `verifyActionProof` requires exactly one of `receiptDigest` or `actionIndex`, and checks the verified result against it. The Savanna `bit_floor` action Merkle proof does not authenticate the leaf count, so callers that act on value should bind by `receiptDigest`.

An action proof proves that `receipt_digest` is a leaf of the `action_mroot` committed by the proof's finality leaf, and that this finality leaf is in the BLS-certified `finality_mroot`. With `requireFinalized` (the default), the block is also final. `verifyActionProof` also checks that the response's envelope fields (`block_num`, `block_id`, `action_mroot`, `finality_mroot`, `receipt_digest`, `leaf_index`, `leaf_count`) equal what it verified. Everything else in a `get_action_proof` response is the node's word:

- **Action details.** The `action`, `return_value` and `receipt` fields are not part of `SavannaActionProof`, and neither verifier checks them. On Savanna, `receipt_digest` is Spring's `action_trace::digest_savanna`: a SHA-256 over the receipt's `receiver` and `recv_sequence`, the action's `account` and `name`, the receipt's `act_digest`, and a hash of the receipt's sequence fields. To trust the details, recompute that digest from the returned `receipt` and `action` and compare it with the verified `receipt_digest`. Then check that `act_digest` is the digest of the returned action and return value. When the chain adds a receipt extension, the leaf also commits to that extension, which the response does not include, so the details cannot be checked from the response alone.
- **Filters and `details_omitted`.** Which occurrence a filter returned, and whether the block's details were complete, are not proven. A node can return a different matching action, leave one out, or report `details_omitted: false` for a block it did not fully cache. No match, error `3990001`, or a missing `details_omitted` field (older nodes, including antelope-node builds from before the field existed) is not evidence that the action does not exist. To prove a specific action, request it by `receiptDigest`.
- **Large actions.** An action whose data and return value together exceed 64 KiB, such as a `setcode` that uploads a large contract, keeps its leaf in the proof, but the node never caches its details. Prove it by `receiptDigest` or `actionIndex`, fetch the action body elsewhere, and check it against the leaf as above.

See the package [README](../packages/antelope-light-client/README.md#trust-model) for code examples.

---

## Two-Step Savanna Action Proof Chain

In Antelope Spring's Savanna consensus, `block_header.action_mroot` is **not** the current block's action-receipt root — it carries `finality_mroot_claim`, which is the cumulative `validation_tree.root()` up through `FinalityExtension.qc_claim.block_num`. Consequently, proving that an action receipt occurred in a finalized Savanna block requires a **two-step proof** (`SavannaActionProof`):

```mermaid
flowchart LR
  R["1. Savanna action leaf digest<br/>(action_trace::digest_savanna)"] --> M["2. Savanna bit_floor<br/>Merkle Inclusion Proof"]
  M --> AM["3. Per-Block action_mroot<br/>(authenticated)"]
  AM --> FL["4. FinalityLeafNode<br/>(block_num, timestamps,<br/>strong_digest, action_mroot)"]
  PV["pre_validation_tree<br/>(frontier before block N)"] --> VT["IncrementalMerkleTree<br/>.append(leaf_digest)"]
  FL --> VT
  VT --> FM["5. BLS-Certified finality_mroot<br/>(header.action_mroot on block N+1+)"]
```

When `SavannaLightClient.verifyFinalizedActionProofJson(proofJson, requireFinalized)` runs inside WASM:

1. **Finality gate:** If `requireFinalized` is `true` (default), rejects any block where `block_num > last_irreversible_block_num`.
2. **Self-verified anchor lookup:** Looks up the client's own previously verified `(block_id, timestamp, parent_timestamp, strong_digest)` for `block_num` and the BLS-certified `finality_mroot_claim` recorded when a subsequent block's verified QC claimed `block_num` (the proof server's claimed roots are never trusted).
3. **Step 2 (`FinalityLeafNode -> validation_tree -> finality_mroot`):** Verifies `finality_leaf` matches the client's verified block metadata and `strong_digest`, appends `finality_leaf.digest()` onto `pre_validation_tree`, and asserts the resulting root equals the BLS-certified `finality_mroot_claim` bit-for-bit.
4. **Step 1 (`receipt_digest -> action_mroot`):** Verifies the Savanna `bit_floor` `SavannaMerkleProof` linking `receipt_digest` into the now-authenticated `finality_leaf.action_mroot`.

Tampering with a single bit in `receipt_digest`, `finality_leaf`, or `pre_validation_tree` fails closed inside WASM without mutating client state.

---

## TypeScript / ESM SDK (`@eosrio/antelope-light-client`)

The TypeScript package lives under [`packages/antelope-light-client/`](../packages/antelope-light-client/README.md) and wraps the compiled WASM bindings for Browser ESM, Node.js, and Bun.

### Build & Test Locally

```bash
cd packages/antelope-light-client
bun run build:wasm
bun test ./tests/light-client.test.ts
```

### Quick Usage Example (`AntelopeRpcLightSync`)

```ts
import {
  initLightClientWasm,
  AntelopeRpcLightSync,
} from "@eosrio/antelope-light-client";

// 1. Initialize the compiled pure-Rust WASM verifier once
await initLightClientWasm();

// 2. Bootstrap from an antelope-node endpoint, pinned to a checkpoint you already trust
//    (see "Trust model"; the pin never comes from the endpoint being verified)
const sync = await AntelopeRpcLightSync.bootstrapFromNode({
  rpcUrl: "http://127.0.0.1:8888",
  trustedAnchor, // { chainId?, blockId, stateDigest }
});

// 3. Verify every header, producer ECDSA sig, and BLS12-381 QC locally up to head
const result = await sync.syncToHead();
console.log("Verified blocks:", result.applied.length);
console.log("Verified head:", result.status.head_block_num);
console.log("Verified LIB:", result.status.last_irreversible_block_num);

// 4. Fetch & cryptographically verify a finalized action receipt proof, bound to the
//    receipt you expect (throws LightClientBindingError if the server proves another action)
const verified = await sync.verifyActionProof({
  blockNumOrId: expectedBlockNum,
  receiptDigest: expectedReceiptDigest, // or `actionIndex`; exactly one is required
  requireFinalized: true,
});
console.log("Proven receipt:", verified.receipt_digest, "action_mroot:", verified.action_mroot);

// 5. Persist compact checkpoint for instant browser reload resume
const checkpointJson = sync.client.exportBootstrapJson();
```

Stock Spring `nodeos` endpoints are also supported by bootstrapping from a Spring v8 snapshot prefix (`SavannaLightClient.fromSnapshotV8Prefix(prefixBytes, "500ms")`) or saved checkpoint JSON (`fromBootstrapJson`) and syncing headers via `/v1/chain/get_block_header` (`include_extensions: true`) with automatic fallback to `/v1/chain/get_raw_block`.

---

## `antelope-node` Light-Proof HTTP Endpoints

`antelope-node` exposes three lock-minimal HTTP routes powered by a bounded, fork-switch-safe `LightProofCache` (`512` recent blocks) on `RuntimeBlockProvider` with **zero consensus writer-thread roundtrips**:

| Route | Method | Request Body | Purpose |
| --- | --- | --- | --- |
| `/v1/chain/get_block_header` | `POST` | `{"block_num_or_id": "<num-or-id>", "include_extensions": true}` | Compact `signed_block_header` + `block_extensions` (carrying the BLS12-381 QC) without transaction bodies. |
| `/v1/chain/get_light_bootstrap` | `GET` / `POST` | Empty (latest finalized LIB if cached else head), `{"block_num_or_id": ...}`, or `{"blocks_behind_head": 12}` | Returns `LightBootstrapResponse` (`chain_id`, `block_num`, `block_id`, `last_irreversible_block_num`, `timing_spec`, and `bootstrap`) directly consumable by `SavannaLightClient.fromBootstrapJson`. |
| `/v1/chain/get_action_proof` | `POST` | `{"block_num_or_id": "<num-or-id>", "action_index": 0}` or `{"block_num_or_id": "<num-or-id>", "receipt_digest": "<64-hex>"}` | Returns `ActionProofResponse` (`finality_leaf`, `pre_validation_tree`, `receipt_digest`, `action_proof`, `action_mroot`, `finality_mroot`) directly verifiable by `verifyFinalizedActionProofJson`. |

See [APIs, SHiP v1 & Operator Monitor](./apis-and-monitoring.md) for the full Chain API route table.

---

## Interactive Browser Verifier (`tools/light-client-demo/`)

The zero-dependency browser verifier is published with this documentation portal at [`light-client-demo/index.html`](light-client-demo/index.html) and includes four interactive views:

1. **Offline Savanna Replay & 21-Finalizer Quorum Matrix:** Bootstraps the real 16-block `telos-testnet` Spring v8 fixture (`#458,493,547 -> #458,493,563`, LIB `#458,493,545 -> #458,493,561`), measures real per-block WASM BLS12-381 pairing + ECDSA latency, renders the live 21-finalizer quorum matrix with `PUB_BLS_...` key inspection, and supports live checkpoint export & resume (`exportBootstrapJson`).
2. **Adversarial Tamper Lab:** Executes live one-click cryptographic attacks inside WASM (*Flip 1 Bit in BLS12-381 QC*, *Swap QC From Another Block*, *Forge Producer ECDSA Sig*, *Wrong Timing Spec 200ms vs 500ms*, *Tamper Action Receipt Digest*, and *Reject Legacy Spring v7 Snapshot*), showing the verbatim WASM error and proving client head/LIB state remains uncorrupted.
3. **Action Inclusion & Track P1 Post-Quantum (`ML-DSA-87` + `LMS`):** Interactive two-step `SavannaActionProof` verifier over 5 block receipts plus live Track P1 FIPS 204 `ML-DSA-87` (3-of-4 quorum + 4-block stateful LIB progression) and RFC 8554 `LMS` (2-of-3 pure SHA-256 hash-based quorum) verification & tamper tests in WASM.
4. **Live CORS RPC Mode:** Connects to any CORS-enabled `antelope-node` (auto-bootstrap via `/v1/chain/get_light_bootstrap`, live header sync via `/v1/chain/get_block_header` with `/v1/chain/get_raw_block` fallback, and on-demand `/v1/chain/get_action_proof` verification) or stock Spring `nodeos` (via 2 MiB v8 snapshot prefix upload or pasted bootstrap JSON).

### Subscribe to finalized headers

The node exposes `GET /v1/chain/light_stream` as a WebSocket upgrade on its chain HTTP listener. Operators can publish that route over WSS with their existing HTTPS reverse proxy. Enable HTTP/1.1 upgrade forwarding on this path and allow long-lived connections. The optional WebTransport listener uses a separate UDP port. It can use a browser-trusted certificate or opt in to self-signed certificates advertised by a browser-trusted HTTPS discovery endpoint.

A client with a trusted block at height `H` requests `/v1/chain/light_stream?from=H+1` (substitute the decimal height). The node replays available finalized headers in order and then pushes new ones as finality advances. If the requested height is up to 1,000 blocks ahead of this operator, the subscription waits for it. Larger jumps are rejected. WebSocket clients answer protocol pings automatically. Idle connections expire so their slots can be reused. During a large WebSocket replay the node closes in bounded batches so the browser can apply queued headers and reconnect at its verified cursor. A WebSocket message contains one JSON object. WebTransport uses the same objects as newline-delimited JSON on a server-initiated unidirectional stream.

| Frame type | Payload |
| --- | --- |
| `bootstrap` | `data` contains a `get_light_bootstrap` response when the subscriber omitted `from`. Its origin must be trusted independently before importing it. |
| `header` | `data` contains the compact `get_block_header` response including extensions. Pass it to `applyRpcBlockJson` to check the header and any attached quorum certificate. |
| `error` | `error` describes a stream failure, such as a requested header the node cannot supply. Resume from the client's last verified height using a source that retains the required history. |

SDK callers using `followLightStream` can set `LightStreamSource.webTransportDiscoveryUrl` to opt in to certificate discovery. The URL must use CA-trusted HTTPS and the configured WebTransport hostname (the port may differ). If WebTransport fails before opening and the attempt has not been canceled, the SDK fetches discovery without redirects, credentials, or cache reuse. The `webtransport_url` in the response must match the configured endpoint before adding `from`, and `webtransport_certificate_sha256` must be the lowercase 64-character SHA-256 hex digest of the active leaf certificate (or `null` when no pin is advertised). A valid digest authorizes one pinned connection attempt; the SDK does not keep pins across reconnects. Sources without this option keep their existing transport behavior.

The Alcor demo uses EOS Rio’s push stream. On startup it reads `/v1/chain/get_light_stream_info` at `light.alcor-test.eosrio.io` and tries the advertised WebTransport endpoint. It uses WebSocket on the same host if discovery or WebTransport is unavailable. **Connection settings** also accepts custom operators or the public Spring RPC. A browser worker verifies signed headers in order. Pause, Resume, and Verify next block retain that worker’s verified position.

The timeline starts at the selected checkpoint. Its marker tracks the locally verified height and its endpoint is a timestamped sample of the Alcor network head. During historical streaming replay the reference refreshes at most once a minute. **Refresh sample** updates it on demand. The Live indicator uses the time in the signed header and recent stream activity. While catching up, the page shows the remaining blocks and estimates time to the sampled height from measured verification speed. Signed block times are displayed in UTC.

### Alcor Testnet starting points

**Verified replay** is the default. Each fresh tab loads bundled block `6938072` (ID `0069ddd8831daf3d01f4a8f45aac950cbe330e692c12e50bf456ffa6e0a471a2`, signed at `2026-12-11T09:36:42.200Z`). The verifier derived this state by applying 43,218 consecutive signed headers from the previous EOS Rio checkpoint at `6894854`. Its block ID matched EOS Rio and Alcor Spring, and the reimported state verified the following two headers, including a nine-signer strong quorum certificate for the checkpoint. The bundled envelope’s SHA-256 digest is `b1fc87bb60f344896b95e0bf220d389fd6753e7ac298d78bf85c7602d2c81920`. The worker checks this digest and the Alcor chain ID before importing the checkpoint.

**Start near live** offers an explicit choice to trust a recent EOS Rio snapshot. The worker obtains the irreversible heights reported by EOS Rio and the independent Alcor Spring RPC. It requests the snapshot and the independent block at the lower height and checks their chain context, block ID and timing.

Before accepting the snapshot, the browser compares the active policy imported by WebAssembly with `https://api.acc.alcor.exchange/v1/chain/get_finalizer_info`. It checks the policy generation, quorum threshold and every public key, weight and description in order. The timeline shows the number of matching keys and the policy generation at startup. The RPC returns the current policy, so a rotation can cause a temporary mismatch. Missing data, duplicate keys or a mismatch stop startup. Retry or choose **Use verified replay** to return to the bundled checkpoint.

The check corroborates the active policy only. The browser still trusts EOS Rio for the remaining snapshot state, including pending policy changes, and skips earlier history. Verification starts with the next signed header.

To refresh the anchor, obtain a new finalized bootstrap envelope from a trusted Alcor operator. Independently compare its chain and block IDs with the public chain, verify the next signed block with the WASM client, then update the fixture, its digest in `alcor-worker.js`, and this record together.

### Build & Serve Locally

```bash
# 1. Install wasm32 target and wasm-bindgen CLI matching Cargo.lock (0.2.130)
rustup target add wasm32-unknown-unknown
cargo install --locked wasm-bindgen-cli --version 0.2.130

# 2. Build the WebAssembly bundle into tools/light-client-demo/wasm/
python3 tools/light-client-demo/build-demo-wasm.py

# 3. Serve locally (or build the full docs portal with python3 tools/build-docs.py --out _site --check)
python3 -m http.server 8088 --directory tools/light-client-demo
```

For native P2P light-client benchmarks across Vaulta Mainnet, Telos Mainnet, and Telos Testnet, see the [Phase 1 Savanna Light Client Report](./research/phase1-light-client.md).
