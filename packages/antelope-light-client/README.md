# `@eosrio/antelope-light-client`

WebAssembly **Savanna BFT** and **Track P1 Post-Quantum (`ML-DSA-87` / `LMS` / `HSS`)** light client and two-step `action_mroot` Merkle inclusion proof verifier for Antelope blockchains (Vaulta/EOS, Telos, Jungle4, WAX, Alcor).

Backed by the pure-Rust `antelope-light-wasm` crate (`crates/tools/antelope-light-wasm`), verifying every block header, producer ECDSA signature, dual-policy BLS12-381 Quorum Certificate, proposer/finalizer policy transition, two-chain LIB advancement, and action receipt inclusion proof locally inside WebAssembly with zero runtime dependencies.

## Trust model

The light client verifies everything *after* its starting checkpoint: block headers, producer signatures, BLS12-381 QCs, policy transitions, LIB advancement and action inclusion proofs. It cannot verify the checkpoint itself. Every result is only as trustworthy as that checkpoint, so where it comes from matters:

| Bootstrap | Trust anchor | `sync.bootstrapTrust` |
| --- | --- | --- |
| `bootstrapFromNode({ trustedAnchor })` | Checkpoint fetched from the RPC and rejected unless its block ID and canonical state digest match a pin you supply | `"pinned-anchor"` |
| `fromSnapshotV8Prefix` / `fromSnapshotV8Section` / `fromBootstrapJson` / `fromClient` | The snapshot, checkpoint or client you pass in | `"caller-supplied"` |
| `bootstrapFromNode({ trustServerBootstrap: true })` | **The RPC server you are verifying.** A malicious or intercepted server can feed you a fake chain. Convenience/development only. | `"server-trusted"` |

`bootstrapFromNode` refuses to run unless you pass exactly one of `trustedAnchor` or `trustServerBootstrap: true`.

Get the pin from a channel you already trust (your own node, a checkpoint shipped with your app or release), never from the RPC endpoint being verified:

```ts
import { computeBootstrapStateDigest } from "@eosrio/antelope-light-client";

// `trustedCheckpoint` = a get_light_bootstrap response or SavannaBootstrapState from a trusted source.
const trustedAnchor = {
  chainId: trustedCheckpoint.chain_id,
  blockId: trustedCheckpoint.block_id,
  stateDigest: await computeBootstrapStateDigest(trustedCheckpoint),
};
```

The block ID alone binds only the header; `stateDigest` also binds the finality core and the active/pending finalizer and proposer policies. Timing parameters are not part of the pin, so pass `timingSpec` explicitly when you do not want to take them from the server.

## Build WASM & Run Tests

```bash
cd packages/antelope-light-client
bun run build:wasm
bun run typecheck
bun test ./tests/light-client.test.ts
```

`scripts/build-wasm.mjs` compiles `antelope-light-wasm` using `CARGO_TARGET_DIR` inside `os.tmpdir()/antelope-p7-wasm` and emits both:

- `dist/web/` (`wasm-bindgen --target web` for Browser ESM, Node.js, and Bun)
- `dist/node/` (`wasm-bindgen --target nodejs` for CommonJS/Node.js)

## Quick Start

### 1. Fast Mode (`antelope-node` RPC)

```ts
import { AntelopeRpcLightSync } from "@eosrio/antelope-light-client";

// Fetches /v1/chain/get_light_bootstrap for the pinned block and rejects it unless it
// matches the pin (auto-initializes WASM). See "Trust model" above.
const sync = await AntelopeRpcLightSync.bootstrapFromNode({
  rpcUrl: "https://your-antelope-node.example",
  trustedAnchor, // { chainId?, blockId, stateDigest } from a source you trust
});

// Syncs and cryptographically verifies every header + BLS12-381 QC to head
const { applied, status } = await sync.syncToHead();
console.log(
  `Verified ${applied.length} blocks; LIB=#${status.last_irreversible_block_num}`,
);

// Two-step Savanna action inclusion proof, verified in WASM against the client's own
// verified headers and bound to the request: throws LightClientBindingError if the server
// proves a different block or action. Bind value-bearing checks to the receipt digest you
// expect (the Merkle proof does not authenticate the tree size, so an index alone is weaker).
const verified = await sync.verifyActionProof({
  blockNumOrId: expectedBlockNum,
  receiptDigest: expectedReceiptDigest, // or `actionIndex`; exactly one is required
});
console.log("Finalized action receipt verified:", verified.receipt_digest);

// Persist compact checkpoint for instant reload later
const checkpointJson = sync.exportBootstrapJson();
sync.free();
```

### 2. Stock Spring `nodeos` Mode (Snapshot v8 Prefix + Checkpoint Resume)

```ts
import {
  initLightClientWasm,
  AntelopeRpcLightSync,
} from "@eosrio/antelope-light-client";

await initLightClientWasm();

const sync = AntelopeRpcLightSync.fromSnapshotV8Prefix({
  rpcUrl: "https://your-spring-nodeos.example",
  snapshotPrefixBytes, // leading bytes of an uncompressed Spring v8 snapshot
  timingSpec: "telos-testnet", // or "500ms", "200ms", "alcor", or { block_interval_ms, blocks_per_round }
});

// Automatically falls back from /v1/chain/get_block_header to /v1/chain/get_raw_block
await sync.syncToHead();
sync.free();
```

### 3. Direct Savanna & Track P1 Post-Quantum Verification

```ts
import {
  initLightClientWasm,
  SavannaLightClient,
  PqSavannaLightClient,
  verifyBlsQc,
  verifyPqQc,
  computeActionMroot,
  generateActionInclusionProof,
  verifyActionInclusion,
  verifySavannaActionProofStandalone,
} from "@eosrio/antelope-light-client";

await initLightClientWasm();

const client = SavannaLightClient.fromBootstrapJson(checkpointJson, "500ms");
const summary = client.applyHeaderAndExtensionsBytes(sbhBytes, bextBytes);
client.free();

// Track P1 Post-Quantum (ML-DSA-87 / LMS / HSS)
const pqClient = PqSavannaLightClient.fromGenesis(pqGenesisInput);
const pqOut = pqClient.applyPqBlock(pqBlockInput);
pqClient.free();
```

## License

MIT

### Follow signed headers over a push connection

Import the standalone browser module from `@eosrio/antelope-light-client/stream`. Supply a client initialized from a trusted checkpoint and an operator's full endpoint URL.

```ts
import { followLightStream } from "@eosrio/antelope-light-client/stream";

const stream = followLightStream({
  sources: [{ url: "wss://operator.example/v1/chain/light_stream" }],
  getHead: () => client.status().head_block_num,
  applyHeader: (header) => client.applyRpcBlockJson(header),
  onVerified: (summary) => console.log(summary.block_num, summary.block_id),
});
// Call stream.close() when leaving the view.
```

Each operator streams consecutive headers starting at the local head plus one. List multiple operators to receive redundant streams. The verifier handles each new height once. A disconnect resumes at the last verified height with bounded backoff. A rejected header, gap or terminal server error marks that source `unavailable`; other sources continue. Use `onStatus(source, state, detail)` for connection status. When a source is behind the serving node’s retained history, an operator with the necessary historical blocks can serve the missing segment from the existing checkpoint.

A source may also specify `webTransportUrl` (an HTTPS URL). The client tries WebTransport first and falls back to the same operator’s WebSocket after connection failure. For WebTransport only, set `transport: "webtransport"` and supply the HTTPS endpoint as `url`. WebSocket uses one UTF-8 JSON text message per frame. WebTransport uses newline-delimited UTF-8 JSON over one server-initiated unidirectional stream. Header frames carry `{type:"header",data:…}` with the full `get_block_header` response including extensions. Optional `{type:"bootstrap",data:…}` frames are advisory and only delivered to `onBootstrap`. A terminal error uses `{type:"error",error:"…"}`.
