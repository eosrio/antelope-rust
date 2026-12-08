# `@eosrio/antelope-light-client`

Zero-trust WebAssembly **Savanna BFT** and **Track P1 Post-Quantum (`ML-DSA-87` / `LMS` / `HSS`)** light client and two-step `action_mroot` Merkle inclusion proof verifier for Antelope blockchains (Vaulta/EOS, Telos, Jungle4, WAX, Alcor).

Backed by the pure-Rust `antelope-light-wasm` crate (`crates/tools/antelope-light-wasm`), verifying every block header, producer ECDSA signature, dual-policy BLS12-381 Quorum Certificate, proposer/finalizer policy transition, two-chain LIB advancement, and action receipt inclusion proof locally inside WebAssembly with zero runtime dependencies.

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

// Bootstraps from /v1/chain/get_light_bootstrap (auto-initializes WASM)
const sync = await AntelopeRpcLightSync.bootstrapFromNode({
  rpcUrl: "https://your-antelope-node.example",
  blocksBehindHead: 16,
});

// Syncs and cryptographically verifies every header + BLS12-381 QC to head
const { applied, status } = await sync.syncToHead();
console.log(
  `Verified ${applied.length} blocks; LIB=#${status.last_irreversible_block_num}`,
);

// Trustless two-step Savanna action inclusion proof verification in WASM
const verified = await sync.verifyActionProof({
  blockNumOrId: status.last_irreversible_block_num,
  actionIndex: 0,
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
