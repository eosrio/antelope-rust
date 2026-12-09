import { beforeAll, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  AntelopeRpcLightSync,
  LightClientError,
  PqSavannaLightClient,
  SavannaLightClient,
  computeActionMroot,
  extractSnapshotV8BlockStateSection,
  generateActionInclusionProof,
  initLightClientWasm,
  isLightClientWasmInitialized,
  verifyActionInclusion,
  verifyBlsQc,
  verifyPqQc,
  verifySavannaActionProofStandalone,
  wasmVersion,
  type ActionProofResponse,
  type ChainInfoResponse,
  type FetchLike,
  type LightBootstrapResponse,
  type PqBlockInput,
  type PqGenesisInput,
  type SavannaActionProofContext,
  type StandaloneBlsQcRequest,
  type StandalonePqQcRequest,
} from "../src/index.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

const TELOS_FIXTURE_PATH = resolve(
  __dirname,
  "../../../crates/core/antelope-finality/tests/fixtures/telos_testnet_savanna_v8.json",
);
const P7_VECTORS_PATH = resolve(__dirname, "fixtures/savanna_p7_vectors.json");

interface TelosFixtureBlock {
  block_num: number;
  producer: string;
  expected_block_id: string;
  signed_block_header_hex: string;
  block_extensions_hex: string;
}

interface TelosSavannaFixture {
  network: string;
  snapshot_version: number;
  snapshot_block_num: number;
  snapshot_block_state_v8_hex: string;
  blocks: TelosFixtureBlock[];
}

interface P7VectorsFixture {
  mldsa87: {
    genesis: PqGenesisInput;
    blocks: PqBlockInput[];
    standalone_qc: StandalonePqQcRequest;
  };
  lms: {
    standalone_qc: StandalonePqQcRequest;
  };
  bls_standalone_qc: StandaloneBlsQcRequest;
  rpc_e2e: {
    chain_info: ChainInfoResponse;
    light_bootstrap: LightBootstrapResponse;
    headers: Record<string, Record<string, unknown>>;
    raw_blocks: Record<string, Record<string, unknown>>;
    raw_block_hex: Record<string, string>;
    action_proof_102: ActionProofResponse;
    action_proof_103: ActionProofResponse;
  };
}

const telosFixture = JSON.parse(readFileSync(TELOS_FIXTURE_PATH, "utf8")) as TelosSavannaFixture;
const p7Vectors = JSON.parse(readFileSync(P7_VECTORS_PATH, "utf8")) as P7VectorsFixture;

const SPRING_SNAPSHOT_MAGIC = 0x30510550;
const SPRING_SNAPSHOT_FORMAT_VERSION = 1;
const SPRING_SNAPSHOT_VERSION_V8 = 8;

function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) {
    throw new Error(`odd hex length: ${hex.length}`);
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function flipHexByte(hex: string, byteIndex: number, mask = 0x01): string {
  const bytes = hexToBytes(hex);
  const current = bytes[byteIndex];
  if (current === undefined) {
    throw new Error(`byteIndex ${byteIndex} out of bounds for ${bytes.length} bytes`);
  }
  bytes[byteIndex] = current ^ mask;
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function concatBytes(...chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((sum, c) => sum + c.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

function u32le(n: number): Uint8Array {
  const buf = new Uint8Array(4);
  new DataView(buf.buffer).setUint32(0, n, true);
  return buf;
}

function u64le(n: number): Uint8Array {
  const buf = new Uint8Array(8);
  new DataView(buf.buffer).setBigUint64(0, BigInt(n), true);
  return buf;
}

function buildSnapshotPrefix(version: number, blockStateSection: Uint8Array): Uint8Array {
  const enc = new TextEncoder();
  const hdrName = enc.encode("eosio::chain::chain_snapshot_header");
  const hdrSize = 8 + hdrName.length + 1 + 4;
  const bsName = enc.encode("eosio::chain::block_state");
  const bsSize = 8 + bsName.length + 1 + blockStateSection.length;

  return concatBytes(
    u32le(SPRING_SNAPSHOT_MAGIC),
    u32le(SPRING_SNAPSHOT_FORMAT_VERSION),
    u64le(hdrSize),
    u64le(1),
    hdrName,
    new Uint8Array([0]),
    u32le(version),
    u64le(bsSize),
    u64le(1),
    bsName,
    new Uint8Array([0]),
    blockStateSection,
  );
}

beforeAll(async () => {
  await initLightClientWasm();
});

describe("antelope-light-wasm real WASM runtime", () => {
  test("initializes WASM cleanly and reports crate version", () => {
    expect(isLightClientWasmInitialized()).toBe(true);
    expect(wasmVersion()).toBe("0.1.0-beta.6");
  });

  // (a) Real 16-block telos-testnet Savanna v8 fixture
  test("verifies real 16-block telos-testnet Savanna v8 chain, v8/v7 framing, LIB advance, and mid-stream resume", () => {
    const sectionBytes = hexToBytes(telosFixture.snapshot_block_state_v8_hex);
    const v8Prefix = buildSnapshotPrefix(SPRING_SNAPSHOT_VERSION_V8, sectionBytes);
    const v7Prefix = buildSnapshotPrefix(7, sectionBytes);

    // 1. v8 framing extraction matches exact block_state section; v7 is explicitly rejected.
    const extracted = extractSnapshotV8BlockStateSection(v8Prefix);
    expect(extracted).toEqual(sectionBytes);
    expect(() => extractSnapshotV8BlockStateSection(v7Prefix)).toThrow(/v7/i);
    expect(() => SavannaLightClient.fromSnapshotV8Prefix(v7Prefix, "telos-testnet")).toThrow(/v7/i);

    // 2. Bootstrap directly from v8 snapshot prefix and verify initial policy & LIB.
    const client = SavannaLightClient.fromSnapshotV8Prefix(v8Prefix, "telos-testnet");
    try {
      const initial = client.status();
      expect(initial.head_block_num).toBe(458_493_547);
      expect(initial.last_irreversible_block_num).toBe(458_493_545);
      expect(initial.block_interval_ms).toBe(500);
      expect(initial.blocks_per_round).toBe(12);
      expect(initial.active_finalizer_policy.finalizers).toHaveLength(21);
      expect(initial.active_finalizer_policy.threshold).toBe(15);

      // 3. Replay first 8 real Telos blocks (458,493,548 .. 458,493,555).
      for (const blk of telosFixture.blocks.slice(0, 8)) {
        const sbh = hexToBytes(blk.signed_block_header_hex);
        const bext = hexToBytes(blk.block_extensions_hex);
        const summary = client.applyHeaderAndExtensionsBytes(sbh, bext);
        expect(summary.block_num).toBe(blk.block_num);
        expect(summary.block_id).toBe(blk.expected_block_id);
        expect(summary.producer).toBe(blk.producer);
        expect(summary.qc_verified).toBe(true);
        expect(summary.qc_is_strong).toBe(true);
        expect(summary.qc_strong_signer_indices.length).toBeGreaterThanOrEqual(15);
        expect(summary.lib_advanced).toBe(true);
      }

      // 4. Mid-stream checkpoint export -> fresh client resume for remaining 8 blocks.
      const exportedJson = client.exportBootstrapJson();
      const resumed = SavannaLightClient.fromBootstrapJson(exportedJson, "telos-testnet");
      try {
        expect(resumed.status().head_block_num).toBe(458_493_555);
        expect(resumed.status().last_irreversible_block_num).toBe(458_493_553);

        const producersSeen = new Set<string>();
        for (const blk of telosFixture.blocks.slice(8)) {
          const sbh = hexToBytes(blk.signed_block_header_hex);
          const bext = hexToBytes(blk.block_extensions_hex);
          const summary = resumed.applyHeaderAndExtensionsBytes(sbh, bext);
          expect(summary.block_num).toBe(blk.block_num);
          expect(summary.block_id).toBe(blk.expected_block_id);
          expect(summary.producer).toBe(blk.producer);
          expect(summary.qc_verified).toBe(true);
          expect(summary.qc_is_strong).toBe(true);
          expect(summary.lib_advanced).toBe(true);
          producersSeen.add(summary.producer);
        }

        // Round transition from `telosunlimit` -> `caleosblocks` verified cleanly.
        expect(producersSeen.has("telosunlimit")).toBe(true);
        expect(producersSeen.has("caleosblocks")).toBe(true);

        const finalStatus = resumed.status();
        expect(finalStatus.head_block_num).toBe(458_493_563);
        expect(finalStatus.last_irreversible_block_num).toBe(458_493_561);
        expect(finalStatus.blocks_verified).toBe(8);
        expect(finalStatus.strong_qcs_verified).toBe(8);
        expect(finalStatus.weak_qcs_verified).toBe(0);
        expect(finalStatus.lib_advancements).toBe(8);
      } finally {
        resumed.free();
      }
    } finally {
      client.free();
    }

    // 5. Verify raw `fc::raw` signed_block decoding (`applySignedBlockBytes`) on real empty-tx Telos block #458,493,548.
    const rawBlockClient = SavannaLightClient.fromSnapshotV8Section(sectionBytes, "500ms");
    try {
      const first = telosFixture.blocks[0]!;
      const signedBlockBytes = concatBytes(
        hexToBytes(first.signed_block_header_hex),
        new Uint8Array([0x00]), // 0 transactions (matches transaction_mroot == 00..00)
        hexToBytes(first.block_extensions_hex),
      );
      const out = rawBlockClient.applySignedBlockBytes(signedBlockBytes);
      expect(out.block_num).toBe(first.block_num);
      expect(out.block_id).toBe(first.expected_block_id);
      expect(out.transaction_count).toBe(0);
      expect(out.qc_verified).toBe(true);
    } finally {
      rawBlockClient.free();
    }
  });

  // (b) Adversarial tamper rejections on real Telos blocks + standalone BLS QC check
  test("rejects 1-bit BLS QC flip, cross-block QC swap, producer sig tamper, and wrong 200ms timing atomically", () => {
    const sectionBytes = hexToBytes(telosFixture.snapshot_block_state_v8_hex);
    const first = telosFixture.blocks[0]!;
    const second = telosFixture.blocks[1]!;

    const sbh0 = hexToBytes(first.signed_block_header_hex);
    const bext0 = hexToBytes(first.block_extensions_hex);
    const bext1 = hexToBytes(second.block_extensions_hex);

    // 1. Wrong 200ms timing spec on Telos 500ms chain -> rejected.
    const wrongTimingClient = SavannaLightClient.fromSnapshotV8Section(sectionBytes, "200ms");
    try {
      expect(() => wrongTimingClient.applyHeaderAndExtensionsBytes(sbh0, bext0)).toThrow(
        LightClientError,
      );
      expect(wrongTimingClient.status().blocks_verified).toBe(0);
    } finally {
      wrongTimingClient.free();
    }

    const client = SavannaLightClient.fromSnapshotV8Section(sectionBytes, {
      block_interval_ms: 500,
      blocks_per_round: 12,
    });
    try {
      const beforeStatus = client.status();

      // 2. Flip 1 bit inside the 192-byte BLS12-381 G2 QC signature of block 458,493,548.
      // Layout of bext0: [01 count][03 00 ext_id][cd 01 payload_len][4B block_num][01 has_strong][15 bits][3B mask][00 no_weak][c0 01 192B sig...]
      const badQcBext = new Uint8Array(bext0);
      badQcBext[30] = (badQcBext[30] ?? 0) ^ 0x01;
      expect(() => client.applyHeaderAndExtensionsBytes(sbh0, badQcBext)).toThrow(LightClientError);

      // 3. Cross-block QC swap: apply block 458,493,548 header paired with block 458,493,549's valid QC.
      expect(() => client.applyHeaderAndExtensionsBytes(sbh0, bext1)).toThrow(LightClientError);

      // 4. Flip 1 bit inside the trailing 65-byte K1 producer signature of block 458,493,548.
      const badSigSbh = new Uint8Array(sbh0);
      const sigBytePos = badSigSbh.length - 30;
      badSigSbh[sigBytePos] = (badSigSbh[sigBytePos] ?? 0) ^ 0x01;
      expect(() => client.applyHeaderAndExtensionsBytes(badSigSbh, bext0)).toThrow(LightClientError);

      // 5. Confirm client state remained strictly atomic/unmutated across all rejected attacks.
      expect(client.status()).toEqual(beforeStatus);

      // 6. Genuine unmodified block still verifies and advances cleanly.
      const ok = client.applyHeaderAndExtensionsBytes(sbh0, bext0);
      expect(ok.block_id).toBe(first.expected_block_id);
      expect(client.status().blocks_verified).toBe(1);
      expect(client.status().head_block_num).toBe(first.block_num);
    } finally {
      client.free();
    }

    // 7. Standalone BLS12-381 QC verification + 1-bit signature tamper rejection.
    const blsOk = verifyBlsQc(p7Vectors.bls_standalone_qc);
    expect(blsOk).toEqual({
      valid: true,
      block_num: 101,
      is_strong: true,
      dual_policy: false,
    });

    const badBlsReq: StandaloneBlsQcRequest = structuredClone(p7Vectors.bls_standalone_qc);
    badBlsReq.qc.active_policy_sig.sig[12] = (badBlsReq.qc.active_policy_sig.sig[12] ?? 0) ^ 0x01;
    expect(() => verifyBlsQc(badBlsReq)).toThrow(LightClientError);
  });

  // (c) Direct SavannaMerkleProof + two-step SavannaActionProof verification & tamper rejections
  test("verifies direct SavannaMerkleProof and standalone two-step SavannaActionProof and rejects tampers", () => {
    const receipts = [
      "11".repeat(32),
      "22".repeat(32),
      "33".repeat(32),
      "44".repeat(32),
      "55".repeat(32),
    ];

    const mroot = computeActionMroot(receipts);
    expect(mroot).toHaveLength(64);

    // Every leaf verifies cleanly against its generated proof.
    for (let i = 0; i < receipts.length; i += 1) {
      const proof = generateActionInclusionProof(receipts, i);
      expect(proof.leaf_index).toBe(i);
      expect(proof.leaf_count).toBe(receipts.length);
      expect(verifyActionInclusion(mroot, receipts[i]!, proof)).toBe(true);
    }

    // Direct SavannaMerkleProof tamper checks.
    const proof3 = generateActionInclusionProof(receipts, 3);
    expect(verifyActionInclusion(mroot, receipts[2]!, proof3)).toBe(false);

    const badSiblingProof = structuredClone(proof3);
    badSiblingProof.steps[0]!.sibling = flipHexByte(badSiblingProof.steps[0]!.sibling, 0);
    expect(verifyActionInclusion(mroot, receipts[3]!, badSiblingProof)).toBe(false);

    const badSideProof = structuredClone(proof3);
    badSideProof.steps[0]!.sibling_side =
      badSideProof.steps[0]!.sibling_side === "Left" ? "Right" : "Left";
    expect(verifyActionInclusion(mroot, receipts[3]!, badSideProof)).toBe(false);

    const badIndexProof = structuredClone(proof3);
    badIndexProof.leaf_index = 2;
    expect(verifyActionInclusion(mroot, receipts[3]!, badIndexProof)).toBe(false);

    // Two-step SavannaActionProof standalone verification + tamper rejections.
    const ap = p7Vectors.rpc_e2e.action_proof_102;
    const ctx: SavannaActionProofContext = {
      expected_block_num: ap.finality_leaf.block_num,
      expected_timestamp: ap.finality_leaf.timestamp,
      expected_parent_timestamp: ap.finality_leaf.parent_timestamp,
      expected_strong_digest: ap.finality_leaf.finality_digest,
      claimed_finality_mroot: ap.finality_mroot,
    };

    expect(verifySavannaActionProofStandalone(ctx, ap)).toBe(ap.action_mroot);

    // Tamper 1: wrong receipt digest.
    const badReceiptProof = structuredClone(ap);
    badReceiptProof.receipt_digest = flipHexByte(badReceiptProof.receipt_digest, 15);
    expect(() => verifySavannaActionProofStandalone(ctx, badReceiptProof)).toThrow(LightClientError);

    // Tamper 2: wrong claimed finality_mroot.
    const badMrootCtx: SavannaActionProofContext = {
      ...ctx,
      claimed_finality_mroot: flipHexByte(ctx.claimed_finality_mroot, 7),
    };
    expect(() => verifySavannaActionProofStandalone(badMrootCtx, ap)).toThrow(LightClientError);

    // Tamper 3: wrong strong finality digest binding.
    const badDigestCtx: SavannaActionProofContext = {
      ...ctx,
      expected_strong_digest: flipHexByte(ctx.expected_strong_digest, 3),
    };
    expect(() => verifySavannaActionProofStandalone(badDigestCtx, ap)).toThrow(LightClientError);

    // Tamper 4: wrong block_num binding.
    const badBnCtx: SavannaActionProofContext = {
      ...ctx,
      expected_block_num: ctx.expected_block_num + 1,
    };
    expect(() => verifySavannaActionProofStandalone(badBnCtx, ap)).toThrow(LightClientError);

    // Tamper 5: tampered Merkle sibling step inside action_proof.
    const badStepProof = structuredClone(ap);
    badStepProof.action_proof.steps[0]!.sibling = flipHexByte(
      badStepProof.action_proof.steps[0]!.sibling,
      4,
    );
    expect(() => verifySavannaActionProofStandalone(ctx, badStepProof)).toThrow(LightClientError);
  });

  // (d) Track P1 Post-Quantum (ML-DSA-87 and LMS) verification & tamper rejection in WASM
  test("verifies Track P1 Post-Quantum ML-DSA-87 and LMS QCs & stateful finality in WASM and rejects tampers", () => {
    // 1. Standalone ML-DSA-87 PQ QC verification + 1-bit tamper rejection.
    const mldsaRes = verifyPqQc(p7Vectors.mldsa87.standalone_qc);
    expect(mldsaRes).toEqual({
      valid: true,
      block_num: 10,
      is_strong: true,
      dual_policy: false,
    });

    const badMldsaReq: StandalonePqQcRequest = structuredClone(p7Vectors.mldsa87.standalone_qc);
    const sig0 = badMldsaReq.qc.signatures[0]!.signature;
    if (!("MlDsa87" in sig0)) {
      throw new Error("expected MlDsa87 signature in fixture");
    }
    sig0.MlDsa87[5] = (sig0.MlDsa87[5] ?? 0) ^ 0x01;
    expect(() => verifyPqQc(badMldsaReq)).toThrow(LightClientError);

    // 2. Stateful PqSavannaLightClient verifying 3-of-4 ML-DSA-87 chain + two-chain LIB advance.
    const pqClient = PqSavannaLightClient.fromGenesis(p7Vectors.mldsa87.genesis);
    try {
      expect(pqClient.status().head_block_num).toBe(10);
      expect(pqClient.status().active_policy_finalizer_count).toBe(4);
      expect(pqClient.status().active_policy_threshold).toBe(3);

      // Tampered ML-DSA-87 block 11 must reject without mutating PQ client state.
      const badBlk11 = structuredClone(p7Vectors.mldsa87.blocks[0]!);
      const blkSig0 = badBlk11.qc!.signatures[0]!.signature;
      if (!("MlDsa87" in blkSig0)) {
        throw new Error("expected MlDsa87 signature in block 11");
      }
      blkSig0.MlDsa87[11] = (blkSig0.MlDsa87[11] ?? 0) ^ 0x80;
      expect(() => pqClient.applyPqBlock(badBlk11)).toThrow(LightClientError);
      expect(pqClient.status().head_block_num).toBe(10);
      expect(pqClient.status().blocks_verified).toBe(0);

      // Apply real blocks 11, 12, 13 -> two-chain strong PQ QCs advance LIB 10 -> 11.
      const out11 = pqClient.applyPqBlock(p7Vectors.mldsa87.blocks[0]!);
      expect(out11.block_num).toBe(11);
      expect(out11.qc_verified).toBe(true);

      const out12 = pqClient.applyPqBlock(p7Vectors.mldsa87.blocks[1]!);
      expect(out12.block_num).toBe(12);
      expect(out12.qc_verified).toBe(true);
      expect(out12.new_lib).toBe(10);

      const out13 = pqClient.applyPqBlock(p7Vectors.mldsa87.blocks[2]!);
      expect(out13.block_num).toBe(13);
      expect(out13.qc_verified).toBe(true);
      expect(out13.lib_advanced).toBe(true);
      expect(out13.new_lib).toBe(11);

      const st = pqClient.status();
      expect(st.head_block_num).toBe(13);
      expect(st.last_irreversible_block_num).toBe(11);
      expect(st.blocks_verified).toBe(3);
      expect(st.pq_qcs_verified).toBe(3);
    } finally {
      pqClient.free();
    }

    // 3. Standalone RFC 8554 stateful LMS (pure SHA-256) PQ QC verification + 1-bit tamper rejection.
    const lmsRes = verifyPqQc(p7Vectors.lms.standalone_qc);
    expect(lmsRes).toEqual({
      valid: true,
      block_num: 20,
      is_strong: true,
      dual_policy: false,
    });

    const badLmsReq: StandalonePqQcRequest = structuredClone(p7Vectors.lms.standalone_qc);
    const lmsSig0 = badLmsReq.qc.signatures[0]!.signature;
    if (!("LmsHss" in lmsSig0)) {
      throw new Error("expected LmsHss signature in LMS fixture");
    }
    lmsSig0.LmsHss[10] = (lmsSig0.LmsHss[10] ?? 0) ^ 0x01;
    expect(() => verifyPqQc(badLmsReq)).toThrow(LightClientError);
  });

  // (e) AntelopeRpcLightSync end-to-end tests with mock fetch (fast mode + stock Spring fallback)
  test("AntelopeRpcLightSync fast mode bootstraps, syncs to head, and verifies finalized action proofs locally in WASM", async () => {
    const rpc = p7Vectors.rpc_e2e;
    const calls: { path: string; body: Record<string, unknown> | null }[] = [];
    let tamperNextProof = false;

    const mockFetch: FetchLike = async (input, init) => {
      const url = new URL(String(input));
      const parsedBody =
        typeof init?.body === "string" && init.body.length > 0
          ? (JSON.parse(init.body) as Record<string, unknown>)
          : null;
      calls.push({ path: url.pathname, body: parsedBody });

      if (url.pathname === "/v1/chain/get_light_bootstrap") {
        return new Response(JSON.stringify(rpc.light_bootstrap), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.pathname === "/v1/chain/get_info") {
        return new Response(JSON.stringify(rpc.chain_info), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.pathname === "/v1/chain/get_block_header") {
        expect(parsedBody?.include_extensions).toBe(true);
        const key = String(parsedBody?.block_num_or_id ?? "");
        const hdr = rpc.headers[key];
        if (!hdr) {
          return new Response(JSON.stringify({ message: "unknown block" }), { status: 400 });
        }
        return new Response(JSON.stringify(hdr), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.pathname === "/v1/chain/get_action_proof") {
        const key = String(parsedBody?.block_num_or_id ?? "");
        const proof =
          key === "102"
            ? structuredClone(rpc.action_proof_102)
            : key === "103"
              ? structuredClone(rpc.action_proof_103)
              : null;
        if (!proof) {
          return new Response(JSON.stringify({ message: "unknown proof block" }), { status: 400 });
        }
        if (tamperNextProof) {
          tamperNextProof = false;
          proof.receipt_digest = flipHexByte(proof.receipt_digest, 0);
        }
        return new Response(JSON.stringify(proof), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response("not found", { status: 404 });
    };

    const sync = await AntelopeRpcLightSync.bootstrapFromNode({
      rpcUrl: "https://mock-antelope.invalid/",
      blocksBehindHead: 4,
      fetch: mockFetch,
    });
    try {
      expect(sync.bootstrapResponse?.block_num).toBe(100);
      expect(calls[0]).toEqual({
        path: "/v1/chain/get_light_bootstrap",
        body: { blocks_behind_head: 4 },
      });

      const appliedBlocks: number[] = [];
      const syncRes = await sync.syncToHead({
        onBlock: (s) => {
          appliedBlocks.push(s.block_num);
        },
      });
      expect(appliedBlocks).toEqual([101, 102, 103, 104]);
      expect(syncRes.applied).toHaveLength(4);
      expect(syncRes.remoteHeadBlockNum).toBe(104);
      expect(syncRes.status.head_block_num).toBe(104);
      expect(syncRes.status.last_irreversible_block_num).toBe(102);
      expect(syncRes.status.strong_qcs_verified).toBe(4);

      // Finalized block #102 (102 <= LIB 102) verified end-to-end against WASM BLS-verified headers.
      const verified102 = await sync.verifyActionProof({
        blockNumOrId: 102,
        actionIndex: 3,
      });
      expect(verified102.verified).toBe(true);
      expect(verified102.finalized).toBe(true);
      expect(verified102.block_num).toBe(102);
      expect(verified102.certified_by_block_num).toBe(103);
      expect(verified102.action_mroot).toBe(rpc.action_proof_102.action_mroot);
      expect(verified102.receipt_digest).toBe(rpc.action_proof_102.receipt_digest);
      expect(verified102.leaf_index).toBe(3);
      expect(verified102.leaf_count).toBe(5);
      expect(verified102.proof.block_num).toBe(102);

      // Unfinalized block #103 (103 > LIB 102): rejected when requireFinalized=true, accepted when false.
      await expect(
        sync.verifyActionProof({
          blockNumOrId: 103,
          actionIndex: 1,
          requireFinalized: true,
        }),
      ).rejects.toThrow(/not yet finalized/i);

      const verified103 = await sync.verifyActionProof({
        blockNumOrId: 103,
        actionIndex: 1,
        requireFinalized: false,
      });
      expect(verified103.verified).toBe(true);
      expect(verified103.finalized).toBe(false);
      expect(verified103.certified_by_block_num).toBe(104);

      // Malicious RPC serving tampered action proof is caught locally in WASM.
      tamperNextProof = true;
      await expect(
        sync.verifyActionProof({
          blockNumOrId: 102,
          actionIndex: 3,
        }),
      ).rejects.toThrow(/action proof rejected/i);
    } finally {
      sync.free();
    }
  });

  test("AntelopeRpcLightSync falls back cleanly from get_block_header to JSON and binary get_raw_block (stock Spring nodeos mode)", async () => {
    const rpc = p7Vectors.rpc_e2e;

    // Case 1: get_block_header returns 404 -> falls back to JSON /v1/chain/get_raw_block.
    const pathsJsonMode: string[] = [];
    const mockNodeosJson: FetchLike = async (input, init) => {
      const url = new URL(String(input));
      pathsJsonMode.push(url.pathname);
      if (url.pathname === "/v1/chain/get_info") {
        return new Response(JSON.stringify(rpc.chain_info), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.pathname === "/v1/chain/get_block_header") {
        return new Response("not found", { status: 404 });
      }
      if (url.pathname === "/v1/chain/get_raw_block") {
        const body = JSON.parse(String(init?.body ?? "{}")) as { block_num_or_id: string };
        const raw = rpc.raw_blocks[String(body.block_num_or_id)];
        return new Response(JSON.stringify(raw), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response("not found", { status: 404 });
    };

    const syncJson = AntelopeRpcLightSync.fromBootstrapJson({
      rpcUrl: "https://mock-spring-nodeos.invalid",
      bootstrap: rpc.light_bootstrap,
      timingSpec: rpc.light_bootstrap.timing_spec,
      fetch: mockNodeosJson,
    });
    try {
      const res = await syncJson.syncToHead();
      expect(res.applied).toHaveLength(4);
      expect(res.status.head_block_num).toBe(104);
      expect(res.status.last_irreversible_block_num).toBe(102);
      // get_block_header was attempted once (block 101), then switched cleanly to get_raw_block for 101..104.
      expect(pathsJsonMode.filter((p) => p === "/v1/chain/get_block_header")).toHaveLength(1);
      expect(pathsJsonMode.filter((p) => p === "/v1/chain/get_raw_block")).toHaveLength(4);
    } finally {
      syncJson.free();
    }

    // Case 2: get_block_header omits `block_extensions` (stock nodeos) -> falls back to binary `application/octet-stream` get_raw_block.
    const pathsBinMode: string[] = [];
    const mockNodeosBin: FetchLike = async (input, init) => {
      const url = new URL(String(input));
      pathsBinMode.push(url.pathname);
      if (url.pathname === "/v1/chain/get_info") {
        return new Response(JSON.stringify(rpc.chain_info), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.pathname === "/v1/chain/get_block_header") {
        const body = JSON.parse(String(init?.body ?? "{}")) as { block_num_or_id: string };
        const fullHdr = rpc.headers[String(body.block_num_or_id)]!;
        // Stock nodeos returns signed_block_header without `block_extensions`.
        return new Response(
          JSON.stringify({
            id: fullHdr.id,
            block_num: fullHdr.block_num,
            signed_block_header: fullHdr.signed_block_header,
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (url.pathname === "/v1/chain/get_raw_block") {
        const body = JSON.parse(String(init?.body ?? "{}")) as { block_num_or_id: string };
        const hex = rpc.raw_block_hex[String(body.block_num_or_id)]!;
        const bytes = hexToBytes(hex);
        const bodyBuf = new ArrayBuffer(bytes.byteLength);
        new Uint8Array(bodyBuf).set(bytes);
        return new Response(bodyBuf, {
          status: 200,
          headers: { "content-type": "application/octet-stream" },
        });
      }
      return new Response("not found", { status: 404 });
    };

    const syncBin = AntelopeRpcLightSync.fromBootstrapJson({
      rpcUrl: "https://mock-spring-binary.invalid",
      bootstrap: rpc.light_bootstrap,
      timingSpec: rpc.light_bootstrap.timing_spec,
      fetch: mockNodeosBin,
    });
    try {
      const res = await syncBin.syncToHead();
      expect(res.applied).toHaveLength(4);
      expect(res.status.head_block_num).toBe(104);
      expect(res.status.last_irreversible_block_num).toBe(102);
      expect(pathsBinMode.filter((p) => p === "/v1/chain/get_block_header")).toHaveLength(1);
      expect(pathsBinMode.filter((p) => p === "/v1/chain/get_raw_block")).toHaveLength(4);
    } finally {
      syncBin.free();
    }
  });
});
