import * as wasmModule from "../dist/web/antelope_light_wasm.js";
import type {
  ActionProofResponse,
  AppliedBlockSummary,
  Checksum256Hex,
  LightBootstrapResponse,
  LightClientStatus,
  PqAppliedBlockSummary,
  PqBlockInput,
  PqFinalizerPolicy,
  PqGenesisInput,
  PqLightClientStatus,
  SavannaActionProof,
  SavannaActionProofContext,
  SavannaBootstrapState,
  SavannaMerkleProof,
  StandaloneBlsQcRequest,
  StandalonePqQcRequest,
  StandaloneQcVerifyResult,
  TimingSpecInput,
  VerifiedActionProofSummary,
  WasmInitSource,
} from "./types.js";

/** Error thrown by `@eosrio/antelope-light-client` wrapping WASM or validation failures. */
export class LightClientError extends Error {
  override readonly cause?: unknown;

  constructor(message: string, cause?: unknown) {
    super(message);
    this.name = "LightClientError";
    if (cause !== undefined) {
      this.cause = cause;
    }
  }
}

let wasmInitialized = false;
let initPromise: Promise<void> | null = null;

function isFileRuntime(): boolean {
  return typeof import.meta !== "undefined" && typeof import.meta.url === "string" && import.meta.url.startsWith("file:");
}

function isRemoteOrDataUrl(value: string): boolean {
  return /^(https?|data|blob):/i.test(value);
}

async function readLocalWasmFile(target: string | URL): Promise<Uint8Array> {
  const fsSpecifier = "node:" + "fs/promises";
  const urlSpecifier = "node:" + "url";
  const [{ readFile }, { fileURLToPath }] = (await Promise.all([
    import(/* @vite-ignore */ fsSpecifier),
    import(/* @vite-ignore */ urlSpecifier),
  ])) as [
    { readFile(path: string): Promise<Uint8Array> },
    { fileURLToPath(url: string | URL): string },
  ];

  const fsPath =
    target instanceof URL
      ? fileURLToPath(target)
      : target.startsWith("file://")
        ? fileURLToPath(new URL(target))
        : target;
  const buf = await readFile(fsPath);
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

function ensureInitialized(): void {
  if (!wasmInitialized) {
    throw new LightClientError(
      "antelope-light-wasm is not initialized. Call `await initLightClientWasm()` before using the light client.",
    );
  }
}

function wrapWasmCall<T>(operation: string, fn: () => T): T {
  ensureInitialized();
  try {
    return fn();
  } catch (err) {
    if (err instanceof LightClientError) {
      throw err;
    }
    const detail = err instanceof Error ? err.message : String(err);
    throw new LightClientError(`${operation}: ${detail}`, err);
  }
}

function serializeTimingSpec(timingSpec?: TimingSpecInput): string | undefined {
  if (timingSpec === undefined) {
    return undefined;
  }
  if (typeof timingSpec === "string") {
    return timingSpec;
  }
  return JSON.stringify(timingSpec);
}

function toJsonString(value: string | object): string {
  return typeof value === "string" ? value : JSON.stringify(value);
}

async function sha256Hex(text: string): Promise<Checksum256Hex> {
  const subtle = globalThis.crypto?.subtle;
  if (subtle === undefined) {
    throw new LightClientError(
      "WebCrypto (`globalThis.crypto.subtle`) is required to compute bootstrap state digests",
    );
  }
  const digest = new Uint8Array(await subtle.digest("SHA-256", new TextEncoder().encode(text)));
  return Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Computes the canonical SHA-256 digest of a Savanna bootstrap checkpoint.
 *
 * The checkpoint is first loaded into a `SavannaLightClient` (which validates that
 * `block_id` matches the header) and re-exported, so the digest covers the normalized
 * state the verifier actually uses: header, finality core, active/pending finalizer
 * policies, and proposer policies. Use it to derive the `stateDigest` of a
 * `LightBootstrapTrustAnchor` from a checkpoint obtained through a channel you trust.
 */
export async function computeBootstrapStateDigest(
  bootstrap: string | SavannaBootstrapState | LightBootstrapResponse,
): Promise<Checksum256Hex> {
  const client = SavannaLightClient.fromBootstrapJson(bootstrap);
  try {
    return await client.bootstrapStateDigest();
  } finally {
    client.free();
  }
}

/** Returns `true` once `initLightClientWasm()` has completed successfully. */
export function isLightClientWasmInitialized(): boolean {
  return wasmInitialized;
}

/**
 * Initializes the `antelope-light-wasm` WebAssembly module once across Browser ESM,
 * Node.js, and Bun runtimes. Safe to call multiple times concurrently; subsequent calls
 * resolve immediately once loaded.
 *
 * @param wasmSource Optional `.wasm` URL, local file path (Node/Bun), `Response`,
 *   `BufferSource`, or precompiled `WebAssembly.Module`. Omit to auto-resolve the bundled
 *   `dist/web/antelope_light_wasm_bg.wasm` binary.
 */
export async function initLightClientWasm(wasmSource?: WasmInitSource): Promise<void> {
  if (wasmInitialized) {
    return;
  }
  if (initPromise !== null) {
    return initPromise;
  }

  const runInit = async (): Promise<void> => {
    try {
      let resolved: wasmModule.InitInput | Promise<wasmModule.InitInput> | undefined;

      if (wasmSource === undefined) {
        if (isFileRuntime()) {
          const defaultWasmUrl = new URL("../dist/web/antelope_light_wasm_bg.wasm", import.meta.url);
          resolved = await readLocalWasmFile(defaultWasmUrl);
        }
      } else if (wasmSource instanceof URL && wasmSource.protocol === "file:") {
        resolved = await readLocalWasmFile(wasmSource);
      } else if (typeof wasmSource === "string" && isFileRuntime() && !isRemoteOrDataUrl(wasmSource)) {
        resolved = await readLocalWasmFile(wasmSource);
      } else {
        resolved = wasmSource;
      }

      if (resolved === undefined) {
        await wasmModule.default();
      } else {
        await wasmModule.default({ module_or_path: resolved });
      }
      wasmInitialized = true;
    } catch (err) {
      initPromise = null;
      const detail = err instanceof Error ? err.message : String(err);
      throw new LightClientError(`failed initializing antelope-light-wasm: ${detail}`, err);
    }
  };

  initPromise = runInit();
  return initPromise;
}

/** Returns the compiled `antelope-light-wasm` crate version string. */
export function wasmVersion(): string {
  return wrapWasmCall("wasmVersion", () => wasmModule.version());
}

/**
 * Extracts the raw `eosio::chain::block_state` section payload from an uncompressed
 * Spring v8 portable snapshot (or leading prefix buffer), rejecting v7 and older snapshots.
 */
export function extractSnapshotV8BlockStateSection(snapshotPrefixBytes: Uint8Array): Uint8Array {
  return wrapWasmCall("extractSnapshotV8BlockStateSection", () =>
    wasmModule.extractSnapshotV8BlockStateSection(snapshotPrefixBytes),
  );
}

/** Verifies a standalone BLS12-381 Savanna Quorum Certificate inside WebAssembly. */
export function verifyBlsQc(request: string | StandaloneBlsQcRequest): StandaloneQcVerifyResult {
  return wrapWasmCall("verifyBlsQc", () =>
    JSON.parse(wasmModule.verifyBlsQcJson(toJsonString(request))) as StandaloneQcVerifyResult,
  );
}

/** Verifies a standalone Track P1 Post-Quantum QC (`ML-DSA-87`, `LMS`, `HSS`, or `BLS`) in WASM. */
export function verifyPqQc(request: string | StandalonePqQcRequest): StandaloneQcVerifyResult {
  return wrapWasmCall("verifyPqQc", () =>
    JSON.parse(wasmModule.verifyPqQcJson(toJsonString(request))) as StandaloneQcVerifyResult,
  );
}

/** Verifies a Savanna `bit_floor` Merkle inclusion proof (`receipt_digest ∈ action_mroot`). */
export function verifyActionInclusion(
  actionMrootHex: Checksum256Hex,
  receiptDigestHex: Checksum256Hex,
  proof: string | SavannaMerkleProof,
): boolean {
  return wrapWasmCall("verifyActionInclusion", () =>
    wasmModule.verifyActionInclusionJson(actionMrootHex, receiptDigestHex, toJsonString(proof)),
  );
}

/** Computes the Savanna `bit_floor` Merkle root (`action_mroot`) for an array of hex digests. */
export function computeActionMroot(receiptDigests: string | readonly Checksum256Hex[]): Checksum256Hex {
  return wrapWasmCall("computeActionMroot", () =>
    wasmModule.computeActionMrootHex(
      typeof receiptDigests === "string" ? receiptDigests : JSON.stringify(receiptDigests),
    ),
  );
}

/** Generates a `SavannaMerkleProof` proving `receiptDigests[leafIndex]` belongs to `action_mroot`. */
export function generateActionInclusionProof(
  receiptDigests: string | readonly Checksum256Hex[],
  leafIndex: number,
): SavannaMerkleProof {
  return wrapWasmCall("generateActionInclusionProof", () =>
    JSON.parse(
      wasmModule.generateActionInclusionProofJson(
        typeof receiptDigests === "string" ? receiptDigests : JSON.stringify(receiptDigests),
        leafIndex,
      ),
    ) as SavannaMerkleProof,
  );
}

/**
 * Verifies a two-step `SavannaActionProof` against an explicit `SavannaActionProofContext`.
 * Returns the authenticated per-block `action_mroot` hex digest on success.
 */
export function verifySavannaActionProofStandalone(
  context: string | SavannaActionProofContext,
  proof: string | SavannaActionProof | ActionProofResponse,
): Checksum256Hex {
  return wrapWasmCall("verifySavannaActionProofStandalone", () =>
    wasmModule.verifySavannaActionProofStandaloneJson(toJsonString(context), toJsonString(proof)),
  );
}

/**
 * Stateful Savanna BFT light client backed by `antelope-light-wasm`.
 *
 * Verifies every block header, producer ECDSA signature, dual-policy BLS12-381 Quorum
 * Certificate, proposer/finalizer policy transition, two-chain LIB advancement, and
 * two-step `action_mroot` inclusion proof locally inside WebAssembly.
 */
export class SavannaLightClient {
  private inner: wasmModule.SavannaLightClient | null;

  private constructor(inner: wasmModule.SavannaLightClient) {
    this.inner = inner;
  }

  /** Bootstraps from raw Spring v8 `eosio::chain::block_state` section payload bytes. */
  static fromSnapshotV8Section(
    sectionBytes: Uint8Array,
    timingSpec?: TimingSpecInput,
  ): SavannaLightClient {
    const inner = wrapWasmCall("SavannaLightClient.fromSnapshotV8Section", () =>
      wasmModule.SavannaLightClient.fromSnapshotV8Section(
        sectionBytes,
        serializeTimingSpec(timingSpec),
      ),
    );
    return new SavannaLightClient(inner);
  }

  /**
   * Bootstraps directly from an uncompressed Spring v8 portable snapshot prefix
   * (validating magic + v8 header, rejecting v7 and older, extracting `block_state`).
   */
  static fromSnapshotV8Prefix(
    snapshotPrefixBytes: Uint8Array,
    timingSpec?: TimingSpecInput,
  ): SavannaLightClient {
    const inner = wrapWasmCall("SavannaLightClient.fromSnapshotV8Prefix", () =>
      wasmModule.SavannaLightClient.fromSnapshotV8Prefix(
        snapshotPrefixBytes,
        serializeTimingSpec(timingSpec),
      ),
    );
    return new SavannaLightClient(inner);
  }

  /**
   * Bootstraps from a `SavannaBootstrapState` JSON string/object or a
   * `/v1/chain/get_light_bootstrap` response envelope containing `"bootstrap"`.
   */
  static fromBootstrapJson(
    bootstrap: string | SavannaBootstrapState | LightBootstrapResponse,
    timingSpec?: TimingSpecInput,
  ): SavannaLightClient {
    const inner = wrapWasmCall("SavannaLightClient.fromBootstrapJson", () =>
      wasmModule.SavannaLightClient.fromBootstrapJson(
        toJsonString(bootstrap),
        serializeTimingSpec(timingSpec),
      ),
    );
    return new SavannaLightClient(inner);
  }

  /** Bootstraps from a JSON-serialized `SavannaGenesisInput`. */
  static fromGenesisJson(
    genesis: string | Record<string, unknown>,
    timingSpec?: TimingSpecInput,
  ): SavannaLightClient {
    const inner = wrapWasmCall("SavannaLightClient.fromGenesisJson", () =>
      wasmModule.SavannaLightClient.fromGenesisJson(
        toJsonString(genesis),
        serializeTimingSpec(timingSpec),
      ),
    );
    return new SavannaLightClient(inner);
  }

  private requireInner(): wasmModule.SavannaLightClient {
    if (this.inner === null) {
      throw new LightClientError("SavannaLightClient instance has already been freed");
    }
    return this.inner;
  }

  /**
   * Verifies and applies a raw `fc::raw`-encoded Spring `signed_block`
   * (exact binary wire format returned by `/v1/chain/get_raw_block` or P2P).
   */
  applySignedBlockBytes(rawBlockBytes: Uint8Array): AppliedBlockSummary {
    return wrapWasmCall("SavannaLightClient.applySignedBlockBytes", () =>
      JSON.parse(this.requireInner().applySignedBlockBytes(rawBlockBytes)) as AppliedBlockSummary,
    );
  }

  /**
   * Verifies and applies raw `fc::raw`-encoded `SignedBlockHeader` and `Vec<Extension>` buffers
   * with zero transaction payload overhead.
   */
  applyHeaderAndExtensionsBytes(
    signedHeaderBytes: Uint8Array,
    blockExtensionsBytes: Uint8Array,
  ): AppliedBlockSummary {
    return wrapWasmCall("SavannaLightClient.applyHeaderAndExtensionsBytes", () =>
      JSON.parse(
        this.requireInner().applyHeaderAndExtensionsBytes(signedHeaderBytes, blockExtensionsBytes),
      ) as AppliedBlockSummary,
    );
  }

  /**
   * Verifies and applies a Spring JSON block response (`/v1/chain/get_block_header` with
   * `include_extensions: true`, `/v1/chain/get_raw_block`, or `/v1/chain/get_block`).
   */
  applyRpcBlockJson(block: string | Record<string, unknown>): AppliedBlockSummary {
    return wrapWasmCall("SavannaLightClient.applyRpcBlockJson", () =>
      JSON.parse(this.requireInner().applyRpcBlockJson(toJsonString(block))) as AppliedBlockSummary,
    );
  }

  /**
   * Verifies a two-step `SavannaActionProof` (or `/v1/chain/get_action_proof` response)
   * end-to-end against this client's own BLS-verified headers and `finality_mroot_claim`.
   *
   * @param proof Action proof object or JSON string.
   * @param requireFinalized Rejects blocks above `last_irreversible_block_num` when `true` (default).
   */
  verifyFinalizedActionProof(
    proof: string | SavannaActionProof | ActionProofResponse,
    requireFinalized = true,
  ): VerifiedActionProofSummary {
    return wrapWasmCall("SavannaLightClient.verifyFinalizedActionProof", () =>
      JSON.parse(
        this.requireInner().verifyFinalizedActionProofJson(toJsonString(proof), requireFinalized),
      ) as VerifiedActionProofSummary,
    );
  }

  /** Returns a typed snapshot of the current verified light-client state and telemetry counters. */
  status(): LightClientStatus {
    return wrapWasmCall("SavannaLightClient.status", () =>
      JSON.parse(this.requireInner().statusJson()) as LightClientStatus,
    );
  }

  /**
   * Exports the current verified state as a compact portable `SavannaBootstrapState` JSON
   * checkpoint suitable for browser storage (`localStorage` / IndexedDB) and instant resume.
   */
  exportBootstrapJson(): string {
    return wrapWasmCall("SavannaLightClient.exportBootstrapJson", () =>
      this.requireInner().exportBootstrapJson(),
    );
  }

  /** Exports the current verified state parsed as a `SavannaBootstrapState` object. */
  exportBootstrap(): SavannaBootstrapState {
    return JSON.parse(this.exportBootstrapJson()) as SavannaBootstrapState;
  }

  /**
   * SHA-256 (64-char hex) of the canonical exported checkpoint for the current state.
   * See `computeBootstrapStateDigest`.
   */
  async bootstrapStateDigest(): Promise<Checksum256Hex> {
    return sha256Hex(this.exportBootstrapJson());
  }

  /** Releases the underlying WebAssembly memory allocation. Idempotent. */
  free(): void {
    if (this.inner !== null) {
      const ref = this.inner;
      this.inner = null;
      ref.free();
    }
  }

  [Symbol.dispose](): void {
    this.free();
  }
}

/**
 * Stateful Track P1 Post-Quantum Savanna light client (`ML-DSA-87`, `LMS`, `HSS`, and
 * live dual-policy BLS -> PQ hot-swap) backed by `antelope-light-wasm`.
 */
export class PqSavannaLightClient {
  private inner: wasmModule.PqSavannaLightClient | null;

  private constructor(inner: wasmModule.PqSavannaLightClient) {
    this.inner = inner;
  }

  /** Bootstraps from a `PqGenesisInput` object or JSON string. */
  static fromGenesisJson(genesis: string | PqGenesisInput): PqSavannaLightClient {
    const inner = wrapWasmCall("PqSavannaLightClient.fromGenesisJson", () =>
      wasmModule.PqSavannaLightClient.fromGenesisJson(toJsonString(genesis)),
    );
    return new PqSavannaLightClient(inner);
  }

  /** Ergonomic alias for `PqSavannaLightClient.fromGenesisJson`. */
  static fromGenesis(genesis: PqGenesisInput): PqSavannaLightClient {
    return PqSavannaLightClient.fromGenesisJson(genesis);
  }

  private requireInner(): wasmModule.PqSavannaLightClient {
    if (this.inner === null) {
      throw new LightClientError("PqSavannaLightClient instance has already been freed");
    }
    return this.inner;
  }

  /** Stages a pending `PqFinalizerPolicy` for live dual-policy hot-swap verification. */
  stagePendingPolicyJson(policy: string | PqFinalizerPolicy): void {
    wrapWasmCall("PqSavannaLightClient.stagePendingPolicyJson", () => {
      this.requireInner().stagePendingPolicyJson(toJsonString(policy));
    });
  }

  /** Ergonomic alias for `stagePendingPolicyJson`. */
  stagePendingPolicy(policy: PqFinalizerPolicy): void {
    this.stagePendingPolicyJson(policy);
  }

  /** Verifies and applies a `PqBlockInput` carrying an optional `PqQc`. */
  applyPqBlockJson(block: string | PqBlockInput): PqAppliedBlockSummary {
    return wrapWasmCall("PqSavannaLightClient.applyPqBlockJson", () =>
      JSON.parse(this.requireInner().applyPqBlockJson(toJsonString(block))) as PqAppliedBlockSummary,
    );
  }

  /** Ergonomic alias for `applyPqBlockJson`. */
  applyPqBlock(block: PqBlockInput): PqAppliedBlockSummary {
    return this.applyPqBlockJson(block);
  }

  /** Returns the current verified Track P1 PQ light-client status. */
  status(): PqLightClientStatus {
    return wrapWasmCall("PqSavannaLightClient.status", () =>
      JSON.parse(this.requireInner().statusJson()) as PqLightClientStatus,
    );
  }

  /** Releases the underlying WebAssembly memory allocation. Idempotent. */
  free(): void {
    if (this.inner !== null) {
      const ref = this.inner;
      this.inner = null;
      ref.free();
    }
  }

  [Symbol.dispose](): void {
    this.free();
  }
}
