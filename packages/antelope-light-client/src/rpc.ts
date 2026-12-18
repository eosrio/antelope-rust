import {
  initLightClientWasm,
  LightClientError,
  SavannaLightClient,
} from "./client.js";
import type {
  ActionProofResponse,
  AppliedBlockSummary,
  ChainInfoResponse,
  Checksum256Hex,
  FetchLike,
  LightBootstrapResponse,
  LightClientStatus,
  SavannaBootstrapState,
  TimingSpecInput,
  VerifiedActionProofSummary,
  WasmInitSource,
} from "./types.js";

/** Typed Antelope FC error carried inside a failed RPC HTTP body, when present. */
export interface RpcFcError {
  /** FC error code (`error.code`, e.g. `3100002` for `unknown_block_exception`). */
  code: number;
  /** FC error name (`error.name`, e.g. `"unknown_block_exception"`). */
  name: string;
  /** FC error summary (`error.what`), when the body includes one. */
  what?: string;
}

function parseRpcFcError(responseBody: string): RpcFcError | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(responseBody);
  } catch {
    return null;
  }
  if (typeof parsed !== "object" || parsed === null || !("error" in parsed)) {
    return null;
  }
  const inner = parsed.error;
  if (typeof inner !== "object" || inner === null) {
    return null;
  }
  if (!("code" in inner) || !("name" in inner)) {
    return null;
  }
  const code = inner.code;
  const name = inner.name;
  if (typeof code !== "number" || !Number.isFinite(code) || typeof name !== "string") {
    return null;
  }
  const what = "what" in inner && typeof inner.what === "string" ? inner.what : undefined;
  return { code, name, ...(what !== undefined ? { what } : {}) };
}

/** Error raised when an Antelope RPC HTTP endpoint returns a non-2xx response or invalid payload. */
export class RpcHttpError extends LightClientError {
  readonly status: number;
  readonly url: string;
  readonly responseBody: string;
  /** Parsed Antelope FC `error.code`, or `null` for non-JSON/unstructured bodies. */
  readonly errorCode: number | null;
  /** Parsed Antelope FC `error.name`, or `null` for non-JSON/unstructured bodies. */
  readonly errorName: string | null;
  /** Parsed Antelope FC `error.what`, or `null` when absent or unstructured. */
  readonly errorWhat: string | null;

  constructor(url: string, status: number, responseBody: string) {
    super(`RPC ${url} failed with HTTP ${status}: ${responseBody.slice(0, 512)}`);
    this.name = "RpcHttpError";
    this.status = status;
    this.url = url;
    this.responseBody = responseBody;
    const fc = parseRpcFcError(responseBody);
    this.errorCode = fc?.code ?? null;
    this.errorName = fc?.name ?? null;
    this.errorWhat = fc?.what ?? null;
  }
}

/**
 * Raised when data returned by the RPC server does not match what the caller pinned or
 * requested (trust anchor mismatch, or an action proof for a different block/action).
 */
export class LightClientBindingError extends LightClientError {
  /** Name of the field that failed to match. */
  readonly field: string;
  /** Value the caller pinned/requested (or the locally verified value). */
  readonly expected: unknown;
  /** Value the server returned. */
  readonly actual: unknown;

  constructor(context: string, field: string, expected: unknown, actual: unknown) {
    super(
      `${context}: ${field} mismatch (expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)})`,
    );
    this.name = "LightClientBindingError";
    this.field = field;
    this.expected = expected;
    this.actual = actual;
  }
}

/**
 * Caller-pinned trust anchor for `AntelopeRpcLightSync.bootstrapFromNode`.
 *
 * The anchor must come from a channel you already trust (your own node, a checkpoint shipped
 * with your application, a signed release), never from the RPC server being verified.
 */
export interface LightBootstrapTrustAnchor {
  /**
   * Trusted 64-char hex block ID of the checkpoint. The server is asked for exactly this
   * block, and the WASM verifier checks that the returned header hashes to this ID.
   */
  blockId: Checksum256Hex;
  /**
   * Trusted SHA-256 of the canonical checkpoint state (`computeBootstrapStateDigest()` or
   * `SavannaLightClient.bootstrapStateDigest()`). This binds what the block ID alone does
   * not: the finality core and the active/pending finalizer and proposer policies.
   */
  stateDigest: Checksum256Hex;
  /** Optional expected chain ID (64-char hex), compared with the response envelope. */
  chainId?: Checksum256Hex;
}

/** How the light client's starting checkpoint was trusted. */
export type BootstrapTrustMode =
  /** Checkpoint fetched from the RPC and verified against a caller-pinned anchor. */
  | "pinned-anchor"
  /** Checkpoint taken from the RPC server without verification (`trustServerBootstrap: true`). */
  | "server-trusted"
  /** Checkpoint supplied directly by the caller (snapshot, saved JSON, or existing client). */
  | "caller-supplied";

/** Shared RPC transport options for `AntelopeRpcLightSync`. */
export interface RpcSyncBaseOptions {
  /** Base HTTP(S) URL of an `antelope-node` or Spring `nodeos` endpoint (e.g. `https://example.invalid`). */
  rpcUrl: string;
  /** Optional custom `fetch` implementation (defaults to `globalThis.fetch`). */
  fetch?: FetchLike;
  /** Optional extra HTTP headers sent on every RPC request. */
  headers?: Record<string, string>;
  /**
   * When `true`, skip `/v1/chain/get_block_header` and fetch blocks directly from
   * `/v1/chain/get_raw_block` (useful for stock Spring `nodeos` endpoints).
   * Defaults to `false` (tries `get_block_header` with `include_extensions: true` first,
   * automatically falling back to `get_raw_block` when unsupported).
   */
  preferRawBlock?: boolean;
}

/**
 * Options for `AntelopeRpcLightSync.bootstrapFromNode` (`antelope-node` fast mode).
 *
 * Exactly one of `trustedAnchor` (verify the server's checkpoint against a pin) or
 * `trustServerBootstrap: true` (explicitly trust the RPC server) is required.
 */
export interface BootstrapFromNodeOptions extends RpcSyncBaseOptions {
  /**
   * Caller-pinned trust anchor. The checkpoint at `trustedAnchor.blockId` is fetched and
   * rejected with `LightClientBindingError` unless it matches the pin.
   */
  trustedAnchor?: LightBootstrapTrustAnchor;
  /**
   * Opt-in to start from whatever checkpoint the RPC server returns, without verification.
   * Everything verified afterwards is only as trustworthy as that server. Do not use for
   * value-bearing verification.
   */
  trustServerBootstrap?: boolean;
  /**
   * Request a bootstrap checkpoint approximately N blocks behind head
   * (`trustServerBootstrap` mode only).
   */
  blocksBehindHead?: number;
  /**
   * Request a bootstrap checkpoint at a specific block height or 64-char hex block ID
   * (`trustServerBootstrap` mode only; pinned mode always requests `trustedAnchor.blockId`).
   */
  blockNumOrId?: number | string;
  /** Override timing specification (defaults to `response.timing_spec` from the node). */
  timingSpec?: TimingSpecInput;
  /** Optional WASM binary/URL passed to `initLightClientWasm()` if not yet initialized. */
  wasmSource?: WasmInitSource;
  /** Optional abort signal for the bootstrap HTTP request. */
  signal?: AbortSignal;
}

/** Options for bootstrapping `AntelopeRpcLightSync` from a Spring v8 snapshot prefix buffer. */
export interface SnapshotV8PrefixSyncOptions extends RpcSyncBaseOptions {
  snapshotPrefixBytes: Uint8Array;
  timingSpec?: TimingSpecInput;
}

/** Options for bootstrapping `AntelopeRpcLightSync` from raw Spring v8 `block_state` section bytes. */
export interface SnapshotV8SectionSyncOptions extends RpcSyncBaseOptions {
  sectionBytes: Uint8Array;
  timingSpec?: TimingSpecInput;
}

/** Options for bootstrapping `AntelopeRpcLightSync` from a saved JSON checkpoint. */
export interface BootstrapJsonSyncOptions extends RpcSyncBaseOptions {
  bootstrap: string | SavannaBootstrapState | LightBootstrapResponse;
  timingSpec?: TimingSpecInput;
}

/** Options for wrapping an existing `SavannaLightClient` with `AntelopeRpcLightSync`. */
export interface ExistingClientSyncOptions extends RpcSyncBaseOptions {
  client: SavannaLightClient;
}

/** Options for `AntelopeRpcLightSync.syncToHead`. */
export interface SyncToHeadOptions {
  /** Cap the maximum number of blocks fetched and verified in one call. */
  maxBlocks?: number;
  /** Optional upper block-height ceiling (still clamped by remote `head_block_num`). */
  targetBlockNum?: number;
  /** Optional callback invoked after each block passes cryptographic verification. */
  onBlock?: (summary: AppliedBlockSummary) => void | Promise<void>;
  /** Optional abort signal checked before every RPC call. */
  signal?: AbortSignal;
}

/** Options for `AntelopeRpcLightSync.syncRange`. */
export interface SyncRangeOptions {
  onBlock?: (summary: AppliedBlockSummary) => void | Promise<void>;
  signal?: AbortSignal;
}

/** Result returned by `AntelopeRpcLightSync.syncToHead`. */
export interface SyncToHeadResult {
  /** Verified summaries for every newly applied block in ascending height order. */
  applied: AppliedBlockSummary[];
  /** Updated light-client status after syncing. */
  status: LightClientStatus;
  /** Remote node's `head_block_num` reported by `/v1/chain/get_info`. */
  remoteHeadBlockNum: number;
  /** Raw `/v1/chain/get_info` response used to bound the sync. */
  chainInfo: ChainInfoResponse;
}

/** Options for `AntelopeRpcLightSync.fetchActionProof` and `verifyActionProof`. */
export interface VerifyActionProofOptions {
  /** Block height or 64-char hex block ID containing the action receipt. */
  blockNumOrId: number | string;
  /**
   * Zero-based index of the action receipt inside the block's Savanna action tree.
   *
   * Note: the `bit_floor` Merkle proof does not authenticate `leaf_count`, so an index alone
   * only identifies the action up to the server-reported tree size. For value-bearing checks
   * pass `receiptDigest`: the Savanna leaf digest (`action_trace::digest_savanna`) of the
   * receipt and action you expect, including any receipt extension.
   */
  actionIndex?: number;
  /**
   * Exact 64-char hex Savanna action leaf digest (Spring `action_trace::digest_savanna`),
   * the value `get_action_proof` returns as `receipt_digest`.
   */
  receiptDigest?: Checksum256Hex;
  /** Require `block_num <= last_irreversible_block_num` during WASM verification (default `true`). */
  requireFinalized?: boolean;
  /** Optional abort signal for the proof RPC call. */
  signal?: AbortSignal;
}

/** Verified action-proof summary augmented with the underlying RPC `ActionProofResponse`. */
export interface VerifiedRpcActionProof extends VerifiedActionProofSummary {
  /** Raw `/v1/chain/get_action_proof` response verified locally in WASM. */
  proof: ActionProofResponse;
}

function normalizeRpcUrl(rpcUrl: string): string {
  const trimmed = rpcUrl.trim();
  if (!trimmed) {
    throw new LightClientError("rpcUrl must be a non-empty URL");
  }
  return trimmed.replace(/\/+$/, "");
}

const HEX64_RE = /^[0-9a-fA-F]{64}$/;
const DECIMAL_RE = /^[0-9]+$/;

function normalizeHex64(value: unknown, what: string): Checksum256Hex {
  if (typeof value !== "string" || !HEX64_RE.test(value)) {
    throw new LightClientError(`${what} must be a 64-char hex string`);
  }
  return value.toLowerCase();
}

/** Lowercases hex strings for comparison; passes any other value through unchanged. */
function lowerIfString(value: unknown): unknown {
  return typeof value === "string" ? value.toLowerCase() : value;
}

/** Antelope block IDs embed the big-endian block number in their first 4 bytes. */
function blockNumFromId(blockId: Checksum256Hex): number {
  return Number.parseInt(blockId.slice(0, 8), 16);
}

type BlockRef = { kind: "num"; blockNum: number } | { kind: "id"; blockId: Checksum256Hex };

function parseBlockRef(value: number | string): BlockRef {
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new LightClientError("blockNumOrId must be a non-negative integer or 64-char hex block ID");
    }
    return { kind: "num", blockNum: value };
  }
  if (typeof value === "string" && DECIMAL_RE.test(value)) {
    const blockNum = Number(value);
    if (!Number.isSafeInteger(blockNum)) {
      throw new LightClientError("blockNumOrId is out of range");
    }
    return { kind: "num", blockNum };
  }
  if (typeof value === "string" && HEX64_RE.test(value)) {
    return { kind: "id", blockId: value.toLowerCase() };
  }
  throw new LightClientError("blockNumOrId must be a non-negative integer or 64-char hex block ID");
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function expectBound(context: string, field: string, expected: unknown, actual: unknown): void {
  if (lowerIfString(expected) !== lowerIfString(actual)) {
    throw new LightClientBindingError(context, field, expected, actual);
  }
}

function resolveTrustAnchor(options: BootstrapFromNodeOptions): LightBootstrapTrustAnchor | null {
  const anchor = options.trustedAnchor;
  if (anchor !== undefined) {
    if (options.trustServerBootstrap === true) {
      throw new LightClientError(
        "bootstrapFromNode: pass either 'trustedAnchor' or 'trustServerBootstrap: true', not both",
      );
    }
    if (options.blockNumOrId !== undefined || options.blocksBehindHead !== undefined) {
      throw new LightClientError(
        "bootstrapFromNode: 'trustedAnchor.blockId' selects the checkpoint; omit 'blockNumOrId' and 'blocksBehindHead'",
      );
    }
    return {
      blockId: normalizeHex64(anchor.blockId, "trustedAnchor.blockId"),
      stateDigest: normalizeHex64(anchor.stateDigest, "trustedAnchor.stateDigest"),
      ...(anchor.chainId !== undefined
        ? { chainId: normalizeHex64(anchor.chainId, "trustedAnchor.chainId") }
        : {}),
    };
  }
  if (options.trustServerBootstrap !== true) {
    throw new LightClientError(
      "bootstrapFromNode requires a trust anchor: pass 'trustedAnchor: { blockId, stateDigest, chainId? }' " +
        "obtained from a source you trust (see computeBootstrapStateDigest), or set " +
        "'trustServerBootstrap: true' to explicitly trust the RPC server's checkpoint",
    );
  }
  return null;
}

function isCrossOriginRpc(rpcUrl: string): boolean {
  const location = globalThis.location;
  if (typeof location?.href !== "string" || location.origin === "null") {
    return false;
  }
  try {
    return new URL(rpcUrl, location.href).origin !== location.origin;
  } catch {
    // A custom fetch may resolve URLs that cannot be resolved against this location.
    return false;
  }
}

function resolveFetch(options: RpcSyncBaseOptions): FetchLike {
  const fetchFn = options.fetch ?? globalThis.fetch?.bind(globalThis);
  if (typeof fetchFn !== "function") {
    throw new LightClientError("No global `fetch` available; pass a custom `fetch` implementation.");
  }

  const headers = new Headers(options.headers);
  const jsonHeaders = new Headers(headers);
  if (!jsonHeaders.has("content-type")) {
    jsonHeaders.set("content-type", "application/json");
  }
  // Spring accepts JSON string bodies with the CORS-safelisted text/plain media type.
  // Only use it for cross-origin browser reads without caller-supplied headers.
  let useSimplePost = Object.keys(options.headers ?? {}).length === 0 && isCrossOriginRpc(options.rpcUrl);

  return async (url, init) => {
    if (init?.method !== "POST") {
      return fetchFn(url, { ...init, headers: new Headers(headers) });
    }
    if (useSimplePost) {
      const response = await fetchFn(url, {
        ...init,
        headers: { "content-type": "text/plain;charset=UTF-8" },
      });
      if (response.status !== 415) {
        return response;
      }
      // A discarded response stream may already be locked. Its cleanup is best effort.
      void response.body?.cancel().catch(() => {});
      // A strict JSON endpoint requires application/json for subsequent POSTs too.
      useSimplePost = false;
    }
    return fetchFn(url, { ...init, headers: new Headers(jsonHeaders) });
  };
}

/**
 * HTTP RPC synchronizer pairing `SavannaLightClient` with either:
 *
 * 1. **`antelope-node` fast mode:** bootstrap via `/v1/chain/get_light_bootstrap` (verified
 *    against a caller-pinned `trustedAnchor`, or explicitly trusting the server with
 *    `trustServerBootstrap: true`), header-only sync via `/v1/chain/get_block_header`
 *    (`include_extensions: true`), and two-step action inclusion proofs via
 *    `/v1/chain/get_action_proof`, bound to the requested block and action.
 * 2. **Stock Spring `nodeos` mode:** bootstrap from a Spring v8 portable snapshot prefix or
 *    saved JSON checkpoint, following blocks via `/v1/chain/get_block_header` with automatic
 *    fallback to `/v1/chain/get_raw_block` (and `/v1/chain/get_block`).
 */
export class AntelopeRpcLightSync {
  readonly rpcUrl: string;
  readonly client: SavannaLightClient;
  readonly bootstrapResponse: LightBootstrapResponse | null;
  /**
   * How the starting checkpoint was trusted. Every later verification is only as strong as
   * this anchor; `"server-trusted"` means the RPC server chose it.
   */
  readonly bootstrapTrust: BootstrapTrustMode;

  private readonly fetchFn: FetchLike;
  private preferRawBlock: boolean;

  private constructor(
    rpcUrl: string,
    client: SavannaLightClient,
    fetchFn: FetchLike,
    preferRawBlock: boolean,
    bootstrapResponse: LightBootstrapResponse | null,
    bootstrapTrust: BootstrapTrustMode,
  ) {
    this.rpcUrl = rpcUrl;
    this.client = client;
    this.fetchFn = fetchFn;
    this.preferRawBlock = preferRawBlock;
    this.bootstrapResponse = bootstrapResponse;
    this.bootstrapTrust = bootstrapTrust;
  }

  /**
   * Fast-mode bootstrap against an `antelope-node` RPC endpoint via `/v1/chain/get_light_bootstrap`.
   * Automatically initializes the WASM runtime if not yet initialized.
   *
   * Requires either `trustedAnchor` (the server's checkpoint is verified against the pin and
   * rejected with `LightClientBindingError` on mismatch) or an explicit
   * `trustServerBootstrap: true` opt-in.
   */
  static async bootstrapFromNode(
    options: BootstrapFromNodeOptions,
  ): Promise<AntelopeRpcLightSync> {
    const anchor = resolveTrustAnchor(options);

    await initLightClientWasm(options.wasmSource);

    const rpcUrl = normalizeRpcUrl(options.rpcUrl);
    const fetchFn = resolveFetch(options);

    const body: Record<string, unknown> = {};
    if (anchor !== null) {
      body.block_num_or_id = anchor.blockId;
    } else if (options.blockNumOrId !== undefined) {
      body.block_num_or_id = String(options.blockNumOrId);
    } else if (options.blocksBehindHead !== undefined) {
      body.blocks_behind_head = options.blocksBehindHead;
    }

    const url = `${rpcUrl}/v1/chain/get_light_bootstrap`;
    const resp = await fetchFn(url, {
      method: "POST",
      body: JSON.stringify(body),
      signal: options.signal,
    });
    if (!resp.ok) {
      throw new RpcHttpError(url, resp.status, await resp.text());
    }
    const payload = (await resp.json()) as LightBootstrapResponse;
    const timingSpec: TimingSpecInput | undefined = options.timingSpec ?? payload.timing_spec;

    if (anchor === null) {
      const client = SavannaLightClient.fromBootstrapJson(payload, timingSpec);
      return new AntelopeRpcLightSync(
        rpcUrl,
        client,
        fetchFn,
        options.preferRawBlock ?? false,
        payload,
        "server-trusted",
      );
    }

    const ctx = "get_light_bootstrap does not match trustedAnchor";
    if (!isRecord(payload) || !isRecord(payload.bootstrap)) {
      throw new LightClientError(`${ctx}: response has no 'bootstrap' object`);
    }
    if (anchor.chainId !== undefined) {
      expectBound(ctx, "chain_id", anchor.chainId, payload.chain_id);
    }
    expectBound(ctx, "block_id", anchor.blockId, payload.block_id);
    expectBound(ctx, "block_num", blockNumFromId(anchor.blockId), payload.block_num);
    expectBound(ctx, "bootstrap.block_id", anchor.blockId, payload.bootstrap.block_id);

    // Load only the inner checkpoint; WASM checks that `block_id` hashes from the header.
    const client = SavannaLightClient.fromBootstrapJson(payload.bootstrap, timingSpec);
    try {
      const status = client.status();
      expectBound(ctx, "head_block_id", anchor.blockId, status.head_block_id);
      expectBound(ctx, "head_block_num", blockNumFromId(anchor.blockId), status.head_block_num);
      expectBound(ctx, "state_digest", anchor.stateDigest, await client.bootstrapStateDigest());
    } catch (err) {
      client.free();
      throw err;
    }

    return new AntelopeRpcLightSync(
      rpcUrl,
      client,
      fetchFn,
      options.preferRawBlock ?? false,
      payload,
      "pinned-anchor",
    );
  }

  /**
   * Stock Spring `nodeos` mode: bootstrap from an uncompressed Spring v8 portable snapshot
   * prefix buffer (validates magic + v8 header and rejects v7 and older).
   */
  static fromSnapshotV8Prefix(options: SnapshotV8PrefixSyncOptions): AntelopeRpcLightSync {
    const rpcUrl = normalizeRpcUrl(options.rpcUrl);
    const fetchFn = resolveFetch(options);
    const client = SavannaLightClient.fromSnapshotV8Prefix(
      options.snapshotPrefixBytes,
      options.timingSpec,
    );
    return new AntelopeRpcLightSync(
      rpcUrl,
      client,
      fetchFn,
      options.preferRawBlock ?? false,
      null,
      "caller-supplied",
    );
  }

  /**
   * Stock Spring `nodeos` mode: bootstrap from raw Spring v8 `eosio::chain::block_state`
   * section payload bytes.
   */
  static fromSnapshotV8Section(options: SnapshotV8SectionSyncOptions): AntelopeRpcLightSync {
    const rpcUrl = normalizeRpcUrl(options.rpcUrl);
    const fetchFn = resolveFetch(options);
    const client = SavannaLightClient.fromSnapshotV8Section(
      options.sectionBytes,
      options.timingSpec,
    );
    return new AntelopeRpcLightSync(
      rpcUrl,
      client,
      fetchFn,
      options.preferRawBlock ?? false,
      null,
      "caller-supplied",
    );
  }

  /**
   * Resume from a previously exported `SavannaBootstrapState` checkpoint (or cached
   * `LightBootstrapResponse` envelope) against any `antelope-node` or Spring `nodeos` RPC.
   */
  static fromBootstrapJson(options: BootstrapJsonSyncOptions): AntelopeRpcLightSync {
    const rpcUrl = normalizeRpcUrl(options.rpcUrl);
    const fetchFn = resolveFetch(options);
    const client = SavannaLightClient.fromBootstrapJson(options.bootstrap, options.timingSpec);
    return new AntelopeRpcLightSync(
      rpcUrl,
      client,
      fetchFn,
      options.preferRawBlock ?? false,
      null,
      "caller-supplied",
    );
  }

  /** Wraps an already-bootstrapped `SavannaLightClient` with RPC sync helpers. */
  static fromClient(options: ExistingClientSyncOptions): AntelopeRpcLightSync {
    const rpcUrl = normalizeRpcUrl(options.rpcUrl);
    const fetchFn = resolveFetch(options);
    return new AntelopeRpcLightSync(
      rpcUrl,
      options.client,
      fetchFn,
      options.preferRawBlock ?? false,
      null,
      "caller-supplied",
    );
  }

  /** Queries `GET /v1/chain/get_info` from the configured RPC endpoint. */
  async getInfo(signal?: AbortSignal): Promise<ChainInfoResponse> {
    const url = `${this.rpcUrl}/v1/chain/get_info`;
    const resp = await this.fetchFn(url, {
      method: "GET",
      signal,
    });
    if (!resp.ok) {
      throw new RpcHttpError(url, resp.status, await resp.text());
    }
    return (await resp.json()) as ChainInfoResponse;
  }

  /**
   * Fetches and cryptographically verifies block `blockNum` inside WASM.
   *
   * Uses `/v1/chain/get_block_header` (`include_extensions: true`) when available,
   * seamlessly falling back to `/v1/chain/get_raw_block` (JSON or raw binary `signed_block`)
   * and `/v1/chain/get_block` on stock Spring `nodeos` endpoints.
   */
  async fetchAndApplyBlock(blockNum: number, signal?: AbortSignal): Promise<AppliedBlockSummary> {
    if (!this.preferRawBlock) {
      const hdrUrl = `${this.rpcUrl}/v1/chain/get_block_header`;
      const hdrResp = await this.fetchFn(hdrUrl, {
        method: "POST",
        body: JSON.stringify({
          block_num_or_id: String(blockNum),
          include_extensions: true,
        }),
        signal,
      });

      if (hdrResp.ok) {
        const text = await hdrResp.text();
        const parsed = JSON.parse(text) as Record<string, unknown>;
        if (Array.isArray(parsed.block_extensions)) {
          return this.client.applyRpcBlockJson(text);
        }
        // Endpoint returned header JSON without `block_extensions` (stock nodeos): switch to raw block fallback.
        this.preferRawBlock = true;
      } else if (hdrResp.status === 404 || hdrResp.status === 405 || hdrResp.status === 501) {
        this.preferRawBlock = true;
      } else {
        // Other HTTP error on get_block_header — try raw block once before failing.
        const errBody = await hdrResp.text();
        try {
          return await this.fetchRawOrJsonBlock(blockNum, signal);
        } catch {
          throw new RpcHttpError(hdrUrl, hdrResp.status, errBody);
        }
      }
    }

    return this.fetchRawOrJsonBlock(blockNum, signal);
  }

  private async fetchRawOrJsonBlock(
    blockNum: number,
    signal?: AbortSignal,
  ): Promise<AppliedBlockSummary> {
    const rawUrl = `${this.rpcUrl}/v1/chain/get_raw_block`;
    const rawResp = await this.fetchFn(rawUrl, {
      method: "POST",
      body: JSON.stringify({ block_num_or_id: String(blockNum) }),
      signal,
    });

    if (rawResp.ok) {
      const contentType = rawResp.headers.get("content-type")?.toLowerCase() ?? "";
      if (contentType.includes("application/octet-stream")) {
        const buf = await rawResp.arrayBuffer();
        return this.client.applySignedBlockBytes(new Uint8Array(buf));
      }
      const text = await rawResp.text();
      return this.client.applyRpcBlockJson(text);
    }

    if (rawResp.status === 404 || rawResp.status === 405 || rawResp.status === 501) {
      const blkUrl = `${this.rpcUrl}/v1/chain/get_block`;
      const blkResp = await this.fetchFn(blkUrl, {
        method: "POST",
        body: JSON.stringify({ block_num_or_id: String(blockNum) }),
        signal,
      });
      if (!blkResp.ok) {
        throw new RpcHttpError(blkUrl, blkResp.status, await blkResp.text());
      }
      const text = await blkResp.text();
      return this.client.applyRpcBlockJson(text);
    }

    throw new RpcHttpError(rawUrl, rawResp.status, await rawResp.text());
  }

  /** Fetches and verifies the next sequential block (`status().head_block_num + 1`). */
  async syncNextBlock(signal?: AbortSignal): Promise<AppliedBlockSummary> {
    const nextBlockNum = this.client.status().head_block_num + 1;
    return this.fetchAndApplyBlock(nextBlockNum, signal);
  }

  /**
   * Fetches and cryptographically verifies every block from `fromBlockNum` through
   * `toBlockNum` (inclusive).
   */
  async syncRange(
    fromBlockNum: number,
    toBlockNum: number,
    options?: SyncRangeOptions,
  ): Promise<AppliedBlockSummary[]> {
    const applied: AppliedBlockSummary[] = [];
    for (let bn = fromBlockNum; bn <= toBlockNum; bn += 1) {
      if (options?.signal?.aborted) {
        throw new LightClientError(`sync aborted before block #${bn}`);
      }
      const summary = await this.fetchAndApplyBlock(bn, options?.signal);
      applied.push(summary);
      if (options?.onBlock) {
        await options.onBlock(summary);
      }
    }
    return applied;
  }

  /**
   * Queries `/v1/chain/get_info` and cryptographically verifies every block from the
   * client's current verified head up to the remote node's `head_block_num` (or `maxBlocks` /
   * `targetBlockNum` cap).
   */
  async syncToHead(options?: SyncToHeadOptions): Promise<SyncToHeadResult> {
    const chainInfo = await this.getInfo(options?.signal);
    const currentHead = this.client.status().head_block_num;

    let target = chainInfo.head_block_num;
    if (options?.targetBlockNum !== undefined) {
      target = Math.min(target, options.targetBlockNum);
    }
    if (options?.maxBlocks !== undefined) {
      target = Math.min(target, currentHead + Math.max(0, options.maxBlocks));
    }

    const applied =
      target > currentHead
        ? await this.syncRange(currentHead + 1, target, {
            onBlock: options?.onBlock,
            signal: options?.signal,
          })
        : [];

    return {
      applied,
      status: this.client.status(),
      remoteHeadBlockNum: chainInfo.head_block_num,
      chainInfo,
    };
  }

  /** Fetches a two-step `ActionProofResponse` from `POST /v1/chain/get_action_proof`. */
  async fetchActionProof(options: VerifyActionProofOptions): Promise<ActionProofResponse> {
    if (options.actionIndex !== undefined && options.receiptDigest !== undefined) {
      throw new LightClientError("provide either 'actionIndex' or 'receiptDigest', not both");
    }

    const body: Record<string, unknown> = {
      block_num_or_id: String(options.blockNumOrId),
    };
    if (options.actionIndex !== undefined) {
      body.action_index = options.actionIndex;
    }
    if (options.receiptDigest !== undefined) {
      body.receipt_digest = options.receiptDigest;
    }

    const url = `${this.rpcUrl}/v1/chain/get_action_proof`;
    const resp = await this.fetchFn(url, {
      method: "POST",
      body: JSON.stringify(body),
      signal: options.signal,
    });
    if (!resp.ok) {
      throw new RpcHttpError(url, resp.status, await resp.text());
    }
    return (await resp.json()) as ActionProofResponse;
  }

  /**
   * Fetches `/v1/chain/get_action_proof`, verifies the returned two-step
   * `SavannaActionProof` locally inside WebAssembly against this client's own BLS-verified
   * headers and `finality_mroot_claim`, and binds it to the request.
   *
   * Exactly one of `actionIndex` or `receiptDigest` is required. Throws
   * `LightClientBindingError` when the proven block (number or ID), receipt digest, or
   * action index differs from the request, or when any field the server echoes
   * (`block_num`, `block_id`, `action_mroot`, `finality_mroot`, `receipt_digest`,
   * `leaf_index`, `leaf_count`) differs from what was verified.
   */
  async verifyActionProof(options: VerifyActionProofOptions): Promise<VerifiedRpcActionProof> {
    const blockRef = parseBlockRef(options.blockNumOrId);
    if ((options.actionIndex === undefined) === (options.receiptDigest === undefined)) {
      throw new LightClientError(
        "verifyActionProof requires exactly one of 'actionIndex' or 'receiptDigest' so the proof can be bound to the requested action",
      );
    }
    if (
      options.actionIndex !== undefined &&
      (!Number.isSafeInteger(options.actionIndex) || options.actionIndex < 0)
    ) {
      throw new LightClientError("actionIndex must be a non-negative integer");
    }
    const requestedDigest =
      options.receiptDigest !== undefined
        ? normalizeHex64(options.receiptDigest, "receiptDigest")
        : undefined;

    const proof = await this.fetchActionProof(options);
    if (!isRecord(proof) || !isRecord(proof.finality_leaf) || !isRecord(proof.action_proof)) {
      throw new LightClientError("get_action_proof returned a malformed proof object");
    }
    const summary = this.client.verifyFinalizedActionProof(
      proof,
      options.requireFinalized ?? true,
    );

    const ctx = "action proof does not match the request";
    expectBound(ctx, "verified", true, summary.verified);
    // 1. Bind the locally verified block to the requested block.
    if (blockRef.kind === "num") {
      expectBound(ctx, "block_num", blockRef.blockNum, summary.block_num);
    } else {
      expectBound(ctx, "block_id", blockRef.blockId, summary.block_id);
    }
    // 2. Bind the proven action to the requested action identity.
    if (requestedDigest !== undefined) {
      expectBound(ctx, "receipt_digest", requestedDigest, summary.receipt_digest);
    }
    if (options.actionIndex !== undefined) {
      expectBound(ctx, "leaf_index", options.actionIndex, summary.leaf_index);
    }
    // 3. Every field the server echoes must equal what was verified against local headers.
    const echoCtx = "action proof envelope disagrees with the verified proof";
    expectBound(echoCtx, "block_num", summary.block_num, proof.block_num);
    expectBound(echoCtx, "finality_leaf.block_num", summary.block_num, proof.finality_leaf.block_num);
    expectBound(echoCtx, "block_id", summary.block_id, proof.block_id);
    expectBound(echoCtx, "action_mroot", summary.action_mroot, proof.action_mroot);
    expectBound(echoCtx, "finality_leaf.action_mroot", summary.action_mroot, proof.finality_leaf.action_mroot);
    expectBound(echoCtx, "finality_mroot", summary.claimed_finality_mroot, proof.finality_mroot);
    expectBound(echoCtx, "receipt_digest", summary.receipt_digest, proof.receipt_digest);
    expectBound(echoCtx, "leaf_index", summary.leaf_index, proof.leaf_index);
    expectBound(echoCtx, "action_proof.leaf_index", summary.leaf_index, proof.action_proof.leaf_index);
    expectBound(echoCtx, "leaf_count", summary.leaf_count, proof.leaf_count);
    expectBound(echoCtx, "action_proof.leaf_count", summary.leaf_count, proof.action_proof.leaf_count);

    return {
      ...summary,
      proof,
    };
  }

  /** Returns the current verified `LightClientStatus`. */
  status(): LightClientStatus {
    return this.client.status();
  }

  /** Exports the current verified state as a compact portable JSON checkpoint. */
  exportBootstrapJson(): string {
    return this.client.exportBootstrapJson();
  }

  /** Exports the current verified state parsed as a `SavannaBootstrapState` object. */
  exportBootstrap(): SavannaBootstrapState {
    return this.client.exportBootstrap();
  }

  /** Frees the underlying WASM light client instance. */
  free(): void {
    this.client.free();
  }

  [Symbol.dispose](): void {
    this.free();
  }
}
