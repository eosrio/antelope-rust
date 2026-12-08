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

/** Error raised when an Antelope RPC HTTP endpoint returns a non-2xx response or invalid payload. */
export class RpcHttpError extends LightClientError {
  readonly status: number;
  readonly url: string;
  readonly responseBody: string;

  constructor(url: string, status: number, responseBody: string) {
    super(`RPC ${url} failed with HTTP ${status}: ${responseBody.slice(0, 512)}`);
    this.name = "RpcHttpError";
    this.status = status;
    this.url = url;
    this.responseBody = responseBody;
  }
}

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

/** Options for `AntelopeRpcLightSync.bootstrapFromNode` (`antelope-node` fast mode). */
export interface BootstrapFromNodeOptions extends RpcSyncBaseOptions {
  /** Request a bootstrap checkpoint approximately N blocks behind head to immediately verify live blocks. */
  blocksBehindHead?: number;
  /** Request a bootstrap checkpoint at a specific block height or 64-char hex block ID. */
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
  /** Zero-based index of the action receipt inside the block's Savanna action tree. */
  actionIndex?: number;
  /** Exact 64-char hex action receipt digest (`SHA-256(fc::raw::pack(action_receipt))`). */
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

function resolveFetch(customFetch?: FetchLike): FetchLike {
  if (customFetch !== undefined) {
    return customFetch;
  }
  if (typeof globalThis.fetch !== "function") {
    throw new LightClientError("No global `fetch` available; pass a custom `fetch` implementation.");
  }
  return globalThis.fetch.bind(globalThis) as FetchLike;
}

/**
 * Trustless HTTP RPC synchronizer pairing `SavannaLightClient` with either:
 *
 * 1. **`antelope-node` fast mode:** zero-snapshot bootstrap via `/v1/chain/get_light_bootstrap`,
 *    header-only sync via `/v1/chain/get_block_header` (`include_extensions: true`), and
 *    two-step trustless action inclusion proofs via `/v1/chain/get_action_proof`.
 * 2. **Stock Spring `nodeos` mode:** bootstrap from a Spring v8 portable snapshot prefix or
 *    saved JSON checkpoint, following blocks via `/v1/chain/get_block_header` with automatic
 *    fallback to `/v1/chain/get_raw_block` (and `/v1/chain/get_block`).
 */
export class AntelopeRpcLightSync {
  readonly rpcUrl: string;
  readonly client: SavannaLightClient;
  readonly bootstrapResponse: LightBootstrapResponse | null;

  private readonly fetchFn: FetchLike;
  private readonly extraHeaders: Record<string, string>;
  private preferRawBlock: boolean;

  private constructor(
    rpcUrl: string,
    client: SavannaLightClient,
    fetchFn: FetchLike,
    extraHeaders: Record<string, string>,
    preferRawBlock: boolean,
    bootstrapResponse: LightBootstrapResponse | null,
  ) {
    this.rpcUrl = rpcUrl;
    this.client = client;
    this.fetchFn = fetchFn;
    this.extraHeaders = { ...extraHeaders };
    this.preferRawBlock = preferRawBlock;
    this.bootstrapResponse = bootstrapResponse;
  }

  /**
   * Fast-mode bootstrap against an `antelope-node` RPC endpoint via `/v1/chain/get_light_bootstrap`.
   * Automatically initializes the WASM runtime if not yet initialized.
   */
  static async bootstrapFromNode(
    options: BootstrapFromNodeOptions,
  ): Promise<AntelopeRpcLightSync> {
    await initLightClientWasm(options.wasmSource);

    const rpcUrl = normalizeRpcUrl(options.rpcUrl);
    const fetchFn = resolveFetch(options.fetch);
    const headers = options.headers ?? {};

    const body: Record<string, unknown> = {};
    if (options.blockNumOrId !== undefined) {
      body.block_num_or_id = String(options.blockNumOrId);
    } else if (options.blocksBehindHead !== undefined) {
      body.blocks_behind_head = options.blocksBehindHead;
    }

    const url = `${rpcUrl}/v1/chain/get_light_bootstrap`;
    const resp = await fetchFn(url, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        ...headers,
      },
      body: JSON.stringify(body),
      signal: options.signal,
    });
    if (!resp.ok) {
      throw new RpcHttpError(url, resp.status, await resp.text());
    }
    const payload = (await resp.json()) as LightBootstrapResponse;
    const timingSpec: TimingSpecInput | undefined = options.timingSpec ?? payload.timing_spec;
    const client = SavannaLightClient.fromBootstrapJson(payload, timingSpec);

    return new AntelopeRpcLightSync(
      rpcUrl,
      client,
      fetchFn,
      headers,
      options.preferRawBlock ?? false,
      payload,
    );
  }

  /**
   * Stock Spring `nodeos` mode: bootstrap from an uncompressed Spring v8 portable snapshot
   * prefix buffer (validates magic + v8 header and rejects v7 and older).
   */
  static fromSnapshotV8Prefix(options: SnapshotV8PrefixSyncOptions): AntelopeRpcLightSync {
    const rpcUrl = normalizeRpcUrl(options.rpcUrl);
    const fetchFn = resolveFetch(options.fetch);
    const client = SavannaLightClient.fromSnapshotV8Prefix(
      options.snapshotPrefixBytes,
      options.timingSpec,
    );
    return new AntelopeRpcLightSync(
      rpcUrl,
      client,
      fetchFn,
      options.headers ?? {},
      options.preferRawBlock ?? false,
      null,
    );
  }

  /**
   * Stock Spring `nodeos` mode: bootstrap from raw Spring v8 `eosio::chain::block_state`
   * section payload bytes.
   */
  static fromSnapshotV8Section(options: SnapshotV8SectionSyncOptions): AntelopeRpcLightSync {
    const rpcUrl = normalizeRpcUrl(options.rpcUrl);
    const fetchFn = resolveFetch(options.fetch);
    const client = SavannaLightClient.fromSnapshotV8Section(
      options.sectionBytes,
      options.timingSpec,
    );
    return new AntelopeRpcLightSync(
      rpcUrl,
      client,
      fetchFn,
      options.headers ?? {},
      options.preferRawBlock ?? false,
      null,
    );
  }

  /**
   * Resume from a previously exported `SavannaBootstrapState` checkpoint (or cached
   * `LightBootstrapResponse` envelope) against any `antelope-node` or Spring `nodeos` RPC.
   */
  static fromBootstrapJson(options: BootstrapJsonSyncOptions): AntelopeRpcLightSync {
    const rpcUrl = normalizeRpcUrl(options.rpcUrl);
    const fetchFn = resolveFetch(options.fetch);
    const client = SavannaLightClient.fromBootstrapJson(options.bootstrap, options.timingSpec);
    return new AntelopeRpcLightSync(
      rpcUrl,
      client,
      fetchFn,
      options.headers ?? {},
      options.preferRawBlock ?? false,
      null,
    );
  }

  /** Wraps an already-bootstrapped `SavannaLightClient` with RPC sync helpers. */
  static fromClient(options: ExistingClientSyncOptions): AntelopeRpcLightSync {
    const rpcUrl = normalizeRpcUrl(options.rpcUrl);
    const fetchFn = resolveFetch(options.fetch);
    return new AntelopeRpcLightSync(
      rpcUrl,
      options.client,
      fetchFn,
      options.headers ?? {},
      options.preferRawBlock ?? false,
      null,
    );
  }

  /** Queries `GET /v1/chain/get_info` from the configured RPC endpoint. */
  async getInfo(signal?: AbortSignal): Promise<ChainInfoResponse> {
    const url = `${this.rpcUrl}/v1/chain/get_info`;
    const resp = await this.fetchFn(url, {
      method: "GET",
      headers: { ...this.extraHeaders },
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
        headers: {
          "content-type": "application/json",
          ...this.extraHeaders,
        },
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
      headers: {
        "content-type": "application/json",
        ...this.extraHeaders,
      },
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
        headers: {
          "content-type": "application/json",
          ...this.extraHeaders,
        },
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
      headers: {
        "content-type": "application/json",
        ...this.extraHeaders,
      },
      body: JSON.stringify(body),
      signal: options.signal,
    });
    if (!resp.ok) {
      throw new RpcHttpError(url, resp.status, await resp.text());
    }
    return (await resp.json()) as ActionProofResponse;
  }

  /**
   * Fetches `/v1/chain/get_action_proof` and verifies the returned two-step
   * `SavannaActionProof` locally inside WebAssembly against this client's own
   * BLS-verified headers and `finality_mroot_claim`.
   */
  async verifyActionProof(options: VerifyActionProofOptions): Promise<VerifiedRpcActionProof> {
    const proof = await this.fetchActionProof(options);
    const summary = this.client.verifyFinalizedActionProof(
      proof,
      options.requireFinalized ?? true,
    );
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
