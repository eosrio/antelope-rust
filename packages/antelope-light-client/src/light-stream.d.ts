export interface LightStreamSource {
  /** Full WS(S) endpoint, or an HTTPS endpoint when transport is "webtransport". */
  url: string;
  transport?: "websocket" | "webtransport";
  /** Optional HTTPS WebTransport endpoint to try before the WebSocket endpoint. */
  webTransportUrl?: string;
  /** Opt-in CA-trusted HTTPS discovery after WebTransport fails to open. Use the same hostname; the port may differ. */
  webTransportDiscoveryUrl?: string;
}

export type LightStreamStatus =
  "connecting" | "connected" | "retrying" | "unavailable";

export interface LightStreamOptions<T extends { block_num: number }> {
  sources: readonly LightStreamSource[];
  /** Cryptographically verified local height, including the initial trusted checkpoint. */
  getHead(): number;
  /** Synchronously verify and apply the header. Throw on failure. */
  applyHeader(header: Record<string, unknown>): T;
  onVerified?(summary: T, source: LightStreamSource): void;
  /** Operator-supplied metadata, never automatically applied. */
  onBootstrap?(candidate: unknown, source: LightStreamSource): void;
  onStatus?(
    source: LightStreamSource,
    state: LightStreamStatus,
    detail: string,
  ): void;
  retryDelayMs?: number;
  idleTimeoutMs?: number;
}

export function followLightStream<T extends { block_num: number }>(
  options: LightStreamOptions<T>,
): { close(): void };
