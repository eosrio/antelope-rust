/**
 * Antelope Deep API & WormWire Live Console Server (zero external npm dependencies).
 *
 * - Serves the single-file interactive console UI (`GET /`) and Antelope Gear logo (`GET /logo.svg`).
 * - Provides a raw binary WebSocket <-> TCP passthrough (`WS /adep`) to `antelope-node`'s `[deep_api]`
 *   listener (default `127.0.0.1:9091`) so the browser speaks native `ADEP` v1 binary frames directly.
 * - Direct browser <-> WormDB traffic bypasses this server completely (`ws://127.0.0.1:6390`, raw
 *   binary WormWire v1 over WormDB's built-in WebSocket gateway).
 * - Proxies `POST /rpc/*` and `GET /metrics-proxy` to the local secondary node for live 3-way latency
 *   benchmarking (WormWire v1 vs ADEP v1 vs legacy HTTP/JSON) and Prometheus telemetry display.
 *
 * Run:
 *   bun run tools/wormwire-console/server.ts
 */

import { join, dirname } from "node:path";

const PORT = Number(process.env.CONSOLE_PORT ?? "8798");
const HOST = process.env.CONSOLE_HOST ?? "127.0.0.1";
const WORMDB_WS_URL = process.env.WORMDB_WS_URL ?? "ws://127.0.0.1:6390";
const ADEP_HOST = process.env.ADEP_HOST ?? "127.0.0.1";
const ADEP_PORT = Number(process.env.ADEP_PORT ?? "9091");
const NODE_HTTP_URL = process.env.NODE_HTTP_URL ?? "http://127.0.0.1:28888";
const NODE_MONITOR_URL = process.env.NODE_MONITOR_URL ?? "http://127.0.0.1:29090";

const SCRIPT_DIR = dirname(Bun.fileURLToPath(import.meta.url));
const INDEX_PATH = join(SCRIPT_DIR, "index.html");
const LOGO_PATH = join(SCRIPT_DIR, "..", "..", "docs", "assets", "logo.svg");

type AdepBridgeData = {
    tcp: Bun.Socket<AdepBridgeData> | null;
    pending: Uint8Array[];
    closed: boolean;
};

function toUint8Array(msg: string | Buffer | ArrayBuffer | Uint8Array): Uint8Array {
    if (typeof msg === "string") return new TextEncoder().encode(msg);
    if (msg instanceof Uint8Array) return msg;
    return new Uint8Array(msg);
}

const server = Bun.serve<AdepBridgeData>({
    hostname: HOST,
    port: PORT,
    async fetch(req, srv) {
        const url = new URL(req.url);

        if (url.pathname === "/adep") {
            const upgraded = srv.upgrade(req, {
                data: { tcp: null, pending: [], closed: false },
            });
            if (upgraded) return undefined;
            return new Response("WebSocket upgrade required", { status: 426 });
        }

        if (url.pathname === "/" || url.pathname === "/index.html") {
            return new Response(Bun.file(INDEX_PATH), {
                headers: {
                    "Content-Type": "text/html; charset=utf-8",
                    "Cache-Control": "no-store",
                },
            });
        }

        if (url.pathname === "/logo.svg") {
            return new Response(Bun.file(LOGO_PATH), {
                headers: {
                    "Content-Type": "image/svg+xml; charset=utf-8",
                    "Cache-Control": "public, max-age=3600",
                },
            });
        }

        if (url.pathname === "/api/config") {
            return Response.json({
                wormdbWsUrl: WORMDB_WS_URL,
                adepWsUrl: `ws://${HOST}:${PORT}/adep`,
                adepTcpEndpoint: `${ADEP_HOST}:${ADEP_PORT}`,
                nodeHttpEndpoint: NODE_HTTP_URL,
                nodeMonitorEndpoint: NODE_MONITOR_URL,
                keyPrefix: "antelope:",
                pubChannel: "antelope:events",
                network: "alcor-testnet",
            });
        }

        if (url.pathname === "/metrics-proxy" && req.method === "GET") {
            try {
                const upstream = await fetch(`${NODE_MONITOR_URL}/metrics`, {
                    signal: AbortSignal.timeout(4000),
                });
                const body = await upstream.text();
                return new Response(body, {
                    status: upstream.status,
                    headers: {
                        "Content-Type": "text/plain; charset=utf-8",
                        "Cache-Control": "no-store",
                    },
                });
            } catch (err) {
                return Response.json(
                    { error: `Monitor metrics unreachable at ${NODE_MONITOR_URL}: ${String(err)}` },
                    { status: 502 },
                );
            }
        }

        if (url.pathname.startsWith("/rpc/")) {
            const upstreamPath = url.pathname.slice("/rpc".length);
            if (!upstreamPath.startsWith("/v1/chain/")) {
                return Response.json({ error: "Only read-only /v1/chain/* routes allowed" }, { status: 403 });
            }
            try {
                const body = req.method === "GET" || req.method === "HEAD" ? undefined : await req.arrayBuffer();
                const upstream = await fetch(`${NODE_HTTP_URL}${upstreamPath}`, {
                    method: req.method,
                    headers: { "Content-Type": "application/json" },
                    body,
                    signal: AbortSignal.timeout(5000),
                });
                const resBody = await upstream.arrayBuffer();
                return new Response(resBody, {
                    status: upstream.status,
                    headers: {
                        "Content-Type": upstream.headers.get("content-type") ?? "application/json",
                        "Cache-Control": "no-store",
                    },
                });
            } catch (err) {
                return Response.json(
                    { error: `Node HTTP RPC unreachable at ${NODE_HTTP_URL}: ${String(err)}` },
                    { status: 502 },
                );
            }
        }

        return new Response("Not Found", { status: 404 });
    },
    websocket: {
        maxPayloadLength: 16 * 1024 * 1024,
        async open(ws) {
            try {
                const tcp = await Bun.connect<AdepBridgeData>({
                    hostname: ADEP_HOST,
                    port: ADEP_PORT,
                    data: ws.data,
                    socket: {
                        data(_socket, chunk) {
                            if (!ws.data.closed) {
                                ws.sendBinary(chunk);
                            }
                        },
                        close() {
                            ws.data.tcp = null;
                            if (!ws.data.closed) {
                                ws.close(1000, "ADEP upstream closed");
                            }
                        },
                        error(_socket, err) {
                            ws.data.tcp = null;
                            if (!ws.data.closed) {
                                ws.close(1011, `ADEP TCP error: ${err.message}`);
                            }
                        },
                    },
                });
                if (ws.data.closed) {
                    tcp.end();
                    return;
                }
                ws.data.tcp = tcp;
                for (const buf of ws.data.pending) {
                    tcp.write(buf);
                }
                ws.data.pending = [];
            } catch (err) {
                ws.close(1011, `Cannot reach ADEP TCP ${ADEP_HOST}:${ADEP_PORT}: ${String(err)}`);
            }
        },
        message(ws, message) {
            const bytes = toUint8Array(message);
            if (ws.data.tcp) {
                ws.data.tcp.write(bytes);
            } else {
                ws.data.pending.push(bytes);
            }
        },
        close(ws) {
            ws.data.closed = true;
            ws.data.pending = [];
            if (ws.data.tcp) {
                try {
                    ws.data.tcp.end();
                } catch {
                    // ignore already closed socket
                }
                ws.data.tcp = null;
            }
        },
    },
});

console.log(`Antelope Deep API & WormWire Live Console listening on http://${HOST}:${PORT}`);
console.log(`  WormDB direct WS  : ${WORMDB_WS_URL}`);
console.log(`  ADEP v1 WS bridge : ws://${HOST}:${PORT}/adep -> tcp://${ADEP_HOST}:${ADEP_PORT}`);
console.log(`  Node RPC bench    : ${NODE_HTTP_URL}`);
console.log(`  Node Monitor      : ${NODE_MONITOR_URL}`);
