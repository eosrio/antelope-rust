import initWasm, {
  SavannaLightClient,
  version,
} from "./wasm/antelope_light_wasm.js";
import { followLightStream } from "./wasm/light-stream.js";

import {
  ALCOR_SPRING_RPC as RPC,
  checkSnapshotFinalizers,
  selectAlcorCheckpoint,
} from "./alcor-snapshot.js";

const CHAIN_ID =
  "a23b0ec475262075fa3b99a38614e243c00275f777fce93e2d70a4f8d367e3fb";
const CHECKPOINT_HASH =
  "b1fc87bb60f344896b95e0bf220d389fd6753e7ac298d78bf85c7602d2c81920";
const PUBLISH_INTERVAL_MS = 125;
const DISPLAY_ROWS = 12;

let initialized = false;
let client;
let head;
let sources, rpcMode;
let active,
  lastId = -1;
let remoteHead,
  sampledAt = 0;

async function read(url, options) {
  const response = await fetch(url, { credentials: "omit", ...options });
  if (!response.ok) {
    throw new Error(
      "HTTP " + response.status + " reading " + new URL(url).pathname,
    );
  }
  return response;
}

// Load local assets while the page discovers the operator's transports. Retain any
// load error until init so the page receives it through the normal worker protocol.
const fixture = new URL(
  "./fixtures/alcor-testnet-bootstrap.json",
  import.meta.url,
);
const assets = Promise.allSettled([
  read(fixture, { signal: AbortSignal.timeout(15000) }).then((r) =>
    r.arrayBuffer(),
  ),
  initWasm(),
]);

async function initialize(config) {
  try {
    sources = config.sources;
    rpcMode = config.rpcMode;
    const [checkpoint, wasm] = await assets;
    if (checkpoint.status === "rejected") throw checkpoint.reason;
    if (wasm.status === "rejected") throw wasm.reason;
    const raw = checkpoint.value;
    const hash = Array.from(
      new Uint8Array(await crypto.subtle.digest("SHA-256", raw)),
      (b) => b.toString(16).padStart(2, "0"),
    ).join("");
    if (hash !== CHECKPOINT_HASH)
      throw new Error("Checkpoint SHA-256 mismatch.");
    const text = new TextDecoder().decode(raw);
    const pin = JSON.parse(text);
    if (pin.chain_id !== CHAIN_ID)
      throw new Error("Checkpoint chain ID mismatch.");
    const snapshotMode = config.startMode === "snapshot";
    const { checkpoint: selected, reference } = await selectAlcorCheckpoint(
      config.startMode,
      pin,
    );
    client = SavannaLightClient.fromBootstrapJson(
      snapshotMode ? JSON.stringify(selected) : text,
      JSON.stringify(pin.timing_spec),
    );
    const status = JSON.parse(client.statusJson());
    head = status.head_block_num;
    if (
      head !== selected.block_num ||
      status.head_block_id !== selected.block_id ||
      status.last_irreversible_block_num !==
        selected.last_irreversible_block_num
    ) {
      throw new Error("Checkpoint header mismatch.");
    }
    const anchor = {
      block_num: head,
      block_id: selected.block_id,
      trust: snapshotMode ? "operator-snapshot" : "pinned",
      // No ready message or streaming until the imported policy agrees.
      finalizers: snapshotMode
        ? checkSnapshotFinalizers(status.active_finalizer_policy, reference)
        : null,
      epoch_ms: pin.timing_spec.epoch_ms,
    };
    postMessage({ type: "ready", version: version(), anchor, status });
  } catch (error) {
    client?.free();
    client = undefined;
    const reason = String(error?.message ?? error);
    const message =
      config.startMode === "snapshot"
        ? "EOS Rio snapshot startup failed. " + reason
        : reason;
    postMessage({ type: "fatal", message });
  }
}

function flush(session) {
  clearTimeout(session.publishTimer);
  session.publishTimer = undefined;
  if (!session.rows.length) return;
  postMessage({
    type: "progress",
    id: session.id,
    status: JSON.parse(client.statusJson()),
    rows: session.rows,
    certificate: session.certificate,
    transport: session.transport,
  });
  session.rows = [];
  session.certificate = undefined;
  session.publishedAt = performance.now();
}

function stop(session) {
  active = undefined;
  clearTimeout(session.pollTimer);
  session.controller.abort();
  session.subscription?.close();
  flush(session);
}

function fail(session, error) {
  if (active !== session) return;
  stop(session);
  postMessage({
    type: "error",
    id: session.id,
    message: String(error?.message ?? error),
  });
}

function record(session, block, elapsed, transport) {
  head = block.block_num;
  session.rows.push({ block, elapsed });
  if (session.rows.length > DISPLAY_ROWS) session.rows.shift();
  if (block.qc_verified) session.certificate = block;
  session.transport = transport;
  if (session.mode === "step") {
    stop(session);
    postMessage({ type: "paused", id: session.id });
    return;
  }
  // Replay can keep timers queued. Publish from the hot path as well as on its trailing edge.
  const remaining =
    PUBLISH_INTERVAL_MS - (performance.now() - session.publishedAt);
  if (remaining <= 0) flush(session);
  else if (session.publishTimer === undefined) {
    session.publishTimer = setTimeout(() => flush(session), remaining);
  }
}

function stream(session) {
  const states = new Map();
  const transports = new Map();
  let elapsed;
  session.subscription = followLightStream({
    sources,
    getHead: () => head,
    applyHeader(header) {
      if (active !== session) throw new Error("Subscription closed.");
      const start = performance.now();
      const result = JSON.parse(
        client.applyRpcBlockJson(JSON.stringify(header)),
      );
      elapsed = performance.now() - start;
      return result;
    },
    onVerified(block, source) {
      if (active !== session) return;
      const transport = transports.get(source);
      const url =
        transport === "WebTransport"
          ? (source.webTransportUrl ?? source.url)
          : source.url;
      record(session, block, elapsed, transport + " · " + new URL(url).host);
    },
    onStatus(source, state, detail) {
      if (active !== session) return;
      states.set(source, state);
      if (state === "connected") transports.set(source, detail);
      const connected = [...states.values()].filter(
        (s) => s === "connected",
      ).length;
      postMessage({
        type: "connection",
        id: session.id,
        connected,
        total: sources.length,
        state,
        detail,
      });
      if (
        state === "unavailable" &&
        sources.every((s) => states.get(s) === "unavailable")
      ) {
        fail(session, "Stream unavailable. " + detail);
      }
    },
  });
}

async function poll(session) {
  try {
    const signal = AbortSignal.any([
      session.controller.signal,
      AbortSignal.timeout(15000),
    ]);
    if (
      Date.now() - sampledAt > 4000 ||
      (session.mode === "step" && head >= remoteHead)
    ) {
      const info = await (
        await read(RPC + "/get_info", { signal, cache: "no-store" })
      ).json();
      if (active !== session) return;
      if (
        info.chain_id !== CHAIN_ID ||
        !Number.isSafeInteger(info.head_block_num)
      ) {
        throw new Error("The RPC did not return a valid Alcor testnet head.");
      }
      remoteHead = info.head_block_num;
      sampledAt = Date.now();
      postMessage({
        type: "network",
        id: session.id,
        head: remoteHead,
        sampledAt,
      });
    }
    const pending = [];
    const end = Math.min(remoteHead, head + (session.mode === "step" ? 1 : 4));
    for (let n = head + 1; n <= end; n++) {
      pending.push(
        read(RPC + "/get_raw_block", {
          method: "POST",
          body: JSON.stringify({ block_num_or_id: n }),
          signal,
        }).then((r) => r.text()),
      );
    }
    const blocks = await Promise.all(pending);
    if (active !== session) return;
    for (const raw of blocks) {
      signal.throwIfAborted();
      const start = performance.now();
      const block = JSON.parse(client.applyRpcBlockJson(raw));
      record(
        session,
        block,
        performance.now() - start,
        "HTTPS · " + new URL(RPC).host,
      );
    }
    if (active === session) {
      session.pollTimer = setTimeout(
        () => void poll(session),
        head < remoteHead ? 250 : 850,
      );
    }
  } catch (error) {
    fail(session, error);
  }
}

self.onmessage = ({ data }) => {
  if (data.type === "init" && !initialized) {
    initialized = true;
    void initialize(data);
    return;
  }
  if (
    data.type !== "mode" ||
    !client ||
    !Number.isSafeInteger(data.id) ||
    data.id <= lastId
  )
    return;
  if (!["pause", "run", "step"].includes(data.mode)) return;
  lastId = data.id;
  if (active) stop(active);
  if (data.mode === "pause") {
    postMessage({ type: "paused", id: data.id });
    return;
  }
  const session = {
    id: data.id,
    mode: data.mode,
    controller: new AbortController(),
    rows: [],
    publishedAt: -Infinity,
  };
  active = session;
  try {
    if (rpcMode) void poll(session);
    else stream(session);
  } catch (error) {
    fail(session, error);
  }
};
