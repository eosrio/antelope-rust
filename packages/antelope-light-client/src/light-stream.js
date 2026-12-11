// Browser ESM. This module carries headers to a caller-owned, checkpointed verifier.
const MAX_FRAME = 2 * 1024 * 1024;
const REPLAY_SLICE_MS = 16;

class StreamDataError extends Error {}

function validateHeight(value, minimum = 0) {
  if (!Number.isSafeInteger(value) || value < minimum || value > 0xffffffff) {
    throw new RangeError("Invalid block height");
  }
  return value;
}

function endpoint(value, protocols) {
  const url = new URL(value);
  if (
    !protocols.includes(url.protocol) ||
    url.username ||
    url.password ||
    url.hash
  ) {
    throw new TypeError("Invalid light-stream endpoint: " + url.origin);
  }
  return url;
}

function websocket(url, signal, onOpen, onFrame) {
  return new Promise((resolve, reject) => {
    const socket = new WebSocket(url);
    function stop() {
      socket.close();
      reject(signal.reason);
    }
    signal.addEventListener("abort", stop, { once: true });
    socket.onopen = onOpen;
    socket.onclose = (event) => {
      signal.removeEventListener("abort", stop);
      if (event.code === 1000) resolve();
      else reject(new Error("WebSocket closed with code " + event.code));
    };
    socket.onerror = () => reject(new Error("WebSocket connection failed"));
    socket.onmessage = (event) => {
      if (signal.aborted) return;
      try {
        onFrame(event.data);
      } catch (error) {
        reject(error);
      }
    };
  });
}

async function webtransport(url, signal, onOpen, onFrame, options) {
  const session = options
    ? new WebTransport(url, options)
    : new WebTransport(url);
  let interrupt;
  const interrupted = new Promise((_, reject) => {
    interrupt = reject;
  });
  const abort = () => interrupt(signal.reason);
  signal.addEventListener("abort", abort, { once: true });

  let remoteClosed = false;
  let awaitingInput = false;
  let closeTimer;
  let stopped = false;
  function endIdleRead() {
    if (remoteClosed && awaitingInput) {
      // A queued read can settle this turn. A closed transport cannot supply new input.
      closeTimer = setTimeout(
        () => interrupt(new Error("WebTransport closed")),
        0,
      );
    }
  }
  session.closed.then(() => {
    remoteClosed = true;
    endIdleRead();
  }, interrupt);

  async function readAvailable(operation) {
    awaitingInput = true;
    endIdleRead();
    try {
      return await operation;
    } finally {
      awaitingInput = false;
      clearTimeout(closeTimer);
    }
  }
  async function receive() {
    await readAvailable(session.ready);
    if (stopped || signal.aborted) return;
    onOpen();
    const streams = session.incomingUnidirectionalStreams.getReader();
    let stream;
    try {
      stream = (await readAvailable(streams.read())).value;
    } finally {
      streams.releaseLock();
    }
    if (stopped || signal.aborted) return;
    if (!stream) throw new Error("WebTransport closed before sending headers");
    const reader = stream.getReader();
    const decoder = new TextDecoder("utf-8", { fatal: true });
    let pending = "";
    let yieldAt = performance.now() + REPLAY_SLICE_MS;
    try {
      while (!signal.aborted) {
        const { value, done } = await readAvailable(reader.read());
        if (stopped || signal.aborted) return;
        if (done) break;
        const text = pending + decoder.decode(value, { stream: true });
        const lastNewline = text.lastIndexOf("\n");
        pending = text.slice(lastNewline + 1);
        if (pending.length > MAX_FRAME)
          throw new Error("Oversized stream frame");

        let start = 0;
        for (;;) {
          // A buffered read resolves as a microtask. Yield to a task so a worker
          // can receive Pause even across a continuous run of buffered chunks.
          if (performance.now() >= yieldAt) {
            await new Promise((resolve) => setTimeout(resolve, 0));
            yieldAt = performance.now() + REPLAY_SLICE_MS;
          }
          if (stopped || signal.aborted) return;
          if (start > lastNewline) break;
          const end = text.indexOf("\n", start);
          onFrame(text.slice(start, end));
          start = end + 1;
        }
      }
      throw new Error("WebTransport header stream closed");
    } finally {
      reader.releaseLock();
    }
  }
  try {
    await Promise.race([receive(), interrupted]);
  } finally {
    stopped = true;
    awaitingInput = false;
    clearTimeout(closeTimer);
    signal.removeEventListener("abort", abort);
    session.close();
  }
}

async function discoverCertificate(discoveryUrl, wt, signal) {
  if (typeof discoveryUrl !== "string") return;
  try {
    const discovery = endpoint(discoveryUrl, ["https:"]);
    if (discovery.hostname !== wt.hostname) return;
    const response = await fetch(discovery.href, {
      cache: "no-store",
      credentials: "omit",
      redirect: "error",
      signal,
    });
    if (signal.aborted || !response.ok) return;
    const {
      webtransport_url: advertisedUrl,
      webtransport_certificate_sha256: digest,
    } = await response.json();
    if (
      typeof digest !== "string" ||
      digest.length !== 64 ||
      /[^0-9a-f]/.test(digest) ||
      typeof advertisedUrl !== "string" ||
      // Compare the full endpoint before adding the subscription's from cursor.
      endpoint(advertisedUrl, ["https:"]).href !== wt.href
    ) {
      return;
    }
    const bytes = new Uint8Array(32);
    for (let i = 0; i < bytes.length; i++) {
      bytes[i] = parseInt(digest.slice(2 * i, 2 * i + 2), 16);
    }
    return bytes.buffer;
  } catch {
    // Unavailable or invalid discovery does not authorize a pinned connection.
  }
}

async function connectWebTransport(peer, url, signal, onOpen, onFrame) {
  let opened = false;
  try {
    await webtransport(
      url,
      signal,
      () => {
        opened = true;
        onOpen();
      },
      onFrame,
    );
  } catch (error) {
    if (opened || signal.aborted || !globalThis.WebTransport) throw error;
    const value = await discoverCertificate(
      peer.source.webTransportDiscoveryUrl,
      peer.wt,
      signal,
    );
    if (!value || signal.aborted) throw error;
    await webtransport(url, signal, onOpen, onFrame, {
      serverCertificateHashes: [{ algorithm: "sha-256", value }],
    });
  }
}

/**
 * Follow independent operators from the local verifier's cursor. All callbacks are synchronous.
 * Wire format: {type:"header",data:<get_block_header with extensions>}, optional
 * {type:"bootstrap",data:<get_light_bootstrap>}, or {type:"error",error:<message>}.
 */
export function followLightStream({
  sources,
  getHead,
  applyHeader,
  onVerified,
  onBootstrap,
  onStatus,
  retryDelayMs = 1000,
  idleTimeoutMs = 30000,
}) {
  if (!Array.isArray(sources) || !sources.length)
    throw new TypeError("At least one light-stream source is required");
  if (typeof getHead !== "function" || typeof applyHeader !== "function")
    throw new TypeError("A checkpointed verifier is required");
  validateHeight(getHead());
  if (
    !(retryDelayMs > 0 && Number.isFinite(retryDelayMs)) ||
    !(idleTimeoutMs > 0 && Number.isFinite(idleTimeoutMs))
  ) {
    throw new TypeError("Light-stream timeouts must be positive");
  }
  const peers = sources.map((source) => {
    const wtOnly = source.transport === "webtransport";
    const ws = wtOnly ? undefined : endpoint(source.url, ["ws:", "wss:"]);
    const wtUrl = wtOnly ? source.url : source.webTransportUrl;
    const wt = wtUrl ? endpoint(wtUrl, ["https:"]) : undefined;
    return { source, ws, wt, controller: null, retryTimer: null, failures: 0 };
  });
  let closed = false;

  function accept(text, source) {
    if (typeof text !== "string" || !text.length || text.length > MAX_FRAME)
      throw new Error("Invalid stream frame");
    const frame = JSON.parse(text);
    if (frame.type === "error")
      throw new StreamDataError(
        String(frame.error ?? "Operator reported a stream error"),
      );
    if (frame.type === "bootstrap") {
      onBootstrap?.(frame.data, source);
      return false;
    }
    if (frame.type !== "header") throw new Error("Unknown stream frame type");
    const header = frame.data;
    const height = validateHeight(header?.block_num, 1);
    const previous = header.signed_block_header?.previous;
    if (
      typeof previous !== "string" ||
      !/^[0-9a-f]{64}$/i.test(previous) ||
      parseInt(previous.slice(0, 8), 16) + 1 !== height
    ) {
      throw new Error("Stream header height disagrees with signed parent");
    }
    const head = validateHeight(getHead());
    if (height <= head) return true; // A different source already delivered this height.
    if (height !== head + 1)
      throw new StreamDataError(
        "Gap before block " + height + "; local head is " + head,
      );
    let summary;
    try {
      summary = applyHeader(header);
    } catch (error) {
      throw new StreamDataError(error?.message ?? String(error));
    }
    if (summary?.block_num !== height)
      throw new StreamDataError("Verifier returned an unexpected block height");
    onVerified?.(summary, source);
    if (getHead() !== height)
      throw new StreamDataError(
        "Verifier did not advance to the supplied block",
      );
    return true;
  }

  async function run(peer, useWT) {
    if (closed) return;
    const { source } = peer;
    const transport = useWT ? "WebTransport" : "WebSocket";
    const url = new URL(useWT ? peer.wt : peer.ws);
    url.searchParams.set("from", String(validateHeight(getHead()) + 1));
    const controller = new AbortController();
    peer.controller = controller;
    let timeout;
    let receivedHeader = false;
    function activity() {
      clearTimeout(timeout);
      timeout = setTimeout(
        () => controller.abort(new Error(transport + " timed out")),
        idleTimeoutMs,
      );
    }
    function frame(text) {
      if (accept(text, source)) {
        receivedHeader = true;
        peer.failures = 0;
      }
      activity();
    }
    let failure;
    try {
      onStatus?.(source, "connecting", transport);
      if (closed) return;
      activity();
      const signal = controller.signal;
      function onOpen() {
        if (!closed && !signal.aborted)
          onStatus?.(source, "connected", transport);
      }
      if (useWT)
        await connectWebTransport(peer, url.href, signal, onOpen, frame);
      else await websocket(url.href, signal, onOpen, frame);
    } catch (error) {
      failure = controller.signal.reason ?? error;
    } finally {
      clearTimeout(timeout);
      controller.abort();
      peer.controller = null;
    }
    if (closed) return;
    const reason = failure?.message ?? "Stream closed";
    if (!failure && !useWT && receivedHeader) {
      // Operators may serve finalized history in bounded windows, then close normally.
      peer.retryTimer = setTimeout(() => void run(peer, false), 25);
    } else if (failure instanceof StreamDataError) {
      onStatus?.(source, "unavailable", reason);
    } else if (useWT && peer.ws) {
      onStatus?.(source, "retrying", reason + "; switching to WebSocket");
      void run(peer, false);
    } else if (
      (useWT && !globalThis.WebTransport) ||
      (!useWT && !globalThis.WebSocket)
    ) {
      onStatus?.(
        source,
        "unavailable",
        transport + " is unavailable in this browser",
      );
    } else {
      const delay = Math.min(
        30000,
        retryDelayMs * 2 ** Math.min(peer.failures++, 8),
      );
      onStatus?.(source, "retrying", reason);
      if (!closed)
        peer.retryTimer = setTimeout(() => void run(peer, useWT), delay);
    }
  }
  queueMicrotask(() => {
    for (const peer of peers) void run(peer, Boolean(peer.wt));
  });
  return {
    close() {
      closed = true;
      for (const peer of peers) {
        clearTimeout(peer.retryTimer);
        peer.controller?.abort(new Error("Subscription closed"));
      }
    },
  };
}
