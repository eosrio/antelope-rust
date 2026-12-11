import { afterEach, beforeAll, expect, test } from "bun:test";
import fixture from "./fixtures/savanna_p7_vectors.json";
import { initLightClientWasm, SavannaLightClient } from "../src/client.ts";
import { followLightStream } from "@eosrio/antelope-light-client/stream";

const { headers, light_bootstrap: bootstrap } = fixture.rpc_e2e;
const WEBTRANSPORT_URL =
  "https://example.invalid:8443/v1/chain/light_stream?chain=alcor";
const DISCOVERY_URL = "https://example.invalid/v1/chain/get_light_stream_info";
const CERTIFICATE_DIGEST = "0123456789abcdef".repeat(4);
const cleanup = [];
beforeAll(() => initLightClientWasm());
afterEach(() => {
  for (const dispose of cleanup.splice(0).reverse()) dispose();
});

function verifier() {
  const client = SavannaLightClient.fromBootstrapJson(
    bootstrap.bootstrap,
    bootstrap.timing_spec,
  );
  cleanup.push(() => client.free());
  return {
    getHead: () => client.status().head_block_num,
    applyHeader: (header) => client.applyRpcBlockJson(header),
    client,
  };
}

function listen(options) {
  const stream = followLightStream({ retryDelayMs: 5, ...options });
  cleanup.push(() => stream.close());
  return stream;
}

function serve(open) {
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(req, server) {
      const from = Number(new URL(req.url).searchParams.get("from"));
      if (server.upgrade(req, { data: { from } })) return;
      return new Response("Upgrade required", { status: 426 });
    },
    websocket: { open, message() {} },
  });
  cleanup.push(() => server.stop(true));
  return { url: `ws://127.0.0.1:${server.port}/v1/chain/light_stream` };
}

function frame(height) {
  return JSON.stringify({ type: "header", data: headers[height] });
}

function replaceGlobal(name, value) {
  const old = Object.getOwnPropertyDescriptor(globalThis, name);
  Object.defineProperty(globalThis, name, { configurable: true, value });
  cleanup.push(() => {
    if (old) Object.defineProperty(globalThis, name, old);
    else delete globalThis[name];
  });
}

function replaceWebTransport(FakeTransport) {
  replaceGlobal("WebTransport", FakeTransport);
}

test("a WebSocket reconnect requests the next verified height, deduplicates overlaps, and never adopts a remote bootstrap", async () => {
  const seen = [],
    positions = [],
    candidates = [];
  const done = Promise.withResolvers();
  const source = serve((socket) => {
    positions.push(socket.data.from);
    socket.send(
      JSON.stringify({ type: "bootstrap", data: { block_num: 9999 } }),
    );
    if (socket.data.from === 101) {
      socket.send(frame(101));
      socket.send(frame(102));
      socket.close();
    } else {
      socket.send(frame(102));
      socket.send(frame(103));
      socket.send(frame(104));
    }
  });
  const local = verifier();
  const stream = listen({
    sources: [source],
    ...local,
    onBootstrap: (candidate) => candidates.push(candidate.block_num),
    onVerified(summary) {
      seen.push(summary.block_num);
      if (summary.block_num === 104) {
        stream.close();
        done.resolve();
      }
    },
  });
  await done.promise;
  expect(positions).toEqual([101, 103]);
  expect(candidates).toEqual([9999, 9999]);
  expect(seen).toEqual([101, 102, 103, 104]);
  expect(local.client.status().last_irreversible_block_num).toBe(102);
});

test("a gapped source stops while an independent source advances the same verifier", async () => {
  const gap = Promise.withResolvers(),
    finished = Promise.withResolvers();
  const hole = serve((socket) => socket.send(frame(104)));
  const good = serve((socket) =>
    gap.promise.then(() => {
      for (const n of [101, 102, 103, 104, 104]) socket.send(frame(n));
    }),
  );
  const local = verifier(),
    seen = [];
  listen({
    sources: [hole, good],
    ...local,
    onStatus(source, state, reason) {
      if (source === hole && state === "unavailable") gap.resolve(reason);
    },
    onVerified(summary) {
      seen.push(summary.block_num);
      if (summary.block_num === 104) finished.resolve();
    },
  });
  expect(await gap.promise).toContain("Gap");
  await finished.promise;
  expect(seen).toEqual([101, 102, 103, 104]);
});

test("terminal server error retains the trust anchor and surfaces the operator reason", async () => {
  const unavailable = Promise.withResolvers();
  const source = serve((socket) =>
    socket.send(
      JSON.stringify({ type: "error", error: "history unavailable" }),
    ),
  );
  const local = verifier();
  listen({
    sources: [source],
    ...local,
    onStatus(_source, state, reason) {
      if (state === "unavailable") unavailable.resolve(reason);
    },
  });
  expect(await unavailable.promise).toBe("history unavailable");
  expect(local.getHead()).toBe(100);
});

test("WebTransport reassembles split NDJSON then WebSocket resumes from its verified head", async () => {
  const positions = [],
    seen = [],
    finished = Promise.withResolvers();
  const discoveries = [];
  const constructorOptions = [];
  replaceGlobal("fetch", (url) => {
    discoveries.push(url);
    return Promise.resolve(new Response(null, { status: 404 }));
  });
  replaceWebTransport(
    class {
      ready = Promise.resolve();
      closed = new Promise(() => {});
      close() {}
      constructor(url, options) {
        constructorOptions.push(options);
        positions.push(["wt", new URL(url).searchParams.get("from")]);
        const bytes = new TextEncoder().encode(
          frame(101) + "\n" + frame(102) + "\n",
        );
        this.incomingUnidirectionalStreams = new ReadableStream({
          start(streams) {
            streams.enqueue(
              new ReadableStream({
                start(controller) {
                  for (let i = 0; i < bytes.length; i += 101)
                    controller.enqueue(bytes.subarray(i, i + 101));
                  controller.close();
                },
              }),
            );
            streams.close();
          },
        });
      }
    },
  );
  const source = serve((socket) => {
    positions.push(["ws", String(socket.data.from)]);
    socket.send(frame(103));
  });
  const local = verifier();
  const stream = listen({
    sources: [
      {
        ...source,
        webTransportUrl: WEBTRANSPORT_URL,
        webTransportDiscoveryUrl: DISCOVERY_URL,
      },
    ],
    ...local,
    onVerified(summary) {
      seen.push(summary.block_num);
      if (summary.block_num === 103) {
        stream.close();
        finished.resolve();
      }
    },
  });
  await finished.promise;
  expect(positions).toEqual([
    ["wt", "101"],
    ["ws", "103"],
  ]);
  expect(seen).toEqual([101, 102, 103]);
  expect(constructorOptions).toEqual([undefined]);
  expect(discoveries).toEqual([]);
});

test.each([
  ["CA handshake rejected", { pinned: true }],
  ["CA constructor failed", { pinned: true, constructorFailure: true }],
  ["advertised port differs", {
    advertisedUrl: WEBTRANSPORT_URL.replace(":8443", ":9443"),
  }],
  ["advertised query differs", {
    advertisedUrl: WEBTRANSPORT_URL.replace("chain=alcor", "chain=other"),
  }],
  ["malformed digest", { advertisedPin: CERTIFICATE_DIGEST + "\n" }],
  ["no advertised digest", { advertisedPin: null }],
  ["pinned handshake rejected", { pinned: true, pinnedFailure: true }],
  ["discovery hostname differs", {
    discoveryUrl: DISCOVERY_URL.replace("example.invalid", "other.invalid"),
  }],
  ["discovery is not HTTPS", {
    discoveryUrl: DISCOVERY_URL.replace("https:", "http:"),
  }],
])("WebTransport certificate discovery: %s", async (_, {
  pinned = false,
  constructorFailure = false,
  pinnedFailure = false,
  discoveryUrl = DISCOVERY_URL,
  advertisedUrl = WEBTRANSPORT_URL,
  advertisedPin = CERTIFICATE_DIGEST,
}) => {
  const attempts = [];
  const discoveries = [];
  const fallback = [];
  replaceGlobal("fetch", (url, options) => {
    discoveries.push([url, options]);
    return Promise.resolve(Response.json({
      webtransport_url: advertisedUrl,
      webtransport_certificate_sha256: advertisedPin,
    }));
  });
  replaceWebTransport(class {
    closed = new Promise(() => {});
    constructor(url, options) {
      attempts.push([url, options]);
      if (!options && constructorFailure) throw new Error("CA constructor failed");
      if (!options || pinnedFailure) {
        this.ready = Promise.reject(new Error("Certificate rejected"));
      } else {
        this.ready = Promise.resolve();
        this.incomingUnidirectionalStreams = ReadableStream.from([
          ReadableStream.from([new TextEncoder().encode(frame(101) + "\n")]),
        ]);
      }
    }
    close() {}
  });
  const source = serve((socket) => {
    fallback.push(socket.data.from);
    socket.send(frame(101));
  });
  const finished = Promise.withResolvers();
  const stream = listen({
    sources: [{
      ...source,
      webTransportUrl: WEBTRANSPORT_URL,
      webTransportDiscoveryUrl: discoveryUrl,
    }],
    ...verifier(),
    onVerified(summary) {
      stream.close();
      finished.resolve(summary.block_num);
    },
  });
  expect(await finished.promise).toBe(101);
  expect(fallback).toEqual(pinned && !pinnedFailure ? [] : [101]);
  expect(discoveries).toEqual(discoveryUrl === DISCOVERY_URL ? [[
    DISCOVERY_URL,
    {
      cache: "no-store",
      credentials: "omit",
      redirect: "error",
      signal: expect.any(AbortSignal),
    },
  ]] : []);
  const requestUrl = WEBTRANSPORT_URL + "&from=101";
  expect(attempts).toEqual(pinned ? [
    [requestUrl, undefined],
    [requestUrl, {
      serverCertificateHashes: [{
        algorithm: "sha-256",
        value: Uint8Array.from(
          CERTIFICATE_DIGEST.match(/../g), (pair) => parseInt(pair, 16),
        ).buffer,
      }],
    }],
  ] : [[requestUrl, undefined]]);
});

test("closing during certificate discovery cancels the lookup and prevents dialing", async () => {
  const fetching = Promise.withResolvers();
  const response = Promise.withResolvers();
  let attempts = 0;
  let fallback = 0;
  replaceGlobal("fetch", (_, { signal }) => {
    fetching.resolve(signal);
    return response.promise;
  });
  replaceWebTransport(class {
    constructor() {
      attempts++;
      throw new Error("CA constructor failed");
    }
  });
  const source = serve(() => { fallback++; });
  const stream = listen({
    sources: [{
      ...source,
      webTransportUrl: WEBTRANSPORT_URL,
      webTransportDiscoveryUrl: DISCOVERY_URL,
    }],
    ...verifier(),
  });
  const signal = await fetching.promise;
  stream.close();
  expect(signal.aborted).toBe(true);
  response.resolve(Response.json({
    webtransport_url: WEBTRANSPORT_URL,
    webtransport_certificate_sha256: CERTIFICATE_DIGEST,
  }));
  await Bun.sleep(0);
  expect(attempts).toBe(1);
  expect(fallback).toBe(0);
});

test("a WebTransport reconnect discovers the rotated pin at the verified cursor", async () => {
  const digests = [CERTIFICATE_DIGEST, "fedcba9876543210".repeat(4)];
  const attempts = [];
  let lookups = 0;
  replaceGlobal("fetch", () =>
    Promise.resolve(Response.json({
      webtransport_url: WEBTRANSPORT_URL,
      webtransport_certificate_sha256: digests[lookups++],
    })),
  );
  replaceWebTransport(
    class {
      closed = new Promise(() => {});
      constructor(url, options) {
        const from = Number(new URL(url).searchParams.get("from"));
        const hash = options?.serverCertificateHashes[0].value;
        attempts.push([from, hash ? Buffer.from(hash).toString("hex") : null]);
        if (!hash) {
          this.ready = Promise.reject(new Error("Certificate rejected"));
          return;
        }
        this.ready = Promise.resolve();
        this.incomingUnidirectionalStreams = ReadableStream.from([
          ReadableStream.from([new TextEncoder().encode(frame(from) + "\n")]),
        ]);
      }
      close() {}
    },
  );
  const finished = Promise.withResolvers();
  const stream = listen({
    sources: [
      {
        url: WEBTRANSPORT_URL,
        transport: "webtransport",
        webTransportDiscoveryUrl: DISCOVERY_URL,
      },
    ],
    ...verifier(),
    onVerified(summary) {
      if (summary.block_num === 102) {
        stream.close();
        finished.resolve();
      }
    },
  });
  await finished.promise;
  expect(lookups).toBe(2);
  expect(attempts).toEqual([
    [101, null],
    [101, digests[0]],
    [102, null],
    [102, digests[1]],
  ]);
});

test("closing during reconnect backoff cancels subsequent socket attempts", async () => {
  const retry = Promise.withResolvers();
  let attempts = 0;
  const source = serve((socket) => {
    attempts++;
    socket.close();
  });
  const stream = listen({
    sources: [source],
    ...verifier(),
    onStatus(_source, state) {
      if (state === "retrying") retry.resolve();
    },
  });
  await retry.promise;
  stream.close();
  await Bun.sleep(30);
  expect(attempts).toBe(1);
});

test("normal close after new or duplicate headers continues without failure backoff", async () => {
  const positions = [],
    states = [],
    verified = [];
  const done = Promise.withResolvers();
  const source = serve((socket) => {
    positions.push(socket.data.from);
    if (positions.length <= 2) {
      socket.send(frame(101)); // New on first connection, duplicate on second.
      socket.close(1000);
    } else {
      socket.send(frame(102));
    }
  });
  const stream = listen({
    sources: [source],
    ...verifier(),
    retryDelayMs: 10000,
    onStatus(_source, state) {
      states.push(state);
    },
    onVerified(summary) {
      verified.push(summary.block_num);
      if (summary.block_num === 102) {
        stream.close();
        done.resolve();
      }
    },
  });
  await done.promise;
  expect(positions).toEqual([101, 102, 102]);
  expect(verified).toEqual([101, 102]);
  expect(states.filter((s) => s === "retrying")).toHaveLength(0);
});

test("malformed frames trigger retry backoff even when followed by normal close", async () => {
  const done = Promise.withResolvers(),
    states = [];
  let attempts = 0;
  const source = serve((socket) => {
    if (++attempts === 1) {
      socket.send("{");
      socket.close(1000);
    } else {
      socket.send(frame(101));
    }
  });
  const stream = listen({
    sources: [source],
    ...verifier(),
    onStatus(_source, state) {
      states.push(state);
    },
    onVerified() {
      stream.close();
      done.resolve();
    },
  });
  await done.promise;
  expect(attempts).toBe(2);
  expect(states.filter((s) => s === "retrying")).toHaveLength(1);
});

test.each([1, 128])(
  "a timer can close a WebTransport replay with %i headers per buffered chunk",
  async (chunkSize) => {
    const frames = Array.from(
      { length: 128 },
      (_, i) =>
        JSON.stringify({
          type: "header",
          data: {
            block_num: i + 1,
            signed_block_header: {
              previous: i.toString(16).padStart(8, "0") + "0".repeat(56),
            },
          },
        }) + "\n",
    );
    const chunks = [];
    const encoder = new TextEncoder();
    for (let i = 0; i < frames.length; i += chunkSize) {
      chunks.push(encoder.encode(frames.slice(i, i + chunkSize).join("")));
    }
    replaceWebTransport(
      class {
        ready = Promise.resolve();
        closed = new Promise(() => {});
        incomingUnidirectionalStreams = ReadableStream.from([
          ReadableStream.from(chunks),
        ]);
        close() {}
      },
    );
    let head = 0;
    const paused = Promise.withResolvers();
    const stream = listen({
      sources: [
        {
          transport: "webtransport",
          url: "https://example.invalid/v1/chain/light_stream",
        },
      ],
      getHead: () => head,
      applyHeader(header) {
        head = header.block_num;
        if (head === 1) {
          setTimeout(() => {
            stream.close();
            paused.resolve(head);
          }, 0);
          // One expensive but synchronous verification while Pause is waiting.
          Bun.sleepSync(24);
        }
        return { block_num: head };
      },
    });
    const stoppedAt = await paused.promise;
    expect(stoppedAt).toBeGreaterThan(0);
    expect(stoppedAt).toBeLessThan(frames.length);
    await Bun.sleep(10);
    expect(head).toBe(stoppedAt);
  },
);

test("clean WebTransport close drains buffered headers before WebSocket resumes", async () => {
  const ended = Promise.withResolvers();
  const finished = Promise.withResolvers();
  const fallback = [];
  const seen = [];
  // One chunk is being decoded when the session closes. Another is already readable.
  const chunks = [[101, 102], [103]].map((group) =>
    new TextEncoder().encode(group.map((n) => frame(n) + "\n").join("")),
  );
  replaceWebTransport(
    class {
      ready = Promise.resolve();
      closed = ended.promise;
      incomingUnidirectionalStreams = ReadableStream.from([
        ReadableStream.from(chunks),
      ]);
      close() {}
    },
  );
  const source = serve((socket) => {
    fallback.push(socket.data.from);
    for (let n = socket.data.from; n <= 104; n++) socket.send(frame(n));
  });
  const local = verifier();
  const stream = listen({
    sources: [
      {
        ...source,
        webTransportUrl: "https://example.invalid/v1/chain/light_stream",
      },
    ],
    ...local,
    onVerified(summary) {
      seen.push(summary.block_num);
      if (summary.block_num === 101) {
        ended.resolve({});
        Bun.sleepSync(24); // The scheduled replay yield occurs before header 102.
      }
      if (summary.block_num === 104) {
        stream.close();
        finished.resolve();
      }
    },
  });
  await finished.promise;
  expect(seen).toEqual([101, 102, 103, 104]);
  expect(fallback).toEqual([104]);
});

test.each(["handshake", "incoming stream", "first header", "local timeout"])(
  "an idle WebTransport %s releases the connection for WebSocket fallback",
  async (stage) => {
    const never = new Promise(() => {});
    replaceWebTransport(
      class {
        ready = stage === "handshake" ? never : Promise.resolve();
        closed = stage === "local timeout" ? never : Bun.sleep(5);
        incomingUnidirectionalStreams =
          stage === "incoming stream"
            ? new ReadableStream()
            : ReadableStream.from([new ReadableStream()]);
        close() {}
      },
    );
    const fallback = [];
    const source = serve((socket) => {
      fallback.push(socket.data.from);
      socket.send(frame(101));
    });
    const finished = Promise.withResolvers();
    const stream = listen({
      sources: [
        {
          ...source,
          webTransportUrl: "https://example.invalid/v1/chain/light_stream",
        },
      ],
      ...verifier(),
      idleTimeoutMs: stage === "local timeout" ? 50 : 60000,
      onVerified() {
        stream.close();
        finished.resolve();
      },
    });
    await finished.promise;
    expect(fallback).toEqual([101]);
  },
);
