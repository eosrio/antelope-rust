import { beforeAll, expect, test } from "bun:test";
import { selectAlcorCheckpoint } from "../../../tools/light-client-demo/alcor-snapshot.js";
import { initLightClientWasm, SavannaLightClient } from "../src/client.ts";
import fixture from "./fixtures/savanna_p7_vectors.json";

const { light_bootstrap: pin, headers } = fixture.rpc_e2e;
const operator = "https://light.alcor-test.eosrio.io/v1/chain";
const spring = "https://api.acc.alcor.exchange/v1/chain";
let snapshot;

beforeAll(async () => {
  await initLightClientWasm();
  const client = SavannaLightClient.fromBootstrapJson(
    pin.bootstrap,
    pin.timing_spec,
  );
  try {
    const block = client.applyRpcBlockJson(headers[101]);
    snapshot = {
      ...pin,
      bootstrap: JSON.parse(client.exportBootstrapJson()),
      block_id: block.block_id,
      block_num: block.block_num,
      last_irreversible_block_num: client.status().last_irreversible_block_num,
    };
  } finally {
    client.free();
  }
});

function exchange() {
  const info = {
    chain_id: pin.chain_id,
    last_irreversible_block_num: 101,
    last_irreversible_block_id: headers[101].id,
  };
  const responses = {
    [operator + "/get_info"]: { ...info },
    [spring + "/get_info"]: { ...info },
    [operator + "/get_light_bootstrap"]: structuredClone(snapshot),
    [spring + "/get_block"]: { block_num: 101, id: headers[101].id },
  };
  const requests = [];
  const fetcher = async (url, options) => {
    requests.push({ url, options });
    if (!Object.hasOwn(responses, url))
      throw new Error("Unexpected request: " + url);
    const value = responses[url];
    return value instanceof Response ? value : Response.json(value);
  };
  return { responses, fetcher, requests };
}

test("pinned and unknown startup modes use the release checkpoint without remote reads", async () => {
  const { fetcher, requests } = exchange();
  for (const mode of [undefined, "pinned", "other"]) {
    expect(await selectAlcorCheckpoint(mode, pin, fetcher)).toBe(pin);
  }
  expect(requests).toHaveLength(0);
});

test("opt-in snapshot checks an independently finalized height and verifies the next signed header", async () => {
  const { fetcher, requests, responses } = exchange();
  // The operator has moved ahead. Choose the latest height finalized by both.
  Object.assign(responses[operator + "/get_info"], {
    last_irreversible_block_num: 102,
    last_irreversible_block_id: headers[102].id,
  });
  const selected = await selectAlcorCheckpoint("snapshot", pin, fetcher);
  expect(requests).toHaveLength(4);
  for (const { url, options } of requests) {
    expect(options.credentials).toBe("omit");
    expect(options.redirect).toBe("error");
    expect(options.signal).toBeInstanceOf(AbortSignal);
    if (!url.endsWith("/get_info")) {
      expect(options.method).toBe("POST");
      expect(JSON.parse(options.body)).toEqual({ block_num_or_id: 101 });
    }
  }
  const client = SavannaLightClient.fromBootstrapJson(
    selected.bootstrap,
    pin.timing_spec,
  );
  try {
    expect(client.status().head_block_id).toBe(headers[101].id);
    expect(client.status().blocks_verified).toBe(0);
    const next = client.applyRpcBlockJson(headers[102]);
    expect(next.block_id).toBe(headers[102].id);
    expect(next.qc_verified).toBe(true);
    expect(client.status().blocks_verified).toBe(1);
  } finally {
    client.free();
  }
});

test("snapshot selection rejects inconsistent chain, finality, block identity and timing", async () => {
  const cases = [
    [operator + "/get_info", { chain_id: "0".repeat(64) }],
    [spring + "/get_info", { last_irreversible_block_num: pin.block_num }],
    [spring + "/get_info", { last_irreversible_block_id: "0".repeat(64) }],
    [spring + "/get_block", { id: "0".repeat(64) }],
    [operator + "/get_light_bootstrap", { chain_id: "0".repeat(64) }],
    [operator + "/get_light_bootstrap", { block_num: 102 }],
    [operator + "/get_light_bootstrap", { bootstrap: null }],
    [
      operator + "/get_light_bootstrap",
      { timing_spec: { ...pin.timing_spec, block_interval_ms: 123 } },
    ],
  ];
  for (const [url, change] of cases) {
    const { fetcher, responses } = exchange();
    Object.assign(responses[url], change);
    await expect(
      selectAlcorCheckpoint("snapshot", pin, fetcher),
    ).rejects.toThrow();
  }
});

test("oversized snapshot fails even without a Content-Length", async () => {
  const { fetcher, responses } = exchange();
  responses[operator + "/get_light_bootstrap"] = new Response(
    " ".repeat(1024 * 1024 + 1),
  );
  await expect(selectAlcorCheckpoint("snapshot", pin, fetcher)).rejects.toThrow(
    /size limit/,
  );
});
