import { afterEach, expect, spyOn, test } from "bun:test";
import {
  sampleAlcorHead,
  timelineProgress,
} from "../../../tools/light-client-demo/alcor-timeline.js";

const info = {
  chain_id: "a23b0ec475262075fa3b99a38614e243c00275f777fce93e2d70a4f8d367e3fb",
  head_block_num: 1001,
  head_block_time: "2026-12-11T07:00:00.200",
};

let fetchMock;
afterEach(() => fetchMock?.mockRestore());

test("progress counts only headers between the checkpoint and sampled head", () => {
  expect(timelineProgress(100, 100, 120)).toEqual({
    remaining: 20,
    percent: 0,
  });
  expect(timelineProgress(100, 105, 120)).toEqual({
    remaining: 15,
    percent: 25,
  });
  for (const [verified, sample] of [
    [100, 100],
    [120, 120],
    [125, 120],
  ]) {
    expect(timelineProgress(100, verified, sample)).toEqual({
      remaining: 0,
      percent: 100,
    });
  }
});

test("missing, stale and out-of-range inputs leave progress unknown", () => {
  for (const args of [
    [100, 100, undefined],
    [100, 100, 99],
    [100, 99, 120],
    [0, 1, 2],
    [1, 1.5, 2],
    [1, 2, 0x100000000],
  ]) {
    expect(timelineProgress(...args)).toBeNull();
  }
});

test("an uncached Alcor sample records receipt time", async () => {
  fetchMock = spyOn(globalThis, "fetch").mockImplementation(async () =>
    Response.json(info),
  );
  const before = Date.now();
  const sample = await sampleAlcorHead();
  expect(fetchMock).toHaveBeenCalledWith(
    "https://api.acc.alcor.exchange/v1/chain/get_info",
    {
      credentials: "omit",
      cache: "no-store",
      signal: expect.any(AbortSignal),
    },
  );
  expect(sample.head).toBe(info.head_block_num);
  expect(sample.sampledAt).toBeGreaterThanOrEqual(before);
  expect(sample.sampledAt).toBeLessThanOrEqual(Date.now());
});

test("a response from another chain or with an invalid height or block time is rejected", async () => {
  fetchMock = spyOn(globalThis, "fetch");
  for (const field of [
    { chain_id: "0".repeat(64) },
    { head_block_num: 0x100000000 },
    { head_block_time: "2026-02-30T07:00:00Z" },
    { head_block_time: null },
  ]) {
    fetchMock.mockResolvedValueOnce(Response.json({ ...info, ...field }));
    await expect(sampleAlcorHead()).rejects.toThrow(
      "Invalid Alcor head sample",
    );
  }
});

test("an unavailable RPC does not produce a sample", async () => {
  fetchMock = spyOn(globalThis, "fetch").mockResolvedValue(
    new Response(null, { status: 503 }),
  );
  await expect(sampleAlcorHead()).rejects.toThrow("503");
});

test("caller cancellation interrupts a pending RPC sample", async () => {
  fetchMock = spyOn(globalThis, "fetch").mockImplementation(
    (_url, { signal }) =>
      new Promise((_resolve, reject) =>
        signal.addEventListener("abort", () => reject(signal.reason), {
          once: true,
        }),
      ),
  );
  const controller = new AbortController();
  const request = sampleAlcorHead(controller.signal);
  const reason = new Error("Timeline closed");
  controller.abort(reason);
  await expect(request).rejects.toBe(reason);
});
