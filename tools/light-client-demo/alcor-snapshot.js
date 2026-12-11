export const ALCOR_SPRING_RPC = "https://api.acc.alcor.exchange/v1/chain";
const SNAPSHOT_RPC = "https://light.alcor-test.eosrio.io/v1/chain";

// Only the user-selected snapshot flow accepts remote bootstrap state. Bound the
// decoded response even when the server uses chunked transfer or compression.
async function snapshotJson(fetcher, url, options, limit) {
  const response = await fetcher(url, {
    credentials: "omit",
    ...options,
    cache: "no-store",
    redirect: "error",
  });
  if (!response.ok)
    throw new Error(
      "HTTP " + response.status + " reading " + new URL(url).pathname,
    );
  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let received = 0,
    text = "";
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      received += value.byteLength;
      if (received > limit) {
        await reader.cancel();
        throw new Error("Snapshot response exceeded the size limit.");
      }
      text += decoder.decode(value, { stream: true });
    }
    return JSON.parse(text + decoder.decode());
  } finally {
    reader.releaseLock();
  }
}

export async function selectAlcorCheckpoint(startMode, pin, fetcher = fetch) {
  if (startMode !== "snapshot") return pin;
  const signal = AbortSignal.timeout(10000);
  const [operator, independent] = await Promise.all(
    [SNAPSHOT_RPC, ALCOR_SPRING_RPC].map((base) =>
      snapshotJson(fetcher, base + "/get_info", { signal }, 65536),
    ),
  );
  for (const info of [operator, independent]) {
    if (
      info.chain_id !== pin.chain_id ||
      !Number.isSafeInteger(info.last_irreversible_block_num) ||
      info.last_irreversible_block_num <= pin.block_num ||
      info.last_irreversible_block_num > 0xffffffff
    ) {
      throw new Error(
        "Alcor RPCs did not confirm a finalized height newer than the bundled checkpoint.",
      );
    }
  }
  const height = Math.min(
    operator.last_irreversible_block_num,
    independent.last_irreversible_block_num,
  );
  const request = {
    signal,
    method: "POST",
    body: JSON.stringify({ block_num_or_id: height }),
  };
  const [snapshot, block] = await Promise.all([
    snapshotJson(
      fetcher,
      SNAPSHOT_RPC + "/get_light_bootstrap",
      request,
      1024 * 1024,
    ),
    snapshotJson(
      fetcher,
      ALCOR_SPRING_RPC + "/get_block",
      request,
      4 * 1024 * 1024,
    ),
  ]);
  if (
    snapshot.chain_id !== pin.chain_id ||
    snapshot.block_num !== height ||
    block.block_num !== height ||
    !/^[0-9a-f]{64}$/.test(block.id) ||
    snapshot.block_id !== block.id ||
    snapshot.bootstrap?.block_id !== block.id ||
    !Number.isSafeInteger(snapshot.last_irreversible_block_num) ||
    snapshot.last_irreversible_block_num < 0 ||
    snapshot.last_irreversible_block_num > height
  ) {
    throw new Error(
      "EOS Rio's bootstrap envelope disagrees with the independent Alcor block.",
    );
  }
  for (const info of [operator, independent]) {
    if (
      height === info.last_irreversible_block_num &&
      block.id !== info.last_irreversible_block_id
    ) {
      throw new Error("Alcor RPCs disagree on the finalized block ID.");
    }
  }
  for (const field of ["epoch_ms", "block_interval_ms", "blocks_per_round"]) {
    if (snapshot.timing_spec?.[field] !== pin.timing_spec[field]) {
      throw new Error(
        "Snapshot timing differs from the bundled Alcor chain timing.",
      );
    }
  }
  return snapshot;
}
