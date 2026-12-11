const CHAIN_ID =
  "a23b0ec475262075fa3b99a38614e243c00275f777fce93e2d70a4f8d367e3fb";
const INFO_URL = "https://api.acc.alcor.exchange/v1/chain/get_info";

function isHeight(value) {
  return Number.isInteger(value) && value > 0 && value <= 0xffffffff;
}

function isBlockTime(value) {
  // Spring's UTC time_point may omit the trailing Z.
  if (
    typeof value !== "string" ||
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z?$/.test(value)
  ) {
    return false;
  }
  const seconds = value.slice(0, 19);
  const date = new Date(seconds + "Z");
  return (
    Number.isFinite(date.getTime()) &&
    date.toISOString().slice(0, 19) === seconds
  );
}

export async function sampleAlcorHead(signal) {
  const timeout = AbortSignal.timeout(8000);
  const response = await fetch(INFO_URL, {
    signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
    credentials: "omit",
    cache: "no-store",
  });
  if (!response.ok)
    throw new Error("Alcor head sample returned HTTP " + response.status);
  const info = await response.json();
  if (
    info?.chain_id !== CHAIN_ID ||
    !isHeight(info.head_block_num) ||
    !isBlockTime(info.head_block_time)
  ) {
    throw new Error("Invalid Alcor head sample");
  }
  return { head: info.head_block_num, sampledAt: Date.now() };
}

export function timelineProgress(startHeight, verifiedHeight, sampleHeight) {
  if (
    !isHeight(startHeight) ||
    !isHeight(verifiedHeight) ||
    !isHeight(sampleHeight) ||
    verifiedHeight < startHeight ||
    sampleHeight < startHeight
  ) {
    return null;
  }
  if (verifiedHeight >= sampleHeight) return { remaining: 0, percent: 100 };
  return {
    remaining: sampleHeight - verifiedHeight,
    percent:
      ((verifiedHeight - startHeight) / (sampleHeight - startHeight)) * 100,
  };
}
