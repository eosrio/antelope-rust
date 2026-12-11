import initWasm, {
  SavannaLightClient,
  version,
} from "./wasm/antelope_light_wasm.js";

import { followLightStream } from "./wasm/light-stream.js";

const DEFAULT_NODE = "light.alcor-test.eosrio.io";
const DEFAULT_SOURCE = { url: `wss://${DEFAULT_NODE}/v1/chain/light_stream` };
const params = new URLSearchParams(location.search);
const overrides = ["", "2"]
  .map((suffix) => ({
    url: params.get("stream" + suffix),
    webTransportUrl: params.get("webtransport" + suffix) || undefined,
  }))
  .filter((source) => source.url);
const sources = overrides.length ? overrides : [DEFAULT_SOURCE];
const rpcMode = params.get("mode") === "rpc";
let subscription;

const RPC = "https://api.acc.alcor.exchange/v1/chain";
const EXPLORER = "https://explorer.alcor.exchange/acc/block/";
const CHAIN_ID =
  "a23b0ec475262075fa3b99a38614e243c00275f777fce93e2d70a4f8d367e3fb";
const CHECKPOINT_HASH =
  "15415bfefd281eb10744da941d3229634080e97318685c630677de5237edc476";
const el = (id) => document.getElementById(id);
const fmt = (n) => n.toLocaleString("en-US");
let client,
  status,
  remoteHead,
  lastInfoAt = 0;
let running = false,
  timer,
  request,
  starting = false;

function message(text, isError = false) {
  el("message").textContent = text;
  el("message").toggleAttribute("data-error", isError);
}
function controls() {
  el("toggle").disabled = starting;
  el("toggle").textContent = running
    ? "Pause verification"
    : client
      ? "Resume verification"
      : "Reconnect";
  el("step").disabled = !client || running || Boolean(request || subscription);
}
async function read(url, options = {}) {
  const response = await fetch(url, { credentials: "omit", ...options });
  if (!response.ok)
    throw new Error(
      "HTTP " +
        response.status +
        " reading " +
        new URL(url, location.href).pathname,
    );
  return response;
}
async function discoverDefaultTransport() {
  try {
    const response = await read(
      `https://${DEFAULT_NODE}/v1/chain/get_light_stream_info`,
      {
        signal: AbortSignal.timeout(2000),
        cache: "no-store",
        redirect: "error",
      },
    );
    const { webtransport_url } = await response.json();
    if (typeof webtransport_url !== "string") return;
    const url = new URL(webtransport_url);
    if (
      url.hostname !== DEFAULT_NODE ||
      url.protocol !== "https:" ||
      url.username ||
      url.password ||
      url.hash ||
      url.search ||
      url.pathname !== "/v1/chain/light_stream"
    )
      return;
    DEFAULT_SOURCE.webTransportUrl = url.href;
    if (!el("wt-url").value) el("wt-url").value = url.href;
  } catch {
    // Discovery is optional. The configured WebSocket can serve the same verified stream.
  }
}
async function getInfo(signal) {
  const info = await (
    await read(RPC + "/get_info", { signal, cache: "no-store" })
  ).json();
  if (info.chain_id !== CHAIN_ID || !Number.isSafeInteger(info.head_block_num))
    throw new Error("The RPC did not return a valid Alcor testnet head.");
  remoteHead = info.head_block_num;
  lastInfoAt = Date.now();
  el("remote").textContent = fmt(remoteHead);
  el("remote-note").textContent =
    "RPC sample at " + new Date(lastInfoAt).toLocaleTimeString();
}
function renderState() {
  status = JSON.parse(client.statusJson());
  el("head").textContent = fmt(status.head_block_num);
  el("head-note").textContent = !rpcMode
    ? "Verified from the pinned checkpoint"
    : status.blocks_verified
      ? fmt(Math.max(0, remoteHead - status.head_block_num)) +
        " behind sampled head"
      : "Trusted checkpoint";
  el("lib").textContent = fmt(status.last_irreversible_block_num);
  el("policy").textContent =
    "Gen " +
    status.active_finalizer_policy.generation +
    " · " +
    status.active_finalizer_policy.finalizers.length +
    " finalizers";
  el("qcs").textContent = fmt(
    status.strong_qcs_verified + status.weak_qcs_verified,
  );
  el("count").textContent = fmt(status.blocks_verified) + " this session";
}
function addBlock(block, elapsed) {
  const row = document.createElement("tr");
  const link = document.createElement("a");
  link.href = EXPLORER + block.block_num;
  link.textContent = fmt(block.block_num);
  row.insertCell().append(link);
  row.insertCell().textContent = block.producer;
  row.insertCell().textContent = block.qc_verified
    ? block.qc_is_strong
      ? "Strong QC"
      : "Weak QC"
    : "No QC attached";
  row.insertCell().textContent = elapsed.toFixed(1) + " ms";
  const rows = el("blocks");
  rows.prepend(row);
  if (rows.rows.length > 12) rows.deleteRow(-1);
  el("empty").hidden = true;
  if (block.qc_verified) {
    const strong = block.qc_strong_signer_indices.length,
      weak = block.qc_weak_signer_indices.length;
    el("cert").textContent =
      (block.qc_is_strong ? "Strong" : "Weak") +
      " QC for block " +
      fmt(block.qc_target_block_num);
    el("vote-count").textContent =
      strong + " strong votes · " + weak + " weak votes (active policy)";
    const bars = Array.from({ length: strong + weak }, (_, i) => {
      const bar = document.createElement("i");
      if (i >= strong) bar.className = "weak";
      return bar;
    });
    el("votes").replaceChildren(...bars);
  }
}
function pause() {
  running = false;
  clearTimeout(timer);
  request?.abort();
  subscription?.close();
  subscription = undefined;
  if (!rpcMode) el("remote").textContent = "0 / " + sources.length;
  controls();
  message("Paused. The last verified state is retained in this tab.");
}
function follow(single) {
  if (subscription) return;
  el("remote-label").textContent = "Connected streams";
  el("remote-note").textContent = sources
    .map((source) => new URL(source.url).host)
    .join(" · ");
  el("step").disabled = true;
  const states = new Map();
  const transports = new Map();
  let elapsed = 0;
  subscription = followLightStream({
    sources,
    getHead: () => status.head_block_num,
    applyHeader(header) {
      const start = performance.now();
      const summary = JSON.parse(
        client.applyRpcBlockJson(JSON.stringify(header)),
      );
      elapsed = performance.now() - start;
      return summary;
    },
    onVerified(summary, source) {
      const transport = transports.get(source);
      const url =
        transport === "WebTransport" ? source.webTransportUrl : source.url;
      el("last-transport").textContent = transport + " · " + new URL(url).host;
      addBlock(summary, elapsed);
      renderState();
      message("Receiving finalized Alcor headers from the node.");
      if (single) pause();
    },
    onStatus(source, state, detail) {
      states.set(source, state);
      if (state === "connected") transports.set(source, detail);
      const values = [...states.values()];
      const connected = values.filter((value) => value === "connected").length;
      el("remote").textContent = connected + " / " + sources.length;
      if (
        state === "unavailable" &&
        sources.every((s) => states.get(s) === "unavailable")
      ) {
        queueMicrotask(() => {
          pause();
          message("Stream unavailable. " + detail, true);
        });
      } else if (state === "connected") {
        message("Connected by " + detail + ". Waiting for a finalized header.");
      } else if (connected === 0) {
        message(
          "Connecting from verified block " + fmt(status.head_block_num) + "…",
        );
      }
    },
  });
}
async function sync(single = false) {
  if (!rpcMode) {
    try {
      follow(single);
    } catch (error) {
      pause();
      message(String(error.message ?? error), true);
    }
    return;
  }
  if (request || !client) return;
  request = new AbortController();
  const controller = request;
  const signal = AbortSignal.any([
    controller.signal,
    AbortSignal.timeout(15000),
  ]);
  controls();
  try {
    if (Date.now() - lastInfoAt > 4000) await getInfo(signal);
    const end = Math.min(remoteHead, status.head_block_num + (single ? 1 : 4));
    const pending = [];
    for (let n = status.head_block_num + 1; n <= end; n++) {
      pending.push(
        read(RPC + "/get_raw_block", {
          method: "POST",
          body: JSON.stringify({ block_num_or_id: n }),
          signal,
        }).then((r) => r.text()),
      );
    }
    const blocks = await Promise.all(pending);
    for (const raw of blocks) {
      signal.throwIfAborted();
      const start = performance.now();
      const verified = JSON.parse(client.applyRpcBlockJson(raw));
      addBlock(verified, performance.now() - start);
      el("last-transport").textContent = "HTTPS · " + new URL(RPC).host;
      renderState();
    }
    message(
      running
        ? "Following consecutive Alcor blocks from the checkpoint."
        : "Paused at block " + fmt(status.head_block_num) + ".",
    );
  } catch (error) {
    if (!controller.signal.aborted) {
      running = false;
      message(
        "Verification stopped at block " +
          fmt(status.head_block_num) +
          ". " +
          String(error.message ?? error),
        true,
      );
    }
  } finally {
    controller.abort();
    request = null;
    controls();
    if (running && !document.hidden) {
      const catchingUp = status.head_block_num < remoteHead;
      timer = setTimeout(sync, catchingUp ? 250 : 850);
    }
  }
}
async function connect() {
  starting = true;
  controls();
  let candidate;
  try {
    const signal = AbortSignal.timeout(15000);
    await Promise.all([
      initWasm(),
      rpcMode ? getInfo(signal) : defaultDiscovery,
    ]);
    el("version").textContent = version();
    const raw = await (
      await read("./fixtures/alcor-testnet-bootstrap.json", { signal })
    ).arrayBuffer();
    const hash = Array.from(
      new Uint8Array(await crypto.subtle.digest("SHA-256", raw)),
      (b) => b.toString(16).padStart(2, "0"),
    ).join("");
    if (hash !== CHECKPOINT_HASH)
      throw new Error("Checkpoint SHA-256 mismatch.");
    const text = new TextDecoder().decode(raw),
      pin = JSON.parse(text);
    if (pin.chain_id !== CHAIN_ID)
      throw new Error("Checkpoint chain ID mismatch.");
    candidate = SavannaLightClient.fromBootstrapJson(
      text,
      JSON.stringify(pin.timing_spec),
    );
    const initial = JSON.parse(candidate.statusJson());
    if (
      initial.head_block_num !== pin.block_num ||
      initial.head_block_id !== pin.block_id
    )
      throw new Error("Checkpoint header mismatch.");
    client = candidate;
    candidate = null;
    el("anchor").textContent =
      "Block " + fmt(pin.block_num) + " · EOS Rio checkpoint";
    el("anchor-id").textContent = pin.block_id;
    renderState();
    running = true;
    await sync();
  } catch (error) {
    candidate?.free();
    running = false;
    message(
      "Could not start verification. " + String(error.message ?? error),
      true,
    );
  } finally {
    starting = false;
    controls();
  }
}
el("toggle").addEventListener("click", () => {
  if (!client) return void connect();
  if (running) return pause();
  running = true;
  controls();
  void sync();
});
el("step").addEventListener("click", () => void sync(true));
document.addEventListener("visibilitychange", () => {
  clearTimeout(timer);
  if (document.hidden && subscription) {
    subscription.close();
    subscription = undefined;
    el("remote").textContent = "0 / " + sources.length;
    controls();
  }
  if (!document.hidden && running) void sync();
});
el("stream-url").value = sources[0]?.url ?? "";
el("wt-url").value = sources[0]?.webTransportUrl ?? "";
el("stream-url-2").value = sources[1]?.url ?? "";
el("wt-url-2").value = sources[1]?.webTransportUrl ?? "";
if (!rpcMode) {
  el("source-name").textContent = "antelope-node light stream";
  el("remote-label").textContent = "Connected streams";
  el("remote-note").textContent = "Waiting for a connection";
}
window.addEventListener("pagehide", pause);
const defaultDiscovery =
  !rpcMode && !overrides.length ? discoverDefaultTransport() : undefined;
void connect();
