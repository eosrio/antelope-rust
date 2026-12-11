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

const EXPLORER = "https://explorer.alcor.exchange/acc/block/";
const el = (id) => document.getElementById(id);
const numbers = new Intl.NumberFormat("en-US");
const fmt = (value) => numbers.format(value);
let worker, anchor, remoteHead, status;
let desiredMode = "run";
let commandId = 0;
let pausePending = false;

function message(text, isError = false) {
  if (el("message").textContent !== text) el("message").textContent = text;
  el("message").toggleAttribute("data-error", isError);
}

function controls() {
  el("toggle").disabled = Boolean(worker && !anchor);
  el("toggle").textContent = !worker
    ? "Reconnect"
    : desiredMode === "pause"
      ? "Resume verification"
      : "Pause verification";
  el("step").disabled = !anchor || desiredMode !== "pause" || pausePending;
}

async function discoverDefaultTransport() {
  try {
    const response = await fetch(
      `https://${DEFAULT_NODE}/v1/chain/get_light_stream_info`,
      {
        signal: AbortSignal.timeout(2000),
        cache: "no-store",
        credentials: "omit",
        redirect: "error",
      },
    );
    if (!response.ok) return;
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

function renderState(snapshot) {
  status = snapshot;
  el("head").textContent = fmt(status.head_block_num);
  const verifiedTime =
    anchor.epoch_ms + status.head_timestamp_slot * status.block_interval_ms;
  const ageMinutes = Math.floor((Date.now() - verifiedTime) / 60_000);
  if (rpcMode && remoteHead !== undefined) {
    el("head-note").textContent =
      fmt(Math.max(0, remoteHead - status.head_block_num)) +
      " behind sampled head";
  } else {
    el("head-note").textContent =
      ageMinutes >= 1
        ? "Replaying history · block time " + fmt(ageMinutes) + " min ago"
        : "Verified block time " + new Date(verifiedTime).toLocaleTimeString();
  }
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

function showRows(batch) {
  if (!batch.length) return;
  const newRows = document.createDocumentFragment();
  for (const { block, elapsed } of batch) {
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
    newRows.prepend(row);
  }
  const rows = el("blocks");
  rows.prepend(newRows);
  while (rows.rows.length > 12) rows.deleteRow(-1);
  el("empty").hidden = true;
}

function showCertificate(block) {
  const strong = block.qc_strong_signer_indices.length;
  const weak = block.qc_weak_signer_indices.length;
  el("cert").textContent =
    (block.qc_is_strong ? "Strong" : "Weak") +
    " QC for block " +
    fmt(block.qc_target_block_num);
  const votes =
    strong + " strong votes · " + weak + " weak votes (active policy)";
  if (el("vote-count").textContent === votes) return;
  el("vote-count").textContent = votes;
  const bars = Array.from({ length: strong + weak }, (_, i) => {
    const bar = document.createElement("i");
    if (i >= strong) bar.className = "weak";
    return bar;
  });
  el("votes").replaceChildren(...bars);
}

function sendMode() {
  if (!anchor) return;
  const mode = document.hidden ? "pause" : desiredMode;
  pausePending = mode === "pause";
  worker.postMessage({ type: "mode", mode, id: ++commandId });
  controls();
  if (!rpcMode) el("remote").textContent = "0 / " + sources.length;
  message(
    mode === "pause"
      ? "Pausing verification…"
      : "Connecting from verified block " + fmt(status.head_block_num) + "…",
  );
}

function failed(detail) {
  worker?.terminate();
  worker = undefined;
  anchor = undefined;
  controls();
  message("Verification stopped. " + detail, true);
}

function receive(data) {
  if (data.type === "fatal") return failed(data.message);
  if (data.type === "ready") {
    anchor = data.anchor;
    el("version").textContent = data.version;
    el("anchor").textContent =
      "Block " + fmt(anchor.block_num) + " · EOS Rio checkpoint";
    el("anchor-id").textContent = anchor.block_id;
    renderState(data.status);
    sendMode();
    return;
  }
  // Commands can cross in flight. Every progress message is committed verifier state,
  // even the final snapshot of a subscription we just asked the worker to pause.
  if (data.type === "progress") {
    renderState(data.status);
    showRows(data.rows);
    if (data.certificate) showCertificate(data.certificate);
    if (data.transport) el("last-transport").textContent = data.transport;
    if (data.id === commandId && desiredMode !== "pause" && !document.hidden) {
      message("Verifying consecutive finalized Alcor blocks.");
    }
    return;
  }
  if (data.id !== commandId) return;
  if (data.type === "network") {
    remoteHead = data.head;
    el("remote").textContent = fmt(remoteHead);
    el("remote-note").textContent =
      "RPC sample at " + new Date(data.sampledAt).toLocaleTimeString();
  } else if (data.type === "connection") {
    el("remote").textContent = data.connected + " / " + data.total;
    if (data.state === "connected") {
      message(
        "Connected by " + data.detail + ". Waiting for a finalized header.",
      );
    } else if (data.connected === 0) {
      message(
        "Connecting from verified block " + fmt(status.head_block_num) + "…",
      );
    }
  } else if (data.type === "paused" || data.type === "error") {
    pausePending = false;
    if (!document.hidden || desiredMode === "step" || data.type === "error")
      desiredMode = "pause";
    if (!rpcMode) el("remote").textContent = "0 / " + sources.length;
    controls();
    message(
      data.type === "error"
        ? data.message
        : "Paused at verified block " + fmt(status.head_block_num) + ".",
      data.type === "error",
    );
  }
}

async function connect() {
  desiredMode = "run";
  message("Loading the Rust verifier…");
  try {
    if (!rpcMode) {
      el("remote-note").textContent = sources
        .map((source) => {
          const url = new URL(source.url);
          if (!["ws:", "wss:"].includes(url.protocol)) {
            throw new Error("Use a ws:// or wss:// stream URL.");
          }
          return url.host;
        })
        .join(" · ");
    }
    const current = new Worker(new URL("./alcor-worker.js", import.meta.url), {
      type: "module",
    });
    worker = current;
    controls();
    current.onmessage = ({ data }) => {
      if (worker === current) receive(data);
    };
    current.onerror = (event) => {
      if (worker === current)
        failed(event.message || "The verification worker stopped.");
    };
    if (!rpcMode && !overrides.length) await discoverDefaultTransport();
    if (worker === current)
      current.postMessage({ type: "init", sources, rpcMode });
  } catch (error) {
    failed(String(error.message ?? error));
  }
}

el("toggle").addEventListener("click", () => {
  if (!worker) return location.reload();
  desiredMode = desiredMode === "pause" ? "run" : "pause";
  sendMode();
});
el("step").addEventListener("click", () => {
  desiredMode = "step";
  sendMode();
});
document.addEventListener("visibilitychange", () => {
  if (document.hidden && desiredMode === "step") desiredMode = "pause";
  sendMode();
});
el("stream-url").value = sources[0]?.url ?? "";
el("wt-url").value = sources[0]?.webTransportUrl ?? "";
el("stream-url-2").value = sources[1]?.url ?? "";
el("wt-url-2").value = sources[1]?.webTransportUrl ?? "";
if (!rpcMode) {
  el("source-name").textContent = "antelope-node light stream";
  el("remote-label").textContent = "Connected streams";
}

void connect();
