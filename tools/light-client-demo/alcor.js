import { sampleAlcorHead, timelineProgress } from "./alcor-timeline.js";

const DEFAULT_NODE = "light.alcor-test.eosrio.io";
const DEFAULT_SOURCE = { url: `wss://${DEFAULT_NODE}/v1/chain/light_stream` };
const DEFAULT_DISCOVERY_URL = `https://${DEFAULT_NODE}/v1/chain/get_light_stream_info`;
const params = new URLSearchParams(location.search);
const overrides = ["", "2"]
  .map((suffix) => ({
    url: params.get("stream" + suffix),
    webTransportUrl: params.get("webtransport" + suffix) || undefined,
  }))
  .filter((source) => source.url);
const sources = overrides.length ? overrides : [DEFAULT_SOURCE];
const rpcMode = params.get("mode") === "rpc";

const snapshotMode = params.get("start") === "snapshot";
const EXPLORER = "https://explorer.alcor.exchange/acc/block/";
const el = (id) => document.getElementById(id);
const fmt = new Intl.NumberFormat("en-US").format;
const utc = (ms) => new Date(ms).toISOString().slice(11, 19) + " UTC";
const LIVE_AGE_MS = 5000;
const STALL_MS = 12000;
let worker, anchor, status, sample;
let session = "loading",
  detail = "",
  invalidOptions = false;
let desired = "run",
  commandId = 0,
  connected = 0;
let rateWindowAt = 0,
  rateWindowHeight = 0,
  rate = 0;
let lastHeaderAt = 0,
  commandAt = 0,
  signedAt = 0;
let lastSampleAttempt = 0;
let sampling = false,
  sampleFailed = false;
let latestRows = [],
  holdingPointer = false,
  hoveringRows = false,
  rowsChanged = false;

function write(id, value) {
  const node = el(id);
  if (node.textContent !== value) node.textContent = value;
}

function signedAge(ms) {
  if (ms < -1000) return "ahead of this device’s clock";
  const secs = Math.max(0, Math.floor(ms / 1000));
  if (secs < 5) return (Math.max(0, ms) / 1000).toFixed(1) + " s ago";
  if (secs < 60) return secs + " s ago";
  const mins = Math.floor(secs / 60);
  if (mins < 60) return mins + " min ago";
  return Math.floor(mins / 60) + " h " + (mins % 60) + " min ago";
}

function isOffline() {
  return navigator.onLine === false;
}

function phase(now) {
  if (snapshotMode && !history.state?.alcorSnapshotChosen)
    return [
      "paused",
      "Choose starting point",
      "Confirm the EOS Rio snapshot or keep verified replay.",
    ];
  if (session === "error") return ["error", "Verification stopped", detail];
  if (desired === "pause" && session === "paused")
    return ["paused", "Paused", "Your verified position is saved in this tab."];
  if (isOffline())
    return [
      "offline",
      "Offline",
      "Waiting for the network. Your verified position is retained.",
    ];
  if (session === "loading")
    return [
      "loading",
      "Starting verifier",
      snapshotMode
        ? "Checking the snapshot block and finalizer keys with Alcor…"
        : "Checking the bundled checkpoint…",
    ];
  if (desired === "pause")
    return ["paused", "Pausing", "Finishing the current header…"];
  if (session === "retrying")
    return [
      "retry",
      "Reconnecting",
      detail.replace(/[.!?]$/, "") + ". The client will retry automatically.",
    ];
  if (desired === "step")
    return [
      "waiting",
      "Verifying one block",
      "Waiting for the next signed header.",
    ];
  if (session === "connecting" || session === "connected") {
    if (now - commandAt >= STALL_MS)
      return [
        "waiting",
        "Waiting for data",
        "The source has not delivered a new verified header.",
      ];
    return [
      "loading",
      session === "connecting" ? "Connecting" : "Waiting for a header",
      "Starting from your last verified position.",
    ];
  }
  if (now - lastHeaderAt >= STALL_MS)
    return [
      "waiting",
      "Waiting for data",
      "The source has not delivered a new verified header.",
    ];
  const age = Date.now() - signedAt;
  if (age < -LIVE_AGE_MS)
    return [
      "waiting",
      "Check device clock",
      "The signed block time is ahead of your device’s clock.",
    ];
  if (age > LIVE_AGE_MS)
    return ["replay", "Catching up", "Verifying historical headers in order."];
  return ["live", "Live", "Receiving and verifying recent Alcor headers."];
}

function renderPhase() {
  const [state, label, text] = phase(performance.now());
  write("phase", label);
  el("phase").dataset.state = state;
  write("message", text);
  el("message").toggleAttribute(
    "data-error",
    state === "error" || state === "offline",
  );
  el("toggle").disabled = session === "loading";
  write(
    "toggle",
    session === "error"
      ? invalidOptions
        ? "Edit connection"
        : "Reconnect"
      : desired === "pause"
        ? "Resume verification"
        : "Pause verification",
  );
  el("step").hidden = desired !== "pause" || session !== "paused" || !anchor;
  el("step").disabled = el("step").hidden || isOffline();
  el("retry").hidden = !(
    anchor &&
    desired === "run" &&
    (state === "retry" || state === "waiting") &&
    !isOffline()
  );
  const remaining = Math.max(
    0,
    (sample?.head ?? 0) - (status?.head_block_num ?? 0),
  );
  el("pace").hidden = !(state === "replay" && rate >= 0.1 && remaining);
  if (!el("pace").hidden) {
    const seconds = remaining / rate;
    const duration =
      seconds < 60
        ? Math.max(1, Math.ceil(seconds)) + " s"
        : Math.ceil(seconds / 60) + " min";
    write(
      "pace",
      rate.toFixed(1) +
        " blocks/s · about " +
        duration +
        " to the sampled height",
    );
  }
  if (signedAt)
    write(
      "head-note",
      utc(signedAt) + " · " + signedAge(Date.now() - signedAt),
    );
}

function renderTimeline() {
  const value = timelineProgress(
    anchor?.block_num,
    status?.head_block_num,
    sample?.head,
  );
  const bar = el("progress"),
    marker = document.querySelector(".position");
  marker.hidden = !value;
  if (value) {
    bar.value = value.percent;
    bar.parentElement.style.setProperty("--position", value.percent + "%");
    const text = value.remaining
      ? fmt(value.remaining) + " blocks to sampled head"
      : "Sampled height reached";
    write("remaining", text);
    bar.setAttribute(
      "aria-valuetext",
      "Verified block " + fmt(status.head_block_num) + ". " + text,
    );
  } else {
    bar.removeAttribute("value");
    bar.removeAttribute("aria-valuetext");
    write(
      "remaining",
      sample && anchor
        ? "Sample predates checkpoint"
        : !sample && sampleFailed
          ? "Network reference unavailable"
          : "Waiting for reference heights",
    );
  }
  write("network-height", sample ? fmt(sample.head) : "—");
  write(
    "sample-time",
    sample
      ? (sampleFailed ? "Last successful sample " : "Alcor RPC · ") +
          utc(sample.sampledAt)
      : sampleFailed
        ? "Verification can continue without a network sample."
        : "Reading Alcor’s network head…",
  );
}

async function refreshSample() {
  if (sampling || isOffline()) return;
  sampling = true;
  lastSampleAttempt = Date.now();
  el("refresh-head").disabled = true;
  try {
    sample = await sampleAlcorHead();
    sampleFailed = false;
  } catch {
    sampleFailed = true;
  } finally {
    sampling = false;
    el("refresh-head").disabled = false;
    renderTimeline();
  }
}

function renderState(next) {
  status = next;
  write(
    "head-label",
    status.blocks_verified ? "Verified block" : "Starting block",
  );
  write(
    "lib-label",
    status.blocks_verified ? "Finalized locally" : "Checkpoint finality",
  );
  signedAt =
    anchor.epoch_ms + status.head_timestamp_slot * status.block_interval_ms;
  write("head", fmt(status.head_block_num));
  write("lib", fmt(status.last_irreversible_block_num));
  write("qcs", fmt(status.strong_qcs_verified + status.weak_qcs_verified));
  write(
    "policy",
    "Gen " +
      status.active_finalizer_policy.generation +
      " · " +
      status.active_finalizer_policy.finalizers.length +
      " finalizers",
  );
  write("count", fmt(status.blocks_verified) + " this session");
  renderTimeline();
}

function renderRows() {
  const rows = el("blocks");
  const held =
    rows.contains(document.activeElement) || holdingPointer || hoveringRows;
  el("feed-held").hidden = !held;
  el("count").hidden = held;
  if (held || !rowsChanged) return;
  rowsChanged = false;
  const fragment = document.createDocumentFragment();
  for (const { block, elapsed } of latestRows) {
    const row = document.createElement("tr");
    const link = document.createElement("a");
    link.href = EXPLORER + block.block_num;
    link.textContent = fmt(block.block_num);
    const time = document.createElement("time");
    const iso = new Date(
      anchor.epoch_ms + block.timestamp_slot * status.block_interval_ms,
    ).toISOString();
    time.dateTime = iso;
    time.textContent = iso.slice(11, 23);
    time.title = iso;
    link.setAttribute(
      "aria-label",
      "Block " + fmt(block.block_num) + ", " + time.textContent + " UTC",
    );
    link.append(time);
    row.insertCell().append(link);
    row.insertCell().textContent = block.producer;
    const qc = row.insertCell();
    qc.textContent = block.qc_verified
      ? block.qc_is_strong
        ? "Strong QC"
        : "Weak QC"
      : "—";
    qc.title = block.qc_verified
      ? "Verified quorum certificate"
      : "No certificate attached";
    row.insertCell().textContent = elapsed.toFixed(1) + " ms";
    fragment.append(row);
  }
  rows.replaceChildren(fragment);
  el("empty").hidden = latestRows.length > 0;
}

function showCertificate(block) {
  const strong = block.qc_strong_signer_indices.length;
  const weak = block.qc_weak_signer_indices.length;
  el("cert").textContent =
    (block.qc_is_strong ? "Strong" : "Weak") +
    " certificate for #" +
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

async function discoverDefaultTransport() {
  try {
    const response = await fetch(DEFAULT_DISCOVERY_URL, {
      signal: AbortSignal.timeout(2000),
      cache: "no-store",
      credentials: "omit",
      redirect: "error",
    });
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
    DEFAULT_SOURCE.webTransportDiscoveryUrl = DEFAULT_DISCOVERY_URL;
    if (!el("wt-url").value) el("wt-url").value = url.href;
  } catch {
    // Discovery is optional. The configured WebSocket can serve the same verified stream.
  }
}

function sendMode() {
  if (!worker || !anchor) return;
  const mode = document.hidden || isOffline() ? "pause" : desired;
  session = mode === "pause" ? "pausing" : "connecting";
  connected = 0;
  lastHeaderAt = 0;
  rate = 0;
  rateWindowAt = commandAt = performance.now();
  rateWindowHeight = status.head_block_num;
  write(
    "remote",
    mode === "pause" ? "Paused" : rpcMode ? "Spring RPC" : "Connecting",
  );
  worker.postMessage({ type: "mode", mode, id: ++commandId });
  renderPhase();
}

function fail(reason) {
  session = "error";
  detail = reason;
  desired = "pause";
  connected = 0;
  write("remote", "Disconnected");
  if (snapshotMode && !anchor) {
    write("remaining", "Snapshot not accepted");
    document.querySelector(".sample-info").hidden = true;
  }
  renderPhase();
}

function receive(data) {
  if (data.type === "fatal") {
    worker?.terminate();
    worker = undefined;
    return fail(data.message);
  }
  if (data.type === "ready") {
    anchor = data.anchor;
    write("version", data.version);
    write("anchor", fmt(anchor.block_num));
    write("anchor-id", anchor.block_id);
    write("start-height", fmt(anchor.block_num));
    if (anchor.finalizers) {
      const { count, generation } = anchor.finalizers;
      write(
        "snapshot-check",
        `${count} of ${count} finalizer keys match Alcor · Policy ${generation}`,
      );
      el("snapshot-check").hidden = false;
    }
    renderState(data.status);
    if (snapshotMode && !rpcMode) void refreshSample();
    sendMode();
    return;
  }
  if (data.type === "progress") {
    renderState(data.status);
    if (data.rows.length) {
      latestRows = data.rows.slice().reverse().concat(latestRows).slice(0, 12);
      rowsChanged = true;
      renderRows();
    }
    if (data.certificate) showCertificate(data.certificate);
    if (data.transport) {
      const [transport, host] = data.transport.split(" · ");
      write("last-transport", transport + (host ? " · " + host : ""));
    }
    if (
      data.id === commandId &&
      desired !== "pause" &&
      !document.hidden &&
      !isOffline()
    ) {
      session = "verifying";
      lastHeaderAt = performance.now();
      const elapsed = (lastHeaderAt - rateWindowAt) / 1000;
      if (elapsed >= 2) {
        const measuredRate =
          (status.head_block_num - rateWindowHeight) / elapsed;
        rate = rate ? 0.5 * rate + 0.5 * measuredRate : measuredRate;
        rateWindowAt = lastHeaderAt;
        rateWindowHeight = status.head_block_num;
      }
      if (rpcMode) write("remote", "1 RPC");
      // Keep the reference useful during long replays. Headers still arrive by stream.
      if (
        !rpcMode &&
        Date.now() - signedAt > LIVE_AGE_MS &&
        Date.now() - lastSampleAttempt >= 60_000
      )
        void refreshSample();
    }
    renderPhase();
    return;
  }
  if (data.id !== commandId) return;
  if (data.type === "network") {
    if (!sample || sample.sampledAt <= data.sampledAt)
      sample = { head: data.head, sampledAt: data.sampledAt };
    sampleFailed = false;
    renderTimeline();
  } else if (data.type === "connection") {
    connected = data.connected;
    write("remote", fmt(connected) + " / " + fmt(data.total));
    if (
      !connected &&
      (data.state === "retrying" || data.state === "unavailable")
    ) {
      session = "retrying";
      detail = data.detail || "Stream connection interrupted.";
    } else if (
      session !== "verifying" ||
      performance.now() - lastHeaderAt > STALL_MS
    ) {
      session = connected ? "connected" : "connecting";
    }
    renderPhase();
  } else if (data.type === "paused") {
    if ((!document.hidden && !isOffline()) || desired === "step")
      desired = "pause";
    session = "paused";
    write("remote", "Paused");
    renderPhase();
  } else if (data.type === "error") {
    fail(data.message);
  }
}

function openSettings() {
  el("settings").open = true;
  el("settings").querySelector("summary").focus();
}

function validateEndpoint(value, protocols) {
  let url;
  try {
    url = new URL(value);
  } catch {}
  if (
    !url ||
    !protocols.includes(url.protocol) ||
    url.username ||
    url.password ||
    url.hash
  ) {
    const expected =
      protocols.length === 1
        ? "an HTTPS WebTransport URL"
        : "a ws:// or wss:// stream URL";
    throw new Error(
      "Enter " +
        expected +
        " without credentials or a fragment in Connection settings.",
    );
  }
  return url.host;
}

async function connect() {
  desired = "run";
  session = "loading";
  renderPhase();
  try {
    if (!rpcMode) {
      invalidOptions = true;
      const hosts = sources.map((source) => {
        const host = validateEndpoint(source.url, ["ws:", "wss:"]);
        if (source.webTransportUrl)
          validateEndpoint(source.webTransportUrl, ["https:"]);
        return host;
      });
      write("remote-note", hosts.join(" · "));
      invalidOptions = false;
    } else {
      write("remote-note", "api.acc.alcor.exchange");
    }
    const current = new Worker(new URL("./alcor-worker.js", import.meta.url), {
      type: "module",
    });
    worker = current;
    current.onmessage = ({ data }) => {
      if (worker === current) receive(data);
    };
    current.onerror = (event) => {
      if (worker !== current) return;
      current.terminate();
      worker = undefined;
      fail(event.message || "The verification worker stopped.");
    };
    if (!rpcMode && !overrides.length) await discoverDefaultTransport();
    if (worker === current)
      current.postMessage({
        type: "init",
        sources,
        rpcMode,
        startMode: snapshotMode ? "snapshot" : "pinned",
      });
  } catch (error) {
    fail(String(error.message ?? error));
    if (invalidOptions) el("settings").open = true;
  }
}

function setStart(snapshot) {
  const url = new URL(location.href);
  if (snapshot) url.searchParams.set("start", "snapshot");
  else url.searchParams.delete("start");
  url.hash = "";
  if (snapshot) {
    history.pushState({ alcorSnapshotChosen: true }, "", url);
    location.reload();
  } else {
    location.assign(url.href);
  }
}

el("toggle").addEventListener("click", () => {
  if (invalidOptions) return openSettings();
  if (session === "error" && !worker) return location.reload();
  desired = session === "error" || desired === "pause" ? "run" : "pause";
  sendMode();
});
el("step").addEventListener("click", () => {
  desired = "step";
  sendMode();
});
el("retry").addEventListener("click", () => {
  if (desired === "run") sendMode();
});
el("refresh-head").addEventListener("click", refreshSample);
el("change-start").addEventListener("click", () => {
  if (snapshotMode) return setStart(false);
  el("start-dialog").returnValue = "";
  el("start-dialog").showModal();
});
el("start-dialog").addEventListener("close", () => {
  if (el("start-dialog").returnValue === "snapshot") {
    if (!snapshotMode) return setStart(true);
    history.replaceState({ alcorSnapshotChosen: true }, "", location.href);
    void connect();
  } else if (snapshotMode && !history.state?.alcorSnapshotChosen) {
    const url = new URL(location.href);
    url.searchParams.delete("start");
    location.replace(url.href);
  }
});
el("settings-link").addEventListener("click", () => {
  el("settings").open = true;
});
el("blocks").addEventListener("focusin", renderRows);
el("blocks").addEventListener("focusout", () => queueMicrotask(renderRows));
el("blocks").addEventListener("pointerenter", (event) => {
  hoveringRows = event.pointerType === "mouse";
  renderRows();
});
el("blocks").addEventListener("pointerleave", () => {
  hoveringRows = false;
  renderRows();
});
el("blocks").addEventListener("pointerdown", () => {
  holdingPointer = true;
});
for (const type of ["pointerup", "pointercancel"]) {
  window.addEventListener(type, () => {
    if (holdingPointer) {
      holdingPointer = false;
      setTimeout(renderRows, 0);
    }
  });
}
function syncAvailability() {
  if (desired === "step") {
    // A header may already be verified while its acknowledgement is in flight.
    if (!document.hidden && !isOffline()) return;
    desired = "pause";
  }
  if (session !== "error") sendMode();
  renderPhase();
}
document.addEventListener("visibilitychange", syncAvailability);
window.addEventListener("offline", syncAvailability);
window.addEventListener("online", () => {
  if (!sample) void refreshSample();
  syncAvailability();
});
setInterval(() => {
  if (!document.hidden) renderPhase();
}, 1000);
el("stream-url").value = sources[0]?.url ?? "";
el("wt-url").value = sources[0]?.webTransportUrl ?? "";
el("stream-url-2").value = sources[1]?.url ?? "";
el("wt-url-2").value = sources[1]?.webTransportUrl ?? "";
if (sources[1]) el("second-source").open = true;
if (snapshotMode) {
  write("start-label", "EOS Rio snapshot");
  write("change-start", "Use verified replay");
  write(
    "trust-description",
    "The browser checks the finalized block ID and active policy against api.acc.alcor.exchange. EOS Rio supplies the remaining snapshot state. Only headers after the snapshot are verified here.",
  );
  const input = document.createElement("input");
  input.type = "hidden";
  input.name = "start";
  input.value = "snapshot";
  el("settings").querySelector("form").append(input);
}
if (!rpcMode && !snapshotMode) void refreshSample();
if (snapshotMode && !history.state?.alcorSnapshotChosen) {
  el("start-dialog").showModal();
} else {
  void connect();
}
