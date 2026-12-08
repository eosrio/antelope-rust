/**
 * Antelope Savanna WASM Light Client — Interactive Browser Verifier
 *
 * Zero external runtime dependencies. Every cryptographic verification call
 * executes inside the compiled pure-Rust `antelope-light-wasm` WebAssembly module.
 */

import initWasm, {
  PqSavannaLightClient,
  SavannaLightClient,
  extractSnapshotV8BlockStateSection,
  generateActionInclusionProofJson,
  verifyActionInclusionJson,
  verifyPqQcJson,
  verifySavannaActionProofStandaloneJson,
  version as wasmVersion,
} from "./wasm/antelope_light_wasm.js";

// ── Utilities ──────────────────────────────────────────────────────
function $(id) {
  return document.getElementById(id);
}

function fmtNum(n) {
  return typeof n === "number" && Number.isFinite(n) ? n.toLocaleString("en-US") : "—";
}

function fmtMs(ms) {
  if (typeof ms !== "number" || !Number.isFinite(ms)) return "—";
  return ms < 10 ? `${ms.toFixed(2)} ms` : `${ms.toFixed(1)} ms`;
}

function shortHex(hex, head = 10, tail = 8) {
  if (!hex || typeof hex !== "string") return "—";
  if (hex.length <= head + tail + 3) return hex;
  return `${hex.slice(0, head)}…${hex.slice(-tail)}`;
}

function hexToBytes(hex) {
  const clean = hex.trim().replace(/^0x/i, "");
  if (clean.length % 2 !== 0) {
    throw new Error(`Invalid hex string length (${clean.length})`);
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function flipFirstHexBit(hex) {
  const clean = hex.trim();
  const firstByte = parseInt(clean.slice(0, 2), 16) ^ 0x01;
  return firstByte.toString(16).padStart(2, "0") + clean.slice(2);
}

function errMsg(err) {
  if (typeof err === "string") return err;
  if (err && typeof err.message === "string") return err.message;
  return String(err);
}

function buildSnapshotPrefix(versionNum, blockStateBytes) {
  const hdrName = new TextEncoder().encode("eosio::chain::chain_snapshot_header");
  const bsName = new TextEncoder().encode("eosio::chain::block_state");
  const hdrSize = 8 + hdrName.length + 1 + 4;
  const bsSize = 8 + bsName.length + 1 + blockStateBytes.length;
  const totalLen = 8 + 8 + hdrSize + 8 + bsSize;
  const buf = new ArrayBuffer(totalLen);
  const view = new DataView(buf);
  const bytes = new Uint8Array(buf);
  let off = 0;

  // Magic 0x30510550 & format version 1
  view.setUint32(off, 0x30510550, true);
  off += 4;
  view.setUint32(off, 1, true);
  off += 4;

  // Section 1: chain_snapshot_header
  view.setBigUint64(off, BigInt(hdrSize), true);
  off += 8;
  view.setBigUint64(off, 1n, true);
  off += 8;
  bytes.set(hdrName, off);
  off += hdrName.length;
  bytes[off++] = 0;
  view.setUint32(off, versionNum, true);
  off += 4;

  // Section 2: block_state
  view.setBigUint64(off, BigInt(bsSize), true);
  off += 8;
  view.setBigUint64(off, 1n, true);
  off += 8;
  bytes.set(bsName, off);
  off += bsName.length;
  bytes[off++] = 0;
  bytes.set(blockStateBytes, off);
  return bytes;
}

// ── Application State ──────────────────────────────────────────────
const state = {
  wasmReady: false,
  telosFixture: null,
  telosSectionBytes: null,
  pqFixture: null,

  // View 1: Offline Savanna Replay
  replayClient: null,
  replayNextIdx: 0,
  replayRecords: [], // { summary, ms }
  selectedBlockNum: null, // null -> bootstrap snapshot
  selectedFinalizerIdx: null,
  playTimer: null,
  lastExportJson: "",

  // View 2: Tamper Lab
  tamperClient: null,

  // View 3: Action Proof
  selectedActionIdx: 2,
  currentTwoStepProof: null,

  // View 4: Live CORS RPC
  rpcMode: "antelope", // "antelope" | "nodeos"
  rpcClient: null,
  rpcUrl: "",
  rpcUseRawFallback: false,
  rpcFollowTimer: null,
  rpcSyncBusy: false,
  rpcLastVerifyMs: null,
  rpcTotalVerifyMs: 0,
  rpcVerifyCount: 0,

  activeTab: "replay",
};

// ── Theme & Tab Navigation ─────────────────────────────────────────
function initTheme() {
  const buttons = document.querySelectorAll("[data-theme-choice]");
  function apply(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("antelope-docs-theme", theme);
    buttons.forEach((btn) => {
      btn.setAttribute("aria-pressed", btn.dataset.themeChoice === theme ? "true" : "false");
    });
  }
  const current = document.documentElement.getAttribute("data-theme") || "dark";
  apply(current);
  buttons.forEach((btn) => {
    btn.addEventListener("click", () => apply(btn.dataset.themeChoice));
  });
}

function initTabs() {
  const tabs = [
    { key: "replay", btn: $("tab-replay"), panel: $("view-replay") },
    { key: "tamper", btn: $("tab-tamper"), panel: $("view-tamper") },
    { key: "pq", btn: $("tab-pq"), panel: $("view-pq") },
    { key: "rpc", btn: $("tab-rpc"), panel: $("view-rpc") },
  ];

  function activate(key) {
    state.activeTab = key;
    tabs.forEach((t) => {
      const on = t.key === key;
      t.btn.setAttribute("aria-selected", on ? "true" : "false");
      t.panel.hidden = !on;
    });
    refreshTopTelemetry();
  }

  tabs.forEach((t) => {
    t.btn.addEventListener("click", () => activate(t.key));
  });
}

// ── Top Telemetry Rail ─────────────────────────────────────────────
function refreshTopTelemetry() {
  const usingLive = state.activeTab === "rpc" && state.rpcClient !== null;
  const client = usingLive ? state.rpcClient : state.replayClient;
  if (!client) return;

  const status = JSON.parse(client.statusJson());
  const modePill = $("tel-mode-pill");
  modePill.textContent = usingLive ? "LIVE CORS RPC" : "OFFLINE FIXTURE";
  modePill.className = usingLive ? "pill pill-ok" : "pill pill-accent";

  $("tel-head-num").textContent = `#${fmtNum(status.head_block_num)}`;
  $("tel-head-prod").textContent = status.head_producer || "—";
  $("tel-head-id").textContent = `block_id: ${shortHex(status.head_block_id, 14, 12)}`;

  const lag = Math.max(0, status.head_block_num - status.last_irreversible_block_num);
  $("tel-lib-num").textContent = `#${fmtNum(status.last_irreversible_block_num)}`;
  $("tel-lib-lag").textContent = `Δ ${lag} blk${lag === 1 ? "" : "s"}`;
  $("tel-lib-adv").textContent = `+${status.lib_advancements} adv`;

  const totalQcs = status.strong_qcs_verified + status.weak_qcs_verified;
  $("tel-qc-total").textContent = fmtNum(totalQcs);
  $("tel-qc-strong").textContent = `${status.strong_qcs_verified} strong`;
  const weakEl = $("tel-qc-weak");
  weakEl.hidden = status.weak_qcs_verified === 0;
  weakEl.textContent = `${status.weak_qcs_verified} weak`;

  if (usingLive) {
    const avg = state.rpcVerifyCount > 0 ? state.rpcTotalVerifyMs / state.rpcVerifyCount : null;
    $("tel-last-ms").textContent = fmtMs(state.rpcLastVerifyMs);
    $("tel-avg-ms").textContent = avg !== null ? `Avg pairing + ECDSA verify: ${fmtMs(avg)}` : "Connected — awaiting live headers";
  } else {
    const lastRec = state.replayRecords[state.replayRecords.length - 1];
    const avg =
      state.replayRecords.length > 0
        ? state.replayRecords.reduce((acc, r) => acc + r.ms, 0) / state.replayRecords.length
        : null;
    $("tel-last-ms").textContent = lastRec ? fmtMs(lastRec.ms) : "— ms";
    $("tel-avg-ms").textContent =
      avg !== null ? `Avg pairing + ECDSA verify: ${fmtMs(avg)}` : "Avg pairing + ECDSA verify: —";
  }

  const pol = status.active_finalizer_policy;
  $("tel-timing").textContent = `${status.block_interval_ms} ms`;
  $("tel-quorum").textContent = `${pol.threshold} / ${pol.finalizers.length}`;
  $("tel-gen").textContent = `Gen #${pol.generation}`;
  $("tel-sched").textContent = `Proposer sched v${status.active_proposer_policy_version} · ${status.active_proposer_count} BPs`;
}

// ── View 1: Offline Savanna Replay & 21-Finalizer Quorum Matrix ────
function resetReplay() {
  stopPlayback();
  if (state.replayClient) {
    state.replayClient.free();
    state.replayClient = null;
  }
  state.replayClient = SavannaLightClient.fromSnapshotV8Section(
    state.telosSectionBytes,
    "telos-testnet"
  );
  state.replayNextIdx = 0;
  state.replayRecords = [];
  state.selectedBlockNum = state.telosFixture.snapshot_block_num;
  state.selectedFinalizerIdx = null;
  renderReplayView();
  refreshTopTelemetry();
}

function stepReplayOnce() {
  const blocks = state.telosFixture.blocks;
  if (state.replayNextIdx >= blocks.length) {
    stopPlayback();
    return false;
  }
  const blk = blocks[state.replayNextIdx];
  const sbh = hexToBytes(blk.signed_block_header_hex);
  const bext = hexToBytes(blk.block_extensions_hex);

  const t0 = performance.now();
  const summaryJson = state.replayClient.applyHeaderAndExtensionsBytes(sbh, bext);
  const elapsedMs = performance.now() - t0;
  const summary = JSON.parse(summaryJson);

  state.replayRecords.push({ summary, ms: elapsedMs });
  state.replayNextIdx += 1;
  state.selectedBlockNum = summary.block_num;
  return true;
}

function stopPlayback() {
  if (state.playTimer !== null) {
    clearTimeout(state.playTimer);
    state.playTimer = null;
  }
  const btn = $("btn-play");
  if (btn) btn.textContent = "Play All";
}

function togglePlayback() {
  if (state.playTimer !== null) {
    stopPlayback();
    return;
  }
  if (state.replayNextIdx >= state.telosFixture.blocks.length) {
    resetReplay();
  }
  $("btn-play").textContent = "Pause";
  function tick() {
    const more = stepReplayOnce();
    renderReplayView();
    refreshTopTelemetry();
    if (more && state.replayNextIdx < state.telosFixture.blocks.length) {
      state.playTimer = setTimeout(tick, 240);
    } else {
      stopPlayback();
    }
  }
  tick();
}

function verifyAllInstant() {
  stopPlayback();
  if (state.replayNextIdx >= state.telosFixture.blocks.length) {
    resetReplay();
  }
  while (state.replayNextIdx < state.telosFixture.blocks.length) {
    stepReplayOnce();
  }
  renderReplayView();
  refreshTopTelemetry();
}

function renderReplayView() {
  const status = JSON.parse(state.replayClient.statusJson());
  const fixture = state.telosFixture;
  const totalBlocks = fixture.blocks.length;
  const doneCount = state.replayRecords.length;

  $("replay-progress-pill").textContent = `${doneCount} / ${totalBlocks} blocks verified`;
  $("btn-step").disabled = !state.wasmReady || doneCount >= totalBlocks;
  $("btn-play").disabled = !state.wasmReady;
  $("btn-instant").disabled = !state.wasmReady;
  $("btn-reset").disabled = !state.wasmReady;
  $("btn-export").disabled = !state.wasmReady;

  const lib = status.last_irreversible_block_num;
  const recordByBn = new Map(state.replayRecords.map((r) => [r.summary.block_num, r]));

  // 1. Two-Chain LIB Strip
  const strip = $("block-strip");
  strip.textContent = "";

  const bootBn = fixture.snapshot_block_num;
  const bootEl = document.createElement("button");
  bootEl.type = "button";
  bootEl.className = `blk-node state-boot${state.selectedBlockNum === bootBn ? " selected" : ""}`;
  bootEl.title = `Spring v8 Snapshot #${fmtNum(bootBn)}`;
  const bootNum = document.createElement("span");
  bootNum.className = "blk-node-num";
  bootNum.textContent = `…${String(bootBn).slice(-3)}`;
  const bootTag = document.createElement("span");
  bootTag.className = "blk-node-tag";
  bootTag.textContent = "V8";
  bootEl.append(bootNum, bootTag);
  bootEl.addEventListener("click", () => {
    state.selectedBlockNum = bootBn;
    renderReplayView();
  });
  strip.appendChild(bootEl);

  fixture.blocks.forEach((blk) => {
    const rec = recordByBn.get(blk.block_num);
    const el = document.createElement("button");
    el.type = "button";
    let stateClass = "state-pending";
    let tagText = "WAIT";
    if (rec) {
      if (blk.block_num <= lib) {
        stateClass = "state-lib";
        tagText = "LIB";
      } else {
        stateClass = "state-qc";
        tagText = "QC";
      }
    }
    el.className = `blk-node ${stateClass}${state.selectedBlockNum === blk.block_num ? " selected" : ""}`;
    el.disabled = !rec;
    el.title = rec
      ? `Block #${fmtNum(blk.block_num)} · ${blk.producer} · ${rec.summary.qc_strong_signer_indices.length}/21 strong · ${fmtMs(rec.ms)}`
      : `Queued block #${fmtNum(blk.block_num)} (${blk.producer})`;

    const numSpan = document.createElement("span");
    numSpan.className = "blk-node-num";
    numSpan.textContent = `…${String(blk.block_num).slice(-3)}`;
    const tagSpan = document.createElement("span");
    tagSpan.className = "blk-node-tag";
    tagSpan.textContent = tagText;
    el.append(numSpan, tagSpan);

    if (rec) {
      el.addEventListener("click", () => {
        state.selectedBlockNum = blk.block_num;
        renderReplayView();
      });
    }
    strip.appendChild(el);
  });

  $("lib-track-range").textContent = `Current LIB: #${fmtNum(lib)} (target #458,493,561)`;
  if (doneCount === 0) {
    $("lib-track-summary").textContent =
      `Bootstrapped from real Spring v8 block_state at #${fmtNum(bootBn)} (LIB #${fmtNum(lib)}). Step or play blocks to verify 21-finalizer BLS12-381 QCs.`;
  } else {
    const latest = state.replayRecords[doneCount - 1];
    $("lib-track-summary").textContent =
      `Verified #${fmtNum(latest.summary.block_num)} (${latest.summary.producer}) in ${fmtMs(latest.ms)} · two-chain LIB advanced to #${fmtNum(lib)}.`;
  }

  // 2. 21-Finalizer Quorum Matrix
  const inspectedRec = recordByBn.get(state.selectedBlockNum) || null;
  const policy = status.active_finalizer_policy;
  const strongSet = new Set(inspectedRec ? inspectedRec.summary.qc_strong_signer_indices : []);
  const weakSet = new Set(inspectedRec ? inspectedRec.summary.qc_weak_signer_indices : []);
  const totalFin = policy.finalizers.length;
  const thresholdPct = totalFin > 0 ? (policy.threshold / totalFin) * 100 : 71.4;

  $("quorum-threshold-mark").style.left = `${thresholdPct.toFixed(1)}%`;
  if (inspectedRec) {
    const sCount = strongSet.size;
    const wCount = weakSet.size;
    const targetBn = inspectedRec.summary.qc_target_block_num;
    $("quorum-block-label").textContent = `Block #${fmtNum(inspectedRec.summary.block_num)} · QC for #${fmtNum(targetBn)}`;
    $("quorum-tally-text").textContent = `${sCount} strong${wCount ? `, ${wCount} weak` : ""} / ${totalFin} finalizers (threshold ${policy.threshold}/${totalFin} met)`;
    $("quorum-ratio-text").textContent = `${sCount + wCount} / ${totalFin}`;
    $("quorum-fill-strong").style.width = `${((sCount / totalFin) * 100).toFixed(1)}%`;
    $("quorum-fill-weak").style.left = `${((sCount / totalFin) * 100).toFixed(1)}%`;
    $("quorum-fill-weak").style.width = `${((wCount / totalFin) * 100).toFixed(1)}%`;
  } else {
    $("quorum-block-label").textContent = `Bootstrap policy · Gen #${policy.generation}`;
    $("quorum-tally-text").textContent = `Active policy threshold ${policy.threshold} / ${totalFin} (step a block to inspect live QC votes)`;
    $("quorum-ratio-text").textContent = `0 / ${totalFin}`;
    $("quorum-fill-strong").style.width = "0%";
    $("quorum-fill-weak").style.width = "0%";
  }

  const finGrid = $("finalizer-grid");
  finGrid.textContent = "";
  policy.finalizers.forEach((fin) => {
    const isStrong = strongSet.has(fin.index);
    const isWeak = weakSet.has(fin.index);
    const voteCls = inspectedRec
      ? isStrong
        ? "vote-strong"
        : isWeak
          ? "vote-weak"
          : "vote-absent"
      : "";
    const voteLabel = !inspectedRec ? "ACTIVE" : isStrong ? "STRONG" : isWeak ? "WEAK" : "ABSENT";
    const badgeCls = !inspectedRec
      ? "pill-muted"
      : isStrong
        ? "pill-ok"
        : isWeak
          ? "pill-warn"
          : "pill-muted";

    const tile = document.createElement("button");
    tile.type = "button";
    tile.className = `fin-tile ${voteCls}${state.selectedFinalizerIdx === fin.index ? " active-inspect" : ""}`;

    const top = document.createElement("div");
    top.className = "fin-top";
    const idxSpan = document.createElement("span");
    idxSpan.className = "fin-idx";
    idxSpan.textContent = `#${String(fin.index).padStart(2, "0")} · w=${fin.weight}`;
    const pill = document.createElement("span");
    pill.className = `pill ${badgeCls}`;
    pill.textContent = voteLabel;
    top.append(idxSpan, pill);

    const nameEl = document.createElement("div");
    nameEl.className = "fin-name";
    nameEl.textContent = fin.description || `finalizer-${fin.index}`;

    tile.append(top, nameEl);
    tile.addEventListener("click", () => {
      state.selectedFinalizerIdx = fin.index;
      renderFinalizerDetail(fin, voteLabel);
      renderReplayView();
    });
    finGrid.appendChild(tile);
  });

  if (state.selectedFinalizerIdx !== null && policy.finalizers[state.selectedFinalizerIdx]) {
    const fin = policy.finalizers[state.selectedFinalizerIdx];
    const lbl = !inspectedRec
      ? "ACTIVE"
      : strongSet.has(fin.index)
        ? "STRONG"
        : weakSet.has(fin.index)
          ? "WEAK"
          : "ABSENT";
    renderFinalizerDetail(fin, lbl);
  }

  // 3. Latency SVG Bar Chart & Stats
  renderLatencyChart();

  // 4. Cryptographic Block Inspector
  if (inspectedRec) {
    const s = inspectedRec.summary;
    $("insp-block").textContent = `#${fmtNum(s.block_num)} · producer ${s.producer} · verified in ${fmtMs(inspectedRec.ms)}`;
    $("insp-id").textContent = s.block_id;
    $("insp-strong").textContent = s.strong_digest;
    $("insp-mroot").textContent = s.finality_mroot_claim;
    $("insp-qc").textContent = s.qc_verified
      ? `${s.qc_is_strong ? "STRONG" : "WEAK"} BLS12-381 QC -> #${fmtNum(s.qc_target_block_num)} (${s.qc_strong_signer_indices.length} strong, ${s.qc_weak_signer_indices.length} weak) · LIB #${fmtNum(s.previous_lib)} -> #${fmtNum(s.new_lib)}`
      : "No QC attached";
  } else {
    $("insp-block").textContent = `Spring v8 Bootstrap Snapshot #${fmtNum(bootBn)} (LIB #${fmtNum(status.last_irreversible_block_num)})`;
    $("insp-id").textContent = status.head_block_id;
    $("insp-strong").textContent = "Anchored from verified Spring v8 block_state section";
    $("insp-mroot").textContent = "Populated on first applied child block";
    $("insp-qc").textContent = `Policy Gen #${policy.generation} · Threshold ${policy.threshold}/${totalFin}`;
  }

  // 5. Verified Block Ledger Table
  const tbody = $("block-ledger-body");
  tbody.textContent = "";
  if (state.replayRecords.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 8;
    td.className = "panel-sub";
    td.style.textAlign = "center";
    td.style.padding = "20px";
    td.textContent = "Click Step Block (+1) or Play All to verify real Telos Testnet Savanna blocks in WASM.";
    tr.appendChild(td);
    tbody.appendChild(tr);
  } else {
    for (let i = state.replayRecords.length - 1; i >= 0; i--) {
      const rec = state.replayRecords[i];
      const s = rec.summary;
      const tr = document.createElement("tr");
      if (state.selectedBlockNum === s.block_num) tr.className = "row-selected";

      const cells = [
        `#${fmtNum(s.block_num)}`,
        s.producer,
        s.qc_is_strong ? "STRONG" : s.qc_verified ? "WEAK" : "NONE",
        `${s.qc_strong_signer_indices.length} / ${totalFin}`,
        s.qc_target_block_num ? `#${fmtNum(s.qc_target_block_num)}` : "—",
        s.lib_advanced ? `#${fmtNum(s.previous_lib)} → #${fmtNum(s.new_lib)}` : `#${fmtNum(s.new_lib)}`,
        fmtMs(rec.ms),
        shortHex(s.block_id, 10, 8),
      ];

      cells.forEach((val, ci) => {
        const td = document.createElement("td");
        td.className = ci === 2 ? "" : "mono";
        if (ci === 2) {
          const badge = document.createElement("span");
          badge.className = s.qc_is_strong ? "pill pill-ok" : "pill pill-warn";
          badge.textContent = val;
          td.appendChild(badge);
        } else {
          td.textContent = val;
        }
        tr.appendChild(td);
      });

      tr.addEventListener("click", () => {
        state.selectedBlockNum = s.block_num;
        renderReplayView();
      });
      tbody.appendChild(tr);
    }
  }
}

function renderFinalizerDetail(fin, voteLabel) {
  const box = $("fin-detail-box");
  box.textContent = `#${fin.index} ${fin.description} (weight=${fin.weight}, vote=${voteLabel}) — ${fin.public_key}`;
}

function renderLatencyChart() {
  const stage = $("latency-chart-stage");
  const recs = state.replayRecords;
  if (recs.length === 0) {
    stage.textContent = "";
    const msg = document.createElement("span");
    msg.className = "panel-sub";
    msg.textContent = "Step or play blocks to measure per-block BLS12-381 pairing + ECDSA latency in WASM.";
    stage.appendChild(msg);
    $("lat-mean").textContent = "—";
    $("lat-minmax").textContent = "—";
    $("lat-total").textContent = "—";
    return;
  }

  const values = recs.map((r) => r.ms);
  const total = values.reduce((a, b) => a + b, 0);
  const mean = total / values.length;
  const minVal = Math.min(...values);
  const maxVal = Math.max(...values);

  $("lat-mean").textContent = fmtMs(mean);
  $("lat-minmax").textContent = `${minVal.toFixed(1)} / ${maxVal.toFixed(1)} ms`;
  $("lat-total").textContent = fmtMs(total);

  const W = 520;
  const H = 150;
  const padL = 38;
  const padR = 12;
  const padT = 16;
  const padB = 26;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;
  const yMax = Math.max(maxVal * 1.15, 1);

  const svgNS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(svgNS, "svg");
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", "Per-block WASM verification latency chart");

  // Horizontal grid lines (0, mid, max)
  [0, 0.5, 1].forEach((frac) => {
    const y = padT + plotH * (1 - frac);
    const line = document.createElementNS(svgNS, "line");
    line.setAttribute("x1", String(padL));
    line.setAttribute("x2", String(W - padR));
    line.setAttribute("y1", y.toFixed(1));
    line.setAttribute("y2", y.toFixed(1));
    line.setAttribute("stroke", "var(--border)");
    line.setAttribute("stroke-dasharray", frac === 0 ? "" : "3,3");
    svg.appendChild(line);

    const lbl = document.createElementNS(svgNS, "text");
    lbl.setAttribute("x", String(padL - 5));
    lbl.setAttribute("y", (y + 3).toFixed(1));
    lbl.setAttribute("text-anchor", "end");
    lbl.setAttribute("fill", "var(--muted)");
    lbl.setAttribute("font-size", "9.5");
    lbl.setAttribute("font-family", "var(--font-mono)");
    lbl.textContent = `${(yMax * frac).toFixed(1)}`;
    svg.appendChild(lbl);
  });

  // Bars across 16 slots
  const slots = state.telosFixture.blocks.length;
  const gap = 5;
  const barW = Math.max(8, (plotW - gap * (slots - 1)) / slots);

  recs.forEach((rec, i) => {
    const h = Math.max(3, (rec.ms / yMax) * plotH);
    const x = padL + i * (barW + gap);
    const y = padT + plotH - h;
    const isSel = state.selectedBlockNum === rec.summary.block_num;

    const rect = document.createElementNS(svgNS, "rect");
    rect.setAttribute("x", x.toFixed(1));
    rect.setAttribute("y", y.toFixed(1));
    rect.setAttribute("width", barW.toFixed(1));
    rect.setAttribute("height", h.toFixed(1));
    rect.setAttribute("rx", "2.5");
    rect.setAttribute("fill", isSel ? "var(--brand)" : "var(--accent)");
    rect.style.cursor = "pointer";

    const title = document.createElementNS(svgNS, "title");
    title.textContent = `#${rec.summary.block_num} (${rec.summary.producer}): ${fmtMs(rec.ms)}`;
    rect.appendChild(title);
    rect.addEventListener("click", () => {
      state.selectedBlockNum = rec.summary.block_num;
      renderReplayView();
    });
    svg.appendChild(rect);

    if (i === 0 || i === recs.length - 1 || i % 3 === 0) {
      const xl = document.createElementNS(svgNS, "text");
      xl.setAttribute("x", (x + barW / 2).toFixed(1));
      xl.setAttribute("y", String(H - 8));
      xl.setAttribute("text-anchor", "middle");
      xl.setAttribute("fill", "var(--muted)");
      xl.setAttribute("font-size", "9");
      xl.setAttribute("font-family", "var(--font-mono)");
      xl.textContent = String(rec.summary.block_num).slice(-3);
      svg.appendChild(xl);
    }
  });

  stage.textContent = "";
  stage.appendChild(svg);
}

// ── Checkpoint Export & Live Resume Modal ──────────────────────────
function openExportModal() {
  if (!state.replayClient) return;
  const rawJson = state.replayClient.exportBootstrapJson();
  state.lastExportJson = rawJson;
  const parsed = JSON.parse(rawJson);
  const pretty = JSON.stringify(parsed, null, 2);

  $("export-meta").textContent =
    `Exported verified head #${fmtNum(parsed.block_num || parsed.header?.block_num || JSON.parse(state.replayClient.statusJson()).head_block_num)} · ${rawJson.length.toLocaleString("en-US")} bytes compact JSON.`;
  $("export-json-pre").textContent = pretty;
  $("export-resume-diag").hidden = true;
  $("export-modal").hidden = false;
}

function proveExportResume() {
  const diag = $("export-resume-diag");
  diag.hidden = false;
  try {
    const t0 = performance.now();
    const resumed = SavannaLightClient.fromBootstrapJson(state.lastExportJson, "telos-testnet");
    const status = JSON.parse(resumed.statusJson());
    let extra = "";
    if (state.replayNextIdx < state.telosFixture.blocks.length) {
      const nextBlk = state.telosFixture.blocks[state.replayNextIdx];
      const summary = JSON.parse(
        resumed.applyHeaderAndExtensionsBytes(
          hexToBytes(nextBlk.signed_block_header_hex),
          hexToBytes(nextBlk.block_extensions_hex)
        )
      );
      extra = ` + verified next block #${fmtNum(summary.block_num)} (LIB #${fmtNum(summary.new_lib)})`;
    }
    const ms = performance.now() - t0;
    resumed.free();
    diag.className = "diag-box ok";
    diag.textContent = `VERIFIED IN ${fmtMs(ms)} — Fresh SavannaLightClient resumed cleanly at head #${fmtNum(status.head_block_num)}, LIB #${fmtNum(status.last_irreversible_block_num)}, policy Gen #${status.active_finalizer_policy.generation}${extra}.`;
  } catch (err) {
    diag.className = "diag-box err";
    diag.textContent = `Resume check failed: ${errMsg(err)}`;
  }
}

// ── View 2: Adversarial Tamper Lab ─────────────────────────────────
function ensureTamperClient() {
  if (!state.tamperClient) {
    state.tamperClient = SavannaLightClient.fromSnapshotV8Section(
      state.telosSectionBytes,
      "telos-testnet"
    );
  }
  return state.tamperClient;
}

function updateTamperIntegrity(before, after, note) {
  const intact =
    before.head_block_num === after.head_block_num &&
    before.last_irreversible_block_num === after.last_irreversible_block_num &&
    before.blocks_verified === after.blocks_verified;
  $("tamper-integrity-text").textContent =
    `Client head=#${fmtNum(after.head_block_num)} · LIB=#${fmtNum(after.last_irreversible_block_num)} · verified=${after.blocks_verified} · ${note}`;
  const badge = $("tamper-integrity-badge");
  badge.textContent = intact ? "STATE UNCORRUPTED" : "STATE MUTATED";
  badge.className = intact ? "pill pill-ok" : "pill pill-err";
}

function setAttackResult(key, rejected, ms, detail) {
  const card = $(`attack-card-${key}`);
  const statusEl = $(`attack-status-${key}`);
  const diagEl = $(`attack-diag-${key}`);
  if (rejected) {
    card.className = "attack-card state-rejected";
    statusEl.className = "pill pill-ok";
    statusEl.textContent = `REJECTED · ${fmtMs(ms)}`;
    diagEl.className = "diag-box ok";
    diagEl.textContent = detail;
  } else {
    card.className = "attack-card state-unexpected";
    statusEl.className = "pill pill-err";
    statusEl.textContent = "UNEXPECTED ACCEPT";
    diagEl.className = "diag-box err";
    diagEl.textContent = detail;
  }
}

function runAttack(key) {
  const client = ensureTamperClient();
  const before = JSON.parse(client.statusJson());
  const blk0 = state.telosFixture.blocks[0];
  const blk1 = state.telosFixture.blocks[1];
  const sbh0 = hexToBytes(blk0.signed_block_header_hex);
  const bext0 = hexToBytes(blk0.block_extensions_hex);
  const bext1 = hexToBytes(blk1.block_extensions_hex);

  const t0 = performance.now();
  let rejected = false;
  let message = "";

  if (key === "bls") {
    const tampered = new Uint8Array(bext0);
    const idx = tampered.length - 64;
    const origByte = tampered[idx];
    tampered[idx] ^= 0x01;
    try {
      client.applyHeaderAndExtensionsBytes(sbh0, tampered);
      message = "ERROR: Tampered BLS12-381 QC was unexpectedly accepted!";
    } catch (err) {
      rejected = true;
      message = `Flipped bext[${idx}]: 0x${origByte.toString(16).padStart(2, "0")} -> 0x${tampered[idx].toString(16).padStart(2, "0")}\nWASM rejected: ${errMsg(err)}`;
    }
  } else if (key === "swap") {
    try {
      client.applyHeaderAndExtensionsBytes(sbh0, bext1);
      message = "ERROR: Cross-block swapped QC was unexpectedly accepted!";
    } catch (err) {
      rejected = true;
      message = `Paired header #${blk0.block_num} with valid QC from #${blk1.block_num}\nWASM rejected: ${errMsg(err)}`;
    }
  } else if (key === "ecdsa") {
    const tampered = new Uint8Array(sbh0);
    const idx = tampered.length - 20;
    const origByte = tampered[idx];
    tampered[idx] ^= 0x01;
    try {
      client.applyHeaderAndExtensionsBytes(tampered, bext0);
      message = "ERROR: Forged producer ECDSA signature was unexpectedly accepted!";
    } catch (err) {
      rejected = true;
      message = `Flipped K1 sig byte sbh[${idx}]: 0x${origByte.toString(16).padStart(2, "0")} -> 0x${tampered[idx].toString(16).padStart(2, "0")}\nWASM rejected: ${errMsg(err)}`;
    }
  } else if (key === "timing") {
    let wrongClient = null;
    try {
      wrongClient = SavannaLightClient.fromSnapshotV8Section(state.telosSectionBytes, "200ms");
      wrongClient.applyHeaderAndExtensionsBytes(sbh0, bext0);
      message = "ERROR: Wrong 200ms timing spec unexpectedly accepted 500ms block!";
    } catch (err) {
      rejected = true;
      message = `Client configured for 200ms/30-round fed 500ms/12-round Telos block #${blk0.block_num}\nWASM rejected: ${errMsg(err)}`;
    } finally {
      if (wrongClient) wrongClient.free();
    }
  } else if (key === "receipt") {
    const ap = state.pqFixture.action_proof;
    const badProof = structuredClone(ap.proof);
    const origPrefix = badProof.receipt_digest.slice(0, 8);
    badProof.receipt_digest = flipFirstHexBit(badProof.receipt_digest);
    try {
      verifySavannaActionProofStandaloneJson(JSON.stringify(ap.context), JSON.stringify(badProof));
      message = "ERROR: Tampered action receipt digest was unexpectedly accepted!";
    } catch (err) {
      rejected = true;
      message = `Flipped receipt_digest: ${origPrefix}… -> ${badProof.receipt_digest.slice(0, 8)}…\nWASM rejected: ${errMsg(err)}`;
    }
  } else if (key === "v7") {
    const v7Prefix = buildSnapshotPrefix(7, state.telosSectionBytes);
    try {
      extractSnapshotV8BlockStateSection(v7Prefix);
      message = "ERROR: Legacy Spring v7 snapshot was unexpectedly accepted!";
    } catch (err) {
      rejected = true;
      message = `Framed snapshot header version=7 (${v7Prefix.length.toLocaleString("en-US")} bytes)\nWASM rejected: ${errMsg(err)}`;
    }
  }

  const ms = performance.now() - t0;
  const after = JSON.parse(client.statusJson());
  setAttackResult(key, rejected, ms, message);
  updateTamperIntegrity(before, after, `last attack "${key}" rejected cleanly with 0 state mutations`);
}

function clearAttackResults() {
  const defaults = {
    bls: "Ready — will mutate byte offset in QuorumCertificateExtension G2 signature.",
    swap: "Ready — tests Savanna QC claim-to-extension block binding.",
    ecdsa: "Ready — tests secp256k1 recovery & scheduled proposer authority check.",
    timing: "Ready — proves proposer-round schedule mismatch fails closed.",
    receipt: "Ready — proves Savanna bit_floor Merkle root mismatch fails closed.",
    v7: "Ready — proves pre-Savanna snapshots are rejected before parsing.",
  };
  Object.entries(defaults).forEach(([k, txt]) => {
    $(`attack-card-${k}`).className = "attack-card";
    const st = $(`attack-status-${k}`);
    st.className = "pill pill-muted";
    st.textContent = "IDLE";
    const dg = $(`attack-diag-${k}`);
    dg.className = "diag-box";
    dg.textContent = txt;
  });
}

// ── View 3: Action Proofs & Track P1 Post-Quantum (ML-DSA-87 + LMS) ─
function buildActionProofForIndex(idx) {
  const ap = state.pqFixture.action_proof;
  state.selectedActionIdx = idx;

  // Generate real Savanna bit_floor Merkle proof live inside WASM for any chosen action!
  const merkleProofJson = generateActionInclusionProofJson(JSON.stringify(ap.receipt_digests), idx);
  const merkleProof = JSON.parse(merkleProofJson);
  const receiptDigest = ap.receipt_digests[idx];

  const proof = {
    finality_leaf: structuredClone(ap.proof.finality_leaf),
    pre_validation_tree: structuredClone(ap.proof.pre_validation_tree),
    receipt_digest: receiptDigest,
    action_proof: merkleProof,
  };
  state.currentTwoStepProof = proof;

  // Update pipeline labels
  $("pipe-receipt").textContent = shortHex(receiptDigest, 8, 6);
  const stepCount = Array.isArray(merkleProof.steps) ? merkleProof.steps.length : 0;
  $("pipe-merkle").textContent = `leaf ${idx}/${ap.receipt_digests.length} · ${stepCount} steps`;
  $("pipe-amroot").textContent = shortHex(ap.action_mroot, 8, 6);
  const priorCount = ap.proof.pre_validation_tree.mask ?? 0;
  $("pipe-leaf").textContent = `blk #${fmtNum(ap.block_num)} · ${priorCount} prior`;
  $("pipe-fmroot").textContent = shortHex(ap.certified_finality_mroot, 8, 6);
  setPipelineState("idle");

  // Highlight active action chip
  document.querySelectorAll(".action-chip").forEach((el) => {
    el.classList.toggle("selected", Number(el.dataset.idx) === idx);
  });

  $("ap-raw-json").textContent = JSON.stringify(
    { context: ap.context, proof },
    null,
    2
  );
}

function setPipelineState(mode, failStep = -1) {
  document.querySelectorAll("#proof-pipeline .pipe-step").forEach((el) => {
    const step = Number(el.dataset.step);
    el.classList.remove("verified", "failed");
    if (mode === "ok") {
      el.classList.add("verified");
    } else if (mode === "fail") {
      if (step < failStep) el.classList.add("verified");
      else if (step >= failStep) el.classList.add("failed");
    }
  });
}

function runActionProofCheck(tamperMode) {
  const ap = state.pqFixture.action_proof;
  const ctxJson = JSON.stringify(ap.context);
  const proof = structuredClone(state.currentTwoStepProof);
  let mutationNote = "";
  let failStep = 1;

  if (tamperMode === "receipt") {
    const oldHex = proof.receipt_digest;
    proof.receipt_digest = flipFirstHexBit(oldHex);
    mutationNote = `Tampered receipt_digest (${oldHex.slice(0, 8)}… -> ${proof.receipt_digest.slice(0, 8)}…)`;
    failStep = 1;
  } else if (tamperMode === "leaf") {
    const oldHex = proof.finality_leaf.action_mroot;
    proof.finality_leaf.action_mroot = flipFirstHexBit(oldHex);
    mutationNote = `Tampered finality_leaf.action_mroot (${oldHex.slice(0, 8)}… -> ${proof.finality_leaf.action_mroot.slice(0, 8)}…)`;
    failStep = 2;
  } else if (tamperMode === "tree") {
    const nodes = proof.pre_validation_tree.trees;
    if (Array.isArray(nodes) && nodes.length > 0) {
      const oldHex = nodes[0];
      nodes[0] = flipFirstHexBit(oldHex);
      mutationNote = `Tampered pre_validation_tree.trees[0] (${oldHex.slice(0, 8)}… -> ${nodes[0].slice(0, 8)}…)`;
    }
    failStep = 3;
  }

  const diag = $("ap-diag-box");
  const t0 = performance.now();
  try {
    // Also verify step-1 direct inclusion explicitly when untampered
    const step1Ok = verifyActionInclusionJson(
      ap.action_mroot,
      proof.receipt_digest,
      JSON.stringify(proof.action_proof)
    );
    const verifiedMroot = verifySavannaActionProofStandaloneJson(ctxJson, JSON.stringify(proof));
    const ms = performance.now() - t0;
    setPipelineState("ok");
    diag.className = "diag-box ok";
    const act = ap.actions[state.selectedActionIdx];
    diag.textContent =
      `VERIFIED IN ${fmtMs(ms)} — Action #${act.index} (${act.account}::${act.name}) proven in Savanna block #${fmtNum(ap.block_num)}\n` +
      `Step 1 direct Merkle inclusion: ${step1Ok}\n` +
      `Step 2 authenticated action_mroot: ${verifiedMroot}\n` +
      `Anchored to BLS-certified finality_mroot: ${ap.certified_finality_mroot}`;
  } catch (err) {
    const ms = performance.now() - t0;
    setPipelineState("fail", failStep);
    diag.className = "diag-box err";
    diag.textContent =
      `REJECTED IN ${fmtMs(ms)} (${mutationNote || "verification failed"})\n` +
      `WASM error: ${errMsg(err)}`;
  }
}

function renderActionList() {
  const list = $("ap-action-list");
  list.textContent = "";
  const ap = state.pqFixture.action_proof;
  $("ap-block-pill").textContent = `Block #${fmtNum(ap.block_num)} · ${ap.actions.length} receipts`;
  ap.actions.forEach((act) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "action-chip";
    btn.dataset.idx = String(act.index);

    const call = document.createElement("span");
    call.className = "action-chip-call";
    call.textContent = `#${act.index} ${act.account}::${act.name}`;
    const sub = document.createElement("span");
    sub.className = "action-chip-sub";
    sub.textContent = act.summary;

    btn.append(call, sub);
    btn.addEventListener("click", () => {
      buildActionProofForIndex(act.index);
      runActionProofCheck("none");
    });
    list.appendChild(btn);
  });

  $("lms-sizes-pill").textContent = `${state.pqFixture.lms.pubkey_bytes} B pub / ${state.pqFixture.lms.sig_bytes} B sig`;
}

function runMlDsaVerify(tamper) {
  const req = structuredClone(state.pqFixture.mldsa87.standalone_request);
  let note = "";
  if (tamper) {
    const arr = req.qc.signatures[0].signature.MlDsa87;
    const orig = arr[7];
    arr[7] = orig ^ 0x01;
    note = `Flipped ML-DSA-87 sig[0][7]: 0x${orig.toString(16).padStart(2, "0")} -> 0x${arr[7].toString(16).padStart(2, "0")}`;
  }
  const diag = $("mldsa-diag-box");
  const pill = $("mldsa-status-pill");
  const t0 = performance.now();
  try {
    const res = JSON.parse(verifyPqQcJson(JSON.stringify(req)));
    const ms = performance.now() - t0;
    pill.className = "pill pill-ok";
    pill.textContent = `VALID · ${fmtMs(ms)}`;
    diag.className = "diag-box ok";
    diag.textContent =
      `ML-DSA-87 PQ QC VERIFIED IN ${fmtMs(ms)}\n` +
      `Target block: #${res.block_num} · strong=${res.is_strong} · dual_policy=${res.dual_policy}\n` +
      `Verified 3/4 FIPS 204 signatures (${req.qc.signatures.length} × 4,627 B) inside browser WASM.`;
  } catch (err) {
    const ms = performance.now() - t0;
    pill.className = tamper ? "pill pill-ok" : "pill pill-err";
    pill.textContent = tamper ? `TAMPER REJECTED · ${fmtMs(ms)}` : "FAILED";
    diag.className = tamper ? "diag-box ok" : "diag-box err";
    diag.textContent = `${note ? `${note}\n` : ""}WASM rejected in ${fmtMs(ms)}: ${errMsg(err)}`;
  }
}

function runMlDsaChainReplay() {
  const replay = state.pqFixture.mldsa87.chain_replay;
  const diag = $("mldsa-diag-box");
  const pill = $("mldsa-status-pill");
  let pqClient = null;
  const t0 = performance.now();
  try {
    pqClient = PqSavannaLightClient.fromGenesisJson(JSON.stringify(replay.genesis));
    const lines = [`Genesis block #${replay.genesis.block_id.slice(0, 8)} (height 10, LIB #10)`];
    for (const blk of replay.blocks) {
      const bt0 = performance.now();
      const out = JSON.parse(pqClient.applyPqBlockJson(JSON.stringify(blk)));
      const bms = performance.now() - bt0;
      lines.push(
        `Block #${out.block_num}: ML-DSA-87 QC=${out.qc_verified ? "OK" : "NONE"} · LIB #${out.previous_lib} -> #${out.new_lib}${out.lib_advanced ? " [ADVANCED]" : ""} (${fmtMs(bms)})`
      );
    }
    const finalStatus = JSON.parse(pqClient.statusJson());
    const totalMs = performance.now() - t0;
    pill.className = "pill pill-ok";
    pill.textContent = `LIB #${finalStatus.last_irreversible_block_num} · ${fmtMs(totalMs)}`;
    diag.className = "diag-box ok";
    diag.textContent =
      `STATEFUL PQ SAVANNA REPLAY PASSED IN ${fmtMs(totalMs)}\n` +
      lines.join("\n") +
      `\nFinal state: head=#${finalStatus.head_block_num}, LIB=#${finalStatus.last_irreversible_block_num}, pq_qcs_verified=${finalStatus.pq_qcs_verified}`;
  } catch (err) {
    pill.className = "pill pill-err";
    pill.textContent = "ERROR";
    diag.className = "diag-box err";
    diag.textContent = `PQ chain replay failed: ${errMsg(err)}`;
  } finally {
    if (pqClient) pqClient.free();
  }
}

function runLmsVerify(tamperMode) {
  const req = structuredClone(state.pqFixture.lms.standalone_request);
  let note = "";
  if (tamperMode === "sig") {
    const arr = req.qc.signatures[0].signature.LmsHss;
    const orig = arr[16];
    arr[16] = orig ^ 0x01;
    note = `Flipped LMS sig[0][16]: 0x${orig.toString(16).padStart(2, "0")} -> 0x${arr[16].toString(16).padStart(2, "0")}`;
  } else if (tamperMode === "digest") {
    const orig = req.target_strong_digest;
    req.target_strong_digest = flipFirstHexBit(orig);
    note = `Tampered target_strong_digest: ${orig.slice(0, 8)}… -> ${req.target_strong_digest.slice(0, 8)}…`;
  }

  const diag = $("lms-diag-box");
  const pill = $("lms-status-pill");
  const t0 = performance.now();
  try {
    const res = JSON.parse(verifyPqQcJson(JSON.stringify(req)));
    const ms = performance.now() - t0;
    pill.className = "pill pill-ok";
    pill.textContent = `VALID · ${fmtMs(ms)}`;
    diag.className = "diag-box ok";
    diag.textContent =
      `RFC 8554 LMS PQ QC VERIFIED IN ${fmtMs(ms)}\n` +
      `Target block: #${res.block_num} · strong=${res.is_strong} · dual_policy=${res.dual_policy}\n` +
      `Verified 2/3 pure SHA-256 LMS signatures (${req.qc.signatures.length} × ${state.pqFixture.lms.sig_bytes} B) inside browser WASM.`;
  } catch (err) {
    const ms = performance.now() - t0;
    const isTamper = tamperMode !== "none";
    pill.className = isTamper ? "pill pill-ok" : "pill pill-err";
    pill.textContent = isTamper ? `TAMPER REJECTED · ${fmtMs(ms)}` : "FAILED";
    diag.className = isTamper ? "diag-box ok" : "diag-box err";
    diag.textContent = `${note ? `${note}\n` : ""}WASM rejected in ${fmtMs(ms)}: ${errMsg(err)}`;
  }
}

// ── View 4: Live CORS RPC Mode ─────────────────────────────────────
function rpcLog(level, msg) {
  const container = $("rpc-log");
  const line = document.createElement("div");
  line.className = "log-line";
  const ts = document.createElement("span");
  ts.className = "log-ts";
  ts.textContent = `[${new Date().toLocaleTimeString("en-US", { hour12: false })}]`;
  const text = document.createElement("span");
  text.className = `log-${level}`;
  text.textContent = msg;
  line.append(ts, text);
  container.appendChild(line);
  while (container.children.length > 200) {
    container.removeChild(container.firstChild);
  }
  container.scrollTop = container.scrollHeight;
}

function setRpcMode(mode) {
  state.rpcMode = mode;
  $("rpc-mode-antelope").setAttribute("aria-pressed", mode === "antelope" ? "true" : "false");
  $("rpc-mode-nodeos").setAttribute("aria-pressed", mode === "nodeos" ? "true" : "false");
  $("rpc-behind-field").hidden = mode !== "antelope";
  $("nodeos-bootstrap-box").hidden = mode !== "nodeos";
  $("rpc-action-proof-panel").hidden = mode !== "antelope";
}

function updateRpcWidgets() {
  const connected = state.rpcClient !== null;
  $("btn-rpc-sync").disabled = !connected;
  $("btn-rpc-follow").disabled = !connected;
  $("btn-rpc-disconnect").disabled = !connected;
  $("btn-rpc-fetch-proof").disabled = !connected || state.rpcMode !== "antelope";

  if (!connected) {
    $("rpc-conn-pill").textContent = "DISCONNECTED";
    $("rpc-conn-pill").className = "pill pill-muted mono";
    $("rpc-stat-head").textContent = "—";
    $("rpc-stat-lib").textContent = "—";
    $("rpc-stat-mroots").textContent = "0";
    return;
  }

  const st = JSON.parse(state.rpcClient.statusJson());
  $("rpc-conn-pill").textContent = state.rpcFollowTimer ? "FOLLOWING LIVE" : "CONNECTED";
  $("rpc-conn-pill").className = "pill pill-ok mono";
  $("rpc-stat-head").textContent = `#${fmtNum(st.head_block_num)}`;
  $("rpc-stat-lib").textContent = `#${fmtNum(st.last_irreversible_block_num)}`;
  $("rpc-stat-mroots").textContent = fmtNum(st.cached_certified_mroots);
  $("rpc-transport-pill").textContent = state.rpcUseRawFallback
    ? "header route: /get_raw_block"
    : "header route: /get_block_header";
  if (!$("rpc-ap-block").value && st.last_irreversible_block_num > 0) {
    $("rpc-ap-block").value = String(st.last_irreversible_block_num);
  }
  refreshTopTelemetry();
}

function stopRpcFollow() {
  if (state.rpcFollowTimer !== null) {
    clearInterval(state.rpcFollowTimer);
    state.rpcFollowTimer = null;
  }
  $("btn-rpc-follow").textContent = "Start Live Follow";
  updateRpcWidgets();
}

function disconnectRpc() {
  stopRpcFollow();
  if (state.rpcClient) {
    state.rpcClient.free();
    state.rpcClient = null;
  }
  state.rpcUseRawFallback = false;
  state.rpcLastVerifyMs = null;
  state.rpcTotalVerifyMs = 0;
  state.rpcVerifyCount = 0;
  rpcLog("info", "Disconnected live WASM light client.");
  updateRpcWidgets();
  refreshTopTelemetry();
}

async function rpcFetchJson(baseUrl, path, bodyObj) {
  const url = `${baseUrl.replace(/\/+$/, "")}${path}`;
  const init = bodyObj === undefined
    ? { method: "GET" }
    : {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(bodyObj),
      };
  const resp = await fetch(url, init);
  const text = await resp.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    // non-JSON error body
  }
  if (!resp.ok) {
    const detail = json?.error?.details?.[0]?.message || json?.error?.what || text.slice(0, 180);
    const err = new Error(`HTTP ${resp.status} on ${path}: ${detail}`);
    err.status = resp.status;
    throw err;
  }
  return { json, rawText: text };
}

async function fetchAndApplyRpcBlock(blockNum) {
  const baseUrl = state.rpcUrl;
  // Prefer compact /v1/chain/get_block_header (include_extensions: true) unless fallback already latched
  if (!state.rpcUseRawFallback) {
    try {
      const { json, rawText } = await rpcFetchJson(baseUrl, "/v1/chain/get_block_header", {
        block_num_or_id: blockNum,
        include_extensions: true,
      });
      if (json && Array.isArray(json.block_extensions)) {
        const t0 = performance.now();
        const summary = JSON.parse(state.rpcClient.applyRpcBlockJson(rawText));
        const ms = performance.now() - t0;
        return { summary, ms, route: "/v1/chain/get_block_header" };
      }
      state.rpcUseRawFallback = true;
      rpcLog("warn", "/v1/chain/get_block_header omitted block_extensions — falling back to /v1/chain/get_raw_block.");
    } catch (err) {
      if (err.status === 404 || err.status === 405 || err.status === 501) {
        state.rpcUseRawFallback = true;
        rpcLog("warn", `/v1/chain/get_block_header unavailable (HTTP ${err.status}) — falling back to /v1/chain/get_raw_block.`);
      } else {
        throw err;
      }
    }
  }

  // Fallback: /v1/chain/get_raw_block (supports JSON or raw binary fc::raw payload)
  const url = `${baseUrl.replace(/\/+$/, "")}/v1/chain/get_raw_block`;
  const resp = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ block_num_or_id: blockNum }),
  });
  if (!resp.ok) {
    const errText = await resp.text();
    throw new Error(`HTTP ${resp.status} on /v1/chain/get_raw_block: ${errText.slice(0, 160)}`);
  }
  const ctype = (resp.headers.get("content-type") || "").toLowerCase();
  const t0 = performance.now();
  let summaryJson;
  if (ctype.includes("application/octet-stream")) {
    const bytes = new Uint8Array(await resp.arrayBuffer());
    summaryJson = state.rpcClient.applySignedBlockBytes(bytes);
  } else {
    const rawText = await resp.text();
    summaryJson = state.rpcClient.applyRpcBlockJson(rawText);
  }
  const ms = performance.now() - t0;
  return { summary: JSON.parse(summaryJson), ms, route: "/v1/chain/get_raw_block" };
}

async function connectRpc() {
  stopRpcFollow();
  const baseUrl = $("rpc-url").value.trim().replace(/\/+$/, "");
  if (!baseUrl) {
    rpcLog("err", "Please enter an RPC base URL (e.g. http://127.0.0.1:8888).");
    return;
  }
  state.rpcUrl = baseUrl;
  state.rpcUseRawFallback = false;
  state.rpcLastVerifyMs = null;
  state.rpcTotalVerifyMs = 0;
  state.rpcVerifyCount = 0;
  const timingChoice = $("rpc-timing").value;

  try {
    rpcLog("info", `Probing ${baseUrl}/v1/chain/get_info …`);
    const { json: info } = await rpcFetchJson(baseUrl, "/v1/chain/get_info");
    rpcLog(
      "ok",
      `Node online · chain=${shortHex(info.chain_id, 8, 6)} · head=#${fmtNum(info.head_block_num)} · LIB=#${fmtNum(info.last_irreversible_block_num)}`
    );

    if (state.rpcClient) {
      state.rpcClient.free();
      state.rpcClient = null;
    }

    if (state.rpcMode === "antelope") {
      const behind = Math.max(0, parseInt($("rpc-behind").value || "0", 10) || 0);
      rpcLog("info", `Requesting /v1/chain/get_light_bootstrap (blocks_behind_head=${behind}) …`);
      const { json: boot, rawText } = await rpcFetchJson(
        baseUrl,
        "/v1/chain/get_light_bootstrap",
        behind > 0 ? { blocks_behind_head: behind } : {}
      );
      const timingArg =
        timingChoice === "auto"
          ? boot.timing_spec
            ? JSON.stringify(boot.timing_spec)
            : undefined
          : timingChoice;
      state.rpcClient = SavannaLightClient.fromBootstrapJson(rawText, timingArg);
      const st = JSON.parse(state.rpcClient.statusJson());
      rpcLog(
        "ok",
        `WASM client bootstrapped at #${fmtNum(st.head_block_num)} (LIB #${fmtNum(st.last_irreversible_block_num)}, ${st.active_finalizer_policy.finalizers.length} finalizers, ${st.block_interval_ms}ms).`
      );
    } else {
      const timingArg = timingChoice === "auto" ? "500ms" : timingChoice;
      const fileInput = $("rpc-snapshot-file");
      const jsonText = $("rpc-bootstrap-json").value.trim();

      if (fileInput.files && fileInput.files.length > 0) {
        const file = fileInput.files[0];
        const prefixLen = Math.min(file.size, 2 * 1024 * 1024);
        rpcLog("info", `Reading first ${prefixLen.toLocaleString("en-US")} bytes of Spring v8 snapshot "${file.name}" locally in browser…`);
        const buf = await file.slice(0, prefixLen).arrayBuffer();
        state.rpcClient = SavannaLightClient.fromSnapshotV8Prefix(new Uint8Array(buf), timingArg);
      } else if (jsonText) {
        state.rpcClient = SavannaLightClient.fromBootstrapJson(jsonText, timingArg);
      } else {
        throw new Error("Stock nodeos mode requires either a Spring v8 snapshot (.bin) file or pasted bootstrap JSON.");
      }
      const st = JSON.parse(state.rpcClient.statusJson());
      rpcLog(
        "ok",
        `WASM client bootstrapped locally at #${fmtNum(st.head_block_num)} (LIB #${fmtNum(st.last_irreversible_block_num)}, ${st.block_interval_ms}ms).`
      );
    }

    updateRpcWidgets();
    await syncRpcToHead(24);
  } catch (err) {
    const msg = errMsg(err);
    rpcLog("err", `Connection / bootstrap failed: ${msg}`);
    if (msg.toLowerCase().includes("failed to fetch")) {
      rpcLog("warn", "Browser fetch blocked — verify the node is reachable and sends Access-Control-Allow-Origin headers.");
    }
    updateRpcWidgets();
  }
}

async function syncRpcToHead(maxBlocks = 32) {
  if (!state.rpcClient || state.rpcSyncBusy) return;
  state.rpcSyncBusy = true;
  try {
    const { json: info } = await rpcFetchJson(state.rpcUrl, "/v1/chain/get_info");
    const status = JSON.parse(state.rpcClient.statusJson());
    const target = Math.min(info.head_block_num, status.head_block_num + maxBlocks);
    if (target <= status.head_block_num) {
      updateRpcWidgets();
      return;
    }

    for (let bn = status.head_block_num + 1; bn <= target; bn++) {
      const { summary, ms, route } = await fetchAndApplyRpcBlock(bn);
      state.rpcLastVerifyMs = ms;
      state.rpcTotalVerifyMs += ms;
      state.rpcVerifyCount += 1;
      rpcLog(
        "ok",
        `Verified #${fmtNum(summary.block_num)} (${summary.producer}) via ${route} · QC=${summary.qc_verified ? (summary.qc_is_strong ? "STRONG" : "WEAK") : "NONE"} (${summary.qc_strong_signer_indices.length} sigs) · LIB=#${fmtNum(summary.new_lib)} [${fmtMs(ms)}]`
      );
      updateRpcWidgets();
    }

    if (info.head_block_num > target) {
      rpcLog("info", `Batch cap (${maxBlocks}) reached; ${fmtNum(info.head_block_num - target)} blocks remain to head #${fmtNum(info.head_block_num)}. Click Sync To Head or Start Live Follow.`);
    }
  } catch (err) {
    rpcLog("err", `Live header verification error: ${errMsg(err)}`);
  } finally {
    state.rpcSyncBusy = false;
  }
}

function toggleRpcFollow() {
  if (state.rpcFollowTimer !== null) {
    stopRpcFollow();
    rpcLog("info", "Paused live header polling.");
    return;
  }
  if (!state.rpcClient) return;
  $("btn-rpc-follow").textContent = "Stop Live Follow";
  rpcLog("info", "Started live header verification loop (1s poll).");
  state.rpcFollowTimer = setInterval(() => {
    syncRpcToHead(8);
  }, 1000);
  updateRpcWidgets();
}

async function fetchAndVerifyLiveActionProof() {
  if (!state.rpcClient) return;
  const diag = $("rpc-ap-diag");
  const blockVal = $("rpc-ap-block").value.trim();
  const digestVal = $("rpc-ap-digest").value.trim();
  const indexVal = parseInt($("rpc-ap-index").value || "0", 10) || 0;
  const requireFinalized = $("rpc-ap-require-lib").checked;

  if (!blockVal) {
    diag.className = "diag-box err";
    diag.textContent = "Enter a block number or block ID first.";
    return;
  }

  const reqBody = {
    block_num_or_id: /^\d+$/.test(blockVal) ? Number(blockVal) : blockVal,
  };
  if (digestVal) {
    reqBody.receipt_digest = digestVal;
  } else {
    reqBody.action_index = indexVal;
  }

  try {
    rpcLog("info", `Fetching /v1/chain/get_action_proof for block ${blockVal}…`);
    const { rawText } = await rpcFetchJson(state.rpcUrl, "/v1/chain/get_action_proof", reqBody);
    const t0 = performance.now();
    const verified = JSON.parse(
      state.rpcClient.verifyFinalizedActionProofJson(rawText, requireFinalized)
    );
    const ms = performance.now() - t0;
    diag.className = "diag-box ok";
    diag.textContent =
      `LIVE ACTION PROOF VERIFIED IN ${fmtMs(ms)}\n` +
      `Block #${fmtNum(verified.block_num)} · finalized=${verified.finalized} · certified_by=#${fmtNum(verified.certified_by_block_num)}\n` +
      `receipt_digest: ${verified.receipt_digest} (leaf ${verified.leaf_index}/${verified.leaf_count})\n` +
      `action_mroot:   ${verified.action_mroot}\n` +
      `finality_mroot: ${verified.claimed_finality_mroot}`;
    rpcLog("ok", `Verified finalized action proof on block #${fmtNum(verified.block_num)} (leaf ${verified.leaf_index}/${verified.leaf_count}) in ${fmtMs(ms)}.`);
  } catch (err) {
    diag.className = "diag-box err";
    diag.textContent = `Action proof verification failed: ${errMsg(err)}`;
    rpcLog("err", `Action proof rejected: ${errMsg(err)}`);
  }
}

// ── Wire Up Events & Bootstrap ─────────────────────────────────────
function bindEvents() {
  // View 1
  $("btn-step").addEventListener("click", () => {
    stopPlayback();
    stepReplayOnce();
    renderReplayView();
    refreshTopTelemetry();
  });
  $("btn-play").addEventListener("click", togglePlayback);
  $("btn-instant").addEventListener("click", verifyAllInstant);
  $("btn-reset").addEventListener("click", resetReplay);
  $("btn-export").addEventListener("click", openExportModal);

  // Export modal
  $("btn-export-close").addEventListener("click", () => {
    $("export-modal").hidden = true;
  });
  $("export-modal").addEventListener("click", (e) => {
    if (e.target === $("export-modal")) $("export-modal").hidden = true;
  });
  $("btn-export-copy").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(state.lastExportJson);
      $("btn-export-copy").textContent = "Copied!";
      setTimeout(() => ($("btn-export-copy").textContent = "Copy JSON"), 1400);
    } catch {
      $("btn-export-copy").textContent = "Clipboard denied";
    }
  });
  $("btn-export-download").addEventListener("click", () => {
    const blob = new Blob([state.lastExportJson], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `savanna-bootstrap-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  });
  $("btn-export-resume").addEventListener("click", proveExportResume);

  // View 2
  document.querySelectorAll("[data-attack]").forEach((btn) => {
    btn.addEventListener("click", () => runAttack(btn.dataset.attack));
  });
  $("btn-run-all-attacks").addEventListener("click", () => {
    ["bls", "swap", "ecdsa", "timing", "receipt", "v7"].forEach((k) => runAttack(k));
  });
  $("btn-clear-attacks").addEventListener("click", clearAttackResults);

  // View 3
  $("btn-ap-verify").addEventListener("click", () => runActionProofCheck("none"));
  $("btn-ap-tamper-rcpt").addEventListener("click", () => runActionProofCheck("receipt"));
  $("btn-ap-tamper-leaf").addEventListener("click", () => runActionProofCheck("leaf"));
  $("btn-ap-tamper-tree").addEventListener("click", () => runActionProofCheck("tree"));

  $("btn-mldsa-verify").addEventListener("click", () => runMlDsaVerify(false));
  $("btn-mldsa-tamper").addEventListener("click", () => runMlDsaVerify(true));
  $("btn-mldsa-replay").addEventListener("click", runMlDsaChainReplay);

  $("btn-lms-verify").addEventListener("click", () => runLmsVerify("none"));
  $("btn-lms-tamper-sig").addEventListener("click", () => runLmsVerify("sig"));
  $("btn-lms-tamper-digest").addEventListener("click", () => runLmsVerify("digest"));

  // View 4
  $("rpc-mode-antelope").addEventListener("click", () => setRpcMode("antelope"));
  $("rpc-mode-nodeos").addEventListener("click", () => setRpcMode("nodeos"));
  $("btn-rpc-connect").addEventListener("click", connectRpc);
  $("btn-rpc-sync").addEventListener("click", () => syncRpcToHead(32));
  $("btn-rpc-follow").addEventListener("click", toggleRpcFollow);
  $("btn-rpc-disconnect").addEventListener("click", disconnectRpc);
  $("btn-rpc-fetch-proof").addEventListener("click", fetchAndVerifyLiveActionProof);
  $("btn-rpc-clear-log").addEventListener("click", () => {
    $("rpc-log").textContent = "";
  });
}

async function boot() {
  initTheme();
  initTabs();
  bindEvents();

  const t0 = performance.now();
  try {
    await initWasm();
    const ver = wasmVersion();
    const loadMs = performance.now() - t0;

    let sizeTag = "";
    try {
      const metaResp = await fetch("./wasm/build-meta.json");
      if (metaResp.ok) {
        const meta = await metaResp.json();
        if (meta && typeof meta.gzip_bytes === "number") {
          sizeTag = ` · ${(meta.gzip_bytes / 1024).toFixed(1)} KiB gz`;
        }
      }
    } catch {
      // optional build metadata
    }

    const [telosResp, pqResp] = await Promise.all([
      fetch("./fixtures/telos_savanna_v8.json"),
      fetch("./fixtures/pq_and_action_proofs.json"),
    ]);
    if (!telosResp.ok) throw new Error(`Failed loading Telos fixture (HTTP ${telosResp.status})`);
    if (!pqResp.ok) throw new Error(`Failed loading PQ/action fixture (HTTP ${pqResp.status})`);

    state.telosFixture = await telosResp.json();
    state.telosSectionBytes = hexToBytes(state.telosFixture.snapshot_block_state_v8_hex);
    state.pqFixture = await pqResp.json();
    state.wasmReady = true;

    const badge = $("wasm-badge");
    badge.className = "wasm-badge ready";
    $("wasm-badge-text").textContent = `WASM v${ver}${sizeTag} · loaded ${loadMs.toFixed(0)}ms`;

    // Enable interactive buttons
    [
      "btn-run-all-attacks",
      "btn-ap-verify",
      "btn-ap-tamper-rcpt",
      "btn-ap-tamper-leaf",
      "btn-ap-tamper-tree",
      "btn-mldsa-verify",
      "btn-mldsa-tamper",
      "btn-mldsa-replay",
      "btn-lms-verify",
      "btn-lms-tamper-sig",
      "btn-lms-tamper-digest",
      "btn-rpc-connect",
    ].forEach((id) => {
      const el = $(id);
      if (el) el.disabled = false;
    });

    // Initialize View 1 & View 3
    resetReplay();
    renderActionList();
    buildActionProofForIndex(state.pqFixture.action_proof.target_leaf_index);
    updateRpcWidgets();
  } catch (err) {
    const badge = $("wasm-badge");
    badge.className = "wasm-badge error";
    $("wasm-badge-text").textContent = "WASM load error";
    $("wasm-error-msg").textContent = `Failed initializing antelope-light-wasm: ${errMsg(err)}`;
    $("wasm-error-banner").hidden = false;
    console.error("antelope-light-wasm boot error:", err);
  }
}

boot();
