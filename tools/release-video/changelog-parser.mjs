#!/usr/bin/env node
// Extracts the data the release-intro scene needs from CHANGELOG.md
// (Keep a Changelog format): version, date, tagline, up to 4 headline
// metrics and up to 4 feature pillars.
//
// Extraction order, per field:
//   1. explicit `--config <json>` override (wins outright),
//   2. curated pattern rules that recognise the way antelope-rust release
//      notes phrase their numbers and capabilities,
//   3. a generic fallback (bolded numbers / top-level highlight bullets).
//
// Zero dependencies. Usable as a module or as a CLI:
//   node tools/release-video/changelog-parser.mjs --tag v0.1.0-beta.6 [--config x.json]

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const DEFAULT_REPO_URL = 'github.com/eosrio/antelope-rust';
const MAX_ITEMS = 4;

// ---------------------------------------------------------------- helpers

/** Strip markdown emphasis / code ticks and collapse whitespace. */
export function clean(s) {
  return String(s)
    .replace(/\[([^\]]+)\]\([^)]*\)/g, '$1')
    .replace(/\*\*|__|`/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

const decimalsOf = (numStr) => (String(numStr).split('.')[1] || '').length;
function truncate(s, n) {
  if (s.length <= n) return s;
  let cut = s.slice(0, n - 1);
  const sp = cut.lastIndexOf(' ');
  if (sp > n * 0.5) cut = cut.slice(0, sp);
  return cut.replace(/[\s,;:·+&/-]+$/, '') + '…';
}

function titleCase(s) {
  const small = new Set(['a', 'an', 'and', 'as', 'at', 'by', 'for', 'in', 'of', 'on', 'or', 'the', 'to', 'vs', 'via', 'with']);
  return s
    .split(' ')
    .map((w, i) => {
      if (/[A-Z]/.test(w.slice(1)) || /\d/.test(w) || w === '&') return w; // keep "SHiP", "v2", "64-block"
      if (i > 0 && small.has(w.toLowerCase())) return w.toLowerCase();
      return w
        .split('-')
        .map((p) => (p ? p[0].toUpperCase() + p.slice(1) : p))
        .join('-');
    })
    .join(' ');
}

/** All releases in the changelog, newest first. */
export function listReleases(markdown) {
  const out = [];
  const re = /^##\s+\[([^\]]+)\](?:\s*-\s*(\d{4}-\d{2}-\d{2}))?/gm;
  let m;
  while ((m = re.exec(markdown))) {
    if (m[1].toLowerCase() !== 'unreleased') out.push({ version: m[1], date: m[2] || '' });
  }
  return out;
}

/** Raw markdown body of one release section (without its `## [x]` heading). */
export function extractSection(markdown, version) {
  const lines = markdown.split(/\r?\n/);
  const esc = version.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const head = new RegExp(`^##\\s+\\[${esc}\\]`);
  const start = lines.findIndex((l) => head.test(l));
  if (start < 0) return null;
  let end = lines.length;
  for (let i = start + 1; i < lines.length; i++) {
    if (/^##\s+\[/.test(lines[i])) {
      end = i;
      break;
    }
  }
  const heading = lines[start];
  const date = (heading.match(/(\d{4}-\d{2}-\d{2})/) || [])[1] || '';
  return { heading, date, body: lines.slice(start + 1, end).join('\n') };
}

/** First prose paragraph of the section (the release summary). */
function introParagraph(body) {
  const para = [];
  for (const line of body.split('\n')) {
    if (/^\s*(###|-|\*)\s/.test(line)) {
      if (para.length) break;
      continue;
    }
    if (!line.trim()) {
      if (para.length) break;
      continue;
    }
    para.push(line.trim());
  }
  return clean(para.join(' '));
}

/** Short display tagline from the summary paragraph. */
export function deriveTagline(summary) {
  if (!summary) return '';
  let s = summary.split(/\s+release of\b|,|\.\s|;/)[0];
  s = s.replace(/^(major|minor|first|second|third|public|patch)\s+/i, '');
  s = s.replace(/^(major|minor|first|second|third|public|patch)\s+/i, '');
  s = s.replace(/\s+release$/i, '').trim();
  if (s.split(' ').length < 2) {
    // e.g. "Second public beta release of x, adding <the real story>, ..."
    const rest = summary.split(/,\s+/)[1] || '';
    s = rest.replace(/^(adding|shipping|introducing|hardening|cutting|with)\s+/i, '').split(/\s+\(|,|;/)[0].trim() || s;
  }
  s = s.replace(/\s+and\s+/gi, ' & ');
  return truncate(titleCase(s), 56);
}

// ------------------------------------------------------- curated metric rules
// Each rule receives the cleaned section text and returns a metric or null.
// A metric is { value, decimals, unit, label, delta, note } and `value` is the
// number the scene counts up to (as a string, so "5.0" keeps its decimal).

const num = '([\\d][\\d,]*(?:\\.\\d+)?)';
const unitRe = '(µs|us|ms|s|KiB|MiB|GiB|TiB|%|tx/s|×)';

export const METRIC_RULES = [
  {
    id: 'rss',
    run(t) {
      const m = t.match(new RegExp(`VmRSS[^0-9]{0,40}${num}\\s*MiB\\s*(?:→|->)\\s*${num}\\s*MiB`, 'i'));
      if (!m) return null;
      const from = parseFloat(m[1]);
      const to = parseFloat(m[2]);
      if (!(from > 0 && to > 0)) return null;
      return {
        value: String(Math.round(to)),
        decimals: 0,
        unit: 'MiB',
        label: 'Live RSS',
        delta: `↓ ${(from / to).toFixed(1)}×`,
        note: `from ${m[1]} MiB`,
        fromVal: from,
        toVal: to,
      };
    },
  },
  {
    id: 'writer-cpu',
    run(t) {
      const m = t.match(new RegExp(`([a-z][a-z-]*writer)\\s+CPU\\s+${num}\\s*%`, 'i'));
      if (!m) return null;
      const rate = t.match(/(\d+(?:\.\d+)?)\s*blk\/s/);
      return {
        value: m[2],
        decimals: decimalsOf(m[2]),
        unit: '%',
        label: 'Writer CPU',
        delta: '',
        note: rate ? `${m[1]} @ ${rate[1]} blk/s` : `${m[1]} thread`,
      };
    },
  },
  {
    id: 'ship-ratio',
    run(t) {
      const m = t.match(new RegExp(`${num}×\\s*[–-]\\s*${num}×\\s*SHiP shrinkage`, 'i'));
      if (!m) return null;
      const hi = parseFloat(m[2]);
      return {
        value: String(Math.round(hi)),
        decimals: 0,
        unit: '×',
        label: /zstd/i.test(t) ? 'Zstd SHiP' : 'SHiP shrink',
        delta: '',
        note: 'smaller vs uncompressed',
      };
    },
  },
  {
    id: 'block-apply',
    run(t) {
      let m = t.match(new RegExp(`median (?:remote )?block apply\\s*${num}\\s*(µs|us|ms)`, 'i'));
      if (!m) m = t.match(new RegExp(`${num}\\s*(µs|us|ms)\\s+median (?:remote )?block apply`, 'i'));
      if (!m) return null;
      const p99 = t.match(new RegExp(`p99\\s*=\\s*${num}\\s*(µs|us|ms)`, 'i'));
      const unit = m[2] === 'us' ? 'µs' : m[2];
      return {
        value: m[1],
        decimals: decimalsOf(m[1]),
        unit,
        label: 'Block Apply',
        delta: '',
        note: p99 ? `median · p99 ${p99[1]} ${p99[2] === 'us' ? 'µs' : p99[2]}` : 'median',
        medianVal: parseFloat(m[1]),
        p99Val: p99 ? parseFloat(p99[1]) : null,
      };
    },
  },
  {
    id: 'throughput',
    run(t) {
      const m = t.match(/([\d][\d,]*(?:\.\d+)?)\s*tx\/s/);
      if (!m) return null;
      const n = parseFloat(m[1].replace(/,/g, ''));
      if (!(n > 0)) return null;
      const big = n >= 1000;
      const v = big ? (n / 1000).toFixed(1) : String(Math.round(n));
      return { value: v, decimals: big ? 1 : 0, unit: big ? 'k tx/s' : 'tx/s', label: 'Throughput', delta: '', note: 'warm replay' };
    },
  },
  {
    id: 'speedup',
    run(t) {
      const m = t.match(new RegExp(`${num}×\\s*speedup`, 'i'));
      if (!m) return null;
      return { value: m[1], decimals: decimalsOf(m[1]), unit: '×', label: 'Speedup', delta: '', note: 'vs full pairing' };
    },
  },
];

/** Generic fallback: bolded `**\`<number> <unit>\`**` spans in the raw markdown. */
function genericMetrics(body, have, existing = []) {
  const out = [];
  const seenUnits = new Set(existing.map((m) => m.unit.replace(/^k\s*/, '')));
  const re = new RegExp('\\*\\*`?~?' + num + '\\s*' + unitRe + '`?\\*\\*', 'g');
  let m;
  while ((m = re.exec(body)) && out.length + have < MAX_ITEMS) {
    const unit = m[2] === 'us' ? 'µs' : m[2];
    if (seenUnits.has(unit)) continue;
    seenUnits.add(unit);
    const before = clean(body.slice(Math.max(0, m.index - 60), m.index)).split(/[(:,.]/).pop().replace(/[^A-Za-z0-9 -]/g, ' ').trim();
    const words = before.split(/\s+/).filter((w) => w && !/^(and|or|the|of|to|in|at|on|with|from|by)$/i.test(w)).slice(-2).join(' ');
    out.push({
      value: m[1].replace(/,/g, ''),
      decimals: decimalsOf(m[1]),
      unit,
      label: truncate(titleCase(words || 'Metric'), 18),
      delta: '',
      note: '',
    });
  }
  return out;
}

// ------------------------------------------------------ curated pillar rules

export const PILLAR_RULES = [
  {
    id: 'native-v2',
    test: (t) => /native-v2/.test(t) && /columnar Zstd/i.test(t),
    make(t) {
      const r = t.match(/([\d.]+)×\s*[–-]\s*([\d.]+)×\s*block shrinkage/i);
      const stride = t.match(/(\d+)-block columnar/i);
      return {
        title: 'Native v2 Columnar Zstd',
        sub: `${stride ? stride[1] + '-block' : 'Stride'} segments · ${r ? `${r[1]}–${r[2]}× smaller blocks` : 'pure-Rust Zstd'}`,
        tag: 'Storage',
      };
    },
  },
  {
    id: 'spring-compat',
    test: (t) => /byte-exact AntelopeIO\/spring/i.test(t),
    make: () => ({ title: 'Drop-In Spring Logs', sub: 'Byte-exact blocks.log + state-history catalogs', tag: 'Compat' }),
  },
  {
    id: 'hybrid',
    test: (t) => /\bhybrid\b/.test(t) && /zero-downtime migration/i.test(t),
    make: () => ({ title: 'Zero-Downtime Hybrid', sub: 'Reads Spring history, writes native-v2 — no resync', tag: 'Migration' }),
  },
  {
    id: 'ship-writer',
    test: (t) => /antelope-ship-writer/.test(t) && /\bLRU\b/.test(t),
    make(t) {
      const cap = t.match(/(\d+)-module/);
      return {
        title: 'Off-Thread SHiP + LRU Cache',
        sub: `antelope-ship-writer thread · ${cap ? cap[1] + '-module ' : ''}O(1) LRU`,
        tag: 'Pipeline',
      };
    },
  },
  {
    id: 'repack',
    test: (t) => /\brepack\b/.test(t),
    make: () => ({ title: 'Offline Streaming Repack', sub: 'blocks & ship repack with SHA-256 verify', tag: 'Tooling' }),
  },
  {
    id: 'wasm-light-client',
    test: (t) => /wasm32-unknown-unknown/.test(t) && /light client/i.test(t),
    make: () => ({ title: 'In-Browser WASM Light Client', sub: 'Savanna + post-quantum proofs in the browser', tag: 'Light Client' }),
  },
  {
    id: 'ship-zlib',
    test: (t) => /per-record Zlib/i.test(t),
    make: () => ({ title: 'SHiP v1 Zlib Compression', sub: 'Per-record compression + crash-safe compaction', tag: 'Storage' }),
  },
  {
    id: 'modern-crypto',
    test: (t) => /schnorr/i.test(t) && /p256/i.test(t),
    make: () => ({ title: 'Modern Crypto Intrinsics', sub: 'Ed25519 · BIP-340 Schnorr · P-256, gated', tag: 'Execution' }),
  },
];

/** Generic fallback: titles of the top-level highlight bullets. */
function genericPillars(body, have, existing = []) {
  const out = [];
  const sig = (s) => new Set(s.toLowerCase().split(/[^a-z0-9]+/).filter((w) => w.length > 3));
  const taken = existing.map((p) => sig(p.title + ' ' + p.sub));
  const re = /^- \*\*(.+?)\*\*/gm;
  let m;
  while ((m = re.exec(body)) && out.length + have < MAX_ITEMS) {
    let title = clean(m[1]).replace(/:$/, '');
    title = title.replace(/^Track P\d+\s*[—–-]\s*/i, '');
    title = title.split(/\s+\(|:\s|\s+—\s|\s+-\s/)[0];
    const after = body.slice(m.index + m[0].length);
    const words = sig(title);
    if (taken.some((t) => [...words].filter((w) => t.has(w)).length >= 2)) continue;
    taken.push(words);
    const subM = after.match(/^\s+- \*\*(.+?)\*\*/m) || after.match(/^\s+- (.+)$/m);
    out.push({
      title: truncate(title, 34),
      sub: subM ? truncate(clean(subM[1]).replace(/:$/, ''), 52) : '',
      tag: 'Highlight',
    });
  }
  return out;
}

// ------------------------------------------------------------- public API

export function loadConfig(configPath) {
  if (!configPath) return {};
  const raw = fs.readFileSync(configPath, 'utf8');
  try {
    return JSON.parse(raw);
  } catch (e) {
    throw new Error(`--config ${configPath}: invalid JSON (${e.message})`);
  }
}

/**
 * Parse one release out of a changelog.
 * @param {{ markdown?: string, changelogPath?: string, tag?: string, config?: object }} opts
 */
export function parseRelease({ markdown, changelogPath, tag, config = {} } = {}) {
  const md = markdown ?? fs.readFileSync(changelogPath, 'utf8');
  const releases = listReleases(md);
  if (!releases.length) throw new Error('No `## [x.y.z]` release headings found in changelog');
  const version = (tag || releases[0].version).replace(/^v/, '');
  const section = extractSection(md, version);
  if (!section) {
    const avail = releases.map((r) => 'v' + r.version).join(', ');
    throw new Error(`Release v${version} not found in changelog. Available: ${avail}`);
  }

  const text = clean(section.body);
  const summary = introParagraph(section.body);

  const metrics = [];
  for (const rule of METRIC_RULES) {
    if (metrics.length >= MAX_ITEMS) break;
    const r = rule.run(text);
    if (r) metrics.push({ id: rule.id, ...r });
  }
  if (metrics.length < MAX_ITEMS) metrics.push(...genericMetrics(section.body, metrics.length, metrics));

  const pillars = [];
  for (const rule of PILLAR_RULES) {
    if (pillars.length >= MAX_ITEMS) break;
    if (rule.test(text)) pillars.push({ id: rule.id, ...rule.make(text) });
  }
  if (pillars.length < MAX_ITEMS) pillars.push(...genericPillars(section.body, pillars.length, pillars));

  const ctx = text.match(/Live-Verified on ([^)]+?)\)/i);
  const metricsContext = ctx ? `Live-verified · ${ctx[1].replace(/\s+(\d+\s*ms)/, ' · $1')}` : 'Release highlights';

  // Derive the Act-2 signature kinetic transformation ("wow moment") from the
  // release's real parsed metrics so every future tag drives a bespoke scene.
  const byId = (id) => metrics.find((m) => m.id === id);
  const shipM = byId('ship-ratio');
  const rssM = byId('rss');
  const applyM = byId('block-apply');
  const cpuM = byId('writer-cpu');
  const speedM = byId('speedup');
  const tpsM = byId('throughput');
  const blkShrink = text.match(/([\d.]+)×\s*[–-]\s*([\d.]+)×\s*block shrinkage/i);
  const strideMatch = text.match(/(\d+)-block columnar/i);
  const prodRun = text.match(/(\d+)\s+consecutive zero-missed-blocks/i);

  let wow;
  if (shipM) {
    wow = {
      mode: 'compress',
      kicker: `${strideMatch ? strideMatch[1] + '-BLOCK ' : ''}COLUMNAR NATIVE-V2 // ZSTD ENGINE`,
      beforeLabel: `UNCOMPRESSED ${strideMatch ? strideMatch[1] + '-BLOCK ' : ''}SLAB`,
      afterLabel: 'NATIVE-V2 ZSTD CORE',
      heroValue: shipM.value,
      heroDecimals: shipM.decimals,
      heroUnit: shipM.unit,
      heroTitle: 'SHiP COMPRESSION',
      heroSub: blkShrink ? `vs uncompressed · ${blkShrink[1]}–${blkShrink[2]}× smaller blocks` : 'columnar Zstd vs uncompressed',
      ratio: Math.max(4, parseFloat(shipM.value) || 30),
      bar: rssM
        ? {
            label: 'LIVE RSS',
            value: rssM.value,
            unit: rssM.unit,
            delta: rssM.delta,
            from: rssM.fromVal || 208.9,
            to: rssM.toVal || parseFloat(rssM.value) || 56,
            detail: `${rssM.fromVal || 208.9} → ${rssM.toVal || rssM.value} ${rssM.unit}`,
          }
        : null,
      latency: applyM
        ? {
            label: 'BLOCK APPLY',
            value: applyM.value,
            unit: applyM.unit,
            medianVal: applyM.medianVal || parseFloat(applyM.value) || 287,
            p99Val: applyM.p99Val || null,
            detail: [applyM.p99Val ? `p99 ${applyM.p99Val} ${applyM.unit}` : '', cpuM ? `${cpuM.value}% writer CPU` : '']
              .filter(Boolean)
              .join(' · '),
            scopeBanner: prodRun ? `${metricsContext} · ${prodRun[1]}/${prodRun[1]} PROD` : metricsContext,
          }
        : null,
    };
  } else {
    const primary = speedM || tpsM || rssM || metrics[0] || { value: '100', decimals: 0, unit: '%', label: 'Release', note: '' };
    const second = metrics.find((m) => m !== primary) || null;
    wow = {
      mode: speedM ? 'compress' : 'accelerate',
      kicker: `${('v' + version).toUpperCase()} // ENGINE BREAKTHROUGH`,
      beforeLabel: 'BASELINE FOOTPRINT',
      afterLabel: `ANTELOPE-RUST v${version}`,
      heroValue: primary.value,
      heroDecimals: primary.decimals || 0,
      heroUnit: primary.unit,
      heroTitle: primary.label.toUpperCase(),
      heroSub: primary.note || deriveTagline(summary),
      ratio: Math.min(40, Math.max(6, parseFloat(primary.value) || 12)),
      bar: second
        ? {
            label: second.label.toUpperCase(),
            value: second.value,
            unit: second.unit,
            delta: second.delta || '',
            from: second.fromVal || 100,
            to: second.toVal || 28,
            detail: second.note || '',
          }
        : null,
      latency: applyM
        ? {
            label: 'BLOCK APPLY',
            value: applyM.value,
            unit: applyM.unit,
            medianVal: applyM.medianVal || parseFloat(applyM.value) || 0.55,
            p99Val: applyM.p99Val || null,
            detail: applyM.note || '',
            scopeBanner: metricsContext,
          }
        : null,
    };
  }

  const data = {
    tag: 'v' + version,
    version,
    date: section.date,
    tagline: deriveTagline(summary),
    summary,
    url: DEFAULT_REPO_URL,
    metricsContext,
    wow,
    metrics: metrics.slice(0, MAX_ITEMS),
    pillars: pillars.slice(0, MAX_ITEMS),
  };

  // Explicit overrides win (shallow merge; arrays replace wholesale).
  for (const [k, v] of Object.entries(config || {})) {
    if (v !== undefined && v !== null) {
      if (k === 'wow' && typeof v === 'object' && !Array.isArray(v)) data.wow = { ...data.wow, ...v };
      else data[k] = v;
    }
  }
  data.metrics = (data.metrics || []).slice(0, MAX_ITEMS).map((m) => ({
    value: String(m.value ?? ''),
    decimals: Number.isFinite(m.decimals) ? m.decimals : decimalsOf(m.value ?? ''),
    unit: m.unit ?? '',
    label: m.label ?? '',
    delta: m.delta ?? '',
    note: m.note ?? '',
    ...(m.fromVal != null ? { fromVal: m.fromVal } : {}),
    ...(m.toVal != null ? { toVal: m.toVal } : {}),
    ...(m.medianVal != null ? { medianVal: m.medianVal } : {}),
    ...(m.p99Val != null ? { p99Val: m.p99Val } : {}),
  }));
  data.pillars = (data.pillars || []).slice(0, MAX_ITEMS).map((p) => ({ title: p.title ?? '', sub: p.sub ?? '', tag: p.tag ?? '' }));
  return data;
}

// ------------------------------------------------------------------- CLI

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const args = process.argv.slice(2);
  const get = (k) => {
    const i = args.indexOf(k);
    return i >= 0 ? args[i + 1] : undefined;
  };
  const here = path.dirname(fileURLToPath(import.meta.url));
  try {
    const data = parseRelease({
      changelogPath: get('--changelog') || path.resolve(here, '..', '..', 'CHANGELOG.md'),
      tag: get('--tag'),
      config: loadConfig(get('--config')),
    });
    process.stdout.write(JSON.stringify(data, null, 2) + '\n');
  } catch (e) {
    console.error(`changelog-parser: ${e.message}`);
    process.exit(1);
  }
}
