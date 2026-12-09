#!/usr/bin/env node
// antelope-rust release intro generator.
//
// Turns docs/assets/logo.svg geometry (embedded in scene.html) + CHANGELOG.md
// into a 1280x720 MP4 and an optimized GIF, frame-accurately:
//
//   scene.html served on 127.0.0.1:<ephemeral>
//     -> headless Chrome/Chromium/Edge driven over the DevTools Protocol
//        (Node's built-in WebSocket; zero npm dependencies)
//     -> window.__seek(frame, totalFrames, fps) + Page.captureScreenshot(png)
//     -> lossless PNG bytes piped straight into ffmpeg's stdin (image2pipe)
//
// Every frame is rendered on demand, so timing is exact no matter how slow the
// machine is: no dropped frames, no jitter, identical output on CI.
//
// Usage: node tools/release-video/generate.mjs --tag v0.1.0-beta.6 [options]
// Run with --help for all options.

import { spawn } from 'node:child_process';
import http from 'node:http';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseRelease, loadConfig } from './changelog-parser.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, '..', '..');
const WIDTH = 1280;
const HEIGHT = 720;
const KEYFRAME_TIMES = [0.8, 2.0, 3.8, 5.0, 6.8, 9.2];
const SHEET_TIMES = [
  0.0, 0.4, 0.8, 1.25, 1.56, 2.0,
  2.55, 2.95, 3.22, 3.45, 3.62, 3.8,
  4.15, 4.45, 4.72, 5.0, 5.45, 5.82,
  6.15, 6.8, 7.6, 8.35, 8.85, 9.2,
];
const GIF_BUDGET = 5_000_000; // strictly < 5 MB decimal

const HELP = `antelope-rust release intro generator

Usage:
  node tools/release-video/generate.mjs --tag v0.1.0-beta.6 [options]

Options:
  --tag <vX.Y.Z>        Release to render (default: newest in CHANGELOG.md)
  --changelog <file>    Changelog path (default: <repo>/CHANGELOG.md)
  --config <file.json>  Override parsed fields (tagline, metrics, pillars, url, ...)
  --out-dir <dir>       Output directory (default: <repo>/target/release-video)
  --format <f>          both | mp4 | gif (default: both)
  --fps <n>             Video frame rate (default: 60)
  --duration <s>        Duration in seconds; the timeline stretches to fit (default: 10)
  --gif-fps <n>         GIF frame rate (default: 24)
  --gif-width <px>      GIF width; height keeps 16:9 (default: 800)
  --keyframes           Save 6 QA keyframe PNGs (t=${KEYFRAME_TIMES.join('s, ')}s) + contact_sheet.png
  --contact-sheet       Save a 6x4 (24-frame) contact_sheet.png across the full edit
  --chrome <path>       Browser executable (default: auto-detect; env CHROME_PATH)
  --ffmpeg <path>       ffmpeg executable (default: ffmpeg on PATH; env FFMPEG_PATH)
  --dry-run             Print the parsed release data and exit
  -h, --help            Show this help
`;

// ------------------------------------------------------------------ args

function parseArgs(argv) {
  const opts = {
    tag: undefined,
    changelog: path.join(REPO, 'CHANGELOG.md'),
    config: undefined,
    outDir: path.join(REPO, 'target', 'release-video'),
    format: 'both',
    fps: 60,
    duration: 10,
    gifFps: 24,
    gifWidth: 800,
    keyframes: false,
    contactSheet: false,
    chrome: process.env.CHROME_PATH || process.env.PUPPETEER_EXECUTABLE_PATH || undefined,
    ffmpeg: process.env.FFMPEG_PATH || 'ffmpeg',
    dryRun: false,
  };
  const flags = { '--keyframes': 'keyframes', '--contact-sheet': 'contactSheet', '--dry-run': 'dryRun' };
  const values = {
    '--tag': 'tag', '--changelog': 'changelog', '--config': 'config', '--out-dir': 'outDir', '--format': 'format',
    '--fps': 'fps', '--duration': 'duration', '--gif-fps': 'gifFps', '--gif-width': 'gifWidth', '--chrome': 'chrome', '--ffmpeg': 'ffmpeg',
  };
  for (let i = 0; i < argv.length; i++) {
    let a = argv[i];
    let inline;
    if (a.startsWith('--') && a.includes('=')) [a, inline] = [a.slice(0, a.indexOf('=')), a.slice(a.indexOf('=') + 1)];
    if (a === '-h' || a === '--help') {
      process.stdout.write(HELP);
      process.exit(0);
    } else if (flags[a]) opts[flags[a]] = true;
    else if (values[a]) {
      const v = inline ?? argv[++i];
      if (v === undefined) throw new Error(`${a} needs a value`);
      opts[values[a]] = v;
    } else throw new Error(`Unknown argument: ${a} (see --help)`);
  }
  for (const k of ['fps', 'duration', 'gifFps', 'gifWidth']) {
    opts[k] = Number(opts[k]);
    if (!(opts[k] > 0)) throw new Error(`--${k.replace(/[A-Z]/g, (c) => '-' + c.toLowerCase())} must be a positive number`);
  }
  if (!['both', 'mp4', 'gif'].includes(opts.format)) throw new Error('--format must be both, mp4 or gif');
  opts.gifWidth = Math.round(opts.gifWidth / 2) * 2;
  opts.outDir = path.resolve(opts.outDir);
  return opts;
}

// --------------------------------------------------------------- browser

function onPath(names) {
  const dirs = (process.env.PATH || '').split(path.delimiter).filter(Boolean);
  const exts = process.platform === 'win32' ? ['.exe', ''] : [''];
  for (const n of names) for (const d of dirs) for (const e of exts) {
    const p = path.join(d, n + e);
    if (fs.existsSync(p)) return p;
  }
  return undefined;
}

export function findBrowser(explicit) {
  if (explicit) {
    if (!fs.existsSync(explicit)) throw new Error(`Browser not found at ${explicit}`);
    return explicit;
  }
  const c = [];
  if (process.platform === 'win32') {
    const roots = [process.env.PROGRAMFILES, process.env['PROGRAMFILES(X86)'], process.env.LOCALAPPDATA].filter(Boolean);
    for (const r of roots) c.push(path.join(r, 'Google', 'Chrome', 'Application', 'chrome.exe'));
    for (const r of roots) c.push(path.join(r, 'Chromium', 'Application', 'chrome.exe'));
    for (const r of roots) c.push(path.join(r, 'Microsoft', 'Edge', 'Application', 'msedge.exe'));
    c.push('C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe');
  } else if (process.platform === 'darwin') {
    c.push('/Applications/Google Chrome.app/Contents/MacOS/Google Chrome');
    c.push('/Applications/Chromium.app/Contents/MacOS/Chromium');
    c.push('/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge');
  }
  for (const p of c) if (fs.existsSync(p)) return p;
  const found = onPath(['google-chrome-stable', 'google-chrome', 'chromium', 'chromium-browser', 'chrome', 'microsoft-edge', 'msedge']);
  if (found) return found;
  throw new Error('No Chrome/Chromium/Edge found. Install one or pass --chrome <path> (or set CHROME_PATH).');
}

async function launchBrowser(exe) {
  const userDataDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'antelope-intro-chrome-'));
  const args = [
    '--headless=new',
    '--remote-debugging-port=0',
    '--remote-debugging-address=127.0.0.1',
    '--enable-webgl',
    '--ignore-gpu-blocklist',
    '--enable-unsafe-swiftshader',
    '--hide-scrollbars',
    `--window-size=${WIDTH},${HEIGHT}`,
    '--force-device-scale-factor=1',
    '--force-color-profile=srgb',
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-extensions',
    '--disable-sync',
    '--disable-background-networking',
    '--disable-background-timer-throttling',
    '--disable-renderer-backgrounding',
    '--disable-backgrounding-occluded-windows',
    '--disable-component-update',
    '--metrics-recording-only',
    '--mute-audio',
    `--user-data-dir=${userDataDir}`,
    'about:blank',
  ];
  if (process.platform === 'linux' && (process.env.CI || (process.getuid && process.getuid() === 0))) args.push('--no-sandbox');
  const proc = spawn(exe, args, { stdio: ['ignore', 'ignore', 'pipe'] });
  const wsUrl = await new Promise((resolve, reject) => {
    let buf = '';
    const timer = setTimeout(() => reject(new Error(`Browser did not expose DevTools within 30 s.\n${buf.slice(-2000)}`)), 30000);
    proc.stderr.on('data', (d) => {
      buf += d.toString();
      const m = buf.match(/DevTools listening on (ws:\/\/\S+)/);
      if (m) {
        clearTimeout(timer);
        resolve(m[1]);
      }
    });
    proc.once('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`Browser exited early (code ${code}).\n${buf.slice(-2000)}`));
    });
  });
  proc.stderr.removeAllListeners('data');
  proc.stderr.resume();
  const close = async () => {
    try {
      proc.kill();
    } catch {}
    await new Promise((r) => (proc.exitCode !== null ? r() : proc.once('exit', r)));
    await fsp.rm(userDataDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 }).catch(() => {});
  };
  return { wsUrl, close };
}

// Minimal Chrome DevTools Protocol client (flattened sessions).
class CDP {
  constructor(ws) {
    this.ws = ws;
    this.seq = 0;
    this.pending = new Map();
    this.waiters = [];
    ws.addEventListener('message', (ev) => {
      const msg = JSON.parse(typeof ev.data === 'string' ? ev.data : Buffer.from(ev.data).toString('utf8'));
      if (msg.id !== undefined) {
        const p = this.pending.get(msg.id);
        if (!p) return;
        this.pending.delete(msg.id);
        if (msg.error) p.reject(new Error(`${p.method}: ${msg.error.message}`));
        else p.resolve(msg.result);
      } else {
        this.waiters = this.waiters.filter((w) => {
          if (w.method === msg.method && (!w.sessionId || w.sessionId === msg.sessionId)) {
            w.resolve(msg.params);
            return false;
          }
          return true;
        });
      }
    });
    ws.addEventListener('close', () => {
      for (const p of this.pending.values()) p.reject(new Error('DevTools connection closed'));
      this.pending.clear();
    });
  }
  static connect(url) {
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(url);
      ws.addEventListener('open', () => resolve(new CDP(ws)), { once: true });
      ws.addEventListener('error', () => reject(new Error(`Cannot connect to ${url}`)), { once: true });
    });
  }
  send(method, params = {}, sessionId) {
    const id = ++this.seq;
    const msg = { id, method, params };
    if (sessionId) msg.sessionId = sessionId;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject, method });
      this.ws.send(JSON.stringify(msg));
    });
  }
  once(method, sessionId, timeoutMs = 30000) {
    return new Promise((resolve, reject) => {
      const w = { method, sessionId, resolve: (v) => (clearTimeout(timer), resolve(v)) };
      const timer = setTimeout(() => {
        this.waiters = this.waiters.filter((x) => x !== w);
        reject(new Error(`Timed out waiting for ${method}`));
      }, timeoutMs);
      this.waiters.push(w);
    });
  }
  close() {
    try {
      this.ws.close();
    } catch {}
  }
}

// ---------------------------------------------------------------- scene

function buildSceneHtml(data) {
  const html = fs.readFileSync(path.join(HERE, 'scene.html'), 'utf8');
  const json = JSON.stringify(data).replace(/</g, '\\u003c').replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029');
  const re = /(<script id="release-data" type="application\/json">)[\s\S]*?(<\/script>)/;
  if (!re.test(html)) throw new Error('scene.html is missing the #release-data script block');
  return html.replace(re, (_, a, b) => `${a}\n${json}\n${b}`);
}

function serve(html) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const url = req.url || '/';
      if (url === '/' || url.startsWith('/?') || url.startsWith('/scene.html')) {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
        res.end(html);
      } else {
        res.writeHead(404, { 'content-type': 'text/plain' });
        res.end('not found');
      }
    });
    server.listen(0, '127.0.0.1', () => resolve(server));
  });
}

// --------------------------------------------------------------- ffmpeg

function runFfmpeg(bin, args, { stdin = false } = {}) {
  const proc = spawn(bin, ['-hide_banner', '-loglevel', 'error', '-y', ...args], { stdio: [stdin ? 'pipe' : 'ignore', 'ignore', 'pipe'] });
  let err = '';
  proc.stderr.on('data', (d) => (err = (err + d.toString()).slice(-4000)));
  const done = new Promise((resolve, reject) => {
    proc.once('error', (e) => reject(new Error(`Cannot run ffmpeg (${bin}): ${e.message}. Install ffmpeg or pass --ffmpeg <path>.`)));
    proc.once('exit', (code) => (code === 0 ? resolve() : reject(new Error(`ffmpeg exited with code ${code}\n${err}`))));
  });
  return { proc, done };
}

function writeChunk(stream, buf) {
  return new Promise((resolve, reject) => {
    const onErr = (e) => reject(e);
    stream.once('error', onErr);
    const ok = stream.write(buf, () => stream.off('error', onErr));
    if (ok) resolve();
    else stream.once('drain', resolve);
  });
}

const fmtBytes = (n) => (n >= 1048576 ? `${(n / 1048576).toFixed(2)} MiB` : `${(n / 1024).toFixed(1)} KiB`);

// ------------------------------------------------------------------ main

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const data = parseRelease({ changelogPath: opts.changelog, tag: opts.tag, config: loadConfig(opts.config) });
  if (opts.dryRun) {
    process.stdout.write(JSON.stringify(data, null, 2) + '\n');
    return;
  }

  await fsp.mkdir(opts.outDir, { recursive: true });
  const base = `antelope-rust-${data.tag}-intro`;
  const mp4Path = path.join(opts.outDir, `${base}.mp4`);
  const gifPath = path.join(opts.outDir, `${base}.gif`);
  const wantMp4 = opts.format !== 'gif';
  const wantGif = opts.format !== 'mp4';
  const gifHeight = Math.round((opts.gifWidth * HEIGHT) / WIDTH / 2) * 2;
  const totalFrames = Math.round(opts.duration * opts.fps);
  const keyframes = new Map();
  if (opts.keyframes) {
    for (const t of KEYFRAME_TIMES) {
      const f = Math.min(totalFrames - 1, Math.round((t / 10) * totalFrames));
      keyframes.set(f, path.join(opts.outDir, `${base}-key-${t.toFixed(1)}s.png`));
    }
  }
  const wantSheet = opts.keyframes || opts.contactSheet;
  const sheetPath = path.join(opts.outDir, 'contact_sheet.png');
  const sheetMap = new Map(); // frameIndex -> list of slot indices (0..23)
  if (wantSheet) {
    SHEET_TIMES.forEach((t, idx) => {
      const f = Math.min(totalFrames - 1, Math.round((t / 10) * totalFrames));
      if (!sheetMap.has(f)) sheetMap.set(f, []);
      sheetMap.get(f).push(idx);
    });
  }

  const log = (s) => process.stderr.write(s + '\n');
  log(`release   ${data.tag} (${data.date || 'undated'}) — ${data.tagline}`);
  log(`metrics   ${data.metrics.map((m) => `${m.value}${m.unit === '%' || m.unit === '×' ? '' : ' '}${m.unit} ${m.label}`).join(' | ')}`);
  log(`pillars   ${data.pillars.map((p) => p.title).join(' | ')}`);
  log(`render    ${WIDTH}x${HEIGHT} @ ${opts.fps} fps × ${opts.duration} s = ${totalFrames} frames`);

  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'antelope-intro-'));
  const gifSource = path.join(tmpDir, 'gif-source.mkv');
  const sheetDir = path.join(tmpDir, 'sheet');
  if (wantSheet) await fsp.mkdir(sheetDir, { recursive: true });

  // One ffmpeg reads the PNG stream once and writes both the delivery MP4 and
  // a small lossless (FFV1) GIF-resolution intermediate for the palette passes.
  const ffArgs = ['-f', 'image2pipe', '-vcodec', 'png', '-framerate', String(opts.fps), '-i', '-'];
  if (wantMp4) {
    ffArgs.push(
      '-map', '0:v',
      '-vf', 'scale=out_color_matrix=bt709:out_range=tv,format=yuv420p',
      '-c:v', 'libx264', '-preset', 'slow', '-crf', '18', '-pix_fmt', 'yuv420p', '-profile:v', 'high',
      '-colorspace', 'bt709', '-color_primaries', 'bt709', '-color_trc', 'bt709', '-color_range', 'tv',
      '-r', String(opts.fps), '-movflags', '+faststart', mp4Path,
    );
  }
  if (wantGif) {
    ffArgs.push(
      '-map', '0:v',
      '-vf', `fps=${opts.gifFps},scale=${opts.gifWidth}:${gifHeight}:flags=lanczos,hqdn3d=2:2:6:6`,
      '-c:v', 'ffv1', gifSource,
    );
  }

  const html = buildSceneHtml(data);
  const server = await serve(html);
  const sceneUrl = `http://127.0.0.1:${server.address().port}/`;
  const browserExe = findBrowser(opts.chrome);
  log(`browser   ${browserExe}`);
  const browser = await launchBrowser(browserExe);
  let cdp;
  let encoder;
  const started = Date.now();
  try {
    cdp = await CDP.connect(browser.wsUrl);
    const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
    const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
    const S = (m, p) => cdp.send(m, p, sessionId);
    await S('Page.enable');
    await S('Runtime.enable');
    await S('Emulation.setDeviceMetricsOverride', { width: WIDTH, height: HEIGHT, deviceScaleFactor: 1, mobile: false });
    const loaded = cdp.once('Page.loadEventFired', sessionId);
    await S('Page.navigate', { url: sceneUrl });
    await loaded;
    const ready = await S('Runtime.evaluate', { expression: 'window.__ready', awaitPromise: true, returnByValue: true });
    if (!ready.result || ready.result.value !== true) throw new Error('scene.html did not become ready');
    const info = await S('Runtime.evaluate', { expression: 'window.__rendererInfo ? window.__rendererInfo() : "dom"', returnByValue: true });
    log(`renderer  ${info.result?.value || 'unknown'}`);

    encoder = runFfmpeg(opts.ffmpeg, ffArgs, { stdin: true });
    encoder.done.catch(() => {}); // surfaced below
    const stdin = encoder.proc.stdin;
    const renderStart = Date.now();

    for (let f = 0; f < totalFrames; f++) {
      const r = await S('Runtime.evaluate', { expression: `window.__seek(${f}, ${totalFrames}, ${opts.fps})`, returnByValue: true });
      if (r.exceptionDetails) throw new Error(`scene error at frame ${f}: ${r.exceptionDetails.text}`);
      const shot = await S('Page.captureScreenshot', { format: 'png', fromSurface: true, captureBeyondViewport: false, optimizeForSpeed: true });
      const png = Buffer.from(shot.data, 'base64');
      if (keyframes.has(f)) await fsp.writeFile(keyframes.get(f), png);
      if (sheetMap.has(f)) {
        for (const slot of sheetMap.get(f)) {
          await fsp.writeFile(path.join(sheetDir, `${String(slot).padStart(2, '0')}.png`), png);
        }
      }
      await writeChunk(stdin, png);
      if (f % 60 === 0 || f === totalFrames - 1) {
        const secs = Math.max(0.01, (Date.now() - renderStart) / 1000);
        log(`frame     ${String(f + 1).padStart(4)}/${totalFrames}  (${((f + 1) / secs).toFixed(1)} fps render)`);
      }
    }
    stdin.end();
    await encoder.done;
  } catch (e) {
    try {
      encoder?.proc.stdin.destroy();
      encoder?.proc.kill();
    } catch {}
    throw e;
  } finally {
    cdp?.close();
    await browser.close();
    server.close();
  }

  try {
    if (wantGif) {
      // Two-pass GIF: frame-difference-weighted palette + ordered Bayer dithering
      // (stable across frames so LZW diff_mode=rectangle compresses tightly).
      // Steps down palette/dither/fps only if needed to stay strictly < 5 MB.
      const palette = path.join(tmpDir, 'palette.png');
      const attempts = [
        { fps: opts.gifFps, colors: 256, dither: 'bayer:bayer_scale=3' },
        { fps: opts.gifFps, colors: 160, dither: 'bayer:bayer_scale=3' },
        { fps: Math.min(opts.gifFps, 18), colors: 128, dither: 'bayer:bayer_scale=4' },
        { fps: Math.min(opts.gifFps, 15), colors: 96, dither: 'bayer:bayer_scale=5' },
        { fps: Math.min(opts.gifFps, 12), colors: 80, dither: 'bayer:bayer_scale=5' },
        { fps: Math.min(opts.gifFps, 12), colors: 64, dither: 'bayer:bayer_scale=5' },
        { fps: Math.min(opts.gifFps, 10), colors: 64, dither: 'none' },
      ];
      for (const a of attempts) {
        const fpsFilter = a.fps < opts.gifFps ? `fps=${a.fps},` : '';
        await runFfmpeg(opts.ffmpeg, [
          '-i', gifSource,
          '-vf', `${fpsFilter}palettegen=stats_mode=diff:max_colors=${a.colors}`,
          palette,
        ]).done;
        await runFfmpeg(opts.ffmpeg, [
          '-i', gifSource, '-i', palette,
          '-lavfi', `[0:v]${fpsFilter}setpts=PTS[v];[v][1:v]paletteuse=dither=${a.dither}:diff_mode=rectangle`,
          '-loop', '0', gifPath,
        ]).done;
        const size = fs.statSync(gifPath).size;
        if (size <= GIF_BUDGET) {
          log(`gif       ${fmtBytes(size)} (${a.fps} fps, ${a.colors} colours, dither=${a.dither})`);
          break;
        }
        log(`gif       ${fmtBytes(size)} > 5 MB (${a.fps} fps, ${a.colors} colours), retrying tighter preset`);
      }
    }
    if (wantSheet) {
      await runFfmpeg(opts.ffmpeg, [
        '-framerate', '1', '-start_number', '0', '-i', path.join(sheetDir, '%02d.png'),
        '-vf', 'scale=320:180:flags=lanczos,pad=328:188:4:4:#050912,tile=6x4:margin=8:padding=4:color=#050912',
        '-frames:v', '1', sheetPath,
      ]).done;
    }
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true }).catch(() => {});
  }

  log(`done in ${((Date.now() - started) / 1000).toFixed(1)} s`);
  const outputs = [];
  if (wantMp4) outputs.push(mp4Path);
  if (wantGif) outputs.push(gifPath);
  if (wantSheet) outputs.push(sheetPath);
  outputs.push(...keyframes.values());
  for (const p of outputs) log(`  ${fmtBytes(fs.statSync(p).size).padStart(11)}  ${p}`);
}

main().catch((e) => {
  console.error(`\nrelease-video: ${e.message}`);
  process.exit(1);
});
