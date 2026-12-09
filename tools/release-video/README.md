# Release Intro Video Generator (`tools/release-video/`)

Zero-dependency programmatic motion-graphics studio that turns the official
Antelope Gear vector mark (`docs/assets/logo.svg`, embedded as animatable SVG
layer groups in `scene.html`) and `CHANGELOG.md` into a deterministic 1280×720
60 fps MP4, an optimized two-pass GIF (`< 5 MB`), 6 QA keyframe PNGs, and a
24-frame `contact_sheet.png` for every `antelope-rust` release.

## Prerequisites

- **Node.js 22+** (uses built-in `WebSocket`, `http`, `child_process`, `fs`;
  **zero `npm install`**, **zero `node_modules`**)
- **Chrome, Chromium, or Edge** (auto-discovered on Windows, macOS, and Linux,
  or pass `--chrome <path>` / `CHROME_PATH`)
- **`ffmpeg`** on `PATH` (or pass `--ffmpeg <path>` / `FFMPEG_PATH`)

## Quick Start

Generate MP4, GIF, 6 QA keyframes, and a 6×4 contact sheet for any release tag
in `CHANGELOG.md`:

```bash
node tools/release-video/generate.mjs \
  --tag v0.1.0-beta.6 \
  --out-dir target/release-video \
  --keyframes
```

On Windows PowerShell:

```powershell
node tools/release-video/generate.mjs --tag v0.1.0-beta.6 --out-dir target/release-video --keyframes
```

> **Note:** Never commit generated `.mp4`, `.gif`, or `.png` artifacts to git.
> The default `--out-dir` is `target/release-video`, which is already ignored.

## CLI Options

| Flag | Default | Description |
| --- | --- | --- |
| `--tag <vX.Y.Z>` | newest in `CHANGELOG.md` | Release section to parse and render |
| `--changelog <file>` | `CHANGELOG.md` | Path to a Keep a Changelog file |
| `--config <file.json>` | *(none)* | Optional JSON overrides (`tagline`, `wow`, `metrics`, `pillars`, `url`, `date`) |
| `--out-dir <dir>` | `target/release-video` | Directory where outputs are written |
| `--format <mode>` | `both` | `both`, `mp4`, or `gif` |
| `--fps <n>` | `60` | Video frame rate |
| `--duration <s>` | `10` | Total duration in seconds (design timeline scales cleanly) |
| `--gif-fps <n>` | `24` | GIF frame rate |
| `--gif-width <px>` | `800` | GIF width (height preserves 16:9, e.g. `800×450`) |
| `--keyframes` | `false` | Save 6 QA PNGs (`0.8s, 2.0s, 3.8s, 5.0s, 6.8s, 9.2s`) + `contact_sheet.png` |
| `--contact-sheet` | `false` | Save a 6×4 (24-frame) `contact_sheet.png` across the full edit |
| `--chrome <path>` | auto-detect | Explicit browser executable (`CHROME_PATH` env fallback) |
| `--ffmpeg <path>` | `ffmpeg` | Explicit `ffmpeg` binary (`FFMPEG_PATH` env fallback) |
| `--dry-run` | `false` | Print extracted release JSON and exit without rendering |

## Architecture & Visual Pipeline

1. **`changelog-parser.mjs`** extracts the target `## [X.Y.Z] - YYYY-MM-DD`
   section from `CHANGELOG.md`, producing:
   - Release metadata (`tag`, `version`, `date`, `tagline`, `url`, `metricsContext`)
   - Top 4 headline metrics (curated extractors + clean generic fallback)
   - A structured `wow` transformation payload (e.g. compression ratio, RSS
     drain range, median/p99 apply latency) so any future `--tag vX.Y.Z` drives
     the Act-2 physical kinetic sequence with real release numbers
   - Top 4 architecture capability pillars
2. **`scene.html`** is a self-contained 1280×720 deterministic WebGL2 + Canvas2D
   engine embedding the exact vector geometry and gradients of
   `docs/assets/logo.svg` separated into animatable SVG layer groups
   (`#gear-ring`, `#cyan-ring`, `#horns`, `#antelope-head`). Every frame is a
   pure function of time via `window.__seek(frame, totalFrames, fps)`:
   - **Custom WebGL2 Shaders:**
     - Radial anisotropic brushed-metal & beveled chamfer lighting with cool
       Savanna sky-cyan Fresnel rim catch-light over the machined Rust gear.
     - Adaptive 5-sample temporal shutter accumulation motion blur during rapid
       camera moves, torque compression strokes, and architectural wipes (1
       crisp sample during settled reading holds).
     - Two-tier separable Gaussian bloom isolated strictly to the Rust-orange
       signal accent and Savanna rim highlights (white display typography stays
       laser-sharp with zero halo bleed).
     - Subtle deterministic film grain (`0.020`) and optical vignette finishing
       pass (with automatic Canvas2D fallback if WebGL2 is unavailable).
   - **4-Act Choreographed Sequence (10 s design clock):**
     - **Act 1 (`0.0–2.5s`) — Macro Hook & Mechanical Lock:** Opens in motion
       from Frame 0 on an extreme macro close-up of the spinning machined Rust
       gear teeth and sweeping cyan rim, pulling back with motion blur into a
       centered precision lock of the full Antelope Gear mark, `antelope-rust`
       wordmark, and luminous version badge.
     - **Act 2A (`2.5–4.35s`) — Torque Compression Engine (Wow Moment):**
       Cropped left drive gear applies torque to physically compress a 64-block
       uncompressed data monolith down to its columnar Zstd core (`30×`) while
       the live RSS gauge drains (`208.9 → 56.2 MiB`, `↓ 3.7×`) and block-apply
       latency snaps in (`287 µs`).
     - **Act 2B (`4.35–5.65s`) — Calibrated Latency Scope & Metric Ledger:**
       Full-bleed sub-millisecond Savanna oscilloscope (median & p99 markers)
       paired with an unboxed 4-bay architectural benchmark ledger.
     - **Act 3 (`5.65–8.2s`) — Architectural Kinetic Typography:** Vertical
       blade wipe into 4 full-bleed typographic capability bands over deep
       parallax wireframe horns and a gliding left Rust rail beacon.
     - **Act 4 (`8.2–10.0s`) — Hero Outro Lockup:** Centered Antelope Gear
       emblem with brushed-metal specular shimmer, `antelope-rust`, version
       badge, release tagline, and `github.com/eosrio/antelope-rust`.
3. **`generate.mjs`** serves `scene.html` on `127.0.0.1:0`, launches headless
   Chrome with WebGL2 enabled (`--enable-webgl --ignore-gpu-blocklist
   --enable-unsafe-swiftshader`), drives every frame deterministically over
   Chrome DevTools Protocol (`WebSocket`), pipes lossless PNG bytes straight
   into `ffmpeg` `image2pipe` (`libx264`, `yuv420p`, BT.709, `-crf 18`,
   `-movflags +faststart`), encodes a two-pass GIF (`palettegen=stats_mode=diff`
   + `paletteuse=dither=bayer:bayer_scale=3`, automatically staying `< 5 MB`),
   and assembles `contact_sheet.png` + 6 QA keyframes.

## Interactive Preview & Custom Overrides

Open `tools/release-video/scene.html` directly in any browser:

- `scene.html?play` — real-time looping preview
- `scene.html?t=3.8` — freeze at an exact timestamp (seconds on the 10 s clock)

To customize any release without editing `CHANGELOG.md`, pass
`--config override.json`:

```json
{
  "tagline": "Custom Release Headline",
  "metricsContext": "Live-verified · Testnet",
  "wow": {
    "kicker": "64-BLOCK COLUMNAR NATIVE-V2 // ZSTD ENGINE",
    "heroValue": "30",
    "heroUnit": "×",
    "heroTitle": "SHiP COMPRESSION",
    "heroSub": "vs uncompressed · 11.5–12.4× smaller blocks"
  },
  "metrics": [
    { "value": "56", "unit": "MiB", "label": "Live RSS", "delta": "↓ 3.7×", "note": "from 208.9 MiB" }
  ],
  "pillars": [
    { "title": "Feature Pillar", "sub": "Short crisp subtitle", "tag": "Core" }
  ]
}
```
