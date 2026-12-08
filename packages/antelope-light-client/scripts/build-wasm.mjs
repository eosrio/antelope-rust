#!/usr/bin/env node
/**
 * Reproducible WASM build script for `@eosrio/antelope-light-client`.
 *
 * - Compiles `crates/tools/antelope-light-wasm` to `wasm32-unknown-unknown`
 *   using the `wasm-release` profile with `CARGO_TARGET_DIR` inside
 *   `os.tmpdir()/antelope-p7-wasm` so build artifacts never fill the repo drive.
 * - Runs `wasm-bindgen` for both `--target web` (`dist/web/`) and
 *   `--target nodejs` (`dist/node/`).
 * - Reports exact raw and gzip-compressed `.wasm` sizes.
 */

import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, rmSync, writeFileSync, existsSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const pkgRoot = path.resolve(__dirname, "..");
const repoRoot = path.resolve(pkgRoot, "..", "..");

const targetDir = process.env.CARGO_TARGET_DIR || path.join(os.tmpdir(), "antelope-p7-wasm");
const webOutDir = path.join(pkgRoot, "dist", "web");
const nodeOutDir = path.join(pkgRoot, "dist", "node");

function runOrExit(cmd, args, options = {}) {
  const rendered = [cmd, ...args].join(" ");
  console.log(`[build-wasm] $ ${rendered}`);
  const result = spawnSync(cmd, args, {
    stdio: "inherit",
    shell: false,
    ...options,
  });
  if (result.error) {
    console.error(`[build-wasm] Failed to spawn '${cmd}': ${result.error.message}`);
    process.exit(1);
  }
  if (result.status !== 0) {
    console.error(`[build-wasm] Command exited with code ${result.status}: ${rendered}`);
    process.exit(result.status ?? 1);
  }
}

function formatSize(bytes) {
  const kib = (bytes / 1024).toFixed(2);
  return `${bytes.toLocaleString("en-US")} bytes (${kib} KiB)`;
}

function reportWasmSize(label, wasmPath) {
  const raw = readFileSync(wasmPath);
  const gz = gzipSync(raw, { level: 9 });
  console.log(
    `[build-wasm] ${label}: raw = ${formatSize(raw.length)} | gzip (-9) = ${formatSize(gz.length)}`,
  );
  return { rawBytes: raw.length, gzipBytes: gz.length };
}

console.log(`[build-wasm] Repo root:        ${repoRoot}`);
console.log(`[build-wasm] Package root:     ${pkgRoot}`);
console.log(`[build-wasm] CARGO_TARGET_DIR: ${targetDir}`);

runOrExit(
  "cargo",
  [
    "build",
    "-p",
    "antelope-light-wasm",
    "--target",
    "wasm32-unknown-unknown",
    "--profile",
    "wasm-release",
  ],
  {
    cwd: repoRoot,
    env: {
      ...process.env,
      CARGO_TARGET_DIR: targetDir,
    },
  },
);

const compiledWasm = path.join(
  targetDir,
  "wasm32-unknown-unknown",
  "wasm-release",
  "antelope_light_wasm.wasm",
);

if (!existsSync(compiledWasm)) {
  console.error(`[build-wasm] Expected compiled WASM binary not found at: ${compiledWasm}`);
  process.exit(1);
}

rmSync(webOutDir, { recursive: true, force: true });
rmSync(nodeOutDir, { recursive: true, force: true });
mkdirSync(webOutDir, { recursive: true });
mkdirSync(nodeOutDir, { recursive: true });

runOrExit("wasm-bindgen", [
  compiledWasm,
  "--target",
  "web",
  "--out-dir",
  webOutDir,
  "--out-name",
  "antelope_light_wasm",
]);

runOrExit("wasm-bindgen", [
  compiledWasm,
  "--target",
  "nodejs",
  "--out-dir",
  nodeOutDir,
  "--out-name",
  "antelope_light_wasm",
]);

// Ensure Node.js treats `dist/node/*.js` as CommonJS despite `"type": "module"` in package.json.
writeFileSync(
  path.join(nodeOutDir, "package.json"),
  JSON.stringify({ type: "commonjs" }, null, 2) + "\n",
  "utf8",
);

// Remove wasm-bindgen's generated `.gitignore` files inside dist/ so tooling doesn't get confused.
for (const dir of [webOutDir, nodeOutDir]) {
  const gi = path.join(dir, ".gitignore");
  if (existsSync(gi)) {
    rmSync(gi, { force: true });
  }
}

console.log("[build-wasm] Artifact sizes:");
reportWasmSize("cargo (wasm-release)", compiledWasm);
reportWasmSize("dist/web/antelope_light_wasm_bg.wasm", path.join(webOutDir, "antelope_light_wasm_bg.wasm"));
reportWasmSize("dist/node/antelope_light_wasm_bg.wasm", path.join(nodeOutDir, "antelope_light_wasm_bg.wasm"));
console.log("[build-wasm] Done.");
