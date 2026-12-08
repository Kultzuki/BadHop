import { copyFileSync, existsSync, mkdirSync, readdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const webRoot = resolve(__dirname, '..');
const repoRoot = resolve(webRoot, '..');
const publicDir = join(webRoot, 'public');

mkdirSync(publicDir, { recursive: true });

// 1. Copy relate_bg.wasm from @relate/relate-wasm into web/public/ untouched
const wasmCandidates = [
  join(webRoot, 'node_modules', '@relate', 'relate-wasm', 'relate_bg.wasm'),
  join(webRoot, 'node_modules', '@relate', 'relate-wasm', 'dist', 'relate_bg.wasm'),
  join(webRoot, 'node_modules', '@relate', 'relate-wasm', 'pkg', 'relate_bg.wasm'),
];

let wasmCopied = false;
for (const src of wasmCandidates) {
  if (existsSync(src)) {
    copyFileSync(src, join(publicDir, 'relate_bg.wasm'));
    console.log(`[copy-assets] Copied ${src} -> public/relate_bg.wasm`);
    wasmCopied = true;
    break;
  }
}
if (!wasmCopied) {
  console.warn('[copy-assets] Warning: relate_bg.wasm not found in expected paths yet.');
}

// 2. Copy real PKI fixtures from ../data/fixtures -> web/public/fixtures/
const fixturesSrc = join(repoRoot, 'data', 'fixtures');
const fixturesDst = join(publicDir, 'fixtures');
if (existsSync(fixturesSrc)) {
  mkdirSync(fixturesDst, { recursive: true });
  for (const file of readdirSync(fixturesSrc)) {
    if (file.endsWith('.pem') || file.endsWith('.crt')) {
      copyFileSync(join(fixturesSrc, file), join(fixturesDst, file));
    }
  }
  console.log(`[copy-assets] Synced fixtures -> public/fixtures/`);
}
