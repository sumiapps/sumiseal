import crypto from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as esbuild from 'esbuild';

const DIR = dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = resolve(DIR, '..');
const OUT_HTML = join(DIR, 'sumi-decryptor-v1.html');

function sha256Base64(str) {
  return crypto.createHash('sha256').update(Buffer.from(str, 'utf8')).digest('base64');
}

function sha256Hex(str) {
  return crypto.createHash('sha256').update(Buffer.from(str, 'utf8')).digest('hex');
}

function normalizeLf(str) {
  return str.replace(/\r\n/g, '\n');
}

function escapeClosingHtmlTagsInJs(js) {
  return js
    .replace(/<\/(script)/gi, '<\\/$1')
    .replace(/<!--/g, '<\\!--');
}

export async function buildOfflineDecryptor() {
  // 1. Deterministically bundle unified main-thread UI + self-spawning Blob Worker
  //    (embeds @noble/post-quantum + hash-wasm base64 Argon2id WASM once, zero duplication)
  const appBuild = await esbuild.build({
    entryPoints: [join(DIR, 'decryptor-logic.js')],
    bundle: true,
    minify: true,
    format: 'iife',
    platform: 'browser',
    target: ['es2022'],
    charset: 'utf8',
    legalComments: 'none',
    write: false,
    absWorkingDir: PROJECT_ROOT,
  });
  const rawScript = normalizeLf(appBuild.outputFiles[0].text).trim();
  const safeScript = '\n' + escapeClosingHtmlTagsInJs(rawScript) + '\n';

  // 2. Read & minify/normalize inline CSS deterministically via esbuild transform
  const rawCss = normalizeLf(readFileSync(join(DIR, 'template.css'), 'utf8'));
  const cssTransformed = await esbuild.transform(rawCss, {
    loader: 'css',
    minify: true,
    charset: 'utf8',
    legalComments: 'none',
  });
  const safeStyle = '\n' + normalizeLf(cssTransformed.code).trim() + '\n';

  // 3. Compute exact W3C CSP Level 3 SHA-256 hashes for inline <style> and <script>
  const styleHash = sha256Base64(safeStyle);
  const scriptHash = sha256Base64(safeScript);

  const cspContent = [
    "default-src 'none'",
    `script-src 'sha256-${scriptHash}' 'wasm-unsafe-eval'`,
    'worker-src blob:',
    `style-src 'sha256-${styleHash}'`,
    'img-src data:',
    "connect-src 'none'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
  ].join('; ') + ';';

  const cspMetaTag = `<meta http-equiv="Content-Security-Policy" content="${cspContent}">`;

  // 4. Assemble final deterministic single-file HTML
  const templateHtml = normalizeLf(readFileSync(join(DIR, 'template.html'), 'utf8'));
  const finalHtml = templateHtml
    .replace('<!--__SUMI_CSP_META__-->', cspMetaTag)
    .replace('/*__SUMI_INLINE_STYLE__*/', () => safeStyle)
    .replace('/*__SUMI_INLINE_SCRIPT__*/', () => safeScript);

  // 5. Static security & red-line verification gates on final artifact
  const urlMatches = finalHtml.match(/https?:\/\/[^\s"'()<>]+/g) || [];
  if (urlMatches.length > 0) {
    throw new Error(`Offline decryptor build contains prohibited external URLs: ${urlMatches.join(', ')}`);
  }

  const forbiddenApis = [
    'RTCPeerConnection',
    'webkitRTCPeerConnection',
    'navigator.sendBeacon',
    'XMLHttpRequest',
    'WebSocket',
    'EventSource',
    'importScripts',
    'location.assign',
    'location.replace',
    'window.open',
  ];
  for (const api of forbiddenApis) {
    if (finalHtml.includes(api)) {
      throw new Error(`Offline decryptor build contains prohibited network API: ${api}`);
    }
  }

  const bannedTerms = [
    'Quantum' + ' Encryption',
    '量子' + '加密',
    '設' + '備',
    '永遠' + '免費',
    '不限' + '量',
  ];
  for (const term of bannedTerms) {
    if (finalHtml.includes(term)) {
      throw new Error(`Offline decryptor build contains banned terminology: ${term}`);
    }
  }

  writeFileSync(OUT_HTML, finalHtml, 'utf8');
  const htmlSha256 = sha256Hex(finalHtml);
  const byteSize = Buffer.byteLength(finalHtml, 'utf8');

  return {
    outPath: OUT_HTML,
    byteSize,
    sha256: htmlSha256,
    scriptSha256Base64: scriptHash,
    styleSha256Base64: styleHash,
  };
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  buildOfflineDecryptor()
    .then((res) => {
      process.stdout.write(
        `Built ${res.outPath} (${(res.byteSize / 1024).toFixed(1)} KiB, sha256=${res.sha256})\n`,
      );
    })
    .catch((err) => {
      process.stderr.write(`Build failed: ${err?.message || String(err)}\n`);
      process.exit(1);
    });
}
