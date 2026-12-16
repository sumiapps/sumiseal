import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { runInNewContext } from 'node:vm';
import { buildOfflineDecryptor } from '../offline-decryptor/build.mjs';
import {
  FLAG_PAX_TAR,
  encryptRawBytes,
  generatePassphrase,
  generatePqKeyPair,
  generateRescueKey,
  packTarEntries,
  sealFiles,
  utf8DecodeStrict,
  utf8Encode,
} from '../core/index.js';
import { launchChromium } from './e2e/chromium.mjs';

const TESTS_DIR = dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = resolve(TESTS_DIR, '..');
const DECRYPTOR_HTML_PATH = join(PROJECT_ROOT, 'offline-decryptor', 'sumi-decryptor-v1.html');

test('offline-decryptor build is deterministic (identical SHA-256), < 300 KiB, and CSP hashes match exact inline tags', async () => {
  const first = await buildOfflineDecryptor();
  const second = await buildOfflineDecryptor();

  assert.equal(first.sha256, second.sha256, 'consecutive builds must have identical SHA-256');
  assert.ok(first.byteSize < 300 * 1024, `expected < 300 KiB, got ${first.byteSize} bytes`);

  const html = readFileSync(DECRYPTOR_HTML_PATH, 'utf8');
  assert.ok(html.includes("default-src 'none'"));
  assert.ok(html.includes('worker-src blob:'));
  assert.ok(html.includes("connect-src 'none'"));

  // Extract inline <style> and <script> and independently verify their CSP SHA-256 hashes
  const styleMatch = html.match(/<style>([\s\S]*?)<\/style>/);
  const scriptMatch = html.match(/<script id="sumi-decryptor-script">([\s\S]*?)<\/script>/);
  assert.ok(styleMatch, 'inline <style> present');
  assert.ok(scriptMatch, 'inline <script> present');

  const computedStyleHash = crypto
    .createHash('sha256')
    .update(Buffer.from(styleMatch[1], 'utf8'))
    .digest('base64');
  const computedScriptHash = crypto
    .createHash('sha256')
    .update(Buffer.from(scriptMatch[1], 'utf8'))
    .digest('base64');

  assert.ok(html.includes(`style-src 'sha256-${computedStyleHash}'`));
  assert.ok(html.includes(`script-src 'sha256-${computedScriptHash}' 'wasm-unsafe-eval'`));
});

test('offline-decryptor opens directly via file:// in headless Chromium offline with 0 CSP errors, active Blob Worker, and byte-exact password & PQ decryption', async () => {
  const work = mkdtempSync(join(tmpdir(), 'sumiseal-offline-html-'));
  let browser = null;
  try {
    const pw = generatePassphrase(6);
    const pwPayload = utf8Encode('Offline file:// password mode synthetic payload 墨封驗證');
    const pwSencBytes = await sealFiles(
      [{ path: 'secret-report.txt', data: pwPayload }],
      { password: pw, kdfProfile: 'standard' },
    );
    const pwSencPath = join(work, 'pw-sealed.senc');
    writeFileSync(pwSencPath, pwSencBytes);

    const kp = generatePqKeyPair();
    const rk = generateRescueKey();
    const pqFileA = utf8Encode('PQ batch file A');
    const pqFileB = new Uint8Array([0, 1, 2, 3, 250, 251, 252, 253, 254, 255]);
    const pqSencBytes = await sealFiles(
      [
        { path: 'batch/alpha.txt', data: pqFileA },
        { path: 'batch/binary.dat', data: pqFileB },
      ],
      { recipients: [kp.publicKey], rescueKey: rk.encoded },
    );
    const pqSencPath = join(work, 'pq-batch.senc');
    writeFileSync(pqSencPath, pqSencBytes);

    browser = await launchChromium();
    const context = await browser.newContext({ acceptDownloads: true });
    await context.setOffline(true);

    const externalRequests = [];
    await context.route('**/*', (route) => {
      const url = route.request().url();
      if (url.startsWith('file:') || url.startsWith('blob:') || url.startsWith('data:')) {
        return route.continue();
      }
      externalRequests.push(url);
      return route.abort();
    });

    const page = await context.newPage();
    const consoleErrors = [];
    const pageErrors = [];
    page.on('console', (msg) => {
      if (msg.type() === 'error') {
        consoleErrors.push(msg.text());
      }
    });
    page.on('pageerror', (err) => {
      pageErrors.push(err.message);
    });

    await page.addInitScript(() => {
      window.__CSP_VIOLATIONS__ = [];
      document.addEventListener('securitypolicyviolation', (e) => {
        window.__CSP_VIOLATIONS__.push(`${e.violatedDirective}: ${e.blockedURI}`);
      });
    });

    const fileUrl = pathToFileURL(DECRYPTOR_HTML_PATH).href;
    await page.goto(fileUrl, { waitUntil: 'load' });

    // Wait briefly for startup Blob Worker ping probe
    await page.waitForFunction(() => window.__SUMI_DECRYPTOR_STATE__?.workerSupported !== null);
    const initState = await page.evaluate(() => window.__SUMI_DECRYPTOR_STATE__);
    assert.equal(initState.workerSupported, true, 'Blob Worker must execute under file:// CSP');

    // 1. Select password .senc file -> header inspected -> wrong password rejected -> right password decrypted
    await page.setInputFiles('[data-testid="decrypt-file-input"]', pwSencPath);
    await page.waitForSelector('#password-group:not([hidden])');

    // Wrong password test
    await page.fill('[data-testid="decrypt-password-input"]', generatePassphrase(6));
    await page.click('[data-testid="decrypt-submit-btn"]');
    await page.waitForSelector('[data-testid="decrypt-error"]:not([hidden])');
    const errMsg = await page.textContent('[data-testid="decrypt-error"]');
    assert.ok(errMsg.includes('密碼或金鑰不符，或檔案已損毀'));

    // Correct password test
    await page.fill('[data-testid="decrypt-password-input"]', pw);
    await page.click('[data-testid="decrypt-submit-btn"]');
    await page.waitForSelector('[data-testid="decrypt-results"]:not([hidden])');

    const [pwDownload] = await Promise.all([
      page.waitForEvent('download'),
      page.click('[data-testid="decrypt-download-btn"]'),
    ]);
    const pwDownloadedPath = await pwDownload.path();
    assert.deepEqual(new Uint8Array(readFileSync(pwDownloadedPath)), pwPayload);

    // 2. Select PQ+rescue batch .senc -> decrypt with PQ secret key -> verify both batch files byte-identical
    await page.click('[data-testid="decrypt-reset-btn"]');
    await page.setInputFiles('[data-testid="decrypt-file-input"]', pqSencPath);
    await page.waitForSelector('#pq-group:not([hidden])');
    await page.fill('[data-testid="decrypt-secret-input"]', kp.secretKey);
    await page.click('[data-testid="decrypt-submit-btn"]');
    await page.waitForSelector('[data-testid="decrypt-results"]:not([hidden])');

    const itemLinks = page.locator('[data-testid="download-item-btn"]');
    assert.equal(await itemLinks.count(), 2);

    const [dl0] = await Promise.all([page.waitForEvent('download'), itemLinks.nth(0).click()]);
    assert.deepEqual(new Uint8Array(readFileSync(await dl0.path())), pqFileA);

    const [dl1] = await Promise.all([page.waitForEvent('download'), itemLinks.nth(1).click()]);
    assert.deepEqual(new Uint8Array(readFileSync(await dl1.path())), pqFileB);

    const cspViolations = await page.evaluate(() => window.__CSP_VIOLATIONS__);
    const finalState = await page.evaluate(() => window.__SUMI_DECRYPTOR_STATE__);

    assert.deepEqual(cspViolations, [], '0 CSP violations');
    assert.deepEqual(consoleErrors, [], '0 console errors');
    assert.deepEqual(pageErrors, [], '0 page errors');
    assert.deepEqual(externalRequests, [], '0 external network requests');
    assert.ok(finalState.workerUsedCount >= 4, 'Blob Worker executed inspect and decrypt tasks');
  } finally {
    if (browser) await browser.close();
    rmSync(work, { recursive: true, force: true });
  }
});

test('offline-decryptor security regressions: landscape mobile policy, Tier-3 mobile 280,711,024 B / 1 GiB size caps, async worker.onerror fallback, 64 KiB keyfile cap, and missing-EOF TAR rejection', async () => {
  await buildOfflineDecryptor();
  const html = readFileSync(DECRYPTOR_HTML_PATH, 'utf8');
  const offlineScript = html.match(/<script id="sumi-decryptor-script">([\s\S]*?)<\/script>/)[1];

  const nop = () => {};
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const shared = {
    crypto,
    Blob,
    File,
    Uint8Array,
    ArrayBuffer,
    DataView,
    TextEncoder,
    TextDecoder,
    Uint32Array,
    Int32Array,
    Uint16Array,
    Int16Array,
    BigUint64Array,
    WebAssembly,
    atob,
    btoa,
    setTimeout,
    clearTimeout,
    URL,
  };

  function mountOfflineDom({ width = 390, height = 844, asyncWorkerError = false } = {}) {
    const events = [];
    const store = {};
    const createdUrls = [];
    const liveUrls = new Map();
    const urlStub = {
      createObjectURL(b) {
        const u = `blob:offline-test/${createdUrls.length}`;
        createdUrls.push({ url: u, blob: b });
        liveUrls.set(u, b);
        return u;
      },
      revokeObjectURL(u) {
        liveUrls.delete(u);
      },
    };
    const makeEl = () => ({
      dataset: {},
      hidden: false,
      disabled: false,
      value: '',
      textContent: '',
      files: [],
      classList: { add: nop, remove: nop, toggle: nop },
      addEventListener(e, fn) {
        this['on' + e] = fn;
      },
      appendChild: nop,
      setAttribute: nop,
    });
    function get(id) {
      if (!store[id]) {
        const attrs = (html.match(new RegExp(' id="' + id + '"[^>]*>')) || [''])[0];
        store[id] = {
          ...makeEl(),
          disabled: attrs.includes(' disabled'),
          hidden: attrs.includes(' hidden'),
        };
      }
      return store[id];
    }
    get('sumi-decryptor-script').textContent = offlineScript;

    class MockWorker {
      constructor() {
        this.ctx = { postMessage: (data) => this.onmessage?.({ data }) };
        runInNewContext(offlineScript, { ...shared, URL: urlStub, self: this.ctx });
      }
      postMessage(data) {
        events.push([data.type, data.payload?.mobilePolicy]);
        if (asyncWorkerError) {
          queueMicrotask(() => this.onerror?.({ message: 'async test refusal' }));
          return;
        }
        return this.ctx.onmessage({ data });
      }
      terminate() {}
    }

    const matchMedia = (q) => ({
      matches:
        (q.includes('coarse') && true) ||
        (q.includes('max-width') && width <= 820) ||
        (q.includes('max-height') && height <= 520),
    });
    const document = {
      readyState: 'complete',
      documentElement: {
        getAttribute: () => 'dark',
        setAttribute: nop,
      },
      getElementById: get,
      createElement: makeEl,
      addEventListener: nop,
    };
    const window = { addEventListener: nop, innerWidth: width, innerHeight: height, matchMedia };
    runInNewContext(offlineScript, {
      ...shared,
      URL: urlStub,
      window,
      navigator: { maxTouchPoints: 5 },
      document,
      Worker: MockWorker,
      matchMedia,
    });
    return { get, events, window, createdUrls, liveUrls };
  }

  const rk = generateRescueKey();
  const validPayload = utf8Encode('offline-fallback-ok');
  const validInput = await sealFiles([{ path: 'x.txt', data: validPayload }], { rescueKey: rk.encoded });

  // 1. Portrait mobile (390x844) AND Landscape mobile (844x390) both enforce mobilePolicy=true.
  //    The mobile ceiling is 280,711,024 B (was 250 MiB = 262,144,000 B), so 251 MiB is now accepted on mobile;
  //    a file above 280,711,024 B (plus header and tags) is still rejected. Desktop/tablet (1024x768) uses the 1 GiB cap.
  for (const [w, h, expectMobile, size, expectAccepted] of [
    [390, 844, true, 251 * 1024 * 1024, true],
    [844, 390, true, 251 * 1024 * 1024, true],
    [390, 844, true, 281 * 1024 * 1024, false],
    [844, 390, true, 281 * 1024 * 1024, false],
    [1024, 768, false, 251 * 1024 * 1024, true],
  ]) {
    const dom = mountOfflineDom({ width: w, height: h });
    await sleep(25);
    const mocked = new File([validInput], 'large.senc');
    Object.defineProperty(mocked, 'size', { value: size });
    dom.get('senc-file-input').files = [mocked];
    await dom.get('senc-file-input').onchange();
    await sleep(40);

    const inspectEvent = dom.events.find(([t]) => t === 'inspect');
    assert.ok(inspectEvent, 'inspect triggered for ' + w + 'x' + h);
    assert.equal(inspectEvent[1], expectMobile, 'mobilePolicy=' + expectMobile + ' for ' + w + 'x' + h);
    assert.equal(
      Boolean(dom.window.__SUMI_DECRYPTOR_STATE__.headerInfo),
      expectAccepted,
      size + ' B accepted=' + expectAccepted + ' for ' + w + 'x' + h,
    );
  }

  // 2. Async worker.onerror cleanly falls back to main thread for inspect AND decrypt
  //    (and revokes transient Worker script Blob URLs so only the decrypted output Blob URL remains live)
  {
    const dom = mountOfflineDom({ width: 1024, height: 768, asyncWorkerError: true });
    // Trigger inspect immediately before startup ping settles to also exercise the concurrent startup race
    dom.get('senc-file-input').files = [new File([validInput], 'sample.senc')];
    await dom.get('senc-file-input').onchange();
    await sleep(40);
    assert.equal(dom.window.__SUMI_DECRYPTOR_STATE__.workerSupported, false);
    assert.equal(dom.window.__SUMI_DECRYPTOR_STATE__.workerVerifiedOnce, false);
    assert.ok(dom.window.__SUMI_DECRYPTOR_STATE__.headerInfo, 'main-thread inspect succeeded');
    assert.equal(dom.get('error-banner').textContent, '');
    assert.equal(dom.liveUrls.size, 0, 'failed Worker script Blob URLs must be revoked');

    dom.get('rescue-key-input').value = rk.encoded;
    await dom.get('decrypt-btn').onclick();
    await sleep(40);
    assert.equal(dom.window.__SUMI_DECRYPTOR_STATE__.lastResultCount, 1);
    assert.equal(dom.window.__SUMI_DECRYPTOR_STATE__.activeObjectUrls.length, 1);
    assert.equal(dom.liveUrls.size, 1);
    const activeUrl = dom.window.__SUMI_DECRYPTOR_STATE__.activeObjectUrls[0];
    assert.equal(dom.get('download-primary-btn').href, activeUrl);
    const outBlob = dom.liveUrls.get(activeUrl);
    assert.ok(outBlob instanceof Blob);
    assert.equal(outBlob.type, 'application/octet-stream');
    const outBytes = new Uint8Array(await outBlob.arrayBuffer());
    assert.equal(utf8DecodeStrict(outBytes), 'offline-fallback-ok');
  }

  // 3. Oversized > 64 KiB file selected in keyfile input is rejected immediately
  {
    const dom = mountOfflineDom({ width: 1024, height: 768 });
    await sleep(20);
    const bigKey = new File(['not-a-key'], 'wrong.senc');
    Object.defineProperty(bigKey, 'size', { value: 70000 });
    dom.get('secret-key-file').files = [bigKey];
    await dom.get('secret-key-file').onchange();
    assert.ok(dom.get('error-banner').textContent.includes('64 KiB'));
  }

  // 4. PAX-TAR missing both 512-byte zero EOF blocks is rejected by built offline decryptor with 0 output
  {
    const dom = mountOfflineDom({ width: 1024, height: 768 });
    await sleep(20);
    const tarNoEof = (await packTarEntries([{ path: 'a.txt', data: validPayload }])).slice(0, -1024);
    const badSenc = await encryptRawBytes(tarNoEof, { flags: FLAG_PAX_TAR, rescueKey: rk.encoded });
    dom.get('senc-file-input').files = [new File([badSenc], 'noeof.senc')];
    await dom.get('senc-file-input').onchange();
    await sleep(40);
    dom.get('rescue-key-input').value = rk.encoded;
    await dom.get('decrypt-btn').onclick();
    await sleep(40);
    assert.equal(dom.window.__SUMI_DECRYPTOR_STATE__.lastResultCount, 0);
    assert.equal(dom.window.__SUMI_DECRYPTOR_STATE__.activeObjectUrls.length, 0);
    assert.equal(dom.liveUrls.size, 0, '0 unrevoked Blob URLs on TAR validation failure');
    assert.equal(
      dom.createdUrls.some((u) => u.blob.type === 'application/octet-stream'),
      false,
      '0 decrypted output Blobs created on TAR validation failure',
    );
    assert.notEqual(dom.get('error-banner').textContent, '');
  }

  // 5. U3N-01 & U3N-02: Offline decryptor handles 400 x 1-byte files cleanly and rejects file swapped after inspect
  {
    const dom = mountOfflineDom({ width: 1024, height: 768 });
    await sleep(20);
    const tinyEntries = Array.from({ length: 400 }, (_, i) => ({
      path: `tiny/f-${i}.txt`,
      data: new Uint8Array([(i + 65) & 0xff]),
    }));
    const manyCt = await sealFiles(tinyEntries, { rescueKey: rk.encoded });
    const otherCt = await sealFiles([{ path: 'other.txt', data: utf8Encode('swapped') }], {
      rescueKey: rk.encoded,
    });
    dom.get('senc-file-input').files = [new File([manyCt], 'many.senc')];
    await dom.get('senc-file-input').onchange();
    await sleep(40);
    assert.equal(
      typeof dom.window.__SUMI_DECRYPTOR_STATE__.headerInfo?.headerHashHex,
      'string',
    );
    dom.get('rescue-key-input').value = rk.encoded;
    await dom.get('decrypt-btn').onclick();
    await sleep(80);
    assert.equal(dom.window.__SUMI_DECRYPTOR_STATE__.lastResultCount, 400);
    assert.equal(dom.get('error-banner').textContent, '');

    // Simulate backing file replacement after inspect -> expectedHeaderHash mismatch must reject with 0 output
    dom.window.__SUMI_DECRYPTOR_STATE__.selectedFile = new File([otherCt], 'many.senc');
    await dom.get('decrypt-btn').onclick();
    await sleep(40);
    assert.equal(dom.window.__SUMI_DECRYPTOR_STATE__.lastResultCount, 0);
    assert.equal(dom.window.__SUMI_DECRYPTOR_STATE__.activeObjectUrls.length, 0);
    assert.notEqual(dom.get('error-banner').textContent, '');
  }
});
