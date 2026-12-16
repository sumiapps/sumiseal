import test from 'node:test'
import assert from 'node:assert/strict'
import { execSync, spawn } from 'node:child_process'
import { existsSync, writeFileSync, mkdirSync, rmSync, mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { isMobilePolicy } from '../core/device.js'
import { launchChromium } from './e2e/chromium.mjs'

// one mobile rule for the website and the offline decryptor:
// (touch OR pointer:coarse) AND (max-width 820px OR max-height 520px).
const root = fileURLToPath(new URL('..', import.meta.url))
const distDecryptor = join(root, 'app/dist/sumi-decryptor-v1.html')
const skip = !existsSync(distDecryptor) && 'app/dist not built'
const d = mkdtempSync(join(tmpdir(), 'u115device-')) // unique per run, was fixed /tmp/u115device
const MOBILE_KDF = '解密此檔案所需的記憶體超過手機版上限，請改用電腦解密。'
const OFFLINE_MOBILE_KDF = '這個檔案解密需要的記憶體超過手機版上限，請改用電腦開啟。' // offline decryptor is frozen, keeps the original text

function fakeWindow({ touch = false, coarse = false, width, height }) {
  return {
    navigator: { maxTouchPoints: touch ? 5 : 0 },
    matchMedia(q) {
      const one = (part) => {
        part = part.trim()
        let m
        if (/^\(pointer:\s*coarse\)$/.test(part)) return coarse
        if ((m = /^\(max-width:\s*(\d+)px\)$/.exec(part))) return width <= Number(m[1])
        if ((m = /^\(max-height:\s*(\d+)px\)$/.exec(part))) return height <= Number(m[1])
        throw new Error('unexpected media query part: ' + part)
      }
      return { matches: q.split(',').some(one), media: q }
    },
  }
}

test('device: isMobilePolicy over input x width x height matrix', () => {
  for (const input of ['touch', 'coarse', 'none']) {
    for (const width of [390, 768, 810, 820, 821, 1024]) {
      for (const height of [520, 521]) {
        const win = fakeWindow({ touch: input === 'touch', coarse: input === 'coarse', width, height })
        const expected = input !== 'none' && (width <= 820 || height <= 520)
        assert.equal(isMobilePolicy(win), expected, `${input} ${width}x${height}`)
      }
    }
  }
})

test('device: no window / no matchMedia (e.g. a Worker) is not mobile', () => {
  assert.equal(isMobilePolicy(undefined), false)
  assert.equal(isMobilePolicy({ navigator: { maxTouchPoints: 5 } }), false)
})

let server, origin, browser
test('device: setup (throw-away 256 MiB KDF password file, local server)', { skip }, async () => {
  rmSync(d, { recursive: true, force: true }); mkdirSync(d, { recursive: true })
  writeFileSync(d + '/a.txt', 'synthetic test content, not real data')
  writeFileSync(d + '/pw.txt', 'correct horse battery staple 2026 teapot')
  execSync('node ' + root + 'cli/sumiseal-cli.mjs encrypt --kdf desktop --password-file pw.txt -o kdfdesk.senc a.txt', { cwd: d, stdio: 'pipe' })
  server = spawn(process.execPath, [root + 'app/serve.mjs'], { cwd: root, env: { ...process.env, PORT: '0' }, stdio: ['ignore', 'pipe', 'ignore'] })
  origin = await new Promise((resolve, reject) => {
    server.once('exit', () => reject(Error('server exited')))
    server.stdout.once('data', b => resolve(b.toString().trim().match(/https?:\/\/[^\s]+/)[0]))
  })
  browser = await launchChromium()
})

async function website(opts) {
  const ctx = await browser.newContext(opts)
  const pg = await ctx.newPage()
  await pg.goto(origin + '/zh-tw/decrypt/'); await pg.waitForSelector('[data-testid=decrypt-file-input]', { state: 'attached' }); await pg.waitForTimeout(600)
  await pg.setInputFiles('[data-testid=decrypt-file-input]', d + '/kdfdesk.senc'); await pg.waitForTimeout(2500)
  const r = await pg.evaluate(() => ({
    err: document.getElementById('error').hidden ? '' : document.getElementById('error').textContent,
    detected: document.getElementById('detected')?.textContent ?? '',
  }))
  await ctx.close()
  return r
}
async function offline(opts) {
  const ctx = await browser.newContext(opts)
  const pg = await ctx.newPage()
  await pg.goto('file://' + root + 'app/dist/sumi-decryptor-v1.html'); await pg.waitForSelector('#senc-file-input', { state: 'attached' }); await pg.waitForTimeout(600)
  await pg.setInputFiles('#senc-file-input', d + '/kdfdesk.senc'); await pg.waitForTimeout(1500)
  const r = await pg.evaluate(() => ({
    err: document.getElementById('error-banner').hidden ? '' : document.getElementById('error-banner').textContent,
    mode: document.getElementById('selected-file-mode')?.textContent ?? '',
  }))
  await ctx.close()
  return r
}

const TABLET = { viewport: { width: 810, height: 1100 }, hasTouch: true }
const DESKTOP = { viewport: { width: 1280, height: 800 } }

test('device: 810x1100 with touch -> website decrypt page treats it as mobile (mobile KDF message)', { skip }, async () => {
  const r = await website(TABLET)
  assert.equal(r.err, MOBILE_KDF)
})
test('device: 810x1100 with touch -> offline decryptor treats it as mobile (mobile KDF message)', { skip }, async () => {
  const r = await offline(TABLET)
  assert.equal(r.err, OFFLINE_MOBILE_KDF)
  assert.equal(r.mode, '')
})
test('device: 1280x800 without touch -> website decrypt page treats it as desktop (256 MiB file accepted)', { skip }, async () => {
  const r = await website(DESKTOP)
  assert.equal(r.err, '')
  assert.match(r.detected, /256 MiB/)
})
test('device: 1280x800 without touch -> offline decryptor treats it as desktop (256 MiB file accepted)', { skip }, async () => {
  const r = await offline(DESKTOP)
  assert.equal(r.err, '')
  assert.match(r.mode, /256 MiB/)
})

test('device: cleanup', { skip }, async () => {
  await browser?.close(); server?.kill()
  rmSync(d, { recursive: true, force: true })
})
process.on('exit', () => rmSync(d, { recursive: true, force: true })) // cleanup
