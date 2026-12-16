import test from 'node:test'
import assert from 'node:assert/strict'
import { execSync } from 'node:child_process'
import { existsSync, readFileSync, writeFileSync, mkdirSync, rmSync, mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { encryptRawBytes } from '../core/stream.js'
import { FLAG_PAX_TAR } from '../core/constants.js'
import { launchChromium } from './e2e/chromium.mjs'

// offline decryptor, private key + rescue key. Only an authentication failure moves on to the next key.
// A correct key whose payload fails after authentication must show that payload error, not "both keys failed".
// Throw-away keys only. The file is sealed for a PQ recipient + rescue key with a PAX-TAR flag over an all-zero
// payload, so the correct key authenticates and the TAR decoder then rejects it (ERR_TAR_EMPTY).
const root = fileURLToPath(new URL('..', import.meta.url))
const d = mkdtempSync(join(tmpdir(), 'u115dual-')) // unique per run, was fixed /tmp/u115dual
const distDecryptor = join(root, 'app/dist/sumi-decryptor-v1.html')
const skip = !existsSync(distDecryptor) && 'app/dist not built'
const url = 'file://' + distDecryptor
const cli = 'node ' + root + 'cli/sumiseal-cli.mjs'
const TAR_ERROR = 'TAR 封存內無任何有效項目'
let keys
let browser = null

test('dual key: setup', { skip }, async () => {
  rmSync(d, { recursive: true, force: true }); mkdirSync(d, { recursive: true })
  const sh = c => execSync(c, { cwd: d, stdio: 'pipe' })
  sh(cli + ' keygen -o k1'); sh(cli + ' keygen -o k2'); sh(cli + ' rescue-keygen -o r1.sumikey'); sh(cli + ' rescue-keygen -o r2.sumikey')
  keys = {
    k1pub: readFileSync(d + '/k1.pub', 'utf8').trim(), k1: readFileSync(d + '/k1.key', 'utf8').trim(), k2: readFileSync(d + '/k2.key', 'utf8').trim(),
    r1: readFileSync(d + '/r1.sumikey', 'utf8').trim(), r2: readFileSync(d + '/r2.sumikey', 'utf8').trim(),
  }
  const bad = await encryptRawBytes(new Uint8Array(1024), { flags: FLAG_PAX_TAR, recipients: [keys.k1pub], rescueKey: keys.r1 })
  writeFileSync(d + '/badtar.senc', bad)
})

async function run(file, secret, rescue) {
  browser ??= await launchChromium()
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const pg = await ctx.newPage(); await pg.goto(url); await pg.waitForSelector('#senc-file-input', { state: 'attached' }); await pg.waitForTimeout(600)
  await pg.setInputFiles('#senc-file-input', d + '/' + file); await pg.waitForTimeout(1200)
  if (secret) await pg.fill('#secret-key-input', secret)
  if (rescue) await pg.fill('#rescue-key-input', rescue)
  await pg.click('#decrypt-btn')
  await pg.waitForFunction(() => !document.getElementById('error-banner').hidden || !document.getElementById('result-panel').hidden, null, { timeout: 60000 })
  const r = await pg.evaluate(() => document.getElementById('error-banner').hidden ? { ok: true, text: document.getElementById('result-summary').textContent } : { ok: false, text: document.getElementById('error-banner').textContent })
  await ctx.close()
  return r
}

test('dual key: correct private key + wrong rescue key on a file whose payload fails after auth -> the TAR error is shown, not "both keys failed"', { skip }, async () => {
  const r = await run('badtar.senc', keys.k1, keys.r2)
  assert.equal(r.ok, false)
  assert.equal(r.text, TAR_ERROR)
  assert.doesNotMatch(r.text, /都無法解開/)
})

test('dual key: wrong private key + correct rescue key on the same file -> the TAR error is shown (rescue key was tried after the auth failure)', { skip }, async () => {
  const r = await run('badtar.senc', keys.k2, keys.r1)
  assert.equal(r.ok, false)
  assert.equal(r.text, TAR_ERROR)
})

test('dual key: both keys wrong -> the "both keys failed" guide is kept', { skip }, async () => {
  const r = await run('badtar.senc', keys.k2, keys.r2)
  assert.equal(r.ok, false)
  assert.match(r.text, /私鑰與救援金鑰都無法解開/)
})

test('dual key: cleanup', { skip }, async () => {
  if (browser) await browser.close()
  rmSync(d, { recursive: true, force: true })
})
process.on('exit', () => rmSync(d, { recursive: true, force: true })) // cleanup
