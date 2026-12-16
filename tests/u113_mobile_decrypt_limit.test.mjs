import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, readFileSync, writeFileSync, mkdirSync, rmSync, mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { MOBILE_PACKED_MAX_BYTES, TIER3_MOBILE_MAX_PLAINTEXT_BYTES, maxCiphertextBytesForPlaintextLimit } from '../core/constants.js'
import { policy, MOBILE_PACKED_MAX_BYTES as APP_CAP } from '../app/src/limits.js'
import { sealFilesToBlob } from '../core/stream.js'
import { packTarEntries } from '../core/tar.js'
import { generatePqKeyPair } from '../core/bech32m.js'
import { launchChromium } from './e2e/chromium.mjs'
import { spawn } from 'node:child_process'

// the mobile decryption ceiling (website decrypt page and offline decryptor) equals the mobile encryption ceiling.
const d = mkdtempSync(join(tmpdir(), 'u113t-')) // unique per run, was fixed /tmp/u113t
const worst = i => Array(4).fill('檔'.repeat(84)).join('/') + '/aaaaaaaa' + String(i).padStart(4, '0')
const fx = {}
let server, browser
const distDecryptor = fileURLToPath(new URL('../app/dist/sumi-decryptor-v1.html', import.meta.url))
const skip = !existsSync(distDecryptor) && 'app/dist not built'
const PORT = 4213

test('mobile ceiling: mobile ceiling is one shared constant: 250,000,000 + 30,711,024 = 280,711,024 B for encryption and decryption', () => {
  assert.equal(MOBILE_PACKED_MAX_BYTES, 280711024)
  assert.equal(TIER3_MOBILE_MAX_PLAINTEXT_BYTES, MOBILE_PACKED_MAX_BYTES)
  assert.equal(APP_CAP, MOBILE_PACKED_MAX_BYTES)
  assert.equal(policy(true, false).hard, MOBILE_PACKED_MAX_BYTES)
  const client = readFileSync(new URL('../app/src/client.js', import.meta.url), 'utf8')
  assert.ok(client.includes('const decryptLimit=mobile?MOBILE_PACKED_MAX_BYTES:limit'))
  assert.ok(!client.includes('decryptLimit=mobile?250*MiB'))
})

test('mobile ceiling: fixtures: worst-case mobile encryption (10,000 files, 1,024-byte non-ASCII paths, 250 MB content) and a file above the ceiling', { skip }, async () => {
  rmSync(d, { recursive: true, force: true }); mkdirSync(d, { recursive: true })
  const kp = generatePqKeyPair()
  fx.secret = kp.secretKey
  for (const [name, content] of [['worst.senc', 250e6], ['above.senc', 262e6]]) {
    const entries = Array.from({ length: 10000 }, (_, i) => { const size = i === 9999 ? content - 9999 : 1; return { path: worst(i), size, data: new Blob([new Uint8Array(size)]) } })
    fx[name + '.packed'] = (await packTarEntries(entries.map(e => ({ path: e.path, data: new Uint8Array(e.size) })))).byteLength
    const sealed = await sealFilesToBlob(entries, { recipients: [kp.publicKey] })
    writeFileSync(d + '/' + name, Buffer.from(await sealed.blob.arrayBuffer()))
  }
  assert.equal(fx['worst.senc.packed'], 280710656)
  assert.ok(fx['worst.senc.packed'] <= MOBILE_PACKED_MAX_BYTES && MOBILE_PACKED_MAX_BYTES - fx['worst.senc.packed'] < 1024)
  assert.ok(fx['above.senc.packed'] > MOBILE_PACKED_MAX_BYTES)
  assert.ok(readFileSync(d + '/above.senc').length > maxCiphertextBytesForPlaintextLimit(MOBILE_PACKED_MAX_BYTES))
  server = spawn(process.execPath, ['app/serve.mjs'], { env: { ...process.env, PORT: String(PORT) }, stdio: 'ignore' })
  await new Promise(r => setTimeout(r, 1200))
  browser = await launchChromium()
})

async function website(file) {
  const ctx = await browser.newContext({ viewport: { width: 390, height: 844 }, hasTouch: true, isMobile: true })
  const pg = await ctx.newPage()
  await pg.goto('http://127.0.0.1:' + PORT + '/zh-tw/decrypt/'); await pg.waitForSelector('[data-testid=decrypt-file-input]', { state: 'attached' }); await pg.waitForTimeout(600)
  await pg.setInputFiles('[data-testid=decrypt-file-input]', d + '/' + file); await pg.waitForTimeout(6000)
  let err = await pg.evaluate(() => document.getElementById('error').hidden ? '' : document.getElementById('error').textContent)
  let items = 0
  if (!err) {
    await pg.fill('[data-testid=decrypt-secret-input]', fx.secret)
    await pg.click('[data-testid=decrypt-submit-btn]')
    await pg.waitForFunction(() => !document.getElementById('error').hidden || document.querySelectorAll('[data-testid=download-item-btn]').length > 0, null, { timeout: 600000 })
    err = await pg.evaluate(() => document.getElementById('error').hidden ? '' : document.getElementById('error').textContent)
    items = await pg.evaluate(() => document.querySelectorAll('[data-testid=download-item-btn]').length)
  }
  await ctx.close()
  return { err, items }
}
async function offline(file) {
  const ctx = await browser.newContext({ viewport: { width: 390, height: 844 }, hasTouch: true, isMobile: true })
  const pg = await ctx.newPage()
  await pg.goto('file://' + new URL('../app/dist/sumi-decryptor-v1.html', import.meta.url).pathname); await pg.waitForTimeout(800)
  await pg.setInputFiles('#senc-file-input', d + '/' + file); await pg.waitForTimeout(6000)
  let err = await pg.evaluate(() => document.getElementById('error-banner').hidden ? '' : document.getElementById('error-banner').textContent)
  let summary = ''
  if (!err) {
    await pg.fill('#secret-key-input', fx.secret)
    await pg.click('#decrypt-btn')
    await pg.waitForFunction(() => !document.getElementById('error-banner').hidden || !document.getElementById('result-panel').hidden, null, { timeout: 600000 })
    err = await pg.evaluate(() => document.getElementById('error-banner').hidden ? '' : document.getElementById('error-banner').textContent)
    summary = await pg.evaluate(() => document.getElementById('result-panel').hidden ? '' : document.getElementById('result-summary').textContent)
  }
  await ctx.close()
  return { err, summary }
}

test('mobile ceiling: website decrypt page, mobile: the worst-case file (packed 280,710,656 B) decrypts and lists all 10,000 files', { skip }, async () => {
  const r = await website('worst.senc')
  assert.equal(r.err, '')
  assert.equal(r.items, 10000)
})
test('mobile ceiling: offline decryptor, mobile: the worst-case file (packed 280,710,656 B) decrypts and reports 10,000 files', { skip }, async () => {
  const r = await offline('worst.senc')
  assert.equal(r.err, '')
  assert.match(r.summary, /10000 個檔案/)
})
test('mobile ceiling: website decrypt page, mobile: a file above the ceiling is rejected with the size and the 250 MB limit', { skip }, async () => {
  const r = await website('above.senc')
  assert.match(r.err, /^此檔案大小為 292\.79 MB，超過單次上限 250 MB。請寄件者將原始檔案分批加密後再提供，或改用電腦解密。$/)
})
test('mobile ceiling: offline decryptor, mobile: a file above the ceiling is rejected with the size and the 250 MB limit', { skip }, async () => {
  const r = await offline('above.senc')
  assert.match(r.err, /^此檔案 292\.79 MB，超過離線解密器的單次上限 250 MB。請寄件者分批加密後再提供。$/)
})
test('mobile ceiling: cleanup', { skip }, async () => { await browser?.close(); server?.kill(); rmSync(d, { recursive: true, force: true }) })
process.on('exit', () => rmSync(d, { recursive: true, force: true })) // cleanup
