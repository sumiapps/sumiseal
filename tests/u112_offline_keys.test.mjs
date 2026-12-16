import test from 'node:test'
import assert from 'node:assert/strict'
import { execSync } from 'node:child_process'
import { existsSync, readFileSync, writeFileSync, mkdirSync, rmSync, mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { launchChromium } from './e2e/chromium.mjs'

// offline decryptor, leftover private key must not override the rescue key.
// Throw-away test keys and a dummy file only. The decryptor is opened from the built file via file://.
const root = fileURLToPath(new URL('..', import.meta.url))
const d = mkdtempSync(join(tmpdir(), 'u112keys-')) // unique per run, was fixed /tmp/u112keys
const distDecryptor = join(root, 'app/dist/sumi-decryptor-v1.html')
const skip = !existsSync(distDecryptor) && 'app/dist not built'
const url = 'file://' + distDecryptor
const cli = 'node ' + root + 'cli/sumiseal-cli.mjs'
let keys
function setup() {
  rmSync(d, { recursive: true, force: true }); mkdirSync(d, { recursive: true })
  writeFileSync(d + '/dummy.txt', 'dummy test content, not real data')
  const sh = c => execSync(c, { cwd: d, stdio: 'pipe' }).toString()
  sh(cli + ' keygen -o k1'); sh(cli + ' keygen -o k2'); sh(cli + ' rescue-keygen -o rk2.sumikey'); sh(cli + ' rescue-keygen -o rk3.sumikey')
  sh(cli + ' encrypt --recipient k1.pub -o A.senc dummy.txt')                       // private key k1 only
  sh(cli + ' encrypt --recipient k2.pub --rescue rk2.sumikey -o B.senc dummy.txt')   // private key k2 or rescue key rk2
  keys = { k1: readFileSync(d + '/k1.key', 'utf8').trim(), k2: readFileSync(d + '/k2.key', 'utf8').trim(), rk2: readFileSync(d + '/rk2.sumikey', 'utf8').trim(), rk3: readFileSync(d + '/rk3.sumikey', 'utf8').trim() }
}
const browser = { b: null }
async function fresh() {
  browser.b ??= await launchChromium()
  const ctx = await browser.b.newContext({ viewport: { width: 1280, height: 900 } })
  const pg = await ctx.newPage(); await pg.goto(url); await pg.waitForSelector('#senc-file-input', { state: 'attached' }); await pg.waitForTimeout(600)
  return [ctx, pg]
}
const pick = async (pg, f) => { await pg.setInputFiles('#senc-file-input', d + '/' + f); await pg.waitForTimeout(1200) }
async function go(pg) {
  await pg.click('#decrypt-btn')
  await pg.waitForFunction(() => !document.getElementById('error-banner').hidden || !document.getElementById('result-panel').hidden, null, { timeout: 60000 })
  return pg.evaluate(() => document.getElementById('error-banner').hidden ? { ok: true, text: document.getElementById('result-summary').textContent } : { ok: false, text: document.getElementById('error-banner').textContent })
}
const GENERIC = '密碼或金鑰不符，或檔案已損毀'

test('offline keys: setup', { skip }, () => { setup() })

test('offline keys: original bug - private key left from file A, then file B with its rescue key -> decrypts with the rescue key', { skip }, async () => {
  const [ctx, pg] = await fresh()
  await pick(pg, 'A.senc'); await pg.fill('#secret-key-input', keys.k1)
  assert.equal((await go(pg)).ok, true)
  await pick(pg, 'B.senc')
  assert.equal(await pg.inputValue('#secret-key-input'), '', 'private-key field is cleared when the file changes')
  await pg.fill('#rescue-key-input', keys.rk2)
  const r = await go(pg)
  assert.equal(r.ok, true, r.text)
  await ctx.close()
})

test('offline keys: same page, both fields filled, wrong private key + right rescue key -> rescue key is tried and succeeds, and the page says which key was used', { skip }, async () => {
  const [ctx, pg] = await fresh()
  await pick(pg, 'B.senc'); await pg.fill('#secret-key-input', keys.k1); await pg.fill('#rescue-key-input', keys.rk2)
  const r = await go(pg)
  assert.equal(r.ok, true, r.text)
  assert.match(r.text, /本次使用救援金鑰解密/)
  await ctx.close()
})

test('offline keys: both fields filled, right private key + wrong rescue key -> private key succeeds', { skip }, async () => {
  const [ctx, pg] = await fresh()
  await pick(pg, 'B.senc'); await pg.fill('#secret-key-input', keys.k2); await pg.fill('#rescue-key-input', keys.rk3)
  const r = await go(pg)
  assert.equal(r.ok, true, r.text)
  assert.match(r.text, /本次使用私鑰解密/)
  await ctx.close()
})

test('offline keys: both fields filled and both wrong -> message says both failed, not the generic message', { skip }, async () => {
  const [ctx, pg] = await fresh()
  await pick(pg, 'B.senc'); await pg.fill('#secret-key-input', keys.k1); await pg.fill('#rescue-key-input', keys.rk3)
  const r = await go(pg)
  assert.equal(r.ok, false)
  assert.match(r.text, /私鑰與救援金鑰都無法解開/)
  assert.notEqual(r.text, GENERIC)
  await ctx.close()
})

test('offline keys: only a wrong private key on a file that also accepts a rescue key -> message points to the rescue key, not the generic message', { skip }, async () => {
  const [ctx, pg] = await fresh()
  await pick(pg, 'B.senc'); await pg.fill('#secret-key-input', keys.k1)
  const r = await go(pg)
  assert.equal(r.ok, false)
  assert.match(r.text, /這把私鑰無法解開這個檔案/)
  assert.match(r.text, /救援金鑰/)
  await ctx.close()
})

test('offline keys: controls - rescue key only works; correct private key only works; wrong rescue key only gives a rescue-key message', { skip }, async () => {
  let [ctx, pg] = await fresh()
  await pick(pg, 'B.senc'); await pg.fill('#rescue-key-input', keys.rk2)
  assert.equal((await go(pg)).ok, true)
  await ctx.close()
  ;[ctx, pg] = await fresh()
  await pick(pg, 'B.senc'); await pg.fill('#secret-key-input', keys.k2)
  assert.equal((await go(pg)).ok, true)
  await ctx.close()
  ;[ctx, pg] = await fresh()
  await pick(pg, 'B.senc'); await pg.fill('#rescue-key-input', keys.rk3)
  const r = await go(pg)
  assert.equal(r.ok, false); assert.match(r.text, /這把救援金鑰無法解開這個檔案/)
  await ctx.close()
})

test('offline keys: cleanup', { skip }, async () => { await browser.b?.close(); rmSync(d, { recursive: true, force: true }) })
process.on('exit', () => rmSync(d, { recursive: true, force: true })) // cleanup
