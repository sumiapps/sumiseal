// e2e: real downloads (anchor download path; showSaveFilePicker disabled so the browser download event fires).
// Two consecutive encryptions in password mode and in public-key mode give different .senc names of the form
// sumisealed-YYYYMMDD-HHMMSS[-n].senc. Key files use private-/recovery-/recipient-YYYYMMDD-HHMMSS[-n].<ext>.
// Between runs the page is reloaded in the same tab session.
import { launchChromium } from './chromium.mjs'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { mkdtempSync, writeFileSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { tmpdir } from 'node:os'

const root = resolve(import.meta.dirname, '../..')
process.chdir(root)
const work = mkdtempSync(join(tmpdir(), 'u132-'))
const sample = join(work, 'holiday-photo-original-name.bin')
writeFileSync(sample, Buffer.from(Array.from({ length: 5000 }, (_, i) => i % 251)))
const SENC = /^sumisealed-\d{8}-\d{6}(-\d+)?\.senc$/
const KEY = { private: /^private-\d{8}-\d{6}(-\d+)?\.sumisecret$/, recovery: /^recovery-\d{8}-\d{6}(-\d+)?\.sumikey$/, recipient: /^recipient-\d{8}-\d{6}(-\d+)?\.sumipub$/ }
const results = [], log = [], pickerNames = []
const pass = (name, detail = '') => { results.push({ name, pass: true, detail }); console.log('PASS', name, detail) }

const server = spawn(process.execPath, ['app/serve.mjs'], { env: { ...process.env, PORT: '0' }, stdio: ['ignore', 'pipe', 'pipe'] })
const origin = await new Promise((res, rej) => { server.stdout.once('data', b => res(b.toString().trim())); server.once('exit', () => rej(Error('server exit'))) })
const browser = await launchChromium()
const by = (p, id) => p.locator('[data-testid="' + id + '"]')
async function dl(p, id, saveAs) {
  const [d] = await Promise.all([p.waitForEvent('download'), by(p, id).click()])
  if (saveAs) await d.saveAs(saveAs)
  return d.suggestedFilename()
}
async function enabled(p, id) { await p.waitForFunction(id => !document.querySelector('[data-testid="' + id + '"]').disabled, id, { timeout: 60000 }) }
const checkSenc = (name, summary) => {
  assert.match(name, SENC, name)
  assert.ok(name.endsWith('.senc'))
  assert.ok(!name.includes('holiday-photo'), 'original filename must not appear: ' + name)
  if (summary !== undefined) assert.ok(summary.includes(name), 'summary shows ' + name + ' in ' + summary)
}
let failed = null
try {
  const ctx = await browser.newContext({ acceptDownloads: true, viewport: { width: 1440, height: 900 } })
  await ctx.addInitScript(() => { Object.defineProperty(window, 'showSaveFilePicker', { value: undefined }) })
  const p = await ctx.newPage()

  const passwordRun = async tag => {
    await p.goto(origin + '/', { waitUntil: 'networkidle' })
    await by(p, 'file-input').setInputFiles(sample)
    await by(p, 'generate-phrase').click()
    await p.waitForFunction(() => !document.getElementById('remember').hidden, null, { timeout: 15000 })
    const pw = await by(p, 'password-input').inputValue()
    await by(p, 'encrypt-btn').click()
    await by(p, 'key-card').waitFor({ timeout: 60000 })
    await by(p, 'key-verify').fill(pw)
    await by(p, 'key-verify-btn').click()
    await enabled(p, 'ciphertext-download')
    const summary = await p.locator('#summary').innerText()
    const name = await dl(p, 'ciphertext-download', join(work, tag + '.senc'))
    return { name, summary }
  }
  const a = await passwordRun('pw1')
  const b = await passwordRun('pw2')
  log.push({ password: [a, b] })
  checkSenc(a.name, a.summary); checkSenc(b.name, b.summary)
  assert.notEqual(a.name, b.name, 'two password-mode encryptions differ')
  pass('password mode: two consecutive encryptions, different names, both .senc', a.name + ' / ' + b.name)

  const pqRun = async tag => {
    await p.goto(origin + '/', { waitUntil: 'networkidle' })
    await by(p, 'file-input').setInputFiles(sample)
    await by(p, 'mode-pq').click()
    await by(p, 'generate-keypair').click()
    await by(p, 'fingerprint').waitFor({ timeout: 30000 })
    await by(p, 'add-rescue').check()
    await by(p, 'encrypt-btn').click()
    await by(p, 'key-card').waitFor({ timeout: 60000 })
    const fpr = (await by(p, 'key-fingerprint').innerText()).trim()
    await by(p, 'key-verify').fill(fpr.slice(-4))
    const r = {}
    const privPath = join(work, tag + '-private.sumisecret'), recPath = join(work, tag + '-recovery.sumikey')
    r.private = await dl(p, 'key-download', privPath)
    r.private2 = await dl(p, 'key-download')
    r.recovery = await dl(p, 'rescue-download', recPath)
    r.recipient = await dl(p, 'public-download')
    await by(p, 'verify-secret').setInputFiles(privPath)
    await p.waitForFunction(() => document.getElementById('verify-secret').disabled, null, { timeout: 30000 })
    await by(p, 'verify-rescue').setInputFiles(recPath)
    await p.waitForFunction(() => document.getElementById('verify-rescue').disabled, null, { timeout: 30000 })
    await enabled(p, 'ciphertext-download')
    r.summary = await p.locator('#summary').innerText()
    r.name = await dl(p, 'ciphertext-download', join(work, tag + '.senc'))
    return r
  }
  const c = await pqRun('pq1')
  const d = await pqRun('pq2')
  log.push({ pq: [c, d] })
  for (const r of [c, d]) {
    checkSenc(r.name, r.summary)
    for (const k of ['private', 'private2']) assert.match(r[k], KEY.private, k + ' ' + r[k])
    assert.match(r.recovery, KEY.recovery, r.recovery)
    assert.match(r.recipient, KEY.recipient, r.recipient)
    assert.notEqual(r.private, r.private2, 'second private key download gets a new name')
  }
  assert.notEqual(c.name, d.name, 'two public-key-mode encryptions differ')
  for (const k of ['private', 'recovery', 'recipient']) assert.notEqual(c[k], d[k], k + ' names differ across runs')
  pass('public-key mode: two consecutive encryptions, different .senc names', c.name + ' / ' + d.name)
  pass('public-key mode: key file names', [c.private, c.private2, c.recovery, c.recipient, '|', d.private, d.private2, d.recovery, d.recipient].join(' '))
  // the downloaded .senc files still decrypt? checked by existing e2e roundtrips; here just confirm non-empty
  for (const f of ['pw1', 'pw2', 'pq1', 'pq2']) assert.ok(readFileSync(join(work, f + '.senc')).length > 100, f)
  await ctx.close()

  // desktop save picker path: suggestedName must use the same pattern
  const ctx3 = await browser.newContext({ acceptDownloads: true, viewport: { width: 1440, height: 900 } })
  await ctx3.addInitScript(() => {
    Object.defineProperty(window, 'showSaveFilePicker', { value: async ({ suggestedName }) => {
      window.__suggested = suggestedName
      const r = await navigator.storage.getDirectory()
      return r.getFileHandle(suggestedName, { create: true })
    } })
  })
  const s = await ctx3.newPage()
  for (let i = 0; i < 2; i++) {
    await s.goto(origin + '/', { waitUntil: 'networkidle' })
    await by(s, 'file-input').setInputFiles(sample)
    await by(s, 'generate-phrase').click()
    await s.waitForFunction(() => !document.getElementById('remember').hidden, null, { timeout: 15000 })
    const pw = await by(s, 'password-input').inputValue()
    await by(s, 'encrypt-btn').click()
    await by(s, 'key-card').waitFor({ timeout: 60000 })
    await by(s, 'key-verify').fill(pw)
    await by(s, 'key-verify-btn').click()
    await enabled(s, 'ciphertext-download')
    await by(s, 'ciphertext-download').click()
    await s.waitForFunction(() => !!window.__suggested, null, { timeout: 30000 })
    pickerNames.push(await s.evaluate(() => window.__suggested))
  }
  log.push({ picker: pickerNames })
  pickerNames.forEach(n => checkSenc(n))
  assert.notEqual(pickerNames[0], pickerNames[1])
  pass('desktop save picker: suggestedName uses sumisealed-YYYYMMDD-HHMMSS.senc, two runs differ', pickerNames.join(' / '))
  await ctx3.close()
} catch (e) {
  failed = e
  console.log('FAIL', e && e.stack || e)
} finally {
  await browser.close()
  server.kill()
}
writeFileSync('evidence/download_names/names_e2e_result.json', JSON.stringify({ results, log, failed: failed ? String(failed) : null }, null, 1))
console.log(results.length + ' passed' + (failed ? ', 1 failed' : ', 0 failed'))
process.exit(failed ? 1 : 0)
