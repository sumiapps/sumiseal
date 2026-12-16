import test from 'node:test'
import assert from 'node:assert/strict'
import { execSync } from 'node:child_process'
import { existsSync, readFileSync, writeFileSync, mkdirSync, rmSync, mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { launchChromium } from './e2e/chromium.mjs'

// offline decryptor, a desktop-KDF (256 MiB) password file opened at mobile width must show only the
// mobileKdf sentence (no MiB, no "invalid header"); a genuinely broken header keeps its original error.
const root = fileURLToPath(new URL('..', import.meta.url))
const d = mkdtempSync(join(tmpdir(), 'u114kdf-')) // unique per run, was fixed /tmp/u114kdf
const distDecryptor = join(root, 'app/dist/sumi-decryptor-v1.html')
const skip = !existsSync(distDecryptor) && 'app/dist not built'
const url = 'file://' + distDecryptor
const MOBILE_KDF = '這個檔案解密需要的記憶體超過手機版上限，請改用電腦開啟。'
let browser = null

test('offline KDF: setup (throw-away password files)', { skip }, () => {
  rmSync(d, { recursive: true, force: true }); mkdirSync(d, { recursive: true })
  writeFileSync(d + '/a.txt', 'synthetic test content, not real data')
  writeFileSync(d + '/pw.txt', 'correct horse battery staple 2026 teapot')
  const C = 'node ' + root + 'cli/sumiseal-cli.mjs'
  execSync(C + ' encrypt --kdf desktop --password-file pw.txt -o kdfdesk.senc a.txt', { cwd: d, stdio: 'pipe' })
  execSync(C + ' encrypt --password-file pw.txt -o base.senc a.txt', { cwd: d, stdio: 'pipe' })
  const bad = Buffer.from(readFileSync(d + '/base.senc')); bad.write('XXXX', 0); writeFileSync(d + '/broken.senc', bad)
})

async function open(mobile, file) {
  browser ??= await launchChromium()
  const ctx = await browser.newContext(mobile ? { viewport: { width: 390, height: 844 }, hasTouch: true, isMobile: true } : { viewport: { width: 1280, height: 900 } })
  const pg = await ctx.newPage()
  await pg.goto(url); await pg.waitForSelector('#senc-file-input', { state: 'attached' }); await pg.waitForTimeout(600)
  await pg.setInputFiles('#senc-file-input', d + '/' + file); await pg.waitForTimeout(1500)
  const r = await pg.evaluate(() => ({
    mode: document.getElementById('selected-file-mode')?.textContent ?? '',
    err: document.getElementById('error-banner').hidden ? '' : document.getElementById('error-banner').textContent,
  }))
  return [ctx, pg, r]
}

test('offline KDF: mobile width + desktop-KDF file shows only the mobileKdf sentence, no MiB, no invalid-header label', { skip }, async () => {
  const [ctx, , r] = await open(true, 'kdfdesk.senc')
  assert.equal(r.err, MOBILE_KDF)
  assert.doesNotMatch(r.err + r.mode, /MiB/)
  assert.notEqual(r.mode, '標頭無效或超過限制')
  assert.equal(r.mode, '')
  await ctx.close()
})

test('offline KDF: mobile width + broken header keeps the original invalid-header error', { skip }, async () => {
  const [ctx, , r] = await open(true, 'broken.senc')
  assert.equal(r.mode, '標頭無效或超過限制')
  assert.equal(r.err, '檔案標頭 magic 不符（非 .senc v1 檔案）')
  await ctx.close()
})

test('offline KDF: desktop width + desktop-KDF file is accepted; broken header keeps the original error', { skip }, async () => {
  const [ctx, , r] = await open(false, 'kdfdesk.senc')
  assert.equal(r.err, '')
  assert.match(r.mode, /256 MiB/)
  await ctx.close()
  const [ctx2, , r2] = await open(false, 'broken.senc')
  assert.equal(r2.mode, '標頭無效或超過限制')
  assert.equal(r2.err, '檔案標頭 magic 不符（非 .senc v1 檔案）')
  await ctx2.close()
})

test('offline KDF: cleanup', { skip }, async () => {
  if (browser) await browser.close()
  rmSync(d, { recursive: true, force: true })
})
process.on('exit', () => rmSync(d, { recursive: true, force: true })) // cleanup
