import test, { describe, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { launchChromium } from './e2e/chromium.mjs'

// Regression test for stale private key vs. recovery key on the frozen offline decryptor
// (prod_signing/sumi-decryptor-v1.html). Throw-away keys and dummy data only.
const root = fileURLToPath(new URL('..', import.meta.url))
const decryptorUrl = pathToFileURL(join(root, 'prod_signing/sumi-decryptor-v1.html')).href
const cliPath = join(root, 'cli/sumiseal-cli.mjs')
const d = mkdtempSync(join(tmpdir(), 'u111stale-'))

let browser = null
let skipReason = null
let keys = null

process.on('exit', () => rmSync(d, { recursive: true, force: true }))

async function fresh() {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const pg = await ctx.newPage()
  await pg.goto(decryptorUrl)
  await pg.waitForSelector('#senc-file-input', { state: 'attached' })
  await pg.waitForTimeout(600)
  return [ctx, pg]
}

async function pick(pg, file) {
  await pg.setInputFiles('#senc-file-input', join(d, file))
  await pg.waitForTimeout(1200)
}

async function go(pg) {
  await pg.click('#decrypt-btn')
  await pg.waitForFunction(
    () => !document.getElementById('error-banner').hidden || !document.getElementById('result-panel').hidden,
    null,
    { timeout: 60000 },
  )
  return pg.evaluate(() =>
    document.getElementById('error-banner').hidden
      ? { ok: true, text: document.getElementById('result-summary').textContent }
      : { ok: false, text: document.getElementById('error-banner').textContent },
  )
}

describe('frozen decryptor stale-key fallback', () => {
  before(async () => {
    try {
      browser = await launchChromium()
    } catch (err) {
      skipReason = 'Playwright/Chromium unavailable: ' + err.message
      return
    }
    writeFileSync(join(d, 'dummy.txt'), 'dummy test content, not real data')
    const cli = (...args) => execFileSync(process.execPath, [cliPath, ...args], { cwd: d, stdio: 'pipe' })
    cli('keygen', '-o', 'k1')
    cli('keygen', '-o', 'k2')
    cli('rescue-keygen', '-o', 'r2.sumikey')
    cli('encrypt', '--recipient', 'k1.pub', '-o', 'A.senc', 'dummy.txt')
    cli('encrypt', '--recipient', 'k2.pub', '--rescue', 'r2.sumikey', '-o', 'B.senc', 'dummy.txt')
    keys = {
      k1: readFileSync(join(d, 'k1.key'), 'utf8').trim(),
      k2: readFileSync(join(d, 'k2.key'), 'utf8').trim(),
      r2: readFileSync(join(d, 'r2.sumikey'), 'utf8').trim(),
    }
  })

  after(async () => {
    if (browser) await browser.close()
    rmSync(d, { recursive: true, force: true })
  })

  test('frozen decryptor C1: recovery key only decrypts file B', async (t) => {
    if (skipReason) return t.skip(skipReason)
    const [ctx, pg] = await fresh()
    try {
      await pick(pg, 'B.senc')
      await pg.fill('#rescue-key-input', keys.r2)
      const r = await go(pg)
      assert.equal(r.ok, true, r.text)
    } finally {
      await ctx.close()
    }
  })

  test('frozen decryptor S1: decrypt file A with its key, switch to file B (private-key box cleared), fill recovery key -> success', async (t) => {
    if (skipReason) return t.skip(skipReason)
    const [ctx, pg] = await fresh()
    try {
      await pick(pg, 'A.senc')
      await pg.fill('#secret-key-input', keys.k1)
      const rA = await go(pg)
      assert.equal(rA.ok, true, rA.text)

      await pick(pg, 'B.senc')
      assert.equal(await pg.inputValue('#secret-key-input'), '', 'private-key box must be empty after file change')

      await pg.fill('#rescue-key-input', keys.r2)
      const rB = await go(pg)
      assert.equal(rB.ok, true, rB.text)
    } finally {
      await ctx.close()
    }
  })

  test('frozen decryptor S3: cleared private-key box + recovery key -> success', async (t) => {
    if (skipReason) return t.skip(skipReason)
    const [ctx, pg] = await fresh()
    try {
      await pick(pg, 'B.senc')
      await pg.fill('#secret-key-input', keys.k1)
      await pg.fill('#rescue-key-input', keys.r2)
      await pg.fill('#secret-key-input', '')
      const r = await go(pg)
      assert.equal(r.ok, true, r.text)
    } finally {
      await ctx.close()
    }
  })

  test('frozen decryptor S4: right private key + corrupted recovery key -> success', async (t) => {
    if (skipReason) return t.skip(skipReason)
    const [ctx, pg] = await fresh()
    try {
      await pick(pg, 'B.senc')
      await pg.fill('#secret-key-input', keys.k2)
      await pg.fill('#rescue-key-input', keys.r2.replace(/.$/, c => (c === 'A' ? 'B' : 'A')))
      const r = await go(pg)
      assert.equal(r.ok, true, r.text)
    } finally {
      await ctx.close()
    }
  })
})
