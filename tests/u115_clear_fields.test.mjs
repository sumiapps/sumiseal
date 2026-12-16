import test from 'node:test'
import assert from 'node:assert/strict'
import { execSync } from 'node:child_process'
import { existsSync, writeFileSync, mkdirSync, rmSync, mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { launchChromium } from './e2e/chromium.mjs'

// switching the file in the offline decryptor clears the password, private key and rescue key fields.
// Throw-away test keys and a dummy file only.
const root = fileURLToPath(new URL('..', import.meta.url))
const d = mkdtempSync(join(tmpdir(), 'u115clear-')) // unique per run, was fixed /tmp/u115clear
const distDecryptor = join(root, 'app/dist/sumi-decryptor-v1.html')
const skip = !existsSync(distDecryptor) && 'app/dist not built'
const url = 'file://' + distDecryptor
const cli = 'node ' + root + 'cli/sumiseal-cli.mjs'
let browser

test('offline decryptor: changing the file clears password, private key and rescue key fields', { skip }, async () => {
  rmSync(d, { recursive: true, force: true }); mkdirSync(d, { recursive: true })
  writeFileSync(d + '/dummy.txt', 'dummy test content, not real data')
  const sh = c => execSync(c, { cwd: d, stdio: 'pipe' }).toString()
  sh(cli + ' keygen -o k1'); sh(cli + ' rescue-keygen -o r1.sumikey')
  sh(cli + ' encrypt --recipient k1.pub --rescue r1.sumikey -o A.senc dummy.txt')
  sh(cli + ' encrypt --recipient k1.pub -o B.senc dummy.txt')
  browser = await launchChromium()
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  const pg = await ctx.newPage(); await pg.goto(url); await pg.waitForSelector('#senc-file-input', { state: 'attached' }); await pg.waitForTimeout(600)
  await pg.setInputFiles('#senc-file-input', d + '/A.senc'); await pg.waitForTimeout(1200)
  await pg.evaluate(() => {
    for (const [id, v] of [['password-input', 'leftover-password'], ['secret-key-input', 'leftover-secret'], ['rescue-key-input', 'leftover-rescue']]) document.getElementById(id).value = v
  })
  await pg.setInputFiles('#senc-file-input', d + '/B.senc'); await pg.waitForTimeout(1200)
  for (const id of ['password-input', 'secret-key-input', 'rescue-key-input']) assert.equal(await pg.inputValue('#' + id), '', id + ' must be empty after the file changes')
  await ctx.close(); await browser.close(); rmSync(d, { recursive: true, force: true })
})
process.on('exit', () => rmSync(d, { recursive: true, force: true })) // cleanup
