// e2e: ja openSub says 「完全な検証」 and fits at 390px; ja technology copy has no typo or mixed rescue-key terms; ja changelog has the technology-page line.
import { launchChromium } from './chromium.mjs'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { mkdirSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
const root = resolve(import.meta.dirname, '../..'); process.chdir(root)
const shots = 'evidence/figure/shots'; mkdirSync(shots, { recursive: true })
const server = spawn(process.execPath, ['app/serve.mjs'], { env: { ...process.env, PORT: '0' }, stdio: ['ignore', 'pipe', 'pipe'] })
const origin = await new Promise((res, rej) => { server.stdout.once('data', b => res(b.toString().trim())); server.once('exit', () => rej(Error('server exit'))) })
const browser = await launchChromium()
const out = {}; let failed = null
try {
  const ctx = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 2, isMobile: true, hasTouch: true })
  const p = await ctx.newPage()
  await p.goto(origin + '/ja/decrypt/', { waitUntil: 'networkidle' })
  const sub = p.locator('main h1 + p')
  out.text = await sub.innerText()
  assert.match(out.text, /完全な検証が完了しましたら/)
  assert.ok(!/キー(?! ?ID)/.test(out.text) && out.text.includes('鍵'))
  const box = await sub.evaluate(e => ({ sw: e.scrollWidth, cw: e.clientWidth, right: e.getBoundingClientRect().right }))
  assert.ok(box.sw <= box.cw + 1 && box.right <= 390 + 1, 'openSub overflow ' + JSON.stringify(box))
  out.overflow = await p.evaluate(() => document.documentElement.scrollWidth - innerWidth); assert.ok(out.overflow <= 1)
  await p.screenshot({ path: shots + '/ja-decrypt-openSub-390.png' })
  await p.goto(origin + '/ja/changelog/', { waitUntil: 'networkidle' })
  assert.ok((await p.content()).includes('技術解説ページを追加しました'))
  await p.goto(origin + '/ja/technology/', { waitUntil: 'networkidle' })
  const body = await p.locator('main').innerText()
  assert.equal((body.match(/レスキュー鍵|リカバリ鍵|リカバリー鍵/g) || []).length, 0)
  assert.equal((body.match(/[ァ-ヶー]工|工[ァ-ヶー]/g) || []).length, 0)
  assert.ok(body.includes('復旧鍵') && body.includes('チャンク'))
  console.log('PASS ja openSub 390 + technology terms + changelog line')
} catch (e) { failed = e; console.error('FAIL', e.message) }
finally { await browser.close(); server.kill(); writeFileSync('evidence/figure/ja_opensub_e2e.json', JSON.stringify({ failed: failed?.message ?? null, out }, null, 1)) }
process.exit(failed ? 1 : 0)
