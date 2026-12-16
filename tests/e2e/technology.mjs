// e2e: /technology/ in five locales, desktop 1440 and mobile 390 screenshots, no console/page errors,
// no horizontal overflow, footer and home links reach the page, the verification link lands on #offline.
import { launchChromium } from './chromium.mjs'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { mkdirSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'

const root = resolve(import.meta.dirname, '../..')
process.chdir(root)
const shots = 'evidence/technology/shots'
mkdirSync(shots, { recursive: true })
const server = spawn(process.execPath, ['app/serve.mjs'], { env: { ...process.env, PORT: '0' }, stdio: ['ignore', 'pipe', 'pipe'] })
const origin = await new Promise((res, rej) => { server.stdout.once('data', b => res(b.toString().trim())); server.once('exit', () => rej(Error('server exit'))) })
const browser = await launchChromium()
const results = []
let failed = null
try {
  for (const [w, h, tag] of [[1440, 900, 'desktop-1440'], [390, 844, 'mobile-390']]) {
    const ctx = await browser.newContext({ viewport: { width: w, height: h }, deviceScaleFactor: 1, ...(w < 500 ? { isMobile: true, hasTouch: true } : {}) })
    for (const pre of ['', 'zh-tw/', 'ja/', 'zh-cn/', 'ko/']) {
      const p = await ctx.newPage()
      const errors = []
      p.on('console', m => { if (m.type() === 'error') errors.push(m.text()) })
      p.on('pageerror', e => errors.push(e.message))
      const res = await p.goto(origin + '/' + pre + 'technology/', { waitUntil: 'networkidle' })
      assert.equal(res.status(), 200)
      const overflow = await p.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
      assert.ok(overflow <= 1, pre + ' overflow ' + overflow)
      assert.equal(await p.locator('[data-testid="tech-fig-xwing"]').count(), 1)
      assert.equal(await p.locator('img').count(), 0)
      // translations replace the placeholder; X-Wing arrows point down when boxes stack (<=640px), right otherwise
      assert.equal(await p.locator('[data-testid="tech-placeholder"]').count(), 0, pre + ' placeholder still shown')
      const fig = await p.evaluate(() => {
        const arrows = [...document.querySelectorAll('[data-testid="tech-fig-xwing"] .tf-arrow')].map(a => { const r = a.getBoundingClientRect(); return { w: r.width, h: r.height } })
        const flow = getComputedStyle(document.querySelector('.tf-flow')).flexDirection
        const cap = getComputedStyle(document.querySelector('.tech-fig figcaption')).userSelect
        const figPE = getComputedStyle(document.querySelector('.tech-fig .tf-box')).pointerEvents
        return { arrows, flow, cap, figPE }
      })
      assert.equal(fig.arrows.length, 2)
      for (const a of fig.arrows) assert.ok(w <= 639 ? a.h > a.w : a.w > a.h, pre + ' arrow orientation ' + JSON.stringify(a))
      assert.equal(fig.flow, w <= 639 ? 'column' : 'row')
      assert.equal(fig.figPE, 'none')
      assert.notEqual(fig.cap, 'none')
      const file = shots + '/' + tag + '-' + (pre.replace('/', '') || 'en') + '-technology.png'
      await p.screenshot({ path: file, fullPage: true })
      assert.deepEqual(errors, [], pre + ' console errors')
      results.push({ page: '/' + pre + 'technology/', viewport: tag, overflow, screenshot: file, pass: true })
      console.log('PASS', tag, '/' + pre + 'technology/')
      await p.close()
    }
    await ctx.close()
  }
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } })
  const p = await ctx.newPage()
  await p.goto(origin + '/zh-tw/', { waitUntil: 'networkidle' })
  await p.locator('[data-testid="tech-link"]').click()
  await p.waitForURL(/\/zh-tw\/technology\/$/)
  await p.locator('[data-testid="footer-tech-link"]').click()
  await p.waitForURL(/\/zh-tw\/technology\/$/)
  await p.locator('[data-testid="tech-verify-link"]').click()
  await p.waitForURL(/\/zh-tw\/#offline$/)
  assert.ok(await p.locator('[data-testid="offline-verify"]').isVisible())
  results.push({ name: 'home link -> technology -> footer link -> verification steps', pass: true })
  console.log('PASS navigation home -> technology -> #offline')
  await ctx.close()
} catch (e) { failed = e; console.error('FAIL', e.message) }
finally {
  await browser.close(); server.kill()
  writeFileSync('evidence/technology/technology_e2e.json', JSON.stringify({ failed: failed ? failed.message : null, results }, null, 2))
}
process.exit(failed ? 1 : 0)
