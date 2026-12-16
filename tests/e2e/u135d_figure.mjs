// e2e: figure breakpoint is exactly 640px (vertical <=639, horizontal >=640); from 768px the .senc bar is one row in every locale (no orphan block).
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
const res = []; let failed = null
try {
  for (const w of [320, 390, 639, 640, 641, 767, 768, 820, 1024, 1280, 1440]) {
    const ctx = await browser.newContext({ viewport: { width: w, height: 900 }, colorScheme: 'light' })
    await ctx.addInitScript(() => { try { localStorage.setItem('sumi-theme', 'light') } catch {} })
    for (const pre of ['', 'zh-tw/', 'ja/', 'zh-cn/', 'ko/']) {
      const p = await ctx.newPage(); await p.goto(origin + '/' + pre + 'technology/', { waitUntil: 'networkidle' })
      const m = await p.evaluate(() => {
        const r = e => e.getBoundingClientRect()
        const arrows = [...document.querySelectorAll('.tf-arrow')].map(a => ({ w: r(a).width, h: r(a).height }))
        const segs = [...document.querySelectorAll('.tf-seg')], rows = new Set(segs.map(s => Math.round(r(s).top)))
        const segOverflow = segs.filter(s => s.scrollWidth > s.clientWidth + 1).length
        const figs = [...document.querySelectorAll('.tech-fig')].map(f => f.scrollWidth - f.clientWidth)
        return { flow: getComputedStyle(document.querySelector('.tf-flow')).flexDirection, arrows, rows: rows.size, segLefts: new Set(segs.map(s => Math.round(r(s).left))).size, segOverflow, figs, doc: document.documentElement.scrollWidth - innerWidth }
      })
      const loc = pre.replace('/', '') || 'en', vertical = w <= 639
      assert.equal(m.flow, vertical ? 'column' : 'row', loc + ' ' + w + ' flow')
      for (const a of m.arrows) assert.ok(vertical ? a.h > a.w : a.w > a.h, loc + ' ' + w + ' arrow ' + JSON.stringify(a))
      if (vertical) assert.equal(m.segLefts, 1, loc + ' ' + w + ' senc stacked')
      if (w >= 768) { assert.equal(m.rows, 1, loc + ' ' + w + ' senc bar must be one row, rows=' + m.rows); assert.equal(m.segOverflow, 0, loc + ' ' + w + ' text overflows a block') }
      assert.ok(m.figs.every(x => x <= 1) && m.doc <= 1, loc + ' ' + w + ' overflow')
      if (w >= 768 && ['en', 'ja'].includes(loc) && [768, 1280].includes(w)) await p.locator('[data-testid="tech-fig-senc"]').screenshot({ path: shots + '/senc-' + loc + '-' + w + '-light.png' })
      res.push({ w, loc, ...m }); await p.close()
    }
    await ctx.close(); console.log('PASS figure', w)
  }
} catch (e) { failed = e; console.error('FAIL', e.message) }
finally { await browser.close(); server.kill(); writeFileSync('evidence/figure/figure_e2e.json', JSON.stringify({ failed: failed?.message ?? null, n: res.length }, null, 1)) }
process.exit(failed ? 1 : 0)
