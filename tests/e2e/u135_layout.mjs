
// figure fixes at 320-1440 (all locales, dark/light) + long strings rescueNote/separate/openSub on mobile/desktop
import { launchChromium } from './chromium.mjs'
import { spawn } from 'node:child_process'
import { mkdirSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
const root = resolve(import.meta.dirname, '../..'); process.chdir(root)
const out = process.argv[2] || 'evidence/technology/shots_after'
mkdirSync(out + '/fig', { recursive: true }); mkdirSync(out + '/pages', { recursive: true })
const server = spawn(process.execPath, ['app/serve.mjs'], { env: { ...process.env, PORT: '0' }, stdio: ['ignore', 'pipe', 'pipe'] })
const origin = await new Promise((res, rej) => { server.stdout.once('data', b => res(b.toString().trim())); server.once('exit', () => rej(Error('server exit'))) })
const browser = await launchChromium()
const LOC = ['', 'zh-tw/', 'ja/', 'zh-cn/', 'ko/'], name = p => p.replace('/', '') || 'en'
const res = { figs: [], longs: [], fails: [] }
try {
  for (const theme of ['dark', 'light']) for (const w of [320, 360, 390, 414, 470, 480, 520, 560, 600, 640, 641, 768, 820, 1440]) {
    const ctx = await browser.newContext({ viewport: { width: w, height: 900 }, deviceScaleFactor: 1, colorScheme: theme })
    await ctx.addInitScript(t => { try { localStorage.setItem('sumi-theme', t) } catch {} }, theme)
    for (const pre of LOC) {
      const p = await ctx.newPage(); await p.goto(origin + '/' + pre + 'technology/', { waitUntil: 'networkidle' })
      const m = await p.evaluate(() => {
        const r = e => e.getBoundingClientRect()
        const arrows = [...document.querySelectorAll('.tf-arrow')].map(a => ({ w: r(a).width, h: r(a).height }))
        const items = [...document.querySelector('.tf-flow').children].map(e => r(e))
        let overlap = false; for (let i = 1; i < items.length; i++) if (getComputedStyle(document.querySelector('.tf-flow')).flexDirection === 'column' && items[i].top < items[i - 1].bottom - 0.5) overlap = true
        const segs = [...document.querySelectorAll('.tf-seg')].map(e => r(e))
        const figs = [...document.querySelectorAll('.tech-fig')].map(f => ({ sw: f.scrollWidth, cw: f.clientWidth, right: r(f).right }))
        return { theme: document.documentElement.dataset.theme, arrows, overlap, segLefts: [...new Set(segs.map(s => Math.round(s.left)))].length, segRows: [...new Set(segs.map(s => Math.round(s.top)))].length, figs, docOverflow: document.documentElement.scrollWidth - innerWidth }
      })
      const down = m.arrows.every(a => a.h > a.w), right = m.arrows.every(a => a.w > a.h)
      const ok = m.theme === theme && (w <= 639 ? down && m.segLefts === 1 : right) && !m.overlap && m.figs.every(f => f.sw <= f.cw + 1 && f.right <= w + 1) && m.docOverflow <= 1
      const rec = { w, theme, loc: name(pre), arrows: w <= 639 ? (down ? 'down' : 'NOT-down') : (right ? 'right' : 'NOT-right'), segStack: m.segLefts === 1 ? 'vertical' : 'row(' + m.segRows + ' rows)', overlap: m.overlap, docOverflow: m.docOverflow, ok }
      res.figs.push(rec); if (!ok) res.fails.push(rec)
      if (['zh-tw', 'en', 'ja'].includes(name(pre)) || w === 390) {
        await p.locator('[data-testid="tech-fig-xwing"]').screenshot({ path: out + '/fig/xwing-' + name(pre) + '-' + w + '-' + theme + '.png' })
        await p.locator('[data-testid="tech-fig-senc"]').screenshot({ path: out + '/fig/senc-' + name(pre) + '-' + w + '-' + theme + '.png' })
      }
      await p.close()
    }
    await ctx.close()
  }
  for (const [w, h] of [[390, 844], [1440, 900]]) {
    const ctx = await browser.newContext({ viewport: { width: w, height: h }, deviceScaleFactor: 1, ...(w < 500 ? { isMobile: true, hasTouch: true } : {}) })
    for (const pre of LOC) for (const pg of ['', 'decrypt/']) {
      const p = await ctx.newPage(); await p.goto(origin + '/' + pre + pg, { waitUntil: 'networkidle' })
      const m = await p.evaluate(() => {
        document.querySelectorAll('details').forEach(d => d.open = true)
        const pick = sel => [...document.querySelectorAll(sel)]
        const targets = { openSub: pick('main h1 + p'), separate: pick('h2 + p, #faq details p'), rescueNote: pick('label.check + small, #faq details p') }
        const out = {}
        for (const [k, els] of Object.entries(targets)) out[k] = els.map(e => { let forced = false; for (let a = e; a; a = a.parentElement) if (a.hidden) { a.hidden = false; forced = true }; const r = e.getBoundingClientRect(); return { forced, sw: e.scrollWidth, cw: e.clientWidth, left: r.left, right: r.right, h: r.height, txt: e.textContent.slice(0, 40) } }).filter(x => x.h > 0)
        return { out, docOverflow: document.documentElement.scrollWidth - innerWidth }
      })
      for (const [k, list] of Object.entries(m.out)) for (const x of list) {
        const ok = x.sw <= x.cw + 1 && x.right <= w + 1 && x.left >= -1
        const rec = { w, loc: name(pre), page: pg || 'home', key: k, forcedVisible: x.forced, ok, txt: x.txt }
        res.longs.push(rec); if (!ok) res.fails.push(rec)
      }
      if (m.docOverflow > 1) res.fails.push({ w, loc: name(pre), page: pg, docOverflow: m.docOverflow })
      await p.screenshot({ path: out + '/pages/' + (pg ? 'decrypt' : 'home-faq-open') + '-' + name(pre) + '-' + w + '.png', fullPage: true })
      await p.close()
    }
    await ctx.close()
  }
} catch (e) { res.fails.push({ error: e.message }) }
finally { await browser.close(); server.kill() }
writeFileSync(out + '/result.json', JSON.stringify(res, null, 1))
console.log('figs', res.figs.length, 'longs', res.longs.length, 'fails', res.fails.length, JSON.stringify(res.fails.slice(0, 6)))
process.exit(res.fails.length ? 1 : 0)
