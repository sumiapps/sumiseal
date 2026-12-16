// e2e: X-Wing accent block is a neutral --edge frame + 3px left --accent bar, same rule in light and dark, title not coloured.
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
const out = []; let failed = null
try {
  for (const theme of ['light', 'dark']) for (const w of [390, 1280]) {
    const ctx = await browser.newContext({ viewport: { width: w, height: 900 }, deviceScaleFactor: 2, colorScheme: theme })
    await ctx.addInitScript(t => { try { localStorage.setItem('sumi-theme', t) } catch {} }, theme)
    const p = await ctx.newPage()
    await p.goto(origin + '/zh-tw/technology/', { waitUntil: 'networkidle' })
    const st = await p.evaluate(() => {
      const tok = (prop, v) => { const e = document.createElement('span'); e.style[prop] = v; document.body.appendChild(e); const c = getComputedStyle(e)[prop === 'borderColor' ? 'borderTopColor' : 'color']; e.remove(); return c }
      const a = document.querySelector('.tf-accent'), b = document.querySelector('.tf-flow .tf-box:not(.tf-accent)'), ca = getComputedStyle(a), cb = getComputedStyle(b)
      return { theme: document.documentElement.dataset.theme, border: ca.borderTopColor, edge: tok('borderColor', 'var(--edge)'), line: tok('borderColor', 'var(--line)'), shadow: ca.boxShadow, accent: tok('color', 'var(--accent)'), color: ca.color, plainColor: cb.color, plainShadow: cb.boxShadow, plainBorder: cb.borderTopColor }
    })
    assert.equal(st.theme, theme)
    assert.equal(st.border, st.edge, theme + ' accent frame must be the neutral --edge')
    assert.notEqual(st.border, st.plainBorder)
    assert.ok(st.shadow.startsWith(st.accent) && /\b3px 0px 0px 0px inset$/.test(st.shadow), theme + ' left bar: ' + st.shadow)
    assert.equal(st.plainShadow, 'none')
    assert.equal(st.color, st.plainColor, 'title colour must not change')
    const file = shots + '/fig-xwing-zh-tw-' + w + '-' + theme + '.png'
    await p.locator('[data-testid="tech-fig-xwing"]').screenshot({ path: file })
    out.push({ w, theme, border: st.border, shadow: st.shadow, file }); console.log('PASS accent', theme, w)
    await ctx.close()
  }
} catch (e) { failed = e; console.error('FAIL', e.message) }
finally { await browser.close(); server.kill(); writeFileSync('evidence/figure/accent_e2e.json', JSON.stringify({ failed: failed?.message ?? null, out }, null, 1)) }
process.exit(failed ? 1 : 0)
