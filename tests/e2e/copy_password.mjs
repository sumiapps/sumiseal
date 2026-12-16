// e2e: copy-password button at the "save the full password" step.
// Checks: button shown with the reminder, click copies (Clipboard API) and shows the copied feedback, feedback reverts,
// keyboard activation, Clipboard API failure falls back, total failure shows the failure message (never fake success),
// five-locale copy, 390 px layout without overflow, public changelog entry in 5 locales. Screenshots: evidence/copy_password/shots/.
import { launchChromium } from './chromium.mjs'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'

const root = resolve(import.meta.dirname, '../..')
process.chdir(root)
const shots = 'evidence/copy_password/shots'
mkdirSync(shots, { recursive: true })
const want = {
  '': { copy: 'Copy', label: 'Copy password', copied: 'Copied', fail: 'Couldn’t copy. Select the password manually, then copy it.', note: 'The clipboard may be read by other apps or synced to other devices. Clear the clipboard yourself after use.', cl: 'Password mode now has a “Copy” button' },
  'zh-tw': { copy: '複製', label: '複製密碼', copied: '已複製', fail: '複製失敗，請手動選取密碼後再複製。', note: '剪貼簿內容可能被其他應用程式讀取，或同步到其他裝置。使用後請自行清除剪貼簿。', cl: '新增「複製」按鈕' },
  'ja': { copy: 'コピー', label: 'パスワードをコピー', copied: 'コピーしました', fail: 'コピーできませんでした。パスワードを手動で選択してからコピーしてください。', note: 'クリップボードは他のアプリケーションから参照されたり、他の端末と同期される可能性があります。使用後は必ずクリップボードを消去してください。', cl: '「コピー」ボタンを追加しました' },
  'zh-cn': { copy: '复制', label: '复制密码', copied: '已复制', fail: '复制失败，请手动选取密码后再复制。', note: '剪贴板内容可能被其他应用读取，或同步到其他设备。用完请自行清除剪贴板。', cl: '新增“复制”按钮' },
  'ko': { copy: '복사', label: '비밀번호 복사', copied: '복사됨', fail: '복사하지 못했습니다. 비밀번호를 직접 선택해 복사해 주세요.', note: '클립보드 내용은 다른 앱이 읽거나 다른 기기로 동기화될 수 있습니다. 사용이 끝나면 클립보드를 직접 지워 주세요.', cl: "버튼을 추가했" },
}
const results = []
const pass = (name, detail = '') => { results.push({ name, pass: true, detail }); console.log('PASS', name, detail) }

const server = spawn(process.execPath, ['app/serve.mjs'], { env: { ...process.env, PORT: '0' }, stdio: ['ignore', 'pipe', 'pipe'] })
const origin = await new Promise((res, rej) => { server.stdout.once('data', b => res(b.toString().trim())); server.once('exit', () => rej(Error('server exit'))) })
const browser = await launchChromium()
let failed = null
try {
  // five-locale copy present in built HTML + public changelog
  for (const [loc, w] of Object.entries(want)) {
    const html = readFileSync(`app/dist/${loc ? loc + '/' : ''}index.html`, 'utf8')
    assert.ok(html.includes(`aria-label="${w.label}">${w.copy}</button>`), loc + ' button')
    assert.ok(html.includes(`<small id="copy-note">${w.note}</small>`), loc + ' note')
    assert.ok(html.includes(`data-word="copied">${w.copied}</span>`), loc + ' copied word')
    assert.ok(html.includes(`data-word="copyFail">${w.fail}</span>`), loc + ' fail word')
    assert.ok(!/自動清除|自动清除|automatically clear/i.test(html), loc + ' must not claim automatic clearing')
    const cl = readFileSync(`app/dist/${loc ? loc + '/' : ''}changelog/index.html`, 'utf8')
    assert.ok(cl.includes(w.cl), loc + ' changelog entry')
  }
  pass('five-locale copy + changelog entry present in dist')

  const open = async (loc, viewport) => {
    const ctx = await browser.newContext({ viewport, permissions: ['clipboard-read', 'clipboard-write'] })
    const p = await ctx.newPage()
    const errors = []
    p.on('pageerror', e => errors.push(String(e)))
    await p.goto(origin + '/' + (loc ? loc + '/' : ''), { waitUntil: 'networkidle' })
    return { ctx, p, errors }
  }
  const prepare = async p => {
    assert.equal(await p.locator('#copy-password-row').isVisible(), false, 'copy row hidden before a valid password')
    await p.click('#generate-phrase')
    await p.locator('#remember').waitFor({ state: 'visible', timeout: 15000 })
    await p.locator('#copy-password-row').waitFor({ state: 'visible', timeout: 5000 })
    return p.inputValue('#password-input')
  }
  const shot = async (p, name) => {
    const box = p.locator('#pw')
    await box.scrollIntoViewIfNeeded()
    await box.screenshot({ path: `${shots}/${name}.png` })
  }

  for (const [w, h, tag] of [[1440, 900, 'desktop-1440'], [390, 844, 'mobile-390']]) {
    for (const loc of ['zh-tw', 'en', 'ja']) {
      const L = loc === 'en' ? '' : loc
      const { ctx, p, errors } = await open(L, { width: w, height: h })
      const pw = await prepare(p)
      const btn = p.locator('#copy-password')
      assert.equal((await btn.innerText()).trim(), want[L].copy)
      assert.equal(await btn.getAttribute('aria-label'), want[L].label)
      assert.equal(await p.locator('#copy-status').getAttribute('aria-live'), 'polite')
      assert.equal((await p.locator('#copy-note').innerText()).trim(), want[L].note)
      if (loc === 'zh-tw' || loc === 'ja') await shot(p, `${tag}-${loc}-1-button`)
      await btn.click()
      await p.waitForFunction(t => document.getElementById('copy-status').textContent === t, want[L].copied, { timeout: 5000 })
      const clip = await p.evaluate(() => navigator.clipboard.readText())
      assert.equal(clip, pw, 'clipboard holds the password')
      if (loc === 'zh-tw' || loc === 'ja') await shot(p, `${tag}-${loc}-2-copied`)
      await p.waitForFunction(() => document.getElementById('copy-status').textContent === '', null, { timeout: 6000 })
      if (w === 390) {
        const overflow = await p.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)
        assert.ok(overflow <= 0, 'no horizontal overflow at 390, got ' + overflow)
        const bb = await btn.boundingBox()
        assert.ok(bb.x >= 0 && bb.x + bb.width <= 390, 'button inside 390 viewport')
      }
      assert.deepEqual(errors, [])
      pass(`${tag} ${loc || 'en'}: click copies password, "${want[L].copied}" shown then cleared`)
      await ctx.close()
    }
  }

  // keyboard: focus the button and press Enter, then Space
  {
    const { ctx, p } = await open('zh-tw', { width: 1440, height: 900 })
    const pw = await prepare(p)
    await p.evaluate(() => navigator.clipboard.writeText(''))
    await p.focus('#copy-password')
    assert.equal(await p.evaluate(() => document.activeElement.id), 'copy-password')
    await p.keyboard.press('Enter')
    await p.waitForFunction(() => document.getElementById('copy-status').textContent === '已複製', null, { timeout: 5000 })
    assert.equal(await p.evaluate(() => navigator.clipboard.readText()), pw)
    await p.waitForFunction(() => document.getElementById('copy-status').textContent === '', null, { timeout: 6000 })
    await p.evaluate(() => navigator.clipboard.writeText(''))
    await p.keyboard.press('Space')
    await p.waitForFunction(() => document.getElementById('copy-status').textContent === '已複製', null, { timeout: 5000 })
    assert.equal(await p.evaluate(() => navigator.clipboard.readText()), pw)
    pass('keyboard: Enter and Space activate the button')
    await ctx.close()
  }

  // Clipboard API rejects -> hidden textarea fallback succeeds
  {
    const { ctx, p } = await open('zh-tw', { width: 1440, height: 900 })
    await p.addInitScript(() => { Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: () => Promise.reject(new DOMException('denied', 'NotAllowedError')) } }) })
    await p.reload({ waitUntil: 'networkidle' })
    const pw = await prepare(p)
    await p.evaluate(() => { window.__exec = 0; const orig = document.execCommand.bind(document); document.execCommand = (c, ...a) => { const r = orig(c, ...a); if (c === 'copy' && r) window.__exec++; return r } })
    await p.click('#copy-password')
    await p.waitForFunction(() => document.getElementById('copy-status').textContent !== '', null, { timeout: 5000 })
    const status = await p.locator('#copy-status').innerText()
    const exec = await p.evaluate(() => window.__exec)
    assert.equal(status, '已複製', 'fallback copy succeeded')
    assert.equal(exec, 1, 'fallback execCommand used')
    pass('Clipboard API rejected: fallback copies and shows 已複製', 'execCommand successes=' + exec)
    await ctx.close()
  }

  // both paths fail -> failure message, never 已複製
  {
    const { ctx, p } = await open('zh-tw', { width: 390, height: 844 })
    await p.addInitScript(() => {
      Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: () => Promise.reject(new DOMException('denied', 'NotAllowedError')) } })
      document.execCommand = () => false
    })
    await p.reload({ waitUntil: 'networkidle' })
    await prepare(p)
    await p.click('#copy-password')
    await p.waitForFunction(() => document.getElementById('copy-status').textContent !== '', null, { timeout: 5000 })
    const status = await p.locator('#copy-status').innerText()
    assert.equal(status, want['zh-tw'].fail)
    assert.equal(await p.locator('#copy-status').evaluate(e => e.classList.contains('copy-failed')), true)
    await shot(p, 'mobile-390-zh-tw-3-copy-failed')
    pass('both copy paths fail: failure message shown, no fake success')
    await ctx.close()
  }
} catch (e) {
  failed = e
  console.log('FAIL', e && e.stack || e)
} finally {
  await browser.close()
  server.kill()
}
writeFileSync('evidence/copy_password/copy_e2e_result.json', JSON.stringify({ results, failed: failed ? String(failed) : null }, null, 1))
console.log(`${results.length} passed${failed ? ', 1 failed' : ', 0 failed'}`)
process.exit(failed ? 1 : 0)
