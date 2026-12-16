import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { techStrings, techByLang, isTranslated } from '../app/src/technology.js'

// /technology/ in five locales (zh-TW full text, others zh-TW body + English placeholder notice).
const root = fileURLToPath(new URL('..', import.meta.url))
const dist = join(root, 'app/dist')
const built = existsSync(join(dist, 'technology/index.html'))
const prefixes = { 'zh-TW': 'zh-tw/', en: '', ja: 'ja/', 'zh-CN': 'zh-cn/', ko: 'ko/' }
const esc = s => String(s).replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;')

test('technology source: unique keys, required sections, signing-key sentence, no banned wording', () => {
  const keys = techStrings.map(s => s.key)
  assert.equal(new Set(keys).size, keys.length)
  const text = techStrings.map(s => s.text).join('\n')
  for (const id of ['#local', '#password', '#public-key', '#keys', '#format', '#offline-decryptor', '#libraries', '#limits'])
    assert.ok(techStrings.some(s => s.where.includes(id)), id)
  for (const b of ['量子' + '加密', 'Quantum' + ' Encryption', '軍' + '規', '無法' + '破解', '永' + '遠', '不限' + '量', '無法' + '偽造', '絕對' + '安全', '設' + '備', '桌' + '機', '免' + '費'])
    assert.ok(!text.includes(b), b)
  assert.ok(text.includes('簽章私鑰不存放在網站或伺服器上'))
  assert.ok(text.includes('draft-connolly-cfrg-xwing-kem-10'))
  assert.ok(text.includes('CC0 1.0 Universal'))
})

test('technology pages: title, hreflang, noindex in preview, links, inline diagrams, no bitmaps', { skip: !built && 'app/dist not built' }, () => {
  const preview = readFileSync(join(dist, 'robots.txt'), 'utf8').includes('Disallow: /')
  for (const [lang, pre] of Object.entries(prefixes)) {
    const html = readFileSync(join(dist, pre + 'technology/index.html'), 'utf8')
    assert.match(html, /<title>SumiSeal \| [^<|｜]+<\/title>/, lang)
    assert.equal((html.match(/hreflang=/g) || []).length, 6, lang)
    assert.ok(html.includes('<link rel="canonical" href="https://seal.sumiapps.com/' + pre + 'technology/">'), lang)
    assert.equal(html.includes('<meta name="robots" content="noindex, nofollow">'), preview, lang)
    assert.ok(!/<img\b|\.png"|\.jpe?g"|\.webp"/i.test(html.replace(/og-sumiseal\.png/g, '')), lang + ' bitmap')
    assert.ok(html.includes('data-testid="tech-fig-xwing"') && html.includes('data-testid="tech-fig-senc"'), lang + ' diagrams')
    assert.ok(html.includes('href="/' + pre + '#offline" data-testid="tech-verify-link"'), lang + ' verification link')
    for (const s of techByLang(lang)) if (!/^tech\.(meta|nav)\b/.test(s.key)) assert.ok(html.includes(esc(s.text)), lang + ' ' + s.key)
    assert.equal(html.includes('data-testid="tech-placeholder"'), lang !== 'zh-TW' && !isTranslated(lang), lang + ' placeholder notice')
    for (const page of ['index.html', 'decrypt/index.html', 'privacy/index.html', 'technology/index.html']) {
      const h = readFileSync(join(dist, pre + page), 'utf8')
      assert.ok(h.includes('<a href="/' + pre + 'technology/" data-testid="footer-tech-link">'), lang + ' footer ' + page)
    }
    assert.ok(readFileSync(join(dist, pre + 'index.html'), 'utf8').includes('<a href="/' + pre + 'technology/" data-testid="tech-link">'), lang + ' home body link')
  }
  const zh = readFileSync(join(dist, 'zh-tw/technology/index.html'), 'utf8')
  assert.ok(zh.includes('<title>SumiSeal | 加密方式與檔案格式說明</title>'))
  const sm = readFileSync(join(dist, 'sitemap.xml'), 'utf8')
  assert.equal((sm.match(/<loc>/g) || []).length, 25)
  for (const pre of Object.values(prefixes)) assert.ok(sm.includes('<loc>https://seal.sumiapps.com/' + pre + 'technology/</loc>'), pre)
  assert.equal((sm.match(/technology\/"\/>/g) || []).length, 30)
})
