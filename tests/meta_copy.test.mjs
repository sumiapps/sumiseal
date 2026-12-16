// Static checks: SEO copy completeness + red lines, SEO head output, and local-date .senc file names.
import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { languages, home, origin } from '../app/src/words.js'
import { seo, copyKey } from '../app/src/page.js'
import { localDateStamp as appStamp } from '../app/src/datestamp.js'
import { localDateStamp as cliStamp } from '../cli/sumiseal-cli.mjs'

const copy = JSON.parse(readFileSync(new URL('../app/src/meta_copy.json', import.meta.url), 'utf8'))
const locales = ['zh_tw', 'en', 'ja', 'zh_cn', 'ko']
const pages = ['home', 'decrypt', 'privacy', '404']

test('meta_copy.json has every locale × page with non-empty {t,d} and the placeholder note', () => {
  assert.match(copy._note, /final copy v1\.0/)
  assert.deepEqual(languages.map(copyKey).sort(), [...locales].sort())
  for (const l of locales) {
    assert.equal(typeof copy[l]?.ogAlt, 'string', l + '.ogAlt')
    for (const p of pages) {
      const e = copy[l]?.[p]
      assert.ok(e, `${l}.${p} missing`)
      assert.ok(['d,t', 'd,od,t'].includes(Object.keys(e).sort().join(',')), `${l}.${p} keys`)
      assert.ok(e.t.trim().length > 0 && e.d.trim().length > 0, `${l}.${p} empty`)
      assert.ok(!e.t.includes('|') && !e.t.includes('｜'), `${l}.${p} title must not contain a separator`)
    }
  }
})

test('meta copy red lines: no "quantum encryption", 設備/设备, unlimited/forever-free, or free words', () => {
  const banned = [/quantum\s+encryption/i, /量子加密/, /量子暗号化/, /양자\s*암호화/, /設備/, /设备/,
    /永遠免費/, /永远免费/, /不限量/, /unlimited/i, /無制限/, /무제한/,
    /免費/, /免费/, /\bfree\b/i, /無料/, /무료/, /Sumi Apps/]
  for (const l of locales) {
    for (const [k, v] of Object.entries(copy[l])) {
      const texts = typeof v === 'string' ? [v] : [v.t, v.d, v.od].filter(Boolean)
      for (const s of texts) {
        for (const re of banned) assert.ok(!re.test(s), `${l}.${k}: ${re} in "${s}"`)
        // Quantum may only appear as post-quantum (後量子/后量子/抗量子, 耐量子, 양자 내성, post-quantum).
        for (const m of s.matchAll(/量子/g)) assert.match(s.slice(Math.max(0, m.index - 1), m.index), /[後后抗耐]/, `${l}.${k}`)
        for (const m of s.matchAll(/양자/g)) assert.match(s.slice(m.index, m.index + 5), /^양자 내성/, `${l}.${k}`)
        for (const m of s.matchAll(/quantum/gi)) assert.match(s.slice(Math.max(0, m.index - 5), m.index), /post-$/i, `${l}.${k}`)
      }
    }
  }
})

test('SEO head: half-width title, canonical, 6 hreflang, og/twitter; 404 is noindex without canonical', () => {
  for (const lang of languages) {
    for (const route of ['', 'decrypt/', 'privacy/']) {
      const h = seo(lang, route)
      assert.match(h, /<title>SumiSeal \| [^<]+<\/title>/)
      assert.ok(!h.includes('｜'))
      assert.ok(h.includes(`<link rel="canonical" href="${origin}${home(lang)}${route}">`))
      assert.equal((h.match(/<link rel="alternate" hreflang="/g) || []).length, 6)
      for (const code of ['zh-Hant-TW', 'en', 'ja', 'zh-Hans-CN', 'ko-KR', 'x-default']) assert.ok(h.includes(`hreflang="${code}"`), code)
      assert.ok(h.includes(`hreflang="x-default" href="${origin}/${route}"`))
      for (const k of ['og:type', 'og:site_name', 'og:url', 'og:title', 'og:description', 'og:image', 'og:image:width', 'og:image:height', 'og:image:alt', 'og:locale'])
        assert.ok(h.includes(`<meta property="${k}" content="`), k)
      for (const k of ['description', 'twitter:card', 'twitter:site', 'twitter:title', 'twitter:description', 'twitter:image'])
        assert.ok(h.includes(`<meta name="${k}" content="`), k)
      assert.ok(!h.includes('name="robots"'))
    }
    const missing = seo(lang, '404.html')
    assert.ok(missing.includes('<meta name="robots" content="noindex, nofollow">'))
    assert.ok(!missing.includes('rel="canonical"') && !missing.includes('hreflang'))
  }
  assert.equal(home('en'), '/')
  assert.equal(home('zh-TW'), '/zh-tw/')
  assert.equal(home('zh-CN'), '/zh-cn/')
})

test('default .senc name uses the local date (2026-12-14 01:57 Taipei => 20261214, not UTC 20261213)', () => {
  const prev = process.env.TZ
  try {
    process.env.TZ = 'Asia/Taipei'
    const at = new Date('2026-12-14T01:57:00+08:00')
    assert.equal(appStamp(at), '20261214')
    assert.equal(cliStamp(at), '20261214')
    assert.equal(at.toISOString().slice(0, 10).replaceAll('-', ''), '20261213') // the old UTC behaviour
    assert.equal(appStamp(new Date(2026, 0, 5, 0, 0)), '20260105') // zero padding
    process.env.TZ = 'UTC'
    assert.equal(appStamp(at), '20261213')
  } finally {
    if (prev === undefined) delete process.env.TZ
    else process.env.TZ = prev
  }
})

test('zh_tw home is final copy (description amended 2026-12-14: 檔案不上傳 → 處理過程不上傳檔案); og:description uses od when present', () => {
  assert.equal('SumiSeal | ' + copy.zh_tw.home.t, 'SumiSeal | 檔案加密與解密，全程在本機')
  assert.equal(copy.zh_tw.home.d, '以密碼或後量子公鑰將多個檔案或資料夾加密成 .senc。加密與解密全程在本機瀏覽器完成，不上傳檔案。無須安裝或註冊，並提供離線解密器。')
  assert.equal(copy.zh_tw.home.od, '分享或備份前，先將檔案加密。支援密碼與後量子公鑰，加密與解密全程在本機完成。')
  for (const lang of languages) {
    const h = seo(lang, '')
    const od = copy[copyKey(lang)].home.od
    assert.ok(od && h.includes(`property="og:description" content="${od}"`), lang)
    assert.ok(h.includes(`name="twitter:description" content="${od}"`), lang)
  }
})
