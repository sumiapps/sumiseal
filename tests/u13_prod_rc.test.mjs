import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

// prod-signed RC. signing.json keyKind prod, dist signed by the publisher's prod key (ID 449356555BFAB179), no visible TEST key label,
// prod key ID shown, footer family row lists 7 products ending with SumiPrint, prod build is indexable (no noindex except 404).
const root = fileURLToPath(new URL('..', import.meta.url))
const dist = join(root, 'app/dist')
const signing = JSON.parse(readFileSync(join(root, 'app/signing.json'), 'utf8'))
const PROD_PUB = 'U0x5sfpbVVaTRL24QevQYiupGIbA54Zo/V7kbC40eUSdE+zJJu3Sg30W'
const TEST_PUB = 'U0whQdZJvTh0HSTAVKgGhfLDLwGcGO80dCkM36hdbnZgawQ+1sX0RRTb'
const htmls = !existsSync(dist) ? [] : readdirSync(dist, { recursive: true }).filter(f => String(f).endsWith('.html')).map(String)
const stripTemplates = s => s.replace(/<template[\s\S]*?<\/template>/g, '')

test('prod release signing.json: keyKind is prod and the prod public key is the SLH-DSA key 449356555BFAB179', () => {
  assert.equal(signing.keyKind, 'prod')
  assert.equal(signing.prodPublicKey, PROD_PUB)
  assert.equal(signing.prodKeyId, '449356555BFAB179')
})

test('prod dist: minisign.pub is the prod key, no TEST marker in it, .minisig2 is the prod signature, decryptor SHA unchanged', { skip: !existsSync(join(dist, 'minisign.pub')) && 'app/dist not built' }, async () => {
  const pub = readFileSync(join(dist, 'minisign.pub'), 'utf8')
  assert.equal(pub, 'untrusted comment: minisign2 public key 449356555BFAB179\n' + PROD_PUB + '\n')
  assert.ok(!/TEST/i.test(pub))
  const sig = readFileSync(join(dist, 'sumi-decryptor-v1.html.minisig2'), 'utf8')
  assert.match(sig, /sha256:e950a608681a238a4fc74a3a13000632af41251a9abb08dbd6be8bbf1fc97b9c/)
  assert.ok(!/TEST KEY/.test(sig))
  const { createHash } = await import('node:crypto')
  assert.equal(createHash('sha256').update(readFileSync(join(dist, 'sumi-decryptor-v1.html'))).digest('hex'), 'e950a608681a238a4fc74a3a13000632af41251a9abb08dbd6be8bbf1fc97b9c')
})

test('prod pages: no visible TEST key label, prod public key and prod key ID shown in every verification block', { skip: !existsSync(join(dist, 'index.html')) && 'app/dist not built' }, () => {
  let blocks = 0
  for (const f of htmls) {
    const vis = stripTemplates(readFileSync(join(dist, f), 'utf8'))
    assert.ok(!vis.includes('data-testid="test-key-label"'), f + ' shows the TEST key label')
    assert.ok(!vis.includes(TEST_PUB), f + ' shows the TEST public key')
    if (vis.includes('data-testid="offline-verify"')) {
      blocks++
      assert.ok(vis.includes(PROD_PUB), f + ' shows the prod public key')
      assert.ok(vis.includes('data-testid="prod-key-id">minisign key ID <code>449356555BFAB179</code>'), f + ' shows the prod key ID')
    }
  }
  assert.ok(blocks >= 10, 'verification blocks found: ' + blocks)
})

test('footer: every page lists 7 family products in order, SumiPrint last with the family descriptions', { skip: !existsSync(join(dist, 'index.html')) && 'app/dist not built' }, () => {
  const want = {
    en: ['https://print.sumiapps.com/', 'Print file preflight check'],
    'zh-tw': ['https://print.sumiapps.com/zh-tw/', '圖片與 PDF 送印前檢查'],
    'zh-cn': ['https://print.sumiapps.com/zh-cn/', '图片与 PDF 印前检查'],
    ja: ['https://print.sumiapps.com/ja/', '画像とPDFの入稿前チェック'],
    ko: ['https://print.sumiapps.com/ko/', '이미지와 PDF 인쇄 전 점검'],
  }
  const order = ['sumiscale', 'sumiseed', 'sumiredact', 'sumiframe', 'sumiform', 'sumiseal', 'sumiprint']
  let checked = 0
  for (const f of htmls) {
    const s = readFileSync(join(dist, f), 'utf8')
    const list = s.match(/<ul class="sumi-services-list">([\s\S]*?)<\/ul>/)
    if (!list) continue
    checked++
    assert.deepEqual([...list[1].matchAll(/data-service="(\w+)"/g)].map(m => m[1]), order, f)
    const lang = (s.match(/<html lang="([^"]+)"/) || [])[1].toLowerCase()
    const loc = lang.startsWith('zh-hant') || lang === 'zh-tw' ? 'zh-tw' : lang.startsWith('zh-hans') || lang === 'zh-cn' ? 'zh-cn' : lang.startsWith('ja') ? 'ja' : lang.startsWith('ko') ? 'ko' : 'en'
    const li = list[1].match(/<a href="([^"]+)" data-service="sumiprint"><span class="sumi-services-name">SumiPrint<\/span><span class="sumi-services-desc">([^<]*)<\/span>/)
    assert.ok(li, f + ' has SumiPrint')
    assert.deepEqual([li[1], li[2]], want[loc], f + ' (' + loc + ')')
  }
  assert.ok(checked >= 25, 'pages with family row: ' + checked)
})

test('prod build is indexable: robots.txt allows, no X-Robots-Tag rule, noindex meta only on 404 pages', { skip: !existsSync(join(dist, 'robots.txt')) && 'app/dist not built' }, () => {
  const robots = readFileSync(join(dist, 'robots.txt'), 'utf8')
  if (robots.includes('Disallow: /')) return // preview (TEST) build; not the RC
  assert.ok(!readFileSync(join(dist, '_headers'), 'utf8').includes('X-Robots-Tag'))
  for (const f of htmls) {
    const has = readFileSync(join(dist, f), 'utf8').includes('<meta name="robots" content="noindex')
    assert.equal(has, f.endsWith('404.html'), f)
  }
})

// the prod dist must not carry the TEST key label strings anywhere, including the hidden <template id="words">.
test('prod dist: no TEST key wording in any dist file (incl. hidden words template)', { skip: (signing.keyKind !== 'prod' && 'signing.json is not prod') || (!existsSync(dist) && 'app/dist not built') }, () => {
  const bad = /verifyTestKey|TEST key|TEST KEY|測試金鑰|测试密钥|テスト鍵|테스트 키|not for production|not the production key|1D7438BD49D64121/
  const files = []
  const walk = d => { for (const e of readdirSync(d, { withFileTypes: true })) { const p = join(d, e.name); e.isDirectory() ? walk(p) : files.push(p) } }
  walk(dist)
  const hits = files.filter(p => bad.test(readFileSync(p).toString('utf8'))).map(p => p.slice(dist.length))
  assert.deepEqual(hits, [])
  assert.ok(files.length > 40, 'dist files: ' + files.length)
})
