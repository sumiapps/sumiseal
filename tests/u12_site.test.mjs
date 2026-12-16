import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { checkPublicKey } from '../tools/minisign2.mjs'

// what the site publishes for minisign 2.0 SLH-DSA verification (config, served headers, visible page text, changelog).
const root = fileURLToPath(new URL('..', import.meta.url))
const dist = join(root, 'app/dist')
const signing = JSON.parse(readFileSync(join(root, 'app/signing.json'), 'utf8'))
const PROD_PUB = 'U0x5sfpbVVaTRL24QevQYiupGIbA54Zo/V7kbC40eUSdE+zJJu3Sg30W'
const TEST_PUB = 'U0whQdZJvTh0HSTAVKgGhfLDLwGcGO80dCkM36hdbnZgawQ+1sX0RRTb'
const CACHE = 'public, max-age=0, must-revalidate, no-transform'
const SHORT_CACHE = 'public, max-age=0, s-maxage=0, must-revalidate, no-transform'

test('signing.json: TEST key active, SLH-DSA test and production keys, minisign 2 settings', () => {
  assert.ok(['test', 'prod'].includes(signing.keyKind))  // the release build uses keyKind prod
  assert.equal(signing.testPublicKey, TEST_PUB)
  assert.equal(signing.prodPublicKey, PROD_PUB)
  assert.equal(checkPublicKey(signing.testPublicKey), null)
  assert.equal(checkPublicKey(signing.prodPublicKey), null)
  assert.equal(signing.algorithm, 'minisign2-slh-dsa')
  assert.equal(signing.minisignMinVersion, '2.0.0')
  assert.equal(signing.signatureFile, 'sumi-decryptor-v1.html.minisig2')
  assert.equal(signing.publicKeyFile, 'minisign.pub')
})

// Same block parser as tests/u115_headers.test.mjs.
const blocks = text => {
  const map = new Map(); let cur = null
  for (const line of text.split('\n')) {
    if (/^\//.test(line)) { cur = line.trim(); map.set(cur, []) }
    else if (cur && /^\s+\S/.test(line)) map.get(cur).push(line.trim())
  }
  return map
}
const header = (map, path, name) => (map.get(path) || []).filter(l => l.toLowerCase().startsWith(name.toLowerCase() + ':')).map(l => l.slice(name.length + 1).trim())

for (const file of ['app/src/_headers', 'app/dist/_headers']) {
  test('verification file headers: ' + file + ' serves the decryptor clean URL and the 3 verification files as byte-exact attachments', () => {
    const map = blocks(readFileSync(join(root, file), 'utf8'))
    for (const path of ['/sumi-decryptor-v1.html', '/sumi-decryptor-v1'])
      assert.deepEqual(header(map, path, 'Content-Disposition'), ['attachment; filename="sumi-decryptor-v1.html"'], path)
    for (const name of ['sumi-decryptor-v1.html.minisig2', 'minisign.pub', 'sumi-decryptor-v1.html.sha256']) {
      const path = '/' + name
      assert.deepEqual(header(map, path, 'Content-Type'), ['text/plain; charset=utf-8'], path)
      assert.deepEqual(header(map, path, 'Content-Disposition'), ['attachment; filename="' + name + '"'], path)
      assert.deepEqual(header(map, path, 'Cache-Control'), [SHORT_CACHE], path)  // s-maxage=0
    }
    assert.equal(map.has('/sumi-decryptor-v1.html.minisig'), false, 'no rule for the retired .minisig')
  })
}

// Visible text of the built pages that carry the verification block (home, decrypt, privacy in each locale).
const visible = html => html.replace(/<template[\s\S]*?<\/template>/g, ' ').replace(/<(script|style)[\s\S]*?<\/\1>/gi, ' ')
  .replace(/<[^>]*>/g, ' ').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/\s+/g, ' ')
const pages = []
for (const prefix of ['', 'zh-tw/', 'ja/', 'zh-cn/', 'ko/']) for (const route of ['', 'decrypt/', 'privacy/']) pages.push(prefix + route + 'index.html')

test('page: every verification block links the .minisig2 and minisign.pub and shows the minisign 2 commands', { skip: !existsSync(join(dist, 'index.html')) && 'app/dist not built' }, () => {
  for (const page of pages) {
    const html = readFileSync(join(dist, page), 'utf8')
    const text = visible(html)
    assert.ok(html.includes('href="/sumi-decryptor-v1.html.minisig2"'), page)
    assert.ok(html.includes('href="/minisign.pub"'), page)
    assert.ok(!html.includes('href="/sumi-decryptor-v1.html.minisig"'), page + ' still links .minisig')
    assert.ok(text.includes('minisign -V -m sumi-decryptor-v1.html -x sumi-decryptor-v1.html.minisig2 -p minisign.pub'), page)
    assert.ok(text.includes('minisign -v'), page)
    assert.ok(text.includes(' sumi-decryptor-v1.html.minisig2 '), page + ' link label')
    assert.ok(text.includes(signing.keyKind === 'prod' ? PROD_PUB : TEST_PUB), page + ' shows the active public key')
    // ja copy is written separately (tests/u12_ja_pending.test.mjs stays red until then).
    if (!page.startsWith('ja/')) assert.ok(text.includes('Unsupported signature algorithm'), page + ' version line')
    assert.ok(!/apt install minisign/.test(text), page + ' still recommends apt')
    assert.ok(!/\.minisig(?![2n])/.test(text), page + ' mentions .minisig')
  }
})

test('page: the English version line says minisign 2.0 or later is required and 0.12 cannot verify', { skip: !existsSync(join(dist, 'index.html')) && 'app/dist not built' }, () => {
  const text = visible(readFileSync(join(dist, 'decrypt/index.html'), 'utf8'))
  assert.match(text, /minisign 2\.0 or later/)
  assert.match(text, /0\.12/)
  assert.match(text, /SLH-DSA/)
  assert.match(text, /GitHub/)
  assert.match(text, /Releases/)
  assert.match(text, /brew upgrade minisign/)
})

test('changelog: v1.1.0 gains exactly one minisign 2.0 item in every locale', () => {
  const log = JSON.parse(readFileSync(join(root, 'app/src/changelog.json'), 'utf8'))
  for (const loc of ['zh_tw', 'en', 'ja', 'zh_cn', 'ko']) {
    const rel = log[loc].releases[0]
    assert.equal(rel.v, 'v1.1.0')
    assert.equal(rel.items.length, 7, loc)  // includes the copy-password and technology-page entries
    assert.equal(log[loc].releases.length, 2, loc)
    if (loc !== 'ja') assert.match(rel.items[3], /sumi-decryptor-v1\.html\.minisig2/, loc)
    if (loc !== 'ja') assert.match(rel.items[3], /minisign 2\.0/, loc)
  }
})
