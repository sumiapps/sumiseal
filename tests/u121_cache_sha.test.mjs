import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

// short cache (browser and shared/edge caches) on the decryptor download paths and the verification files,
// while keeping no-transform and the attachment headers; Linux SHA-256 example names sha256sum in all 5 locales.
const root = fileURLToPath(new URL('..', import.meta.url))
const dist = join(root, 'app/dist')
const SHORT = 'public, max-age=0, s-maxage=0, must-revalidate, no-transform'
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
  test('short cache headers: ' + file + ' sets a short cache on the decryptor paths and the 3 verification files, keeping no-transform and attachment', () => {
    const map = blocks(readFileSync(join(root, file), 'utf8'))
    for (const path of ['/sumi-decryptor-v1.html', '/sumi-decryptor-v1']) {
      assert.deepEqual(header(map, path, 'Cache-Control'), [SHORT], path)
      assert.deepEqual(header(map, path, 'Content-Disposition'), ['attachment; filename="sumi-decryptor-v1.html"'], path)
    }
    for (const name of ['sumi-decryptor-v1.html.minisig2', 'minisign.pub', 'sumi-decryptor-v1.html.sha256']) {
      assert.deepEqual(header(map, '/' + name, 'Cache-Control'), [SHORT], name)
      assert.deepEqual(header(map, '/' + name, 'Content-Disposition'), ['attachment; filename="' + name + '"'], name)
    }
  })
}

test('sha copy: verifySha names sha256sum for Linux in all 5 locales and keeps shasum and certutil', () => {
  const line = readFileSync(join(root, 'app/src/words.js'), 'utf8').split('\n').find(l => l.startsWith('verifySha|'))
  const cells = line.split('|').slice(1)
  assert.equal(cells.length, 5)
  for (const c of cells) {
    assert.ok(c.includes('sha256sum sumi-decryptor-v1.html'), c)
    assert.ok(c.includes('shasum -a 256 sumi-decryptor-v1.html'), c)
    assert.ok(c.includes('certutil -hashfile sumi-decryptor-v1.html SHA256'), c)
  }
})

test('sha copy: the SHA-256 command block on the home pages lists shasum and sha256sum', { skip: !existsSync(join(dist, 'index.html')) && 'app/dist not built' }, () => {
  for (const prefix of ['', 'zh-tw/', 'ja/', 'zh-cn/', 'ko/']) {
    const html = readFileSync(join(dist, prefix + 'index.html'), 'utf8')
    assert.ok(html.includes('<pre>shasum -a 256 sumi-decryptor-v1.html\nsha256sum sumi-decryptor-v1.html</pre>'), prefix + 'index.html')
  }
})

test('the offline decryptor file is unchanged (SHA-256 e950a608...b97c, the file the publisher signs)', () => {
  for (const f of ['offline-decryptor/sumi-decryptor-v1.html', 'app/dist/sumi-decryptor-v1.html'])
    assert.equal(createHashSha(readFileSync(join(root, f))), 'e950a608681a238a4fc74a3a13000632af41251a9abb08dbd6be8bbf1fc97b9c', f)
})
import { createHash } from 'node:crypto'
function createHashSha(buf) { return createHash('sha256').update(buf).digest('hex') }
