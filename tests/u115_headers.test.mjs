import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

// the offline decryptor must be served byte-exact (no Cloudflare rewriting), on the .html path
// (which 308-redirects) and on the clean URL that serves the 200.
const root = fileURLToPath(new URL('..', import.meta.url))
const blocks = text => {
  const map = new Map(); let cur = null
  for (const line of text.split('\n')) {
    if (/^\//.test(line)) { cur = line.trim(); map.set(cur, []) }
    else if (cur && /^\s+\S/.test(line)) map.get(cur).push(line.trim())
  }
  return map
}
for (const file of ['app/src/_headers', 'app/dist/_headers']) {
  test('no-transform headers: ' + file + ' sets no-transform on both offline decryptor paths', () => {
    const map = blocks(readFileSync(root + file, 'utf8'))
    for (const path of ['/sumi-decryptor-v1.html', '/sumi-decryptor-v1']) {
      const cache = (map.get(path) || []).find(l => /^Cache-Control:/i.test(l))
      assert.ok(cache, path + ' has a Cache-Control rule')
      assert.match(cache, /no-transform/)
    }
  })
}
