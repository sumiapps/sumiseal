import test from 'node:test'
import assert from 'node:assert/strict'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

// Japanese copy is complete. This test guards against __JA_PENDING__ placeholders coming back in app/src.
const src = fileURLToPath(new URL('../app/src', import.meta.url))
const files = []
const walk = p => statSync(p).isDirectory() ? readdirSync(p).forEach(n => walk(join(p, n))) : files.push(p)
walk(src)

test('ja: no __JA_PENDING__ placeholder remains in app/src (red until the Japanese copy is filled in)', () => {
  const left = []
  for (const f of files.filter(f => /\.(js|json|html|css|txt)$/.test(f))) {
    const lines = readFileSync(f, 'utf8').split('\n')
    lines.forEach((l, i) => { if (l.includes('__JA_PENDING__')) left.push(f.slice(src.length + 1) + ':' + (i + 1) + ' ' + l.split('|')[0].trim().slice(0, 40)) })
  }
  assert.deepEqual(left, [], 'Japanese copy still pending:\n' + left.join('\n'))
})
