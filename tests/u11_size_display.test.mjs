import test from 'node:test'
import assert from 'node:assert/strict'
import { policy, tarEntrySize, TAR_END, MiB, GiB, bytes, bytesUp, MOBILE_TAR_OVERHEAD_MAX, MAX_FILES } from '../app/src/limits.js'
import { packTarEntries } from '../core/tar.js'
import { TAR_MAX_ENTRIES } from '../core/constants.js'

const num = s => parseFloat(s)
// The rule the page applies before it ever packs anything: only the selected content total is compared with the public limit.
const accepts = (sum, pol) => sum <= pol.content
// The internal safety net on the packed size (what the worker preflight enforces).
const packedFits = (files, pol) => files.reduce((n, f) => n + tarEntrySize(f.name, f.size), TAR_END) <= pol.hard
const worstPerFile = name => tarEntrySize(name, 1) - 1

test('rejected sizes just above the limit never read as <= 1 GB', () => {
  for (const n of [1000000001, 1000000002, 1.0000001e9, 1.004e9, 1.07e9, GiB + 1]) assert.ok(num(bytesUp(n)) > 1 && bytesUp(n).endsWith(' GB'), n + ' -> ' + bytesUp(n))
})
test('999,999,999 B and above shows as GB with the same rounding rule, never as 1000.00 MB', () => {
  assert.equal(bytesUp(999999999), '1.00 GB'); assert.equal(bytes(999999999), '1.00 GB')
  assert.equal(bytesUp(999999991), '1.00 GB'); assert.equal(bytesUp(999990000), '999.99 MB'); assert.equal(bytesUp(999990001), '1.00 GB')
  assert.equal(bytesUp(999999), '1.00 MB'); assert.equal(bytes(999999), '1.00 MB')
  assert.equal(bytesUp(1000000), '1.00 MB'); assert.equal(bytesUp(1000001), '1.01 MB')
  assert.equal(bytesUp(999), '999 B'); assert.equal(bytesUp(1000), '1.00 KB')
  for (const n of [999999999, 1000000000, 1000000001]) assert.ok(!/MB/.test(bytesUp(n)), bytesUp(n))
  assert.equal(bytesUp(1e9 + 1), '1.01 GB') // a rejected 1 GB + 1 B must not read as 1.00 GB
})
test('1.68 GB folder total and 1.2 GB file display in decimal', () => {
  assert.equal(bytesUp(1680000000), '1.68 GB'); assert.equal(bytesUp(1200000000), '1.20 GB')
  assert.equal(bytesUp(1.5e9), '1.50 GB'); assert.equal(bytesUp(2e6), '2.00 MB')
})
test('public content limits are decimal and the hard caps stay as internal safety nets', () => {
  assert.deepEqual(policy(false, false), { content: 1e9, hard: GiB, label: '1 GB' })
  assert.deepEqual(policy(true, false), { content: 250e6, hard: 250e6 + MOBILE_TAR_OVERHEAD_MAX, label: '250 MB' }) // mobile packing cap = 250,000,000 + max tar overhead of 10,000 files
  assert.deepEqual(policy(false, true), { content: 16e9, hard: 16 * GiB, label: '16 GB' })
  assert.deepEqual(policy(true, true), policy(true, false)) // phones never use the streaming path
})
test('total content of exactly 1 GB passes; 1 GB + 1 B is rejected (and reads above 1.00 GB)', () => {
  for (const [pol, limit] of [[policy(false, false), 1e9], [policy(true, false), 250e6], [policy(false, true), 16e9]]) {
    assert.ok(accepts(limit, pol)); assert.ok(!accepts(limit + 1, pol)); assert.ok(num(bytesUp(limit + 1)) > num(bytesUp(limit)) || bytesUp(limit + 1) !== bytesUp(limit))
  }
  assert.notEqual(bytesUp(1e9 + 1), bytesUp(1e9))
})
test('tarEntrySize matches the real packer (ASCII, non-ASCII, long names, empty and padded files)', async () => {
  const names = ['a.txt', 'dir/sub/b.bin', '中文檔案.txt', 'é/ü.txt', 'x'.repeat(100), 'x'.repeat(101), 'd/' + 'y'.repeat(300), ('z'.repeat(50) + '/').repeat(19) + 'f']
  const sizes = [0, 1, 511, 512, 513, 1000, 5000]
  const entries = [], expected = []
  for (const [i, name] of names.entries()) {
    const size = sizes[i % sizes.length]
    entries.push({ path: name, data: new Uint8Array(size) }); expected.push([name, size])
  }
  const real = (await packTarEntries(entries)).byteLength
  assert.equal(real, expected.reduce((n, [name, size]) => n + tarEntrySize(name, size), TAR_END))
})
test('packaging overhead: content <= 1 GB desktop always fits the 1 GiB safety net, even at 10,000 files with the longest names', () => {
  const pol = policy(false, false)
  const pathWorst = worstPerFile('a'.repeat(1024))
  assert.ok(TAR_MAX_ENTRIES * pathWorst + TAR_END <= pol.hard - pol.content, 'margin ' + (pol.hard - pol.content))
})
test('mobile packing cap: margin equals the maximum tar overhead of 10,000 files measured with the real packer', async () => {
  const pol = policy(true, false)
  assert.equal(MOBILE_TAR_OVERHEAD_MAX, 30711024)
  assert.equal(pol.hard - pol.content, MOBILE_TAR_OVERHEAD_MAX)
  assert.equal(pol.hard, 280711024)
  // real packer: 10,000 one-byte files with 1,024-byte non-ASCII paths = the content-independent maximum overhead
  const paths = Array.from({ length: 10000 }, (_, i) => '檔'.repeat(340) + String(i).padStart(4, '0'))
  const tiny = (await packTarEntries(paths.map(path => ({ path, data: new Uint8Array(1) })))).byteLength
  assert.equal(tiny - 10000, MOBILE_TAR_OVERHEAD_MAX)
})

test('mobile: 6,000 non-ASCII-named files with exactly 250 MB of content pass the internal packing cap', async () => {
  const pol = policy(true, false), n = 6000
  const sizes = Array.from({ length: n }, (_, i) => (i === n - 1 ? 250e6 - (n - 1) : 1))
  const entries = sizes.map((size, i) => ({ path: '資料夾/檔案-' + i + '.bin', data: new Uint8Array(size) }))
  assert.equal(sizes.reduce((a, b) => a + b, 0), 250e6)
  const packed = (await packTarEntries(entries)).byteLength
  assert.ok(packed <= pol.hard, 'packed ' + packed + ' cap ' + pol.hard)
  assert.ok(packed > 250 * MiB, 'this is the case the old 250 MiB cap rejected: packed ' + packed)
})

test('mobile worst case: 10,000 files with maximum-length (1,024-byte) non-ASCII paths and 250 MB of content pass the internal packing cap', async () => {
  const pol = policy(true, false), n = 10000
  const paths = Array.from({ length: n }, (_, i) => '檔'.repeat(340) + String(i).padStart(4, '0'))
  for (const p of paths) assert.equal(new TextEncoder().encode(p).length, 1024)
  const sizes = Array.from({ length: n }, (_, i) => (i === n - 1 ? 250e6 - (n - 1) : 1))
  const packed = (await packTarEntries(sizes.map((size, i) => ({ path: paths[i], data: new Uint8Array(size) })))).byteLength
  assert.equal(sizes.reduce((a, b) => a + b, 0), 250e6)
  assert.ok(packed <= pol.hard, 'packed ' + packed + ' cap ' + pol.hard)
  // and the estimate used by the preflight agrees with the real packer for these paths
  assert.equal(packed, sizes.reduce((t, size, i) => t + tarEntrySize(paths[i], size), TAR_END))
})

test('mobile: content above 250,000,000 B is still rejected by the content check, and 10,001 files exceed the file-count limit', () => {
  const pol = policy(true, false)
  assert.ok(!(250e6 + 1 <= pol.content))
  assert.equal(MAX_FILES, TAR_MAX_ENTRIES)
  assert.ok(10001 > MAX_FILES)
})

test('many small files: 10,000 files of ASCII names that sum to exactly 1 GB pass the internal net (tar overhead cannot reject <= 1 GB content)', () => {
  const pol = policy(false, false), n = 10000, each = 1e9 / n // 100,000 B each, sum exactly 1e9
  const files = Array.from({ length: n }, (_, i) => ({ name: 'folder/file-' + i + '.dat', size: each }))
  assert.equal(files.reduce((s, f) => s + f.size, 0), 1e9)
  assert.ok(accepts(1e9, pol)); assert.ok(packedFits(files, pol))
})

test('file-count limit: the message key limitCount exists in all 5 locales with {count} and {limit}, and MAX_FILES equals the tar entry limit', async () => {
  const { readFileSync } = await import('node:fs')
  const rows = readFileSync(new URL('../app/src/words.js', import.meta.url), 'utf8').split('\n').filter(l => l.startsWith('limitCount|'))
  assert.equal(rows.length, 1)
  const cols = rows[0].split('|')
  assert.equal(cols.length, 6)
  for (const c of cols.slice(1)) { assert.ok(c.includes('{count}') && c.includes('{limit}'), c) }
  assert.equal(cols[1], '已選 {count} 個檔案，超過單次上限 {limit} 個檔案。請減少檔案數量後再試一次。')
  assert.equal(MAX_FILES, TAR_MAX_ENTRIES)
  // the worker reports the count limit on every device (no mobile-only switch left)
  const worker = readFileSync(new URL('../app/src/worker.js', import.meta.url), 'utf8')
  assert.ok(worker.includes("if(files.length>MAX_FILES) throw Error('count')"))
  assert.ok(!worker.includes('maxFiles'))
})
