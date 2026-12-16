// download names carry local date + time to the second; same-second repeats in one page session get -2, -3 before the extension.
import test from 'node:test'
import assert from 'node:assert/strict'
import { localDateTimeStamp, createNamer } from '../app/src/datestamp.js'

function fakeStorage() {
  const m = new Map()
  return { getItem: k => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, String(v)), removeItem: k => m.delete(k) }
}

test('download names: localDateTimeStamp: local time, zero padded, YYYYMMDD-HHMMSS', () => {
  assert.equal(localDateTimeStamp(new Date(2026, 11, 15, 18, 15, 30)), '20261215-181530')
  assert.equal(localDateTimeStamp(new Date(2026, 0, 5, 0, 0, 7)), '20260105-000007')
})

test('download names: same-second collision: suffix goes before the extension, extension unchanged', () => {
  globalThis.sessionStorage = fakeStorage()
  const fixed = new Date(2026, 11, 15, 18, 15, 30)
  const next = createNamer(() => fixed)
  assert.equal(next('sumisealed', '.senc'), 'sumisealed-20261215-181530.senc')
  assert.equal(next('sumisealed', '.senc'), 'sumisealed-20261215-181530-2.senc')
  assert.equal(next('sumisealed', '.senc'), 'sumisealed-20261215-181530-3.senc')
  // other downloads: same rule, own prefix, correct extension
  assert.equal(next('private', '.sumisecret'), 'private-20261215-181530.sumisecret')
  assert.equal(next('private', '.sumisecret'), 'private-20261215-181530-2.sumisecret')
  assert.equal(next('recovery', '.sumikey'), 'recovery-20261215-181530.sumikey')
  assert.equal(next('recipient', '.sumipub'), 'recipient-20261215-181530.sumipub')
  assert.equal(next('recipient', '.sumipub'), 'recipient-20261215-181530-2.sumipub')
})

test('download names: collision memory survives a reload within the same tab session (sessionStorage)', () => {
  globalThis.sessionStorage = fakeStorage()
  const fixed = new Date(2026, 11, 15, 18, 15, 30)
  assert.equal(createNamer(() => fixed)('sumisealed', '.senc'), 'sumisealed-20261215-181530.senc')
  // reload: new namer instance, same sessionStorage
  assert.equal(createNamer(() => fixed)('sumisealed', '.senc'), 'sumisealed-20261215-181530-2.senc')
  // next second: no suffix
  const later = new Date(2026, 11, 15, 18, 15, 31)
  assert.equal(createNamer(() => later)('sumisealed', '.senc'), 'sumisealed-20261215-181531.senc')
})

test('download names: works without sessionStorage (falls back to memory)', () => {
  delete globalThis.sessionStorage
  const fixed = new Date(2026, 11, 15, 18, 15, 30)
  const next = createNamer(() => fixed)
  assert.equal(next('sumisealed', '.senc'), 'sumisealed-20261215-181530.senc')
  assert.equal(next('sumisealed', '.senc'), 'sumisealed-20261215-181530-2.senc')
})

test('download names: source: site no longer uses date-only or fixed key download names', async () => {
  const { readFileSync } = await import('node:fs')
  const src = readFileSync(new URL('../app/src/client.js', import.meta.url), 'utf8')
  for (const old of ["'sealed-'+localDateStamp()", "'private.sumisecret'", "'recovery.sumikey'", "'recipient.sumipub'"]) assert.ok(!src.includes(old), old)
  const dist = readFileSync(new URL('../app/dist/client.js', import.meta.url), 'utf8')
  for (const old of ['"private.sumisecret"', '"recovery.sumikey"', '"recipient.sumipub"']) assert.ok(!dist.includes(old), 'dist ' + old)
})
