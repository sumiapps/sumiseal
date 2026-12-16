import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, writeFileSync, mkdirSync, rmSync, mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  FLAG_RAW_STREAM,
  MAGIC_BYTES,
  SLOT_ARGON2ID,
  SLOT_LEN_ARGON2ID,
  SUITE_ID_V1,
  SumiLimitError,
  concatBytes,
  uint16BE,
  uint32BE,
} from '../core/index.js'
import { validateArgon2Params } from '../core/kdf.js'
import { launchChromium } from './e2e/chromium.mjs'

// format-invalid KDF parameters are reported as an invalid header, never as "use a computer".
// Only a header that passes every format rule but needs more memory than the mobile limit gets ERR_KDF_MOBILE_MEMORY.
const root = fileURLToPath(new URL('..', import.meta.url))
const d = mkdtempSync(join(tmpdir(), 'u115kdf-')) // unique per run, was fixed /tmp/u115kdf
const distDecryptor = join(root, 'app/dist/sumi-decryptor-v1.html')
const skip = !existsSync(distDecryptor) && 'app/dist not built'
const url = 'file://' + distDecryptor
const MOBILE_KDF = '這個檔案解密需要的記憶體超過手機版上限，請改用電腦開啟。'
const INVALID = '標頭無效或超過限制'
let browser = null

const code = (fn) => { try { fn(); return 'ok' } catch (e) { assert.ok(e instanceof SumiLimitError, String(e)); return e.code } }

test('KDF order: with mobilePolicy the format rules are checked before the mobile memory limit', () => {
  const mobile = { mobilePolicy: true }
  assert.equal(code(() => validateArgon2Params(2 ** 31 - 1, 3, 4, mobile)), 'ERR_KDF_MEMORY_LIMIT')
  assert.equal(code(() => validateArgon2Params(1048576, 10, 4, mobile)), 'ERR_KDF_PRODUCT_LIMIT')
  assert.equal(code(() => validateArgon2Params(65536, 99, 4, mobile)), 'ERR_KDF_TIME_LIMIT')
  assert.equal(code(() => validateArgon2Params(262144, 3, 4, mobile)), 'ERR_KDF_MOBILE_MEMORY')
  assert.equal(code(() => validateArgon2Params(65536, 3, 4, mobile)), 'ok')
})

test('KDF order: without mobilePolicy the same values keep their format codes and 256 MiB is accepted', () => {
  assert.equal(code(() => validateArgon2Params(2 ** 31 - 1, 3, 4)), 'ERR_KDF_MEMORY_LIMIT')
  assert.equal(code(() => validateArgon2Params(1048576, 10, 4)), 'ERR_KDF_PRODUCT_LIMIT')
  assert.equal(code(() => validateArgon2Params(65536, 99, 4)), 'ERR_KDF_TIME_LIMIT')
  assert.equal(code(() => validateArgon2Params(262144, 3, 4)), 'ok')
})

function header(mKiB, t) {
  const slot = concatBytes(
    new Uint8Array([SLOT_ARGON2ID]), uint16BE(SLOT_LEN_ARGON2ID), new Uint8Array(16),
    uint32BE(mKiB), uint16BE(t), new Uint8Array([4]), new Uint8Array(60),
  )
  return concatBytes(
    MAGIC_BYTES, new Uint8Array([SUITE_ID_V1, FLAG_RAW_STREAM]), new Uint8Array(32),
    uint32BE(1 + slot.byteLength), new Uint8Array([1]), slot, new Uint8Array(32),
  )
}

test('KDF order: setup (hand-built password headers)', { skip }, () => {
  rmSync(d, { recursive: true, force: true }); mkdirSync(d, { recursive: true })
  writeFileSync(d + '/m-max.senc', header(2 ** 31 - 1, 3))
  writeFileSync(d + '/m-product.senc', header(1048576, 10))
  writeFileSync(d + '/m-256.senc', header(262144, 3))
})

async function open(mobile, file) {
  browser ??= await launchChromium()
  const ctx = await browser.newContext(mobile ? { viewport: { width: 390, height: 844 }, hasTouch: true, isMobile: true } : { viewport: { width: 1280, height: 900 } })
  const pg = await ctx.newPage()
  await pg.goto(url); await pg.waitForSelector('#senc-file-input', { state: 'attached' }); await pg.waitForTimeout(600)
  await pg.setInputFiles('#senc-file-input', d + '/' + file); await pg.waitForTimeout(1500)
  const r = await pg.evaluate(() => ({
    mode: document.getElementById('selected-file-mode')?.textContent ?? '',
    err: document.getElementById('error-banner').hidden ? '' : document.getElementById('error-banner').textContent,
  }))
  await ctx.close()
  return r
}

for (const [file, pattern] of [['m-max.senc', /Argon2id 記憶體需求/], ['m-product.senc', /算力乘積/]]) {
  test('KDF order: mobile + format-invalid header ' + file + ' shows the invalid-header state, not the mobile message', { skip }, async () => {
    const r = await open(true, file)
    assert.equal(r.mode, INVALID)
    assert.match(r.err, pattern)
    assert.notEqual(r.err, MOBILE_KDF)
  })
  test('KDF order: desktop + format-invalid header ' + file + ' shows the invalid-header state', { skip }, async () => {
    const r = await open(false, file)
    assert.equal(r.mode, INVALID)
    assert.match(r.err, pattern)
  })
}

test('KDF order: mobile + valid 256 MiB header still shows only the mobile message', { skip }, async () => {
  const r = await open(true, 'm-256.senc')
  assert.equal(r.err, MOBILE_KDF)
  assert.equal(r.mode, '')
})

test('KDF order: desktop + valid 256 MiB header is accepted', { skip }, async () => {
  const r = await open(false, 'm-256.senc')
  assert.equal(r.err, '')
  assert.match(r.mode, /256 MiB/)
})

test('KDF order: cleanup', { skip }, async () => {
  if (browser) await browser.close()
  rmSync(d, { recursive: true, force: true })
})
process.on('exit', () => rmSync(d, { recursive: true, force: true })) // cleanup
