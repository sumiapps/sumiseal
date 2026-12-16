import test from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { appendFileSync, copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync, mkdtempSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { fileURLToPath } from 'node:url'
import { checkPublicKey, keyId, checkSignatureText, resolveMinisign2 } from '../tools/minisign2.mjs'

// the offline decryptor signature moved from minisign 0.12 Ed25519 (RW keys, .minisig)
// to minisign 2.0 SLH-DSA (U0 keys, .minisig2). Every test here runs the real minisign binaries.
const root = fileURLToPath(new URL('..', import.meta.url))
const dist = join(root, 'app/dist')
const tmp = mkdtempSync(join(tmpdir(), 'u12minisign2-')) // unique per run, was fixed /tmp/u12minisign2
const M2 = process.env.SUMISEAL_MINISIGN2 || 'minisign2'
const M012 = process.env.SUMISEAL_MINISIGN012 || 'minisign-0.12'
const version = bin => { const r = spawnSync(bin, ['-v'], { encoding: 'utf8' }); return r.status === 0 ? r.stdout.trim() : null }
const has2 = /^minisign 2\./.test(version(M2) || '')
const has012 = /^minisign 0\./.test(version(M012) || '')
const skip2 = !has2 && M2 + ' (minisign 2.x) is not installed; skipping'
const skip012 = (!has012 || !has2) && 'minisign 0.12 (' + M012 + ') or minisign 2.x is not installed; skipping'
const run = (bin, args) => spawnSync(bin, args, { cwd: tmp, encoding: 'utf8' })
const show = r => 'exit=' + r.status + ' stdout=' + JSON.stringify(r.stdout) + ' stderr=' + JSON.stringify(r.stderr)
const signing = JSON.parse(readFileSync(join(root, 'app/signing.json'), 'utf8'))
const TEST_PUB = 'U0whQdZJvTh0HSTAVKgGhfLDLwGcGO80dCkM36hdbnZgawQ+1sX0RRTb'
const PROD_PUB = 'U0x5sfpbVVaTRL24QevQYiupGIbA54Zo/V7kbC40eUSdE+zJJu3Sg30W'
const ED_PUB = 'RWQ2OtKc+mnJ7I4EGWTlsoe+xY6OWm6lcUoOFZhTlmKwkIbULXFS0SAA'

function fresh() { rmSync(tmp, { recursive: true, force: true }); mkdirSync(tmp, { recursive: true }) }
// Copy the built decryptor, its signature and the published public key into tmp, so tampering never touches app/dist.
function copyDist() {
  fresh()
  for (const f of ['sumi-decryptor-v1.html', 'sumi-decryptor-v1.html.minisig2', 'minisign.pub']) copyFileSync(join(dist, f), join(tmp, f))
}
const verify = (bin = M2, pub = 'minisign.pub', sig = 'sumi-decryptor-v1.html.minisig2') =>
  run(bin, ['-V', '-p', pub, '-x', sig, '-m', 'sumi-decryptor-v1.html'])
// Flip one base64 character at position i of line n (0-based) of the signature file.
function tamperLine(n, i) {
  const lines = readFileSync(join(tmp, 'sumi-decryptor-v1.html.minisig2'), 'utf8').split('\n')
  const c = lines[n][i]
  lines[n] = lines[n].slice(0, i) + (c === 'A' ? 'B' : 'A') + lines[n].slice(i + 1)
  writeFileSync(join(tmp, 'sumi-decryptor-v1.html.minisig2'), lines.join('\n'))
}

test.after(() => rmSync(tmp, { recursive: true, force: true }))

test('minisign 2 key check: the TEST and production SLH-DSA public keys are accepted, with the key ids minisign prints', () => {
  assert.equal(checkPublicKey(TEST_PUB), null)
  assert.equal(checkPublicKey(PROD_PUB), null)
  assert.equal(keyId(TEST_PUB), '1D7438BD49D64121')
  assert.equal(keyId(PROD_PUB), '449356555BFAB179')
})

test('minisign 2 key check: an Ed25519 (RW) key is rejected as the wrong key type', () => {
  assert.match(checkPublicKey(ED_PUB), /wrong key type: Ed25519 \(minisign 0\.12\) key, need minisign 2\.0 SLH-DSA key/)
})

test('minisign 2 key check: malformed U0 keys are rejected (bad length, bad charset, does not decode to "SL")', () => {
  for (const bad of ['', 'U0', TEST_PUB + 'A', TEST_PUB.slice(0, -1) + '=', 'U0' + 'A'.repeat(54), undefined])
    assert.notEqual(checkPublicKey(bad), null, String(bad))
})

test('minisign 2 signature check: an Ed25519 .minisig is rejected, an SLH-DSA .minisig2 text is accepted', () => {
  assert.match(checkSignatureText('untrusted comment: x\nRUQ2OtKc+mnJ7I4E\ntrusted comment: t\nabc\n'), /Ed25519.*minisign 0\.12|\.minisig2/)
  assert.equal(checkSignatureText('untrusted comment: x\nU0whQdZJvTh0HSTA\ntrusted comment: t\nabc\n'), null)
})

test('minisign 2 binary check: a minisign older than 2.0 is refused with a clear message', { skip: !has012 && M012 + ' not installed; skipping' }, () => {
  assert.throws(() => resolveMinisign2({ SUMISEAL_MINISIGN2: M012 }), /minisign 2\.0 or later is required.*0\.12/s)
})

test('minisign 2 binary check: minisign 2.x resolves', { skip: skip2 }, () => {
  assert.equal(resolveMinisign2({ SUMISEAL_MINISIGN2: M2 }), M2)
})

test('minisign 2 (a): a throw-away SLH-DSA key signs a copy of the decryptor and minisign 2 verifies it', { skip: skip2 }, () => {
  fresh()
  copyFileSync(join(root, 'offline-decryptor/sumi-decryptor-v1.html'), join(tmp, 'sumi-decryptor-v1.html'))
  assert.equal(run(M2, ['-G', '-W', '-f', '-p', 'tk.pub', '-s', 'tk.sec']).status, 0)
  assert.match(readFileSync(join(tmp, 'tk.pub'), 'utf8').split('\n')[1], /^U0/)
  const s = run(M2, ['-S', '-s', 'tk.sec', '-m', 'sumi-decryptor-v1.html', '-x', 'sumi-decryptor-v1.html.minisig2', '-t', 'throw-away'])
  assert.equal(s.status, 0, show(s))
  const r = verify(M2, 'tk.pub')
  assert.equal(r.status, 0, show(r))
  assert.match(r.stdout, /Signature and comment signature verified/)
})

test('minisign 2 (b): app/dist .minisig2 verifies with app/dist/minisign.pub, which is the signing.json active key (TEST or prod)', { skip: skip2 }, () => {
  assert.ok(existsSync(join(dist, 'sumi-decryptor-v1.html.minisig2')), 'run "npm run build:preview" first')
  assert.equal(existsSync(join(dist, 'sumi-decryptor-v1.html.minisig')), false, 'no Ed25519 .minisig in dist')
  const pubLines = readFileSync(join(dist, 'minisign.pub'), 'utf8').split('\n')
  const activePub = signing.keyKind === 'prod' ? signing.prodPublicKey : signing.testPublicKey
  const activeId = signing.keyKind === 'prod' ? '449356555BFAB179' : '1D7438BD49D64121'
  assert.equal(pubLines[1], activePub)
  assert.equal(signing.testPublicKey, TEST_PUB)
  assert.match(pubLines[0], new RegExp('^untrusted comment: minisign2 public key ' + activeId + '\\b'))
  copyDist()
  const r = verify()
  assert.equal(r.status, 0, show(r))
  const sha = createHash('sha256').update(readFileSync(join(dist, 'sumi-decryptor-v1.html'))).digest('hex')
  assert.match(r.stdout, new RegExp('sha256:' + sha))
  assert.equal(readFileSync(join(dist, 'sumi-decryptor-v1.html.sha256'), 'utf8'), sha + '  sumi-decryptor-v1.html\n')
})

test('minisign 2 (c): a decryptor with one byte appended fails verification', { skip: skip2 }, () => {
  copyDist()
  appendFileSync(join(tmp, 'sumi-decryptor-v1.html'), ' ')
  const r = verify()
  assert.notEqual(r.status, 0, show(r))
})

test('minisign 2 (c): one changed character in the signature line (after the key id) fails verification', { skip: skip2 }, () => {
  copyDist()
  tamperLine(1, 200)
  const r = verify()
  assert.notEqual(r.status, 0, show(r))
})

// minisign 2.0.1 SLH-DSA signature files have 3 lines (no separate line-4 global signature as in 0.12 Ed25519):
// the line-2 signature also covers the trusted comment. So "tampering the trusted-comment signature" here means
// changing the trusted comment itself, and separately appending a forged line 4.
test('minisign 2 (c): the .minisig2 has 3 lines; a changed trusted comment fails verification', { skip: skip2 }, () => {
  copyDist()
  const lines = readFileSync(join(tmp, 'sumi-decryptor-v1.html.minisig2'), 'utf8').split('\n')
  assert.deepEqual([lines.length, lines[3]], [4, ''], 'untrusted comment, signature, trusted comment, final newline')
  assert.match(lines[2], /^trusted comment: /)
  const i = lines[2].indexOf('sha256:') + 7
  lines[2] = lines[2].slice(0, i) + (lines[2][i] === '0' ? '1' : '0') + lines[2].slice(i + 1)
  writeFileSync(join(tmp, 'sumi-decryptor-v1.html.minisig2'), lines.join('\n'))
  const r = verify()
  assert.notEqual(r.status, 0, show(r))
})

test('minisign 2 (c): a changed character in the signature line near its end (the trusted-comment part) fails verification', { skip: skip2 }, () => {
  copyDist()
  const len = readFileSync(join(tmp, 'sumi-decryptor-v1.html.minisig2'), 'utf8').split('\n')[1].length
  tamperLine(1, len - 40)
  const r = verify()
  assert.notEqual(r.status, 0, show(r))
})

test('minisign 2 (d): minisign 0.12 cannot verify the U0 key + .minisig2 ("Unsupported signature algorithm")', { skip: skip012 }, () => {
  copyDist()
  const r = verify(M012)
  assert.notEqual(r.status, 0, show(r))
  assert.ok((r.stdout + r.stderr).includes('Unsupported signature algorithm'), show(r))
})

test('minisign 2 (e): minisign 2 verifying the .minisig2 with an Ed25519 key fails', { skip: skip2 }, () => {
  copyDist()
  assert.equal(run(M2, ['-G', '-E', '-W', '-f', '-p', 'ed.pub', '-s', 'ed.sec']).status, 0)
  assert.match(readFileSync(join(tmp, 'ed.pub'), 'utf8').split('\n')[1], /^RW/)
  const r = verify(M2, 'ed.pub')
  assert.notEqual(r.status, 0, show(r))
  assert.match(r.stderr, /SLH-DSA signature, but the public key is an Ed25519 key/, show(r))
})
process.on('exit', () => rmSync(tmp, { recursive: true, force: true })) // cleanup
