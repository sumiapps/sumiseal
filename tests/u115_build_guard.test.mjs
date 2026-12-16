import test from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync, execFileSync } from 'node:child_process'
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync, mkdtempSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { join } from 'node:path'
import { tmpdir } from 'node:os'

// minisign 2.0 SLH-DSA: a production build (no --preview) never leaves a dist that carries the TEST
// public key or lacks sumi-decryptor-v1.html.minisig2 / minisign.pub / sumi-decryptor-v1.html.sha256.
// Every build here runs in an isolated temp COPY of the project, so the real app/dist is never touched.
// The only signing keys used are throw-away minisign 2 keys (SLH-DSA, plus Ed25519 ones for the rejection cases)
// generated inside the temp dir.
const root = fileURLToPath(new URL('..', import.meta.url))
const tmp = mkdtempSync(join(tmpdir(), 'u115build-')) // unique per run, was fixed /tmp/u115build
const proj = join(tmp, 'proj')
const dist = join(proj, 'app/dist')
const ARTEFACTS = ['sumi-decryptor-v1.html.minisig2', 'minisign.pub', 'sumi-decryptor-v1.html.sha256']
const M2 = process.env.SUMISEAL_MINISIGN2 || 'minisign2'
const M012 = process.env.SUMISEAL_MINISIGN012 || 'minisign-0.12'
const hasMinisign = /^minisign 2\./.test(spawnSync(M2, ['-v'], { encoding: 'utf8' }).stdout || '')
const SKIP = !hasMinisign && M2 + ' (minisign 2.x) is not installed; skipping throw-away key test'
const original = JSON.parse(readFileSync(join(root, 'app/signing.json'), 'utf8'))

function freshCopy() {
  rmSync(tmp, { recursive: true, force: true }); mkdirSync(proj, { recursive: true })
  for (const dir of ['app', 'core', 'offline-decryptor', 'tools'])
    cpSync(join(root, dir), join(proj, dir), { recursive: true, filter: src => !src.startsWith(join(root, 'app/dist')) })
  cpSync(join(root, 'package.json'), join(proj, 'package.json'))
  symlinkSync(join(root, 'node_modules'), join(proj, 'node_modules'))
}
function setSigning(patch) {
  writeFileSync(join(proj, 'app/signing.json'), JSON.stringify({ ...original, ...patch }, null, 2))
}
// Clean env: no inherited signature paths or secret; extra holds per-test env.
function build(args = [], extra = {}) {
  const env = { ...process.env, SUMISEAL_MINISIGN2: M2 }
  for (const k of ['SUMISEAL_MINISIG', 'SUMISEAL_MINISIG2', 'SUMISEAL_MINISIGN_SECRET']) delete env[k]
  return spawnSync(process.execPath, ['app/build.mjs', ...args], { cwd: proj, env: { ...env, ...extra }, encoding: 'utf8' })
}
function throwawayKey(name = 'tk', ...flags) {
  execFileSync(M2, ['-G', '-W', ...flags, '-p', join(tmp, name + '.pub'), '-s', join(tmp, name + '.sec'), '-f'], { stdio: 'ignore' })
  return readFileSync(join(tmp, name + '.pub'), 'utf8').trim().split('\n').pop()
}
function sign(file, out, name = 'tk') {
  execFileSync(M2, ['-S', '-s', join(tmp, name + '.sec'), '-m', file, '-x', out], { stdio: 'ignore' })
  return out
}
// The decryptor app/build.mjs will publish (same deterministic build), signed the way the publisher does.
function signedDecryptor(name = 'tk', out = join(tmp, 'decryptor.minisig2')) {
  execFileSync(process.execPath, ['offline-decryptor/build.mjs'], { cwd: proj, stdio: 'ignore' })
  return sign(join(proj, 'offline-decryptor/sumi-decryptor-v1.html'), out, name)
}
const noDist = () => assert.equal(existsSync(join(dist, 'index.html')), false, 'no dist left behind')

test.after(() => rmSync(tmp, { recursive: true, force: true }))

test('build guard: prod build with keyKind "test" fails before touching app/dist', () => {
  freshCopy()
  setSigning({ keyKind: 'test' })  // the repo signing.json is prod
  mkdirSync(dist, { recursive: true }); writeFileSync(join(dist, 'marker.txt'), 'old')
  const r = build()
  assert.notEqual(r.status, 0)
  assert.match(r.stderr, /keyKind/)
  assert.equal(existsSync(join(dist, 'index.html')), false)
  assert.equal(readFileSync(join(dist, 'marker.txt'), 'utf8'), 'old', 'dist untouched')
})

test('build guard: prod build with keyKind "prod" and an empty prodPublicKey fails, no dist', () => {
  freshCopy(); setSigning({ keyKind: 'prod', prodPublicKey: '' })
  const r = build()
  assert.notEqual(r.status, 0)
  noDist()
})

test('build guard: prod build with prodPublicKey equal to the TEST public key fails, no dist', () => {
  freshCopy(); setSigning({ keyKind: 'prod', prodPublicKey: original.testPublicKey })
  const r = build()
  assert.notEqual(r.status, 0)
  noDist()
})

test('build guard: prod build with a valid prod key but no --minisig2 fails and leaves no dist', { skip: SKIP }, () => {
  freshCopy()
  setSigning({ keyKind: 'prod', prodPublicKey: throwawayKey() })
  const r = build()
  assert.notEqual(r.status, 0)
  noDist()
  for (const f of ['sumi-decryptor-v1.html', ...ARTEFACTS]) assert.equal(existsSync(join(dist, f)), false, f)
})

test('build guard: prod build with a signature that does not match the built file fails and leaves no dist', { skip: SKIP }, () => {
  freshCopy()
  setSigning({ keyKind: 'prod', prodPublicKey: throwawayKey() })
  writeFileSync(join(tmp, 'other.txt'), 'not the decryptor')
  const r = build(['--minisig2', sign(join(tmp, 'other.txt'), join(tmp, 'bad.minisig2'))])
  assert.notEqual(r.status, 0)
  noDist()
})

test('build guard: prod build with a valid prod key and a matching --minisig2 succeeds and publishes the 3 files', { skip: SKIP }, () => {
  freshCopy()
  const pub = throwawayKey()
  setSigning({ keyKind: 'prod', prodPublicKey: pub })
  const r = build(['--minisig2', signedDecryptor()])
  assert.equal(r.status, 0, r.stderr)
  assert.equal(existsSync(join(dist, 'index.html')), true)
  for (const f of ARTEFACTS) assert.equal(existsSync(join(dist, f)), true, f)
  assert.equal(existsSync(join(dist, 'sumi-decryptor-v1.html.minisig')), false, 'no .minisig in a finished dist')
  const published = readFileSync(join(dist, 'minisign.pub'), 'utf8')
  assert.match(published, /^untrusted comment: minisign2 public key [0-9A-F]{16}\n/)
  assert.equal(published.split('\n')[1], pub)
  assert.ok(!published.includes(original.testPublicKey))
  const v = spawnSync(M2, ['-V', '-p', join(dist, 'minisign.pub'), '-x', join(dist, 'sumi-decryptor-v1.html.minisig2'), '-m', join(dist, 'sumi-decryptor-v1.html')], { encoding: 'utf8' })
  assert.equal(v.status, 0, v.stderr)
})

test('build guard: the signature can also come from SUMISEAL_MINISIG2', { skip: SKIP }, () => {
  freshCopy()
  setSigning({ keyKind: 'prod', prodPublicKey: throwawayKey() })
  const r = build([], { SUMISEAL_MINISIG2: signedDecryptor() })
  assert.equal(r.status, 0, r.stderr)
  assert.equal(existsSync(join(dist, 'sumi-decryptor-v1.html.minisig2')), true)
})

test('build guard: prodPublicKey that is an Ed25519 (RW) key fails with "wrong key type", no dist', { skip: SKIP }, () => {
  freshCopy()
  const ed = throwawayKey('ed', '-E')
  assert.match(ed, /^RW/)
  setSigning({ keyKind: 'prod', prodPublicKey: ed })
  const r = build(['--minisig2', signedDecryptor('ed', join(tmp, 'ed.minisig2'))])
  assert.notEqual(r.status, 0)
  assert.match(r.stderr, /wrong key type: Ed25519 \(minisign 0\.12\) key, need minisign 2\.0 SLH-DSA key/)
  noDist()
})

test('build guard: testPublicKey that is an Ed25519 (RW) key fails the prod build too', { skip: SKIP }, () => {
  freshCopy()
  setSigning({ keyKind: 'prod', prodPublicKey: throwawayKey(), testPublicKey: throwawayKey('ed', '-E') })
  const r = build(['--minisig2', signedDecryptor()])
  assert.notEqual(r.status, 0)
  assert.match(r.stderr, /testPublicKey.*wrong key type/)
  noDist()
})

test('build guard: an Ed25519 .minisig supplied via --minisig2 fails with a clear message, no dist', { skip: SKIP }, () => {
  freshCopy()
  setSigning({ keyKind: 'prod', prodPublicKey: throwawayKey() })
  throwawayKey('ed', '-E')
  const r = build(['--minisig2', signedDecryptor('ed', join(tmp, 'ed.minisig'))])
  assert.notEqual(r.status, 0)
  assert.match(r.stderr, /Ed25519/)
  assert.match(r.stderr, /\.minisig2/)
  noDist()
})

test('build guard: the retired --minisig flag fails and points to --minisig2, no dist', { skip: SKIP }, () => {
  freshCopy()
  setSigning({ keyKind: 'prod', prodPublicKey: throwawayKey() })
  const r = build(['--minisig', signedDecryptor()])
  assert.notEqual(r.status, 0)
  assert.match(r.stderr, /--minisig2/)
  noDist()
})

test('build guard: the retired SUMISEAL_MINISIG env fails and points to --minisig2, no dist', { skip: SKIP }, () => {
  freshCopy()
  setSigning({ keyKind: 'prod', prodPublicKey: throwawayKey() })
  const r = build([], { SUMISEAL_MINISIG: signedDecryptor() })
  assert.notEqual(r.status, 0)
  assert.match(r.stderr, /--minisig2/)
  noDist()
})

test('build guard: a minisign older than 2.0 is refused, no dist', { skip: (SKIP || spawnSync(M012, ['-v']).status !== 0) && 'minisign 2.x or ' + M012 + ' missing; skipping' }, () => {
  freshCopy()
  setSigning({ keyKind: 'prod', prodPublicKey: throwawayKey() })
  const r = build(['--minisig2', signedDecryptor()], { SUMISEAL_MINISIGN2: M012 })
  assert.notEqual(r.status, 0)
  assert.match(r.stderr, /minisign 2\.0 or later is required/)
  noDist()
})

test('build guard: preview build with the TEST key still succeeds', () => {
  freshCopy()
  setSigning({ keyKind: 'test' })
  const r = build(['--preview'])
  assert.equal(r.status, 0, r.stderr)
  assert.match(readFileSync(join(dist, 'index.html'), 'utf8'), /noindex/)
  assert.equal(existsSync(join(dist, 'sumi-decryptor-v1.html')), true)
})

test('preview signing: writes .minisig2 + minisign.pub (minisign2 header) + .sha256 and removes a stale .minisig', { skip: SKIP }, () => {
  freshCopy()
  const pub = throwawayKey()
  setSigning({ keyKind: 'test', testPublicKey: pub })  // preview signing with the TEST key
  assert.equal(build(['--preview']).status, 0)
  writeFileSync(join(dist, 'sumi-decryptor-v1.html.minisig'), 'stale')
  const r = spawnSync(process.execPath, ['tools/sign_decryptor.mjs', '--preview'], { cwd: proj, encoding: 'utf8',
    env: { ...process.env, SUMISEAL_MINISIGN2: M2, SUMISEAL_MINISIGN_SECRET: join(tmp, 'tk.sec') } })
  assert.equal(r.status, 0, r.stderr)
  for (const f of ARTEFACTS) assert.equal(existsSync(join(dist, f)), true, f)
  assert.equal(existsSync(join(dist, 'sumi-decryptor-v1.html.minisig')), false, 'stale .minisig removed')
  const lines = readFileSync(join(dist, 'minisign.pub'), 'utf8').split('\n')
  assert.match(lines[0], /^untrusted comment: minisign2 public key [0-9A-F]{16} - TEST KEY, not for production$/)
  assert.equal(lines[1], pub)
  const sig = readFileSync(join(dist, 'sumi-decryptor-v1.html.minisig2'), 'utf8').split('\n')
  assert.match(sig[1], /^U0/)
  assert.match(sig[2], /^trusted comment: TEST KEY - not for production \| file:sumi-decryptor-v1\.html \| sha256:[0-9a-f]{64}$/)
})
process.on('exit', () => rmSync(tmp, { recursive: true, force: true })) // cleanup
