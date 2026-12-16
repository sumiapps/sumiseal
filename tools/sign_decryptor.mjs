// minisign 2.0 (SLH-DSA) step for the offline decryptor. Runs after the site build.
//
// Output in app/dist: sumi-decryptor-v1.html.minisig2, minisign.pub, sumi-decryptor-v1.html.sha256.
// Preview (--preview): signs with the TEST key (preview only).
// Production: NEVER signs. The signing private key is not stored on the website or any server.
//   The publisher signs the built file with minisign 2.0 and publishes sumi-decryptor-v1.html.minisig2.
//   Supply it with --minisig2 <path> or SUMISEAL_MINISIG2=<path>. This step verifies it with minisign 2.0 against the
//   configured public key and the exact built file, and refuses (non-zero exit, signature not published) on any mismatch.
//
// Usage:
//   node tools/sign_decryptor.mjs --preview
//   node tools/sign_decryptor.mjs --minisig2 /path/to/sumi-decryptor-v1.html.minisig2
// Env: SUMISEAL_MINISIGN2 (minisign 2.x binary), SUMISEAL_MINISIGN_SECRET (TEST secret key, preview only).
import { readFileSync, writeFileSync, existsSync, rmSync, copyFileSync } from 'node:fs'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { resolve } from 'node:path'
import { checkPublicKey, checkSignatureText, publicKeyFile, resolveMinisign2, SIGNATURE_FILE, PUBLIC_KEY_FILE } from './minisign2.mjs'

const args = process.argv.slice(2)
const preview = args.includes('--preview')
const root = resolve(import.meta.dirname, '..')
const dist = resolve(root, 'app/dist')
const cfg = JSON.parse(readFileSync(resolve(root, 'app/signing.json'), 'utf8'))
const fail = m => { console.error('SIGN/VERIFY FAILED: ' + m); process.exit(1) }

if (args.includes('--minisig') || process.env.SUMISEAL_MINISIG) fail('--minisig / SUMISEAL_MINISIG (minisign 0.12 Ed25519) is retired. Supply the minisign 2.0 signature with --minisig2 <path to ' + SIGNATURE_FILE + '> (or SUMISEAL_MINISIG2).')
const sigArg = args.includes('--minisig2') ? args[args.indexOf('--minisig2') + 1] : process.env.SUMISEAL_MINISIG2
if (!['test', 'prod'].includes(cfg.keyKind)) fail('signing.json keyKind must be "test" or "prod"')
if (!preview && cfg.keyKind === 'test') fail('prod guard: production build still uses the TEST signing key. Set keyKind to "prod" in app/signing.json and put the production public key in prodPublicKey.')
if (preview && cfg.keyKind === 'prod' && !sigArg) fail('preview with the production key needs an externally supplied signature (--minisig2)')
const pub = cfg.keyKind === 'test' ? cfg.testPublicKey : cfg.prodPublicKey
const keyError = checkPublicKey(pub)
if (keyError) fail((cfg.keyKind === 'test' ? 'testPublicKey' : 'prodPublicKey') + ' in app/signing.json: ' + keyError)
let minisign
try { minisign = resolveMinisign2() } catch (e) { fail(e.message) }

const file = resolve(dist, 'sumi-decryptor-v1.html')
const sig = resolve(dist, SIGNATURE_FILE)
rmSync(sig, { force: true })
rmSync(file + '.minisig', { force: true }) // stale minisign 0.12 signature from older builds
const sha = createHash('sha256').update(readFileSync(file)).digest('hex')
const label = cfg.keyKind === 'test' ? 'TEST KEY - not for production' : 'SumiSeal offline decryptor'
writeFileSync(resolve(dist, PUBLIC_KEY_FILE), publicKeyFile(pub, cfg.keyKind === 'test' ? 'TEST KEY, not for production' : ''))

if (sigArg) {
  // externally supplied signature (production flow)
  if (!existsSync(sigArg)) fail('signature file not found: ' + sigArg)
  const sigError = checkSignatureText(readFileSync(sigArg, 'utf8'))
  if (sigError) fail(sigArg + ': ' + sigError)
  copyFileSync(sigArg, sig)
} else {
  // preview only: sign with a TEST secret key given by SUMISEAL_MINISIGN_SECRET
  if (!preview || cfg.keyKind !== 'test') fail('production builds never sign; supply the published ' + SIGNATURE_FILE + ' with --minisig2')
  const secret = process.env.SUMISEAL_MINISIGN_SECRET || ''
  if (!secret || !existsSync(secret)) fail('test secret key not available (set SUMISEAL_MINISIGN_SECRET)')
  try {
    execFileSync(minisign, ['-S', '-s', secret, '-m', file, '-x', sig,
      '-c', label + ' signature',
      '-t', label + ' | file:sumi-decryptor-v1.html | sha256:' + sha], { stdio: ['ignore', 'ignore', 'pipe'] })
  } catch { rmSync(sig, { force: true }); fail('minisign 2 could not sign with the test key') }
}

try { execFileSync(minisign, ['-V', '-q', '-p', resolve(dist, PUBLIC_KEY_FILE), '-x', sig, '-m', file], { stdio: 'ignore' }) }
catch { rmSync(sig, { force: true }); fail('signature does not verify (minisign 2) with the configured public key for this exact file; not publishing it') }
writeFileSync(resolve(dist, 'sumi-decryptor-v1.html.sha256'), sha + '  sumi-decryptor-v1.html\n')
console.log((sigArg ? 'Verified external signature' : 'Signed with TEST key') + ' for sumi-decryptor-v1.html (' + cfg.keyKind.toUpperCase() + ' key, minisign 2 SLH-DSA, ' + SIGNATURE_FILE + ') · SHA-256 ' + sha)
