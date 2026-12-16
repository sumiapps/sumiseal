// shared minisign 2.0 (SLH-DSA) checks for app/build.mjs and tools/sign_decryptor.mjs.
// The offline decryptor is signed with minisign 2.0 SLH-DSA keys ("U0..." public keys, .minisig2 signatures).
// minisign 0.12 and earlier cannot verify these, and Ed25519 ("RW...") keys are no longer accepted.
import { spawnSync } from 'node:child_process'

export const SIGNATURE_FILE = 'sumi-decryptor-v1.html.minisig2'
export const PUBLIC_KEY_FILE = 'minisign.pub'

// Returns null when pub is a minisign 2.0 SLH-DSA public key, otherwise a message.
export function checkPublicKey(pub) {
  if (typeof pub !== 'string' || !pub) return 'public key is missing'
  if (/^RW[A-Za-z0-9+/]{54}$/.test(pub)) return 'wrong key type: Ed25519 (minisign 0.12) key, need minisign 2.0 SLH-DSA key'
  if (!/^U0[A-Za-z0-9+/]{54}$/.test(pub)) return 'malformed public key: need a minisign 2.0 SLH-DSA key ("U0" followed by 54 base64 characters)'
  const bytes = Buffer.from(pub, 'base64')
  if (bytes.length !== 42 || bytes.subarray(0, 2).toString('latin1') !== 'SL') return 'malformed public key: does not decode to a minisign 2.0 SLH-DSA key'
  return null
}

// Key id as minisign prints it ("minisign2 public key <KEYID>"): the 8 key-id bytes after "SL", little-endian, upper-case hex.
export function keyId(pub) {
  return Buffer.from(Buffer.from(pub, 'base64').subarray(2, 10)).reverse().toString('hex').toUpperCase()
}

// The exact two-line public key file minisign 2 writes, with an optional note on the comment line.
export function publicKeyFile(pub, note = '') {
  return 'untrusted comment: minisign2 public key ' + keyId(pub) + (note ? ' - ' + note : '') + '\n' + pub + '\n'
}

// Returns null when text looks like a minisign 2.0 SLH-DSA signature file, otherwise a message.
export function checkSignatureText(text) {
  const line = String(text).split(/\r?\n/)[1] || ''
  if (line.startsWith('U0')) return null
  if (/^(RU|RW)/.test(line)) return 'this is an Ed25519 (minisign 0.12) .minisig signature; it must be signed with the minisign 2.0 SLH-DSA key and returned as ' + SIGNATURE_FILE
  return 'not a minisign 2.0 SLH-DSA signature (line 2 must start with "U0"); expected ' + SIGNATURE_FILE
}

// Binary: env SUMISEAL_MINISIGN2, else "minisign2", else "minisign". Throws unless it reports version 2 or later.
export function resolveMinisign2(env = process.env) {
  const candidates = env.SUMISEAL_MINISIGN2 ? [env.SUMISEAL_MINISIGN2] : ['minisign2', 'minisign']
  let seen = []
  for (const bin of candidates) {
    const r = spawnSync(bin, ['-v'], { encoding: 'utf8' })
    if (r.error || r.status !== 0) { seen.push(bin + ': not found'); continue }
    const out = (r.stdout + r.stderr).trim()
    const major = Number((out.match(/minisign (\d+)\./) || [])[1])
    if (major >= 2) return bin
    seen.push(bin + ': ' + (out || 'unknown version'))
  }
  throw Error('minisign 2.0 or later is required (SLH-DSA signatures); found ' + seen.join('; ') +
    '. Install minisign 2.0 or later, or point SUMISEAL_MINISIGN2 at it.')
}
