import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { sha256 } from '@noble/hashes/sha2.js';
import {
  HRP_PQ_PUBLIC,
  HRP_PQ_SECRET,
  HRP_RESCUE_KEY,
  LABEL_PQ_FINGERPRINT,
  RAW_KEY_LEN,
  XWING_PUBLIC_KEY_LEN,
  XWING_SEED_LEN,
} from './constants.js';
import { SumiFormatError } from './errors.js';
import {
  asUint8,
  bytesToHex,
  cloneBytes,
  concatBytes,
  getRandomBytes,
  utf8Encode,
  zeroize,
} from './bytes.js';

const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32M_CONST = 0x2bc830a3;
const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

const CHARSET_REV = new Int8Array(128).fill(-1);
for (let i = 0; i < CHARSET.length; i++) {
  CHARSET_REV[CHARSET.charCodeAt(i)] = i;
}

function polymod(values) {
  let chk = 1;
  for (let i = 0; i < values.length; i++) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ values[i];
    for (let j = 0; j < 5; j++) {
      if ((top >>> j) & 1) {
        chk ^= GEN[j];
      }
    }
  }
  return chk;
}

function hrpExpand(hrp) {
  const out = new Uint8Array(hrp.length * 2 + 1);
  for (let i = 0; i < hrp.length; i++) {
    const c = hrp.charCodeAt(i);
    out[i] = c >>> 5;
    out[hrp.length + 1 + i] = c & 31;
  }
  out[hrp.length] = 0;
  return out;
}

function createChecksum(hrp, dataWords) {
  const expanded = hrpExpand(hrp);
  const values = new Uint8Array(expanded.length + dataWords.length + 6);
  values.set(expanded, 0);
  values.set(dataWords, expanded.length);
  const mod = polymod(values) ^ BECH32M_CONST;
  const ret = new Uint8Array(6);
  for (let p = 0; p < 6; p++) {
    ret[p] = (mod >>> (5 * (5 - p))) & 31;
  }
  return ret;
}

function verifyChecksum(hrp, dataAndChecksum) {
  const expanded = hrpExpand(hrp);
  const values = new Uint8Array(expanded.length + dataAndChecksum.length);
  values.set(expanded, 0);
  values.set(dataAndChecksum, expanded.length);
  return polymod(values) === BECH32M_CONST;
}

/**
 * Converts bit groups (e.g. 8-bit bytes <-> 5-bit Bech32m words) with strict zero-padding checks.
 * @param {Uint8Array} data
 * @param {number} fromBits
 * @param {number} toBits
 * @param {boolean} pad
 * @returns {Uint8Array}
 */
export function convertBits(data, fromBits, toBits, pad) {
  let acc = 0;
  let bits = 0;
  const maxv = (1 << toBits) - 1;
  const out = [];
  for (let i = 0; i < data.length; i++) {
    const value = data[i];
    if (value < 0 || value >>> fromBits !== 0) {
      throw new SumiFormatError('Bech32m 位元轉換輸入超出範圍', 'ERR_BECH32M');
    }
    acc = (acc << fromBits) | value;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      out.push((acc >>> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) {
      out.push((acc << (toBits - bits)) & maxv);
    }
  } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv) !== 0) {
    throw new SumiFormatError('Bech32m 結尾殘餘位元非法', 'ERR_BECH32M');
  }
  return Uint8Array.from(out);
}

/**
 * Encodes raw bytes using BIP-350 Bech32m without 90-char cap (to fit 1,216-byte X-Wing public keys).
 * @param {string} hrpLower lowercase canonical HRP
 * @param {Uint8Array} bytes
 * @param {boolean} [uppercase=false]
 * @returns {string}
 */
export function bech32mEncodeBytes(hrpLower, bytes, uppercase = false) {
  if (typeof hrpLower !== 'string' || hrpLower.length < 1 || hrpLower.length > 83) {
    throw new SumiFormatError('Bech32m HRP 長度非法', 'ERR_BECH32M');
  }
  for (let i = 0; i < hrpLower.length; i++) {
    const c = hrpLower.charCodeAt(i);
    if (c < 33 || c > 126 || (c >= 65 && c <= 90)) {
      throw new SumiFormatError('Bech32m 規範 HRP 必須為小寫可見 ASCII', 'ERR_BECH32M');
    }
  }
  const words = convertBits(asUint8(bytes), 8, 5, true);
  const checksum = createChecksum(hrpLower, words);
  let out = hrpLower + '1';
  for (let i = 0; i < words.length; i++) {
    out += CHARSET[words[i]];
  }
  for (let i = 0; i < checksum.length; i++) {
    out += CHARSET[checksum[i]];
  }
  zeroize(words);
  return uppercase ? out.toUpperCase() : out;
}

/**
 * Decodes a BIP-350 Bech32m string (unlimited length, bounded at maxChars) into { hrp, bytes }.
 * Rejects mixed case, invalid checksum, invalid HRP characters, or invalid trailing padding bits.
 * @param {string} str
 * @param {number} [maxChars=4096]
 * @returns {{ hrp: string, bytes: Uint8Array }}
 */
export function bech32mDecodeBytes(str, maxChars = 4096) {
  if (typeof str !== 'string' || str.length < 8 || str.length > maxChars) {
    throw new SumiFormatError('金鑰字串長度非法', 'ERR_KEY_ENCODING');
  }
  let hasLower = false;
  let hasUpper = false;
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if (c < 33 || c > 126) {
      throw new SumiFormatError('金鑰包含非法字元', 'ERR_KEY_ENCODING');
    }
    if (c >= 97 && c <= 122) hasLower = true;
    if (c >= 65 && c <= 90) hasUpper = true;
  }
  if (hasLower && hasUpper) {
    throw new SumiFormatError('Bech32m 金鑰不得混用大小寫', 'ERR_KEY_ENCODING');
  }
  const lower = str.toLowerCase();
  const pos = lower.lastIndexOf('1');
  if (pos < 1 || pos + 7 > lower.length) {
    throw new SumiFormatError('Bech32m 分隔符位置非法', 'ERR_KEY_ENCODING');
  }
  const hrp = lower.slice(0, pos);
  const dataLen = lower.length - (pos + 1);
  const words = new Uint8Array(dataLen);
  for (let i = 0; i < dataLen; i++) {
    const code = lower.charCodeAt(pos + 1 + i);
    const val = code < 128 ? CHARSET_REV[code] : -1;
    if (val === -1) {
      throw new SumiFormatError('Bech32m 資料區包含非法字元', 'ERR_KEY_ENCODING');
    }
    words[i] = val;
  }
  if (!verifyChecksum(hrp, words)) {
    throw new SumiFormatError('金鑰校驗和驗證失敗', 'ERR_KEY_CHECKSUM');
  }
  const payloadWords = words.subarray(0, words.length - 6);
  const bytes = convertBits(payloadWords, 5, 8, false);
  zeroize(words);
  return { hrp, bytes };
}

/**
 * Extracts the single Bech32m key token from a key string or multi-line keyfile text
 * (ignoring empty lines and '#' comment lines).
 * @param {string} text
 * @returns {string}
 */
export function extractSingleKeyLine(text) {
  if (typeof text !== 'string') {
    throw new SumiFormatError('金鑰內容必須為文字', 'ERR_KEY_ENCODING');
  }
  const lines = text.split(/\r?\n/);
  const tokens = [];
  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) {
      continue;
    }
    tokens.push(trimmed);
  }
  if (tokens.length !== 1) {
    throw new SumiFormatError(
      tokens.length === 0 ? '金鑰檔內找不到有效金鑰' : '金鑰檔僅允許包含單一金鑰行',
      'ERR_KEY_ENCODING',
    );
  }
  return tokens[0];
}

/**
 * Computes the canonical sumi1pq1 public-key fingerprint:
 * SHA-256("sumi-v1/pq-fingerprint\x00" || raw_pk_1216B).
 * @param {Uint8Array | string} publicKeyOrText
 * @returns {{ bytes: Uint8Array, hex: string, formatted: string }}
 */
export function getPqPublicKeyFingerprint(publicKeyOrText) {
  const pkBytes =
    typeof publicKeyOrText === 'string'
      ? decodePqPublicKey(publicKeyOrText)
      : asUint8(publicKeyOrText);
  if (pkBytes.byteLength !== XWING_PUBLIC_KEY_LEN) {
    throw new SumiFormatError(
      `後量子公鑰長度必須為 ${XWING_PUBLIC_KEY_LEN} bytes`,
      'ERR_KEY_LENGTH',
    );
  }
  const domainPrefix = utf8Encode(LABEL_PQ_FINGERPRINT);
  const digest = sha256(concatBytes(domainPrefix, pkBytes));
  const hex = bytesToHex(digest);
  const groups = [];
  for (let i = 0; i < 32; i += 4) {
    groups.push(hex.slice(i, i + 4));
  }
  return {
    bytes: digest,
    hex,
    formatted: groups.join('-'),
  };
}

/**
 * Encodes a 1,216-byte X-Wing public key into lowercase `sumi1pq1...`.
 * @param {Uint8Array} publicKeyBytes
 * @returns {string}
 */
export function encodePqPublicKey(publicKeyBytes) {
  const pk = asUint8(publicKeyBytes);
  if (pk.byteLength !== XWING_PUBLIC_KEY_LEN) {
    throw new SumiFormatError(
      `後量子公鑰長度必須為 ${XWING_PUBLIC_KEY_LEN} bytes`,
      'ERR_KEY_LENGTH',
    );
  }
  return bech32mEncodeBytes(HRP_PQ_PUBLIC, pk, false);
}

/**
 * Decodes a `sumi1pq1...` string or public keyfile into 1,216-byte raw public key bytes.
 * @param {string} strOrFileText
 * @returns {Uint8Array}
 */
export function decodePqPublicKey(strOrFileText) {
  const token = extractSingleKeyLine(strOrFileText);
  const { hrp, bytes } = bech32mDecodeBytes(token, 2400);
  if (hrp !== HRP_PQ_PUBLIC || bytes.byteLength !== XWING_PUBLIC_KEY_LEN) {
    zeroize(bytes);
    throw new SumiFormatError('無效的 sumi1pq1 後量子公鑰格式', 'ERR_KEY_ENCODING');
  }
  return bytes;
}

/**
 * Encodes a 32-byte X-Wing secret seed into uppercase `SUMI-SECRET-KEY-PQ-1...`.
 * @param {Uint8Array} secretSeed32
 * @returns {string}
 */
export function encodePqSecretKey(secretSeed32) {
  const sk = asUint8(secretSeed32);
  if (sk.byteLength !== XWING_SEED_LEN) {
    throw new SumiFormatError(`後量子私鑰種子長度必須為 ${XWING_SEED_LEN} bytes`, 'ERR_KEY_LENGTH');
  }
  return bech32mEncodeBytes(HRP_PQ_SECRET, sk, true);
}

/**
 * Decodes a `SUMI-SECRET-KEY-PQ-1...` string or identity file into 32-byte raw seed bytes.
 * @param {string} strOrFileText
 * @returns {Uint8Array}
 */
export function decodePqSecretKey(strOrFileText) {
  const token = extractSingleKeyLine(strOrFileText);
  const { hrp, bytes } = bech32mDecodeBytes(token, 256);
  if (hrp !== HRP_PQ_SECRET || bytes.byteLength !== XWING_SEED_LEN) {
    zeroize(bytes);
    throw new SumiFormatError('無效的 SUMI-SECRET-KEY-PQ-1 私鑰格式', 'ERR_KEY_ENCODING');
  }
  return bytes;
}

/**
 * Generates an X-Wing (`ml_kem768_x25519`) post-quantum hybrid keypair.
 * @param {{ _testSeed?: Uint8Array }} [options]
 * @returns {{
 *   publicKeyBytes: Uint8Array,
 *   secretKeyBytes: Uint8Array,
 *   publicKey: string,
 *   secretKey: string,
 *   fingerprint: string,
 *   fingerprintFormatted: string,
 *   publicKeyFileText: string,
 *   secretKeyFileText: string,
 * }}
 */
export function generatePqKeyPair(options = {}) {
  const seed = options._testSeed ? cloneBytes(options._testSeed) : getRandomBytes(XWING_SEED_LEN);
  if (seed.byteLength !== XWING_SEED_LEN) {
    throw new RangeError(`X-Wing seed must be ${XWING_SEED_LEN} bytes`);
  }
  const { publicKey: publicKeyBytes, secretKey: secretKeyBytes } = ml_kem768_x25519.keygen(seed);
  zeroize(seed);
  const publicKey = encodePqPublicKey(publicKeyBytes);
  const secretKey = encodePqSecretKey(secretKeyBytes);
  const fp = getPqPublicKeyFingerprint(publicKeyBytes);
  const publicKeyFileText = [
    '# SumiSeal v1 post-quantum hybrid public key (X-Wing: ML-KEM-768 + X25519)',
    `# fingerprint: ${fp.formatted}`,
    `# sha256: ${fp.hex}`,
    publicKey,
    '',
  ].join('\n');
  const secretKeyFileText = [
    '# SumiSeal v1 post-quantum hybrid secret key — DO NOT SHARE, KEEP ON LOCAL DEVICE ONLY',
    `# public key: ${publicKey}`,
    `# fingerprint: ${fp.formatted}`,
    secretKey,
    '',
  ].join('\n');
  return {
    publicKeyBytes,
    secretKeyBytes,
    publicKey,
    secretKey,
    fingerprint: fp.hex,
    fingerprintFormatted: fp.formatted,
    publicKeyFileText,
    secretKeyFileText,
  };
}

/**
 * Derives the `sumi1pq1...` public key and fingerprint from a `SUMI-SECRET-KEY-PQ-1...` secret key.
 * @param {Uint8Array | string} secretKeyOrText
 */
export function derivePqPublicFromSecret(secretKeyOrText) {
  const ownDecode = typeof secretKeyOrText === 'string';
  const sk = ownDecode ? decodePqSecretKey(secretKeyOrText) : asUint8(secretKeyOrText);
  try {
    const pkBytes = ml_kem768_x25519.getPublicKey(sk);
    const publicKey = encodePqPublicKey(pkBytes);
    const fp = getPqPublicKeyFingerprint(pkBytes);
    return {
      publicKeyBytes: pkBytes,
      publicKey,
      fingerprint: fp.hex,
      fingerprintFormatted: fp.formatted,
    };
  } finally {
    if (ownDecode) {
      zeroize(sk);
    }
  }
}

/**
 * Encodes a 32-byte symmetric rescue key into uppercase `SUMI-KEY-1...`.
 * @param {Uint8Array} rawKey32
 * @returns {string}
 */
export function encodeRescueKey(rawKey32) {
  const rk = asUint8(rawKey32);
  if (rk.byteLength !== RAW_KEY_LEN) {
    throw new SumiFormatError(`救援金鑰長度必須為 ${RAW_KEY_LEN} bytes`, 'ERR_KEY_LENGTH');
  }
  return bech32mEncodeBytes(HRP_RESCUE_KEY, rk, true);
}

/**
 * Decodes a `SUMI-KEY-1...` string or `.sumikey` file into 32-byte raw symmetric key bytes.
 * @param {string} strOrFileText
 * @returns {Uint8Array}
 */
export function decodeRescueKey(strOrFileText) {
  const token = extractSingleKeyLine(strOrFileText);
  const { hrp, bytes } = bech32mDecodeBytes(token, 256);
  if (hrp !== HRP_RESCUE_KEY || bytes.byteLength !== RAW_KEY_LEN) {
    zeroize(bytes);
    throw new SumiFormatError('無效的 SUMI-KEY-1 救援金鑰檔格式', 'ERR_KEY_ENCODING');
  }
  return bytes;
}

/**
 * Generates a fresh 256-bit rescue keyfile (`.sumikey`).
 * @param {{ _testSeed?: Uint8Array }} [options]
 * @returns {{ rawKey: Uint8Array, encoded: string, keyfileText: string }}
 */
export function generateRescueKey(options = {}) {
  const rawKey = options._testSeed ? cloneBytes(options._testSeed) : getRandomBytes(RAW_KEY_LEN);
  if (rawKey.byteLength !== RAW_KEY_LEN) {
    throw new RangeError(`Rescue key must be ${RAW_KEY_LEN} bytes`);
  }
  const encoded = encodeRescueKey(rawKey);
  const keyfileText = [
    '# SumiSeal v1 256-bit rescue keyfile (.sumikey) — KEEP STRICTLY SEPARATE FROM CIPHERTEXT',
    encoded,
    '',
  ].join('\n');
  return { rawKey, encoded, keyfileText };
}

function bytesIncludes(haystack, needle) {
  if (needle.byteLength === 0 || needle.byteLength > haystack.byteLength) {
    return false;
  }
  const first = needle[0];
  const maxStart = haystack.byteLength - needle.byteLength;
  outer: for (let i = 0; i <= maxStart; i++) {
    if (haystack[i] !== first) continue;
    for (let j = 1; j < needle.byteLength; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return true;
  }
  return false;
}

/**
 * Heuristic 4 KiB pre-check to guard against accidentally sealing secret keys, active passwords,
 * or rescue keyfiles inside a ciphertext payload (Rule 4 / Spec §3.3).
 *
 * @param {string} filename
 * @param {Uint8Array} prefixBytes up to first 4096 bytes of candidate input file
 * @param {string[]} [sessionSecrets=[]] exact secret tokens / active passwords (hard block)
 * @returns {{ blocked: boolean, warning: boolean, reason: string | null }}
 */
export function inspectCandidatePlaintextForSecrets(filename, prefixBytes, sessionSecrets = []) {
  const sample = asUint8(prefixBytes).subarray(0, 4096);
  const normFilename = (filename || '').normalize('NFC');
  const decodedSampleNfc =
    sample.byteLength > 0
      ? new TextDecoder('utf-8', { fatal: false }).decode(sample).normalize('NFC')
      : '';
  for (const secret of sessionSecrets) {
    if (typeof secret !== 'string' || secret.length === 0) continue;
    const nfcCandidates = [secret.normalize('NFC'), secret.trim().normalize('NFC')];
    for (const nfcCand of nfcCandidates) {
      if (!nfcCand) continue;
      if (decodedSampleNfc.includes(nfcCand) || normFilename.includes(nfcCand)) {
        return {
          blocked: true,
          warning: true,
          reason: '偵測到本機當次加密使用的密碼、私鑰或救援金鑰，嚴禁將金鑰或密碼與密文封裝於同一檔案',
        };
      }
    }
    const byteCandidates = new Set([
      secret,
      secret.normalize('NFC'),
      secret.normalize('NFD'),
      secret.trim().normalize('NFC'),
      secret.trim().normalize('NFD'),
    ]);
    for (const cand of byteCandidates) {
      if (!cand) continue;
      const needle = utf8Encode(cand);
      try {
        if (needle.byteLength > 0 && bytesIncludes(sample, needle)) {
          return {
            blocked: true,
            warning: true,
            reason: '偵測到本機當次加密使用的密碼、私鑰或救援金鑰，嚴禁將金鑰或密碼與密文封裝於同一檔案',
          };
        }
      } finally {
        zeroize(needle);
      }
    }
  }
  const latin1 = Array.from(sample, (b) => String.fromCharCode(b)).join('');
  const lowerName = normFilename.toLowerCase();
  const upperName = normFilename.toUpperCase();
  const upperSample = latin1.toUpperCase();
  if (
    upperSample.includes('SUMI-SECRET-KEY-PQ-1') ||
    upperSample.includes('SUMI-KEY-1') ||
    upperName.includes('SUMI-SECRET-KEY-PQ-1') ||
    upperName.includes('SUMI-KEY-1')
  ) {
    return {
      blocked: true,
      warning: true,
      reason: '輸入檔案包含 SumiSeal 私鑰或救援金鑰檔特徵，嚴禁將金鑰與密文放進同一封存',
    };
  }
  if (
    lowerName.endsWith('.sumikey') ||
    lowerName.endsWith('.pem') ||
    lowerName === 'id_ed25519' ||
    lowerName === 'id_rsa' ||
    upperSample.includes('AGE-SECRET-KEY-') ||
    upperSample.includes('-----BEGIN PRIVATE KEY-----') ||
    upperSample.includes('-----BEGIN OPENSSH PRIVATE KEY-----')
  ) {
    return {
      blocked: false,
      warning: true,
      reason: '輸入檔案疑似為私鑰檔，請確認不要將解密此密文所需的金鑰一併打包',
    };
  }
  return { blocked: false, warning: false, reason: null };
}
