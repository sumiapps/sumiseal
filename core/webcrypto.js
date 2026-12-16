import {
  GCM_NONCE_LEN,
  GCM_TAG_LEN,
  MAX_CHUNKS_BIGINT,
} from './constants.js';
import { SumiCryptoError, SumiLimitError } from './errors.js';
import { asUint8, concatBytes, zeroize } from './bytes.js';

function getSubtle() {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('WebCrypto (globalThis.crypto.subtle) is unavailable in this environment');
  }
  return subtle;
}

/**
 * Imports a 32-byte raw AES-256-GCM key as a non-extractable WebCrypto CryptoKey.
 * @param {Uint8Array} rawKey32
 * @param {KeyUsage[]} usages
 * @returns {Promise<CryptoKey>}
 */
export async function importAesGcmKey(rawKey32, usages) {
  const keyBytes = asUint8(rawKey32);
  if (keyBytes.byteLength !== 32) {
    throw new RangeError(`AES-256-GCM key must be 32 bytes, got ${keyBytes.byteLength}`);
  }
  return getSubtle().importKey('raw', keyBytes, { name: 'AES-GCM', length: 256 }, false, usages);
}

/**
 * Encrypts plaintext with AES-256-GCM (12-byte nonce, 128-bit tag).
 * @param {Uint8Array | CryptoKey} keyOrBytes
 * @param {Uint8Array} nonce12
 * @param {Uint8Array} plaintext
 * @param {Uint8Array} aad
 * @returns {Promise<Uint8Array>}
 */
export async function aesGcmSeal(keyOrBytes, nonce12, plaintext, aad) {
  const nonce = asUint8(nonce12);
  if (nonce.byteLength !== GCM_NONCE_LEN) {
    throw new RangeError(`AES-GCM nonce must be ${GCM_NONCE_LEN} bytes`);
  }
  const pt = asUint8(plaintext);
  const additionalData = asUint8(aad);
  const cryptoKey =
    keyOrBytes instanceof Uint8Array ? await importAesGcmKey(keyOrBytes, ['encrypt']) : keyOrBytes;
  const ctBuf = await getSubtle().encrypt(
    {
      name: 'AES-GCM',
      iv: nonce,
      additionalData,
      tagLength: GCM_TAG_LEN * 8,
    },
    cryptoKey,
    pt,
  );
  return new Uint8Array(ctBuf);
}

/**
 * Decrypts and authenticates AES-256-GCM ciphertext (12-byte nonce, 128-bit tag).
 * Throws SumiCryptoError on any tag mismatch or ciphertext truncation.
 * @param {Uint8Array | CryptoKey} keyOrBytes
 * @param {Uint8Array} nonce12
 * @param {Uint8Array} ciphertext
 * @param {Uint8Array} aad
 * @returns {Promise<Uint8Array>}
 */
export async function aesGcmOpen(keyOrBytes, nonce12, ciphertext, aad) {
  const nonce = asUint8(nonce12);
  if (nonce.byteLength !== GCM_NONCE_LEN) {
    throw new RangeError(`AES-GCM nonce must be ${GCM_NONCE_LEN} bytes`);
  }
  const ct = asUint8(ciphertext);
  if (ct.byteLength < GCM_TAG_LEN) {
    throw new SumiCryptoError();
  }
  const additionalData = asUint8(aad);
  const cryptoKey =
    keyOrBytes instanceof Uint8Array ? await importAesGcmKey(keyOrBytes, ['decrypt']) : keyOrBytes;
  try {
    const ptBuf = await getSubtle().decrypt(
      {
        name: 'AES-GCM',
        iv: nonce,
        additionalData,
        tagLength: GCM_TAG_LEN * 8,
      },
      cryptoKey,
      ct,
    );
    return new Uint8Array(ptBuf);
  } catch {
    throw new SumiCryptoError();
  }
}

/**
 * Computes SHA-256 digest via WebCrypto.
 * @param {Uint8Array} data
 * @returns {Promise<Uint8Array>}
 */
export async function sha256Bytes(data) {
  const buf = await getSubtle().digest('SHA-256', asUint8(data));
  return new Uint8Array(buf);
}

/**
 * Computes 32-byte HMAC-SHA-256 via WebCrypto.
 * @param {Uint8Array} keyBytes
 * @param {Uint8Array} dataBytes
 * @returns {Promise<Uint8Array>}
 */
export async function hmacSha256(keyBytes, dataBytes) {
  const rawKey = asUint8(keyBytes);
  const effectiveKey = rawKey.byteLength === 0 ? new Uint8Array(32) : rawKey;
  const key = await getSubtle().importKey(
    'raw',
    effectiveKey,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await getSubtle().sign('HMAC', key, asUint8(dataBytes));
  return new Uint8Array(sig);
}

/**
 * Verifies 32-byte HMAC-SHA-256 in constant time via WebCrypto subtle.verify.
 * @param {Uint8Array} keyBytes
 * @param {Uint8Array} expectedMac32
 * @param {Uint8Array} dataBytes
 * @returns {Promise<boolean>}
 */
export async function hmacSha256Verify(keyBytes, expectedMac32, dataBytes) {
  const mac = asUint8(expectedMac32);
  if (mac.byteLength !== 32) {
    return false;
  }
  const rawKey = asUint8(keyBytes);
  const effectiveKey = rawKey.byteLength === 0 ? new Uint8Array(32) : rawKey;
  const key = await getSubtle().importKey(
    'raw',
    effectiveKey,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['verify'],
  );
  return getSubtle().verify('HMAC', key, mac, asUint8(dataBytes));
}

/**
 * RFC 5869 HKDF-Extract(salt, IKM) using WebCrypto HMAC-SHA-256.
 * Per RFC 5869 §2.2, an empty or omitted salt defaults to HashLen (32) zero bytes.
 * @param {Uint8Array | null | undefined} salt
 * @param {Uint8Array} ikm
 * @returns {Promise<Uint8Array>} 32-byte PRK
 */
export async function hkdfExtractSha256(salt, ikm) {
  const saltBytes = !salt || salt.byteLength === 0 ? new Uint8Array(32) : asUint8(salt);
  return hmacSha256(saltBytes, asUint8(ikm));
}

/**
 * RFC 5869 HKDF-Expand(PRK, info, L) using WebCrypto HMAC-SHA-256.
 * @param {Uint8Array} prk
 * @param {Uint8Array} info
 * @param {number} length
 * @returns {Promise<Uint8Array>}
 */
export async function hkdfExpandSha256(prk, info, length) {
  const prkBytes = asUint8(prk);
  if (prkBytes.byteLength < 32) {
    throw new RangeError('HKDF-SHA256 PRK must be at least 32 bytes');
  }
  if (!Number.isInteger(length) || length < 0 || length > 255 * 32) {
    throw new RangeError(`Invalid HKDF output length: ${length}`);
  }
  if (length === 0) {
    return new Uint8Array(0);
  }
  const infoBytes = asUint8(info);
  const key = await getSubtle().importKey(
    'raw',
    prkBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const blocks = Math.ceil(length / 32);
  const okm = new Uint8Array(blocks * 32);
  let prev = new Uint8Array(0);
  const counterByte = new Uint8Array(1);
  try {
    for (let i = 1; i <= blocks; i++) {
      counterByte[0] = i;
      const input = concatBytes(prev, infoBytes, counterByte);
      const blockBuf = await getSubtle().sign('HMAC', key, input);
      zeroize(input, prev);
      prev = new Uint8Array(blockBuf);
      okm.set(prev, (i - 1) * 32);
    }
    if (length === okm.byteLength) {
      return okm;
    }
    const sliced = okm.slice(0, length);
    zeroize(okm);
    return sliced;
  } finally {
    zeroize(prev, counterByte);
  }
}

/**
 * Full RFC 5869 HKDF-SHA-256 via WebCrypto native HKDF.
 * @param {Uint8Array} ikm
 * @param {Uint8Array} salt
 * @param {Uint8Array} info
 * @param {number} lengthBytes
 * @returns {Promise<Uint8Array>}
 */
export async function hkdfSha256(ikm, salt, info, lengthBytes) {
  const ikmBytes = asUint8(ikm);
  if (!Number.isInteger(lengthBytes) || lengthBytes <= 0 || lengthBytes > 255 * 32) {
    throw new RangeError(`Invalid HKDF length: ${lengthBytes}`);
  }
  if (ikmBytes.byteLength === 0) {
    const prk = await hkdfExtractSha256(salt, ikmBytes);
    try {
      return await hkdfExpandSha256(prk, info, lengthBytes);
    } finally {
      zeroize(prk);
    }
  }
  const saltBytes = !salt || salt.byteLength === 0 ? new Uint8Array(32) : asUint8(salt);
  const baseKey = await getSubtle().importKey('raw', ikmBytes, 'HKDF', false, ['deriveBits']);
  const bits = await getSubtle().deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: saltBytes,
      info: asUint8(info),
    },
    baseKey,
    lengthBytes * 8,
  );
  return new Uint8Array(bits);
}

/**
 * Constructs the 12-byte STREAM AEAD nonce:
 * Nonce[0..2] = 0x00, 0x00, 0x00
 * Nonce[3..10] = 64-bit Big-Endian unsigned chunk counter (0n <= i < 262144n)
 * Nonce[11] = isFinal (0x00 or 0x01)
 * Uses BigInt + DataView.setBigUint64 exclusively (zero 32-bit JS bitwise shifts on counters).
 *
 * @param {bigint} chunkIndex
 * @param {number} isFinal 0x00 or 0x01
 * @returns {Uint8Array}
 */
export function buildStreamNonce(chunkIndex, isFinal) {
  if (typeof chunkIndex !== 'bigint') {
    throw new TypeError('STREAM chunkIndex must be a BigInt');
  }
  if (chunkIndex < 0n || chunkIndex >= MAX_CHUNKS_BIGINT) {
    throw new SumiLimitError(
      `STREAM 分塊計數器超出 16 GiB 上限（最大區塊數 ${MAX_CHUNKS_BIGINT.toString()}）`,
      'ERR_CHUNK_LIMIT',
    );
  }
  if (isFinal !== 0x00 && isFinal !== 0x01) {
    throw new RangeError(`Invalid STREAM isFinal byte: ${isFinal}`);
  }
  const nonce = new Uint8Array(GCM_NONCE_LEN);
  const view = new DataView(nonce.buffer);
  view.setBigUint64(3, chunkIndex, false);
  nonce[11] = isFinal;
  return nonce;
}
