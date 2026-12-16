import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import {
  HPKE_AEAD_AES_256_GCM,
  HPKE_KDF_HKDF_SHA256,
  HPKE_KEM_XWING,
  HPKE_MODE_BASE,
  XWING_ENC_LEN,
  XWING_ENCAP_RAND_LEN,
  XWING_PUBLIC_KEY_LEN,
  XWING_SEED_LEN,
} from './constants.js';
import { SumiCryptoError, SumiFormatError } from './errors.js';
import { asciiBytes, asUint8, concatBytes, uint16BE, zeroize } from './bytes.js';
import {
  aesGcmOpen,
  aesGcmSeal,
  hkdfExpandSha256,
  hkdfExtractSha256,
} from './webcrypto.js';

const HPKE_VERSION_LABEL = asciiBytes('HPKE-v1');
const EMPTY_BYTES = new Uint8Array(0);

/**
 * Builds the 10-byte RFC 9180 §5.1 HPKE suite_id:
 * "HPKE" || I2OSP(kem_id, 2) || I2OSP(kdf_id, 2) || I2OSP(aead_id, 2)
 */
export const HPKE_SUITE_ID_XWING = concatBytes(
  asciiBytes('HPKE'),
  uint16BE(HPKE_KEM_XWING),
  uint16BE(HPKE_KDF_HKDF_SHA256),
  uint16BE(HPKE_AEAD_AES_256_GCM),
);

/**
 * RFC 9180 §4 LabeledExtract(salt, label, ikm) using HKDF-SHA256.
 * @param {Uint8Array} salt
 * @param {string} label
 * @param {Uint8Array} ikm
 * @param {Uint8Array} [suiteId=HPKE_SUITE_ID_XWING]
 * @returns {Promise<Uint8Array>}
 */
export async function hpkeLabeledExtract(salt, label, ikm, suiteId = HPKE_SUITE_ID_XWING) {
  const labeledIkm = concatBytes(HPKE_VERSION_LABEL, suiteId, asciiBytes(label), asUint8(ikm));
  try {
    return await hkdfExtractSha256(salt, labeledIkm);
  } finally {
    zeroize(labeledIkm);
  }
}

/**
 * RFC 9180 §4 LabeledExpand(prk, label, info, L) using HKDF-SHA256.
 * @param {Uint8Array} prk
 * @param {string} label
 * @param {Uint8Array} info
 * @param {number} length
 * @param {Uint8Array} [suiteId=HPKE_SUITE_ID_XWING]
 * @returns {Promise<Uint8Array>}
 */
export async function hpkeLabeledExpand(prk, label, info, length, suiteId = HPKE_SUITE_ID_XWING) {
  const labeledInfo = concatBytes(
    uint16BE(length),
    HPKE_VERSION_LABEL,
    suiteId,
    asciiBytes(label),
    asUint8(info),
  );
  try {
    return await hkdfExpandSha256(prk, labeledInfo, length);
  } finally {
    zeroize(labeledInfo);
  }
}

/**
 * RFC 9180 §5.1 KeySchedule(mode_base=0x00, shared_secret, info, psk="", psk_id="")
 * for KDF=HKDF-SHA256, AEAD=AES-256-GCM (Nk=32, Nn=12).
 *
 * @param {Uint8Array} sharedSecret
 * @param {Uint8Array} info
 * @param {Uint8Array} [suiteId=HPKE_SUITE_ID_XWING]
 * @returns {Promise<{ key: Uint8Array, baseNonce: Uint8Array }>}
 */
export async function hpkeKeyScheduleBase(sharedSecret, info, suiteId = HPKE_SUITE_ID_XWING) {
  const pskIdHash = await hpkeLabeledExtract(EMPTY_BYTES, 'psk_id_hash', EMPTY_BYTES, suiteId);
  const infoHash = await hpkeLabeledExtract(EMPTY_BYTES, 'info_hash', asUint8(info), suiteId);
  const ksContext = concatBytes(new Uint8Array([HPKE_MODE_BASE]), pskIdHash, infoHash);
  const secret = await hpkeLabeledExtract(asUint8(sharedSecret), 'secret', EMPTY_BYTES, suiteId);
  try {
    const key = await hpkeLabeledExpand(secret, 'key', ksContext, 32, suiteId);
    const baseNonce = await hpkeLabeledExpand(secret, 'base_nonce', ksContext, 12, suiteId);
    return { key, baseNonce };
  } finally {
    zeroize(pskIdHash, infoHash, ksContext, secret);
  }
}

/**
 * RFC 9180 §5.1.1 SealBase using X-Wing (`ml_kem768_x25519`), HKDF-SHA256, AES-256-GCM.
 *
 * @param {Uint8Array} recipientPublicKey1216
 * @param {Uint8Array} info
 * @param {Uint8Array} aad
 * @param {Uint8Array} plaintext
 * @param {Uint8Array | null} [_testEncapRand64=null] optional 64B deterministic randomness for test vectors only
 * @returns {Promise<{ enc: Uint8Array, ct: Uint8Array }>}
 */
export async function hpkeXWingSealBase(
  recipientPublicKey1216,
  info,
  aad,
  plaintext,
  _testEncapRand64 = null,
) {
  const pk = asUint8(recipientPublicKey1216);
  if (pk.byteLength !== XWING_PUBLIC_KEY_LEN) {
    throw new SumiFormatError(
      `X-Wing 公鑰長度必須為 ${XWING_PUBLIC_KEY_LEN} bytes`,
      'ERR_KEY_LENGTH',
    );
  }
  if (_testEncapRand64 && _testEncapRand64.byteLength !== XWING_ENCAP_RAND_LEN) {
    throw new RangeError(`X-Wing test randomness must be ${XWING_ENCAP_RAND_LEN} bytes`);
  }
  const { cipherText: enc, sharedSecret } = _testEncapRand64
    ? ml_kem768_x25519.encapsulate(pk, asUint8(_testEncapRand64))
    : ml_kem768_x25519.encapsulate(pk);
  let key;
  let baseNonce;
  try {
    ({ key, baseNonce } = await hpkeKeyScheduleBase(sharedSecret, info));
    const ct = await aesGcmSeal(key, baseNonce, plaintext, aad);
    return { enc, ct };
  } finally {
    zeroize(sharedSecret, key, baseNonce);
  }
}

/**
 * RFC 9180 §5.1.1 OpenBase using X-Wing (`ml_kem768_x25519`), HKDF-SHA256, AES-256-GCM.
 * Throws unified SumiCryptoError on decapsulation or AEAD tag verification failure.
 *
 * @param {Uint8Array} enc1120
 * @param {Uint8Array} recipientSecretSeed32
 * @param {Uint8Array} info
 * @param {Uint8Array} aad
 * @param {Uint8Array} ciphertext
 * @returns {Promise<Uint8Array>}
 */
export async function hpkeXWingOpenBase(
  enc1120,
  recipientSecretSeed32,
  info,
  aad,
  ciphertext,
) {
  const enc = asUint8(enc1120);
  const sk = asUint8(recipientSecretSeed32);
  if (enc.byteLength !== XWING_ENC_LEN || sk.byteLength !== XWING_SEED_LEN) {
    throw new SumiCryptoError();
  }
  let sharedSecret;
  let key;
  let baseNonce;
  try {
    try {
      sharedSecret = ml_kem768_x25519.decapsulate(enc, sk);
    } catch {
      throw new SumiCryptoError();
    }
    ({ key, baseNonce } = await hpkeKeyScheduleBase(sharedSecret, info));
    return await aesGcmOpen(key, baseNonce, ciphertext, aad);
  } finally {
    zeroize(sharedSecret, key, baseNonce);
  }
}
