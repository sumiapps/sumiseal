import { argon2id } from 'hash-wasm';
import {
  ARGON2_MAX_M_KIB,
  ARGON2_MAX_M_TIMES_T,
  ARGON2_MAX_T,
  ARGON2_MIN_M_KIB,
  ARGON2_MIN_T,
  ARGON2_MOBILE_MAX_M_KIB,
  ARGON2_PARALLELISM_V1,
  ARGON2_SALT_LEN,
  KDF_PROFILE_DESKTOP,
  KDF_PROFILE_STANDARD,
  MAX_PASSWORD_UTF8_BYTES,
} from './constants.js';
import { SumiFormatError, SumiLimitError } from './errors.js';
import { asUint8, utf8Encode, zeroize } from './bytes.js';

/**
 * Normalizes a password string with Unicode NFC and encodes to UTF-8 bytes.
 * Enforces 1 <= byteLength <= 1024.
 * @param {string} password
 * @returns {Uint8Array}
 */
export function normalizePasswordToBytes(password) {
  if (typeof password !== 'string') {
    throw new SumiFormatError('密碼必須為字串', 'ERR_PASSWORD_TYPE');
  }
  const normalized = password.normalize('NFC');
  const bytes = utf8Encode(normalized);
  if (bytes.byteLength < 1) {
    throw new SumiFormatError('密碼不得為空', 'ERR_PASSWORD_EMPTY');
  }
  if (bytes.byteLength > MAX_PASSWORD_UTF8_BYTES) {
    zeroize(bytes);
    throw new SumiLimitError(
      `密碼 UTF-8 長度不得超過 ${MAX_PASSWORD_UTF8_BYTES} bytes`,
      'ERR_PASSWORD_TOO_LONG',
    );
  }
  return bytes;
}

/**
 * Validates Argon2id parameters against V1 DoS and security bounds BEFORE allocating WASM memory.
 *
 * @param {number} mKiB
 * @param {number} t
 * @param {number} p
 * @param {{ mobilePolicy?: boolean, maxMemoryKiB?: number, _testAllowLowKdf?: boolean }} [options]
 */
export function validateArgon2Params(mKiB, t, p, options = {}) {
  if (!Number.isInteger(mKiB) || !Number.isInteger(t) || !Number.isInteger(p)) {
    throw new SumiFormatError('Argon2id 參數型別非法', 'ERR_KDF_PARAMS');
  }
  if (p !== ARGON2_PARALLELISM_V1) {
    throw new SumiFormatError(
      `Argon2id 平行度 p 必須為 ${ARGON2_PARALLELISM_V1}（收到 ${p}）`,
      'ERR_KDF_PARAMS',
    );
  }

  if (options._testAllowLowKdf === true) {
    if (mKiB < 32 || mKiB > ARGON2_MAX_M_KIB || t < 1 || t > ARGON2_MAX_T) {
      throw new SumiLimitError('測試用 Argon2id 參數超出安全範圍', 'ERR_KDF_LIMIT');
    }
    return;
  }

  const memoryError = (maxKiB, code) =>
    new SumiLimitError(
      `Argon2id 記憶體需求（${Math.round(mKiB / 1024)} MiB）超過當前裝置允許上限（${Math.round(maxKiB / 1024)} MiB）`,
      code,
    );

  // Format rules first (V1 ceiling, t range, m*t), so a corrupted header is never reported as a device limit.
  if (mKiB < ARGON2_MIN_M_KIB) {
    throw new SumiLimitError(
      `Argon2id 記憶體參數過低（${mKiB} KiB < 最低下限 ${ARGON2_MIN_M_KIB} KiB）`,
      'ERR_KDF_TOO_LOW',
    );
  }
  if (mKiB > ARGON2_MAX_M_KIB) {
    throw memoryError(ARGON2_MAX_M_KIB, 'ERR_KDF_MEMORY_LIMIT');
  }
  if (t < ARGON2_MIN_T || t > ARGON2_MAX_T) {
    throw new SumiLimitError(
      `Argon2id 迭代參數 t=${t} 超出合法範圍 [${ARGON2_MIN_T}, ${ARGON2_MAX_T}]`,
      'ERR_KDF_TIME_LIMIT',
    );
  }
  if (mKiB * t > ARGON2_MAX_M_TIMES_T) {
    throw new SumiLimitError(
      `Argon2id 算力乘積 m*t=${mKiB * t} 超過 DoS 防護上限 ${ARGON2_MAX_M_TIMES_T}`,
      'ERR_KDF_PRODUCT_LIMIT',
    );
  }

  // Device limits last: an explicit caller cap, else the mobile cap (distinct code so the UI can say "use a computer").
  if (typeof options.maxMemoryKiB === 'number') {
    if (mKiB > options.maxMemoryKiB) throw memoryError(options.maxMemoryKiB, 'ERR_KDF_MEMORY_LIMIT');
  } else if (options.mobilePolicy && mKiB > ARGON2_MOBILE_MAX_M_KIB) {
    throw memoryError(ARGON2_MOBILE_MAX_M_KIB, 'ERR_KDF_MOBILE_MEMORY');
  }
}

/**
 * Resolves a named or explicit Argon2id parameter profile without ever silently downgrading.
 * @param {'standard' | 'desktop' | { mKiB: number, t: number, p?: number }} [profile='standard']
 * @param {{ _testAllowLowKdf?: boolean }} [options]
 * @returns {{ mKiB: number, t: number, p: number }}
 */
export function resolveArgon2Profile(profile = 'standard', options = {}) {
  let resolved;
  if (!profile || profile === 'standard') {
    resolved = { mKiB: KDF_PROFILE_STANDARD.mKiB, t: KDF_PROFILE_STANDARD.t, p: KDF_PROFILE_STANDARD.p };
  } else if (profile === 'desktop') {
    resolved = { mKiB: KDF_PROFILE_DESKTOP.mKiB, t: KDF_PROFILE_DESKTOP.t, p: KDF_PROFILE_DESKTOP.p };
  } else if (typeof profile === 'object') {
    resolved = {
      mKiB: profile.mKiB,
      t: profile.t,
      p: profile.p ?? ARGON2_PARALLELISM_V1,
    };
  } else {
    throw new SumiFormatError(`未知的 Argon2id 參數檔位：${String(profile)}`, 'ERR_KDF_PROFILE');
  }
  validateArgon2Params(resolved.mKiB, resolved.t, resolved.p, options);
  return resolved;
}

/**
 * Derives a 32-byte KEK using Argon2id v1.3 (hash-wasm) over NFC-normalized UTF-8 password bytes.
 * Never silently downgrades parameters on error.
 *
 * @param {string} password
 * @param {Uint8Array} salt16
 * @param {{ mKiB: number, t: number, p: number }} params
 * @param {{ mobilePolicy?: boolean, maxMemoryKiB?: number, _testAllowLowKdf?: boolean }} [options]
 * @returns {Promise<Uint8Array>} 32-byte KEK
 */
export async function deriveArgon2idKek(password, salt16, params, options = {}) {
  const salt = asUint8(salt16);
  if (salt.byteLength !== ARGON2_SALT_LEN) {
    throw new SumiFormatError(`Argon2id salt 必須為 ${ARGON2_SALT_LEN} bytes`, 'ERR_KDF_SALT');
  }
  validateArgon2Params(params.mKiB, params.t, params.p, options);
  const pwBytes = normalizePasswordToBytes(password);
  try {
    const kek = await argon2id({
      password: pwBytes,
      salt,
      iterations: params.t,
      memorySize: params.mKiB,
      parallelism: params.p,
      hashLength: 32,
      outputType: 'binary',
    });
    return new Uint8Array(kek.buffer, kek.byteOffset, kek.byteLength);
  } finally {
    zeroize(pwBytes);
  }
}
