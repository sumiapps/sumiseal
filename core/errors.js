import { UNIFIED_DECRYPT_ERROR_MESSAGE } from './constants.js';

/**
 * Base error class for SumiSeal core errors.
 */
export class SumiSealError extends Error {
  /**
   * @param {string} message
   * @param {string} code
   */
  constructor(message, code = 'ERR_SUMISEAL') {
    super(message);
    this.name = 'SumiSealError';
    this.code = code;
  }
}

/**
 * Unified cryptographic authentication / key-unwrap / payload-integrity error.
 * Always exposes the single canonical message so failure stages are not leaked.
 */
export class SumiCryptoError extends SumiSealError {
  constructor() {
    super(UNIFIED_DECRYPT_ERROR_MESSAGE, 'ERR_CRYPTO_AUTH');
    this.name = 'SumiCryptoError';
  }
}

/**
 * Malformed container, TLV syntax violation, prohibited slot combination, or invalid TAR archive.
 */
export class SumiFormatError extends SumiSealError {
  /**
   * @param {string} detail
   * @param {string} [code]
   */
  constructor(detail, code = 'ERR_FORMAT') {
    super(detail, code);
    this.name = 'SumiFormatError';
  }
}

/**
 * Hard DoS / resource boundary exceeded (header length, slot count, Argon2 memory/time, chunk cap).
 */
export class SumiLimitError extends SumiSealError {
  /**
   * @param {string} detail
   * @param {string} [code]
   */
  constructor(detail, code = 'ERR_LIMIT_EXCEEDED') {
    super(detail, code);
    this.name = 'SumiLimitError';
  }
}

/**
 * Password rejected during encryption due to insufficient estimated entropy (< 40 bits).
 */
export class WeakPasswordError extends SumiSealError {
  /**
   * @param {number} bits
   * @param {number} minBits
   * @param {string} [reason]
   */
  constructor(bits, minBits = 40, reason = '') {
    const suffix = reason ? `（${reason}）` : '';
    super(
      `密碼強度不足：估計熵值 ${bits.toFixed(1)} bits 低於最低門檻 ${minBits} bits${suffix}。請使用 6 詞隨機通行片語或更高強度密碼。`,
      'ERR_WEAK_PASSWORD',
    );
    this.name = 'WeakPasswordError';
    this.bits = bits;
    this.minBits = minBits;
  }
}
