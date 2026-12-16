const encoder = new TextEncoder();
const fatalDecoder = new TextDecoder('utf-8', { fatal: true });

/**
 * Ensures input is a pure Uint8Array view respecting byteOffset and byteLength.
 * @param {Uint8Array | ArrayBuffer} input
 * @returns {Uint8Array}
 */
export function asUint8(input) {
  if (input instanceof Uint8Array) {
    if (input.constructor === Uint8Array) {
      return input;
    }
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  if (input instanceof ArrayBuffer) {
    return new Uint8Array(input);
  }
  throw new TypeError('Expected Uint8Array or ArrayBuffer');
}

/**
 * Copies input bytes into a fresh standalone Uint8Array.
 * @param {Uint8Array} input
 * @returns {Uint8Array}
 */
export function cloneBytes(input) {
  const view = asUint8(input);
  const out = new Uint8Array(view.byteLength);
  out.set(view);
  return out;
}

/**
 * Concatenates multiple Uint8Array chunks into a single Uint8Array.
 * @param {...Uint8Array} arrays
 * @returns {Uint8Array}
 */
export function concatBytes(...arrays) {
  let total = 0;
  for (let i = 0; i < arrays.length; i++) {
    const arr = asUint8(arrays[i]);
    total += arr.byteLength;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (let i = 0; i < arrays.length; i++) {
    const arr = asUint8(arrays[i]);
    out.set(arr, offset);
    offset += arr.byteLength;
  }
  return out;
}

/**
 * Constant-time byte array equality comparison for equal-length byte arrays.
 * @param {Uint8Array} a
 * @param {Uint8Array} b
 * @returns {boolean}
 */
export function constantTimeEqual(a, b) {
  const ua = asUint8(a);
  const ub = asUint8(b);
  if (ua.byteLength !== ub.byteLength) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < ua.byteLength; i++) {
    diff |= ua[i] ^ ub[i];
  }
  return diff === 0;
}

/**
 * Best-effort in-place zeroization of controllable Uint8Array buffers.
 * @param {...(Uint8Array | null | undefined | Uint8Array[])} targets
 */
export function zeroize(...targets) {
  for (const t of targets) {
    if (!t) continue;
    if (t instanceof Uint8Array) {
      t.fill(0);
    } else if (Array.isArray(t)) {
      for (const item of t) {
        if (item instanceof Uint8Array) {
          item.fill(0);
        }
      }
    }
  }
}

/**
 * Encodes string as UTF-8 bytes.
 * @param {string} str
 * @returns {Uint8Array}
 */
export function utf8Encode(str) {
  if (typeof str !== 'string') {
    throw new TypeError('Expected string for UTF-8 encoding');
  }
  return encoder.encode(str);
}

/**
 * Strictly decodes UTF-8 bytes (throws TypeError on invalid UTF-8 sequences).
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function utf8DecodeStrict(bytes) {
  return fatalDecoder.decode(asUint8(bytes));
}

/**
 * Encodes pure ASCII string to bytes (rejects codepoints > 0x7f).
 * @param {string} str
 * @returns {Uint8Array}
 */
export function asciiBytes(str) {
  const out = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code > 0x7f) {
      throw new RangeError('Expected ASCII character');
    }
    out[i] = code;
  }
  return out;
}

/**
 * Converts Uint8Array to lowercase hex string.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function bytesToHex(bytes) {
  const view = asUint8(bytes);
  let hex = '';
  for (let i = 0; i < view.byteLength; i++) {
    hex += view[i].toString(16).padStart(2, '0');
  }
  return hex;
}

/**
 * Converts hex string to Uint8Array.
 * @param {string} hex
 * @returns {Uint8Array}
 */
export function hexToBytes(hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new TypeError('Invalid hexadecimal string');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.byteLength; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Writes a uint16 in Big-Endian.
 * @param {number} value
 * @returns {Uint8Array}
 */
export function uint16BE(value) {
  if (!Number.isInteger(value) || value < 0 || value > 0xffff) {
    throw new RangeError(`uint16 out of range: ${value}`);
  }
  const buf = new Uint8Array(2);
  new DataView(buf.buffer).setUint16(0, value, false);
  return buf;
}

/**
 * Writes a uint32 in Big-Endian.
 * @param {number} value
 * @returns {Uint8Array}
 */
export function uint32BE(value) {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
    throw new RangeError(`uint32 out of range: ${value}`);
  }
  const buf = new Uint8Array(4);
  new DataView(buf.buffer).setUint32(0, value, false);
  return buf;
}

/**
 * Reads a uint16 in Big-Endian from a Uint8Array at offset.
 * @param {Uint8Array} bytes
 * @param {number} offset
 * @returns {number}
 */
export function readUint16BE(bytes, offset) {
  const v = asUint8(bytes);
  return new DataView(v.buffer, v.byteOffset, v.byteLength).getUint16(offset, false);
}

/**
 * Reads a uint32 in Big-Endian from a Uint8Array at offset.
 * @param {Uint8Array} bytes
 * @param {number} offset
 * @returns {number}
 */
export function readUint32BE(bytes, offset) {
  const v = asUint8(bytes);
  return new DataView(v.buffer, v.byteOffset, v.byteLength).getUint32(offset, false);
}

/**
 * Returns cryptographically secure random bytes via WebCrypto getRandomValues,
 * or consumes bytes from a deterministic test source when provided via _testRandom.
 *
 * @param {number} length
 * @param {((len: number) => Uint8Array) | null} [customRandom]
 * @returns {Uint8Array}
 */
export function getRandomBytes(length, customRandom = null) {
  if (!Number.isInteger(length) || length < 0) {
    throw new RangeError(`Invalid random byte length: ${length}`);
  }
  if (customRandom) {
    const out = asUint8(customRandom(length));
    if (out.byteLength !== length) {
      throw new Error(`Test RNG returned ${out.byteLength} bytes, expected ${length}`);
    }
    return cloneBytes(out);
  }
  if (!globalThis.crypto || typeof globalThis.crypto.getRandomValues !== 'function') {
    throw new Error('globalThis.crypto.getRandomValues is unavailable');
  }
  const out = new Uint8Array(length);
  const maxQuota = 65536;
  for (let offset = 0; offset < length; offset += maxQuota) {
    const slice = out.subarray(offset, Math.min(length, offset + maxQuota));
    globalThis.crypto.getRandomValues(slice);
  }
  return out;
}

/**
 * Creates a deterministic byte-stream reader from a seed buffer or callback (FOR TESTS ONLY).
 * If given a Uint8Array buffer, slices sequential bytes and throws on exhaustion.
 * @param {Uint8Array | ((len: number) => Uint8Array)} source
 * @returns {(len: number) => Uint8Array}
 */
export function createDeterministicRandomSource(source) {
  if (typeof source === 'function') {
    return source;
  }
  const buf = asUint8(source);
  let offset = 0;
  return (len) => {
    if (offset + len > buf.byteLength) {
      throw new RangeError(
        `Deterministic test random buffer exhausted: needed ${len} bytes at ${offset}, total ${buf.byteLength}`,
      );
    }
    const slice = buf.subarray(offset, offset + len);
    offset += len;
    return cloneBytes(slice);
  };
}
