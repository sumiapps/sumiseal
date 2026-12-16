import {
  CHUNK_CIPHERTEXT_SIZE,
  CHUNK_SIZE,
  FLAG_PAX_TAR,
  FLAG_RAW_STREAM,
  GCM_TAG_LEN,
  HEADER_FIXED_BEFORE_BODY_LEN,
  MAX_CHUNKS_BIGINT,
  MAX_PLAINTEXT_BYTES,
} from './constants.js';
import { SumiCryptoError, SumiFormatError, SumiLimitError } from './errors.js';
import {
  asUint8,
  bytesToHex,
  cloneBytes,
  concatBytes,
  constantTimeEqual,
  createDeterministicRandomSource,
  hexToBytes,
  zeroize,
} from './bytes.js';
import { aesGcmOpen, aesGcmSeal, buildStreamNonce, sha256Bytes } from './webcrypto.js';
import { resolveArgon2Profile } from './kdf.js';
import {
  encodeRescueKey,
  extractSingleKeyLine,
  inspectCandidatePlaintextForSecrets,
} from './bech32m.js';
import {
  buildHeaderAndKeys,
  inspectHeader,
  parseHeader,
  parseHeaderPrefix,
  unwrapHeaderAndDerivePayloadKey,
} from './header.js';
import { StreamingTarDecoder, packTarStream, unpackTarBytes } from './tar.js';
import { assertPasswordStrength } from './password.js';

const DEFAULT_SLICE_BYTES = 1024 * 1024; // 1 MiB bounded read window
const DEFAULT_BLOB_SEGMENT_BYTES = 8 * 1024 * 1024; // 8 MiB Tier-3 Blob segment

/**
 * Normalizes any supported byte source (`Uint8Array`, `ArrayBuffer`, `Blob`/`File`,
 * `ReadableStream`, `AsyncIterable`, `Iterable`) into an async generator of `Uint8Array` chunks.
 * Uses `blob.slice()` in 1 MiB windows for `Blob`/`File` to keep peak RAM bounded and
 * ensure reliability across `file://` and Web Worker environments.
 *
 * @param {Uint8Array | ArrayBuffer | Blob | ReadableStream<Uint8Array> | AsyncIterable<Uint8Array> | Iterable<Uint8Array>} source
 * @param {number} [sliceBytes=DEFAULT_SLICE_BYTES]
 * @returns {AsyncGenerator<Uint8Array>}
 */
export async function* byteSourceToChunks(source, sliceBytes = DEFAULT_SLICE_BYTES) {
  if (source instanceof Uint8Array) {
    if (source.byteLength > 0) {
      for (let off = 0; off < source.byteLength; off += sliceBytes) {
        yield source.subarray(off, Math.min(source.byteLength, off + sliceBytes));
      }
    }
    return;
  }
  if (source instanceof ArrayBuffer) {
    yield* byteSourceToChunks(new Uint8Array(source), sliceBytes);
    return;
  }
  if (typeof Blob !== 'undefined' && source instanceof Blob) {
    const total = source.size;
    for (let offset = 0; offset < total; offset += sliceBytes) {
      const end = Math.min(total, offset + sliceBytes);
      const ab = await source.slice(offset, end).arrayBuffer();
      const view = new Uint8Array(ab);
      if (view.byteLength > 0) {
        yield view;
      }
    }
    return;
  }
  if (source && typeof source.getReader === 'function') {
    const reader = source.getReader();
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value && value.byteLength > 0) {
          yield asUint8(value);
        }
      }
    } finally {
      reader.releaseLock();
    }
    return;
  }
  if (source && typeof source[Symbol.asyncIterator] === 'function') {
    for await (const chunk of source) {
      if (chunk && chunk.byteLength > 0) {
        yield asUint8(chunk);
      }
    }
    return;
  }
  if (source && typeof source[Symbol.iterator] === 'function') {
    for (const chunk of source) {
      if (chunk && chunk.byteLength > 0) {
        yield asUint8(chunk);
      }
    }
    return;
  }
  throw new TypeError('不支援的資料流輸入型別');
}

/**
 * O(1) amortized FIFO byte queue for fixed-size STREAM chunk framing & 1-byte lookahead.
 */
class ByteQueue {
  constructor() {
    /** @type {Uint8Array[]} */
    this.chunks = [];
    this.headOffset = 0;
    this.length = 0;
  }

  /**
   * @param {Uint8Array} chunk
   */
  push(chunk) {
    const view = asUint8(chunk);
    if (view.byteLength === 0) return;
    this.chunks.push(view);
    this.length += view.byteLength;
  }

  /**
   * Pulls exactly `n` bytes into a fresh `Uint8Array`.
   * @param {number} n
   * @param {boolean} [zeroizeConsumed=false]
   * @returns {Uint8Array}
   */
  pull(n, zeroizeConsumed = false) {
    if (n < 0 || n > this.length) {
      throw new RangeError(`ByteQueue underflow: requested ${n}, available ${this.length}`);
    }
    if (n === 0) {
      return new Uint8Array(0);
    }
    const out = new Uint8Array(n);
    let written = 0;
    while (written < n) {
      const head = this.chunks[0];
      const avail = head.byteLength - this.headOffset;
      const take = Math.min(avail, n - written);
      out.set(head.subarray(this.headOffset, this.headOffset + take), written);
      if (zeroizeConsumed) {
        head.subarray(this.headOffset, this.headOffset + take).fill(0);
      }
      written += take;
      this.headOffset += take;
      this.length -= take;
      if (this.headOffset === head.byteLength) {
        this.chunks.shift();
        this.headOffset = 0;
      }
    }
    return out;
  }

  clear(zeroizeRemaining = false) {
    if (zeroizeRemaining) {
      for (const c of this.chunks) {
        c.fill(0);
      }
    }
    this.chunks.length = 0;
    this.headOffset = 0;
    this.length = 0;
  }
}

/**
 * Creates an in-memory staging DecryptSink that zeroes all buffered bytes on `abort()`
 * and only releases the plaintext `Uint8Array` when `commit()` is called after final verification.
 */
export function createMemoryDecryptSink(maxTotalBytes = MAX_PLAINTEXT_BYTES) {
  /** @type {Uint8Array[]} */
  let staged = [];
  let totalBytes = 0;
  let closed = false;

  return {
    /** @param {Uint8Array} chunk */
    write(chunk) {
      if (closed) throw new Error('DecryptSink already closed');
      if (chunk.byteLength > 0) {
        if (totalBytes + chunk.byteLength > maxTotalBytes) {
          throw new SumiLimitError('解密輸出大小超過當前裝置或層級允許上限', 'ERR_OUTPUT_SIZE_LIMIT');
        }
        totalBytes += chunk.byteLength;
        staged.push(cloneBytes(chunk));
      }
    },
    commit() {
      if (closed) throw new Error('DecryptSink already closed');
      closed = true;
      const out = concatBytes(...staged);
      for (const c of staged) {
        zeroize(c);
      }
      staged = [];
      return out;
    },
    abort() {
      closed = true;
      for (const c of staged) {
        zeroize(c);
      }
      staged = [];
    },
  };
}

/**
 * Creates a bounded-memory segmented `Blob[]` DecryptSink (Tier 3 fallback for `file://` & browsers).
 * Flushes every `segmentBytes` (default 8 MiB) into an unexposed `Blob` part, zeroizes the working buffer,
 * and discards all parts if `abort()` is called.
 *
 * @param {number} [segmentBytes=DEFAULT_BLOB_SEGMENT_BYTES]
 */
export function createBlobDecryptSink(
  segmentBytes = DEFAULT_BLOB_SEGMENT_BYTES,
  maxTotalBytes = MAX_PLAINTEXT_BYTES,
) {
  /** @type {Blob[]} */
  let parts = [];
  const cap = Math.max(1, Math.min(segmentBytes, maxTotalBytes));
  const workBuf = new Uint8Array(cap);
  let filled = 0;
  let totalBytes = 0;
  let closed = false;

  const flushWork = () => {
    if (filled > 0) {
      const sliceCopy = workBuf.slice(0, filled);
      parts.push(new Blob([sliceCopy], { type: 'application/octet-stream' }));
      zeroize(sliceCopy);
      workBuf.subarray(0, filled).fill(0);
      filled = 0;
    }
  };

  return {
    /** @param {Uint8Array} chunk */
    write(chunk) {
      if (closed) throw new Error('DecryptSink already closed');
      const view = asUint8(chunk);
      if (totalBytes + view.byteLength > maxTotalBytes) {
        throw new SumiLimitError('解密輸出大小超過當前裝置或層級允許上限', 'ERR_OUTPUT_SIZE_LIMIT');
      }
      let off = 0;
      while (off < view.byteLength) {
        const space = cap - filled;
        const take = Math.min(space, view.byteLength - off);
        workBuf.set(view.subarray(off, off + take), filled);
        filled += take;
        totalBytes += take;
        off += take;
        if (filled === cap) {
          flushWork();
        }
      }
    },
    commit() {
      if (closed) throw new Error('DecryptSink already closed');
      closed = true;
      flushWork();
      const blob = new Blob(parts, { type: 'application/octet-stream' });
      parts = [];
      return { blob, byteLength: totalBytes };
    },
    abort() {
      closed = true;
      if (filled > 0) {
        workBuf.subarray(0, filled).fill(0);
        filled = 0;
      }
      parts = [];
    },
  };
}

/**
 * Creates a streaming PAX-TAR `Blob[]` staging sink that validates all TAR rules on-the-fly
 * and stages each file as segmented `<= 8 MiB Blob[]` parts using a single shared working buffer
 * grown lazily up to `min(segmentBytes, maxEntrySize)` (preventing `N * 8 MiB` per-file amplification).
 * Nothing is returned until `commit()` verifies `decoder.finish()` after the final `0x01` GCM chunk.
 *
 * @param {number} [segmentBytes=DEFAULT_BLOB_SEGMENT_BYTES]
 */
export function createTarBlobStagingSink(
  segmentBytes = DEFAULT_BLOB_SEGMENT_BYTES,
  maxTotalBytes = MAX_PLAINTEXT_BYTES,
) {
  /** @type {Array<{ path: string, type: 'file' | 'directory', size: number, mtime: number, blob: Blob }>} */
  let stagedEntries = [];
  /** @type {Uint8Array | null} */
  let sharedBuf = null;
  /** @type {Blob[]} */
  let currentParts = [];
  let currentMeta = null;
  let currentCap = 0;
  let filled = 0;
  let totalBytes = 0;
  let closed = false;

  const flushCurrentWork = () => {
    if (filled > 0 && sharedBuf) {
      const sliceCopy = sharedBuf.slice(0, filled);
      currentParts.push(new Blob([sliceCopy], { type: 'application/octet-stream' }));
      zeroize(sliceCopy);
      sharedBuf.subarray(0, filled).fill(0);
      filled = 0;
    }
  };

  const ensureSharedBuffer = (entrySize) => {
    if (entrySize <= 0) {
      currentCap = 0;
      return;
    }
    const targetCap = Math.max(1, Math.min(segmentBytes, entrySize, maxTotalBytes));
    if (!sharedBuf || sharedBuf.byteLength < targetCap) {
      flushCurrentWork();
      sharedBuf = new Uint8Array(targetCap);
    }
    currentCap = Math.min(segmentBytes, sharedBuf.byteLength);
  };

  const decoder = new StreamingTarDecoder({
    maxTotalBytes,
    onEntryStart(meta) {
      if (meta.type === 'directory') {
        stagedEntries.push({
          ...meta,
          blob: new Blob([], { type: 'application/octet-stream' }),
        });
        currentMeta = null;
        currentParts = [];
        filled = 0;
      } else {
        currentMeta = meta;
        currentParts = [];
        filled = 0;
        ensureSharedBuffer(meta.size);
      }
    },
    onEntryData(chunk) {
      if (!currentMeta) return;
      const view = asUint8(chunk);
      if (totalBytes + view.byteLength > maxTotalBytes) {
        throw new SumiLimitError('解密輸出大小超過當前裝置或層級允許上限', 'ERR_OUTPUT_SIZE_LIMIT');
      }
      if (view.byteLength === 0) return;
      if (!sharedBuf || currentCap === 0) {
        ensureSharedBuffer(view.byteLength);
      }
      let off = 0;
      while (off < view.byteLength) {
        const space = currentCap - filled;
        const take = Math.min(space, view.byteLength - off);
        sharedBuf.set(view.subarray(off, off + take), filled);
        filled += take;
        totalBytes += take;
        off += take;
        if (filled === currentCap) {
          flushCurrentWork();
        }
      }
    },
    onEntryEnd() {
      if (currentMeta) {
        flushCurrentWork();
        const blob = new Blob(currentParts, { type: 'application/octet-stream' });
        currentParts = [];
        stagedEntries.push({
          ...currentMeta,
          blob,
        });
        currentMeta = null;
      }
    },
  });

  return {
    /** @param {Uint8Array} chunk */
    async write(chunk) {
      if (closed) throw new Error('TarBlobStagingSink already closed');
      await decoder.write(chunk);
    },
    async commit() {
      if (closed) throw new Error('TarBlobStagingSink already closed');
      closed = true;
      await decoder.finish();
      if (sharedBuf && filled > 0) {
        sharedBuf.subarray(0, filled).fill(0);
        filled = 0;
      }
      sharedBuf = null;
      const out = stagedEntries;
      stagedEntries = [];
      return out;
    },
    abort() {
      closed = true;
      if (sharedBuf && filled > 0) {
        sharedBuf.subarray(0, filled).fill(0);
      }
      filled = 0;
      sharedBuf = null;
      currentParts = [];
      currentMeta = null;
      stagedEntries = [];
    },
  };
}

function getKnownSourceByteLength(source) {
  if (source instanceof Uint8Array) return source.byteLength;
  if (source instanceof ArrayBuffer) return source.byteLength;
  if (typeof Blob !== 'undefined' && source instanceof Blob) return source.size;
  return null;
}

/**
 * Encrypts an arbitrary byte stream into `.senc` v1 `AES-256-GCM-STREAM-64K` chunks.
 * Enforces:
 * - Password entropy >= 40 bits (unless `_testSkipPasswordStrengthCheck: true`)
 * - Fresh CSPRNG DEK, stream_salt, slot salts, and wrap_nonces per call
 * - Exact final-chunk boundary rule (0-byte -> single 0-byte 0x01 chunk; N*64KiB -> Nth full chunk is 0x01)
 *
 * @param {Parameters<typeof byteSourceToChunks>[0]} plaintextSource
 * @param {{
 *   flags?: number,
 *   password?: string,
 *   kdfProfile?: 'standard' | 'desktop' | { mKiB: number, t: number, p?: number },
 *   recipients?: (string | Uint8Array)[],
 *   rescueKey?: string | Uint8Array,
 *   totalBytes?: number | null,
 *   onProgress?: ((info: { phase: string, bytesProcessed: number, totalBytes: number | null, chunkIndex: number }) => void) | null,
 *   _testRandom?: Uint8Array | ((len: number) => Uint8Array) | null,
 *   _testExtraSlots?: { slotType: number, body: Uint8Array }[],
 *   _testAllowLowKdf?: boolean,
 *   _testSkipPasswordStrengthCheck?: boolean,
 * }} options
 * @returns {AsyncGenerator<Uint8Array>}
 */
export async function* encryptRawStream(plaintextSource, options = {}) {
  const flags = options.flags ?? FLAG_RAW_STREAM;
  const rng = options._testRandom
    ? createDeterministicRandomSource(options._testRandom)
    : null;
  const totalBytes = options.totalBytes ?? getKnownSourceByteLength(plaintextSource);
  const onProgress = options.onProgress || null;

  let kdfParams;
  if (options.password !== undefined && options.password !== null) {
    if (!options._testSkipPasswordStrengthCheck) {
      assertPasswordStrength(options.password);
    }
    kdfParams = resolveArgon2Profile(options.kdfProfile ?? 'standard', {
      _testAllowLowKdf: options._testAllowLowKdf,
    });
  }

  if (onProgress) {
    onProgress({
      phase: options.password !== undefined && options.password !== null ? 'kdf' : 'header',
      bytesProcessed: 0,
      totalBytes,
      chunkIndex: 0,
    });
  }

  const { rawHeader, headerHash, payloadCryptoKey } = await buildHeaderAndKeys({
    flags,
    password: options.password,
    kdfParams,
    recipients: options.recipients,
    rescueKey: options.rescueKey,
    _testExtraSlots: options._testExtraSlots,
    _testRandom: rng,
    _testAllowLowKdf: options._testAllowLowKdf,
    _testSkipPasswordStrengthCheck: options._testSkipPasswordStrengthCheck,
  });

  yield rawHeader;

  const queue = new ByteQueue();
  let chunkIndex = 0n;
  let bytesProcessed = 0;

  try {
    for await (const incoming of byteSourceToChunks(plaintextSource)) {
      queue.push(incoming);
      // Keep at least 1 byte lookahead (> CHUNK_SIZE) before emitting a non-final 0x00 chunk
      while (queue.length > CHUNK_SIZE) {
        const pt = queue.pull(CHUNK_SIZE);
        const nonce = buildStreamNonce(chunkIndex, 0x00);
        let ct;
        try {
          ct = await aesGcmSeal(payloadCryptoKey, nonce, pt, headerHash);
        } finally {
          zeroize(pt, nonce);
        }
        bytesProcessed += CHUNK_SIZE;
        chunkIndex += 1n;
        if (onProgress) {
          onProgress({
            phase: 'encrypting',
            bytesProcessed,
            totalBytes,
            chunkIndex: Number(chunkIndex),
          });
        }
        yield ct;
      }
    }

    // Input reached EOF
    if (queue.length === 0 && chunkIndex === 0n) {
      // Exact 0-byte payload rule: emit single i=0, is_final=0x01 empty chunk (16B GCM Tag)
      const nonce = buildStreamNonce(0n, 0x01);
      try {
        const ct = await aesGcmSeal(payloadCryptoKey, nonce, new Uint8Array(0), headerHash);
        if (onProgress) {
          onProgress({ phase: 'done', bytesProcessed: 0, totalBytes: 0, chunkIndex: 1 });
        }
        yield ct;
      } finally {
        zeroize(nonce);
      }
    } else {
      // 1 <= queue.length <= CHUNK_SIZE
      const finalLen = queue.length;
      const pt = queue.pull(finalLen);
      const nonce = buildStreamNonce(chunkIndex, 0x01);
      let ct;
      try {
        ct = await aesGcmSeal(payloadCryptoKey, nonce, pt, headerHash);
      } finally {
        zeroize(pt, nonce);
      }
      bytesProcessed += finalLen;
      chunkIndex += 1n;
      if (onProgress) {
        onProgress({
          phase: 'done',
          bytesProcessed,
          totalBytes: totalBytes ?? bytesProcessed,
          chunkIndex: Number(chunkIndex),
        });
      }
      yield ct;
    }
  } finally {
    queue.clear(false);
    zeroize(headerHash);
  }
}

/**
 * Encrypts a raw `Uint8Array` (default `flags = 0x00`) into a `.senc` v1 `Uint8Array`.
 *
 * @param {Uint8Array} plaintextBytes
 * @param {Parameters<typeof encryptRawStream>[1]} [options]
 * @returns {Promise<Uint8Array>}
 */
export async function encryptRawBytes(plaintextBytes, options = {}) {
  const chunks = [];
  for await (const chunk of encryptRawStream(asUint8(plaintextBytes), options)) {
    chunks.push(chunk);
  }
  return concatBytes(...chunks);
}

async function precheckEntriesForEmbeddedKeys(entries, options = {}) {
  const secrets = Array.isArray(options.sessionSecrets) ? [...options.sessionSecrets] : [];
  let normalizedPw = null;
  if (typeof options.password === 'string' && options.password.length > 0) {
    normalizedPw = options.password.normalize('NFC');
    secrets.push(normalizedPw);
  }
  if (typeof options.rescueKey === 'string' && options.rescueKey.trim().length > 0) {
    try {
      secrets.push(extractSingleKeyLine(options.rescueKey));
    } catch {
      secrets.push(options.rescueKey.trim());
    }
  } else if (options.rescueKey instanceof Uint8Array && options.rescueKey.byteLength === 32) {
    secrets.push(encodeRescueKey(options.rescueKey));
  }

  /** @type {Map<number, AsyncIterable<Uint8Array>>} */
  const replayedSources = new Map();
  /** @type {Array<AsyncIterator<Uint8Array>>} */
  const openIterators = [];

  try {
    for (let idx = 0; idx < entries.length; idx++) {
      const entry = entries[idx];
      if (typeof entry.path === 'string') {
        const normPath = entry.path.normalize('NFC');
        if (normalizedPw && normPath.includes(normalizedPw)) {
          throw new SumiFormatError(
            '輸入檔案路徑不得包含當前加密密碼，嚴禁將密碼與密文放進同一封存',
            'ERR_KEY_SEPARATION_VIOLATION',
          );
        }
        const pathOnlyCheck = inspectCandidatePlaintextForSecrets(normPath, new Uint8Array(0), secrets);
        if (pathOnlyCheck.blocked) {
          throw new SumiFormatError(
            pathOnlyCheck.reason || '禁止將密碼、私鑰或救援金鑰檔封裝進密文',
            'ERR_KEY_SEPARATION_VIOLATION',
          );
        }
      }
      if (entry.type === 'directory') continue;
      let sample = null;
      if (entry._sample instanceof Uint8Array) {
        sample = entry._sample.subarray(0, 4096);
      } else if (entry.sample instanceof Uint8Array) {
        sample = entry.sample.subarray(0, 4096);
      } else {
        const src = entry.data ?? entry.file;
        if (src instanceof Uint8Array) {
          sample = src.subarray(0, 4096);
        } else if (typeof Blob !== 'undefined' && src instanceof Blob) {
          sample = new Uint8Array(await src.slice(0, 4096).arrayBuffer());
        } else if (
          src &&
          (typeof src.getReader === 'function' ||
            typeof src[Symbol.asyncIterator] === 'function' ||
            typeof src[Symbol.iterator] === 'function')
        ) {
          const iter = byteSourceToChunks(src)[Symbol.asyncIterator]();
          openIterators.push(iter);
          const peeked = [];
          let collected = 0;
          while (collected < 4096) {
            const { done, value } = await iter.next();
            if (done) break;
            if (value && value.byteLength > 0) {
              const copy = cloneBytes(value);
              peeked.push(copy);
              collected += copy.byteLength;
            }
          }
          sample = concatBytes(...peeked).subarray(0, 4096);
          replayedSources.set(
            idx,
            (async function* () {
              try {
                for (const c of peeked) {
                  yield c;
                }
                while (true) {
                  const { done, value } = await iter.next();
                  if (done) break;
                  if (value && value.byteLength > 0) yield value;
                }
              } finally {
                if (typeof iter.return === 'function') {
                  await iter.return();
                }
              }
            })(),
          );
        } else {
          sample = new Uint8Array(0);
        }
      }
      const check = inspectCandidatePlaintextForSecrets(entry.path, sample, secrets);
      if (check.blocked) {
        throw new SumiFormatError(
          check.reason || '禁止將密碼、私鑰或救援金鑰檔封裝進密文',
          'ERR_KEY_SEPARATION_VIOLATION',
        );
      }
    }
    return replayedSources;
  } catch (err) {
    for (const it of openIterators) {
      if (typeof it.return === 'function') {
        try {
          await it.return();
        } catch {}
      }
    }
    throw err;
  }
}

/**
 * Normalizes file input descriptors (`data` or `file` Blob) and streams a PAX-TAR `.senc` v1 container (`flags = 0x01`).
 *
 * @param {Array<{
 *   path: string,
 *   type?: 'file' | 'directory',
 *   data?: Uint8Array | ReadableStream<Uint8Array> | AsyncIterable<Uint8Array> | Blob,
 *   file?: Blob,
 *   size?: number | bigint,
 *   mtime?: number,
 * }>} entries
 * @param {Parameters<typeof encryptRawStream>[1] & {
 *   preserveMtime?: boolean,
 *   sessionSecrets?: string[],
 *   _allowKeyMaterialInPayload?: boolean,
 * }} [options]
 * @returns {AsyncGenerator<Uint8Array>}
 */
export async function* sealFilesStream(entries, options = {}) {
  if (!Array.isArray(entries) || entries.length === 0) {
    throw new SumiFormatError('加密時至少需要提供 1 個檔案或目錄項目', 'ERR_EMPTY_INPUT');
  }
  let replayedSources = null;
  if (!options._allowKeyMaterialInPayload) {
    replayedSources = await precheckEntriesForEmbeddedKeys(entries, options);
  }

  let approxPayloadBytes = 1024; // 2x512 EOF blocks
  const normalizedEntries = entries.map((e, idx) => {
    const origSource = e.data !== undefined ? e.data : e.file;
    const dataSource =
      replayedSources && replayedSources.has(idx) ? replayedSources.get(idx) : origSource;
    let size = e.size;
    if (size === undefined) {
      if (origSource instanceof Uint8Array) size = origSource.byteLength;
      else if (typeof Blob !== 'undefined' && origSource instanceof Blob) size = origSource.size;
    }
    if (typeof size === 'number') {
      approxPayloadBytes += 512 + Math.ceil(size / 512) * 512;
    }
    return {
      path: e.path,
      type: e.type || 'file',
      data: dataSource,
      size,
      mtime: e.mtime,
    };
  });

  const tarStream = packTarStream(normalizedEntries, {
    preserveMtime: Boolean(options.preserveMtime),
  });

  yield* encryptRawStream(tarStream, {
    ...options,
    flags: FLAG_PAX_TAR,
    totalBytes: options.totalBytes ?? approxPayloadBytes,
  });
}

/**
 * Seals one or more files/directories into a `.senc` v1 `Uint8Array` (`flags = 0x01`, uncompressed PAX-TAR).
 * Encrypts filenames, relative paths, and metadata inside the ciphertext stream.
 *
 * @param {Parameters<typeof sealFilesStream>[0]} entries
 * @param {Parameters<typeof sealFilesStream>[1]} [options]
 * @returns {Promise<Uint8Array>}
 */
export async function sealFiles(entries, options = {}) {
  const chunks = [];
  for await (const chunk of sealFilesStream(entries, options)) {
    chunks.push(chunk);
  }
  return concatBytes(...chunks);
}

/**
 * Seals one or more files/directories into a segmented `Blob` (`8 MiB` segments) for bounded-RAM browser use.
 *
 * @param {Parameters<typeof sealFilesStream>[0]} entries
 * @param {Parameters<typeof sealFilesStream>[1]} [options]
 * @returns {Promise<{ blob: Blob, byteLength: number, headerInfo: ReturnType<typeof inspectHeader> }>}
 */
export async function sealFilesToBlob(entries, options = {}) {
  const blobSink = createBlobDecryptSink(DEFAULT_BLOB_SEGMENT_BYTES);
  let headerSlice = null;
  try {
    for await (const chunk of sealFilesStream(entries, options)) {
      if (!headerSlice) {
        headerSlice = cloneBytes(chunk);
      }
      blobSink.write(chunk);
    }
    const { blob, byteLength } = blobSink.commit();
    const headerInfo = inspectHeader(headerSlice, {
      _testAllowLowKdf: options._testAllowLowKdf,
    });
    return { blob, byteLength, headerInfo };
  } catch (err) {
    blobSink.abort();
    throw err;
  }
}

function normalizeExpectedHeaderHash(expected) {
  if (expected instanceof Uint8Array || expected instanceof ArrayBuffer) {
    const bytes = asUint8(expected);
    if (bytes.byteLength !== 32) {
      throw new SumiCryptoError();
    }
    return cloneBytes(bytes);
  }
  if (typeof expected === 'string') {
    if (expected.length !== 64 || !/^[0-9a-fA-F]{64}$/.test(expected)) {
      throw new SumiCryptoError();
    }
    return hexToBytes(expected);
  }
  throw new SumiCryptoError();
}

/**
 * Core streaming decryptor enforcing the 6-step verification sequence and 1-byte lookahead STREAM framing.
 * Guarantees ZERO plaintext commitment on any header limit, key mismatch, chunk tamper, truncation,
 * reorder, trailing garbage, or malicious PAX-TAR entry (`sink.abort()` is always invoked on failure).
 *
 * @template T
 * @param {Parameters<typeof byteSourceToChunks>[0]} ciphertextSource
 * @param {{ password?: string, secretKey?: string | Uint8Array, rescueKey?: string | Uint8Array }} credential
 * @param {{ write: (chunk: Uint8Array) => Promise<void> | void, commit: () => Promise<T> | T, abort: () => Promise<void> | void }} sink
 * @param {{
 *   mobilePolicy?: boolean,
 *   maxMemoryKiB?: number,
 *   maxTotalBytes?: number,
 *   expectedIsPaxTar?: boolean,
 *   expectedHeaderHash?: Uint8Array | ArrayBuffer | string,
 *   totalBytes?: number | null,
 *   onProgress?: ((info: { phase: string, bytesProcessed: number, totalBytes: number | null, chunkIndex: number }) => void) | null,
 *   _testAllowLowKdf?: boolean,
 *   _skipInternalTarValidator?: boolean,
 * }} [options]
 * @returns {Promise<{ header: ReturnType<typeof inspectHeader> & { headerHash: Uint8Array }, committed: T }>}
 */
export async function decryptStreamToSink(ciphertextSource, credential, sink, options = {}) {
  const queue = new ByteQueue();
  const totalBytes = options.totalBytes ?? getKnownSourceByteLength(ciphertextSource);
  const onProgress = options.onProgress || null;
  let headerHash = null;
  let expectedHashBytes = null;
  let committedDone = false;

  try {
    const iter = byteSourceToChunks(ciphertextSource)[Symbol.asyncIterator]();

    // Step 1: Read first 43 fixed bytes and validate magic/suite/flags/header_body_len bounds
    while (queue.length < HEADER_FIXED_BEFORE_BODY_LEN) {
      const { done, value } = await iter.next();
      if (done) break;
      queue.push(value);
    }
    if (queue.length < HEADER_FIXED_BEFORE_BODY_LEN) {
      throw new SumiFormatError('檔案過短或不是有效的 .senc 容器', 'ERR_INVALID_MAGIC');
    }

    const prefixBytes = queue.pull(HEADER_FIXED_BEFORE_BODY_LEN);
    const prefixInfo = parseHeaderPrefix(prefixBytes);
    const remainingHeaderLen = prefixInfo.totalHeaderLen - HEADER_FIXED_BEFORE_BODY_LEN;

    // Step 2: Read exact remaining header bytes (bounded <= 64 KiB) and parse TLV slots
    while (queue.length < remainingHeaderLen) {
      const { done, value } = await iter.next();
      if (done) break;
      queue.push(value);
    }
    if (queue.length < remainingHeaderLen) {
      throw new SumiFormatError('標頭遭到截斷', 'ERR_TRUNCATED_HEADER');
    }

    const restHeaderBytes = queue.pull(remainingHeaderLen);
    const fullHeaderBytes = concatBytes(prefixBytes, restHeaderBytes);
    const parsedHeader = parseHeader(fullHeaderBytes, options);
    if (
      options.expectedIsPaxTar !== undefined &&
      parsedHeader.isPaxTar !== Boolean(options.expectedIsPaxTar)
    ) {
      throw new SumiCryptoError();
    }
    if (options.expectedHeaderHash !== undefined && options.expectedHeaderHash !== null) {
      expectedHashBytes = normalizeExpectedHeaderHash(options.expectedHeaderHash);
      const preHeaderHash = await sha256Bytes(parsedHeader.rawHeader);
      const preMatch = constantTimeEqual(preHeaderHash, expectedHashBytes);
      zeroize(preHeaderHash);
      if (!preMatch) {
        throw new SumiCryptoError();
      }
    }

    if (onProgress) {
      onProgress({
        phase: parsedHeader.needsPassword ? 'kdf' : 'header',
        bytesProcessed: fullHeaderBytes.byteLength,
        totalBytes,
        chunkIndex: 0,
      });
    }

    // Steps 3, 4, 5: Unwrap DEK -> constant-time verify header_mac -> derive payloadCryptoKey
    const derived = await unwrapHeaderAndDerivePayloadKey(parsedHeader, credential, options);
    headerHash = derived.headerHash;
    if (expectedHashBytes !== null && !constantTimeEqual(headerHash, expectedHashBytes)) {
      throw new SumiCryptoError();
    }
    const payloadCryptoKey = derived.payloadCryptoKey;

    const tarValidator =
      parsedHeader.isPaxTar && !options._skipInternalTarValidator
        ? new StreamingTarDecoder({ verifyOnly: true, maxTotalBytes: options.maxTotalBytes })
        : null;

    // Step 6: Authenticate STREAM chunks with 1-byte lookahead (CHUNK_CIPHERTEXT_SIZE + 1 = 65,553 B).
    // Cryptographic Dominance Invariant: Any PAX-TAR / sink payload format error is captured and
    // deferred until ALL STREAM AEAD chunks through the final 0x01 chunk and EOF are authenticated,
    // preventing truncated/tampered ciphertexts from leaking internal archive metadata via format errors.
    let chunkIndex = 0n;
    let bytesProcessed = fullHeaderBytes.byteLength;
    let bytesSinceYield = 0;
    const yieldEveryBytes =
      typeof options.yieldEveryBytes === 'number' && options.yieldEveryBytes > 0
        ? options.yieldEveryBytes
        : 0;
    let sourceDone = false;
    let deferredPayloadError = null;

    while (!sourceDone) {
      while (queue.length <= CHUNK_CIPHERTEXT_SIZE) {
        const { done, value } = await iter.next();
        if (done) {
          sourceDone = true;
          break;
        }
        queue.push(value);
      }

      while (queue.length > CHUNK_CIPHERTEXT_SIZE) {
        if (chunkIndex >= MAX_CHUNKS_BIGINT) {
          throw new SumiLimitError(
            `STREAM 分塊數超過 16 GiB 安全上限（最大 ${MAX_CHUNKS_BIGINT.toString()} 塊）`,
            'ERR_CHUNK_LIMIT',
          );
        }
        const ct = queue.pull(CHUNK_CIPHERTEXT_SIZE);
        const nonce = buildStreamNonce(chunkIndex, 0x00);
        let pt;
        try {
          pt = await aesGcmOpen(payloadCryptoKey, nonce, ct, headerHash);
        } finally {
          zeroize(nonce);
        }
        try {
          if (!deferredPayloadError) {
            try {
              if (tarValidator) {
                await tarValidator.write(pt);
              }
              await sink.write(pt);
            } catch (payloadErr) {
              deferredPayloadError = payloadErr;
            }
          }
        } finally {
          zeroize(pt);
        }
        bytesProcessed += CHUNK_CIPHERTEXT_SIZE;
        bytesSinceYield += CHUNK_CIPHERTEXT_SIZE;
        chunkIndex += 1n;
        if (onProgress) {
          onProgress({
            phase: 'verifying',
            bytesProcessed,
            totalBytes,
            chunkIndex: Number(chunkIndex),
          });
        }
        if (yieldEveryBytes > 0 && bytesSinceYield >= yieldEveryBytes) {
          bytesSinceYield = 0;
          await new Promise((r) => setTimeout(r, 0));
        }
      }
    }

    // Reached EOF on ciphertext stream: verify final `is_final = 0x01` chunk
    if (queue.length === 0) {
      // Missing payload after header
      throw new SumiCryptoError();
    }
    if (chunkIndex >= MAX_CHUNKS_BIGINT) {
      throw new SumiLimitError(
        `STREAM 分塊數超過 16 GiB 安全上限（最大 ${MAX_CHUNKS_BIGINT.toString()} 塊）`,
        'ERR_CHUNK_LIMIT',
      );
    }
    if (queue.length < GCM_TAG_LEN) {
      // Truncated GCM tag
      throw new SumiCryptoError();
    }
    // Spec §5.2 rule 2: when i > 0, an empty 0-byte 0x01 final chunk (16-byte tag only) is ILLEGAL
    if (chunkIndex > 0n && queue.length === GCM_TAG_LEN) {
      throw new SumiCryptoError();
    }

    const finalCtLen = queue.length;
    const finalCt = queue.pull(finalCtLen);
    const finalNonce = buildStreamNonce(chunkIndex, 0x01);
    let finalPt;
    try {
      finalPt = await aesGcmOpen(payloadCryptoKey, finalNonce, finalCt, headerHash);
    } finally {
      zeroize(finalNonce);
    }
    try {
      if (!deferredPayloadError) {
        if (tarValidator) {
          await tarValidator.write(finalPt);
          await tarValidator.finish();
        }
        await sink.write(finalPt);
      }
    } finally {
      zeroize(finalPt);
    }

    if (deferredPayloadError) {
      throw deferredPayloadError;
    }

    bytesProcessed += finalCtLen;
    chunkIndex += 1n;

    // ONLY commit after final 0x01 GCM tag, EOF check, and full PAX-TAR validation succeed
    const committed = await sink.commit();
    committedDone = true;

    if (onProgress) {
      onProgress({
        phase: 'done',
        bytesProcessed,
        totalBytes: totalBytes ?? bytesProcessed,
        chunkIndex: Number(chunkIndex),
      });
    }

    const headerHashCopy = cloneBytes(headerHash);
    const headerHashHex = bytesToHex(headerHashCopy);

    return {
      header: {
        suiteId: parsedHeader.suiteId,
        flags: parsedHeader.flags,
        isPaxTar: parsedHeader.isPaxTar,
        totalHeaderLen: parsedHeader.totalHeaderLen,
        slotCount: parsedHeader.slotCount,
        mode: parsedHeader.mode,
        needsPassword: parsedHeader.needsPassword,
        acceptsPqSecretKey: parsedHeader.acceptsPqSecretKey,
        acceptsRescueKey: parsedHeader.acceptsRescueKey,
        pqSlotCount: parsedHeader.pqSlotCount,
        hasRescueSlot: parsedHeader.hasRescueSlot,
        kdfParams: parsedHeader.kdfParams,
        headerHash: headerHashCopy,
        headerHashHex,
      },
      committed,
    };
  } catch (err) {
    if (!committedDone) {
      await sink.abort();
    }
    throw err;
  } finally {
    // Do not zeroize input ciphertext slices (may alias caller's input Uint8Array)
    queue.clear(false);
    if (headerHash) zeroize(headerHash);
    if (expectedHashBytes) zeroize(expectedHashBytes);
  }
}

/**
 * Decrypts a `.senc` v1 stream into a raw `Uint8Array` payload (after verifying header MAC and all chunks).
 *
 * @param {Parameters<typeof byteSourceToChunks>[0]} ciphertextSource
 * @param {{ password?: string, secretKey?: string | Uint8Array, rescueKey?: string | Uint8Array }} credential
 * @param {Parameters<typeof decryptStreamToSink>[3]} [options]
 * @returns {Promise<{ header: ReturnType<typeof inspectHeader>, plaintext: Uint8Array }>}
 */
export async function decryptRawBytes(ciphertextSource, credential, options = {}) {
  const sink = createMemoryDecryptSink(options.maxTotalBytes ?? MAX_PLAINTEXT_BYTES);
  const { header, committed } = await decryptStreamToSink(
    ciphertextSource,
    credential,
    sink,
    options,
  );
  return { header, plaintext: committed };
}

/**
 * Decrypts and unseals a `.senc` v1 container into validated file entries (`Uint8Array` per file)
 * or `rawPlaintext` when `flags === 0x00`.
 *
 * @param {Parameters<typeof byteSourceToChunks>[0]} ciphertextSource
 * @param {{ password?: string, secretKey?: string | Uint8Array, rescueKey?: string | Uint8Array }} credential
 * @param {Parameters<typeof decryptStreamToSink>[3]} [options]
 */
export async function unsealBytes(ciphertextSource, credential, options = {}) {
  const { header, plaintext } = await decryptRawBytes(ciphertextSource, credential, options);
  if (header.isPaxTar) {
    try {
      const files = await unpackTarBytes(plaintext, { maxTotalBytes: options.maxTotalBytes });
      return {
        header,
        isPaxTar: true,
        files,
        rawPlaintext: null,
      };
    } finally {
      zeroize(plaintext);
    }
  }
  return {
    header,
    isPaxTar: false,
    files: [],
    rawPlaintext: plaintext,
  };
}

/**
 * Decrypts and unseals a `.senc` v1 container into bounded-memory `Blob` objects (`8 MiB` segmented staging)
 * suitable for Browser / Web Worker / Offline Decryptor download flows.
 * Zero blobs are returned unless the final `0x01` GCM chunk and PAX-TAR checks succeed.
 *
 * @param {Parameters<typeof byteSourceToChunks>[0]} ciphertextSource
 * @param {{ password?: string, secretKey?: string | Uint8Array, rescueKey?: string | Uint8Array }} credential
 * @param {Parameters<typeof decryptStreamToSink>[3]} [options]
 */
export async function unsealToBlobs(ciphertextSource, credential, options = {}) {
  // Peek header flags first from prefix (up to 64 KiB) to pick TarBlobStagingSink vs BlobDecryptSink
  let prefixSample;
  if (ciphertextSource instanceof Uint8Array) {
    prefixSample = ciphertextSource.subarray(0, 65536);
  } else if (ciphertextSource instanceof ArrayBuffer) {
    prefixSample = new Uint8Array(ciphertextSource, 0, Math.min(65536, ciphertextSource.byteLength));
  } else if (typeof Blob !== 'undefined' && ciphertextSource instanceof Blob) {
    prefixSample = new Uint8Array(await ciphertextSource.slice(0, 65536).arrayBuffer());
  } else {
    // Fallback for generic stream: buffer into memory sink or collect
    const res = await unsealBytes(ciphertextSource, credential, options);
    if (res.isPaxTar) {
      return {
        header: res.header,
        isPaxTar: true,
        files: res.files.map((f) => ({
          path: f.path,
          type: f.type,
          size: f.size,
          mtime: f.mtime,
          blob: new Blob([f.data], { type: 'application/octet-stream' }),
        })),
        rawBlob: null,
      };
    }
    return {
      header: res.header,
      isPaxTar: false,
      files: [],
      rawBlob: new Blob([res.rawPlaintext], { type: 'application/octet-stream' }),
    };
  }

  const info = inspectHeader(prefixSample, options);
  if (
    options.expectedIsPaxTar !== undefined &&
    info.isPaxTar !== Boolean(options.expectedIsPaxTar)
  ) {
    throw new SumiCryptoError();
  }
  const maxTotalBytes = options.maxTotalBytes ?? MAX_PLAINTEXT_BYTES;
  if (info.isPaxTar) {
    const tarSink = createTarBlobStagingSink(DEFAULT_BLOB_SEGMENT_BYTES, maxTotalBytes);
    const { header, committed } = await decryptStreamToSink(
      ciphertextSource,
      credential,
      tarSink,
      {
        ...options,
        expectedIsPaxTar: true,
        expectedHeaderHash: options.expectedHeaderHash ?? info.headerHashHex,
        // TarBlobStagingSink runs StreamingTarDecoder + finish() internally before commit()
        _skipInternalTarValidator: true,
      },
    );
    return {
      header,
      isPaxTar: true,
      files: committed,
      rawBlob: null,
    };
  }

  const blobSink = createBlobDecryptSink(DEFAULT_BLOB_SEGMENT_BYTES, maxTotalBytes);
  const { header, committed } = await decryptStreamToSink(
    ciphertextSource,
    credential,
    blobSink,
    {
      ...options,
      expectedIsPaxTar: false,
      expectedHeaderHash: options.expectedHeaderHash ?? info.headerHashHex,
    },
  );
  return {
    header,
    isPaxTar: false,
    files: [],
    rawBlob: committed.blob,
  };
}

/**
 * O(1)-memory full container verification pass (Pass 1 of Spec §7.2 Two-Pass Strategy B).
 * Verifies header, key commitment MAC, all STREAM AES-256-GCM chunks, final `0x01` tag,
 * and full PAX-TAR archive safety with zero bytes retained or written to disk.
 *
 * @param {Parameters<typeof byteSourceToChunks>[0]} ciphertextSource
 * @param {{ password?: string, secretKey?: string | Uint8Array, rescueKey?: string | Uint8Array }} credential
 * @param {Parameters<typeof decryptStreamToSink>[3]} [options]
 */
export async function verifyContainerIntegrity(ciphertextSource, credential, options = {}) {
  const nullSink = {
    write() {},
    commit() {
      return true;
    },
    abort() {},
  };
  const { header } = await decryptStreamToSink(ciphertextSource, credential, nullSink, options);
  return header;
}
