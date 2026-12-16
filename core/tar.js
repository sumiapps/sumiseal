import {
  MAX_PLAINTEXT_BYTES,
  TAR_BLOCK_SIZE,
  TAR_MAX_DEPTH,
  TAR_MAX_ENTRIES,
  TAR_MAX_PATH_BYTES,
  TAR_MAX_PAX_EXT_BYTES,
} from './constants.js';
import { SumiFormatError, SumiLimitError } from './errors.js';
import {
  asciiBytes,
  asUint8,
  concatBytes,
  utf8DecodeStrict,
  utf8Encode,
  zeroize,
} from './bytes.js';

const WINDOWS_RESERVED_RE = /^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\..*)?$/i;

/**
 * Validates and normalizes an archive-relative path per SumiSeal V1 PAX-TAR security rules:
 * - Unicode NFC normalized
 * - Rejects leading '/', any '\', drive prefixes ('C:'), control chars (0x00..0x1f, 0x7f)
 * - Rejects empty segments ('//'), '.', '..'
 * - Rejects segments ending with '.' or ' '
 * - Rejects Windows reserved device names (CON, PRN, AUX, NUL, COM1..9, LPT1..9)
 * - Enforces segment depth <= 32 and UTF-8 byte length <= 1024
 *
 * @param {string} rawPath
 * @param {boolean} [isDirectory=false]
 * @returns {{ normalizedPath: string, collisionKey: string }}
 */
export function validateAndNormalizeTarPath(rawPath, isDirectory = false) {
  if (typeof rawPath !== 'string' || rawPath.length === 0) {
    throw new SumiFormatError('TAR 條目路徑不得為空', 'ERR_TAR_PATH');
  }
  let p = rawPath.normalize('NFC');
  for (let i = 0; i < p.length; i++) {
    const code = p.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      throw new SumiFormatError('TAR 路徑包含非法控制字元', 'ERR_TAR_CONTROL_CHAR');
    }
  }
  if (p.startsWith('/') || p.includes('\\') || /^[A-Za-z]:/.test(p)) {
    throw new SumiFormatError('拒絕絕對路徑或反斜線路徑', 'ERR_TAR_ABSOLUTE_PATH');
  }
  if (isDirectory && p.endsWith('/')) {
    p = p.slice(0, -1);
  } else if (!isDirectory && p.endsWith('/')) {
    throw new SumiFormatError('一般檔案路徑不得以斜線結尾', 'ERR_TAR_PATH');
  }
  if (p.length === 0) {
    throw new SumiFormatError('TAR 目錄路徑不得為根空字串', 'ERR_TAR_PATH');
  }

  const segments = p.split('/');
  if (segments.length > TAR_MAX_DEPTH) {
    throw new SumiLimitError(
      `TAR 目錄深度 ${segments.length} 超過上限 ${TAR_MAX_DEPTH}`,
      'ERR_TAR_DEPTH_LIMIT',
    );
  }

  for (const seg of segments) {
    if (seg === '' || seg === '.' || seg === '..') {
      throw new SumiFormatError('拒絕路徑穿越或非法區段', 'ERR_TAR_PATH_TRAVERSAL');
    }
    if (seg.endsWith('.') || seg.endsWith(' ')) {
      throw new SumiFormatError('拒絕結尾含句點或空白之檔名', 'ERR_TAR_INVALID_SEGMENT');
    }
    if (WINDOWS_RESERVED_RE.test(seg)) {
      throw new SumiFormatError('拒絕系統保留裝置檔名', 'ERR_TAR_RESERVED_NAME');
    }
  }

  const encoded = utf8Encode(p);
  if (encoded.byteLength > TAR_MAX_PATH_BYTES) {
    throw new SumiLimitError(
      `TAR 路徑位元組長度 ${encoded.byteLength} 超過上限 ${TAR_MAX_PATH_BYTES}`,
      'ERR_TAR_PATH_LEN_LIMIT',
    );
  }

    return {
      normalizedPath: p,
      collisionKey: p.toLowerCase(),
    };
  }

function createTarCollisionTracker() {
  return {
    seenExact: new Set(),
    seenFiles: new Set(),
    seenDirs: new Set(),
  };
}

function registerTarPathCollision(tracker, collisionKey, isDir) {
  if (tracker.seenExact.has(collisionKey)) {
    throw new SumiFormatError('TAR 封存含重複或大小寫碰撞路徑', 'ERR_TAR_DUPLICATE');
  }
  const parts = collisionKey.split('/');
  let prefix = '';
  for (let i = 0; i < parts.length - 1; i++) {
    prefix = i === 0 ? parts[0] : `${prefix}/${parts[i]}`;
    if (tracker.seenFiles.has(prefix)) {
      throw new SumiFormatError('TAR 封存含檔案與目錄路徑前綴碰撞', 'ERR_TAR_DUPLICATE');
    }
    tracker.seenDirs.add(prefix);
  }
  if (isDir) {
    if (tracker.seenFiles.has(collisionKey)) {
      throw new SumiFormatError('TAR 封存含檔案與目錄路徑前綴碰撞', 'ERR_TAR_DUPLICATE');
    }
    tracker.seenDirs.add(collisionKey);
  } else {
    if (tracker.seenDirs.has(collisionKey)) {
      throw new SumiFormatError('TAR 封存含檔案與目錄路徑前綴碰撞', 'ERR_TAR_DUPLICATE');
    }
    tracker.seenFiles.add(collisionKey);
  }
  tracker.seenExact.add(collisionKey);
}

function writeAsciiField(block, offset, maxLen, str) {
  const bytes = utf8Encode(str);
  const count = Math.min(bytes.byteLength, maxLen);
  block.set(bytes.subarray(0, count), offset);
}

function writeOctalField(block, offset, fieldLen, value) {
  const digits = fieldLen - 1;
  const oct = BigInt(value).toString(8).padStart(digits, '0');
  if (oct.length > digits) {
    throw new RangeError(`Octal value overflows ${fieldLen}-byte TAR field`);
  }
  for (let i = 0; i < digits; i++) {
    block[offset + i] = oct.charCodeAt(i);
  }
  block[offset + digits] = 0;
}

function finalizeTarChecksum(block) {
  // Fill checksum bytes 148..155 with ASCII space (0x20)
  block.fill(0x20, 148, 156);
  let sum = 0;
  for (let i = 0; i < TAR_BLOCK_SIZE; i++) {
    sum += block[i];
  }
  const oct = sum.toString(8).padStart(6, '0');
  for (let i = 0; i < 6; i++) {
    block[148 + i] = oct.charCodeAt(i);
  }
  block[154] = 0;
  block[155] = 0x20;
}

function verifyTarChecksum(block) {
  // Parse octal checksum stored at 148..155
  const raw = readTarNullTerminatedAscii(block, 148, 8).trim();
  if (!/^[0-7]{1,7}$/.test(raw)) {
    return false;
  }
  const expected = Number.parseInt(raw, 8);
  let unsignedSum = 0;
  let signedSum = 0;
  for (let i = 0; i < TAR_BLOCK_SIZE; i++) {
    const b = i >= 148 && i < 156 ? 0x20 : block[i];
    unsignedSum += b;
    signedSum += b > 127 ? b - 256 : b;
  }
  return expected === unsignedSum || expected === signedSum;
}

function isZeroBlock(block) {
  for (let i = 0; i < TAR_BLOCK_SIZE; i++) {
    if (block[i] !== 0) return false;
  }
  return true;
}

function readTarNullTerminatedBytes(block, offset, len) {
  let end = offset;
  const limit = offset + len;
  while (end < limit && block[end] !== 0) {
    end++;
  }
  return block.subarray(offset, end);
}

function readTarNullTerminatedAscii(block, offset, len) {
  return utf8DecodeStrict(readTarNullTerminatedBytes(block, offset, len));
}

function parseTarOctal(block, offset, len) {
  const str = readTarNullTerminatedAscii(block, offset, len).trim();
  if (str.length === 0) return 0n;
  if (!/^[0-7]+$/.test(str)) {
    throw new SumiFormatError('TAR 標頭八進位欄位格式錯誤', 'ERR_TAR_HEADER');
  }
  return BigInt('0o' + str);
}

/**
 * Formats a single POSIX.1-2001 PAX extended header record: "%d %s=%s\n"
 * where %d is the exact total byte length of the record including %d itself.
 * @param {string} key
 * @param {string} value
 * @returns {Uint8Array}
 */
export function encodePaxRecord(key, value) {
  const bodyBytes = utf8Encode(`${key}=${value}\n`);
  let totalLen = bodyBytes.byteLength + 2; // initial estimate (1 digit + space)
  while (true) {
    const prefixStr = `${totalLen} `;
    const candidate = prefixStr.length + bodyBytes.byteLength;
    if (candidate === totalLen) {
      return concatBytes(asciiBytes(prefixStr), bodyBytes);
    }
    totalLen = candidate;
  }
}

/**
 * Parses POSIX.1-2001 PAX extended header payload bytes.
 * Only permits whitelisted keys ('path', 'size', 'mtime') and rejects 'linkpath', 'GNU.sparse.*', etc.
 * @param {Uint8Array} bytes
 * @returns {{ path?: string, size?: bigint, mtime?: number }}
 */
export function parsePaxRecords(bytes) {
  const buf = asUint8(bytes);
  if (buf.byteLength > TAR_MAX_PAX_EXT_BYTES) {
    throw new SumiLimitError('PAX 擴充標頭超過 64 KiB 上限', 'ERR_TAR_PAX_LIMIT');
  }
  let pos = 0;
  /** @type {{ path?: string, size?: bigint, mtime?: number }} */
  const result = {};

  while (pos < buf.byteLength) {
    let spaceIdx = -1;
    for (let i = pos; i < Math.min(buf.byteLength, pos + 16); i++) {
      if (buf[i] === 0x20) {
        spaceIdx = i;
        break;
      }
    }
    if (spaceIdx <= pos) {
      throw new SumiFormatError('PAX 擴充記錄缺少長度前綴', 'ERR_TAR_PAX_SYNTAX');
    }
    const lenStr = utf8DecodeStrict(buf.subarray(pos, spaceIdx));
    if (!/^[1-9][0-9]*$/.test(lenStr)) {
      throw new SumiFormatError('PAX 擴充記錄長度非十進位正整數', 'ERR_TAR_PAX_SYNTAX');
    }
    const recLen = Number.parseInt(lenStr, 10);
    if (recLen < spaceIdx - pos + 3 || pos + recLen > buf.byteLength) {
      throw new SumiFormatError('PAX 擴充記錄長度越界', 'ERR_TAR_PAX_SYNTAX');
    }
    if (buf[pos + recLen - 1] !== 0x0a) {
      throw new SumiFormatError('PAX 擴充記錄缺少換行結尾', 'ERR_TAR_PAX_SYNTAX');
    }
    const kvStr = utf8DecodeStrict(buf.subarray(spaceIdx + 1, pos + recLen - 1));
    const eqIdx = kvStr.indexOf('=');
    if (eqIdx <= 0) {
      throw new SumiFormatError('PAX 擴充記錄缺少鍵值分隔符', 'ERR_TAR_PAX_SYNTAX');
    }
    const key = kvStr.slice(0, eqIdx);
    const val = kvStr.slice(eqIdx + 1);

    if (
      key === 'linkpath' ||
      key.startsWith('GNU.sparse') ||
      key.startsWith('SCHILY.dev')
    ) {
      throw new SumiFormatError('PAX 擴充標頭含禁止屬性', 'ERR_TAR_FORBIDDEN_TYPE');
    }

    if (key === 'path') {
      result.path = val;
    } else if (key === 'size') {
      if (!/^[0-9]+$/.test(val)) {
        throw new SumiFormatError('PAX size 屬性非法', 'ERR_TAR_PAX_SYNTAX');
      }
      result.size = BigInt(val);
    } else if (key === 'mtime') {
      const parsed = Number.parseFloat(val);
      if (!Number.isFinite(parsed) || parsed < 0) {
        throw new SumiFormatError('PAX mtime 屬性非法', 'ERR_TAR_PAX_SYNTAX');
      }
      result.mtime = Math.floor(parsed);
    } else {
      // Spec §6.2.2 strictly whitelists ONLY 'path', 'size', and 'mtime'
      throw new SumiFormatError('PAX 擴充標頭含未授權屬性', 'ERR_TAR_PAX_KEY');
    }

    pos += recLen;
  }

  return result;
}

function buildUstarBlock({ name, mode, sizeBigInt, mtime, typeflagChar }) {
  const block = new Uint8Array(TAR_BLOCK_SIZE);
  writeAsciiField(block, 0, 100, name);
  writeOctalField(block, 100, 8, mode);
  writeOctalField(block, 108, 8, 0); // uid = 0
  writeOctalField(block, 116, 8, 0); // gid = 0
  const maxUstarSize = 0o77777777777n;
  writeOctalField(block, 124, 12, sizeBigInt > maxUstarSize ? 0n : sizeBigInt);
  writeOctalField(block, 136, 12, mtime);
  block[156] = typeflagChar.charCodeAt(0);
  // magic = "ustar\0", version = "00"
  writeAsciiField(block, 257, 6, 'ustar');
  block[262] = 0;
  block[263] = 0x30;
  block[264] = 0x30;
  // uname / gname intentionally left all-zero
  writeOctalField(block, 329, 8, 0);
  writeOctalField(block, 337, 8, 0);
  finalizeTarChecksum(block);
  return block;
}

async function* toByteChunks(data) {
  if (data instanceof Uint8Array) {
    if (data.byteLength > 0) yield asUint8(data);
    return;
  }
  if (typeof Blob !== 'undefined' && data instanceof Blob) {
    yield* toByteChunks(data.stream());
    return;
  }
  if (data && typeof data.getReader === 'function') {
    const reader = data.getReader();
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value && value.byteLength > 0) yield asUint8(value);
      }
    } finally {
      reader.releaseLock();
    }
    return;
  }
  if (data && typeof data[Symbol.asyncIterator] === 'function') {
    for await (const chunk of data) {
      if (chunk && chunk.byteLength > 0) yield asUint8(chunk);
    }
    return;
  }
  if (data && typeof data[Symbol.iterator] === 'function') {
    for (const chunk of data) {
      if (chunk && chunk.byteLength > 0) yield asUint8(chunk);
    }
    return;
  }
  throw new TypeError('Unsupported TAR entry data source');
}

/**
 * Streams a list of entries as a restricted uncompressed POSIX.1-2001 PAX-TAR archive (STORE only).
 * Zeroes uid, gid, uname, gname, and zeroes mtime unless `options.preserveMtime === true`.
 *
 * @param {Array<{
 *   path: string,
 *   type?: 'file' | 'directory',
 *   data?: Uint8Array | ReadableStream<Uint8Array> | AsyncIterable<Uint8Array> | Blob,
 *   size?: number | bigint,
 *   mtime?: number,
 * }>} entries
 * @param {{ preserveMtime?: boolean }} [options]
 * @returns {AsyncGenerator<Uint8Array>}
 */
export async function* packTarStream(entries, options = {}) {
  if (!Array.isArray(entries) || entries.length === 0) {
    throw new SumiFormatError('PAX-TAR 封存至少需要 1 個項目', 'ERR_TAR_EMPTY');
  }
  if (entries.length > TAR_MAX_ENTRIES) {
    throw new SumiLimitError(
      `PAX-TAR 項目數量 ${entries.length} 超過上限 ${TAR_MAX_ENTRIES}`,
      'ERR_TAR_ENTRY_LIMIT',
    );
  }

  const collisionTracker = createTarCollisionTracker();

  for (let idx = 0; idx < entries.length; idx++) {
    const entry = entries[idx];
    const isDir = entry.type === 'directory';
    const { normalizedPath, collisionKey } = validateAndNormalizeTarPath(entry.path, isDir);
    registerTarPathCollision(collisionTracker, collisionKey, isDir);

    let sizeBigInt = 0n;
    if (!isDir) {
      if (entry.data instanceof Uint8Array) {
        sizeBigInt = BigInt(entry.data.byteLength);
      } else if (typeof Blob !== 'undefined' && entry.data instanceof Blob) {
        sizeBigInt = BigInt(entry.data.size);
      } else if (entry.size !== undefined) {
        sizeBigInt = BigInt(entry.size);
      } else {
        throw new SumiFormatError(
          `串流 TAR 檔案條目必須提供已知位元組大小 size：${normalizedPath}`,
          'ERR_TAR_MISSING_SIZE',
        );
      }
      if (sizeBigInt < 0n) {
        throw new SumiFormatError('TAR 檔案大小不得為負數', 'ERR_TAR_SIZE');
      }
    }

    const mtime = options.preserveMtime && Number.isInteger(entry.mtime) && entry.mtime > 0
      ? entry.mtime
      : 0;

    const tarDisplayPath = isDir ? `${normalizedPath}/` : normalizedPath;
    const pathBytes = utf8Encode(tarDisplayPath);
    const hasNonAscii = pathBytes.some((b) => b > 0x7f);
    const maxUstarSize = 0o77777777777n;
    const needsPax = hasNonAscii || pathBytes.byteLength > 100 || sizeBigInt > maxUstarSize;

    if (needsPax) {
      const paxParts = [encodePaxRecord('path', tarDisplayPath)];
      if (sizeBigInt > maxUstarSize) {
        paxParts.push(encodePaxRecord('size', sizeBigInt.toString()));
      }
      const paxPayload = concatBytes(...paxParts);
      const paxHeaderBlock = buildUstarBlock({
        name: `PaxHeaders.0/entry_${idx}`,
        mode: 0o644,
        sizeBigInt: BigInt(paxPayload.byteLength),
        mtime: 0,
        typeflagChar: 'x',
      });
      yield paxHeaderBlock;
      yield paxPayload;
      const paxRem = paxPayload.byteLength % TAR_BLOCK_SIZE;
      if (paxRem !== 0) {
        yield new Uint8Array(TAR_BLOCK_SIZE - paxRem);
      }
    }

    const asciiFallbackName = needsPax
      ? `entry_${idx}${isDir ? '/' : ''}`
      : tarDisplayPath;

    const ustarBlock = buildUstarBlock({
      name: asciiFallbackName,
      mode: isDir ? 0o755 : 0o644,
      sizeBigInt,
      mtime,
      typeflagChar: isDir ? '5' : '0',
    });
    yield ustarBlock;

    if (!isDir && sizeBigInt > 0n) {
      let written = 0n;
      for await (const chunk of toByteChunks(entry.data)) {
        written += BigInt(chunk.byteLength);
        if (written > sizeBigInt) {
          throw new SumiFormatError(
            `檔案實際讀取位元組超過宣告大小：${normalizedPath}`,
            'ERR_TAR_SIZE_MISMATCH',
          );
        }
        yield chunk;
      }
      if (written !== sizeBigInt) {
        throw new SumiFormatError(
          `檔案實際讀取位元組小於宣告大小：${normalizedPath}`,
          'ERR_TAR_SIZE_MISMATCH',
        );
      }
      const rem = Number(sizeBigInt % BigInt(TAR_BLOCK_SIZE));
      if (rem !== 0) {
        yield new Uint8Array(TAR_BLOCK_SIZE - rem);
      }
    }
  }

  // Two consecutive 512-byte zero blocks for standard TAR EOF
  yield new Uint8Array(TAR_BLOCK_SIZE * 2);
}

/**
 * Packs entries into a single Uint8Array uncompressed PAX-TAR archive.
 * @param {Parameters<typeof packTarStream>[0]} entries
 * @param {Parameters<typeof packTarStream>[1]} [options]
 * @returns {Promise<Uint8Array>}
 */
export async function packTarEntries(entries, options = {}) {
  const chunks = [];
  for await (const chunk of packTarStream(entries, options)) {
    chunks.push(chunk);
  }
  return concatBytes(...chunks);
}

/**
 * O(1)-memory streaming PAX-TAR security validator and extractor.
 * Enforces every rule in Spec §6.2 (checksum, typeflag whitelist '0'|'5'|'x',
 * no symlinks/hardlinks/devices/global-pax/sparse, strict path normalization,
 * NFC + case-insensitive duplicate collision rejection, and strict EOF check).
 */
export class StreamingTarDecoder {
  /**
   * @param {{
   *   verifyOnly?: boolean,
   *   maxTotalBytes?: number | bigint,
   *   onEntryStart?: (meta: { path: string, type: 'file' | 'directory', size: number, mtime: number }) => Promise<void> | void,
   *   onEntryData?: (chunk: Uint8Array) => Promise<void> | void,
   *   onEntryEnd?: () => Promise<void> | void,
   * }} [handlers]
   */
  constructor(handlers = {}) {
    this.verifyOnly = Boolean(handlers.verifyOnly);
    this.maxTotalBytesBig = BigInt(handlers.maxTotalBytes ?? MAX_PLAINTEXT_BYTES);
    this.onEntryStart = handlers.onEntryStart || null;
    this.onEntryData = handlers.onEntryData || null;
    this.onEntryEnd = handlers.onEntryEnd || null;

    this.state = 'HEADER'; // 'HEADER' | 'PAX_DATA' | 'PAX_PAD' | 'FILE_DATA' | 'FILE_PAD' | 'EOF_SECOND_ZERO' | 'EOF_TRAILING_ZEROS'
    this.blockBuf = new Uint8Array(TAR_BLOCK_SIZE);
    this.blockFilled = 0;

    this.pendingPax = null;
    this.paxChunks = [];
    this.paxRemaining = 0;
    this.padRemaining = 0;
    this.fileRemaining = 0n;

    this.entryCount = 0;
    this.totalUnpackedBytes = 0n;
    this.collisionTracker = createTarCollisionTracker();
    /** @type {Array<{ path: string, type: 'file' | 'directory', size: number, mtime: number }>} */
    this.manifest = [];
  }

  /**
   * Feeds a chunk of decrypted TAR bytes into the state machine.
   * @param {Uint8Array} chunk
   */
  async write(chunk) {
    const buf = asUint8(chunk);
    let offset = 0;

    while (offset < buf.byteLength) {
      if (
        this.state === 'HEADER' ||
        this.state === 'EOF_SECOND_ZERO' ||
        this.state === 'EOF_TRAILING_ZEROS'
      ) {
        const need = TAR_BLOCK_SIZE - this.blockFilled;
        const take = Math.min(need, buf.byteLength - offset);
        this.blockBuf.set(buf.subarray(offset, offset + take), this.blockFilled);
        this.blockFilled += take;
        offset += take;
        if (this.blockFilled === TAR_BLOCK_SIZE) {
          this.blockFilled = 0;
          await this._processBlock(this.blockBuf);
        }
      } else if (this.state === 'PAX_DATA') {
        const take = Math.min(this.paxRemaining, buf.byteLength - offset);
        this.paxChunks.push(buf.slice(offset, offset + take));
        this.paxRemaining -= take;
        offset += take;
        if (this.paxRemaining === 0) {
          const paxBytes = concatBytes(...this.paxChunks);
          this.paxChunks = [];
          this.pendingPax = parsePaxRecords(paxBytes);
          this.state = this.padRemaining > 0 ? 'PAX_PAD' : 'HEADER';
        }
      } else if (this.state === 'PAX_PAD' || this.state === 'FILE_PAD') {
        const take = Math.min(this.padRemaining, buf.byteLength - offset);
        // Padding bytes ignored (standard TAR 512-byte alignment)
        this.padRemaining -= take;
        offset += take;
        if (this.padRemaining === 0) {
          this.state = 'HEADER';
        }
      } else if (this.state === 'FILE_DATA') {
        const availBig = BigInt(buf.byteLength - offset);
        const takeBig = availBig < this.fileRemaining ? availBig : this.fileRemaining;
        const take = Number(takeBig);
        if (!this.verifyOnly && this.onEntryData && take > 0) {
          await this.onEntryData(buf.subarray(offset, offset + take));
        }
        this.fileRemaining -= takeBig;
        offset += take;
        if (this.fileRemaining === 0n) {
          if (!this.verifyOnly && this.onEntryEnd) {
            await this.onEntryEnd();
          }
          this.state = this.padRemaining > 0 ? 'FILE_PAD' : 'HEADER';
        }
      }
    }
  }

  /**
   * Finalizes TAR stream parsing; ensures archive ended cleanly with valid EOF blocks and no dangling state.
   */
  async finish() {
    if (this.blockFilled !== 0) {
      throw new SumiFormatError('TAR 封存尾端未對齊 512-byte 區塊（疑似截斷）', 'ERR_TAR_TRUNCATED');
    }
    if (this.pendingPax !== null) {
      throw new SumiFormatError('TAR 封存尾端存在孤立的 PAX 擴充標頭', 'ERR_TAR_ORPHAN_PAX');
    }
    if (this.state === 'EOF_TRAILING_ZEROS' && this.entryCount === 0) {
      throw new SumiFormatError('TAR 封存內無任何有效項目', 'ERR_TAR_EMPTY');
    }
    if (this.state !== 'EOF_TRAILING_ZEROS') {
      throw new SumiFormatError('TAR 封存缺少標準雙 512-byte 全零結尾區塊（疑似截斷）', 'ERR_TAR_TRUNCATED');
    }
    if (this.entryCount === 0) {
      throw new SumiFormatError('TAR 封存內無任何有效項目', 'ERR_TAR_EMPTY');
    }
  }

  async _processBlock(block) {
    if (this.state === 'EOF_SECOND_ZERO') {
      if (!isZeroBlock(block)) {
        throw new SumiFormatError('TAR 第一個零區塊後出現非零資料', 'ERR_TAR_EOF');
      }
      this.state = 'EOF_TRAILING_ZEROS';
      return;
    }
    if (this.state === 'EOF_TRAILING_ZEROS') {
      if (!isZeroBlock(block)) {
        throw new SumiFormatError('TAR EOF 標記後附帶非法非零區塊', 'ERR_TAR_TRAILING_DATA');
      }
      return;
    }

    if (isZeroBlock(block)) {
      if (this.pendingPax !== null) {
        throw new SumiFormatError('PAX 擴充標頭後不可直接結束封存', 'ERR_TAR_ORPHAN_PAX');
      }
      this.state = 'EOF_SECOND_ZERO';
      return;
    }

    if (!verifyTarChecksum(block)) {
      throw new SumiFormatError('TAR 標頭校驗和（chksum）驗證失敗', 'ERR_TAR_CHECKSUM');
    }

    const magicStr = readTarNullTerminatedAscii(block, 257, 6).trim();
    if (magicStr !== 'ustar') {
      throw new SumiFormatError('非標準 USTAR / POSIX.1-2001 PAX-TAR 標頭', 'ERR_TAR_MAGIC');
    }

    const typeByte = block[156];
    const typeChar = typeByte === 0 ? '0' : String.fromCharCode(typeByte);

    // Reject any non-zero linkname immediately
    const linkBytes = readTarNullTerminatedBytes(block, 157, 100);
    if (linkBytes.byteLength > 0) {
      throw new SumiFormatError('拒絕包含 linkname 之連結條目', 'ERR_TAR_SYMLINK');
    }

    if (typeChar === 'x') {
      if (this.pendingPax !== null) {
        throw new SumiFormatError('拒絕連續重複之 PAX 區域擴充標頭', 'ERR_TAR_PAX_DUPLICATE');
      }
      const paxSizeBig = parseTarOctal(block, 124, 12);
      if (paxSizeBig <= 0n || paxSizeBig > BigInt(TAR_MAX_PAX_EXT_BYTES)) {
        throw new SumiLimitError('PAX 擴充標頭大小非法或超限', 'ERR_TAR_PAX_LIMIT');
      }
      const paxSize = Number(paxSizeBig);
      const rem = paxSize % TAR_BLOCK_SIZE;
      this.paxRemaining = paxSize;
      this.padRemaining = rem === 0 ? 0 : TAR_BLOCK_SIZE - rem;
      this.paxChunks = [];
      this.state = 'PAX_DATA';
      return;
    }

    // Strict node type whitelist: ONLY '0' (regular file) and '5' (directory)
    if (typeByte !== 0x30 && typeByte !== 0x35) {
      throw new SumiFormatError(
        `拒絕禁止的 TAR 節點型別（typeflag=0x${typeByte.toString(16)}）：禁止 symlink、hardlink、裝置檔或全域標頭`,
        'ERR_TAR_FORBIDDEN_TYPE',
      );
    }

    const isDir = typeChar === '5';
    const pax = this.pendingPax;
    this.pendingPax = null;

    let rawPath;
    if (pax && pax.path !== undefined) {
      rawPath = pax.path;
    } else {
      const nameStr = readTarNullTerminatedAscii(block, 0, 100);
      const prefixStr = readTarNullTerminatedAscii(block, 345, 155);
      rawPath = prefixStr ? `${prefixStr}/${nameStr}` : nameStr;
    }

    const { normalizedPath, collisionKey } = validateAndNormalizeTarPath(rawPath, isDir);
    registerTarPathCollision(this.collisionTracker, collisionKey, isDir);

    this.entryCount++;
    if (this.entryCount > TAR_MAX_ENTRIES) {
      throw new SumiLimitError(
        `TAR 條目數超過上限 ${TAR_MAX_ENTRIES}`,
        'ERR_TAR_ENTRY_LIMIT',
      );
    }

    const sizeBig = pax && pax.size !== undefined ? pax.size : parseTarOctal(block, 124, 12);
    if (isDir && sizeBig !== 0n) {
      throw new SumiFormatError('TAR 目錄條目大小必須為 0', 'ERR_TAR_DIR_SIZE');
    }
    if (
      sizeBig < 0n ||
      sizeBig > this.maxTotalBytesBig ||
      this.totalUnpackedBytes + sizeBig > this.maxTotalBytesBig
    ) {
      throw new SumiLimitError('TAR 封存解包總大小超過允許上限', 'ERR_TAR_SIZE_LIMIT');
    }
    this.totalUnpackedBytes += sizeBig;
    const mtime =
      pax && pax.mtime !== undefined ? pax.mtime : Number(parseTarOctal(block, 136, 12));

    const meta = {
      path: normalizedPath,
      type: isDir ? /** @type {'directory'} */ ('directory') : /** @type {'file'} */ ('file'),
      size: Number(sizeBig),
      mtime,
    };
    this.manifest.push(meta);

    if (!this.verifyOnly && this.onEntryStart) {
      await this.onEntryStart(meta);
    }

    if (sizeBig === 0n) {
      if (!this.verifyOnly && !isDir && this.onEntryEnd) {
        await this.onEntryEnd();
      }
      this.state = 'HEADER';
    } else {
      const rem = Number(sizeBig % BigInt(TAR_BLOCK_SIZE));
      this.fileRemaining = sizeBig;
      this.padRemaining = rem === 0 ? 0 : TAR_BLOCK_SIZE - rem;
      this.state = 'FILE_DATA';
    }
  }
}

/**
 * Unpacks a validated PAX-TAR byte buffer into memory entries.
 * If ANY entry violates security filters or is truncated, zeroizes all previously unpacked buffers and throws.
 *
 * @param {Uint8Array} tarBytes
 * @returns {Promise<Array<{ path: string, type: 'file' | 'directory', data: Uint8Array, size: number, mtime: number }>>}
 */
export async function unpackTarBytes(tarBytes, options = {}) {
  /** @type {Array<{ path: string, type: 'file' | 'directory', data: Uint8Array, size: number, mtime: number }>} */
  const extracted = [];
  let currentMeta = null;
  let currentChunks = [];

  try {
    const decoder = new StreamingTarDecoder({
      maxTotalBytes: options.maxTotalBytes,
      onEntryStart(meta) {
        if (meta.type === 'directory') {
          extracted.push({
            ...meta,
            data: new Uint8Array(0),
          });
          currentMeta = null;
        } else {
          currentMeta = meta;
          currentChunks = [];
        }
      },
      onEntryData(chunk) {
        currentChunks.push( new Uint8Array(chunk) );
      },
      onEntryEnd() {
        if (currentMeta) {
          extracted.push({
            ...currentMeta,
            data: concatBytes(...currentChunks),
          });
          currentMeta = null;
          currentChunks = [];
        }
      },
    });
    await decoder.write(asUint8(tarBytes));
    await decoder.finish();
    return extracted;
  } catch (err) {
    for (const item of extracted) {
      zeroize(item.data);
    }
    for (const c of currentChunks) {
      zeroize(c);
    }
    throw err;
  }
}
