#!/usr/bin/env node
import {
  chmodSync,
  closeSync,
  createReadStream,
  createWriteStream,
  existsSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  readSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync,
  writeSync,
} from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  FLAG_PAX_TAR,
  FLAG_RAW_STREAM,
  HRP_PQ_PUBLIC,
  HRP_PQ_SECRET,
  HRP_RESCUE_KEY,
  SumiSealError,
  assertFilenameDoesNotLeakPassword,
  bytesToHex,
  concatBytes,
  decryptRawBytes,
  decryptStreamToSink,
  encryptRawBytes,
  generatePassphrase,
  generatePqKeyPair,
  generateRescueKey,
  hexToBytes,
  inspectHeader,
  sealFiles,
  sealFilesStream,
  sha256Bytes,
  StreamingTarDecoder,
  unsealBytes,
  verifyContainerIntegrity,
  zeroize,
} from '../core/index.js';

const CLI_DIR = dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = resolve(CLI_DIR, '..');
const DEFAULT_VECTORS_PATH = join(PROJECT_ROOT, 'tests', 'vectors.json');
const MAX_PASSWORD_FILE_BYTES = 65536;

/**
 * Generates deterministic synthetic plaintext bytes for vector length `len`.
 * @param {{ hex?: string, pattern?: string, length?: number }} spec
 * @returns {Uint8Array}
 */
export function materializeVectorPlaintext(spec) {
  if (typeof spec.hex === 'string') {
    return hexToBytes(spec.hex);
  }
  if (spec.pattern === 'lcg_73_19') {
    const len = spec.length ?? 0;
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      out[i] = (Math.imul(i, 73) + 19) & 0xff;
    }
    return out;
  }
  throw new Error(`Unsupported vector plaintext spec: ${JSON.stringify(spec)}`);
}

function printUsage() {
  const text = `SumiSeal V1 Reference CLI (.senc v1)

Usage:
  sumiseal keygen [--public <pubfile>] [--secret <keyfile>] [-o <prefix-or-keyfile>]
  sumiseal rescue-keygen [-o <sumikey-file>]
  sumiseal passphrase [--words <6>]
  sumiseal encrypt [--password-env <VAR> | --password-file <file> | --recipient <pub> [--rescue <keyfile>]] [-o <out.senc>] <input...>
  sumiseal decrypt [--password <pw> | --password-env <VAR> | --password-file <file> | --identity <keyfile> | --rescue <keyfile>] --out <dir> <input.senc>
  sumiseal inspect <input.senc>
  sumiseal verify-vectors [--vectors <tests/vectors.json>]
`;
  process.stdout.write(text);
}

function parseCliArgs(argv) {
  const positionals = [];
  /** @type {Record<string, any>} */
  const flags = {
    recipients: [],
    inputs: [],
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--') {
      positionals.push(...argv.slice(i + 1));
      break;
    }
    if (!arg.startsWith('-') || arg === '-') {
      positionals.push(arg);
      continue;
    }

    const nextVal = () => {
      if (i + 1 >= argv.length) {
        throw new Error(`選項 ${arg} 缺少參數值`);
      }
      i++;
      return argv[i];
    };

    switch (arg) {
      case '-h':
      case '--help':
        flags.help = true;
        break;
      case '-o':
      case '--out':
      case '--output':
        flags.out = nextVal();
        break;
      case '--out-file':
        flags.outFile = nextVal();
        break;
      case '--public':
      case '--pub':
      case '--out-public':
      case '--out-pub':
        flags.publicOut = nextVal();
        break;
      case '--secret':
      case '--sec':
      case '--out-secret':
      case '--out-sec':
        flags.secretOut = nextVal();
        break;
      case '-i':
      case '--in':
      case '--input':
        flags.inputs.push(nextVal());
        break;
      case '--password-env':
        flags.passwordEnv = nextVal();
        break;
      case '--password-file':
        flags.passwordFile = nextVal();
        break;
      case '--password':
        flags.password = nextVal();
        break;
      case '-r':
      case '--recipient':
        flags.recipients.push(nextVal());
        break;
      case '-k':
      case '--identity':
      case '--secret-key':
        flags.identity = nextVal();
        break;
      case '--rescue':
        flags.rescue = nextVal();
        break;
      case '--kdf':
      case '--profile':
        flags.kdfProfile = nextVal();
        break;
      case '--preserve-mtime':
        flags.preserveMtime = true;
        break;
      case '--raw':
        flags.raw = true;
        break;
      case '--words':
        flags.words = Number.parseInt(nextVal(), 10);
        break;
      case '--vectors':
        flags.vectors = nextVal();
        break;
      case '--mobile-policy':
        flags.mobilePolicy = true;
        break;
      default:
        throw new Error(`未知的命令列選項：${arg}`);
    }
  }

  return { positionals, flags };
}

function isExistingNonDirectoryFile(p) {
  try {
    return !lstatSync(p).isDirectory();
  } catch {
    return false;
  }
}

function readKeyArgOrFile(val, expectedHrpPrefix) {
  const trimmed = val.trim();
  if (isExistingNonDirectoryFile(val)) {
    return readFileSync(val, 'utf8');
  }
  if (trimmed.toLowerCase().startsWith(expectedHrpPrefix.toLowerCase())) {
    return trimmed;
  }
  // Still pass through so bech32m decoder produces canonical format error if literal string was malformed
  return trimmed;
}

function readBoundedPasswordFile(filePath) {
  const st = statSync(filePath);
  if (st.isDirectory()) {
    throw new Error(`安全拒絕：密碼檔路徑不得為目錄：${filePath}`);
  }
  if (st.isFile() && st.size > MAX_PASSWORD_FILE_BYTES) {
    throw new Error(`密碼檔大小不得超過 64 KiB（收到 ${st.size} bytes）`);
  }
  const fd = openSync(filePath, 'r');
  const buf = Buffer.alloc(MAX_PASSWORD_FILE_BYTES + 1);
  try {
    let offset = 0;
    while (offset <= MAX_PASSWORD_FILE_BYTES) {
      const n = readSync(fd, buf, offset, buf.byteLength - offset, null);
      if (n <= 0) break;
      offset += n;
    }
    if (offset > MAX_PASSWORD_FILE_BYTES) {
      throw new Error('密碼檔大小不得超過 64 KiB');
    }
    return buf.subarray(0, offset).toString('utf8').replace(/\r?\n$/, '');
  } finally {
    buf.fill(0);
    closeSync(fd);
  }
}

function resolvePasswordFromFlags(flags) {
  const sources = [
    flags.password !== undefined,
    flags.passwordEnv !== undefined,
    flags.passwordFile !== undefined,
  ].filter(Boolean).length;
  if (sources > 1) {
    throw new Error('請勿同時指定多種密碼來源（--password / --password-env / --password-file 擇一）');
  }
  if (flags.passwordEnv !== undefined) {
    const val = process.env[flags.passwordEnv];
    if (val === undefined || val.length === 0) {
      throw new Error(`環境變數 ${flags.passwordEnv} 未設定或為空`);
    }
    return val;
  }
  if (flags.passwordFile !== undefined) {
    return readBoundedPasswordFile(flags.passwordFile);
  }
  if (flags.password !== undefined) {
    return flags.password;
  }
  return undefined;
}

/**
 * Streams a file on disk as 1 MiB Uint8Array chunks without loading the whole file in memory.
 * @param {string} filePath
 * @returns {AsyncGenerator<Uint8Array>}
 */
async function* streamDiskFile(filePath) {
  const rs = createReadStream(filePath, { highWaterMark: 1024 * 1024 });
  for await (const chunk of rs) {
    yield new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength);
  }
}

function canonicalizeFsPath(targetPath) {
  const abs = resolve(targetPath);
  const tailSegments = [];
  let cur = abs;
  while (true) {
    try {
      const realBase = realpathSync(cur);
      return tailSegments.length > 0 ? join(realBase, ...tailSegments.reverse()) : realBase;
    } catch {
      const parent = dirname(cur);
      if (parent === cur) {
        return abs;
      }
      tailSegments.push(basename(cur));
      cur = parent;
    }
  }
}

/**
 * Reads at most `maxBytes` from the start of `absPath` in O(1) memory (never reads full file).
 * @param {string} absPath
 * @param {number} maxBytes
 * @returns {Uint8Array}
 */
function readFilePrefixBytes(absPath, maxBytes) {
  if (maxBytes <= 0) return new Uint8Array(0);
  const fd = openSync(absPath, 'r');
  try {
    const buf = new Uint8Array(maxBytes);
    let offset = 0;
    while (offset < maxBytes) {
      const n = readSync(fd, buf, offset, maxBytes - offset, offset);
      if (n <= 0) break;
      offset += n;
    }
    return offset === maxBytes ? buf : buf.subarray(0, offset);
  } finally {
    closeSync(fd);
  }
}

function writeSecretFile0600(targetPath, contentText) {
  const abs = resolve(targetPath);
  try {
    const lst = lstatSync(abs);
    if (lst.isSymbolicLink() || lst.isDirectory()) {
      throw new Error(`安全拒絕：私鑰或救援金鑰儲存路徑不得為目錄或符號連結：${targetPath}`);
    }
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }
  mkdirSync(dirname(abs), { recursive: true });
  const tmpPath = `${abs}.tmp.${process.pid}.${Date.now()}`;
  const fd = openSync(tmpPath, 'wx', 0o600);
  try {
    const buf = Buffer.from(contentText, 'utf8');
    let written = 0;
    while (written < buf.byteLength) {
      written += writeSync(fd, buf, written, buf.byteLength - written);
    }
  } catch (err) {
    try {
      closeSync(fd);
    } catch {}
    try {
      unlinkSync(tmpPath);
    } catch {}
    throw err;
  }
  closeSync(fd);
  chmodSync(tmpPath, 0o600);
  renameSync(tmpPath, abs);
  chmodSync(abs, 0o600);
}

/**
 * Collects input filesystem paths (files and recursive directories) into PAX-TAR entry descriptors.
 * Strictly rejects symlinks, sockets, FIFOs, device files, output path collisions, and credential files.
 *
 * @param {string[]} inputPaths
 * @param {Set<string>} [forbiddenInputCanonPaths]
 * @param {string | null} [outCanonPath]
 */
function collectFilesystemEntries(
  inputPaths,
  forbiddenInputCanonPaths = new Set(),
  outCanonPath = null,
) {
  /** @type {Array<{ path: string, type: 'file' | 'directory', data?: AsyncIterable<Uint8Array>, _sample?: Uint8Array, size: number, mtime: number }>} */
  const entries = [];
  const usedTopNames = new Set();

  const walk = (absPath, archiveRelPath) => {
    const lst = lstatSync(absPath);
    if (lst.isSymbolicLink()) {
      throw new Error(`安全拒絕：不允許封裝符號連結（symlink）：${absPath}`);
    }
    const canon = canonicalizeFsPath(absPath);
    if (outCanonPath && canon === outCanonPath) {
      throw new Error('輸出 .senc 路徑不得覆寫原始輸入檔案或目錄');
    }
    if (forbiddenInputCanonPaths.has(canon)) {
      throw new Error(
        `安全拒絕：輸入路徑包含本次加密使用之密碼檔或金鑰檔（${archiveRelPath}），嚴禁將金鑰或密碼與密文放進同一封存`,
      );
    }
    if (lst.isDirectory()) {
      if (outCanonPath && outCanonPath.startsWith(canon + sep)) {
        throw new Error('輸出 .senc 路徑不得位於正在封裝的輸入目錄內');
      }
      const children = readdirSync(absPath).sort();
      entries.push({
        path: archiveRelPath.replace(/\\/g, '/'),
        type: 'directory',
        size: 0,
        mtime: Math.floor(lst.mtimeMs / 1000),
      });
      for (const child of children) {
        walk(join(absPath, child), `${archiveRelPath}/${child}`);
      }
    } else if (lst.isFile()) {
      const firstChunkSample = readFilePrefixBytes(absPath, Math.min(4096, lst.size));
      entries.push({
        path: archiveRelPath.replace(/\\/g, '/'),
        type: 'file',
        size: lst.size,
        mtime: Math.floor(lst.mtimeMs / 1000),
        _sample: firstChunkSample,
        data: streamDiskFile(absPath),
      });
    } else {
      throw new Error(`安全拒絕：不支援特殊檔案節點（裝置檔／FIFO／Socket）：${absPath}`);
    }
  };

  for (const rawInput of inputPaths) {
    if (!existsSync(rawInput)) {
      throw new Error(`找不到輸入檔案或目錄：${rawInput}`);
    }
    const abs = resolve(rawInput);
    const topName = basename(abs);
    const key = topName.normalize('NFC').toLowerCase();
    if (usedTopNames.has(key)) {
      throw new Error(`頂層輸入檔名重複碰撞：${topName}`);
    }
    usedTopNames.add(key);
    walk(abs, topName);
  }

  return entries;
}

async function cmdKeygen(flags) {
  const kp = generatePqKeyPair();
  try {
    let pubPath = flags.publicOut || null;
    let secPath = flags.secretOut || null;

    if (flags.out && !secPath) {
      if (pubPath) {
        secPath = flags.out;
      } else if (flags.out.endsWith('.key') || flags.out.endsWith('.sec')) {
        secPath = flags.out;
        pubPath = `${flags.out}.pub`;
      } else {
        pubPath = `${flags.out}.pub`;
        secPath = `${flags.out}.key`;
      }
    }

    if (pubPath && !secPath) {
      throw new Error(
        'keygen 指定 --public 時必須同時以 --secret <私鑰檔> 指定私鑰儲存位置（或使用 -o <前綴>），避免私鑰遺失',
      );
    }
    if (pubPath && secPath && canonicalizeFsPath(pubPath) === canonicalizeFsPath(secPath)) {
      throw new Error('安全拒絕：公鑰檔與私鑰檔不得寫入同一檔案路徑');
    }

    if (pubPath) {
      const absPub = resolve(pubPath);
      try {
        const pubSt = lstatSync(absPub);
        if (pubSt.isSymbolicLink() || pubSt.isDirectory()) {
          throw new Error(`安全拒絕：公鑰儲存路徑不得為目錄或符號連結：${pubPath}`);
        }
      } catch (err) {
        if (err.code !== 'ENOENT') throw err;
      }
      mkdirSync(dirname(absPub), { recursive: true });
      writeFileSync(absPub, kp.publicKeyFileText, { encoding: 'utf8', mode: 0o644 });
    }
    if (secPath) {
      writeSecretFile0600(secPath, kp.secretKeyFileText);
    }

    if (!pubPath && !secPath) {
      process.stdout.write(kp.secretKeyFileText);
    } else {
      process.stdout.write(
        JSON.stringify(
          {
            publicKey: kp.publicKey,
            fingerprint: kp.fingerprintFormatted,
            publicKeyFile: pubPath ? resolve(pubPath) : null,
            secretKeyFile: secPath ? resolve(secPath) : null,
          },
          null,
          2,
        ) + '\n',
      );
    }
  } finally {
    zeroize(kp.publicKeyBytes, kp.secretKeyBytes);
  }
}

async function cmdRescueKeygen(flags) {
  const rk = generateRescueKey();
  try {
    if (flags.out) {
      writeSecretFile0600(flags.out, rk.keyfileText);
      process.stdout.write(
        JSON.stringify({ rescueKeyFile: resolve(flags.out) }, null, 2) + '\n',
      );
    } else {
      process.stdout.write(rk.keyfileText);
    }
  } finally {
    zeroize(rk.rawKey);
  }
}

// Local calendar date as YYYYMMDD for the default output name (user's time zone, not UTC).
export function localDateStamp(date = new Date()) {
  const pad = (n) => String(n).padStart(2, '0');
  return String(date.getFullYear()).padStart(4, '0') + pad(date.getMonth() + 1) + pad(date.getDate());
}

async function cmdEncrypt(positionals, flags) {
  const inputs = [...flags.inputs, ...positionals];
  if (inputs.length === 0) {
    throw new Error('encrypt 需要指定至少 1 個輸入檔案或目錄');
  }

  const today = localDateStamp();
  const outPath = resolve(flags.out || `sealed-${today}.senc`);
  const outCanonPath = canonicalizeFsPath(outPath);
  const password = resolvePasswordFromFlags(flags);

  if (password !== undefined) {
    assertFilenameDoesNotLeakPassword(basename(outPath), password);
  }

  const forbiddenInputCanonPaths = new Set();
  const forbiddenOutputCanonPaths = new Set();

  if (flags.passwordFile !== undefined) {
    const pwCanon = canonicalizeFsPath(flags.passwordFile);
    forbiddenInputCanonPaths.add(pwCanon);
    forbiddenOutputCanonPaths.add(pwCanon);
  }
  if (flags.identity !== undefined && existsSync(flags.identity)) {
    const idCanon = canonicalizeFsPath(flags.identity);
    forbiddenInputCanonPaths.add(idCanon);
    forbiddenOutputCanonPaths.add(idCanon);
  }
  if (flags.rescue !== undefined && isExistingNonDirectoryFile(flags.rescue)) {
    const rkCanon = canonicalizeFsPath(flags.rescue);
    forbiddenInputCanonPaths.add(rkCanon);
    forbiddenOutputCanonPaths.add(rkCanon);
  }
  for (const rec of flags.recipients) {
    if (isExistingNonDirectoryFile(rec)) {
      forbiddenOutputCanonPaths.add(canonicalizeFsPath(rec));
    }
  }

  try {
    const outLst = lstatSync(outPath);
    if (outLst.isDirectory() || outLst.isSymbolicLink()) {
      throw new Error(`安全拒絕：輸出 .senc 路徑不得為目錄或符號連結：${outPath}`);
    }
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }

  if (forbiddenOutputCanonPaths.has(outCanonPath)) {
    throw new Error('安全拒絕：輸出 .senc 路徑不得覆寫密碼檔、救援金鑰檔或公私鑰檔');
  }

  const recipients = flags.recipients.map((r) => readKeyArgOrFile(r, HRP_PQ_PUBLIC + '1'));
  const rescueKey =
    flags.rescue !== undefined ? readKeyArgOrFile(flags.rescue, HRP_RESCUE_KEY + '1') : undefined;

  const kdfProfile = flags.kdfProfile || 'standard';
  const entries = collectFilesystemEntries(inputs, forbiddenInputCanonPaths, outCanonPath);

  mkdirSync(dirname(outPath), { recursive: true });
  const tempPartPath = `${outPath}.part.${process.pid}`;
  const ws = createWriteStream(tempPartPath, { mode: 0o644 });

  const writeChunk = (chunk) =>
    new Promise((res, rej) => {
      const ok = ws.write(chunk, (err) => {
        if (err) rej(err);
      });
      if (ok) {
        res();
      } else {
        ws.once('drain', res);
      }
    });

  try {
    const stream = sealFilesStream(entries, {
      password,
      kdfProfile,
      recipients,
      rescueKey,
      preserveMtime: Boolean(flags.preserveMtime),
    });

    for await (const ctChunk of stream) {
      await writeChunk(ctChunk);
    }

    await new Promise((res, rej) => {
      ws.end((err) => (err ? rej(err) : res()));
    });
    renameSync(tempPartPath, outPath);
  } catch (err) {
    ws.destroy();
    try {
      if (existsSync(tempPartPath)) unlinkSync(tempPartPath);
    } catch {}
    throw err;
  }
}

function assertSafeTargetWithinDir(baseDirAbs, entryRelPath) {
  const targetAbs = resolve(baseDirAbs, entryRelPath);
  const rel = relative(baseDirAbs, targetAbs);
  const parts = rel ? rel.split(sep) : [];
  if (
    !rel ||
    isAbsolute(rel) ||
    parts.includes('..') ||
    parts.includes('.') ||
    resolve(baseDirAbs, rel) !== targetAbs
  ) {
    throw new Error(`安全拒絕：解包路徑試圖逃逸目標目錄：${entryRelPath}`);
  }
  return targetAbs;
}

/**
 * Verifies via `lstatSync` that `outRootAbs` and every existing path segment down to `destAbs`
 * contains ZERO symbolic links and ZERO file-vs-directory conflicts, and for file targets
 * confirms `destAbs` does not already exist (including broken symlinks).
 *
 * @param {string} outRootAbs
 * @param {string} entryRelPath
 * @param {'file' | 'directory'} entryType
 */
function assertNoSymlinkOrConflictUnderRoot(outRootAbs, entryRelPath, entryType) {
  try {
    const rootSt = lstatSync(outRootAbs);
    if (rootSt.isSymbolicLink()) {
      throw new Error(`安全拒絕：輸出目錄本身不得為符號連結（symlink）：${outRootAbs}`);
    }
    if (!rootSt.isDirectory()) {
      throw new Error(`目標輸出目錄路徑已存在且為非目錄檔案：${outRootAbs}`);
    }
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }

  const destAbs = assertSafeTargetWithinDir(outRootAbs, entryRelPath);
  const rel = relative(outRootAbs, destAbs);
  const segments = rel.split(sep);

  let cur = outRootAbs;
  for (let i = 0; i < segments.length - 1; i++) {
    cur = join(cur, segments[i]);
    try {
      const lst = lstatSync(cur);
      if (lst.isSymbolicLink()) {
        throw new Error(`安全拒絕：目標輸出路徑內含符號連結，拒絕穿越寫入：${cur}`);
      }
      if (!lst.isDirectory()) {
        throw new Error(`目標路徑衝突：父層路徑已存在非目錄檔案，拒絕覆寫：${cur}`);
      }
    } catch (err) {
      if (err.code === 'ENOENT') {
        // Neither this parent directory nor any deeper child exists on disk yet
        return destAbs;
      }
      throw err;
    }
  }

  try {
    const destSt = lstatSync(destAbs);
    if (destSt.isSymbolicLink()) {
      throw new Error(`安全拒絕：目標路徑已存在符號連結，拒絕覆寫：${destAbs}`);
    }
    if (entryType === 'file') {
      throw new Error(`目標路徑已存在同名檔案或目錄，拒絕覆寫：${destAbs}`);
    }
    if (!destSt.isDirectory()) {
      throw new Error(`目標路徑已存在同名一般檔案，無法建立目錄：${destAbs}`);
    }
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }

  return destAbs;
}

function assertSafeRawOutputFileTarget(destAbs) {
  const parentAbs = dirname(destAbs);
  try {
    const parentSt = lstatSync(parentAbs);
    if (parentSt.isSymbolicLink()) {
      throw new Error(`安全拒絕：輸出目錄不得為符號連結（symlink）：${parentAbs}`);
    }
    if (!parentSt.isDirectory()) {
      throw new Error(`目標父路徑已存在且非目錄：${parentAbs}`);
    }
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }

  try {
    lstatSync(destAbs);
    throw new Error(`目標路徑已存在同名檔案或節點，拒絕覆寫：${destAbs}`);
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }
}

/**
 * Creates a staging disk sink that extracts verified PAX-TAR files into an isolated staging directory,
 * then moves them into `finalOutDir` ONLY when `commit()` is invoked after final 0x01 verification.
 * Deletes staging directory completely on `abort()`.
 *
 * @param {string} finalOutDir
 */
function createDiskTarExtractSink(finalOutDir) {
  const outAbs = resolve(finalOutDir);
  const stageDir = join(
    dirname(outAbs),
    `.sumiseal-stage-${basename(outAbs)}-${process.pid}-${Date.now()}`,
  );
  let currentFd = null;
  const stagedItems = [];
  let closed = false;

  const closeCurrentFd = () => {
    if (currentFd !== null) {
      try {
        closeSync(currentFd);
      } catch {}
      currentFd = null;
    }
  };

  const decoder = new StreamingTarDecoder({
    onEntryStart(meta) {
      const stageTarget = assertSafeTargetWithinDir(stageDir, meta.path);
      assertSafeTargetWithinDir(outAbs, meta.path);
      if (meta.type === 'directory') {
        mkdirSync(stageTarget, { recursive: true });
        stagedItems.push({ relPath: meta.path, type: 'directory' });
      } else {
        mkdirSync(dirname(stageTarget), { recursive: true });
        currentFd = openSync(stageTarget, 'wx', 0o644);
        stagedItems.push({ relPath: meta.path, type: 'file' });
      }
    },
    onEntryData(chunk) {
      if (currentFd !== null && chunk.byteLength > 0) {
        let written = 0;
        while (written < chunk.byteLength) {
          written += writeSync(currentFd, chunk, written, chunk.byteLength - written);
        }
      }
    },
    onEntryEnd() {
      closeCurrentFd();
    },
  });

  return {
    async write(chunk) {
      if (closed) throw new Error('Disk sink closed');
      await decoder.write(chunk);
    },
    async commit() {
      if (closed) throw new Error('Disk sink closed');
      closed = true;
      closeCurrentFd();
      try {
        await decoder.finish();

        // Pre-validate EVERY ancestor segment and target path with lstatSync BEFORE touching outAbs
        for (const item of stagedItems) {
          assertNoSymlinkOrConflictUnderRoot(outAbs, item.relPath, item.type);
        }

        mkdirSync(outAbs, { recursive: true });
        // Move all verified staged entries into finalOutDir
        for (const item of stagedItems) {
          const src = assertSafeTargetWithinDir(stageDir, item.relPath);
          const dest = assertNoSymlinkOrConflictUnderRoot(outAbs, item.relPath, item.type);
          if (item.type === 'directory') {
            mkdirSync(dest, { recursive: true });
          } else {
            mkdirSync(dirname(dest), { recursive: true });
            renameSync(src, dest);
          }
        }
        return stagedItems.map((i) => i.relPath);
      } finally {
        try {
          if (existsSync(stageDir)) {
            rmSync(stageDir, { recursive: true, force: true });
          }
        } catch {}
      }
    },
    async abort() {
      closed = true;
      closeCurrentFd();
      try {
        if (existsSync(stageDir)) {
          rmSync(stageDir, { recursive: true, force: true });
        }
      } catch {}
    },
  };
}

function createDiskRawFileSink(finalFilePath) {
  const destAbs = resolve(finalFilePath);
  const stageFile = `${destAbs}.part.${process.pid}.${Date.now()}`;
  let fd = null;
  let closed = false;

  return {
    write(chunk) {
      if (closed) throw new Error('Raw disk sink closed');
      if (fd === null) {
        assertSafeRawOutputFileTarget(destAbs);
        mkdirSync(dirname(destAbs), { recursive: true });
        fd = openSync(stageFile, 'wx', 0o644);
      }
      if (chunk.byteLength > 0) {
        let written = 0;
        while (written < chunk.byteLength) {
          written += writeSync(fd, chunk, written, chunk.byteLength - written);
        }
      }
    },
    commit() {
      if (closed) throw new Error('Raw disk sink closed');
      closed = true;
      try {
        assertSafeRawOutputFileTarget(destAbs);
        if (fd === null) {
          mkdirSync(dirname(destAbs), { recursive: true });
          fd = openSync(stageFile, 'wx', 0o644);
        }
        closeSync(fd);
        fd = null;
        renameSync(stageFile, destAbs);
        return [destAbs];
      } catch (err) {
        if (fd !== null) {
          try {
            closeSync(fd);
          } catch {}
          fd = null;
        }
        try {
          if (existsSync(stageFile)) unlinkSync(stageFile);
        } catch {}
        throw err;
      }
    },
    abort() {
      closed = true;
      if (fd !== null) {
        try {
          closeSync(fd);
        } catch {}
        fd = null;
      }
      try {
        if (existsSync(stageFile)) unlinkSync(stageFile);
      } catch {}
    },
  };
}

async function cmdDecrypt(positionals, flags) {
  const inputs = [...flags.inputs, ...positionals];
  if (inputs.length !== 1) {
    throw new Error('decrypt 需要指定唯一 1 個 .senc 輸入檔案');
  }
  const sencPath = resolve(inputs[0]);
  if (!existsSync(sencPath)) {
    throw new Error(`找不到輸入檔案：${sencPath}`);
  }
  if (!flags.out && !flags.outFile) {
    throw new Error('decrypt 需要透過 --out <目錄> 指定解包輸出目錄');
  }

  const password = resolvePasswordFromFlags(flags);
  const secretKey =
    flags.identity !== undefined ? readKeyArgOrFile(flags.identity, HRP_PQ_SECRET + '1') : undefined;
  const rescueKey =
    flags.rescue !== undefined ? readKeyArgOrFile(flags.rescue, HRP_RESCUE_KEY + '1') : undefined;

  const credential = { password, secretKey, rescueKey };
  const decOpts = {
    mobilePolicy: Boolean(flags.mobilePolicy),
  };

  // Two-Pass Strategy B (Spec §7.2):
  // Pass 1 verifies header MAC, all STREAM GCM tags, final 0x01 tag, and PAX-TAR rules in O(1) memory
  // before touching any output directory or file on disk.
  const headerInfo = await verifyContainerIntegrity(streamDiskFile(sencPath), credential, decOpts);

  // Pass 2: Extract while re-verifying headerHash and every chunk's GCM tag into atomic staging sink
  try {
    if (headerInfo.isPaxTar) {
      if (!flags.out) {
        throw new Error('此 .senc 封存為 PAX-TAR 格式，請使用 --out <目錄> 指定輸出目錄');
      }
      const tarSink = createDiskTarExtractSink(flags.out);
      await decryptStreamToSink(streamDiskFile(sencPath), credential, tarSink, {
        ...decOpts,
        expectedIsPaxTar: true,
        expectedHeaderHash: headerInfo.headerHash,
        _skipInternalTarValidator: true,
      });
    } else {
      const rawTarget = flags.outFile
        ? resolve(flags.outFile)
        : join(
            resolve(flags.out),
            basename(sencPath).replace(/\.senc$/i, '') || 'decrypted.bin',
          );
      assertSafeRawOutputFileTarget(rawTarget);
      const rawSink = createDiskRawFileSink(rawTarget);
      await decryptStreamToSink(streamDiskFile(sencPath), credential, rawSink, {
        ...decOpts,
        expectedIsPaxTar: false,
        expectedHeaderHash: headerInfo.headerHash,
      });
    }
  } finally {
    if (headerInfo.headerHash instanceof Uint8Array) {
      headerInfo.headerHash.fill(0);
    }
  }
}

async function cmdInspect(positionals, flags) {
  const inputs = [...flags.inputs, ...positionals];
  if (inputs.length !== 1) {
    throw new Error('inspect 需要指定 1 個 .senc 檔案');
  }
  const sencPath = resolve(inputs[0]);
  const st = statSync(sencPath);
  const fullPrefix = readFilePrefixBytes(sencPath, Math.min(65536, st.size));
  const info = inspectHeader(fullPrefix, {
    mobilePolicy: Boolean(flags.mobilePolicy),
  });
  process.stdout.write(JSON.stringify(info, null, 2) + '\n');
}

/**
 * Verifies every deterministic positive and negative vector in `tests/vectors.json`.
 * @param {string} [vectorsPath=DEFAULT_VECTORS_PATH]
 * @returns {Promise<{ total: number, positive: number, negative: number }>}
 */
export async function verifyVectorsFile(vectorsPath = DEFAULT_VECTORS_PATH) {
  const doc = JSON.parse(readFileSync(vectorsPath, 'utf8'));
  let positiveCount = 0;
  let negativeCount = 0;

  for (const vec of doc.positiveVectors) {
    const rngSeed = hexToBytes(vec.deterministicRandomHex);
    const commonEncOpts = {
      password: vec.encryptCredential.password,
      kdfProfile: vec.encryptCredential.kdfProfile,
      recipients: vec.encryptCredential.recipients,
      rescueKey: vec.encryptCredential.rescueKey,
      _testExtraSlots: vec.extraSlots
        ? vec.extraSlots.map((s) => ({ slotType: s.slotType, body: hexToBytes(s.bodyHex) }))
        : undefined,
      _testRandom: rngSeed,
      _testAllowLowKdf: Boolean(vec.allowLowKdf),
      _testSkipPasswordStrengthCheck: Boolean(vec.skipStrengthCheck),
    };

    let producedCt;
    let expectedRawPlaintext = null;
    if (vec.containerFlags === FLAG_PAX_TAR) {
      const entries = vec.tarEntries.map((e) => ({
        path: e.path,
        type: e.type || 'file',
        data: e.type === 'directory' ? undefined : materializeVectorPlaintext(e.plaintext),
      }));
      producedCt = await sealFiles(entries, commonEncOpts);
    } else {
      expectedRawPlaintext = materializeVectorPlaintext(vec.plaintext);
      producedCt = await encryptRawBytes(expectedRawPlaintext, {
        ...commonEncOpts,
        flags: FLAG_RAW_STREAM,
      });
    }

    if (producedCt.byteLength !== vec.expected.ciphertextLength) {
      throw new Error(
        `Vector ${vec.id} ciphertext length mismatch: got ${producedCt.byteLength}, expected ${vec.expected.ciphertextLength}`,
      );
    }

    const headerHex = bytesToHex(producedCt.subarray(0, vec.expected.headerLength));
    if (headerHex !== vec.expected.rawHeaderHex) {
      throw new Error(`Vector ${vec.id} rawHeaderHex mismatch`);
    }

    const ctSha256 = bytesToHex(await sha256Bytes(producedCt));
    if (ctSha256 !== vec.expected.ciphertextSha256) {
      throw new Error(
        `Vector ${vec.id} ciphertextSha256 mismatch: got ${ctSha256}, expected ${vec.expected.ciphertextSha256}`,
      );
    }

    if (vec.expected.ciphertextHex && bytesToHex(producedCt) !== vec.expected.ciphertextHex) {
      throw new Error(`Vector ${vec.id} full ciphertextHex mismatch`);
    }

    if (
      vec.expected.tailHex &&
      bytesToHex(producedCt.subarray(Math.max(0, producedCt.byteLength - 32))) !==
        vec.expected.tailHex
    ) {
      throw new Error(`Vector ${vec.id} tailHex mismatch`);
    }

    // Verify decryption succeeds for EVERY listed valid credential
    for (const cred of vec.decryptCredentials) {
      if (vec.containerFlags === FLAG_PAX_TAR) {
        const res = await unsealBytes(producedCt, cred, {
          _testAllowLowKdf: Boolean(vec.allowLowKdf),
        });
        if (res.files.length !== vec.tarEntries.length) {
          throw new Error(`Vector ${vec.id} unpacked entry count mismatch`);
        }
        for (let idx = 0; idx < vec.tarEntries.length; idx++) {
          const srcEntry = vec.tarEntries[idx];
          const gotEntry = res.files[idx];
          if (gotEntry.path !== srcEntry.path.normalize('NFC').replace(/\/$/, '')) {
            throw new Error(`Vector ${vec.id} entry path mismatch: ${gotEntry.path}`);
          }
          if (srcEntry.type !== 'directory') {
            const expectedBytes = materializeVectorPlaintext(srcEntry.plaintext);
            const gotSha = bytesToHex(await sha256Bytes(gotEntry.data));
            const expSha = bytesToHex(await sha256Bytes(expectedBytes));
            if (gotSha !== expSha) {
              throw new Error(`Vector ${vec.id} entry data mismatch for ${gotEntry.path}`);
            }
          }
        }
      } else {
        const { plaintext } = await decryptRawBytes(producedCt, cred, {
          _testAllowLowKdf: Boolean(vec.allowLowKdf),
        });
        const gotSha = bytesToHex(await sha256Bytes(plaintext));
        const expSha = bytesToHex(await sha256Bytes(expectedRawPlaintext));
        if (gotSha !== expSha || plaintext.byteLength !== expectedRawPlaintext.byteLength) {
          throw new Error(`Vector ${vec.id} decrypted raw plaintext mismatch`);
        }
      }
    }

    positiveCount++;
  }

  for (const neg of doc.negativeVectors) {
    const ctBytes = hexToBytes(neg.ciphertextHex);
    let committedCalled = false;
    let leakedBytes = 0;
    const probeSink = {
      write(chunk) {
        leakedBytes += chunk.byteLength;
      },
      commit() {
        committedCalled = true;
      },
      abort() {
        leakedBytes = 0;
      },
    };

    let threw = false;
    try {
      await decryptStreamToSink(ctBytes, neg.credential, probeSink, {
        mobilePolicy: Boolean(neg.mobilePolicy),
        _testAllowLowKdf: Boolean(neg.allowLowKdf),
      });
    } catch (err) {
      threw = true;
      if (!(err instanceof SumiSealError)) {
        throw new Error(`Negative vector ${neg.id} threw unexpected error class: ${err?.name}: ${err?.message}`);
      }
      if (neg.expectedErrorName && err.name !== neg.expectedErrorName) {
        throw new Error(
          `Negative vector ${neg.id} expected ${neg.expectedErrorName}, got ${err.name} (${err.message})`,
        );
      }
    }

    if (!threw) {
      throw new Error(`Negative vector ${neg.id} FAILED TO REJECT malformed/tampered input!`);
    }
    if (committedCalled || leakedBytes !== 0) {
      throw new Error(`Negative vector ${neg.id} leaked plaintext or called commit()!`);
    }
    negativeCount++;
  }

  return {
    total: positiveCount + negativeCount,
    positive: positiveCount,
    negative: negativeCount,
  };
}

async function main() {
  const argv = process.argv.slice(2);
  const cmd = argv[0];
  if (!cmd || cmd === '-h' || cmd === '--help') {
    printUsage();
    return;
  }

  const { positionals, flags } = parseCliArgs(argv.slice(1));
  if (flags.help) {
    printUsage();
    return;
  }

  switch (cmd) {
    case 'keygen':
      await cmdKeygen(flags);
      break;
    case 'rescue-keygen':
      await cmdRescueKeygen(flags);
      break;
    case 'passphrase': {
      const pp = generatePassphrase(flags.words || 6);
      process.stdout.write(pp + '\n');
      break;
    }
    case 'encrypt':
      await cmdEncrypt(positionals, flags);
      break;
    case 'decrypt':
      await cmdDecrypt(positionals, flags);
      break;
    case 'inspect':
      await cmdInspect(positionals, flags);
      break;
    case 'verify-vectors': {
      const vecPath = flags.vectors ? resolve(flags.vectors) : DEFAULT_VECTORS_PATH;
      const summary = await verifyVectorsFile(vecPath);
      process.stdout.write(
        `Verified ${summary.total} vectors (${summary.positive} positive, ${summary.negative} negative): ALL PASSED\n`,
      );
      break;
    }
    default:
      throw new Error(`未知的子命令：${cmd}`);
  }
}

const isMainModule =
  process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMainModule) {
  main().catch((err) => {
    process.stderr.write(`Error: ${err?.message || String(err)}\n`);
    process.exit(1);
  });
}
