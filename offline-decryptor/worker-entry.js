import {
  TIER3_DESKTOP_MAX_PLAINTEXT_BYTES,
  TIER3_MOBILE_MAX_PLAINTEXT_BYTES,
  maxCiphertextBytesForPlaintextLimit,
} from '../core/constants.js';
import { SumiLimitError } from '../core/errors.js';
import { inspectHeader } from '../core/header.js';
import { validateArgon2Params } from '../core/kdf.js';
import { unsealToBlobs } from '../core/stream.js';
import { asUint8 } from '../core/bytes.js';
import { bytesUp } from '../core/size-format.js';

function getSourceByteLength(source) {
  if (typeof Blob !== 'undefined' && source instanceof Blob) return source.size;
  if (source instanceof Uint8Array) return source.byteLength;
  if (source instanceof ArrayBuffer) return source.byteLength;
  return null;
}

function assertOfflineTierSizeWithinLimit(byteLength, mobilePolicy, headerLen) {
  if (typeof byteLength !== 'number' || !Number.isFinite(byteLength)) return;
  const maxPlaintext = mobilePolicy
    ? TIER3_MOBILE_MAX_PLAINTEXT_BYTES
    : TIER3_DESKTOP_MAX_PLAINTEXT_BYTES;
  const maxCiphertext =
    typeof headerLen === 'number'
      ? maxCiphertextBytesForPlaintextLimit(maxPlaintext, headerLen)
      : maxCiphertextBytesForPlaintextLimit(maxPlaintext);
  if (byteLength > maxCiphertext) {
    const capLabel = mobilePolicy ? '250 MB' : '1 GB';
    // Decimal size rounded UP to 2 decimals (rolls over at 1000), so a rejected file never reads as at or under the stated limit.
    const sizeLabel = bytesUp(byteLength);
    const advice = '請寄件者分批加密後再提供。';
    throw new SumiLimitError(
      `此檔案 ${sizeLabel}，超過離線解密器的單次上限 ${capLabel}。${advice}`,
      'ERR_FILE_SIZE_LIMIT',
    );
  }
}

/**
 * Dedicated decrypt-only Web Worker entry for the standalone offline single-file HTML decryptor.
 * Runs Argon2id (hash-wasm), X-Wing HPKE, and AES-256-GCM STREAM inside the Blob Worker.
 */
export async function executeOfflineDecryptorTask(msg, postProgress = () => {}) {
  const id = msg?.id ?? null;
  const type = msg?.type;
  const p = msg?.payload || msg || {};

  if (type === 'ping') {
    return {
      ready: true,
      webcrypto: Boolean(globalThis.crypto?.subtle),
      wasm: typeof WebAssembly === 'object',
    };
  }

  if (type === 'inspect') {
    const mobilePolicy = Boolean(p.mobilePolicy);
    let prefix;
    let totalSize = null;
    if (typeof Blob !== 'undefined' && p.file instanceof Blob) {
      totalSize = p.file.size;
      prefix = new Uint8Array(await p.file.slice(0, 65536).arrayBuffer());
    } else if (p.bytes) {
      const v = asUint8(p.bytes);
      totalSize = v.byteLength;
      prefix = v.subarray(0, Math.min(65536, v.byteLength));
    } else {
      throw new Error('請選擇 .senc 加密檔案');
    }
    // Full format rules first, without the mobile policy, so a corrupted header is reported as invalid.
    const info = inspectHeader(prefix, { maxMemoryKiB: p.maxMemoryKiB });
    // Then the device limit; a valid header above the mobile cap throws ERR_KDF_MOBILE_MEMORY.
    if (mobilePolicy && info.kdfParams) {
      validateArgon2Params(info.kdfParams.mKiB, info.kdfParams.t, info.kdfParams.p, { mobilePolicy });
    }
    assertOfflineTierSizeWithinLimit(totalSize, mobilePolicy, info.totalHeaderLen);
    return info;
  }

  if (type === 'decrypt') {
    const source = p.file ?? p.bytes;
    if (!source) {
      throw new Error('請選擇 .senc 加密檔案');
    }
    const mobilePolicy = Boolean(p.mobilePolicy);
    const maxPlaintext = mobilePolicy
      ? TIER3_MOBILE_MAX_PLAINTEXT_BYTES
      : TIER3_DESKTOP_MAX_PLAINTEXT_BYTES;
    assertOfflineTierSizeWithinLimit(getSourceByteLength(source), mobilePolicy);
    const credential = {
      password: p.password,
      secretKey: p.secretKey,
      rescueKey: p.rescueKey,
    };
    return unsealToBlobs(source, credential, {
      mobilePolicy,
      maxMemoryKiB: p.maxMemoryKiB,
      maxTotalBytes: p.maxTotalBytes ?? maxPlaintext,
      expectedIsPaxTar: p.expectedIsPaxTar,
      expectedHeaderHash: p.expectedHeaderHash,
      yieldEveryBytes: p.yieldEveryBytes ?? 0,
      onProgress(info) {
        const percent =
          typeof info.totalBytes === 'number' && info.totalBytes > 0
            ? Math.min(100, Math.round((info.bytesProcessed / info.totalBytes) * 100))
            : info.phase === 'done'
              ? 100
              : 15;
        postProgress({
          id,
          type: 'progress',
          phase: info.phase,
          bytesProcessed: info.bytesProcessed,
          totalBytes: info.totalBytes,
          percent,
        });
      },
    });
  }

  throw new Error(`未知的解密器指令：${String(type)}`);
}

if (
  typeof self !== 'undefined' &&
  typeof self.postMessage === 'function' &&
  typeof window === 'undefined'
) {
  self.onmessage = async (event) => {
    const msg = event?.data;
    const id = msg?.id ?? null;
    try {
      const result = await executeOfflineDecryptorTask(msg, (prog) => {
        self.postMessage(prog);
      });
      self.postMessage({ id, type: 'result', ok: true, result });
    } catch (err) {
      const code = err?.code || 'ERR_SUMISEAL';
      const message = err?.message || '密碼或金鑰不符，或檔案已損毀';
      self.postMessage({
        id,
        type: 'error',
        ok: false,
        code,
        message,
        error: { name: err?.name || 'Error', code, message },
      });
    }
  };
}
