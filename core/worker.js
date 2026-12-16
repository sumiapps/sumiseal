import {
  derivePqPublicFromSecret,
  generatePqKeyPair,
  generateRescueKey,
  getPqPublicKeyFingerprint,
} from './bech32m.js';
import { inspectHeader } from './header.js';
import {
  assertFilenameDoesNotLeakPassword,
  assertPasswordStrength,
  estimatePasswordEntropy,
  generatePassphrase,
} from './password.js';
import {
  decryptRawBytes,
  encryptRawBytes,
  sealFiles,
  sealFilesToBlob,
  unsealBytes,
  unsealToBlobs,
  verifyContainerIntegrity,
} from './stream.js';
import { asUint8, zeroize } from './bytes.js';

/**
 * Processes a single SumiSeal Worker request message and returns `{ result, transfer }`.
 * Calls `onProgress(progressPayload)` for streaming progress updates.
 *
 * Protocol request format:
 *   `{ id: string | number, type: 'ping' | 'keygen' | 'derive-public' | 'fingerprint' | 'rescue-keygen' | 'passphrase' | 'estimate-entropy' | 'inspect' | 'encrypt' | 'decrypt' | 'verify', payload?: object, ...fields }`
 *
 * Protocol outgoing messages:
 *   - Progress: `{ id, type: 'progress', phase, bytesProcessed, totalBytes, percent }`
 *   - Success:  `{ id, type: 'result', ok: true, result }`
 *   - Failure:  `{ id, type: 'error', ok: false, message, code, error: { name, code, message } }`
 *
 * @param {any} message
 * @param {(progressMsg: any) => void} [postProgress]
 * @returns {Promise<{ result: any, transfer: Transferable[] }>}
 */
export async function handleWorkerRequest(message, postProgress = () => {}) {
  if (!message || typeof message !== 'object') {
    throw new TypeError('Invalid Worker request message');
  }
  const id = message.id ?? null;
  const type = message.type || message.action;
  const p = message.payload && typeof message.payload === 'object' ? message.payload : message;

  const emitProgress = (info) => {
    const percent =
      typeof info.totalBytes === 'number' && info.totalBytes > 0
        ? Math.min(100, Math.round((info.bytesProcessed / info.totalBytes) * 100))
        : info.phase === 'done'
          ? 100
          : null;
    postProgress({
      id,
      type: 'progress',
      phase: info.phase,
      bytesProcessed: info.bytesProcessed,
      totalBytes: info.totalBytes,
      chunkIndex: info.chunkIndex ?? 0,
      percent,
    });
  };

  switch (type) {
    case 'ping': {
      return {
        result: {
          ready: true,
          webcrypto: Boolean(globalThis.crypto?.subtle),
          wasm: typeof WebAssembly === 'object',
        },
        transfer: [],
      };
    }

    case 'keygen': {
      const kp = generatePqKeyPair();
      zeroize(kp.publicKeyBytes, kp.secretKeyBytes);
      return {
        result: {
          publicKey: kp.publicKey,
          secretKey: kp.secretKey,
          fingerprint: kp.fingerprint,
          fingerprintFormatted: kp.fingerprintFormatted,
          publicKeyFileText: kp.publicKeyFileText,
          secretKeyFileText: kp.secretKeyFileText,
        },
        transfer: [],
      };
    }

    case 'derive-public': {
      const info = derivePqPublicFromSecret(p.secretKey || p.identity);
      zeroize(info.publicKeyBytes);
      return {
        result: {
          publicKey: info.publicKey,
          fingerprint: info.fingerprint,
          fingerprintFormatted: info.fingerprintFormatted,
        },
        transfer: [],
      };
    }

    case 'fingerprint': {
      const fp = getPqPublicKeyFingerprint(p.publicKey);
      return {
        result: {
          hex: fp.hex,
          formatted: fp.formatted,
        },
        transfer: [],
      };
    }

    case 'rescue-keygen': {
      const rk = generateRescueKey();
      zeroize(rk.rawKey);
      return {
        result: {
          encoded: rk.encoded,
          keyfileText: rk.keyfileText,
        },
        transfer: [],
      };
    }

    case 'passphrase': {
      const wordCount = p.wordCount ?? 6;
      const passphrase = generatePassphrase(wordCount);
      const entropy = estimatePasswordEntropy(passphrase);
      return {
        result: { passphrase, entropy },
        transfer: [],
      };
    }

    case 'estimate-entropy': {
      const entropy = estimatePasswordEntropy(p.password ?? '');
      return {
        result: entropy,
        transfer: [],
      };
    }

    case 'inspect': {
      let prefixBytes;
      if (typeof Blob !== 'undefined' && p.file instanceof Blob) {
        prefixBytes = new Uint8Array(await p.file.slice(0, 65536).arrayBuffer());
      } else if (p.bytes) {
        const view = asUint8(p.bytes);
        prefixBytes = view.subarray(0, Math.min(65536, view.byteLength));
      } else {
        throw new TypeError('inspect 需要提供 file 或 bytes');
      }
      const headerInfo = inspectHeader(prefixBytes, {
        mobilePolicy: Boolean(p.mobilePolicy),
        maxMemoryKiB: p.maxMemoryKiB,
      });
      return {
        result: headerInfo,
        transfer: [],
      };
    }

    case 'encrypt': {
      if (p.outputFilename && p.password) {
        assertFilenameDoesNotLeakPassword(p.outputFilename, p.password);
      }
      if (p.password !== undefined && p.password !== null) {
        assertPasswordStrength(p.password);
      }

      const recipients = Array.isArray(p.recipients)
        ? p.recipients
        : p.recipient
          ? [p.recipient]
          : [];

      let rescueKey = p.rescueKey ?? null;
      let generatedRescue = null;
      if (p.generateRescue && !rescueKey) {
        const rk = generateRescueKey();
        rescueKey = rk.encoded;
        generatedRescue = {
          encoded: rk.encoded,
          keyfileText: rk.keyfileText,
        };
        zeroize(rk.rawKey);
      }

      const sessionSecrets = Array.isArray(p.sessionSecrets) ? [...p.sessionSecrets] : [];
      if (generatedRescue) {
        sessionSecrets.push(generatedRescue.encoded);
      }

      const encOpts = {
        password: p.password,
        kdfProfile: p.kdfProfile ?? 'standard',
        recipients,
        rescueKey: rescueKey ?? undefined,
        preserveMtime: Boolean(p.preserveMtime),
        sessionSecrets,
        onProgress: emitProgress,
      };

      const preferBytes = p.outputFormat === 'bytes' || typeof Blob === 'undefined';

      if (p.rawBytes !== undefined && p.rawBytes !== null) {
        const ctBytes = await encryptRawBytes(asUint8(p.rawBytes), encOpts);
        const headerInfo = inspectHeader(ctBytes.subarray(0, Math.min(65536, ctBytes.byteLength)));
        if (preferBytes) {
          return {
            result: {
              bytes: ctBytes,
              byteLength: ctBytes.byteLength,
              headerInfo,
              generatedRescue,
            },
            transfer: [ctBytes.buffer],
          };
        }
        return {
          result: {
            blob: new Blob([ctBytes], { type: 'application/octet-stream' }),
            byteLength: ctBytes.byteLength,
            headerInfo,
            generatedRescue,
          },
          transfer: [],
        };
      }

      if (preferBytes) {
        const ctBytes = await sealFiles(p.files, encOpts);
        const headerInfo = inspectHeader(ctBytes.subarray(0, Math.min(65536, ctBytes.byteLength)));
        return {
          result: {
            bytes: ctBytes,
            byteLength: ctBytes.byteLength,
            headerInfo,
            generatedRescue,
          },
          transfer: [ctBytes.buffer],
        };
      }

      const { blob, byteLength, headerInfo } = await sealFilesToBlob(p.files, encOpts);
      return {
        result: {
          blob,
          byteLength,
          headerInfo,
          generatedRescue,
        },
        transfer: [],
      };
    }

    case 'decrypt': {
      const source = p.file ?? p.bytes;
      if (!source) {
        throw new TypeError('decrypt 需要提供 file 或 bytes');
      }
      const credential = {
        password: p.password,
        secretKey: p.secretKey ?? p.identity,
        rescueKey: p.rescueKey ?? p.rescue,
      };
      const decOpts = {
        mobilePolicy: Boolean(p.mobilePolicy),
        maxMemoryKiB: p.maxMemoryKiB,
        maxTotalBytes: p.maxTotalBytes,
        expectedIsPaxTar: p.expectedIsPaxTar,
        expectedHeaderHash: p.expectedHeaderHash,
        onProgress: emitProgress,
      };

      const preferBytes = p.outputFormat === 'bytes' || typeof Blob === 'undefined';
      if (preferBytes) {
        if (p.rawOnly) {
          const { header, plaintext } = await decryptRawBytes(source, credential, decOpts);
          return {
            result: {
              header,
              isPaxTar: header.isPaxTar,
              files: [],
              rawPlaintext: plaintext,
            },
            transfer: [plaintext.buffer],
          };
        }
        const unsealed = await unsealBytes(source, credential, decOpts);
        const transfers = [];
        if (unsealed.rawPlaintext) {
          transfers.push(unsealed.rawPlaintext.buffer);
        } else {
          for (const f of unsealed.files) {
            if (f.data && f.data.byteLength > 0) {
              transfers.push(f.data.buffer);
            }
          }
        }
        return {
          result: unsealed,
          transfer: transfers,
        };
      }

      const blobResult = await unsealToBlobs(source, credential, decOpts);
      return {
        result: blobResult,
        transfer: [],
      };
    }

    case 'verify': {
      const source = p.file ?? p.bytes;
      const credential = {
        password: p.password,
        secretKey: p.secretKey ?? p.identity,
        rescueKey: p.rescueKey ?? p.rescue,
      };
      const header = await verifyContainerIntegrity(source, credential, {
        mobilePolicy: Boolean(p.mobilePolicy),
        maxMemoryKiB: p.maxMemoryKiB,
        maxTotalBytes: p.maxTotalBytes,
        expectedIsPaxTar: p.expectedIsPaxTar,
        expectedHeaderHash: p.expectedHeaderHash,
        onProgress: emitProgress,
      });
      return {
        result: { verified: true, header },
        transfer: [],
      };
    }

    default:
      throw new Error(`未知的 Worker 指令型別：${String(type)}`);
  }
}

/**
 * Attaches the SumiSeal Worker message dispatcher to a Web Worker `DedicatedWorkerGlobalScope`.
 * @param {any} workerScope
 */
export function attachWorkerGlobal(workerScope) {
  workerScope.onmessage = async (event) => {
    const msg = event?.data;
    const id = msg?.id ?? null;
    try {
      const { result, transfer } = await handleWorkerRequest(msg, (progressMsg) => {
        workerScope.postMessage(progressMsg);
      });
      workerScope.postMessage(
        {
          id,
          type: 'result',
          ok: true,
          result,
        },
        transfer,
      );
    } catch (err) {
      const name = err?.name || 'Error';
      const code = err?.code || 'ERR_SUMISEAL';
      const message = err?.message || '密碼或金鑰不符，或檔案已損毀';
      workerScope.postMessage({
        id,
        type: 'error',
        ok: false,
        code,
        message,
        error: { name, code, message },
      });
    }
  };
}

// Auto-bind when executed inside a browser Web Worker (DedicatedWorkerGlobalScope)
const isBrowserDedicatedWorker =
  typeof self !== 'undefined' &&
  typeof self.postMessage === 'function' &&
  typeof window === 'undefined' &&
  typeof process === 'undefined';

if (isBrowserDedicatedWorker) {
  attachWorkerGlobal(self);
}
