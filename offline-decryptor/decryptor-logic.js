import { executeOfflineDecryptorTask } from './worker-entry.js';
import { bytes } from '../core/size-format.js';
import { isMobilePolicy } from '../core/device.js';

const INFLIGHT_KEY = 'sumi_kdf_inflight';

// User-facing sizes use decimal units (KB/MB/GB), the same helper as the website, so 999,999,999 B reads 1.00 GB.
function formatBytes(n) {
  if (!Number.isFinite(n) || n < 1000) return (n || 0) + ' B';
  return bytes(n);
}

// U11.4: same wording as the website mobileKdf message (no MiB).
const MOBILE_KDF_MESSAGE = '這個檔案解密需要的記憶體超過手機版上限，請改用電腦開啟。';

function createBlobWorkerInstance() {
  const scriptEl = document.getElementById('sumi-decryptor-script');
  const workerSource = scriptEl ? scriptEl.textContent : '';
  if (!workerSource) {
    throw new Error('Missing inline worker source');
  }
  const blob = new Blob([workerSource], { type: 'text/javascript' });
  const blobUrl = URL.createObjectURL(blob);
  try {
    const worker = new Worker(blobUrl);
    return { worker, blobUrl };
  } catch (err) {
    URL.revokeObjectURL(blobUrl);
    throw err;
  }
}

async function runTaskInFreshWorker(type, payload, onProgress, state) {
  const runMainThreadFallback = () => {
    state.workerSupported = false;
    const fallbackPayload =
      type === 'decrypt' && payload && typeof payload === 'object'
        ? { ...payload, yieldEveryBytes: 4 * 1024 * 1024 }
        : payload;
    return executeOfflineDecryptorTask({ id: 1, type, payload: fallbackPayload }, onProgress);
  };

  if (state.workerSupported === false) {
    return runMainThreadFallback();
  }

  let instance = null;
  try {
    instance = createBlobWorkerInstance();
  } catch {
    instance = null;
  }

  if (!instance) {
    // Fallback to main thread (yielding every 4 MiB) if browser blocks Blob Worker on file://
    return runMainThreadFallback();
  }

  const { worker, blobUrl } = instance;
  return new Promise((resolve, reject) => {
    let settled = false;
    const cleanup = () => {
      try {
        worker.terminate();
      } catch {}
      try {
        URL.revokeObjectURL(blobUrl);
      } catch {}
    };

    worker.onmessage = (ev) => {
      const msg = ev.data;
      if (!msg) return;
      state.workerVerifiedOnce = true;
      state.workerSupported = true;
      if (msg.type === 'progress') {
        state.workerUsedCount += 1;
        if (onProgress) onProgress(msg);
        return;
      }
      if (msg.type === 'result') {
        settled = true;
        state.workerUsedCount += 1;
        cleanup();
        resolve(msg.result);
        return;
      }
      if (msg.type === 'error') {
        settled = true;
        state.workerUsedCount += 1;
        cleanup();
        const err = new Error(msg.message || msg.error?.message || '密碼或金鑰不符，或檔案已損毀');
        err.code = msg.code || msg.error?.code || 'ERR_SUMISEAL';
        reject(err);
      }
    };

    worker.onerror = (ev) => {
      if (settled) return;
      settled = true;
      cleanup();
      // If Blob Worker failed to execute on file:// before ever succeeding, transparently fall back to main thread
      if (!state.workerVerifiedOnce) {
        runMainThreadFallback().then(resolve, reject);
        return;
      }
      reject(new Error(ev?.message || 'Web Worker 執行失敗'));
    };

    worker.postMessage({ id: Date.now(), type, payload });
  });
}

function describeMode(header) {
  if (header.needsPassword) {
    const mMiB = Math.round((header.kdfParams?.mKiB || 65536) / 1024);
    return `密碼保護模式（Argon2id ${mMiB} MiB, t=${header.kdfParams?.t}, p=${header.kdfParams?.p}）`;
  }
  if (header.acceptsPqSecretKey && header.acceptsRescueKey) {
    return `後量子模式：收件者私鑰（${header.pqSlotCount} 組收件者之一）或 256-bit 救援金鑰檔（任一即可解密）`;
  }
  if (header.acceptsPqSecretKey) {
    return `後量子混合公鑰模式（sumi1pq1，${header.pqSlotCount} 組收件者）`;
  }
  if (header.acceptsRescueKey) {
    return '256-bit 救援金鑰檔模式（.sumikey）';
  }
  return '未知模式';
}

function setHidden(el, hidden) {
  if (!el) return;
  el.hidden = Boolean(hidden);
  el.classList.toggle('is-hidden', Boolean(hidden));
}

function initDecryptorApp() {
  const state = {
    selectedFile: null,
    headerInfo: null,
    busy: false,
    workerSupported: null,
    workerVerifiedOnce: false,
    workerUsedCount: 0,
    activeObjectUrls: [],
    lastResultCount: 0,
  };
  window.__SUMI_DECRYPTOR_STATE__ = state;

  const els = {
    envBanner: document.getElementById('env-banner'),
    crashBanner: document.getElementById('crash-banner'),
    dropZone: document.getElementById('drop-zone'),
    fileInput: document.getElementById('senc-file-input'),
    fileSummary: document.getElementById('file-summary'),
    fileNameText: document.getElementById('selected-file-name'),
    fileSizeText: document.getElementById('selected-file-size'),
    fileModeText: document.getElementById('selected-file-mode'),
    credentialPanel: document.getElementById('credential-panel'),
    passwordGroup: document.getElementById('password-group'),
    passwordInput: document.getElementById('password-input'),
    pqGroup: document.getElementById('pq-group'),
    secretKeyInput: document.getElementById('secret-key-input'),
    secretKeyFile: document.getElementById('secret-key-file'),
    orDivider: document.getElementById('credential-or-divider'),
    rescueGroup: document.getElementById('rescue-group'),
    rescueKeyInput: document.getElementById('rescue-key-input'),
    rescueKeyFile: document.getElementById('rescue-key-file'),
    actionRow: document.getElementById('action-row'),
    decryptBtn: document.getElementById('decrypt-btn'),
    resetBtn: document.getElementById('reset-btn'),
    progressPanel: document.getElementById('progress-panel'),
    progressBar: document.getElementById('decrypt-progress'),
    progressText: document.getElementById('progress-text'),
    errorBanner: document.getElementById('error-banner'),
    resultPanel: document.getElementById('result-panel'),
    resultSummary: document.getElementById('result-summary'),
    downloadPrimaryBtn: document.getElementById('download-primary-btn'),
    resultFileList: document.getElementById('result-file-list'),
    themeToggleBtn: document.getElementById('theme-toggle-btn'),
  };

  const revokeAllUrls = () => {
    while (state.activeObjectUrls.length > 0) {
      const u = state.activeObjectUrls.pop();
      try {
        URL.revokeObjectURL(u);
      } catch {}
    }
  };

  window.addEventListener('pagehide', revokeAllUrls);

  const showError = (message) => {
    if (!els.errorBanner) return;
    els.errorBanner.textContent = message;
    setHidden(els.errorBanner, false);
  };

  const clearError = () => {
    if (!els.errorBanner) return;
    els.errorBanner.textContent = '';
    setHidden(els.errorBanner, true);
  };

  const clearResults = () => {
    revokeAllUrls();
    state.lastResultCount = 0;
    if (els.resultFileList) {
      els.resultFileList.textContent = '';
    }
    setHidden(els.downloadPrimaryBtn, true);
    setHidden(els.resultPanel, true);
  };

  // Check previous iOS Jetsam / OOM KDF crash marker
  try {
    const inflight = window.sessionStorage?.getItem(INFLIGHT_KEY);
    if (inflight) {
      window.sessionStorage.removeItem(INFLIGHT_KEY);
      if (els.crashBanner) {
        els.crashBanner.textContent = `上次解密中斷，可能是記憶體不足。請關閉其他程式後再試一次。`;
        setHidden(els.crashBanner, false);
      }
    }
  } catch {}

  // Startup capability probe (WebCrypto, WebAssembly, Blob Worker)
  (async () => {
    if (!globalThis.crypto?.subtle || typeof WebAssembly !== 'object') {
      if (els.envBanner) {
        els.envBanner.textContent =
          '此瀏覽器環境未啟用 WebCrypto (crypto.subtle) 或 WebAssembly，請使用 Safari 16.4+、Chrome 108+ 或 Firefox 111+ 開啟。';
        setHidden(els.envBanner, false);
      }
      return;
    }
    try {
      await runTaskInFreshWorker('ping', {}, null, state);
    } catch {
      state.workerSupported = false;
    }
  })();

  if (els.themeToggleBtn) {
    els.themeToggleBtn.addEventListener('click', () => {
      const root = document.documentElement;
      const next = root.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
      root.setAttribute('data-theme', next);
    });
  }

  const handleSelectedFile = async (file) => {
    if (!file || state.busy) return;
    clearError();
    clearResults();
    state.selectedFile = file;
    state.headerInfo = null;
    // U11.2 / U11.5: credentials left over from a previous file (password, private key, rescue key) must not be used for or stay next to this one.
    for (const el of [els.passwordInput, els.secretKeyInput, els.secretKeyFile, els.rescueKeyInput, els.rescueKeyFile]) {
      if (el) el.value = '';
    }

    if (els.fileNameText) els.fileNameText.textContent = file.name;
    if (els.fileSizeText) els.fileSizeText.textContent = formatBytes(file.size);
    if (els.fileModeText) els.fileModeText.textContent = '正在解析標頭…';
    setHidden(els.fileSummary, false);

    const mobilePolicy = isMobilePolicy();
    try {
      const info = await runTaskInFreshWorker(
        'inspect',
        { file, mobilePolicy },
        null,
        state,
      );
      state.headerInfo = info;
      if (els.fileModeText) {
        els.fileModeText.textContent = describeMode(info);
      }

      setHidden(els.passwordGroup, !info.needsPassword);
      setHidden(els.pqGroup, !info.acceptsPqSecretKey);
      setHidden(els.orDivider, !(info.acceptsPqSecretKey && info.acceptsRescueKey));
      setHidden(els.rescueGroup, !info.acceptsRescueKey);
      setHidden(els.credentialPanel, false);
      setHidden(els.actionRow, false);
      if (els.decryptBtn) els.decryptBtn.disabled = false;
    } catch (err) {
      setHidden(els.credentialPanel, true);
      setHidden(els.actionRow, true);
      // U11.4: KDF memory above the device limit is not a broken header.
      const kdfOverDevice = err?.code === 'ERR_KDF_MOBILE_MEMORY';
      if (els.fileModeText) els.fileModeText.textContent = kdfOverDevice ? '' : err?.code === 'ERR_FILE_SIZE_LIMIT' ? '超過單次上限' : '標頭無效或超過限制';
      showError(kdfOverDevice ? MOBILE_KDF_MESSAGE : (err?.message || '無法解析 .senc 檔案標頭'));
    }
  };

  if (els.fileInput) {
    els.fileInput.addEventListener('change', () => {
      const file = els.fileInput.files?.[0];
      if (file) handleSelectedFile(file);
    });
  }

  if (els.dropZone) {
    els.dropZone.addEventListener('dragover', (ev) => {
      ev.preventDefault();
      els.dropZone.classList.add('is-dragover');
    });
    els.dropZone.addEventListener('dragleave', () => {
      els.dropZone.classList.remove('is-dragover');
    });
    els.dropZone.addEventListener('drop', (ev) => {
      ev.preventDefault();
      els.dropZone.classList.remove('is-dragover');
      const file = ev.dataTransfer?.files?.[0];
      if (file) handleSelectedFile(file);
    });
  }

  // Helper to load keyfile text into corresponding textarea (bounded <= 64 KiB)
  const bindKeyFileReader = (fileInput, targetInput) => {
    if (!fileInput || !targetInput) return;
    fileInput.addEventListener('change', async () => {
      const f = fileInput.files?.[0];
      if (!f) return;
      clearError();
      if (f.size > 65536) {
        fileInput.value = '';
        showError('金鑰檔大小超過 64 KiB 上限，請確認未誤選為 .senc 加密檔');
        return;
      }
      try {
        const txt = await f.text();
        targetInput.value = txt.trim();
      } catch {
        showError('讀取金鑰檔失敗');
      }
    });
  };

  bindKeyFileReader(els.secretKeyFile, els.secretKeyInput);
  bindKeyFileReader(els.rescueKeyFile, els.rescueKeyInput);

  if (els.resetBtn) {
    els.resetBtn.addEventListener('click', () => {
      if (state.busy) return;
      clearError();
      clearResults();
      state.selectedFile = null;
      state.headerInfo = null;
      if (els.fileInput) els.fileInput.value = '';
      if (els.passwordInput) els.passwordInput.value = '';
      if (els.secretKeyInput) els.secretKeyInput.value = '';
      if (els.secretKeyFile) els.secretKeyFile.value = '';
      if (els.rescueKeyInput) els.rescueKeyInput.value = '';
      if (els.rescueKeyFile) els.rescueKeyFile.value = '';
      setHidden(els.fileSummary, true);
      setHidden(els.credentialPanel, true);
      setHidden(els.actionRow, true);
      setHidden(els.progressPanel, true);
    });
  }

  if (els.decryptBtn) {
    els.decryptBtn.addEventListener('click', async () => {
      if (state.busy || !state.selectedFile || !state.headerInfo) return;
      clearError();
      clearResults();

      const info = state.headerInfo;
      let password;
      let secretKey;
      let rescueKey;
      const candidates = [];

      if (info.needsPassword) {
        password = els.passwordInput?.value ?? '';
        if (!password) {
          showError('請輸入解密密碼或通行片語');
          return;
        }
      } else {
        const skVal = (els.secretKeyInput?.value ?? '').trim();
        const rkVal = (els.rescueKeyInput?.value ?? '').trim();
        // U11.2: only keys of a type this file accepts are candidates; if both fields hold one, both are tried.
        if (info.acceptsPqSecretKey && skVal) candidates.push({ kind: 'secret', secretKey: skVal });
        if (info.acceptsRescueKey && rkVal) candidates.push({ kind: 'rescue', rescueKey: rkVal });
        if (!candidates.length) {
          const staleSecret = Boolean(skVal) && !info.acceptsPqSecretKey;
          const staleRescue = Boolean(rkVal) && !info.acceptsRescueKey;
          showError(
            staleSecret
              ? '這個檔案不接受私鑰，請改用救援金鑰檔（.sumikey）解密，並清空私鑰欄。'
              : staleRescue
                ? '這個檔案不接受救援金鑰，請改用 SUMI-SECRET-KEY-PQ-1 私鑰解密，並清空救援金鑰欄。'
                : info.acceptsPqSecretKey && info.acceptsRescueKey
                  ? '請提供 SUMI-SECRET-KEY-PQ-1 私鑰或 SUMI-KEY-1 救援金鑰檔（擇一即可）'
                  : info.acceptsPqSecretKey
                    ? '請貼上或選入 SUMI-SECRET-KEY-PQ-1 私鑰檔'
                    : '請貼上或選入 SUMI-KEY-1 救援金鑰檔（.sumikey）',
          );
          return;
        }
      }

      state.busy = true;
      els.decryptBtn.disabled = true;
      if (els.progressBar) els.progressBar.value = 5;
      if (els.progressText) {
        els.progressText.textContent = info.needsPassword
          ? '正在於隔離 Worker 執行 Argon2id 金鑰推導…'
          : '正在驗證標頭金鑰承諾與分塊完整性…';
      }
      setHidden(els.progressPanel, false);

      if (info.needsPassword && info.kdfParams?.mKiB) {
        try {
          window.sessionStorage?.setItem(INFLIGHT_KEY, String(info.kdfParams.mKiB));
        } catch {}
      }

      let usedKind = null;
      const attempt = (cred) =>
        runTaskInFreshWorker(
          'decrypt',
          {
            file: state.selectedFile,
            password,
            secretKey: cred.secretKey,
            rescueKey: cred.rescueKey,
            expectedIsPaxTar: info.isPaxTar,
            expectedHeaderHash: info.headerHashHex,
            mobilePolicy: isMobilePolicy(),
          },
          (prog) => {
            if (els.progressBar && typeof prog.percent === 'number') {
              els.progressBar.value = prog.percent;
            }
            if (els.progressText) {
              if (prog.phase === 'kdf') {
                els.progressText.textContent = '正在執行 Argon2id 金鑰推導…';
              } else if (prog.phase === 'verifying') {
                els.progressText.textContent = `正在驗證 AES-256-GCM 分塊（${prog.percent ?? 0}%）…`;
              } else if (prog.phase === 'done') {
                els.progressText.textContent = '全數分塊與結尾標籤驗證通過';
              }
            }
          },
          state,
        );
      try {
        let decResult = null;
        let lastErr = null;
        const tries = info.needsPassword ? [{ kind: 'password', password }] : candidates;
        for (const cred of tries) {
          try {
            decResult = await attempt(cred);
            usedKind = cred.kind;
            break;
          } catch (e) {
            // U11.5: only a key mismatch moves on to the next key; any other error (e.g. a TAR error after
            // authentication) belongs to this key and is shown as-is.
            if (e?.code !== 'ERR_CRYPTO_AUTH') throw e;
            lastErr = e;
          }
        }
        if (!decResult) {
          const failed = lastErr || new Error('密碼或金鑰不符，或檔案已損毀');
          if (!info.needsPassword && failed?.message === '密碼或金鑰不符，或檔案已損毀') {
            const kinds = tries.map((c) => c.kind);
            failed.guide =
              kinds.length === 2
                ? '私鑰與救援金鑰都無法解開這個檔案。請確認私鑰或救援金鑰是否屬於這個檔案；如果確定金鑰正確，檔案可能已損毀。'
                : kinds[0] === 'secret'
                  ? '這把私鑰無法解開這個檔案。請確認私鑰是否屬於這個檔案' + (info.acceptsRescueKey ? '；如果你要用救援金鑰，請先清空私鑰欄，再填入救援金鑰。' : '；如果確定私鑰正確，檔案可能已損毀。')
                  : '這把救援金鑰無法解開這個檔案。請確認救援金鑰是否屬於這個檔案；如果確定救援金鑰正確，檔案可能已損毀。';
          }
          throw failed;
        }
        state.usedKeyNote = tries.length === 2 ? (usedKind === 'secret' ? '本次使用私鑰解密。' : '本次使用救援金鑰解密。') : '';


        try {
          window.sessionStorage?.removeItem(INFLIGHT_KEY);
        } catch {}

        // Render verified downloadable items ONLY after final 0x01 verification succeeded
        const downloadableFiles = [];
        if (decResult.isPaxTar) {
          for (const entry of decResult.files) {
            if (entry.type === 'file') {
              downloadableFiles.push({
                displayPath: entry.path,
                downloadName: entry.path.split('/').pop() || 'decrypted.bin',
                size: entry.size,
                blob: entry.blob,
              });
            }
          }
        } else if (decResult.rawBlob) {
          const fallbackName =
            state.selectedFile.name.replace(/\.senc$/i, '') || 'decrypted.bin';
          downloadableFiles.push({
            displayPath: fallbackName,
            downloadName: fallbackName,
            size: decResult.rawBlob.size,
            blob: decResult.rawBlob,
          });
        }

        state.lastResultCount = downloadableFiles.length;
        if (els.resultSummary) {
          els.resultSummary.textContent = `已完成全檔完整性驗證，共解封 ${downloadableFiles.length} 個檔案。` + (state.usedKeyNote ? ' ' + state.usedKeyNote : '');
        }

        if (els.resultFileList) {
          els.resultFileList.textContent = '';
          downloadableFiles.forEach((item, index) => {
            const url = URL.createObjectURL(item.blob);
            state.activeObjectUrls.push(url);

            const li = document.createElement('li');
            li.className = 'result-item';
            li.setAttribute('data-testid', `decrypted-item-${index}`);

            const metaDiv = document.createElement('div');
            metaDiv.className = 'result-meta';

            const pathSpan = document.createElement('span');
            pathSpan.className = 'result-path';
            pathSpan.textContent = item.displayPath;

            const sizeSpan = document.createElement('span');
            sizeSpan.className = 'result-size';
            sizeSpan.textContent = formatBytes(item.size);

            metaDiv.appendChild(pathSpan);
            metaDiv.appendChild(sizeSpan);

            const link = document.createElement('a');
            link.className = 'btn btn-solid';
            link.href = url;
            link.download = item.downloadName;
            link.setAttribute('data-testid', 'download-item-btn');
            link.textContent = '下載檔案';

            li.appendChild(metaDiv);
            li.appendChild(link);
            els.resultFileList.appendChild(li);

            if (index === 0 && downloadableFiles.length === 1 && els.downloadPrimaryBtn) {
              els.downloadPrimaryBtn.href = url;
              els.downloadPrimaryBtn.download = item.downloadName;
              setHidden(els.downloadPrimaryBtn, false);
            }
          });
        }

        setHidden(els.resultPanel, false);
      } catch (err) {
        try {
          window.sessionStorage?.removeItem(INFLIGHT_KEY);
        } catch {}
        clearResults();
        showError(err?.guide || err?.message || '密碼或金鑰不符，或檔案已損毀');
      } finally {
        state.busy = false;
        if (els.decryptBtn) els.decryptBtn.disabled = false;
        setHidden(els.progressPanel, true);
      }
    });
  }
}

if (typeof window !== 'undefined' && typeof document !== 'undefined') {
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initDecryptorApp);
  } else {
    initDecryptorApp();
  }
}
