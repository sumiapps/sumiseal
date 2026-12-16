import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CHUNK_CIPHERTEXT_SIZE,
  FLAG_PAX_TAR,
  FLAG_RAW_STREAM,
  KDF_PROFILE_STANDARD,
  MAGIC_BYTES,
  SLOT_ARGON2ID,
  SLOT_LEN_ARGON2ID,
  SLOT_LEN_RAW_KEY_256,
  SLOT_RAW_KEY_256,
  SUITE_ID_V1,
  SumiCryptoError,
  SumiFormatError,
  SumiLimitError,
  TAR_BLOCK_SIZE,
  UNIFIED_DECRYPT_ERROR_MESSAGE,
  WORDLIST_SET,
  WeakPasswordError,
  assertFilenameDoesNotLeakPassword,
  assertPasswordStrength,
  buildHeaderAndKeys,
  bytesToHex,
  concatBytes,
  createTarBlobStagingSink,
  decodePqPublicKey,
  decodePqSecretKey,
  decodeRescueKey,
  decryptRawBytes,
  decryptStreamToSink,
  derivePqPublicFromSecret,
  encodePaxRecord,
  encryptRawBytes,
  estimatePasswordEntropy,
  generatePassphrase,
  generatePqKeyPair,
  generateRescueKey,
  handleWorkerRequest,
  inspectHeader,
  packTarEntries,
  parseHeader,
  parsePaxRecords,
  sealFiles,
  uint16BE,
  uint32BE,
  unpackTarBytes,
  unsealBytes,
  unsealToBlobs,
  utf8DecodeStrict,
  utf8Encode,
  verifyContainerIntegrity,
} from '../core/index.js';

const FAST_KDF = { mKiB: 1024, t: 1, p: 4 };

function makeSyntheticBytes(len, seed = 17) {
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    out[i] = (Math.imul(i, 97) + seed) & 0xff;
  }
  return out;
}

/**
 * Helper verifying that decryption throws `expectedErrorClass` AND commits ZERO plaintext bytes.
 */
async function assertDecryptRejectsZeroOutput(ciphertext, credential, expectedErrorClass, options = {}) {
  let committed = false;
  const releasedChunks = [];
  const spySink = {
    write(chunk) {
      releasedChunks.push(new Uint8Array(chunk));
    },
    commit() {
      committed = true;
      return releasedChunks;
    },
    abort() {
      for (const c of releasedChunks) c.fill(0);
      releasedChunks.length = 0;
    },
  };

  await assert.rejects(
    async () => {
      await decryptStreamToSink(ciphertext, credential, spySink, options);
    },
    (err) => {
      assert.ok(
        err instanceof expectedErrorClass,
        `Expected ${expectedErrorClass.name}, got ${err?.name}: ${err?.message}`,
      );
      if (expectedErrorClass === SumiCryptoError) {
        assert.equal(err.message, UNIFIED_DECRYPT_ERROR_MESSAGE);
      }
      return true;
    },
  );
  assert.equal(committed, false, 'commit() must never be called on failure');
  assert.equal(releasedChunks.length, 0, 'staging sink must have 0 bytes after abort()');
}

test('full production default Argon2id profile (64 MiB / t=4 / p=4) roundtrip succeeds', async () => {
  const passphrase = generatePassphrase(6);
  const payload = utf8Encode('SumiSeal production 64 MiB Argon2id profile verification');

  const sealed = await sealFiles(
    [{ path: 'production-check.txt', data: payload }],
    {
      password: passphrase,
      kdfProfile: 'standard', // 65536 KiB (64 MiB), t=4, p=4
    },
  );

  const info = inspectHeader(sealed);
  assert.equal(info.mode, 'password');
  assert.deepEqual(info.kdfParams, {
    mKiB: KDF_PROFILE_STANDARD.mKiB,
    t: KDF_PROFILE_STANDARD.t,
    p: KDF_PROFILE_STANDARD.p,
  });

  const unsealed = await unsealBytes(sealed, { password: passphrase });
  assert.equal(unsealed.files.length, 1);
  assert.equal(unsealed.files[0].path, 'production-check.txt');
  assert.deepEqual(unsealed.files[0].data, payload);
});

test('STREAM boundary roundtrips: 0 B, 1 B, 65535 B, 65536 B, 65537 B, 2x65536 B, 3x65536 B', async () => {
  const rk = generateRescueKey();
  const sizes = [0, 1, 65535, 65536, 65537, 131072, 196608];

  for (const size of sizes) {
    const pt = makeSyntheticBytes(size, size & 0xff);
    const ct = await encryptRawBytes(pt, { rescueKey: rk.encoded });

    const info = inspectHeader(ct);
    const expectedChunks = size === 0 ? 1 : Math.ceil(size / 65536);
    const expectedCtLen = info.totalHeaderLen + size + 16 * expectedChunks;
    assert.equal(ct.byteLength, expectedCtLen, `exact canonical ciphertext length for P=${size}`);

    const { plaintext } = await decryptRawBytes(ct, { rescueKey: rk.encoded });
    assert.deepEqual(plaintext, pt, `roundtrip byte match for P=${size}`);
  }
});

test('PAX-TAR multi-file batch with subfolders, CJK filenames, 0-byte file, and metadata zeroing', async () => {
  const kp = generatePqKeyPair();
  const rk = generateRescueKey();

  const entries = [
    { path: '空檔案.bin', type: 'file', data: new Uint8Array(0), mtime: 1735689600 },
    { path: '專案資料夾', type: 'directory', mtime: 1735689600 },
    {
      path: '專案資料夾/報價單_2026Q4.pdf',
      type: 'file',
      data: makeSyntheticBytes(65536, 0x21),
      mtime: 1735689600,
    },
    {
      path: '專案資料夾/nested/notes.txt',
      type: 'file',
      data: utf8Encode('合成測試資料：本機抗量子保護'),
      mtime: 1735689600,
    },
  ];

  const ct = await sealFiles(entries, {
    recipients: [kp.publicKey],
    rescueKey: rk.encoded,
  });

  // Verify filenames are NOT visible in plaintext inside the ciphertext container
  const rawLatin1 = Buffer.from(ct).toString('utf8');
  assert.equal(rawLatin1.includes('報價單_2026Q4.pdf'), false);
  assert.equal(rawLatin1.includes('notes.txt'), false);

  // Decrypt via PQ secret key
  const byPq = await unsealBytes(ct, { secretKey: kp.secretKey });
  assert.equal(byPq.files.length, 4);
  assert.equal(byPq.files[0].path, '空檔案.bin');
  assert.equal(byPq.files[0].data.byteLength, 0);
  assert.equal(byPq.files[0].mtime, 0, 'mtime zeroed by default');
  assert.equal(byPq.files[1].type, 'directory');
  assert.deepEqual(byPq.files[2].data, entries[2].data);
  assert.deepEqual(byPq.files[3].data, entries[3].data);

  // Decrypt via Rescue keyfile (OR logic)
  const byRescue = await unsealBytes(ct, { rescueKey: rk.keyfileText });
  assert.equal(byRescue.files.length, 4);
  assert.deepEqual(byRescue.files[2].data, entries[2].data);
});

test('Bech32m key encoding, keyfile comments, mixed-case rejection, and checksum validation', () => {
  const kp = generatePqKeyPair();
  assert.ok(kp.publicKey.startsWith('sumi1pq1'));
  assert.equal(kp.publicKey.length, 1960);
  assert.ok(kp.secretKey.startsWith('SUMI-SECRET-KEY-PQ-1'));
  assert.equal(kp.secretKey.length, 78);

  const derived = derivePqPublicFromSecret(kp.secretKeyFileText);
  assert.equal(derived.publicKey, kp.publicKey);
  assert.equal(derived.fingerprint, kp.fingerprint);

  const rk = generateRescueKey();
  assert.ok(rk.encoded.startsWith('SUMI-KEY-1'));
  assert.equal(rk.encoded.length, 68);
  assert.deepEqual(decodeRescueKey(rk.keyfileText), rk.rawKey);

  // Mixed case must be rejected
  const mixedCase = 'S' + kp.publicKey.slice(1);
  assert.throws(() => decodePqPublicKey(mixedCase), SumiFormatError);

  // Flipped checksum char must be rejected
  const lastChar = kp.secretKey[kp.secretKey.length - 1];
  const badSk = kp.secretKey.slice(0, -1) + (lastChar === 'Q' ? 'P' : 'Q');
  assert.throws(() => decodePqSecretKey(badSk), SumiFormatError);
});

test('wrong credentials and all tampering/truncation/reordering/trailing-byte attacks fail with zero plaintext', async () => {
  const pw = generatePassphrase(6);
  const wrongPw = generatePassphrase(6);
  const kp1 = generatePqKeyPair();
  const kpWrong = generatePqKeyPair();
  const rk1 = generateRescueKey();
  const rkWrong = generateRescueKey();

  const pwCt = await sealFiles(
    [{ path: 'doc.txt', data: makeSyntheticBytes(70000, 3) }],
    { password: pw, kdfProfile: FAST_KDF, _testAllowLowKdf: true },
  );
  await assertDecryptRejectsZeroOutput(pwCt, { password: wrongPw }, SumiCryptoError, {
    _testAllowLowKdf: true,
  });

  const pqCt = await encryptRawBytes(makeSyntheticBytes(65536 * 2 + 500, 9), {
    recipients: [kp1.publicKey],
    rescueKey: rk1.encoded,
  });

  // Wrong PQ secret key & wrong rescue key
  await assertDecryptRejectsZeroOutput(pqCt, { secretKey: kpWrong.secretKey }, SumiCryptoError);
  await assertDecryptRejectsZeroOutput(pqCt, { rescueKey: rkWrong.encoded }, SumiCryptoError);

  const info = inspectHeader(pqCt);
  const hLen = info.totalHeaderLen;

  // 1. Tamper stream_salt in header
  {
    const bad = new Uint8Array(pqCt);
    bad[10] ^= 0x01;
    await assertDecryptRejectsZeroOutput(bad, { secretKey: kp1.secretKey }, SumiCryptoError);
  }
  // 2. Tamper header_mac
  {
    const bad = new Uint8Array(pqCt);
    bad[hLen - 1] ^= 0x80;
    await assertDecryptRejectsZeroOutput(bad, { secretKey: kp1.secretKey }, SumiCryptoError);
  }
  // 3. Tamper chunk 0 ciphertext byte
  {
    const bad = new Uint8Array(pqCt);
    bad[hLen + 100] ^= 0x40;
    await assertDecryptRejectsZeroOutput(bad, { secretKey: kp1.secretKey }, SumiCryptoError);
  }
  // 4. Tamper final chunk GCM tag
  {
    const bad = new Uint8Array(pqCt);
    bad[bad.byteLength - 1] ^= 0x01;
    await assertDecryptRejectsZeroOutput(bad, { secretKey: kp1.secretKey }, SumiCryptoError);
  }
  // 5. Truncate final chunk completely (delete last chunk)
  {
    const bad = pqCt.subarray(0, hLen + 2 * CHUNK_CIPHERTEXT_SIZE);
    await assertDecryptRejectsZeroOutput(bad, { secretKey: kp1.secretKey }, SumiCryptoError);
  }
  // 6. Truncate payload completely (header only)
  {
    const bad = pqCt.subarray(0, hLen);
    await assertDecryptRejectsZeroOutput(bad, { secretKey: kp1.secretKey }, SumiCryptoError);
  }
  // 7. Reorder chunk 0 and chunk 1
  {
    const hdr = pqCt.subarray(0, hLen);
    const c0 = pqCt.subarray(hLen, hLen + CHUNK_CIPHERTEXT_SIZE);
    const c1 = pqCt.subarray(hLen + CHUNK_CIPHERTEXT_SIZE, hLen + 2 * CHUNK_CIPHERTEXT_SIZE);
    const c2 = pqCt.subarray(hLen + 2 * CHUNK_CIPHERTEXT_SIZE);
    const swapped = concatBytes(hdr, c1, c0, c2);
    await assertDecryptRejectsZeroOutput(swapped, { secretKey: kp1.secretKey }, SumiCryptoError);
  }
  // 8. Append trailing garbage after final chunk
  {
    const appended = concatBytes(pqCt, new Uint8Array([0x00]));
    await assertDecryptRejectsZeroOutput(appended, { secretKey: kp1.secretKey }, SumiCryptoError);
  }
});

test('DoS header bounds and prohibited slot combinations are rejected prior to KDF/payload processing', async () => {
  const pw = generatePassphrase(6);
  const kp = generatePqKeyPair();
  const rk = generateRescueKey();

  // Prohibited encryption combinations: password + rescue, password + pq
  await assert.rejects(
    () =>
      sealFiles([{ path: 'a.txt', data: utf8Encode('x') }], {
        password: pw,
        rescueKey: rk.encoded,
      }),
    SumiFormatError,
  );
  await assert.rejects(
    () =>
      sealFiles([{ path: 'a.txt', data: utf8Encode('x') }], {
        password: pw,
        recipients: [kp.publicKey],
      }),
    SumiFormatError,
  );

  // Header length > 64 KiB (header_body_len = 65462 > 65461)
  const overLenHeader = concatBytes(
    MAGIC_BYTES,
    new Uint8Array([SUITE_ID_V1, FLAG_RAW_STREAM]),
    new Uint8Array(32),
    uint32BE(65462),
    new Uint8Array(65500),
  );
  assert.throws(() => parseHeader(overLenHeader), SumiLimitError);

  // Slot count > 16 (slot_count = 17)
  const slot02 = concatBytes(
    new Uint8Array([SLOT_RAW_KEY_256]),
    uint16BE(SLOT_LEN_RAW_KEY_256),
    new Uint8Array(SLOT_LEN_RAW_KEY_256),
  );
  const seventeenSlots = concatBytes(...Array.from({ length: 17 }, () => slot02));
  const overSlotsHeader = concatBytes(
    MAGIC_BYTES,
    new Uint8Array([SUITE_ID_V1, FLAG_RAW_STREAM]),
    new Uint8Array(32),
    uint32BE(1 + seventeenSlots.byteLength),
    new Uint8Array([17]),
    seventeenSlots,
    new Uint8Array(32),
  );
  assert.throws(() => parseHeader(overSlotsHeader), SumiLimitError);

  // Mobile policy rejects desktop 256 MiB Argon2 header before allocating WASM
  const desktopSlot01 = concatBytes(
    new Uint8Array([SLOT_ARGON2ID]),
    uint16BE(SLOT_LEN_ARGON2ID),
    new Uint8Array(16),
    uint32BE(262144), // 256 MiB
    uint16BE(3),
    new Uint8Array([4]),
    new Uint8Array(60),
  );
  const desktopHeader = concatBytes(
    MAGIC_BYTES,
    new Uint8Array([SUITE_ID_V1, FLAG_RAW_STREAM]),
    new Uint8Array(32),
    uint32BE(1 + desktopSlot01.byteLength),
    new Uint8Array([1]),
    desktopSlot01,
    new Uint8Array(32),
  );
  // Desktop policy accepts header syntax
  assert.equal(parseHeader(desktopHeader).kdfParams.mKiB, 262144);
  // Mobile policy rejects immediately with SumiLimitError
  assert.throws(() => parseHeader(desktopHeader, { mobilePolicy: true }), SumiLimitError);

  // Unknown critical TLV (0xfe) rejected
  const unknownCrit = concatBytes(new Uint8Array([0xfe]), uint16BE(2), new Uint8Array([0, 0]));
  const critHeader = concatBytes(
    MAGIC_BYTES,
    new Uint8Array([SUITE_ID_V1, FLAG_RAW_STREAM]),
    new Uint8Array(32),
    uint32BE(1 + slot02.byteLength + unknownCrit.byteLength),
    new Uint8Array([2]),
    slot02,
    unknownCrit,
    new Uint8Array(32),
  );
  assert.throws(() => parseHeader(critHeader), SumiFormatError);
});

function buildCraftedTarBlock({ name, typeflagChar = '0', linkname = '', size = 0 }) {
  const block = new Uint8Array(TAR_BLOCK_SIZE);
  block.set(utf8Encode(name).subarray(0, 100), 0);
  const writeOct = (off, len, val) => {
    const digits = len - 1;
    const s = val.toString(8).padStart(digits, '0');
    for (let i = 0; i < digits; i++) block[off + i] = s.charCodeAt(i);
    block[off + digits] = 0;
  };
  writeOct(100, 8, 0o644);
  writeOct(108, 8, 0);
  writeOct(116, 8, 0);
  writeOct(124, 12, size);
  writeOct(136, 12, 0);
  block[156] = typeflagChar.charCodeAt(0);
  if (linkname) {
    block.set(utf8Encode(linkname).subarray(0, 100), 157);
  }
  block.set(utf8Encode('ustar'), 257);
  block[263] = 0x30;
  block[264] = 0x30;
  writeOct(329, 8, 0);
  writeOct(337, 8, 0);
  block.fill(0x20, 148, 156);
  let sum = 0;
  for (let i = 0; i < 512; i++) sum += block[i];
  const oct = sum.toString(8).padStart(6, '0');
  for (let i = 0; i < 6; i++) block[148 + i] = oct.charCodeAt(i);
  block[154] = 0;
  block[155] = 0x20;
  return block;
}

test('malicious PAX-TAR entries (../, /abs, symlink, hardlink, device, duplicate/case collision, reserved name) are rejected with zero output', async () => {
  const rk = generateRescueKey();
  const eofBlocks = new Uint8Array(1024);

  const maliciousTarArchives = [
    // 1. ../ path traversal
    concatBytes(buildCraftedTarBlock({ name: '../escaped.txt' }), eofBlocks),
    // 2. Nested a/../../escaped.txt
    concatBytes(buildCraftedTarBlock({ name: 'a/../../escaped.txt' }), eofBlocks),
    // 3. Leading slash absolute path
    concatBytes(buildCraftedTarBlock({ name: '/etc/shadow' }), eofBlocks),
    // 4. Backslash path
    concatBytes(buildCraftedTarBlock({ name: 'folder\\evil.txt' }), eofBlocks),
    // 5. Symlink (typeflag '2')
    concatBytes(
      buildCraftedTarBlock({ name: 'link.txt', typeflagChar: '2', linkname: 'target.txt' }),
      eofBlocks,
    ),
    // 6. Hardlink (typeflag '1')
    concatBytes(
      buildCraftedTarBlock({ name: 'hard.txt', typeflagChar: '1', linkname: 'target.txt' }),
      eofBlocks,
    ),
    // 7. Character device node (typeflag '3')
    concatBytes(buildCraftedTarBlock({ name: 'devnull', typeflagChar: '3' }), eofBlocks),
    // 8. Global PAX header (typeflag 'g')
    concatBytes(buildCraftedTarBlock({ name: 'GlobalHead', typeflagChar: 'g' }), eofBlocks),
    // 9. Duplicate case-insensitive collision (Readme.md vs readme.md)
    concatBytes(
      buildCraftedTarBlock({ name: 'Readme.md' }),
      buildCraftedTarBlock({ name: 'readme.md' }),
      eofBlocks,
    ),
    // 10. Windows reserved device name (CON.txt)
    concatBytes(buildCraftedTarBlock({ name: 'CON.txt' }), eofBlocks),
    // 11. PAX extended header smuggling '../'
    (() => {
      const paxData = encodePaxRecord('path', '../pax_escape.txt');
      const pad = new Uint8Array((512 - (paxData.byteLength % 512)) % 512);
      const paxHdr = buildCraftedTarBlock({
        name: 'PaxHeaders.0/safe',
        typeflagChar: 'x',
        size: paxData.byteLength,
      });
      const fileHdr = buildCraftedTarBlock({ name: 'safe.txt', typeflagChar: '0', size: 0 });
      return concatBytes(paxHdr, paxData, pad, fileHdr, eofBlocks);
    })(),
  ];

  for (const badTar of maliciousTarArchives) {
    // Encrypt badTar inside a cryptographically valid flags=0x01 .senc container
    const ct = await encryptRawBytes(badTar, {
      flags: FLAG_PAX_TAR,
      rescueKey: rk.encoded,
    });
    await assertDecryptRejectsZeroOutput(ct, { rescueKey: rk.encoded }, SumiFormatError);
  }
});

test('passphrase generator, <40-bit weak password hard block, and key-separation guards', async () => {
  // 6-word passphrase has 6 words from WORDLIST and ~77.55 bits
  const phrase = generatePassphrase(6);
  const words = phrase.split('-');
  assert.equal(words.length, 6);
  for (const w of words) {
    assert.equal(WORDLIST_SET.has(w), true);
  }
  const est = assertPasswordStrength(phrase);
  assert.ok(est.bits >= 64, `6-word phrase entropy ${est.bits} >= 64 bits`);

  // Weak passwords (<40 bits) MUST throw WeakPasswordError
  const weakCandidates = [
    '',
    '123456',
    '1234567890',
    'password',
    'Password123!',
    'qwertyuiop',
    'aaaaaaaaaaaaaa',
    'abababababab',
    'able-able-able-able-able-able', // 6 repeated words!
    'able-ache-acid', // only 3 wordlist words = 38.77 bits < 40 bits
  ];

  for (const weak of weakCandidates) {
    assert.throws(
      () => assertPasswordStrength(weak),
      WeakPasswordError,
      `Expected weak password "${weak}" to be blocked`,
    );
    await assert.rejects(
      () =>
        sealFiles([{ path: 'test.txt', data: utf8Encode('hello') }], {
          password: weak,
          kdfProfile: FAST_KDF,
          _testAllowLowKdf: true,
        }),
      WeakPasswordError,
    );
  }

  // Output filename password substring leak blocked
  assert.throws(
    () => assertFilenameDoesNotLeakPassword(`backup-${words[0]}.senc`, phrase),
    SumiFormatError,
  );

  // Embedding a secret key or rescue keyfile inside ciphertext payload is hard-blocked
  const kp = generatePqKeyPair();
  const rk = generateRescueKey();
  await assert.rejects(
    () =>
      sealFiles(
        [{ path: 'my-secret.txt', data: utf8Encode(kp.secretKeyFileText) }],
        { recipients: [kp.publicKey] },
      ),
    SumiFormatError,
  );
  await assert.rejects(
    () =>
      sealFiles(
        [{ path: 'backup.sumikey', data: utf8Encode(rk.keyfileText) }],
        { recipients: [kp.publicKey] },
      ),
    SumiFormatError,
  );
});

test('Web Worker protocol handler and Blob segmented staging end-to-end', async () => {
  const progressEvents = [];
  const { result: kg } = await handleWorkerRequest({ id: 1, type: 'keygen' });
  assert.ok(kg.publicKey.startsWith('sumi1pq1'));

  const { result: pp } = await handleWorkerRequest({ id: 2, type: 'passphrase' });
  assert.equal(pp.entropy.acceptable, true);

  const fileBlob = new Blob([utf8Encode('Worker Blob Mode Test 墨封')], { type: 'text/plain' });
  const { result: encRes } = await handleWorkerRequest(
    {
      id: 3,
      type: 'encrypt',
      payload: {
        files: [{ path: 'worker-note.txt', file: fileBlob }],
        recipients: [kg.publicKey],
        generateRescue: true,
        outputFormat: 'blob',
      },
    },
    (p) => progressEvents.push(p),
  );

  assert.ok(encRes.blob instanceof Blob);
  assert.ok(encRes.generatedRescue.encoded.startsWith('SUMI-KEY-1'));
  assert.ok(progressEvents.length >= 2);

  // Inspect via Worker
  const { result: inspected } = await handleWorkerRequest({
    id: 4,
    type: 'inspect',
    payload: { file: encRes.blob },
  });
  assert.equal(inspected.mode, 'pq+rescue');
  assert.equal(inspected.acceptsPqSecretKey, true);
  assert.equal(inspected.acceptsRescueKey, true);

  // Decrypt via unsealToBlobs / Worker Blob output using generated rescue key
  const { result: decRes } = await handleWorkerRequest({
    id: 5,
    type: 'decrypt',
    payload: {
      file: encRes.blob,
      rescueKey: encRes.generatedRescue.keyfileText,
      outputFormat: 'blob',
    },
  });
  assert.equal(decRes.isPaxTar, true);
  assert.equal(decRes.files.length, 1);
  assert.equal(decRes.files[0].path, 'worker-note.txt');
  const textOut = utf8DecodeStrict(new Uint8Array(await decRes.files[0].blob.arrayBuffer()));
  assert.equal(textOut, 'Worker Blob Mode Test 墨封');
});

test('core security regressions: short/periodic weak passwords, cryptographic dominance over TAR errors, TAR dual-zero EOF & prefix collisions, PAX whitelist, key separation, and Worker bypass hardening', async () => {
  // 1. 1-char, 2-char, emoji, CJK, duplicate-phrase, and periodic repeats never yield NaN and always throw WeakPasswordError
  const extraWeak = [
    'x',
    'x          ',
    'ab',
    '😀',
    '墨',
    'a!',
    'able-ache-acid-able-ache-acid',
    'Qq12Qq12Qq12',
    'abc1!abc1!',
    '1234qwer1234qwer',
    'abc-def-abc-def',
    'Password2026!@#',
  ];
  for (const w of extraWeak) {
    const est = estimatePasswordEntropy(w);
    assert.equal(Number.isFinite(est.bits), true, `bits must be finite for "${w}"`);
    assert.equal(est.acceptable, false, `acceptable must be false for "${w}"`);
    assert.ok(est.bits < 40, `bits (${est.bits}) < 40 for "${w}"`);
    assert.throws(() => assertPasswordStrength(w), WeakPasswordError);
    await assert.rejects(
      () =>
        buildHeaderAndKeys({
          flags: FLAG_RAW_STREAM,
          password: w,
          kdfParams: FAST_KDF,
          _testAllowLowKdf: true,
        }),
      WeakPasswordError,
    );
  }

  // 2. Worker handleWorkerRequest ignores _testAllowLowKdf and _testSkipPasswordStrengthCheck
  await assert.rejects(
    () =>
      handleWorkerRequest({
        id: 101,
        type: 'encrypt',
        payload: {
          password: 'x',
          files: [{ path: 'demo.txt', data: utf8Encode('demo') }],
          kdfProfile: { mKiB: 64, t: 1, p: 4 },
          _testAllowLowKdf: true,
          _testSkipPasswordStrengthCheck: true,
          outputFormat: 'bytes',
        },
      }),
    WeakPasswordError,
  );
  await assert.rejects(
    () =>
      handleWorkerRequest({
        id: 102,
        type: 'encrypt',
        payload: {
          password: generatePassphrase(6),
          files: [{ path: 'demo.txt', data: utf8Encode('demo') }],
          kdfProfile: { mKiB: 64, t: 1, p: 4 },
          _testAllowLowKdf: true,
          outputFormat: 'bytes',
        },
      }),
    SumiLimitError,
  );

  // 3. Cryptographic dominance — truncated multi-chunk TAR ciphertext MUST throw SumiCryptoError
  //    and NEVER leak internal archive filenames before final 0x01 AEAD verification
  const rk = generateRescueKey();
  const cred = { rescueKey: rk.encoded };
  const privateHeader512 = (
    await packTarEntries([{ path: 'synthetic-private-name.txt', data: new Uint8Array(0) }])
  ).slice(0, 512);
  const dupMultiChunkTar = concatBytes(privateHeader512, privateHeader512, new Uint8Array(65536));
  const fullDupCt = await encryptRawBytes(dupMultiChunkTar, { flags: FLAG_PAX_TAR, ...cred });
  const truncatedAfterFirstChunk = fullDupCt.slice(
    0,
    inspectHeader(fullDupCt).totalHeaderLen + CHUNK_CIPHERTEXT_SIZE + 1,
  );

  await assertDecryptRejectsZeroOutput(truncatedAfterFirstChunk, cred, SumiCryptoError);
  await assert.rejects(
    () => unsealToBlobs(new Blob([truncatedAfterFirstChunk]), cred),
    (err) => {
      assert.ok(err instanceof SumiCryptoError);
      assert.equal(err.message, UNIFIED_DECRYPT_ERROR_MESSAGE);
      assert.equal(err.message.includes('synthetic-private-name.txt'), false);
      return true;
    },
  );
  await assert.rejects(
    () =>
      handleWorkerRequest({
        id: 103,
        type: 'decrypt',
        payload: { file: new Blob([truncatedAfterFirstChunk]), ...cred },
      }),
    (err) => {
      assert.ok(err instanceof SumiCryptoError);
      assert.equal(err.message.includes('synthetic-private-name.txt'), false);
      return true;
    },
  );

  // Even when full ciphertext is authentic (both_tags), TAR error message must NOT echo raw untrusted filename
  await assert.rejects(
    () => unsealToBlobs(new Blob([fullDupCt]), cred),
    (err) => {
      assert.ok(err instanceof SumiFormatError);
      assert.equal(err.code, 'ERR_TAR_DUPLICATE');
      assert.equal(err.message.includes('synthetic-private-name.txt'), false);
      return true;
    },
  );

  // 4. PAX-TAR missing 1 or BOTH 512-byte zero EOF blocks must be rejected with ERR_TAR_TRUNCATED
  const validTar = await packTarEntries([{ path: 'ab.txt', data: utf8Encode('demo-safe') }]);
  for (const cutBytes of [512, 1024]) {
    const truncatedTar = validTar.slice(0, -cutBytes);
    await assert.rejects(
      () => unpackTarBytes(truncatedTar),
      (err) => err instanceof SumiFormatError && err.code === 'ERR_TAR_TRUNCATED',
    );
    const wrappedTruncTarCt = await encryptRawBytes(truncatedTar, { flags: FLAG_PAX_TAR, ...cred });
    await assertDecryptRejectsZeroOutput(wrappedTruncTarCt, cred, SumiFormatError);
    await assert.rejects(
      () => unsealToBlobs(new Blob([wrappedTruncTarCt]), cred),
      (err) => err instanceof SumiFormatError && err.code === 'ERR_TAR_TRUNCATED',
    );
  }

  // 5. File-vs-directory prefix collisions & maxTotalBytes TAR limit
  const eof1024 = new Uint8Array(1024);
  for (const badArchive of [
    concatBytes(
      buildCraftedTarBlock({ name: 'folder', typeflagChar: '0', size: 0 }),
      buildCraftedTarBlock({ name: 'folder/child.txt', typeflagChar: '0', size: 0 }),
      eof1024,
    ),
    concatBytes(
      buildCraftedTarBlock({ name: 'folder/child.txt', typeflagChar: '0', size: 0 }),
      buildCraftedTarBlock({ name: 'FOLDER', typeflagChar: '0', size: 0 }),
      eof1024,
    ),
  ]) {
    const ct = await encryptRawBytes(badArchive, { flags: FLAG_PAX_TAR, ...cred });
    await assertDecryptRejectsZeroOutput(ct, cred, SumiFormatError);
  }

  const bigPax = encodePaxRecord('size', '500000000'); // 500 MB > 1024 B limit
  const bigPaxPad = new Uint8Array((512 - (bigPax.byteLength % 512)) % 512);
  const bigPaxTar = concatBytes(
    buildCraftedTarBlock({ name: 'PaxHeaders.0/huge', typeflagChar: 'x', size: bigPax.byteLength }),
    bigPax,
    bigPaxPad,
    buildCraftedTarBlock({ name: 'huge.bin', typeflagChar: '0', size: 0 }),
    eof1024,
  );
  const bigPaxCt = await encryptRawBytes(bigPaxTar, { flags: FLAG_PAX_TAR, ...cred });
  await assert.rejects(
    () => unsealToBlobs(new Blob([bigPaxCt]), cred, { maxTotalBytes: 1024 }),
    (err) => err instanceof SumiLimitError && err.code === 'ERR_TAR_SIZE_LIMIT',
  );

  // 6. PAX extended header strictly whitelists ONLY path, size, mtime
  assert.deepEqual(parsePaxRecords(encodePaxRecord('path', 'a.txt')), { path: 'a.txt' });
  assert.deepEqual(parsePaxRecords(encodePaxRecord('size', '42')), { size: 42n });
  assert.deepEqual(parsePaxRecords(encodePaxRecord('mtime', '1700000000')), { mtime: 1700000000 });
  for (const disallowedKey of ['atime', 'ctime', 'charset', 'uid', 'gid', 'other']) {
    assert.throws(
      () => parsePaxRecords(encodePaxRecord(disallowedKey, '1')),
      (err) => err instanceof SumiFormatError && err.code === 'ERR_TAR_PAX_KEY',
    );
  }

  // 7. Core sealFiles blocks sealing a file containing the active encryption password (ASCII & CJK NFC)
  const strongPw = generatePassphrase(6);
  await assert.rejects(
    () =>
      sealFiles([{ path: 'p.txt', data: utf8Encode(`note: ${strongPw}\n`) }], {
        password: strongPw,
        kdfProfile: FAST_KDF,
        _testAllowLowKdf: true,
      }),
    (err) => err instanceof SumiFormatError && err.code === 'ERR_KEY_SEPARATION_VIOLATION',
  );
  const cjkPw = '墨封測試é-amber-birch-cedar-cloud';
  await assert.rejects(
    () =>
      sealFiles([{ path: 'cjk.txt', data: utf8Encode(cjkPw.normalize('NFD')) }], {
        password: cjkPw.normalize('NFC'),
        kdfProfile: FAST_KDF,
        _testAllowLowKdf: true,
      }),
    (err) => err instanceof SumiFormatError && err.code === 'ERR_KEY_SEPARATION_VIOLATION',
  );
  await assert.rejects(
    () =>
      sealFiles([{ path: 'cjk-nfc.txt', data: utf8Encode(`prefix ${cjkPw.normalize('NFC')} suffix`) }], {
        password: cjkPw.normalize('NFD'),
        kdfProfile: FAST_KDF,
        _testAllowLowKdf: true,
      }),
    (err) => err instanceof SumiFormatError && err.code === 'ERR_KEY_SEPARATION_VIOLATION',
  );
  // Also blocks generic AsyncIterable stream inputs containing the active password
  const pwBytes = utf8Encode(`stream header\n${strongPw}\n`);
  await assert.rejects(
    () =>
      sealFiles(
        [
          {
            path: 'streamed.txt',
            size: pwBytes.byteLength,
            data: (async function* () {
              yield pwBytes.subarray(0, 10);
              yield pwBytes.subarray(10);
            })(),
          },
        ],
        {
          password: strongPw,
          kdfProfile: FAST_KDF,
          _testAllowLowKdf: true,
        },
      ),
    (err) => err instanceof SumiFormatError && err.code === 'ERR_KEY_SEPARATION_VIOLATION',
  );
});

test('U3N-01 regression: createTarBlobStagingSink & unsealToBlobs avoid N * 8 MiB per-file memory amplification across 1,000 tiny files and multi-segment files', async () => {
  const rk = generateRescueKey();
  const cred = { rescueKey: rk.encoded };
  const fileCount = 1000;
  const entries = [
    { path: 'batch', type: 'directory' },
    { path: 'batch/empty.bin', data: new Uint8Array(0) },
    ...Array.from({ length: fileCount }, (_, idx) => ({
      path: `batch/f-${String(idx).padStart(4, '0')}.bin`,
      data: new Uint8Array([(idx * 37 + 11) & 0xff]),
    })),
  ];

  const ct = await sealFiles(entries, cred);
  if (typeof globalThis.gc === 'function') globalThis.gc();
  const baseAb = process.memoryUsage().arrayBuffers;
  let peakAbDelta = 0;

  const t0 = performance.now();
  const res = await unsealToBlobs(new Blob([ct]), cred, {
    onProgress() {
      const delta = process.memoryUsage().arrayBuffers - baseAb;
      if (delta > peakAbDelta) peakAbDelta = delta;
    },
  });
  const elapsedMs = performance.now() - t0;
  const endDelta = process.memoryUsage().arrayBuffers - baseAb;
  if (endDelta > peakAbDelta) peakAbDelta = endDelta;

  assert.equal(res.isPaxTar, true);
  assert.equal(res.files.length, fileCount + 2);
  assert.equal(res.files[0].type, 'directory');
  assert.equal(res.files[1].blob.size, 0);
  // Spot-check first, middle, and last 1-byte files for exact byte isolation
  for (const idx of [0, 1, 17, 499, 500, 998, 999]) {
    const item = res.files[idx + 2];
    assert.equal(item.path, `batch/f-${String(idx).padStart(4, '0')}.bin`);
    const bytes = new Uint8Array(await item.blob.arrayBuffer());
    assert.deepEqual(bytes, new Uint8Array([(idx * 37 + 11) & 0xff]));
  }
  // Previously 1,000 files allocated & zeroed 1,000 * 8 MiB = 8,000 MiB; now bounded well under 64 MiB
  assert.ok(
    peakAbDelta < 64 * 1024 * 1024,
    `Expected bounded ArrayBuffer delta (< 64 MiB), got ${(peakAbDelta / (1024 * 1024)).toFixed(2)} MiB`,
  );
  assert.ok(elapsedMs < 3000, `Expected fast unsealToBlobs on 1,000 tiny files, took ${elapsedMs.toFixed(1)} ms`);

  // Direct multi-segment & small->large->small transition test on createTarBlobStagingSink
  const segSink = createTarBlobStagingSink(64, 4096);
  const mixedEntries = [
    { path: 'zero.bin', data: new Uint8Array(0) },
    { path: 'small1.bin', data: makeSyntheticBytes(10, 5) },
    { path: 'multi.bin', data: makeSyntheticBytes(155, 91) },
    { path: 'small2.bin', data: makeSyntheticBytes(5, 203) },
    { path: 'sub', type: 'directory' },
    { path: 'sub/one.bin', data: new Uint8Array([0xfe]) },
  ];
  const mixedTar = await packTarEntries(mixedEntries);
  for (let off = 0; off < mixedTar.byteLength; off += 37) {
    await segSink.write(mixedTar.subarray(off, Math.min(mixedTar.byteLength, off + 37)));
  }
  const committed = await segSink.commit();
  assert.equal(committed.length, mixedEntries.length);
  assert.equal(committed[0].blob.size, 0);
  assert.deepEqual(new Uint8Array(await committed[1].blob.arrayBuffer()), makeSyntheticBytes(10, 5));
  assert.deepEqual(new Uint8Array(await committed[2].blob.arrayBuffer()), makeSyntheticBytes(155, 91));
  assert.deepEqual(new Uint8Array(await committed[3].blob.arrayBuffer()), makeSyntheticBytes(5, 203));
  assert.equal(committed[4].type, 'directory');
  assert.deepEqual(new Uint8Array(await committed[5].blob.arrayBuffer()), new Uint8Array([0xfe]));
});

test('U3N-02 regression: verifyContainerIntegrity returns headerHash & decryptStreamToSink / unsealToBlobs / handleWorkerRequest enforce expectedHeaderHash and expectedIsPaxTar', async () => {
  const rk = generateRescueKey();
  const cred = { rescueKey: rk.encoded };
  const ctTarA = await sealFiles([{ path: 'alpha.txt', data: utf8Encode('payload-alpha') }], cred);
  const ctTarB = await sealFiles([{ path: 'beta.txt', data: utf8Encode('payload-beta') }], cred);
  const ctRaw = await encryptRawBytes(utf8Encode('raw-stream-payload'), {
    flags: FLAG_RAW_STREAM,
    ...cred,
  });

  const inspectedA = inspectHeader(ctTarA);
  const verifiedA = await verifyContainerIntegrity(ctTarA, cred);
  assert.equal(typeof inspectedA.headerHashHex, 'string');
  assert.equal(inspectedA.headerHashHex.length, 64);
  assert.ok(verifiedA.headerHash instanceof Uint8Array);
  assert.equal(verifiedA.headerHash.byteLength, 32);
  assert.equal(bytesToHex(verifiedA.headerHash), inspectedA.headerHashHex);
  assert.equal(verifiedA.headerHashHex, inspectedA.headerHashHex);
  assert.notEqual(inspectHeader(ctTarB).headerHashHex, inspectedA.headerHashHex);

  // Matching expectedHeaderHash (both Uint8Array and hex string) succeeds
  let committedBytes = null;
  await decryptStreamToSink(
    ctTarA,
    cred,
    {
      chunks: [],
      write(c) {
        this.chunks.push(new Uint8Array(c));
      },
      commit() {
        committedBytes = concatBytes(...this.chunks);
        return committedBytes;
      },
      abort() {
        this.chunks = [];
      },
    },
    { expectedIsPaxTar: true, expectedHeaderHash: verifiedA.headerHash },
  );
  assert.ok(committedBytes && committedBytes.byteLength > 0);

  // Swapping ctTarA -> ctTarB (same key, same isPaxTar=true, different header_hash) MUST fail with 0 output
  for (const expectedHash of [verifiedA.headerHash, verifiedA.headerHashHex, 'zz-invalid-hex']) {
    let writeCalls = 0;
    let aborted = false;
    await assert.rejects(
      () =>
        decryptStreamToSink(
          ctTarB,
          cred,
          {
            write() {
              writeCalls++;
            },
            commit() {
              assert.fail('must never commit on header_hash mismatch');
            },
            abort() {
              aborted = true;
            },
          },
          { expectedIsPaxTar: true, expectedHeaderHash: expectedHash },
        ),
      SumiCryptoError,
    );
    assert.equal(writeCalls, 0, 'header_hash mismatch must abort before decrypting any payload chunks');
    assert.equal(aborted, true);
  }

  // Swapping raw <-> PAX-TAR or mismatched expectedHeaderHash in unsealToBlobs & handleWorkerRequest fails
  await assert.rejects(
    () =>
      unsealToBlobs(new Blob([ctTarA]), cred, {
        expectedIsPaxTar: false,
      }),
    SumiCryptoError,
  );
  await assert.rejects(
    () =>
      unsealToBlobs(new Blob([ctTarB]), cred, {
        expectedIsPaxTar: true,
        expectedHeaderHash: inspectedA.headerHashHex,
      }),
    SumiCryptoError,
  );
  await assert.rejects(
    () =>
      handleWorkerRequest({
        id: 202,
        type: 'decrypt',
        payload: {
          file: new Blob([ctTarB]),
          ...cred,
          expectedHeaderHash: inspectedA.headerHashHex,
        },
      }),
    SumiCryptoError,
  );
  await assert.rejects(
    () =>
      handleWorkerRequest({
        id: 203,
        type: 'verify',
        payload: {
          bytes: ctRaw,
          ...cred,
          expectedIsPaxTar: true,
        },
      }),
    SumiCryptoError,
  );
});

test('U3N-03 regression: blocks Leet+year/symbol, prefix+weak-root, vertical/interleaved/shifted keyboard walks, stepped repeats, <8-codepoint & 8-char CJK, and 3-word-plus-tail bypasses while accepting strong passphrases', async () => {
  const weakBypasses = [
    'P@ssw0rd2026!@#',
    'p@ssw0rd!2026!!',
    'MyPassword2026!',
    '2026SuperP@ssw0rd!$',
    'Password1234567890!',
    'Qwerty2026!@#',
    'Admin2026!@#$%^',
    'Iloveyou2026!@#',
    '1l0v3y0u2026!',
    'Test1234!@#',
    '1qaz2wsx3edc',
    '!QAZ@WSX#EDC',
    '1qaz@WSX3edc',
    'zaq12wsxcde3',
    '1q2w3e4r5t',
    '!Q@W#E$R%T',
    '1234567890!@#',
    'a1b2c3d4e5f6',
    'Aa1!Bb2@',
    'aA1!😀😁',
    '😀😁😂😃😄😅😆😉',
    'able-ache-acid-1',
    'able-ache-acid-2026!',
    'able-ache-acid-123!',
    '你好世界測試',
    '你好世界測試看看',
    '天地玄黃宇宙洪荒',
    '密碼密碼密碼密碼',
  ];

  for (const pw of weakBypasses) {
    const est = estimatePasswordEntropy(pw);
    assert.equal(Number.isFinite(est.bits), true, `finite bits for "${pw}"`);
    assert.equal(est.acceptable, false, `expected "${pw}" to be rejected (got ${est.bits} bits)`);
    assert.ok(est.bits < 40, `expected "${pw}" < 40 bits (got ${est.bits} bits)`);
    assert.throws(() => assertPasswordStrength(pw), WeakPasswordError);
    await assert.rejects(
      () =>
        buildHeaderAndKeys({
          flags: FLAG_RAW_STREAM,
          password: pw,
          kdfParams: FAST_KDF,
          _testAllowLowKdf: true,
        }),
      WeakPasswordError,
    );
  }

  const strongValid = [
    generatePassphrase(6),
    generatePassphrase(4),
    'k9#mP2$vL7@qR4',
    'vK8mQ3pL9xR2',
    'v9$test#Km2p',
    '墨封測試é-amber-birch-cedar-cloud',
    '春江潮水連海平海上明月共潮生',
  ];

  for (const pw of strongValid) {
    const est = assertPasswordStrength(pw);
    assert.equal(est.acceptable, true, `expected strong password "${pw}" to be accepted`);
    assert.ok(est.bits >= 40, `expected "${pw}" >= 40 bits (got ${est.bits} bits)`);
  }
});

test('U3C-01 regression: rejects all 13 weak samples (< 40 bits) and accepts 200 generated 6-word passphrases (0 false positives)', () => {
  const weakSamples = [
    'Summer2026!!',
    'Winter2026!@',
    'Taipei2026!!',
    'Taiwan@2026',
    'Jennifer1985@',
    'woaini5201314',
    '5201314woaini',
    'wo ai ni 520 1314',
    'Passwort2026!',
    'motdepasse2026',
    'contraseña2026',
    'Tr0ub4dor&3',
    'abcABC123!@#',
  ];
  assert.equal(weakSamples.length, 13);
  for (const pw of weakSamples) {
    const est = estimatePasswordEntropy(pw);
    assert.equal(est.acceptable, false, `expected "${pw}" to be rejected (got ${est.bits} bits)`);
    assert.ok(est.bits < 40, `expected "${pw}" < 40 bits (got ${est.bits} bits)`);
    assert.throws(() => assertPasswordStrength(pw), WeakPasswordError);
  }

  let falsePositives = 0;
  for (let i = 0; i < 200; i++) {
    const phrase = generatePassphrase(6);
    if (estimatePasswordEntropy(phrase).acceptable !== true) falsePositives++;
  }
  assert.equal(falsePositives, 0, `expected 0 false positives among 200 six-word passphrases (got ${falsePositives})`);
});

test('U3C-02 regression: a 5,000-character password is rejected by estimatePasswordEntropy in < 50 ms', () => {
  const longPassword = 'a1!B'.repeat(1250);
  assert.equal(longPassword.length, 5000);
  const start = performance.now();
  const est = estimatePasswordEntropy(longPassword);
  const elapsedMs = performance.now() - start;
  assert.equal(est.acceptable, false, `expected 5,000-char password to be rejected (got ${est.bits} bits)`);
  assert.ok(elapsedMs < 50, `expected rejection in < 50 ms (took ${elapsedMs.toFixed(2)} ms)`);
});
