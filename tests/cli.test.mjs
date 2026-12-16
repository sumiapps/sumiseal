import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, extname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  CHUNK_CIPHERTEXT_SIZE,
  FLAG_PAX_TAR,
  UNIFIED_DECRYPT_ERROR_MESSAGE,
  concatBytes,
  encryptRawBytes,
  generatePassphrase,
  generatePqKeyPair,
  generateRescueKey,
  inspectHeader,
  packTarEntries,
  sealFiles,
  unsealBytes,
  utf8Encode,
} from '../core/index.js';

const TESTS_DIR = dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = resolve(TESTS_DIR, '..');
const CLI_PATH = join(PROJECT_ROOT, 'cli', 'sumiseal-cli.mjs');

function runCli(args, envExtra = {}) {
  return execFileSync(process.execPath, [CLI_PATH, ...args], {
    cwd: PROJECT_ROOT,
    env: { ...process.env, ...envExtra },
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

test('CLI end-to-end: keygen, rescue-keygen, password & PQ+rescue batch encrypt/decrypt, and core crossover', async () => {
  const work = mkdtempSync(join(tmpdir(), 'sumiseal-cli-test-'));
  try {
    // 1. Create synthetic input files including nested subfolder & 0-byte file
    const srcDir = join(work, 'input_batch');
    mkdirSync(join(srcDir, 'sub'), { recursive: true });
    const binData = new Uint8Array(65540);
    for (let i = 0; i < binData.length; i++) binData[i] = (i * 31 + 5) & 0xff;
    writeFileSync(join(srcDir, 'alpha.bin'), binData);
    writeFileSync(join(srcDir, 'empty.dat'), new Uint8Array(0));
    writeFileSync(join(srcDir, 'sub', '說明_2026.txt'), '合成測試：本機離線封存\n', 'utf8');

    // 2. CLI keygen & rescue-keygen
    const pubFile = join(work, 'alice.pub');
    const secFile = join(work, 'alice.key');
    const rescueFile = join(work, 'backup.sumikey');
    runCli(['keygen', '--public', pubFile, '--secret', secFile]);
    runCli(['rescue-keygen', '-o', rescueFile]);
    assert.equal(existsSync(pubFile), true);
    assert.equal(existsSync(secFile), true);
    assert.equal(existsSync(rescueFile), true);

    // 3. CLI encrypt batch with PQ recipient + rescue keyfile
    const pqSenc = join(work, 'batch-pq.senc');
    runCli([
      'encrypt',
      '--recipient',
      pubFile,
      '--rescue',
      rescueFile,
      '-o',
      pqSenc,
      srcDir,
    ]);

    // Decrypt with PQ identity
    const outPq = join(work, 'out_pq');
    runCli(['decrypt', '--identity', secFile, '--out', outPq, pqSenc]);
    assert.deepEqual(
      new Uint8Array(readFileSync(join(outPq, 'input_batch', 'alpha.bin'))),
      binData,
    );
    assert.equal(readFileSync(join(outPq, 'input_batch', 'empty.dat')).byteLength, 0);
    assert.equal(
      readFileSync(join(outPq, 'input_batch', 'sub', '說明_2026.txt'), 'utf8'),
      '合成測試：本機離線封存\n',
    );

    // Decrypt same file with Rescue keyfile
    const outRescue = join(work, 'out_rescue');
    runCli(['decrypt', '--rescue', rescueFile, '--out', outRescue, pqSenc]);
    assert.deepEqual(
      new Uint8Array(readFileSync(join(outRescue, 'input_batch', 'alpha.bin'))),
      binData,
    );

    // 4. CLI encrypt in password mode (--password-env & --password-file) and ensure password is NOT in output
    const pw = generatePassphrase(6);
    const pwFile = join(work, 'pw.txt');
    writeFileSync(pwFile, pw + '\n', 'utf8');
    const pwSenc = join(work, 'single-pw.senc');
    runCli(
      ['encrypt', '--password-env', 'SUMI_TEST_PW', '-o', pwSenc, join(srcDir, 'sub', '說明_2026.txt')],
      { SUMI_TEST_PW: pw },
    );

    const sencBytes = readFileSync(pwSenc);
    assert.equal(sencBytes.includes(Buffer.from(pw, 'utf8')), false, 'password must never appear in .senc');

    // Wrong password must fail AND create ZERO output directory/files
    const outWrong = join(work, 'out_wrong');
    assert.throws(() => {
      runCli(['decrypt', '--password', generatePassphrase(6), '--out', outWrong, pwSenc]);
    });
    assert.equal(existsSync(outWrong), false, 'two-pass CLI decrypt creates 0 directories on failure');

    // Correct password via --password-file succeeds
    const outPw = join(work, 'out_pw');
    runCli(['decrypt', '--password-file', pwFile, '--out', outPw, pwSenc]);
    assert.equal(
      readFileSync(join(outPw, '說明_2026.txt'), 'utf8'),
      '合成測試：本機離線封存\n',
    );

    // 5. Crossover: core sealFiles -> CLI decrypt, and CLI encrypt -> core unsealBytes
    const kp2 = generatePqKeyPair();
    const corePayload = utf8Encode('Core -> CLI crossover payload');
    const coreCt = await sealFiles(
      [{ path: 'crossover.txt', data: corePayload }],
      { recipients: [kp2.publicKey] },
    );
    const coreSencPath = join(work, 'from-core.senc');
    writeFileSync(coreSencPath, coreCt);
    const outFromCore = join(work, 'out_from_core');
    runCli(['decrypt', '--identity', kp2.secretKey, '--out', outFromCore, coreSencPath]);
    assert.deepEqual(new Uint8Array(readFileSync(join(outFromCore, 'crossover.txt'))), corePayload);

    const unsealedByCore = await unsealBytes(new Uint8Array(sencBytes), { password: pw });
    assert.equal(unsealedByCore.files.length, 1);
    assert.equal(unsealedByCore.files[0].path, '說明_2026.txt');
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('CLI security regressions: short password, --password-file & -o keyfile collisions, keygen 0600 & solo --public, symlink escape, atomic conflict rollback, ..note roundtrip, raw overwrite, and O(1) bounded reads', async () => {
  const work = mkdtempSync(join(tmpdir(), 'sumiseal-cli-u3-'));
  const spawnCli = (args, extraNodeArgs = []) =>
    spawnSync(process.execPath, [...extraNodeArgs, CLI_PATH, ...args], {
      cwd: work,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });

  try {
    const rk = generateRescueKey();
    writeFileSync(join(work, 'u3.key'), rk.keyfileText, { mode: 0o600 });
    writeFileSync(join(work, 'demo.txt'), 'demo-safe', 'utf8');
    const pw = generatePassphrase(6);

    // 1. Short password 'x' and removed '--test-low-kdf' flag must fail
    const shortRes = spawnCli(['encrypt', '--password', 'x', '-o', 'small.senc', 'demo.txt']);
    assert.notEqual(shortRes.status, 0);
    assert.equal(existsSync(join(work, 'small.senc')), false);

    const lowFlagRes = spawnCli(['encrypt', '--password', pw, '--test-low-kdf', '-o', 'low.senc', 'demo.txt']);
    assert.notEqual(lowFlagRes.status, 0);
    assert.equal(existsSync(join(work, 'low.senc')), false);

    // 2. --password-file inside input directory must be blocked
    mkdirSync(join(work, 'files'));
    writeFileSync(join(work, 'files', 'p.txt'), pw + '\n', 'utf8');
    writeFileSync(join(work, 'files', 'demo.txt'), 'demo-safe', 'utf8');
    const pwInDir = spawnCli(['encrypt', '--password-file', 'files/p.txt', '-o', 'all.senc', 'files']);
    assert.notEqual(pwInDir.status, 0);
    assert.equal(existsSync(join(work, 'all.senc')), false);

    // 3. Output -o colliding with --rescue keyfile (including 'sumi-key-1.sumikey' prefix edge case), --password-file, or inside input dir must be blocked
    const collideKey = spawnCli(['encrypt', '--rescue', 'u3.key', '-o', 'u3.key', 'demo.txt']);
    assert.notEqual(collideKey.status, 0);
    assert.equal(readFileSync(join(work, 'u3.key'), 'utf8'), rk.keyfileText, 'keyfile must not be overwritten');

    writeFileSync(join(work, 'sumi-key-1.sumikey'), rk.keyfileText, { mode: 0o600 });
    const collideHrpNamedKey = spawnCli([
      'encrypt',
      '--rescue',
      'sumi-key-1.sumikey',
      '-o',
      'sumi-key-1.sumikey',
      'demo.txt',
    ]);
    assert.notEqual(collideHrpNamedKey.status, 0);
    assert.equal(readFileSync(join(work, 'sumi-key-1.sumikey'), 'utf8'), rk.keyfileText);

    const outInDir = spawnCli(['encrypt', '--rescue', 'u3.key', '-o', 'files/inside.senc', 'files']);
    assert.notEqual(outInDir.status, 0);
    assert.equal(existsSync(join(work, 'files', 'inside.senc')), false);

    // 4. keygen --public without --secret fails; keygen --public same --secret same fails; secret file permissions enforced 0600
    const soloPub = spawnCli(['keygen', '--public', 'solo.pub']);
    assert.notEqual(soloPub.status, 0);
    assert.equal(existsSync(join(work, 'solo.pub')), false);

    const samePubSec = spawnCli(['keygen', '--public', 'same.pub', '--secret', 'same.pub']);
    assert.notEqual(samePubSec.status, 0);

    writeFileSync(join(work, 'preexisting.key'), 'old', { mode: 0o644 });
    chmodSync(join(work, 'preexisting.key'), 0o644);
    const validKeygen = spawnCli(['keygen', '--public', 'ok.pub', '--secret', 'preexisting.key']);
    assert.equal(validKeygen.status, 0);
    assert.equal(statSync(join(work, 'preexisting.key')).mode & 0o777, 0o600);

    // 5. Truncated multi-chunk TAR container fails with unified crypto error (zero internal filename leak)
    const hdr512 = (await packTarEntries([{ path: 'synthetic-private-name.txt', data: new Uint8Array(0) }])).slice(0, 512);
    const dupBuf = await encryptRawBytes(concatBytes(hdr512, hdr512, new Uint8Array(65536)), {
      flags: FLAG_PAX_TAR,
      rescueKey: rk.encoded,
    });
    const cutBuf = dupBuf.slice(0, inspectHeader(dupBuf).totalHeaderLen + CHUNK_CIPHERTEXT_SIZE + 1);
    writeFileSync(join(work, 'cut.senc'), cutBuf);
    const cutDec = spawnCli(['decrypt', '--rescue', 'u3.key', '--out', 'cut_out', 'cut.senc']);
    assert.notEqual(cutDec.status, 0);
    assert.equal(cutDec.stderr.includes('synthetic-private-name.txt'), false);
    assert.equal(cutDec.stderr.includes(UNIFIED_DECRYPT_ERROR_MESSAGE), true);
    assert.equal(existsSync(join(work, 'cut_out')), false);

    // 6. Existing directory symlink inside --out must NOT be traversed
    writeFileSync(
      join(work, 'nested.senc'),
      await sealFiles([{ path: 'folder/demo', data: utf8Encode('u3-data') }], { rescueKey: rk.encoded }),
    );
    mkdirSync(join(work, 'test-root', 'out'), { recursive: true });
    mkdirSync(join(work, 'test-root', 'other'), { recursive: true });
    symlinkSync('../other', join(work, 'test-root', 'out', 'folder'), 'dir');
    const symDec = spawnCli(['decrypt', '--rescue', 'u3.key', '--out', 'test-root/out', 'nested.senc']);
    assert.notEqual(symDec.status, 0);
    assert.deepEqual(readdirSync(join(work, 'test-root', 'other')), [], '0 files written outside --out');

    // 7. File-vs-directory target conflict must abort atomically with 0 partial files and 0 leftover stage dirs
    writeFileSync(
      join(work, 'partial.senc'),
      await sealFiles(
        [
          { path: 'a', data: utf8Encode('u3-a') },
          { path: 'b/c', data: utf8Encode('u3-bc') },
        ],
        { rescueKey: rk.encoded },
      ),
    );
    mkdirSync(join(work, 'conflict'));
    writeFileSync(join(work, 'conflict', 'b'), 'already there', 'utf8');
    const conflictDec = spawnCli(['decrypt', '--rescue', 'u3.key', '--out', 'conflict', 'partial.senc']);
    assert.notEqual(conflictDec.status, 0);
    assert.deepEqual(readdirSync(join(work, 'conflict')), ['b'], 'atomic rollback: file "a" was never committed');
    assert.equal(
      readdirSync(work).some((n) => n.startsWith('.sumiseal-stage-')),
      false,
      '0 leftover staging directories',
    );

    // 8. Valid filename starting with '..' ('..note') roundtrips cleanly
    writeFileSync(
      join(work, 'dotdot.senc'),
      await sealFiles([{ path: '..note', data: utf8Encode('dotdot-ok') }], { rescueKey: rk.encoded }),
    );
    const dotDec = spawnCli(['decrypt', '--rescue', 'u3.key', '--out', 'round', 'dotdot.senc']);
    assert.equal(dotDec.status, 0, dotDec.stderr);
    assert.equal(readFileSync(join(work, 'round', '..note'), 'utf8'), 'dotdot-ok');

    // 9. Raw (flags=0x00) decrypt refuses to silently overwrite an existing destination file
    writeFileSync(join(work, 'raw.senc'), await encryptRawBytes(utf8Encode('new-raw'), { rescueKey: rk.encoded }));
    mkdirSync(join(work, 'rawdest'));
    writeFileSync(join(work, 'rawdest', 'raw'), 'original', 'utf8');
    const rawOverwrite = spawnCli(['decrypt', '--rescue', 'u3.key', '--out', 'rawdest', 'raw.senc']);
    assert.notEqual(rawOverwrite.status, 0);
    assert.equal(readFileSync(join(work, 'rawdest', 'raw'), 'utf8'), 'original');

    // 10. O(1) bounded file reads: encrypt & inspect on a 1.5 MiB file never call full-file fs.readFileSync
    const bigInput = join(work, 'big-sample.bin');
    writeFileSync(bigInput, Buffer.alloc(1536 * 1024, 0x37));
    const hookFile = join(work, 'hook-read.mjs');
    writeFileSync(
      hookFile,
      [
        "import fs from 'node:fs';",
        "import { syncBuiltinESMExports } from 'node:module';",
        'const orig = fs.readFileSync;',
        'fs.readFileSync = function (p, ...args) {',
        '  const res = orig.call(this, p, ...args);',
        "  if (typeof p === 'number' || String(p).endsWith('.bin') || String(p).endsWith('.senc')) {",
        "    process.stderr.write('FULL_READ:' + res.length + '\\n');",
        '  }',
        '  return res;',
        '};',
        'syncBuiltinESMExports();',
      ].join('\n'),
      'utf8',
    );
    const encBig = spawnCli(
      ['encrypt', '--rescue', 'u3.key', '-o', 'big.senc', bigInput],
      ['--import', hookFile],
    );
    assert.equal(encBig.status, 0, encBig.stderr);
    assert.equal(encBig.stderr.includes('FULL_READ:'), false, 'encrypt must not readFileSync full payload');

    const inspBig = spawnCli(['inspect', 'big.senc'], ['--import', hookFile]);
    assert.equal(inspBig.status, 0, inspBig.stderr);
    assert.equal(inspBig.stderr.includes('FULL_READ:'), false, 'inspect must not readFileSync full .senc');
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('U3N-02 CLI regression: two-pass decrypt rejects Pass 1 -> Pass 2 file swap with same key & flags via expectedHeaderHash binding (zero plaintext output)', async () => {
  const work = mkdtempSync(join(tmpdir(), 'sumiseal-cli-u3n02-'));
  try {
    const rk = generateRescueKey();
    writeFileSync(join(work, 'swap.key'), rk.keyfileText, { mode: 0o600 });

    // Both PAX-TAR containers use the exact same rescue key and flags=0x01, differing in header_hash
    const tarFirst = await sealFiles([{ path: 'legit.txt', data: utf8Encode('pass1-approved') }], {
      rescueKey: rk.encoded,
    });
    const tarSwapped = await sealFiles([{ path: 'injected.txt', data: utf8Encode('pass2-swapped') }], {
      rescueKey: rk.encoded,
    });
    writeFileSync(join(work, 'target-tar.senc'), tarFirst);
    writeFileSync(join(work, 'replacement-tar.senc'), tarSwapped);

    // Also test raw stream (flags=0x00) Pass 1 -> Pass 2 swap with the exact same rescue key
    const rawFirst = await encryptRawBytes(utf8Encode('raw-pass1'), { rescueKey: rk.encoded });
    const rawSwapped = await encryptRawBytes(utf8Encode('raw-pass2'), { rescueKey: rk.encoded });
    writeFileSync(join(work, 'target-raw.senc'), rawFirst);
    writeFileSync(join(work, 'replacement-raw.senc'), rawSwapped);

    const swapHook = join(work, 'swap-pass2-hook.mjs');
    writeFileSync(
      swapHook,
      [
        "import fs from 'node:fs';",
        "import { syncBuiltinESMExports } from 'node:module';",
        'const origCreateReadStream = fs.createReadStream;',
        'const counts = new Map();',
        'fs.createReadStream = function (p, ...args) {',
        '  const key = String(p);',
        '  const n = (counts.get(key) || 0) + 1;',
        '  counts.set(key, n);',
        '  if (n === 2 && process.env.SWAP_FROM && key.endsWith(process.env.SWAP_TARGET_SUFFIX)) {',
        '    fs.copyFileSync(process.env.SWAP_FROM, key);',
        '  }',
        '  return origCreateReadStream.call(this, p, ...args);',
        '};',
        'syncBuiltinESMExports();',
      ].join('\n'),
      'utf8',
    );

    const decTarSwap = spawnSync(
      process.execPath,
      ['--import', swapHook, CLI_PATH, 'decrypt', '--rescue', 'swap.key', '--out', 'out-tar', 'target-tar.senc'],
      {
        cwd: work,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
        env: {
          ...process.env,
          SWAP_FROM: join(work, 'replacement-tar.senc'),
          SWAP_TARGET_SUFFIX: 'target-tar.senc',
        },
      },
    );
    assert.notEqual(decTarSwap.status, 0, 'Pass 2 swapped PAX-TAR container must be rejected');
    assert.equal(decTarSwap.stderr.includes(UNIFIED_DECRYPT_ERROR_MESSAGE), true);
    assert.equal(existsSync(join(work, 'out-tar')), false, 'zero output directory created on swap');

    const decRawSwap = spawnSync(
      process.execPath,
      ['--import', swapHook, CLI_PATH, 'decrypt', '--rescue', 'swap.key', '--out', 'out-raw', 'target-raw.senc'],
      {
        cwd: work,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
        env: {
          ...process.env,
          SWAP_FROM: join(work, 'replacement-raw.senc'),
          SWAP_TARGET_SUFFIX: 'target-raw.senc',
        },
      },
    );
    assert.notEqual(decRawSwap.status, 0, 'Pass 2 swapped raw container must be rejected');
    assert.equal(decRawSwap.stderr.includes(UNIFIED_DECRYPT_ERROR_MESSAGE), true);
    assert.equal(existsSync(join(work, 'out-raw')), false, 'zero output file created on raw swap');
    assert.equal(
      readdirSync(work).some((n) => n.startsWith('.sumiseal-stage-')),
      false,
      'zero leftover staging artifacts',
    );
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('terminology & privacy red-line audit across spec/SENC_V1_SPEC.md, core/, cli/, offline-decryptor/', () => {
  const targets = ['spec/SENC_V1_SPEC.md', 'core', 'cli', 'offline-decryptor'];
  // Construct banned strings dynamically so this test file itself doesn't contain literal forbidden phrases if scanned
  const banned = [
    'Quantum' + ' Encryption',
    '量子' + '加密',
    '設' + '備',
    '永遠' + '免費',
    '不限' + '量',
    'cloudflareinsights',
    'google-analytics',
    'googletagmanager',
    'fonts.googleapis',
    'cdn.jsdelivr',
    'unpkg.com',
  ];
  const textExts = new Set(['.md', '.js', '.mjs', '.ts', '.html', '.css', '.json']);
  const hits = [];

  const walk = (absPath) => {
    if (!existsSync(absPath)) return;
    const st = statSync(absPath);
    if (st.isDirectory()) {
      for (const child of readdirSync(absPath)) {
        if (child !== 'node_modules') walk(join(absPath, child));
      }
    } else if (textExts.has(extname(absPath))) {
      const content = readFileSync(absPath, 'utf8');
      for (const term of banned) {
        if (content.includes(term)) {
          hits.push(`${absPath} contains banned term "${term}"`);
        }
      }
    }
  };

  for (const rel of targets) {
    walk(join(PROJECT_ROOT, rel));
  }

  assert.deepEqual(hits, []);
});
