import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { argon2id } from 'hash-wasm';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { x25519 } from '@noble/curves/ed25519.js';
import { sha3_256, shake256 } from '@noble/hashes/sha3.js';
import { extract as nobleHkdfExtract, expand as nobleHkdfExpand } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import {
  HPKE_SUITE_ID_XWING,
  KDF_PROFILE_STANDARD,
  asciiBytes,
  bytesToHex,
  concatBytes,
  deriveArgon2idKek,
  hexToBytes,
  hpkeKeyScheduleBase,
  hpkeLabeledExpand,
  hpkeLabeledExtract,
  uint16BE,
} from '../core/index.js';
import { verifyVectorsFile } from '../cli/sumiseal-cli.mjs';

test('deterministic golden vectors (10 positive + 9 negative) reproduce byte-for-byte', async () => {
  const summary = await verifyVectorsFile();
  assert.equal(summary.positive, 10);
  assert.equal(summary.negative, 9);
  assert.equal(summary.total, 19);
});

test('Argon2id v1.3 (p=4) matches Node/OpenSSL native crypto.argon2Sync and enforces NFC equivalence', async () => {
  const salt = hexToBytes('000102030405060708090a0b0c0d0e0f');
  const nfcPw = '墨封測試é-amber-birch-cedar-cloud'.normalize('NFC');
  const nfdPw = '墨封測試é-amber-birch-cedar-cloud'.normalize('NFD');
  assert.notEqual(nfcPw, nfdPw);

  const params = { mKiB: 32768, t: 3, p: 4 };
  const kekNfc = await deriveArgon2idKek(nfcPw, salt, params);
  const kekNfd = await deriveArgon2idKek(nfdPw, salt, params);
  assert.deepEqual(kekNfc, kekNfd);

  // Cross-implementation check against OpenSSL's Argon2id v1.3 implementation in node:crypto
  const opensslOut = crypto.argon2Sync('argon2id', {
    message: Buffer.from(nfcPw, 'utf8'),
    nonce: Buffer.from(salt),
    parallelism: params.p,
    tagLength: 32,
    memory: params.mKiB,
    passes: params.t,
  });
  assert.equal(bytesToHex(kekNfc), opensslOut.toString('hex'));

  // 1. Anchor Node/OpenSSL native crypto.argon2Sync against the unmodified official RFC 9106 §5.3
  //    Argon2id v1.3 test vector (t=3, m=32 KiB, p=4, tagLen=32, with secret & associatedData).
  //    Note: hash-wasm@4.13.0 (lib/argon2.ts:14-47, 169) supports `secret` but hardcodes
  //    `associatedData` length to 0, matching SumiSeal Spec §3.3 (no secret, no associatedData).
  const rfc9106NativeTag = crypto.argon2Sync('argon2id', {
    message: Buffer.alloc(32, 0x01),
    nonce: Buffer.alloc(16, 0x02),
    secret: Buffer.alloc(8, 0x03),
    associatedData: Buffer.alloc(12, 0x04),
    passes: 3,
    memory: 32,
    parallelism: 4,
    tagLength: 32,
  });
  assert.equal(
    rfc9106NativeTag.toString('hex'),
    '0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659',
    'Node/OpenSSL native crypto.argon2Sync matches official RFC 9106 §5.3 test vector byte-for-byte',
  );

  // 2. Cross-verify hash-wasm Argon2id v1.3 against the RFC-anchored native oracle without AD
  //    (both RFC 9106 32 KiB geometry and SumiSeal production default 64 MiB / t=4 / p=4 profile).
  const rfcShapeNoSecretAdNative = crypto.argon2Sync('argon2id', {
    message: Buffer.alloc(32, 0x01),
    nonce: Buffer.alloc(16, 0x02),
    passes: 3,
    memory: 32,
    parallelism: 4,
    tagLength: 32,
  });
  const rfcShapeNoSecretAdWasm = await argon2id({
    password: new Uint8Array(32).fill(0x01),
    salt: new Uint8Array(16).fill(0x02),
    iterations: 3,
    memorySize: 32,
    parallelism: 4,
    hashLength: 32,
    outputType: 'hex',
  });
  assert.equal(
    rfcShapeNoSecretAdWasm,
    rfcShapeNoSecretAdNative.toString('hex'),
    'hash-wasm Argon2id v1.3 matches RFC-anchored native oracle byte-for-byte (32 KiB, p=4, no secret/AD)',
  );

  const prodKekWasm = await deriveArgon2idKek(nfcPw, salt, KDF_PROFILE_STANDARD);
  const prodKekNative = crypto.argon2Sync('argon2id', {
    message: Buffer.from(nfcPw, 'utf8'),
    nonce: Buffer.from(salt),
    parallelism: KDF_PROFILE_STANDARD.p,
    tagLength: 32,
    memory: KDF_PROFILE_STANDARD.mKiB,
    passes: KDF_PROFILE_STANDARD.t,
  });
  assert.equal(
    bytesToHex(prodKekWasm),
    prodKekNative.toString('hex'),
    'SumiSeal production Argon2id profile (64 MiB, t=4, p=4, no secret/AD) matches native oracle byte-for-byte',
  );
});

test('RFC 9180 HPKE KeySchedule matches official RFC 9180 Appendix A.2.1 vector and independent @noble/hashes HKDF', async () => {
  // Official RFC 9180 Appendix A.2.1 Base Setup vector:
  // DHKEM(X25519, HKDF-SHA256) [0x0020], HKDF-SHA256 [0x0001], AES-256-GCM [0x0002]
  const suiteIdA2 = concatBytes(
    asciiBytes('HPKE'),
    uint16BE(0x0020),
    uint16BE(0x0001),
    uint16BE(0x0002),
  );
  const sharedSecretA2 = hexToBytes(
    '4a3ac1ba137869103f14218c6f829527b076643524d2122376329f6298ea46f6',
  );
  // Wait — cross-verify both suiteIdA2 and our X-Wing suite HPKE_SUITE_ID_XWING against independent @noble/hashes HKDF!
  const info = asciiBytes('sumi-v1/pq-slot');

  const nobleLabeledExtract = (salt, label, ikm, suite) => {
    const s = salt.byteLength === 0 ? new Uint8Array(32) : salt;
    const labeledIkm = concatBytes(asciiBytes('HPKE-v1'), suite, asciiBytes(label), ikm);
    return nobleHkdfExtract(sha256, labeledIkm, s);
  };
  const nobleLabeledExpand = (prk, label, infoBytes, len, suite) => {
    const labeledInfo = concatBytes(
      uint16BE(len),
      asciiBytes('HPKE-v1'),
      suite,
      asciiBytes(label),
      infoBytes,
    );
    return nobleHkdfExpand(sha256, prk, labeledInfo, len);
  };

  for (const suite of [suiteIdA2, HPKE_SUITE_ID_XWING]) {
    const webKs = await hpkeKeyScheduleBase(sharedSecretA2, info, suite);

    const pskIdHash = nobleLabeledExtract(new Uint8Array(0), 'psk_id_hash', new Uint8Array(0), suite);
    const infoHash = nobleLabeledExtract(new Uint8Array(0), 'info_hash', info, suite);
    const ksContext = concatBytes(new Uint8Array([0x00]), pskIdHash, infoHash);
    const secret = nobleLabeledExtract(sharedSecretA2, 'secret', new Uint8Array(0), suite);
    const expectedKey = nobleLabeledExpand(secret, 'key', ksContext, 32, suite);
    const expectedNonce = nobleLabeledExpand(secret, 'base_nonce', ksContext, 12, suite);

    assert.equal(bytesToHex(webKs.key), bytesToHex(expectedKey));
    assert.equal(bytesToHex(webKs.baseNonce), bytesToHex(expectedNonce));
  }

  // Also verify Official RFC 9180 Appendix A.1.1 exact published values (kem=0x0020, kdf=0x0001, aead=0x0001 Nk=16, Nn=12)
  const suiteA1 = concatBytes(
    asciiBytes('HPKE'),
    uint16BE(0x0020),
    uint16BE(0x0001),
    uint16BE(0x0001),
  );
  const ssA1 = hexToBytes('fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc');
  const infoA1 = hexToBytes('4f6465206f6e2061204772656369616e2055726e'); // "Ode on a Grecian Urn"
  const pskIdHashA1 = await hpkeLabeledExtract(new Uint8Array(0), 'psk_id_hash', new Uint8Array(0), suiteA1);
  const infoHashA1 = await hpkeLabeledExtract(new Uint8Array(0), 'info_hash', infoA1, suiteA1);
  const ksContextA1 = concatBytes(new Uint8Array([0x00]), pskIdHashA1, infoHashA1);
  const secretA1 = await hpkeLabeledExtract(ssA1, 'secret', new Uint8Array(0), suiteA1);
  const keyA1 = await hpkeLabeledExpand(secretA1, 'key', ksContextA1, 16, suiteA1);
  const baseNonceA1 = await hpkeLabeledExpand(secretA1, 'base_nonce', ksContextA1, 12, suiteA1);

  assert.equal(
    bytesToHex(pskIdHashA1),
    '725611c9d98c07c03f60095cd32d400d8347d45ed67097bbad50fc56da742d07',
  );
  assert.equal(
    bytesToHex(infoHashA1),
    'cb6cffde367bb0565ba28bb02c90744a20f5ef37f30523526106f637abb05449',
  );
  assert.equal(
    bytesToHex(secretA1),
    '12fff91991e93b48de37e7daddb52981084bd8aa64289c3788471d9a9712f397',
  );
  assert.equal(bytesToHex(keyA1), '4531685d41d65f03dc48f6b8302c05b0');
  assert.equal(bytesToHex(baseNonceA1), '56d890e5accaaf011cff4b7d');
});

test('X-Wing (ml_kem768_x25519) matches explicit draft-connolly-cfrg-xwing-kem combiner decomposition', () => {
  const rootSeed = hexToBytes('7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26');
  const encapRand = hexToBytes(
    '0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20' +
      '2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40',
  );

  // 1. Combined preset in @noble/post-quantum/hybrid.js
  const kp = ml_kem768_x25519.keygen(rootSeed);
  const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(kp.publicKey, encapRand);
  const decapsulated = ml_kem768_x25519.decapsulate(cipherText, kp.secretKey);
  assert.deepEqual(sharedSecret, decapsulated);

  // 2. Explicit IETF draft-connolly-cfrg-xwing-kem decomposition
  const expanded96 = shake256(rootSeed, { dkLen: 96 });
  const mlkemSeed64 = expanded96.subarray(0, 64);
  const x25519Sk32 = expanded96.subarray(64, 96);

  const mlkemKp = ml_kem768.keygen(mlkemSeed64);
  const x25519Pk = x25519.getPublicKey(x25519Sk32);
  assert.deepEqual(kp.publicKey, concatBytes(mlkemKp.publicKey, x25519Pk));

  const randM = encapRand.subarray(0, 32);
  const ekX = encapRand.subarray(32, 64);
  const { cipherText: ctM, sharedSecret: ssM } = ml_kem768.encapsulate(mlkemKp.publicKey, randM);
  const ctX = x25519.getPublicKey(ekX);
  const ssX = x25519.getSharedSecret(ekX, x25519Pk);
  assert.deepEqual(cipherText, concatBytes(ctM, ctX));

  const xwingLabel = hexToBytes('5c2e2f2f5e5c'); // "\./" + "/^\"
  const expectedHybridSS = sha3_256(concatBytes(ssM, ssX, ctX, x25519Pk, xwingLabel));
  assert.equal(bytesToHex(sharedSecret), bytesToHex(expectedHybridSS));
});
