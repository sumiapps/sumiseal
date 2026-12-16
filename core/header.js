import {
  ARGON2_SALT_LEN,
  DEK_LEN,
  FLAG_PAX_TAR,
  FLAGS_RESERVED_MASK,
  GCM_NONCE_LEN,
  HEADER_FIXED_BEFORE_BODY_LEN,
  HEADER_FIXED_OVERHEAD,
  HEADER_MAC_LEN,
  HEADER_PREFIX_LEN,
  LABEL_HEADER_MAC,
  LABEL_KEY_TAG,
  LABEL_PAYLOAD,
  LABEL_PQ_SLOT_INFO,
  LABEL_RAW_KEK,
  MAGIC_BYTES,
  MAX_HEADER_BODY_LEN,
  MAX_SLOTS,
  MAX_UNKNOWN_OPTIONAL_SLOT_LEN,
  MIN_HEADER_BODY_LEN,
  MIN_SLOTS,
  RAW_KEY_HKDF_SALT_LEN,
  RAW_KEY_LEN,
  RAW_KEY_TAG_LEN,
  SLOT_ARGON2ID,
  SLOT_CRITICAL_BIT,
  SLOT_LEN_ARGON2ID,
  SLOT_LEN_PQ_XWING,
  SLOT_LEN_RAW_KEY_256,
  SLOT_PQ_XWING,
  SLOT_RAW_KEY_256,
  SLOT_RESERVED,
  STREAM_SALT_LEN,
  SUITE_ID_V1,
  WRAPPED_DEK_LEN,
  XWING_ENC_LEN,
} from './constants.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { SumiCryptoError, SumiFormatError, SumiLimitError } from './errors.js';
import {
  asciiBytes,
  asUint8,
  bytesToHex,
  cloneBytes,
  concatBytes,
  constantTimeEqual,
  getRandomBytes,
  readUint16BE,
  readUint32BE,
  uint16BE,
  uint32BE,
  zeroize,
} from './bytes.js';
import {
  aesGcmOpen,
  aesGcmSeal,
  hkdfSha256,
  hmacSha256,
  hmacSha256Verify,
  importAesGcmKey,
  sha256Bytes,
} from './webcrypto.js';
import { deriveArgon2idKek, validateArgon2Params } from './kdf.js';
import { hpkeXWingOpenBase, hpkeXWingSealBase } from './hpke.js';
import { decodePqPublicKey, decodePqSecretKey, decodeRescueKey } from './bech32m.js';
import { assertPasswordStrength } from './password.js';

const INFO_KEY_TAG = asciiBytes(LABEL_KEY_TAG);
const INFO_RAW_KEK = asciiBytes(LABEL_RAW_KEK);
const INFO_PQ_SLOT = asciiBytes(LABEL_PQ_SLOT_INFO);
const INFO_HEADER_MAC = asciiBytes(LABEL_HEADER_MAC);
const INFO_PAYLOAD_PREFIX = asciiBytes(LABEL_PAYLOAD);

/**
 * Validates the first 43 fixed header bytes BEFORE allocating or reading the variable header body.
 *
 * @param {Uint8Array} prefix43
 * @returns {{ suiteId: number, flags: number, isPaxTar: boolean, streamSalt: Uint8Array, headerBodyLen: number, totalHeaderLen: number }}
 */
export function parseHeaderPrefix(prefix43) {
  const buf = asUint8(prefix43);
  if (buf.byteLength < HEADER_FIXED_BEFORE_BODY_LEN) {
    throw new SumiFormatError('檔案過短或不是有效的 .senc 容器', 'ERR_INVALID_MAGIC');
  }
  for (let i = 0; i < MAGIC_BYTES.byteLength; i++) {
    if (buf[i] !== MAGIC_BYTES[i]) {
      throw new SumiFormatError('檔案標頭 magic 不符（非 .senc v1 檔案）', 'ERR_INVALID_MAGIC');
    }
  }
  const suiteId = buf[5];
  if (suiteId !== SUITE_ID_V1) {
    throw new SumiFormatError(`不支援的密碼學套組 ID：0x${suiteId.toString(16)}`, 'ERR_UNSUPPORTED_SUITE');
  }
  const flags = buf[6];
  if ((flags & FLAGS_RESERVED_MASK) !== 0) {
    throw new SumiFormatError('標頭 flags 含未定義保留位元', 'ERR_RESERVED_FLAGS');
  }
  const streamSalt = cloneBytes(buf.subarray(7, 7 + STREAM_SALT_LEN));
  const headerBodyLen = readUint32BE(buf, 39);
  if (headerBodyLen < MIN_HEADER_BODY_LEN || headerBodyLen > MAX_HEADER_BODY_LEN) {
    throw new SumiLimitError(
      `標頭長度 header_body_len=${headerBodyLen} 超出合法範圍 [${MIN_HEADER_BODY_LEN}, ${MAX_HEADER_BODY_LEN}]`,
      'ERR_HEADER_LEN_LIMIT',
    );
  }
  return {
    suiteId,
    flags,
    isPaxTar: (flags & FLAG_PAX_TAR) !== 0,
    streamSalt,
    headerBodyLen,
    totalHeaderLen: HEADER_FIXED_OVERHEAD + headerBodyLen,
  };
}

/**
 * Strictly parses and validates a complete `.senc` v1 header from raw received bytes.
 * Preserves exact raw byte slices for MAC, hash, and AAD computation (never re-serializes).
 *
 * @param {Uint8Array} inputBytes
 * @param {{ mobilePolicy?: boolean, maxMemoryKiB?: number, _testAllowLowKdf?: boolean }} [options]
 */
export function parseHeader(inputBytes, options = {}) {
  const buf = asUint8(inputBytes);
  const prefix = parseHeaderPrefix(buf);
  if (buf.byteLength < prefix.totalHeaderLen) {
    throw new SumiFormatError('標頭遭到截斷', 'ERR_TRUNCATED_HEADER');
  }

  const rawHeader = cloneBytes(buf.subarray(0, prefix.totalHeaderLen));
  const rawHeaderPrefix39 = rawHeader.subarray(0, HEADER_PREFIX_LEN);
  const rawHeaderWithoutMac = rawHeader.subarray(
    0,
    HEADER_FIXED_BEFORE_BODY_LEN + prefix.headerBodyLen,
  );
  const headerMac = rawHeader.subarray(
    HEADER_FIXED_BEFORE_BODY_LEN + prefix.headerBodyLen,
    prefix.totalHeaderLen,
  );

  const slotCount = rawHeader[43];
  if (slotCount < MIN_SLOTS || slotCount > MAX_SLOTS) {
    throw new SumiLimitError(
      `金鑰槽數量 slot_count=${slotCount} 超出合法範圍 [${MIN_SLOTS}, ${MAX_SLOTS}]`,
      'ERR_SLOT_COUNT_LIMIT',
    );
  }

  const slotsEndOffset = HEADER_FIXED_BEFORE_BODY_LEN + prefix.headerBodyLen;
  let offset = 44;
  const slots = [];
  let argon2Count = 0;
  let rawKeyCount = 0;
  let pqCount = 0;

  for (let slotIndex = 0; slotIndex < slotCount; slotIndex++) {
    if (offset + 3 > slotsEndOffset) {
      throw new SumiFormatError('TLV 金鑰槽標頭截斷或長度不符', 'ERR_TLV_TRUNCATED');
    }
    const slotType = rawHeader[offset];
    const slotLen = readUint16BE(rawHeader, offset + 1);
    const tlvTotalLen = 3 + slotLen;
    if (offset + tlvTotalLen > slotsEndOffset) {
      throw new SumiFormatError('TLV 金鑰槽內容超出 header_body_len', 'ERR_TLV_OVERFLOW');
    }

    const rawTlv = rawHeader.subarray(offset, offset + tlvTotalLen);
    const body = rawHeader.subarray(offset + 3, offset + tlvTotalLen);

    if (slotType === SLOT_RESERVED) {
      throw new SumiFormatError('標頭含非法保留 TLV 型別 0x00', 'ERR_TLV_RESERVED');
    }

    if ((slotType & SLOT_CRITICAL_BIT) !== 0) {
      throw new SumiFormatError(
        `標頭含未知的必要 TLV 型別 0x${slotType.toString(16).padStart(2, '0')}`,
        'ERR_UNKNOWN_CRITICAL_TLV',
      );
    }

    if (slotType === SLOT_ARGON2ID) {
      if (slotLen !== SLOT_LEN_ARGON2ID) {
        throw new SumiFormatError(
          `Slot 0x01 長度必須為 ${SLOT_LEN_ARGON2ID} bytes（收到 ${slotLen}）`,
          'ERR_SLOT_LEN',
        );
      }
      const kdfSalt = body.subarray(0, 16);
      const mKiB = readUint32BE(body, 16);
      const t = readUint16BE(body, 20);
      const p = body[22];
      const wrapNonce = body.subarray(23, 35);
      const wrappedDek = body.subarray(35, 83);
      validateArgon2Params(mKiB, t, p, options);
      argon2Count++;
      slots.push({
        slotType,
        slotIndex,
        slotLen,
        kdfSalt,
        mKiB,
        t,
        p,
        wrapNonce,
        wrappedDek,
        rawTlv,
        aad: concatBytes(rawHeaderPrefix39, rawTlv.subarray(0, 26)), // 65 B
      });
    } else if (slotType === SLOT_RAW_KEY_256) {
      if (slotLen !== SLOT_LEN_RAW_KEY_256) {
        throw new SumiFormatError(
          `Slot 0x02 長度必須為 ${SLOT_LEN_RAW_KEY_256} bytes（收到 ${slotLen}）`,
          'ERR_SLOT_LEN',
        );
      }
      const saltedKeyTag = body.subarray(0, 8);
      const hkdfSalt = body.subarray(8, 24);
      const wrapNonce = body.subarray(24, 36);
      const wrappedDek = body.subarray(36, 84);
      rawKeyCount++;
      slots.push({
        slotType,
        slotIndex,
        slotLen,
        saltedKeyTag,
        hkdfSalt,
        wrapNonce,
        wrappedDek,
        rawTlv,
        aad: concatBytes(rawHeaderPrefix39, rawTlv.subarray(0, 27)), // 66 B
      });
    } else if (slotType === SLOT_PQ_XWING) {
      if (slotLen !== SLOT_LEN_PQ_XWING) {
        throw new SumiFormatError(
          `Slot 0x03 長度必須為 ${SLOT_LEN_PQ_XWING} bytes（收到 ${slotLen}）`,
          'ERR_SLOT_LEN',
        );
      }
      const enc = body.subarray(0, XWING_ENC_LEN);
      const wrappedDek = body.subarray(XWING_ENC_LEN, SLOT_LEN_PQ_XWING);
      pqCount++;
      slots.push({
        slotType,
        slotIndex,
        slotLen,
        enc,
        wrappedDek,
        rawTlv,
        aad: concatBytes(
          rawHeaderPrefix39,
          new Uint8Array([SLOT_PQ_XWING]),
          uint16BE(SLOT_LEN_PQ_XWING),
          new Uint8Array([slotIndex]),
        ), // 43 B
      });
    } else {
      // Optional skippable extension slot 0x04 .. 0x7F
      if (slotLen > MAX_UNKNOWN_OPTIONAL_SLOT_LEN) {
        throw new SumiLimitError(
          `未知選用 TLV (0x${slotType.toString(16)}) 長度 ${slotLen} 超過上限 ${MAX_UNKNOWN_OPTIONAL_SLOT_LEN}`,
          'ERR_UNKNOWN_SLOT_LEN_LIMIT',
        );
      }
      slots.push({
        slotType,
        slotIndex,
        slotLen,
        unknown: true,
        rawTlv,
        rawBody: body,
      });
    }

    offset += tlvTotalLen;
  }

  if (offset !== slotsEndOffset) {
    throw new SumiFormatError(
      'TLV 金鑰槽總長度與 header_body_len 不一致（存在多餘尾隨位元組）',
      'ERR_HEADER_TRAILING_BYTES',
    );
  }

  // Enforce Slot Coexistence Rules
  if (argon2Count > 0 && slotCount !== 1) {
    throw new SumiFormatError(
      '格式違規：密碼金鑰槽（0x01）必須單獨存在，嚴禁與其他金鑰槽並存',
      'ERR_SLOT_COEXISTENCE',
    );
  }
  if (rawKeyCount > 1) {
    throw new SumiFormatError(
      '格式違規：同一標頭最多僅允許 1 個救援金鑰檔槽（0x02）',
      'ERR_SLOT_COEXISTENCE',
    );
  }
  if (argon2Count === 0 && pqCount === 0 && rawKeyCount === 0) {
    throw new SumiFormatError('標頭未包含任何可解封之 V1 金鑰槽', 'ERR_NO_KNOWN_SLOT');
  }

  const kdfSlot = argon2Count === 1 ? slots[0] : null;
  let mode = 'pq';
  if (argon2Count === 1) {
    mode = 'password';
  } else if (pqCount > 0 && rawKeyCount === 1) {
    mode = 'pq+rescue';
  } else if (pqCount === 0 && rawKeyCount === 1) {
    mode = 'rescue';
  }

  return {
    suiteId: prefix.suiteId,
    flags: prefix.flags,
    isPaxTar: prefix.isPaxTar,
    streamSalt: prefix.streamSalt,
    headerBodyLen: prefix.headerBodyLen,
    totalHeaderLen: prefix.totalHeaderLen,
    slotCount,
    slots,
    headerMac,
    rawHeader,
    rawHeaderPrefix39,
    rawHeaderWithoutMac,
    mode,
    needsPassword: argon2Count === 1,
    acceptsPqSecretKey: pqCount > 0,
    acceptsRescueKey: rawKeyCount === 1,
    pqSlotCount: pqCount,
    hasRescueSlot: rawKeyCount === 1,
    kdfParams: kdfSlot ? { mKiB: kdfSlot.mKiB, t: kdfSlot.t, p: kdfSlot.p } : null,
  };
}

/**
 * Inspects a `.senc` buffer or file prefix (up to first 64 KiB) to inform UI which credential inputs to display.
 * @param {Uint8Array} bytes
 * @param {{ mobilePolicy?: boolean, maxMemoryKiB?: number, _testAllowLowKdf?: boolean }} [options]
 */
export function inspectHeader(bytes, options = {}) {
  const parsed = parseHeader(bytes, options);
  const rawHash = sha256(parsed.rawHeader);
  const headerHashHex = bytesToHex(rawHash);
  zeroize(rawHash);
  return {
    suiteId: parsed.suiteId,
    flags: parsed.flags,
    isPaxTar: parsed.isPaxTar,
    totalHeaderLen: parsed.totalHeaderLen,
    slotCount: parsed.slotCount,
    mode: parsed.mode,
    needsPassword: parsed.needsPassword,
    acceptsPqSecretKey: parsed.acceptsPqSecretKey,
    acceptsRescueKey: parsed.acceptsRescueKey,
    pqSlotCount: parsed.pqSlotCount,
    hasRescueSlot: parsed.hasRescueSlot,
    kdfParams: parsed.kdfParams,
    headerHashHex,
  };
}

/**
 * Computes the 8-byte salted key tag for Slot 0x02 (`raw-key-256`).
 * @param {Uint8Array} rawKey32
 * @param {Uint8Array} streamSalt32
 * @returns {Promise<Uint8Array>}
 */
export async function computeSaltedKeyTag(rawKey32, streamSalt32) {
  const macInput = concatBytes(asUint8(streamSalt32), INFO_KEY_TAG);
  const fullMac = await hmacSha256(rawKey32, macInput);
  const tag = fullMac.slice(0, RAW_KEY_TAG_LEN);
  zeroize(macInput, fullMac);
  return tag;
}

/**
 * Builds a complete `.senc` v1 header and derives the authenticated STREAM `payloadCryptoKey` and `headerHash`.
 *
 * @param {{
 *   flags: number,
 *   password?: string,
 *   kdfParams?: { mKiB: number, t: number, p: number },
 *   recipients?: (string | Uint8Array)[],
 *   rescueKey?: string | Uint8Array,
 *   _testExtraSlots?: { slotType: number, body: Uint8Array }[],
 *   _testRandom?: ((len: number) => Uint8Array) | null,
 *   _testAllowLowKdf?: boolean,
 * }} params
 */
export async function buildHeaderAndKeys(params) {
  const rng = params._testRandom || null;
  const flags = params.flags;
  if ((flags & FLAGS_RESERVED_MASK) !== 0) {
    throw new SumiFormatError('flags 含非法保留位元', 'ERR_RESERVED_FLAGS');
  }

  const hasPassword = params.password !== undefined && params.password !== null;
  const recipients = params.recipients ? [...params.recipients] : [];
  const hasRescue = params.rescueKey !== undefined && params.rescueKey !== null;
  const extraSlots = params._testExtraSlots ? [...params._testExtraSlots] : [];

  if (hasPassword && (recipients.length > 0 || hasRescue || extraSlots.length > 0)) {
    throw new SumiFormatError(
      '密碼模式（Slot 0x01）禁止與後量子公鑰或救援金鑰檔並存',
      'ERR_SLOT_COEXISTENCE',
    );
  }
  if (!hasPassword && recipients.length === 0 && !hasRescue) {
    throw new SumiFormatError('必須指定密碼、收件者後量子公鑰或救援金鑰檔', 'ERR_MISSING_CREDENTIAL');
  }

  const totalSlotCount = (hasPassword ? 1 : 0) + recipients.length + (hasRescue ? 1 : 0) + extraSlots.length;
  if (totalSlotCount < MIN_SLOTS || totalSlotCount > MAX_SLOTS) {
    throw new SumiLimitError(`金鑰槽總數 ${totalSlotCount} 超出上限 ${MAX_SLOTS}`, 'ERR_SLOT_COUNT_LIMIT');
  }

  const dek = getRandomBytes(DEK_LEN, rng);
  const streamSalt = getRandomBytes(STREAM_SALT_LEN, rng);
  const headerPrefix39 = concatBytes(
    MAGIC_BYTES,
    new Uint8Array([SUITE_ID_V1, flags]),
    streamSalt,
  );

  const slotTlvs = [];
  try {
    if (hasPassword) {
      if (!params._testSkipPasswordStrengthCheck) {
        assertPasswordStrength(params.password);
      }
      const kdfParams = params.kdfParams;
      if (!kdfParams) {
        throw new SumiFormatError('缺少 Argon2id 參數設定', 'ERR_KDF_PARAMS');
      }
      validateArgon2Params(kdfParams.mKiB, kdfParams.t, kdfParams.p, {
        _testAllowLowKdf: params._testAllowLowKdf,
      });
      const kdfSalt = getRandomBytes(ARGON2_SALT_LEN, rng);
      const wrapNonce = getRandomBytes(GCM_NONCE_LEN, rng);
      const tlvHeaderAndParams = concatBytes(
        new Uint8Array([SLOT_ARGON2ID]),
        uint16BE(SLOT_LEN_ARGON2ID),
        kdfSalt,
        uint32BE(kdfParams.mKiB),
        uint16BE(kdfParams.t),
        new Uint8Array([kdfParams.p]),
      ); // 26 B
      const aad = concatBytes(headerPrefix39, tlvHeaderAndParams); // 65 B
      const kek = await deriveArgon2idKek(params.password, kdfSalt, kdfParams, {
        _testAllowLowKdf: params._testAllowLowKdf,
      });
      let wrappedDek;
      try {
        wrappedDek = await aesGcmSeal(kek, wrapNonce, dek, aad);
      } finally {
        zeroize(kek, aad);
      }
      slotTlvs.push(concatBytes(tlvHeaderAndParams, wrapNonce, wrappedDek));
    } else {
      let currentSlotIndex = 0;
      for (const rec of recipients) {
        const pkBytes = typeof rec === 'string' ? decodePqPublicKey(rec) : asUint8(rec);
        const aad = concatBytes(
          headerPrefix39,
          new Uint8Array([SLOT_PQ_XWING]),
          uint16BE(SLOT_LEN_PQ_XWING),
          new Uint8Array([currentSlotIndex]),
        ); // 43 B
        const encapRand = rng ? getRandomBytes(64, rng) : null;
        const { enc, ct: wrappedDek } = await hpkeXWingSealBase(
          pkBytes,
          INFO_PQ_SLOT,
          aad,
          dek,
          encapRand,
        );
        if (encapRand) zeroize(encapRand);
        slotTlvs.push(
          concatBytes(
            new Uint8Array([SLOT_PQ_XWING]),
            uint16BE(SLOT_LEN_PQ_XWING),
            enc,
            wrappedDek,
          ),
        );
        currentSlotIndex++;
      }

      if (hasRescue) {
        const ownRescueDecode = typeof params.rescueKey === 'string';
        const rawKey = ownRescueDecode
          ? decodeRescueKey(params.rescueKey)
          : asUint8(params.rescueKey);
        try {
          if (rawKey.byteLength !== RAW_KEY_LEN) {
            throw new SumiFormatError(`救援金鑰必須為 ${RAW_KEY_LEN} bytes`, 'ERR_KEY_LENGTH');
          }
          const saltedTag = await computeSaltedKeyTag(rawKey, streamSalt);
          const hkdfSalt = getRandomBytes(RAW_KEY_HKDF_SALT_LEN, rng);
          const wrapNonce = getRandomBytes(GCM_NONCE_LEN, rng);
          const tlvPrefix27 = concatBytes(
            new Uint8Array([SLOT_RAW_KEY_256]),
            uint16BE(SLOT_LEN_RAW_KEY_256),
            saltedTag,
            hkdfSalt,
          ); // 27 B
          const aad = concatBytes(headerPrefix39, tlvPrefix27); // 66 B
          const kek = await hkdfSha256(rawKey, hkdfSalt, INFO_RAW_KEK, 32);
          let wrappedDek;
          try {
            wrappedDek = await aesGcmSeal(kek, wrapNonce, dek, aad);
          } finally {
            zeroize(kek, aad);
          }
          slotTlvs.push(concatBytes(tlvPrefix27, wrapNonce, wrappedDek));
          currentSlotIndex++;
        } finally {
          if (ownRescueDecode) zeroize(rawKey);
        }
      }

      for (const extra of extraSlots) {
        const body = asUint8(extra.body);
        if (
          extra.slotType < 0x04 ||
          (extra.slotType & SLOT_CRITICAL_BIT) !== 0 ||
          body.byteLength > MAX_UNKNOWN_OPTIONAL_SLOT_LEN
        ) {
          throw new SumiFormatError('測試用擴充 Slot 型別或長度超出選用規範', 'ERR_EXTRA_SLOT');
        }
        slotTlvs.push(
          concatBytes(new Uint8Array([extra.slotType]), uint16BE(body.byteLength), body),
        );
        currentSlotIndex++;
      }
    }

    const slotsConcat = concatBytes(...slotTlvs);
    const headerBodyLen = 1 + slotsConcat.byteLength;
    if (headerBodyLen > MAX_HEADER_BODY_LEN) {
      throw new SumiLimitError('產生的標頭總長度超過 64 KiB 上限', 'ERR_HEADER_LEN_LIMIT');
    }

    const rawHeaderWithoutMac = concatBytes(
      headerPrefix39,
      uint32BE(headerBodyLen),
      new Uint8Array([totalSlotCount]),
      slotsConcat,
    );

    const headerMacKey = await hkdfSha256(dek, streamSalt, INFO_HEADER_MAC, 32);
    const headerMac = await hmacSha256(headerMacKey, rawHeaderWithoutMac);
    zeroize(headerMacKey);

    const rawHeader = concatBytes(rawHeaderWithoutMac, headerMac);
    const headerHash = await sha256Bytes(rawHeader);
    const payloadInfo = concatBytes(INFO_PAYLOAD_PREFIX, headerHash);
    const payloadKeyBytes = await hkdfSha256(dek, streamSalt, payloadInfo, 32);
    const payloadCryptoKey = await importAesGcmKey(payloadKeyBytes, ['encrypt']);
    zeroize(payloadInfo, payloadKeyBytes);

    return {
      rawHeader,
      headerHash,
      payloadCryptoKey,
    };
  } finally {
    zeroize(dek);
  }
}

/**
 * Unwraps DEK from a parsed header, verifies 32-byte `header_mac` (Key Commitment) in constant time
 * BEFORE deriving `payload_key`, and returns `{ headerHash, payloadCryptoKey }`.
 * Throws unified `SumiCryptoError` on any credential mismatch or MAC failure.
 *
 * @param {ReturnType<typeof parseHeader>} parsedHeader
 * @param {{ password?: string, secretKey?: string | Uint8Array, rescueKey?: string | Uint8Array }} credential
 * @param {{ mobilePolicy?: boolean, maxMemoryKiB?: number, _testAllowLowKdf?: boolean }} [options]
 */
export async function unwrapHeaderAndDerivePayloadKey(parsedHeader, credential, options = {}) {
  if (!credential || typeof credential !== 'object') {
    throw new SumiFormatError('解密時必須提供密碼、私鑰或救援金鑰檔', 'ERR_MISSING_CREDENTIAL');
  }

  let verifiedDek = null;

  const verifyCandidateDek = async (candidateDek) => {
    if (!candidateDek || candidateDek.byteLength !== DEK_LEN) {
      return false;
    }
    const headerMacKey = await hkdfSha256(
      candidateDek,
      parsedHeader.streamSalt,
      INFO_HEADER_MAC,
      32,
    );
    try {
      return await hmacSha256Verify(
        headerMacKey,
        parsedHeader.headerMac,
        parsedHeader.rawHeaderWithoutMac,
      );
    } finally {
      zeroize(headerMacKey);
    }
  };

  const hasSecretKey =
    credential.secretKey !== undefined &&
    credential.secretKey !== null &&
    !(typeof credential.secretKey === 'string' && credential.secretKey.trim() === '' && credential.rescueKey);
  const hasRescueKey =
    credential.rescueKey !== undefined &&
    credential.rescueKey !== null;

  try {
    if (credential.password !== undefined && credential.password !== null) {
      if (!parsedHeader.needsPassword) {
        throw new SumiCryptoError();
      }
      const slot = parsedHeader.slots[0];
      if (slot.wrappedDek.byteLength !== WRAPPED_DEK_LEN) {
        throw new SumiCryptoError();
      }
      const kek = await deriveArgon2idKek(
        credential.password,
        slot.kdfSalt,
        { mKiB: slot.mKiB, t: slot.t, p: slot.p },
        options,
      );
      let candidate = null;
      try {
        candidate = await aesGcmOpen(kek, slot.wrapNonce, slot.wrappedDek, slot.aad);
      } finally {
        zeroize(kek);
      }
      if (await verifyCandidateDek(candidate)) {
        verifiedDek = candidate;
      } else {
        zeroize(candidate);
        throw new SumiCryptoError();
      }
    } else if (hasSecretKey) {
      const ownSk = typeof credential.secretKey === 'string';
      let skBytes;
      try {
        skBytes = ownSk ? decodePqSecretKey(credential.secretKey) : asUint8(credential.secretKey);
      } catch (err) {
        if (err instanceof SumiFormatError) throw err;
        throw new SumiCryptoError();
      }
      try {
        for (const slot of parsedHeader.slots) {
          if (slot.slotType !== SLOT_PQ_XWING) continue;
          if (slot.wrappedDek.byteLength !== WRAPPED_DEK_LEN) continue;
          let candidate = null;
          try {
            candidate = await hpkeXWingOpenBase(
              slot.enc,
              skBytes,
              INFO_PQ_SLOT,
              slot.aad,
              slot.wrappedDek,
            );
          } catch {
            candidate = null;
          }
          if (candidate) {
            if (await verifyCandidateDek(candidate)) {
              verifiedDek = candidate;
              break;
            }
            zeroize(candidate);
          }
        }
      } finally {
        if (ownSk) zeroize(skBytes);
      }
    } else if (hasRescueKey) {
      const ownRk = typeof credential.rescueKey === 'string';
      let rkBytes;
      try {
        rkBytes = ownRk ? decodeRescueKey(credential.rescueKey) : asUint8(credential.rescueKey);
      } catch (err) {
        if (err instanceof SumiFormatError) throw err;
        throw new SumiCryptoError();
      }
      try {
        const expectedTag = await computeSaltedKeyTag(rkBytes, parsedHeader.streamSalt);
        try {
          for (const slot of parsedHeader.slots) {
            if (slot.slotType !== SLOT_RAW_KEY_256) continue;
            if (slot.wrappedDek.byteLength !== WRAPPED_DEK_LEN) continue;
            if (!constantTimeEqual(expectedTag, slot.saltedKeyTag)) continue;
            const kek = await hkdfSha256(rkBytes, slot.hkdfSalt, INFO_RAW_KEK, 32);
            let candidate = null;
            try {
              candidate = await aesGcmOpen(kek, slot.wrapNonce, slot.wrappedDek, slot.aad);
            } catch {
              candidate = null;
            } finally {
              zeroize(kek);
            }
            if (candidate) {
              if (await verifyCandidateDek(candidate)) {
                verifiedDek = candidate;
                break;
              }
              zeroize(candidate);
            }
          }
        } finally {
          zeroize(expectedTag);
        }
      } finally {
        if (ownRk) zeroize(rkBytes);
      }
    } else {
      throw new SumiFormatError('解密時必須提供密碼、私鑰或救援金鑰檔', 'ERR_MISSING_CREDENTIAL');
    }

    if (!verifiedDek) {
      throw new SumiCryptoError();
    }

    // Step 5: Only AFTER constant-time header_mac verification succeeds, derive payload_key
    const headerHash = await sha256Bytes(parsedHeader.rawHeader);
    const payloadInfo = concatBytes(INFO_PAYLOAD_PREFIX, headerHash);
    const payloadKeyBytes = await hkdfSha256(
      verifiedDek,
      parsedHeader.streamSalt,
      payloadInfo,
      32,
    );
    try {
      const payloadCryptoKey = await importAesGcmKey(payloadKeyBytes, ['decrypt']);
      return { headerHash, payloadCryptoKey };
    } finally {
      zeroize(payloadInfo, payloadKeyBytes);
    }
  } finally {
    zeroize(verifiedDek);
  }
}
