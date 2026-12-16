/**
 * SumiSeal V1 frozen protocol constants (.senc v1).
 */

export const MAGIC_BYTES = new Uint8Array([0x53, 0x55, 0x4d, 0x49, 0x01]); // "SUMI\x01"
export const SUITE_ID_V1 = 0x01;

export const FLAG_RAW_STREAM = 0x00;
export const FLAG_PAX_TAR = 0x01;
export const FLAGS_RESERVED_MASK = 0xfe;

export const STREAM_SALT_LEN = 32;
export const HEADER_PREFIX_LEN = 39; // magic(5) + suite_id(1) + flags(1) + stream_salt(32)
export const HEADER_FIXED_BEFORE_BODY_LEN = 43; // prefix(39) + header_body_len(4)
export const HEADER_MAC_LEN = 32;
export const HEADER_FIXED_OVERHEAD = 75; // 43 + 32

export const MAX_HEADER_TOTAL_LEN = 65536; // 64 KiB
export const MIN_HEADER_BODY_LEN = 1;
export const MAX_HEADER_BODY_LEN = 65461; // 65536 - 75

export const MIN_SLOTS = 1;
export const MAX_SLOTS = 16;

export const SLOT_RESERVED = 0x00;
export const SLOT_ARGON2ID = 0x01;
export const SLOT_RAW_KEY_256 = 0x02;
export const SLOT_PQ_XWING = 0x03;
export const SLOT_CRITICAL_BIT = 0x80;

export const SLOT_LEN_ARGON2ID = 83;
export const SLOT_LEN_RAW_KEY_256 = 84;
export const SLOT_LEN_PQ_XWING = 1168;
export const MAX_UNKNOWN_OPTIONAL_SLOT_LEN = 4096;

export const DEK_LEN = 32;
export const WRAPPED_DEK_LEN = 48; // 32B DEK + 16B GCM Tag
export const GCM_NONCE_LEN = 12;
export const GCM_TAG_LEN = 16;

export const ARGON2_SALT_LEN = 16;
export const ARGON2_PARALLELISM_V1 = 4;
export const ARGON2_MIN_M_KIB = 32768; // 32 MiB
export const ARGON2_MAX_M_KIB = 1048576; // 1 GiB format ceiling
export const ARGON2_MOBILE_MAX_M_KIB = 65536; // 64 MiB mobile policy ceiling
export const ARGON2_MIN_T = 3;
export const ARGON2_MAX_T = 10;
export const ARGON2_MAX_M_TIMES_T = 2097152; // m_kib * t <= 2,097,152
export const MAX_PASSWORD_UTF8_BYTES = 1024;
export const MIN_PASSWORD_ENTROPY_BITS = 40;

export const KDF_PROFILE_STANDARD = Object.freeze({
  name: 'standard',
  mKiB: 65536, // 64 MiB
  t: 4,
  p: 4,
});

export const KDF_PROFILE_DESKTOP = Object.freeze({
  name: 'desktop',
  mKiB: 262144, // 256 MiB
  t: 3,
  p: 4,
});

export const RAW_KEY_LEN = 32;
export const RAW_KEY_TAG_LEN = 8;
export const RAW_KEY_HKDF_SALT_LEN = 16;

export const XWING_SEED_LEN = 32;
export const XWING_PUBLIC_KEY_LEN = 1216;
export const XWING_ENC_LEN = 1120;
export const XWING_ENCAP_RAND_LEN = 64;

// RFC 9180 HPKE identifiers for Slot 0x03
export const HPKE_MODE_BASE = 0x00;
export const HPKE_KEM_XWING = 0x647a;
export const HPKE_KDF_HKDF_SHA256 = 0x0001;
export const HPKE_AEAD_AES_256_GCM = 0x0002;

// STREAM AEAD constants
export const CHUNK_SIZE = 65536; // 64 KiB
export const CHUNK_CIPHERTEXT_SIZE = CHUNK_SIZE + GCM_TAG_LEN; // 65,552 B
export const MAX_CHUNKS = 262144;
export const MAX_CHUNKS_BIGINT = 262144n;
export const MAX_PLAINTEXT_BYTES = 17179869184; // 16 GiB

// Tier-3 segmented Blob[] plaintext & ciphertext ceilings (Spec §4.2)
// U11.3: ONE mobile ceiling on the packed (tar) size, shared by mobile encryption and by mobile decryption
// (website decrypt page and offline decryptor): 250,000,000 B content + 30,711,024 B maximum tar overhead of 10,000 files.
export const MOBILE_TAR_OVERHEAD_MAX_BYTES = 30711024;
export const MOBILE_PACKED_MAX_BYTES = 250_000_000 + MOBILE_TAR_OVERHEAD_MAX_BYTES; // 280,711,024
export const TIER3_MOBILE_MAX_PLAINTEXT_BYTES = MOBILE_PACKED_MAX_BYTES; // was 250 MiB (262,144,000) before U11.3
export const TIER3_DESKTOP_MAX_PLAINTEXT_BYTES = 1024 * 1024 * 1024; // 1 GiB

/**
 * Computes the exact Spec §4.2 ciphertext ceiling C_max for a plaintext ceiling P_max:
 * C_max = headerLimit + P_max + 16 * max(1, ceil(P_max / 65536))
 * @param {number} maxPlaintextBytes
 * @param {number} [headerLimitBytes=MAX_HEADER_TOTAL_LEN]
 * @returns {number}
 */
export function maxCiphertextBytesForPlaintextLimit(
  maxPlaintextBytes,
  headerLimitBytes = MAX_HEADER_TOTAL_LEN,
) {
  const chunks = Math.max(1, Math.ceil(maxPlaintextBytes / CHUNK_SIZE));
  return headerLimitBytes + maxPlaintextBytes + GCM_TAG_LEN * chunks;
}

// Bech32m HRPs (lowercase canonical form)
export const HRP_PQ_PUBLIC = 'sumi1pq';
export const HRP_PQ_SECRET = 'sumi-secret-key-pq-';
export const HRP_RESCUE_KEY = 'sumi-key-';

// Domain separation labels
export const LABEL_KEY_TAG = 'sumi-v1/key-tag';
export const LABEL_RAW_KEK = 'sumi-v1/raw-kek';
export const LABEL_PQ_SLOT_INFO = 'sumi-v1/pq-slot';
export const LABEL_HEADER_MAC = 'sumi-v1/header-mac';
export const LABEL_PAYLOAD = 'sumi-v1/payload';
export const LABEL_PQ_FINGERPRINT = 'sumi-v1/pq-fingerprint\x00';

// PAX-TAR security bounds
export const TAR_BLOCK_SIZE = 512;
export const TAR_MAX_ENTRIES = 10000;
export const TAR_MAX_DEPTH = 32;
export const TAR_MAX_PATH_BYTES = 1024;
export const TAR_MAX_PAX_EXT_BYTES = 65536;

// Unified outward-facing cryptographic verification error message
export const UNIFIED_DECRYPT_ERROR_MESSAGE = '密碼或金鑰不符，或檔案已損毀';
