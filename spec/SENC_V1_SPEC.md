# Sumi Open Container v1 (`.senc`) 二進位格式與密碼學規格書

- **版本**：v1.0.0（凍結版，2026-12-13）
- **適用產品**：SumiSeal V1
- **授權聲明（License — CC0 1.0 Universal）**：
  本規格書以 **CC0 1.0 Universal (CC0 1.0) Public Domain Dedication** 釋出至公眾領域（https://creativecommons.org/publicdomain/zero/1.0/ ）。任何個人或組織均可在無須取得授權、無須署名且不受著作權限制的前提下，自由實作、複製、修改、散布或商用相容之 `.senc` 編解碼器與工具。

---

## 1. 設計目標與安全不變量

Sumi Open Container v1（副檔名 `.senc`）為專為本機瀏覽器（WebCrypto + WebAssembly）與跨平台命令列設計之單趟串流認證加密容器，具備以下硬性安全不變量：

1. **抗 AI 密碼猜測與後量子金鑰封裝**：
   - 密碼模式採用記憶體密集型 **Argon2id v1.3**（RFC 9106，強制 `NFC` Unicode 正規化與 `p = 4`）。
   - 公鑰模式採用後量子混合金鑰封裝機制 **X-Wing**（`ML-KEM-768 + X25519`，釘選 IETF `draft-connolly-cfrg-xwing-kem-10`，與實作 `@noble/post-quantum` 0.8.0 一致）結合 **RFC 9180 HPKE `SealBase` / `OpenBase`**。
   - 支援選用之 256-bit 高熵隨機救援金鑰檔（`.sumikey`）與後量子公鑰以 OR 邏輯並存。
2. **金鑰承諾（Key Commitment）與標頭完整性**：
   - 因 `AES-256-GCM` 本身不具金鑰承諾性，標頭末尾附帶由檔案資料加密金鑰（`DEK`）衍生之 32-byte `HMAC-SHA-256`（`header_mac`）。解密器必須先以常數時間驗證原始接收標頭位元組之 `header_mac` 通過，始得推導負載金鑰。
3. **64 KiB 分塊串流 AEAD 與嚴格邊界防截斷**：
   - 採用 `AES-256-GCM` 搭配 `64 KiB`（`65,536 B`）明文分塊、88-bit Big-Endian 區塊計數器與 8-bit 結尾旗標（`0x00` / `0x01`），並將完整標頭雜湊 `header_hash` 綁定至金鑰衍生與每塊 GCM `AAD`，徹底防止區塊重排、截斷、插刪或尾隨附加資料。
4. **檔名與中繼資料保護**：
   - 單檔（預設）與多檔批次統一先封裝為受限無壓縮 **POSIX.1-2001 `PAX-TAR`**（`STORE`，零壓縮）再送入加密串流；第一個內部 TAR 標頭記錄即位於密文串流內部，隱藏原始檔名、目錄結構與個別檔案大小，並預設抹除本機使用者與時間中繼資料。
5. **最終驗證前零明文釋出（Zero Plaintext Before Final Verification）**：
   - 任何格式超限、未知必要 TLV、金鑰錯誤、標頭竄改、分塊竄改、截斷、重排、尾隨位元組或惡意 TAR 條目，解密器皆必須在向呼叫端或目標路徑釋出任何明文位元組之前拒絕並清除暫存。

### 1.2 安全邊界與非設計目標（Security Boundaries & Non-Goals）

- **不提供寄件者身分認證與防重放（No Sender Authentication or Anti-Replay）**：HPKE `mode_base` 與多金鑰槽共用 `DEK` 架構不內建寄件者數位簽章；任何持有收件者 `sumi1pq1` 公鑰（或同檔其他收件者金鑰）者皆可構造合法密文，且無法自動防止舊版同名密文重放。收件者須透過獨立可信管道核對第 8.2 節公鑰指紋。
- **無靜態私鑰外洩後之前向保密（No Static-Key Forward Secrecy）**：若收件者長期後量子私鑰（`SUMI-SECRET-KEY-PQ-1`）或密碼／救援金鑰日後外洩，過往以此金鑰封存之密文可被解開。
- **記憶體與儲存媒體盡力清除限制**：實作須於完成、錯誤與取消三條路徑對可控 `Uint8Array` 緩衝區執行 `.fill(0)`，惟瀏覽器引擎 GC 字串、`CryptoKey` 內部緩衝區、作業系統 Swap 與 SSD 耗損平均（Wear-Leveling）無法由應用程式保證物理抹除。

---

## 2. 二進位容器總覽與標頭語法

所有多位元組無號整數均採用 **Big-Endian（網路位元組序）**。

> **原始位元組驗證硬規則**：解密器計算 `header_mac`、`header_hash` 與各金鑰槽 `AAD` 時，**必須直接對接收自輸入流之原始標頭位元組切片（`raw_header`）計算**，嚴禁將標頭解析成結構後再重新序列化計算雜湊或 MAC。

### 2.1 容器頂層佈局

```text
Offset   Length   Field             Canonical Definition & Hard Validation Rules
-------  -------  ----------------  ------------------------------------------------------------------
0        5        magic             53 55 4D 49 01 (ASCII "SUMI" || 0x01); 不符立即拒絕
5        1        suite_id          0x01 = AES-256-GCM-STREAM-64K-HKDF-SHA256; 未知值立即拒絕
6        1        flags             Bit 0 (0x01): 負載為受限無壓縮 PAX-TAR 封存
                                    Bit 0 == 0 (0x00): 負載為單一裸位元組流（無 TAR 包裝）
                                    Bits 1..7 (flags & 0xFE): 保留位元，必須全為 0（非 0 立即拒絕）
7        32       stream_salt       每次加密由 CSPRNG 全新產生之 32 bytes 隨機鹽值
39       4        header_body_len   uint32 BE (記為 L): [slot_count || slots[]] 之總位元組數
                                    必須滿足 1 <= L <= 65,461
                                    （確保含 32B header_mac 之完整標頭總長 75 + L <= 65,536 = 64 KiB）
43       1        slot_count        uint8 (記為 N): 金鑰槽 TLV 筆數，必須滿足 1 <= N <= 16
44       L - 1    slots[N]          緊密串接 N 筆 TLV 記錄，總位元組長度必須嚴格等於 L - 1
                                    （若解析完 N 筆 TLV 後偏移量 != 43 + L，多餘或不足一律拒絕）
43 + L   32       header_mac        HMAC-SHA-256(header_mac_key, raw_header[0 .. 43 + L - 1])
75 + L   var      payload_stream    1 .. 262,144 個 AES-256-GCM STREAM 分塊（明文總長上限 16 GiB）
```

> 註：本規格書中切片記號 `buf[a .. b]` 表示包含首尾索引 `a` 與 `b` 之連續位元組區間（長度為 `b - a + 1`），對應 JavaScript `buf.subarray(a, b + 1)`。因此：
> - `raw_header[0 .. 38]` 長度為 `39 B`（`magic` 至 `stream_salt` 結尾）。
> - `raw_header[0 .. 43 + L - 1]` 長度為 `43 + L` B（不含 `header_mac` 之標頭前綴）。
> - `raw_header[0 .. 75 + L - 1]` 長度為 `75 + L` B（含 `header_mac` 之完整標頭）。

---

## 3. TLV 金鑰槽（Key Slots）與並存規則

每筆 TLV 記錄格式如下：

```text
Offset  Length    Field      Definition
------  --------  ---------  --------------------------------------------------
0       1         slot_type  uint8 TLV 型別代碼（Bit 7 區分選用擴充與必要型別）
1       2         slot_len   uint16 BE: slot_body 位元組長度
3       slot_len  slot_body  型別專屬二進位負載（總 TLV 長度 = 3 + slot_len）
```

### 3.1 TLV 型別定義、長度上限與未知型別處理規則

| `slot_type` | 名稱 | 必要／選用分類 | `slot_len` 限制 | 未知型別與解析處理規則 |
| :--- | :--- | :--- | :---: | :--- |
| **`0x00`** | `reserved` | 非法保留值 | — | 解析階段立即拒絕。 |
| **`0x01`** | `argon2id` | V1 核心金鑰槽 | 固定 **`83 B`** (`0x0053`) | 長度不為 `83 B` 立即拒絕；必須獨占（`slot_count == 1`）。 |
| **`0x02`** | `raw-key-256` | V1 救援金鑰槽 | 固定 **`84 B`** (`0x0054`) | 長度不為 `84 B` 立即拒絕；同一標頭最多允許 `1` 筆 `0x02`。 |
| **`0x03`** | `mlkem768x25519` | V1 後量子公鑰槽 | 固定 **`1,168 B`** (`0x0490`) | 長度不為 `1,168 B` 立即拒絕；單一標頭可含 `1 .. 16` 筆。 |
| **`0x04 .. 0x7F`**<br>(`Bit 7 == 0`) | 未來選用擴充槽 | **選用（Skippable）** | **`0 .. 4,096 B`** | 僅允許在**不含 `0x01`** 之標頭出現；`slot_len > 4,096` 立即拒絕。原始位元組納入 `header_mac` 與 `header_hash`，V1 解密器略過解封並嘗試其他已知槽。 |
| **`0x80 .. 0xFF`**<br>(`Bit 7 == 1`) | 未來必要標頭 TLV | **必要（Critical）** | — | **未知必要 TLV 硬性拒絕**：V1 解析器遇到任何不認識且 `Bit 7 == 1` 之 TLV 型別，必須在標頭解析階段立即拒絕，不得略過。 |

### 3.2 金鑰槽並存規則（Slot Coexistence Rules）

1. **密碼槽獨占規則**：凡標頭包含 `0x01`（`argon2id`），`slot_count` **必須嚴格等於 `1`**。嚴禁將密碼槽與後量子公鑰槽（`0x03`）、救援金鑰檔槽（`0x02`）、第二個密碼槽或任何擴充槽（`0x04 .. 0x7F`）混寫；違規標頭於解析階段直接拒絕。
2. **後量子公鑰與選用救援金鑰檔 OR 規則**：不含 `0x01` 之標頭可包含：
   - `1 .. 16` 個 `0x03`（`mlkem768x25519` 後量子公鑰槽），以及選用之 **`0` 或 `1` 個** `0x02`（`raw-key-256` 救援金鑰檔槽）；或
   - 單獨 `1` 個 `0x02`（`raw-key-256` 對稱金鑰檔模式）。
   - 同一標頭內 `0x02` 槽數不得超過 `1`（`count(0x02) <= 1`，超過立即拒絕）。
   - 多槽之間為 **OR 邏輯**：所有金鑰槽皆包裹同一把 32-byte 隨機檔案金鑰 `DEK`，持有任一對應私鑰或救援金鑰檔皆可獨立解出 `DEK`。
   - V1 加密器產出標頭時必須至少包含 1 個已知可解封槽（`0x01`、`0x02` 或 `0x03`）；V1 解密器若發現標頭內全為未知選用槽（`0x04 .. 0x7F`）而無任何 V1 可用金鑰槽，亦立即拒絕。

---

### 3.3 Slot `0x01`：密碼金鑰槽（`argon2id`，`slot_len = 83`）

```text
Body Offset  Length  Field         Type / Definition
-----------  ------  ------------  ------------------------------------------------------
0            16      kdf_salt      CSPRNG 16 bytes 獨立隨機鹽值
16           4       m_kib         uint32 BE: Argon2id 記憶體參數（單位 KiB）
20           2       t             uint16 BE: Argon2id 迭代次數（passes）
22           1       p             uint8: Argon2id 平行度（lanes），V1 固定為 4
23           12      wrap_nonce    CSPRNG 12 bytes AES-256-GCM Nonce
35           48      wrapped_dek   AES-256-GCM(KEK, wrap_nonce, AAD_01, DEK) -> 32B + 16B Tag
```

- **密碼正規化**：輸入密碼字串必須先執行 **`password.normalize("NFC")`**，再以 UTF-8 編碼為位元組陣列（密碼 UTF-8 長度必須 $\ge 1$ byte 且 $\le 1,024$ bytes）。
- **KDF 前置 DoS 邊界檢查（配置 WASM 記憶體前必驗）**：
  - `p == 4`（不為 4 立即拒絕）
  - `32,768 <= m_kib <= 1,048,576`（即 `32 MiB <= m <= 1 GiB`；行動端策略預設額外限制 `m_kib <= 65,536` 即 `64 MiB`）
  - `3 <= t <= 10`
  - `m_kib * t <= 2,097,152`
- **加密端標準參數檔位（嚴禁未經使用者確認靜默降級）**：
  - 跨裝置預設檔位：`m_kib = 65,536`（64 MiB）、`t = 4`、`p = 4`
  - 電腦強化檔位：`m_kib = 262,144`（256 MiB）、`t = 3`、`p = 4`
- **KEK 推導與 DEK 包裹**：
  - `KEK = Argon2id_v1.3(password = UTF8(NFC(pw)), salt = kdf_salt, m = m_kib, t = t, p = 4, tagLength = 32)`（無 secret、無 associatedData）。
  - `AAD_01 = raw_header[0 .. 38] || slot_tlv[0 .. 25]`（共 `39 + 26 = 65 B`，涵蓋容器前綴、`0x01`、`0x0053`、`kdf_salt`、`m_kib`、`t`、`p`）。
  - `wrapped_dek = AES-256-GCM-Seal(key = KEK, nonce = wrap_nonce, aad = AAD_01, plaintext = DEK)`（`48 B`）。

---

### 3.4 Slot `0x02`：救援金鑰檔槽（`raw-key-256`，`slot_len = 84`）

```text
Body Offset  Length  Field           Type / Definition
-----------  ------  --------------  ------------------------------------------------------
0            8       salted_key_tag  每檔加鹽之金鑰識別標籤（防跨檔關聯）
8            16      hkdf_salt       CSPRNG 16 bytes 獨立隨機鹽值
24           12      wrap_nonce      CSPRNG 12 bytes AES-256-GCM Nonce
36           48      wrapped_dek     AES-256-GCM(KEK, wrap_nonce, AAD_02, DEK) -> 32B + 16B Tag
```

- **加鹽識別標籤（防跨檔關聯）**：
  - `salted_key_tag = HMAC-SHA-256(key = raw_key, data = stream_salt || ASCII("sumi-v1/key-tag"))[0 .. 7]`（取前 `8 B`）。
  - 因混入每檔全新隨機 `stream_salt`，同一把救援金鑰於不同 `.senc` 檔案產出之 `salted_key_tag` 完全獨立，外部觀察者無法藉此關聯不同密文是否使用同一救援金鑰。
- **KEK 推導與 DEK 包裹**：
  - `KEK = HKDF-SHA-256(ikm = raw_key, salt = hkdf_salt, info = ASCII("sumi-v1/raw-kek"), L = 32)`
  - `AAD_02 = raw_header[0 .. 38] || 0x02 || 0x0054 || salted_key_tag || hkdf_salt`（即 `raw_header[0 .. 38] || slot_tlv[0 .. 26]`，共 `39 + 27 = 66 B`）。
  - `wrapped_dek = AES-256-GCM-Seal(key = KEK, nonce = wrap_nonce, aad = AAD_02, plaintext = DEK)`（`48 B`）。

---

### 3.5 Slot `0x03`：後量子混合公鑰槽（`mlkem768x25519`，`slot_len = 1,168`）

```text
Body Offset  Length  Field        Type / Definition
-----------  ------  -----------  ------------------------------------------------------
0            1,120   enc          X-Wing 封裝密文: ct_M (1,088 B) || ct_X (32 B)
1,120        48      wrapped_dek  HPKE SealBase 輸出: AES-256-GCM 包裹之 32B DEK + 16B Tag
```

- **收件者隱私與公鑰指紋設計**：
  - 為維持收件者匿名性（Recipient Unlinkability，對齊 `age` 設計），二進位標頭 `Slot 0x03` **不在明文標頭寫入靜態公鑰指紋**，防止第三方從 `.senc` 標頭辨識收件者身分或關聯同一收件者之多份密文；解密端對標頭內最多 16 個槽逐一嘗試解封並驗證 `header_mac`。
  - 供人類於獨立通訊管道核對之 **`sumi1pq1` 公鑰指紋（Public Key Fingerprint）** 定義於第 8.2 節：`fp = SHA-256(ASCII("sumi-v1/pq-fingerprint\x00") || raw_pk_1216B)`。
- **X-Wing 後量子混合 KEM（釘選 `draft-connolly-cfrg-xwing-kem-10`；實作 `@noble/post-quantum` 0.8.0 `ml_kem768_x25519`。2026-12-15 由 draft-06 改釘 draft-10：兩版的合成器與標籤、種子展開、金鑰與密文長度、HPKE KEM ID `0x647a` 與附錄 C 測試向量完全相同，唯一差異是 draft-10 把 SHAKE256 的輸出長度改以 bit 表示，輸出位元組不變，對 `.senc` 互通性沒有影響）**：
  - 私鑰種子：`sk` 為 `32 B` CSPRNG 種子；以 `SHAKE256(sk, 96*8)`（draft-10 寫法，輸出長度以 bit 計，即 `96 B`）展開前 `64 B` 為 `ML-KEM-768` 種子 `(d || z)`、後 `32 B` 為 `X25519` 私鑰純量。
  - 公鑰：`pk = pk_M (1,184 B) || pk_X (32 B)`，共 `1,216 B`。
  - 封裝密文：`enc = ct_M (1,088 B) || ct_X (32 B)`，共 `1,120 B`。
  - 共享密鑰合成器：`shared_secret = SHA3-256(ss_M || ss_X || ct_X || pk_X || 0x5c2e2f2f5e5c)`（`32 B`，其中 `0x5c2e2f2f5e5c` 為 6-byte ASCII 常數 `\./` + `/^\`）。
- **RFC 9180 HPKE `SealBase` / `OpenBase` 精確參數**：
  - `mode = 0x00`（`mode_base`）
  - `kem_id = 0x647A`（X-Wing）
  - `kdf_id = 0x0001`（`HKDF-SHA256`，`Nh = 32`）
  - `aead_id = 0x0002`（`AES-256-GCM`，`Nk = 32`、`Nn = 12`、`Nt = 16`）
  - `hpke_suite_id = ASCII("HPKE") || 0x647A || 0x0001 || 0x0002`（`10 B`：`48 50 4B 45 64 7A 00 01 00 02`）
  - `LabeledExtract(salt, label, ikm) = HKDF-Extract-SHA256(salt = (len(salt)==0 ? 0x00*32 : salt), ikm = ASCII("HPKE-v1") || hpke_suite_id || ASCII(label) || ikm)`
  - `LabeledExpand(prk, label, info, L) = HKDF-Expand-SHA256(prk = prk, info = uint16_be(L) || ASCII("HPKE-v1") || hpke_suite_id || ASCII(label) || info, L = L)`
  - `KeyScheduleBase`：
    - `psk_id_hash = LabeledExtract("", "psk_id_hash", "")`（`32 B`）
    - `info_hash = LabeledExtract("", "info_hash", ASCII("sumi-v1/pq-slot"))`（`32 B`，`info` 長 `15 B`）
    - `ks_context = 0x00 || psk_id_hash || info_hash`（`65 B`）
    - `secret = LabeledExtract(shared_secret, "secret", "")`（`32 B`）
    - `key = LabeledExpand(secret, "key", ks_context, 32)`（`32 B`）
    - `base_nonce = LabeledExpand(secret, "base_nonce", ks_context, 12)`（`12 B`，單訊息 `seq = 0` 故 AEAD Nonce 即為 `base_nonce`）
  - `AAD_03 = raw_header[0 .. 38] || 0x03 || 0x0490 || uint8(slot_index)`（共 `39 + 1 + 2 + 1 = 43 B`，其中 `slot_index` 為該槽在標頭 `slots[]` 中由 `0` 起算之序號 `0 .. slot_count - 1`）。
  - `wrapped_dek = AES-256-GCM-Seal(key = key, nonce = base_nonce, aad = AAD_03, plaintext = DEK)`（`48 B`）。

---

## 4. 標頭金鑰承諾（Key Commitment）與 HKDF 衍生標籤總表

### 4.1 領域分離標籤（Domain-Separation Labels）一覽

| 用途 | 演算法 | `ikm` / `key` | `salt` | `info` / 訊息（ASCII 位元組） | 輸出長度 |
| :--- | :--- | :--- | :--- | :--- | :---: |
| 救援金鑰每檔標籤 | `HMAC-SHA-256` | `raw_key` (32 B) | — | `stream_salt (32 B) \|\| "sumi-v1/key-tag"` | 取前 `8 B` |
| 救援金鑰槽 `KEK` | `HKDF-SHA-256` | `raw_key` (32 B) | `hkdf_salt` (16 B) | `"sumi-v1/raw-kek"` (15 B) | `32 B` |
| 後量子槽 HPKE `info` | `HPKE-Base` | `shared_secret` (32 B) | `""` | `"sumi-v1/pq-slot"` (15 B) | `32 B` key + `12 B` nonce |
| 標頭承諾金鑰 `header_mac_key` | `HKDF-SHA-256` | `DEK` (32 B) | `stream_salt` (32 B) | `"sumi-v1/header-mac"` (18 B) | `32 B` |
| 標頭承諾值 `header_mac` | `HMAC-SHA-256` | `header_mac_key` (32 B) | — | `raw_header[0 .. 43 + L - 1]` | `32 B` |
| 完整標頭雜湊 `header_hash` | `SHA-256` | — | — | `raw_header[0 .. 75 + L - 1]` | `32 B` |
| 負載串流金鑰 `payload_key` | `HKDF-SHA-256` | `DEK` (32 B) | `stream_salt` (32 B) | `"sumi-v1/payload" (15 B) \|\| header_hash (32 B)` | `32 B` |
| 公鑰顯示指紋 `pq_fp` | `SHA-256` | — | — | `"sumi-v1/pq-fingerprint\x00" (23 B) \|\| pk (1,216 B)` | `32 B` |

### 4.2 金鑰生命週期與強制驗證順序

1. **禁止重用隨機狀態**：每次呼叫加密、修改收件者／密碼或失敗重試時，**必須重新以 CSPRNG 產生全新 32-byte `DEK`、32-byte `stream_salt` 以及各金鑰槽獨立之 `salt` 與 12-byte `wrap_nonce`（或全新 X-Wing 封裝亂數）**，嚴禁僅改寫標頭而重用舊 `DEK` 或 `payload_key`。
2. **解密端 6 步強制驗證順序**：
   - **步驟 1**：解析並驗證固定標頭（`magic == "SUMI\x01"`、`suite_id == 0x01`、`(flags & 0xFE) == 0`、`1 <= L <= 65,461`、`1 <= slot_count <= 16`）。
   - **步驟 2**：逐筆解析 TLV，確認無 `0x00`、無未知必要型別（`>= 0x80`）、各型別長度合規、TLV 總長嚴格等於 `L - 1`，並驗證第 3.2 節並存規則與 Argon2id `(m_kib, t, p)` 前置範圍。
   - **步驟 3**：確認候選金鑰槽 `wrapped_dek` 長度為 `48 B`，以使用者提供之憑證解封取得 32-byte 候選 `DEK`。
   - **步驟 4（金鑰承諾閘門）**：衍生 `header_mac_key`，對原始接收位元組 `raw_header[0 .. 43 + L - 1]` 計算 `HMAC-SHA-256` 並與 `header_mac` 進行**常數時間比對**。未通過前**嚴禁推導 `payload_key` 或配置輸出串流**。
   - **步驟 5**：計算 `header_hash = SHA-256(raw_header[0 .. 75 + L - 1])`，衍生 `payload_key`。
   - **步驟 6**：依第 5 節逐塊驗證全部 STREAM 分塊、唯一 `0x01` 結尾塊與 EOF（無尾隨位元組）；僅在**整份密文串流至最終 `0x01` 分塊全數通過密碼學驗證後**，始得評估並套用第 6 節 `PAX-TAR` 結構／路徑安全結果，全部通過後才提交（commit）明文。
3. **統一密碼學錯誤訊息與密碼學驗證優先律（Cryptographic Dominance）**：
   - 步驟 3、4、6 中任何金鑰不符、MAC 錯誤、分塊截斷、尾隨位元組或分塊 GCM Tag 驗證失敗，對外一律回傳統一錯誤訊息 **`「密碼或金鑰不符，或檔案已損毀」`**，不洩漏具體失敗階段。
   - 若串流實作在逐塊解密時同步餵入 `PAX-TAR` 解析器，任何 `PAX-TAR` 格式或路徑違規例外**必須延後（defer）至最終 `0x01` 分塊與 EOF 通過 AES-256-GCM 驗證之後**才得拋出（且錯誤訊息不得回顯未信任封存內之原始路徑字串）；凡後續分塊存在截斷或 GCM Tag 不符，**必須優先拋出統一密碼學錯誤**，嚴禁在最終 `0x01` 驗證完成前洩漏內部封存檔名或結構差異。

---

## 5. 64 KiB 分塊串流 AEAD（`AES-256-GCM-STREAM-64K`）

### 5.1 分塊大小、12-byte Nonce 結構與計數器硬上限

- **明文分塊上限**：`CHUNK_SIZE = 65,536` bytes（`64 KiB`）；每塊附加 `16 B` GCM Authentication Tag，滿塊密文長度為 `65,552 B`。
- **每塊 GCM `AAD`**：固定為 32-byte `header_hash`（將每個分塊強綁定至完整標頭）。
- **12-byte Nonce 結構（`前綴 3B 0x00 || 64-bit 計數器 || 8-bit last-flag`）**：
  ```text
  Nonce[0 .. 10] (11 bytes): 88-bit Big-Endian 無號區塊計數器 i (0 <= i <= 262,143)
                             因 i < 2^18，Nonce[0..2] 恆為 0x00 0x00 0x00，
                             Nonce[3..10] 由 BigInt DataView.setBigUint64(3, BigInt(i), false) 寫入
  Nonce[11]      (1 byte)  : is_final 結尾旗標 (0x00 = 非最後一塊, 0x01 = 最後一塊)
  ```
  > **實作硬規則**：JavaScript 實作必須使用 `BigInt` 與 `DataView.prototype.setBigUint64` 處理區塊序號與偏移量，**嚴禁對計數器或檔案大小使用 32-bit 位元位移運算子（`<<`, `>>`, `>>>`, `|`）**。
- **計數器與容量硬上限**：
  - 單檔最大區塊數：`MAX_CHUNKS = 262,144`（合法區塊序號 `0 <= i <= 262,143`；若 `i >= 262,144` 立即中止拒絕）。
  - 單檔最大明文負載：$P_{\max} = 262,144 \times 65,536 = 17,179,869,184\text{ bytes}$（**`16 GiB`**），遠低於 NIST SP 800-38D 單金鑰 $2^{32}$ 呼叫安全上限。
  - 給定負載明文長度 $P$ 與標頭主體長度 $L$，唯一合法密文總長 $C$ 為：
    $$C = (75 + L) + P + 16 \times \max\left(1, \left\lceil \frac{P}{65536} \right\rceil\right)$$
  - 當執行環境（如瀏覽器分段 `Blob[]` 層）設有明文容量上限 $P_{\max}$ 時，解密端對應允許之密文大小上限為 $C_{\max}(P_{\max}) = 65536 + P_{\max} + 16 \times \max(1, \lceil P_{\max} / 65536 \rceil)$（已知實際標頭長度 $H = 75 + L$ 時為 $H + P_{\max} + 16 \times \max(1, \lceil P_{\max} / 65536 \rceil)$）。

### 5.2 精確最後一塊規則（消除 0 位元組與 64 KiB 整數倍歧義）

1. **0 位元組負載（$P = 0$）**：
   - 加密器**必須且僅能**輸出唯一 1 個分塊：`i = 0, is_final = 0x01`，明文長度 `0 B`（密文長度 `16 B`，僅含 GCM Tag）。
2. **非空負載（$P > 0$）**：
   - 所有非結尾分塊（`0 <= i < k - 1`）必須滿足 `is_final == 0x00`，且明文長度**嚴格等於 `65,536 B`**（密文長度 `65,552 B`）。
   - 最後一塊（`i = k - 1`）必須滿足 `is_final == 0x01`，且明文長度**必須介於 `1 .. 65,536 B`**（密文長度 `17 .. 65,552 B`）。
   - **64 KiB 整數倍規則**：當 $P = m \times 65,536$（$m \ge 1$）時，總塊數恰為 $m$ 塊，第 $i = m - 1$ 塊直接設定 `is_final = 0x01`（滿塊 `65,536 B` 明文）。**嚴禁在滿塊後額外附加一塊 `0-byte` 的 `is_final = 0x01` 空結尾塊**；解密器凡在 `i > 0` 時讀到密文長度為 `16 B`（`0-byte` 明文）之分塊，**必須視為非法格式立即拒絕**。
3. **解密端 1-byte 前瞻與截斷／尾隨偵測**：
   - 標頭後若無任何負載位元組（剩餘 `< 16 B`），立即拒絕。
   - 解密器每次讀取至多 `65,552 B` 作為當前分塊，並前瞻後續輸入流是否仍有至少 `1 byte`：
     - 若**尚有後續位元組（未達 EOF）**：當前分塊長度必須嚴格為 `65,552 B`，且必須以 `is_final = 0x00` 驗證 GCM Tag。
     - 若**已達輸入流結尾（EOF）**：當前分塊長度必須介於 `16 .. 65,552 B`（且當 `i > 0` 時必須 `>= 17 B`），並必須以 `is_final = 0x01` 驗證 GCM Tag。
   - 此規則天然保證：(a) 尾端被截去最後一塊時，倒數第二塊於 EOF 以 `is_final = 0x01` 驗證必因 Tag 不符失敗；(b) 在 `0x01` 結尾塊後附加任何額外位元組時，原 `0x01` 塊因未達 EOF 改以 `is_final = 0x00` 驗證（或長度不滿 `65,552 B`）必立即失敗。

---

## 6. 檔名與中繼資料加密及無壓縮 `PAX-TAR` 批次封裝

### 6.1 統一內部封裝規則（`flags = 0x01`）

- 單檔加密（預設保留檔名）與多檔／含子資料夾批次加密統一設定標頭 `flags = 0x01`，先將輸入項目封裝為**無壓縮受限 POSIX.1-2001 `PAX-TAR` 位元組流**（`STORE` 模式，**嚴禁任何壓縮演算法**以避免壓縮長度側通道），再送入第 5 節 STREAM 加密。
- **第一個內部記錄**：密文負載串流解開後的第一個內部記錄即為首筆檔案／目錄之 TAR 標頭（含選用 PAX `'x'` 擴充標頭與 USTAR 標頭），使原始檔名、相對路徑、檔案數量與各檔邊界完全隱蔽於 AES-256-GCM 密文內。
- **本機中繼資料抹除**：封裝時強制寫入 `uid = 0`、`gid = 0`、`uname = ""`、`gname = ""`；一般檔案權限固定為 `0644`、目錄固定為 `0755`；修改時間 `mtime` 預設歸零為 `0`（除非呼叫端顯式指定保留 `mtime`）。
- 封存結尾固定寫入兩塊連續 `512 B` 全零區塊（共 `1,024 B` EOF 標記）。

### 6.2 解包安全白名單與惡意條目硬性拒絕

解包器解析 `flags = 0x01` 之明文流時，必須強制執行以下所有檢查，任一違規立即中止並丟棄全部暫存輸出：

1. **區塊、雙零結尾與校驗和檢查**：每個 512-byte USTAR 標頭必須通過標準八進位 `chksum` 驗證；檔案資料未對齊 512B 邊界、缺少任一或兩個 512B 全零 EOF 結尾區塊（共 `1,024 B`）或流提前結束（截斷）一律立即拒絕；兩塊全零 EOF 後若仍有非零區塊亦立即拒絕。
2. **節點型別白名單**：僅允許：
   - `'0'`（`0x30`，一般檔案）
   - `'5'`（`0x35`，目錄，其 `size` 必須為 `0`）
   - `'x'`（`0x78`，PAX 單筆區域擴充標頭，僅允許 `path`、`size`、`mtime` 鍵；禁止 `linkpath`、`GNU.sparse.*` 等鍵，且單筆 PAX 擴充資料上限 `65,536 B`，不得孤立於檔尾或連續出現兩筆 `'x'`）
   - **硬性拒絕**：硬連結（`'1'`）、符號連結（`'2'`）、字元裝置（`'3'`）、區塊裝置（`'4'`）、FIFO（`'6'`）、全域 PAX 標頭（`'g'`）、GNU 長連結／稀疏檔及任何非零 `linkname`。
3. **路徑安全過濾**：
   - 路徑先以 UTF-8 解碼（非法 UTF-8 序列拒絕）並執行 **`path.normalize("NFC")`**。
   - 拒絕空路徑、開頭 `/`、包含任何反斜線 `\`、磁碟機前綴（如 `C:`）、包含控制字元（`0x00 .. 0x1F` 或 `0x7F`）。
   - 移除目錄尾端單一 `/` 後以 `/` 切分區段：拒絕任何空區段（`//`）、`"."` 或 `".."`（路徑穿越）。
   - 拒絕尾端為句點 `.` 或空白 `' '` 之區段，並拒絕 Windows 保留裝置名（不分大小寫、含帶副檔名形式：`CON, PRN, AUX, NUL, COM1..COM9, LPT1..LPT9`）。
4. **重複名稱與檔案／目錄前綴碰撞拒絕**：對所有項目正規化後路徑以 `NFC + toLowerCase()` 建立碰撞鍵；**凡出現重複路徑、大小寫碰撞，或一般檔案與目錄路徑前綴碰撞（例如同時存在一般檔案 `a` 與路徑 `a/b`），立即拒絕整份封存**（不靜默覆寫）。
5. **資源上限**：單封存最多 `10,000` 個項目、目錄區段深度 $\le 32$、單一路徑 UTF-8 長度 $\le 1,024\text{ B}$、累計解包總位元組數 $\le 16\text{ GiB}$（且不得超過當前執行層級之明文上限 $P_{\max}$）。

---

## 7. 解密器 DoS 硬上限與暫存提交（Staging / Commit）介面規範

### 7.1 解密器硬上限總表

| 檢查項目 | 硬上限／合法範圍 | 觸發時機 |
| :--- | :--- | :--- |
| 標頭主體長度 `header_body_len (L)` | `1 <= L <= 65,461` bytes | 讀取前 43 bytes 立即攔截 |
| 完整標頭總長 `75 + L` | `76 .. 65,536` bytes（`<= 64 KiB`） | 配置標頭緩衝區前攔截 |
| 金鑰槽數量 `slot_count` | `1 <= slot_count <= 16`（含 `0x01` 時必為 `1`；`0x02` 最多 `1`） | 標頭解析階段攔截 |
| 未知選用槽 `0x04 .. 0x7F` 長度 | `slot_len <= 4,096` bytes | 標頭解析階段攔截 |
| 未知必要 TLV `0x80 .. 0xFF` | **0 容忍**（遇任何未知 `Bit 7 == 1` TLV 立即拒絕） | 標頭解析階段攔截 |
| Argon2id 參數 `(m_kib, t, p)` | `p == 4`、`32,768 <= m_kib <= 1,048,576`（行動端策略 `<= 65,536`）、`3 <= t <= 10`、`m_kib * t <= 2,097,152` | 配置 Argon2 WASM 記憶體前攔截 |
| STREAM 區塊計數器 `i` | `0 <= i <= 262,143`（最多 `262,144` 塊，明文上限 `16 GiB`） | 串流迴圈逐塊攔截 |
| PAX-TAR 限制 | 項目 $\le 10,000$、深度 $\le 32$、路徑 $\le 1,024\text{ B}$、PAX `'x'` $\le 64\text{ KiB}$ | 解包驗證階段攔截 |

### 7.2 零未驗證明文釋出：UI、Worker 與 CLI 強制使用規範

為確保在最後一塊 `is_final = 0x01` 通過 AES-256-GCM 驗證（且 `flags = 0x01` 時全數 TAR 條目通過安全檢查）之前**絕不向使用者或目標目錄釋出任何明文**，所有呼叫 `core` 之介面（Web UI、Web Worker、離線單頁解密器、CLI）必須遵守以下兩種認可策略之一：

1. **策略 A：隔離暫存 Sink（`DecryptSink`：`write` → `commit` / `abort`）**：
   - `write(chunk)` 僅將分塊寫入呼叫端無法直接讀取之隔離暫存區（如分段 `8 MiB Blob[]` 私有陣列或未提交之 `FileSystemWritableFileStream`）。
   - `core` 僅在最終 `0x01` 分塊驗證成功、確認 EOF 無尾隨位元組、且（若 `flags = 0x01`）完成 `PAX-TAR` 結構與路徑碰撞檢查後，才呼叫 `sink.commit()` 產生可下載之 `Blob`／解包檔案清單或關閉提交寫入流。
   - 任何階段拋出例外或取消時，`finally` 強制執行 `sink.abort()`，將所有可控暫存 `Uint8Array` 以 `.fill(0)` 歸零並丟棄未提交控制代碼，呼叫端取得零位元組明文。
2. **策略 B：雙趟先驗後寫（Two-Pass Verify-Then-Extract，適用於 CLI 大檔與 Worker OPFS）**：
   - **第 1 趟（純記憶體 `O(1)` 驗證趟）**：以 `64 KiB` 固定視窗串流跑完 `header_mac`、全部 AES-256-GCM 分塊、最終 `0x01` 結尾塊與 `PAX-TAR` 標頭／路徑／重名檢查，**零位元組落盤**。
   - **第 2 趟（提取趟）**：僅在第 1 趟 100% 通過後，才建立目標輸出檔並於寫入時再次核對 `header_hash` 與每塊 GCM Tag（防止第 1、2 趟間來源檔被替換）。

---

## 8. 金鑰文字編碼格式（Bech32m）與通行片語規範

### 8.1 BIP-350 Bech32m 金鑰與救援金鑰檔編碼

SumiSeal V1 所有文字金鑰均採用 **BIP-350 Bech32m**（校驗常數 `0x2bc830a3`，字元表 `qpzry9x8gf2tvdw0s3jn54khce6mua7l`，以字串中**最後一個 `'1'`** 為 HRP 與資料區分隔符，解除 BIP-173 的 90 字元長度限制；嚴格拒絕大小寫混寫與非零殘餘 padding 位元）：

| 金鑰種類 | 原始位元組長度 | Bech32m HRP（小寫規範值） | 標準文字輸出格式與總字元數 |
| :--- | :---: | :--- | :--- |
| **後量子混合公鑰** | `1,216 B`<br>(`pk_M 1184B \|\| pk_X 32B`) | `"sumi1pq"` | 全小寫 **`sumi1pq1...`**（共 **`1,960`** 字元） |
| **後量子混合私鑰** | `32 B`<br>(X-Wing 根種子) | `"sumi-secret-key-pq-"` | 全大寫 **`SUMI-SECRET-KEY-PQ-1...`**（共 **`78`** 字元） |
| **救援金鑰（`.sumikey`）** | `32 B`<br>(256-bit CSPRNG 對稱金鑰) | `"sumi-key-"` | 全大寫 **`SUMI-KEY-1...`**（共 **`68`** 字元） |

- **金鑰檔（Keyfile）文字格式**：UTF-8 純文字檔（LF 或 CRLF 換行皆可），允許空行與以 `#` 開頭之註解行；移除註解與前後空白後，整份檔案**必須恰好包含唯一一行合法 Bech32m 金鑰字串**（0 行或多於 1 行一律拒絕）。

### 8.2 `sumi1pq1` 公鑰指紋（Public Key Fingerprint）

- **計算公式**：對解碼後之 `1,216 B` 原始公鑰位元組 `pk` 計算：
  `fp_bytes = SHA-256(ASCII("sumi-v1/pq-fingerprint\x00") || pk)`（`32 B`）。
- **完整十六進位表示**：64 字元小寫 hex（256-bit）。
- **人類核對短顯示格式**：取前 `16 B`（128-bit）格式化為 8 組以連字號分隔之 4 字元小寫十六進位區塊：`xxxx-xxxx-xxxx-xxxx-xxxx-xxxx-xxxx-xxxx`。

### 8.3 6 詞通行片語與密碼熵值下限（`< 40 bits` 硬性攔截）

- **6 詞隨機通行片語產生器**：內建 `7,776`（$6^5$）個不重複、易讀英文小寫單字詞表，以 `crypto.getRandomValues` 搭配拒絕抽樣（Rejection Sampling，`limit = 62,208`，零模數偏差）獨立抽取 6 詞並以連字號 `-` 串接，理論熵值為 $6 \times \log_2(7776) \approx \mathbf{77.55\text{ bits}}$。
- **弱密碼硬性攔截**：加密 API 內建保守熵值估計器（`estimatePasswordEntropy` / `assertPasswordStrength`），扣除常見弱密碼字典、鍵盤連續序列、重複字元與重複單字後，凡估計熵值 **`< 40 bits` 必須於加密前硬性拋錯拒絕**。解密端不套用熵值攔截，確保任何既有合法檔案皆可嘗試解密。
