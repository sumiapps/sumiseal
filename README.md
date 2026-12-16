# SumiSeal

SumiSeal seals files locally, in your browser. It encrypts one or more files or folders into a single `.senc` file and decrypts them again. The work happens on your own device, and files are not uploaded.

There are two ways to seal a file:

- **Public-key mode (post-quantum).** The recipient's key is wrapped with the post-quantum hybrid KEM **X-Wing** (ML-KEM-768 + X25519) inside **HPKE** (RFC 9180). An optional random rescue key file (`.sumikey`) can be added as a second way to open the file.
- **Password mode.** The key is derived from a password with **Argon2id**.

The contents are encrypted with AES-256-GCM in 64 KiB chunks. The header is authenticated, and file names and folder structure are kept inside the encrypted stream. The full format is in [`spec/SENC_V1_SPEC.md`](spec/SENC_V1_SPEC.md) (written in 正體中文).

There is also a single-file **offline decryptor**, `sumi-decryptor-v1.html`. You can save it and open it with no network connection to decrypt `.senc` files. It is signed with minisign 2.0 (SLH-DSA).

> **Status.** SumiSeal has **not yet been third-party audited**. Two of the libraries it uses have no independent audit either: `@noble/post-quantum` (self-audited by its author) and `hash-wasm` (no published audit). Like any encryption tool, SumiSeal cannot protect you if your password or key is weak, lost, or stolen, or if your device is compromised.

## Repository layout

| Path | What it is |
|---|---|
| `core/` | The `.senc` format: streaming encryption, header, HPKE / X-Wing, Argon2id, TAR packing, key encoding, password-strength check |
| `cli/` | Reference command-line tool (`sumiseal keygen / encrypt / decrypt / inspect / verify-vectors`) |
| `app/` | The website: `build.mjs`, a local server (`serve.mjs`), signing config (`signing.json`) and sources (`src/`) |
| `offline-decryptor/` | Sources and build script for the single-file offline decryptor |
| `prod_signing/` | The published offline decryptor, its minisign 2.0 signature (`.minisig2`) and the public key (`minisign.pub`) |
| `tools/` | Signature check used by the build, and a TAR overhead calculator |
| `tests/` | Unit tests (`node --test`) and browser end-to-end scripts (`tests/e2e/`, need Playwright + Chromium) |
| `spec/` | `.senc` v1 format specification |

## Build it yourself

You need Node.js (tested with Node.js 24) and npm. The production site build also needs **minisign 2.0 or later** on your `PATH` (`minisign` or `minisign2`), or its path in `SUMISEAL_MINISIGN2`.

```sh
npm ci
npm run build:decryptor
```

`build:decryptor` writes `offline-decryptor/sumi-decryptor-v1.html` and prints its size and SHA-256. The build is deterministic, so the SHA-256 should be the published value:

```
e950a608681a238a4fc74a3a13000632af41251a9abb08dbd6be8bbf1fc97b9c
```

Build the site (production):

```sh
npm run build:app -- --minisig2 prod_signing/sumi-decryptor-v1.html.minisig2
```

This writes `app/dist/`: 35 HTML pages in 5 languages, `client.js`, `worker.js`, the offline decryptor, its `.minisig2`, `minisign.pub` and a `.sha256` file. **A production build never signs anything.** It rebuilds the decryptor, then uses minisign 2.0 to verify the published `.minisig2` against the public key in `app/signing.json` and against the exact file it just built. If the decryptor you built differs by even one byte, the signature does not verify and the build fails and deletes `app/dist/`. `npm run serve` serves `app/dist/` at http://127.0.0.1:4173.

Run the tests:

```sh
npm test
```

Run `npm test` **after** `build:app` to run the full suite (several tests check files under `app/dist/`; the Playwright browser tests are skipped when `app/dist/` has not been built). Chromium must be installed for Playwright (`npx playwright install chromium`). The browser end-to-end scripts run with `npm run e2e` and write screenshots and results to `evidence/`, which is gitignored.

`npm run build:preview` is for preview deployments. It needs `keyKind: "test"` in `app/signing.json` and your own minisign 2.0 test secret key, given in `SUMISEAL_MINISIGN_SECRET`. Most people do not need it.

## Verify the offline decryptor

Get `sumi-decryptor-v1.html`, `sumi-decryptor-v1.html.minisig2` and `minisign.pub` (in this repo they are in `prod_signing/`). Put them in one folder.

**1. Check the SHA-256.** It must be `e950a608681a238a4fc74a3a13000632af41251a9abb08dbd6be8bbf1fc97b9c`.

```sh
sha256sum sumi-decryptor-v1.html                     # Linux
shasum -a 256 sumi-decryptor-v1.html                 # macOS
certutil -hashfile sumi-decryptor-v1.html SHA256     # Windows
```

**2. Check the minisign 2.0 signature.** The key ID is `449356555BFAB179`. Verifying needs minisign **2.0 or later**, because minisign 0.12 and earlier cannot verify SLH-DSA signatures.

```sh
minisign -V -m sumi-decryptor-v1.html -x sumi-decryptor-v1.html.minisig2 -p minisign.pub
```

The public key is:

```
untrusted comment: minisign2 public key 449356555BFAB179
U0x5sfpbVVaTRL24QevQYiupGIbA54Zo/V7kbC40eUSdE+zJJu3Sg30W
```

Compare it with the key shown on the SumiSeal website and in other channels you trust, not only with this repository. The signing private key is not stored on the website or any server.

## Contributing and security reports

Bug reports are welcome via GitHub issues. Pull requests are not accepted at this time.

Security issues must be reported privately through GitHub private vulnerability reporting only — see [`SECURITY.md`](SECURITY.md). Never post security details or private data in a public issue.

## License

- Source code: **GNU Affero General Public License v3.0 only** (`AGPL-3.0-only`). See [`LICENSE`](LICENSE).
- The Sumiapps and SumiSeal names, logos, wordmark, images and website copy are **not** under the AGPL. They are © 2026 Sumiapps, all rights reserved. See [`BRAND.md`](BRAND.md) for the exact files and what forks must change.
- `spec/SENC_V1_SPEC.md` carries its own CC0 1.0 dedication.
- Third-party license texts for bundled libraries are in [`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md).

---

## 正體中文

SumiSeal 在你的瀏覽器中於本機加密檔案：將一個或多個檔案、資料夾加密成單一 `.senc` 檔，再解密還原。整個過程在你的裝置上進行，檔案不會上傳。

- **公鑰模式（後量子）**：以後量子混合金鑰封裝 **X-Wing**（ML-KEM-768 + X25519）搭配 **HPKE**（RFC 9180）封裝收件者金鑰；可另加隨機救援金鑰檔（`.sumikey`）。
- **密碼模式**：以 **Argon2id** 由密碼推導金鑰。
- 內容以 AES-256-GCM、每塊 64 KiB 串流加密。格式規格見 `spec/SENC_V1_SPEC.md`。

SumiSeal **尚未經第三方審計**。

**自行建置**：`npm ci`，接著 `npm run build:decryptor`（應得到 SHA-256 `e950a608…b97c`），再執行 `npm run build:app -- --minisig2 prod_signing/sumi-decryptor-v1.html.minisig2`（需要 minisign 2.0 以上）。正式建置不會簽章，只會用公鑰驗證已發布的 `.minisig2` 與剛建好的檔案是否相符，不符就失敗。最後執行 `npm test`。

**驗證離線解密器**：先用 `sha256sum`（macOS 用 `shasum -a 256`，Windows 用 `certutil -hashfile … SHA256`）確認 SHA-256 為 `e950a608681a238a4fc74a3a13000632af41251a9abb08dbd6be8bbf1fc97b9c`，再用 minisign 2.0 以上執行 `minisign -V -m sumi-decryptor-v1.html -x sumi-decryptor-v1.html.minisig2 -p minisign.pub`，金鑰 ID 為 `449356555BFAB179`。簽章私鑰不存放在網站或伺服器上。

**參與方式**：歡迎透過 issue 回報錯誤；目前不接受 pull request。安全性問題僅透過 GitHub 私密漏洞回報（見 `SECURITY.md`），切勿在公開 issue 貼出安全細節或私密資料。

**授權**：程式碼採 AGPL-3.0-only。Sumiapps 與 SumiSeal 名稱、標誌、圖像與網站文案不在 AGPL 授權範圍內，© 2026 Sumiapps，保留一切權利，詳見 `BRAND.md`。
