# Security Policy

## Reporting a vulnerability

Report security issues **privately** through GitHub private vulnerability reporting:

- Open the **Security** tab of this repository and select **Report a vulnerability**, or go directly to:
  `https://github.com/sumiapps/sumiseal/security/advisories/new`

**Never report security issues through public GitHub issues, pull requests, or other public channels.** Do not publish working exploit code or vulnerability details before a fix is released.

There is no bug bounty program. We aim to acknowledge reports, though we cannot promise specific response times.

## Scope

This policy covers:

- Web application (`app/`)
- Reference CLI (`cli/`)
- Single-file offline decryptor (`offline-decryptor/`, `prod_signing/`)
- SENC v1 format and core cryptographic implementation (`core/`, `spec/SENC_V1_SPEC.md`)

## What to include in a report

- The affected component and version (or commit hash / decryptor SHA-256)
- Clear steps to reproduce the issue using throw-away test data
- Your assessment of the impact
- Any suggested fix or mitigation (optional)

Never include real user files, real passwords, or real private keys.

## Supported version

Only the latest published release is supported. For the single-file offline decryptor (`sumi-decryptor-v1.html`), the current official release is:

- SHA-256: `e950a608681a238a4fc74a3a13000632af41251a9abb08dbd6be8bbf1fc97b9c`
- minisign 2.0 key ID: `449356555BFAB179`

## Verifying the official offline decryptor

Put `sumi-decryptor-v1.html`, `sumi-decryptor-v1.html.minisig2`, and `minisign.pub` (available in `prod_signing/`) in the same directory.

1. Verify the SHA-256 equals `e950a608681a238a4fc74a3a13000632af41251a9abb08dbd6be8bbf1fc97b9c`:

```sh
sha256sum sumi-decryptor-v1.html                     # Linux
shasum -a 256 sumi-decryptor-v1.html                 # macOS
certutil -hashfile sumi-decryptor-v1.html SHA256     # Windows
```

2. Verify the minisign 2.0 (SLH-DSA) signature using minisign **2.0 or later** (key ID `449356555BFAB179`):

```sh
minisign -V -m sumi-decryptor-v1.html -x sumi-decryptor-v1.html.minisig2 -p minisign.pub
```

Expected public key (`minisign.pub`):

```
untrusted comment: minisign2 public key 449356555BFAB179
U0x5sfpbVVaTRL24QevQYiupGIbA54Zo/V7kbC40eUSdE+zJJu3Sg30W
```

Compare the public key against the SumiSeal website and other channels you trust. The signing private key is not stored on the website or any server.

## Audit status

This software has not been audited by a third party.

---

## 正體中文

**漏洞回報**：請一律透過 GitHub 私密漏洞回報（本倉庫 Security 分頁的「Report a vulnerability」，或 `https://github.com/sumiapps/sumiseal/security/advisories/new`）私下回報。**切勿透過公開 issue 回報安全性問題，也勿公開可利用的細節或任何真實私密資料。** 本專案未設漏洞獎金，我們會盡力確認收到回報，但不承諾特定回覆時間。

**範圍**：網頁應用（`app/`）、CLI（`cli/`）、單檔離線解密器（`offline-decryptor/`、`prod_signing/`）以及 SENC v1 格式與核心實作（`core/`、`spec/SENC_V1_SPEC.md`）。

**支援版本與驗證**：僅支援最新發布版本。目前官方離線解密器 SHA-256 為 `e950a608681a238a4fc74a3a13000632af41251a9abb08dbd6be8bbf1fc97b9c`，minisign 2.0 金鑰 ID 為 `449356555BFAB179`；請以 minisign 2.0 以上驗證 `.minisig2` 簽章與 `minisign.pub`。簽章私鑰不存放在網站或伺服器上。

本軟體尚未經第三方審計。
