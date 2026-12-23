# SendLab · 送件匣

An experimental, privacy-conscious file transfer web app designed to run on ChatGPT Sites using Cloudflare Workers, D1 and R2. Inspired by Firefox Send, with a focus on accessibility and predictable hosting costs.

[繁體中文說明](#繁體中文說明) | [Live demo](https://send-lab.gladagave512.chatgpt.site/)

This is an independently implemented test project, not an official Mozilla, OpenAI or Cloudflare product. Do not use it as the only copy of important files.

## Features

- Anonymous uploads: no account or invitation code required.
- English and Traditional Chinese interface, selected automatically from the browser language; unsupported languages fall back to English. A user-selected language is remembered in a first-party preference cookie.
- AES-256-GCM client-side encryption of filenames and file contents, with an optional download password.
- Separate random download and deletion links. The key material in each download link's URL fragment is not sent to the application server.
- 1-hour, 24-hour or 7-day expiry; 1, 5 or 10 downloads per transfer.
- No public directory, file listing or search of other users' transfers.
- A dedicated owner view on ChatGPT Sites for aggregate usage and removal of expired files.
- Keyboard-operable native HTML controls, explicit save action, visible focus, live progress announcements, dark mode and forced-colors support.

## Limits and hosting costs

| Limit | Default |
| --- | ---: |
| Maximum plaintext file size | 25 MiB |
| Total reserved encrypted storage | 2 GiB |
| Concurrent retained transfers | 100 |
| Upload attempts reserved per UTC day | 40 |
| Maximum expiry | 7 days |

SendLab stores ciphertext in R2; D1 stores compact transfer metadata, hashed authorization proofs, deletion capabilities and daily counters. Atomic database triggers enforce storage and daily-upload limits. It uses no external scripts, analytics or separately requested UI assets.

Based on the [published ChatGPT Sites hosting rates](https://learn.chatgpt.com/docs/sites/usage-and-cost), an entire month at the 2 GiB file storage limit would use approximately **32.5 credits** (25 base + 7.5 storage), excluding database storage and traffic. Requests, rather than transferred bytes, are currently the published traffic billing unit. All Sites share the plan allowance. Public requests cannot be completely capped by application logic, so the 125-credit Plus allowance is **not a guaranteed hard billing cap**. Pricing may change.

## How to use

1. Select a file and choose expiry time and download count.
2. Optionally enter a download password (at least eight characters).
3. Confirm that you have permission to share the file, then encrypt and upload.
4. Send the recipient the complete download link, including its URL fragment. Send the password separately if used.
5. Keep the deletion link private. It allows permanent deletion without an account.

The recipient opens the link, enters the password if applicable, downloads the encrypted data, decrypts it in their browser and selects **Save file**.

## Technical and security notes

- Browser Web Crypto generates random key material and an AES-GCM IV. PBKDF2-SHA256 derives separate encryption and authorization-proof keys with 200,000 iterations and a random salt.
- A request with an incorrect proof does not consume a download. A permitted encrypted download response consumes one download, even if the connection later fails.
- The server sees encrypted object size, timestamps, remaining counts and authorization-related hashes, not plaintext file contents, names or the user-entered password.
- Expired or exhausted transfers are immediately inaccessible; physical cleanup occurs on subsequent uploads or an owner cleanup action. There is no guaranteed automatic physical purge when the service is idle.
- This project has not undergone an independent security audit. Hosted JavaScript, the browser, and the service operator are part of the trust model. It does not scan for malware. Do not transmit sensitive or important information or open untrusted files.
- The public repository contains no deployed credentials, account emails, hosting project IDs, test invite records, transfer data or logs. The database schema is a clean install; do not apply it as a replacement for an existing live database.

## Accessibility

The design follows the [Community-Access/accessibility-agents](https://github.com/Community-Access/accessibility-agents) accessibility-lead decision matrix and ARIA, keyboard, headings, forms, contrast and live-region review checklists, aiming at WCAG 2.2 AA.

The browser accessibility tree, keyboard skip link, required-field error focus and core upload/download API have been checked. Text and control contrast values were measured manually. NVDA, Windows Narrator, VoiceOver and TalkBack testing, automated accessibility scanner coverage and a full WCAG audit are still needed. This is not a claim of certified conformance.

Accessibility issues, security concerns, and reproducible bugs are welcome via [GitHub Issues](https://github.com/keyang556/SendLab/issues). For reports, please include the browser, screen reader/version, steps to reproduce, expected behavior and actual behavior. Never post live transfer URLs, passwords or sensitive files in public issues.

## Development

Requirements: Node.js 22.13+ (Node's built-in SQLite test API), Bash and a recent browser. No third-party runtime dependencies are required.

```sh
npm test
npm run build
npm run validate
```

The test suite uses an in-memory SQLite database and R2-compatible fixture. Tests cover anonymous upload, encrypted transfers, invalid proofs, quotas, expiry, delete permissions, page structure and JavaScript syntax. The generated Worker entry point is `dist/server/index.js`.

### Deploy via ChatGPT Sites

1. Create a new Site and obtain **your own** project ID.
2. Copy `.openai/hosting.example.json` to `.openai/hosting.json`, adding your own `project_id`. Keep this deployment-specific file out of Git.
3. Keep the D1 binding named `DB` and R2 binding named `BUCKET`; deploy the Worker and the clean `drizzle/0000_send.sql` migration using Sites' supported publishing workflow.
4. Optional: set the `OWNER_EMAIL` runtime secret to your own account email through the Site's environment settings. The owner view depends on ChatGPT Sites supplying verified identity headers, not on any email embedded in the source.
5. Review the private preview before making the upload page public. Test uploads, the download-link password, deletion, and your usage settings.

No personal account requirement is imposed on visitors when the Site is public.

### Independent Cloudflare Workers deployment (experimental)

Copy `wrangler.example.toml` to an ignored `wrangler.toml`. Provision your own D1 database and R2 bucket, fill in your own database ID and bucket name, apply the initial migration, and deploy with Wrangler. The main Worker source is compatible with the Workers runtime; this standalone hosting workflow has not been verified end-to-end.

**Important:** Leave `OWNER_EMAIL` unset on a standalone Worker. The owner UI and APIs depend on the trusted ChatGPT Sites authentication proxy. Plain client-supplied HTTP headers must never be considered authenticated identities. To enable administration independently, first implement a verified authentication gateway; otherwise only the public upload/download/delete flows are available. Plan a safe cleanup schedule before operating a standalone production site.

## 繁體中文說明

送件匣是受到 Firefox Send 啟發的實驗性檔案傳送網站，可部署於 ChatGPT Sites。介面提供英文與繁體中文，可依瀏覽器語言自動選擇，也能手動切換；未支援的語言預設英文。訪客不需要帳號或邀請碼即可上傳，檔名與內容在瀏覽器端加密。每個檔案有獨立的下載與刪除連結，可設定下載密碼、保存時間和下載次數。

預設單檔上限 25 MiB、總儲存 2 GiB、同時保留 100 筆、UTC 每日 40 筆上傳。這些限制有助於降低託管成本，但公開流量仍可能造成額外費用。

無障礙設計參考 Accessibility Agents 的 WCAG 2.2 AA 指引，包含原生控制項、鍵盤導覽及焦點、讀屏友善的進度提示與儲存操作。目前尚未完成 NVDA、TalkBack 等實機全面稽核，歡迎提供可重現的測試結果。

本專案尚未接受獨立資安稽核，不適合傳送敏感、重要或唯一備份的檔案。過期或下載次數用完即無法下載，實體檔案會在下次上傳或管理員執行清理時移除。

## License

This repository is distributed under the [GNU General Public License, version 2](LICENSE).
