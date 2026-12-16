# Tests

## Unit and integration tests (`npm test`)

Run `npm test` (which invokes `node --test tests/`).

- Several tests check files under `app/dist/`; run `npm run build:app -- --minisig2 prod_signing/sumi-decryptor-v1.html.minisig2` first to run the full suite (the Playwright browser tests for `app/dist/` skip automatically when `app/dist/` has not been built).
- Browser-based tests require Playwright and Chromium (`npx playwright install chromium`).

## Test vectors (`tests/vectors.json`)

All keys, passphrases, and outputs in `tests/vectors.json` (`secretKey`, `rescueKey`, etc.) are deterministic test-only values used for known-answer verification (`npm run vectors:verify`) and have never been used for real data.

## End-to-end browser scripts (`tests/e2e/`)

The scripts under `tests/e2e/` (`npm run e2e`) require Playwright and Chromium and write screenshots and run output to `evidence/`, which is gitignored.
