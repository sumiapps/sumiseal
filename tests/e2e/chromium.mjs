import { existsSync, readdirSync } from "node:fs";
import { createRequire } from "node:module";
import { homedir } from "node:os";
import { join } from "node:path";

const require = createRequire(import.meta.url);

export async function launchChromium() {
  const candidates = [
    process.env.PLAYWRIGHT_CORE,
    "playwright-core",
  ].filter(Boolean);
  for (const candidate of candidates) {
    let modulePath;
    try {
      modulePath = require.resolve(candidate);
    } catch (error) {
      if (error.code !== "MODULE_NOT_FOUND") throw error;
      continue;
    }

    const { chromium } = require(modulePath);
    const cache = join(homedir(), ".cache", "ms-playwright");
    const cached = (existsSync(cache) ? readdirSync(cache) : [])
      .filter((name) => /^chromium-\d+$/.test(name))
      .sort((a, b) => Number(b.split("-")[1]) - Number(a.split("-")[1]))
      .map((name) => join(cache, name, "chrome-linux64", "chrome"));
    const executablePath = process.env.CHROME_PATH ?? [
      chromium.executablePath(),
      ...cached,
      "/usr/bin/chromium",
      "/usr/bin/chromium-browser",
      "/usr/bin/google-chrome",
    ].find(existsSync);
    if (!executablePath) throw new Error("Chromium not found. Set CHROME_PATH.");
    return chromium.launch({ executablePath, headless: true, args: ["--no-sandbox"] });
  }
  throw new Error("playwright-core not found. Set PLAYWRIGHT_CORE.");
}
