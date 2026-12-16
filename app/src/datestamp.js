// Local calendar date as YYYYMMDD (building block for the YYYYMMDD-HHMMSS download names, e.g. sumisealed-20261215-181530.senc).
// Uses the user's local time zone, not UTC, so early-morning runs east of UTC get today's date.
export function localDateStamp(date = new Date()) {
  const pad = n => String(n).padStart(2, '0')
  return String(date.getFullYear()).padStart(4, '0') + pad(date.getMonth() + 1) + pad(date.getDate())
}

// local date and time as YYYYMMDD-HHMMSS (e.g. 20261215-181530), user's time zone.
export function localDateTimeStamp(date = new Date()) {
  const pad = n => String(n).padStart(2, '0')
  return localDateStamp(date) + '-' + pad(date.getHours()) + pad(date.getMinutes()) + pad(date.getSeconds())
}

// download name <prefix>-YYYYMMDD-HHMMSS<ext>. If this page session already handed out the same
// name in the same second, add -2, -3, ... BEFORE the extension, so the extension never changes.
// The names already handed out are kept in sessionStorage, so they survive the in-page "reset" (a reload)
// within the same tab session. If storage is unavailable, an in-memory set is used instead.
const STORE = 'sumiseal-download-names'
function loadUsed() {
  try { const v = JSON.parse(sessionStorage.getItem(STORE) || '[]'); return new Set(Array.isArray(v) ? v : []) } catch { return new Set() }
}
export function createNamer(now = () => new Date()) {
  const memory = new Set()
  return function nextName(prefix, ext) {
    const used = loadUsed()
    for (const n of memory) used.add(n)
    const base = prefix + '-' + localDateTimeStamp(now())
    let name = base + ext
    for (let n = 2; used.has(name); n++) name = base + '-' + n + ext
    memory.add(name)
    try { sessionStorage.setItem(STORE, JSON.stringify([...used, name])) } catch {}
    return name
  }
}
