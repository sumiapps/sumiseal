/**
 * Shared mobile policy for the website and the offline decryptor (U11.5).
 * Mobile = (touch OR coarse pointer) AND (width <= 820px OR height <= 520px).
 * Without matchMedia (e.g. inside a Worker or Node) this is never mobile.
 *
 * @param {{ navigator?: { maxTouchPoints?: number }, matchMedia?: (q: string) => { matches: boolean } }} [win]
 * @returns {boolean}
 */
export function isMobilePolicy(win = globalThis) {
  if (!win || typeof win.matchMedia !== 'function') return false;
  const mq = (q) => Boolean(win.matchMedia(q)?.matches);
  const touch = (Number(win.navigator?.maxTouchPoints) || 0) > 0 || mq('(pointer: coarse)');
  const compact = mq('(max-width: 820px)') || mq('(max-height: 520px)');
  return touch && compact;
}
