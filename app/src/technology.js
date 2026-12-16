import { readFileSync } from 'node:fs'

// /technology/ page. Five-locale source: app/src/technology_copy.json
// (zh-TW = final v1.0). A locale is "translated" only when
// every string has text for it; otherwise the page shows the zh-TW body with an English notice (preview only).
const doc = JSON.parse(readFileSync(new URL('./technology_copy.json', import.meta.url), 'utf8'))
export const techLanguages = ['zh-TW', 'en', 'ja', 'zh-CN', 'ko']
export const isTranslated = lang => doc.strings.every(s => typeof s.text[lang] === 'string' && s.text[lang].length > 0)
export const techByLang = lang => doc.strings.map(s => ({ key: s.key, where: s.where, href: s.href, text: s.text[isTranslated(lang) ? lang : 'zh-TW'] }))
export const techStrings = techByLang('zh-TW')
const esc = s => String(s).replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;')

// English placeholder (preview only) for a locale whose translation is not complete.
const PLACEHOLDER = {
  t: 'How SumiSeal encrypts files',
  d: 'How SumiSeal encrypts files on your device: password and post-quantum public-key modes, key files, the .senc format, the offline decryptor signature, and known limits. The full text is in Traditional Chinese for now.',
  note: 'This page is currently available in Traditional Chinese only. Other languages will follow.'
}
const lookup = lang => { const S = Object.fromEntries(techByLang(lang).map(s => [s.key, s])); return k => { if (!S[k]) throw Error('technology text missing: ' + k); return S[k].text } }
export function techMeta(lang) {
  if (lang !== 'zh-TW' && !isTranslated(lang)) return { t: PLACEHOLDER.t, d: PLACEHOLDER.d, od: PLACEHOLDER.d }
  const g = lookup(lang)
  return { t: g('tech.meta.title'), d: g('tech.meta.description'), od: g('tech.meta.ogDescription') }
}

const REF = 'class="tech-ref" target="_blank" rel="noopener noreferrer"'
const arrow = '<svg class="tf-arrow" width="28" height="14" viewBox="0 0 28 14" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true"><path d="M1 7h24M19 1l6 6-6 6"/></svg>'
const figures = {
  'tech.pq.fig': tx => '<figure class="tech-fig" data-testid="tech-fig-xwing"><div class="tf-flow" role="img" aria-label="' + tx('tech.pq.fig.caption') + '">'
    + '<div class="tf-col"><span class="tf-box">' + tx('tech.pq.fig.mlkem') + '</span><span class="tf-box">' + tx('tech.pq.fig.x25519') + '</span></div>'
    + arrow + '<span class="tf-box tf-accent">' + tx('tech.pq.fig.combine') + '</span>' + arrow + '<span class="tf-box">' + tx('tech.pq.fig.dek') + '</span></div>'
    + '<figcaption>' + tx('tech.pq.fig.caption') + '</figcaption></figure>',
  'tech.fmt.fig': tx => '<figure class="tech-fig" data-testid="tech-fig-senc"><div class="tf-bar" role="img" aria-label="' + tx('tech.fmt.fig.caption') + '">'
    + '<span class="tf-seg tf-h">' + tx('tech.fmt.fig.header') + '<small>SUMI 0x01</small></span>'
    + '<span class="tf-seg tf-s">' + tx('tech.fmt.fig.slots') + '<small>0x01 · 0x02 · 0x03</small></span>'
    + '<span class="tf-seg tf-m">' + tx('tech.fmt.fig.mac') + '<small>HMAC-SHA-256</small></span>'
    + '<span class="tf-seg tf-c">' + tx('tech.fmt.fig.chunk') + '<small>AES-256-GCM</small></span>'
    + '<span class="tf-seg tf-c">' + tx('tech.fmt.fig.chunk') + '<small>AES-256-GCM</small></span>'
    + '<span class="tf-seg tf-c tf-gap" aria-hidden="true">…</span>'
    + '<span class="tf-seg tf-f">' + tx('tech.fmt.fig.final') + '<small>AES-256-GCM</small></span></div>'
    + '<figcaption>' + tx('tech.fmt.fig.caption') + '</figcaption></figure>'
}

export function techBody(lang, base) {
  const translated = lang === 'zh-TW' || isTranslated(lang)
  const g = lookup(lang), tx = k => esc(g(k))
  const out = ['<div class="content-page tech-page"><div class="eyebrow">SUMISEAL · TECHNOLOGY</div>']
  out.push('<h1>' + tx('tech.h1') + '</h1>')
  if (!translated) out.push('<p class="tech-note" lang="en" data-testid="tech-placeholder">' + esc(PLACEHOLDER.note) + '</p>')
  out.push('<div' + (translated ? '' : ' lang="zh-Hant-TW"') + ' data-testid="tech-body"><p class="tech-lead">' + tx('tech.lead') + '</p>')
  let open = null, list = false, section = false
  const closeList = () => { if (list) { out.push('</ul>'); list = false } }
  const href = s => s.href.startsWith('/zh-tw/') ? base + s.href.slice('/zh-tw/'.length) : s.href
  const link = (s, text) => s.href.startsWith('https://') ? '<a ' + REF + ' href="' + esc(s.href) + '">' + text + '</a>' : '<a href="' + esc(href(s)) + '" data-testid="tech-verify-link">' + text + '</a>'
  for (const s of techByLang(lang)) {
    const k = s.key
    if (/^tech\.(meta|nav|h1|lead)\b/.test(k)) continue
    const fig = k.match(/^(tech\.[a-z]+\.fig)\./)
    if (fig) { if (open !== fig[1]) { closeList(); open = fig[1]; out.push(figures[fig[1]](tx)) } continue }
    open = null
    const last = k.split('.').pop(), kind = /^h2/.test(last) ? 'h' : /^h3/.test(last) ? 'h3' : /^li/.test(last) ? 'li' : 'p'
    const text = s.href ? link(s, tx(k)) : tx(k)
    if (kind === 'h') {
      closeList(); if (section) out.push('</section>')
      const sid = (s.where.match(/#([a-z-]+)/) || [])[1]
      out.push('<section id="' + sid + '" data-testid="tech-' + sid + '"><h2>' + text + '</h2>'); section = true
    } else if (kind === 'li') { if (!list) { out.push('<ul>'); list = true } out.push('<li>' + text + '</li>') }
    else { closeList(); out.push(kind === 'h3' ? '<h3>' + text + '</h3>' : '<p>' + text + '</p>') }
  }
  closeList(); if (section) out.push('</section>')
  out.push('</div></div>')
  return out.join('\n')
}
