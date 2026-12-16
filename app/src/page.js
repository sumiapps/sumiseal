import { readFileSync } from 'node:fs'
import { languages, names, home, origin } from './words.js'
import { family } from './family.js'
import { techMeta, techBody } from './technology.js'

// public changelog copy lives in changelog.json so the text is easy to swap.
const signing = JSON.parse(readFileSync(new URL('../signing.json', import.meta.url), 'utf8'))
const signingPub = signing.keyKind==='test'?signing.testPublicKey:signing.prodPublicKey
// prod builds show the production key ID (language-neutral) under the public key; test builds keep the TEST key label.
const prodKeyIdLine = signing.keyKind==='prod' ? `<p class="verify-keyid" data-testid="prod-key-id">minisign key ID <code>${signing.prodKeyId}</code></p>` : ''
export const changelog = JSON.parse(readFileSync(new URL('./changelog.json', import.meta.url), 'utf8'))
const changelogCopy = lang => changelog[copyKey(lang)]

export const copy = JSON.parse(readFileSync(new URL('./meta_copy.json', import.meta.url), 'utf8'))
export const copyKey = lang => lang.toLowerCase().replace('-', '_')
export const hreflang = {'zh-TW':'zh-Hant-TW',en:'en',ja:'ja','zh-CN':'zh-Hans-CN',ko:'ko-KR'}
export const ogLocale = {'zh-TW':'zh_TW',en:'en_US',ja:'ja_JP','zh-CN':'zh_CN',ko:'ko_KR'}
export const ogImage = origin + '/og-sumiseal.png'
const esc = s => String(s).replace(/&/g,'&amp;').replace(/"/g,'&quot;').replace(/</g,'&lt;').replace(/>/g,'&gt;')

// <title> + description + canonical/hreflang + Open Graph + Twitter card. 404 pages get no
// canonical/hreflang/og:url and always carry noindex, nofollow.
export function seo(lang,route) {
  const page = route==='decrypt/'?'decrypt':route==='privacy/'?'privacy':route==='changelog/'?'changelog':route==='technology/'?'technology':route==='404.html'?'404':'home'
  const c = copy[copyKey(lang)], tech = page==='technology'?techMeta(lang):null, {t,d} = tech ?? (page==='changelog'?changelogCopy(lang):c[page]), od = (tech?tech.od:page==='changelog'?undefined:c[page].od) ?? d, missing = page==='404'
  const title = 'SumiSeal | '+t
  const path = page==='home'||missing?'':route
  const url = origin+home(lang)+path
  const meta = (k,v,attr='property') => `<meta ${attr}="${k}" content="${esc(v)}">`
  return [`<title>${esc(title)}</title>`, meta('description',d,'name'),
    ...(missing?['<meta name="robots" content="noindex, nofollow">']:[`<link rel="canonical" href="${url}">`,
      ...languages.map(l=>`<link rel="alternate" hreflang="${hreflang[l]}" href="${origin+home(l)+path}">`),
      `<link rel="alternate" hreflang="x-default" href="${origin+home('en')+path}">`]),
    meta('og:type','website'), meta('og:site_name','SumiSeal'), ...(missing?[]:[meta('og:url',url)]),
    meta('og:title',title), meta('og:description',od), meta('og:image',ogImage),
    meta('og:image:width','1200'), meta('og:image:height','630'), meta('og:image:alt',c.ogAlt),
    meta('og:locale',ogLocale[lang]), meta('twitter:card','summary_large_image','name'),
    meta('twitter:site','@sumiapps','name'), meta('twitter:title',title,'name'),
    meta('twitter:description',od,'name'), meta('twitter:image',ogImage,'name')].join('\n')
}

const id = name => `id="${name}" data-testid="${name}"`
const icon = name => `<span data-icon="${name}" aria-hidden="true"></span>`
const button = (name,label,attrs='') => `<button ${id(name)} ${attrs}>${label}</button>`
const input = (name,type='text',attrs='') => `<input ${id(name)} type="${type}" autocomplete="off" spellcheck="false" autocapitalize="off" ${attrs}>`
const segment = (name,options,active) => `<div class="seg">${options.map(([key,label])=>
  `<label>${input(key,'radio',`name="${name}" ${key===active?'checked':''}`)}${label}</label>`).join('')}</div>`
const feature = (name,label,attrs='') => `<label>${label}${input(name,'file',attrs)}</label>`
const eye = '<svg class="art-layer" width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><path d="M2 12Q12 -3 22 12Q12 27 2 12Z"/><circle cx="12" cy="12" r="3"/></svg>'
const dice = '<svg class="art-layer" width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" aria-hidden="true"><rect x="3" y="3" width="18" height="18" rx="4"/><path stroke-linecap="round" stroke-width="3" d="M8 8h0m8 0h0m-4 4h0m-4 4h0m8 0h0"/></svg>'

function settings(t,open) {
  if(open) return `<p id="detected" data-testid="detected-mode">${t.inspect}</p>
    <label id="pw" hidden>${t.password}${input('decrypt-password-input','password')}</label>
    <div id="secret" class="stack" hidden><label>${t.secretInput}<textarea ${id('decrypt-secret-input')} autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="SUMI-SECRET-KEY-PQ-1…"></textarea></label>
    ${feature('decrypt-secret-file',t.secret)}</div><small id="or" hidden>${t.or}</small>
    <div id="rescue" hidden>${feature('decrypt-rescue-file',t.recovery)}</div>
    ${button('decrypt-submit-btn',icon('lock')+t.unlock,'class="primary" disabled')}`
  return `<fieldset><legend>${t.method}</legend>
    ${segment('method',[['mode-password',t.password],['mode-pq',t.pq]],'mode-password')}</fieldset>
    <div id="pw" class="stack">
      <div><div class="password-row">${input('password-input','password',`placeholder="${t.placeholder}" aria-label="${t.placeholder}" maxlength="1024"`)}
      ${button('reveal',eye,`class="ghost icon" aria-label="${t.show}" aria-pressed="false"`)}</div>
      <div class="meter"><progress id="strength-bar" value="0" max="78"></progress><small ${id('strength')}>${t.strength} · 0 bits</small></div>
      <small role="status" ${id('weak-reason')} hidden></small></div>
      ${button('generate-phrase',dice+t.generate)}
      <small id="remember" hidden>${t.remember}</small>
      <div id="copy-password-row" class="copy-password-row" hidden><button type="button" id="copy-password" aria-label="${t.copyPwLabel}">${t.copyPw}</button><span id="copy-status" class="copy-status" role="status" aria-live="polite"></span><small id="copy-note">${t.copyNote}</small></div>
      <label>Argon2id ${t.memory}<select ${id('kdf-profile')}><option value="standard">64 MiB · ${t.standard}</option><option value="desktop">256 MiB · ${t.desktop}</option></select></label>
    </div>
    <div id="pq" class="stack" hidden>
      <label>${t.recipient} (sumi1pq1)<textarea ${id('public-key-input')} autocomplete="off" spellcheck="false" autocapitalize="off" placeholder="sumi1pq1…" rows="3"></textarea></label>
      ${button('generate-keypair',t.keygen)}
      <small>${t.keyNote}</small><code ${id('fingerprint')} hidden></code>
      <label class="check">${input('add-rescue','checkbox')}${t.rescue}</label><small>${t.rescueNote}</small>
    </div>
    ${button('encrypt-btn',icon('lock')+t.start,'class="primary" disabled')}`
}

function cards(t,open) {
  if(open) return `<section class="panel" ${id('decrypt-results')} hidden><h2>${t.verified}</h2><p>${t.trust}</p><div ${id('decrypt-file-list')}></div></section>`
  return `<div class="stack" id="cards" hidden>
    <section class="panel stack" ${id('key-card')}>
      <h2><span class="meta">01</span> ${t.keyCard}</h2><p>${t.separate}</p>
      <div id="fpBox" hidden><span>${t.finger}</span> <code ${id('key-fingerprint')}></code><p>${t.keyNote}</p></div>
      <div class="row"><label class="grow"><span id="challenge"></span>${input('key-verify','password')}</label>
        ${button('key-verify-btn',t.verify,'class="primary" disabled')}</div>
      <div class="row" id="keys" hidden>
        ${button('key-download',t.saveKey,'class="primary" hidden disabled')}
        ${button('rescue-download',t.saveRescue,'class="primary" hidden disabled')}
        ${button('public-download',t.savePublic,'hidden disabled')}
      </div>
      <div id="imports" hidden><p>${t.reimport}</p><div class="row">
        ${feature('verify-secret',t.secret,'disabled')}${feature('verify-rescue',t.recovery,'disabled')}
      </div></div>
      <strong id="verified" role="status" hidden>${t.verified}</strong>
    </section>
    <section class="panel stack" ${id('ciphertext-card')}>
      <h2><span class="meta">02</span> ${t.cipherCard}</h2>
      <code id="summary"></code><p>${t.channels}</p>
      ${button('ciphertext-download',icon('download')+t.saveCipher,'class="solid" disabled')}
    </section></div>`
}

function workspace(t,open,hash,base) {
  return `<div class="intro"><div><span class="eyebrow">SUMISEAL</span>
    <h1>${open?t.openTitle:t.title}</h1><p>${open?t.openSub:t.subtitle}</p></div>
    <fieldset id="action"><legend class="sr">${t.mode}</legend>
    ${segment('action',[['mode-encrypt',t.encrypt],['mode-decrypt',t.decrypt]],open?'mode-decrypt':'mode-encrypt')}</fieldset></div>
    <div class="workspace">
    <aside class="controls">
      <div class="local">${icon('lock')}${t.local}</div>
      <fieldset class="stack" id="settings">${settings(t,open)}</fieldset>
      <small id="capacity"></small>
      ${button('reset',icon('reset')+t.reset,'hidden')}
    </aside>
    <div id="stage" class="empty">
      ${input(open?'decrypt-file-input':'file-input','file',open?'accept=".senc" hidden':'multiple hidden')}
      ${open?'':input('folder-input','file','multiple webkitdirectory hidden')}
      <div id="drop">
        ${open?`<div class="packet art-layer">${icon('file')}<code>.senc</code></div>`:
        `<canvas id="art" data-art class="art-layer" aria-hidden="true" data-testid="hero-canvas" width="1200" height="420"></canvas>
        <small class="caption">${t.sample}</small>`}
        <h2>${open?t.dropOne:t.drop}</h2>
        <div class="row centered">${button('choose',icon('upload')+t.choose,'class="primary"')}${open?'':button('folder',t.folder)}</div>
        <p class="hint">${open?'Sumi Open Container v1':t.batch}</p>
      </div>
      <div class="panel queue" id="queue" hidden><div class="row"><h2>${t.files}</h2><small id="queue-state">${t.waiting}</small>
        ${button('add',t.add,open?'hidden':'')}</div><div id="list"></div></div>
      ${cards(t,open)}
      <div id="status" class="panel" hidden><div class="row"><span id="phase" role="status"></span>
        ${button('cancel',t.cancel,'class="push"')}</div><progress ${id('progress')} max="100" value="0"></progress></div>
      <div id="error" class="banner error" data-testid="${open?'decrypt':'encrypt'}-error" role="alert" hidden></div>
    </div></div>
    <div class="read">
    <section id="how"><h2>${t.how}</h2><p>${open?t.guideDecrypt:t.guide}</p><p>${t.keyNote}</p><p>${t.channels}</p><p><a href="${base}technology/" data-testid="tech-link">${t.techLink}</a></p></section>
    <section id="faq"><h2>${t.faq}</h2><details><summary>${t.question}</summary><p>${t.separate} ${t.rescueNote}</p></details>
    <details><summary>${t.question2}</summary><p>${t.trust}</p></details></section>
    <section id="offline"><a class="solid" data-testid="offline-download" href="/sumi-decryptor-v1.html" download>${icon('download')}${t.offline}</a>
    <p>${t.warning}</p><code data-testid="offline-sha256">SHA-256 · ${hash}</code>
    <pre>shasum -a 256 sumi-decryptor-v1.html
sha256sum sumi-decryptor-v1.html</pre><div class="verify" data-testid="offline-verify"><h3>${t.verifyTitle}</h3><p>${t.verifyIntro}</p>${signing.keyKind==='test'?`<p class="verify-test" data-testid="test-key-label"><strong>${t.verifyTestKey}</strong></p>`:''}<p>${t.verifyPub}</p><code class="verify-pub" data-testid="minisign-pubkey">${signingPub}</code>${prodKeyIdLine}<p><a href="/minisign.pub" download>${t.verifyPubFile} minisign.pub</a> · <a href="/sumi-decryptor-v1.html.minisig2" download>${t.verifySigFile} sumi-decryptor-v1.html.minisig2</a></p><p>${t.verifyInstall}</p><ul><li>${t.verifyMac}</li><li>${t.verifyWin}</li><li>${t.verifyLinux}</li></ul><p data-testid="minisign-version">${t.verifyVersion}</p><pre>minisign -v</pre><p>${t.verifySteps}</p><pre>minisign -V -m sumi-decryptor-v1.html -x sumi-decryptor-v1.html.minisig2 -p minisign.pub</pre><p>${t.verifySha}</p></div></section></div>`
}

function changelogBody(lang) {
  const c=changelogCopy(lang), id=copyKey(lang).replace('_','-')
  const list=items=>'<ul>'+items.map(x=>'<li>'+esc(x)+'</li>').join('')+'</ul>'
  return '<div class="eyebrow">SUMISEAL　/　CHANGELOG</div>\n<h1>'+esc(c.h1)+'</h1>\n<p class="cl-lead">'+esc(c.lead)+'</p>\n'
    +c.releases.map((r,i)=>{const k=(i===0?'cur':'prev')+'-'+id;return '<section class="cl-release'+(i===0?' cl-current':'')+'" aria-labelledby="cl-'+k+'">\n<div class="cl-head"><h2 id="cl-'+k+'">'+esc(r.v)+'</h2>'+(i===0?'<span class="cl-tag">'+esc(c.current)+'</span>':'')+'</div>\n'+list(r.items)+'\n</section>'}).join('\n')
    +'\n<section class="cl-upcoming" aria-labelledby="cl-up-'+id+'">\n<h2 id="cl-up-'+id+'">'+esc(c.upcomingTitle)+'</h2>\n'+list(c.upcoming)+'\n<p class="cl-note">'+esc(c.note)+'</p>\n</section>'
}

export function render(lang,t,route,hash) {
  const fam=family(lang)
  const base=home(lang), open=route==='decrypt/', missing=route==='404.html', privacy=route==='privacy/', log=route==='changelog/', tech=route==='technology/'
  const title=missing?t.missing:privacy?t.privacy:open?t.openTitle:t.title
  const links=languages.map((l,i)=>`<li><a lang="${l}" ${l===lang?'aria-current="page"':''} href="${home(l)+(missing?'':route)}">${names[i]}</a></li>`).join('')
  const column=(title,items)=>`<div class="sumi-foot-col"><p class="sumi-foot-col-title">${title}</p><ul class="sumi-foot-list">${items}</ul></div>`
  const link=(path,text)=>`<li><a href="${base+path}">${text}</a></li>`
  const messages=['nav','short','hubBack','dark','light','strength','weak','invalid','failed','cap','limit','verifyTitle','verifyIntro','verifyPub','verifyPubFile','verifySigFile','copyPw','copyPwLabel','copied','copyFail','copyNote',...(signing.keyKind==='test'?['verifyTestKey']:[]),'verifyInstall','verifyMac','verifyWin','verifyLinux','verifyVersion','verifySteps','verifySha','limitMany','limitManyMobile','limitOne','limitOneMobile','limitBigInside','limitCount','limitPackedMany','limitPackedManyMobile','limitOneDecrypt','limitOneDecryptMobile','guideDecrypt','blocked','stream','mobileKdf','large','crash','password','secret','recovery','or','confirmPw','confirmFp','badKey','savePlain','remove','prepare','working','inspect','waiting','writing','done','verified']
  return `<!doctype html>
<html lang="${lang}" data-theme="dark"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#08090B">
${seo(lang,route)}
<link rel="icon" href="/_brand/favicon.svg">
${(log?['shared/tokens','shared/layout','shared/components','site-v3','shared/footer','shared/changelog']:['shared/tokens','shared/layout','shared/components','site-v3','shared/footer']).map(path=>`<link rel="stylesheet" href="/${path}.css">`).join('\n')}
<script src="/shared/chrome.js"></script><script src="/client.js" defer></script></head>
<body data-base="${base}" data-open="${open}">
<template id="words">${messages.map(k=>`<span data-word="${k}">${t[k]}</span>`).join('')}</template>
<main class="wrap${log?' content-page changelog-page':''}">${log?changelogBody(lang):tech?techBody(lang,base):missing || privacy?`<div class="content-page"><div class="eyebrow">SUMISEAL · ${missing?'404':'V1'}</div>
<h1>${title}</h1>${privacy?`<p>${t.data}</p><p>${t.residue}</p><h2>${t.method}</h2>
<p>AES-256-GCM · Argon2id · X-Wing (ML-KEM-768 + X25519)</p>
<p>@noble/post-quantum 0.8.0 · hash-wasm 4.13.0 — ${t.audit}</p><p>${t.trust}</p><p>${t.warning}</p><code data-testid="offline-sha256">SHA-256 · ${hash}</code><div class="verify" data-testid="offline-verify"><h3>${t.verifyTitle}</h3><p>${t.verifyIntro}</p>${signing.keyKind==='test'?`<p class="verify-test" data-testid="test-key-label"><strong>${t.verifyTestKey}</strong></p>`:''}<p>${t.verifyPub}</p><code class="verify-pub" data-testid="minisign-pubkey">${signingPub}</code>${prodKeyIdLine}<p><a href="/minisign.pub" download>${t.verifyPubFile} minisign.pub</a> · <a href="/sumi-decryptor-v1.html.minisig2" download>${t.verifySigFile} sumi-decryptor-v1.html.minisig2</a></p><p>${t.verifyInstall}</p><ul><li>${t.verifyMac}</li><li>${t.verifyWin}</li><li>${t.verifyLinux}</li></ul><p data-testid="minisign-version">${t.verifyVersion}</p><pre>minisign -v</pre><p>${t.verifySteps}</p><pre>minisign -V -m sumi-decryptor-v1.html -x sumi-decryptor-v1.html.minisig2 -p minisign.pub</pre><p>${t.verifySha}</p></div>`:''}<a href="${base}">${t.back}</a></div>`:workspace(t,open,hash,base)}</main>
<footer class="sumi-foot" data-sumi-footer="v3"><div class="wrap sumi-foot-wrap">
<div class="sumi-foot-top"><div class="sumi-foot-brand">
<div class="sumi-foot-brand-row"><a class="brand" href="${base}"><span class="sumi-lockup" aria-hidden="true"></span></a></div>
<p class="sumi-foot-tagline">${t.local}</p><p class="sumi-foot-free">${t.brand}</p><p class="sumi-foot-free">${t.crypto1}</p><p class="sumi-foot-free">${t.crypto2}</p><p class="sumi-foot-free">${t.crypto3}</p><p class="sumi-foot-tech"><a href="${base}technology/" data-testid="footer-tech-link">${t.techNav}</a></p></div>
<div class="sumi-foot-nav has-contact" role="navigation" aria-label="SumiSeal">
${column(t.language,links)}${column('SumiSeal',link('',t.encrypt)+link('decrypt/',t.decrypt))}
${column(t.how,link('#how',t.how)+link('#faq',t.faq)+link('#offline',t.offline))}
${column(t.privacy,link('privacy/',t.privacy))}${column(t.contact,'<li><a href="https://x.com/sumiapps" target="_blank" rel="noopener noreferrer"><svg class="sumi-x-icon" viewBox="0 0 24 24" width="13" height="13" fill="currentColor" aria-hidden="true"><path d="M18.244 2.25h3.308l-7.227 8.26 8.502 11.24H16.17l-5.214-6.817L4.99 21.75H1.68l7.73-8.835L1.254 2.25H8.08l4.713 6.231zm-1.161 17.52h1.833L7.084 4.126H5.117z"/></svg><span>@sumiapps</span></a></li>')}</div></div>
<div class="sumi-foot-services family"><section class="sumi-services" aria-labelledby="sumi-family-services-title"><div class="sumi-services-head">
<p class="sumi-services-title" id="sumi-family-services-title"><span class="sumi-mark" aria-hidden="true"></span><span class="sumi-services-title-text">${t.family}</span></p><a class="sumi-services-all" href="${fam.all}"><span class="sumi-services-all-name">${t.allApps}</span><span class="sumi-services-all-host">sumiapps.com</span><span class="sumi-services-all-arrow" aria-hidden="true">→</span></a></div>
<ul class="sumi-services-list">${fam.items.map(f=>`<li><a href="${f.href}" data-service="${f.id}"${f.current?' aria-current="page"':''}><span class="sumi-services-name">${f.name}</span><span class="sumi-services-desc">${f.desc}</span></a></li>`).join('')}</ul></section></div>
<div class="sumi-foot-bottom"><small class="sumi-foot-copy">© 2026 Sumiapps</small>
<span class="sumi-foot-right"><span class="sumi-foot-meta" id="footer-offline-status" role="status"></span><a class="sumi-foot-version" href="${base}changelog/" aria-label="v1.1.0 · ${changelogCopy(lang).versionTitle}" title="${changelogCopy(lang).versionTitle}">v1.1.0</a></span></div></div></footer>
<dialog><h3>${t.lost}</h3><div class="row">${button('stay',t.cancel)}${button('leave',t.leave,'class="primary"')}</div></dialog>
</body></html>`
}
