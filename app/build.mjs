import { build } from 'esbuild'
import { cpSync, existsSync, mkdirSync, writeFileSync, readFileSync, readdirSync, rmSync } from 'node:fs'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { dirname, resolve } from 'node:path'
import { buildOfflineDecryptor } from '../offline-decryptor/build.mjs'
import { languages, words, home, origin } from './src/words.js'
import { render } from './src/page.js'
import { checkPublicKey, checkSignatureText, resolveMinisign2, SIGNATURE_FILE } from '../tools/minisign2.mjs'

// `node app/build.mjs` = production (indexable). `--preview` = preview deploy (noindex everywhere).
const preview = process.argv.includes('--preview')
const NOINDEX_META = '<meta name="robots" content="noindex, nofollow">'
const NOINDEX_HEADER = '  X-Robots-Tag: noindex, nofollow'
const ROBOTS_PROD = 'User-agent: *\nAllow: /\n\nSitemap: '+origin+'/sitemap.xml\n'
const ROBOTS_PREVIEW = 'User-agent: *\nDisallow: /\n'

const out = resolve(import.meta.dirname,'dist')
// prod guard (mirrors tools/sign_decryptor.mjs). Runs before app/dist is touched.
const failBuild = m => { console.error('BUILD FAILED: '+m); process.exit(1) }
let prodComplete = false
// minisign 2.0 SLH-DSA only. The minisign 0.12 flag/env are retired.
if (process.argv.includes('--minisig') || process.env.SUMISEAL_MINISIG) failBuild('--minisig / SUMISEAL_MINISIG (minisign 0.12 Ed25519) is retired. Use --minisig2 <path to '+SIGNATURE_FILE+'> (or SUMISEAL_MINISIG2).')
const minisig2 = process.argv.includes('--minisig2') ? process.argv[process.argv.indexOf('--minisig2')+1] ?? '' : undefined
if (!preview) {
  const signing = JSON.parse(readFileSync(resolve(import.meta.dirname,'signing.json'),'utf8'))
  if (signing.keyKind!=='prod') failBuild('prod guard: app/signing.json keyKind must be "prod" for a production build (it is "'+signing.keyKind+'"). Use --preview for a TEST-key build.')
  for (const k of ['prodPublicKey','testPublicKey']) { const e=checkPublicKey(signing[k]); if (e) failBuild('prod guard: app/signing.json '+k+': '+e) }
  if (signing.prodPublicKey===signing.testPublicKey) failBuild('prod guard: app/signing.json prodPublicKey equals the TEST public key')
  const sigPath = minisig2 ?? process.env.SUMISEAL_MINISIG2
  if (sigPath && existsSync(sigPath)) { const e=checkSignatureText(readFileSync(sigPath,'utf8')); if (e) failBuild(sigPath+': '+e) }
  try { resolveMinisign2() } catch (e) { failBuild(e.message) }
  // Any failure from here on (build error or signature step) removes app/dist, so no half-signed prod dist is left.
  process.on('exit', () => { if (!prodComplete) rmSync(out,{recursive:true,force:true}) })
}
rmSync(out,{recursive:true,force:true})
const offline = await buildOfflineDecryptor()
const save=(name,value)=>{
  const file=resolve(out,name)
  mkdirSync(dirname(file),{recursive:true})
  writeFileSync(file,value)
}
for (const asset of ['_brand','shared','_headers','_redirects','site-v3.css','og-sumiseal.png'])
  cpSync(resolve(import.meta.dirname,'src',asset),resolve(out,asset),{recursive:true})
cpSync(offline.outPath,resolve(out,'sumi-decryptor-v1.html'))
await build({absWorkingDir:import.meta.dirname,entryPoints:['src/client.js','src/worker.js'],
  outdir:out,bundle:true,minify:true,charset:'utf8',legalComments:'none',target:['chrome108','firefox111','safari16.4']})

if (preview) {
  const headers=readFileSync(resolve(out,'_headers'),'utf8')
  if(!headers.startsWith('/*\n')) throw Error('_headers must start with the /* block')
  writeFileSync(resolve(out,'_headers'),headers.replace('/*\n','/*\n'+NOINDEX_HEADER+'\n'))
}
writeFileSync(resolve(out,'robots.txt'),preview?ROBOTS_PREVIEW:ROBOTS_PROD)

// sitemap.xml: the 25 indexable prod pages (5 locales x home/decrypt/privacy/changelog/technology; no 404, no offline decryptor),
// each with the same 6 hreflang alternates as the page <head>. Same file in preview and prod; it lists prod URLs only.
// Preview robots.txt stays 'Disallow: /' without a Sitemap line.
{
  const esc=s=>s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/"/g,'&quot;')
  const alts=base=>[['zh-Hant-TW','zh-tw'],['en','en'],['ja','ja'],['zh-Hans-CN','zh-cn'],['ko-KR','ko'],['x-default','en']]
    .map(([hl,l])=>'    <xhtml:link rel="alternate" hreflang="'+hl+'" href="'+esc(origin+(l==='en'?'/':'/'+l+'/')+base)+'"/>').join('\n')
  let xml='<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">\n'
  let n=0
  for(const base of ['','decrypt/','privacy/','changelog/','technology/']) for(const lang of languages){
    xml+='  <url>\n    <loc>'+esc(origin+home(lang)+base)+'</loc>\n'+alts(base)+'\n  </url>\n'; n++
  }
  xml+='</urlset>\n'
  if(n!==25) throw Error('sitemap url count '+n)
  writeFileSync(resolve(out,'sitemap.xml'),xml)
}

for (const lang of languages) {
  const t=words(lang)
  const prefix=home(lang).slice(1)
  for(const route of ['','decrypt/','privacy/','changelog/','technology/','404.html']){
    let html=render(lang,t,route,offline.sha256)
    if(html.includes('undefined') || html.split('<p class="sumi-foot-free">'+t.brand+'</p>').length!==2) throw Error('Invalid page '+lang+route)
    if(preview && route!=='404.html') html=html.replace('<meta charset="utf-8">','<meta charset="utf-8">'+NOINDEX_META)
    save(prefix+(route==='404.html'?route:route+'index.html'),html)
    if(route==='privacy/') save(prefix+'privacy.html',html)
  }
}

// Allowed absolute URLs in HTML: SEO metadata pointing at our own origin, and plain
// navigation links to Sumi family sites. Nothing is fetched from them.
const familyLink=/<a\b([^>]*)\shref="https:\/\/(?:[a-z0-9-]+\.)?(?:sumiapps\.com|sumiscale\.com)\/[^"]*"/g
const own=origin.replace(/\./g,'\\.')
const seoLink=new RegExp('<link rel="(?:canonical|alternate)"(?: hreflang="[^"]+")? href="'+own+'/[^"]*">','g')
const seoMeta=new RegExp('<meta (?:property|name)="(?:og|twitter):[a-z:]+" content="'+own+'/[^"]*">','g')
const robotsMeta=/<meta name="robots"[^>]*>/g
const xLink=/<a href="https:\/\/x\.com\/sumiapps" target="_blank" rel="noopener noreferrer">/g
// plain reference links on /technology/ to library sources and standards (navigation only, nothing is fetched).
const techRef=/<a class="tech-ref" target="_blank" rel="noopener noreferrer" href="https:\/\/(?:github\.com|www\.rfc-editor\.org|doi\.org|datatracker\.ietf\.org|jedisct1\.github\.io|pubs\.opengroup\.org|www\.w3\.org)\/[^"]*">/g
// Family shared files (identical on seed/form/frame/redact/sumiscale). Never edited here; the build only verifies them byte for byte.
const FAMILY_SHARED={
 'shared/chrome.js':'91f2c9ca5433d1e5048df28a648b1087dd369f88b955a0f9599e8164a698c105',
 'shared/footer.css':'5413287353763c2ee31ff9f24dc2eb114dd22d94764665228962ffe2122bd958',
 'shared/components.css':'6003281c4544617268982584c08fca7fd6a6449b05a810b919046bf93709cb0b',
 'shared/layout.css':'893a0d3d964b0285285064de417844a0dff2571d6718ed9eb7a6ecdadeb78cc4',
 'shared/tokens.css':'64b9d1a11a981f2639cde916d334643c6a083fc1b4c38a5ba0dbdf11eb80fdf7'
}
for(const [file,hash] of Object.entries(FAMILY_SHARED))
  if(createHash('sha256').update(readFileSync(resolve(out,file))).digest('hex')!==hash) throw Error('Family shared file differs from the family version: '+file)
let htmlCount=0
for(const file of readdirSync(out,{recursive:true}).filter(f=>/\.(html|css|js|svg)$/.test(f))){
  let source=readFileSync(resolve(out,file),'utf8')
  if(file.endsWith('.html') && file!=='sumi-decryptor-v1.html'){
    htmlCount++
    const robots=source.match(robotsMeta)||[]
    const is404=file.endsWith('404.html')
    const expected=is404||preview?1:0
    if(robots.length!==expected || robots.some(m=>m!==NOINDEX_META)) throw Error(`Robots meta invariant failed in ${file}: ${robots.length}`)
    if(source.includes('｜') && /<title>[^<]*｜/.test(source)) throw Error('Full-width title separator in '+file)
    if(!/<title>SumiSeal \| [^<]+<\/title>/.test(source)) throw Error('Title format in '+file)
    if(!is404 && ((source.match(/<link rel="canonical"/g)||[]).length!==1 || (source.match(/hreflang=/g)||[]).length!==6))
      throw Error('Canonical/hreflang missing in '+file)
    source=source.replace(techRef,'<a href="#">').replace(xLink,'<a href="#">').replace(familyLink,'<a$1 href="#"').replace(seoLink,'').replace(seoMeta,'')
  }
  if(file==='sumi-decryptor-v1.html' && /<meta name="robots"/i.test(source)) throw Error('Offline decryptor must not carry robots meta')
  // Family shared files are pinned to the family version byte for byte above (FAMILY_SHARED), so this text scan skips them. They are never edited to satisfy it.
  if(!Object.hasOwn(FAMILY_SHARED,file.replaceAll('\\','/')) && /https?:\/\/(?!www\.w3\.org\/)|RTCPeerConnection|sendBeacon|<img\b|<script\s*>/i.test(source)) throw Error('Check network dependencies in '+file)
  for(const term of ['Quantum'+' Encryption','量子'+'加密','設'+'備','永遠'+'免費','不限'+'量','Sumi'+' Apps'])
    if(source.toLowerCase().includes(term.toLowerCase())) throw Error('Check terminology in '+file)
}
if(htmlCount!==35) throw Error('Expected 35 HTML pages, got '+htmlCount)
const headersOut=readFileSync(resolve(out,'_headers'),'utf8')
if((headersOut.match(/X-Robots-Tag/g)||[]).length!==(preview?1:0)) throw Error('X-Robots-Tag invariant failed')
if(readFileSync(resolve(out,'robots.txt'),'utf8')!==(preview?ROBOTS_PREVIEW:ROBOTS_PROD)) throw Error('robots.txt invariant failed')
if (!preview) {
  // Production never signs: tools/sign_decryptor.mjs verifies the externally supplied signature
  // (--minisig2 <path> or SUMISEAL_MINISIG2) with minisign 2 against prodPublicKey and this exact decryptor file.
  const sigArgs = minisig2 !== undefined ? ['--minisig2', minisig2] : []
  try { execFileSync(process.execPath,[resolve(import.meta.dirname,'../tools/sign_decryptor.mjs'),...sigArgs],{stdio:'inherit'}) }
  catch { failBuild('decryptor signature step failed; app/dist removed') }
  for (const f of [SIGNATURE_FILE,'minisign.pub','sumi-decryptor-v1.html.sha256'])
    if (!existsSync(resolve(out,f))) failBuild('missing '+f+' after signing; app/dist removed')
  if (existsSync(resolve(out,'sumi-decryptor-v1.html.minisig'))) failBuild('a minisign 0.12 .minisig must not be published; app/dist removed')
  prodComplete = true
}
console.log('Built app/dist ('+(preview?'PREVIEW · noindex':'PRODUCTION · indexable')+') · '+languages.join(', ')+' · SHA-256 '+createHash('sha256').update(readFileSync(offline.outPath)).digest('hex'))
