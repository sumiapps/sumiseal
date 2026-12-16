import { launchChromium } from "./chromium.mjs"
import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync, rmSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { createHash } from 'node:crypto'
import { inspectHeader } from '../../core/header.js'
import { languages, home, origin as prodOrigin } from '../../app/src/words.js'

const root=resolve(import.meta.dirname,'../..')
process.chdir(root)
// Serve whichever dist was built last: build:preview => exactly one noindex everywhere, build:app => none.
const preview=readFileSync('app/dist/robots.txt','utf8').includes('Disallow: /')
const robotsHeader=preview?'noindex, nofollow':undefined
const shots='evidence/screenshots'
mkdirSync(shots,{recursive:true})
const work=mkdtempSync(resolve('evidence/run-'))
const cases=['server','chromium','locales','routingSeo','hero','reducedMotion','screenshots','mobileLimit',
  'weakPassword','passwordGate','passwordRoundtrip','tamper','webToCLI','cliToWeb','keyGate',
  'privateRoundtrip','rescueRoundtrip','pickerStream','offlineHash','offlinePassword','offlinePrivate',
  'offlineWorker','networkAndLayout']
const checks=Object.fromEntries(cases.map(k=>[k,{pass:false,status:'not run'}]))
const blank=()=>({consoleErrors:0,pageErrors:0,httpErrors:0,external:0,csp:0,overflow:0,workers:0})
const metrics={web:blank(),offline:blank()}
const report={checks,metrics,diagnostics:[],screenshots:[]}
let browser,server,origin,current
const record=(name,details={})=>{checks[name]={pass:true,...details};console.log('PASS',name)}
function fail(name,err){
  checks[name]={pass:false,status:'failed',error:err.message.split('\n').slice(0,7).join('\n').slice(0,500)}
  console.error(name,checks[name].error)
}
const stage=name=>{current=name}
const by=(p,id)=>p.getByTestId(id)
const digest=b=>createHash('sha256').update(b).digest('hex')
const binary=Buffer.from(Array.from({length:159003},(_,i)=>i%251))
const batch={'alpha.bin':binary,'收據.txt':Buffer.from('SumiSeal · 合成資料\n'),'empty.dat':Buffer.alloc(0)}
const source=join(work,'sample.bin')
writeFileSync(source,binary)
const dir=join(work,'archive')
mkdirSync(join(dir,'nested'),{recursive:true})
for(const [name,bytes] of Object.entries(batch))
  writeFileSync(join(dir,name==='alpha.bin'?'':'nested',name),bytes)

function start(){
  server=spawn(process.execPath,['app/serve.mjs'],{env:{...process.env,PORT:'0'},stdio:['ignore','pipe','pipe']})
  let errors=''
  server.stderr.on('data',b=>{errors+=b})
  return new Promise((resolve,reject)=>{
    server.once('error',reject)
    server.once('exit',()=>reject(Error(errors.slice(0,600))))
    server.stdout.once('data',b=>resolve(b.toString().trim()))
  })
}
async function pageFor(options={},offline=false,picker=false){
  const ctx=await browser.newContext({acceptDownloads:true,...options})
  const stats=offline?metrics.offline:metrics.web
  const allowed=url=>offline?url.startsWith('file:'):new URL(url).origin===origin || /^(blob:|data:)/.test(url)
  if(offline) await ctx.setOffline(true)
  ctx.on('request',r=>{if(!allowed(r.url())) stats.external++})
  ctx.on('response',r=>{if(r.status()>=400) stats.httpErrors++})
  await ctx.route('**/*',route=>allowed(route.request().url())?route.continue():route.abort())
  const page=await ctx.newPage()
  page.setDefaultTimeout(12000)
  page.on('worker',()=>stats.workers++)
  page.on('console',msg=>{
    if(msg.type()==='error') stats.consoleErrors++
    if(/content.security.policy|violates.*directive/i.test(msg.text())) stats.csp++
  })
  page.on('pageerror',e=>{stats.pageErrors++;report.diagnostics.push(e.name)})
  await page.exposeFunction('reportCsp',()=>{stats.csp++})
  await page.addInitScript(({offline,picker})=>{
    document.addEventListener('securitypolicyviolation',()=>window.reportCsp())
    if(!offline) Object.defineProperty(window,'showSaveFilePicker',{value:picker?async ({suggestedName})=>{
      const root=await navigator.storage.getDirectory()
      window.savedHandle=await root.getFileHandle(suggestedName,{create:true})
      return window.savedHandle
    }:undefined})
  },{offline,picker})
  return page
}
async function layout(page,offline=false){
  const width=await page.evaluate(()=>Math.max(document.body.scrollWidth,document.documentElement.scrollWidth)-innerWidth)
  const stats=offline?metrics.offline:metrics.web
  stats.overflow=Math.max(stats.overflow,width)
  assert.ok(width<=0)
}
async function visit(p,path=''){
  const res=await p.goto(origin+'/'+path)
  assert.equal(res.status(),200)
  assert.match(res.headers()['content-security-policy'],/worker-src 'self' blob:/)
  assert.equal(res.headers()['x-robots-tag'],robotsHeader)
  await by(p,'theme-toggle').waitFor()
  await layout(p)
}
async function download(p,locator,save){
  const [dl]=await Promise.all([p.waitForEvent('download'),locator.click()])
  if(save) await dl.saveAs(save)
  return {name:dl.suggestedFilename(),bytes:readFileSync(await dl.path())}
}
const click=(p,id)=>by(p,id).click()
const upload=(p,id,path)=>by(p,id).setInputFiles(path)
const fill=(p,id,value)=>by(p,id).fill(value)
async function disabled(p,id,expected=true){
  await p.waitForFunction(({id,expected})=>document.querySelector('[data-testid="'+id+'"]').matches(':disabled')===expected,{id,expected})
}
async function openFile(p,path,id,credential,offline=false){
  if(!offline) await visit(p,'decrypt/')
  await upload(p,'decrypt-file-input',path)
  await by(p,id).waitFor()
  if(id.endsWith('-file')) await upload(p,id,credential)
  else await fill(p,id,credential)
  await click(p,'decrypt-submit-btn')
}
async function compare(p,expected,offline=false){
  await by(p,'decrypt-results').waitFor()
  await layout(p,offline)
  const buttons=by(p,expected?'download-item-btn':'decrypt-download-btn')
  const seen=new Set()
  const count=await buttons.count()
  assert.equal(count,expected?Object.keys(expected).length:1)
  for(let i=0;i<count;i++){
    const {name,bytes}=await download(p,buttons.nth(i))
    assert.ok(bytes.equals(expected?expected[name]:binary),'download mismatch')
    seen.add(name)
  }
  assert.equal(seen.size,count)
  if(expected) assert.match(await by(p,'decrypt-file-list').innerText(),/archive\/nested\/收據.txt/)
}
try {
  stage('server')
  origin=await start()
  record(current)
  stage('chromium')
  browser=await launchChromium()
  record(current,{version:browser.version()})
  const p=await pageFor({viewport:{width:1440,height:960}})
  stage('locales')
  let pages=0
  for(const lang of languages){
    for(const path of ['','decrypt/','privacy/','404.html']){
      await visit(p,home(lang).slice(1)+path)
      assert.equal(await p.locator('html').getAttribute('lang'),lang)
      // brand column = no-sign-up line + 3 crypto lines; the label text may also appear in page copy, so check the footer elements
      const footLines=await p.locator('.sumi-foot-brand .sumi-foot-free').allInnerTexts()
      assert.equal(footLines.length,4)
      assert.ok(footLines.every(x=>x.trim().length>0))
      assert.ok(!/免費|免费|無料|무료|\bfree\b/i.test(footLines.join(' ')))
      pages++
    }
  }
  await visit(p)
  await click(p,'language-menu')
  assert.equal(await p.locator('#language-options a').count(),5)
  await click(p,'language-menu')
  record(current,{pages200:pages})
  stage('routingSeo')
  for(const [from,to] of [['/en/','/'],['/en/decrypt/','/decrypt/'],['/zh-CN/','/zh-cn/'],['/zh-CN/privacy/','/zh-cn/privacy/'],['/en','/'],['/zh-CN','/zh-cn/']]){
    const r=await fetch(origin+from,{redirect:'manual'})
    assert.equal(r.status,301,from)
    assert.equal(r.headers.get('location'),to,from)
  }
  for(const [path,lang] of [['','en'],['zh-tw/','zh-TW'],['zh-cn/','zh-CN'],['ja/','ja'],['ko/','ko']]){
    await visit(p,path)
    assert.equal(await p.locator('html').getAttribute('lang'),lang)
    const title=await p.title()
    assert.match(title,/^SumiSeal \| \S/)
    assert.ok(!title.includes('｜'))
    assert.equal(await p.locator('link[rel="canonical"]').getAttribute('href'),prodOrigin+'/'+path)
    assert.equal(await p.locator('link[rel="alternate"][hreflang]').count(),6)
    assert.equal(await p.locator('link[rel="alternate"][hreflang="x-default"]').getAttribute('href'),prodOrigin+'/')
    assert.equal(await p.locator('meta[property="og:image"]').getAttribute('content'),prodOrigin+'/og-sumiseal.png')
    assert.equal(await p.locator('meta[name="twitter:card"]').getAttribute('content'),'summary_large_image')
    assert.ok((await p.locator('meta[name="description"]').getAttribute('content')).length>20)
    assert.equal(await p.locator('meta[name="robots"]').count(),preview?1:0)
    const family=p.locator('.sumi-services-list a')
    assert.equal(await family.count(),7)  // SumiPrint is the 7th family product
    assert.deepEqual(await family.locator('.sumi-services-name').allInnerTexts(),['SumiScale','SumiSeed','SumiRedact','SumiFrame','SumiForm','SumiSeal','SumiPrint'])
    assert.equal(await p.locator('.sumi-services-list a[aria-current="page"]').getAttribute('href'),prodOrigin+'/'+path)
    assert.ok(!(await p.locator('body').innerText()).includes('Sumi'+' Apps'))
    // header + footer family row follow the family markup
    const hub={en:'https://sumiapps.com/','zh-TW':'https://sumiapps.com/zh-tw/','zh-CN':'https://sumiapps.com/zh-cn/',ja:'https://sumiapps.com/ja/',ko:'https://sumiapps.com/ko/'}[lang]
    assert.equal(await p.locator('header .back').getAttribute('href'),hub)
    assert.ok((await p.locator('header .back').innerText()).replace(/\s+/g,' ').startsWith('←'))
    assert.equal(await p.locator('header .back .mobile').innerText(),'sumiapps')
    assert.equal(await p.locator('footer .sumi-foot-services.family section.sumi-services').count(),1)
    assert.equal(await p.locator('.sumi-services-all').getAttribute('href'),hub)
    assert.deepEqual(await p.locator('.sumi-services-all > span').evaluateAll(e=>e.map(x=>x.className)),['sumi-services-all-name','sumi-services-all-host','sumi-services-all-arrow'])
    assert.equal(await p.locator('.sumi-services-all-arrow').innerText(),'→')
    assert.equal(await p.locator('.sumi-foot-bottom > .sumi-foot-right').evaluate(e=>e.tagName),'SPAN')
    assert.equal(await p.locator('.sumi-foot-right .sumi-foot-version').innerText(),'v1.1.0')
  }
  // changelog page in every locale, and the footer version pill links to it
  for(const [path,lang] of [['','en'],['zh-tw/','zh-TW'],['zh-cn/','zh-CN'],['ja/','ja'],['ko/','ko']]){
    const pill=await (await fetch(origin+'/'+path)).text()
    assert.ok(pill.includes('class="sumi-foot-version" href="/'+path+'changelog/"'),'pill '+path)
    const res=await fetch(origin+'/'+path+'changelog/')
    assert.equal(res.status,200,path+'changelog')
    assert.equal(res.headers.get('x-robots-tag'),robotsHeader??null)
    await visit(p,path+'changelog/')
    assert.equal(await p.locator('html').getAttribute('lang'),lang)
    assert.match(await p.title(),/^SumiSeal \| \S/)
    assert.equal(await p.locator('link[rel="canonical"]').getAttribute('href'),prodOrigin+'/'+path+'changelog/')
    assert.equal(await p.locator('link[rel="alternate"][hreflang]').count(),6)
    assert.equal(await p.locator('link[rel="alternate"][hreflang="x-default"]').getAttribute('href'),prodOrigin+'/changelog/')
    assert.equal(await p.locator('meta[property="og:image"]').getAttribute('content'),prodOrigin+'/og-sumiseal.png')
    assert.ok((await p.locator('meta[name="description"]').getAttribute('content')).length>10)
    assert.equal(await p.locator('meta[name="robots"]').count(),preview?1:0)
    assert.equal(await p.locator('main.changelog-page section.cl-release').count(),2)
    assert.equal(await p.locator('main.changelog-page .cl-release h2').first().innerText(),'v1.1.0')
    assert.equal(await p.locator("main.changelog-page .cl-release li").count(),11)  // includes the copy-password and technology-page entries
    assert.equal(await p.locator('header .back').count(),1)
    assert.equal(await p.locator('footer.sumi-foot .sumi-services-list a').count(),7)  // 7 family products
    assert.equal(await p.locator('.sumi-foot-brand .sumi-foot-free').count(),4)
    assert.deepEqual(await p.locator('.sumi-foot-list a[lang]').evaluateAll(a=>a.map(x=>x.getAttribute('href'))),['/zh-tw/changelog/','/changelog/','/ja/changelog/','/zh-cn/changelog/','/ko/changelog/'])
    assert.equal(await p.locator('.sumi-foot-version').getAttribute('href'),'/'+path+'changelog/')
  }
  await visit(p,'zh-tw/')
  await click(p,'language-menu')
  assert.deepEqual(await p.locator('#language-options a').evaluateAll(a=>a.map(x=>x.getAttribute('href'))),['/zh-tw/','/','/ja/','/zh-cn/','/ko/'])
  await click(p,'language-menu')
  const missing=await fetch(origin+'/no-such-page/')
  assert.equal(missing.status,404)
  assert.equal(missing.headers.get('x-robots-tag'),robotsHeader??null)
  assert.equal(((await missing.text()).match(/<meta name="robots" content="noindex, nofollow">/g)||[]).length,1)
  record(current,{preview})
  stage('hero')
  const hero=by(p,'hero-canvas')
  const initial=await hero.evaluate(c=>c.toDataURL())
  await p.waitForSelector('#art[data-anim-done="1"]')
  assert.notEqual(await hero.evaluate(c=>c.toDataURL()),initial)
  const elapsed=await p.evaluate(()=>performance.now())
  assert.ok(elapsed>=4000)
  record(current,{elapsedMs:Math.round(elapsed)})
  stage('reducedMotion')
  const m=await pageFor({hasTouch:true,isMobile:true,viewport:{width:390,height:844},reducedMotion:'reduce'})
  await visit(m)
  assert.equal(await by(m,'hero-canvas').getAttribute('data-anim'),'static')
  assert.equal(await by(m,'hero-canvas').getAttribute('data-anim-done'),'1')
  record(current)
  stage('screenshots')
  for(const [page,width] of [[p,1440],[m,390]]){
    for(const path of ['','decrypt/']){
      await visit(page,path)
      if(!path && width===1440) await page.waitForSelector('#art[data-anim-done="1"]')
      for(const theme of ['dark','light']){
        if(await page.locator('html').getAttribute('data-theme')!==theme) await click(page,'theme-toggle')
        assert.equal(await page.locator('html').getAttribute('data-theme'),theme)
        await layout(page)
        const file=join(shots,(path?'decrypt':'encrypt')+'-'+width+'-'+theme+'.png')
        await page.screenshot({path:file,fullPage:true})
        report.screenshots.push(file)
      }
    }
  }
  record(current,{count:report.screenshots.length})
  stage('mobileLimit')
  await visit(m)
  await m.evaluate(()=>{
    const f=new File(['x'],'large.bin')
    Object.defineProperty(f,'size',{value:251*1048576})
    const field=document.querySelector('#file-input')
    Object.defineProperty(field,'files',{value:[f]})
    field.dispatchEvent(new Event('change'))
  })
  await by(m,'encrypt-error').waitFor()
  await disabled(m,'encrypt-btn')
  assert.match(await m.locator('#capacity').innerText(),/250 MB/)
  record(current)
  stage('weakPassword')
  await visit(p)
  await upload(p,'file-input',source)
  await by(p,'remove-file').waitFor()
  await fill(p,'password-input','123456')
  await by(p,'weak-reason').waitFor()
  await disabled(p,'encrypt-btn')
  record(current)
  stage('passwordGate')
  await click(p,'generate-phrase')
  await disabled(p,'encrypt-btn',false)
  const password=await by(p,'password-input').inputValue()
  assert.equal(password.split('-').length,6)
  await click(p,'encrypt-btn')
  for(const id of ['key-card','ciphertext-card']) await by(p,id).waitFor()
  await disabled(p,'ciphertext-download')
  await fill(p,'key-verify','wrong')
  await click(p,'key-verify-btn')
  await by(p,'encrypt-error').waitFor()
  await disabled(p,'ciphertext-download')
  await fill(p,'key-verify',password)
  await click(p,'key-verify-btn')
  const pwFile=join(work,'password.senc')
  const {bytes:sealed}=await download(p,by(p,'ciphertext-download'),pwFile)
  assert.deepEqual(inspectHeader(sealed).kdfParams,{mKiB:65536,t:4,p:4})
  assert.ok(!sealed.includes(Buffer.from(password)))
  record(current,{memoryMiB:64,words:6})
  stage('passwordRoundtrip')
  await openFile(p,pwFile,'decrypt-password-input',password)
  await compare(p)
  record(current,{bytes:binary.length})
  stage('tamper')
  const damaged=Buffer.from(sealed)
  damaged[damaged.length-1]^=1
  await openFile(p,{name:'bad.senc',mimeType:'application/octet-stream',buffer:damaged},'decrypt-password-input',password)
  await by(p,'decrypt-error').waitFor()
  assert.equal(await by(p,'decrypt-download-btn').count(),0)
  assert.equal(await by(p,'download-item-btn').count(),0)
  record(current,{outputs:0})
  const cli=(...args)=>execFileSync(process.execPath,['cli/sumiseal-cli.mjs',...args],{stdio:['ignore','pipe','pipe'],env:{...process.env,SUMI_TEST_PASSWORD:password}})
  stage('webToCLI')
  cli('decrypt','--password-env','SUMI_TEST_PASSWORD','--out',join(work,'output'),pwFile)
  assert.ok(readFileSync(join(work,'output','sample.bin')).equals(binary))
  record(current,{bytes:binary.length})
  stage('cliToWeb')
  const cliFile=join(work,'cli.senc')
  cli('encrypt','--password-env','SUMI_TEST_PASSWORD','-o',cliFile,source)
  await openFile(p,cliFile,'decrypt-password-input',password)
  await compare(p)
  record(current,{bytes:binary.length})
  stage('keyGate')
  await visit(p)
  await upload(p,'folder-input',dir)
  await p.getByText('archive/nested/收據.txt',{exact:true}).waitFor()
  await click(p,'mode-pq')
  await click(p,'generate-keypair')
  await by(p,'fingerprint').waitFor()
  await by(p,'add-rescue').check()
  await click(p,'encrypt-btn')
  await by(p,'key-card').waitFor()
  await layout(p)
  for(const id of ['key-download','rescue-download','ciphertext-download']) await disabled(p,id)
  await fill(p,'key-verify',(await by(p,'key-fingerprint').innerText()).trim().slice(-4))
  const secret=join(work,'private.sumisecret'),rescue=join(work,'recovery.sumikey'),pqFile=join(work,'pq.senc')
  const sk=(await download(p,by(p,'key-download'),secret)).bytes
  const rk=(await download(p,by(p,'rescue-download'),rescue)).bytes
  await upload(p,'verify-secret',secret)
  await disabled(p,'verify-secret')
  await disabled(p,'ciphertext-download')
  await upload(p,'verify-rescue',rescue)
  const pq=(await download(p,by(p,'ciphertext-download'),pqFile)).bytes
  assert.ok(!pq.includes(sk) && !pq.includes(rk))
  assert.equal(inspectHeader(pq).slotCount,2)
  record(current,{slots:2})
  for(const [name,id,key] of [['privateRoundtrip','decrypt-secret-file',secret],['rescueRoundtrip','decrypt-rescue-file',rescue]]){
    stage(name)
    await openFile(p,pqFile,id,key)
    await compare(p,batch)
    record(name,{files:3})
  }
  stage('pickerStream')
  try {
    const s=await pageFor({},false,true)
    await openFile(s,pwFile,'decrypt-password-input',password)
    await click(s,'decrypt-download-btn')
    // The app clears its busy state only after close() or abort(). A nonempty file
    // alone does not prove the save completed. Read one snapshot after completion.
    await s.locator('#status').waitFor({state:'hidden'})
    assert.equal(await by(s,'decrypt-error').isVisible(),false,'picker save failed')
    const saved=await s.evaluate(async encoded=>{
      const file=await window.savedHandle.getFile()
      const bytes=new Uint8Array(await file.arrayBuffer())
      const expected=atob(encoded)
      return {name:file.name,size:file.size,bytes:bytes.length,
        firstMismatch:bytes.findIndex((value,i)=>value!==expected.charCodeAt(i))}
    },binary.toString('base64'))
    assert.equal(saved.name,'sample.bin')
    assert.equal(saved.size,binary.length,'picker file size')
    assert.equal(saved.bytes,binary.length,'picker bytes read')
    assert.equal(saved.firstMismatch,-1,'first differing picker byte offset')
    record(current,{bytes:saved.bytes,picker:'OPFS test double'})
  } catch(err) {
    // Keep the gate red but still collect the independent offline evidence.
    fail(current,err)
  }
  stage('offlineHash')
  const html='offline-decryptor/sumi-decryptor-v1.html'
  const offlineBytes=readFileSync(html)
  assert.ok((await download(p,by(p,'offline-download'))).bytes.equals(offlineBytes))
  assert.ok((await by(p,'offline-sha256').innerText()).includes(digest(offlineBytes)))
  // minisign 2.0 SLH-DSA verification files are served as plain-text attachments and linked from the page.
  for(const name of ['sumi-decryptor-v1.html.minisig2','minisign.pub','sumi-decryptor-v1.html.sha256']){
    const r=await fetch(origin+'/'+name)
    assert.equal(r.status,200,name)
    assert.equal(r.headers.get('content-type'),'text/plain; charset=utf-8',name)
    assert.equal(r.headers.get('content-disposition'),'attachment; filename="'+name+'"',name)
    assert.ok((await r.text()).length>0,name)
    assert.equal(await p.locator('[data-testid="offline-verify"] a[href="/'+name+'"]').count(),name.endsWith('.sha256')?0:1,name)
  }
  assert.equal((await fetch(origin+'/sumi-decryptor-v1.html.minisig')).status,404)
  const verifyText=await by(p,'offline-verify').innerText()
  assert.ok(verifyText.includes('minisign -V -m sumi-decryptor-v1.html -x sumi-decryptor-v1.html.minisig2 -p minisign.pub'))
  assert.ok(verifyText.includes('minisign -v'))
  assert.ok(verifyText.includes('Unsupported signature algorithm'))
  record(current,{sha256:digest(offlineBytes)})
  stage('offlinePassword')
  const off=await pageFor({},true)
  await off.goto(pathToFileURL(resolve(html)).href)
  await off.waitForFunction(()=>window.__SUMI_DECRYPTOR_STATE__?.workerSupported===true)
  await openFile(off,pwFile,'decrypt-password-input',password,true)
  await compare(off,null,true)
  record(current,{bytes:binary.length})
  stage('offlinePrivate')
  await click(off,'decrypt-reset-btn')
  await openFile(off,pqFile,'decrypt-secret-input',sk.toString(),true)
  await compare(off,batch,true)
  record(current,{files:3})
  stage('offlineWorker')
  const count=await off.evaluate(()=>window.__SUMI_DECRYPTOR_STATE__.workerUsedCount)
  assert.ok(count>=5 && metrics.offline.workers>=5)
  record(current,{workerUsedCount:count})
  stage('networkAndLayout')
  for(const stats of Object.values(metrics)){
    for(const [key,val] of Object.entries(stats)) if(key!=='workers') assert.equal(val,0,key)
  }
  record(current)
} catch(err) {
  fail(current,err)
} finally {
  await browser?.close()
  server?.kill()
  rmSync(work,{recursive:true,force:true})
  report.passed=Object.values(checks).filter(c=>c.pass).length
  report.failed=Object.values(checks).filter(c=>c.status==='failed').length
  report.notRun=cases.length-report.passed-report.failed
  report.pass=report.passed===cases.length
  if(checks.chromium.pass===false) report.metrics=null
  writeFileSync('evidence/e2e_result.json',JSON.stringify(report,null,2)+'\n')
  console.log(report.passed,'passed,',report.failed,'failed,',report.notRun,'not run')
  process.exitCode=report.pass?0:1
}
