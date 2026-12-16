// Local checks for the built artifacts. This executes message handlers, not a browser.
import test from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { readFileSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { Writable } from 'node:stream'
import { once } from 'node:events'
import { serve } from '../../app/serve.mjs'
import { writeBlob } from '../../app/src/save.js'
import { encryptRawBytes } from '../../core/stream.js'
import { packTarEntries } from '../../core/tar.js'
import { languages,home,words,origin } from '../../app/src/words.js'
import { runInNewContext } from 'node:vm'

process.chdir(resolve(import.meta.dirname,'../..'))
const offline=readFileSync('app/dist/sumi-decryptor-v1.html','utf8')
// Whichever dist was built last decides the robots expectations (build:preview vs build:app).
const preview=readFileSync('app/dist/robots.txt','utf8').includes('Disallow: /')
const robotsHeader=preview?'noindex, nofollow':undefined
function handler(script) {
  let response
  const self={postMessage(msg){
    if(msg.type==='progress') {
      assert.equal('files' in msg || 'blob' in msg,false)
      return
    }
    response=msg
  }}
  runInNewContext(script,{self,crypto,Blob,File,Uint8Array,ArrayBuffer,DataView,TextEncoder,TextDecoder,
    Uint32Array,Int32Array,Uint16Array,Int16Array,BigUint64Array,WebAssembly,atob,btoa,setTimeout,clearTimeout})
  return async(type,payload={})=>{
    response=null
    await self.onmessage({data:{type,payload}})
    assert.ok(response)
    if(response.type==='error'){
      assert.ok(!response.result)
      throw Error(response.code||'rejected')
    }
    return response.result
  }
}
const run=handler(readFileSync('app/dist/worker.js','utf8'))
const fileRun=handler(offline.match(/<script id="sumi-decryptor-script">([\s\S]*?)<\/script>/)[1])
const binary=Buffer.alloc(154321,140)
const files=[{path:'data.bin',file:new File([binary],'data.bin')}]
const batch=[...files,{path:'nested/空.txt',file:new File([],'空.txt')}]
const read=async blob=>Buffer.from(await blob.arrayBuffer())

test('static handler serves 5 languages, local assets, headers, downloads and 404',async()=>{
  const request=async(url,status=200)=>{
    const chunks=[],headers={}
    const res=new Writable({write(chunk,_,cb){chunks.push(chunk);cb()}})
    res.setHeader=(key,value)=>headers[key]=value
    res.writeHead=(code,extra)=>{assert.equal(code,status);Object.assign(headers,extra);return res}
    const end=once(res,'finish')
    serve({method:'GET',url},res)
    await end
    if(status===301) return headers.Location
    assert.equal(headers['X-Robots-Tag'],robotsHeader)
    assert.match(headers['Content-Security-Policy'],/worker-src 'self' blob:/)
    assert.equal(headers['Content-Length'],Buffer.concat(chunks).length)
    if(url.endsWith('v1.html')) assert.match(headers['Content-Disposition'],/^attachment/)
    return Buffer.concat(chunks).toString()
  }
  for(const lang of languages){
    for(const path of ['','decrypt/','privacy/','404.html']){
      const html=await request(home(lang)+path)
      assert.match(html,new RegExp('<html lang="'+lang+'"'))
      assert.equal(html.split(words(lang).brand).length,2)
      const robots=html.match(/<meta name="robots"[^>]*>/g)||[]
      assert.equal(robots.length,path==='404.html'||preview?1:0,lang+path+' robots meta')
      assert.match(html,/<title>SumiSeal \| [^<｜]+<\/title>/)
      assert.match(html,/<meta name="description" content="[^"]+">/)
      assert.match(html,/<meta name="twitter:card" content="summary_large_image">/)
      assert.match(html,/<meta property="og:image" content="https:\/\/seal\.sumiapps\.com\/og-sumiseal\.png">/)
      if(path!=='404.html'){
        const canon=origin+home(lang)+(path===''?'':path)
        assert.ok(html.includes('<link rel="canonical" href="'+canon+'">'),canon)
        assert.equal((html.match(/<link rel="alternate" hreflang=/g)||[]).length,6)
      }
      const family=Array.from(html.matchAll(/<a href="(https:[^"]+)" data-service="([a-z]+)"/g),m=>m[2])
      assert.deepEqual(family,['sumiscale','sumiseed','sumiredact','sumiframe','sumiform','sumiseal'])
      assert.ok(html.includes('<span class="sumi-services-name">SumiScale</span>'))
      assert.ok(!html.includes('Sumi'+' Apps'))
      const ids=Array.from(html.matchAll(/\sid="([^"]+)"/g),m=>m[1])
      assert.equal(new Set(ids).size,ids.length)
      for(const [,url] of html.matchAll(/(?:src|href)="([^"]+)"/g)){
        if(url.startsWith('https://')){
          assert.match(url,/^https:\/\/(?:[a-z]+\.)?(?:sumiapps|sumiscale)\.com\//)
          continue
        }
        assert.ok(url.startsWith('/'))
        await request(url.split('#')[0])
      }
    }
  }
  await request('/missing',404)
  for(const [from,to] of [['/en','/'],['/en/','/'],['/en/decrypt/','/decrypt/'],['/zh-CN','/zh-cn/'],
    ['/zh-CN/','/zh-cn/'],['/zh-CN/privacy/','/zh-cn/privacy/']]) assert.equal(await request(from,301),to)
  await request('/_redirects',404)
  assert.equal(await request('/sumi-decryptor-v1.html'),readFileSync('offline-decryptor/sumi-decryptor-v1.html','utf8'))
})
test('weak password, secret-file preflight and archive limit',async()=>{
  assert.equal((await run('estimate-entropy',{password:'123456'})).acceptable,false)
  await assert.rejects(run('encrypt',{files,password:'123456'}))
  await assert.rejects(run('preflight',{files,limit:binary.length}),/limit/)
  const kp=await run('keygen')
  await assert.rejects(run('preflight',{files:[{path:'x',file:new File([kp.secretKeyFileText],'x')}],limit:1e6}),/blocked/)
})
test('production password, trial, browser bundle to CLI and back, offline script',async()=>{
  const {passphrase:password}=await run('passphrase')
  assert.equal(password.split('-').length,6)
  const {blob:file,headerInfo:info}=await run('encrypt',{files,password})
  assert.equal(info.kdfParams.mKiB,65536)
  const header=new Uint8Array(await file.slice(0,info.totalHeaderLen).arrayBuffer())
  await assert.rejects(run('trial',{header,credential:{password:'incorrect'}}))
  assert.equal(await run('trial',{header,credential:{password}}),true)
  assert.ok((await read((await fileRun('decrypt',{file,password})).files[0].blob)).equals(binary))
  const dir=mkdtempSync(resolve('evidence/local-'))
  const cli=(...args)=>execFileSync(process.execPath,['cli/sumiseal-cli.mjs',...args],{stdio:['ignore','pipe','pipe'],env:{...process.env,TEST_PASS:password}})
  try{
    const web=join(dir,'web.senc'),cliFile=join(dir,'cli.senc'),out=join(dir,'decoded')
    writeFileSync(web,await read(file))
    cli('decrypt','--password-env','TEST_PASS','--out',out,web)
    assert.ok(readFileSync(join(out,'data.bin')).equals(binary))
    cli('encrypt','--password-env','TEST_PASS','-o',cliFile,join(out,'data.bin'))
    const enc=new Blob([readFileSync(cliFile)])
    const [first]=await run('extract',{file:enc,info:await run('inspect',{file:enc}),credential:{password}})
    assert.ok((await read(first.blob)).equals(binary))
  } finally {rmSync(dir,{recursive:true,force:true})}
})
test('PQ + rescue, nested paths, Blob and offline bundle, corruption releases nothing',async()=>{
  const kp=await run('keygen'),rk=await run('rescue-keygen')
  const {blob:file,headerInfo:info}=await run('encrypt',{files:batch,recipients:[kp.publicKey],rescueKey:rk.encoded})
  const header=new Uint8Array(await file.slice(0,info.totalHeaderLen).arrayBuffer())
  for(const credential of [{secretKey:kp.secretKeyFileText},{rescueKey:rk.keyfileText}]){
    await run('trial',{header,credential})
    for(const items of [await run('extract',{file,info,credential}),(await fileRun('decrypt',{file,...credential})).files]){
      assert.ok((await read(items[0].blob)).equals(binary))
      assert.equal(items[1].path,'nested/空.txt')
      assert.equal(items[1].blob.size,0)
    }
    const invalid=await read(file)
    invalid[invalid.length-1]^=1
    await assert.rejects(run('extract',{file:new Blob([invalid]),info,credential}))
    await assert.rejects(run('extract',{file:file.slice(0,-1),info,credential}))
  }
})
test('picker commits exact bytes after the final write, including empty and multi-part files',async()=>{
  const sample=Buffer.from(Array.from({length:159003},(_,i)=>i%251))
  const {passphrase:password}=await run('passphrase')
  const {blob:file,headerInfo:info}=await run('encrypt',{files:[
    {path:'sample.bin',file:new File([sample],'sample.bin')}
  ],password})
  const [entry]=await run('extract',{file,info,credential:{password}})
  for(const [blob,expected] of [[entry.blob,sample],[new Blob(),Buffer.alloc(0)],
    [new Blob(Array(8).fill(entry.blob)),Buffer.concat(Array(8).fill(sample))]]){
    const chunks=[]
    let committed
    await writeBlob({async createWritable(){
      return {
        async write(chunk){
          assert.ok(chunk.size<=1048576)
          chunks.push(await read(chunk))
        },
        async close(){ committed=Buffer.concat(chunks) },
        async abort(){ assert.fail('unexpected abort') }
      }
    }},blob)
    assert.ok(committed.equals(expected))
  }
})
test('picker aborts on write or close failure and propagates the error',async()=>{
  for(const fault of ['write','close']){
    const calls=[]
    const writer={
      async write(){calls.push('write');if(fault==='write') throw Error('write failed')},
      async close(){calls.push('close');throw Error('close failed')},
      async abort(){calls.push('abort')}
    }
    await assert.rejects(writeBlob({createWritable:async()=>writer},new Blob([binary])),{message:fault+' failed'})
    assert.deepEqual(calls,fault==='write'?['write','abort']:['write','close','abort'])
  }
})
test('streaming worker, verification before second pass, commit and abort',async()=>{
  let output,aborted=0
  const handle={async createWritable(){
    const parts=[]
    return {async write(bytes){parts.push(bytes.slice())},async close(){output=new Blob(parts)},async abort(){aborted++}}
  }}
  const kp=await run('keygen'), credential={secretKey:kp.secretKey}
  const {header,headerInfo:info}=await run('prepare',{files:batch,options:{recipients:[kp.publicKey]}})
  await run('trial',{header,credential})
  assert.equal(output,undefined)
  await run('write',{handle})
  const file=output
  const request={file,info,credential,large:true}
  const list=await run('extract',request)
  assert.equal(list.length,2)
  assert.equal(list[0].blob,undefined)
  output=null
  await assert.rejects(run('extract',{...request,handle,path:list[0].path,file:file.slice(0,-5)}))
  assert.equal(aborted,1)
  assert.equal(output,null)
  await run('extract',{...request,handle,path:list[0].path})
  assert.ok((await read(output)).equals(binary))
})
test('authenticated PAX payload missing both EOF records is rejected by the app',async()=>{
  const kp=await run('keygen')
  const tar=await packTarEntries([{path:'demo.txt',data:new Uint8Array([1])}])
  const file=new Blob([await encryptRawBytes(tar.slice(0,-1024),{flags:1,recipients:[kp.publicKey]})])
  const info=await run('inspect',{file})
  assert.equal(info.isPaxTar,true)
  await assert.rejects(run('extract',{file,info,credential:{secretKey:kp.secretKey}}))
})

test('U3N-02 app worker regression: extract enforces expectedHeaderHash, expectedIsPaxTar, and maxTotalBytes across Pass 1 -> Pass 2 file swap',async()=>{
  const rk=await run('rescue-keygen')
  const credential={rescueKey:rk.encoded}
  const {blob:tarFileA,headerInfo:infoTarA}=await run('encrypt',{
    files:[{path:'secret-a.txt',file:new File(['from-tar-a'],'secret-a.txt')}],
    rescueKey:rk.encoded
  })
  const {blob:tarFileB}=await run('encrypt',{
    files:[{path:'secret-a.txt',file:new File(['from-tar-b'],'secret-a.txt')}],
    rescueKey:rk.encoded
  })
  const rawFile=new Blob([await encryptRawBytes(new Uint8Array([1,2,3,4]),{flags:0,rescueKey:rk.encoded})])
  const infoRaw=await run('inspect',{file:rawFile})
  assert.equal(infoRaw.isPaxTar,false)
  assert.equal(typeof infoRaw.headerHashHex,'string')
  assert.equal(typeof infoTarA.headerHashHex,'string')

  let committed=null,createCalls=0
  const handle={async createWritable(){
    createCalls++
    const parts=[]
    return {
      async write(b){parts.push(new Uint8Array(b))},
      async close(){committed=Buffer.concat(parts)},
      async abort(){}
    }
  }}

  // 1. Stale raw Pass-1 info swapped for PAX-TAR file in Pass 2 must NEVER dump raw unpacked TAR bytes
  await assert.rejects(run('extract',{
    file:tarFileA,
    credential,
    info:infoRaw,
    large:true,
    handle,
    path:'unsealed.bin'
  }))
  assert.equal(committed,null)
  assert.equal(createCalls,0)

  // 2. Even without headerHashHex on synthetic stale info, expectedIsPaxTar mismatch blocks raw TAR dump
  await assert.rejects(run('extract',{
    file:tarFileA,
    credential,
    info:{isPaxTar:false},
    large:true,
    handle,
    path:'unsealed.bin'
  }))
  assert.equal(committed,null)
  assert.equal(createCalls,0)

  // 3. Swapping two PAX-TAR containers encrypted with the exact same key fails on expectedHeaderHash mismatch
  await assert.rejects(run('extract',{
    file:tarFileB,
    credential,
    info:infoTarA,
    large:true,
    handle,
    path:'secret-a.txt'
  }))
  assert.equal(committed,null)
  assert.equal(createCalls,0)

  // 4. maxTotalBytes cap is enforced in app worker extract
  await assert.rejects(run('extract',{
    file:tarFileA,
    credential,
    info:infoTarA,
    maxTotalBytes:4
  }))
})

test('hero scheduler stops at 4.12 s or 2.12 s, and reduced motion skips frames',()=>{
  // Simulate frame timestamps and collect glyphs. Browser rendering is checked separately.
  const script=readFileSync('app/src/hero.js','utf8').replace('export function hero','function hero')
  for(const narrow of [false,true]) for(const reduced of [false,true]){
    let next,drawn=''
    const nop=()=>{}
    const ctx=new Proxy({measureText:()=>({width:10}),clearRect:()=>{drawn=''},fillText:char=>{drawn+=char}},
      {get:(obj,k)=>obj[k]??nop})
    const canvas={dataset:{},classList:{toggle:nop},getContext:()=>ctx}
    runInNewContext(script+'\nhero(canvas)',{
      canvas,document:{documentElement:{lang:'zh-TW'},addEventListener:nop},
      Path2D:class {},IntersectionObserver:class {observe(){}},
      getComputedStyle:()=>({getPropertyValue:n=>n}),
      requestAnimationFrame:fn=>{next=fn;return 1},cancelAnimationFrame:()=>{next=null},
      matchMedia:q=>({matches:q.includes('motion')?reduced:narrow,addEventListener:nop})
    })
    assert.match(drawn,/合約/)
    if(reduced){
      assert.equal(canvas.dataset.anim,'static')
      assert.match(drawn,/Q7M2V9K4X8R3T/)
    }else{
      const end=narrow?2120:4120
      for(let now=0;now<=end;now+=10){
        const tick=next
        next=null
        tick(now)
      }
      assert.doesNotMatch(drawn,/合約/)
      assert.match(drawn,/Q7M2V9K4X8R3T/)
    }
    assert.equal(canvas.dataset.animDone,'1')
    canvas.redraw()
    assert.ok(!next)
  }
})
