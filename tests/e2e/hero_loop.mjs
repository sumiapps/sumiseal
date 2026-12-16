// Hero demo loop checks: loops after a 2.5 s hold with a crossfade, reduced motion stays static,
// hidden tab stops requestAnimationFrame, and only one rAF chain runs. Also saves frame evidence.
import { launchChromium } from './chromium.mjs'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { mkdirSync, writeFileSync } from 'node:fs'

const out='evidence/hero_loop'
mkdirSync(out,{recursive:true})
const server=spawn(process.execPath,['app/serve.mjs'],{env:{...process.env,PORT:'0'},stdio:['ignore','pipe','pipe']})
const origin=await new Promise(r=>server.stdout.once('data',b=>r(b.toString().trim())))
const browser=await launchChromium()
const results={}
const errors=[]
const rafProbe=`(()=>{const o=window.requestAnimationFrame.bind(window);window.__raf={calls:0,pending:new Set()};window.requestAnimationFrame=cb=>{window.__raf.calls++;let id;id=o(t=>{window.__raf.pending.delete(id);cb(t)});window.__raf.pending.add(id);return id};const c=window.cancelAnimationFrame.bind(window);window.cancelAnimationFrame=id=>{window.__raf.pending.delete(id);return c(id)}})()`
const hide=`(h)=>{Object.defineProperty(document,'hidden',{configurable:true,get:()=>h});Object.defineProperty(document,'visibilityState',{configurable:true,get:()=>h?'hidden':'visible'});document.dispatchEvent(new Event('visibilitychange'))}`
async function open(path,options={}){
  const ctx=await browser.newContext(options)
  await ctx.addInitScript(rafProbe)
  const p=await ctx.newPage()
  p.on('console',m=>{if(m.type()==='error')errors.push(path+' '+m.text())})
  p.on('pageerror',e=>errors.push(path+' '+e.message))
  await p.goto(origin+path)
  await p.waitForSelector('#art')
  return {ctx,p}
}
const phase=p=>p.$eval('#art',c=>c.dataset.animPhase)
const cycle=p=>p.$eval('#art',c=>Number(c.dataset.animCycle))
const img=p=>p.$eval('#art',c=>c.toDataURL())
const raf=p=>p.evaluate(()=>({calls:window.__raf.calls,pending:window.__raf.pending.size}))
try{
  // 1) Loop on the English home page: phases, hold length, cycles.
  {
    const {ctx,p}=await open('/')
    const t0=Date.now()
    await p.waitForSelector('#art[data-anim-done="1"]')
    const playMs=Date.now()-t0
    assert.equal(await phase(p),'hold')
    const encrypted=await img(p)
    const tHold=Date.now()
    await p.waitForFunction(()=>document.querySelector('#art').dataset.animPhase==='fade',null,{timeout:6000})
    const holdMs=Date.now()-tHold
    assert.ok(holdMs>=2000&&holdMs<=3200,'hold '+holdMs)
    const fadeShot=[]
    for(let i=0;i<3;i++){fadeShot.push(await img(p));await p.waitForTimeout(250)}
    assert.ok(new Set(fadeShot).size>=2,'crossfade frames differ')
    await p.waitForFunction(()=>Number(document.querySelector('#art').dataset.animCycle)>=1,null,{timeout:6000})
    const plaintextish=await img(p)
    assert.notEqual(plaintextish,encrypted,'after loop the canvas left the encrypted state')
    await p.waitForFunction(()=>Number(document.querySelector('#art').dataset.animCycle)>=2,null,{timeout:15000})
    assert.ok((await raf(p)).pending<=1,'single rAF chain')
    results.loop={playMs,holdMs,cycles:await cycle(p)}
    await ctx.close()
  }
  // 2) Frame sequence evidence: 5 locales × light/dark, plus 390 px.
  {
    const shots=[]
    for(const [path,theme,width] of [['/','dark',1440],['/zh-tw/','light',1440],['/ja/','dark',390],['/zh-cn/','light',390],['/ko/','dark',1440]]){
      const {ctx,p}=await open(path,{viewport:{width,height:900}})
      await p.evaluate(t=>document.documentElement.setAttribute('data-theme',t),theme)
      await p.waitForSelector('#art[data-anim-done="1"]')
      const tag=`${path.replaceAll('/','')||'en'}_${theme}_${width}`
      const art=await p.$('#art')
      const seq=[]
      await art.screenshot({path:`${out}/loop_${tag}_1_encrypted_hold.png`}); seq.push('hold')
      await p.waitForFunction(()=>document.querySelector('#art').dataset.animPhase==='fade',null,{timeout:6000})
      await p.waitForTimeout(400)
      await art.screenshot({path:`${out}/loop_${tag}_2_crossfade.png`})
      await p.waitForFunction(()=>document.querySelector('#art').dataset.animPhase==='play',null,{timeout:6000})
      await p.waitForTimeout(150)
      await art.screenshot({path:`${out}/loop_${tag}_3_plaintext_next_cycle.png`})
      await p.waitForFunction(()=>document.querySelector('#art').dataset.animPhase==='hold',null,{timeout:8000})
      await art.screenshot({path:`${out}/loop_${tag}_4_encrypted_hold_again.png`})
      const overflow=await p.evaluate(()=>document.documentElement.scrollWidth-innerWidth)
      assert.ok(overflow<=0,path+' overflow')
      const pe=await p.$eval('#art',c=>getComputedStyle(c).pointerEvents)
      assert.equal(pe,'none')
      shots.push({path,theme,width,cycle:await cycle(p),pointerEvents:pe})
      await ctx.close()
    }
    results.localesThemes=shots
  }
  // 3) Reduced motion: static, no loop; runtime change starts/stops the loop.
  {
    const {ctx,p}=await open('/zh-tw/',{reducedMotion:'reduce',viewport:{width:390,height:844}})
    await p.waitForSelector('#art[data-anim-cycle]',{state:'attached'})
    assert.equal(await p.$eval('#art',c=>c.dataset.anim),'static')
    const a=await img(p), r0=await raf(p)
    await p.waitForTimeout(8000)
    assert.equal(await img(p),a,'reduced motion stays static')
    assert.equal((await raf(p)).calls,r0.calls,'reduced motion schedules no rAF')
    assert.equal(await cycle(p),0)
    await p.emulateMedia({reducedMotion:'no-preference'})
    await p.waitForTimeout(500)
    assert.equal(await p.$eval('#art',c=>c.dataset.anim??null),null)
    assert.ok((await raf(p)).calls>r0.calls,'loop starts when reduced motion turns off')
    let toggled=false
    for(let k=0;k<3&&!toggled;k++){
      await p.emulateMedia({reducedMotion:'reduce'})
      toggled=await p.waitForSelector('#art[data-anim="static"]',{state:'attached',timeout:3000}).then(()=>true,()=>false)
    }
    results.reducedMotionToggleRetries=toggled
    assert.ok(toggled,'reduced motion toggled on at runtime')
    assert.equal(await p.$eval('#art',c=>c.dataset.anim),'static')
    const r1=await raf(p), b=await img(p)
    await p.waitForTimeout(3000)
    assert.equal((await raf(p)).calls,r1.calls,'loop stops when reduced motion turns on')
    assert.equal(await img(p),b)
    assert.equal((await raf(p)).pending,0)
    results.reducedMotion={rafWhileStatic:r1.calls-r0.calls>0}
    await ctx.close()
  }
  // 4) Hidden tab: rAF stops; resume without catch-up; repeated switches keep one chain.
  {
    const {ctx,p}=await open('/ja/')
    await p.waitForFunction(()=>document.querySelector('#art').dataset.animPhase==='hold')
    await p.evaluate(hide+'&&0').catch(()=>{})
    await p.evaluate(h=>{(0,eval)(h)(true)},hide)
    await p.waitForTimeout(100)
    const h0=await raf(p), pic=await img(p)
    await p.waitForTimeout(3000)
    const h1=await raf(p)
    assert.equal(h1.calls,h0.calls,'no rAF while hidden')
    assert.equal(h1.pending,0,'no pending rAF while hidden')
    assert.equal(await img(p),pic)
    assert.equal(await phase(p),'hold')
    await p.evaluate(h=>{(0,eval)(h)(false)},hide)
    await p.waitForTimeout(1200)
    assert.equal(await phase(p),'hold','3 s hidden did not consume the hold (no catch-up)')
    for(let i=0;i<5;i++){
      await p.evaluate(h=>{(0,eval)(h)(true)},hide)
      await p.waitForTimeout(150)
      assert.equal((await raf(p)).pending,0)
      await p.evaluate(h=>{(0,eval)(h)(false)},hide)
      await p.waitForTimeout(150)
      assert.equal((await raf(p)).pending,1,'exactly one rAF chain after switch '+i)
    }
    const c0=await cycle(p)
    await p.waitForFunction(c=>Number(document.querySelector('#art').dataset.animCycle)>c,c0,{timeout:15000})
    results.visibility={rafWhileHidden:h1.calls-h0.calls,switches:5,pendingAfter:(await raf(p)).pending}
    await ctx.close()
  }
  results.consoleErrors=errors
  assert.equal(errors.length,0,errors.join('\n'))
  results.pass=true
}catch(e){
  results.pass=false; results.error=e.message.split('\n').slice(0,6).join('\n')
}finally{
  await browser.close(); server.kill()
  writeFileSync(out+'/hero_loop_result.json',JSON.stringify(results,null,2)+'\n')
  console.log(JSON.stringify(results))
  process.exitCode=results.pass?0:1
}
