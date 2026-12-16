import {hero} from './hero.js'
import {writeBlob} from './save.js'
import {createNamer} from './datestamp.js'
import {policy,bytes,bytesUp,MAX_FILES,MOBILE_PACKED_MAX_BYTES} from './limits.js'
import {isMobilePolicy} from '../../core/device.js'

const $=id=>document.getElementById(id)
const t=Object.fromEntries(Array.from($('words').content.children,el=>[el.dataset.word,el.textContent]))
const {base,open:mode}=document.body.dataset
const open=mode==='true'
const [language,,help]=document.querySelectorAll('.sumi-foot-col')
const languages=Array.from(language.querySelectorAll('a'),a=>({
  label:a.textContent,href:a.getAttribute('href'),lang:a.lang,current:a.hasAttribute('aria-current')
}))
SumiChrome.chrome('SumiSeal',Object.fromEntries(Array.from(help.querySelectorAll('a')).slice(0,2)
  .map(a=>[a.getAttribute('href'),a.textContent])),{
    home:base,urls:true,footer:false,back:t.hubBack,hubHref:document.querySelector('.sumi-services-all')?.href,languages,languageName:languages.find(l=>l.current).label,
    shortName:t.short,light:t.light,darkLabel:t.dark,menuLabel:t.nav
  })
$('language').dataset.testid='language-menu'
$('theme').dataset.testid='theme-toggle'
for(const el of document.querySelectorAll('[data-icon]')) el.innerHTML=SumiChrome.icon(el.dataset.icon)

const MiB=1048576, GiB=1024*MiB

function download(blob,name){
  const a=document.createElement('a')
  a.download=name
  a.href=URL.createObjectURL(blob)
  a.click()
  setTimeout(()=>URL.revokeObjectURL(a.href),60000)
}

function rpc(worker,type,payload,progress=()=>{}){
  return new Promise((resolve,reject)=>{
    worker.onmessage=({data})=>{
      if(data.type==='progress') progress(data)
      else if(data.type==='result') resolve(data.result)
      else reject(Error(data.code))
    }
    worker.onerror=worker.onmessageerror=()=>reject(Error())
    worker.postMessage({type,payload})
  })
}

async function dropped(transfer){
  const entries=Array.from(transfer.items,item=>item.webkitGetAsEntry?.())
  if(!entries.length || entries.some(e=>!e)) return Array.from(transfer.files,descriptor)
  const files=[]
  async function walk(entry,prefix=''){
    if(files.length>=10000 || prefix.split('/').length>32) throw Error()
    if(entry.isFile) {
      const file=await new Promise((resolve,reject)=>entry.file(resolve,reject))
      files.push({file,path:prefix+file.name})
    } else {
      const reader=entry.createReader()
      while(true){
        const group=await new Promise((resolve,reject)=>reader.readEntries(resolve,reject))
        if(!group.length) break
        for(const child of group) await walk(child,prefix+entry.name+'/')
      }
    }
  }
  for(const entry of entries) await walk(entry)
  return files
}
const descriptor=file=>({file,path:file.webkitRelativePath||file.name})
async function keyText(input){
  const file=input.files[0]
  if(!file || file.size>65536) throw Error()
  return file.text()
}

function setup(){
  const mobile=isMobilePolicy(window)
  const picker=!mobile && typeof window.showSaveFilePicker==='function'
  const pol=policy(mobile,picker)
  const limit=pol.hard // internal safety net on the packed size; users see pol.content / pol.label
  // Decryption caps: mobile 280,711,024 B packed (same mobile ceiling as encryption), desktop 1 GiB.
  const decryptLimit=mobile?MOBILE_PACKED_MAX_BYTES:limit // same mobile ceiling as encryption
  const animate=hero($('art')),stage=$('stage')
  const fileInput=$(open?'decrypt-file-input':'file-input')
  const submit=$(open?'decrypt-submit-btn':'encrypt-btn')
  const password=$(open?'decrypt-password-input':'password-input')
  const marker='sumi_kdf_inflight'
  let files=[],busy=false,finished=false,headerInfo,valid=false,pair,fp,held,dirty=false,estimateTimer,revision=0
  const workers=new Set()
  const stopWorkers=()=>{
    for(const worker of workers) worker.terminate()
    held?.terminate()
  }
  const pq=()=>$('mode-pq')?.checked
  const run=async(type,payload)=>{
    const worker=new Worker('/worker.js')
    workers.add(worker)
    try { return await rpc(worker,type,payload,progress) }
    finally { workers.delete(worker);worker.terminate() }
  }
  // Every capacity message reports the selected CONTENT total (folder total for a folder, the file's own size for one file).
  function limitText(err){
    const list=files
    const info=err.limitInfo||{size:list.reduce((n,e)=>n+e.file.size,0),count:list.length,biggest:list.reduce((m,e)=>Math.max(m,e.file.size),0)}
    if(info.packed===undefined) info.packed=info.size<=pol.content
    let key
    if(open) key=mobile?'limitOneDecryptMobile':'limitOneDecrypt'
    else if(info.packed) key=mobile?'limitPackedManyMobile':'limitPackedMany'
    else if(info.count===1) key=mobile?'limitOneMobile':'limitOne'
    else if(info.biggest>pol.content) key='limitBigInside'
    else key=mobile?'limitManyMobile':'limitMany'
    return t[key].replace('{size}',bytesUp(info.size)).replace('{limit}',pol.label)
  }
  function error(msg){
    $('error').textContent=msg||''
    $('error').hidden=!msg
    if(msg) $('error').scrollIntoView({block:'nearest'})
  }
  function progress({phase,percent}){
    if(!busy) return
    $('phase').textContent=(['kdf','header'].includes(phase)?t.prepare:phase==='done'?t.done:t.working)+' · '+percent+'%'
    $('progress').value=percent
  }
  function refresh(){
    const ready=open?headerInfo && (headerInfo.needsPassword?password.value:
      $('decrypt-secret-input').value || $('decrypt-secret-file').files.length || $('decrypt-rescue-file').files.length):valid
    submit.disabled=busy || !files.length || !ready || finished
    $('settings').disabled=busy||finished
    $('settings').hidden=finished
    $('reset').hidden=busy || !files.length
    $('queue').hidden=!files.length||finished
    $('drop').hidden=files.length>0
    $('choose').disabled=busy
    if(!open) $('folder').disabled=busy
    stage.className=files.length?'work':'empty'
    $('action').disabled=busy
    for(const el of stage.querySelectorAll('#queue,#cards,#decrypt-results')) el.inert=busy
  }
  async function task(fn,fail=t.failed,kib=0){
    if(busy) return
    busy=true
    error()
    $('phase').textContent=t.prepare
    $('progress').value=0
    $('status').hidden=false
    $('queue-state').textContent=t.working
    refresh()
    try {
      if(kib) try { sessionStorage.setItem(marker,String(kib)) } catch {}
      await fn()
    } catch(err){
      if(err.name!=='AbortError') error(err.message==='limit'?limitText(err):err.message==='count'?t.limitCount.replace('{count}',String(err.count??files.length)).replace('{limit}',String(MAX_FILES)):err.message==='mobileKdf'?t.mobileKdf:err.message==='blocked'?t.blocked:fail)
    } finally {
      if(kib) try {sessionStorage.removeItem(marker)}catch{}
      busy=false
      $('status').hidden=true
      $('queue-state').textContent=t.waiting
      refresh()
    }
  }
  function navigate(path){
    if(busy) return
    const leave=()=>path?location.assign(path):location.reload()
    if(!dirty) { leave();return }
    const dialog=document.querySelector('dialog')
    $('leave').onclick=leave
    $('stay').onclick=()=>dialog.close()
    dialog.showModal()
  }
  document.addEventListener('click',event=>{
    const a=event.target.closest('a[href]')
    if(a && !a.hasAttribute('download') && a.pathname!==location.pathname){
      event.preventDefault()
      navigate(a.href)
    }
  })
  $('action').onchange=()=>{
    $('mode-'+(open?'decrypt':'encrypt')).checked=true
    navigate(base+(open?'':'decrypt/'))
  }
  $('reset').onclick=()=>navigate()
  $('cancel').onclick=()=>{
    try {sessionStorage.removeItem(marker)}catch{}
    stopWorkers()
    location.reload()
  }
  addEventListener('pagehide',()=>{
    stopWorkers()
    for(const field of document.querySelectorAll('input:not([type=radio]),textarea')) field.value=''
  })
  addEventListener('pageshow',e=>{if(e.persisted) location.reload()})
  $('capacity').textContent=(picker?t.stream:'Blob')+' · '+t.cap+' '+pol.label
  try {
    if(sessionStorage.getItem(marker)){
      sessionStorage.removeItem(marker)
      error(t.crash)
    }
  } catch {}
  function row(list,path,size,label,click,testid){
    const line=document.createElement('div'),name=document.createElement('bdi'),meta=document.createElement('small')
    line.className='file'
    name.textContent=path
    meta.textContent=bytes(size)
    line.append(name,meta)
    if(click){
      const button=document.createElement('button')
      button.textContent=label
      button.dataset.testid=testid
      button.onclick=click
      line.append(button)
    }
    list.append(line)
  }
  function listFiles(){
    $('list').replaceChildren()
    files.forEach(({file,path},i)=>row($('list'),path,file.size,t.remove,()=>{
      files.splice(i,1)
      if(open) clearCredentials()
      listFiles()
      refresh()
    },'remove-file'))
  }
  function clearCredentials(){
    headerInfo=null
    for(const field of $('settings').querySelectorAll('input,textarea')) field.value=''
    for(const group of ['pw','secret','or','rescue']) $(group).hidden=true
    $('detected').textContent=t.inspect
  }
  function choose(incoming){
    if(finished || busy) return
    task(async()=>{
      if(open){
        files=[]
        clearCredentials()
        listFiles()
      }
      const next=files.concat(await incoming)
      if(!next.length) return
      if(open){
        if(next.length!==1) throw Error()
        const {file}=next[0]
        if(file.size>decryptLimit+65536+16*Math.ceil(decryptLimit/65536)) throw Object.assign(Error('limit'),{limitInfo:{size:file.size,folder:false,count:1}})
        const info=await run('inspect',{file})
        if(mobile && info.kdfParams?.mKiB>65536) throw Object.assign(Error('mobileKdf'),{mem:info.kdfParams.mKiB/1024})
        if(file.size-info.totalHeaderLen>decryptLimit+16*Math.ceil(decryptLimit/65536)) throw Object.assign(Error('limit'),{limitInfo:{size:file.size,folder:false,count:1}})
        headerInfo=info
        $('pw').hidden=!info.needsPassword
        $('secret').hidden=!info.acceptsPqSecretKey
        $('rescue').hidden=!info.acceptsRescueKey
        $('or').hidden=!info.acceptsPqSecretKey||!info.acceptsRescueKey
        $('detected').textContent=info.needsPassword?t.password+' · Argon2id '+info.kdfParams.mKiB/1024+' MiB':
          [info.acceptsPqSecretKey&&t.secret,info.acceptsRescueKey&&t.recovery].filter(Boolean).join(' '+t.or+' ')
      } else {
        const sum=next.reduce((n,e)=>n+e.file.size,0)
        const info={size:sum,folder:next.some(e=>e.path.includes('/')),count:next.length,biggest:next.reduce((m,e)=>Math.max(m,e.file.size),0)}
        if(next.length>MAX_FILES) throw Object.assign(Error('count'),{count:next.length})
        if(sum>pol.content) throw Object.assign(Error('limit'),{limitInfo:info})
        try { await run('preflight',{files:next,limit}) }
        catch(err){ if(err.message==='limit') err.limitInfo={...info,packed:true}; if(err.message==='count') err.count=next.length; throw err }
      }
      files=next
      animate('stop')
      listFiles()
    },open?t.invalid:t.failed)
  }
  fileInput.onchange=()=>{
    if(fileInput.files.length) choose(Array.from(fileInput.files,descriptor))
    fileInput.value=''
  }
  $('choose').onclick=$('add').onclick=()=>fileInput.click()
  $('drop').onclick=e=>{if(!e.target.closest('button') && !busy) fileInput.click()}
  function drag(on){
    stage.classList.toggle('drag',on)
    animate(on?'drag':'resume')
  }
  for(const event of ['dragover','drop']) document.addEventListener(event,e=>e.preventDefault())
  stage.ondragover=e=>{e.preventDefault();if(!busy&&!finished)drag(true)}
  stage.ondragleave=e=>{if(!stage.contains(e.relatedTarget)) drag(false)}
  stage.ondrop=e=>{
    e.preventDefault()
    drag(false)
    if(!busy&&!finished) choose(dropped(e.dataTransfer))
  }

  // A save picker is invoked synchronously within the click gesture. Cancellation never
  // switches methods. Decrypted files are offered only after the full verification pass.
  async function save(name,blob,write){
    if(!picker) return download(blob,name)
    const handle=await showSaveFilePicker({suggestedName:name})
    $('phase').textContent=t.writing
    if(write) await write(handle)
    else await writeBlob(handle,blob)
    $('phase').textContent=t.done
  }
  function complete(){
    finished=true
    dirty=true
    refresh()
    stage.scrollIntoView({block:'start'})
  }
  if(open){
    password.oninput=refresh
    for(const id of ['decrypt-secret-input','decrypt-secret-file','decrypt-rescue-file']){
      $(id).oninput=$(id).onchange=()=>{
        for(const other of ['decrypt-secret-input','decrypt-secret-file','decrypt-rescue-file']) if(other!==id) $(other).value=''
        refresh()
      }
    }
    submit.onclick=()=>task(async()=>{
      const credential=headerInfo.needsPassword?{password:password.value}:
        $('decrypt-rescue-file').files.length?{rescueKey:await keyText($('decrypt-rescue-file'))}:
        {secretKey:$('decrypt-secret-input').value || await keyText($('decrypt-secret-file'))}
      const file=files[0].file,large=picker && file.size>GiB
      const request={file,credential,info:headerInfo,expectedHeaderHash:headerInfo.headerHashHex,maxTotalBytes:decryptLimit,large,mobilePolicy:mobile}
      const result=await run('extract',request)
      if(!large) request.credential=null
      const list=$('decrypt-file-list'),remaining=new Set(result.map(entry=>entry.path))
      list.replaceChildren()
      for(const {path,size,blob} of result){
        row(list,path,blob?.size??size,t.savePlain,()=>task(async()=>{
          await save(path.split('/').at(-1),blob,large?handle=>run('extract',{...request,path,handle}):null)
          remaining.delete(path)
          dirty=remaining.size>0
        }),result.length===1?'decrypt-download-btn':'download-item-btn')
      }
      clearCredentials()
      $('decrypt-results').hidden=false
      complete()
    },t.invalid,headerInfo?.kdfParams?.mKiB)
    return
  }

  const pub=$('public-key-input'),profile=$('kdf-profile')
  profile.options[1].disabled=mobile
  $('folder').onclick=()=>$('folder-input').click()
  $('folder-input').onchange=()=>{
    choose(Array.from($('folder-input').files,descriptor))
    $('folder-input').value=''
  }
  function reveal(show){
    password.type=show?'text':'password'
    $('reveal').setAttribute('aria-pressed',String(show))
  }
  $('reveal').onclick=()=>reveal(password.type==='password')
  function check(){
    const version=++revision
    valid=false
    clearTimeout(estimateTimer)
    $('pw').hidden=pq()
    $('pq').hidden=!pq()
    $('fingerprint').hidden=true
    $('weak-reason').hidden=true
    $('remember').hidden=true
    $('copy-password-row').hidden=true
    resetCopyStatus()
    refresh()
    estimateTimer=setTimeout(async()=>{
      try{
        const result=pq()?pub.value.trim() && await run('fingerprint',{publicKey:pub.value}):
          await run('estimate-entropy',{password:password.value})
        if(version!==revision) return
        if(pq()){
          if(!result) return
          fp=result.formatted
          $('fingerprint').textContent=fp
          $('fingerprint').hidden=false
          valid=true
        }else{
          valid=result.acceptable
          $('strength').textContent=t.strength+' · '+result.bits+' bits'
          $('strength-bar').value=result.bits
          $('weak-reason').textContent=t.weak
          $('weak-reason').hidden=valid||!password.value
          $('remember').hidden=!valid
          $('copy-password-row').hidden=!valid
          if(!valid) resetCopyStatus()
        }
      }catch{
        if(version!==revision) return
        if(!pq()) return error(t.failed)
        $('fingerprint').textContent=t.badKey
        $('fingerprint').hidden=false
      }
      refresh()
    },90)
  }
  password.oninput=check
  pub.oninput=()=>{pair=null;check()}
  $('mode-password').onchange=$('mode-pq').onchange=check
  // copy the password at the "save the full password" step. Clipboard API first, then a hidden-textarea fallback.
  // Nothing is reported as copied unless a copy actually succeeded. The clipboard is never cleared automatically.
  let copyTimer=0
  function resetCopyStatus(){ clearTimeout(copyTimer); const s=$('copy-status'); if(s){ s.textContent=''; s.classList.remove('copy-failed') } }
  function fallbackCopy(text){
    const active=document.activeElement
    const start=password.selectionStart, end=password.selectionEnd
    const ta=document.createElement('textarea')
    ta.value=text
    ta.setAttribute('readonly','')
    ta.style.cssText='position:fixed;top:0;left:0;width:1px;height:1px;opacity:0'
    document.body.appendChild(ta)
    let ok=false
    try{ ta.select(); ta.setSelectionRange(0,text.length); ok=document.execCommand('copy')===true }catch{ ok=false }
    ta.remove()
    try{ active?.focus?.({preventScroll:true}) }catch{}
    try{ if(start!==null&&end!==null) password.setSelectionRange(start,end) }catch{}
    return ok
  }
  async function copyPassword(){
    const text=password.value
    let ok=false
    if(text){
      try{
        if(navigator.clipboard&&typeof navigator.clipboard.writeText==='function'&&window.isSecureContext){
          await navigator.clipboard.writeText(text)
          ok=true
        }
      }catch{ ok=false }
      if(!ok) ok=fallbackCopy(text)
    }
    const s=$('copy-status')
    clearTimeout(copyTimer)
    s.classList.toggle('copy-failed',!ok)
    s.textContent=ok?t.copied:t.copyFail
    copyTimer=setTimeout(()=>{ s.textContent=''; s.classList.remove('copy-failed') },ok?2500:6000)
  }
  $('copy-password').onclick=()=>copyPassword()
  $('generate-phrase').onclick=()=>task(async()=>{
    password.value=(await run('passphrase',{wordCount:6})).passphrase
    reveal(true)
    check()
  })
  $('generate-keypair').onclick=()=>task(async()=>{
    pair=await run('keygen',{})
    pub.value=pair.publicKey
    check()
  })
  submit.onclick=()=>task(async()=>{
    const publicMode=pq()
    if(files.length>MAX_FILES) throw Object.assign(Error('count'),{count:files.length})
    const size=await run('preflight',{files,limit,password:publicMode?undefined:password.value})
    const rescue=publicMode && $('add-rescue').checked?await run('rescue-keygen',{}):null
    const options=publicMode?{recipients:[pub.value],rescueKey:rescue?.encoded,sessionSecrets:pair?[pair.secretKey]:[]}:
      {password:password.value,kdfProfile:profile.value}
    let output
    if(size>GiB){
      held=new Worker('/worker.js')
      try {output=await rpc(held,'prepare',{files,options},progress)}
      catch(err){held.terminate();held=null;throw err}
    } else {
      output=await run('encrypt',{files,...options})
      output.header=new Uint8Array(await output.blob.slice(0,output.headerInfo.totalHeaderLen).arrayBuffer())
    }
    if(!publicMode) pair=null
    password.value=''
    pub.value=''
    showCards(output,rescue,publicMode)
    complete()
  },t.failed,pq()?0:profile.value==='desktop'?262144:65536)

  function showCards({header,headerInfo:info,blob},rescue,publicMode){
    const name=nextName('sumisealed','.senc')
    const params=info.kdfParams
    $('cards').hidden=false
    $('summary').textContent=name+' · '+(blob?bytes(blob.size):t.large)+' · '+
      (params?'Argon2id '+params.mKiB/1024+' MiB · t='+params.t+' · p='+params.p:'X-Wing')
    const confirm=$('key-verify'),verify=$('key-verify-btn'),cipher=$('ciphertext-download')
    $('challenge').textContent=publicMode?t.confirmFp:t.confirmPw
    $('fpBox').hidden=!publicMode
    $('key-fingerprint').textContent=publicMode?fp:''
    const secret=$('key-download'),backup=$('rescue-download'),pubBtn=$('public-download')
    $('keys').hidden=!pair && !rescue
    pubBtn.hidden=secret.hidden=!pair
    backup.hidden=!rescue
    confirm.type=publicMode?'text':'password'
    const needed=new Set()
    function unlock(){
      cipher.disabled=needed.size>0
      $('verified').hidden=cipher.disabled
      confirm.disabled=verify.disabled=true
      confirm.value=''
    }
    function trial(credential){return run('trial',{header,credential,mobilePolicy:mobile})}
    function bindKey(id,kind,button,text,prefix,ext){
      const field=$(id)
      field.parentElement.hidden=!text
      if(!text) return
      needed.add(kind)
      button.onclick=()=>{
        download(new Blob([text]),nextName(prefix,ext))
        $('imports').hidden=false
        field.disabled=false
      }
      field.onchange=()=>task(async()=>{
        const key=await keyText(field)
        field.value=''
        await trial({[kind]:key})
        field.disabled=true
        field.parentElement.append(' ✓')
        needed.delete(kind)
        unlock()
      },t.invalid)
    }
    bindKey('verify-secret','secretKey',secret,pair?.secretKeyFileText,'private','.sumisecret')
    bindKey('verify-rescue','rescueKey',backup,rescue?.keyfileText,'recovery','.sumikey')
    pubBtn.onclick=()=>download(new Blob([pair.publicKeyFileText]),nextName('recipient','.sumipub'))
    confirm.oninput=()=>{
      verify.disabled=publicMode?confirm.value.trim().toLowerCase()!==fp.slice(-4):!confirm.value
      if(publicMode) secret.disabled=backup.disabled=pubBtn.disabled=verify.disabled
    }
    verify.hidden=publicMode && needed.size>0
    verify.onclick=()=>task(async()=>{
      if(!publicMode) await trial({password:confirm.value})
      unlock()
    },t.invalid,params?.mKiB)
    cipher.onclick=()=>task(async()=>{
      await save(name,blob,held?async handle=>{
        try {await rpc(held,'write',{handle},progress)}
        finally {held.terminate();cipher.disabled=true}
      }:null)
      dirty=false
      cipher.textContent=t.done+' ✓'
    })
  }
}
const nextName=createNamer()
if($('stage')) setup()
