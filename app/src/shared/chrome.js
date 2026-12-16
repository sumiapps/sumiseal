(() => {
 const $ = s=>document.querySelector(s), all=s=>[...document.querySelectorAll(s)]
 const query=new URLSearchParams(location.search), root=document.documentElement
 let theme=query.get('theme')
 if(!['light','dark'].includes(theme)){
   try{theme=localStorage.getItem('sumi-theme')}catch{}
 }
 root.dataset.theme=theme==='light'?'light':'dark'
 const paths={
 sun:'M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0',
 moon:'M21 14A9 9 0 0 1 10 3a9 9 0 1 0 11 11Z',
 globe:'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M2 12h20M12 2c-6 5-6 15 0 20 6-5 6-15 0-20Z',
 menu:'M3 6h18M3 12h18M3 18h18',
 tune:'M3 6h4m4 0h10M3 18h10m4 0h4M7 4h4v4H7zM13 16h4v4h-4z',
 upload:'M12 16V3m-5 5 5-5 5 5M4 14v6h16v-6',
 download:'M12 3v13m-5-5 5 5 5-5M4 16v5h16v-5',
 arrow:'M4 12h16m-6-6 6 6-6 6',
 file:'M5 2h9l5 5v15H5zM14 2v6h5M9 13h6m-6 4h5',
 play:'M9 7.8v8.4l7-4.2ZM22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0',
 info:'M12 11v5m0-9v.5M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0',
 lock:'M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3M12 14v3',
 reset:'M4 4v6h6M4 10a8 8 0 1 1 1 7',
 zoom:'M17 17l5 5M18 10a8 8 0 1 1-16 0 8 8 0 1 1 16 0M6 10h8m-4-4v8'
 }
 const icon=(name,size=18)=>`<svg class="art-layer" aria-hidden="true" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="${paths[name]}"/></svg>`
 const canvas=(id,w=1200,h=420)=>`<canvas aria-hidden="true" class="art-layer" id="${id}" width="${w}" height="${h}"></canvas>`
 function hubHref(lang){
 const l=String(lang||document.documentElement.lang||'').toLowerCase()
 const k=l.startsWith('zh-hant')||l==='zh-tw'||l==='zh'?'zh-tw':l.startsWith('zh-hans')||l==='zh-cn'?'zh-cn':l.startsWith('ja')?'ja':l.startsWith('ko')?'ko':'en'
 return k==='en'?'https://sumiapps.com/':'https://sumiapps.com/'+k+'/'
 }
 function chrome(name,links={},options={}){
 const {home='./',back='回到 sumiapps.com',languageName='正體中文',shortName='繁中',
   languages=[],menuLabel='導覽',light='切換為淺色',darkLabel='切換為深色'}=options
 const family=['SumiScale','SumiSeed','SumiForm','SumiFrame','SumiRedact']
 document.body.insertAdjacentHTML('afterbegin',`<header><div class="wrap bar">
 <a class="brand" href="${home}" aria-label="${name}"><span class="sumi-lockup" aria-hidden="true"></span></a>
 <a class="back" href="${options.hubHref||hubHref()}">← <span class="desktop">${back}</span><span class="mobile">sumiapps</span></a>
 <nav id="nav">${Object.entries(links).slice(0,2).map(([id,label])=>`<a href="${options.urls?id:"#"+id}">${label}</a>`).join('')}</nav>
 <div class="actions"><button id="language" aria-controls="language-options" aria-expanded="false">${icon('globe',16)}<span class="desktop">${languageName}</span><span class="mobile">${shortName}</span></button>
 <div hidden id="language-options" class="pop">✓　正體中文</div><button id="theme" class="icon"></button>
 ${Object.keys(links).length?`<button class="mobile icon" id="menu" aria-controls="nav" aria-label="${menuLabel}" aria-expanded="false">${icon('menu')}</button>`:''}</div></div></header>`)
 if(options.footer!==false)document.body.insertAdjacentHTML('beforeend',`<footer><div class="wrap row"><span class="sumi-lockup" role="img" aria-label="${name}"></span><p>免註冊</p><a href="https://sumiapps.com/">sumiapps.com ↗</a>${family.map(n=>`<a href="../${n.toLowerCase()}/">${n}</a>`).join('')}</div></footer><dialog><h3></h3><form method="dialog"><button>關閉</button></form></dialog>`)
 const nav=$('#nav'),menu=$('#menu'),language=$('#language'),pop=$('.pop')
 if(languages.length) {
   pop.replaceChildren(...languages.map(({label,href,lang,current})=>{
     const a=document.createElement('a')
     a.href=href
     a.lang=lang
     a.textContent=label
     if(current)a.setAttribute('aria-current','page')
     return a
   }))
 }
 function toggle(which){
   nav.classList.toggle('open',which===menu && !!menu)
   menu?.setAttribute('aria-expanded',nav.classList.contains('open'))
   pop.hidden=which!==language
   language.setAttribute('aria-expanded',!pop.hidden)
 }
 document.addEventListener('click',e=>{
   const b=e.target.closest('button')
   toggle(b?.getAttribute('aria-expanded')==='false'?b:null)
   if(b===menu && nav.classList.contains('open'))nav.querySelector('a')?.focus()
 })
 document.addEventListener('keydown',e=>{
   if(e.key==='Escape'){
     if(!pop.hidden)language.focus()
     if(nav.classList.contains('open'))menu?.focus()
     toggle(null)
   }
 })
 function paint(){
   const dark=root.dataset.theme==='dark'
   $('#theme').innerHTML=icon(dark?'sun':'moon',20)
   $('#theme').title=dark?light:darkLabel
   $('#theme').setAttribute('aria-label',$('#theme').title)
   const meta=$('meta[name="theme-color"]')
   if(meta)meta.content=getComputedStyle(root).getPropertyValue('--bg').trim()
   all('[data-art]').forEach(el=>el.redraw?.())
 }
 $('#theme').onclick=()=>{
   root.dataset.theme=root.dataset.theme==='dark'?'light':'dark'
   try{localStorage.setItem('sumi-theme',root.dataset.theme)}catch{}
   paint()
 }
 paint()
 }
 function message(content){
   $('dialog h3').textContent=content
   $('dialog').showModal()
 }
 function art(el,draw){
   el.dataset.art=''
   el.redraw=()=>{
     const c=el.getContext('2d'), css=getComputedStyle(root)
     c.save()
     c.clearRect(0,0,el.width,el.height)
     draw(c,...['silver','panel','accent','ink','sub'].map(n=>css.getPropertyValue('--'+n).trim()))
     c.restore()
   }
   el.redraw()
 }
 function segment(id,label,items,selected=0){
   return `<fieldset><legend>${label}</legend><div id="${id}" class="seg">${items.map((v,i)=>`<button aria-pressed="${i===selected}">${v}</button>`).join('')}</div></fieldset>`
 }
 const value=id=>$('#'+id+' [aria-pressed=true]')?.textContent
 document.addEventListener('click',e=>{
   const btn=e.target.closest('.seg button')
   if(!btn||btn.matches('[role=radio],[role=tab]'))return
   const group=btn.parentNode
   for(const el of group.children)el.setAttribute('aria-pressed',el===btn)
   group.dispatchEvent(new Event('change',{bubbles:true}))
 })
 function loupe(target,source,opts={}){
   const size=opts.size||150
   const glass=document.createElement('canvas')
   glass.className='art-layer lens'
   glass.setAttribute('aria-hidden','true')
   glass.width=glass.height=size*2
   glass.style.width=size+'px'
   glass.hidden=true
   target.classList.add('inspect')
   target.tabIndex=0
   target.setAttribute('aria-label',opts.label||'按住拖移放大，鍵盤按空白鍵並使用方向鍵移動')
   let timer,point,active=false,touch=false
   function show(x,y){
     const r=source.getBoundingClientRect()
     const clamp=(n,min,max)=>Math.min(max,Math.max(min,n))
     x=clamp(x,r.left,r.right);y=clamp(y,r.top,r.bottom)
     point={x,y}
     const src=opts.pick?.((x-r.left)/r.width)||source
     const w=src.naturalWidth??src.width,h=src.naturalHeight??src.height
     if(!w||!h||!r.width||!r.height)return
     const k=w/r.width,d=size*k/(opts.zoom||2.5)
     const ctx=glass.getContext('2d')
     ctx.clearRect(0,0,glass.width,glass.height)
     ctx.imageSmoothingEnabled=false
     ctx.drawImage(src,(x-r.left)*k-d/2,(y-r.top)*h/r.height-d/2,d,d,0,0,glass.width,glass.height)
     if(!active)document.body.append(glass)
     active=true
     target.classList.add('active')
     glass.hidden=false
     glass.style.left=clamp(x-size/2,4,innerWidth-size-4)+'px'
     let top=y-size/2-(touch?85:0)
     if(top<8 && touch)top=y+16
     glass.style.top=clamp(top,4,innerHeight-size-4)+'px'
   }
   function stop(){
     clearTimeout(timer);point=null;active=false
     target.classList.remove('active');glass.remove()
   }
   target.addEventListener('pointerdown',e=>{
     if(e.button!==0||e.target.closest('button,input,.handle')||!e.isPrimary)return
     touch=e.pointerType==='touch'
     point={x:e.clientX,y:e.clientY}
     target.setPointerCapture(e.pointerId)
     if(touch)timer=setTimeout(()=>show(e.clientX,e.clientY),opts.delay??180)
     else show(point.x,point.y)
   })
   target.addEventListener('pointermove',e=>{
     if(!point||!e.isPrimary)return
     if(active)show(e.clientX,e.clientY)
     else if(Math.hypot(e.clientX-point.x,e.clientY-point.y)>8)stop()
   })
   target.addEventListener('touchmove',e=>{if(active&&e.cancelable)e.preventDefault()},{passive:false})
   for(const name of ['pointerup','pointercancel','lostpointercapture','blur'])target.addEventListener(name,stop)
   target.oncontextmenu=e=>e.preventDefault()
   target.addEventListener('keydown',e=>{
     if(e.target!==target)return
     const r=source.getBoundingClientRect()
     if(e.key===' '&&!active){touch=false;show(r.left+r.width/2,r.top+r.height/2)}
     if(active){
       const shifts={ArrowLeft:[-10,0],ArrowRight:[10,0],ArrowUp:[0,-10],ArrowDown:[0,10],' ':[0,0]}
       if(shifts[e.key]){e.preventDefault();const [a,b]=shifts[e.key];show(point.x+a,point.y+b)}
     }
   })
   target.addEventListener('keyup',e=>{if(e.key===' ')stop()})
   return stop
 }
 function queue(){
   return `<section class="panel queue"><div class="row"><h2>批次佇列 <small>1 / 3</small></h2><button data-demo="全部下載 ZIP">${icon('download')}全部下載 ZIP</button></div>
   ${['山嵐.png','晨光.jpg','遠景.webp'].map((n,i)=>`<article class="file">${icon('file')}<span class="filename">${n}</span><progress aria-label="${n}" max="100" value="${[100,62,0][i]}"></progress><span class="pill">${['已完成','放大中 62%','等待中'][i]}</span><button class="ghost icon" aria-label="下載 ${n}" ${i?'disabled':''} data-demo="下載 PNG">${icon('download')}</button></article>`).join('')}</section>`
 }
 function toolbar(name){
   return `<div class="tools"><strong class="filename">${name}</strong><button class="icon" aria-label="縮小" data-zoom="-1">−</button><output>75%</output><button class="icon" aria-label="放大" data-zoom="1">＋</button><button class="solid push" id="download">${icon('download')}下載 PDF</button></div>`
 }
 document.addEventListener('click',e=>{
   const b=e.target.closest('button')
   if(!b)return
   if(b.dataset.demo)message(b.dataset.demo+' 為示範操作，未處理實際檔案。')
   if(b.dataset.zoom){
     const out=b.parentNode.querySelector('output')
     const z=Math.max(50,Math.min(150,parseInt(out.value)+Number(b.dataset.zoom)*25))
     out.value=z+'%'
     const sheet=b.closest('.work')?.querySelector('.sheet')
     if(sheet)sheet.style.zoom=z/75
   }
 })
 function save(url,name){
   const link=document.createElement('a')
   link.download=name;link.href=url;link.click()
 }
 window.SumiChrome={$,all,query,hubHref,chrome,icon,canvas,art,segment,value,loupe,queue,toolbar,message,save}
})()

SumiChrome.tool = function({name,links={how:'使用方式',faq:'常見問題'},controls,title,drop,choose,formats,draw,preview,start}){
 const {chrome,$,icon,canvas,art,query}=SumiChrome
 chrome(name,links)
 const workspace=$('.workspace'),sidebar=$('.controls'),stage=$('#stage'),sample=$('#sample')
 sidebar.innerHTML='<h2>'+icon('tune',20)+title+'</h2>'+controls
 const run=$('#run')
 const initialRun=run.innerHTML
 function show(loaded){
   workspace.classList.toggle('loaded',loaded)
   sample.innerHTML=loaded?icon('reset')+'重新開始':icon('play')+'載入範例'
   sample.onclick=()=>show(!loaded)
   stage.className=loaded?'work':'empty'
   if(loaded){
     preview(stage)
   }else{
     run.innerHTML=initialRun
     stage.innerHTML=canvas('art')+'<h2>'+drop+'</h2><button id="choose" class="primary">'+icon('upload',20)+choose+'</button><span class="meta">'+formats+'</span>'
     art($('#art'),draw)
     $('#choose').onclick=()=>run.click()
   }
 }
 stage.ondragover=e=>{e.preventDefault();stage.classList.add('drag')}
 stage.ondragleave=()=>stage.classList.remove('drag')
 stage.ondrop=e=>{e.preventDefault();stage.classList.remove('drag');run.click()}
 run.onclick=()=>show(true)
 start?.(show)
 show(query.get('state')==='loaded')
}
