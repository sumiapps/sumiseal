export function hero(canvas) {
  if (!canvas) return ()=>{}
  const ctx=canvas.getContext('2d')
  const reduced=matchMedia('(prefers-reduced-motion: reduce)')
  const narrow=matchMedia('(max-width:520px)')
  const pool='ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
  const examples={
    'zh-TW':['合約_2026.pdf','報價單.xlsx','IMG_0412.HEIC','會議紀錄.docx'],
    'zh-CN':['合同_2026.pdf','报价单.xlsx','IMG_0412.HEIC','会议记录.docx'],
    ja:['契約_2026.pdf','見積書.xlsx','IMG_0412.HEIC','議事録.docx'],
    ko:['계약_2026.pdf','견적서.xlsx','IMG_0412.HEIC','회의록.docx'],
    en:['quote_Q4.pdf','tax-25.xlsx','IMG_0412.HEIC','minutes.docx']
  }
  const segmenter=Intl.Segmenter && new Intl.Segmenter(undefined,{granularity:'grapheme'})
  const rows=examples[document.documentElement.lang].map((name,i)=>{
    let width=0
    const glyphs=Array.from(segmenter?segmenter.segment(name):name,item=>{
      const char=item.segment??item, start=width, span=char.charCodeAt(0)>127?2:1
      width+=span
      return {char,start,span}
    })
    return {name,glyphs,width,code:['Q7M2V9K4X8R3T','N5T8D2W7K4P','A8F3V7Q2M9X4K','R4K8T2N7W5M3Q'][i]}
  })
  // Loop timeline (ms): play 0..playEnd → hold the encrypted state HOLD → crossfade back to plaintext FADE → next cycle.
  const HOLD=2500, FADE=900
  let time=0,hold=0,fade=0,phase='play',cycle=0,frame=0,last,drawn=-100,visible=true,drag=false,stopped=false
  let w,h,cell,step,count,colors
  const playEnd=()=>count*1000+120
  function layout(){
    const css=getComputedStyle(canvas)
    colors=Object.fromEntries(['panel','raised','line','edge','ink','sub','silver','accent'].map(key=>[key,css.getPropertyValue('--'+key)]))
    const small=narrow.matches
    count=small?2:4
    w=small?340:580
    h=small?130:203
    canvas.width=small?1000:1200
    canvas.height=small?560:420
    canvas.classList.toggle('compact',small)
    ctx.setTransform(canvas.width/w,0,0,canvas.height/h,0,0)
    ctx.font=(small?15:17)+'px ui-monospace, SFMono-Regular, Consolas, "Liberation Mono", "PingFang TC", "Noto Sans TC", "Microsoft JhengHei", monospace'
    ctx.textBaseline='middle'
    cell=Math.max(ctx.measureText('M').width,(small?9:10))
    step=small?29:33
    paint()
  }
  // Draws one state: mode 'static' (reduced motion: plaintext/encrypted pairs), or the play state at `at` ms (at=Infinity → fully encrypted).
  function draw(mode,at,clear=true) {
    if(clear) ctx.clearRect(0,0,w,h)
    const small=narrow.matches, compare=mode==='static'
    const box=small?256:300, left=(w-box)/2, top=(h-count*step)/2-12
    for(let i=2;i>=0;i--){
      ctx.beginPath()
      if(ctx.roundRect) ctx.roundRect(left+i*9,top-i*6+5,box-i*18,count*step+24,11)
      else ctx.rect(left+i*9,top-i*6+5,box-i*18,count*step+24)
      ctx.fillStyle=i?colors.panel:colors.raised
      ctx.fill()
      ctx.strokeStyle=i?colors.line:colors.edge
      ctx.stroke()
    }
    for(let i=0;i<count;i++){
      const row=rows[compare?Math.floor(i/2):i]
      const y=top+17+(i+.5)*step,x=left+54
      const elapsed=at-320-i*1000
      const done=compare?i%2===1:elapsed>=800
      if(i){
        ctx.fillStyle=colors.line
        ctx.fillRect(left+16,y-step/2,box-32,1)
      }
      ctx.save()
      ctx.translate(left+20,y-9)
      ctx.strokeStyle=colors.sub
      ctx.lineWidth=1.35
      ctx.lineJoin='round'
      ctx.stroke(new Path2D(compare && done?'M1 1v9h13m-5-5 5 5-5 5':'M1 1h8l5 5v11H1ZM9 1v5h5M4 10h7M4 13h5'))
      ctx.restore()
      for(const {char,start,span} of row.glyphs) {
        const age=compare?(done?100:-1):elapsed-start*700/(row.width-1)
        const pos=x+start*cell
        if(age<0){
          ctx.fillStyle=colors.ink
          ctx.fillText(char,pos,y)
        }else{
          for(let j=0;j<span;j++){
            const fixed=age>=100
            ctx.fillStyle=fixed?colors.silver:colors.sub
            ctx.fillText(fixed?row.code[start+j]:pool[(i*13+(start+j)*5+Math.floor(age/50))%pool.length],pos+cell*j,y)
          }
        }
      }
      ctx.fillStyle=done?colors.accent:colors.edge
      ctx.beginPath()
      ctx.arc(left+box-24,y,2,0,2*Math.PI)
      ctx.fill()
    }
  }
  function paint() {
    if(reduced.matches){ draw('static'); return }
    if(stopped){ draw('play',Infinity); return }
    if(phase==='fade'){
      // Crossfade: encrypted state underneath, plaintext state faded in on top (smoothstep), no flash.
      const t=Math.min(1,fade/FADE), a=t*t*(3-2*t)
      draw('play',Infinity)
      ctx.save(); ctx.globalAlpha=a; draw('play',0,false); ctx.restore()
      return
    }
    draw('play',phase==='play'?time:Infinity)
  }
  function tick(now){
    frame=0
    // Don't rely only on the media query 'change' event (it can be missed); re-check every frame.
    if(reduced.matches){ schedule(); return }
    const dt=last==null?0:Math.min(now-last,100) // clamp: never replay a long gap as a burst
    last=now
    // Carry leftover time across phase boundaries so timings stay exact.
    let left=dt
    while(left>0){
      if(phase==='play'){
        const need=playEnd()-time
        if(left<need){ time+=left; left=0 } else { left-=need; time=playEnd(); phase='hold'; canvas.dataset.animDone='1' }
      }else if(phase==='hold'){
        const need=HOLD-hold
        if(left<need){ hold+=left; left=0 } else { left-=need; hold=0; phase='fade' }
      }else{
        const need=FADE-fade
        if(left<need){ fade+=left; left=0 } else { left-=need; fade=0; phase='play'; time=0; cycle++; canvas.dataset.animCycle=String(cycle) }
      }
    }
    canvas.dataset.animPhase=phase
    if(dt===0 || now-(drawn||0)>=1000/24 || phase!=='play'){ paint(); drawn=now }
    frame=requestAnimationFrame(tick)
  }
  function schedule(){
    if(frame) cancelAnimationFrame(frame)
    frame=0
    last=null
    if(reduced.matches){
      phase='play'; time=0; hold=0; fade=0
      canvas.dataset.anim='static'
      canvas.dataset.animDone='1'
      canvas.dataset.animPhase='static'
      paint()
    }else{
      delete canvas.dataset.anim
      if(stopped){ paint(); return }
      if(visible && !document.hidden && !drag) frame=requestAnimationFrame(tick)
    }
  }
  const observer=new IntersectionObserver(([entry])=>{visible=entry.isIntersecting;schedule()})
  canvas.redraw=layout
  canvas.dataset.animCycle='0'
  layout()
  reduced.addEventListener('change',schedule)
  narrow.addEventListener('change',layout)
  document.addEventListener('visibilitychange',schedule)
  observer.observe(canvas)
  schedule()
  return state=>{
    drag=state==='drag'
    if(state==='stop'){stopped=true;observer.disconnect();canvas.dataset.animDone='1'}
    schedule()
  }
}
