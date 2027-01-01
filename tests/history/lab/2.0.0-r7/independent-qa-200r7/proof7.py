if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import shutil
kit=P('scripts/proof7');shutil.copytree('scripts/edgesr',kit)
p=kit/'ui/check.cjs'
s=p.read_text()
z=P('scripts/trialb/ui/check.cjs').read_text()
z=z[z.index(" p.on('response',async r=>{",z.index("async function register7")):z.index("}\nasync function wait7(")]
z=z.replace('trace.push(event);','')
s=s.replace(" p.on('dialog',async d=>",z+" p.on('dialog',async d=>")
old="    await trial.waitFor({state:'hidden',timeout:19000})"
assert s.count(old)==1
s=s.replace(old,"""    let confirmedAt=Date.now(),first=true,hiddenAt=0,usable=false,recorded=new Set()
    const dest=scene==='ui-swap4'?'connection':'schedule'
    while(Date.now()-confirmedAt<34000){
     const dt=Date.now()-confirmedAt
     if(panelLoop)await panelLoop()
     const check=await p.evaluate(dest=>{
      const button=[...document.querySelectorAll('button')].find(e=>/^(Keep these settings|确认保留此配置)$/.test(e.innerText.trim()))
      const target=document.querySelector('.cbi-tabmenu li[data-tab="'+dest+'"]')
      function desc(e){
       if(!e)return null
       const r=e.getBoundingClientRect(),top=document.elementFromPoint(r.x+r.width/2,r.y+r.height/2),anc=[]
       let opacity=1
       for(let a=e;a&&a!==document.documentElement;a=a.parentElement){
        const css=getComputedStyle(a)
        opacity*=Number(css.opacity)
        if(a===e||a.id==='modal_overlay'||a.classList.contains('modal')||css.opacity!=='1'||css.visibility!=='visible'||css.transform!=='none')anc.push([a.id,a.className,css.opacity,css.display,css.visibility,css.transform,css.pointerEvents])
       }
       return {hit:!!top&&e.contains(top),disabled:e.disabled,top:top&&[top.tagName,top.id,top.className],xywh:[r.x,r.y,r.width,r.height].map(Math.round),opacity,anc}
      }
      return {body:document.body.className,trial:desc(button),tab:desc(target)}
     },dest)
     mark(name+'.hit-test',{ms:dt,...check})
     if(!check.trial?.hit&&check.tab?.hit){
      if(!hiddenAt)hiddenAt=Date.now()
      if(Date.now()-hiddenAt>1700&&dt>=2250){usable=true;break}
     }else hiddenAt=0
     for(const sec of [2,8,19,30])if(!recorded.has(sec)&&dt>=1000*sec){await screen(name+'-after'+sec);recorded.add(sec)}
     await sleep(275)
    }
    mark(name+'.ready',usable,true)
    await screen(name+'-before-next')
    if(!usable)return false
    await tab(dest)
    mark(name+'.click-after',true,true)
    if(dest==='schedule')await tab('general')
""")
p.write_text(s)

