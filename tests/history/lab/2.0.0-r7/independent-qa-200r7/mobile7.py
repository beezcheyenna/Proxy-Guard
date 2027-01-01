if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import shutil
kit=P('scripts/mobile7');shutil.copytree('scripts/standardr',kit)
p=kit/'ui/check.cjs';s=p.read_text()
old="   mark('mobile.'+w+'.'+n+'.active',a[0]||a[1],n)"
assert old in s
s=s.replace(old,"""   if(n==='scope'||n==='general'){
    const view=await p.evaluate(()=>{
     const root=document.documentElement
     window.scrollTo(0,window.scrollY)
     const box=el=>{
      const r=el.getBoundingClientRect()
      return [el.tagName,el.id||el.className,Math.round(r.left*10)/10,Math.round(r.right*10)/10,el.clientWidth,el.scrollWidth]
     }
     const full=[...document.querySelectorAll('.pg-guard *,.cbi-page-actions *')].filter(e=>e.offsetWidth>0&&!e.closest('.cbi-tabmenu'))
     const beyond=full.filter(e=>e.getBoundingClientRect().right>root.clientWidth+.1||e.getBoundingClientRect().left<-.1).map(e=>[box(e),box(e.parentElement),box(e.closest('.cbi-value')||e.parentElement)])
     const controls=full.filter(e=>e.matches('button,input,select,textarea,.cbi-button')).map(box)
     const sc=window.scrollY
     window.scrollTo(999,sc);const maxX=window.scrollX;window.scrollTo(0,sc)
     return {width:root.clientWidth,doc:root.scrollWidth,maxX,beyond:beyond.slice(0,15),controls:controls.filter(v=>v[3]>root.clientWidth||v[2]<0)}
    })
    mark('measure.'+w+'.'+n,view)
    if(w===320&&n==='scope'){
     await screen('m320-scope')
     const last=p.locator('#cbi-proxy_guard-main-dns_ports .cbi-button-add,#cbi-proxy_guard-main-dns_ports .add-item button,#cbi-proxy_guard-main-dns_ports .add-item .btn').last()
     if(await last.count()){
      await last.scrollIntoViewIfNeeded()
      mark('add.geometry',await last.evaluate(e=>{const r=e.getBoundingClientRect();return [r.left,r.right,innerWidth,e.contains(document.elementFromPoint(r.left+r.width/2,r.top+r.height/2))]}))
      await p.screenshot({path:'m320-local.png'})
     }
    }
   }
"""+old)
p.write_text(s)
