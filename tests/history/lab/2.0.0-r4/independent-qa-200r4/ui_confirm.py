if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import shutil
from pathlib import Path as P
dst=P('extras/uicheck')
shutil.copytree('extras/uitime',dst)
p=dst/'ui/check.cjs'
s=p.read_text()
old="await trial.waitFor({state:'hidden',timeout:60000})"
new="""await sleep(1800)
    const probeTab=p.locator('.cbi-tabmenu li[data-tab="general"]').first()
    await probeTab.click({trial:true,timeout:19000})
    mark(name+'.actionable',true)
    mark(name+'.modal',await trial.evaluateAll(nodes=>nodes.slice(0,1).map(node=>{
      let chain=[]
      for(let x=node;x;x=x.parentElement){
       const r=x.getBoundingClientRect(),s=getComputedStyle(x),hit=document.elementFromPoint(r.x+r.width/2,r.y+r.height/2)
       chain.push({tag:x.tagName,css:x.className,opacity:s.opacity,visibility:s.visibility,events:s.pointerEvents,bounds:[r.x,r.y,r.width,r.height],hit:x.contains(hit)})
      }
      return chain
    })))
    await screen(name+'-confirmed')"""
assert s.count(old)==1
s=s.replace(old,new)
p.write_text(s)

