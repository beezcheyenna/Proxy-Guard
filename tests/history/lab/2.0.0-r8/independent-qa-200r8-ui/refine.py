if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
p=P('scripts/later/ui/measure.cjs');s=p.read_text()
s=s.replace('const elements=',"""const activeTab=document.querySelector('.cbi-tabmenu li.cbi-tab,.cbi-tabmenu li.active')?.dataset.tab
  const active=e=>{const tab=e.closest('.cbi-tabcontainer');return (!tab||!tab.dataset.tab||tab.dataset.tab===activeTab)&&(modal||!e.closest('.modal'))}
  const elements=""").replace('filter(e=>e.getClientRects()', 'filter(e=>active(e)&&e.getClientRects()').replace('visible=e=>e&&e.getClientRects()', "visible=e=>e&&active(e)&&getComputedStyle(e).visibility!=='hidden'&&e.getClientRects()")
s=s.replace('const m=info.controls[i];m.hits=hits(e)',"""const m=info.controls[i];m.hits=hits(e)
   if(e.matches('.cbi-dynlist .item')){
    const r=box(e),c=getComputedStyle(e,'::after'),w=parseFloat(c.width)||30, x=r.right-w/2, y=r.top+r.height/2
    const ok=(x,y)=>e.contains(document.elementFromPoint(x,y))
    m.remove=[c.content,c.width,c.right,c.left,ok(x,y),ok(Math.min(r.right-2,root.clientWidth-2),y)]
   }""")
s=s.replace("await sleep(185)","await sleep(220)").replace('await p.waitForTimeout(110)','await p.waitForTimeout(230)')
s=s.replace("if(photo)await p.screenshot", "if(photo)await p.screenshot")
p.write_text(s)
