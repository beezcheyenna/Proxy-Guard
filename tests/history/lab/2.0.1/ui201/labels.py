if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import shutil
d=P('scripts/labels')
shutil.copytree('scripts/base',d)
f=d/'ui/check.cjs'
s=f.read_text()
s=s[:s.index('async function grid(){')]+P('labels.cjs').read_text()+s[s.rindex(';(async()=>{'):]
s=s.replace("label.cbi-value-title",'label[for^="widget.cbid."]')
s=s.replace("   await gotoTab(tab);await sleep(330)", """   await gotoTab(tab);await sleep(430)
   const tabs=await p.evaluate(()=>{
    const strip=document.querySelector('.cbi-tabmenu')
    const el=strip.querySelector('[data-tab].cbi-tab a,[data-tab].active a')
    if(!el)return null
    const r=el.getBoundingClientRect(),s=strip.getBoundingClientRect()
    return [el.innerText,r.x,r.right,s.x,s.right,strip.scrollLeft,strip.clientWidth,strip.scrollWidth,innerWidth,el.closest('[data-tab]').dataset.tab]
   })
   mark('tab.'+l+'-'+tab,tabs)
   if(width===320&&['general','api'].includes(tab))await p.screenshot({path:l+'-strip-'+tab+'.png',fullPage:true})""")
f.write_text(s)

