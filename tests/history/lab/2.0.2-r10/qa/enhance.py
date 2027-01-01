if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
p=P('ui/active/check.cjs');s=p.read_text()
old=' if(revealed){\n  await api().click()'
assert s.count(old)==1
s=s.replace(old,""" if(revealed){
  for(const [w,h] of widths){
   await at(w,h)
   const cp=p.locator('.pg-credentials button').first()
   verify('uuid-copy-enabled-'+w,await cp.isEnabled(),true)
   await p.evaluate(()=>{
    window.copyTest={events:0,valid:false}
    document.addEventListener('copy',()=>{
     const f=document.querySelector('#pg-api-uuid')
     window.copyTest.events++
     window.copyTest.valid=!!f.value && f.selectionStart===0 && f.selectionEnd===f.value.length
    },{once:true})
   })
   await cp.click({timeout:3500})
   await sleep(180)
   verify('uuid-copy-actual-'+w,await p.evaluate(()=>window.copyTest.events===1 && window.copyTest.valid),true)
  }
  await at(1440,1000)
  await api().click()""")
s=s.replace("if(change)await shot('rollback',modal(),1440,1000)","""if(change){
   await shot('rollback',modal(),1440,1000)
   await p.setViewportSize({width:390,height:844})
   if(await modal().isVisible())await shot('rollback',modal(),390,844)
   await at(1440,1000)
  }""")
p.write_text(s)
p=P('narrow/pilot/check.cjs')
s=p.read_text().replace("mark(k+'-'+w,metrics)","""if(k==='proxy_client'){
      const label=await x.evaluate(e=>e.options[e.selectedIndex].text)
      if(metrics.value!=='auto'||label.trim()!=='Автоопределение')throw Error('unexpected client label '+label)
      metrics.label=label.trim()
     }
     mark(k+'-'+w,metrics)""")
p.write_text(s)

