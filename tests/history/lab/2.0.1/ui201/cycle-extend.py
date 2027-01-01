if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
p=P('scripts/cycle/ui/check.cjs')
s=p.read_text()
s=s.replace("await field('schedule_start').fill('23:00');await field('schedule_end').fill('01:00')","await field('schedule_start').fill('23:00:00');await field('schedule_end').fill('01:00:00')")
s=s[:s.index('   const box=item(k).locator')]+"""   await flag(k,true)
   return await field(k).isChecked()
  }
"""+s[s.index('  const snap=async id=>'):]
s=s.replace("  await act(l+'-general'", """  await act(l+'-toolbar',async()=>{
   await gotoTab('scope')
   const row=p.locator('.pg-tools-row')
   for(const width of [320,720,760,768,820]){
    await p.setViewportSize({width,height:1024});await sleep(300)
    await row.evaluate(el=>el.scrollIntoView({block:'center',behavior:'instant'}));await row.focus()
    for(let i=0;i<7;i++)await p.keyboard.press('Tab')
    await sleep(540)
    const z=await row.evaluate(e=>{
     const a=e.querySelector('.cbi-button:last-child'),r=a.getBoundingClientRect(),q=e.getBoundingClientRect()
     const check=x=>a.contains(document.elementFromPoint(x,r.top+r.height/2))
     return [document.activeElement===a,r.left>=q.left-.2&&r.right<=q.right+.2,check(r.left+1.2),check(r.right-1.2),e.scrollWidth-e.clientWidth]
    })
    mark(l+'.bar.'+width,z,[true,true,true,true,0])
    if(width===768)await p.screenshot({path:l+'-bar-768.png'})
   }
   await p.setViewportSize({width:320,height:940})
  })
  await act(l+'-general'""")
p.write_text(s)

