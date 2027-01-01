if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
f=P('scripts/upgrade/ui/measure.cjs')
s=f.read_text()
assert 'toolbar-visibility' not in s
s=s.replace(" await act('dns',keys)", """ await act('toolbar-visibility',async()=>{
  for(const width of [601,768,820,1024]){
   await p.setViewportSize({width,height:1024});await gotoTab('scope');await sleep(320)
   const bar=p.locator('.pg-tools-row')
   await bar.evaluate(b=>{b.scrollLeft=0;b.scrollIntoView({block:'center'})})
   await sleep(270)
   const state=()=>bar.evaluate(b=>{
    const box=b.getBoundingClientRect(), buttons=[...b.querySelectorAll('.cbi-button')]
    const a=buttons.at(-1), r=a.getBoundingClientRect()
    return {pageWidth:document.documentElement.scrollWidth,boxWidth:b.clientWidth,contentWidth:b.scrollWidth,overflow:getComputedStyle(b).overflowX,scrollLeft:b.scrollLeft,last:r.right,right:box.right,
     cut:Math.round(100*Math.max(0,r.right-box.right))/100,visible:r.right<=box.right+.1&&r.left>=box.left-.1,
     focused:document.activeElement===a,buttons:buttons.length,hit:a.contains(document.elementFromPoint(r.right-1.2,r.top+r.height/2))}
   })
   const before=await state()
   mark('toolbar.before.'+width,before)
   await shot('toolbar-before-'+width)
   await bar.focus()
   for(let n=0;n<9;n++){
    await p.keyboard.press('Tab');await sleep(120)
    if((await state()).focused)break
   }
   const after=await state()
   mark('toolbar.after.'+width,after)
   mark('toolbar.tab.'+width,[after.buttons,after.pageWidth,after.focused,after.visible,after.hit],[7,width,true,true,true])
   await shot('toolbar-after-'+width)
  }
  await p.setViewportSize({width:320,height:720})
 })
 await act('dns',keys)""")
f.write_text(s)

