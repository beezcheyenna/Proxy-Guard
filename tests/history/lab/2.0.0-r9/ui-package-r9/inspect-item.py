if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
q=P('scripts/upgrade/ui/scope-click.cjs')
s=q.read_text()
k="      await p.screenshot({path:'removed.png'})"
assert k in s
s=s.replace(k,k+"""
      await input.fill('15365')
      await last.click({timeout:4000});await sleep(1050)
      const nextRow=item('dns_ports').locator('.item').filter({hasText:'15365'}).first()
      const box=await nextRow.boundingBox()
      await p.evaluate(()=>{
       window.qaClick=[]
       document.addEventListener('click',e=>window.qaClick.push([e.target.tagName,e.isTrusted,e.clientX,e.clientY]),true)
      })
      await p.mouse.click(box.x+box.width/2,box.y+box.height/2)
      await sleep(650)
      mark('mobile.click.middle',[await p.evaluate(()=>window.qaClick),await values(),await input.inputValue()])
      await p.screenshot({path:'row-middle.png'})
      const state=await values()
      if(state.includes('15365')){
       const b=await nextRow.boundingBox()
       await p.mouse.click(b.x+b.width-18,b.y+b.height/2);await sleep(660)
      }
      await input.fill('')
      mark('mobile.click.cleanup',await values(),['53'])""")
q.write_text(s)

