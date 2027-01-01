async function run(){
 await openPage('zh-CN',768)
 if(await wizard().isVisible())await later()
 await gotoTab('scope')
 const bar=p.locator('.pg-tools-row')
 const snap=()=>bar.evaluate(b=>{
  const a=b.querySelector('.cbi-button:last-child'),box=b.getBoundingClientRect(),r=a.getBoundingClientRect(),y=r.top+r.height/2
  const ok=x=>a.contains(document.elementFromPoint(x,y))
  return {width:innerWidth,doc:document.documentElement.scrollWidth,scroll:b.scrollLeft,limit:b.scrollWidth-b.clientWidth,
   clip:Math.round(100*Math.max(0,r.right-box.right))/100,focused:document.activeElement===a,
   center:ok(r.x+r.width/2),right:ok(r.right-1.2),text:a.textContent}
 })
 for(const width of [768,601,640,720,760,768,775,780,800,820,1024]){
  const id='bar-'+width+(width===768&&events.some(e=>e.id==='bar-768.before')?'-second':'')
  await p.setViewportSize({width,height:1024});await sleep(350)
  await bar.evaluate(b=>{b.scrollIntoView({block:'center'});b.scrollLeft=0})
  await bar.focus();await sleep(380)
  mark(id+'.before',await snap())
  for(let i=0;i<9;i++){
   await p.keyboard.press('Tab')
   await sleep(100)
   if((await snap()).focused)break
  }
  await sleep(1180)
  const v=await snap()
  mark(id+'.tab',v)
  mark(id+'.access',[v.focused,v.width===v.doc,v.center],[true,true,true])
  await p.screenshot({path:id+'-tab.png'})
  if(v.clip>0){
   const rect=await bar.boundingBox()
   await p.mouse.move(rect.x+rect.width/2,rect.y+rect.height/2)
   await p.mouse.wheel(480,0);await sleep(620)
   const w=await snap()
   mark(id+'.scroll',w)
   mark(id+'.scroll-hit',[w.center,w.right,w.clip],[true,true,0])
   await p.screenshot({path:id+'-scroll.png'})
  }
 }
 const before=await p.locator('.pg-tools-row .cbi-button').last().innerText()
 mark('diagnostic.name',before)
 await p.keyboard.press('Enter')
 const actions=p.locator('body.modal-overlay-active .modal .pg-dialog-actions,body.modal-overlay-active .modal').last()
 await actions.waitFor({state:'visible',timeout:12000})
 await sleep(950);mark('dialog.buttons',await p.locator('.modal button').allInnerTexts())
 await p.screenshot({path:'diagnostic.png'})
 const reviews=events.filter(e=>e.result==='review')
 mark('verdict',reviews.map(x=>x.id),[])
}
