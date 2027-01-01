async function bottom(lang){
 await openPage(lang,320)
 if(await wizard().isVisible())await later()
 await gotoTab('general');await sleep(520)
 const bar=p.locator('.cbi-page-actions').last(),abbr=lang.slice(0,2)
 const press=async(which,key)=>{
  const x=bar.locator(which).first()
  const b=await x.boundingBox()
  await p.mouse.click(b.x+b.width/2,b.y+b.height/2);await sleep(1100)
  mark('feedback.'+key,[await field('socks_port').inputValue(),await p.locator('[data-indicator]').allInnerTexts(),await p.evaluate(()=>window.taps)])
 }
 const capture=async(key)=>{
  await p.evaluate(()=>scrollTo({top:document.documentElement.scrollHeight,left:0,behavior:'instant'}));await sleep(250)
  await p.screenshot({path:key+'.png'})
  mark(key,await bar.evaluate(e=>[...e.querySelectorAll('.cbi-button,.btn,button')].filter(x=>x.offsetWidth).map(x=>{
   const b=x.getBoundingClientRect(),s=getComputedStyle(x),matched=[]
   const search=rules=>{for(const r of rules){try{if(r.media&&!matchMedia(r.conditionText).matches)continue
    if(r.selectorText&&(x.matches(r.selectorText)||e.matches(r.selectorText))&&/width|flex|overflow|white-space/.test(r.style.cssText))matched.push([r.parentStyleSheet.href?.split('?')[0],r.selectorText.slice(0,130),r.style.cssText.slice(0,290)])
    if(r.cssRules)search(r.cssRules)
   }catch{}}};for(const st of document.styleSheets)try{search(st.cssRules)}catch{}
   return {id:x.className,label:x.innerText,title:x.title,disabled:x.disabled,rect:b.toJSON(),width:[x.clientWidth,x.scrollWidth],css:[s.whiteSpace,s.textOverflow,s.overflow],matched,hit:[[.5,.5],[.06,.5],[.94,.5],[.5,.06],[.5,.94]].map(([u,v])=>x.contains(document.elementFromPoint(b.left+b.width*u,b.top+b.height*v)))}
  })))
 }
 for(const w of [320,360,390,768]){
  await p.setViewportSize({width:w,height:700});await capture(abbr+'-actions-'+w)
 }
 await gotoTab('scope');await sleep(480)
 const input=item('dns_ports').locator('input:visible').last(), add=item('dns_ports').locator('.cbi-button-add').first()
 for(const w of [320,390,1440]){
  await p.setViewportSize({width:w,height:720})
  await item('dns_ports').evaluate(e=>e.scrollIntoView({block:'center'}));await sleep(270)
  await p.screenshot({path:abbr+'-plus-'+w+'.png'})
  mark(abbr+'.plus.'+w,await add.evaluate(e=>{
   const r=e.getBoundingClientRect(),s=getComputedStyle(e),a=document.createRange();a.selectNodeContents(e)
   return {rect:r.toJSON(),text:a.getBoundingClientRect().toJSON(),overflow:s.textOverflow,padding:s.padding,font:s.fontSize,scrollWidth:e.scrollWidth,clientWidth:e.clientWidth}
  }))
 }
 if(lang!=='ru-RU')return
 await p.setViewportSize({width:320,height:700})
 await input.fill('15353');await add.click();await sleep(550)
 const rm=item('dns_ports').locator('.item').filter({hasText:'15353'}).first()
 mark('plus.works',await rm.count(),1)
 if(await rm.count()){const b=await rm.boundingBox();await p.mouse.click(b.x+b.width-11,b.y+b.height/2);await sleep(850);mark('delete.works',await rm.count(),0)}
 await gotoTab('general')
 await p.evaluate(()=>{window.taps=[];document.addEventListener('click',e=>{if(e.target.closest('.cbi-page-actions'))window.taps.push([e.target.className,e.target.innerText,e.isTrusted,e.clientX,e.clientY])},true)})
 await edit('socks_port','1071');await capture('ru-reset-before')
 await press('.cbi-button-reset','reset')
 mark('reset.restored',await field('socks_port').inputValue(),'1070')
 await edit('socks_port','1072');await capture('ru-save-before')
 await press('.cbi-button-save','save');await sleep(1000);await capture('ru-staged')
 await p.reload({waitUntil:'domcontentloaded'});await p.locator('#pg-access-state').waitFor({timeout:30000});await sleep(1850)
 if(await wizard().isVisible())await later()
 await gotoTab('general')
 mark('save.reloaded',await field('socks_port').inputValue(),'1072')
 await screen('ru-staged-readback')
}
async function grid(){
 for(const lang of ['ru-RU','ja-JP'])await act('bottom.'+lang,()=>bottom(lang))
 await act('keys',keyboard)
 await act('zoom',zoomtest)
}
