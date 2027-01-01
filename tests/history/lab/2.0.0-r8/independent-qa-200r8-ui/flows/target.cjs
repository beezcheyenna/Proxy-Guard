async function checkEdge(){
 await openPage();await later();await tab('general')
 const active=async()=>p.locator('.cbi-tabmenu li.cbi-tab,.cbi-tabmenu li.active').first().getAttribute('data-tab')
 for(const target of ['scope','general','connection']){
  const selector=p.locator('.cbi-tabmenu li[data-tab="'+target+'"] a').first()
  await selector.evaluate(x=>x.scrollIntoView({block:'center'}));await sleep(300)
  const data=await selector.evaluate(x=>{
   const rect=o=>{
    const r=o.getBoundingClientRect(),css=getComputedStyle(o)
    return {x:r.left,y:r.top,w:r.width,h:r.height,padding:css.padding,margin:css.margin,line:css.lineHeight,display:css.display}
   }
   const li=x.closest('li'),a=rect(x),box=rect(li),X=a.x+a.w/2
   const lookup=(y)=>document.elementFromPoint(X,y)?.closest('li')?.dataset.tab
   return {anchor:a,li:box,x:X,rows:[...document.querySelectorAll('.cbi-tabmenu li[data-tab]')].map(el=>[el.dataset.tab,rect(el),rect(el.querySelector('a'))]),hit:Array.from({length:15},(_,i)=>[box.y+box.h+i-7,lookup(box.y+box.h+i-7)])}
  })
  mark('edge.bounds.'+target,data)
  const top=data.li.y,bottom=top+data.li.h
  for(const [region,y]of [['gap',data.anchor.y+data.anchor.h-2],['border',bottom-1],['center',top+data.li.h/2]]){
   if((await active())===target)await tab(target==='scope'?'general':'scope')
   const rect=await selector.boundingBox()
   if(Math.abs(rect.y-data.anchor.y)>.5){mark('shift',rect);break}
   const prior=await active()
   await p.screenshot({path:target+'-'+region+'-before.png'})
   await p.mouse.click(data.x,y);await sleep(450)
   const value=await active()
   await p.screenshot({path:target+'-'+region+'-after.png'})
   mark('edge.'+target+'.'+region,value,region==='gap'?undefined:target,{wanted:target,xy:[data.x,y],prior,paintedRowRange:[top,bottom]})
  }
 }
}
