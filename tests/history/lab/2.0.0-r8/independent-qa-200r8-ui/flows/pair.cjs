async function pairMatrix(next){
 for(const width of [320,360,390,768,1366]){
  await p.setViewportSize({width,height:844});await sleep(255)
  const data=await p.locator('.modal button').evaluateAll(els=>{
   const d=document.documentElement
   const buttons=els.filter(e=>e.offsetWidth>0).map(el=>{
    const r=el.getBoundingClientRect(),x=r.left+r.width/2,y=r.top+r.height/2,h=(a,b)=>el.contains(document.elementFromPoint(a,b))
    return {text:el.innerText,box:[r.x,r.y,r.width,r.height],width:[el.clientWidth,el.scrollWidth],height:[el.clientHeight,el.scrollHeight],line:getComputedStyle(el).lineHeight,disabled:el.disabled,hits:[h(x,y),h(r.left+2,y),h(r.right-2,y),h(x,r.top+2),h(x,r.bottom-2)],edge:[h(x,r.top+0.7),h(x,r.bottom-0.7)]}
   })
   return {doc:[d.clientWidth,d.scrollWidth],buttons}
  })
  mark('pair.'+next+'.'+width,data)
  await p.screenshot({path:'pair-'+next+'-'+width+'.png'})
 }
 await p.setViewportSize({width:390,height:844});await sleep(350)
}
