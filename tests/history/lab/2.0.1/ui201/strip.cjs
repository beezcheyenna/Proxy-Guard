async function run(){
 for(const lang of ['ru-RU','fa-IR','ja-JP','en-US','zh-CN']){
  const l=lang.split('-')[0]
  await openPage(lang,320);await later()
  const row=p.locator('.pg-guard .cbi-tabmenu')
  const sample=async(id,expectedKey)=>{
   await row.evaluate(n=>n.scrollIntoView({block:'center',inline:'nearest',behavior:'instant'}));await sleep(480)
   const d=await row.evaluate(strip=>{
    const sel=strip.querySelector('li.cbi-tab a,li.active a')
    const box=strip.getBoundingClientRect(),r=sel.getBoundingClientRect()
    const clamp=v=>Math.round(v*10)/10
    let range=document.createRange()
    range.selectNodeContents(sel)
    const lines=[...range.getClientRects()].map(rect=>{
     const x=(rect.right+rect.left)/2,y=(rect.bottom+rect.top)/2
     const inLink=(x,y)=>sel.contains(document.elementFromPoint(x,y))
     const h=inLink(x,y)
     return [clamp(rect.left),clamp(rect.right),clamp(rect.top),clamp(rect.bottom),h,inLink(rect.left+1,y),inLink(rect.right-1,y)]
    })
    let max={left:0,top:0,bottom:0,right:0}
    for(let a=sel;a&&a!==document.body;a=a.parentElement){
     const css=getComputedStyle(a),b=a.getBoundingClientRect()
     if(css.overflowX==='visible'&&css.overflowY==='visible')continue
     for(const [x,x2,y,y2]of lines){
      if(css.overflowX!=='visible'){max.left=Math.max(max.left,b.left-x);max.right=Math.max(max.right,x2-b.right)}
      if(css.overflowY!=='visible'){max.top=Math.max(max.top,b.top-y);max.bottom=Math.max(max.bottom,y2-b.bottom)}
     }
    }
    return {width:innerWidth,dir:getComputedStyle(strip).direction,key:sel.closest('li').dataset.tab,active:document.querySelector('.pg-guard [data-tab-active="true"]')?.dataset.tab,
      label:sel.innerText,strip:[box.x,box.right,box.top,box.bottom,strip.scrollLeft,strip.clientWidth,strip.scrollWidth],rect:[r.x,r.right,r.top,r.bottom],lines,max,styles:[getComputedStyle(sel).whiteSpace,getComputedStyle(sel.closest('li')).whiteSpace,getComputedStyle(strip).overflowX]}
   })
   mark('strip.'+id,[d.key,d.active],[expectedKey,expectedKey],d)
   if([320,768].includes(d.width)||Object.values(d.max).some(v=>v>1))await p.screenshot({path:'strip-'+id+'.png'})
  }
  await sample(l+'-320-initial','general')
  for(const width of [320,768,1440]){
   await p.setViewportSize({width,height:930});await sleep(330)
   for(const key of ['scope','connection','schedule','fast','health','api','general']){
    await act(l+width+key,async()=>{
     await row.locator('li[data-tab="'+key+'"] a').click({timeout:4400})
     await sample(l+'-'+width+'-'+key,key)
    })
   }
  }
 }
 mark('verdict',events.filter(e=>e.result==='review').map(e=>e.id),[])
}
