async function edges(lang){
 await openPage(lang,320);await later()
 for(const width of [320,360,390,768,1440]){
  const id='banner-'+lang.slice(0,2)+'-'+width
  await p.setViewportSize({width,height:width===320?720:900});await gotoTab('connection');await sleep(400)
  const record=async(phase)=>{
   const r=await p.evaluate(()=>{
    const box=e=>{const r=e.getBoundingClientRect();return [r.left,r.top,r.width,r.height,r.right]}
    const visible=e=>e.getClientRects().length&&e.offsetWidth>0
    const tags=[...document.querySelectorAll('[data-indicator]')].filter(visible)
    const rows=[...document.querySelectorAll('#cbi-proxy_guard-main-targets .item')].filter(visible)
    const links=rows.map(e=>{
     const s=e.querySelector('span'),style=getComputedStyle(s)
     const range=document.createRange();range.selectNodeContents(s)
     const a=range.getBoundingClientRect(),b=box(s),c=getComputedStyle(e,'::after'),rc=box(e)
     return {text:s.textContent,rect:rc,span:b,full:[a.left,a.width,a.right],css:[style.overflow,style.whiteSpace,style.textOverflow,style.paddingRight],remove:[c.content,c.width,c.right,c.left,c.position,c.backgroundColor],title:e.title||s.title}
    })
    const tab=document.querySelector('.cbi-tabmenu li.cbi-tab,.cbi-tabmenu li.active'),tabs=tab?.closest('.cbi-tabmenu')
    const root=document.documentElement
    scrollTo({left:999,top:scrollY,behavior:'instant'});const dx=scrollX;scrollTo({left:0,top:scrollY,behavior:'instant'})
    return {w:innerWidth,doc:root.scrollWidth,dx,tab:tab&&[tab.dataset.tab,box(tab),box(tabs),tabs.scrollLeft],indicators:tags.map(e=>[e.dataset.indicator,e.innerText,box(e)]),links}
   })
   mark(id+'.'+phase,r)
   if(phase==='web'){
    await p.evaluate(()=>scrollTo({top:0,left:0,behavior:'instant'}));await sleep(140)
    await p.screenshot({path:id+'-top.png'})
    await item('targets').evaluate(e=>{e.scrollIntoView({block:'center'});scrollTo({left:0,top:scrollY,behavior:'instant'})});await sleep(160)
    await p.screenshot({path:id+'-targets.png'})
   }
  }
  await record('initial');await choose('check_mode','web');await sleep(390);await record('web')
  await choose('check_mode','public');await sleep(280);await record('restored')
 }
}
