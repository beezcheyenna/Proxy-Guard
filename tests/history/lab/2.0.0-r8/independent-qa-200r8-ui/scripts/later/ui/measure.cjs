if (typeof process === 'undefined' || process.env.PG_HISTORY !== 'disconnected') throw new Error('Isolated historical fixture required');
const controls='.pg-guard button,.pg-guard a.cbi-button,.pg-guard input:not([type=hidden]),.pg-guard textarea,.pg-guard select,.pg-guard summary,.pg-guard .add-item .btn,.pg-guard .add-item .cbi-button,.pg-guard .cbi-dynlist .item,.pg-guard .cbi-tabmenu a,.pg-guard .cbi-checkbox label,.cbi-page-actions .btn,.cbi-page-actions button,.cbi-page-actions input,.cbi-page-actions .cbi-button'
const modalControls='.modal button,.modal input:not([type=hidden]),.modal textarea,.modal select,.modal label,.modal .btn'
async function measure(label,modal=false,photo=true){
 const result=await p.evaluate(({selector,modal})=>{
  const root=document.documentElement, vs=document.querySelector('.pg-guard'), box=e=>e.getBoundingClientRect(), fmt=x=>Math.round(x*100)/100
  const activeTab=document.querySelector('.cbi-tabmenu li.cbi-tab,.cbi-tabmenu li.active')?.dataset.tab
  const active=e=>{const tab=e.closest('.cbi-tabcontainer');return (!tab||!tab.dataset.tab||tab.dataset.tab===activeTab)&&(modal||!e.closest('.modal'))}
  const elements=[...document.querySelectorAll(selector)].filter(e=>active(e)&&e.getClientRects().length&&e.offsetWidth&&getComputedStyle(e).visibility!=='hidden')
  const visible=e=>e&&active(e)&&getComputedStyle(e).visibility!=='hidden'&&e.getClientRects().length&&e.offsetWidth
  const sel=e=>e.id||e.className||e.tagName
  const pos=e=>{const r=box(e);return [r.left,r.top+scrollY,r.width,r.height].map(fmt)}
  const hits=e=>{
   const r=box(e),h=(x,y)=>{const t=document.elementFromPoint(x,y);return t&&(t===e||e.contains(t)||t.control===e||e.control===t)?1:0}
   let x=r.left+r.width/2,y=r.top+r.height/2
   return [h(x,y),h(r.left+1.2,y),h(r.right-1.2,y),h(x,r.top+1.2),h(x,r.bottom-1.2)].join('')
  }
  const sc=scrollY
  scrollTo({left:0,top:sc,behavior:'instant'})
  const info={viewport:[innerWidth,innerHeight],dpr:devicePixelRatio,scale:visualViewport.scale,doc:[root.clientWidth,root.scrollWidth],lang:root.lang,dir:getComputedStyle(vs).direction,theme:[...document.styleSheets].map(a=>a.href?.split('?')[0]).filter(Boolean).filter(s=>s.includes('cascade')||s.includes('argon')||s.includes('bootstrap')),version:vs.querySelector('.pg-log-actions p:last-child')?.innerText,active:document.querySelector('.cbi-tabmenu li.cbi-tab,.cbi-tabmenu li.active')?.dataset.tab||document.querySelector('.cbi-tabcontainer[data-tab-active=true]')?.dataset.tab}
  const tabs=document.querySelector('.pg-guard .cbi-tabmenu')
  if(tabs)info.tabs=[tabs.clientWidth,tabs.scrollWidth,getComputedStyle(tabs).overflowX]
  const all=[...document.querySelectorAll(modal?'.modal *':'.pg-guard *,.cbi-page-actions *')].filter(e=>visible(e)&&!e.closest('.cbi-tabmenu'))
  info.out=all.filter(e=>box(e).left<-.01||box(e).right>root.clientWidth+.01).map(e=>[sel(e),pos(e),sel(e.closest('.cbi-value')||e.parentElement)]).slice(0,35)
  info.controls=elements.map(e=>{
   const r=pos(e), cs=getComputedStyle(e), li=e.closest('.cbi-value'), group=e.closest('.pg-tools-row,.pg-log-actions,.cbi-page-actions,.pg-setup-footer,.cbi-tabmenu,.add-item')
   const meta={tag:e.tagName,id:sel(e),key:li?.id?.replace('cbi-proxy_guard-main-',''),group:group?.className,text:(e.tagName==='SELECT'?e.selectedOptions[0]?.text:e.innerText||e.value||'')?.trim()?.slice(0,100),r,delta:[e.clientWidth?e.scrollWidth-e.clientWidth:0,e.clientHeight?e.scrollHeight-e.clientHeight:0],disabled:!!e.disabled,tab:e.tabIndex,line:cs.lineHeight,overflow:cs.overflow}
   if(e.matches('.add-item *')&&e!==e.parentNode.querySelector('input')){
    const i=e.closest('.add-item').querySelector('input:not([type=hidden])')
    if(i){const q=pos(i);meta.pair=[fmt(r[1]-q[1]),fmt(r[3]-q[3]),fmt(Math.max(r[0]-q[0]-q[2],q[0]-r[0]-r[2]))]}
   }
   return meta
  })
  elements.forEach((e,i)=>{
   e.scrollIntoView({block:'center',inline:'nearest',behavior:'instant'})
   scrollTo({left:0,top:scrollY,behavior:'instant'})
   const m=info.controls[i];m.hits=hits(e)
   if(e.matches('.cbi-dynlist .item')){
    const r=box(e),c=getComputedStyle(e,'::after'),w=parseFloat(c.width)||30, x=r.right-w/2, y=r.top+r.height/2
    const ok=(x,y)=>e.contains(document.elementFromPoint(x,y))
    m.remove=[c.content,c.width,c.right,c.left,ok(x,y),ok(Math.min(r.right-2,root.clientWidth-2),y)]
   }
   if(m.hits!=='11111'){
    const b=box(e);m.hitBox=pos(e);m.center=sel(document.elementFromPoint(b.left+b.width/2,b.top+b.height/2)||document.body)
    e.scrollIntoView({block:'center',inline:'center',behavior:'instant'});m.scrolled=hits(e)
   }
  })
  scrollTo({left:9999,top:sc,behavior:'instant'});info.maxX=scrollX
  scrollTo({left:-9999,top:sc,behavior:'instant'});info.minX=scrollX
  scrollTo({left:0,top:sc,behavior:'instant'})
  return info
 },{selector:modal?modalControls:controls,modal})
 mark('geometry.'+label,result)
 if(photo)await p.screenshot({path:label+'.png',fullPage:!modal,timeout:16000})
 return result
}
async function gotoTab(n){
 const a=p.locator('.cbi-tabmenu li[data-tab="'+n+'"] a').first()
 await a.click({timeout:3600});await p.waitForTimeout(230)
}
async function grid(){
 mark('runtime',{node:process.version,chrome:browser.version(),playwright:require('playwright/package.json').version})
 for(const language of process.argv.slice(3)){
  await act('lang-'+language,async()=>{
   await openPage(language,320)
   await p.evaluate(()=>document.fonts.ready)
   const lng=language.split('-')[0]
   if(await wizard().isVisible()){
    await measure(lng+'-320-wizard',true)
    await wizard().locator('.pg-setup-footer button').first().click({timeout:6000})
    await p.waitForTimeout(590)
   }
   const loc=await inspect()
   mark('language.'+language,[loc.tabs,loc.tools,loc.state])
   const notify=()=>p.locator('.pg-https-notice')
   for(const [width,height] of [[320,720],[360,800],[390,844],[768,1024],[1440,960]]){
    await p.setViewportSize({width,height});await sleep(220)
    for(const n of ['scope','general','connection','schedule','fast','health','api']){
     const id=lng+'-'+width+'-'+n
     await act(id,async()=>{
      await gotoTab(n)
      const z=await measure(id)
      mark('active.'+id,z.active,n);mark('version.'+id,z.version,'2.0.0 (r8)');mark('direction.'+id,z.dir,lng==='fa'?'rtl':'ltr')
      if(n==='scope'&&width<=390){
       const row=item('dns_ports')
       await row.evaluate(e=>{e.scrollIntoView({block:'center'});scrollTo(0,scrollY)})
       await p.screenshot({path:id+'-detail.png'})
      }
      if(n==='connection'){
       mark('notice-before.'+id,await notify().isVisible(),false)
       await field('check_mode').selectOption('web',{timeout:3000});await sleep(145)
       mark('notice-after.'+id,await notify().isVisible(),true,await notify().allInnerTexts())
       await measure(id+'-web')
       await field('check_mode').selectOption('public',{timeout:3000});await sleep(130)
       mark('notice-reset.'+id,await notify().isVisible(),false)
      }
     })
    }
   }
  })
 }
}
