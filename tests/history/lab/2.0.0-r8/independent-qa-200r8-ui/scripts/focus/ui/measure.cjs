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
const tool=i=>p.locator('#pg-tools .pg-tools-row > *').nth(i)
async function zoomtest(){
 await ctx.close();ctx=null
 const extension='/tmp/browser-zoom'
 fs.mkdirSync(extension,{recursive:true})
 fs.writeFileSync(extension+'/manifest.json',JSON.stringify({manifest_version:3,name:'Local layout zoom',version:'1.0',host_permissions:['http://10.77.0.1/*'],background:{service_worker:'zoom.js'}}))
 fs.writeFileSync(extension+'/zoom.js','chrome.runtime.onInstalled.addListener(()=>{});')
 const opt={locale:'zh-CN',extraHTTPHeaders:{'Accept-Language':'zh-CN,zh'},viewport:{width:1280,height:960},executablePath:process.env.PG_CHROMIUM,headless:true,args:['--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--disable-component-update','--disable-sync','--disable-extensions-except='+extension,'--load-extension='+extension],ignoreDefaultArgs:['--disable-extensions']}
 const persistent=await chromium.launchPersistentContext('/tmp/zoom-qa',opt)
 try{
  let worker=persistent.serviceWorkers()[0]
  if(!worker)worker=await persistent.waitForEvent('serviceworker',{timeout:7000}).catch(()=>null)
  mark('zoom.extension',!!worker)
  await openPage('zh-CN',1280,persistent);await later()
  await gotoTab('scope')
  if(worker){
   for(const [width,height,factor] of [[1280,960,1.25],[1280,960,1.5],[1280,960,2],[640,1440,2],[640,1440,1]]){
    await p.setViewportSize({width,height});await sleep(250)
    const result=await worker.evaluate(async(z)=>{
     const t=(await chrome.tabs.query({active:true})).find(e=>e.url?.startsWith('http://10.77.0.1/'))
     if(!t)return 'no active QA tab'
     await chrome.tabs.setZoom(t.id,z);return await chrome.tabs.getZoom(t.id)
    },factor);await sleep(500)
    const id='zoom-'+width+'-'+Math.round(factor*100)
    mark('zoom.readback.'+id,result,factor)
    const info=await measure(id+'-scope');mark('zoom.dpr.'+id,Number(info.dpr.toFixed(3)),factor)
    await item('dns_ports').evaluate(e=>{e.scrollIntoView({block:'center'});scrollTo(0,scrollY)})
    await p.screenshot({path:id+'-dns.png'})
    await gotoTab('connection');await choose('check_mode','web');await measure(id+'-web')
    await choose('check_mode','public');await gotoTab('scope')
   }
  }
  const cd=await ctx.newCDPSession(p)
  await cd.send('Emulation.setPageScaleFactor',{pageScaleFactor:1.5})
  await sleep(300);mark('pinch',await p.evaluate(()=>[innerWidth,devicePixelRatio,visualViewport.width,visualViewport.scale]))
  await p.screenshot({path:'pinch.png'})
 }finally{await persistent.close();ctx=null}
}
async function keyboard(){
 await openPage('zh-CN',320);await later()
 for(const width of [320,1440]){
  await p.setViewportSize({width,height:width===320?720:960})
  for(const [n,k] of [['scope','dns_ports'],['general','socks_port']]){
   await gotoTab(n);await sleep(550)
   const id='keys-'+width+'-'+n
   const inp=item(k).locator('input:visible').last()
   await inp.click()
   await p.screenshot({path:id+'-start.png'})
   const seq=[]
   for(let i=0;i<55;i++){
    await p.keyboard.press('Tab');await sleep(35)
    const a=await p.evaluate(()=>{
     const e=document.activeElement,t=e.closest('.cbi-tabcontainer'),b=e.getBoundingClientRect(),hit=document.elementFromPoint(b.x+b.width/2,b.y+b.height/2)
     return {id:e.id||e.className,tag:e.tagName,v:e.value,active:document.querySelector('.cbi-tabmenu li.cbi-tab,.cbi-tabmenu li.active')?.dataset.tab,tab:t?.dataset.tab,selected:t?.getAttribute('data-tab-active'),group:e.closest('#pg-tools')?.id,opacity:t&&getComputedStyle(t).opacity,height:t?.clientHeight,hit:hit&&(e.contains(hit)||hit.control===e),scroll:[scrollX,scrollY]}
    })
    seq.push(a)
    if(i===0||i===2||a.group)await p.screenshot({path:id+'-'+i+'.png'})
    if(a.group)break
   }
   mark('keys.'+id,seq)
  }
 }
 await p.setViewportSize({width:320,height:720});await gotoTab('scope');await sleep(500)
 const f=item('dns_ports').locator('input:visible').last();await f.click();await f.press('Tab')
 const hidden=await p.evaluate(()=>{const a=document.activeElement;return [a.id,a.value,a.closest('.cbi-tabcontainer')?.dataset.tab,document.querySelector('.cbi-tabmenu li.cbi-tab,.cbi-tabmenu li.active')?.dataset.tab]})
 mark('offtab.focus',hidden)
 if(hidden[2]==='connection'&&hidden[3]==='scope'&&hidden[1]==='public'){
  await p.keyboard.press('ArrowDown');await sleep(450)
  mark('offtab.changed',[await field('check_mode').inputValue(),await p.locator('.cbi-tabmenu li.cbi-tab,.cbi-tabmenu li.active').first().getAttribute('data-tab')])
  await p.screenshot({path:'hidden-changed.png'});await gotoTab('connection');await sleep(450);await screen('revealed')
  await choose('check_mode','public')
 }
}
async function modalTest(lang){
 await openPage(lang,320);await later();await p.setViewportSize({width:320,height:720})
 const prefix='dialog-'+lang.split('-')[0]
 for(const i of [4,5,6,3]){
  await tool(i).click({timeout:5500})
  const m=p.locator('#modal_overlay .modal,.modal').last()
  await m.waitFor({state:'visible',timeout:6000})
  await sleep(600)
  if(i===5){
   const d=m.locator('[aria-controls=pg-run-diagnostics]')
   if(await d.isVisible()){
    await d.click();mark(prefix+'.disabled',await d.isDisabled());await sleep(2400)
    mark(prefix+'.report',(await m.locator('#pg-run-diagnostics').innerText()).slice(0,140))
   }
  }
  await measure(prefix+'-'+i,true)
  mark(prefix+'.content'+i,(await m.innerText()).slice(0,240))
  if(i===6){
   const pending=p.waitForEvent('download',{timeout:6500});await m.locator('button').first().click()
   const file=await pending;const data=JSON.parse(fs.readFileSync(await file.path(),'utf8'))
   mark(prefix+'.download',[file.suggestedFilename(),data.format,data.version])
  }
  const close=i===3?m.locator('button').first():m.locator('button').last()
  await close.click({timeout:4800});await sleep(670)
  mark(prefix+'.closed'+i,await p.evaluate(()=>document.body.classList.contains('modal-overlay-active')),false)
 }
}
async function focusTrial(width){
 await openPage('zh-CN',width);await later();await gotoTab('scope');await sleep(400)
 const label='hidden-'+width
 const fields=async()=>{
  const x=await p.evaluate(()=>{
   const e=document.activeElement
   const path=[]
   for(let a=e;a&&a!==document.body;a=a.parentElement){
    const s=getComputedStyle(a);path.push({id:a.id||a.className,rect:a.getBoundingClientRect().toJSON(),opacity:s.opacity,overflow:s.overflow,display:s.display,visibility:s.visibility,tab:a.dataset.tab,active:a.dataset.tabActive})
   }
   return {active:document.querySelector('.cbi-tabmenu li.cbi-tab,.cbi-tabmenu li.active')?.dataset.tab,focus:e.id,selected:e.value,hit:e.contains(document.elementFromPoint(e.getBoundingClientRect().left+20,e.getBoundingClientRect().top+6)),path}
  })
  return x
 }
 const input=item('dns_ports').locator('input:visible').last()
 await input.click();await p.keyboard.press('Tab');await sleep(350)
 const a=await fields()
 mark(label+'.tab',a)
 await p.screenshot({path:label+'-tab.png'})
 if((a.focus||'').endsWith('.check_mode')&&a.active==='scope'&&a.selected==='public'){
  await p.keyboard.press('ArrowDown');await sleep(520)
  const b=await fields();mark(label+'.changed',b)
  await p.screenshot({path:label+'-changed.png'})
  await gotoTab('connection');await sleep(550)
  const c=await field('check_mode').inputValue();mark(label+'.revealed',c)
  await item('check_mode').evaluate(e=>e.scrollIntoView({block:'center'}))
  await p.screenshot({path:label+'-revealed.png'})
  await choose('check_mode','public')
 }
}
async function grid(){
 for(const w of [320,1440])await act('focus'+w,()=>focusTrial(w))
 await act('keyboard',keyboard)
 await act('hidden-save',hiddenSave)
 await act('zoom',zoomtest)
}
async function hiddenSave(){
 await openPage('zh-CN',320);await later();await gotoTab('scope');await sleep(400)
 p.on('response',async r=>{
  if(!r.url().includes('ubus')||r.request().method()!=='POST')return
  try{
   const a=r.request().postDataJSON(),b=await r.json()
   for(const q of Array.isArray(a)?a:[a]){
    if(!['uci','proxy_guard'].includes(q.params?.[1]))continue
    const m=(Array.isArray(b)?b:[b]).find(x=>x.id===q.id)
    const z=m?.result?.[1];mark('form.rpc',{object:q.params[1],method:q.params[2],config:q.params[3]?.config,write:q.params[3]?.values?.check_mode,rc:m?.result?.[0],ok:z?.ok,mode:z?.check_mode||z?.values?.main?.check_mode,enabled:z?.enabled,confirm:z?.confirmation_required})
   }
  }catch{}
 })
 await item('dns_ports').locator('input:visible').last().click()
 await p.keyboard.press('Tab');await sleep(160)
 const e=await p.evaluate(()=>[document.activeElement.id,document.activeElement.value,document.querySelector('.cbi-tabmenu li.cbi-tab,.cbi-tabmenu li.active')?.dataset.tab])
 mark('tested.focus',e)
 if(!e[0].endsWith('.check_mode')||e[1]!=='public'||e[2]!=='scope')return
 await p.keyboard.press('ArrowDown');await sleep(420)
 const a=await field('check_mode').inputValue()
 mark('tested.after',[a,await field('enabled').isChecked(),await p.locator('.cbi-tabmenu li.cbi-tab,.cbi-tabmenu li.active').first().getAttribute('data-tab')])
 await p.screenshot({path:'offscreen-draft.png'})
 if(a!=='web'||await field('enabled').isChecked())return
 await p.locator('.cbi-page-actions .cbi-button-apply').first().click({timeout:4000});await sleep(4500)
 mark('tested.messages',await messages());await p.screenshot({path:'offscreen-save.png'})
 await p.reload({waitUntil:'domcontentloaded'})
 await p.locator('#pg-access-state').waitFor({timeout:25000});await sleep(1600)
 if(await wizard().isVisible())await later()
 await gotoTab('connection');await sleep(520)
 mark('tested.reload',[await field('check_mode').inputValue(),await field('enabled').isChecked()])
 await item('check_mode').evaluate(e=>e.scrollIntoView({block:'center'}))
 await p.screenshot({path:'offscreen-reload.png'})
}
