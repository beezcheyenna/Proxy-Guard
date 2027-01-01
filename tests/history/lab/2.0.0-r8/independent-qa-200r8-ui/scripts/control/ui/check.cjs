'use strict';
if (typeof process === 'undefined' || process.env.PG_HISTORY !== 'disconnected') throw new Error('Isolated historical fixture required');
const fs=require('fs'),{chromium}=require('playwright')
const root='http://10.77.0.1/cgi-bin/luci/',url=root+'admin/services/proxy-guard'
const scene=process.argv[2],events=[], sleep=ms=>new Promise(r=>setTimeout(r,ms))
let browser,p,ctx
function mark(id,value,expected,detail){
 const row={t:new Date().toISOString(),id,value,expected,detail}
 if(id.startsWith('geometry.')||id==='driver-error'||id.startsWith('action.lang'))console.log('step',id,new Date().toISOString());if(expected!==undefined)row.result=JSON.stringify(value)===JSON.stringify(expected)?'match':'review'
 events.push(row);fs.appendFileSync('ui.jsonl',JSON.stringify(row)+'\n')
}
async function screen(name){await p.screenshot({path:name+'.png',fullPage:true,timeout:14000})}
async function openPage(lang='en-US',width=1440,ready=null){
 if(ctx)await ctx.close()
 ctx=ready||await browser.newContext({locale:lang,extraHTTPHeaders:{'Accept-Language':lang+','+lang.split('-')[0]},viewport:{width,height:940},ignoreHTTPSErrors:true})
 p=await ctx.newPage();p.setDefaultTimeout(11000)
 p.on('pageerror',e=>mark('js-error',e.message.slice(0,220)))
 p.on('response',r=>{if(r.status()>=400)mark('http',r.status(),undefined,new URL(r.url()).pathname.slice(0,138))})
 if(scene==='ui-board'||scene==='ui-flicker')p.on('response',async r=>{
  try{
   if(r.status()!==200||r.request().method()!=='POST'||!r.url().includes('ubus'))return
   const raw=await r.json()
   for(const entry of (Array.isArray(raw)?raw:[raw])){
    const s=entry.result?.[1]
    if(!s||!s.enforcement||!s.check_mode)continue
    mark('rpc-state',{mode:s.check_mode,enforcement:s.enforcement,blocks:s.block_reasons,checked:s.heartbeat?.checked_at,phase:s.heartbeat?.phase,last:s.last_probe_at,success:s.last_connectivity_ok,reason:s.reason,path:s.passwall_path_pending,pathError:s.passwall_path_error,fw:s.firewall_error,wait:s.probe_waiting,permit:s.permit_retry})
   }
  }catch{}
 })
 p.on('dialog',async d=>{mark('prompt',d.type());await d.dismiss()})
 await p.goto(root,{waitUntil:'domcontentloaded',timeout:45000})
 const login=p.locator('input[name=luci_username]')
 await p.locator('input[name=luci_username],#maincontent .cbi-map,#view .cbi-section, #maincontent .cbi-section').first().waitFor({state:'visible',timeout:16000}).catch(()=>{})
 if(await login.isVisible()){
  await login.fill('root')
  await p.locator('input[name=luci_password]').fill('')
  await Promise.all([p.waitForNavigation({waitUntil:'domcontentloaded',timeout:32000}),p.locator('input[name=luci_password]').press('Enter')])
  await p.waitForLoadState('domcontentloaded');await sleep(900)
 }
 await p.goto(url,{waitUntil:'domcontentloaded'})
 await p.locator('#proxy-guard-status').waitFor({state:'attached',timeout:45000})
 await sleep(1650)
 mark('land-'+lang,[await p.locator('html').getAttribute('lang'),await p.title()])
}
const wizard=()=>p.locator('.pg-setup-wizard').last()
async function later(){
 if(await wizard().count()){
  const b=wizard().locator('.pg-setup-footer button').first()
  await b.click({timeout:4500});await sleep(880)
  mark('wizard.dismiss',await b.evaluate(x=>{const r=x.getBoundingClientRect();return x.contains(document.elementFromPoint(r.x+r.width/2,r.y+r.height/2))}).catch(()=>false),false)
 }
}
async function inspect(){
 return p.evaluate(()=>({path:location.pathname,title:document.title,dir:getComputedStyle(document.body).direction,
 tabs:[...document.querySelectorAll('.cbi-tabmenu [data-tab],.cbi-tabmenu li')].slice(0,14).map(x=>[x.id,x.dataset.tab,x.innerText]),
 keys:[...document.querySelectorAll('.pg-guard .cbi-value[id],.cbi-tabcontainer .cbi-value[id]')].map(x=>x.id),
 fields:[...document.querySelectorAll('input,select,textarea')].filter(e=>e.getClientRects().length&&e.type!='password').map(x=>[x.id,x.type]),
 tools:[...document.querySelectorAll('#pg-tools button,#pg-tools a,.cbi-page-actions button,.pg-setup-wizard button')].map(x=>x.textContent.trim()),
 modal:document.querySelector('.modal')?.innerText?.slice(0,220),state:document.querySelector('#pg-access-state')?.innerText,
 width:[document.documentElement.clientWidth,document.documentElement.scrollWidth]}))
}
async function basic(){
 await openPage()
 mark('landing',await inspect())
 await screen('landing');await later()
 mark('overview',await inspect())
 await screen('opened')
}

const item=k=>p.locator('#cbi-proxy_guard-main-'+k)
const field=k=>item(k).locator('input:not([type=hidden]),select,textarea').first()
const button=t=>p.getByRole('button',{name:t,exact:true}).first()
const tab=async n=>{await p.locator('.cbi-tabmenu li[data-tab="'+n+'"]').first().click({timeout:5200});await sleep(190)}
const visible=async(k,want,id='')=>{await sleep(140);mark('visibility.'+k+'.'+(id||String(want)),await item(k).isVisible(),want)}
async function act(label,fn){
 try{await fn();mark('action.'+label,true,true)}
 catch(e){mark('action.'+label,false,true,String(e).slice(0,185));await screen('failure-'+label).catch(()=>{})}
}
async function flag(k,on){
 const ctrl=field(k)
 if((await ctrl.isChecked())!==on){
  const by=await ctrl.getAttribute('id')
  const label=item(k).locator('label[for="'+by+'"]')
  if(await label.count()&&await label.last().isVisible())await label.last().click({timeout:4000})
  else if(await ctrl.isVisible())await ctrl.click({timeout:4000})
  else await item(k).locator('.cbi-checkbox,.cbi-value-field label').last().click({timeout:4000})
 }
 await sleep(180);mark('flag.'+k,await ctrl.isChecked(),on)
}
async function choose(k,v){
 const e=field(k);await e.selectOption(v,{timeout:4000});await sleep(200);mark('choice.'+k,await e.inputValue(),v)
}
async function edit(k,v){
 const e=field(k)
 await e.fill(String(v),{timeout:3900});await e.press('Tab');await sleep(125)
 return e.evaluate(x=>({bad:x.matches(':invalid,.cbi-input-invalid,[aria-invalid="true"]')||!!x.closest('.cbi-input-invalid')||!!x.closest('.cbi-value')?.querySelector('.cbi-input-invalid'),retained:x.value}))
}
async function limits(k,min,max,full){
 const original=await field(k).inputValue({timeout:3700})
 for(const z of (full?[min-1,min,max,max+1,'','abc','1.5',-2,' '+min+' ']:[min-1,min,max,max+1])){
  const a=await edit(k,z)
  const legal=typeof z==='number'&&Number.isInteger(z)&&z>=min&&z<=max
  const norm=String(z).trim()
  mark('validate.'+k+'.'+JSON.stringify(z),a.bad,(norm===''||norm!==String(z))?undefined:!legal,a.retained)
 }
 await edit(k,original)
}
async function forms(){
 await openPage();await later()
 mark('state',await p.locator('#pg-access-state').innerText(),'Protection is turned off')
 const tabs=['general','scope','connection','schedule','fast','health','api']
 mark('tab.list',(await inspect()).tabs.map(x=>x[1]),tabs)
 for(const n of tabs)await act('show-'+n,async()=>{
  await tab(n)
  const visibleRows=await p.locator('.cbi-value:visible').evaluateAll(rows=>rows.map(x=>x.id.replace('cbi-proxy_guard-main-','')))
  mark('shown.'+n,visibleRows);await screen('tab-'+n)
 })
 await act('general',async()=>{
  await tab('general')
  mark('initial.port',await field('socks_port').inputValue(),'1070')
  await choose('mode','guard');await choose('mode','monitor')
  await flag('enabled',true);await flag('enabled',false)
  await limits('socks_port',1,65535,true)
  await edit('socks_port',12301);await button('Reset').click();await sleep(900)
  mark('reset.port',await field('socks_port').inputValue(),'1070')
 })
 await act('scope',async()=>{
  await tab('scope');await visible('sources6',true)
  await flag('ipv6_protect',false);await visible('sources6',false)
  await flag('ipv6_protect',true);await visible('sources6',true,'restored')
 })
 await act('official',async()=>{
  await tab('connection');await visible('targets',false)
  for(const [name,m]of [['interval',300],['timeout',15],['fail',10],['recover',10],['sensitive_interval',5]])await limits('public_hb_'+name,1,m)
 })
 await act('web',async()=>{
  await tab('connection');await choose('check_mode','web')
  await visible('public_hb_interval',false);await visible('targets',true);await visible('_third_party_notice',true)
  for(const [key,min,max]of [['interval',5,300],['timeout',1,15],['fail_threshold',1,10],['recover_threshold',1,10],['web_sensitive_interval',1,5],['min_success',1,4]])await limits(key,min,max)
  await screen('third-party');await choose('check_mode','public')
  await visible('public_hb_interval',true)
 })
 await act('exit',async()=>{
  await tab('connection');await visible('expected_exit4',false)
  await flag('exit_check',true);await visible('expected_exit4',true)
  for(const v of ['9.9.9.9','300.1.1.1','1.2.3.4/24','::1'])mark('exit.ip.'+v,(await edit('expected_exit4',v)).bad,v!=='9.9.9.9')
  await edit('expected_exit4','9.9.9.9')
  await choose('exit_provider','text');await visible('exit_url',true);await visible('exit_fallback_url',true)
  await choose('exit_provider','public');await visible('exit_url',false)
  await flag('exit_check',false)
 })
 await act('schedule',async()=>{
  await tab('schedule');await visible('schedule_repeat',false);await flag('schedule_enabled',true)
  await visible('schedule_repeat',true);await choose('schedule_repeat','daily');await visible('schedule_weekdays',false)
  await choose('schedule_repeat','weekdays');await visible('schedule_weekdays',true)
  const zones=await field('schedule_utc_offset').locator('option').evaluateAll(a=>a.map(x=>x.value))
  mark('offsets',zones);await choose('schedule_utc_offset','+08:00')
  for(const v of ['00:00:00','23:59:59','24:00:00','12:60:00','00:00:60','11:02','00:00:00'])mark('clock.'+v,(await edit('schedule_start',v)).bad,undefined)
  await screen('weekdays');await flag('schedule_enabled',false)
 })
 await act('service',async()=>{
  await tab('fast')
  for(const client of ['passwall','passwall2','homeproxy','nikki','openclash','auto'])await choose('proxy_client',client)
  await visible('passwall_trigger',false);await flag('passwall_watch',true);await visible('passwall_trigger',true)
  await choose('passwall_trigger','all');await choose('passwall_trigger','any')
  await flag('passwall_log_watch',true);await visible('passwall_log_interval',true)
  await limits('passwall_log_interval',1,10)
  for(const s of ['wait','stable']){
   await limits('fast_'+s+'_seconds',1,3600);await flag('fast_'+s+'_enabled',false);await visible('fast_'+s+'_seconds',false);await flag('fast_'+s+'_enabled',true)
  }
  await flag('boot_guard',true);await flag('client_auto_ports',true);await flag('passwall_watch',false)
  for(const k of ['passwall_log_interval','fast_wait_seconds','fast_stable_seconds','boot_guard','client_auto_ports'])await visible(k,false)
  await limits('startup_grace',0,600)
 })
 await act('udp',async()=>{
  await tab('fast');await flag('udp_check',true);await visible('udp_server',true)
  await limits('udp_timeout',1,10);await limits('udp_port',1,65535)
  for(const s of ['example.com','a b','..','localhost'])mark('domain.'+s,(await edit('udp_query',s)).bad)
  await flag('udp_check',false);await visible('udp_timeout',false)
 })
 await act('health',async()=>{
  await tab('health')
  for(const [k,min,max]of [['self_heal_stale',15,600],['self_heal_cooldown',30,3600],['self_heal_limit',1,10],['self_heal_window',60,3600],['log_kib',16,512]])await limits(k,min,max)
  await flag('self_heal',false);await visible('self_heal_stale',false);await flag('self_heal',true)
  for(const k of ['resource_monitor','debug']){await flag(k,true);await flag(k,false)}
 })
 await act('api',async()=>{
  await tab('api');await flag('api_enabled',true);await visible('api_max_seconds',true)
  await edit('api_default_seconds',3601);mark('api.duration-order',(await edit('api_default_seconds',3602)).bad,true)
  await edit('api_default_seconds',1);await limits('api_max_seconds',1,86400)
  await choose('diagnostics_enabled','1');await choose('diagnostics_enabled','0')
  await flag('api_enabled',false);await visible('api_max_seconds',false)
 })
 await act('discard-all',async()=>{
  await button('Reset').click();await sleep(680);await p.reload({waitUntil:'domcontentloaded'});await p.locator('#pg-access-state').waitFor({state:'attached'});await sleep(1900)
  await later();await tab('general');mark('unsaved.port',await field('socks_port').inputValue(),'1070')
  mark('unsaved.state',await field('enabled').isChecked(),false)
  mark('discarded',await inspect())
 })
}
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
async function grid(){
 mark('theme-target','bootstrap')
 for(const w of [320,1440])await act('focus'+w,()=>focusTrial(w))
 await act('banner',()=>edges('ru-RU'))
 await act('ru-actions',()=>bottom('ru-RU'))
}

async function run(){if(scene==='ui-grid')return grid();if(scene==='ui-forms')await forms();else await more()}

async function messages(){
 const result=await p.locator('#maincontent .alert-message,.alert-message.error,.alert-message.danger,.notifications .alert-message,.modal,.cbi-input-invalid,[data-indicator]').evaluateAll(nodes=>nodes.map(e=>[e.className,(e.innerText||e.title||'').trim().slice(0,210)]).filter(x=>x[1]).slice(-8))
 return result
}
const applyButton=async()=>{await p.locator('.cbi-page-actions').getByText('Save & Apply',{exact:true}).first().click({timeout:5500});await sleep(2500)}
async function dismissSaveProblem(step){
 const dismiss=p.locator('#modal_overlay').getByText('Dismiss',{exact:true}).last()
 if(await dismiss.isVisible()){
  mark('rejected.'+step,(await p.locator('#modal_overlay').innerText()).slice(0,350));await dismiss.click();await sleep(700)
 }
}
async function bounds(){
 const k=process.argv[3]||'socks_port'
 await openPage();await later()
 if(k=='udp_port'){await tab('fast');await flag('udp_check',true);await edit('udp_server','9.9.9.9')}
 else if(k==='same-time'){
  await tab('schedule');await flag('schedule_enabled',true);await choose('schedule_repeat','daily')
  await edit('schedule_start','10:10:10');await edit('schedule_end','10:10:10')
 }else await tab('general')
 if(k!=='same-time')mark('field.zero',await edit(k,0))
 await screen('before');await button('Save').click();await sleep(1800)
 mark('save.feedback',await messages());await screen('staged');await dismissSaveProblem('save')
 await applyButton()
 mark('apply.feedback',await messages());await screen('attempt');await dismissSaveProblem('apply')
 await p.reload({waitUntil:'domcontentloaded'});await p.locator('#pg-access-state').waitFor({state:'attached',timeout:32000});await sleep(1600);await later()
 if(k!=='same-time'){
  await tab(k==='udp_port'?'fast':'general')
  if(k==='udp_port'&&!(await field('udp_check').isChecked()))await flag('udp_check',true)
  mark('after-reload',await field(k).inputValue());await screen('reopened')
  if(scene==='ui-enable'){
   await tab('general')
   await flag('enabled',true)
   await applyButton()
   await sleep(2700)
   mark('enable.feedback',await messages())
   mark('enable.errors',await p.locator('.alert-message.error,.alert-message.danger,.modal .error').allInnerTexts())
   await screen('enabled_attempt')
   return
  }
  if(k==='udp_port'&&!(await field('udp_check').isChecked()))await flag('udp_check',true)
  await edit(k,k==='udp_port'?'53':'1070')
  if(k==='udp_port')await flag('udp_check',false)
  await applyButton();mark('corrected.feedback',await messages());await screen('corrected')
 }
}
async function locale(){
 const langMap=[['en-US','ltr'],['zh-CN','ltr'],['ja-JP','ltr'],['ru-RU','ltr'],['fa-IR','rtl']]
 for(const [lang,dir] of langMap)await act('locale-'+lang,async()=>{
  await openPage(lang);await later()
  for(const width of [1360,390]){
   await p.setViewportSize({width,height:940});await sleep(450)
   const d=await inspect()
   const sample=await p.evaluate(()=>{
    let el=document.querySelector('.pg-guard')
    return {dir:getComputedStyle(el).direction,heading:document.querySelector('#pg-access-state')?.innerText,over:[...el.querySelectorAll('button,a.cbi-button,.cbi-tabmenu li a,.cbi-value-title')].filter(x=>x.offsetWidth&&x.scrollWidth>x.clientWidth+8&&getComputedStyle(x).display!=='inline').map(x=>x.innerText).slice(0,6)}
   })
   const key='lang.'+lang+'-'+width
   mark(key+'.text',[d.tabs.map(x=>x[2]),d.tools.slice(0,7),sample.heading])
   mark(key+'.dir',sample.dir,dir);mark(key+'.tabs',d.tabs.length,7)
   mark(key+'.overflow',d.width[1]>d.width[0]+6,false,[d.width,sample.over])
   await screen(lang+'-'+width)
  }
 })
}
async function rawCheck(){
 await openPage();await later()
 await p.locator('#pg-tools a').click()
 const editor=p.locator('#pg-raw-editor');await editor.waitFor({timeout:24000})
 const original=await editor.inputValue()
 mark('raw.initial',original.includes('proxy_guard')&&original.includes('socks_port'),true)
 await editor.fill(original+"\n\toption qa_local_extra 'example'\n")
 await button('Validate configuration').click();await sleep(1700)
 mark('raw.extra',await p.locator('[role=status]').allInnerTexts());await screen('extra')
 await button('Load default template').click();await button('Cancel').click();await sleep(700)
 mark('raw.cancel', (await editor.inputValue()).includes('qa_local_extra'),true)
 await editor.fill(original+'\nno-such-directive\n')
 await button('Validate configuration').click();await sleep(1400)
 mark('raw.malformed',await messages());await screen('invalid')
 await editor.fill(original);await button('Validate configuration').click();await sleep(1400)
 mark('raw.restored',await p.locator('[role=status]').allInnerTexts());await screen('restored')
 const download=p.waitForEvent('download',{timeout:10000})
 await button('Download configuration').click()
 const content=fs.readFileSync(await (await download).path(),'utf8')
 mark('raw.download',content===original,true)
}
async function wizardCase(){
 const finish=process.argv[3]||'keep'
 await openPage();await p.locator('#pg-setup-if-br-lan').waitFor()
 await screen('first')
 const forward=async()=>{await wizard().locator('.pg-setup-footer button').last().click();await sleep(1000)}
 await forward()
 const preset=p.locator('#pg-setup-mode'),port=p.locator('#pg-setup-socks')
 mark('preset.initial',[await preset.inputValue(),await port.inputValue(),await p.locator('#pg-setup-client').inputValue()])
 if(scene!=='ui-live'){
  await port.fill('0');mark('wizard.port0.valid',await port.evaluate(e=>e.validity.valid),false);await forward()
  mark('wizard.port0.next',!(await port.isVisible()));await screen('afterzero')
  if(!(await port.isVisible())){await button('Previous step').click();await sleep(450)}
  await port.fill('1070');await preset.selectOption('monitor')
 }else{
  await preset.selectOption('guard')
  await p.locator('#pg-setup-enabled').check()
  await p.locator('#pg-setup-client').selectOption('passwall')
  await sleep(1450)
  if(!(await p.locator('#pg-setup-watch').isChecked()))await p.locator('#pg-setup-watch').check()
 }
 await screen('second');await forward()
 const scope=p.locator('#pg-setup-ipv6-scope')
 await scope.waitFor();await scope.selectOption('custom')
 await p.locator('#pg-setup-sources4').fill('10.77.0.0/24')
 await p.locator('#pg-setup-sources6').fill('fd77:88::/64')
 await p.locator('#pg-setup-ipv6-confirm').check()
 await screen('scope');await forward()
 await screen('review')
 if(scene!=='ui-live'){
  await button('Previous step').click();await sleep(500)
  mark('wizard.keep-scope',await p.locator('#pg-setup-sources6').inputValue(),'fd77:88::/64')
  await later();await tab('general')
  mark('wizard.cancelled',await field('enabled').isChecked(),false)
  return
 }
 await forward()
 const keep=button('Keep these settings')
 await keep.waitFor({state:'visible',timeout:80000});await screen('trial')
 if(finish==='close'){
  await p.close();await sleep(37300);await openPage()
 }else{
  await (finish==='cancel'?button('Restore previous settings'):keep).click({timeout:19000})
  await sleep(6500)
  await p.reload({waitUntil:'domcontentloaded'})
  await p.locator('#pg-access-state').waitFor({timeout:24000})
 }
 await sleep(1800);await screen('final');mark('wizard.finish.'+finish,await field('enabled').isChecked(),finish==='keep')
 mark('state.after',await p.locator('#pg-access-state').innerText())
 if(finish==='keep'){for(let i=1;i<=12;i++){await sleep(10000);mark('state.sample'+i,await p.locator('#pg-access-state').innerText())};await screen('settled')}
}
async function tools(){
 await openPage();await later()
 for(const [i,k]of ['Check settings and runtime environment','Test current proxy','View sanitized diagnostic report','Restore defaults and set up again'].entries()){
  await act('tool'+i,async()=>{
   await button(k).click();await sleep(i===1?6000:2500)
   const modal=p.locator('.modal').last()
   const names=await modal.locator('button').allInnerTexts()
   mark('dialog.'+i,[names,(await modal.innerText()).slice(0,145)])
   await screen('tool'+i)
   if(i===3)await button('Cancel').click()
   else if(names.some(s=>s.trim()==='Close'))await button('Close').click()
   else await modal.locator('button').last().click()
   await sleep(750)
  })
 }
 for(const id of ['pg-check-details','pg-recovery-history'])await act(id,async()=>{
  await p.locator('#'+id+' summary').click()
  mark('open.'+id,await p.locator('#'+id).evaluate(x=>x.open),true)
 })
 await button('Clear logs and recovery history').click();await sleep(1650)
 await screen('logs')
}
async function board(){
 const lang=process.argv[3]||'en-US'
 await openPage(lang)
 const t=Date.now()
 const saved=new Set()
 let last='',n=0
 const head=p.locator('#pg-access-state')
 const snap=async label=>{
  const rows=await p.locator('#proxy-guard-status .pg-status-row').evaluateAll(ns=>ns.map(x=>[x.querySelector('strong').textContent,x.querySelector('span').textContent]))
  const h=await head.innerText()
  mark('panel.'+label,[h,rows])
  const detail=rows[1]?.[1]
  if(scene==='ui-flicker'){
   const actual=await p.locator('#proxy-guard-status').innerText()
   mark('visible.'+n,actual.slice(0,1490))
  }
  const key=(/尚无已完成|No completed checks yet/.test(detail)?'empty':/失败|Failed/.test(detail)?'failed':'checked')+'-'+h
  const alertType=scene==='ui-flicker'&&rows.some(r=>r[0]==='防火墙更新')?'notice-'+h:''
  if(!saved.has(key)||h!==last||[5,21,35].includes(n)||(alertType && !saved.has(alertType))){
   if(alertType)saved.add(alertType)
   saved.add(key)
   await screen('panel'+n)
   mark('latest-events.'+n,await p.locator('pre').evaluateAll(es=>es.slice(0,3).map(x=>x.innerText.slice(-650))))
  }
  last=h
 }
 const tracking=scene==='ui-flicker'
 while(Date.now()-t<(tracking?202000:136000)){await snap(n++);await sleep(tracking?910:3050)}
 for(const id of ['pg-check-details','pg-recovery-history'])await act(id,async()=>{
  const box=p.locator('#'+id)
  await box.locator('summary').click()
  mark('expanded.'+id,await box.evaluate(x=>x.open),true)
  mark('text.'+id,(await box.innerText()).slice(0,880))
 })
 await screen('history')
 if(lang==='en-US'){
  await button('Clear logs and recovery history').click();await sleep(5200)
  mark('clear.messages',await messages())
  mark('clear.logs',await p.locator('pre').evaluateAll(es=>es.slice(0,3).map(x=>x.innerText.slice(-460))))
  await screen('logs-cleared')
 }
}
async function mobile(){
 const lang=process.argv[3]||'zh-CN'
 await openPage(lang,390);await later()
 for(const w of [390,320]){
  await p.setViewportSize({width:w,height:800});await sleep(460)
  const list=['general','scope','connection','schedule','fast','health','api']
  mark('tab.geometry.'+w,await p.locator('.cbi-tabmenu').first().evaluate(x=>[x.clientWidth,x.scrollWidth,getComputedStyle(x).overflowX]))
  for(const n of list)await act('mobile.'+w+'.'+n,async()=>{
   const li=p.locator('.cbi-tabmenu li[data-tab="'+n+'"]').first()
   await li.locator('a').first().click({timeout:4100})
   await sleep(450)
   const a=await p.evaluate(()=>{
    const active=document.querySelector('.cbi-tabmenu li.cbi-tab,.cbi-tabmenu li.active')
    const tab=document.querySelector('.cbi-tabcontainer[data-tab-active="true"]')
    const long=[...document.querySelectorAll('.pg-guard button,.cbi-tabcontainer input:not([type=hidden]),.cbi-tabcontainer select,.cbi-page-actions button')].filter(x=>x.offsetWidth>0&&x.getBoundingClientRect().right>document.documentElement.clientWidth+5).map(x=>x.name||x.id||x.innerText).slice(0,6)
    return [active?.dataset?.tab,tab?.dataset?.tab,document.documentElement.clientWidth,document.documentElement.scrollWidth,long]
   })
   if(n==='scope'||n==='general'){
    const view=await p.evaluate(()=>{
     const root=document.documentElement
     window.scrollTo(0,window.scrollY)
     const box=el=>{
      const r=el.getBoundingClientRect()
      return [el.tagName,el.id||el.className,Math.round(r.left*10)/10,Math.round(r.right*10)/10,el.clientWidth,el.scrollWidth]
     }
     const full=[...document.querySelectorAll('.pg-guard *,.cbi-page-actions *')].filter(e=>e.offsetWidth>0&&!e.closest('.cbi-tabmenu'))
     const beyond=full.filter(e=>e.getBoundingClientRect().right>root.clientWidth+.1||e.getBoundingClientRect().left<-.1).map(e=>[box(e),box(e.parentElement),box(e.closest('.cbi-value')||e.parentElement)])
     const controls=full.filter(e=>e.matches('button,input,select,textarea,.cbi-button')).map(box)
     const sc=window.scrollY
     window.scrollTo(999,sc);const maxX=window.scrollX;window.scrollTo(0,sc)
     return {width:root.clientWidth,doc:root.scrollWidth,maxX,beyond:beyond.slice(0,15),controls:controls.filter(v=>v[3]>root.clientWidth||v[2]<0)}
    })
    mark('measure.'+w+'.'+n,view)
    if(w===320&&n==='scope'){
     await screen('m320-scope')
     const last=p.locator('#cbi-proxy_guard-main-dns_ports .cbi-button-add,#cbi-proxy_guard-main-dns_ports .add-item button,#cbi-proxy_guard-main-dns_ports .add-item .btn').last()
     if(await last.count()){
      await last.scrollIntoViewIfNeeded()
      mark('add.geometry',await last.evaluate(e=>{const r=e.getBoundingClientRect();return [r.left,r.right,innerWidth,e.contains(document.elementFromPoint(r.left+r.width/2,r.top+r.height/2))]}))
      await p.screenshot({path:'m320-local.png'})
     }
    }
   }
   mark('mobile.'+w+'.'+n+'.active',a[0]||a[1],n)
   mark('mobile.'+w+'.'+n+'.overflow',a[3]-a[2]>5,false,a)
   if(a[3]-a[2]>5||w===390)await screen('m'+w+'-'+n)
  })
 }
}
async function ghost(){
 const feature=process.argv[3],timer=feature==='schedule'
 const sub=timer?'schedule':'fast',toggle=timer?'schedule_enabled':'udp_check',param=timer?'schedule_end':'udp_port'
 await openPage();await later()
 await tab(sub);await flag(toggle,true)
 if(timer){
  await choose('schedule_repeat','daily')
  await edit('schedule_start','10:10:10')
  mark('same-input',await edit(param,'10:10:10'))
 }else {
  await edit('udp_server','9.9.9.9')
  mark('zero-input',await edit(param,'0'))
 }
 await applyButton();await sleep(3500);mark('off.feedback',await messages());await screen('feature-set');await dismissSaveProblem('old')
 async function reload(){
  await p.reload({waitUntil:'domcontentloaded'});await p.locator('#pg-access-state').waitFor({state:'attached',timeout:32000});await sleep(1700);await later()
 }
 await reload()
 await tab(sub);mark('saved.option',await field(toggle).isChecked())
 if(!await field(toggle).isChecked())await flag(toggle,true)
 mark('saved.value',await field(param).inputValue())
 await flag(toggle,false);await visible(param,false)
 await applyButton();await sleep(2000);await reload()
 await tab(sub);mark('inactive.control',await field(toggle).isChecked(),false);await visible(param,false)
 await screen('feature-off')
 await tab('general');await flag('enabled',true)
 const trial=button('Keep these settings')
 const status=async(k)=>{
  await applyButton();await sleep(4800);mark(k+'.feedback',await messages());mark(k+'.trial',await trial.isVisible());await screen(k)
 }
 await status('attempt')
 if(await trial.isVisible()){
  await button('Restore previous settings').click();await sleep(3500);return
 }
 await reload();await tab(sub);await flag(toggle,true)
 mark('hidden.old',await field(param).inputValue())
 await edit(param,timer?'10:11:10':'53')
 await applyButton();await sleep(3250)
 await reload();await tab(sub);await flag(toggle,false);await applyButton();await sleep(3000)
 await reload();await tab('general');await flag('enabled',true)
 await status('control')
 if(!await trial.isVisible())await trial.waitFor({timeout:28000})
 if(await trial.isVisible())await button('Restore previous settings').click()
 await sleep(6200);await screen('restored')
}
async function localApi(){
 await openPage('en-US')
 await tab('api')
 const field=p.locator('#pg-api-uuid')
 const read=async()=>{await field.waitFor({state:'visible',timeout:15000});return field.inputValue()}
 let sessionKey=await read()
 for(let retry=0;retry<10&&!sessionKey;retry++){await sleep(750);sessionKey=await read()}
 mark('api.configured',sessionKey.length===36,true)
 if(sessionKey.length!==36)return
 async function operation(id,path,data){
  const send=()=>ctx.request.fetch('https://10.77.0.1/cgi-bin/proxy-guard-api/'+path,{method:data?'POST':'GET',headers:{'Authorization':'Bearer '+sessionKey},data,timeout:28000})
  let r=await send()
  for(let i=0;r.status()===503&&i<3;i++){
   const header=Number(r.headers()['retry-after'])
   const pending=await r.json().catch(()=>({}))
   mark('api.retry.'+id+'.'+i,{busy:pending.error==='busy',retry_after:header,http:r.status()})
   if(!(header>=1&&header<=15))break
   await sleep(header*1000+300);r=await send()
  }
  const response=await r.json().catch(()=>({}))
  mark('api.'+id+'.http',r.status(),200)
  mark('api.'+id+'.ok',response.ok,true)
  const values={}
  for(const key of ['blocked','mode','enforcement','remaining','effective','cancelled','seconds','block_reasons','enabled','api_version','check_mode','phase','expires_at'])if(response[key]!=null)values[key]=response[key]
  mark('api.'+id+'.state',values)
  return values
 }
 const status=async(id,desired)=>{
  const s=await operation(id,'status')
  mark('api.'+id+'.enforced',s.enforcement,desired)
  return s
 }
 await status('start','allowing')
 await operation('diagnostics','diagnostics')
 const reqA={seconds:105,request_id:'room-tablet-qa'},reqB={seconds:88,request_id:'room-console-qa'}
 const a=await operation('first','block',reqA)
 await sleep(6600);await status('held','blocked')
 const b=await operation('retry','block',reqA)
 mark('api.retry.fixed-end',b.remaining<a.remaining,true)
 await operation('second','block',reqB)
 await sleep(3400)
 await operation('cancelone','cancel',{request_id:reqA.request_id})
 await sleep(6800);await status('secondstill','blocked')
 await p.locator('#pg-api-uuid-replace').click()
 await sleep(3600)
 const newKey=await read()
 mark('api.change',newKey.length===36&&sessionKey!==newKey,true)
 if(newKey.length!==36||sessionKey===newKey)return
 sessionKey=newKey
 await status('afterchange','blocked')
 await operation('cancelother','cancel',{request_id:reqB.request_id})
 await sleep(13000)
 await status('released','allowing')
 const d=await operation('default','block',{request_id:'room-timer-qa',seconds:0})
 mark('api.default.duration',d.seconds,12)
 await sleep(5200);await status('timed','blocked')
 await sleep(20500);await status('expired','allowing')
}
async function current(){
 await openPage()
 await tab('general')
 const access=await p.locator('#pg-access-state').innerText()
 mark('test.baseline',access,'Internet access allowed')
 const original=await field('socks_port').inputValue()
 const test=async(name,good)=>{
  await button('Test current proxy').click()
  const state=p.locator('#pg-test-proxy')
  await state.waitFor()
  await p.waitForFunction(()=>!document.querySelector('#pg-test-proxy')?.textContent.includes('Testing the proxy'),undefined,{timeout:41000})
  const text=await state.innerText()
  mark('test.result.'+name,text.slice(0,490))
  mark('test.expected.'+name,text.includes(good?'Proxy connectivity passed':'Proxy connectivity failed'),true)
  if(!good){
   await button('Run detailed diagnostics').click()
   await sleep(5100)
   const detail=await p.locator('#pg-run-diagnostics').innerText()
   mark('test.applied',detail.slice(0,95))
   mark('test.applied-result',detail.includes('Passed'),true)
  }
  await screen('proxy-'+name)
  await button('Close').click()
  await sleep(1400)
  mark('test.no-change.'+name,await p.locator('#pg-access-state').innerText(),access)
 }
 await test('configured',true)
 mark('draft.edit',await edit('socks_port',12836))
 await test('closed',false)
 await button('Check settings and runtime environment').click()
 await sleep(3600)
 const result=await p.locator('.modal').last().innerText()
 mark('test.preflight',result.slice(0,390))
 await screen('preflight');await button('Close').click();await sleep(850)
 await edit('socks_port',original)
 await test('repaired-input',true)
 await button('View sanitized diagnostic report').click();await sleep(2400)
 const download=p.waitForEvent('download',{timeout:11000})
 await button('Download report').click()
 const body=fs.readFileSync(await (await download).path(),'utf8')
 mark('test.report',body.length>25,true)
 mark('test.report-file',(await download).suggestedFilename())
 await button('Close').click()
 await p.reload({waitUntil:'domcontentloaded'});await p.locator('#pg-access-state').waitFor({state:'attached',timeout:32000})
 await tab('general')
 mark('test.unmodified',await field('socks_port').inputValue(),original)
}
async function more(){
 if(scene==='ui-current')return current()
 if(scene==='ui-api')return localApi()
 if(scene==='ui-ghost')return ghost()
 if(scene==='ui-board'||scene==='ui-flicker')return board()
 if(scene==='ui-mobile')return mobile()
 if(scene==='ui-lang')return locale()
 if(scene==='ui-bounds'||scene==='ui-enable')return bounds()
 if(scene==='ui-raw')return rawCheck()
 if(scene==='ui-tools')return tools()
 if(scene==='ui-wizard'||scene==='ui-live')return wizardCase()
 throw Error('unknown scene')
};(async()=>{
 browser=await chromium.launch({executablePath:process.env.PG_CHROMIUM,headless:true,args:['--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--disable-component-update','--disable-sync']})
 mark('browser',browser.version())
 try{
  if(scene==='ui-inventory')await basic()
  else await run()
  mark('complete',true)
 }catch(e){
  mark('driver-error',scene==='ui-api'?e.name:String(e).slice(0,450));if(scene!=='ui-api')console.error(e.stack?.slice(0,650));process.exitCode=2
  if(p&&scene!=='ui-api'){try{mark('at-error',await inspect());await screen('at-error')}catch{}}
 }finally{await browser.close()}
})()
