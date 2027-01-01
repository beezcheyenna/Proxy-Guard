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
async function openPage(lang='en-US',width=1440){
 if(ctx)await ctx.close()
 ctx=await browser.newContext({locale:lang,extraHTTPHeaders:{'Accept-Language':lang+','+lang.split('-')[0]},viewport:{width,height:940},ignoreHTTPSErrors:true})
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
  const elements=[...document.querySelectorAll(selector)].filter(e=>e.getClientRects().length&&e.offsetWidth&&getComputedStyle(e).visibility!=='hidden')
  const visible=e=>e&&e.getClientRects().length&&e.offsetWidth&&!e.closest('.modal')&&getComputedStyle(e).visibility==='visible'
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
 await a.click({timeout:3600});await p.waitForTimeout(240)
}
async function allgrid(){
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
   await act('native-'+lng,async()=>{
    const runLayout=require('./layout.js')
    mark('native.'+lng,await runLayout(p))
   })
   const loc=await inspect()
   mark('language.'+language,[loc.tabs,loc.tools,loc.state])
   const notify=()=>p.locator('.pg-https-notice')
   for(const [width,height] of [[320,720],[360,800],[390,844],[768,1024],[1440,960]]){
    await p.setViewportSize({width,height});await sleep(185)
    for(const n of ['scope','general','connection','schedule','fast','health','api']){
     const id=lng+'-'+width+'-'+n
     await act(id,async()=>{
      await gotoTab(n)
      const z=await measure(id)
      mark('active.'+id,z.active,n);mark('version.'+id,z.version,'2.0.1 (r2)');mark('direction.'+id,z.dir,lng==='fa'?'rtl':'ltr')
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
async function run(){
 const copy=require('./copy.json')
 const languages=['zh-CN','fa-IR','ru-RU','ja-JP','en-US','zh-CN']
 await openPage(languages[0],320)
 for(const [i,lang]of languages.entries()){
  const l=lang.split('-')[0],id=i+'-'+l
  if(i){
   await ctx.setExtraHTTPHeaders({'Accept-Language':lang+','+l})
   await p.reload({waitUntil:'domcontentloaded',timeout:35000})
   await p.locator('#proxy-guard-status').waitFor({state:'attached',timeout:45000});await sleep(1180)
  }
  if(await wizard().isVisible())await later()
  const headers=await p.locator('.cbi-tabmenu [data-tab] a').allInnerTexts()
  const langData=await p.evaluate(()=>[document.documentElement.lang,getComputedStyle(document.querySelector('.pg-guard')).direction,innerWidth,document.documentElement.scrollWidth])
  mark('cycle.'+id,[headers.map(t=>t.trim()),langData[1],langData[2]===langData[3]],[copy[l].titles,l==='fa'?'rtl':'ltr',true],langData)
  await gotoTab('general')
  await p.screenshot({path:'cycle-'+id+'.png',fullPage:true})
 }
 for(const lang of languages.slice(0,5)){
  const l=lang.split('-')[0]
  await openPage(lang,320);await later()
  const set=async(k,v)=>{await field(k).selectOption(v,{timeout:3200});await sleep(360)}
  const tick=async(k)=>{
   await flag(k,true)
   return await field(k).isChecked()
  }
  const snap=async id=>{
   await p.evaluate(()=>window.scrollTo(0,0))
   const read=await p.evaluate(()=>{
    const root=document.querySelector('.pg-guard')
    const active=root.querySelector('[data-tab-active=true]')
    const text=active.innerText
    const selects=[...active.querySelectorAll('select')].filter(e=>e.getClientRects().length).map(e=>{
     const c=document.createElement('canvas').getContext('2d'),s=getComputedStyle(e),t=e.selectedOptions[0]?.text||''
     c.font=s.font;return [e.id,e.value,t,e.clientWidth,Math.round(c.measureText(t).width),s.font]
    })
    const tips=[...active.querySelectorAll('[title]')].filter(e=>e.getClientRects().length).map(e=>e.title.slice(0,100))
    return {text,selects,tips,dir:getComputedStyle(root).direction,width:innerWidth,doc:document.documentElement.scrollWidth,active:active.dataset.tab,slots:text.match(/%(?:\d+\$)?[dfs]|\[object Object\]|undefined/g)||[],apiSecret:!!document.querySelector('#pg-api-uuid')?.value}
   })
   if(read.apiSecret)throw Error('unexpected credential in disabled API')
   mark('setting.'+l+'-'+id,[read.doc===read.width,read.slots],[true,[]],read)
   await p.screenshot({path:l+'-'+id+'.png',fullPage:true})
  }
  await act(l+'-toolbar',async()=>{
   await gotoTab('scope')
   const row=p.locator('.pg-tools-row')
   for(const width of [320,720,760,768,820]){
    await p.setViewportSize({width,height:1024});await sleep(300)
    await row.evaluate(el=>el.scrollIntoView({block:'center',behavior:'instant'}));await row.focus()
    for(let i=0;i<7;i++)await p.keyboard.press('Tab')
    await sleep(540)
    const z=await row.evaluate(e=>{
     const a=e.querySelector('.cbi-button:last-child'),r=a.getBoundingClientRect(),q=e.getBoundingClientRect()
     const check=x=>a.contains(document.elementFromPoint(x,r.top+r.height/2))
     return [document.activeElement===a,r.left>=q.left-.2&&r.right<=q.right+.2,check(r.left+1.2),check(r.right-1.2),e.scrollWidth-e.clientWidth]
    })
    mark(l+'.bar.'+width,z,[true,true,true,true,0])
    if(width===768)await p.screenshot({path:l+'-bar-768.png'})
   }
   await p.setViewportSize({width:320,height:940})
  })
  await act(l+'-general',async()=>{
   await gotoTab('general')
   const port=field('socks_port')
   await port.fill('0');await port.press('Tab');await sleep(310)
   await snap('bad-port');await port.fill('1070');await port.press('Tab')
   await set('mode','guard');await snap('draft-guard')
  })
  await act(l+'-schedule',async()=>{
   await gotoTab('schedule')
   mark(l+'.schedule-enable',await tick('schedule_enabled'),true)
   await set('schedule_repeat','weekdays');await set('schedule_utc_offset','+08:00')
   await field('schedule_start').fill('23:00:00');await field('schedule_end').fill('01:00:00')
   await field('schedule_end').press('Tab');await sleep(370)
   await snap('weekdays')
  })
  await act(l+'-connection',async()=>{
   await gotoTab('connection')
   await tick('exit_check');await set('exit_provider','text')
   await snap('exit-third')
   await set('check_mode','web');await set('exit_provider','public');await snap('check-third')
  })
  await act(l+'-client',async()=>{
   await gotoTab('fast')
   await tick('passwall_watch');await tick('client_auto_ports');await tick('passwall_log_watch');await tick('udp_check')
   await snap('client-auto')
  })
  await act(l+'-api',async()=>{
   await gotoTab('api')
   mark(l+'.api-enable',await tick('api_enabled'),true)
   await snap('standard')
   await set('diagnostics_enabled','1')
   const values=await field('diagnostics_enabled').evaluate(e=>[...e.options].map(o=>o.textContent))
   mark(l+'.endpoints',values,copy[l].diag)
   await field('api_default_seconds').fill('3601');await field('api_default_seconds').press('Tab')
   await sleep(320)
   await snap('detailed')
   await p.setViewportSize({width:1440,height:960});await sleep(350);await snap('detailed-wide')
  })
 }
 mark('verdict',events.filter(e=>e.result==='review').map(e=>e.id),[])
}
;(async()=>{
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
