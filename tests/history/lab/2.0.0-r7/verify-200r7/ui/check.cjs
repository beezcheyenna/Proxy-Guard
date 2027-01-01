'use strict';
if (typeof process === 'undefined' || process.env.PG_HISTORY !== 'disconnected') throw new Error('Isolated historical fixture required');
const fs=require('fs'),{chromium}=require('playwright')
const root='http://10.77.0.1/cgi-bin/luci/',url=root+'admin/services/proxy-guard'
const scene=process.argv[2],events=[], sleep=ms=>new Promise(r=>setTimeout(r,ms))
let browser,p,ctx
function mark(id,value,expected,detail){
 const row={t:new Date().toISOString(),id,value,expected,detail}
 if(expected!==undefined)row.result=JSON.stringify(value)===JSON.stringify(expected)?'match':'review'
 events.push(row);fs.appendFileSync('ui.jsonl',JSON.stringify(row)+'\n')
}
async function screen(name){await p.screenshot({path:name+'.png',fullPage:true,timeout:14000})}
async function openPage(lang='en-US',width=1440){
 if(ctx)await ctx.close()
 ctx=await browser.newContext({locale:lang,extraHTTPHeaders:{'Accept-Language':lang+','+lang.split('-')[0]},viewport:{width,height:940},ignoreHTTPSErrors:true})
 p=await ctx.newPage();p.setDefaultTimeout(11000)
 p.on('pageerror',e=>mark('js-error',e.message.slice(0,220),undefined,new URL(p.url()).pathname))
 p.on('response',r=>{if(r.status()>=400)mark('http',r.status(),undefined,new URL(r.url()).pathname.slice(0,138))})
 if(['ui-board','ui-flicker','ui-retain4','ui-swap4'].includes(scene))p.on('response',async r=>{
  try{
   if(r.status()!==200||r.request().method()!=='POST'||!r.url().includes('ubus'))return
   const raw=await r.json()
   for(const entry of (Array.isArray(raw)?raw:[raw])){
    const s=entry.result?.[1]
    if(!s||!s.enforcement||!s.check_mode)continue
    mark('rpc-state',{https:s.last_https_at,httpsOK:s.last_https_ok,checkedOK:s.heartbeat?.connectivity_ok??s.heartbeat?.last_ok,sample:s.sampled_at,mode:s.check_mode,enforcement:s.enforcement,blocks:s.block_reasons,checked:s.heartbeat?.checked_at,phase:s.heartbeat?.phase,last:s.last_probe_at,success:s.last_connectivity_ok,reason:s.reason,path:s.passwall_path_pending,pathError:s.passwall_path_error,fw:s.firewall_error,wait:s.probe_waiting,permit:s.permit_retry})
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
 await sleep(2200)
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
async function run(){if(scene==='ui-forms')await forms();else await more()}

async function messages(){
 const result=await p.locator('#maincontent .alert-message,.alert-message.error,.alert-message.danger,.notifications .alert-message,.modal,.cbi-input-invalid,[data-indicator]').evaluateAll(nodes=>nodes.map(e=>[e.className,(e.innerText||e.title||'').trim().slice(0,210)]).filter(x=>x[1]).slice(-8))
 return result
}
const applyButton=async()=>{await p.locator('.cbi-page-actions').getByText('Save & Apply',{exact:true}).first().click({timeout:5500});await sleep(2500)}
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
 mark('save.feedback',await messages());await screen('staged')
 await applyButton()
 mark('apply.feedback',await messages());await screen('attempt')
 await p.reload({waitUntil:'domcontentloaded'});await p.locator('#pg-access-state').waitFor({state:'attached',timeout:32000});await sleep(1600);await later()
 if(k!=='same-time'){
  await tab(k==='udp_port'?'fast':'general')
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
  if(scene==='ui-monitor7')await p.locator('#pg-setup-enabled').check()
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
 if(scene!=='ui-live'&&scene!=='ui-monitor7'){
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
  if(scene==='ui-monitor7'){
   mark('settled.enabled.'+finish,await field('enabled').isChecked(),finish==='keep')
   mark('settled.overview.'+finish,await p.locator('#proxy-guard-status').innerText())
   await screen('settled')
  }
  await p.reload({waitUntil:'domcontentloaded'})
  await p.locator('#pg-access-state').waitFor({timeout:24000})
 }
 await sleep(1800);await screen('final');mark('wizard.finish.'+finish,await field('enabled').isChecked(),finish==='keep')
 mark('state.after',await p.locator('#pg-access-state').innerText())
 if(finish==='keep'&&scene!=='ui-monitor7'){for(let i=1;i<=12;i++){await sleep(10000);mark('state.sample'+i,await p.locator('#pg-access-state').innerText())};await screen('settled')}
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
 await button('Clear logs and recovery history').click();await sleep(2200)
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
 await applyButton();await sleep(3500);mark('off.feedback',await messages());await screen('feature-set')
 async function reload(){
  await p.reload({waitUntil:'domcontentloaded'});await p.locator('#pg-access-state').waitFor({state:'attached',timeout:32000});await sleep(1700);await later()
 }
 await reload()
 await tab(sub);mark('saved.value',await field(param).inputValue(),timer?'10:10:10':'0')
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
const reload4=async()=>{
 await p.reload({waitUntil:'domcontentloaded'})
 await p.locator('#pg-access-state').waitFor({state:'attached',timeout:40000})
 await sleep(1700)
 await later()
}
async function list4(){
 const name=process.argv[3]
 await openPage();await later();await tab('scope')
 const source=()=>item(name).locator('input:not([type=hidden]):visible').last()
 const list=async()=>item(name).evaluate(el=>{
  const rows=[...el.querySelectorAll('.item')],hidden=[...el.querySelectorAll('input[type=hidden]')].map(e=>e.value), values=rows.map(r=>r.dataset.value||r.querySelector('input')?.value||r.innerText.trim())
  const controls=[...el.querySelectorAll('input:not([type=hidden])')].map(e=>[e.value,e.className,e.getAttribute('data-tooltip')])
  return {values,hidden,controls,invalid:!!el.querySelector('.cbi-input-invalid,[aria-invalid=true],:invalid')}
 })
 const has=(obj,v)=>obj.values.includes(v)||obj.hidden.includes(v)
 mark('list4.off',await field('enabled').isChecked(),false)
 mark('list4.initial',await list())
 for(const raw of ['0','65536','-1','1.5','1','65535']){
  const input=source()
  await input.fill(raw);await input.press('Enter');await sleep(480)
  const state=await list()
  mark('list4.enter.'+raw,has(state,raw),raw==='1'||raw==='65535',state)
  if(raw==='0'||raw==='65535')await screen(name+'-'+raw)
  if(await input.isVisible()&&await input.inputValue()===raw){await input.fill('');await input.press('Tab');await sleep(250)}
 }
 await button('Save').click();await sleep(1950)
 mark('list4.save',await messages())
 await applyButton();await sleep(2100)
 mark('list4.applied',await messages());await screen('list4-applied')
 await reload4();await tab('scope')
 const state=await list()
 mark('list4.restored',state)
 for(const raw of ['0','65536','-1','1.5','1','65535'])mark('list4.persist.'+raw,has(state,raw),raw==='1'||raw==='65535')
 await screen('list4-reloaded')
}
async function wizard4(){
 const k=process.argv[3],target=p=>p.locator('#pg-setup-'+k)
 await openPage();await p.locator('#pg-setup-if-br-lan').waitFor()
 const forward=async()=>{await wizard().locator('.pg-setup-footer button').last().click();await sleep(1000)}
 await forward()
 const socks=p.locator('#pg-setup-socks')
 for(const raw of ['0','65536','1.5','-1','','1','65535']){
  await socks.waitFor({timeout:8000})
  await socks.fill(raw)
  await socks.press('Enter');await sleep(310)
  mark('wiz4.enter.'+raw,await socks.isVisible(),true)
  if(await socks.isVisible())await forward()
  const legal=raw==='1'||raw==='65535'
  if(legal)await target(p).waitFor({timeout:18000}).catch(()=>{})
  const advanced=await target(p).isVisible()
  mark('wiz4.next.'+raw,advanced,legal,await wizard().locator('[role=alert]').allTextContents())
  if(raw==='0'||raw==='65535')await screen('wiz4-'+raw)
  if(advanced&&raw!=='65535'){await button('Previous step').click();await sleep(550)}
 }
 if(!await target(p).isVisible()){await socks.fill('1070');await forward()}
 const toggle=p.locator('#pg-setup-ipv6-scope')
 await toggle.waitFor({timeout:20000});await toggle.selectOption('custom')
 await p.locator('#pg-setup-sources4').fill('10.77.0.0/24')
 await p.locator('#pg-setup-sources6').fill('fd77:88::/64')
 await p.locator('#pg-setup-ipv6-confirm').check()
 const old=await target(p).inputValue()
 const invalid=k==='proxy_ports'?'0':'65536'
 await target(p).fill([old,invalid].filter(v=>v).join('\n'))
 await screen('wiz4-scope')
 await forward()
 const advanced=await p.locator('.pg-setup-review').isVisible()
 mark('wiz4.scope.review',advanced,undefined,advanced?(await p.locator('.pg-setup-review').innerText()).slice(0,850):await wizard().locator('[role=alert]').allTextContents())
 await screen('wiz4-review')
 if(!advanced)return
 await forward();await sleep(5500)
 const trial=button('Keep these settings')
 mark('wiz4.scope.confirm',await trial.isVisible(),false,await messages())
 await screen('wiz4-save')
 if(await trial.isVisible()){await button('Restore previous settings').click();await sleep(5300)}
}
const panel4=async()=>p.locator('#proxy-guard-status').evaluate(el=>{
 const rows=[...el.querySelectorAll('.pg-status-row')].map(r=>[r.querySelector('strong').innerText,r.querySelector('span').innerText])
 return {head:el.querySelector('#pg-access-state')?.innerText||document.querySelector('#pg-access-state')?.innerText,latest:rows[1]?.[1],web:rows.find(r=>['HTTPS connectivity checks','HTTPS 连通性检测'].includes(r[0]))?.[1],mode:rows.some(r=>['HTTPS connectivity checks','HTTPS 连通性检测'].includes(r[0]))?'web':'public'}
})
async function trial4(name,panelLoop){
 const apply=p.locator('.cbi-page-actions').getByText(/^(?:Save & Apply|保存并应用|保存并应用设置)$/).first()
 const trial=p.getByRole('button',{name:/^(?:Keep these settings|确认保留此配置)$/}).first()
 await apply.click({timeout:10000});mark(name+'.apply',true)
 let start=Date.now(),attempt=false
 while(Date.now()-start<57000){
  if(panelLoop)await panelLoop()
  if(await trial.isVisible()){
   if(!attempt){attempt=true;await screen(name+'-trial')}
   if(await trial.isEnabled()){
    await trial.click({timeout:9000});mark(name+'.confirmed',true)
    await sleep(1800)
    const probeTab=p.locator('.cbi-tabmenu li[data-tab="general"]').first()
    await probeTab.click({trial:true,timeout:19000})
    mark(name+'.actionable',true)
    mark(name+'.modal',await trial.evaluateAll(nodes=>nodes.slice(0,1).map(node=>{
      let chain=[]
      for(let x=node;x;x=x.parentElement){
       const r=x.getBoundingClientRect(),s=getComputedStyle(x),hit=document.elementFromPoint(r.x+r.width/2,r.y+r.height/2)
       chain.push({tag:x.tagName,css:x.className,opacity:s.opacity,visibility:s.visibility,events:s.pointerEvents,bounds:[r.x,r.y,r.width,r.height],hit:x.contains(hit)})
      }
      return chain
    })))
    await screen(name+'-confirmed')
    mark(name+'.feedback',await messages());return true
   }
  }
  if(Date.now()-start>5500&&!attempt&&(await p.locator('.alert-message.error:visible,.alert-message.danger:visible:not(#proxy-guard-status)').count()))break
  await sleep(400)
 }
 mark(name+'.confirmed',false);mark(name+'.feedback',await messages());await screen(name+'-feedback')
 if(await trial.isVisible()){await p.locator('.modal button').first().click();await sleep(5000)}
 return false
}
async function retain4(){
 const typ=process.argv[3]
 await openPage();await later()
 const options=typ==='both'?['schedule','udp']:[typ]
 for(const opt of options){
  const t=opt==='schedule'
  await tab(t?'schedule':'fast')
  mark('retain4.'+opt+'.inactive',await field(t?'schedule_enabled':'udp_check').isChecked(),false)
  await visible(t?'schedule_end':'udp_port',false)
  mark('retain4.'+opt+'.seed',await field(t?'schedule_end':'udp_port').inputValue(),t?'10:10:10':'0')
  await screen('retain4-hidden-'+opt)
 }
 await tab('general');await flag('enabled',true)
 const committed=await trial4('retain4')
 mark('retain4.ok',committed,true)
 if(!committed)return
 await sleep(5500);await reload4();await tab('general')
 mark('retain4.enabled',await field('enabled').isChecked(),true)
 for(let j=0;j<30;j++){
  const current=await panel4();mark('retain4.poll',current)
  if(current.head==='Internet access allowed'&&j>=3)break
  await sleep(1100)
 }
 mark('retain4.final',(await panel4()).head,'Internet access allowed')
 await screen('retain4-final')
 for(const opt of options){
  const t=opt==='schedule',key=t?'schedule_end':'udp_port',control=t?'schedule_enabled':'udp_check'
  await tab(t?'schedule':'fast')
  mark('retain4.'+opt+'.off',await field(control).isChecked(),false)
  mark('retain4.'+opt+'.old',await field(key).inputValue(),t?'10:10:10':'0')
  await flag(control,true);await visible(key,true)
  const result=await edit(key,t?'10:10:10':'0')
  mark('retain4.'+opt+'.revalidate',result.bad,true)
  await button('Save').click();await sleep(1750)
  mark('retain4.'+opt+'.active-save',await messages());await screen('retain4-reactivate-'+opt)
  await reload4()
 }
}
async function swap4(){
 const lang=process.argv[3]
 await openPage(lang);await later()
 let index=0,phase='base',before={}
 const blocked=/Internet access blocked|外网已阻断/,allow=/Internet access allowed|已允许联网/,passed=/Passed|通过/,failed=/Failed|失败/
 const snap=async()=>{
  const cur=await panel4()
  const last=events.filter(e=>e.id==='rpc-state').at(-1)?.value
  cur.phase=phase;cur.seq=++index
  mark('swap4.sample',cur,undefined,last)
  if(before.mode!==cur.mode||before.head!==cur.head||(!failed.test(before.latest)&&failed.test(cur.latest))||(!passed.test(before.latest)&&passed.test(cur.latest))){
   await screen('mode-'+phase+'-'+index)
  }
  before=cur;return cur
 }
 const until=async(fn,ms)=>{
  const start=Date.now()
  while(Date.now()-start<ms){const cur=await snap();if(fn(cur))return true;await sleep(475)}
  return false
 }
 mark('swap4.outage',await until(a=>a.mode==='public'&&blocked.test(a.head)&&failed.test(a.latest),69000),true)
 for(let j=0;j<10;j++){await snap();await sleep(560)}
 await screen('swap4-blocked')
 for(const target of ['web','public']){
  await tab('connection');await choose('check_mode',target)
  phase=target
  const prior=await snap()
  mark('swap4.'+target+'.draft',prior.mode,target==='web'?'public':'web')
  const done=await trial4('swap4.'+target,snap)
  mark('swap4.'+target+'.confirmation-observation',done)
  const switched=await until(a=>a.mode===target&&allow.test(a.head)&&passed.test(a.latest),55000)
  mark('swap4.'+target+'.healthy',switched,true)
  await screen('swap4-'+target+'-healthy')
  for(let j=0;j<5;j++){await snap();await sleep(800)}
  await reload4();await tab('connection')
  mark('swap4.'+target+'.persist',await field('check_mode').inputValue(),target)
  if(!switched)break
 }
}


async function portCheck6(){
 await openPage();await later();await tab('scope')
 const keys=['proxy_ports','dns_ports']
 const input=k=>item(k).locator('input:not([type=hidden]):visible').last()
 const list=async k=>item(k).evaluate(el=>{
   const values=[...el.querySelectorAll('.item')].map(e=>e.dataset.value||e.querySelector('input')?.value||e.innerText.trim())
   const hidden=[...el.querySelectorAll('input[type=hidden]')].map(e=>e.value)
   return [...new Set(values.concat(hidden))]
 })
 const resetBox=async k=>{const e=input(k);await e.fill('');await e.press('End');await sleep(300)}
 const add=async(k,z,style)=>{
  const e=input(k);await resetBox(k);await e.click()
  if(style==='roll')await p.evaluate(()=>{if(!window.portEvents){window.portEvents=[];for(const kind of ['keydown','keyup','input'])document.addEventListener(kind,event=>window.portEvents.push([event.type,event.key||'',event.target.value,event.isTrusted,Date.now()]),true)}window.portEvents.length=0})
  await e.evaluate(el=>{
   const records=[];el.__sequence=records
   for(const type of ['keydown','keyup','input','blur','paste'])el.addEventListener(type,ev=>records.push([type,ev.key||'',el.value,ev.isTrusted,Date.now()]),{passive:true})
  })
  if(style==='roll'){
   for(const c of z.slice(0,-1))await e.press(c)
   const key=z.slice(-1)
   await p.keyboard.down(key);await sleep(32);await p.keyboard.down('Enter');await sleep(35)
   await p.keyboard.up(key);await p.keyboard.up('Enter')
  } else if(style==='paste'){
   await p.keyboard.insertText(z);await e.press('Enter')
  } else {
   for(const c of z)await e.press(c)
   await sleep(400);await e.press('Enter')
  }
  await sleep(400)
  const got=await list(k),records=await e.evaluate(el=>el.__sequence)
  mark([k,style,z].join('.'),got.includes(z),['1','65535'].includes(z),{got,records})
  if(style==='roll'){
   const events=await p.evaluate(()=>window.portEvents)
   const enter=events.findIndex(a=>a[0]==='keydown'&&a[1]==='Enter'&&a[3])
   mark(k+'.overlap.'+z,enter>0&&events.slice(enter+1).some(a=>a[0]==='keyup'&&a[1]===z.slice(-1)&&a[3]),true,events)
   await screen([k,style,z].join('-'))
  }
 }
 mark('master-off',await field('enabled').isChecked(),false)
 const old={}
 for(const k of keys)old[k]=await list(k)
 for(const k of keys){
  for(const z of ['0','65536'])await add(k,z,'roll')
  for(const z of ['-1','1.5','1e3','+80'])await add(k,z,'paste')
  await add(k,'0','slow')
  await resetBox(k)
 }
 await button('Save').click();await sleep(1500);await applyButton()
 await sleep(1800);await screen('after-reject');await reload4();await tab('scope')
 for(const k of keys)mark(k+'.reject-reload',await list(k),old[k])
 for(const [k,z] of [['proxy_ports','1'],['dns_ports','65535']])await add(k,z,'roll')
 await button('Save').click();await sleep(1500);await applyButton()
 await sleep(1800);await reload4();await tab('scope')
 for(const [k,z] of [['proxy_ports','1'],['dns_ports','65535']]){
  const values=await list(k)
  mark(k+'.valid-reload',values.includes(z)&&old[k].every(x=>values.includes(x)),true,values)
 }
 await screen('valid-values')
}


async function more(){
 if(scene==='ui-listproof')return portCheck6()
 if(scene==="ui-list4")return list4()
 if(scene==="ui-wizard4")return wizard4()
 if(scene==="ui-retain4")return retain4()
 if(scene==="ui-swap4")return swap4()
 if(scene==='ui-current')return current()
 if(scene==='ui-api')return localApi()
 if(scene==='ui-ghost')return ghost()
 if(scene==='ui-board'||scene==='ui-flicker')return board()
 if(scene==='ui-mobile')return mobile()
 if(scene==='ui-lang')return locale()
 if(scene==='ui-bounds'||scene==='ui-enable')return bounds()
 if(scene==='ui-raw')return rawCheck()
 if(scene==='ui-tools')return tools()
 if(scene==='ui-monitor7'||scene==='ui-wizard'||scene==='ui-live')return wizardCase()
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
