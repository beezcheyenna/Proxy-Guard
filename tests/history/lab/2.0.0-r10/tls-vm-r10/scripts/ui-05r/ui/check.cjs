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
async function observe(){
 p.on('response',async r=>{
  if(r.request().method()!=='POST'||!r.url().includes('ubus'))return
  try{
   const rows=a=>Array.isArray(a)?a:[a], call=rows(r.request().postDataJSON()), body=rows(await r.json())
   for(const req of call){
    const [session,svc,fn,args]=req.params||[]
    if(!['proxy_guard','uci','service'].includes(svc))continue
    if(svc==='uci'&&args?.config!=='proxy_guard'&& !['changes','apply','confirm','rollback'].includes(fn))continue
    const res=body.find(b=>b.id===req.id), value=res?.result?.[1]||{}, allowed=['package_release','active_enabled','connectivity_ok','enabled','mode','check_mode','enforcement','version','ok','success','blocked','blocked_reason','error','seconds','socks_port','setup_completed','running','trial','remaining','phase','reason','verification','remaining_ms','confirmation_required','wizard_complete','applied','pending','changed','probe_ok','setup_complete','firewall_present','last_probe_ok','last_connectivity_ok']
    const reduced=obj=>Object.fromEntries(Object.entries(obj||{}).filter(([k,v])=>allowed.includes(k)&&['boolean','number','string'].includes(typeof v)))
    fs.appendFileSync('rpc.jsonl',JSON.stringify({at:Date.now(),svc,fn,rc:res?.result?.[0],draft:reduced(value?.draft),trial:reduced(value?.transaction||value?.last_result),x:reduced(value),config:reduced(value?.values?.main||value?.values||value?.config),input:reduced(args?.values||args?.config||args)})+'\n')
   }
  }catch(e){fs.appendFileSync('observe-error.log',String(e)+'\n')}
 })
 await p.exposeFunction('logClick',obj=>fs.appendFileSync('clicks.jsonl',JSON.stringify(obj)+'\n'))
 await p.addInitScript(()=>document.addEventListener('click',e=>{
  const v=e.target.closest('button,input,a,summary,.cbi-button,select,label')
  if(!v||!e.isTrusted||v.getAttribute('name')?.includes('luci_'))return
  const r=v.getBoundingClientRect(),t=(x,y)=>v.contains(document.elementFromPoint(x,y)),x=r.x+r.width/2,y=r.y+r.height/2
  window.logClick({at:Date.now(),where:[location.pathname,innerWidth,innerHeight],key:v.id||v.name||String(v.innerText||v.value).trim().slice(0,60),xy:[e.clientX,e.clientY],box:[r.left,r.top,r.width,r.height],hits:[t(x,y),t(r.left+2,y),t(r.right-2,y),t(x,r.top+2),t(x,r.bottom-2)],focus:v===document.activeElement,disabled:v.disabled})
 },true))
}

async function openPage(lang='en-US',width=1440){
 if(ctx)await ctx.close()
 ctx=await browser.newContext({locale:lang,extraHTTPHeaders:{'Accept-Language':lang+','+lang.split('-')[0]},viewport:{width,height:940},ignoreHTTPSErrors:true})
 p=await ctx.newPage();await observe();p.setDefaultTimeout(11000)
 p.on('pageerror',e=>mark('js-error',e.message.slice(0,220),undefined,new URL(p.url()).pathname))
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
 await sleep(2200)
 mark('build',await p.locator('.pg-log-actions p[dir=ltr]').innerText(),'2.0.0 (r10)');mark('land-'+lang,[await p.locator('html').getAttribute('lang'),await p.title()])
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
  for(const v of ['00:00:00','23:59:59','24:00:00','12:60:00','00:00:60','11:02','00:00:00'])mark('clock.'+v,(await edit('schedule_start',v)).bad,!['00:00:00','23:59:59'].includes(v))
  await screen('weekdays')
  mark('clock.same',(await edit('schedule_end','00:00:00')).bad,true)
  mark('clock.valid-end',(await edit('schedule_end','01:00:00')).bad,false)
  await act('weekly-select',async()=>{
   const weekdays=item('schedule_weekdays')
   const menu=weekdays.locator('.cbi-dropdown').first()
   if(await menu.isVisible()){
    await menu.click({timeout:2100});await sleep(420)
    await screen('weekday-menu')
    const first=menu.locator('li[data-value="1"]').first()
    if(await first.isVisible())await first.click({timeout:2500})
    else await menu.locator('li:visible').first().click({timeout:2500})
    await sleep(400);await p.keyboard.press('Escape')
    await p.locator('#cbi-proxy_guard-main-schedule_start .cbi-value-title').first().click({timeout:2300})
    mark('week.chosen',await menu.evaluate(e=>[...e.querySelectorAll('li[selected],input:checked,input[type=hidden]')].map(x=>x.dataset.value||x.value)))
   }else{
    const first=weekdays.locator('input[type=checkbox]').first()
    if(await first.isVisible())await first.check()
    else await weekdays.locator('label[for]').last().click({timeout:1800})
    mark('week.chosen',await weekdays.locator('input:checked').evaluateAll(a=>a.map(x=>x.value)))
   }
   await screen('weekday-chosen')
  })
  await flag('schedule_enabled',false)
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
  await p.locator('#pg-api-advanced summary').click()
  await visible('diagnostics_interval',true);await visible('diagnostics_ttl',true)
  await limits('diagnostics_interval',10,3600);await limits('diagnostics_ttl',30,3600)
  mark('replace.disabled',await p.locator('#pg-api-uuid-replace').isDisabled(),true)
  await screen('advanced')
  await p.locator('#pg-api-advanced summary').click()
  await flag('api_enabled',false);await visible('api_max_seconds',false)
 })
 await act('discard-all',async()=>{
  await button('Reset').click();await sleep(680);await p.reload({waitUntil:'domcontentloaded'});await p.locator('#pg-access-state').waitFor({state:'attached'});await sleep(1900)
  await later();await tab('general');mark('unsaved.port',await field('socks_port').inputValue(),'1070')
  mark('unsaved.state',await field('enabled').isChecked(),false)
  mark('discarded',await inspect())
 })
}
async function saveOnly(){
 await openPage();await later();await tab('general')
 const read=async()=>[await field('enabled').isChecked(),await field('mode').inputValue(),await field('socks_port').inputValue(),await p.locator('#pg-access-state').innerText()]
 const snap=async(id,val)=>{mark('save.'+id,await read(),val);await screen('save-'+id)}
 const reRead=async()=>{await p.reload({waitUntil:'domcontentloaded'});await p.locator('#pg-access-state').waitFor({state:'attached',timeout:35000});await sleep(2300);await later();await tab('general')}
 const orig=[false,'monitor','1070','Protection is turned off'],changed=[false,'guard','12070','Protection is turned off']
 await snap('original',orig)
 await edit('socks_port',0)
 await button('Save').click()
 await sleep(1200);mark('save.invalid',await messages());await screen('invalid-save');await dismissSaveProblem('invalid-save')
 await applyButton();mark('apply.invalid',await messages());await screen('invalid-apply');await dismissSaveProblem('invalid-apply')
 await reRead();await snap('invalid-reloaded',orig)
 await edit('socks_port',12070);await choose('mode','guard')
 mark('draft.indicator',(await p.locator('body').innerText()).includes('Unsaved changes'))
 await screen('save-before-click')
 await button('Save').click();await sleep(1600);await snap('staged',changed)
 await reRead();await snap('session-reloaded',changed)
 await applyButton();await sleep(4500);await snap('committed',changed)
 await reRead();await snap('committed-reloaded',changed)
 await button('Load previous confirmed settings').click();await sleep(2300)
 await screen('load-prior');mark('save.prior-message',await messages())
 if(await button('Close').isVisible())await button('Close').click()
 await sleep(450);await snap('prior-draft',orig)
 await button('Reset').click();await sleep(1400);await snap('prior-reset',changed)
 await openPage();await later();await tab('general');await snap('fresh-session',changed)
}
async function fullForms(){
 await act('wizard',wizardCase)
 await act('forms',forms)
 await act('tools',tools)
 await act('raw',rawCheck)
 await act('save-only',saveOnly)
}
async function toolsExtra(){
 const summary=async name=>mark('details.'+name,await p.locator('.pg-guard pre').evaluateAll(els=>els.map(e=>({len:e.textContent.length,head:e.textContent.slice(0,60)}))))
 for(const id of ['pg-check-details','pg-recovery-history']){
  await p.locator('#'+id+' summary').click();mark('opened.'+id,await p.locator('#'+id).evaluate(x=>x.open),true)
 }
 await summary('before');await screen('logs-before')
 await button('Clear logs and recovery history').click();await sleep(900);await summary('after');await screen('logs-cleared')
 await sleep(5100);await summary('refresh');await screen('logs-refreshed')
}

async function run(){if(scene==='ui-prior'){
 await openPage();await later();await tab('general')
 const sample=async (id,want)=>{
  const values=[await field('mode').inputValue(),await field('socks_port').inputValue()]
  mark('prior.'+id,values,want);await screen('prior-'+id)
 }
 await sample('initial',['monitor','1070'])
 await edit('socks_port',12070);await choose('mode','guard')
 await applyButton();await sleep(2300)
 await p.reload({waitUntil:'domcontentloaded'});await p.locator('#pg-access-state').waitFor({state:'visible',timeout:26000});await sleep(2500);await later();await tab('general')
 await sample('applied',['guard','12070'])
 await edit('socks_port',13070);await choose('mode','monitor')
 await sample('draft',['monitor','13070'])
 await button('Load previous confirmed settings').click()
 await button('Close').waitFor({state:'visible',timeout:14000})
 await screen('review-prior');await button('Close').click();await sleep(600)
 await sample('restored',['guard','12070'])
 await button('Reset').click();await sleep(1100);await sample('reset',['guard','12070'])
 for(const name of ['scope','general']){
  const target=p.locator('.cbi-tabmenu li[data-tab="'+name+'"] a').first()
  await target.evaluate(x=>x.scrollIntoView({block:'center'}));await sleep(350)
  const info=await target.evaluate(x=>{
    const r=x.getBoundingClientRect();return {bounds:[r.x,r.y,r.width,r.height],bottom:[.75,1,2,3,4].map(d=>{const e=document.elementFromPoint(r.x+r.width/2,r.bottom-d);return [d,e.tagName,e.id,e.className,x.contains(e)]})}
  })
  mark('edge.'+name,info);await p.screenshot({path:'edge-'+name+'.png'})
  await p.mouse.click(info.bounds[0]+info.bounds[2]/2,info.bounds[1]+info.bounds[3]-2);await sleep(480)
  mark('edge.click.'+name,await p.locator('.cbi-tabmenu li.cbi-tab,.cbi-tabmenu li.active').first().getAttribute('data-tab'),name)
  if(!(await p.locator('.cbi-tabmenu li.cbi-tab,.cbi-tabmenu li.active').first().getAttribute('data-tab')===name))await tab(name)
  await p.screenshot({path:'edge-result-'+name+'.png'})
 }
 return
}
if(scene==='ui-all')return fullForms();if(scene==='ui-forms')await forms();else await more()}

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
 await editor.fill(original+'\n\toption qa_local_extra \'example\'\n')
 await button('Load default template').click();await sleep(350);await screen('raw-template-confirm')
 await button('Use template').click();await sleep(650)
 mark('raw.default-applied',!(await editor.inputValue()).includes('qa_local_extra'),true)
 await screen('raw-template')
 await button('Reset').click();await sleep(1500)
 mark('raw.reset',await editor.inputValue()===original,true)
 await screen('raw-reset')
}
async function wizardCase(){
 const finish=process.argv[3]||'keep'
 await openPage('en-US',finish==='cancel'?390:finish==='close'?360:1440);await p.locator('#pg-setup-if-br-lan').waitFor()
 await screen('first')
 const forward=async()=>{await wizard().locator('.pg-setup-footer button').last().click();await sleep(1000)}
 await forward()
 const preset=p.locator('#pg-setup-mode'),port=p.locator('#pg-setup-socks')
 mark('preset.initial',[await preset.inputValue(),await port.inputValue(),await p.locator('#pg-setup-client').inputValue()])
 if(scene!=='ui-live'){
  await port.fill('0');mark('wizard.port0.valid',await port.evaluate(e=>e.validity.valid),false);await forward()
  mark('wizard.port0.next',!(await port.isVisible()),false);await screen('afterzero')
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
 if(scene==='ui-all'){
  await p.locator('#pg-setup-sources6').fill('fd77:88:1::/64')
  mark('ipv6.recheck',await p.locator('#pg-setup-ipv6-confirm').isChecked(),false)
  await forward();mark('ipv6.stopped',await p.locator('#pg-setup-ipv6-confirm').isVisible(),true)
  await screen('ipv6-required')
  await p.locator('#pg-setup-sources6').fill('fd77:88::/64')
  await p.locator('#pg-setup-ipv6-confirm').check()
 }
 await screen('scope');await forward()
 await screen('review')
 mark('wizard.review',await p.locator('.pg-setup-review').allInnerTexts())
 if(scene!=='ui-live'){
  await button('Previous step').click();await sleep(500)
  mark('wizard.keep-scope',await p.locator('#pg-setup-sources6').inputValue(),'fd77:88::/64')
  await later();await tab('general')
  mark('wizard.cancelled',await field('enabled').isChecked(),false)
  return
 }
 await forward()
 const keep=button('Keep these settings')
 await keep.waitFor({state:'visible',timeout:80000});await screen('trial');await p.screenshot({path:'trial-view.png'})
 mark('pair',await p.locator('.modal button').evaluateAll(els=>els.map(el=>{
  const r=el.getBoundingClientRect(),x=r.left+r.width/2,y=r.top+r.height/2,h=(a,b)=>el.contains(document.elementFromPoint(a,b)),c=getComputedStyle(el)
  return {text:el.innerText,box:[r.x,r.y,r.width,r.height],width:[el.clientWidth,el.scrollWidth],height:[el.clientHeight,el.scrollHeight],line:c.lineHeight,disabled:el.disabled,hits:[h(x,y),h(r.left+2,y),h(r.right-2,y),h(x,r.top+2),h(x,r.bottom-2)]}
 })))
 mark('keep.initial.disabled',await keep.isDisabled());mark('keep.initial.label',await p.locator('.modal').last().innerText())
 if(finish!=='cancel'){
   await p.waitForFunction(()=>Array.from(document.querySelectorAll('button')).some(b=>b.textContent.trim()==='Keep these settings'&&!b.disabled),undefined,{timeout:55000})
   mark('keep.ready',await p.locator('.modal').last().innerText())
   await screen('ready')
 }
 if(finish==='close'){
  mark('tab.closed',true);await p.close();await sleep(37300);await openPage('en-US',360)
 }else{
  await (finish==='cancel'?button('Restore previous settings'):keep).click({timeout:19000})
  await sleep(6500)
  await p.reload({waitUntil:'domcontentloaded'})
  await p.locator('#pg-access-state').waitFor({timeout:24000})
 }
 await sleep(1800);if(finish!=='keep')await later();await screen('final');mark('wizard.finish.'+finish,await field('enabled').isChecked(),finish==='keep')
 mark('state.after',await p.locator('#pg-access-state').innerText())
 if(finish==='keep'){for(let i=1;i<=3;i++){await sleep(10000);mark('state.sample'+i,await p.locator('#pg-access-state').innerText())};await screen('settled')}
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
   if(i===3){
    await button('Cancel').click();await sleep(400)
    await button(k).click();await button('Continue').click()
    await p.locator('#pg-setup-if-br-lan').waitFor()
    await screen('defaults-preview');await later()
    await button('Run setup wizard').click();await p.locator('#pg-setup-if-br-lan').waitFor()
    await screen('reopen-wizard');await later()
   }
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

async function toggleActive(){
 await tab('general')
 mark('toggle.before',[await field('mode').inputValue(),await field('enabled').isChecked(),await field('socks_port').inputValue()])
 await screen('mode-before')
 for (const next of ['monitor','guard']){
  await choose('mode',next);await sleep(500)
  mark('toggle.draft.'+next,await p.locator('#pg-access-state').innerText())
  await screen('mode-draft-'+next)
  await applyButton()
  const keep=button('Keep these settings')
  await keep.waitFor({state:'visible',timeout:19000})
  await p.waitForFunction(()=>Array.from(document.querySelectorAll('button')).some(b=>b.textContent.trim()==='Keep these settings'&&!b.disabled),undefined,{timeout:48000})
  mark('toggle.ready.'+next,await p.locator('.modal').last().innerText());await screen('mode-'+next+'-ready')
  await pairMatrix(next)
  const rect=await keep.boundingBox();mark('toggle.click.'+next,rect)
  await keep.click({position:{x:rect.width/2,y:next==='monitor'?2:rect.height/2}});await keep.waitFor({state:'hidden',timeout:18000})
  await sleep(2800);await p.reload({waitUntil:'domcontentloaded'})
  await p.locator('#pg-access-state').waitFor({state:'visible',timeout:26000});await sleep(1200)
  await tab('general')
  mark('toggle.reload.'+next,[await field('mode').inputValue(),await field('enabled').isChecked()],[next,true])
  const expected=next==='monitor'?'Monitoring only; no access restrictions':'Internet access allowed'
  await p.waitForFunction(text=>document.querySelector('#pg-access-state')?.textContent===text,expected,{timeout:41000}).catch(()=>{})
  mark('toggle.access.'+next,await p.locator('#pg-access-state').innerText(),expected)
  await screen('mode-'+next+'-after')
 }
}

async function current(){
 await openPage()
 await tab('general')
 await p.setViewportSize({width:390,height:844});await sleep(500)
 const access=await p.locator('#pg-access-state').innerText()
 mark('test.baseline',access,'Internet access allowed')
 const original=await field('socks_port').inputValue()
 const test=async(name,good)=>{
  await button('Test current proxy').click()
  const state=p.locator('#pg-test-proxy');await screen('loading-'+name)
  await state.waitFor()
  await p.waitForFunction(()=>!document.querySelector('#pg-test-proxy')?.textContent.includes('Testing the proxy'),undefined,{timeout:41000})
  const text=await state.innerText()
  await p.screenshot({path:'viewport-'+name+'.png'})
  mark('test.result.'+name,text.slice(0,490))
  mark('test.expected.'+name,text.includes(good?'Proxy connectivity passed':'Proxy connectivity failed'),true)
  if(!good){
   await button('Run detailed diagnostics').click()
   await p.waitForFunction(()=>{const el=document.querySelector('#pg-run-diagnostics');return el?.textContent.length>0&&!el.textContent.includes('Running detailed diagnostics')},undefined,{timeout:39000})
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
 mark('test.report',body.length>25,true);mark('test.document',JSON.parse(body).format,'proxy-guard-diagnostic-v1');mark('test.version',JSON.parse(body).version,'2.0.0');await screen('report')
 mark('test.report-file',(await download).suggestedFilename())
 await button('Close').click()
 await p.reload({waitUntil:'domcontentloaded'});await p.locator('#pg-access-state').waitFor({state:'attached',timeout:32000})
 await tab('general')
 mark('test.unmodified',await field('socks_port').inputValue(),original);await p.setViewportSize({width:1366,height:820});await act('logs-active',toolsExtra);await act('toggle',toggleActive)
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
