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
    const res=body.find(b=>b.id===req.id), value=res?.result?.[1]||{}, allowed=['package_release','active_enabled','connectivity_ok','enabled','mode','check_mode','enforcement','version','ok','success','blocked','blocked_reason','error','seconds','socks_port','setup_completed','running','trial','remaining','phase','reason','verification','remaining_ms','confirmation_required','wizard_complete','applied','pending','changed','probe_ok']
    const reduced=obj=>Object.fromEntries(Object.entries(obj||{}).filter(([k,v])=>allowed.includes(k)&&['boolean','number','string'].includes(typeof v)))
    fs.appendFileSync('rpc.jsonl',JSON.stringify({at:Date.now(),svc,fn,rc:res?.result?.[0],trial:reduced(value?.transaction||value?.last_result),x:reduced(value),config:reduced(value?.values?.main||value?.values||value?.config),input:reduced(args?.values||args?.config||args)})+'\n')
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
 mark('build',await p.locator('.pg-log-actions p[dir=ltr]').innerText(),'2.0.1 (r2)');mark('land-'+lang,[await p.locator('html').getAttribute('lang'),await p.title()])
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

const finish=process.argv[3]||"keep"; let lang=process.argv[4]||"zh-CN", width=+(process.argv[5]||1240)
const modal=()=>p.locator('body.modal-overlay-active .modal').last()
const wfield=k=>p.locator('#pg-setup-'+k)
const fwd=async(ms=440)=>{await wizard().locator('.pg-setup-footer button').last().click({timeout:9000});await sleep(ms)}
const back=async()=>{await wizard().locator('.pg-setup-footer button').nth(1).click();await sleep(430)}
async function reportDialog(key,step,more=true){
 await modal().waitFor({state:'visible',timeout:9000})
 const data=await modal().evaluate(async e=>{
  const bounds=t=>{const r=t.getBoundingClientRect();return [r.x,r.y,r.width,r.height]}
  const caption=t=>(t.tagName==='SELECT'?t.selectedOptions[0]?.innerText:t.innerText||t.value||'').trim().slice(0,500)
  const visible=t=>t.offsetWidth>0&&getComputedStyle(t).visibility!=='hidden'
  const els=[...e.querySelectorAll('h4,h3,p,label,button,th,td,input,textarea,select')].filter(visible)
  const buttons=els.filter(x=>x.tagName==='BUTTON'), rowReferences=[]
  for(const t of els){
   const [x,y,w,h]=bounds(t),s=getComputedStyle(t)
   const label=caption(t)
   let estimate=null
   if(t.tagName==='SELECT'){const c=document.createElement('canvas').getContext('2d');c.font=s.font;estimate=[Math.round(c.measureText(label).width),Math.round(w-parseFloat(s.paddingLeft)-parseFloat(s.paddingRight))]}
   rowReferences.push({tag:t.tagName,id:t.id,label,box:[x,y,w,h],outside:x<-.55||x+w>innerWidth+.55,delta:[t.scrollWidth-t.clientWidth,t.scrollHeight-t.clientHeight],estimate})
  }
  let overlap=0
  for(const [n,a]of buttons.entries())for(const b of buttons.slice(n+1)){
   const x=a.getBoundingClientRect(),y=b.getBoundingClientRect()
   if(Math.min(x.right,y.right)>Math.max(x.left,y.left)+.05&&Math.min(x.bottom,y.bottom)>Math.max(x.top,y.top)+.05)overlap++
  }
  const seen=[]
  for(const b of buttons){
   b.scrollIntoView({block:'center',behavior:'instant'})
   await new Promise(requestAnimationFrame)
   const [x,y,w,h]=bounds(b)
   const hit=(a,z)=>b.contains(document.elementFromPoint(a,z))
   seen.push([caption(b),!b.disabled,hit(x+w/2,y+h/2),hit(x+2,y+h/2),hit(x+w-2,y+h/2),b.clientWidth>=b.scrollWidth,b.clientHeight>=b.scrollHeight])
  }
  let root=e
  for(let t=e;t&&t.tagName!=='BODY';t=t.parentElement)if(t.scrollHeight>t.clientHeight+2 && /(auto|scroll)/.test(getComputedStyle(t).overflowY))root=t
  root.scrollTop=0
  return {all:e.innerText,dir:getComputedStyle(e.querySelector('.pg-setup-wizard')||e).direction,width:innerWidth,page:document.documentElement.scrollWidth,
   modal:[e.clientWidth,e.scrollWidth],rows:rowReferences,overlap,buttons:seen,scroll:[root.clientHeight,root.scrollHeight],lbl:[...e.querySelectorAll('label[for]')].filter(x=>!x.control||x.control.id!==x.htmlFor).map(x=>x.htmlFor)}
 })
 mark(key+'.read',data)
 mark(key+'.geometry',[data.page<=data.width,data.modal[1]<=data.modal[0]+1,data.overlap,data.rows.filter(v=>v.outside).length,data.lbl.length],[true,true,0,0,0])
 mark(key+'.buttons',data.buttons.every(a=>a.slice(a[1]?2:5).every(Boolean)),true)
 mark(key+'.substitution',/%[sd]|undefined|\[object Object\]|\bNaN\b/.test(data.all),false)
 if(step)mark(key+'.progress',data.all.includes(step+' / 4'),true)
 if(step)mark(key+'.rtl',data.dir,lang==='fa-IR'?'rtl':'ltr')
 await sleep(100);await p.screenshot({path:key+'.png'})
 if(more&&data.scroll[1]>data.scroll[0]+2){
  await modal().evaluate(e=>{for(let t=e;t&&t.tagName!=='BODY';t=t.parentElement)if(t.scrollHeight>t.clientHeight+2 && /(auto|scroll)/.test(getComputedStyle(t).overflowY))t.scrollTop=t.scrollHeight})
  await sleep(180);await p.screenshot({path:key+'-end.png'})
 }
 return data
}
async function flip(id,on){
 const e=wfield(id)
 if(await e.isChecked()!==on)await p.locator('label[for="pg-setup-'+id+'"]').last().click()
 await sleep(95);mark('flip.'+id,await e.isChecked(),on)
}
const readState=async()=>p.evaluate(()=>({heading:document.querySelector('#pg-access-state')?.innerText,rows:[...document.querySelectorAll('.pg-status-row')].map(el=>[el.firstChild?.innerText,el.lastChild?.innerText]),draft:document.querySelector('[data-indicator="proxy-guard-draft"]')?.innerText}))
async function begin(key){
 await openPage(lang,width)
 await wizard().waitFor({timeout:33000})
 mark('current.before',await readState())
 await reportDialog(key+'-1',1)
 const active=await wfield('if-br-lan').isChecked()
 mark('first.br-lan',active,true)
 if(!active)await flip('if-br-lan',true)
 await fwd();await wfield('mode').waitFor()
}
async function scopeFields(key){
 await wfield('ipv6-scope').waitFor({timeout:18500})
 await wfield('ipv6-scope').selectOption('custom')
 await wfield('sources4').fill('10.77.0.0/24')
 await wfield('sources6').fill('fd77:88::/64')
 await flip('ipv6-confirm',true)
 const ports=[await wfield('proxy_ports').inputValue(),await wfield('dns_ports').inputValue()]
 mark(key+'.prefill',ports)
 await reportDialog(key+'-3',3)
 await fwd();await wizard().locator('table').waitFor()
 const rows=await wizard().locator('tr').evaluateAll(ts=>ts.map(t=>[t.firstChild.innerText,t.lastChild.innerText]))
 mark(key+'.review',rows)
 mark(key+'.summary',[rows.length,rows[2][1].includes('br-lan'),rows[3][1],rows[4][1],...ports.map((v,i)=>v.trim().split(/\s+/).filter(Boolean).every(s=>rows[10+i][1].split(/,\s*/).includes(s)))],[16,true,'10.77.0.0/24','fd77:88::/64',true,true])
 await reportDialog(key+'-4',4)
 return rows
}
async function live(){
 await begin('wizard')
 const preset=wfield('mode'),port=wfield('socks')
 mark('preset.initial',[await preset.inputValue(),await port.inputValue(),await wfield('client').inputValue(),await wfield('auto').isChecked(),await wfield('schedule').isDisabled()])
 const modes=[]
 for(const x of ['monitor','boot','guard']){
  await preset.selectOption(x);await sleep(260)
  const msg=await wizard().locator('[role=status]').innerText()
  modes.push(msg);mark('preset.'+x,[msg,await wfield('watch').isDisabled(),await wfield('watch').isChecked()])
  if(x!=='guard'&&finish==='keep')await reportDialog('wizard-2-'+x,2)
 }
 mark('preset.descriptions',new Set(modes).size,3)
 await flip('enabled',true)
 await wfield('client').selectOption('passwall')
 await flip('watch',true)
 await flip('auto',true)
 await reportDialog('wizard-2',2)
 const expected=await port.inputValue()
 await fwd(850)
 const rows=await scopeFields('wizard')
 mark('summary.preset',[rows[1][1],rows[7][1],rows[9][1]],['保护模式','passwall',expected])
 await fwd(100)
 const actions=modal().locator('.pg-dialog-actions button')
 const keep=actions.last(),cancel=actions.first()
 try{await keep.waitFor({state:'visible',timeout:55000})}catch(e){mark('apply.alerts',await p.locator('.alert-message:visible').allInnerTexts());throw e}
 mark('trial.controls',await actions.allInnerTexts(),['立即恢复原配置','保留新配置'])
 const d=await reportDialog('trial',0)
 mark('trial.wait',d.all.includes('120') ? await keep.isDisabled():null,d.all.includes('120')?true:undefined)
 if(finish!=='cancel'){
  await p.waitForFunction(()=>!!document.querySelector('body.modal-overlay-active .modal .pg-dialog-actions button:last-child:enabled'),undefined,{timeout:118000})
  const ready=await reportDialog('ready',0)
  mark('trial.countdown',/请在 \d+ 秒内确认/.test(ready.all),true)
  mark('trial.explained',ready.all.includes('关闭页面不会停止自动回退计时。'),true)
  if(finish==='close'){
   mark('close.start',Date.now());await p.close();await sleep(37100);await openPage(lang,width)
  }else await keep.click({timeout:6000})
 }else await cancel.click({timeout:6500})
 if(finish!=='close'){
  await sleep(6500)
  mark('trial.outcome',await readState())
  await p.reload({waitUntil:'domcontentloaded'})
  await p.locator('#pg-access-state').waitFor({state:'attached',timeout:35000})
 }
 await sleep(2700)
 mark('wizard.finish.'+finish,await field('enabled').isChecked(),finish==='keep')
 mark('wizard.modal-return',await wizard().isVisible())
 if(await wizard().isVisible())await later()
 await tab('general');await screen('final')
 mark('state.after',await readState())
 if(finish==='keep'){
  for(let i=1;i<=3;i++){await sleep(9600);mark('state.sample'+i,await readState())}
  await screen('settled')
  const old=await field('socks_port').inputValue()
  await edit('socks_port','12070')
  await choose('mode','monitor')
  await sleep(1600)
  mark('changed.only.form',{old,value:await field('socks_port').inputValue(),mode:await field('mode').inputValue(),state:await readState()})
  await screen('draft')
 }
}


async function invalidStep(k){
 const port=wfield('socks')
 for(const val of ['0','65536','1.5','1','65535','12070']){
  await port.fill(val)
  const valid=await port.evaluate(x=>x.validity.valid)
  mark(k+'.number.'+val,valid,['1','65535','12070'].includes(val))
  if(!valid){await fwd();mark(k+'.error.'+val,[await port.isVisible(),await wizard().locator('[role=alert]').innerText()]);if(val==='0')await reportDialog(k+'-badport',2)}
 }
 mark(k+'.auto-switched-off',await wfield('auto').isChecked(),false)
 await port.fill('12070')
}
async function locale(){
 for(const [code,w]of [['fa-IR',320],['ru-RU',320],['ja-JP',360],['en-US',390],['zh-CN',320]]){
  lang=code;width=w
  const k=code.split('-')[0]
  await act(k,async()=>{
   await begin(k)
   const presets=[]
   for(const preset of ['monitor','guard','boot']){
    await wfield('mode').selectOption(preset)
    const note=await wizard().locator('p[role="status"]').innerText()
    mark(k+'.'+preset+'.note',note)
    presets.push(note)
    mark(k+'.'+preset+'.watch',await wfield('watch').isDisabled(),preset==='boot')
    if(preset==='boot'||preset==='monitor')await reportDialog(k+'-2-'+preset,2)
   }
   await flip('enabled',false)
   presets.push(await wizard().locator('p[role="status"]').innerText())
   await reportDialog(k+'-2-off',2)
   mark(k+'.notes.unique',new Set(presets).size,4)
   await flip('enabled',true)
   await wfield('mode').selectOption('monitor')
   await flip('watch',false)
   mark(k+'.deps',[await wfield('log').isDisabled(),await wfield('auto').isDisabled(),await wfield('schedule').isDisabled()],[true,true,true])
   await invalidStep(k)
   await fwd(900);await wfield('ipv6-scope').waitFor()
   await fwd();mark(k+'.ipv6-unset',[await wfield('ipv6-scope').isVisible(),(await wizard().locator('[role=alert]').innerText()).length>0],[true,true])
   await wfield('ipv6-scope').selectOption('custom')
   await wfield('sources6').fill('fd77:88:2::/64')
   await flip('ipv6-confirm',true)
   await wfield('sources6').fill('fd77:88::/64')
   mark(k+'.recheck',await wfield('ipv6-confirm').isChecked(),false)
   await fwd()
   mark(k+'.ipv6-alert',await wizard().locator('[role=alert]').innerText())
   await reportDialog(k+'-3-unchecked',3)
   await flip('exit-check',true)
   await wfield('expected').fill('203.0.113.7')
   const rows=await scopeFields(k)
   mark(k+'.review.manual',[rows[9][1],rows[15][1].includes('203.0.113.7')],['12070',true])
   await back()
   mark(k+'.scope-back',[await wfield('sources6').inputValue(),await wfield('expected').inputValue()],['fd77:88::/64','203.0.113.7'])
   await later();await tab('general')
   mark(k+'.discarded',[await field('enabled').isChecked(),await field('socks_port').inputValue(),await field('mode').inputValue()],[false,'1070','monitor'])
   await screen(k+'-exit')
   if(['ru','en'].includes(k))await act(k+'-preview',()=>plannedPreview(k))
  })
 }
}
const footerApply=async()=>{await p.locator('.cbi-page-actions').getByText(/^(保存并应用|Save & Apply)$/).first().click();await sleep(2500)}
const readSchedule=async()=>[await field('schedule_enabled').isChecked(),await field('schedule_repeat').inputValue(),await field('schedule_start').inputValue(),await field('schedule_end').inputValue(),await field('schedule_utc_offset').inputValue()]
const readGeneral=async()=>[await field('enabled').isChecked(),await field('mode').inputValue(),await field('socks_port').inputValue()]
async function scheduleDraft(){
 await tab('schedule')
 await flag('schedule_enabled',true)
 await choose('schedule_repeat','weekdays')
 await visible('schedule_weekdays',true)
 await choose('schedule_repeat','daily')
 await visible('schedule_weekdays',false)
 const zones=await field('schedule_utc_offset').locator('option').evaluateAll(a=>a.map(o=>o.value))
 mark('schedule.offsets',[zones.length,zones.at(0),zones.at(-1),zones.includes('+05:45')],[105,'-12:00','+14:00',true])
 await choose('schedule_utc_offset','+05:45')
 await edit('schedule_end','01:00:00')
 for(const v of ['00:00:00','23:59:59','24:00:00','12:60:00','00:00:60','11:02','01:00:00','23:00:00']){
  mark('schedule.start.'+v,(await edit('schedule_start',v)).bad,!['00:00:00','23:59:59','23:00:00'].includes(v))
 }
 await edit('schedule_end','01:00:00')
 mark('schedule.draft',await readSchedule(),[true,'daily','23:00:00','01:00:00','+05:45'])
 mark('schedule.active',await readState())
 await screen('planned')
 await p.locator('#pg-tools .pg-tools-row button').first().click()
 await wizard().waitFor({timeout:18000});await sleep(500)
 await fwd()
 mark('schedule.preset',[await wfield('schedule').isEnabled(),await wfield('schedule').isChecked()],[true,true])
 await wfield('mode').selectOption('monitor')
 await flip('enabled',true)
 await reportDialog('schedule-2',2)
 await fwd(900);await wfield('ipv6-scope').waitFor()
 const rows=await scopeFields('schedule')
 mark('schedule.review.monitor', ['次日结束','仅保留规则，不执行定时断网','UTC+05:45','23:00:00','01:00:00'].every(s=>rows[14][1].includes(s)),true)
 await back();await back()
 await wfield('mode').selectOption('guard')
 await fwd(900);await wfield('ipv6-scope').waitFor()
 const changed=await scopeFields('guard')
 mark('schedule.review.guard',[changed[14][1].includes('次日结束'),changed[14][1].includes('仅保留规则，不执行定时断网')],[true,false])
 await later();await tab('schedule')
 mark('schedule.preserved',await readSchedule(),[true,'daily','23:00:00','01:00:00','+05:45'])
}
async function failure(){
 await openPage(lang,width)
 await later();await tab('general')
 const expected=[false,'monitor','1070']
 mark('defaults',await readGeneral(),expected)
 await act('plan-draft',scheduleDraft)
 await openPage(lang,width);await later();await tab('general')
 await choose('mode','guard');await flag('enabled',true)
 await edit('socks_port',11070)
 const prepared=await readGeneral()
 mark('ui.draft',prepared,[true,'guard','11070'])
 await tab('scope')
 const list=item('interfaces'), input=list.locator('.add-item input').first()
 await input.fill('qa-absent')
 await input.press('Enter');await sleep(900)
 mark('invalid.lan',await list.evaluate(e=>[...e.querySelectorAll('.item input')].map(t=>t.value)))
 await screen('failure-draft')
 await footerApply()
 const code=p.locator('.alert-message details code').last()
 await code.waitFor({state:'attached',timeout:11000}).catch(()=>{})
 const notes=p.locator('.alert-message.error,.alert-message.danger,.alert-message:has(details)')
 mark('enable.alerts',await notes.allInnerTexts())
 await tab('general');await sleep(500)
 mark('enable.result',[await readGeneral(),await readState()])
 mark('enable.reverted',await field('enabled').isChecked(),false)
 mark('enable.code',(await code.count())?await code.textContent():null,'setup_preflight_failed')
 mark('enable.instruction',(await notes.allInnerTexts()).some(t=>t.includes('检查当前设置')),true)
 await screen('failure-result')
 if(await code.count()){
  await code.locator('..').locator('summary').click();await sleep(180);await screen('failure-details')
 }
 await p.reload({waitUntil:'domcontentloaded'})
 await p.locator('#pg-access-state').waitFor({state:'attached',timeout:29000})
 await sleep(1900);await later();await tab('general')
 mark('enable.refresh',[await readGeneral(),await readState()])
 await screen('failure-reload')
 mark('enable.after-refresh',await field('enabled').isChecked(),false)
 await openPage(lang,width);await later();await tab('general')
 mark('enable.newsession',[await readGeneral(),await readState()])
 await screen('failure-newsession')
 mark('enable.new-session-original',await readGeneral(),expected)
}


async function committedMonitor(){
 await openPage(lang,width)
 await later();await tab('general')
 await flag('enabled',true)
 await choose('mode','monitor')
 await edit('socks_port',12070)
 await tab('schedule')
 await flag('schedule_enabled',true)
 await choose('schedule_repeat','daily')
 await choose('schedule_utc_offset','+05:45')
 await edit('schedule_start','23:00:00');await edit('schedule_end','01:00:00')
 mark('plan.current-vs-form',[await readSchedule(),await readState()])
 await screen('monitor-before-save')
 await p.locator('.cbi-page-actions button.cbi-button-save').first().click()
 await sleep(1600)
 mark('plan.saved',[await readSchedule(),await readState()])
 await screen('monitor-saved')
 await footerApply()
 const buttons=modal().locator('.pg-dialog-actions button')
 await buttons.last().waitFor({timeout:26000})
 await p.waitForFunction(()=>!!document.querySelector('body.modal-overlay-active .modal .pg-dialog-actions button:last-child:enabled'),null,{timeout:48000})
 const v=await reportDialog('monitor-trial',0)
 mark('monitor.explain',v.all.includes('不会阻断外网'),true)
 await buttons.last().click();await sleep(4500)
 await openPage(lang,width)
 if(await wizard().isVisible())await later()
 await tab('general')
 mark('plan.committed',await readGeneral(),[true,'monitor','12070'])
 mark('plan.state',await readState())
 await tab('schedule')
 mark('plan.readback',await readSchedule(),[true,'daily','23:00:00','01:00:00','+05:45'])
 await screen('monitor-after-apply')
 await edit('schedule_start','22:00:00');await sleep(1500)
 const result=await readState()
 mark('plan.edited-vs-disk',[await readSchedule(),result])
 mark('plan.active-still-original',result.rows.some(pair=>pair[1]?.includes('23:00:00')&&pair[1].includes('01:00:00')&&pair[1].includes('+05:45')),true)
 await screen('monitor-unsaved')
}


async function plannedPreview(k){
 const modeText=k==='ru'?'Расписание сохранено, блокировка не применяется':'Schedule saved without blocking'
 await tab('schedule')
 mark(k+'.plan.initial',await field('schedule_enabled').isChecked(),false)
 await flag('schedule_enabled',true);await choose('schedule_repeat','daily')
 await choose('schedule_utc_offset','+05:45')
 await edit('schedule_start','23:00:00');await edit('schedule_end','01:00:00')
 mark(k+'.plan.form',await readSchedule(),[true,'daily','23:00:00','01:00:00','+05:45'])
 mark(k+'.plan.active',await readState())
 await screen(k+'-plan-draft')
 await p.locator('#pg-tools .pg-tools-row button').first().click()
 await wizard().waitFor({timeout:18000});await sleep(490)
 await fwd()
 for(const mode of ['monitor','disabled']){
  const key=k+'-plan-'+mode
  await wfield('mode').selectOption(mode==='monitor'?'monitor':'guard')
  await flip('enabled',mode==='monitor')
  mark(key+'.schedule',[await wfield('schedule').isChecked(),await wfield('schedule').isEnabled()],[true,true])
  await fwd(850)
  await wfield('ipv6-scope').waitFor({timeout:18000});await wfield('ipv6-scope').selectOption('custom')
  await wfield('sources6').fill('fd77:88::/64')
  await flip('ipv6-confirm',true);await fwd()
  await wizard().locator('table').waitFor()
  const rows=await wizard().locator('tr').evaluateAll(ts=>ts.map(t=>[t.firstChild.innerText,t.lastChild.innerText]))
  mark(key+'.summary',rows)
  mark(key+'.claims-saved',rows[14][1].includes(modeText),true)
  await reportDialog(key+'-4',4)
  const sr=wizard().locator('tr').nth(14)
  await sr.evaluate(x=>x.scrollIntoView({block:'center',behavior:'instant'}));await sleep(210)
  await p.screenshot({path:key+'-proof.png'})
  await p.setViewportSize({width:1240,height:1140});await sleep(460)
  await sr.evaluate(x=>x.scrollIntoView({block:'center',behavior:'instant'}))
  await sleep(170);await p.screenshot({path:key+'-desktop.png'})
  await p.setViewportSize({width,height:940});await sleep(180)
  if(mode==='monitor'){await back();await back()}
 }
 await later()
 await openPage(lang,width)
 if(await wizard().isVisible())await later()
 await tab('schedule')
 mark(k+'.plan.new-session',await field('schedule_enabled').isChecked(),false)
 await screen(k+'-plan-fresh')
}


;(async()=>{
 browser=await chromium.launch({executablePath:process.env.PG_CHROMIUM,headless:true,args:['--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--disable-component-update','--disable-sync']})
 mark('browser',browser.version())
 try{
  if(scene==='ui-live')await live()
  else if(finish==='locale')await locale()
  else if(finish==='failure'){await act('failure',failure);await act('monitor',committedMonitor)}
  else throw Error('unrecognized scenario')
  mark('complete',true)
 }catch(e){
  mark('driver-error',String(e).slice(0,480));console.error(e.stack?.slice(0,650));process.exitCode=2
  if(p){mark('at-error',await inspect().catch(()=>null));await screen('at-error').catch(()=>{})}
 }finally{await browser.close()}
})()

