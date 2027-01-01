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
async function signal(action,name){
 const tmp='/tmp/qa-request'
 fs.writeFileSync(tmp+'.new',action+' '+name+'\n')
 fs.renameSync(tmp+'.new',tmp)
 for(let step=0;step<480;step++){
  if(!fs.existsSync(tmp))return
  await sleep(220)
 }
 throw Error('no response: '+name)
}
async function panel(){
 return p.evaluate(()=>{
  const root=document.getElementById('proxy-guard-status')
  const rows=[...root.querySelectorAll('.pg-status-row')].map(e=>[e.querySelector('strong').innerText,e.querySelector('span').innerText])
  return {h:document.querySelector('#pg-access-state')?.innerText,rows,width:innerWidth,doc:document.documentElement.scrollWidth,
   bad:[...root.querySelectorAll('strong,span')].filter(e=>e.clientWidth>0&&e.scrollWidth>e.clientWidth+1).map(e=>e.innerText),
   log:[...document.querySelectorAll('.pg-guard pre')].slice(0,3).map(e=>e.innerText.slice(-2800))}
 })
}
async function layout(name){
 const r=await panel();mark('panel.'+name,r)
 mark('overflow.'+name,[r.width===r.doc,r.bad.length],[true,0])
 mark('formats.'+name,!/%s|%d|undefined|NaN/.test(JSON.stringify(r)),true)
 await p.locator('#proxy-guard-status').screenshot({path:name+'-panel.png',timeout:12000})
 await p.locator('.pg-guard pre').first().screenshot({path:name+'-events.png',timeout:12000}).catch(()=>{})
 return r
}
async function waitPanel(name,fn,limit=30000){
 const until=Date.now()+limit
 let s,first=null
 do{
  s=await panel();const ok=fn(s,Object.fromEntries(s.rows))
  if(ok&&first&&Date.now()-first>1500)break
  if(!ok)first=null
  if(ok&&!first)first=Date.now()
  await sleep(650)
 }while(Date.now()<until)
 mark('wait.'+name,!!fn(s,Object.fromEntries(s.rows)),true)
}
const G='外网访问已放行',B='外网访问已阻断',M='仅监测，不设置联网限制'
async function stage(name,head,hb,count,ms=33000){
 const f=(s,rows)=>s.h===head&&rows['最近一次 HTTPS 连通性检测']?.startsWith(hb)&&(count===0?!rows['正在阻断外网的原因']:!!rows['正在阻断外网的原因'])&&(count!==2||rows['恢复联网还需满足的条件']?.includes('所有阻断原因'))
 await waitPanel(name,f,ms)
 await signal('read',name)
 await sleep(900)
 const snap=await layout(name),rows=Object.fromEntries(snap.rows)
 mark('state.'+name,[snap.h,rows['外网访问状态'],rows['最近一次 HTTPS 连通性检测']?.split(' · ')[0]],[head,head===G?'本插件当前允许受保护设备访问外网':head===B?'本插件正在阻断受保护设备的外网访问':'未启用阻断',hb])
 mark('multi.'+name,rows['恢复联网还需满足的条件']?.includes('所有阻断原因都解除后才能恢复联网。'),count===2)
 if(head===M)mark('restricted.'+name,rows['恢复联网还需满足的条件'],'当前无需等待恢复')
 if(head===B)mark('mismatch.'+name,!!rows['正在阻断外网的原因']?.includes('出口 IPv4'),true)
 if(name==='both')mark('failed.'+name,!!rows['正在阻断外网的原因']?.includes('连通性检测失败'),true)
 await p.setViewportSize({width:360,height:844});await sleep(480);await layout(name+'-360')
 await p.setViewportSize({width:1440,height:940});await sleep(300)
}
async function mode(next,from){
 await tab('general');const select=field('mode')
 await select.selectOption(next);await sleep(1700)
 mark('draft.'+next,[await select.inputValue(),await p.locator('#pg-access-state').innerText()],[next,from])
 await screen('draft-'+next)
 await p.locator('.cbi-page-actions .cbi-button-apply,.cbi-page-actions .cbi-button-saveapply').first().click({timeout:2300}).catch(async()=>p.locator('.cbi-page-actions').getByText(/保存并应用|Save & Apply/).first().click())
 const keep=button('保留新配置')
 await keep.waitFor({state:'visible',timeout:21000})
 await p.waitForFunction(()=>Array.from(document.querySelectorAll('button')).some(b=>b.textContent.trim()==='保留新配置'&&!b.disabled),undefined,{timeout:45500})
 const txt=await p.locator('.modal').last().innerText()
 mark('prompt.'+next,txt)
 if(next==='monitor')mark('monitor-hint',txt.includes('监测配置已核验'),true)
 await p.screenshot({path:next+'-ready.png'})
 await p.setViewportSize({width:360,height:844});await sleep(400)
 await p.screenshot({path:next+'-ready-360.png'})
 await keep.click();await keep.waitFor({state:'hidden',timeout:18000});await sleep(3500)
 await p.setViewportSize({width:1440,height:940})
 await p.reload({waitUntil:'domcontentloaded'})
 await p.locator('#pg-access-state').waitFor({state:'visible',timeout:22000});await sleep(1500)
 await tab('general')
 mark('applied.'+next,[await field('mode').inputValue(),await field('enabled').isChecked()],[next,true])
}
async function openLogs(name){
 for(const id of ['pg-check-details','pg-recovery-history']){
  const box=p.locator('#'+id)
  if(!await box.count())continue
  if(!await box.evaluate(x=>x.open))await box.locator('summary').click()
  mark(name+'.expanded.'+id,await box.evaluate(x=>x.open),true)
  mark(name+'.text.'+id,(await box.innerText()).slice(-4000))
 }
 await sleep(700);await screen(name+'-history')
}
async function run(){
 await openPage('en-US')
 await layout('pre')
 await signal('timer','daily')
 await p.reload({waitUntil:'domcontentloaded'})
 await p.locator('#pg-access-state').waitFor({state:'visible',timeout:29000})
 await tab('schedule');await sleep(2100)
 const schedule={}
 for(let key of ['schedule_utc_offset','schedule_repeat','schedule_start','schedule_end'])schedule[key]=await field(key).inputValue()
 mark('schedule-form',schedule)
 mark('schedule-mode',[await field('schedule_enabled').isChecked(),schedule.schedule_utc_offset,schedule.schedule_repeat],[true,'+08:00','daily'])
 await waitPanel('ready',(s,r)=>s.h==='Internet access allowed'&&r.Schedule.includes(schedule.schedule_start),21000)
 await signal('read','beforewindow')
 await layout('en-beforewindow');await screen('before-window')
 await waitPanel('held',(s,r)=>s.h==='Internet access blocked'&&r['Reasons for blocking Internet access']?.includes('Scheduled Internet block in effect'),70000)
 await signal('read','window')
 await sleep(5000)
 const s=await layout('en-window'),v=Object.fromEntries(s.rows)
 mark('en-window-check',[v['Latest HTTPS connectivity check']?.split(' · ')[0],v['What is needed to restore access']?.includes(schedule.schedule_end),v.Schedule.includes('UTC+08:00'),v.Schedule.includes('Within the scheduled window')],['Passed',true,true,true])
 await screen('window-page')
 await openPage('zh-CN',390)
 await tab('schedule')
 await layout('zh-window')
 await screen('window-zh')
 await signal('read','windowzh')
 await waitPanel('cleared',(s,r)=>s.h===G&&!r['正在阻断外网的原因'],100000)
 await signal('read','resumed')
 await layout('zh-resumed')
 await sleep(16000)
 for (let lang of ['zh-CN','en-US','fa-IR','ja-JP','ru-RU']){
   const id=lang.slice(0,2)
   if(lang!=='zh-CN')await openPage(lang,1440)
   else await p.setViewportSize({width:1440,height:940})
   await tab('schedule')
   await sleep(1800)
   await openLogs(id)
   const r=await layout(id+'-after')
   const events=p.locator('.pg-guard pre').first()
   await events.evaluate(e=>e.scrollTop=e.scrollHeight)
   await sleep(260);await events.screenshot({path:id+'-tail-events.png'})
   const raw=r.log.join('\n')
   mark('terms.'+id,{hasChinese:(id==='en'||id==='fa'||id==='ru')&&/[\u4e00-\u9fff]/.test(raw),legacy:/快速保护|定时保护|敏感观察|Scheduled protection window|service protection to confirm access/.test(raw)})
   await p.setViewportSize({width:360,height:844});await sleep(420)
   await layout(id+'-after-360');await screen(id+'-schedule-360')
 }
 await signal('read','resumedfinal')
 await layout('ru-resumedfinal')
}

(async()=>{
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
