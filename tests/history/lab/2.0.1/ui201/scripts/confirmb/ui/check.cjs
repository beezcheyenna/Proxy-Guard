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
 p.on('pageerror',e=>mark('js-error',e.message.includes('-32002')?'LuCI uci/get -32002':e.name))
 installWatcher(p)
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
 await p.goto(url,{waitUntil:'domcontentloaded',timeout:34000})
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

const lex=require('./expect.json')
let lng,lang,rec
const t=en=>lex[lng][en] || en
const zap=s=>String(s||'').replace(/[\u2066-\u2069]/g,'').replace(/\s+/g,' ').trim()
const masked=s=>zap(s).replace(/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}/gi,'[private]').replace(/[0-9a-f]{24,}/gi,'[opaque]').slice(0,360)
const track=(k,val,expected,detail)=>mark(lng+'.'+k,val,expected,detail)
async function assertText(k,loc,en){
 const expected=t(en)
 const value=zap(await loc.textContent())
 track(k+'.text',masked(value),masked(expected))
}
function installWatcher(tab){
 const local=rec
 tab.on('response',async res=>{
   if(res.request().method()!=='POST'||!res.url().includes('ubus'))return
   try{
    const pack=res.request().postDataJSON()
    const calls=Array.isArray(pack)?pack:[pack]
    const body=await res.json(),reps=Array.isArray(body)?body:[body]
    for(const a of calls){
     if(a?.params?.[1]!=='proxy_guard')continue
     const k=a.params[2]
     if(!['logs','clear_logs','api_rotate_uuid','api_credentials','raw_parse','run_diagnostics','test_proxy','apply','status'].includes(k))continue
     const v=reps.find(z=>z?.id===a.id)?.result?.[1]||{}
     const val={k,ok:v.ok}
     if(k==='logs'){Object.assign(val,{entries:v.entries?.length,details:v.details?.length,incidents:v.incidents?.length,reset:v.entries?.some(e=>e.message==='用户清空插件日志')})}
     if(k==='status')Object.assign(val,{phase:v.phase,enforcement:v.enforcement,mode:v.mode,check_mode:v.check_mode})
     if(k==='test_proxy')Object.assign(val,{socks:v.socks?.port,passed:v.connectivity_ok,complete:v.complete,n:(v.checks||[]).length,form:Number(JSON.parse(a.params[3].draft).socks_port)})
     if(k==='run_diagnostics')Object.assign(val,{socks:v.diagnostics?.socks?.port,passed:v.diagnostics?.ok,http:v.diagnostics?.http_code,reason:v.diagnostics?.reason})
     if(k==='raw_parse')Object.assign(val,{invalid:!!v.error})
     local.push(val)
    }
   }catch{}
 })
}
const count=k=>rec.filter(r=>r.k===k).length
const last=k=>rec.filter(r=>r.k===k).at(-1)
async function until(fn,limit=25000){
 const start=Date.now()
 while(Date.now()-start<limit){
  if(await fn())return true
  await sleep(160)
 }
 return false
}
async function act(name,work){
 try{await work();track(name+'.executed',true,true)}
 catch(e){track(name+'.executed',false,true,{type:e.name,line:e.stack?.split('\n').filter(x=>x.includes('ui/check.cjs')).map(x=>x.match(/check.cjs:\d+/)?.[0])?.[0]})}
}
const modal=()=>p.locator('body.modal-overlay-active .modal').last()
const acts=()=>modal().locator('.pg-dialog-actions > button')
const tool=k=>p.locator('.pg-tools-row .cbi-button').nth(k)
async function tab(k){await p.locator('.cbi-tabmenu li[data-tab="'+k+'"] a').first().click();await sleep(460)}
const apif=()=>p.locator('#pg-api-uuid')
const idOK=async()=>await apif().evaluate(e=>/^[0-9a-f-]{36}$/i.test(e.value)).catch(()=>false)
const logf=()=>p.locator('#view .pg-guard > pre').first()
const live=()=>p.locator('#pg-access-state')
async function openOverview(){
 await p.goto(url,{waitUntil:'domcontentloaded',timeout:33000});await live().waitFor({state:'attached',timeout:30000});await sleep(1450);await later()
}
async function dismiss(){if(await acts().last().isVisible()){await acts().last().click();await sleep(720)}}
async function modalView(key,shot=true){
 await acts().last().waitFor({state:'visible',timeout:16000})
 await sleep(650)
 const m=modal()
 const read=await m.evaluate(b=>{
  const buttons=Array.from(b.querySelectorAll('.pg-dialog-actions > button'))
  const round=x=>Math.round(x*100)/100
  const area=b.getBoundingClientRect()
  const legs=buttons.map(btn=>{
   const r=btn.getBoundingClientRect()
   const mid=btn.contains(document.elementFromPoint(r.left+r.width/2,r.top+r.height/2))
   return {r:[r.left,r.top,r.width,r.height].map(round),d:[btn.scrollWidth-btn.clientWidth,btn.scrollHeight-btn.clientHeight],mid}
  })
  const overlap=legs.length>1 && legs.slice(1).some((c,i)=>{
   const [x,y,w,h]=legs[i].r,[X,Y,W,H]=c.r
   return Math.min(x+w,X+W)-Math.max(x,X)>0.2&&Math.min(y+h,Y+H)-Math.max(y,Y)>0.2
  })
  return {width:innerWidth,doc:document.documentElement.scrollWidth,dir:getComputedStyle(b).direction,left:round(area.left),right:round(area.right),wide:b.scrollWidth-b.clientWidth,body:[b.clientHeight,b.scrollHeight],legs,overlap}
 })
 track(key+'.layout',read.width===read.doc&&read.dir===(lng==='fa'?'rtl':'ltr')&&read.left>=-.6&&read.right<=read.width+.6&&!read.overlap&&read.legs.every(v=>v.d[0]<=1&&v.d[1]<=1&&v.r[0]>=-.6&&v.r[0]+v.r[2]<=read.width+.6)&&read.wide<=1,true,read)
 if(shot){
  await m.screenshot({path:lng+'-'+key+'.png',timeout:16000,mask:[p.locator('#pg-api-uuid:visible')]})
 }
}
async function confirm(k,trigger,label,warning,yes){
 await trigger.click({timeout:15000});await modalView(k,!yes)
 const m=modal(),all=await acts().allTextContents()
 track(k+'.buttons',all.map(zap),[t('Cancel'),t(label)].map(zap))
 await assertText(k+'.warning',m.locator('.pg-guard > p').first(),warning)
 const heading=m.locator('h1,h2,h3,h4').first()
 if(await heading.count())await assertText(k+'.heading',heading,label)
 const button=acts().nth(yes?1:0)
 await button.scrollIntoViewIfNeeded()
 const hit=await button.evaluate(e=>{
  const r=e.getBoundingClientRect(),h=(x,y)=>e.contains(document.elementFromPoint(x,y))
  return [[.5,.5],[.08,.5],[.92,.5],[.5,.15],[.5,.85]].map(([x,y])=>h(r.left+r.width*x,r.top+r.height*y))
 })
 track(k+'.hit',hit,[true,true,true,true,true])
 await button.click()
 await modal().waitFor({state:'hidden',timeout:8000})
 await sleep(950)
}
async function rotation(){
 await tab('api')
 const opt=p.locator('#pg-api-uuid-replace')
 await opt.waitFor()
 const ready=await until(async()=>await idOK()&&await opt.isEnabled(),15000)
 track('uuid.ready',ready,true)
 if(!ready)return
 const before=await apif().inputValue(),counter=count('api_rotate_uuid')
 const ask=async yes=>confirm('rotate-'+(yes?'yes':'cancel'),opt,'Replace UUID','The old UUID will stop working immediately. Update all apps that use it. Existing timed blocks will keep their original expiry times.',yes)
 await ask(false)
 track('uuid.cancel',[before===await apif().inputValue(),count('api_rotate_uuid')-counter],[true,0])
 await ask(true)
 const changed=await until(async()=>await idOK()&&before!==await apif().inputValue()&&count('api_rotate_uuid')>counter,15000)
 track('uuid.confirm',[changed,count('api_rotate_uuid')-counter,last('api_rotate_uuid')?.ok],[true,1,true])
 const fresh=await apif().inputValue()
 await openOverview();await tab('api')
 await until(idOK,12000)
 track('uuid.reload',fresh!==before&&fresh===await apif().inputValue(),true)
}
async function clear(){
 await tab('general')
 const btn=p.locator('.pg-log-actions > button')
 const read=async()=>(await logf().textContent()).split('\n').map(zap).filter(Boolean)
 const orig=await read(),start=count('clear_logs'),before=last('logs')
 const access=await live().textContent()
 const ask=async yes=>confirm('clear-'+(yes?'yes':'cancel'),btn,'Clear logs and recovery history','This permanently clears plugin events, check details and recovery history from this page. Protection and copies in the system log are unaffected.',yes)
 await ask(false)
 const current=await read()
 track('clear.cancel',[count('clear_logs')-start,orig.every(row=>current.includes(row))],[0,true],{before})
 const n=count('logs')
 await ask(true)
 await until(async()=>count('clear_logs')>start&&count('logs')>n&&(await logf().textContent()).includes(t('User cleared the plugin logs')),10000)
 const after=await read(),state=last('logs')
 track('clear.confirm',[count('clear_logs')-start,last('clear_logs')?.ok,after.some(x=>x.includes(zap(t('User cleared the plugin logs')))),orig.every(x=>!after.includes(x)),access===await live().textContent()],[1,true,true,true,true],{before,after:state})
 track('clear.label',await logf().evaluate((e,exp)=>e.textContent.includes(exp),t('User cleared the plugin logs')),true)
 await openOverview();track('clear.reload',(await read()).some(x=>x.includes(zap(t('User cleared the plugin logs')))),true)
}

const actions=()=>p.locator('#view .pg-guard > .cbi-page-actions button')
async function download(btn){
 const waiting=p.waitForEvent('download',{timeout:14000})
 await btn.click()
 const file=await waiting
 const data=fs.readFileSync(await file.path(),'utf8'),name=file.suggestedFilename()
 await file.delete()
 return {name,data}
}
async function report(){
 await tab('general')
 const n=count('test_proxy'),r=count('run_diagnostics')
 await tool(6).click()
 await modalView('report')
 const about=modal().locator('.pg-guard > p').first()
 await assertText('report.note',about,'This local report shows status and measurements. It excludes IP addresses, URLs, settings and raw logs. No Internet test runs and nothing is uploaded. Review it before sharing.')
 const pre=modal().locator('pre')
 track('report.overflow',await pre.evaluate(z=>[z.scrollWidth-z.clientWidth,getComputedStyle(z).direction]),[0,'ltr'])
 const shown=await pre.textContent(),{name,data}=await download(acts().first())
 const obj=JSON.parse(data)
 track('report.download',[name,data===shown+'\n',obj.version,obj.package_release,obj.format,!/https?:|[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}|\b(?:\d+\.){3}\d+\b|one\.test|two\.test|api_uuid|authorization|br-lan/i.test(data),n===count('test_proxy'),r===count('run_diagnostics')],['proxy-guard-diagnostic.json',true,'2.0.1',2,'proxy-guard-diagnostic-v1',true,true,true])
 await dismiss()
}
async function probe(){
 await tab('general')
 const port=p.locator('#cbi-proxy_guard-main-socks_port input:not([type=hidden])').first()
 const original=await port.inputValue(),state=await live().textContent()
 track('probe.base',original,'1070',last('status'))
 for(const [key,good]of [['original',true],['unsaved',false]]){
  if(!good){await port.fill('12836');await port.press('Tab');await sleep(600)}
  const n=count('test_proxy')
  await tool(5).click()
  const box=p.locator('#pg-test-proxy')
  await box.waitFor({state:'visible'})
  await until(()=>count('test_proxy')>n,21000)
  await sleep(800)
  const txt=await box.textContent(),rt=last('test_proxy')||{}
  track(key+'.result',[count('test_proxy')-n,rt.form,rt.socks,rt.passed,txt.includes(t('HTTPS connectivity '+(good?'passed':'failed'))),txt.includes('127.0.0.1:'+(good?1070:12836))],[1,good?1070:12836,good?1070:12836,good,true,true],rt)
  await modalView(key,false)
  const notes=modal().locator('.pg-guard > p')
  await assertText(key+'.formNote',notes.first(),'This test uses the form settings to check HTTPS through SOCKS and verify the exit IPv4 if enabled. It skips UDP and leaves protection unchanged. Check the overview for current access.')
  await assertText(key+'.officialNote',notes.last(),'Official diagnostics use the applied proxy settings to contact hb.pghb.app/f, even when routine checks use third-party sites.')
  await assertText(key+'.officialLabel',acts().first(),'Run official HTTPS diagnostics')
  if(!good){
   await modal().screenshot({path:lng+'-draft.png',timeout:16000,mask:[p.locator('#pg-test-proxy')]})
   const r=count('run_diagnostics')
   await p.locator('[aria-controls=pg-run-diagnostics]').click()
   await until(()=>count('run_diagnostics')>r,30000)
   await sleep(800)
   const detail=p.locator('#pg-run-diagnostics')
   const text=await detail.textContent(),row=last('run_diagnostics')||{}
   track('official.port',[count('run_diagnostics')-r,row.socks,text.includes('127.0.0.1:1070'),text.startsWith(t(row.passed?'Passed':'Failed'))],[1,1070,true,true],row)
   track('official.success',row.passed,true,row)
   track('official.visible',await detail.isVisible(),true)
   await modalView('official',false)
  }
  await dismiss()
  track(key+'.unchanged',state===await live().textContent(),true,last('status'))
 }
 await port.fill(original);await port.press('Tab');await sleep(330)
 track('probe.noApply',count('apply'),0)
}
async function raw(){
 await tool(1).click()
 const editor=p.locator('#pg-raw-editor')
 await editor.waitFor({timeout:31000});await sleep(700)
 const text=await editor.inputValue(),feedback=p.locator('#view .pg-guard > [role=status]').first()
 const note=p.locator('#view .pg-guard > p.cbi-value-description').first()
 const risk='The download includes unsaved edits and any secrets you typed. Hidden values stay hidden, so the file may be incomplete for recovery.'
 await assertText('raw.risk',note,risk)
 const expectedDraft=text+'\n# Unsaved UI note 201\n'
 await editor.fill(expectedDraft)
 await assertText('raw.draft',feedback,'Not checked yet. Select “Validate configuration” to check this draft.')
 const before=count('raw_parse'),{data,name}=await download(actions().nth(2))
 track('raw.file',[name,data===expectedDraft,count('raw_parse')-before],['proxy_guard.uci',true,0])
 await actions().first().click()
 await until(async()=>count('raw_parse')>before&&!(await editor.evaluate(z=>z.readOnly)),14000)
 await sleep(650)
 track('raw.valid',[last('raw_parse')?.ok, (await feedback.textContent()).includes(t('The settings passed validation. Proxy Guard checks the router environment when you enable it.'))],[true,true])
 await editor.fill("config proxy_guard 'main'\n\toption enabled '1\n")
 await note.scrollIntoViewIfNeeded()
 const layout=await p.evaluate(()=>{
  const boxes=[...document.querySelectorAll('#view .pg-guard > .cbi-page-actions button')].map(b=>{const r=b.getBoundingClientRect();return [r.left,r.right,b.scrollWidth-b.clientWidth,b.scrollHeight-b.clientHeight]})
  return {width:innerWidth,doc:document.documentElement.scrollWidth,boxes}
 })
 track('raw.layout',layout.width===layout.doc&&layout.boxes.length===3&&layout.boxes.every(b=>b[0]>=-.5&&b[1]<=layout.width+.5&&b[2]<=1&&b[3]<=1),true,layout)
 await p.screenshot({path:lng+'-risk.png',timeout:16000,mask:[editor]})
 for(const [key,bad,phrase] of [
  ['only',text.replace('https://one.test/health|204','https://hb.pghb.app/f|200'),'Remove hb.pghb.app/f from routine checks. Use “Run official HTTPS diagnostics” to test it.'],
  ['public',text+"\n\toption check_mode 'other'\n",'Choose Official HTTPS or Third-party HTTPS for connection checks.'],
  ['provider',text+"\n\toption exit_provider 'other'\n",'Select a valid exit IPv4 lookup method.'],
  ['switch',text+"\n\toption api_enabled '3'\n",'Set api_enabled and diagnostics_enabled to 0 or 1.'],
  ['maximum',text+"\n\toption api_default_seconds '121'\n\toption api_max_seconds '120'\n",'Default API block duration must not exceed the maximum.'],
  ['wrong',"config wrong 'main'\n","The main section is missing or has the wrong type. Use config proxy_guard 'main'."],
  ['syntax',"config proxy_guard 'main'\n\toption enabled 'oops\n","Check the UCI syntax, including quotation marks and section names."],
  ['large','#'+'x'.repeat(65537),'This editor accepts up to 64 KiB. Shorten the configuration and try again.']
 ]){
  const n=count('raw_parse')
  await editor.fill(bad)
  await actions().first().click()
  const expected=t(phrase)
  await until(async()=>await p.locator('body').evaluate((e,word)=>e.innerText.includes(word),expected),3600)
  await sleep(420)
  const read=await p.evaluate(exp=>{
   const shown=document.body.innerText.includes(exp)
   const nodes=[...document.querySelectorAll('.alert-message, .notification, .alert, .notifications, [role=alert], .error')]
   return {shown,notes:nodes.map(x=>x.textContent.trim()).filter(Boolean).slice(-2),page:innerWidth===document.documentElement.scrollWidth}
  },expected)
  track('raw.'+key,[read.shown,read.page,count('raw_parse')-n],[true,true,key==='large'?0:1],read.notes.map(masked))
  if(key==='only'){
   const has=await p.getByRole('button',{name:t('Run official HTTPS diagnostics'),exact:true}).count()
   track('raw.only-path',{enabled:bad.includes("enabled '1'"),web:bad.includes("check_mode 'web'"),replacement:bad.includes('https://hb.pghb.app/f|200'),targets:(bad.match(/list targets /g)||[]).length,button:has,back:await p.locator('#view .pg-guard a[href="proxy-guard"]').count(),links:await p.locator('#view .pg-guard a').allTextContents(),actions:await actions().allTextContents()})
   if(read.shown){
    await p.getByText(expected,{exact:true}).last().scrollIntoViewIfNeeded().catch(()=>{})
    await p.screenshot({path:lng+'-only-page.png',timeout:16000,mask:[editor]})
   }
  }
  if(['only','wrong','syntax'].includes(key)&&read.shown){
   const block=p.getByText(expected,{exact:true}).last()
   if(await block.isVisible())await block.screenshot({path:lng+'-'+key+'.png'})
  }
 }
 track('raw.noApply',count('apply'),0)
 await editor.fill(text)
 await p.locator('#view .pg-guard a[href="proxy-guard"]').click()
 await live().waitFor({state:'attached',timeout:25000});await sleep(1200)
 await later();await tab('general')
 await assertText('raw.backToForm',tool(5),'Test proxy settings in this form')
 await p.locator('#pg-tools').screenshot({path:lng+'-tools.png',timeout:16000})
 await tool(5).click()
 await acts().first().waitFor()
 await assertText('raw.backToOfficial',acts().first(),'Run official HTTPS diagnostics')
 await sleep(1600)
 await dismiss()
}
async function runLocale(arg){
 const [name,width]=arg.split(/[:_]/)
 lang=name
 lng=lang.split('-')[0]
 rec=[]
 await openPage(lang,Number(width));await later()
 track('source',await p.locator('.pg-log-actions p').last().textContent(),'2.0.1 (r2)')
 track('language',(await p.locator('html').getAttribute('lang')).toLowerCase().split('-')[0],lng)
 for(const [label,fn] of Object.entries({rotation,clear,report,probe,raw})){
  await act(label,fn)
  if(events.at(-1)?.result==='review'&&label!=='raw')await openOverview()
 }
 track('safety',[count('apply'),count('api_rotate_uuid'),count('clear_logs')],[0,1,1])
 track('rpc',rec.filter(r=>!['logs','status','api_credentials'].includes(r.k)))
}
;(async()=>{
 browser=await chromium.launch({executablePath:process.env.PG_CHROMIUM,headless:true,args:['--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--disable-component-update','--disable-sync']})
 mark('browser',browser.version())
 try{
  for(const arg of process.argv.slice(3)){
   try{await runLocale(arg)}catch(e){mark('driver-error',e.name,'ok',arg)}
  }
  mark('complete',true)
 }finally{await browser.close()}
})()

