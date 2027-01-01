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

const catalog=require('./labels.json'), requests=[]
const normalize=text=>text.replace(/[\u2066-\u2069\u200e\u200f]/g,'').replace(/\s+/g,' ').trim()
async function observe(){
 p.on('request',r=>{
  if(r.method()!=='POST'||!r.url().includes('ubus'))return
  const rows=x=>Array.isArray(x)?x:[x]
  for(const {params} of rows(r.postDataJSON())){
   const [,svc,method]=params||[]
   if(!['proxy_guard','uci'].includes(svc))continue
   const event={lang,svc,method}
   requests.push(event);fs.appendFileSync('rpc.jsonl',JSON.stringify(event)+'\n')
  }
 })
}
async function openPage(lang='en-US',width=1440){
 if(ctx)await ctx.close()
 ctx=await browser.newContext({locale:lang,extraHTTPHeaders:{'Accept-Language':lang+','+lang.split('-')[0]},viewport:{width,height:940},ignoreHTTPSErrors:true})
 p=await ctx.newPage();await observe();p.setDefaultTimeout(11000)
 p.on('pageerror',e=>mark('js-error',e.message.slice(0,220),undefined,new URL(p.url()).pathname))
 p.on('response',r=>{if(r.status()>=400)mark('http',r.status(),undefined,new URL(r.url()).pathname.slice(0,138))})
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
  const state=await b.evaluate(x=>{
   const r=x.getBoundingClientRect(),o=x.closest('.modal'),s=o&&getComputedStyle(o)
   return {overlay:document.body.classList.contains('modal-overlay-active'),modalDisplay:s?.display,opacity:s?.opacity,
           pointer:s?.pointerEvents,hit:x.contains(document.elementFromPoint(r.x+r.width/2,r.y+r.height/2))};
  }).catch(()=>({overlay:false,hit:false,detached:true}))
  mark('wizard.dismiss',[state.overlay,state.hit],[false,false],state)
 }
}
const item=k=>p.locator('#cbi-proxy_guard-main-'+k)
const field=k=>item(k).locator('input:not([type=hidden]),select,textarea').first()
const button=t=>p.getByRole('button',{name:t,exact:true}).first()
const tab=async n=>{await p.locator('.cbi-tabmenu li[data-tab="'+n+'"]').first().click({timeout:5200});await sleep(190)}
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
async function flip(id,on){
 const e=wfield(id)
 if(await e.isChecked()!==on)await p.locator('label[for="pg-setup-'+id+'"]').last().click()
 await sleep(95);mark('flip.'+id,await e.isChecked(),on)
}
const readState=async()=>p.evaluate(()=>({heading:document.querySelector('#pg-access-state')?.innerText,rows:[...document.querySelectorAll('.pg-status-row')].map(el=>[el.firstChild?.innerText,el.lastChild?.innerText]),draft:document.querySelector('[data-indicator="proxy-guard-draft"]')?.innerText}))
const readSchedule=async()=>[await field('schedule_enabled').isChecked(),await field('schedule_repeat').inputValue(),await field('schedule_start').inputValue(),await field('schedule_end').inputValue(),await field('schedule_utc_offset').inputValue()]

async function plannedPreview(k){
 const modeText=k==='ru'?'Расписание сохранено, блокировка не применяется':'Schedule saved without blocking'
 await tab('schedule')
 mark(k+'.plan.initial',await field('schedule_enabled').isChecked(),false)
 await flag('schedule_enabled',true);await choose('schedule_repeat','daily')
 await choose('schedule_utc_offset','+05:45')
 await edit('schedule_start','23:00:00');await edit('schedule_end','01:00:00')
 mark(k+'.plan.form',await readSchedule(),[true,'daily','23:00:00','01:00:00','+05:45'])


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
  const summary=normalize(rows[14][1])
  mark(key+'.summary',summary)
  mark(key+'.selection',[await wizard().locator('.pg-setup-footer button').count(),rows[0][1],rows[1][1]])
  mark(key+'.draft',await wizard().locator('.pg-setup-footer button').last().isVisible(),true)
  mark(key+'.new',summary.includes(catalog[k].plan),true)
  mark(key+'.interval',['23:00:00','01:00:00','UTC+05:45'].every(t=>summary.includes(t)),true)
  mark(key+'.wrap',await wizard().locator('tr').nth(14).evaluate(tr=>tr.lastChild.scrollWidth<=tr.lastChild.clientWidth+1),true)
  mark(key+'.claims-saved',summary.includes(modeText),false)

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

const tool=k=>p.locator('.pg-tools-row .cbi-button').nth(k)
const actions=()=>p.locator('#view .pg-guard > .cbi-page-actions button')
async function verifyRaw(k){
 const target=catalog[k]
 const actualTitle=normalize(await tool(5).textContent())
 mark(k+'.form.button',actualTitle,target.form)
 await tool(1).click()
 const editor=p.locator('#pg-raw-editor')
 await editor.waitFor({timeout:32000});await sleep(670)
 const text=await editor.inputValue()
 const modified=text.replace(/option enabled '[01]'/,"option enabled '1'").replace(/option check_mode '[^']*'/,"option check_mode 'web'").replace(/list targets '[^']*'/,"list targets 'https://hb.pghb.app/f|200'")
 const ready=modified.includes("enabled '1'")&&modified.includes("check_mode 'web'")&&modified.includes("list targets 'https://hb.pghb.app/f|200'")&&(modified.match(/list targets /g)||[]).length===2
 mark(k+'.setup',ready,true)
 if(!ready)throw Error('raw editor factory template not as expected')
 await editor.fill(modified)
 const n=requests.length
 await actions().first().click()
 await p.waitForFunction(()=>document.body.innerText.includes('hb.pghb.app/f')&&document.querySelector('#pg-raw-editor').readOnly===false,null,{timeout:14500}).catch(()=>{})
 await sleep(720)
 const note=p.locator('p').filter({hasText:'hb.pghb.app/f'}).last()
 const result=await note.count()?await note.evaluate(e=>({
  text:e.innerText,dir:getComputedStyle(e).direction,visible:!!e.getClientRects().length,wrapped:e.scrollWidth<=e.clientWidth+1,doc:innerWidth===document.documentElement.scrollWidth
 })):{text:'',dir:'',visible:false,wrapped:false,doc:false}
 mark(k+'.raw.notice',normalize(result.text),target.notice)
 mark(k+'.raw.text-geometry',[result.visible,result.wrapped,result.doc,result.dir],[true,true,true,k==='fa'?'rtl':'ltr'])
 mark(k+'.raw.navigation',await p.locator('#view .pg-guard a[href="proxy-guard"]').count(),1)
 mark(k+'.raw.parse',requests.slice(n).filter(q=>q.method==='raw_parse').length,1)
 mark(k+'.raw.identify',{actualTitle,diagnostic:target.diagnostic,display:normalize(result.text)})
 if(result.visible){
  await note.evaluate(e=>e.scrollIntoView({block:'center',behavior:'instant'}));await sleep(160)
  await note.screenshot({path:k+'-notice.png'})
 }
 await p.screenshot({path:k+'-page.png',mask:[editor]})
}
;(async()=>{
 if(scene!=='ui-guide6')throw Error('Unexpected scenario')
 browser=await chromium.launch({executablePath:process.env.PG_CHROMIUM,headless:true,args:['--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--disable-component-update','--disable-sync']})
 mark('browser',browser.version())
 try{
  for(const [locale,w] of [['ru-RU',320],['en-US',390],['zh-CN',360],['fa-IR',320],['ja-JP',360]]){
   const k=locale.split('-')[0]
   lang=locale;width=w
   try{
    await openPage(lang,width);await later()
    if(k==='ru'||k==='en')await plannedPreview(k)
    await verifyRaw(k)
   }catch(e){mark(k+'.error',String(e).slice(0,380),'none')}
  }
  mark('no-commit-or-probe',requests.filter(q=>q.svc==='uci'?!['changes','get','state','configs'].includes(q.method):['apply','test_proxy','run_diagnostics','setup_confirm','setup_cancel','api_rotate_uuid','clear_logs'].includes(q.method)),[])
  mark('complete',true)
 }finally{await browser.close()}
})().catch(e=>{mark('driver-error',String(e).slice(0,450));process.exitCode=2})
