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
 ctx=await browser.newContext({locale:lang,isMobile:mobile,hasTouch:mobile,extraHTTPHeaders:{'Accept-Language':lang+','+lang.split('-')[0]},viewport:{width,height:940},ignoreHTTPSErrors:true})
 p=await ctx.newPage();p.setDefaultTimeout(11000)
 p.on('pageerror',e=>mark('js-error',safe(e.message),undefined,new URL(p.url()).pathname))
 p.on('response',r=>{if(r.status()>=400)mark('http',r.status(),undefined,safe(new URL(r.url()).pathname))})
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

const fw=process.argv[3],modal=()=>p.locator('body.modal-overlay-active .modal').last()
const api=()=>p.locator('#pg-api-uuid-replace')
let mobile=false
const widths=[[1440,1000],[390,844]]
async function tab(key){
 const a=p.locator('.cbi-tabmenu li[data-tab="'+key+'"] a').first()
 await a.click({timeout:6000});await sleep(440)
}
const redact=/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|[0-9a-f]{28,}/gi
function safe(s){return String(s).replace(redact,'[private]').slice(0,190)}
async function at(width,height){
 await p.setViewportSize({width,height})
 await p.mouse.move(1,1)
 await p.evaluate(async()=>{await document.fonts.ready;window.scrollTo(0,0);for(const n of document.querySelectorAll('#modal_overlay,.modal'))n.scrollTop=0})
 await sleep(230)
}
async function shot(name,sel,width,height){
 await at(width,height)
 const el=typeof sel==='string'?p.locator(sel).first():sel
 const id=fw+'-'+name+'-'+width
 if(!await el.isVisible()){mark('hidden-'+id,true);return}
 const data=await el.evaluate(e=>{
  const box=x=>{let b=x.getBoundingClientRect();return [b.x,b.y,b.width,b.height].map(v=>Math.round(v*10)/10)}
  const list=[...e.querySelectorAll('button,input:not([type=hidden]),.cbi-value-title,select,summary,.pg-status-row,.pg-status-row span')].filter(x=>x.getClientRects().length&&getComputedStyle(x).visibility!=='hidden')
  return {vw:innerWidth,overflow:document.documentElement.scrollWidth-innerWidth,root:box(e),children:list.map(x=>({id:x.id||x.className,r:box(x),clip:[x.scrollWidth-x.clientWidth,x.scrollHeight-x.clientHeight],disabled:!!x.disabled})),hasSecret:/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|[0-9a-f]{28,}/i.test(e.innerText)}
 })
 mark('geometry.'+id,data)
 const mask=[p.locator('#pg-api-uuid:visible'),p.locator('input[type=password]:visible'),p.locator('pre:visible').filter({hasText:/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|[0-9a-f]{28,}/i})]
 if(data.hasSecret){mark('skip-private-'+id,true);return}
 const options={path:id+'.png',timeout:4500,animations:'disabled',mask,maskColor:'#34425c'}
 if(data.root[3]>height-60){await at(width,Math.ceil(data.root[3]+480))}
 await el.screenshot(options)
}
async function pair(name,sel){
 for(const [w,h] of widths){
  try{await shot(name,sel,w,h)}catch(e){mark('miss-'+name+'-'+w,safe(e))}
 }
 await at(1440,1000)
}
const actions=()=>modal().locator('.pg-dialog-actions > button')
const tool=i=>p.locator('.pg-tools-row .cbi-button').nth(i)
async function modeTrial(mode){
 if(!await p.locator('body.modal-overlay-active .pg-setup-wizard').count()){
  await tool(0).click()
  await p.locator('body.modal-overlay-active .pg-setup-wizard').waitFor()
 }
 const first=wizard().locator('input[type="checkbox"]').first()
 if(!await first.isChecked())await first.evaluate(x=>x.closest('label').click())
 const forward=async selector=>{
  await wizard().locator('.pg-setup-footer button').last().click()
  await p.locator(selector).waitFor({state:'visible',timeout:22000})
  await sleep(300)
 }
 await forward('#pg-setup-mode')
 const enabled=p.locator('#pg-setup-enabled')
 if(!await enabled.isChecked())await enabled.evaluate(e=>e.closest('label').click())
 await p.locator('#pg-setup-mode').selectOption(mode)
 await forward('#pg-setup-ipv6-scope')
 await p.locator('#pg-setup-sources4').fill('10.77.0.42/32')
 await p.locator('#pg-setup-ipv6-scope').selectOption('custom')
 await p.locator('#pg-setup-sources6').fill('fd77:88::1/128')
 const conf=p.locator('#pg-setup-ipv6-confirm')
 if(!await conf.isChecked())await conf.evaluate(e=>e.closest('label').click())
 await forward('.pg-setup-review')
 if(mode==='guard')await pair('guard-review',modal())
 await wizard().locator('.pg-setup-footer button').last().click()
 const status=modal().locator('p[role=status]')
 await status.waitFor({timeout:26000})
 mark('phase-'+mode,safe(await status.innerText()))
 if(await actions().last().isDisabled())await pair(mode+'-checking',modal())
 await modal().locator('.pg-dialog-actions > button.cbi-button-action:enabled').waitFor({timeout:85000})
 mark('confirm-'+mode,safe(await status.innerText()))
 await pair(mode+'-confirm',modal())
 if(mode==='monitor')await actions().last().click()
 else await actions().first().click()
 if(mode==='guard'){
  await sleep(200)
  if(await modal().count())await pair('rollback',modal())
 }
 await p.waitForSelector('body.modal-overlay-active',{state:'detached',timeout:45000})
 await sleep(2600)
 mark('settled-'+mode,await p.locator('#cbi-proxy_guard-main-mode select').first().inputValue({timeout:2000}),'monitor')
}
async function run(){
 if(!['is24','ow24'].includes(fw))throw Error('fixture mismatch')
 await openPage('zh-CN',1440)
 const rev=await p.locator('.pg-log-actions p[dir=ltr]').innerText()
 if(rev!=='2.0.2 (r8)')throw Error('revision mismatch')
 mark('revision',rev)
 await wizard().locator('.pg-setup-footer button').first().click()
 await sleep(750)
 await tab('api')
 const ctrl=p.locator('#cbi-proxy_guard-main-api_enabled input[type=checkbox]')
 if(!await ctrl.isChecked())await ctrl.evaluate(e=>e.click())
 await sleep(400)
 mark('api-draft',await ctrl.isChecked(),true)
 await tab("general")
 await modeTrial('monitor')
 await tab('general')
 await pair('monitor-overview','#proxy-guard-status')
 for(const id of ['pg-check-details','pg-recovery-history']){
  const d=p.locator('#'+id)
  if(!await d.evaluate(e=>e.open))await d.locator('summary').click()
 }
 await sleep(600)
 await pair('events','#view .pg-guard > pre')
 await pair('details','#pg-check-details')
 await pair('history','#pg-recovery-history')
 await tab('api')
 const revealed=await p.waitForSelector('#pg-api-uuid-replace:enabled',{timeout:6500}).then(()=>true).catch(()=>false)
 mark('api-available',revealed,true)
 if(await p.locator('#pg-api-advanced').isVisible())await p.locator('#pg-api-advanced summary').click()
 await pair('api','[data-tab-title][data-tab=api]')
 if(revealed){
  await api().click()
  await sleep(550)
  await pair('uuid-replace',modal())
  await actions().first().click()
  await sleep(720)
 }
 await tab('general')
 await modeTrial('guard')
 await pair('restored-overview','#proxy-guard-status')
 await tool(2).click()
 await sleep(530)
 if(await actions().count()){
  await actions().last().click()
  await sleep(1250)
  if(await modal().count())await pair('previous-loaded',modal())
 }
}
;(async()=>{
 browser=await chromium.launch({executablePath:process.env.PG_CHROMIUM,headless:true,args:['--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--disable-component-update','--disable-sync']})
 mark('browser',browser.version())
 try{await run();mark('complete',true)}
 catch(e){
  mark('exception',safe(e),undefined,e.stack?.split('\n').filter(x=>x.includes('check.cjs:')).map(x=>x.match(/check\.cjs:\d+/)?.[0]))
  console.log(safe(e))
  if(p&&await modal().count())await pair('incomplete',modal()).catch(()=>{})
  if(p)mark('errors',(await p.locator('.alert-message.error').allInnerTexts()).map(safe))
  mark('complete',false)
 }finally{await browser.close()}
})()

