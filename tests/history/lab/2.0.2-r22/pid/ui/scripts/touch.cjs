'use strict';
if (typeof process === 'undefined' || process.env.PG_HISTORY !== 'disconnected') throw new Error('Isolated historical fixture required');
const fs=require('fs'),{chromium}=require('playwright')
const root='http://10.77.0.1/cgi-bin/luci/',url=root+'admin/services/proxy-guard'
const events=[], sleep=ms=>new Promise(r=>setTimeout(r,ms))
let browser,p,ctx
function mark(id,value,expected,detail){
 const row={t:new Date().toISOString(),id,value,expected,detail}
 if(id.startsWith('geometry.')||id==='driver-error'||id.startsWith('action.lang'))console.log('step',id,new Date().toISOString());if(expected!==undefined)row.result=JSON.stringify(value)===JSON.stringify(expected)?'match':'review'
 events.push(row);fs.appendFileSync('ui.jsonl',JSON.stringify(row)+'\n')
}
async function openPage(lang='en-US',width=1440){
 if(ctx)await ctx.close()
 ctx=await browser.newContext({locale:lang,isMobile:mobile,hasTouch:true,extraHTTPHeaders:{'Accept-Language':lang+','+lang.split('-')[0]},viewport:{width,height:940},ignoreHTTPSErrors:true})
 p=await ctx.newPage();p.setDefaultTimeout(11000)
 p.on('pageerror',e=>mark('js-error',safe(e.message),undefined,new URL(p.url()).pathname))
 p.on('response',r=>{if(r.status()>=400)mark('http',r.status(),undefined,safe(new URL(r.url()).pathname))})
 p.on('response',observe)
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
 if(name!=='rollback')await at(width,height)
 const el=typeof sel==='string'?p.locator(sel).first():sel
 const id=fw+'-'+(attempt===1&&name.startsWith('guard-')?'second-':'')+name+'-'+width
 if(!await el.isVisible()){mark('hidden-'+id,true);return}
 const data=await el.evaluate(e=>{
  const box=x=>{let b=x.getBoundingClientRect();return [b.x,b.y,b.width,b.height].map(v=>Math.round(v*10)/10)}
  const list=[...e.querySelectorAll('button,input:not([type=hidden]),.cbi-value-title,select,summary,.pg-status-row,.pg-status-row span')].filter(x=>x.getClientRects().length&&getComputedStyle(x).visibility!=='hidden')
  return {vw:innerWidth,overflow:document.documentElement.scrollWidth-innerWidth,root:box(e),children:list.map(x=>({id:x.id||x.className,r:box(x),clip:[x.scrollWidth-x.clientWidth,x.scrollHeight-x.clientHeight],disabled:!!x.disabled})),hasSecret:/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|[0-9a-f]{28,}/i.test(e.innerText)}
 })
 await auditFlat(id)
 mark('geometry.'+id,data)
 const mask=[p.locator('#pg-api-uuid:visible'),p.locator('input[type=password]:visible'),p.locator('pre:visible').filter({hasText:/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|[0-9a-f]{28,}/i})]
 if(data.hasSecret){mark('skip-private-'+id,true);return}
 const options={path:id+'.png',timeout:4500,animations:'disabled',mask,maskColor:'#34425c'}
 if(data.root[3]>height-60){await at(width,Math.ceil(data.root[3]+480))}
 await el.screenshot(options)
 return true
}
async function pair(name,sel){
 for(const [w,h] of widths){
  try{await shot(name,sel,w,h)}catch(e){mark('miss-'+name+'-'+w,safe(e))}
 }
 await at(1440,1000)
}
const actions=()=>modal().locator('.pg-dialog-actions > button')
const tool=i=>p.locator('.pg-tools-row .cbi-button').nth(i)
const ctrl=()=>p.locator('#cbi-proxy_guard-main-api_enabled input[type=checkbox]').first()
let attempt=0,sequence=0, state=null
// Observe only LuCI's normal status refreshes. Never persist response bodies or request parameters.
async function observe(r){
 if(r.status()!==200||r.request().method()!=='POST'||!r.url().includes('ubus'))return
 const order=++sequence
 try{
  const raw=await r.json()
  for(const entry of Array.isArray(raw)?raw:[raw]){
   const s=entry?.result?.[1]
   if(!s?.enforcement||!['monitor','guard'].includes(s.mode)||typeof s.enabled!=='boolean'||typeof s.api?.enabled!=='boolean')continue
   if(!state||order>state.order)state={order,enabled:s.enabled,mode:s.mode,api:s.api.enabled}
  }
 }catch{}
}
function verify(id,actual,expected){
 mark(id,actual,expected)
 if(JSON.stringify(actual)!==JSON.stringify(expected))throw Error('assertion failed: '+id)
}
async function verifyStatus(name,after,expected){
 const until=Date.now()+12000
 const value=()=>state&&state.order>after?Object.fromEntries(Object.keys(expected).map(key=>[key,state[key]])):null
 while(Date.now()<until&&JSON.stringify(value())!==JSON.stringify(expected))await sleep(150)
 verify('service-'+name,value(),expected)
}
async function persisted(name){
 const after=sequence
 await p.reload({waitUntil:'domcontentloaded',timeout:30000})
 await p.locator('#proxy-guard-status').waitFor({state:'attached',timeout:35000})
 await sleep(1400)
 await tab('general')
 await verifyStatus(name,after,{enabled:true,mode:'monitor',api:true})
 verify('reloaded-'+name,[
  await p.locator('#cbi-proxy_guard-main-enabled input[type=checkbox]').first().isChecked(),
  await p.locator('#cbi-proxy_guard-main-mode select').first().inputValue(),
  await ctrl().isChecked()
 ],[true,'monitor',true])
 await tab('api')
 await p.locator('#pg-api-uuid-replace:enabled').waitFor({state:'visible',timeout:10000})
 verify('credential-ready-'+name,await p.locator('#pg-api-uuid').evaluate(e=>/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(e.value)),true)
 await tab('general')
}
async function review(name,on){
 // LuCI's system translations differ even though both fixtures are zh-CN.
 const expected=on?'已启用':(fw==='is24'?'已禁用':'已关闭')
 const rows=wizard().locator('.pg-setup-review tr').filter({has:p.locator('th',{hasText:/^\s*(?:启用)?内网控制\s*API\s*$/i})})
 const results=[]
 for(const [w,h] of widths){
  verify('screenshot-'+name+'-'+w,await shot(name,modal(),w,h)===true,true)
  const cells=rows.locator('td')
  const visible=await cells.count()===1&&await cells.first().isVisible()&&await rows.locator('th').first().isVisible()
  const value=visible?(await cells.first().innerText()).trim():''
  results.push(['已启用','已关闭','已禁用'].includes(value)?value:'missing or unexpected')
 }
 await at(1440,1000)
 verify('api-row-'+name,results,[expected,expected])
}
async function modeTrial(mode,preview=false){
 const beforeReview=sequence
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
 const name=preview?'api-off-review':mode==='monitor'?'api-draft-review':'guard-review'
 await review(name,!preview)
 if(preview){
  await wizard().locator('.pg-setup-footer button').first().click()
  await p.waitForSelector('body.modal-overlay-active',{state:'detached',timeout:15000})
  await sleep(750)
  return
 }
 if(mode==='monitor')await verifyStatus('before-save',beforeReview,{enabled:false,api:false})
 const beforeApply=sequence
 await wizard().locator('.pg-setup-footer button').last().click()
 const status=modal().locator('p[role=status]')
 await status.waitFor({timeout:26000})
 mark('phase-'+mode,safe(await status.innerText()))
 if(await actions().last().isDisabled())await pair(mode+'-checking',modal())
 await modal().locator('.pg-dialog-actions > button.cbi-button-action:enabled').waitFor({timeout:85000})
 mark('confirm-'+mode,safe(await status.innerText()))
 await pair(mode+'-confirm',modal())
 await verifyStatus('applying-'+mode,beforeApply,{enabled:true,mode,api:true})
 if(mode==='monitor')await actions().last().click()
 else {
  await at(390,844)
  attempt++
  const initial=await status.innerText()
  await p.waitForFunction(s=>{const x=document.querySelector('body.modal-overlay-active .modal p[role=status]');return x && x.innerText!==s},initial,{timeout:3900})
  await p.evaluate(()=>{
   const node=document.querySelector('body.modal-overlay-active .modal p[role=status]')
   window.revertMessages=[]
   new MutationObserver(()=>window.revertMessages.push({elapsed:Math.round(performance.now()),restoring:node.innerText.includes('正在恢复之前的配置')})).observe(node,{childList:true,subtree:true})
  })
  await sleep(attempt===1?765:40)
  const start=Date.now()
  await actions().first().tap({timeout:4800})
  const changed=await p.waitForFunction(()=>{
    const d=document.querySelector('body.modal-overlay-active .modal'),x=d?.querySelector('p[role=status]')
    if(!x)return {closed:true}
    if(!x.innerText.includes('正在恢复之前的配置'))return false
    const b=d.getBoundingClientRect()
    return {clip:{x:b.x,y:b.y,width:b.width,height:b.height}}
  },null,{timeout:6500}).then(h=>h.jsonValue()).catch(()=>({timeout:true}))
  const elapsed=Date.now()-start
  if(changed.clip){
   await p.screenshot({clip:changed.clip,path:fw+(attempt===1?'-rollback-390.png':'-rollback-fast-390.png'),timeout:4800,mask:[p.locator('#pg-api-uuid:visible'),p.locator('input[type=password]:visible')]})
  }
  mark('revert-result-'+attempt,{elapsed,visible:!!changed.clip,closed:!!changed.closed,timeout:!!changed.timeout,after:await modal().isVisible(),captured:Date.now()-start})
  await p.waitForSelector('body.modal-overlay-active',{state:'detached',timeout:45000})
  mark('revert-ms-'+attempt,Date.now()-start)
  mark('revert-label-'+attempt,await p.evaluate(()=>window.revertMessages?.some(x=>x.restoring)))
 }
 await p.waitForSelector('body.modal-overlay-active',{state:'detached',timeout:45000})
 await sleep(2600)
 verify('settled-'+mode,await p.locator('#cbi-proxy_guard-main-mode select').first().inputValue({timeout:2000}),'monitor')
 await persisted(mode==='monitor'?'confirmed':'restored')
}
async function run(){
 if(!['is24','ow24'].includes(fw))throw Error('fixture mismatch')
 await openPage('zh-CN',1440)
 const rev=await p.locator('.pg-log-actions p[dir=ltr]').innerText()
 if(rev!=='2.0.2 (r22)')throw Error('revision mismatch')
 mark('revision',rev)
 await verifyStatus('default',0,{enabled:false,api:false})
 verify('api-default',await ctrl().isChecked(),false)
 await wizard().locator('.pg-setup-footer button').first().click()
 await p.waitForSelector('body.modal-overlay-active',{state:'detached',timeout:15000})
 await sleep(750)
 await tab('general')
 await modeTrial('monitor',true)
 await tab('api')
 verify('api-after-preview',await ctrl().isChecked(),false)
 await ctrl().evaluate(e=>e.click())
 await sleep(400)
 verify('api-draft',await ctrl().isChecked(),true)
 await tab('general')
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
 verify('api-available',revealed,true)
 if(await p.locator('#pg-api-advanced').isVisible())await p.locator('#pg-api-advanced summary').click()
 await pair('api','[data-tab-title][data-tab=api]')
 if(revealed){
  for(const [w,h] of widths){
   await at(w,h)
   const cp=p.locator('.pg-credentials button').first()
   verify('uuid-copy-enabled-'+w,await cp.isEnabled(),true)
   await p.evaluate(()=>{
    window.copyTest={events:0,valid:false}
    document.addEventListener('copy',()=>{
     const f=document.querySelector('#pg-api-uuid')
     window.copyTest.events++
     window.copyTest.valid=!!f.value && f.selectionStart===0 && f.selectionEnd===f.value.length
    },{once:true})
   })
   await cp.click({timeout:3500})
   await sleep(180)
   verify('uuid-copy-actual-'+w,await p.evaluate(()=>window.copyTest.events===1 && window.copyTest.valid),true)
  }
  await at(1440,1000)
  await api().click()
  await sleep(550)
  await pair('uuid-replace',modal())
  await actions().first().click()
  await sleep(720)
 }
 await tab('general')
 await modeTrial('guard')
 await pair('restored-overview','#proxy-guard-status')
 await tab('general')
 await modeTrial('guard')
 await pair('restored-again','#proxy-guard-status')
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
  mark('complete',false);process.exitCode=1
 }finally{await browser.close()}
})()


async function auditFlat(id) {
 const result=await p.evaluate(()=>{
   const vis=n=>n.getClientRects().length && getComputedStyle(n).visibility!=='hidden'
   const r=n=>n.getBoundingClientRect()
   const css=n=>getComputedStyle(n)
   const mid=n=>r(n).top+r(n).height/2
   const round=x=>+x.toFixed(2)
   const group=sel=>[...document.querySelectorAll(sel)].filter(vis)
   const dlg=document.querySelector('#modal_overlay .modal .pg-guard')
   const q=dlg&&vis(dlg)?'#modal_overlay .modal .pg-guard':'#view > .pg-guard'
   const items=group(q+' :is(.pg-setup-field,.pg-setup-toggle,.pg-setup-review tr)')
   const opts=items.map(n=>{
     const text=n.querySelector(':scope > label > span,:scope > label:not(.cbi-checkbox),:scope > th')
     const control=n.querySelector('input,select,td')
     const note=n.querySelector(':scope > .cbi-value-description')
     const style=css(n.tagName==='TR'?text:n)
     const stack=n.matches('.pg-setup-field')&&innerWidth<=560
     const edge=e=>css(n).direction==='rtl'?r(e).right:r(e).left
     return [n.className||n.tagName,style.borderTopWidth,round(parseFloat(style.paddingTop)),round(parseFloat(style.paddingBottom)),
      stack?null:round(mid(control)-mid(text)),note?round(edge(note)-edge(text)):null,round(r(n).height),
      control.id||control.tagName,stack?round(r(control).top-r(text).bottom):null]
   })
   const btns=group(q+' :is(button.cbi-button,a.cbi-button,.pg-scope-row button)'+(q.startsWith('#view')?', #view>.cbi-page-actions button.cbi-button':''))
   const buttons=btns.filter(n=>!n.querySelector('button')).map(n=>{
     const txt=document.createRange()
     txt.selectNodeContents(n)
     const b=txt.getBoundingClientRect(),s=css(n)
     return [n.className,n.textContent.trim().slice(0,15),round(b.height?b.top+b.height/2-mid(n):0),s.boxShadow,s.textShadow,s.backgroundImage.slice(0,12),
       n.scrollWidth-n.clientWidth,n.scrollHeight-n.clientHeight,round(r(n).height),s.color,s.backgroundColor]
   })
   const raised=group(q+' :is(h2,h3,h4,.cbi-section,.cbi-section-node,.cbi-tabmenu,.cbi-tabmenu a,.alert-message,.cbi-page-actions),#modal_overlay .modal:has(.pg-guard)').filter(n=>css(n).boxShadow!=='none'||css(n).textShadow!=='none').map(n=>[n.className,css(n).boxShadow,css(n).textShadow])
   return {width:innerWidth,opts,buttons,raised}
 })
 fs.appendFileSync('flat.jsonl',JSON.stringify({id,...result})+'\n')
}
