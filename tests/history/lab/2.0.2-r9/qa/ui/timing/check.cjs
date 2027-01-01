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
const item=k=>p.locator('#cbi-proxy_guard-main-'+k)
const field=k=>item(k).locator('input:not([type=hidden]),select,textarea').first()
async function choose(k,v){
 const e=field(k);await e.selectOption(v,{timeout:4000});await sleep(200);mark('choice.'+k,await e.inputValue(),v)
}
const fw=process.argv[3]
const stages=['general','scope','connection','schedule','fast','health','api']
const flag=async(k,val=true)=>{
 const el=field(k)
 if(await el.isChecked({timeout:3000})!==val){
  await el.evaluate(e=>e.scrollIntoView({block:'center',behavior:'instant'}));await sleep(300)
  const info=await el.evaluate(e=>{
    const r=e.getBoundingClientRect(); const t=document.elementFromPoint(r.x+r.width/2,r.y+r.height/2)
    return [e.id,r.x,r.y,r.width,r.height,t?.tagName,t?.className,t?.control===e, e.disabled]
  })
  const w=p.viewportSize().width
  const id='direct-'+w+'-'+k
  try{if(mobile)await el.tap({timeout:1300});else await el.click({timeout:1300})}catch(e){mark('miss.'+id,e.message.slice(0,250))}
  await sleep(280)
  mark(id,await el.isChecked(),val,info)
  if((await el.isChecked())!==val){
    await el.evaluate(e=>e.click());await sleep(320)
  }
 }
 mark('flag.'+k,await el.isChecked(),val)
}
const tabPane=()=>p.locator('div[data-tab-title][data-tab-active=true]').first()
const mask=()=>[p.locator('#pg-api-uuid:visible')]
const capture=async(width,name,kind='panel')=>{
 const id=language.split('-')[0]+'-'+width+'-'+name
 await p.mouse.move(1,1)
 await p.evaluate(async()=>{await document.fonts.ready;await new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r)))})
 const metric=await p.evaluate(()=>{
  const pane=document.querySelector('div[data-tab-title][data-tab-active=true]')
  const r=e=>{const b=e.getBoundingClientRect();return [b.left,b.top,b.width,b.height,b.right,b.bottom].map(a=>+a.toFixed(2))}
  const cs=e=>getComputedStyle(e),vis=e=>!!e&&e.getClientRects().length&&cs(e).visibility==='visible'&&e.offsetWidth>0
  const norm=s=>(s||'').trim().replace(/\s+/g,' ').replace(/[a-f0-9-]{28,}/gi,'[hidden]').slice(0,68)
  const nodes=[...document.querySelectorAll('div[data-tab-active=true] .cbi-value, #pg-tools,.pg-log-actions,.cbi-page-actions')].filter(vis)
  const fields=nodes.map(row=>{
   const label=row.querySelector('label.cbi-value-title')
   const name=row.dataset.name||row.className
   const ctrls=[...row.querySelectorAll('input,select,textarea,.cbi-button,.cbi-dynlist>.item,.cbi-dropdown,summary')].filter(vis)
   return {name,b:r(row),l:vis(label)?[norm(label.innerText),r(label)]:null,cs:ctrls.map(el=>{
    const css=cs(el)
    const txt=el.tagName==='SELECT'?el.selectedOptions[0]?.text:el.innerText
    const span=el.tagName==='INPUT'&&el.type==='checkbox'?el.nextElementSibling:null
    const rect=r(el)
    let textWidth
    if(el.tagName==='SELECT'){const t=document.createElement('canvas').getContext('2d');t.font=css.font;textWidth=Math.round(t.measureText(txt).width+parseFloat(css.paddingLeft)+parseFloat(css.paddingRight))}
    return {tag:el.tagName,cls:el.className,type:el.type,disabled:!!el.disabled,t:norm(txt),b:rect,span:vis(span)?r(span):null,fs:css.fontSize,ov:[el.scrollWidth-el.clientWidth,el.scrollHeight-el.clientHeight],textWidth}
   })}
  })
  const tab=document.querySelector('.cbi-tabmenu')
  const ui={tabs:[...tab.querySelectorAll('li')].filter(vis).map(r),
    flags:[...pane.querySelectorAll('.pg-flag')].filter(vis).map(row=>[row.dataset.name,...[...row.querySelectorAll('label.cbi-value-title,input[type="checkbox"],.cbi-value-description')].filter(vis).map(r)]),
    heading:r(document.querySelector('#pg-access-state')),
    status:['backgroundColor','color'].map(k=>cs(document.querySelector('#proxy-guard-status'))[k]),
    tools:[...document.querySelectorAll('.pg-tools-row .cbi-button')].map(e=>[r(e),e.scrollWidth-e.clientWidth,e.scrollHeight-e.clientHeight]),
    notice:[...document.querySelectorAll('.pg-week-error')].filter(vis).map(r)}
  const cut=[...pane.querySelectorAll('button,.cbi-button,label,.cbi-value-description,h4,summary,.pg-https-notice,.item > span')].filter(vis).filter(e=>{const b=r(e);return b[0]<-1||b[4]>innerWidth+1||e.clientWidth&&(e.scrollWidth>e.clientWidth+1||e.scrollHeight>e.clientHeight+1)}).map(e=>[norm(e.innerText),r(e),e.scrollWidth,e.scrollHeight])
  return {screen:[innerWidth,innerHeight],lang:document.documentElement.lang,over:document.documentElement.scrollWidth-innerWidth,ui,tab:[tab.clientWidth,tab.scrollWidth,cs(tab).overflowX],active:pane.dataset.tab,cut,fields}
 })
 fs.appendFileSync('geometry.jsonl',JSON.stringify({id,...metric})+'\n')
 if(kind==='measure')return
 const shot=(suffix,element=p)=>element.screenshot({path:id+suffix+'.png',animations:'disabled',timeout:13000,mask:mask()})
 if(kind==='top'){
  await p.locator('#proxy-guard-status').evaluate(e=>{window.scrollTo(0,0);for(let a=e.parentElement;a;a=a.parentElement)a.scrollTop=0})
  await sleep(200);await shot('-top')
 }
 const pane=tabPane()
 await pane.evaluate(e=>e.scrollIntoView({block:'start',behavior:'instant'})); await sleep(120)
 if(width===390||name==='schedule-week'||name==='connection-web')await shot('-screen')
 if(name==='logs'){
  await p.locator('.pg-log-actions').evaluate(e=>e.scrollIntoView({block:'end',behavior:'instant'}))
  await sleep(220);await shot('-log')
  await p.locator('.cbi-page-actions').last().evaluate(e=>e.scrollIntoView({block:'end',behavior:'instant'})).catch(()=>{})
  await sleep(180);await shot('-footer')
 }
 const saved=p.viewportSize()
 await p.setViewportSize({width,height:4800})
 await p.evaluate(()=>{for(let a=document.querySelector('#proxy-guard-status');a;a=a.parentElement)a.scrollTop=0;window.scrollTo(0,0)})
 await sleep(220)
 if(name==='logs'||kind==='top'){
  const full=p.locator('#view').first()
  if(await full.isVisible())await shot('-view',full)
 }
 if(name!=='logs')await shot('-panel',pane)
 await p.setViewportSize(saved);await sleep(190)
}
async function attempt(id,fn){
 try{await fn();mark('pass.'+id,true)}catch(e){mark('error.'+id,e.message.slice(0,230));console.log('ERROR',id,e.message.slice(0,160));await p.screenshot({path:'error-'+id+'.png',mask:mask()}).catch(()=>{})}
}
async function tab(n){
 await p.locator('li[data-tab="'+n+'"] a').first().click({timeout:4800})
 await sleep(340)
 if(await tabPane().getAttribute('data-tab')!==n)throw Error('tab selection failed '+n)
}
let language='zh-CN',mobile=false
async function run(width,height,touch,lang){
 mobile=touch;language=lang
 await openPage(language,width);await p.setViewportSize({width,height})
 const snap=async(name)=>capture(width,name,'panel')
 await later()
 if(!touch){
  const checkLayout=require('vm').runInThisContext(fs.readFileSync('/mnt/qa/ui/native_browser_layout.js','utf8'))
  await attempt('native-layout',async()=>mark('native-layout',await checkLayout(p)))
 }
 await tab('schedule');await flag('schedule_enabled');await choose('schedule_repeat','daily')
 const a=field('schedule_start'),b=field('schedule_end')
 const record=async(id,expected)=>{
  const got=await Promise.all([a,b].map(el=>el.evaluate(e=>[e.value,e.classList.contains('cbi-input-invalid'),e.getAttribute('data-tooltip')])))
  mark(width+'-'+id,got.map(e=>e[1]),expected,got)
 }
 await a.fill('22:00:00');await b.fill('07:00:00')
 await record('fill')
 await b.press('Tab');await sleep(320)
 await record('blur',[false,false])
 await b.fill('');await b.pressSequentially('07:00:00',{delay:80});await sleep(380)
 await record('typed',[false,false]);await snap('schedule-typed')
 await b.fill('22:00:00');await b.press('Tab');await sleep(250)
 await record('equal',[true,true]);await snap('schedule-equal')
 await b.fill('07:00:00');await b.press('Tab');await sleep(350)
 await record('valid',[false,false]);await snap('schedule-valid')
 await choose('schedule_repeat','weekdays')
 const pick=item('schedule_weekdays').locator('.cbi-dropdown').first()
 await pick.click();await sleep(360)
 await pick.locator('li[data-value="1"]').first().click({timeout:3500})
 await p.keyboard.press('Escape');await sleep(300)
 await snap('schedule-monday')
 await pick.click();await sleep(430)
 for(const k of [2,3,4,5,6,7]){
  const option=pick.locator('ul.dropdown li[data-value="'+k+'"]').first()
  if(!await option.isVisible())await pick.click()
  await option.click({timeout:3000})
 }
 await p.keyboard.press('Escape');await sleep(330)
 await snap('schedule-all')
 for (const w of (width===390?[390,320]:[width])){
  if(w!==width){await p.setViewportSize({width:w,height:844});await sleep(350);await capture(w,'schedule-all','panel')}
  const visible=await pick.evaluate(e=>{
   const b=e.getBoundingClientRect(),days=[...e.querySelectorAll('ul:not(.dropdown) li[selected]')]
   return days.length===7 && e.scrollHeight<=e.clientHeight+1 && days.every(d=>{
    const r=d.getBoundingClientRect()
    return r.width>0 && r.top>=b.top && r.bottom<=b.bottom && r.left>=b.left && r.right<=b.right && d.scrollWidth<=d.clientWidth+1
   })
  })
  mark(w+'-days-inside',visible,true)
 }
 mark(width+'-selected',await pick.locator('ul:not(.preview) li[selected]').count(),7)
}

;(async()=>{
 browser=await chromium.launch({executablePath:process.env.PG_CHROMIUM,headless:true,args:['--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--disable-component-update','--disable-sync']})
 mark('browser',browser.version())
 try{
  await run(1440,1000,false,'zh-CN')
  await run(390,844,true,'zh-CN')
  mark('complete',true)
 }catch(e){console.error(e.stack?.slice(0,600));process.exitCode=2}
 finally{await browser.close()}
})()

