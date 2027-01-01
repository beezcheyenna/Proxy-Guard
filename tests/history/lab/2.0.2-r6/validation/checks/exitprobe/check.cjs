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

const target=process.argv[3]
const checkAlignment=require('vm').runInThisContext(fs.readFileSync('/mnt/qa/ui/native_browser_wizard_alignment.js','utf8'))
async function report(stage,tag){
 const r=await wizard().evaluate(w=>{
  function rect(b){return [b.x,b.y,b.width,b.height].map(v=>Math.round(v*100)/100)}
  function css(x,ps=''){
   const s=getComputedStyle(x,ps||null)
   return Object.fromEntries('display position width height boxSizing top left margin padding alignItems alignSelf justifyContent lineHeight fontSize fontFamily textAlign verticalAlign transform appearance content opacity'.split(' ').map(k=>[k,s[k]]))
  }
  function desc(x){return {tag:x.tagName,id:x.id,cls:x.className,b:rect(x.getBoundingClientRect()),s:css(x),before:css(x,'::before'),after:css(x,'::after')}}
  function text(x){const range=document.createRange();range.selectNodeContents(x);return {label:x.textContent,rect:rect(range.getBoundingClientRect()),lines:[...range.getClientRects()].map(rect)}}
  const toggles=[...w.querySelectorAll('.pg-setup-toggle label')].map(l=>{const i=l.querySelector('input'),s=l.querySelector('span');return {label:desc(l),input:desc(i),on:i.checked,disabled:i.disabled,span:desc(s),text:text(s)}})
  const buttons=[...w.querySelectorAll('.pg-setup-footer button')].map(b=>({button:desc(b),text:text(b),clipped:b.scrollWidth>b.clientWidth+1||b.scrollHeight>b.clientHeight+1}))
  const fields=[...w.querySelectorAll('.pg-setup-field')].filter(f=>f.getClientRects().length).map(f=>({text:text(f.querySelector('label')),input:desc(f.querySelector('select,input,textarea'))}))
  const frame=w.closest('.modal')||w.parentElement
  return {title:frame.querySelector('h4,h3,h2,.modal-title')?.textContent,screen:[innerWidth,innerHeight],over:document.documentElement.scrollWidth-innerWidth,frame:desc(frame),wizard:desc(w),toggles,buttons,fields}
 })
 const id=target+'-'+stage+'-'+tag
 try {mark('align-'+id,await checkAlignment(p))}catch(err){mark('align-error-'+id,err.message.slice(0,210))}
 if(stage===2 && tag==='1440') {
  const selectors=await p.evaluate(()=>{
   const elem=document.querySelector('#pg-setup-enabled')
   const result=[]
   for(const ss of document.styleSheets)try {for(const rule of ss.cssRules)if(rule.selectorText && elem.matches(rule.selectorText) && (rule.style.top||rule.style.left||rule.style.inset))result.push([rule.selectorText,rule.style.top,rule.style.left,rule.style.getPropertyPriority('top')])}catch{}
   return result
  })
  mark('offset-rules',selectors)
 }
 fs.appendFileSync('geometry.jsonl',JSON.stringify({id,...r})+'\n')
 console.log(id,r.title,JSON.stringify(r.buttons.map(b=>b.text.label)))
}
async function capture(stage){
 for(const [width,height]of [[1440,1000],[390,844],[320,740],[768,1024],[561,925],[560,925]]){
  await p.setViewportSize({width,height})
  await p.mouse.move(2,2)
  await p.evaluate(async()=>{await document.fonts.ready;for(const x of document.querySelectorAll('.modal,.modal-overlay,#modal_overlay'))x.scrollTop=0;window.scrollTo(0,0)})
  await sleep(170)
  await report(stage,''+width)
  if(![1440,390,320].includes(width))continue
  const id=target+'-'+stage+'-'+width
  await p.screenshot({path:id+'-page.png',animations:'disabled'})
  const footer=wizard().locator('.pg-setup-footer')
  const clipped=await footer.evaluate(x=>x.getBoundingClientRect().bottom>innerHeight || (x.closest('.modal')&&x.getBoundingClientRect().bottom>x.closest('.modal').getBoundingClientRect().bottom))
  if(clipped){
   await footer.evaluate(x=>x.scrollIntoView({block:'end',behavior:'instant'}));await sleep(220)
   await p.screenshot({path:id+'-bottom.png',animations:'disabled'})
  }
  await p.setViewportSize({width,height:2000})
  await p.evaluate(()=>{for(const x of document.querySelectorAll('.modal,.modal-overlay,#modal_overlay'))x.scrollTop=0;window.scrollTo(0,0)})
  await sleep(190)
  const m=p.locator('.modal').filter({has:p.locator('.pg-setup-wizard')}).last()
  if(await m.isVisible())await m.screenshot({path:id+'-dialog.png',animations:'disabled',timeout:5000}).catch(()=>{})
 }
 await p.setViewportSize({width:1440,height:1000});await sleep(200)
}
async function forward(index,selector){
 const btn=wizard().locator('.pg-setup-footer button').last()
 console.log(index,await btn.innerText())
 await btn.click()
 await p.locator(selector).waitFor({state:'attached',timeout:16000})
 await sleep(530)
}
async function start(){
 await openPage('zh-CN',1440)
 await wizard().waitFor({state:'visible'})
 mark('revision',await p.locator('.pg-log-actions p[dir=ltr]').innerText(),'2.0.2 (r6)')
 mark('theme',await p.evaluate(()=>[...document.querySelectorAll('link[rel=stylesheet]')].map(l=>new URL(l.href).pathname)))
 const first=wizard().locator('.pg-setup-toggle input').first()
 if(!(await first.isChecked()))await first.evaluate(e=>e.closest('label').click())
 await forward(1,'#pg-setup-mode')

 await p.locator('#pg-setup-mode').selectOption('monitor')
 await forward(2,'#pg-setup-ipv6-scope')

 await p.locator('#pg-setup-ipv6-scope').selectOption('custom')
 await p.locator('#pg-setup-sources4').fill('10.77.0.0/24')
 await p.locator('#pg-setup-sources6').fill('fd77:88::/64')
 const conf=p.locator('#pg-setup-ipv6-confirm')
 if(!(await conf.isChecked()))await conf.evaluate(e=>e.closest('label').click())
 await forward(3,'.pg-setup-review')
 await p.setViewportSize({width:560,height:925});await sleep(250)
 await p.setViewportSize({width:1440,height:1000});await sleep(500)
 await p.evaluate(()=>{
  window.clickLog=[]
  document.addEventListener('click',e=>window.clickLog.push([e.target.tagName,e.target.className,e.target.innerText.slice(0,60)]),true)
 })
 const snapshot=async key=>{
  mark(key,await p.evaluate(()=>{
   const w=document.querySelector('.pg-setup-wizard')
   let info=[]
   for(let n=w;n;n=n.parentElement){
    let s=getComputedStyle(n),b=n.getBoundingClientRect()
    info.push([n.tagName,n.id,n.className,s.opacity,s.visibility,s.pointerEvents,s.display,...[b.left,b.top,b.width,b.height].map(Math.round)])
   }
   let hits=0
   for(let x=10;x<innerWidth;x+=20)for(let y=10;y<innerHeight;y+=20)if(document.elementFromPoint(x,y)?.closest('.modal,#modal_overlay,.modal-overlay,.pg-setup-wizard'))hits++
   return {info,hits,clicks:window.clickLog,body:document.body.className}
  }))
  await p.screenshot({path:key+'.png'})
 }
 await snapshot('before-exit')
 await wizard().locator('.pg-setup-footer button').first().click()
 await sleep(1200)
 await snapshot('after-exit')
 await sleep(3700)
 await snapshot('after-5s')
 mark('dismissed',!await wizard().isVisible(),true)
}
;(async()=>{
 browser=await chromium.launch({executablePath:process.env.PG_CHROMIUM,headless:true,args:['--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--disable-component-update','--disable-sync']})
 mark('browser',browser.version())
 try{await start();mark('complete',true)}
 catch(e){console.error(e.stack?.slice(0,850));process.exitCode=2;if(p)await screen('failure').catch(()=>{})}
 finally{await browser.close()}
})()

