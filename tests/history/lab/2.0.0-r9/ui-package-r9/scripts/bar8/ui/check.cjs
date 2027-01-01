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
  const state=await b.evaluate(e=>{
   const r=e.getBoundingClientRect()
   return [document.body.classList.contains('modal-overlay-active'),e.contains(document.elementFromPoint(r.left+r.width/2,r.top+r.height/2))]
  }).catch(()=>[false,false])
  mark('wizard.dismiss',state,[false,false])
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
async function act(label,fn){
 try{await fn();mark('action.'+label,true,true)}
 catch(e){mark('action.'+label,false,true,String(e).slice(0,185));await screen('failure-'+label).catch(()=>{})}
}
async function edit(k,v){
 const e=field(k)
 await e.fill(String(v),{timeout:3900});await e.press('Tab');await sleep(125)
 return e.evaluate(x=>({bad:x.matches(':invalid,.cbi-input-invalid,[aria-invalid="true"]')||!!x.closest('.cbi-input-invalid')||!!x.closest('.cbi-value')?.querySelector('.cbi-input-invalid'),retained:x.value}))
}
async function gotoTab(n){
 const a=p.locator('.cbi-tabmenu li[data-tab="'+n+'"] a').first()
 await a.click({timeout:3600});await p.waitForTimeout(110)
}

async function run(){
 await openPage('zh-CN',768)
 if(await wizard().isVisible())await later()
 await gotoTab('scope')
 const bar=p.locator('.pg-tools-row')
 const snap=()=>bar.evaluate(b=>{
  const a=b.querySelector('.cbi-button:last-child'),box=b.getBoundingClientRect(),r=a.getBoundingClientRect(),y=r.top+r.height/2
  const ok=x=>a.contains(document.elementFromPoint(x,y))
  return {width:innerWidth,doc:document.documentElement.scrollWidth,scroll:b.scrollLeft,limit:b.scrollWidth-b.clientWidth,
   clip:Math.round(100*Math.max(0,r.right-box.right))/100,focused:document.activeElement===a,
   center:ok(r.x+r.width/2),right:ok(r.right-1.2),text:a.textContent}
 })
 for(const width of [768,601,640,720,760,768,775,780,800,820,1024]){
  const id='bar-'+width+(width===768&&events.some(e=>e.id==='bar-768.before')?'-second':'')
  await p.setViewportSize({width,height:1024});await sleep(350)
  await bar.evaluate(b=>{b.scrollIntoView({block:'center'});b.scrollLeft=0})
  await bar.focus();await sleep(380)
  mark(id+'.before',await snap())
  for(let i=0;i<9;i++){
   await p.keyboard.press('Tab')
   await sleep(100)
   if((await snap()).focused)break
  }
  await sleep(1180)
  const v=await snap()
  mark(id+'.tab',v)
  mark(id+'.access',[v.focused,v.width===v.doc,v.center],[true,true,true])
  await p.screenshot({path:id+'-tab.png'})
  if(v.clip>0){
   const rect=await bar.boundingBox()
   await p.mouse.move(rect.x+rect.width/2,rect.y+rect.height/2)
   await p.mouse.wheel(480,0);await sleep(620)
   const w=await snap()
   mark(id+'.scroll',w)
   mark(id+'.scroll-hit',[w.center,w.right,w.clip],[true,true,0])
   await p.screenshot({path:id+'-scroll.png'})
  }
 }
 await p.setViewportSize({width:768,height:1024})
 await bar.evaluate(b=>{b.scrollIntoView({block:'center'});b.scrollLeft=0})
 await bar.focus()
 for(let i=0;i<9;i++){
  await p.keyboard.press('Tab')
  if((await snap()).focused)break
 }
 await sleep(880)
 mark('enter.state',await snap())
 const before=await p.locator('.pg-tools-row .cbi-button').last().innerText()
 mark('diagnostic.name',before)
 await p.keyboard.press('Enter')
 const actions=p.locator('body.modal-overlay-active .modal .pg-dialog-actions,body.modal-overlay-active .modal').last()
 await actions.waitFor({state:'visible',timeout:12000})
 await sleep(950);mark('dialog.buttons',await p.locator('.modal button').allInnerTexts())
 await p.screenshot({path:'diagnostic.png'})
 const reviews=events.filter(e=>e.result==='review')
 mark('verdict',reviews.map(x=>x.id),[])
}

;(async()=>{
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
