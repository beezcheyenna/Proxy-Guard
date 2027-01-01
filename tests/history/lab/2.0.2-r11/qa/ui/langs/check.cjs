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
let mobile=true
;(async()=>{
 browser=await chromium.launch({executablePath:process.env.PG_CHROMIUM,headless:true,args:['--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--disable-component-update','--disable-sync']})
 try{
  await openPage('zh-CN',390)
  await p.setViewportSize({width:390,height:844})
  await later()
  const m=p.locator('.pg-guard .cbi-tabmenu')
  const session=await ctx.newCDPSession(p)
  const tap=async(name)=>{
   await m.locator('li[data-tab="'+name+'"] > a').tap({timeout:4000})
   await p.locator('div[data-tab-active=true][data-tab="'+name+'"]').waitFor({state:'visible',timeout:3000})
   await sleep(400)
  }
  const swipe=async(direction)=>{
   const r=await m.boundingBox()
   for(let i=0;i<=10;i++){
    const x=r.x+r.width*(direction===1?.85-i*.07:.15+i*.07)
    await session.send('Input.dispatchTouchEvent',{type:i===0?'touchStart':'touchMove',touchPoints:[{x,y:r.y+r.height/2}]})
    await sleep(24)
   }
   await session.send('Input.dispatchTouchEvent',{type:'touchEnd',touchPoints:[]})
   await sleep(800)
  }
  await m.evaluate(el=>el.scrollIntoView({block:'center',behavior:'instant'}));await sleep(440)
  if(fw==='is24'){
   for(const direction of [1,-1]){
    const index=direction===1?6:0,name=index?'api':'general'
    for(let i=0;i<3;i++){
     const ready=await m.evaluate((m,i)=>{const a=m.querySelectorAll('li[data-tab] a')[i].getBoundingClientRect(),r=m.getBoundingClientRect();return a.left>=r.left-1&&a.right<=r.right+1},index)
     if(ready)break
     await swipe(direction)
    }
    const at=await m.evaluate(el=>[el.scrollLeft,el.scrollWidth-el.clientWidth])
    mark('touch.'+name,at[0]=== (index?at[1]:0),true,at)
    await m.screenshot({path:'swipe-'+name+'.png'})
    await tap(name)
   }
  }
  const input=p.locator('#cbi-proxy_guard-main-socks_port input.cbi-input-text')
  const original=await input.inputValue()
  await input.fill('99999')
  await input.blur();await sleep(400);await tap('scope')
  await m.evaluate(el=>el.scrollIntoView({block:'center',behavior:'instant'}));await sleep(750)
  mark('indicator',await m.locator('li[data-tab=general]').getAttribute('data-errors'))
  await m.screenshot({path:'badge.png'})
  await tap('general')
  await input.fill(original);await input.blur();await sleep(380)
  await tap('scope');await sleep(450)
  mark('error-cleared',await m.locator('li[data-tab=general]').getAttribute('data-errors'),null)
  await m.screenshot({path:'cleared.png'})
  mark('complete',true)
 }catch(e){console.error(e.stack?.slice(0,600));process.exitCode=2}
 finally{await browser.close()}
})()
