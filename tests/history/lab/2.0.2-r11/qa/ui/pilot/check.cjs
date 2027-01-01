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
let mobile=false
async function test(lang, widths, touch){
 mobile=touch
 await openPage(lang,widths[0])
 await later()
 await p.evaluate(()=>document.fonts.ready)
 mark('meta',[lang,fw,await p.evaluate(()=>navigator.maxTouchPoints),await p.locator('.pg-log-actions p[dir=ltr]').innerText()])
 const menu=p.locator('.pg-guard .cbi-tabmenu'), tools=p.locator('#pg-tools')
 for(const width of widths){
  const stem=lang.split('-')[0]+'-'+width
  await p.setViewportSize({width,height:touch?844:1000})
  await menu.evaluate(el=>{el.scrollIntoView({block:'center',behavior:'instant'});el.scrollLeft=0})
  await sleep(350)
  const sizes=await p.evaluate(()=>{
   const rect=(e,parent)=>{const a=e.getBoundingClientRect(),b=parent.getBoundingClientRect()
    return [a.x-b.x,a.y-b.y,a.width,a.height,e.scrollWidth-e.clientWidth,e.scrollHeight-e.clientHeight]}
   const m=document.querySelector('.pg-guard .cbi-tabmenu'),t=document.querySelector('.pg-tools-row')
   const links=[...m.querySelectorAll('li[data-tab]')],buttons=[...t.querySelectorAll('.cbi-button')]
   return {screen:innerWidth,page:document.documentElement.scrollWidth-innerWidth,menu:[m.clientWidth,m.scrollWidth,m.clientHeight,m.scrollHeight,getComputedStyle(m).overflowX],tabs:links.map(e=>rect(e,m)),links:links.map(e=>rect(e.querySelector('a'),m)),tools:buttons.map(e=>rect(e,t)),bg:buttons.map(e=>getComputedStyle(e).backgroundColor)}
  })
  mark('geometry.'+stem,sizes)
  await menu.screenshot({path:stem+'-tabs.png',animations:'disabled'})
  if(lang==='zh-CN' && [390,1440].includes(width))await p.screenshot({path:stem+'-settings.png'})
  await tools.evaluate(el=>el.scrollIntoView({block:'center',behavior:'instant'}))
  await sleep(160)
  await tools.screenshot({path:stem+'-tools.png',animations:'disabled'})
  if(lang==='zh-CN' && [390,1440].includes(width))await p.screenshot({path:stem+'-diagnostics.png'})
  if(lang==='zh-CN' && [320,390,1440].includes(width)){
   for(const name of [...stages,'general']){
    const a=menu.locator('li[data-tab="'+name+'"] > a')
    try{
     if(touch)await a.tap({timeout:3200});else await a.click({timeout:3200})
     await p.locator('div[data-tab-active=true][data-tab="'+name+'"]').waitFor({state:'visible',timeout:2500})
     await sleep(140)
     mark('reach.'+stem+'.'+name,await a.evaluate(a=>{
      const r=a.getBoundingClientRect(),x=r.left+r.width/2,y=r.top+r.height/2
      return a.contains(document.elementFromPoint(x,y))}),true)
     if(name==='api' && width===390)await menu.screenshot({path:stem+'-last.png',animations:'disabled'})
    }catch(e){mark('error.'+stem+'.'+name,e.message.slice(0,320));await p.screenshot({path:stem+'-error-'+name+'.png'})}
   }
  }
 }
}
;(async()=>{
 browser=await chromium.launch({executablePath:process.env.PG_CHROMIUM,headless:true,args:['--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--disable-component-update','--disable-sync']})
 mark('browser',browser.version())
 try{
  await test('zh-CN',[1440,1024,768],false)
  await test('zh-CN',[390,360,320],true)
  for(const lang of ['en-US','ja-JP','ru-RU','fa-IR'])await test(lang,[390,320,1440],true)
  mark('complete',true)
 }catch(e){console.error(e.stack?.slice(0,600));process.exitCode=2}
 finally{await browser.close()}
})()
