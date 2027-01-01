'use strict';
if (typeof process === 'undefined' || process.env.PG_HISTORY !== 'disconnected') throw new Error('Isolated historical fixture required');
const fs=require('fs'),{chromium}=require('playwright')
const root='http://10.77.0.1/cgi-bin/luci/',url=root+'admin/services/proxy-guard'
async function runDevice(device){
const scene=process.argv[2],events=[], sleep=ms=>new Promise(r=>setTimeout(r,ms))
let browser,p,ctx
function mark(id,value,expected,detail){
 const row={device,t:new Date().toISOString(),id,value,expected,detail}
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
async function measure(stem,wide=true){
 const area=p.locator('#proxy-guard-status')
 await p.evaluate(()=>document.fonts.ready)
 await area.locator('#pg-access-state').waitFor({state:'visible'})
 await sleep(240)
 const data=await area.evaluate(s=>{
  const rect=e=>{const r=e.getBoundingClientRect();return [r.left,r.top,r.width,r.height].map(n=>+n.toFixed(2))}
  const props=e=>{
   const c=getComputedStyle(e)
   return {edge:c.borderLeftColor,right:c.borderRightColor,rect:rect(e),style:[c.boxShadow,c.textShadow,c.backgroundImage,c.borderRadius,c.borderTopWidth,c.borderRightWidth,c.borderBottomWidth,c.borderLeftWidth],bg:c.backgroundColor,color:c.color,font:c.fontSize,wrap:c.overflowWrap}
  }
  const clip=e=>e.scrollWidth>e.clientWidth+1||e.scrollHeight>e.clientHeight+1||e.getBoundingClientRect().left<-.5||e.getBoundingClientRect().right>innerWidth+.5
  const group=e=>Array.from(document.querySelectorAll(e)).map(el=>{
   const r=rect(el),q=rect(el.parentElement)
   return [+(r[0]-q[0]).toFixed(1),+(r[1]-q[1]).toFixed(1),r[2],r[3]]
  })
  const rows=[...s.querySelectorAll('.pg-status-row')]
  const h=s.previousElementSibling
  const box=s.getBoundingClientRect()
  const clips=[...s.querySelectorAll('strong,span,small,.pg-status-row')].filter(clip)
  return {lang:document.documentElement.lang,screen:[innerWidth,innerHeight],overflow:document.documentElement.scrollWidth-innerWidth,
   title:props(h),panel:props(s),state:s.className,heading:props(s.querySelector('#pg-access-state')),total:Math.round(box.bottom-h.getBoundingClientRect().top),
   labels:rows.map(e=>e.firstElementChild.textContent),content:rows.map(e=>e.lastElementChild.textContent.length),cols:new Set(rows.map(e=>rect(e)[0])).size,
   fields:rows.map(el=>[...el.children].map(e=>{
    const r=rect(e),p=rect(s),c=getComputedStyle(e)
    return [+(r[0]-p[0]).toFixed(1),+(r[1]-p[1]).toFixed(1),r[2],r[3],c.fontSize,c.fontWeight,c.color]
   })),ruleColors:rows.map(el=>getComputedStyle(el).borderTopColor),rules:rows.map(el=>getComputedStyle(el).borderTopWidth),rows:rows.map(e=>rect(e)),bad:clips.map(e=>[e.tagName,e.className,rect(e)]),tabs:group('.pg-guard .cbi-tabmenu li[data-tab]'),tools:group('.pg-tools-row .cbi-button')}
 })
 mark('geometry.'+stem,data)
 if(!wide)return
 const vp=p.viewportSize()
 await p.locator('.pg-guard > h2').first().evaluate(el=>el.scrollIntoView({block:'start',behavior:'instant'}))
 if(fw==='ow24')await p.evaluate(()=>window.scrollBy(0,-56))
 await sleep(190)
 await p.screenshot({path:stem+'-page.png',animations:'disabled',mask:[p.locator('#pg-api-uuid:visible'),p.locator('input[type=password]:visible')]})
 if(data.panel.rect[3]+80>vp.height){await p.setViewportSize({width:vp.width,height:Math.ceil(data.panel.rect[3]+180)});await sleep(200)}
 await area.screenshot({path:stem+'-status.png',animations:'disabled'})
 await p.setViewportSize(vp)
}
await (async()=>{
 browser=await chromium.launch({executablePath:process.env.PG_CHROMIUM,headless:true,args:['--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--disable-component-update','--disable-sync']})
 mark('browser',browser.version())
 try{
  mobile=device==='phone'
  await openPage('zh-CN',mobile?390:1440)
  await later()
  await p.locator('#pg-access-state').waitFor({state:'visible'})
  const revision=await p.locator('.pg-log-actions p[dir=ltr]').innerText()
  mark('revision',revision,(process.argv[4]==='1'?'2.1.0 (r1)':'2.0.2 (r23)'))
  if(revision!==(process.argv[4]==='1'?'2.1.0 (r1)':'2.0.2 (r23)'))throw new Error('version mismatch '+revision)
  const cascade=await p.locator('#proxy-guard-status').evaluate(el=>{
    const matches=[]
    for (const sheet of document.styleSheets) {
      let rules
      try{rules=sheet.cssRules}catch{continue}
      for (const r of rules){
        if (!r.selectorText || !r.style?.backgroundColor)continue
        try{if(el.matches(r.selectorText))matches.push([r.selectorText.slice(0,100),r.style.backgroundColor,r.style.getPropertyPriority('background-color')])}catch{}
      }
    }
    return matches
  })
  mark('cascade',cascade)
  const touch=await p.evaluate(()=>navigator.maxTouchPoints>0)
  mark('touch',touch,mobile)
  if(touch!==mobile)throw new Error('device mismatch')
  const widths=mobile?[390,320]:[1440]
  const vp=width=>({width,height:width===320?568:width===390?844:960})
  await sleep(2400)
  const panel=p.locator('#proxy-guard-status')
  for(const width of widths){
   await p.setViewportSize(vp(width)); await sleep(350)
   mark('heading.'+width,await panel.locator('#pg-access-state').innerText())
   await measure('live-'+width,true)
   mark('type.'+width,await panel.evaluate(e=>e.className))
  }
  mark('complete',true)
 }catch(e){mark('error.capture',String(e).slice(0,450));console.error(String(e).slice(0,450));process.exitCode=2}
 finally{await browser.close()}
})()


}
Promise.all([runDevice('desktop'),runDevice('phone')]).catch(e=>{console.error(e.message.slice(0,170));process.exitCode=1})
