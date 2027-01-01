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
   })),rules:rows.map(el=>getComputedStyle(el).borderTopWidth),rows:rows.map(e=>rect(e)),bad:clips.map(e=>[e.tagName,e.className,rect(e)]),tabs:group('.pg-guard .cbi-tabmenu li[data-tab]'),tools:group('.pg-tools-row .cbi-button')}
 })
 mark('geometry.'+stem,data)
 if(!wide)return
 const vp=p.viewportSize()
 await p.locator('.pg-guard > h2').first().evaluate(el=>el.scrollIntoView({block:'start',behavior:'instant'}))
 if(fw==='ow24')await p.evaluate(()=>window.scrollBy(0,-56))
 await sleep(190)
 await p.screenshot({path:stem+'-page.png',animations:'disabled'})
 if(data.panel.rect[3]+80>vp.height){await p.setViewportSize({width:vp.width,height:Math.ceil(data.panel.rect[3]+180)});await sleep(200)}
 await area.screenshot({path:stem+'-status.png',animations:'disabled'})
 await p.setViewportSize(vp)
}
;(async()=>{
 browser=await chromium.launch({executablePath:process.env.PG_CHROMIUM,headless:true,args:['--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--disable-component-update','--disable-sync']})
 mark('browser',browser.version())
 try{
  mobile=true
  async function inspect(name,frame,selector){
   await p.evaluate(()=>document.fonts.ready)
   const data=await frame.evaluate((el,q)=>{
    const nodeInfo=node=>{
     const lines={},walk=document.createTreeWalker(node,NodeFilter.SHOW_TEXT),r=document.createRange(),cuts=[]
     let child,prior
     while(child=walk.nextNode()){
      for(let i=0;i<child.length;i++){
       r.setStart(child,i);r.setEnd(child,i+1)
       const box=r.getBoundingClientRect(),c=child.data[i]
       if(!box.height)continue
       const y=Math.round(box.y)
       if(prior&&prior.y!==y&&/[a-zA-Z\u0400-\u04ff\u0600-\u06ff]/u.test(c)&&/[a-zA-Z\u0400-\u04ff\u0600-\u06ff]/u.test(prior.c))cuts.push([prior.c,c])
       lines[y]=(lines[y]||'')+c;prior={c,y}
      }
     }
     return {label:node.textContent.trim(),lines:Object.values(lines).map(l=>l.trim()),cuts,clip:[node.scrollWidth-node.clientWidth,node.scrollHeight-node.clientHeight],h:node.clientHeight,wb:getComputedStyle(node).wordBreak}
    }
    return {overflow:document.documentElement.scrollWidth-innerWidth,box:el.scrollWidth-el.clientWidth,buttons:[...el.querySelectorAll(q)].filter(n=>n.clientWidth>0).map(nodeInfo)}
   },selector)
   mark('lines.'+name,data)
   mark('bounds.'+name,[data.overflow,data.box,data.buttons.some(b=>Math.max(...b.clip)>1)],[0,0,false])
   await frame.screenshot({path:name+'.png',animations:'disabled',timeout:8000})
  }
  for(const lang of ['zh-CN','en-US','ru-RU','ja-JP','fa-IR']){
   const short=lang.slice(0,2)
   await openPage(lang,390)
   await wizard().waitFor({state:'visible',timeout:9000})
   const first=wizard().locator('.pg-setup-toggle input').first()
   if(!await first.isChecked())await first.evaluate(e=>e.closest('label').click())
   for(const step of [1,2,3,4]){
    if(step===3){
      await p.locator('#pg-setup-ipv6-scope').selectOption('all')
      await p.locator('#pg-setup-ipv6-confirm').evaluate(e=>{if(!e.checked)e.closest('label').click()})
    }
    for(const w of [320,360,390,430,768]){
     await p.setViewportSize({width:w,height:3000});await sleep(120)
     await inspect(short+'-step'+step+'-'+w,wizard().locator('.pg-setup-footer'),'button')
    }
    await p.setViewportSize({width:390,height:844})
    if(step<4){
     await wizard().locator('.pg-setup-footer button').last().tap({timeout:5300})
     await p.locator(['','#pg-setup-mode','#pg-setup-ipv6-scope','.pg-setup-review'][step]).waitFor({state:'visible',timeout:7000})
    }
   }
   await later()
   for(const w of [320,360,390,430,768]){
    await p.setViewportSize({width:w,height:1100});await sleep(120)
    await inspect(short+'-tools-'+w,p.locator('.pg-tools-row'),'.cbi-button')
   }
  }
  mark('complete',true)
 }catch(e){mark('error.capture',String(e).slice(0,450));console.error(String(e).slice(0,450));process.exitCode=2}
 finally{await browser.close()}
})()
