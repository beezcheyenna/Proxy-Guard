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
  await openPage('zh-CN',390); await later()
  await p.locator('#pg-access-state').waitFor({state:'visible'})
  const origin=await p.evaluate(async()=>{
    const list=[...new Set([...document.scripts].map(e=>e.src).concat(performance.getEntriesByType('resource').map(e=>e.name)))]
    const out=[]
    for(const f of list.filter(u=>u&&u.startsWith(location.origin+'/luci-static/')&&/(luci|ui|form|view)[.]js([?]|$)/.test(u))){
     try{const text=await (await fetch(f)).text(),pos=text.indexOf('Apply unchecked');if(pos>=0)out.push([new URL(f).pathname,text.slice(pos-70,pos+70)])}catch{}
    }
    return out
  })
  mark('native-label',origin)
  const epoch=Math.floor(Date.now()/1000)
  const schedule={enabled:true,active:true,start:'23:00',finish:'07:00',repeat_mode:'weekdays',weekdays:[1,2,3,4,5,6,7],timezone:'UTC+08:00'}
  const fast={enabled:true,client:'PassWall',tcp:true,udp:true,dns:true,log_watch:{enabled:true,available:true}}
  const block={phase:'blocked',enforcement:'blocked',block_reasons:['connectivity']}
  const scenarios=[
   ['allow','notice',{fast_watch:fast,exit_check:{enabled:true,outcome:'match',observed:'192.0.2.1',expected:'192.0.2.1'},udp_probe:{enabled:true,ok:true,milliseconds:84,checked_at:epoch}}],
   ['monitor','notice',{phase:'down',mode:'monitor',enforcement:'off',schedule,heartbeat:{checked_at:epoch,connectivity_ok:false,curl_code:28}}],
   ['probing','notice',{phase:'starting',heartbeat:{probing:true},last_https_at:null}],
   ['interface','warning',{phase:'waiting_interface',enforcement:'unknown',interface_waiting:true,heartbeat:null,ipv6_scope:{state:'unavailable'}}],
   ['firewall','danger',{phase:'error',enforcement:'missing'}],
   ['stale','danger',{stale:true,fast_watch:fast,udp_probe:{enabled:true,ok:true,milliseconds:21},exit_check:{enabled:true,outcome:'timeout'}}],
   ['watch','danger',{fast_watch:{...fast,stale:true}}],
   ['service','danger',{supervision:{enabled:true,stale:true}}],
   ['log','danger',{fast_watch:{...fast,log_watch:{enabled:true,available:false,clock_error:true}}}],
   ['timed','warning',{...block,phase:'scheduled',block_reasons:['schedule'],schedule}],
   ['udp','warning',{...block,block_reasons:['udp'],udp_probe:{enabled:true,ok:false,timed_out:true,milliseconds:5000,checked_at:epoch}}],
   ['timeout','warning',{...block,failure_progress:{count:3,threshold:3},heartbeat:{checked_at:epoch,connectivity_ok:false,curl_code:28},udp_probe:{enabled:true,skipped:true}}],
   ['exit','warning',{...block,exit_check:{enabled:true,outcome:'mismatch',observed:'192.0.2.1',expected:'198.51.100.2'},observed_exit4:'192.0.2.1'}],
   ['busy','warning',{...block,permit:{commit:{result:'busy'}},ipv6_scope:{state:'changed'},failure_progress:{count:2,threshold:4}}],
   ['recover','warning',{...block,phase:'recovering',fast_watch:{...fast,holding:true,episode:{started_at:epoch,causes:{tcp:true,dns:true},elapsed:66,holding:true,resets:2},log_watch:{...fast.log_watch,pending:true,readiness:'waiting_for_completion'}}}],
   ['multi','warning',{...block,block_reasons:['schedule','connectivity','udp'],schedule,permit:{commit:{result:'busy'}},failure_progress:{count:3,threshold:3},ipv6_scope:{state:'changed'},exit_check:{enabled:true,outcome:'mismatch',observed:'192.0.2.1',expected:'198.51.100.1'},udp_probe:{enabled:true,ok:false,timed_out:true,milliseconds:4999,checked_at:epoch},check_mode:'web',last_probe_at:epoch,last_connectivity_ok:false,probes:[{host:'example.invalid',ok:true,milliseconds:5},{host:'test.'+'q'.repeat(61)+'.invalid',via:'[2001:db8:8:1:3:4:5:cc]:1080',curl_code:28,ok:false,milliseconds:5000}],fast_watch:fast}],
   ['clear','notice',{}]
  ]
  let next=null
  await p.route('**/*',async route=>{
   const req=route.request()
   if(req.method()!=='POST'||!next||!(req.postData()||'').includes('proxy_guard')||!(req.postData()||'').includes('status'))return route.continue()
   const response=await route.fetch(), data=await response.json()
   for(const item of(Array.isArray(data)?data:[data])){
    const s=item.result?.[1]
    if(!s||!s.enforcement||!s.phase||!next)continue
    Object.assign(s,{enabled:true,mode:'guard',phase:'healthy',enforcement:'allowing',stale:false,interface_waiting:false,fast_watch:null,check_mode:'public',heartbeat:{checked_at:epoch,connectivity_ok:true},block_reasons:[],client:{name:'PassWall · '+next.code},supervision:{enabled:true,state:'healthy',resources:{rss_kib:5010,cpu_percent:1.3,cpu_cores:4,cpu_basis:'all_online_cpus',process_count:3,log_bytes:21835}}},next.val)
   }
   return route.fulfill({response,json:data})
  })
  const box=p.locator('#proxy-guard-status')
  for(const [id,color,val] of scenarios){
   next={code:'S'+String(scenarios.findIndex(v=>v[0]===id)+1).padStart(2,'0'),val}
   await p.waitForFunction(k=>document.querySelector('#proxy-guard-status')?.textContent.includes('PassWall · '+k),next.code,{timeout:14000})
   const panel=await box.evaluate(b=>({title:b.querySelector('#pg-access-state').innerText,state:b.className.split(' ').at(-1),rows:[...b.querySelectorAll('.pg-status-row')].map(e=>e.innerText.trim().replace(/\n/g,' '))}))
   mark('content.'+id,panel)
   mark('type.'+id,panel.state,color)
   mark('valid.'+id,panel.rows.every(r=>r&&!/undefined|NaN|\[object Object\]|\bnull\b/.test(r)),true)
   if(id==='clear')mark('clean-return',panel.rows.length,events.find(e=>e.id==='content.allow').value.rows.length)
   for(const width of [320,390,1440]){
    const name=id+'-'+width
    await p.setViewportSize({width,height:width===320?568:width===390?844:900});await sleep(105)
    await measure(name,false)
    const data=events.at(-1).value
    mark('rect.'+name,[data.overflow,data.bad.length,data.cols],[0,0,1])
    if(data.panel.rect[3]+130>p.viewportSize().height){await p.setViewportSize({width,height:Math.ceil(data.panel.rect[3]+175)});await sleep(95)}
    await box.screenshot({path:name+'.png',animations:'disabled'})
   }
  }
  next=null
  await p.waitForFunction(()=>!document.querySelector('#proxy-guard-status').textContent.includes('PassWall · S'),null,{timeout:12500})
  mark('live-return',await box.evaluate(b=>[b.className,b.querySelectorAll('.pg-status-row').length]))
  for(const [width,height] of [[844,390],[568,320],[320,568]]){
   await p.setViewportSize({width,height});await sleep(340)
   for(const key of stages){
    const id=width+'x'+height+'-'+key,link=p.locator('li[data-tab="'+key+'"] a').first()
    try{
     await link.tap({timeout:4100});await sleep(210)
     const active=await p.locator('div[data-tab-title][data-tab-active=true]').first().getAttribute('data-tab',{timeout:2500})
     mark('tap.'+id,active,key)
     const ov=await p.evaluate(()=>document.documentElement.scrollWidth-innerWidth)
     mark('overflow.'+id,ov,0)
    }catch(e){mark('tap.'+id,String(e).slice(0,185),key)}
    await p.screenshot({path:'tap-'+id+'.png',animations:'disabled'})
   }
  }
  for(const [width,height] of [[844,390],[568,320],[320,568]]){
   await p.setViewportSize({width,height});await sleep(270)
   const id='small-'+width+'x'+height
   const tool=i=>p.locator('.pg-tools-row .cbi-button').nth(i)
   const dlg=()=>p.locator('body.modal-overlay-active .modal').last()
   const snap=async name=>{
    await sleep(340)
    await p.screenshot({path:id+'-'+name+'.png',animations:'disabled',mask:[p.locator('#pg-api-uuid:visible')]})
    mark('small.'+id+'-'+name,await dlg().evaluate(d=>{
     const vis=e=>e.getBoundingClientRect().width>0
     const nodes=[...d.querySelectorAll('button')].filter(vis)
     return {overflow:Math.max(document.documentElement.scrollWidth-innerWidth,d.scrollWidth-d.clientWidth),buttons:nodes.length,cut:nodes.filter(n=>n.scrollWidth-n.clientWidth>1||n.scrollHeight-n.clientHeight>1).map(n=>n.innerText),title:d.querySelector('h3,h4')?.innerText}
    }))
   }
   try{
    await tool(6).tap({timeout:4200})
    const act=()=>dlg().locator('.pg-dialog-actions button')
    await act().last().waitFor({timeout:8000});await snap('report')
    const dl=p.waitForEvent('download',{timeout:5500}).catch(()=>null)
    await act().first().tap({timeout:5000})
    const download=await dl
    mark('download.'+width,!!download&&!(await download.failure())&&fs.statSync(await download.path()).size>10,true)
    if(download)await download.delete()
    if(await dlg().count())await act().last().tap({timeout:4700})
    await sleep(550)
    await tool(0).tap({timeout:4600});await wizard().waitFor({timeout:5400})
    await snap('setup1')
    const nav=()=>wizard().locator('.pg-setup-footer button')
    await nav().last().tap({timeout:5100});await snap('setup2')
    await nav().first().tap({timeout:5100});await sleep(680)
    mark('closed.'+width,await dlg().count(),0)
   }catch(e){
    mark('small-interaction.'+id,String(e).slice(0,270),'success')
    await p.screenshot({path:id+'-failure.png',animations:'disabled'})
    await openPage('zh-CN',390);await later()
   }
  }
  mark('complete',true)
 }catch(e){mark('error.capture',String(e).slice(0,450));console.error(String(e).slice(0,450));process.exitCode=2}
 finally{await browser.close()}
})()

