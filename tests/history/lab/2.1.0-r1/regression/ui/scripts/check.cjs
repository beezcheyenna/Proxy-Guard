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
  for(const width of widths){
    await p.setViewportSize(vp(width));await sleep(220);await measure('disabled-'+width,true)
  }
  const epoch=1798717322
  const schedule={enabled:true,active:true,start:'23:00',finish:'07:00',repeat_mode:'weekdays',weekdays:[1,2,3,4,5,6,7],timezone:'UTC+08:00'}
  const fast={enabled:true,client:'PassWall',tcp:true,udp:true,dns:true,log_watch:{enabled:true,available:true,checked_at:epoch}}
  const block={phase:'blocked',enforcement:'blocked',block_reasons:['connectivity']}
  const scenarios=[
   ['allow','notice',{fast_watch:fast,exit_check:{enabled:true,outcome:'match',observed:'192.0.2.1',expected:'192.0.2.1'},udp_probe:{enabled:true,ok:true,milliseconds:84,checked_at:epoch}}],
   ['monitor','notice',{phase:'down',mode:'monitor',enforcement:'off',schedule,heartbeat:{checked_at:epoch,connectivity_ok:false,curl_code:28}}],
   ['probing','notice',{phase:'starting',heartbeat:{probing:true},last_https_at:null}],
   ['interface','warning',{phase:'waiting_interface',enforcement:'unknown',interface_waiting:true,heartbeat:null,ipv6_scope:{state:'unavailable'}}],
   ['firewall','danger',{phase:'error',firewall_present:false,enforcement:'missing'}],
   ['stale','danger',{stale:true,fast_watch:fast,udp_probe:{enabled:true,ok:true,milliseconds:21},exit_check:{enabled:true,outcome:'timeout'}}],
   ['watch','danger',{fast_watch:{...fast,stale:true}}],
   ['service','danger',{supervision:{enabled:true,stale:true}}],
   ['log','danger',{fast_watch:{...fast,log_watch:{enabled:true,available:false,clock_error:true}}}],
   ['timed','warning',{...block,phase:'scheduled',block_reasons:['schedule'],schedule}],
   ['udp','warning',{...block,block_reasons:['udp'],udp_probe:{enabled:true,ok:false,timed_out:true,milliseconds:5000,checked_at:epoch}}],
   ['timeout','warning',{...block,failure_progress:{count:3,threshold:3},heartbeat:{checked_at:epoch,connectivity_ok:false,curl_code:28},udp_probe:{enabled:true,skipped:true}}],
   ['exit','warning',{...block,block_reasons:['exit_mismatch'],exit_check:{enabled:true,outcome:'mismatch',observed:'192.0.2.1',expected:'198.51.100.2'},observed_exit4:'192.0.2.1'}],
   ['busy','warning',{...block,heartbeat:{checked_at:epoch,connectivity_ok:false},permit:{commit:{result:'busy'}},ipv6_scope:{state:'changed'},failure_progress:{count:2,threshold:4}}],
   ['recover','warning',{...block,phase:'recovering',block_reasons:['services'],fast_watch:{...fast,holding:true,episode:{started_at:epoch,causes:{services:true,log:true},elapsed:66,holding:true,resets:2},log_watch:{...fast.log_watch,pending:true,readiness:'waiting_for_completion'}}}],
   ['multi','warning',{...block,block_reasons:['schedule','connectivity','udp'],schedule,permit:{commit:{result:'busy'}},failure_progress:{count:3,threshold:3},ipv6_scope:{state:'changed'},exit_check:{enabled:true,outcome:'mismatch',observed:'192.0.2.1',expected:'198.51.100.1'},udp_probe:{enabled:true,ok:false,timed_out:true,milliseconds:4999,checked_at:epoch},check_mode:'web',last_probe_at:epoch,last_connectivity_ok:false,probes:[{host:'example.invalid',ok:true,milliseconds:5},{host:'test.'+'q'.repeat(61)+'.invalid',via:'[2001:db8:8:1:3:4:5:cc]:1080',curl_code:28,ok:false,milliseconds:5000}],fast_watch:fast}],
   ['api','warning',{...block,block_reasons:['api'],api:{enabled:true,count:1,remaining:300}}],
   ['restart','danger',{phase:'error',enforcement:'unverified',supervision:{enabled:true,state:'limited',restart_count:3,restart_limit:3,last_restart_at:epoch-50,last_reason:'main_heartbeat'}}],
   ['retry','warning',{...block,phase:'recovering',block_reasons:[],fast_watch:{...fast,phase:'delay',wait_remaining:20,episode:{started_at:epoch-11,causes:{services:true},holding:true,elapsed:11}}}],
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
    Object.assign(s,{enabled:true,reason:'',firewall_present:true,mode:'guard',phase:'healthy',enforcement:'allowing',stale:false,interface_waiting:false,fast_watch:null,check_mode:'public',heartbeat:{checked_at:epoch,connectivity_ok:true},block_reasons:[],client:{name:'PassWall · '+next.code},supervision:{enabled:true,state:'healthy',resources:{rss_kib:5010,cpu_percent:1.3,cpu_cores:4,cpu_basis:'all_online_cpus',process_count:3,log_bytes:21835}}},next.val)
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
   mark('enabled.'+id,!panel.rows.join(' ').includes('插件未启用'),true)
   mark('valid.'+id,panel.rows.every(r=>r&&!/undefined|NaN|\[object Object\]|\bnull\b/.test(r)),true)
   if(id==='clear')mark('clean-return',panel.rows.length,events.find(e=>e.id==='content.allow').value.rows.length)
   for(const width of widths){
    const name=id+'-'+width
    await p.setViewportSize(vp(width));await sleep(105)
    await measure(name,false)
    const data=events.at(-1).value
    mark('rect.'+name,[data.overflow,data.bad.length,data.cols],[0,0,1])
    if(data.panel.rect[3]+130>p.viewportSize().height){await p.setViewportSize({width,height:Math.ceil(data.panel.rect[3]+175)});await sleep(95)}
    await box.screenshot({path:name+'.png',animations:'disabled'})
    if (['monitor','timeout','firewall'].includes(id) && width!==320){
      await p.setViewportSize(vp(width)); await sleep(120)
      await p.locator('.pg-guard > h2').first().evaluate(el=>el.scrollIntoView({block:'start',behavior:'instant'}))
      if (fw==='ow24') await p.evaluate(()=>window.scrollBy(0,-56))
      await sleep(170)
      await p.screenshot({path:name+'-page.png',animations:'disabled',mask:[p.locator('#pg-api-uuid:visible'),p.locator('input[type=password]:visible')]})
    }
   }
  }
  next=null
  await p.waitForFunction(()=>!document.querySelector('#proxy-guard-status').textContent.includes('PassWall · S'),null,{timeout:12500})
  mark('live-return',await box.evaluate(b=>[b.className,b.querySelectorAll('.pg-status-row').length]))
  mark('complete',true)
 }catch(e){mark('error.capture',String(e).slice(0,450));console.error(String(e).slice(0,450));process.exitCode=2}
 finally{await browser.close()}
})()


}
Promise.all([runDevice('desktop'),runDevice('phone')]).catch(e=>{console.error(e.message.slice(0,170));process.exitCode=1})
