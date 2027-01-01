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

 // Documentation display clock. Do not change the guest, RPC data, scheduler, logs or real wall clock.
 await p.addInitScript(()=>{
   const original=Date.prototype.toLocaleString
   const fmt=new Intl.DateTimeFormat(undefined,{year:'numeric',month:'numeric',day:'numeric',hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'})
   Date.prototype.toLocaleString=function(...args){
     if(!args.length && new Error().stack.includes('formatTime')){
        const shown=new Date(this.getTime())
        shown.setHours(0,0,0,0)
        return fmt.format(shown)
     }
     return original.apply(this,args)
   }
 })
 p.on('pageerror',e=>mark('js-error',e.message.includes('uci/get')&&e.message.includes('-32002')?'login-uci-denied':e.name))
 p.on('response',r=>{if(r.status()>=400)mark('http',r.status(),undefined,new URL(r.url()).pathname.slice(0,138))})
 p.on('response',async r=>{
   if(!r.url().includes('ubus')||r.status()!==200||r.request().method()!=='POST')return
   try{
     const raw=await r.json()
     for(const entry of Array.isArray(raw)?raw:[raw]){
      const o=entry?.result?.[1]
      if(!o?.enforcement||!o?.mode||!o?.check_mode)continue
      const state={enabled:o.enabled,mode:o.mode,phase:o.phase,enforcement:o.enforcement,stale:o.stale,method:o.check_mode,latest:o.last_probe_ok,version:o.version,revision:o.package_release}
      latest.set(lang,state)
      mark('state.'+lang,state)
     }
   }catch{}
 })
 p.on('dialog',async d=>{mark('prompt',d.type());await d.dismiss()})
 await p.goto(root,{waitUntil:'domcontentloaded',timeout:45000})
 const login=p.locator('input[name=luci_username]')
 await p.locator('input[name=luci_username],#maincontent .cbi-map,#view .cbi-section, #maincontent .cbi-section').first().waitFor({state:'visible',timeout:16000}).catch(()=>{})
 if(await login.isVisible()){
  await login.fill('root')
  await p.locator('input[name=luci_password]').fill(fs.readFileSync('/mnt/qa/lab-login','utf8'))
  await Promise.all([p.waitForNavigation({waitUntil:'domcontentloaded',timeout:32000}),p.locator('input[name=luci_password]').press('Enter')])
  await p.waitForLoadState('domcontentloaded');await sleep(900)
 }
 await p.goto(url,{waitUntil:'domcontentloaded'})
 await p.locator('#proxy-guard-status').waitFor({state:'attached',timeout:45000})
 await sleep(1650)
 mark('land-'+lang,[await p.locator('html').getAttribute('lang'),await p.title()])
}
const latest=new Map(),expected=require('./labels.json')
async function capture(locale){
 const lang=locale.split('-')[0], L=expected[lang]
 await openPage(locale,1240)
 await p.evaluate(()=>document.fonts.ready)
 await p.locator('.cbi-tabmenu li[data-tab=general] a').first().click()
 await sleep(400)
 for(const id of ['pg-check-details','pg-recovery-history']){
  const d=p.locator('#'+id)
  if(!await d.evaluate(n=>n.open))await d.locator('summary').click()
 }
 await p.mouse.move(4,75)
 await p.evaluate(()=>window.scrollTo({left:0,top:0,behavior:'instant'}))
 await sleep(1200)
 for(let i=0;i<15;i++){
  if((await p.locator('#pg-access-state').innerText()).trim()===L['261']&&latest.get(locale)?.enforcement==='allowing')break
  await sleep(750)
 }
 const state=latest.get(locale)
 const data=await p.evaluate(L=>{
  const root=document.documentElement,body=document.body.innerText
  const page=document.querySelector('.pg-guard'),tool=document.querySelector('#pg-tools .pg-tools-row')
  const labels=Object.fromEntries(Object.entries(L).map(([k,txt])=>[k,body.includes(txt)]))
  const hits=page.querySelector('#pg-access-state')?.innerText?.trim()
  const field=k=>document.getElementById('cbi-proxy_guard-main-'+k)
  const mode=field('mode')?.querySelector('select')
  const zones=['#proxy-guard-status','#pg-tools','#pg-check-details','#pg-recovery-history','.pg-log-actions','.cbi-page-actions']
  const safe=!/(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[A-Za-z0-9_+\/=-]{30,}|Bearer\s+\S+|Authorization\s*[=:]|(?:password|token|secret|key)\s*[:=]\s*\S+|(?:192\.168\.|10\.(?:77|88)\.|fd(?:77|88):))/i.test(body)
  return {lang:root.lang,dir:getComputedStyle(page).direction,heading:hits,menu:document.querySelector('header')?.innerText?.trim()?.split('\n').slice(0,12),
    safe,labels,mode:mode?.value,modeTitle:mode?.selectedOptions[0]?.textContent?.trim(),checked:!!field('enabled')?.querySelector('input[type=checkbox]:checked'),
    tab:document.querySelector('.cbi-tabmenu li.cbi-tab,.cbi-tabmenu li.active')?.dataset.tab,
    areas:zones.map(s=>!!document.querySelector(s)?.offsetWidth),
    details:[...page.querySelectorAll('#pg-check-details,#pg-recovery-history')].map(n=>n.open),
    uiVersion:page.querySelector('.pg-log-actions p:last-child')?.innerText.trim(),
    view:[innerWidth,root.scrollWidth,root.scrollHeight],rows:tool.querySelectorAll('.cbi-button').length,
    toolsOver:tool.scrollWidth-tool.clientWidth,modal:!!document.querySelector('body.modal-overlay-active'),
    overflow:[...tool.querySelectorAll('.cbi-button')].filter(b=>b.scrollWidth>b.clientWidth||b.scrollHeight>b.clientHeight).length}
 },L)
 const noWarning=await p.getByText('No password set!',{exact:true}).count()===0
 const conditions={noWarning,redacted:data.safe,revision:data.uiVersion==='2.1.0 (r8)',translated:Object.values(data.labels).every(Boolean),
  fresh:state?.enforcement==='allowing'&&state?.mode==='guard'&&!state.stale&&state.method==='web',
  allowed:data.heading===L['261'],active:data.mode==='guard'&&data.modeTitle===L['922']&&data.checked,
  basic:data.tab==='general',layout:data.view[0]===1240&&data.view[1]===1240&&data.rows===7&&data.toolsOver===0&&data.overflow===0,
  sections:data.areas.every(Boolean)&&data.details.join(',')==='true,true'&&!data.modal,
  direction:data.dir===(lang==='fa'?'rtl':'ltr')}
 mark('capture.'+lang,{data,conditions,state})
 if(!data.safe)throw new Error('privacy')

 const clock=await p.evaluate(()=>{
   const body=document.querySelector('.pg-guard').innerText.replace(/[۰-۹]/g,c=>String(c.charCodeAt(0)-1776)).replace(/[٠-٩]/g,c=>String(c.charCodeAt(0)-1632))
   return {times:body.match(/\d{1,2}:\d\d:\d\d/g)||[],offset:body.includes('UTC+08:00'),date:body.match(/\d{1,4}\/\d{1,2}\/\d{1,4}|\d{1,2}\.\d{1,2}\.\d{4}/g)||[]}
 })
 mark('clock.'+lang,clock)
 mark('midnight.'+lang,clock.times.filter(t=>t!=='00:00:00').join(',')==='04:00:00,04:30:00'&&clock.offset&&clock.times.length>=6,true)
 await p.screenshot({path:'overview-'+lang+'.png',fullPage:true,timeout:30000})
 mark('ready.'+lang,Object.entries(conditions).filter(([k,v])=>!v).map(([k,v])=>k),[])
}
;(async()=>{
 browser=await chromium.launch({executablePath:process.env.PG_CHROMIUM,headless:true,args:['--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--disable-component-update','--disable-sync']})
 mark('versions',[browser.version(),require('playwright/package.json').version])
 for(const lang of ['en-US','zh-CN','ja-JP','ru-RU','fa-IR']){
  try{await capture(lang)}catch(e){mark('failed.'+lang,e.name+': '+(e.message==='privacy'?'privacy':'step '+e.stack?.split('\n').find(l=>l.includes('check.cjs'))?.trim()),'none')}
 }
 mark('complete',events.filter(e=>e.id.startsWith('ready.')).length===5,true)
 await browser.close()
})().catch(async e=>{mark('driver-error',e.name);await browser?.close();process.exitCode=2})
