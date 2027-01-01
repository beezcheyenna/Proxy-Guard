'use strict';
if (typeof process === 'undefined' || process.env.PG_HISTORY !== 'disconnected') throw new Error('Isolated historical fixture required');
const fs=require('fs'),{chromium}=require('playwright')
const root='http://10.77.0.1/cgi-bin/luci/',url=root+'admin/services/proxy-guard'
const scene=process.argv[2],events=[], sleep=ms=>new Promise(r=>setTimeout(r,ms))
let browser,p,ctx
function mark(id,value,expected,detail){
 const row={t:new Date().toISOString(),id,value,expected,detail}
 if(expected!==undefined)row.result=JSON.stringify(value)===JSON.stringify(expected)?'match':'review'
 events.push(row);fs.appendFileSync('ui.jsonl',JSON.stringify(row)+'\n')
}
async function screen(name){await p.screenshot({path:name+'.png',fullPage:true,timeout:14000})}
async function openPage(lang='en-US',width=1440){
 if(ctx)await ctx.close()
 ctx=await browser.newContext({locale:lang,extraHTTPHeaders:{'Accept-Language':lang+','+lang.split('-')[0]},viewport:{width,height:940},ignoreHTTPSErrors:true})
 p=await ctx.newPage();p.setDefaultTimeout(11000)
 p.on('pageerror',e=>mark('js-error',e.message.slice(0,220),undefined,new URL(p.url()).pathname))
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
 await sleep(2200)
 mark('build',await p.locator('.pg-log-actions p[dir=ltr]').innerText(),'2.0.1 (r2)');mark('land-'+lang,[await p.locator('html').getAttribute('lang'),await p.title()])
}
async function signal(action,name){
 const tmp='/tmp/qa-request'
 fs.writeFileSync(tmp+'.new',action+' '+name+'\n')
 fs.renameSync(tmp+'.new',tmp)
 for(let step=0;step<480;step++){
  if(!fs.existsSync(tmp))return
  await sleep(220)
 }
 throw Error('no response: '+name)
}
 
async function observeExit(){
 p.on('response',async r=>{
  if(!r.url().includes('ubus')||r.request().method()!=='POST'||r.status()!==200)return
  try {
   const result=await r.json()
   for(const entry of (Array.isArray(result)?result:[result])){
    const s=entry.result?.[1]
    if (s?.exit_check?.enabled)mark('rpc.exit',{outcome:s.exit_check.outcome??null,enabled:s.exit_check.enabled,time:s.heartbeat?.checked_at})
   }
  } catch {}
 })
}
async function run(){
 await openPage('zh-CN')
 await observeExit()
 const exitRow=p.locator('#proxy-guard-status .pg-status-row').filter({has:p.locator('strong',{hasText:'检测到的代理出口'})}).locator('span').first()
 const zhLogs=p.locator('.pg-guard pre').first()
 const next='等待校验代理出口 IPv4'
 const old='等待首次校验出口 IPv4'
 const read=()=>exitRow.innerText({timeout:11000})
 const shot=name=>p.locator('#proxy-guard-status').screenshot({path:name+'.png'})
 const wait=async (fn,limit)=>{
  let prev=null,last=''
  const start=Date.now()
  while(Date.now()<start+limit){
   last=await read()
   if(prev!==last){mark('seen.exit',last);prev=last}
   if(fn(last))return last
   await sleep(205)
  }
  return last
 }
 const matched=v=>v.startsWith('通过')&&v.includes('9.9.9.9')
 const start=await wait(matched,22000)
 mark('exit.initial',matched(start),true,start)
 await shot('exit-first-match')
 await signal('read','initial')
 await signal('change','wrong-exit')
 const retry=await wait(v=>v.includes(next)||v.includes(old),48000)
 mark('exit.retry',retry,next)
 await shot('exit-retry')
 await signal('read','retry')
 const mismatchLog=await zhLogs.innerText()
 mark('exit.log',mismatchLog.split('\n').filter(x=>x.includes('IPv4')).slice(-8))
 await zhLogs.evaluate(e=>e.scrollTop=e.scrollHeight)
 await zhLogs.screenshot({path:'exit-events.png'})
 await signal('change','ok')
 const again=await wait(matched,68000)
 mark('exit.recovered',matched(again),true,again)
 mark('exit.neverFirst',events.filter(e=>e.id==='seen.exit'&&e.value.includes(old)).length,0)
 mark('exit.noOutcome',events.some(e=>e.id==='rpc.exit'&&e.value.enabled&&e.value.outcome===null),true)
 await shot('exit-match-after')
 await signal('timer','daily')
 await openPage('fa-IR')
 await p.waitForFunction(()=>Array.from(document.querySelectorAll('#proxy-guard-status .pg-status-row span')).some(e=>/\d\d:\d\d:\d\d–\d\d:\d\d:\d\d \(UTC\+08:00\)/.test(e.textContent)),undefined,{timeout:35000})
 const heading=await p.locator('#proxy-guard-status .pg-status-row span').filter({hasText:/\d\d:\d\d:\d\d–\d\d:\d\d:\d\d \(UTC\+08:00\)/}).first().textContent()
 const interval=heading.match(/\d\d:\d\d:\d\d–\d\d:\d\d:\d\d \(UTC\+08:00\)/)?.[0]
 mark('fa.heading',heading)
 if(!interval)throw Error('no time interval')
 const logs=p.locator('.pg-guard pre').first()
 await p.waitForFunction(range=>document.querySelector('.pg-guard pre')?.textContent?.includes(range),interval,{timeout:115000})
 await signal('read','scheduled')
 const raw=await logs.textContent()
 mark('fa.logLine',raw.split('\n').filter(s=>s.includes(interval)))
 await p.evaluate(()=>document.fonts.ready)
 for(const [which,el] of [['panel',p.locator('#proxy-guard-status .pg-status-row span').filter({hasText:interval}).first()],['log',logs]]){
   if(which==='log')await el.evaluate(e=>e.scrollTop=e.scrollHeight)
   const geometry=await el.evaluate((node,interval)=>{
    const complete='\u2066'+interval+'\u2069'
    const raw=node.textContent, tokens=interval.match(/\d\d:\d\d:\d\d|UTC\+\d\d:\d\d/g)
    const walker=document.createTreeWalker(node,NodeFilter.SHOW_TEXT)
    let target
    while(target=walker.nextNode()){if(target.nodeValue.includes(interval))break}
    if(!target)throw Error('missing timestamp')
    const index=target.nodeValue.indexOf(interval)
    const rects=tokens.map(tok=>{
      const r=document.createRange()
      const first=target.nodeValue.indexOf(tok,index)
      r.setStart(target,first);r.setEnd(target,first+tok.length)
      const {left,right,top,bottom}=r.getBoundingClientRect()
      return {token:tok,left,right,top,bottom}
    })
    return {isolated:raw.includes(complete),dir:getComputedStyle(node).direction,rects,
      order:rects.every((r,i)=>r.right>r.left&&(!i||(rects[i-1].right<r.left&&Math.abs(rects[i-1].top-r.top)<1)))}
   },interval)
   mark('fa.'+which+'.geometry',geometry)
   mark('fa.'+which+'.layout',[geometry.isolated,geometry.dir,geometry.order],[true,'rtl',true])
   if(which==='log')await logs.screenshot({path:'fa-logs.png'})
   else await shot('fa-panel')
 }
 mark('fa.sameOrder',interval)
}

;(async()=>{
 browser=await chromium.launch({executablePath:process.env.PG_CHROMIUM,headless:true,args:['--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--disable-component-update','--disable-sync']})
 mark('browser',browser.version())
 try{
  await run()
  mark('complete',true)
 }catch(e){
  mark('driver-error',String(e).slice(0,450));console.error(e.stack?.slice(0,680));process.exitCode=2
 }finally{await browser.close()}
})()
