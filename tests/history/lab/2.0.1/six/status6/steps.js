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
