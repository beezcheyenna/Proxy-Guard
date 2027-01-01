if (typeof process === 'undefined' || process.env.PG_HISTORY !== 'disconnected') throw new Error('Isolated historical fixture required');
let action=process.argv[3]||'',failedOnce=false,heldOnce=false,delayNext='',freeReply=null,delivered=false,numSetup=0,trace=[]
const simpleState=async()=>p.locator('#pg-access-state').innerText({timeout:3000}).catch(()=>'(missing)')
async function register7(){
 const originalPage=p
 if(!scene.startsWith('ui-r7'))return
 await p.route(url=>url.pathname.includes('ubus'),async route=>{
  const q=route.request(),start=Date.now()
  let requests=[]
  try{let obj=q.postDataJSON();requests=Array.isArray(obj)?obj:[obj]}catch{}
  const methods=requests.filter(v=>v?.params?.[1]==='proxy_guard').map(v=>v.params[2])
  if(!methods.length)return route.continue()
  if(methods.includes('setup_info')&&numSetup<3)mark('route.setup',numSetup)
  if(methods.includes('setup_info')){
   numSetup++
   if(action.includes('retry')&&!failedOnce){failedOnce=true;mark('inject.setup_info.unavailable',true);return route.abort('failed')}
  }
  if(p===originalPage&&delayNext&&methods.includes(delayNext)&&!heldOnce){
   const late=delayNext;delayNext='';heldOnce=true
   try{
    const reply=await route.fetch({timeout:12000,maxRedirects:0})
    const obj=await reply.json(),body=(Array.isArray(obj)?obj[0]:obj)?.result?.[1]
    mark('delay.begin',[late,body?.mode,body?.enabled,body?.enforcement,body?.transaction?.phase])
    await Promise.race([new Promise(res=>{freeReply=res}),sleep(10500)])
    await route.fulfill({response:reply});delivered=true;mark('delay.released',[late,Date.now()-start])
    return
   }catch(e){mark('delay.fault',e.name);return route.abort().catch(()=>{})}
  }
  await route.continue()
 })
 p.on('response',async r=>{
  if(!r.url().includes('ubus')||r.request().method()!=='POST')return
  try{
   const req=r.request().postDataJSON(),requests=Array.isArray(req)?req:[req],obj=await r.json(),data=Array.isArray(obj)?obj:[obj]
   for (const q of requests){
    if(q.params?.[1]!=='proxy_guard')continue
    const method=q.params?.[2],res=data.find(v=>v?.id===q.id),v=res?.result?.[1],tx=v?.transaction
    const event={at:Date.now(),method,page:p===originalPage?'front':'other',http:r.status(),rc:res?.result?.[0],ok:v?.ok,enabled:v?.enabled,active:v?.active_enabled,mode:v?.mode,state:v?.enforcement,phase:v?.phase,tx:tx?.phase,verify:tx?.verification,last:v?.last_result?.phase,reason:v?.last_result?.reason,udp:v?.udp?.ok,age:r.request().timing().responseEnd}
    trace.push(event);fs.appendFileSync('replies7.jsonl',JSON.stringify(event)+'\n')
   }
  }catch(e){}
 })
}
async function wait7(test,ms=16000){
 for(let end=Date.now()+ms;Date.now()<end;){if(await test())return true;await sleep(180)}
 return false
}
async function visibleSetup(){return await p.locator('.pg-setup-wizard:visible').count()>0}
async function stableForm(){
 await openPage()
 mark('ui.snapshot',(await inspect()).tabs)
 const popup=await wait7(visibleSetup,15000)
 mark('wizard.appears',popup,true)
 if(popup)await later()
 await tab('general')
}
async function settle7(label){await sleep(1200);mark(label+'.state',[await simpleState(),await field('enabled').isChecked(),await field('mode').inputValue(),await field('socks_port').inputValue()]);await screen(label)}

