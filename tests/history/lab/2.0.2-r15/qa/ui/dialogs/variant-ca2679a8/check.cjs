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
let mobile=false,width,height
const target=process.argv[3],issues=[]
const dlg=()=>p.locator('body.modal-overlay-active .modal').last()
const actions=()=>dlg().locator('.pg-dialog-actions button')
const tool=i=>p.locator('.pg-tools-row .cbi-button').nth(i)
const click=async b=>mobile?b.tap({timeout:5000}):b.click({timeout:5000})
async function shot(name,loc,kind='modal'){
 const id=target+'-'+width+'-'+name
 await p.mouse.move(width-2,height-2)
 await p.evaluate(()=>document.fonts.ready)
 await sleep(210)
 const meta=await loc.evaluate((root,kind)=>{
  const rect=e=>{const b=e.getBoundingClientRect();return ['x','y','width','height','right','bottom'].map(n=>Math.round(b[n]*100)/100)}
  const vis=e=>e.getBoundingClientRect().width&&getComputedStyle(e).visibility==='visible'
  const src=[...root.querySelectorAll('button,.cbi-button,summary,textarea,pre,h2,h3,h4,p')].filter(vis)
  const vals=src.map(e=>({tag:e.tagName,name:e.id||((e.tagName==='BUTTON'||e.tagName==='A')?e.innerText.slice(0,60):e.className),r:rect(e),overflow:[e.scrollWidth-e.clientWidth,e.scrollHeight-e.clientHeight],line:getComputedStyle(e).lineHeight}))
  return {dims:[innerWidth,innerHeight,document.documentElement.scrollWidth],rect:rect(root),kind,items:vals}
 },kind)
 await auditFlat(id)
 mark('geometry.'+id,meta)
 const safe=async()=>{if(await p.evaluate(()=>[document.body.innerText,...[...document.querySelectorAll('textarea,input')].filter(e=>e.getBoundingClientRect().width).map(e=>e.value)].some(t=>/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}/i.test(t))))throw Error('UUID blocked')}
 await safe()
 const options={animations:'disabled',timeout:7500,mask:[p.locator('#pg-api-uuid:visible')]}
 await p.screenshot({...options,path:id+'-page.png'})
 if(kind==='modal'&&meta.rect[5]>height-12){
  await actions().last().evaluate(e=>e.scrollIntoView({block:'end',behavior:'instant'})).catch(()=>{})
  await sleep(150);await p.screenshot({...options,path:id+'-bottom.png'})
 }
 try{
  await p.setViewportSize({width,height:kind==='modal'?2200:2700})
  await p.evaluate(()=>{for(const el of document.querySelectorAll('body,.modal-overlay,.modal,#modal_overlay,.main-right,#maincontent'))el.scrollTop=0;window.scrollTo(0,0)})
  await sleep(300);await safe()
  if(kind==='modal')await loc.screenshot({...options,path:id+'-dialog.png'})
  else if(kind==='tools')await loc.evaluate(e=>e.scrollIntoView({block:'start',behavior:'instant'})).then(async()=>{await p.screenshot({...options,path:id+'-full.png'})})
  else await p.screenshot({...options,path:id+'-full.png'})
 }finally{await p.setViewportSize({width,height});await sleep(180)}
}
async function closeAt(index){
 await click(actions().nth(index))
 await p.waitForFunction(()=>!document.body.classList.contains('modal-overlay-active'),null,{timeout:3300})
 await sleep(480)
}
async function act(name,fn){
 try{await fn();mark('pass.'+width+'-'+name,true)}
 catch(e){
  issues.push(width+'-'+name)
  mark('error.'+width+'-'+name,String(e).replace(/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}/gi,'[redacted]').slice(0,200))
  if(await dlg().count())await closeAt(name==='report'||name==='proxy'||name==='preflight'?-1:0).catch(()=>{})
 }
}
async function start(touch){
 mobile=touch;width=touch?390:1440;height=touch?844:1000
 await openPage('zh-CN',width);await p.setViewportSize({width,height})
 await wizard().waitFor({state:'visible'});await sleep(300)
 mark('revision',await p.locator('.pg-log-actions p[dir=ltr]').innerText(),'2.0.2 (r15)')
 await click(wizard().locator('.pg-setup-footer button').first());await sleep(800)
 await act('tools',async()=>{
  for(const key of ['pg-check-details','pg-recovery-history'])await click(p.locator('#'+key+' summary'))
  await p.locator('#pg-tools').evaluate(e=>e.scrollIntoView({block:'start',behavior:'instant'}));await sleep(250)
  await shot('tools',p.locator('#view'),'tools')
 })
 for(const [i,key] of [[2,'previous'],[3,'defaults'],[4,'preflight'],[5,'proxy'],[6,'report'],[7,'clear']]){
  await act(key,async()=>{
   await click(i===7?p.locator('.pg-log-actions button'):tool(i))
   await actions().first().waitFor({state:'visible',timeout:11000})
   await sleep(i===4?2100:i===5?2800:450)
   await shot(key,dlg())
   if(i===5){
    await click(dlg().locator('[aria-controls="pg-run-diagnostics"]'))
    await sleep(3500)
    await shot('official',dlg())
   }
   await closeAt(i>=4&&i<=6?-1:0)
  })
 }
 await act('previous-empty',async()=>{
  await click(tool(2));await actions().last().waitFor({state:'visible'});await sleep(380);await click(actions().last())
  await sleep(1800)
  if(await dlg().count()){await shot('previous-result',dlg());await click(dlg().locator('button').last());await sleep(600)}
  else{await p.evaluate(()=>{window.scrollTo(0,0);for(const e of document.querySelectorAll('.main-right,#maincontent'))e.scrollTop=0});await shot('previous-result',p.locator('#view'),'overview')}
 })
 await act('open-raw',async()=>{
  await click(tool(1))
  await p.locator('#pg-raw-editor').waitFor({state:'visible',timeout:15000})
  await sleep(800)
 })
 if(!await p.locator('#pg-raw-editor').isVisible())return
 const raw=()=>p.locator('#view')
 const row=()=>p.locator('.pg-guard .cbi-page-actions button')
 const footer=async()=>{await row().first().evaluate(e=>e.scrollIntoView({block:'center',behavior:'instant'}));await sleep(230)}
 await act('raw',async()=>{await shot('raw',raw(),'raw')})
 await act('validation',async()=>{await click(row().nth(0));await sleep(1450);await footer();await shot('validation',raw(),'raw')})
 await act('template',async()=>{await click(row().nth(1));await actions().first().waitFor({state:'visible'});await sleep(380);await shot('template',dlg());await closeAt(0)})
 await act('invalid',async()=>{
  await p.locator('#pg-raw-editor').fill("config proxy_guard 'main'\n  option enabled '1")
  await click(row().nth(0));await sleep(1400)
  await p.evaluate(()=>{window.scrollTo(0,0);for(const e of document.querySelectorAll('.main-right,#maincontent'))e.scrollTop=0})
  await shot('invalid',raw(),'raw')
 })
}
;(async()=>{
 browser=await chromium.launch({executablePath:process.env.PG_CHROMIUM,headless:true,args:['--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--disable-component-update','--disable-sync']})
 mark('browser',browser.version())
 try{for(const t of [false,true])await act('context-'+t,()=>start(t));mark('complete',true);mark('issues',issues,[]);console.log(JSON.stringify(issues))}
 finally{await browser.close()}
})()


async function auditFlat(id) {
 const effects=await p.evaluate(()=>{
   const out={},align=[]
   for(const el of document.querySelectorAll('#view>.pg-guard *,#view>.pg-guard~.cbi-page-actions *,#modal_overlay .modal:has(.pg-guard) *')) {
     if(!el.offsetHeight||!el.offsetWidth) continue
     const s=getComputedStyle(el)
     if(s.visibility!=='visible') continue
     if(s.boxShadow!=='none'||s.textShadow!=='none'||s.backgroundImage.includes('gradient'))out[el.tagName+'.'+el.className]=[s.boxShadow,s.textShadow,s.backgroundImage.slice(0,75)]
     if(!el.matches('.cbi-value-title')) continue
     const input=el.parentNode.querySelector('.cbi-value-field :is(input:not([type=hidden]),select,.cbi-dropdown,.cbi-dynlist .item,.pg-credentials)')
     if(!input||!input.offsetWidth) continue
     const rect=input.getBoundingClientRect(),label=el.getBoundingClientRect()
     if(Math.min(rect.bottom,label.bottom)>Math.max(rect.top,label.top)){
      align.push([el.parentNode.dataset.name,Math.round((label.top+label.height/2-rect.top-rect.height/2)*100)/100,label.height,rect.height])
     }
   }
   return {out,align}
 })
 fs.appendFileSync('effects.jsonl',JSON.stringify({id,...effects})+'\n')


 const result=await p.evaluate(()=>{
   const vis=n=>n.getClientRects().length && getComputedStyle(n).visibility!=='hidden'
   const r=n=>n.getBoundingClientRect()
   const css=n=>getComputedStyle(n)
   const mid=n=>r(n).top+r(n).height/2
   const round=x=>+x.toFixed(2)
   const group=sel=>[...document.querySelectorAll(sel)].filter(vis)
   const dlg=document.querySelector('#modal_overlay .modal .pg-guard')
   const q=dlg&&vis(dlg)?'#modal_overlay .modal .pg-guard':'#view > .pg-guard'
   const items=group(q+' :is(.pg-setup-field,.pg-setup-toggle,.pg-setup-review tr)')
   const opts=items.map(n=>{
     const text=n.querySelector(':scope > label > span,:scope > label:not(.cbi-checkbox),:scope > th')
     const control=n.querySelector('input,select,td')
     const note=n.querySelector(':scope > .cbi-value-description')
     const style=css(n.tagName==='TR'?text:n)
     const stack=n.matches('.pg-setup-field')&&innerWidth<=560
     const edge=e=>css(n).direction==='rtl'?r(e).right:r(e).left
     return [n.className||n.tagName,style.borderTopWidth,round(parseFloat(style.paddingTop)),round(parseFloat(style.paddingBottom)),
      stack?null:round(mid(control)-mid(text)),note?round(edge(note)-edge(text)):null,round(r(n).height),
      control.id||control.tagName,stack?round(r(control).top-r(text).bottom):null]
   })
   const btns=group(q+' :is(button.cbi-button,a.cbi-button,.pg-scope-row button)'+(q.startsWith('#view')?', #view>.cbi-page-actions button.cbi-button':''))
   const buttons=btns.filter(n=>!n.querySelector('button')).map(n=>{
     const txt=document.createRange()
     txt.selectNodeContents(n)
     const b=txt.getBoundingClientRect(),s=css(n)
     return [n.className,n.textContent.trim().slice(0,15),round(b.height?b.top+b.height/2-mid(n):0),s.boxShadow,s.textShadow,s.backgroundImage.slice(0,12),
       n.scrollWidth-n.clientWidth,n.scrollHeight-n.clientHeight,round(r(n).height),s.color,s.backgroundColor]
   })
   const raised=group(q+' :is(h2,h3,h4,.cbi-section,.cbi-section-node,.cbi-tabmenu,.cbi-tabmenu a,.alert-message,.cbi-page-actions),#modal_overlay .modal:has(.pg-guard)').filter(n=>css(n).boxShadow!=='none'||css(n).textShadow!=='none').map(n=>[n.className,css(n).boxShadow,css(n).textShadow])
   return {width:innerWidth,opts,buttons,raised}
 })
 fs.appendFileSync('flat.jsonl',JSON.stringify({id,...result})+'\n')
}
