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

const target=process.argv[3]
const checkAlignment=require('vm').runInThisContext(fs.readFileSync('/mnt/qa/ui/native_browser_wizard_alignment.js','utf8'))
const widths=[[1440,1000],[390,844],[320,740],[768,1024],[601,925],[600,925],[561,925],[560,925],[465,870]]
const checks=[]
function verify(id,pass,value){
 mark('check-'+id,pass,true,value)
 if(!pass)checks.push(id)
}
async function report(stage,tag){
 const scope=stage==='scope'
 const id=target+'-'+stage+'-'+tag
 if(!scope)try{mark('align-'+id,await checkAlignment(p))}catch(err){verify('alignment-'+id,false,err.message)}
 const r=await p.evaluate(scope=>{
  const root=scope?document.querySelector('[data-tab-title][data-tab="scope"]'):document.querySelector('.pg-setup-wizard')
  const rect=e=>{const b=e.getBoundingClientRect();return ['left','top','width','height','right'].map(k=>Math.round(b[k]*100)/100)}
  const visible=e=>e.getBoundingClientRect().width>0
  const rows=[...root.querySelectorAll(scope?'.cbi-dynlist>.item,.cbi-dynlist>.add-item':'.pg-setup-field>input,.pg-setup-field>select,.pg-scope-row')].filter(visible).map(e=>{
    const item=e.classList.contains('item')
    const field=e.querySelector('input:not([type=hidden]),span')||e
    const key=scope?e.closest('.cbi-value').dataset.name:field.id
    const button=e.querySelector('button,.cbi-button-add')
    const css=getComputedStyle(field)
    const after=item?getComputedStyle(e,'::after'):null
    return {key,cls:e.className,box:rect(e),field:rect(field),button:button?rect(button):null,remove:after?[after.width,after.height,after.right,after.top,after.margin]:null,br:css.borderRadius,clip:field.scrollWidth>field.clientWidth+1,fs:css.fontSize}
  })
  return {over:document.documentElement.scrollWidth-innerWidth,innerWidth,innerHeight,root:rect(root),rows}
 },scope)
 fs.appendFileSync('geometry.jsonl',JSON.stringify({id,...r})+'\n')
 const spread=i=>Math.max(...r.rows.map(x=>x.box[i]))-Math.min(...r.rows.map(x=>x.box[i]))
 if(r.rows.length){
  verify('alignment-'+id,spread(0)<=1&&spread(4)<=1&&r.rows.every(row=>Math.abs(row.field[3]-42)<1&&(!row.button||(Math.abs(row.button[4]-row.box[4])<1&&row.button[3]===42)))&&r.over<=1)
 }
 verify('count-'+id,r.rows.length>=({scope:7,2:3,3:6,custom:8}[stage]||0))
 console.log(id,r.over,r.rows.map(x=>[x.key,x.box[2],x.field[3]]))
}
async function capture(stage,views=widths){
 for(const [width,height] of views){
  await p.setViewportSize({width,height})
  await p.mouse.move(width-4,Math.floor(height*0.6))
  await p.evaluate(async()=>{await document.fonts.ready;for(const x of document.querySelectorAll('.modal,.modal-overlay,#modal_overlay'))x.scrollTop=0;window.scrollTo(0,0)})
  await sleep(240)
  const name=(mobile?'touch-':'')+width,id=target+'-'+stage+'-'+name
  await auditFlat(id)
 await report(stage,name)
  if(![1440,390,320].includes(width)&&!(stage==='scope'&&[560,561,600,601].includes(width)))continue
  if(stage==='scope'){
   const scope=p.locator('[data-tab-title][data-tab="scope"]')
   await scope.evaluate(e=>e.scrollIntoView({block:'start',behavior:'instant'}))
   await sleep(230)
   await p.screenshot({path:id+'-page.png',animations:'disabled'})
   await p.setViewportSize({width,height:2700}); await sleep(180); await scope.screenshot({path:id+'-panel.png',animations:'disabled'});await p.setViewportSize({width,height});await sleep(180)
   await p.locator('#cbi-proxy_guard-main-dns_ports').evaluate(e=>e.scrollIntoView({block:'end',behavior:'instant'}))
   await sleep(150)
   await p.screenshot({path:id+'-bottom.png',animations:'disabled'})
  }else{
   await p.screenshot({path:id+'-page.png',animations:'disabled'})
   const footer=wizard().locator('.pg-setup-footer')
   if(await footer.evaluate(x=>x.getBoundingClientRect().bottom>innerHeight || (x.closest('.modal')&&x.getBoundingClientRect().bottom>x.closest('.modal').getBoundingClientRect().bottom))){
    await footer.evaluate(x=>x.scrollIntoView({block:'end',behavior:'instant'}));await sleep(180)
    await p.screenshot({path:id+'-bottom.png',animations:'disabled'})
   }
   await p.setViewportSize({width,height:2450})
   await p.evaluate(()=>{for(const x of document.querySelectorAll('.modal,.modal-overlay,#modal_overlay'))x.scrollTop=0;window.scrollTo(0,0)})
   await sleep(190)
   const m=p.locator('.modal').filter({has:p.locator('.pg-setup-wizard')}).last()
   await m.screenshot({path:id+'-dialog.png',animations:'disabled',timeout:6500})
  }
 }
 await p.setViewportSize({width:mobile?390:1440,height:mobile?844:1000});await sleep(200)
}
async function forward(index,selector){
 const btn=wizard().locator('.pg-setup-footer button').last()
 console.log(index,await btn.innerText())
 await btn.click()
 await p.locator(selector).waitFor({state:'attached',timeout:16000})
 await sleep(530)
}
let mobile=false
async function start(useTouch){
 mobile=useTouch
 const views=mobile?[[390,844]]:widths
 await openPage('zh-CN',mobile?390:1440)
 await wizard().waitFor({state:'visible'})
 mark('revision',await p.locator('.pg-log-actions p[dir=ltr]').innerText(),'2.0.2 (r17)')
 mark('theme',await p.evaluate(()=>[...document.querySelectorAll('link[rel=stylesheet]')].map(l=>new URL(l.href).pathname)))
 mark('touch',await p.evaluate(()=>[navigator.maxTouchPoints,window.innerWidth]))
 await capture(1,views)
 const first=wizard().locator('.pg-setup-toggle input').first()
 if(!(await first.isChecked()))await first.evaluate(e=>e.closest('label').click())
 await forward(1,'#pg-setup-mode')
 await capture(2,views)
 await p.locator('#pg-setup-mode').selectOption('monitor')
 await forward(2,'#pg-setup-ipv6-scope')
 await capture(3,views)
 const ipv6=p.locator('#pg-setup-ipv6-scope')
 const conf=p.locator('#pg-setup-ipv6-confirm')
 const click=async loc=>mobile?loc.tap():loc.click()
 const toggle=async loc=>click(loc.locator('..').locator('span').first())
 const group=key=>p.locator('#pg-setup-'+key).locator('../..')
 const editor=key=>group(key).locator('input').last()
 const add=key=>group(key).locator('.pg-scope-add')
 const remove=key=>group(key).locator('.pg-scope-remove').last()
 const next=wizard().locator('.pg-setup-footer button').last()
 await ipv6.selectOption('all')
 verify('all-locked',await p.locator('#pg-setup-sources6').evaluate(e=>e.readOnly&&e.value==='::/0'&&!e.parentElement.parentElement.querySelector('button')))
 await ipv6.selectOption('detected')
 verify('detect-locked',await p.locator('#pg-setup-sources6').evaluate(e=>e.readOnly&&!e.parentElement.parentElement.querySelector('button')))
 await ipv6.selectOption('custom')
 await p.locator('#pg-setup-sources6').fill('fd77:88::/64')
 if(await add('sources6').count())await click(add('sources6'))
 await toggle(conf)
 verify('ack-checked',await conf.isChecked())
 await editor('sources6').fill('fd77:89::1')
 await click(add('sources6'))
 verify('ack-cleared',!(await conf.isChecked()))
 await toggle(conf)
 await click(remove('sources6'))
 verify('ack-cleared-remove',!(await conf.isChecked()))
 await toggle(conf)
 await toggle(p.locator('#pg-setup-exit-check'))
 await p.locator('#pg-setup-expected').fill('203.0.113.9')
 await capture('custom',views)
 await toggle(p.locator('#pg-setup-exit-check'))
 await toggle(conf)
 await click(next)
 verify('ack-required',(await wizard().locator('.error').innerText()).includes('IPv6'))
 await toggle(conf)
 await editor('proxy_ports').fill('65536')
 await click(next)
 verify('bad-port',(await wizard().locator('.error').innerText()).includes('65535'))
 await editor('proxy_ports').fill('')
 await editor('proxy_ports').evaluate(el=>{
  const data=new DataTransfer();data.setData('text/plain','1111, 1112\r\n1113\n1111')
  el.dispatchEvent(new ClipboardEvent('paste',{clipboardData:data,cancelable:true,bubbles:true}))
 })
 verify('paste',JSON.stringify(await group('proxy_ports').locator('input').evaluateAll(es=>es.map(e=>e.value)))===JSON.stringify(['1070','1111','1112','1113','']))
 await click(remove('proxy_ports'))
 await editor('dns_ports').fill('5353')
 await forward(3,'.pg-setup-review')
 const review=await wizard().locator('.pg-setup-review').innerText()
 verify('summary',review.includes('5353')&&review.includes('1112')&&!review.includes('1113')&&review.includes('fd77:88::/64'),review)
 await capture(4,views)
 await wizard().locator('.pg-setup-footer button').nth(1).click()
 await sleep(400)
 verify('back',await group('dns_ports').locator('input').evaluateAll(es=>es.some(e=>e.value==='5353')))
 await wizard().locator('.pg-setup-footer button').first().click()
 await sleep(720)
 verify('dismissed',await p.evaluate(()=>!document.elementFromPoint(innerWidth/2,innerHeight/2)?.closest('.pg-setup-wizard,.modal')))
 await click(p.locator('.cbi-tabmenu li a').filter({hasText:'保护范围'}).first())
 await sleep(500)
 await capture('scope',views)
 const ports=p.locator('#cbi-proxy_guard-main-proxy_ports')
 const n=await ports.locator('.item').count()
 await ports.locator('.add-item input').fill('12345')
 await click(ports.locator('.cbi-button-add'))
 await sleep(350)
 verify('scope-add',await ports.locator('.item').count()===n+1)
 const item=ports.locator('.item').last()
 await item.scrollIntoViewIfNeeded()
 const b=await item.boundingBox()
 if(mobile)await p.touchscreen.tap(b.x+b.width-20,b.y+b.height/2)
 else await p.mouse.click(b.x+b.width-20,b.y+b.height/2)
 await sleep(500)
 verify('scope-remove',await ports.locator('.item').count()===n)
 if(!mobile){
  await ports.locator('.add-item input').fill('12346')
  await click(ports.locator('.cbi-button-add'))
  await sleep(350)
  await item.scrollIntoViewIfNeeded()
  const rect=await item.boundingBox()
  await p.mouse.click(rect.x+rect.width-36,rect.y+rect.height/2)
  await sleep(450)
  mark('left-edge',await ports.locator('.item').count()===n)
 }
}
;(async()=>{
 browser=await chromium.launch({executablePath:process.env.PG_CHROMIUM,headless:true,args:['--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--disable-component-update','--disable-sync']})
 mark('browser',browser.version())
 try{await start(false);await start(true);mark('complete',true);mark('failures',checks,[])}
 catch(e){console.error(e.stack?.slice(0,850));process.exitCode=2;if(p)await screen('failure').catch(()=>{})}
 finally{await browser.close()}
})()



async function auditFlat(id) {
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
