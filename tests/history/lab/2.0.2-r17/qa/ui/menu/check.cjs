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
async function test(lang,widths,touch){
 mobile=touch
 await openPage(lang,widths[0])
 await later()
 await p.locator('#pg-access-state').waitFor({state:'visible'})
 mark('meta',[lang,fw,await p.evaluate(()=>navigator.maxTouchPoints),await p.locator('.pg-log-actions p[dir=ltr]').innerText()])
 for(const w of widths){
  await p.setViewportSize({width:w,height:touch?844:1000})
  await measure(lang.split('-')[0]+'-'+w,[1440,390,320].includes(w))
 }
 if(lang==='zh-CN'){
  const width=widths[0]
  await p.setViewportSize({width,height:touch?844:1000})
  const split = p.locator('#view > .cbi-page-actions .cbi-button-apply')
  const arrow=split.locator(':scope > .open')
  await split.evaluate(n=>n.scrollIntoView({block:'center',behavior:'instant'}))
  await sleep(400)
  if(touch)await arrow.tap({timeout:5000})
  else await arrow.click({timeout:5000})
  await split.locator('ul.dropdown').waitFor({state:'visible',timeout:2800})
  await sleep(1150)
  const state=await split.evaluate(n=>{
    const area=n.querySelector('ul.dropdown'),r=area.getBoundingClientRect(),z=n.getBoundingClientRect()
    const opts=[...area.querySelectorAll('li')], st=getComputedStyle(n)
    const seen=opts.length>0&&opts.every(item=>{
      const f=item.getBoundingClientRect()
      return item.contains(document.elementFromPoint(f.x+f.width*.5,f.y+f.height*.5))
    })
    const flat=[n,area,...opts].every(x=>{
      const st=getComputedStyle(x)
      return st.boxShadow==='none'&&st.textShadow==='none'&&!st.backgroundImage.includes('gradient')
    })
    return {bg:st.backgroundColor,fg:st.color,seen,flat,up:r.bottom<=z.top,inside:r.top>=-1&&r.bottom<=innerHeight+1&&r.left>=-1&&r.right<=innerWidth+1}
  })
  mark('labels.'+width,await split.locator('ul.dropdown > li').evaluateAll(list=>list.map(e=>e.innerText.trim())),['保存并应用','强制应用'])
  mark('menu.sample.'+width,state)
  mark('menu.'+width,[state.seen,state.flat,state.inside,!touch||state.up],[true,true,true,true])
  await p.screenshot({path:'apply-menu-'+width+'.png',animations:'disabled'})
  async function menuColor(key,focusIndex){
   await sleep(230)
   const items=await split.locator('ul.dropdown > li').evaluateAll(list=>list.map(e=>{
    const style=getComputedStyle(e),shell=getComputedStyle(e.parentElement)
    const bg=style.backgroundColor==='rgba(0, 0, 0, 0)'?shell.backgroundColor:style.backgroundColor
    const lum=s=>s.match(/\d+/g).slice(0,3).map(v=>v/255).reduce((a,v,i)=>a+[.2126,.7152,.0722][i]*(v<=.04045?v/12.92:((v+.055)/1.055)**2.4),0)
    const a=lum(bg),b=lum(style.color)
    return {selected:e.hasAttribute('selected'),focus:document.activeElement===e,luciFocus:e.classList.contains('focus'),hover:e.matches(':hover'),bg,fg:style.color,contrast:+((Math.max(a,b)+.05)/(Math.min(a,b)+.05)).toFixed(2),flat:style.backgroundImage==='none',clip:e.scrollWidth-e.clientWidth}
   }))
   mark('menu-color.'+key,items)
   mark('menu-readable.'+key,items.length===2&&items.every(a=>a.flat&&a.clip<=1&&a.contrast>=4.5),true)
   if(focusIndex>=0)mark('menu-target.'+key,key.startsWith('hover-')?items[focusIndex].hover:items[focusIndex].focus,true)
   if(!touch&&key!=='open')await split.locator('ul.dropdown').screenshot({path:'apply-'+key+'-1440.png',animations:'disabled'})
  }
  await menuColor(touch?'touch':'open',-1)
  if(!touch){
   const items=split.locator('ul.dropdown > li')
   const activeMenu=()=>split.evaluate(s=>{
    const a=document.activeElement,u=s.querySelector('ul.dropdown')
    return !u?'closed':a===u?'list':a===s?'wrapper':[...u.children].indexOf(a)
   })
   // A mouse-opened menu may close when tabbing onto its trigger. Start keyboard
   // navigation on the trigger, and let LuCI handle all item navigation.
   mark('menu-entry',await activeMenu())
   if(await activeMenu()!==0){
    await p.keyboard.press('Escape')
    if(await split.locator('ul.dropdown').isVisible())await p.locator('.pg-log-actions p').first().click({timeout:3000})
    await split.locator('ul.dropdown').waitFor({state:'hidden',timeout:2500})
    await split.focus({timeout:4000})
    mark('menu-trigger',await split.evaluate(s=>document.activeElement===s),true)
    await p.keyboard.press('ArrowDown')
    await split.locator('ul.dropdown').waitFor({state:'visible',timeout:2800})
    await sleep(600)
   }
   for(let i=0;i<5;i++){
    const which=await activeMenu()
    mark('menu-path.'+i,which)
    if(which===0)break
    if(which==='list'||which==='closed')await p.keyboard.press('ArrowDown')
    else if(which===1)await p.keyboard.press('ArrowUp')
    else await p.keyboard.press('Tab')
    await sleep(260)
   }
   mark('menu-tabbed',await activeMenu(),0)
   await p.keyboard.press('ArrowDown')
   await menuColor('keyboard-only-next',1)
   await p.keyboard.press('ArrowUp')
   await menuColor('keyboard-only-first',0)
   await items.nth(0).hover({timeout:4000})
   await menuColor('hover-selected',0)
   await items.nth(1).hover({timeout:4000})
   await menuColor('hover-other',1)
   if(await activeMenu()===0)await p.keyboard.press('ArrowDown')
   await p.keyboard.press('ArrowUp')
   await menuColor('keyboard-selected',0)
   await p.keyboard.press('ArrowDown')
   await menuColor('keyboard-other',1)
  }
  await p.keyboard.press('Escape')
  if(await split.locator('ul.dropdown').isVisible())await p.locator('.pg-log-actions p').first().click({timeout:3000})
  await split.locator('ul.dropdown').waitFor({state:'hidden',timeout:2500})
 }

}
;(async()=>{
 browser=await chromium.launch({executablePath:process.env.PG_CHROMIUM,headless:true,args:['--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--disable-component-update','--disable-sync']})
 mark('browser',browser.version())
 try{
  await test('zh-CN',[1440],false)
  await test('zh-CN',[390],true)
  mark('complete',true)
 }catch(e){console.error(e.stack?.slice(0,650));process.exitCode=2}
 finally{await browser.close()}
})()
