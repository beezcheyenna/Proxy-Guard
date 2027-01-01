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
const flag=async(k,val=true)=>{
 const el=field(k)
 if(await el.isChecked({timeout:3000})!==val){
  await el.evaluate(e=>e.scrollIntoView({block:'center',behavior:'instant'}));await sleep(300)
  const info=await el.evaluate(e=>{
    const r=e.getBoundingClientRect(); const t=document.elementFromPoint(r.x+r.width/2,r.y+r.height/2)
    return [e.id,r.x,r.y,r.width,r.height,t?.tagName,t?.className,t?.control===e, e.disabled]
  })
  const w=p.viewportSize().width
  const id='direct-'+w+'-'+k
  try{if(mobile)await el.tap({timeout:1300});else await el.click({timeout:1300})}catch(e){mark('miss.'+id,e.message.slice(0,250))}
  await sleep(280)
  mark(id,await el.isChecked(),val,info)
  if((await el.isChecked())!==val){
    await el.evaluate(e=>e.click());await sleep(320)
  }
 }
 mark('flag.'+k,await el.isChecked(),val)
}
const tabPane=()=>p.locator('div[data-tab-title][data-tab-active=true]').first()
const mask=()=>[p.locator('#pg-api-uuid:visible')]
const capture=async(width,name,kind='panel')=>{
 const id=language.split('-')[0]+'-'+width+'-'+name
 await p.mouse.move(1,1)
 await p.evaluate(async()=>{await document.fonts.ready;await new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r)))})
 const metric=await p.evaluate(()=>{
  const pane=document.querySelector('div[data-tab-title][data-tab-active=true]')
  const r=e=>{const b=e.getBoundingClientRect();return [b.left,b.top,b.width,b.height,b.right,b.bottom].map(a=>+a.toFixed(2))}
  const cs=e=>getComputedStyle(e),vis=e=>!!e&&e.getClientRects().length&&cs(e).visibility==='visible'&&e.offsetWidth>0
  const norm=s=>(s||'').trim().replace(/\s+/g,' ').replace(/[a-f0-9-]{28,}/gi,'[hidden]').slice(0,68)
  const nodes=[...document.querySelectorAll('div[data-tab-active=true] .cbi-value, #pg-tools,.pg-log-actions,.cbi-page-actions')].filter(vis)
  const fields=nodes.map(row=>{
   const label=row.querySelector('label.cbi-value-title')
   const name=row.dataset.name||row.className
   const ctrls=[...row.querySelectorAll('input,select,textarea,.cbi-button,.cbi-dynlist>.item,.cbi-dropdown,summary')].filter(vis)
   return {name,b:r(row),l:vis(label)?[norm(label.innerText),r(label)]:null,cs:ctrls.map(el=>{
    const css=cs(el)
    const txt=el.tagName==='SELECT'?el.selectedOptions[0]?.text:el.innerText
    const span=el.tagName==='INPUT'&&el.type==='checkbox'?el.nextElementSibling:null
    const rect=r(el)
    let textWidth
    if(el.tagName==='SELECT'){const t=document.createElement('canvas').getContext('2d');t.font=css.font;textWidth=Math.round(t.measureText(txt).width+parseFloat(css.paddingLeft)+parseFloat(css.paddingRight))}
    return {tag:el.tagName,cls:el.className,type:el.type,disabled:!!el.disabled,t:norm(txt),b:rect,span:vis(span)?r(span):null,fs:css.fontSize,ov:[el.scrollWidth-el.clientWidth,el.scrollHeight-el.clientHeight],textWidth}
   })}
  })
  const tab=document.querySelector('.cbi-tabmenu')
  const ui={tabs:[...tab.querySelectorAll('li')].filter(vis).map(r),
    flags:[...pane.querySelectorAll('.pg-flag')].filter(vis).map(row=>[row.dataset.name,...[...row.querySelectorAll('label.cbi-value-title,input[type="checkbox"],.cbi-value-description')].filter(vis).map(r)]),
    heading:r(document.querySelector('#pg-access-state')),
    status:['backgroundColor','color'].map(k=>cs(document.querySelector('#proxy-guard-status'))[k]),
    tools:[...document.querySelectorAll('.pg-tools-row .cbi-button')].map(e=>[r(e),e.scrollWidth-e.clientWidth,e.scrollHeight-e.clientHeight]),
    notice:[...document.querySelectorAll('.pg-week-error')].filter(vis).map(r)}
  const cut=[...pane.querySelectorAll('button,.cbi-button,label,.cbi-value-description,h4,summary,.pg-https-notice,.item > span')].filter(vis).filter(e=>{const b=r(e);return b[0]<-1||b[4]>innerWidth+1||e.clientWidth&&(e.scrollWidth>e.clientWidth+1||e.scrollHeight>e.clientHeight+1)}).map(e=>[norm(e.innerText),r(e),e.scrollWidth,e.scrollHeight])
  return {screen:[innerWidth,innerHeight],lang:document.documentElement.lang,over:document.documentElement.scrollWidth-innerWidth,ui,tab:[tab.clientWidth,tab.scrollWidth,cs(tab).overflowX],active:pane.dataset.tab,cut,fields}
 })
 await auditFlat(id)
 fs.appendFileSync('geometry.jsonl',JSON.stringify({id,...metric})+'\n')
 if(kind==='measure')return
 const shot=(suffix,element=p)=>element.screenshot({path:id+suffix+'.png',animations:'disabled',timeout:13000,mask:mask()})
 if(kind==='top'){
  await p.locator('#proxy-guard-status').evaluate(e=>{window.scrollTo(0,0);for(let a=e.parentElement;a;a=a.parentElement)a.scrollTop=0})
  await sleep(200);await shot('-top')
 }
 const pane=tabPane()
 await pane.evaluate(e=>e.scrollIntoView({block:'start',behavior:'instant'})); await sleep(120)
 if(width===390||name==='schedule-week'||name==='connection-web')await shot('-screen')
 if(name==='logs'){
  await p.locator('.pg-log-actions').evaluate(e=>e.scrollIntoView({block:'end',behavior:'instant'}))
  await sleep(220);await shot('-log')
  await p.locator('.cbi-page-actions').last().evaluate(e=>e.scrollIntoView({block:'end',behavior:'instant'})).catch(()=>{})
  await sleep(180);await shot('-footer')
 }
 const saved=p.viewportSize()
 await p.setViewportSize({width,height:4800})
 await p.evaluate(()=>{for(let a=document.querySelector('#proxy-guard-status');a;a=a.parentElement)a.scrollTop=0;window.scrollTo(0,0)})
 await sleep(220)
 if(name==='logs'||kind==='top'){
  const full=p.locator('#view').first()
  if(await full.isVisible())await shot('-view',full)
 }
 if(name!=='logs')await shot('-panel',pane)
 await p.setViewportSize(saved);await sleep(190)
}
async function attempt(id,fn){
 try{await fn();mark('pass.'+id,true)}catch(e){mark('error.'+id,e.message.slice(0,230));console.log('ERROR',id,e.message.slice(0,160));await p.screenshot({path:'error-'+id+'.png',mask:mask()}).catch(()=>{})}
}
async function tab(n){
 await p.locator('li[data-tab="'+n+'"] a').first().click({timeout:4800})
 await sleep(340)
 if(await tabPane().getAttribute('data-tab')!==n)throw Error('tab selection failed '+n)
}
let language='zh-CN',mobile=false
async function run(width,height,touch,lang,brief=false){
 mobile=touch;language=lang
 await openPage(language,width)
 await p.setViewportSize({width,height})
 await later()
 mark('meta',{width,lang,fw,touch:await p.evaluate(()=>navigator.maxTouchPoints),version:await p.locator('.pg-log-actions p[dir=ltr]').innerText()})
 const snap=async(name,kind)=>capture(width,name,kind)
 if(!brief)for(const n of stages)await attempt(width+'-'+n,async()=>{
  await tab(n);await snap(n,n==='general'?'top':'panel')
 })
 await attempt(width+'-guard',async()=>{await tab('general');await choose('mode','guard');await flag('enabled');await snap('general-guard')})
 await attempt(width+'-scope',async()=>{await tab('scope');if(brief)await snap('scope');await flag('ipv6_protect',false);if(!brief)await snap('scope-no6');await flag('ipv6_protect')})
 await attempt(width+'-connection',async()=>{
  await tab('connection');await flag('exit_check');await snap('connection-exit')
  await choose('check_mode','web');await choose('exit_provider','text');await snap('connection-web')
 })
 await attempt(width+'-schedule',async()=>{
  await tab('schedule');await flag('schedule_enabled');await choose('schedule_repeat','daily')
  await field('schedule_start').fill('22:00:00');await field('schedule_end').fill('07:00:00')
  await field('schedule_end').press('Tab');await sleep(220);if(!brief)await snap('schedule-daily')
  await choose('schedule_repeat','weekdays');await snap('schedule-week')
  const pick=item('schedule_weekdays').locator('.cbi-dropdown').first()
  if(await pick.isVisible()){
   await pick.click();await sleep(400)
   mark(width+'-opened',await pick.evaluate(e=>{
    const row=e.querySelector('ul.dropdown li[data-value="1"]'),b=row.getBoundingClientRect(),alert=e.closest('.cbi-value').querySelector('.pg-week-error')
    const hint=document.querySelector('body>.cbi-tooltip')
    const coords=t=>{const {left,top,width,height}=t.getBoundingClientRect();return [left,top,width,height]}
    const clear=[12,25,44,68].every(off=>row.contains(document.elementFromPoint(b.left+off,b.top+b.height/2)))
    return {clear,mon:coords(row),tip:[getComputedStyle(hint).visibility,getComputedStyle(hint).opacity,coords(hint)],msg:alert?coords(alert):null,overflow:document.documentElement.scrollWidth-innerWidth}
   }))
   await p.screenshot({path:lang.split('-')[0]+'-'+width+'-schedule-list.png',mask:mask()})
   await p.keyboard.press('Escape');await sleep(200)
  }
 })
 await attempt(width+'-fast',async()=>{await tab('fast');for(const k of ['passwall_watch','boot_guard','client_auto_ports','passwall_log_watch','fast_wait_enabled','fast_stable_enabled','udp_check'])await flag(k);await choose('passwall_trigger','all');await snap('fast-more')})
 await attempt(width+'-health',async()=>{await tab('health');await flag('self_heal');await flag('debug');await snap('health-more');if(!brief){await flag('self_heal',false);await snap('health-less')}})
 await attempt(width+'-api',async()=>{await tab('api');await flag('api_enabled');if(!brief)await snap('api-on');await p.locator('#pg-api-advanced summary').click({timeout:4000});await sleep(300);await choose('diagnostics_enabled','1');await snap('api-advanced')})
 await attempt(width+'-logs',async()=>{await tab('general');for(const k of ['#pg-check-details','#pg-recovery-history'])await p.locator(k+' summary').click({timeout:3800});await sleep(350);await snap('logs')})
 if(!brief&&width===1440){
  for(const w of [320,360,465,560,561,600,601,768,1024]){
   await p.setViewportSize({width:w,height:880});await sleep(200)
   for(const n of stages)await attempt(w+'-sweep-'+n,async()=>{await tab(n);await capture(w,'sweep-'+n,(w===320||w===768)?'panel':'measure')})
  }
 }
}
;(async()=>{
 browser=await chromium.launch({executablePath:process.env.PG_CHROMIUM,headless:true,args:['--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--disable-component-update','--disable-sync']})
 mark('browser',browser.version())
 try{
  for(const lang of ['en-US','ja-JP','ru-RU','fa-IR']){
   await attempt(lang,async()=>{
    mobile=true;language=lang
    await openPage(lang,390)
    await p.setViewportSize({width:390,height:844})
    await attempt('wizard-'+lang,async()=>{
     await wizard().waitFor({state:'visible',timeout:9000})
     const first=wizard().locator('.pg-setup-toggle input').first()
     if(!await first.isChecked())await first.evaluate(e=>e.closest('label').click())
     for(const stage of [1,2,3,4]){
       const name=lang.slice(0,2)+'-wizard-'+stage
       if(stage===3){
         await p.locator('#pg-setup-ipv6-scope').selectOption('all')
         await p.locator('#pg-setup-ipv6-confirm').evaluate(e=>e.closest('label').click())
       }
       for(const w of [320,390,1440]){
        await p.setViewportSize({width:w,height:w===1440?1200:844})
        await sleep(160)
        await auditFlat(name+'-'+w)
        const check=await wizard().evaluate(root=>[document.documentElement.scrollWidth-innerWidth,root.scrollWidth-root.clientWidth,[...root.querySelectorAll('.pg-setup-field:not([hidden]),.pg-setup-toggle,.pg-setup-footer button')].filter(x=>x.clientWidth>0&&x.scrollWidth>x.clientWidth+1).length])
        mark('size-'+name+'-'+w,check,[0,0,0])
        if(w===390||stage===2&&w===1440){
          await p.setViewportSize({width:w,height:3400});await sleep(160)
          await p.locator('#modal_overlay .modal').filter({has:wizard()}).last().screenshot({path:name+'-'+w+'.png',animations:'disabled'})
        }
       }
       await p.setViewportSize({width:390,height:844})
       if(stage<4){
         await wizard().locator('.pg-setup-footer button').last().click({timeout:6500})
         await p.locator(['','#pg-setup-mode','#pg-setup-ipv6-scope','.pg-setup-review'][stage]).waitFor({state:'visible',timeout:8500})
       }
     }
    })
    await later()
    mark('meta',{lang,version:await p.locator('.pg-log-actions p[dir=ltr]').innerText()})
    for(const n of stages)await attempt(lang+'-'+n,async()=>{
     await tab(n)
     if(n==='schedule'){await flag('schedule_enabled');await choose('schedule_repeat','weekdays')}
     if(n==='connection'){await choose('check_mode','web');await flag('exit_check');await choose('exit_provider','text')}
     if(n==='fast'){await flag('passwall_watch');await flag('udp_check')}
     if(n==='health')await flag('self_heal')
     if(n==='api'){await flag('api_enabled');await p.locator('#pg-api-advanced summary').click({timeout:4000});await sleep(250)}
     await capture(390,n,n==='general'?'top':'panel')
     if(lang==='ru-RU'&&n==='general'){
      const button=p.locator('.pg-log-actions button')
      for(const w of [320,390,1440]){
       await p.setViewportSize({width:w,height:w===1440?1000:844});await sleep(330)
       const lines=await button.evaluate(b=>{
        const t=b.firstChild
        if(t.nodeType!==3)return false
        const words=Array.from(t.textContent.matchAll(/[^ ]+/g))
        const range=document.createRange()
        return words.length>2 && words.every(m=>{
         range.setStart(t,m.index);range.setEnd(t,m.index+m[0].length)
         return range.getClientRects().length===1
        }) && b.clientWidth>=b.scrollWidth-1 && b.clientHeight>=b.scrollHeight-1
       })
       mark('whole-words-'+w,lines,true)
       await p.locator('.pg-log-actions').screenshot({path:'ru-'+w+'-log-actions-panel.png',animations:'disabled'})
      }
      await p.setViewportSize({width:390,height:844})
     }
    })
   })
  }
  mark('complete',true)
 }catch(e){console.error(e.stack?.slice(0,600));process.exitCode=2}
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
