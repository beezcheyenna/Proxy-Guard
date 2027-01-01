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
 p.on('pageerror',e=>mark('js-error',e.message.slice(0,220)))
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
 await sleep(1650)
 mark('land-'+lang,[await p.locator('html').getAttribute('lang'),await p.title()])
}
const wizard=()=>p.locator('.pg-setup-wizard').last()
async function later(){
 if(await wizard().count()){
  const b=wizard().locator('.pg-setup-footer button').first()
  await b.click({timeout:4500});await sleep(880)
 }
}

const item = name=>p.locator('#cbi-proxy_guard-main-'+name)
const byTab={general:['enabled'],scope:['ipv6_protect'],connection:['exit_check'],fast:['passwall_watch','udp_check'],schedule:['schedule_enabled'],health:['self_heal','resource_monitor','debug'],api:['api_enabled']}
const norm=s=>(s||'').replace(/\s+/g,' ').trim()
async function go(name){
 await p.locator('.cbi-tabmenu li[data-tab="'+name+'"] a').first().click({timeout:6500})
 await sleep(350)
}
async function check(id,f){
 try{await f()}catch(e){
  mark('failure.'+id,String(e).slice(0,280),'')
  await screen('failure-'+id).catch(()=>{})
 }
}
async function toggle(box,base){
 const id=await box.getAttribute('id')
 const real=base.locator('label[for="'+id+'"]').last()
 if(await real.count()&&await real.isVisible())await real.click({timeout:5000})
 else await box.click({timeout:5000})
 await sleep(250)
}
async function axInfo(cdp,id){
 const {root}=await cdp.send('DOM.getDocument',{depth:0})
 const {nodeId}=await cdp.send('DOM.querySelector',{nodeId:root.nodeId,selector:'input[id="'+id+'"]'})
 if(!nodeId)return {reason:'missing'}
 const {nodes}=await cdp.send('Accessibility.getPartialAXTree',{nodeId,fetchRelatives:false})
 const n=nodes[0]
 return {role:n?.role?.value,name:n?.name?.value,ignored:n?.ignored,sources:n?.name?.sources?.filter(x=>!x.superseded).map(s=>[s.type,s.attribute,s.value?.value]),checked:n?.properties?.find(x=>x.name==='checked')?.value?.value}
}
async function checkbox(cdp,l,k,width){
 const id=l+'-'+k,base=item(k),box=base.locator('input[type=checkbox]').first()
 const title=base.locator('label.cbi-value-title, label[for^="widget.cbid."]').first()
 await title.waitFor({state:'visible',timeout:4500})
 const info=await base.evaluate(r=>{
  const t=r.querySelector('label.cbi-value-title, label[for^="widget.cbid."]'),u=r.querySelector('input[type=checkbox]')
  return {title:t.textContent.trim(),input:u.id,titleID:t.id,ref:t.htmlFor,aria:u.getAttribute('aria-label'),labelledby:u.getAttribute('aria-labelledby'),width:innerWidth}
 })
 const start=await box.isChecked()
 const ax=await axInfo(cdp,info.input).catch(e=>({reason:String(e).slice(0,160)}))
 const snap=await base.ariaSnapshot().catch(()=>null)
 const clickable=await base.getByRole('checkbox',{name:norm(info.title),exact:true}).count()
 const states=[]
 for(let i=0;i<2;i++){await title.click({timeout:5500});await sleep(200);states.push(await box.isChecked())}
 for(let i=0;i<2;i++){await toggle(box,base);states.push(await box.isChecked())}
 const end=await axInfo(cdp,info.input).catch(e=>({reason:String(e).slice(0,160)}))
 const data={width,info,ax,end,start,states,snap,clickable}
 mark('ax.'+id,[ax.role,ax.ignored,norm(ax.name),norm(end.name),clickable,!!norm(info.title),info.width],['checkbox',false,norm(info.title),norm(info.title),1,true,width],data)
 mark('toggle.'+id,states,[!start,start,!start,start])
 if(['api_enabled','enabled'].includes(k))await p.screenshot({path:id+'-flag.png'})
}
async function diagnostics(l){
 if(await p.evaluate(()=>!!document.querySelector('#pg-api-uuid')?.value)) throw Error('unexpected filled uuid')
 const ab=item('api_enabled'),api=ab.locator('input[type=checkbox]').first()
 if(!await api.isChecked())await toggle(api,ab)
 const base=item('diagnostics_enabled')
 const field=base.locator('select').first()
 await field.waitFor({state:'visible',timeout:5000})
 for(const value of ['0','1']){
  if(value==='1')await field.selectOption(value,{timeout:4500})
  await base.evaluate(r=>r.scrollIntoView({block:'center',inline:'nearest'}))
  await sleep(400)
  const v=await base.evaluate(r=>{
   const s=r.querySelector('select'),cs=getComputedStyle(s),rect=s.getBoundingClientRect()
   const ctx=document.createElement('canvas').getContext('2d');ctx.font=cs.font
   const text=s.selectedOptions[0].textContent
   const other=r.cloneNode(true);other.querySelector('select')?.remove()
   const help=other.textContent.replace(/[\u200e\u200f\u2066-\u2069]/g,'').replace(/\s+/g,' ').trim()
   const nodes=document.createTreeWalker(r,NodeFilter.SHOW_TEXT),boxes=[]
   for(let n=nodes.nextNode();n;n=nodes.nextNode()){
    const el=n.parentElement
    if(el.closest('select')||!n.data.trim()||!el.getClientRects().length)continue
    const rng=document.createRange();rng.selectNodeContents(n)
    for(let b of rng.getClientRects())if(b.width>0)boxes.push([b.x,b.right,b.y,b.bottom,n.data.slice(0,70)])
   }
   const edges=boxes.filter(([a,b])=>a<-.75||b>innerWidth+.75)
   const cwidth=s.clientWidth, pad=(parseFloat(cs.paddingLeft)||0)+(parseFloat(cs.paddingRight)||0)
   return {width:innerWidth,doc:document.documentElement.scrollWidth,dir:getComputedStyle(document.querySelector('.pg-guard')).direction,values:[...s.options].map(o=>[o.value,o.text]),selection:s.value,text,help,rendered:r.innerText.replace(/[\u200e\u200f\u2066-\u2069]/g,'').replace(/\s+/g,' ').trim(),rect:[rect.x,rect.right],cwidth,pad,tw:Math.ceil(ctx.measureText(text).width),font:cs.font,boxes,edges}
  })
  const expectedUrl='https://hb.pghb.app/'+(value==='1'?'f':'')
  const urls=v.rendered.match(/https:\/\/hb\.pghb\.app\/f?/g)||[]
  const id=l+'-'+value
  mark('endpoint.'+id,[v.selection,v.values.map(o=>o[0]),urls.includes(expectedUrl),v.values.every(o=>o[1].length>0&&!o[1].includes('https://')),v.width,v.doc,v.dir],[value,['0','1'],true,true,320,320,l==='fa'?'rtl':'ltr'],v)
  mark('fit.'+id,[v.rect[0]>=-.75,v.rect[1]<=320.75,v.cwidth-v.pad-v.tw>=0,v.edges.length],[true,true,true,0])
  await p.screenshot({path:id+'-control.png'})
  await base.screenshot({path:id+'-field.png'})
 }
}
;(async()=>{
 browser=await chromium.launch({executablePath:process.env.PG_CHROMIUM,headless:true,args:['--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--disable-component-update','--disable-sync']})
 mark('browser',browser.version())
 try{
  for(const [lang,width]of [['en-US',768],['ru-RU',0],['fa-IR',320],['zh-CN',1440],['ja-JP',0]]){
   const l=lang.split('-')[0]
   await check('page-'+l,async()=>{
    await openPage(lang,width||320)
    if(await wizard().isVisible())await later()
    await p.evaluate(()=>document.fonts.ready)
    if(width){
     const cdp=await ctx.newCDPSession(p)
     for(const [tab,keys] of Object.entries(byTab)){
      await go(tab)
      for(const k of keys)await check(l+'-'+k,async()=>checkbox(cdp,l,k,width))
     }
     await cdp.detach()
    }else await go('api')
    await p.setViewportSize({width:320,height:940})
    await sleep(350)
    await check(l+'-endpoint',async()=>diagnostics(l))
   })
   console.log('done',lang,'reviews',events.filter(e=>e.result==='review').length)
  }
  for(const id of ['ax','toggle','endpoint','fit'])mark('count.'+id,events.filter(e=>e.id.startsWith(id+'.')).length,['ax','toggle'].includes(id)?30:10)
  mark('complete',true)
 }finally{await browser.close()}
})().catch(e=>{mark('driver-error',String(e).slice(0,280),'');process.exitCode=2})
