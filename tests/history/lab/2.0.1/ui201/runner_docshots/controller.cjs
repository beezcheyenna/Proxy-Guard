if (typeof process === 'undefined' || process.env.PG_HISTORY !== 'disconnected') throw new Error('Isolated historical fixture required');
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
 const conditions={redacted:data.safe,revision:data.uiVersion==='2.0.1 (r2)',translated:Object.values(data.labels).every(Boolean),
  fresh:state?.enforcement==='allowing'&&state?.mode==='guard'&&!state.stale&&state.method==='web',
  allowed:data.heading===L['261'],active:data.mode==='guard'&&data.modeTitle===L['922']&&data.checked,
  basic:data.tab==='general',layout:data.view[0]===1240&&data.view[1]===1240&&data.rows===7&&data.toolsOver===0&&data.overflow===0,
  sections:data.areas.every(Boolean)&&data.details.join(',')==='true,true'&&!data.modal,
  direction:data.dir===(lang==='fa'?'rtl':'ltr')}
 mark('capture.'+lang,{data,conditions,state})
 if(!data.safe)throw new Error('privacy')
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
