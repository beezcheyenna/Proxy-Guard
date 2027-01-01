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

async function forward(index,selector){
 const btn=wizard().locator('.pg-setup-footer button').last()
 console.log(index,await btn.innerText())
 await btn.click()
 await p.locator(selector).waitFor({state:'attached',timeout:16000})
 await sleep(530)
}
async function start(){
 await openPage('zh-CN',1440)
 await wizard().waitFor({state:'visible'})
 mark('revision',await p.locator('.pg-log-actions p[dir=ltr]').innerText(),'2.0.2 (r17)')
 const first=wizard().locator('.pg-setup-toggle input').first()
 if(!(await first.isChecked()))await first.evaluate(e=>e.closest('label').click())
 await forward(1,'#pg-setup-mode')
 await p.locator('#pg-setup-mode').selectOption('monitor')
 const enabled=p.locator('#pg-setup-enabled')
 if(await enabled.isChecked())await enabled.evaluate(e=>e.closest('label').click())
 await p.locator('#pg-setup-socks').fill('1088')
 await forward(2,'#pg-setup-ipv6-scope')
 const group=key=>p.locator('#pg-setup-'+key).locator('../..')
 const editor=key=>group(key).locator('input').last()
 await p.locator('#pg-setup-sources4').fill('10.77.0.42/32')
 await p.locator('#pg-setup-ipv6-scope').selectOption('custom')
 await p.locator('#pg-setup-sources6').fill('fd77:88::1/128')
 await group('sources6').locator('.pg-scope-add').click()
 await editor('sources6').fill('fd77:88::2/128')
 await p.locator('#pg-setup-ipv6-confirm').evaluate(e=>e.closest('label').click())
 await p.locator('#pg-setup-local6').fill('fd77:88::/64')
 await editor('proxy_ports').evaluate(el=>{
  const data=new DataTransfer();data.setData('text/plain','1111, 1112\r\n1113\n1111')
  el.dispatchEvent(new ClipboardEvent('paste',{clipboardData:data,cancelable:true,bubbles:true}))
 })
 await group('proxy_ports').locator('.pg-scope-remove').last().click()
 await editor('dns_ports').fill('5353')
 await forward(3,'.pg-setup-review')
 const review=await wizard().locator('.pg-setup-review').innerText()
 mark('review',review)
 if(!review.includes('5353')||!review.includes('1112')||review.includes('1113')||!review.includes('fd77:88::2/128'))throw Error('review differs')
 await p.setViewportSize({width:1440,height:1300});await sleep(350)
 await p.screenshot({path:'review.png',animations:'disabled'})
 await wizard().locator('.pg-setup-footer button').last().click()
 await sleep(9500)
 mark('alerts',await p.locator('.alert-message.error').allTextContents())
 await p.locator('.cbi-tabmenu li').filter({hasText:'保护范围'}).first().click()
 await sleep(500)
 await p.setViewportSize({width:1440,height:2500});await sleep(500)
 await p.locator('[data-tab-title][data-tab="scope"]').screenshot({path:'after-save.png',animations:'disabled'})
}

;(async()=>{
 browser=await chromium.launch({executablePath:process.env.PG_CHROMIUM,headless:true,args:['--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--disable-component-update','--disable-sync']})
 mark('browser',browser.version())
 try{await start();mark('complete',true)}
 catch(e){console.error(e.stack?.slice(0,850));process.exitCode=2;if(p)await screen('failure').catch(()=>{})}
 finally{await browser.close()}
})()

