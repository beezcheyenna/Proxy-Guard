if (typeof process === 'undefined' || process.env.PG_HISTORY !== 'disconnected') throw new Error('Isolated historical fixture required');
const {chromium}=require('playwright')
const fs=require('node:fs')
const origin='http://10.77.0.1'
const address=origin+'/cgi-bin/luci/admin/services/proxy-guard'
const rows=[['en-US','Connection checks'],['zh-CN','连接检测'],['ja-JP','接続チェック'],['ru-RU','Проверка соединения'],['fa-IR','بررسی‌های اتصال']]
const later={'en-US':'Set up later','zh-CN':'稍后设置','ja-JP':'後で設定','ru-RU':'Настроить позже','fa-IR':'پیکربندی در فرصتی دیگر'}
const final={ok:false,languages:[],browser:null}
const save=()=>fs.writeFileSync('ui.json',JSON.stringify(final,null,2))
;(async()=>{
 const browser=await chromium.launch({executablePath:process.env.PG_CHROMIUM,headless:true,timeout:75000,args:['--disable-background-networking','--disable-sync','--disable-default-apps','--disable-dev-shm-usage','--disable-gpu','--no-default-browser-check','--no-sandbox']})
 final.browser=browser.version()
 try{
 for (const [locale,label] of rows.slice(0,1)){
  const ctx=await browser.newContext({locale,viewport:{width:1440,height:980},extraHTTPHeaders:{'Accept-Language':locale+','+locale.slice(0,2)+';q=0.9,en;q=0.4'}})
  const page=await ctx.newPage()
  const row={locale,label,ok:false,errors:[],failed:[]}
  final.languages.push(row)
  page.on('pageerror',e=>row.errors.push(String(e).slice(0,320)))
  page.on('response',r=>{if(r.status()>=400)row.failed.push([r.status(),new URL(r.url()).pathname])})
  try{
   await page.goto(origin+'/cgi-bin/luci/',{waitUntil:'domcontentloaded',timeout:45000})
   if(await page.locator('[name=luci_password]').count()){
    await page.locator('[name=luci_username]').fill('root')
    await page.locator('[name=luci_password]').fill('')
    await page.locator('[name=luci_password]').press('Enter')
   }
   await page.waitForFunction(()=>Boolean(window.L?.env?.sessionid)&&!document.querySelector('[name=luci_password]'),null,{timeout:24000})
   row.firmware_login={errors:row.errors.splice(0),failed:row.failed.splice(0)}
   await page.goto(address,{waitUntil:'domcontentloaded',timeout:45000})
   await page.locator('.pg-guard h2').first().waitFor({state:'visible',timeout:25000})
   await page.evaluate(async()=>{await document.fonts.ready})
   const skip=page.getByRole('button',{name:later[locale],exact:true})
   await skip.waitFor({state:'visible',timeout:13000})
   row.wizard=await page.getByRole('dialog').last().innerText()
   await skip.click({timeout:6000})
   await skip.waitFor({state:'hidden',timeout:6000})
 const sid=await page.evaluate(()=>L.env.sessionid);
 const call=async(o,m,p={})=>{const r=await page.request.post('http://10.77.0.1/ubus',{data:{jsonrpc:'2.0',id:2,method:'call',params:[sid,o,m,p]}});const b=await r.json();if(b.error||b.result?.[0]!==0)throw Error(JSON.stringify(b));return b.result[1]||{};};
   const read=()=>call('uci','get',{config:'proxy_guard',section:'main'}).then(d=>d.values)
   const changes=()=>call('uci','changes',{config:'proxy_guard'}).then(d=>JSON.stringify(d.changes||{}).includes('debug'))
   const until=async fn=>{for(let t=0;t<32;t++){if(await fn())return;await page.waitForTimeout(450)}throw new Error('state did not converge')}
   const health=page.locator('.pg-guard').getByRole('link',{name:'Plugin health, logs and recovery',exact:true}).first()
   const debug=page.locator('#cbi-proxy_guard-main-debug input[type=checkbox]')
   const status=async()=> (await call('proxy_guard','status')).enforcement
   await health.click({timeout:11000})
   row.before=(await read()).debug
   row.initial=await status()
   if(row.before!=='0'||row.initial!=='off')throw Error('disabled baseline required')
   await debug.check({timeout:9000})
   row.unsaved=(await read()).debug
   row.hasDraft=(await page.getByText('Unsaved changes',{exact:true}).count())>0
   await page.getByRole('button',{name:'Save',exact:true}).click({timeout:9000})
   await until(changes)
   row.saved=(await read()).debug
   row.staged=await changes()
   row.afterSave=await status()
   await page.screenshot({path:'save-stage.png',fullPage:true})
   row.buttons=(await page.locator('.cbi-page-actions button').allInnerTexts())
   await page.getByText('Save & Apply',{exact:true}).last().click({timeout:10000})
   await until(async()=>!await changes())
   row.applied=(await read()).debug
   row.afterApply=await status()
   await page.reload({waitUntil:'domcontentloaded'})
   await page.locator('.pg-guard h2').first().waitFor({state:'visible',timeout:25000})
   await page.waitForTimeout(1700)
   if(await skip.isVisible())await skip.click()
   await health.click({timeout:10000})
   row.reloaded=await debug.isChecked()
   await page.screenshot({path:'save-committed.png',fullPage:true})
   row.ok=row.unsaved==='0' && row.staged && row.saved==='1' && row.afterSave==='off' && row.applied==='1' && row.reloaded && row.afterApply==='off' && !row.errors.length && !row.failed.length
  }catch(e){row.error=String(e).slice(0,900);row.body=(await page.locator('body').innerText()).slice(0,320);await page.screenshot({path:locale+'-failure.png'}).catch(()=>{})}
  finally{save();console.log(JSON.stringify(row).slice(0,490));await ctx.close()}
 }
 final.ok=final.languages.every(r=>r.ok)
 }finally{save();await browser.close()}
 if(!final.ok)process.exitCode=2
})().catch(e=>{final.error=String(e);save();console.error(e);process.exitCode=1})
