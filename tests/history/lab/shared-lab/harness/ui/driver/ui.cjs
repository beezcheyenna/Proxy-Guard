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
 for (const [locale,label] of rows){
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
   row.tabs=await page.locator('.pg-guard .cbi-tabmenu>li').allInnerTexts()
   row.dir=await page.locator('.pg-guard').first().evaluate(el=>getComputedStyle(el).direction)
   row.language=await page.evaluate(()=>document.documentElement.lang)
   await page.screenshot({path:locale+'-desktop.png',fullPage:true,timeout:20000})
   await page.locator('.pg-guard').getByRole('link',{name:label,exact:true}).first().click({timeout:7000})
   await page.setViewportSize({width:390,height:844})
   await page.waitForTimeout(550)
   row.width=await page.evaluate(()=>[document.documentElement.clientWidth,document.documentElement.scrollWidth])
   await page.screenshot({path:locale+'-mobile.png',fullPage:true,timeout:20000})
   row.ok=row.wizard.includes("br-lan") && row.tabs.length>=7 && row.failed.length===0 && row.errors.length===0 && row.dir===(locale==='fa-IR'?'rtl':'ltr') && row.width[1]<=row.width[0]+2
  }catch(e){row.error=String(e).slice(0,900);row.body=(await page.locator('body').innerText()).slice(0,320);await page.screenshot({path:locale+'-failure.png'}).catch(()=>{})}
  finally{save();console.log(JSON.stringify(row).slice(0,490));await ctx.close()}
 }
 final.ok=final.languages.every(r=>r.ok)
 }finally{save();await browser.close()}
 if(!final.ok)process.exitCode=2
})().catch(e=>{final.error=String(e);save();console.error(e);process.exitCode=1})
