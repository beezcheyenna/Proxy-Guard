if (typeof process === 'undefined' || process.env.PG_HISTORY !== 'disconnected') throw new Error('Isolated historical fixture required');
const fs=require('fs'), {chromium}=require('playwright')
;(async()=>{
 const browser=await chromium.launch({executablePath:process.env.PG_CHROMIUM,headless:true,args:['--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--disable-component-update','--disable-sync']})
 try{
  const c=await browser.newContext({locale:'zh-CN',offline:true}),p=await c.newPage(),errors=[]
  p.on('pageerror',e=>errors.push(String(e)))
  p.on('request',r=>{if(!r.url().startsWith('file://'))errors.push(r.url().split('?')[0])})
  await p.goto('file:///mnt/qa/QA.html')
  const sample=async label=>{
   await p.locator('#pic').evaluate(img=>img.decode());await p.waitForTimeout(140)
   const data=await p.evaluate(()=>[innerWidth,document.documentElement.scrollWidth,document.querySelector('h2').textContent,document.querySelector('#pic').naturalWidth,document.querySelectorAll('tbody tr').length,document.querySelector('#count').textContent])
   if(data[0]!==data[1]||!data[3]||!data[4])errors.push([label,data])
   console.log(label,JSON.stringify(data));await p.screenshot({path:label+'.png'})
  }
  await sample('desktop')
  await p.locator('#toggle').click();await sample('full')
  await p.locator('#fw').selectOption('ow25');await p.locator('#lang').selectOption('ru');await p.locator('#page').selectOption('general');await sample('russian')
  await p.locator('#prev').click();await p.locator('#next').click()
  await p.setViewportSize({width:320,height:800});await sample('mobile')
  await p.locator('#fw').selectOption('is24');await p.locator('#lang').selectOption('zh');await p.locator('#page').selectOption('wizard');await sample('wizard')
  await p.locator('#size').selectOption('768');await sample('width')
  console.log('errors',JSON.stringify(errors));if(errors.length)process.exitCode=2
 }finally{await browser.close()}
})().catch(e=>{console.log(e);process.exitCode=2})
