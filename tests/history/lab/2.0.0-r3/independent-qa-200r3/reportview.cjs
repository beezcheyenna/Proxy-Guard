if (typeof process === 'undefined' || process.env.PG_HISTORY !== 'disconnected') throw new Error('Isolated historical fixture required');
const {chromium}=require('playwright')
const fs=require('fs')
;(async()=>{
 const browser=await chromium.launch({executablePath:process.env.PG_CHROMIUM,headless:true,args:['--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--disable-component-update','--disable-sync']})
 let count=0
 try{
 for(const [width,height,scheme]of [[1360,930,'light'],[390,830,'dark'],[320,780,'light'],[790,880,'dark']]){
  const c=await browser.newContext({locale:'zh-CN',offline:true,colorScheme:scheme,viewport:{width,height}})
  const p=await c.newPage()
  let errors=[]
  p.on('pageerror',e=>errors.push(String(e).slice(0,130)))
  p.on('request',r=>{if(!/^(file:|data:)/.test(r.url()))errors.push('unexpected network request')})
  await p.goto('file:///mnt/qa/REPORT.zh-CN.html',{waitUntil:'load'})
  await p.evaluate(()=>document.fonts.ready)
  const info=await p.evaluate(async()=>{
   const broken=[...document.links].filter(a=>!a.hash||!document.getElementById(a.hash.substring(1))).length
   const wrong=[...document.querySelectorAll('img')].filter(i=>!i.complete||i.naturalWidth===0).length
   const charts=[...document.querySelectorAll('.chart')].map(e=>e.querySelectorAll('.lane').length)
   const detail=[...document.querySelectorAll('details')]
   detail.forEach(e=>e.open=true)
   const expanded=document.documentElement.scrollWidth
   detail.forEach(e=>e.open=false)
   const over=[...document.querySelectorAll('h1,h2,h3,p,summary,.chart,.lane,nav,.figure,li')].filter(e=>e.clientWidth>0&&e.scrollWidth-e.clientWidth>3).map(e=>e.tagName+e.className).slice(0,8)
   return {w:document.documentElement.scrollWidth,title:document.title,imgs:document.images.length,links:document.links.length,wrong,broken,charts,expanded,over,n:detail.length}
  })
  await p.screenshot({path:'first-'+width+'.png'})
  await p.locator('#trace').scrollIntoViewIfNeeded()
  await p.evaluate(()=>document.getElementById('trace').scrollIntoView())
  await p.screenshot({path:'trace-'+width+'.png'})
  const entry=p.locator('details summary').first()
  if(await entry.count()){await entry.click();if(!await entry.evaluate(element=>element.parentElement.open))errors.push('details')}
  if(info.broken||info.wrong||info.over.length||info.w>width||info.expanded>width||!info.imgs||!info.charts.length||errors.length)process.exitCode=1
  fs.appendFileSync('proof.jsonl',JSON.stringify({width,scheme,info,errors})+'\n')
  await c.close()
  count++
 }
 }finally{await browser.close()}
 console.log(count,'widths, result',process.exitCode||0)
})().catch(e=>{console.error(e.message);process.exitCode=2})
