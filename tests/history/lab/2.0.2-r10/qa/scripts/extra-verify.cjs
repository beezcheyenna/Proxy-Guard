if (typeof process === 'undefined' || process.env.PG_HISTORY !== 'disconnected') throw new Error('Isolated historical fixture required');
const assert=require('node:assert/strict'),path=require('node:path'),fs=require('node:fs')
const {pathToFileURL,fileURLToPath}=require("node:url")
const {chromium}=require("playwright")
;(async()=>{
const browser=await chromium.launch({executablePath:process.env.PG_CHROMIUM,headless:true,args:['--disable-background-networking','--disable-component-update','--disable-sync','--no-first-run']})
try{
 const total=fs.readFileSync('checks/extra-screenshots.sha256','utf8').trim().split('\n').length
 const errors=[]
 for(const width of [1440,390,320]){
  const page=await browser.newPage({viewport:{width,height:width===1440?1000:844},hasTouch:width<1440})
  await page.route('http**/*',route=>route.abort())
  page.on('pageerror',e=>errors.push(String(e)))
  for(const name of ['截图总览']){
    await page.goto(pathToFileURL(path.resolve('output/extra',name+'.html')).href)
    const check=await page.evaluate(()=>({overflow:document.documentElement.scrollWidth-innerWidth,links:[...document.links].map(a=>a.href),images:document.images.length}))
    for(const a of check.links)assert(fs.existsSync(fileURLToPath(a)),a)
    console.log(width,name,check.links.length,check.images,check.overflow)
    assert.equal(check.overflow,0)
    if(name==='修复对照'){
     const dims=await page.evaluate(async()=>Promise.all([...document.images].map(async i=>{i.loading='eager';await i.decode();return i.naturalWidth})))
     assert(dims.length>90&&dims.every(n=>n>0))
    }
    if(name==='截图总览'){
     assert.equal(check.images,total)
     await page.locator('select').nth(1).selectOption({label:'iStoreOS'})
     await page.locator('select').nth(2).selectOption({label:'320 px'})
     await page.locator('select').nth(3).selectOption({label:'中文'})
     await page.locator('input').fill('自检')
     assert(await page.locator('main img').count()>0)
     await page.locator('button').click()
     assert.equal(await page.locator('main img').count(),total)
    }
    if(width===390)await page.screenshot({path:'checks/extra-'+name+'-390.png'})
    if(width===1440)await page.screenshot({path:'checks/extra-'+name+'-1440.png'})
  }
  await page.close()
 }
 assert.deepEqual(errors,[]);console.log('ok')
}finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1})
