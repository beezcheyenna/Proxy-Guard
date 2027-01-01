if (typeof process === 'undefined' || process.env.PG_HISTORY !== 'disconnected') throw new Error('Isolated historical fixture required');
const assert=require('node:assert/strict'),path=require('node:path'),fs=require('node:fs')
const {pathToFileURL,fileURLToPath}=require('node:url'),{chromium}=require('playwright')
;(async()=>{
 const browser=await chromium.launch({executablePath:process.env.PG_CHROMIUM,headless:true,args:['--disable-background-networking','--disable-component-update','--disable-sync','--no-first-run']})
 try{
  for(const width of [1200,390,320]){
   const page=await browser.newPage({viewport:{width,height:920}})
   await page.route('http**/*',route=>route.abort())
   await page.goto(pathToFileURL(path.resolve('output/narrow/俄语下拉框.html')).href)
   const data=await page.evaluate(async()=>{await Promise.all([...document.images].map(e=>e.decode()));return [document.documentElement.scrollWidth-innerWidth,document.images.length,[...document.links].map(a=>a.href)]})
   assert.equal(data[0],0);assert.equal(data[1],72);assert(data[2].every(h=>fs.existsSync(fileURLToPath(h))))
   console.log(width,data[1],data[0])
   if(width===1200)await page.locator('section').first().screenshot({path:'checks/俄语九档对比.png'})
   await page.close()
  }
 }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1})
