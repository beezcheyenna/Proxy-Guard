if (typeof process === 'undefined' || process.env.PG_HISTORY !== 'disconnected') throw new Error('Isolated historical fixture required');
const {chromium}=require('playwright-core')
const fs=require('fs'),path=require('path'),url=require('url'),assert=require('assert')
;(async()=>{
 const br=await chromium.launch({executablePath:process.env.PG_CHROMIUM,headless:true,args:['--disable-background-networking','--disable-component-update','--disable-sync']})
 try{
 const p=await br.newPage(),err=[]
 p.on('pageerror',e=>err.push(String(e)))
 await p.route('**/*',r=>r.request().url().startsWith('file:')?r.continue():r.abort())
 for(const mode of ['显示细节','界面截图'])for(const w of [390,1440,320]){
  await p.setViewportSize({width:w,height:w===1440?940:844})
  await p.goto(url.pathToFileURL(path.resolve('output/'+mode+'.html')).href)
  await p.evaluate(()=>Promise.all([...document.images].map(im=>im.decode())))
  const links=await p.locator('a').evaluateAll(els=>els.map(n=>n.href))
  const missed=links.filter(f=>!fs.existsSync(url.fileURLToPath(f)))
  assert.deepStrictEqual(missed.filter(f=>!f.includes(encodeURIComponent('复测报告.md'))||!process.argv.includes('preview')),[])
  if(w!==320)await p.screenshot({path:'checks/'+mode+'-'+w+'.png'})
  const widths=await p.evaluate(()=>[innerWidth,document.documentElement.scrollWidth])
  assert.deepStrictEqual(widths,[w,w])
  if(mode==='界面截图'){
   for(const fw of ['is24','ow24']){
    await p.selectOption('#fw',fw);await p.selectOption('#size',String(w))
    for(const title of ['保护预设方案','常规状态','状态样例 · 多个阻断原因','状态样例 · 状态恢复']){
     await p.selectOption('#page',title)
     await p.locator('#shot').evaluate(im=>im.decode())
     assert((await p.locator('#shot').getAttribute('src')).includes('/'+fw+'/'))
     assert(await p.evaluate(()=>document.documentElement.scrollWidth===innerWidth))
    }
   }
  }
  console.log(mode,w,links.length,'links checked',missed.length,'missing',widths)
 }
 assert.deepStrictEqual(err,[])
 }finally{await br.close()}
})().catch(e=>{console.error(e);process.exitCode=1})

