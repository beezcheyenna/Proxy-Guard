if (typeof process === 'undefined' || process.env.PG_HISTORY !== 'disconnected') throw new Error('Isolated historical fixture required');
const {chromium}=require('playwright-core')
const fs=require('fs'),path=require('path'),url=require('url'),dir='checks/boards'
const abs=f=>url.pathToFileURL(path.resolve(f)).href
fs.mkdirSync(dir,{recursive:true})
;(async()=>{
 const browser=await chromium.launch({executablePath:process.env.PG_CHROMIUM,headless:true,args:['--disable-background-networking','--disable-component-update','--disable-sync','--disable-extensions']})
 try{
 const p=await browser.newPage({viewport:{width:1200,height:860}})
 await p.route('**/*',r=>r.request().url().startsWith('file:')?r.continue():r.abort())
 const prefer=process.argv.includes('final')?'output/playwright/':'checks/interim/'
 const all=process.argv.includes('redo')
 for(const os of ['is24','ow24'])for(const job of ['timing','dialogs','forms','pilot','langs','wizard','active','save','display','words','touch','menu','states']){
   const base=prefer+(prefer.includes('interim')?os+'/'+job:job+'/'+os)
   if(!fs.existsSync(base+'/ui.jsonl'))continue
   const files=fs.readdirSync(base).filter(f=>f.endsWith('.png'))
   if(!files.length)continue
   let rows=Math.ceil(files.length/42),size=Math.ceil(files.length/rows)
   for(let i=0;i<rows;i++){
    const name=os+'-'+job+'-'+(i+1),dest=dir+'/'+name,items=files.slice(i*size,(i+1)*size)
    if(!all&&fs.existsSync(dest+'.png')&&fs.existsSync(dest+'.txt')&&fs.readFileSync(dest+'.txt','utf8')===items.join('\n'))continue
    const cols=items.length<15?4:items.length<=25?5:6,h=job==='words'?107:items.length<15?300:items.length<=25?210:170
    await p.setViewportSize({width:1200,height:Math.ceil(items.length/cols)*(h+20)})
    const body='<meta charset="utf-8"><style>body{display:grid;grid-template-columns:repeat('+cols+',1fr);margin:0;font:11px/20px Arial}div{text-align:center;background:#e6edf4;overflow:hidden;white-space:nowrap}img{object-fit:contain;height:'+h+'px;display:block;width:100%}</style>'+items.map((f,i)=>'<div><img src="'+abs(base+'/'+f)+'">'+(i+1)+' '+f.slice(0,-4).replace(os+'-','')+'</div>').join('')
    fs.writeFileSync(dest+'.html',body);await p.goto(abs(dest+'.html'))
    await p.evaluate(()=>Promise.all([...document.images].map(im=>im.decode())))
    await p.screenshot({path:dest+'.png',fullPage:true})
    fs.writeFileSync(dest+'.txt',items.join('\n'))
    console.log(name,items.length)
   }
 }
 }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1})

