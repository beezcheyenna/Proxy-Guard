if (typeof process === 'undefined' || process.env.PG_HISTORY !== 'disconnected') throw new Error('Isolated historical fixture required');
const fs=require('fs'),{chromium}=require('playwright')
;(async()=>{
 const browser=await chromium.launch({executablePath:process.env.PG_CHROMIUM,headless:true,args:['--disable-background-networking','--disable-component-update','--disable-sync','--no-first-run']})
 try{
 const page=await browser.newPage({viewport:{width:390,height:844},hasTouch:true})
 await page.route('**/*',r=>r.abort())
 const css=fs.readFileSync('../src/package/root/www/luci-static/resources/view/proxy-guard/overview.js','utf8').split('const overviewStyles = `')[1].split('`;')[0]
 for(const arg of process.argv.slice(2)){
  const [theme='is24',name='general',size=390]=arg.split('/')
  await page.setViewportSize({width:+size,height:5200})
  const {html,body,parents,css:themeCSS}=JSON.parse(fs.readFileSync('trial/playwright/pilot/'+theme+'/390-'+name+'.json','utf8'))
  let out=html
  for(const [tag,cls,id] of parents)out='<'+tag+' id="'+id+'" class="'+cls+'">'+out+'</'+tag+'>'
  await page.setContent('<!doctype html><html lang="zh-cn"><meta charset="utf-8"><style>'+themeCSS+'</style><style>'+css+'</style><body class="'+body.cls+'">'+out+'</body>')
  await page.waitForTimeout(90)
  const pane=page.locator('[data-tab-title][data-tab-active=true]')
  const data=await pane.evaluate(el=>{
   const b=e=>{const r=e.getBoundingClientRect(),s=getComputedStyle(e);return [e.className||e.tagName,r.x,r.y,r.width,r.height,s.display,s.gridTemplateColumns,s.gridColumn,getComputedStyle(e,':before').content]}
   const r=el.querySelector('.pg-flag:not(.hidden)')||el.querySelector('.cbi-value:not(.hidden)')
   return [innerWidth,document.documentElement.scrollWidth,b(el),b(r),...[...r.querySelectorAll('label,.cbi-value-field,.cbi-checkbox,input[type=checkbox],.cbi-value-description')].map(b)]
  })
  console.log(arg,JSON.stringify(data))
  await pane.screenshot({path:'trial/'+theme+name+size+'-local.png'})
  if(name=='general')await page.locator('.cbi-tabmenu').screenshot({path:'trial/'+theme+'tabs'+size+'-local.png'})
 }
 }finally{await browser.close()}
})()
