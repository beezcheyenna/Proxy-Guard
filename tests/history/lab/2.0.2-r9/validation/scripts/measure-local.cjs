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
  await page.setViewportSize({width:+size,height:880})
  const {html,body,parents,css:themeCSS}=JSON.parse(fs.readFileSync('trial/playwright/pilot/'+theme+'/390-'+name+'.json','utf8'))
  let out=html
  for(const [tag,cls,id] of parents)out='<'+tag+' id="'+id+'" class="'+cls+'">'+out+'</'+tag+'>'
  await page.setContent('<!doctype html><html lang="zh-cn"><meta charset="utf-8"><style>'+themeCSS+'</style><style>'+css+'</style><body class="'+body.cls+'">'+out+'</body>')
  await page.waitForTimeout(90)
  const pane=page.locator('[data-tab-title][data-tab-active=true]')
  await pane.evaluate(e=>{for(let d of e.querySelectorAll('details'))d.open=true})
  const data=await pane.evaluate(el=>{
   const b=e=>{const r=e.getBoundingClientRect(),s=getComputedStyle(e);return [e.className||e.tagName,r.x,r.y,r.width,r.height,s.display,s.gridTemplateColumns,s.gridColumn,getComputedStyle(e,':before').content]}
   return [innerWidth,document.documentElement.scrollWidth,[...document.querySelectorAll('*')].filter(e=>e.getBoundingClientRect().right>innerWidth+1).slice(0,4).map(b),[...el.querySelectorAll('.pg-https-notice,.pg-detection-heading,#pg-api-advanced,.cbi-value:not(.hidden) input.cbi-input-text')].filter(e=>e.offsetWidth).slice(0,6).map(e=>[e.id||e.className,e.offsetWidth])]
  })
  console.log(arg,JSON.stringify(data))
 }
 }finally{await browser.close()}
})()
