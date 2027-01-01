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

  const fragment=fs.readFileSync('../src/package/root/www/luci-static/resources/view/proxy-guard/overview.js','utf8').split('const renderTargets = o.renderFrame;')[1].split('        numbers(')[0]
  const items=await pane.evaluate((frame)=>{
   const list=[...frame.querySelectorAll('.cbi-dynlist > .item > span')]
   return list.map(e=>e.textContent)
  })
  await pane.evaluate((frame,fragment)=>{
   const renderTargets=()=>frame, o={}
   const E=(tag,attr,content)=>{const e=document.createElement(tag); e.className=attr.class;e.append(...content);return e}
   eval(fragment)
   o.renderFrame()
   frame.dispatchEvent(new Event('cbi-dynlist-change'))
  },fragment)
  const result=await pane.evaluate(frame=>[...frame.querySelectorAll('.pg-target-status')].map(e=>[e.parentElement.textContent,e.getClientRects().length,e.offsetWidth,e.offsetHeight,e.parentElement.clientWidth,e.parentElement.scrollWidth]))
  if(items.length!==result.length||result.some((e,i)=>e[0]!==items[i]||e[1]!==1||e[4]<e[5]))throw Error(JSON.stringify(result))
  console.log(arg,result.map(x=>x.slice(1)))
  await page.locator('[data-name="targets"] .cbi-dynlist').screenshot({path:'trial3/'+theme+size+'-local.png'})
 }
 }finally{await browser.close()}
})()
