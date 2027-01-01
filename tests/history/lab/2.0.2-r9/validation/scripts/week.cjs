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

  const dd=page.locator('[data-name="schedule_weekdays"] .cbi-dropdown')
  const x=await dd.evaluate(el=>{
    for(let [i,li] of Array.from(el.querySelectorAll(':scope>ul>li[data-value]')).entries()){
      li.setAttribute('display',String(i));li.setAttribute('selected','');li.querySelector('input').checked=true
    }
    const b=e=>{const r=e.getBoundingClientRect();return [r.top,r.bottom,r.height,r.width,e.scrollHeight-e.clientHeight]}
    return [b(el),b(el.children[0]),b(el.querySelector('li[data-value="1"]')),b(el.querySelector('li[data-value="7"]'))]
  })
  console.log(arg,x[0].slice(2),x[1].slice(2),x[2][0]-x[0][0],x[0][1]-x[3][1])
  await dd.screenshot({path:'trial4/'+theme+size+'-local.png'})
 }
 }finally{await browser.close()}
})()
