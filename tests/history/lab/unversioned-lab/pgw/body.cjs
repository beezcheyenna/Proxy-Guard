if (typeof process === 'undefined' || process.env.PG_HISTORY !== 'disconnected') throw new Error('Isolated historical fixture required');

const target=process.argv[3]
async function report(stage,tag){
 const r=await wizard().evaluate(w=>{
  function rect(b){return [b.x,b.y,b.width,b.height].map(v=>Math.round(v*100)/100)}
  function css(x,ps=''){
   const s=getComputedStyle(x,ps||null)
   return Object.fromEntries('display position width height boxSizing top left margin padding alignItems alignSelf justifyContent lineHeight fontSize fontFamily textAlign verticalAlign transform appearance content opacity'.split(' ').map(k=>[k,s[k]]))
  }
  function desc(x){return {tag:x.tagName,id:x.id,cls:x.className,b:rect(x.getBoundingClientRect()),s:css(x),before:css(x,'::before'),after:css(x,'::after')}}
  function text(x){const range=document.createRange();range.selectNodeContents(x);return {label:x.textContent,rect:rect(range.getBoundingClientRect()),lines:[...range.getClientRects()].map(rect)}}
  const toggles=[...w.querySelectorAll('.pg-setup-toggle label')].map(l=>{const i=l.querySelector('input'),s=l.querySelector('span');return {label:desc(l),input:desc(i),on:i.checked,disabled:i.disabled,span:desc(s),text:text(s)}})
  const buttons=[...w.querySelectorAll('.pg-setup-footer button')].map(b=>({button:desc(b),text:text(b),clipped:b.scrollWidth>b.clientWidth+1||b.scrollHeight>b.clientHeight+1}))
  const fields=[...w.querySelectorAll('.pg-setup-field')].filter(f=>f.getClientRects().length).map(f=>({text:text(f.querySelector('label')),input:desc(f.querySelector('select,input,textarea'))}))
  const frame=w.closest('.modal')||w.parentElement
  return {title:frame.querySelector('h4,h3,h2,.modal-title')?.textContent,screen:[innerWidth,innerHeight],over:document.documentElement.scrollWidth-innerWidth,frame:desc(frame),wizard:desc(w),toggles,buttons,fields}
 })
 const id=target+'-'+stage+'-'+tag
 fs.appendFileSync('geometry.jsonl',JSON.stringify({id,...r})+'\n')
 console.log(id,r.title,JSON.stringify(r.buttons.map(b=>b.text.label)))
}
async function capture(stage){
 for(const [width,height]of [[1440,1000],[390,844],[320,740],[768,1024],[561,925],[560,925]]){
  await p.setViewportSize({width,height})
  await p.mouse.move(2,2)
  await p.evaluate(async()=>{await document.fonts.ready;for(const x of document.querySelectorAll('.modal,.modal-overlay,#modal_overlay'))x.scrollTop=0;window.scrollTo(0,0)})
  await sleep(170)
  await report(stage,''+width)
  if(![1440,390,320].includes(width))continue
  const id=target+'-'+stage+'-'+width
  await p.screenshot({path:id+'-page.png',animations:'disabled'})
  const footer=wizard().locator('.pg-setup-footer')
  const clipped=await footer.evaluate(x=>x.getBoundingClientRect().bottom>innerHeight || (x.closest('.modal')&&x.getBoundingClientRect().bottom>x.closest('.modal').getBoundingClientRect().bottom))
  if(clipped){
   await footer.evaluate(x=>x.scrollIntoView({block:'end',behavior:'instant'}));await sleep(220)
   await p.screenshot({path:id+'-bottom.png',animations:'disabled'})
  }
  await p.setViewportSize({width,height:2000})
  await p.evaluate(()=>{for(const x of document.querySelectorAll('.modal,.modal-overlay,#modal_overlay'))x.scrollTop=0;window.scrollTo(0,0)})
  await sleep(190)
  const m=p.locator('.modal').filter({has:p.locator('.pg-setup-wizard')}).last()
  if(await m.isVisible())await m.screenshot({path:id+'-dialog.png',animations:'disabled',timeout:5000}).catch(()=>{})
 }
 await p.setViewportSize({width:1440,height:1000});await sleep(200)
}
async function forward(index,selector){
 const btn=wizard().locator('.pg-setup-footer button').last()
 console.log(index,await btn.innerText())
 await btn.click()
 await p.locator(selector).waitFor({state:'attached',timeout:16000})
 await sleep(530)
}
async function start(){
 await openPage('zh-CN',1440)
 await wizard().waitFor({state:'visible'})
 mark('revision',await p.locator('.pg-log-actions p[dir=ltr]').innerText(),'2.0.2 (r5)')
 mark('theme',await p.evaluate(()=>[...document.querySelectorAll('link[rel=stylesheet]')].map(l=>new URL(l.href).pathname)))
 await capture(1)
 const first=wizard().locator('.pg-setup-toggle input').first()
 if(!(await first.isChecked()))await first.evaluate(e=>e.closest('label').click())
 await forward(1,'#pg-setup-mode')
 await capture(2)
 await p.locator('#pg-setup-mode').selectOption('monitor')
 await forward(2,'#pg-setup-ipv6-scope')
 await capture(3)
 await p.locator('#pg-setup-ipv6-scope').selectOption('custom')
 await p.locator('#pg-setup-sources4').fill('10.77.0.0/24')
 await p.locator('#pg-setup-sources6').fill('fd77:88::/64')
 const conf=p.locator('#pg-setup-ipv6-confirm')
 if(!(await conf.isChecked()))await conf.evaluate(e=>e.closest('label').click())
 await forward(3,'.pg-setup-review')
 await capture(4)
 await wizard().locator('.pg-setup-footer button').first().click()
 await sleep(350)
 mark('dismissed',!await wizard().isVisible(),true)
}
;(async()=>{
 browser=await chromium.launch({executablePath:process.env.PG_CHROMIUM,headless:true,args:['--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--disable-component-update','--disable-sync']})
 mark('browser',browser.version())
 try{await start();mark('complete',true)}
 catch(e){console.error(e.stack?.slice(0,850));process.exitCode=2;if(p)await screen('failure').catch(()=>{})}
 finally{await browser.close()}
})()

