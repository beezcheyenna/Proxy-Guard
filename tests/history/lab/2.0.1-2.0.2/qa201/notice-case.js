async function noticeChecks(){
 for(const language of ['zh-CN','en-US','fa-IR','ru-RU','ja-JP']){
  const lng=language.split('-')[0]
  await openPage(language,390)
  await p.evaluate(()=>document.fonts.ready)
  if(await wizard().isVisible()){
   await wizard().locator('.pg-setup-footer button').first().click()
   await sleep(730)
  }
  const path='luci-static/resources/view/proxy-guard/overview.js'
  const rsp=await p.request.get(new URL('/'+path,root).href)
  const hash=require('crypto').createHash('sha256').update(await rsp.body()).digest('hex')
  mark('served.'+lng,[rsp.status(),hash],[200,require('./expected.json')[path]])
  await act('native-'+lng,async()=>mark('native.'+lng,await require('./layout.js')(p)))
  await gotoTab('connection')
  const select=field('check_mode')
  for(const w of [390,320,360,768,1440]){
   await p.setViewportSize({width:w,height:w<500?920:1000})
   await sleep(220)
   let baseline
   for(const [i,mode] of ['public','web','public'].entries()){
    const id=lng+'-'+w+'-'+mode+'-'+i
    if(i)await select.selectOption(mode)
    const note=p.locator(mode==='public'?'.pg-heartbeat-notice':'.pg-https-notice')
    await note.waitFor({state:'visible',timeout:4500});await sleep(250)
    await select.evaluate(el=>{const r=el.closest('.cbi-value').getBoundingClientRect();scrollTo({top:scrollY+r.top-(innerWidth<500?112:128),left:0,behavior:'instant'})})
    await sleep(100)
    const state=await note.evaluate((el,mode)=>{
     const visible=x=>x.offsetWidth>0&&getComputedStyle(x).visibility==='visible'
     const method=document.querySelector('#cbi-proxy_guard-main-check_mode')
     const notices=[...document.querySelectorAll('.pg-heartbeat-notice,.pg-https-notice')].filter(visible)
     const heading=[...document.querySelectorAll('.pg-detection-heading')].find(visible)
     const m=method.getBoundingClientRect(),n=el.getBoundingClientRect(),h=heading.getBoundingClientRect()
     const field=heading.closest('.cbi-value')
     return {
      active:method.querySelector('select').value,visible:notices.length,
      below:n.top>=m.bottom-1 && !method.contains(el),above:n.bottom<h.top+1 && !field?.contains(el),
      stable:!field?.textContent.includes('hb.pghb.app'),
      official:el.textContent.includes('hb.pghb.app')&&el.textContent.includes('X25519MLKEM768'),
      wrapped:n.left>=-.5&&n.right<=innerWidth+.5&&el.scrollWidth<=el.clientWidth+1&&document.documentElement.scrollWidth<=innerWidth,
      role:el.getAttribute('role'),heading:heading.innerText,lang:document.documentElement.lang,dir:getComputedStyle(el).direction,
      top:n.top-m.bottom,left:n.left,width:n.width,height:n.height,after:h.top-n.bottom,color:getComputedStyle(el).color,text:el.textContent
     }
    },mode)
    if(i===0)baseline=state
    const aligned=['top','left','width'].every(k=>Math.abs(state[k]-baseline[k])<=1)
    mark('notice.'+id,[state.active,state.visible,state.below,state.above,state.stable,state.official,state.wrapped,state.role,state.dir,aligned],[mode,1,true,true,true,mode==='public',true,'note',lng==='fa'?'rtl':'ltr',true],state)
    if(i<2 && (lng==='zh'||w===320||w===1440))await p.screenshot({path:id+'.png',timeout:16000})
   }
  }
  mark('restored.'+lng,await select.inputValue(),'public')
 }
 mark('notice.finished',true,true)
}
