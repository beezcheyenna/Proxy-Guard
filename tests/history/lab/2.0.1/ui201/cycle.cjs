async function run(){
 const copy=require('./copy.json')
 const languages=['zh-CN','fa-IR','ru-RU','ja-JP','en-US','zh-CN']
 await openPage(languages[0],320)
 for(const [i,lang]of languages.entries()){
  const l=lang.split('-')[0],id=i+'-'+l
  if(i){
   await ctx.setExtraHTTPHeaders({'Accept-Language':lang+','+l})
   await p.reload({waitUntil:'domcontentloaded',timeout:35000})
   await p.locator('#proxy-guard-status').waitFor({state:'attached',timeout:45000});await sleep(1180)
  }
  if(await wizard().isVisible())await later()
  const headers=await p.locator('.cbi-tabmenu [data-tab] a').allInnerTexts()
  const langData=await p.evaluate(()=>[document.documentElement.lang,getComputedStyle(document.querySelector('.pg-guard')).direction,innerWidth,document.documentElement.scrollWidth])
  mark('cycle.'+id,[headers.map(t=>t.trim()),langData[1],langData[2]===langData[3]],[copy[l].titles,l==='fa'?'rtl':'ltr',true],langData)
  await gotoTab('general')
  await p.screenshot({path:'cycle-'+id+'.png',fullPage:true})
 }
 for(const lang of languages.slice(0,5)){
  const l=lang.split('-')[0]
  await openPage(lang,320);await later()
  const set=async(k,v)=>{await field(k).selectOption(v,{timeout:3200});await sleep(360)}
  const tick=async(k)=>{
   const box=item(k).locator('input[type=checkbox]').first(),label=item(k).locator('.cbi-checkbox label').first()
   if(!(await box.isChecked())){
    if(await label.count())await label.click({timeout:3500});else await box.click({timeout:3500})
    await sleep(480)
   }
   return await box.isChecked()
  }
  const snap=async id=>{
   await p.evaluate(()=>window.scrollTo(0,0))
   const read=await p.evaluate(()=>{
    const root=document.querySelector('.pg-guard')
    const active=root.querySelector('[data-tab-active=true]')
    const text=active.innerText
    const selects=[...active.querySelectorAll('select')].filter(e=>e.getClientRects().length).map(e=>{
     const c=document.createElement('canvas').getContext('2d'),s=getComputedStyle(e),t=e.selectedOptions[0]?.text||''
     c.font=s.font;return [e.id,e.value,t,e.clientWidth,Math.round(c.measureText(t).width),s.font]
    })
    const tips=[...active.querySelectorAll('[title]')].filter(e=>e.getClientRects().length).map(e=>e.title.slice(0,100))
    return {text,selects,tips,dir:getComputedStyle(root).direction,width:innerWidth,doc:document.documentElement.scrollWidth,active:active.dataset.tab,slots:text.match(/%(?:\d+\$)?[dfs]|\[object Object\]|undefined/g)||[],apiSecret:!!document.querySelector('#pg-api-uuid')?.value}
   })
   if(read.apiSecret)throw Error('unexpected credential in disabled API')
   mark('setting.'+l+'-'+id,[read.doc===read.width,read.slots],[true,[]],read)
   await p.screenshot({path:l+'-'+id+'.png',fullPage:true})
  }
  await act(l+'-general',async()=>{
   await gotoTab('general')
   const port=field('socks_port')
   await port.fill('0');await port.press('Tab');await sleep(310)
   await snap('bad-port');await port.fill('1070');await port.press('Tab')
   await set('mode','guard');await snap('draft-guard')
  })
  await act(l+'-schedule',async()=>{
   await gotoTab('schedule')
   mark(l+'.schedule-enable',await tick('schedule_enabled'),true)
   await set('schedule_repeat','weekdays');await set('schedule_utc_offset','+08:00')
   await field('schedule_start').fill('23:00');await field('schedule_end').fill('01:00')
   await field('schedule_end').press('Tab');await sleep(370)
   await snap('weekdays')
  })
  await act(l+'-connection',async()=>{
   await gotoTab('connection')
   await tick('exit_check');await set('exit_provider','text')
   await snap('exit-third')
   await set('check_mode','web');await set('exit_provider','public');await snap('check-third')
  })
  await act(l+'-client',async()=>{
   await gotoTab('fast')
   await tick('passwall_watch');await tick('client_auto_ports');await tick('passwall_log_watch');await tick('udp_check')
   await snap('client-auto')
  })
  await act(l+'-api',async()=>{
   await gotoTab('api')
   mark(l+'.api-enable',await tick('api_enabled'),true)
   await snap('standard')
   await set('diagnostics_enabled','1')
   const values=await field('diagnostics_enabled').evaluate(e=>[...e.options].map(o=>o.textContent))
   mark(l+'.endpoints',values,copy[l].diag)
   await field('api_default_seconds').fill('3601');await field('api_default_seconds').press('Tab')
   await sleep(320)
   await snap('detailed')
   await p.setViewportSize({width:1440,height:960});await sleep(350);await snap('detailed-wide')
  })
 }
 mark('verdict',events.filter(e=>e.result==='review').map(e=>e.id),[])
}
