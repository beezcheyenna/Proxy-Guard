if (typeof process === 'undefined' || process.env.PG_HISTORY !== 'disconnected') throw new Error('Isolated historical fixture required');
const tool=k=>p.locator('.pg-tools-row .cbi-button').nth(k)
const actions=()=>p.locator('#view .pg-guard > .cbi-page-actions button')
async function verifyRaw(k){
 const target=catalog[k]
 const actualTitle=normalize(await tool(5).textContent())
 mark(k+'.form.button',actualTitle,target.form)
 await tool(1).click()
 const editor=p.locator('#pg-raw-editor')
 await editor.waitFor({timeout:32000});await sleep(670)
 const text=await editor.inputValue()
 const modified=text.replace(/option enabled '[01]'/,"option enabled '1'").replace(/option check_mode '[^']*'/,"option check_mode 'web'").replace(/list targets '[^']*'/,"list targets 'https://hb.pghb.app/f|200'")
 const ready=modified.includes("enabled '1'")&&modified.includes("check_mode 'web'")&&modified.includes("list targets 'https://hb.pghb.app/f|200'")&&(modified.match(/list targets /g)||[]).length===2
 mark(k+'.setup',ready,true)
 if(!ready)throw Error('raw editor factory template not as expected')
 await editor.fill(modified)
 const n=requests.length
 await actions().first().click()
 await p.waitForFunction(()=>document.body.innerText.includes('hb.pghb.app/f')&&document.querySelector('#pg-raw-editor').readOnly===false,null,{timeout:14500}).catch(()=>{})
 await sleep(720)
 const note=p.locator('p').filter({hasText:'hb.pghb.app/f'}).last()
 const result=await note.count()?await note.evaluate(e=>({
  text:e.innerText,dir:getComputedStyle(e).direction,visible:!!e.getClientRects().length,wrapped:e.scrollWidth<=e.clientWidth+1,doc:innerWidth===document.documentElement.scrollWidth
 })):{text:'',dir:'',visible:false,wrapped:false,doc:false}
 mark(k+'.raw.notice',normalize(result.text),target.notice)
 mark(k+'.raw.text-geometry',[result.visible,result.wrapped,result.doc,result.dir],[true,true,true,k==='fa'?'rtl':'ltr'])
 mark(k+'.raw.navigation',await p.locator('#view .pg-guard a[href="proxy-guard"]').count(),1)
 mark(k+'.raw.parse',requests.slice(n).filter(q=>q.method==='raw_parse').length,1)
 mark(k+'.raw.identify',{actualTitle,diagnostic:target.diagnostic,display:normalize(result.text)})
 if(result.visible){
  await note.evaluate(e=>e.scrollIntoView({block:'center',behavior:'instant'}));await sleep(160)
  await note.screenshot({path:k+'-notice.png'})
 }
 await p.screenshot({path:k+'-page.png',mask:[editor]})
}
;(async()=>{
 if(scene!=='ui-guide6')throw Error('Unexpected scenario')
 browser=await chromium.launch({executablePath:process.env.PG_CHROMIUM,headless:true,args:['--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--disable-component-update','--disable-sync']})
 mark('browser',browser.version())
 try{
  for(const [locale,w] of [['ru-RU',320],['en-US',390],['zh-CN',360],['fa-IR',320],['ja-JP',360]]){
   const k=locale.split('-')[0]
   lang=locale;width=w
   try{
    await openPage(lang,width);await later()
    if(k==='ru'||k==='en')await plannedPreview(k)
    await verifyRaw(k)
   }catch(e){mark(k+'.error',String(e).slice(0,380),'none')}
  }
  mark('no-commit-or-probe',requests.filter(q=>q.svc==='uci'?!['changes','get','state','configs'].includes(q.method):['apply','test_proxy','run_diagnostics','setup_confirm','setup_cancel','api_rotate_uuid','clear_logs'].includes(q.method)),[])
  mark('complete',true)
 }finally{await browser.close()}
})().catch(e=>{mark('driver-error',String(e).slice(0,450));process.exitCode=2})
