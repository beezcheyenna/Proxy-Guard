if (typeof process === 'undefined' || process.env.PG_HISTORY !== 'disconnected') throw new Error('Isolated historical fixture required');
'use strict'
// These checks run only against an isolated, freshly installed, disabled instance.
module.exports=async function verify({p,item,field,mark,act,sleep,later,gotoTab,edit}){
 const notify=()=>p.locator('.pg-https-notice')
 const dns=()=>item('dns_ports').locator('.add-item input').last()
 const apply=()=>p.locator('.cbi-page-actions .cbi-button-apply').first().click({timeout:5200})
 const shot=name=>p.screenshot({path:name+'.png',timeout:7000})
 const records=[]
 let stage='initial'
 // Limit the log to the fields under test. Do not retain headers, session IDs, or payloads.
 p.on('response',async response=>{
  const tag=stage
  if(response.request().method()!=='POST'||!response.url().includes('ubus'))return
  try{
   const post=response.request().postDataJSON(),reply=await response.json()
   for(const q of Array.isArray(post)?post:[post]){
    const [,obj,method,args]=q.params||[]
    if(!(obj==='proxy_guard'&&['apply','status'].includes(method)||
         obj==='uci'&&args?.config==='proxy_guard'&&['get','set','delete'].includes(method)))continue
    const result=(Array.isArray(reply)?reply:[reply]).find(x=>x.id===q.id)?.result
    const z=result?.[1],values=method==='set'?args.values:(z?.values?.main||z)
    const rec={tag,obj,method,rc:result?.[0],ok:z?.ok,confirm:z?.confirmation_required,
     mode:values?.check_mode,enabled:values?.enabled,port:values?.socks_port,phase:z?.phase}
    records.push(rec);mark('form.rpc',rec)
   }
  }catch(e){mark('observer-error',e.name)}
 })
 async function reload(){
  await p.reload({waitUntil:'domcontentloaded'})
  await p.locator('#pg-access-state').waitFor({timeout:25000})
  await sleep(1350)
  if(await p.locator('.pg-setup-wizard').last().isVisible())await later()
 }
 async function state(){
  return [await field('check_mode').inputValue(),await field('enabled').isChecked(),await field('socks_port').inputValue()]
 }
 async function probe(){
  return p.evaluate(()=>{
   const e=document.activeElement, box=e.getBoundingClientRect(),pane=e.closest('[data-tab-active]')
   const path=[]
   let visible=e!==document.body&&e!==document.documentElement&&!!box.width&&!!box.height
   for(let x=e;x&&x!==document.body;x=x.parentElement){
    const b=x.getBoundingClientRect(),s=getComputedStyle(x)
    if(s.display==='none'||s.visibility!=='visible'||+s.opacity===0||x.inert||
        (s.overflowY==='hidden'&&b.height===0)||x.dataset.tabActive==='false')visible=false
    if(x.hasAttribute('data-tab-active'))path.push([x.dataset.tab,x.dataset.tabActive,b.height,s.opacity,s.visibility])
   }
   return {focus:e.id||e.className||e.tagName,active:document.querySelector('.cbi-tabmenu li.cbi-tab,.cbi-tabmenu li.active')?.dataset.tab,
    panel:pane?.dataset.tab,visible,path,box:box.toJSON(),keyboard:e.matches(':focus-visible'),
    center:e.contains(document.elementFromPoint(box.x+box.width/2,box.y+box.height/2)),dns:!!e.closest('#cbi-proxy_guard-main-dns_ports .add-item')&&e.tagName==='INPUT'}
  })
 }
 async function focus(label,width,port){
  await p.setViewportSize({width,height:width===320?720:940})
  await gotoTab('scope');await sleep(410)
  await dns().click();await p.keyboard.press('Tab');await sleep(260)
  const a=await probe()
  mark(label+'.tab',[a.active,a.visible,!String(a.focus).endsWith('.check_mode')],['scope',true,true],a)
  await shot(label+'-tab')
  await p.keyboard.press('ArrowDown');await sleep(340)
  const b=await probe()
  mark(label+'.arrow',[b.active,b.visible,...await state()],['scope',true,'public',false,port],b)
  await shot(label+'-arrow')
  await p.keyboard.press('Shift+Tab');await sleep(260)
  const c=await probe()
  mark(label+'.reverse',[c.active,c.visible,c.dns],['scope',true,true],c)
  await shot(label+'-reverse')
 }
 async function keys(){
  const values=()=>item('dns_ports').locator('.item input').evaluateAll(els=>els.map(e=>e.value))
  await gotoTab('scope');await sleep(330)
  mark('dns.initial',await values(),['53'])
  await dns().fill('15355');await dns().press('Enter');await sleep(730)
  mark('dns.enter',await values(),['53','15355']);await shot('dns-enter')
  const row=item('dns_ports').locator('.item').filter({hasText:'15355'}).first()
  await row.focus({timeout:3200});await p.keyboard.press('Delete');await sleep(680)
  mark('dns.delete',await values(),['53']);await shot('dns-delete')
  for(const value of ['0','65536','1.5']){
   await dns().fill(value);await dns().press('Enter');await sleep(310)
   mark('dns.reject.'+value,await values(),['53'],await dns().inputValue())
   await dns().fill('')
  }
  await dns().press('Tab');await sleep(160)
 }
 async function persist(label,mode){
  const expected=[mode,false,'1071']
  stage=label
  mark(label+'.before',await state(),expected)
  if(await field('enabled').isChecked())throw Error('Unexpected enabled state')
  await apply()
  for(let i=0;i<48&&!records.some(x=>x.tag===label&&x.method==='apply');i++)await sleep(180)
  await sleep(1100)
  const rows=records.filter(x=>x.tag===label)
  mark(label+'.applied',rows.filter(x=>x.method==='apply').map(x=>[x.rc,x.ok,x.confirm]),[[0,true,false]])
  const writes=rows.filter(x=>x.method==='set')
  if(mode==='public')mark(label+'.write',[
   writes.some(x=>String(x.port)==='1071'),writes.some(x=>x.mode==='web')],[true,false])
  else mark(label+'.write',writes.some(x=>x.mode==='web'),true)
  mark(label+'.after',await state(),expected)
  await shot(label+'-applied')
  if(mode==='public')await focus('redraw-320',320,'1071')
  stage=label+'-reload'
  await reload();await gotoTab('connection');await sleep(380)
  mark(label+'.reload',await state(),expected)
  mark(label+'.notice',await notify().isVisible(),mode==='web')
  const fresh=records.filter(x=>x.tag===stage&&x.rc===0)
  mark(label+'.uci',fresh.some(x=>x.method==='get'&&x.mode===mode&&String(x.port)==='1071'),true)
  mark(label+'.status',fresh.some(x=>x.method==='status'&&x.mode===mode&&x.enabled===false),true)
  await item('check_mode').evaluate(e=>e.scrollIntoView({block:'center'}));await sleep(160)
  await shot(label+'-reload')
 }
 async function invalid(){
  stage='invalid'
  await gotoTab('general');await sleep(360)
  const fieldState=await edit('socks_port','0')
  mark('invalid.marked',fieldState.bad,true)
  await gotoTab('scope');await sleep(360)
  mark('invalid.tab',await p.locator('.cbi-tabmenu li.cbi-tab,.cbi-tabmenu li.active').first().getAttribute('data-tab'),'scope')
  await apply();await sleep(2100)
  const messages=await p.locator('.alert-message.error:visible,.alert-message.danger:visible,.modal:visible').allInnerTexts()
  mark('invalid.feedback',messages.some(m=>m.includes('65535')),true,messages.map(m=>m.slice(0,140)))
  mark('invalid.mutations',records.filter(x=>x.tag===stage&&['apply','set','delete'].includes(x.method)).length,0)
  await p.screenshot({path:'invalid-rejected.png',fullPage:true})
  await reload();mark('invalid.reload',await state(),['web',false,'1071'])
 }
 mark('initial',await state(),['public',false,'1070'])
 await act('dns',keys)
 await act('wide',()=>focus('hidden-1440',1440,'1070'))
 await act('narrow',async()=>{
  await p.setViewportSize({width:320,height:720})
  await gotoTab('general');await sleep(400)
  await edit('socks_port',1071)
  await focus('hidden-320',320,'1071')
  await persist('public','public')
 })
 await act('explicit',async()=>{
  await gotoTab('connection');await sleep(380)
  await field('check_mode').selectOption('web',{timeout:4200});await sleep(460)
  mark('explicit.notice',await notify().isVisible(),true)
  await notify().scrollIntoViewIfNeeded({timeout:4200});await shot('web-notice')
  await persist('web','web')
 })
 await act('invalid-hidden',invalid)
}
