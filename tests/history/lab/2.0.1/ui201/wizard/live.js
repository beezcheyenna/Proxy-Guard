if (typeof process === 'undefined' || process.env.PG_HISTORY !== 'disconnected') throw new Error('Isolated historical fixture required');

const finish=process.argv[3]||"keep"; let lang=process.argv[4]||"zh-CN", width=+(process.argv[5]||1240)
const modal=()=>p.locator('body.modal-overlay-active .modal').last()
const wfield=k=>p.locator('#pg-setup-'+k)
const fwd=async(ms=440)=>{await wizard().locator('.pg-setup-footer button').last().click({timeout:9000});await sleep(ms)}
const back=async()=>{await wizard().locator('.pg-setup-footer button').nth(1).click();await sleep(430)}
async function reportDialog(key,step,more=true){
 await modal().waitFor({state:'visible',timeout:9000})
 const data=await modal().evaluate(async e=>{
  const bounds=t=>{const r=t.getBoundingClientRect();return [r.x,r.y,r.width,r.height]}
  const caption=t=>(t.tagName==='SELECT'?t.selectedOptions[0]?.innerText:t.innerText||t.value||'').trim().slice(0,500)
  const visible=t=>t.offsetWidth>0&&getComputedStyle(t).visibility!=='hidden'
  const els=[...e.querySelectorAll('h4,h3,p,label,button,th,td,input,textarea,select')].filter(visible)
  const buttons=els.filter(x=>x.tagName==='BUTTON'), rowReferences=[]
  for(const t of els){
   const [x,y,w,h]=bounds(t),s=getComputedStyle(t)
   const label=caption(t)
   let estimate=null
   if(t.tagName==='SELECT'){const c=document.createElement('canvas').getContext('2d');c.font=s.font;estimate=[Math.round(c.measureText(label).width),Math.round(w-parseFloat(s.paddingLeft)-parseFloat(s.paddingRight))]}
   rowReferences.push({tag:t.tagName,id:t.id,label,box:[x,y,w,h],outside:x<-.55||x+w>innerWidth+.55,delta:[t.scrollWidth-t.clientWidth,t.scrollHeight-t.clientHeight],estimate})
  }
  let overlap=0
  for(const [n,a]of buttons.entries())for(const b of buttons.slice(n+1)){
   const x=a.getBoundingClientRect(),y=b.getBoundingClientRect()
   if(Math.min(x.right,y.right)>Math.max(x.left,y.left)+.05&&Math.min(x.bottom,y.bottom)>Math.max(x.top,y.top)+.05)overlap++
  }
  const seen=[]
  for(const b of buttons){
   b.scrollIntoView({block:'center',behavior:'instant'})
   await new Promise(requestAnimationFrame)
   const [x,y,w,h]=bounds(b)
   const hit=(a,z)=>b.contains(document.elementFromPoint(a,z))
   seen.push([caption(b),!b.disabled,hit(x+w/2,y+h/2),hit(x+2,y+h/2),hit(x+w-2,y+h/2),b.clientWidth>=b.scrollWidth,b.clientHeight>=b.scrollHeight])
  }
  let root=e
  for(let t=e;t&&t.tagName!=='BODY';t=t.parentElement)if(t.scrollHeight>t.clientHeight+2 && /(auto|scroll)/.test(getComputedStyle(t).overflowY))root=t
  root.scrollTop=0
  return {all:e.innerText,dir:getComputedStyle(e.querySelector('.pg-setup-wizard')||e).direction,width:innerWidth,page:document.documentElement.scrollWidth,
   modal:[e.clientWidth,e.scrollWidth],rows:rowReferences,overlap,buttons:seen,scroll:[root.clientHeight,root.scrollHeight],lbl:[...e.querySelectorAll('label[for]')].filter(x=>!x.control||x.control.id!==x.htmlFor).map(x=>x.htmlFor)}
 })
 mark(key+'.read',data)
 mark(key+'.geometry',[data.page<=data.width,data.modal[1]<=data.modal[0]+1,data.overlap,data.rows.filter(v=>v.outside).length,data.lbl.length],[true,true,0,0,0])
 mark(key+'.buttons',data.buttons.every(a=>a.slice(a[1]?2:5).every(Boolean)),true)
 mark(key+'.substitution',/%[sd]|undefined|\[object Object\]|\bNaN\b/.test(data.all),false)
 if(step)mark(key+'.progress',data.all.includes(step+' / 4'),true)
 if(step)mark(key+'.rtl',data.dir,lang==='fa-IR'?'rtl':'ltr')
 await sleep(100);await p.screenshot({path:key+'.png'})
 if(more&&data.scroll[1]>data.scroll[0]+2){
  await modal().evaluate(e=>{for(let t=e;t&&t.tagName!=='BODY';t=t.parentElement)if(t.scrollHeight>t.clientHeight+2 && /(auto|scroll)/.test(getComputedStyle(t).overflowY))t.scrollTop=t.scrollHeight})
  await sleep(180);await p.screenshot({path:key+'-end.png'})
 }
 return data
}
async function flip(id,on){
 const e=wfield(id)
 if(await e.isChecked()!==on)await p.locator('label[for="pg-setup-'+id+'"]').last().click()
 await sleep(95);mark('flip.'+id,await e.isChecked(),on)
}
const readState=async()=>p.evaluate(()=>({heading:document.querySelector('#pg-access-state')?.innerText,rows:[...document.querySelectorAll('.pg-status-row')].map(el=>[el.firstChild?.innerText,el.lastChild?.innerText]),draft:document.querySelector('[data-indicator="proxy-guard-draft"]')?.innerText}))
async function begin(key){
 await openPage(lang,width)
 await wizard().waitFor({timeout:33000})
 mark('current.before',await readState())
 await reportDialog(key+'-1',1)
 const active=await wfield('if-br-lan').isChecked()
 mark('first.br-lan',active,true)
 if(!active)await flip('if-br-lan',true)
 await fwd();await wfield('mode').waitFor()
}
async function scopeFields(key){
 await wfield('ipv6-scope').waitFor({timeout:18500})
 await wfield('ipv6-scope').selectOption('custom')
 await wfield('sources4').fill('10.77.0.0/24')
 await wfield('sources6').fill('fd77:88::/64')
 await flip('ipv6-confirm',true)
 const ports=[await wfield('proxy_ports').inputValue(),await wfield('dns_ports').inputValue()]
 mark(key+'.prefill',ports)
 await reportDialog(key+'-3',3)
 await fwd();await wizard().locator('table').waitFor()
 const rows=await wizard().locator('tr').evaluateAll(ts=>ts.map(t=>[t.firstChild.innerText,t.lastChild.innerText]))
 mark(key+'.review',rows)
 mark(key+'.summary',[rows.length,rows[2][1].includes('br-lan'),rows[3][1],rows[4][1],...ports.map((v,i)=>v.trim().split(/\s+/).filter(Boolean).every(s=>rows[10+i][1].split(/,\s*/).includes(s)))],[16,true,'10.77.0.0/24','fd77:88::/64',true,true])
 await reportDialog(key+'-4',4)
 return rows
}
async function live(){
 await begin('wizard')
 const preset=wfield('mode'),port=wfield('socks')
 mark('preset.initial',[await preset.inputValue(),await port.inputValue(),await wfield('client').inputValue(),await wfield('auto').isChecked(),await wfield('schedule').isDisabled()])
 const modes=[]
 for(const x of ['monitor','boot','guard']){
  await preset.selectOption(x);await sleep(260)
  const msg=await wizard().locator('[role=status]').innerText()
  modes.push(msg);mark('preset.'+x,[msg,await wfield('watch').isDisabled(),await wfield('watch').isChecked()])
  if(x!=='guard'&&finish==='keep')await reportDialog('wizard-2-'+x,2)
 }
 mark('preset.descriptions',new Set(modes).size,3)
 await flip('enabled',true)
 await wfield('client').selectOption('passwall')
 await flip('watch',true)
 await flip('auto',true)
 await reportDialog('wizard-2',2)
 const expected=await port.inputValue()
 await fwd(850)
 const rows=await scopeFields('wizard')
 mark('summary.preset',[rows[1][1],rows[7][1],rows[9][1]],['保护模式','passwall',expected])
 await fwd(100)
 const actions=modal().locator('.pg-dialog-actions button')
 const keep=actions.last(),cancel=actions.first()
 try{await keep.waitFor({state:'visible',timeout:55000})}catch(e){mark('apply.alerts',await p.locator('.alert-message:visible').allInnerTexts());throw e}
 mark('trial.controls',await actions.allInnerTexts(),['立即恢复原配置','保留新配置'])
 const d=await reportDialog('trial',0)
 mark('trial.wait',d.all.includes('120') ? await keep.isDisabled():null,d.all.includes('120')?true:undefined)
 if(finish!=='cancel'){
  await p.waitForFunction(()=>!!document.querySelector('body.modal-overlay-active .modal .pg-dialog-actions button:last-child:enabled'),undefined,{timeout:118000})
  const ready=await reportDialog('ready',0)
  mark('trial.countdown',/请在 \d+ 秒内确认/.test(ready.all),true)
  mark('trial.explained',ready.all.includes('关闭页面不会停止自动回退计时。'),true)
  if(finish==='close'){
   mark('close.start',Date.now());await p.close();await sleep(37100);await openPage(lang,width)
  }else await keep.click({timeout:6000})
 }else await cancel.click({timeout:6500})
 if(finish!=='close'){
  await sleep(6500)
  mark('trial.outcome',await readState())
  await p.reload({waitUntil:'domcontentloaded'})
  await p.locator('#pg-access-state').waitFor({state:'attached',timeout:35000})
 }
 await sleep(2700)
 mark('wizard.finish.'+finish,await field('enabled').isChecked(),finish==='keep')
 mark('wizard.modal-return',await wizard().isVisible())
 if(await wizard().isVisible())await later()
 await tab('general');await screen('final')
 mark('state.after',await readState())
 if(finish==='keep'){
  for(let i=1;i<=3;i++){await sleep(9600);mark('state.sample'+i,await readState())}
  await screen('settled')
  const old=await field('socks_port').inputValue()
  await edit('socks_port','12070')
  await choose('mode','monitor')
  await sleep(1600)
  mark('changed.only.form',{old,value:await field('socks_port').inputValue(),mode:await field('mode').inputValue(),state:await readState()})
  await screen('draft')
 }
}

