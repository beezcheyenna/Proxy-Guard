async function portCheck6(){
 await openPage();await later();await tab('scope')
 const keys=['proxy_ports','dns_ports']
 const input=k=>item(k).locator('input:not([type=hidden]):visible').last()
 const list=async k=>item(k).evaluate(el=>{
   const values=[...el.querySelectorAll('.item')].map(e=>e.dataset.value||e.querySelector('input')?.value||e.innerText.trim())
   const hidden=[...el.querySelectorAll('input[type=hidden]')].map(e=>e.value)
   return [...new Set(values.concat(hidden))]
 })
 const resetBox=async k=>{const e=input(k);await e.fill('');await e.press('End');await sleep(300)}
 const add=async(k,z,style)=>{
  const e=input(k);await resetBox(k);await e.click()
  if(style==='roll')await p.evaluate(()=>{if(!window.portEvents){window.portEvents=[];for(const kind of ['keydown','keyup','input'])document.addEventListener(kind,event=>window.portEvents.push([event.type,event.key||'',event.target.value,event.isTrusted,Date.now()]),true)}window.portEvents.length=0})
  await e.evaluate(el=>{
   const records=[];el.__sequence=records
   for(const type of ['keydown','keyup','input','blur','paste'])el.addEventListener(type,ev=>records.push([type,ev.key||'',el.value,ev.isTrusted,Date.now()]),{passive:true})
  })
  if(style==='roll'){
   for(const c of z.slice(0,-1))await e.press(c)
   const key=z.slice(-1)
   await p.keyboard.down(key);await sleep(32);await p.keyboard.down('Enter');await sleep(35)
   await p.keyboard.up(key);await p.keyboard.up('Enter')
  } else if(style==='paste'){
   await p.keyboard.insertText(z);await e.press('Enter')
  } else {
   for(const c of z)await e.press(c)
   await sleep(400);await e.press('Enter')
  }
  await sleep(400)
  const got=await list(k),records=await e.evaluate(el=>el.__sequence)
  mark([k,style,z].join('.'),got.includes(z),['1','65535'].includes(z),{got,records})
  if(style==='roll'){
   const events=await p.evaluate(()=>window.portEvents)
   const enter=events.findIndex(a=>a[0]==='keydown'&&a[1]==='Enter'&&a[3])
   mark(k+'.overlap.'+z,enter>0&&events.slice(enter+1).some(a=>a[0]==='keyup'&&a[1]===z.slice(-1)&&a[3]),true,events)
   await screen([k,style,z].join('-'))
  }
 }
 mark('master-off',await field('enabled').isChecked(),false)
 const old={}
 for(const k of keys)old[k]=await list(k)
 for(const k of keys){
  for(const z of ['0','65536'])await add(k,z,'roll')
  for(const z of ['-1','1.5'])await add(k,z,'paste')
  await add(k,'0','slow')
  await resetBox(k)
 }
 await button('Save').click();await sleep(1500);await applyButton()
 await sleep(1800);await screen('after-reject');await reload4();await tab('scope')
 for(const k of keys)mark(k+'.reject-reload',await list(k),old[k])
 for(const [k,z] of [['proxy_ports','1'],['dns_ports','65535']])await add(k,z,'roll')
 await button('Save').click();await sleep(1500);await applyButton()
 await sleep(1800);await reload4();await tab('scope')
 for(const [k,z] of [['proxy_ports','1'],['dns_ports','65535']]){
  const values=await list(k)
  mark(k+'.valid-reload',values.includes(z)&&old[k].every(x=>values.includes(x)),true,values)
 }
 await screen('valid-values')
}

