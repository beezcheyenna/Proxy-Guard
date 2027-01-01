async function run(){
 const log=[]
 const order={general:['enabled'],scope:['ipv6_protect'],connection:['exit_check'],fast:['passwall_watch','udp_check'],schedule:['schedule_enabled'],health:['self_heal','resource_monitor','debug'],api:['api_enabled']}
 for(const [lang,width]of [['zh-CN',1440],['fa-IR',320],['en-US',768]]){
  const l=lang.split('-')[0]
  await openPage(lang,width);await later()
  if(l==='zh'){
   for(const file of ['form.js','ui.js']){
    const res=await p.request.get(new URL('/luci-static/resources/'+file,root).href)
    mark('luci-file.'+file,res.status(),200)
    if(res.status()===200)fs.writeFileSync('luci-'+file,await res.body())
   }
  }
  for(const [tab,keys]of Object.entries(order)){
   await gotoTab(tab);await sleep(330)
   for (const k of keys)await act(l+'.'+k,async()=>{
    const base=item(k),box=base.locator('input[type=checkbox]').first()
    const label=base.locator('label.cbi-value-title').first()
    const info=await base.evaluate(root=>{
     const t=root.querySelector('label.cbi-value-title'),u=root.querySelector('input[type=checkbox]')
     return {text:t?.innerText,for:t?.htmlFor,control:t?.control?.id||'',input:u.id,aria:u.getAttribute('aria-label'),by:u.getAttribute('aria-labelledby'),title:u.title,labels:[...u.labels].map(e=>[e.htmlFor,e.textContent.trim()]),near:u.parentNode.className}
    })
    const pre=await box.isChecked()
    const ax=await base.ariaSnapshot().catch(()=>null)
    const read=async()=>[await box.isChecked(),await box.evaluate(e=>e===document.activeElement)]
    await label.click({timeout:3900});await sleep(240)
    const change=await read()
    const name=l+'-'+k
    if(['enabled','api_enabled'].includes(k))await p.screenshot({path:name+'-title.png'})
    if(pre!==change[0]){await label.click();await sleep(230)}
    const real=base.locator('label[for="'+info.input+'"]').last()
    if(await real.count()&&await real.isVisible())await real.click({timeout:3500})
    else await box.click({timeout:3500})
    await sleep(330)
    const viaBox=await read()
    if(k==='enabled')await p.screenshot({path:name+'-widget.png'})
    if(pre!==viaBox[0]){
     if(await real.count()&&await real.isVisible())await real.click({timeout:3500})
     else await box.click({timeout:3500})
     await sleep(220)
    }
    const after=await read()
    mark('bind.'+name,{pre,change,viaBox,after,info,ax})
    mark('checkbox.'+name,[viaBox[0],after[0]],[!pre,pre])
   })
  }
  await gotoTab('general')
  const t=item('socks_port').locator('label.cbi-value-title').first()
  await t.click({timeout:4900});mark('input-label.'+l,await field('socks_port').evaluate(e=>e===document.activeElement),true)
 }
 mark('verdict',events.filter(e=>e.result==='review').map(e=>e.id),[])
}
