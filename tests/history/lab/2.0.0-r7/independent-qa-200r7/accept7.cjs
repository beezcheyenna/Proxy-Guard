async function execute7(){
 const keep=action.includes('keep'),timeout=action.includes('timeout'),late=action.includes('late')
 const wanted=keep?'Monitoring only; no access restrictions':'Protection is turned off'
 await stableForm()
 if(action.includes('retry')){mark('retry.fault',failedOnce,true);mark('retry.newQuery',numSetup>=2&&trace.some(e=>e.method==='setup_info'&&e.rc===0),true,numSetup)}
 await settle7('initial')
 await choose('mode','monitor');await flag('enabled',true)
 if(late&&keep){
  delayNext='status'
  mark('captured.old.status',await wait7(()=>!!freeReply,9000),true)
 }
 await p.locator('.cbi-page-actions').getByText('Save & Apply',{exact:true}).first().click({timeout:6500})
 const accept=button('Keep these settings'),cancel=button('Restore previous settings')
 if(late&&keep){
  await wait7(()=>trace.some(r=>r.method==='apply'&&r.ok),5900)
  if(freeReply)freeReply()
 }
 const ready=await wait7(async()=>await accept.isVisible()&&await accept.isEnabled(),76000)
 mark('confirmation.ready',ready,true,ready?[]:await messages())
 await screen('trial')
 if(!ready)return
 if(late&&!keep&&!timeout){
  delayNext='status'
  mark('captured.before.restore',await wait7(()=>!!freeReply,7800),true)
 }
 if(!timeout){
  await (keep?accept:cancel).click({timeout:9900})
  if(late&&!keep){
   await wait7(()=>trace.some(r=>r.method==='setup_cancel'),4900)
   await sleep(300);if(freeReply)freeReply()
  }
 }
 const closed=await wait7(async()=>!await accept.isVisible()&&!await cancel.isVisible(),timeout?65000:33000)
 mark('trial.closed',closed,true)
 mark('final.automatic.state',await wait7(async()=>await simpleState()===wanted,18500),true,await simpleState())
 if(late)mark('old.reply.delivered',delivered,true)
 await sleep(2500);await settle7('automatic')
 mark('final.automatic.enabled',await field('enabled').isChecked(),keep)
 mark('final.settled.status',await simpleState(),wanted)
 mark('final.feedback',await messages())
 if(keep){
  await tab('general')
  await edit('socks_port','1087')
  await sleep(7200)
  mark('draft.survives.refresh',await field('socks_port').inputValue(),'1087')
  await screen('draft')
 }
 await p.reload({waitUntil:'domcontentloaded'})
 await p.locator('#pg-access-state').waitFor({state:'attached',timeout:28000});await sleep(2200)
 if(await visibleSetup())await later()
 await tab('general');await settle7('reload')
 mark('reload.enabled',await field('enabled').isChecked(),keep)
 mark('reload.status',await simpleState(),wanted)
 mark('reload.unapplied.draft',await field('socks_port').inputValue(),'1070')
}
