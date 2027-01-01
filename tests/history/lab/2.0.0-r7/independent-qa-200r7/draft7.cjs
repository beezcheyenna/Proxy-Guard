async function execute7(){
 await stableForm()
 const origin=p
 const isKeep=action.includes('keep')
 await edit('socks_port','1091');await settle7('draft-start')
 mark('draft.start.value',await field('socks_port').inputValue(),'1091')
 const editor=await ctx.newPage()
 p=editor
 p.setDefaultTimeout(11000)
 await register7()
 await p.goto(url,{waitUntil:'domcontentloaded'})
 await p.locator('#pg-access-state').waitFor({state:'attached',timeout:35000})
 await wait7(visibleSetup,6000)
 if(await visibleSetup())await later()
 await tab('general')
 mark('second.clean',await field('socks_port').inputValue(),'1070')
 await flag('enabled',true)
 await choose('mode','monitor')
 await p.locator('.cbi-page-actions').getByText('Save & Apply',{exact:true}).first().click()
 const accept=button('Keep these settings'),cancel=button('Restore previous settings')
 const ready=await wait7(async()=>await accept.isVisible()&&await accept.isEnabled(),62000)
 mark('second.applied',ready,true,ready?[]:await messages())
 if(!ready){await screen('second-error');return}
 await screen('second-trial')
 await origin.bringToFront()
 const observed=await wait7(async()=>origin.getByRole('button',{name:'Keep these settings',exact:true}).first().isVisible(),7200)
 mark('draft.saw-trial',observed,true)
 await origin.screenshot({path:'first-during.png',fullPage:true})
 await editor.bringToFront()
 mark('views',await Promise.all([origin,editor].map(t=>t.evaluate(()=>document.visibilityState))))
 if(action.includes('late')){
  delayNext='setup_info'
  const captured=await wait7(()=>!!freeReply,5800)
  mark('held.info',captured,true)
 }
 await (isKeep?accept:cancel).click({timeout:7000})
 if(freeReply){
  await wait7(()=>trace.some(t=>t.method===(isKeep?'setup_confirm':'setup_cancel')),5000)
  await sleep(1100);freeReply()
 }
 mark('second.closed',await wait7(async()=>!(await accept.isVisible()),26000),true)
 await sleep(3500)
 const expected=isKeep?'Monitoring only; no access restrictions':'Protection is turned off'
 mark('second.settled',await simpleState(),expected)
 await screen('second-settled')
 await origin.bringToFront();p=origin
 mark('draft.modal.closed',await wait7(async()=>!await button('Keep these settings').isVisible(),21800),true)
 await sleep(3500)
 await settle7('first-settled')
 mark('draft.survives-other-tab',await field('socks_port').inputValue(),'1091')
 mark('draft.running-state',await simpleState(),expected)
 mark('draft.alerts',await messages())
 await sleep(6000)
 mark('draft.persist',await field('socks_port').inputValue(),'1091')
 mark('draft.after-info',await simpleState(),expected)
 mark('draft.dialog-return',await button('Keep these settings').isVisible(),false)
 await screen('draft-final')
}
