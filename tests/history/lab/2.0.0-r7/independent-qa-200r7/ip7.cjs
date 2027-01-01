async function execute7(){
 await openPage()
 if(await visibleSetup())await later()
 const row=p.locator('.pg-status-row').filter({hasText:'IPv6 protection scope'}).first()
 const want=action==='changed'?'New IPv6 prefixes detected':'Awaiting verification'
 const ready=await wait7(async()=>await row.count()&&((await row.innerText()).includes(want)),15000)
 mark('scope.render',{title:await simpleState(),text:await row.allInnerTexts()})
 mark('scope.current',ready,true);await screen('scope-status')
 await tab('scope');await screen('scope-form')
 mark('scope.enabled',await field('ipv6_protect').isChecked(),true)
 await sleep(6500)
 mark('scope.after-sample',!!await row.count()&&(await row.innerText()).includes(want),true)
}
