async function execute7(){
 await openPage()
 if(await visibleSetup())await later()
 const label=action
 const wanted={pending:'No completed checks yet',skip:'UDP check skipped because HTTPS did not pass',pass:'Passed',fault:'Failed'}[label]
 const row=p.locator('.pg-status-row').filter({has:p.locator('strong').filter({hasText:/^UDP proxy path check$/})}).first()
 const ready=await wait7(async()=>await row.count()&&((await row.innerText()).includes(wanted)),21400)
 mark('udp.wording',ready,true,await row.allInnerTexts());mark('udp.heading',await simpleState());await screen('udp-overview')
 await button('View sanitized diagnostic report').click()
 const pane=p.locator('.modal:visible pre').last()
 await pane.waitFor({timeout:25000})
 const obj=JSON.parse(await pane.textContent());mark('diagnostic',obj)
 mark('diag.version',[obj.version,obj.package_release],['2.0.0',7])
 mark('diag.udp',[obj.udp.enabled,obj.udp.skipped,obj.udp.ok],[true,label==='skip',label==='pass'?true:label==='fault'?false:null])
 await screen('udp-diagnostic')
 const dl=p.waitForEvent('download',{timeout:12500})
 await button('Download report').click()
 await (await dl).saveAs('/mnt/out/exported.json')
 mark('diag.download-match',JSON.stringify(JSON.parse(fs.readFileSync('exported.json','utf-8')))===JSON.stringify(obj),true)
 await button('Close').click();await sleep(2200)
 mark('udp.after-handling',(await row.innerText()).includes(wanted),true,await row.innerText())
}
