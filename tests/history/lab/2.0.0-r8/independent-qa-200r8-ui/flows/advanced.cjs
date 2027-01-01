async function saveOnly(){
 await openPage();await later();await tab('general')
 const read=async()=>[await field('enabled').isChecked(),await field('mode').inputValue(),await field('socks_port').inputValue(),await p.locator('#pg-access-state').innerText()]
 const snap=async(id,val)=>{mark('save.'+id,await read(),val);await screen('save-'+id)}
 const reRead=async()=>{await p.reload({waitUntil:'domcontentloaded'});await p.locator('#pg-access-state').waitFor({state:'attached',timeout:35000});await sleep(2300);await later();await tab('general')}
 const orig=[false,'monitor','1070','Protection is turned off'],changed=[false,'guard','12070','Protection is turned off']
 await snap('original',orig)
 await edit('socks_port',0)
 await button('Save').click()
 await sleep(1200);mark('save.invalid',await messages());await screen('invalid-save');await dismissSaveProblem('invalid-save')
 await applyButton();mark('apply.invalid',await messages());await screen('invalid-apply');await dismissSaveProblem('invalid-apply')
 await reRead();await snap('invalid-reloaded',orig)
 await edit('socks_port',12070);await choose('mode','guard')
 await button('Save').click();await sleep(1600);await snap('staged',changed)
 await reRead();await snap('session-reloaded',changed)
 await applyButton();await sleep(4500);await snap('committed',changed)
 await reRead();await snap('committed-reloaded',changed)
 await button('Load previous confirmed settings').click();await sleep(2300)
 await screen('load-prior');mark('save.prior-message',await messages())
 if(await button('Close').isVisible())await button('Close').click()
 await sleep(450);await snap('prior-draft',orig)
 await button('Reset').click();await sleep(1400);await snap('prior-reset',changed)
 await openPage();await later();await tab('general');await snap('fresh-session',changed)
}
async function fullForms(){
 await act('wizard',wizardCase)
 await act('forms',forms)
 await act('tools',tools)
 await act('raw',rawCheck)
 await act('save-only',saveOnly)
}
async function toolsExtra(){
 const summary=async name=>mark('details.'+name,await p.locator('.pg-guard pre').evaluateAll(els=>els.map(e=>({len:e.textContent.length,head:e.textContent.slice(0,60)}))))
 for(const id of ['pg-check-details','pg-recovery-history']){
  await p.locator('#'+id+' summary').click();mark('opened.'+id,await p.locator('#'+id).evaluate(x=>x.open),true)
 }
 await summary('before');await screen('logs-before')
 await button('Clear logs and recovery history').click();await sleep(900);await summary('after');await screen('logs-cleared')
 await sleep(5100);await summary('refresh');await screen('logs-refreshed')
}
