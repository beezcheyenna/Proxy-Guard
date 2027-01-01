async function toggleActive(){
 await tab('general')
 mark('toggle.before',[await field('mode').inputValue(),await field('enabled').isChecked(),await field('socks_port').inputValue()])
 await screen('mode-before')
 for (const next of ['monitor','guard']){
  await choose('mode',next);await sleep(500)
  mark('toggle.draft.'+next,await p.locator('#pg-access-state').innerText())
  await screen('mode-draft-'+next)
  await applyButton()
  const keep=button('Keep these settings')
  await keep.waitFor({state:'visible',timeout:19000})
  await p.waitForFunction(()=>Array.from(document.querySelectorAll('button')).some(b=>b.textContent.trim()==='Keep these settings'&&!b.disabled),undefined,{timeout:48000})
  mark('toggle.ready.'+next,await p.locator('.modal').last().innerText());await screen('mode-'+next+'-ready')
  await keep.click();await keep.waitFor({state:'hidden',timeout:18000})
  await sleep(2800);await p.reload({waitUntil:'domcontentloaded'})
  await p.locator('#pg-access-state').waitFor({state:'visible',timeout:26000});await sleep(1200)
  await tab('general')
  mark('toggle.reload.'+next,[await field('mode').inputValue(),await field('enabled').isChecked()],[next,true])
  const expected=next==='monitor'?'Monitoring only; no access restrictions':'Internet access allowed'
  await p.waitForFunction(text=>document.querySelector('#pg-access-state')?.textContent===text,expected,{timeout:41000}).catch(()=>{})
  mark('toggle.access.'+next,await p.locator('#pg-access-state').innerText(),expected)
  await screen('mode-'+next+'-after')
 }
}
