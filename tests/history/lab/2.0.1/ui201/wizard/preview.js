
async function plannedPreview(k){
 const modeText=k==='ru'?'Расписание сохранено, блокировка не применяется':'Schedule saved without blocking'
 await tab('schedule')
 mark(k+'.plan.initial',await field('schedule_enabled').isChecked(),false)
 await flag('schedule_enabled',true);await choose('schedule_repeat','daily')
 await choose('schedule_utc_offset','+05:45')
 await edit('schedule_start','23:00:00');await edit('schedule_end','01:00:00')
 mark(k+'.plan.form',await readSchedule(),[true,'daily','23:00:00','01:00:00','+05:45'])
 mark(k+'.plan.active',await readState())
 await screen(k+'-plan-draft')
 await p.locator('#pg-tools .pg-tools-row button').first().click()
 await wizard().waitFor({timeout:18000});await sleep(490)
 await fwd()
 for(const mode of ['monitor','disabled']){
  const key=k+'-plan-'+mode
  await wfield('mode').selectOption(mode==='monitor'?'monitor':'guard')
  await flip('enabled',mode==='monitor')
  mark(key+'.schedule',[await wfield('schedule').isChecked(),await wfield('schedule').isEnabled()],[true,true])
  await fwd(850)
  await wfield('ipv6-scope').waitFor({timeout:18000});await wfield('ipv6-scope').selectOption('custom')
  await wfield('sources6').fill('fd77:88::/64')
  await flip('ipv6-confirm',true);await fwd()
  await wizard().locator('table').waitFor()
  const rows=await wizard().locator('tr').evaluateAll(ts=>ts.map(t=>[t.firstChild.innerText,t.lastChild.innerText]))
  mark(key+'.summary',rows)
  mark(key+'.claims-saved',rows[14][1].includes(modeText),true)
  await reportDialog(key+'-4',4)
  const sr=wizard().locator('tr').nth(14)
  await sr.evaluate(x=>x.scrollIntoView({block:'center',behavior:'instant'}));await sleep(210)
  await p.screenshot({path:key+'-proof.png'})
  await p.setViewportSize({width:1240,height:1140});await sleep(460)
  await sr.evaluate(x=>x.scrollIntoView({block:'center',behavior:'instant'}))
  await sleep(170);await p.screenshot({path:key+'-desktop.png'})
  await p.setViewportSize({width,height:940});await sleep(180)
  if(mode==='monitor'){await back();await back()}
 }
 await later()
 await openPage(lang,width)
 if(await wizard().isVisible())await later()
 await tab('schedule')
 mark(k+'.plan.new-session',await field('schedule_enabled').isChecked(),false)
 await screen(k+'-plan-fresh')
}

