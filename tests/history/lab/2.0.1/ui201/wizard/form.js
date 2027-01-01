
async function invalidStep(k){
 const port=wfield('socks')
 for(const val of ['0','65536','1.5','1','65535','12070']){
  await port.fill(val)
  const valid=await port.evaluate(x=>x.validity.valid)
  mark(k+'.number.'+val,valid,['1','65535','12070'].includes(val))
  if(!valid){await fwd();mark(k+'.error.'+val,[await port.isVisible(),await wizard().locator('[role=alert]').innerText()]);if(val==='0')await reportDialog(k+'-badport',2)}
 }
 mark(k+'.auto-switched-off',await wfield('auto').isChecked(),false)
 await port.fill('12070')
}
async function locale(){
 for(const [code,w]of [['fa-IR',320],['ru-RU',320],['ja-JP',360],['en-US',390],['zh-CN',320]]){
  lang=code;width=w
  const k=code.split('-')[0]
  await act(k,async()=>{
   await begin(k)
   const presets=[]
   for(const preset of ['monitor','guard','boot']){
    await wfield('mode').selectOption(preset)
    const note=await wizard().locator('p[role="status"]').innerText()
    mark(k+'.'+preset+'.note',note)
    presets.push(note)
    mark(k+'.'+preset+'.watch',await wfield('watch').isDisabled(),preset==='boot')
    if(preset==='boot'||preset==='monitor')await reportDialog(k+'-2-'+preset,2)
   }
   await flip('enabled',false)
   presets.push(await wizard().locator('p[role="status"]').innerText())
   await reportDialog(k+'-2-off',2)
   mark(k+'.notes.unique',new Set(presets).size,4)
   await flip('enabled',true)
   await wfield('mode').selectOption('monitor')
   await flip('watch',false)
   mark(k+'.deps',[await wfield('log').isDisabled(),await wfield('auto').isDisabled(),await wfield('schedule').isDisabled()],[true,true,true])
   await invalidStep(k)
   await fwd(900);await wfield('ipv6-scope').waitFor()
   await fwd();mark(k+'.ipv6-unset',[await wfield('ipv6-scope').isVisible(),(await wizard().locator('[role=alert]').innerText()).length>0],[true,true])
   await wfield('ipv6-scope').selectOption('custom')
   await wfield('sources6').fill('fd77:88:2::/64')
   await flip('ipv6-confirm',true)
   await wfield('sources6').fill('fd77:88::/64')
   mark(k+'.recheck',await wfield('ipv6-confirm').isChecked(),false)
   await fwd()
   mark(k+'.ipv6-alert',await wizard().locator('[role=alert]').innerText())
   await reportDialog(k+'-3-unchecked',3)
   await flip('exit-check',true)
   await wfield('expected').fill('203.0.113.7')
   const rows=await scopeFields(k)
   mark(k+'.review.manual',[rows[9][1],rows[15][1].includes('203.0.113.7')],['12070',true])
   await back()
   mark(k+'.scope-back',[await wfield('sources6').inputValue(),await wfield('expected').inputValue()],['fd77:88::/64','203.0.113.7'])
   await later();await tab('general')
   mark(k+'.discarded',[await field('enabled').isChecked(),await field('socks_port').inputValue(),await field('mode').inputValue()],[false,'1070','monitor'])
   await screen(k+'-exit')
   if(['ru','en'].includes(k))await act(k+'-preview',()=>plannedPreview(k))
  })
 }
}
const footerApply=async()=>{await p.locator('.cbi-page-actions').getByText(/^(保存并应用|Save & Apply)$/).first().click();await sleep(2500)}
const readSchedule=async()=>[await field('schedule_enabled').isChecked(),await field('schedule_repeat').inputValue(),await field('schedule_start').inputValue(),await field('schedule_end').inputValue(),await field('schedule_utc_offset').inputValue()]
const readGeneral=async()=>[await field('enabled').isChecked(),await field('mode').inputValue(),await field('socks_port').inputValue()]
async function scheduleDraft(){
 await tab('schedule')
 await flag('schedule_enabled',true)
 await choose('schedule_repeat','weekdays')
 await visible('schedule_weekdays',true)
 await choose('schedule_repeat','daily')
 await visible('schedule_weekdays',false)
 const zones=await field('schedule_utc_offset').locator('option').evaluateAll(a=>a.map(o=>o.value))
 mark('schedule.offsets',[zones.length,zones.at(0),zones.at(-1),zones.includes('+05:45')],[105,'-12:00','+14:00',true])
 await choose('schedule_utc_offset','+05:45')
 await edit('schedule_end','01:00:00')
 for(const v of ['00:00:00','23:59:59','24:00:00','12:60:00','00:00:60','11:02','01:00:00','23:00:00']){
  mark('schedule.start.'+v,(await edit('schedule_start',v)).bad,!['00:00:00','23:59:59','23:00:00'].includes(v))
 }
 await edit('schedule_end','01:00:00')
 mark('schedule.draft',await readSchedule(),[true,'daily','23:00:00','01:00:00','+05:45'])
 mark('schedule.active',await readState())
 await screen('planned')
 await p.locator('#pg-tools .pg-tools-row button').first().click()
 await wizard().waitFor({timeout:18000});await sleep(500)
 await fwd()
 mark('schedule.preset',[await wfield('schedule').isEnabled(),await wfield('schedule').isChecked()],[true,true])
 await wfield('mode').selectOption('monitor')
 await flip('enabled',true)
 await reportDialog('schedule-2',2)
 await fwd(900);await wfield('ipv6-scope').waitFor()
 const rows=await scopeFields('schedule')
 mark('schedule.review.monitor', ['次日结束','仅保留规则，不执行定时断网','UTC+05:45','23:00:00','01:00:00'].every(s=>rows[14][1].includes(s)),true)
 await back();await back()
 await wfield('mode').selectOption('guard')
 await fwd(900);await wfield('ipv6-scope').waitFor()
 const changed=await scopeFields('guard')
 mark('schedule.review.guard',[changed[14][1].includes('次日结束'),changed[14][1].includes('仅保留规则，不执行定时断网')],[true,false])
 await later();await tab('schedule')
 mark('schedule.preserved',await readSchedule(),[true,'daily','23:00:00','01:00:00','+05:45'])
}
async function failure(){
 await openPage(lang,width)
 await later();await tab('general')
 const expected=[false,'monitor','1070']
 mark('defaults',await readGeneral(),expected)
 await act('plan-draft',scheduleDraft)
 await openPage(lang,width);await later();await tab('general')
 await choose('mode','guard');await flag('enabled',true)
 await edit('socks_port',11070)
 const prepared=await readGeneral()
 mark('ui.draft',prepared,[true,'guard','11070'])
 await tab('scope')
 const list=item('interfaces'), input=list.locator('.add-item input').first()
 await input.fill('qa-absent')
 await input.press('Enter');await sleep(900)
 mark('invalid.lan',await list.evaluate(e=>[...e.querySelectorAll('.item input')].map(t=>t.value)))
 await screen('failure-draft')
 await footerApply()
 const code=p.locator('.alert-message details code').last()
 await code.waitFor({state:'attached',timeout:11000}).catch(()=>{})
 const notes=p.locator('.alert-message.error,.alert-message.danger,.alert-message:has(details)')
 mark('enable.alerts',await notes.allInnerTexts())
 await tab('general');await sleep(500)
 mark('enable.result',[await readGeneral(),await readState()])
 mark('enable.reverted',await field('enabled').isChecked(),false)
 mark('enable.code',(await code.count())?await code.textContent():null,'setup_preflight_failed')
 mark('enable.instruction',(await notes.allInnerTexts()).some(t=>t.includes('检查当前设置')),true)
 await screen('failure-result')
 if(await code.count()){
  await code.locator('..').locator('summary').click();await sleep(180);await screen('failure-details')
 }
 await p.reload({waitUntil:'domcontentloaded'})
 await p.locator('#pg-access-state').waitFor({state:'attached',timeout:29000})
 await sleep(1900);await later();await tab('general')
 mark('enable.refresh',[await readGeneral(),await readState()])
 await screen('failure-reload')
 mark('enable.after-refresh',await field('enabled').isChecked(),false)
 await openPage(lang,width);await later();await tab('general')
 mark('enable.newsession',[await readGeneral(),await readState()])
 await screen('failure-newsession')
 mark('enable.new-session-original',await readGeneral(),expected)
}

