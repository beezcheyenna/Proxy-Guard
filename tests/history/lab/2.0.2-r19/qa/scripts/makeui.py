if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import sys
u=P(sys.argv[1])/'ui'
base=(u/'states/check.cjs').read_text()
base=base.replace("const scene=process.argv", "async function runDevice(device){\nconst scene=process.argv",1)
base=base.replace("const row={t:new Date().toISOString(),id", "const row={device,t:new Date().toISOString(),id",1)
base=base.replace(";(async()=>{","await (async()=>{",1)
base=base.replace("rules:rows.map", "ruleColors:rows.map(el=>getComputedStyle(el).borderTopColor),rules:rows.map",1)
base=base.replace("mark('geometry.'+stem,data)","mark('geometry.'+stem,data)",1)
base=base.replace("await p.screenshot({path:stem+'-page.png',animations:'disabled'})", """await p.screenshot({path:stem+'-page.png',animations:'disabled',mask:[p.locator('#pg-api-uuid:visible'),p.locator('input[type=password]:visible')]})""")
start=base.index('  mobile=true\n')
data=base.index('  const epoch=',start)
pre=base[:start]+r'''  mobile=device==='phone'
  await openPage('zh-CN',mobile?390:1440)
  await later()
  await p.locator('#pg-access-state').waitFor({state:'visible'})
  const revision=await p.locator('.pg-log-actions p[dir=ltr]').innerText()
  mark('revision',revision,'2.0.2 (r'+process.argv[4]+')')
  if(revision!=='2.0.2 (r'+process.argv[4]+')')throw new Error('version mismatch '+revision)
  const touch=await p.evaluate(()=>navigator.maxTouchPoints>0)
  mark('touch',touch,mobile)
  if(touch!==mobile)throw new Error('device mismatch')
  const widths=mobile?[390,320]:[1440]
  const vp=width=>({width,height:width===320?568:width===390?844:960})
'''
end=base[base.index("  mark('complete',true)"):] + r'''
}
Promise.all([runDevice('desktop'),runDevice('phone')]).catch(e=>{console.error(e.message.slice(0,170));process.exitCode=1})
'''
core=base[data:base.index("  mark('complete',true)")]
core=core.replace('const epoch=Math.floor(Date.now()/1000)','const epoch=1798717322')
core=core.replace('for(const width of [320,390,1440])','for(const width of widths)').replace('await p.setViewportSize({width,height:width===320?568:width===390?844:900})','await p.setViewportSize(vp(width))')
core=core.replace("await box.screenshot({path:name+'.png',animations:'disabled'})","""await box.screenshot({path:name+'.png',animations:'disabled'})
    if (['monitor','timeout','firewall'].includes(id) && width!==320){
      await p.setViewportSize(vp(width)); await sleep(120)
      await p.locator('.pg-guard > h2').first().evaluate(el=>el.scrollIntoView({block:'start',behavior:'instant'}))
      if (fw==='ow24') await p.evaluate(()=>window.scrollBy(0,-56))
      await sleep(170)
      await p.screenshot({path:name+'-page.png',animations:'disabled',mask:[p.locator('#pg-api-uuid:visible'),p.locator('input[type=password]:visible')]})
    }""")
core=core.replace("mark('complete',true)","mark('complete',true)")
raw=pre+"""  for(const width of widths){
    await p.setViewportSize(vp(width));await sleep(220);await measure('disabled-'+width,true)
  }
"""+core+end
P('ui/scripts/check.cjs').write_text(raw)
live=pre+"""  await sleep(2400)
  const panel=p.locator('#proxy-guard-status')
  for(const width of widths){
   await p.setViewportSize(vp(width)); await sleep(350)
   mark('heading.'+width,await panel.locator('#pg-access-state').innerText())
   await measure('live-'+width,true)
   mark('type.'+width,await panel.evaluate(e=>e.className))
  }
"""+end
P('ui/scripts/live.cjs').write_text(live)
