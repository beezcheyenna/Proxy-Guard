if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
p=P('scripts/flows/ui/check.cjs')
s=p.read_text().replace("async function run(){if(scene==='ui-forms')",P('flows/advanced.cjs').read_text()+"\nasync function run(){if(scene==='ui-all')return fullForms();if(scene==='ui-forms')")
s=s.replace("mark('test.report',body.length>25,true)","mark('test.report',body.length>25,true);mark('test.document',JSON.parse(body).format,'proxy-guard-diagnostic-v1');await screen('report')")
s=s.replace("mark('test.unmodified',await field('socks_port').inputValue(),original)","mark('test.unmodified',await field('socks_port').inputValue(),original);await act('logs-active',toolsExtra)")
s=s.replace("await button('Run detailed diagnostics').click()\n   await sleep(5100)","""await button('Run detailed diagnostics').click()
   await p.waitForFunction(()=>{const el=document.querySelector('#pg-run-diagnostics');return el?.textContent.length>0&&!el.textContent.includes('Running detailed diagnostics')},undefined,{timeout:39000})""")
s=s.replace("await screen('trial')","await screen('trial');await p.screenshot({path:'trial-view.png'})")
s=s.replace("await sleep(1800);await screen('final')","await sleep(1800);if(finish!=='keep')await later();await screen('final')")
s=s.replace("const finish=process.argv[3]||'keep'","const finish=process.argv[3]||'keep'").replace("await openPage();await p.locator('#pg-setup-if-br-lan').waitFor()", "await openPage('en-US',finish==='cancel'?390:finish==='close'?360:1440);await p.locator('#pg-setup-if-br-lan').waitFor()")
s=s.replace("if(!(await p.locator('#pg-setup-watch').isChecked()))await p.locator('#pg-setup-watch').check()","if(!(await p.locator('#pg-setup-watch').isChecked()))await p.locator('#pg-setup-watch').check()")
s=s.replace("mark('wizard.port0.next',!(await port.isVisible()))","mark('wizard.port0.next',!(await port.isVisible()),false)")
s=s.replace("mark('clock.'+v,(await edit('schedule_start',v)).bad,undefined)","mark('clock.'+v,(await edit('schedule_start',v)).bad,!['00:00:00','23:59:59'].includes(v))")
p.write_text(s)
