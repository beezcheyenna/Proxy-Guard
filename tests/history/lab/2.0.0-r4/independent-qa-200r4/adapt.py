if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import shutil
dst=P('extras/adapter')
dst.mkdir(exist_ok=True)
shutil.copytree('ui',dst/'ui')
p=dst/'ui/check.cjs'
s=p.read_text().replace('async function bounds(){',"""async function dismissSaveProblem(step){
 const dismiss=p.locator('#modal_overlay').getByText('Dismiss',{exact:true}).last()
 if(await dismiss.isVisible()){
  mark('rejected.'+step,(await p.locator('#modal_overlay').innerText()).slice(0,350));await dismiss.click();await sleep(700)
 }
}
async function bounds(){""").replace("await screen('staged')","await screen('staged');await dismissSaveProblem('save')").replace("await screen('attempt')","await screen('attempt');await dismissSaveProblem('apply')").replace("  mark('after-reload',","""  if(k==='udp_port'&&!(await field('udp_check').isChecked()))await flag('udp_check',true)
  mark('after-reload',""").replace("await screen('feature-set')","await screen('feature-set');await dismissSaveProblem('old')").replace("await tab(sub);mark('saved.value',await field(param).inputValue(),timer?'10:10:10':'0')","""await tab(sub);mark('saved.option',await field(toggle).isChecked())
 if(!await field(toggle).isChecked())await flag(toggle,true)
 mark('saved.value',await field(param).inputValue())""")
p.write_text(s)
(dst/'plan.txt').write_text(''.join(t for f in ['browser','screen'] for t in P('plans/'+f+'.txt').read_text().splitlines(True)if t.split()[2]in ['ui-ghost','ui-enable','ui-bounds']))

