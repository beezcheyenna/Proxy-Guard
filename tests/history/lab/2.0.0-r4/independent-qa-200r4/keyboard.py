if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import shutil
org=P('extras/listproof');to=P('extras/listtypes')
to.mkdir(exist_ok=True)
shutil.copy2(org/'ui_run.py',to/'ui_run.py')
shutil.copytree(org/'ui',to/'ui')
p=to/'ui/check.cjs';s=p.read_text()
i=s.index(" const initial=await snapshot()",s.index("async function listproof"))
j=s.index(" const restored=await save('lp.bad')",i)
s=s[:i]+"""
 const fresh=async(method,which=bad)=>{
  const e=input();await e.click()
  await e.evaluate(el=>{
   const ev=[]
   el.__qaEvents=ev
   for(const kind of ['keydown','keyup','input','paste','change','blur'])el.addEventListener(kind,e=>ev.push([kind,e.key||'',e.inputType||'',e.isTrusted,el.value,Date.now(),el.className]),{passive:true})
  })
  if(method==='clipboard'){
   for(const c of which)await e.press(c)
   await e.press('Control+a');await e.press('Control+c');await e.press('Backspace')
   await sleep(480);await e.press('Control+v');await sleep(1100)
   mark('paste.value',await e.inputValue(),which)
   await e.press('Enter')
  } else if(method==='text'){
   await p.keyboard.insertText(which);await sleep(1300)
   await e.press('Enter')
  } else if(method==='roll'){
   for(const c of which.slice(0,-1))await e.press(c)
   const last=which.slice(-1);await p.keyboard.down(last);await sleep(32);await p.keyboard.down('Enter');await sleep(35);await p.keyboard.up(last);await p.keyboard.up('Enter')
  } else if(method==='fast'){
   for(const c of which)await e.press(c)
   await e.press('Enter')
  }
  await sleep(700);const out=await snapshot()
  mark('act.'+method,has(out,which),undefined,{out,events:await e.evaluate(el=>el.__qaEvents)})
  await screen('act-'+method)
  return has(out,which)
 }
 mark('lp.off',await field('enabled').isChecked(),false)
 const hits=[]
 for(const act of ['clipboard','fast','roll','text']){
  if(await fresh(act))hits.push(act)
  await listsReload()
 }
 mark('lp.hits',hits)
 const method=hits[0]||'fast'
 mark('lp.saved-method',method)
 await fresh(method)
""" +s[j:]
p.write_text(s)
(to/'plan.txt').write_text('ow24 none ui-listproof proxy_ports 0 enter\now25 none ui-listproof dns_ports 65536 enter\nis25 none ui-listproof proxy_ports 0 enter\nis24 none ui-listproof dns_ports 0 enter\n')
