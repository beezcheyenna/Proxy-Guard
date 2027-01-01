if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os as _lab_os
_lab_root = _lab_os.environ.get('PG_LAB_ROOT')
if not _lab_root or not _lab_os.path.isabs(_lab_root) or not _lab_os.path.isfile(
        _lab_os.path.join(_lab_root, '.proxy-guard-test-root')):
    raise SystemExit('Set PG_LAB_ROOT to the marked disposable lab directory')
_lab_root = _lab_os.path.realpath(_lab_root)
if _lab_root == '/':
    raise SystemExit('Use a dedicated lab root')

from pathlib import Path as P
import shutil,hashlib
q=P.cwd();old=P((_lab_root + '/projects/2.0.0-r8'))
for n in [8,9]:
 k='bar'+str(n)
 dst=P('scripts')/k
 shutil.copytree('scripts/grid',dst)
 u=dst/'ui'
 s=P('scripts/verify/ui/check.cjs').read_text()
 b=P('bar.cjs').read_text().replace('775,780,800,820,1024','775,780,800,820,1024').replace(' const before=await p.locator',""" await p.setViewportSize({width:768,height:1024})
 await bar.evaluate(b=>{b.scrollIntoView({block:'center'});b.scrollLeft=0})
 await bar.focus()
 for(let i=0;i<9;i++){
  await p.keyboard.press('Tab')
  if((await snap()).focused)break
 }
 await sleep(880)
 mark('enter.state',await snap())
 const before=await p.locator""")
 s=s[:s.index('async function run(){')]+b+s[s.index('\n;(async()=>{'):]
 (u/'check.cjs').write_text(s)
 if n==8:
  f=dst/'runner.py'
  s=f.read_text().replace('2.0.0 (r9)','2.0.0 (r8)').replace("VER='r9'","VER='r8'").replace("'r9': 'af99a2f2f8c8da3af4cbb8d1b24c08dd710daf08f5b4b05a0abc3af71ba91cba'","'r8': '3a914d11e39014d21b255a8e81ffc795aed5743a7e8ced2789c5ccec64990a52'").replace("CAND=Q/'candidate'","BASE=P('"+str(old)+"')\nCAND=BASE/'candidate'").replace("(Q/'checks'/","(BASE/'checks'/").replace("P(Q/'src/package/","P(BASE/'src/package/").replace('s*9\\b','s*8\\b')
  assert 'r9' not in s.replace(q.name,'')
  f.write_text(s)
  f=dst/'guest/init.sh';f.write_text(f.read_text().replace('in 9) :;;','in 8) :;;'))
for n in ['validate.py','analyze_ui.py']:
 f=P(n);s=f.read_text()
 if n=='validate.py':s=s.replace("or code=='reader'", "or code=='reader' or code.startswith('bar8-')")
 else:s=s.replace("if meta['code']=='reader'", "if meta['code'].startswith('bar8-') or meta['code']=='reader'")
 f.write_text(s)
f=P('close.py');s=f.read_text().replace("==('2.0.0',9)", "==('2.0.0',8 if m['code'].startswith('bar8-') else 9)")
f.write_text(s)
