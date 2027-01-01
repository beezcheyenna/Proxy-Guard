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
import shutil,hashlib,json,re
q=P.cwd()
prev=P((_lab_root + '/projects/2.0.0-r9'))
for key in ('grid','verify','details','buttons','control','api','upgrade','bar9'):
 d=q/'scripts'/('bar10' if key=='bar9' else key)
 shutil.copytree(prev/'scripts'/key,d)
 for f in [d/'runner.py',d/'vmguard.py']:
  if not f.is_file():continue
  s=f.read_text().replace(prev.name,q.name).replace("VER[1]","VER[1:]").replace("'r9'","'r10'").replace("2.0.0 (r9)","2.0.0 (r10)").replace("af99a2f2f8c8da3af4cbb8d1b24c08dd710daf08f5b4b05a0abc3af71ba91cba","861581c8aec3345df4637b13d4ec13640c1cfc77ede28619cef6122509e6079d").replace(r'\s*9\b',r'\s*10\b').replace("'qa8-'","'qa10-'")
  if key=='upgrade':s=s.replace('2.0.0-r8',prev.name).replace('3a914d11e39014d21b255a8e81ffc795aed5743a7e8ced2789c5ccec64990a52','af99a2f2f8c8da3af4cbb8d1b24c08dd710daf08f5b4b05a0abc3af71ba91cba')
  f.write_text(s)
 f=d/'guest/init.sh'
 s=f.read_text().replace('in 9) :;;','in 10) :;;')
 if key=='upgrade':s=s.replace('r9','r10').replace('r8','r9').replace('r?8)','r?9)')
 assert 'in 10) :;;' in s
 f.write_text(s)
 for f in (d/'ui').glob('*.cjs'):
  s=f.read_text().replace('2.0.0 (r9)','2.0.0 (r10)')
  if key=='grid':s=s.replace('await p.waitForTimeout(110)','await p.waitForTimeout(240)')
  f.write_text(s)
 if (d/'ui/layout.js').exists():(d/'ui/layout.js').write_text('module.exports='+P('src/tests/native_browser_layout.js').read_text())
shutil.copyfile('scripts/upgrade/ui/scope-click.cjs','scripts/verify/ui/scope.cjs')
for name in ('extras.sh','upgrade.sh','progress.py','partial.py'):shutil.copyfile(prev/name,name)

