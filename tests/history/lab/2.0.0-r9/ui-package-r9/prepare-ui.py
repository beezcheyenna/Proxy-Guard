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
import hashlib,json,shutil,re,sys
d=P((_lab_root + '/projects/2.0.0-r8'));p=P((_lab_root + '/projects/2.0.0-r8'));q=P.cwd()
h='af99a2f2f8c8da3af4cbb8d1b24c08dd710daf08f5b4b05a0abc3af71ba91cba'
assert hashlib.sha256(P('candidate/SHA256SUMS').read_bytes()).hexdigest()==h
for key in sys.argv[1:]:
 assert key in ['grid','verify','logedge','details','buttons','control','scope','bsfocus','tabs','ops']
 f=q/'scripts'/key
 base=d/'scripts'/('control' if key in ('control','bsfocus') else 'matrix')
 shutil.copytree(base,f,dirs_exist_ok=True)
 shutil.copy2(d/'scripts/later/vmguard.py',f/'vmguard.py')
 o=p/'scripts'/key if key not in ['scope','control','bsfocus']else d/'scripts'/('control'if key=='bsfocus'else key)
 shutil.copytree(o/'ui',f/'ui',dirs_exist_ok=True)
 if key=='grid':(f/'ui/layout.js').write_text('module.exports='+P('src/tests/native_browser_layout.js').read_text())
 for js in (f/'ui').glob('*.cjs'):
  s=js.read_text().replace('2.0.0 (r8)','2.0.0 (r9)')
  js.write_text(s)
 m=f/'guest/init.sh'
 s=m.read_text().replace('in 8) :;;','in 9) :;;')
 assert 'in 9) :;;' in s
 m.write_text(s)
 for k in ['runner.py','vmguard.py']:
  m=f/k
  s=m.read_text().replace(d.name,q.name).replace("'r8'","'r9'").replace('2.0.0 (r8)','2.0.0 (r9)').replace('3a914d11e39014d21b255a8e81ffc795aed5743a7e8ced2789c5ccec64990a52',h)
  if k=='runner.py':
   assert 'FIXREV' not in s and h in s
   s=s.replace('  return machine\n def run(self):',"""  assert re.search(r'"package_release"\\s*:\\s*9\\b',installed_files), 'RPC release mismatch'
  assert re.search(r'"enabled"\\s*:\\s*false',installed_files), 'expected disabled'
  return machine
 def run(self):""")
  else:assert '<=8' in s
  m.write_text(s)
 print(key)

