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

import os,json,subprocess as sp
from pathlib import Path as P
assert P.cwd()==P(os.environ['W'])==P((_lab_root + '/tmp/1.0.3-dev'))
results={}
for k in ['','h04']:
 for f in (P(k)/'vm').rglob('*.qcow2'):
  assert f.is_file()and f.resolve().is_relative_to(P.cwd()) and not f.is_symlink()
  t=sp.run(['qemu-img','check','-q','-f','qcow2',str(f)],capture_output=True,text=True)
  results[str(f)]=t.returncode
  if t.returncode:print(f,t.returncode,t.stderr[:160])
P('artifacts/disks.json').write_text(json.dumps(results,indent=1))
print('temporary overlay checks',len(results),sum(not x for x in results.values()))
assert not any(results.values())
