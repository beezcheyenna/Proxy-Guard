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
import shutil
q=P.cwd()
old=P((_lab_root + '/projects/2.0.0-r9'))
for name in 'analyze_ui.py audit_fixed.py viewer.tpl viewer.py viewer_check.py viewer_check.cjs review-ui.sh reader.sh kit-verify.py close.py validate.py index.py inspect-bar.py'.split():
 s=(old/name).read_text().replace(old.name,q.name).replace("2.0.0 (r9)","2.0.0 (r10)").replace('2.0.0-r9','2.0.0-r10').replace('2.0.0-9','2.0.0-10').replace('package_release": 9','package_release": 10').replace('af99a2f2f8c8da3af4cbb8d1b24c08dd710daf08f5b4b05a0abc3af71ba91cba','861581c8aec3345df4637b13d4ec13640c1cfc77ede28619cef6122509e6079d').replace('checks/r9.json','checks/r10.json')
 if name=='validate.py':
  s=s.replace('after-r9','after-r10').replace('before-r9','before-r10').replace('modified-r8','modified-r9').replace('packages-r8','packages-r9').replace('r8 升级','r9 升级').replace((_lab_root + '/projects/2.0.0-r8'),str(old)).replace("('2.0.0',9,False","('2.0.0',10,False").replace("and '2.0.0-' in (z/'packages-r9')","and ('2.0.0-r9' if n.endswith('.apk') else '2.0.0-9') in (z/'packages-r9')")
 if name=='close.py':s=s.replace("8 if m['code'].startswith('bar8-') else 9","10")
 P(name).write_text(s)
for p in (old/'runs').glob('*/case.json'):
 import json
 m=json.loads(p.read_text())
 if not m['code'].startswith('bar9-') or m['result']!='executed':continue
 d=P('baseline9')/p.parent.name
 d.mkdir(parents=True,exist_ok=True)
 shutil.copyfile(p,d/p.name)
 src=p.parent/'browser/evidence'
 for f in [p.parent/m['fw']/'verify.txt',src/'ui.jsonl',*src.glob('*.png')]:
  rel=f.relative_to(p.parent)
  (d/rel).parent.mkdir(parents=True,exist_ok=True)
  shutil.copyfile(f,d/rel)

