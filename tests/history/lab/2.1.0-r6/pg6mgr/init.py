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
import os
for name in ['matched','renewcheck']:
 for f in (P('vm')/name).glob('*.py'):
  s=f.read_text().replace(os.environ['R'],os.environ['A']).replace(os.environ['W'],os.environ['B']).replace("'pg210r6-'","'pg6mgr-'")
  if f.name=='route.py':
   s=s.replace("build=P(os.environ['R5'])/'candidate' if rev=='5' else CAND","""assert rev=='6'
variant=os.environ['ARM']; assert variant in ('candidate','probe','timer','timerb')
build=Q.parent/variant""").replace(" c.info.update(variant=", " c.info.update(arm=variant,tag=os.environ['TAG'])\n c.info.update(variant=")
  if f.name=='vmguard.py':s=s.replace("P((_lab_root + '/projects/2.1.0-r2/vm/logs/start.lock'))","P((_lab_root + '/projects/2.1.0-r2/vm/logs/start.lock'))")
  compile(s,str(f),'exec');f.write_text(s)
