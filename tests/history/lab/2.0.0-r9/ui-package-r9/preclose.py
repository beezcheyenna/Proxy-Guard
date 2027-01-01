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
import hashlib,shutil
d=P((_lab_root + '/projects/2.0.0-r8'))
s=(d/'close_qa.py').read_text().replace(d.name,P.cwd().name).replace("('2.0.0',8)","('2.0.0',9)")
s=s.replace("if role not in ('browser','peer','arm24','arm25'):", """if role in ('arm24','arm25'): obj=json.loads((p.parent/role/'restarted.json').read_text())
   if role not in ('browser','peer') and m['result']=='executed':""").replace("    initial[str((obj['phase'],obj['enforcement']))]+=1", """    assert obj['phase']=='disabled' and obj['enabled'] is False and obj['enforcement']=='off'
    if not role.startswith('arm'):initial[str((obj['phase'],obj['enforcement']))]+=1""")
s=s.replace('print(r);',"""assert r['peak_with_other_guests']<=8
assert not any(e['event'] in ('excess-abort','external-excess') for e in events)
print(r);""")
P('close.py').write_text(s)

