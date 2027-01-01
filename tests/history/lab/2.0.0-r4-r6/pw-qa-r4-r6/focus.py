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
import shutil,ast
assert P.cwd()==P((_lab_root + '/projects/2.0.0-r4-r6'))
k=P('scripts/focus')
shutil.copytree('scripts/base',k)
f=k/'guest/suite.py'
s=f.read_text()
assert "  if 'waves'in options:" in s and s.count('def exercise():')==1
s=s.replace('def exercise():',P('segment.py').read_text()+'\ndef exercise():').replace("  if 'waves'in options:", "  if 'focus'in options:\n   focus_ab();return\n  if 'waves'in options:")
ast.parse(s)
f.write_text(s)
l=P('original/extras/edge/guest/edge_lock.uc').read_text()
l=l.replace('writer-contention','shared-read').replace("f.lock('xn')","f.lock('sn')").replace('if (i>3200)','if (i>230)').replace("ARGV[0]!='split' && ","").replace("ARGV[0]=='split' ? '/var/lock/proxy-guard-split.lock' : ",'')
assert "lock('sn')" in l and "lock('xn')" not in l and 'i>230' in l
(k/'guest/read-fw4.uc').write_text(l)
m=k/'guest/meter.py'
s=m.read_text().replace("else 'held'])","else 'held',part[3]])")
ast.parse(s);m.write_text(s)
for p in k.rglob('*.py'):ast.parse(p.read_text())
P('plans/focused').write_text('focus-1 focus is24 pwxr house vless tcp native ping focus\n')

