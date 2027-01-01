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
d=P((_lab_root + '/projects/2.0.0-r8'));p=P('scripts/verify/ui')
s=(d/'scripts/focus/ui/check.cjs').read_text()
start=s.index('async function grid(){')
end=s.index('async function hiddenSave()',start)
s=s[:start]+"""async function grid(){
 await act('keyboard',keyboard)
 await act('zoom',zoomtest)
}
"""+s[end:]
(p/'zoom.cjs').write_text(s.replace('2.0.0 (r8)','2.0.0 (r9)'))
for n in ['scope','logedge']:shutil.copy2(P('scripts')/n/'ui/check.cjs',p/(n+'.cjs'))
f=p/'start.sh'
s=f.read_text()
x='exec /mnt/pg-browser/node/bin/node /mnt/qa/ui/check.cjs "$@"'
assert x in s
s=s.replace(x,"""node=/mnt/pg-browser/node/bin/node
case "$2" in
 is24) "$node" /mnt/qa/ui/scope.cjs ui-mobile zh-CN ;;
 ow24|im24) "$node" /mnt/qa/ui/logedge.cjs ui-grid ;;
esac
"$node" /mnt/qa/ui/zoom.cjs ui-grid
exec "$node" /mnt/qa/ui/check.cjs ui-grid""")
f.write_text(s)
f=P('ui-queue.sh')
s=f.read_text().replace('   grid)', '   verify) args="none ui-grid $fw";;\n   grid)')
P('extras.sh').write_text(s)
