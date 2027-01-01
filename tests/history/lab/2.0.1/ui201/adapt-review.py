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
old=P((_lab_root + '/projects/2.0.0-r10'))
for file in 'analyze_ui.py audit_fixed.py viewer.tpl viewer.py viewer_check.py viewer_check.cjs kit-verify.py close.py'.split():
 s=(old/file).read_text().replace(old.name,q.name).replace("2.0.0 (r10)","2.0.1 (r2)").replace('2.0.0-r10','2.0.1-r2').replace('2.0.0-10','2.0.1-2').replace('"package_release": 10','"package_release": 2').replace('"version": "2.0.0"','"version": "2.0.1"').replace("('2.0.0',10)","('2.0.1',2)").replace('2026.12.26','2026.12.27')
 if file=='analyze_ui.py':
  s=s.replace("if meta['code'].startswith('bar8-')", "if meta['result']!='executed' or not meta['code'].startswith('pkg-grid-')")
 if file=='audit_fixed.py':
  s=s.replace("m['code'].startswith('pkg-')","m['code'].startswith('pkg-grid-')")
 P(file).write_text(s)

