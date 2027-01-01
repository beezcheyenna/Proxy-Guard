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
from shutil import copy2
q=P.cwd();p=P((_lab_root + '/projects/2.0.0-r8'));old=P((_lab_root + '/projects/2.0.0-r8'))
for n in ['analyze_ui.py','audit_fixed.py','viewer.tpl','viewer.py']:
 s=(p/n).read_text().replace('2.0.0 (r8) + 本地 UI','2.0.0 (r9)　IPK / APK').replace('本地界面修复复测','整包安装 · 界面复测').replace('修复记录','验收总结').replace('2.0.0 (r8)','2.0.0 (r9)').replace('2.0.0-r8','2.0.0-r9').replace('2.0.0-8','2.0.0-9').replace('"package_release": 8','"package_release": 9')
 s=s.replace("slurp(dest/'ui-fixed.txt')+'\\n'+",'').replace("if not (r/fw/'ui-modes.txt').is_file()","if not m['code'].startswith('pkg-')").replace("if meta['code']=='reader':return","if meta['code']=='reader' or meta['code'].startswith('upgrade-'):return")
 P(n).write_text(s)
s=(old/'viewer_check.py').read_text().replace('scripts/later','scripts/grid')
i=s.index(' for name in ');j=s.index('  (kit/src)',i)
s=s[:i]+""" import json
 results=json.loads(P('analysis/matrix-summary.json').read_text())
 for fw in ['is24','ow25','im24']:
  src=P(results[fw]['folder'])
"""+s[j:]
P('viewer_check.py').write_text(s)
copy2(old/'viewer_check.cjs','viewer_check.cjs')

