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
import json,hashlib,shutil,re
q=P.cwd()
prev=P((_lab_root + '/projects/2.0.0-r10'))
d=q/'scripts/base'
assert hashlib.sha256(P('source.sha256').read_bytes()).hexdigest()=='35820846f8033aa499c97fb5cd60dca4b62b59339ccd3ba9527ce2fab7091dab'
shutil.copytree(prev/'scripts/grid',d)
for f in (d/'runner.py',d/'vmguard.py',d/'guest/init.sh',*(d/'ui').glob('*.cjs')):
 s=f.read_text().replace(prev.name,q.name).replace('2.0.0','2.0.1').replace(r'2\.0\.0',r'2\.0\.1').replace('r10','r2').replace('qa10-','qa201-').replace('in 10) :;;','in 2) :;;').replace(r'\s*10\b',r'\s*2\b')
 if f.name=='runner.py':
  s=s.replace("{'r2': '861581c8aec3345df4637b13d4ec13640c1cfc77ede28619cef6122509e6079d'}[VER]","(Q/'checks/locked.sha256').read_text().strip()")
  s=s.replace('sha256sum view/proxy-guard/*.js proxy_guard*.js;', 'sha256sum view/proxy-guard/*.js proxy_guard*.js /usr/lib/lua/luci/i18n/proxy-guard.*.lmo /usr/lib/proxy-guard/fast-watch.uc;')
  s=s.replace('  return machine',r"""  assert re.search(r'"version"\s*:\s*"2\.0\.1"',installed_files)
  root=Q/'src/package/root'
  for k in [*root.glob('usr/lib/lua/luci/i18n/proxy-guard.*.lmo'),root/'usr/lib/proxy-guard/fast-watch.uc']:
   assert sha(k)+'  /'+str(k.relative_to(root)) in installed_files,k
  return machine""")
  assert 'locked.sha256' in s and '2.0.0'not in s
 f.write_text(s)
(d/'ui/layout.js').write_text('module.exports='+P('src/tests/native_browser_layout.js').read_text())
for name in ['progress.py','partial.py','extras.sh']:
 f=q/name
 s=(prev/name).read_text().replace('2026-12-26T','2026-12-2[67]T')
 f.write_text(s)

