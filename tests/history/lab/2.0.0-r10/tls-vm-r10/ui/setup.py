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
import json, hashlib, shutil,sys
q=P.cwd()
orig=P((_lab_root + '/projects/2.0.0-r10'))
plan=json.loads((orig/'flows/plan.json').read_text())
digest=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
assert (q/'READY').exists()
pin=digest(q/'candidate/SHA256SUMS')
assert json.loads((q/'checks/r10.json').read_text())['sha']==pin
for r in plan['cases']+[{'id':'api','script':'scripts/api','pinned':{}}]:
 a=orig/r['script']; b=q/'scripts'/('ui-'+r['id'])
 for f,v in r['pinned'].items():assert digest(a/f)==v
 shutil.copytree(a,b)
 for fn in ['runner.py','vmguard.py']:
  p=b/fn; s=p.read_text().replace(orig.name,q.name).replace(plan['sha'],pin)
  s=s.replace("Q/'logs/vm.jsonl'","Q/'ui/logs/vm.jsonl'").replace("'qa8-'","'tls-ui-'").replace("'qa10-'","'tls-ui-'").replace("Q/'staging'/('slot'+str(i))","Q/'staging'/('ui-slot'+str(i))")
  if fn=='runner.py':
   assert pin in s
   start="  self.info['installed_line']=installed.splitlines()[0];self.record()"
   assert start in s
   s=s.replace(start,start+"""
  elf=machine.do('sha256sum /usr/lib/lua/proxy_guard_native.so; test -s /usr/share/proxy-guard/LICENSES/UPSTREAM/OpenSSL-LICENSE.txt; test -s /usr/share/proxy-guard/LICENSES/UPSTREAM/curl-COPYING.txt','native-check.txt')
  assert {'ipk':'4ce01540854f38f9ffb74668f7840feb313cef28cbea5097c9d31b2f2c807a84','apk':'14d4386cd7f93a2d102a8fd5378a0f8326bc8c92982a0be38275195f9c594d05'}[typ] in elf
""")
  p.write_text(s)
print(pin)
