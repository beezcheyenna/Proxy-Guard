"""Derive the frozen network suite for the private r9 package."""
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

import ast,hashlib,json,os,shutil,sys,re
from pathlib import Path as P
os.umask(0o077)
old=P((_lab_root + '/projects/2.0.0-r8'))
q=P((_lab_root + '/projects/2.0.0-r9'))
assert P.cwd()==q and not (q/'scripts/net').exists()
shutil.copytree(old/'scripts/net','scripts/net')
for name in ['run.sh','proceed.py','closed.py','collect.py','review.py','timing.py']:
 shutil.copy2(old/'net'/name,q/'net'/name)
P('net/commands').write_text(''.join((old/'net/commands').read_text().splitlines(True)[2:]))
for path in map(P,['scripts/net/runner.py','scripts/net/vmguard.py','scripts/net/guest/init.sh','net/run.sh','net/proceed.py','net/closed.py','net/collect.py','net/review.py','net/timing.py']):
 s=path.read_text().replace(old.name,q.name).replace('r8','r9').replace('2.0.0-8','2.0.0-9')
 if path.name=='init.sh':
  assert 'in 8)' in s
  s=s.replace('in 8)','in 9)')
 if path.name=='runner.py':
  s=s.replace('3a914d11e39014d21b255a8e81ffc795aed5743a7e8ced2789c5ccec64990a52','__PENDING_PIN__')
  s=s.replace("  assert self.info['kit']['proxy-guard-local.pem']",'''  assert {n:h for h,n in (r.split(None,1) for r in (CAND/'SHA256SUMS').read_text().splitlines())}==expected
  assert self.info['kit']['proxy-guard-local.pem']''')
  s=s.replace("  for js in P(Q/'src/package/root/www/luci-static/resources').rglob('*.js'):assert hashlib.sha256(js.read_bytes().replace(b'@PROXY_GUARD_VERSION@',b'2.0.0 (r9)')).hexdigest() in installed_files",'''  root=Q/'src/package/root/www/luci-static/resources'
  expected_ui={str(js.relative_to(root)):hashlib.sha256(js.read_bytes().replace(b'@PROXY_GUARD_VERSION@',b'2.0.0 (r9)')).hexdigest() for js in root.rglob('*.js')}
  assert len(expected_ui)==4
  for n,h in expected_ui.items():assert h+'  '+n in installed_files.splitlines(),n
  self.info['installed_ui']=expected_ui
  status=json.loads(machine.do('cat /mnt/out/factory.json','initial-status.json'))
  assert (status.get('version'),status.get('package_release'),status.get('enabled'))==('2.0.0',9,False)
  self.record()''')
  assert "installed_ui" in s
 if path.name=='review.py':
  s=s.replace("('2.0.0',8,False)","('2.0.0',9,False)").replace(",Q/'net/runner-initial.py'","")
  s=s.replace("if n.startswith('guest/')","if n.startswith(('guest/','ui/'))")
  s=s.replace(" V['media']="," V['fresh_install']=not any(x.startswith('luci-app-proxy-guard') for x in read(d/'packages-before').splitlines()) and bool(read(d/'packages-before')) and 'fresh' in read(rt/'base.txt')\n V['media']=")
  s=s.replace(" V['rpc_r9']="," V['initial_disabled']=json.loads(read(rt/'initial-status.json') or '{}')==st\n V['rpc_r9']=")
 if path.name=='collect.py':
  s=s.replace("'resources.txt','steps.jsonl'","'resources.txt','initial-status.json','steps.jsonl'").replace("'packages-after','run.log'","'packages-before','packages-after','run.log'")
 if path.name=='proceed.py':
  s=s.replace("d['code'].startswith","d.get('code','').startswith")
 if path.name in ['closed.py','review.py']:
  s=s.replace("j['code'].startswith","j.get('code','').startswith").replace("code=j['code']","code=j.get('code','')")
 if path.name=='run.sh':
  s=s.replace('set -o noclobber','set -o noclobber\n(cd candidate && sha256sum -c --quiet SHA256SUMS)\nsha256sum --quiet -c net/pinned.sha256')
 if path.suffix=='.py':ast.parse(s)
 path.write_text(s)
print('r9 network harness ready for pinning')
