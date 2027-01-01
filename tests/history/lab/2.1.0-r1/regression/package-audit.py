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
import hashlib,tarfile,json,subprocess,os
fn=next(P('candidate').glob('*.ipk'))
expected=json.loads(P('candidate/files.json').read_text())['luci-app-proxy-guard']['files']
fb={}
with tarfile.open(fn)as pkg:
 for typ in ('control','data'):
  with tarfile.open(fileobj=pkg.extractfile('./'+typ+'.tar.gz'))as t:
   for f in t:
    name=f.name.removeprefix('./')
    assert not name.startswith('/') and '..' not in P(name).parts
    if not f.isfile():continue
    raw=t.extractfile(f).read()
    for marker in [b'Users/',_lab_os.fsencode(_lab_root + '/'),b'BEGIN PRIVATE KEY',b'BEGIN RSA PRIVATE KEY',b'BEGIN EC PRIVATE KEY',b'/tmp/pg23-trial.']:
     assert marker not in raw,(name,marker)
    assert not any(s in P(name).parts for s in ('tests','.git','.idea'))
    if typ=='data':fb[name]=hashlib.sha256(raw).hexdigest()
assert fb==expected
print('PASS inventory and file hashes for',len(fb),'installed files. No local work paths, test directories or private key headers.')
for f in P('native').glob('*.so'):
 elf=subprocess.check_output(['readelf','-lW',str(f)],text=True)
 seg=next(x for x in elf.splitlines()if 'GNU_STACK'in x)
 assert 'RWE' not in seg and 'GNU_RELRO' in elf
 assert 'BIND_NOW' in subprocess.check_output(['readelf','-dW',str(f)],text=True)
 print('PASS',f.name,'non-executable stack, RELRO and BIND_NOW')
