"""Pin verified release hashes before launching any guest."""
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

import hashlib,sys,subprocess as sp,json,re,os
from pathlib import Path as P
os.umask(0o077)
assert P.cwd()==P((_lab_root + '/projects/2.0.0-r10'))
sha=lambda f:hashlib.sha256(f.read_bytes()).hexdigest()
digest=sys.argv[1]
assert re.fullmatch('[0-9a-f]{64}',digest)
m=json.loads(P('checks/r10.json').read_text())
assert m['sha']==digest==sha(P('candidate/SHA256SUMS'))
assert m['items']=={n:h for h,n in (r.split(None,1) for r in P('candidate/SHA256SUMS').read_text().splitlines())}
assert len(m['items'])==12
assert all(sha(P('candidate')/n)==h for n,h in m['items'].items())
assert 'M.PACKAGE_RELEASE = 10' in P('src/package/root/usr/lib/proxy-guard/core.lua').read_text()
p=P('scripts/net/runner.py')
assert p.read_text().count('__PENDING_PIN__')==1
p.write_text(p.read_text().replace('__PENDING_PIN__',digest))
paths=[f for f in P('scripts/net').rglob('*') if f.is_file()]+[P('candidate/SHA256SUMS'),P('checks/r10.json')]+list(P('src/package/root/www/luci-static/resources').rglob('*.js'))+[P('net/commands')]
with P('net/pinned.sha256').open('x')as f:
 for path in sorted(paths):f.write(sha(path)+'  '+str(path)+'\n')
sp.run(['sha256sum','--quiet','-c','net/pinned.sha256'],check=True)
print('Pinned',digest,'files',len(paths))
