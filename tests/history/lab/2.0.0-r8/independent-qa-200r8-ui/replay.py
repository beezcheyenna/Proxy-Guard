if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os as _lab_os
_lab_root = _lab_os.environ.get('PG_LAB_ROOT')
if not _lab_root or not _lab_os.path.isabs(_lab_root) or not _lab_os.path.isfile(
        _lab_os.path.join(_lab_root, '.proxy-guard-test-root')):
    raise SystemExit('Set PG_LAB_ROOT to the marked disposable lab directory')
_lab_root = _lab_os.path.realpath(_lab_root)

from kits import source_path,verify
"""Run a selected completed case against frozen r8 inputs on the original offline lab host."""
from pathlib import Path as P
import hashlib,json,sys,shutil,tempfile,subprocess,os,tarfile
os.umask(0o077)
root=P(__file__).resolve().parent
cases={}
for p in sorted((root/'runs').glob('*/case.json')):
 m=json.loads(p.read_text())
 if m.get('result')=='executed' and m.get('code')!='reader':cases[m['code']]=m
if sys.argv[1:]==['--list']:
 for k,m in cases.items():print(k,source_path(m),m['fw'],m['client'],m['scenario'],*m['args'])
 sys.exit(0)
assert len(sys.argv)==2 and sys.argv[1] in cases,'Use --list or pass one case name'
name=sys.argv[1];m=cases[name]
assert root==P((_lab_root + '/projects/2.0.0-r8'))
assert shutil.disk_usage(root).free>12*1024**3
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
assert sha(root/'candidate/SHA256SUMS')=='3a914d11e39014d21b255a8e81ffc795aed5743a7e8ced2789c5ccec64990a52'
package=root/'proxy-guard-source-2.0.0-r8-internal.tar.gz'
assert sha(package)=='6e51bbee8437fd32ffdfd9b07efe4e7b5c9d6e10ea8e53e4c0fd9158709ab062'
assert not any(p.read_text().strip().startswith('qemu-system') for p in P('/proc').glob('[0-9]*/comm') if p.exists()),'Wait for other VM jobs to finish to avoid cross-run contention'
new=P(tempfile.mkdtemp(prefix='pg-r8-repeat-',dir=root.parent));print(new,flush=True)
for d in ['logs','staging','runs','checks']:(new/d).mkdir()
shutil.copytree(root/'candidate',new/'candidate')
subprocess.run(['sha256sum','-c','SHA256SUMS'],cwd=new/'candidate',check=True)
shutil.copy(root/'checks/r8.json',new/'checks/r8.json')
with tarfile.open(package)as t:t.extractall(new,filter='data')
(new/'Proxy-Guard-2.0.0').rename(new/'src')
verify(root,m);kit=new/source_path(m);shutil.copytree(root/source_path(m),kit)
assert sha(kit/'runner.py')==m['runner'],'For an early harness revision see the history notes'
for n,h in m['kit'].items():
 if n.startswith(('ui/','guest/')):assert sha(kit/n)==h,n
for n in ['runner.py','vmguard.py']:
 p=kit/n;p.write_text(p.read_text().replace(root.name,new.name))
cmd=[sys.executable,'-Bu',str(kit/'runner.py'),m['fw'],m['client'],m['scenario'],*m['args']]
print(' '.join(cmd),flush=True)
subprocess.run(cmd,cwd=new,env=dict(os.environ,CAP7='2',GROUP7='repeat-'+name),check=True)
