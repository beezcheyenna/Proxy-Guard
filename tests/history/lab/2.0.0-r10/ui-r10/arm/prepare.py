"""Upgrade the private ARM r9 proof scripts to the pinned internal r10 package."""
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
import re,hashlib,sys,ast
assert P.cwd()==P((_lab_root + '/projects/2.0.0-r10/arm'))
old=P((_lab_root + '/projects/2.0.0-r9/arm'))
expected='7b933cdad2e64a3b81a147d0cb7ed34f2326be26ddddc322273a56ab180412ae'
old_sha='af99a2f2f8c8da3af4cbb8d1b24c08dd710daf08f5b4b05a0abc3af71ba91cba'
digest=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
assert digest(old/'files.sha256')==expected
files={p:h for h,p in (line.split(None,1)for line in (old/'files.sha256').read_text().splitlines())}
dry=sys.argv[1]=='--check'
sha='a'*64 if dry else sys.argv[1]
assert re.fullmatch('[a-f0-9]{64}',sha)
if not dry:assert digest(P('../candidate/SHA256SUMS'))==sha
def upgrade(s):
 for a,b in [(old.parent.name,P.cwd().parent.name),('qa9-','qa10-'),('arm9-','arm10-'),('2.0.0-9','2.0.0-10'),("'package_release')==9","'package_release')==10"),('package_release=9','package_release=10'),(r'\s*9$',r'\s*10$'),('r?9(?:','r?10(?:'),('r9','r10'),(old_sha,sha)]:
  s=s.replace(a,b)
 assert not any(t in s for t in ('r9','r?9','arm9-','qa9-','2.0.0-9','release=9',"release')==9",old_sha,old.parent.name))
 return s
for n in ('audit','engine','closeout','matrix','vmguard','reference','runner','progress','report'):
 file=n+'.py'
 assert digest(old/file)==files['./'+file]
 source=upgrade((old/file).read_text())
 if n=='runner':
  assert "2\\.0\\.0-r?10" in source
  assert source.count("package_release')==10")==2
 if n=='reference':
  assert r'PACKAGE_RELEASE\s*=\s*10$' in source
  source=source.replace('assert len(ref[\'UI\'])==4','assert len(ref[\'UI\'])==4\nassert re.search(r"(?m)^PKG_RELEASE:=10$",(root.parent/"Makefile").read_text())')
 if n=='report':
  source=source.replace("P('../checks/r10.json').read_text().split('\"sha\"')[1].split('\"')[1]",'json.loads(P("../checks/r10.json").read_text())["sha"]')
 ast.parse(source)
 if not dry:
  with P(file).open('x') as f:f.write(source)
 print('Prepared',file)
