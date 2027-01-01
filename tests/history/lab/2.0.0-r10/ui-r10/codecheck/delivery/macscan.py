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

from pathlib import Path
import json,hashlib,sys
root=Path((_lab_root + '/sources/2.0.0/src'))
def digest(data): return hashlib.sha256(data).hexdigest()
mac,staged={},{}
release={'package/Makefile':(b'PKG_RELEASE:=8\n',b'PKG_RELEASE:=10\n'),'package/root/usr/lib/proxy-guard/core.lua':(b'M.PACKAGE_RELEASE = 8\n',b'M.PACKAGE_RELEASE = 10\n')}
for f in root.rglob('*'):
 if not f.is_file():continue
 rel=f.relative_to(root)
 if rel.parts[0]=='.idea' or f.name=='.DS_Store' or f.name.startswith('._'):continue
 body=f.read_bytes()
 key=str(rel)
 mac[key]=digest(body)
 if key in release:
  before,after=release[key]
  assert body.count(before)==1
  body=body.replace(before,after)
 staged[key]=digest(body)
assert len(mac)==389 and {k for k in mac if staged[k]!=mac[k]}==set(release)
print(json.dumps(dict(original=mac,expected=staged),sort_keys=True,ensure_ascii=False,indent=1))
