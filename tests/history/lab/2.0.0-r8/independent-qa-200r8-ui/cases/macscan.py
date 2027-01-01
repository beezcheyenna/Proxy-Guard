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
import json,hashlib,sys,tarfile
base=Path((_lab_root + '/sources/2.0.0'))
root=base/'源码'
archive=base/'构建产物/r8/完整源码包/proxy-guard-source-2.0.0-r8-internal.tar.gz'
digest=lambda y:hashlib.sha256(y).hexdigest()
assert digest(archive.read_bytes())=='6e51bbee8437fd32ffdfd9b07efe4e7b5c9d6e10ea8e53e4c0fd9158709ab062'
def items():
 for f in root.rglob('*'):
  if not f.is_file():continue
  rel=f.relative_to(root)
  if rel.parts[0]=='.idea' or f.name=='.DS_Store' or f.name.startswith('._'):continue
  yield (str(rel),digest(f.read_bytes()))
files=dict(items())
with tarfile.open(archive) as t:
 expected={str(Path(m.name).relative_to('Proxy-Guard-2.0.0')):digest(t.extractfile(m).read()) for m in t if m.isfile()}
assert expected==files and len(files)==388,[name for name in files.keys()|expected.keys() if files.get(name)!=expected.get(name)]
print(json.dumps(files,ensure_ascii=False,indent=2,sort_keys=True))
