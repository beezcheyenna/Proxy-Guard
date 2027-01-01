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

import hashlib,json,os,re,sys
from pathlib import Path as P
art=P(os.environ['art']);vms=P(os.environ['vms']);lab=P.cwd()
assert lab==P((_lab_root + '/projects/proxy-guard-lab/arm'))
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
for case in sorted(art.glob('case-*/completed')):
 e=case.parent;v=vms/e.name
 if len(sys.argv)>1 and e.name not in sys.argv[1:]:continue
 assert (e/'clean-poweroff').exists() and not any(v.glob('*.raw'))
 lines=[]
 for d,tag in [(e,'artifacts'),(v,'inputs')]:
  for x in sorted(d.rglob('*')):
   if x.is_file() and not x.is_symlink():lines.append(dict(area=tag,path=str(x.relative_to(d)),size=x.stat().st_size,sha256=digest(x)))
 directory=art/'summary'/e.name
 assert (directory/'result.json').exists()
 index=directory/'hashes.json'
 data=json.dumps(lines,indent=2,sort_keys=True)+'\n'
 if index.exists():assert index.read_text()==data,e.name+' existing record changed'
 else:index.write_text(data)
 print(e.name,len(lines),digest(index))
