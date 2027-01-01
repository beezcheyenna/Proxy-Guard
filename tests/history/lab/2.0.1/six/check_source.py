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
import difflib,hashlib
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def snap(d):return {str(p.relative_to(d)):sha(p)for p in sorted(d.rglob('*'))if p.is_file()}
def manifest(p):return {r[66:]:r[:64]for r in p.read_text().splitlines()}
old=P((_lab_root + '/records/2.0.1/ui/2.0.1/source.sha256'))
dev=P((_lab_root + '/sources/2.0.1/src'))
assert sha(old)=='35820846f8033aa499c97fb5cd60dca4b62b59339ccd3ba9527ce2fab7091dab'
a=manifest(old)
b=manifest(P('source.sha256'))
assert snap(P('before'))==a
assert snap(P('src'))==b and a.keys()==b.keys()
changed=[k for k in a if a[k]!=b[k]]
print('Input, target, change count:',len(a),len(b),len(changed),sha(P('source.sha256')))
if __name__=='__main__':
 import sys
 if '--record'in sys.argv:
  P('changes.tsv').write_text('path\tbefore\tafter\n'+''.join(f'{k}\t{a[k]}\t{b[k]}\n'for k in changed))
  with open('ui.patch','w')as out:
   for k in changed:
    if k.endswith('.lmo'):continue
    out.writelines(difflib.unified_diff(*[(P(folder)/k).read_text().splitlines(True)for folder in ('before','src')],fromfile='a/'+k,tofile='b/'+k))
 if '--deploy'in sys.argv:
  assert all((dev/k).is_file()and sha(dev/k)==a[k]for k in changed)
  for k in changed:
   (dev/k).write_bytes((P('src')/k).read_bytes())
 if '--verify'in sys.argv:
  assert all(sha(dev/k)==b[k]for k in changed)
  print('Changed files identical to tested source. Entire manifest identical:',snap(dev)==b)
