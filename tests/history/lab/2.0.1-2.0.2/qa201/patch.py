if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from analyse import *
import difflib
def hashes(d):
 return {str(f.relative_to(d)):hashlib.sha256(f.read_bytes()).hexdigest()for f in d.rglob('*')if f.is_file()}
base=hashes(P('src'));changed=hashes(P('fix'))
assert sorted(changed)==sorted(base)
diff=[f for f in sorted(base) if changed[f]!=base[f]]
print('changed',diff)
assert len(diff)==9
sheet('edits','范围 路径 r2哈希 修复后哈希', [['内部' if f.startswith('tests/') else '公开源码',f,base[f],changed[f]]for f in diff])
for name,fac in [('ui-fix','package/'),('guide-fix','docs/'),('internal-tests','tests/')]:
 patch=[]
 for f in diff:
  if f.startswith(fac):
   patch.extend(difflib.unified_diff(*[(P(d)/f).read_text().splitlines(keepends=True)for d in ['src','fix']],fromfile='a/'+f,tofile='b/'+f))
 (rep/(name+'.patch')).write_text(''.join(patch))
