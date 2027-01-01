if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import hashlib,csv,json,sys
def sha(p):
 with p.open('rb')as f:return hashlib.file_digest(f,'sha256').hexdigest()
def included(p):
 return p.parts[0] not in ('src','keys','build','staging') and (p.parts[0]!='codecheck' or p.parts[1]=='delivery') and not str(p).startswith('._')
with open('远端完整索引.tsv','w',encoding='utf-8-sig',newline='')as t:
 w=csv.writer(t,delimiter='\t');w.writerow(['相对路径','大小','SHA256','转存Mac'])
 n=0;c=0
 for p in sorted(P('.').rglob('*')):
  if p.is_file()and str(p)!='远端完整索引.tsv':
   take=included(p)
   assert not(take and p.is_symlink()),p
   w.writerow([p,p.stat().st_size,sha(p),int(take)]);c+=1;n+=int(take)
print(c,n,sha(P('远端完整索引.tsv')))
