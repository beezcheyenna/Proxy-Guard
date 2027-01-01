if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import csv,os,stat,hashlib,unicodedata
root=P.cwd();assert root.name=='2.0.0-r8'
dest=root/'远端完整索引.tsv'
with dest.open('w',encoding='utf-8-sig')as f:
 w=csv.writer(f,delimiter='\t',lineterminator='\n')
 w.writerow(['Ubuntu 相对路径','类型','字节数','SHA-256','Mac 相对路径'])
 for p in sorted(P('.').rglob('*')):
  if p==dest.relative_to(root):continue
  st=p.lstat();link=p.is_symlink()
  if stat.S_ISDIR(st.st_mode):continue
  assert link or stat.S_ISREG(st.st_mode),p
  if link:h=hashlib.sha256(os.fsencode(os.readlink(p))).hexdigest()
  else:
   with p.open('rb')as rf:h=hashlib.file_digest(rf,'sha256').hexdigest()
  path=str(p)
  mac=path
  if path.startswith('codecheck/delivery/'):mac='代码测试/'+path[len('codecheck/delivery/'):]
  elif path.startswith(('codecheck/','staging/','candidate/','src/','proxy-guard-source-')):mac=''
  w.writerow([path,'link' if link else 'file',st.st_size,h,mac])
