if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import hashlib,csv,json
def sha(p):
 with p.open('rb')as f:return hashlib.file_digest(f,'sha256').hexdigest()
out=P('回传索引.tsv')
with out.open('w',encoding='utf-8-sig',newline='')as f:
 writer=csv.writer(f,delimiter='\t');writer.writerow(['路径','字节数','SHA256'])
 for p in sorted(P('.').rglob('*')):
  if p==out or p.parts[0]in ('src','build201','staging') or p.name.startswith('._')or not p.is_file():continue
  assert not p.is_symlink(),p
  assert not p.name.endswith(('.key','.p12','.qcow2','.raw'))or p.name=='demo.raw',p
  if p.suffix=='.pem':assert p==P('candidate/proxy-guard-local.pem')
  writer.writerow([p,p.stat().st_size,sha(p)])
print('transfer',len(out.read_text().splitlines())-1,sha(out))

