if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import csv,json,hashlib
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
with open('checks/脚本校验.tsv','w',encoding='utf-8-sig')as f:
 w=csv.writer(f,delimiter='\t')
 w.writerow(['组','脚本目录','脚本数','运行器SHA256','新包版本','证据目录'])
 for p in sorted([*P('runs').glob('*/case.json'),*P('arm/runs').glob('*/case.json')]):
  m=json.loads(p.read_text());code=m['code']
  if m['result']!='executed'or code=='reader':continue
  d=P(m['script'])
  assert sha(d/'runner.py')==m['runner'],(code,d)
  n=0
  for k,h in m.get('kit',{}).items():
   if not k.startswith(('guest/','ui/')):continue
   assert sha(d/k)==h,(code,d,k)
   n+=1
  assert 'fix/' not in str(m.get('kit',{}))
  w.writerow([code,d,n,m['runner'],m['profile'],p.parent])
print('Verified launchers and test scripts')
