if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,json,hashlib,csv,itertools,collections,statistics,re
from pathlib import Path as P
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results';release=o/'gnu17-set'
assert w==P.cwd() and o==w/'artifacts/v14'
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def read(p):return json.loads(p.read_bytes())
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def log(d,n):return (d/(n+'.log')).read_text(errors='replace')


rows=[];runs=[]
area=w/'net-v17'
for data in sorted((w/'tmp').glob('confirm-net23-*')):
 variant=data.name.rsplit('-',1)[1]
 assert variant.isdecimal()and (data/'finished').is_file()
 stage=data/'net-v17'
 assert stage.is_dir()and (data/'build').is_dir()
 for f in area.rglob('*'):
  if f.is_file():assert not f.is_symlink()and sha(f)==sha(stage/f.relative_to(area))
 assert 'self.request.settimeout(3)'in(stage/'tests/net_loopback.py').read_text()
 ok=(data/'finished').read_text().strip()=='0'
 for key,dr,n in [('network-extra17','net-check17',3),('network-again17','net-again17',6)]:
  script=w/'lab'/key
  a=(data/(key+'.log')).read_text()
  checks=sorted((data/'build'/dr).glob('*.log'))
  group_ok=len(checks)==n
  for f in checks:
   raw=f.read_text()
   assert 'ERROR SUMMARY: 0 errors from 0 contexts'in raw and 'FILE DESCRIPTORS: 3 open (3 inherited) at exit.'in raw and all(f'{key} lost: 0 bytes in 0 blocks'in raw for key in ('definitely','indirectly','possibly'))
   tls='The handshake operation timed out'in raw
   if not tls:assert 'assertion failed'not in raw and 'Traceback'not in raw
   if tls:group_ok=False
   rows.append(dict(batch=variant,script=key,iteration=int(f.stem),cpu_list=(data/'cpu-list').read_text().strip(),local_test_tls_timeout=tls,success=not tls,valgrind_errors=0,unreleased_descriptors=0,code_sha256=sha(script),log_sha256=sha(f)))
  if group_ok:assert a.count('ERROR SUMMARY: 0 errors')==n and 'REPEATED'in a
  if ok:assert group_ok
 runs.append(dict(batch=variant,all_passed=ok))
assert runs and runs[-1]['all_passed']
last=[r for r in rows if r['batch']==runs[-1]['batch']]
assert len(last)==9 and all(r['success']for r in last)
table('valgrind-confirmations',rows)
save('valgrind-confirmation-summary',dict(attempts=len(rows),successful=sum(r['success']for r in rows),batches=runs,final_batch_successes=9,original_timeout_seconds=3,test_sha256=sha(area/'tests/net_loopback.py'),descriptor_test_sha256=sha(area/'check_descriptors.py')))
print('Valgrind rechecks',len(rows),'first failures',sum(not r['success']for r in rows),'last batch',len(last))
