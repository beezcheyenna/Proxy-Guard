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


import subprocess as sp,tempfile,shutil
base=w/'src/package/root/usr/lib/proxy-guard'
with tempfile.TemporaryDirectory(dir=w/'tmp')as f:
 d=P(f);p=d/'fast-state.uc';source=base/'fast-state.uc';test=w/'bin/expiryClock23.uc'
 shutil.copyfile(source,p);assert sha(source)==sha(p)
 shutil.copyfile(test,d/test.name)
 result=sp.check_output(['ucode',test.name],cwd=d,text=True,timeout=18)
 a=[json.loads(l) for l in result.splitlines()]
 assert len(a)==60
 assert {(v['gap_s'],v['verified_permit'],v['confirmed_failure']) for v in a}==set(itertools.product(range(1,16),[False,True],[False,True]))
 for v in a:
  if v['confirmed_failure']:v.update(rejected_stale=None,fresh_success=None)
  assert v['holding']and v['wait']==(15 if v['confirmed_failure']else 0)
  assert v['trip']==1+int(v['confirmed_failure']or(v['gap_s']>4 and not v['verified_permit']))
 table('expiry-with-service-gaps',a)
 save('expiry-with-service-summary',dict(cases=len(a),closed=60,confirmed_failures_with_delay=30,inconclusive_without_delay=30,stale_probe_rejections=30,fresh_probe_recoveries=30,source_sha256=sha(source),test_sha256=sha(test),scope='Deterministic transition test with 1-15 second observation intervals and independent service permission. The heartbeat proof is expired in all cases.'))
 print('PASS',len(a))
