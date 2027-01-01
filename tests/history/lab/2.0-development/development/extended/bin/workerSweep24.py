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


import subprocess as sp
p=w/'bin/workerSweep24.lua';rows=[]
for case,base in (('before',w.parent/'clean17'),('release',w)):
 worker=base/'src/package/root/usr/lib/proxy-guard/worker.lua'
 for lua in ('lua5.1','lua5.4'):
  ans=sp.check_output([lua,str(p)],env={**os.environ,'PG_SOURCE':str(base/'src')},text=True)
  a={}
  for l in ans.splitlines():
   kind,reason,n=l.split()
   assert (kind,reason) not in a
   a[kind,reason]=int(n)
   rows.append(dict(build=case,vm=lua,scenario=kind,waiting=reason,count=int(n),worker_sha256=sha(worker),runner_sha256=sha(p)))
  assert sum(a.values())==1050
  assert {k for k,v in a}=={'normal','after_read','edit','trip','delay','restart','failed'}
  for tag in ('trip','restart','delay'):assert a[tag,'fast_changed']==150
  assert a['failed','heartbeat_changed']==150 and not a.get(('edit','fast_missing'))
  if case=='before':
   assert a['normal','heartbeat_changed']==99 and a['normal','fast_changed']==51 and a['after_read','heartbeat_changed']==150
  else:
   for tag in ('normal','after_read'):assert a[tag,'fast_missing']==150
table('worker-clock-sweep',rows)
save('worker-clock-summary',dict(step_ms=10,start_ms=4010,finish_ms=5500,engines=['Lua 5.1','Lua 5.4'],points=150,variants=7,before=2100,release=2100,prior_misclassifications=600,current_misclassifications=0,scope='In-process worker tick and heartbeat reader. Controlled clock and transport. No system firewall writes. Expired rounds are discarded. Independent kernel verification remains mandatory.'))
print('worker controlled before/after',sum(r['count']for r in rows))
