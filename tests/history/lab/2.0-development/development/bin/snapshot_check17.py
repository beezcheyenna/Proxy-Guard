if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v13'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def read(n):return json.loads(n.read_bytes())
def csvs(n):return list(csv.DictReader((dest/(n+'.csv')).open(encoding='utf-8-sig')))
def campaign(name,all_pass=True):
 for r in csvs('cases'):
  if not r['job'].startswith(name+'/'):continue
  if all_pass:assert r['passed']=='True'
  d=o/'runs'/r['run']
  assert r['manifest_sha256']==sha(d/'manifest.json')
  yield r,d/'evidence',read(d/'manifest.json')

import subprocess as sp,io,tarfile,itertools,collections
worker='usr/lib/proxy-guard/worker.lua'
src=w/'src/package/root'/worker
archive=o/'gnu17-set/proxy-guard-source-2.0.0-r1.tar.gz'
with tarfile.open(archive)as f:assert f.extractfile('Proxy-Guard-2.0.0/package/root/'+worker).read()==src.read_bytes()
probe=w/'bin/snapshot17.lua'
outputs=[]
for row in csvs('gnu17-package-comparison'):
 target=row['target'];path=w/'build'/('loaded-'+target+'-v13')/worker
 assert sha(path)==sha(src)==read(w/'pkg'/target/'files.json')['luci-app-proxy-guard']['files'][worker]
 assert sha(o/'gnu17-set'/row['package'])==row['gnu17_sha256']
 trace=sp.run(['lua5.1',str(probe),str(path),'include-clock'],timeout=5,check=True,capture_output=True,text=True)
 outputs.append((trace.stdout,trace.stderr))
assert len(outputs)==10 and len(set(outputs))==1
stdout,stderr=outputs[0]
checks=list(csv.DictReader(io.StringIO(stdout)))
assert len(checks)==64 and len(set((x['state'],x['health'],x['service'],x['second_fraction'])for x in checks))==64
c=collections.Counter(x['enforcement']for x in checks)
assert c=={'blocked':48,'unverified':10,'allowing':6}
stale=[r for r in checks if r['snapshot_stale']=='true']
assert len(stale)==40 and all(r['published_phase']=='nil' and r['enforcement']!='allowing' for r in stale)
assert sum(z['blocked']=='true'for z in stale)==30
assert all(q['probe_id']=='4'for q in checks)
ticks=list(csv.DictReader(io.StringIO(stderr),fieldnames=['input_time','up_seconds','waiting','enforcement','phase']))
assert len(ticks)==4 and [q['up_seconds']for q in ticks]==['68','68','69','70']
assert [q['enforcement'] for q in ticks]==['unverified','blocked']*2 and [q['waiting']for q in ticks]==['true','false']*2
table('snapshot-logic',checks);table('status-time-resolution',ticks)
save('status-controls',dict(test='host Lua 5.1 using shipped worker, simulated clock, config and firewall reads',firmware_runtime_test=False,identical_package_inputs=len(outputs),unique_status_inputs=len(checks),stale=len(stale),stale_allowed=0,stale_with_closed_gate=30,stale_with_open_gates_unverified=10,clock_samples=len(ticks),worker_sha256=sha(src),controller_sha256=sha(probe)))
print('status',len(checks),dict(c),'stale',len(stale),'clock',len(ticks))
