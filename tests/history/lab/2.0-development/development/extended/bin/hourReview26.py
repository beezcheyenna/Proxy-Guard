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


import time,datetime
scopes=(('before','steady17'),('release','verified17'))
allrows=[];direct=[]
for stage,folder in scopes:
 root=w.parent/folder
 ro=root/'artifacts/v14'
 records=[]
 for f in sorted(ro.glob('campaigns/extended*/progress.json')):
  if f.parent.name!='extended'and not f.parent.name.startswith('extendedRepeat'):continue
  for r in read(f):
   job=f.parent.name+'/'+str(r['index']).zfill(3)
   fw=r['args'][0]
   assert r['args']==[fw,'steady_state','pwx']
   x=dict(stage=stage,job=job,firmware=fw,status=r['state'],run=r.get('ref',''),started=r.get('start'),ended=r.get('end'),guest_assertions=None,restored=None,elapsed_at_check_s=None,event_utc=None,reason=None,follow_up_s=None,max_gap_s=None,max_service_interval_s=None,peak_host_busy_pct=None,host_seconds_above_90=None,host_seconds_above_98=None,host_seconds=None,manifest_sha256=None,readings_sha256=None,report_sha256=None)
   allrows.append(x)
   if r['state']in ('queued','running'):continue
   d=ro/'runs'/r['ref'];m=read(d/'manifest.json')
   assert m['fw']==fw and m['test']=='steady_state'and m['duration_seconds']==21600 and m['kvm']['enabled']
   assert m['id']==r['ref'] and m['stopped'] and m['tester_sha256']==sha(w/'opt/proto/extendedState14.py')
   x.update(manifest_sha256=sha(d/'manifest.json'))
   e=d/'evidence';b=e/'steady';f=b/'complete.json'
   if not f.exists():
    assert r['state']=='review'
    x.update(reason='before steady observation')
    continue
   v=read(f)
   assert 'installed final package payload hashes match'in v['checks'][0]
   x.update(guest_assertions=v['ok'],restored=v['original_configuration_restored'],report_sha256=sha(f))
   if r['state']=='passed':
    assert m['ok'] and v['ok']and m['powered_off']and v['original_configuration_restored'] and not m['test_rc']and not m['status']
    continue
   if not (b/'observations.jsonl').exists()or not (b/'observations.jsonl').stat().st_size:
    x['reason']='before first reading'
    continue
   obs=json.loads((b/'observations.jsonl').read_bytes().splitlines()[-1])
   stamp=obs['status']['sampled_at']
   x.update(elapsed_at_check_s=round(obs['elapsed'],2),event_utc=datetime.datetime.fromtimestamp(stamp,datetime.timezone.utc).isoformat(),reason='observation needs review')
   if (e/'runtime/fast-events.jsonl').exists():
    events=[json.loads(l)for l in (e/'runtime/fast-events.jsonl').read_bytes().splitlines()if l]
    affected=[v for v in events if v['event']in ('fast_permit_expired','fast_blocked')and abs(v['time']-stamp)<18]
    if affected:
     flag=affected[-1]
     x.update(reason=flag['event'],follow_up_s=next((ev['time']-flag['time']for ev in events if ev['event']=='fast_restored' and ev['time']>=flag['time']),None))
   pas=b/'passive.jsonl'
   if pas.exists():
    data=[json.loads(l) for l in pas.read_bytes().splitlines()if l]
    # Include the predecessor of the first in-window reading. A scheduling gap may start before the visible window.
    ix=next((i for i,s in enumerate(data)if s[1]>stamp-20),len(data))
    near=[s for s in data[max(ix-1,0):]if s[1]<stamp+10]
    t=[q[7][0]for q in near if q[7] and isinstance(q[7][0],(float,int))]
    x.update(readings_sha256=sha(pas),max_gap_s=round(max((b[0]-a[0]for a,b in zip(near,near[1:])),default=0),4),max_service_interval_s=max((y-z for z,y in zip(t,t[1:])),default=0))
   records.append((x,stamp,[]))
 f=root/'logs/host-full-v14.jsonl'
 if records:
  with f.open('rb')as trace:
   prev=None
   for raw in trace:
    if not raw.endswith(b'\n'):continue
    epoch=float(raw[1:raw.index(b',')])
    if not any(abs(epoch-stamp)<21 for x,stamp,view in records):continue
    row=json.loads(raw)
    if prev and .68<=row[1]-prev[1]<=1.32:
     delta=[z-a for z,a in zip(row[3][0],prev[3][0])]
     busy=100*(1-(delta[3]+delta[4])/sum(delta[:8]))
     for x,stamp,view in records:
      if stamp-14<epoch<stamp+6:view.append(busy)
    prev=row
  for x,stamp,view in records:
   if view:x.update(peak_host_busy_pct=round(max(view),2),host_seconds_above_90=sum(v>=90 for v in view),host_seconds_above_98=sum(v>=98 for v in view),host_seconds=len(view))
   if stage=='release':direct.append(x)
table('endurance-attempts',allrows)
direct_list=[r for r in allrows if r['stage']=='release']
shown=dict(collections.Counter(r['status']for r in direct_list))
reviewed=[x for x in direct_list if x['status']=='review']
confirmed=sorted(x['firmware']for x in direct_list if x['status']=='passed')
assert len(set(confirmed))==len(confirmed)
v=dict(as_of_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),firmware_required=6,hours_each=6,runs=shown,confirmed=confirmed,prior_attempts_in_table=True,reason_counts=dict(collections.Counter(r['reason'] for r in reviewed)),interpretation='Concurrent host and guest samples show timing overlap. They cannot identify the physical source of a stall. A failure stays in the table even when a later independent run passes.')
save('endurance-status',v)
print(shown,confirmed,[(r['firmware'],r['max_service_interval_s'],r['reason'],r['follow_up_s'],r['peak_host_busy_pct'])for r in reviewed])
