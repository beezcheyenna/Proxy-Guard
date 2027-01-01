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

import statistics,collections,datetime
start=1797434750
end=1797435840
to_utc=lambda x:datetime.datetime.fromtimestamp(x,datetime.timezone.utc).strftime('%H:%M:%S')
gaps={}
for batch in ['v12','v13']:
 root=w/'artifacts'/batch
 for f in sorted(root.glob('runs/*/manifest.json')):
  v=read(f)
  if not(v.get('stopped') and start<v.get('end',0) and v.get('created',0)<end):continue
  e=f.parent/'evidence'
  for pattern in ['**/pg-native-status-history.jsonl','**/schedule-states.jsonl']:
   for trace in sorted(e.glob(pattern)):
    history=[]
    for line in trace.read_bytes().splitlines():
     t=json.loads(line)
     uptime=t.get('observed_monotonic',t.get('uptime'))
     state=t['status']
     wall=t.get('wall') or state.get('sampled_at')
     if isinstance(uptime,(float,int)) and isinstance(wall,(float,int)):history.append((uptime,wall,state.get('enforcement')))
    for i in range(3,len(history)-2):
     prev,a=history[i-1],history[i]
     gap=a[0]-prev[0]
     if not(start<a[1]<end) or gap<3 or abs(gap-(a[1]-prev[1]))>1.5:continue
     sides=[history[j][0]-history[j-1][0] for j in (i-2,i-1,i+1,i+2)]
     if not all(0<q<1.6 for q in sides):continue
     key=(v['id'],round(a[0],2))
     if key in gaps:continue
     gaps[key]=dict(batch=batch,run=v['id'],fw=v['fw'],test=v.get('test'),client=v.get('combo'),time_utc=to_utc(a[1]),interval_s=round(gap,3),nearby_median_s=round(statistics.median(sides),3),before=prev[2],after=a[2],sha256=sha(trace))
print('isolated status poll gaps',len(gaps),'runs',len(set(k[0] for k in gaps)))
for t in sorted(gaps.values(),key=lambda a:a['time_utc']):
 if t['interval_s']>=4.5:print(t['time_utc'],t['fw'],t['test'],t['client'],t['interval_s'],t['after'])
