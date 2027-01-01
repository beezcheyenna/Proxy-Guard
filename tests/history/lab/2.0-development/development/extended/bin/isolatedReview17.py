if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v14'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def read(n):return json.loads(n.read_bytes())
def csvs(n):return list(csv.DictReader((dest/(n+'.csv')).open(encoding='utf-8-sig')))
import statistics,math,datetime as dt
iso=lambda x:dt.datetime.fromtimestamp(x,dt.timezone.utc).isoformat(timespec='milliseconds')
review=[]
for name,count in [('perf',None),('socksSolo',1),('compareSolo',1),('wireSolo',1),('ports',2),('latency',6)]:
 f=w/'logs'/('during-'+name+'-v14.jsonl')
 if os.environ.get('INTERIM') and not f.exists():continue
 rs=[json.loads(l)for l in f.read_bytes().splitlines()if l.endswith(b'}')]
 if len(rs)<20 and os.environ.get('INTERIM'):continue
 assert len(rs)>20
 active={v[1] for t in rs for v in t['q']}
 each=[len(z['q']) for z in rs];stats=[];vms=[];duration=[]
 for a,b in zip(rs,rs[1:]):
  delta=[y-x for x,y in zip(a['c'],b['c'])]
  if sum(delta[:8])<=0:continue
  stats.append(100*(1-(delta[3]+delta[4]+delta[7])/sum(delta[:8])))
  vms.append(100*delta[8]/sum(delta[:8]));duration.append(b['t']-a['t'])
 print(name,'guests',len(active),max(each),'cpu',round(statistics.mean(stats),2),round(max(stats),2))
 if count is not None:
  assert max(each)==1 and not each[0]and not each[-1] and 'other' not in active
  assert len(active)==count
  if name in ('socksSolo','compareSolo','wireSolo'):
   task=read(o/'campaigns'/name/'progress.json')
   assert len(task)==1 and task[0]['state']=='passed' and task[0]['ref'] in active
   run=o/'runs'/task[0]['ref'];v=read(run/'evidence/traffic-comparison.json')
   assert len(v['streams'])==8 and all(t['failures']==0 for t in v['streams'])
   assert v['plugin_disabled']==(name!='socksSolo') and v['reply_deadline_seconds']==2
   assert rs[0]['t']<task[0]['start']<task[0]['end']<rs[-1]['t']
  else:
   root='sockets-settled' if name=='ports' else name
   wanted={read(f)['id']for f in (o/root).glob('*/manifest.json')}
   assert wanted==active,(name,wanted^active)
 else:
  assert max(each)>=6
  expected={read(m)['id']for batch in ['perf-data','perf-r2','perf-r3']for m in (o/batch).glob('**/manifest.json')}
  launch=read(dest/'benchmark-launch-record.json')
  earlier={item['run']for item in launch['preserved']}
  assert launch['log_sha256']==sha(w/'logs/triplet-v14.log')
  assert len(earlier)==4 and launch['missing']==['ref1/ow24','v7/ow25']
  assert len(expected)==36 and expected.isdisjoint(earlier) and active==expected|earlier and max(each)==6,(len(expected),expected-active,active-expected-earlier)
  for item in launch['preserved']:
   m=o/'perf-incomplete-start'/item['profile']/item['run']/'manifest.json'
   assert sha(m)==item['manifest_sha256'] and read(m)['stopped']
  fresh={read(m)['id']for m in (o/'perf-data').glob('*/bench/*-repeat2-*/manifest.json')}
  assert len(fresh)==6 and fresh<=expected
  assert not any({v[1]for v in t['q']}&earlier and {v[1]for v in t['q']}&expected for t in rs)
  assert all(sum({v[1]for v in t['q']}==g for t in rs)>100 for g in (fresh,earlier))
  assert (w/'logs/bench2-second-v14.log').read_text().count(' PASS bench-2 ')==6
 review.append(dict(batch=name,start_utc=iso(rs[0]['t']),end_utc=iso(rs[-1]['t']),vm_names_seen=len(active),largest_concurrent_vm_count=max(each),sample_intervals=len(stats),single_guest_check=count is not None,cpu_avg_pct=round(statistics.mean(stats),2),cpu_max_pct=round(max(stats),2),cpu_p99_pct=round(sorted(stats)[math.ceil(len(stats)*.99)-1],2),guest_cpu_mean_pct=round(statistics.mean(vms),2),longest_sampling_interval_s=round(max(duration),3),monitor_sha256=sha(f)))
if os.environ.get('INTERIM'):quit()
assert len(review)==6
table('execution-conditions',review)
