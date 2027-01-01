if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import csv,hashlib,tarfile,io,json,collections
from pathlib import Path as P
def tsv(p):
 return list(csv.DictReader(p.open(),delimiter='\t'))
def save(p,rows):
 with P(p).open('w')as f:
  w=csv.DictWriter(f,fieldnames=rows[0].keys(),delimiter='\t',lineterminator='\n');w.writeheader();w.writerows(rows)
def m(ns):return round(ns/1e6,6)
e=P('../证据')
old=tsv(e/'r4-intervals.tsv')
cases=tsv(e/'client-cases.tsv')
wanted=[r for r in old if float(r['signal_ms'])>40]
assert len(old)==286 and len(wanted)==5
raw=P('../原始记录/r4/runs.tar.xz')
assert hashlib.sha256(raw.read_bytes()).hexdigest()==(e/'archive.sha256').read_text().split()[0]
checks={str(P(line[66:])):line[:64]for line in(e/'runs.sha256').read_text().splitlines()}
items={}
with tarfile.open(raw,'r|xz') as arc:
 for f in arc:
  if not f.isfile() or '/evidence/' not in f.name:continue
  key=f.name.split('/evidence/')[0].split('/')[-2][-8:]
  name=f.name.split('/')[-1]
  if key not in {r['id']for r in wanted}:continue
  if name in ('watch.jsonl','after.jsonl','cpu.jsonl','update.jsonl','pretrial.jsonl') or name.endswith(('-measure.json','-timeline.tsv')):
   data=arc.extractfile(f).read()
   assert hashlib.sha256(data).hexdigest()==checks[str(P(f.name))]
   items[(key,name)]=data.decode()
summary=[];paths=[];threads=[]
for r in sorted(wanted,key=lambda x:float(x['signal_ms']),reverse=True):
 key=r['id'];trial=r['trial'];u=next(row for row in cases if row['id']==key)
 f=trial+'-measure.json'
 b=items[key,f];assert hashlib.sha256(b.encode()).hexdigest()==r['raw_sha256']
 rec=json.loads(b)
 t0=rec['kill_ns'];live=rec['last_live_ns'];done=rec['signal_done_ns'];ex=rec['exit_ns']
 jobs=0;rq=None;elapsed=None;cpu=None
 if (key,trial+'-timeline.tsv') in items:
  lines=items[key,trial+'-timeline.tsv'].splitlines()
  hdr=lines[0].split()
  assert int(hdr[4])==rec['pid']
  ex=min(ex,int(hdr[6]))
  jobs=next(obj['jobs']for obj in map(json.loads,items[key,'cpu.jsonl'].splitlines())if obj['trial']==trial)
  obs=[q for q in csv.DictReader(lines[1:],delimiter=' ')if q['tid']!=hdr[2]and -16000000<int(q['start'])-ex<=55000000]
  running=next(q for q in obs if q['state']=='R'and int(q['start'])>=ex)
  prior=[q for q in obs if q['state']=='S'and q['call']=='7' and int(q['end'])<=ex][-1]
  closed=next(q for q in obs if q['call']=='3'and int(q['start'])>=ex)
  assert prior['tid']==running['tid']==closed['tid']
  rq=m(int(closed['wait'])-int(prior['wait']));cpu=m(int(closed['oncpu'])-int(prior['oncpu']));elapsed=m(int(closed['end'])-ex)
  for q in obs:threads.append(dict(id=key,trial=trial,offset_ms=m(int(q['start'])-ex),**q))
 end=max(z['first_missing_tx']for z in rec['paths'].values())
 last=max(z['last_tx']for z in rec['paths'].values())
 assert abs(m(end-ex)-float(r['stop_ms']))<0.000001 and m(end-t0)==float(r['signal_ms'])
 assert t0<done<live<=ex<end and all(z['holes']==0 and z['sent']>z['last']+12 and z['end_tx']>rec['flush_ns']+130000000 for z in rec['paths'].values())
 common=dict(id=key,trial=trial,fw=r['fw'],client=u['client'],core=u['core'],scenario=u['case'],pid=rec['pid'],cpu_jobs=jobs)
 for k,v in rec['paths'].items():
  paths.append(dict(**common,path=k,last_tx_ms=m(v['last_tx']-t0),last_rx_ms=m(v['last_rx']-t0),first_missing_tx_ms=m(v['first_missing_tx']-t0),end_tx_ms=m(v['end_tx']-t0),holes=v['holes']))
 summary.append(dict(**common,signal_return_ms=m(done-t0),last_not_ready_ms=m(live-t0),ready_ms=m(ex-t0),notify_interval_ms=m(ex-live),last_tx_ms=m(last-t0),first_missing_ms=m(end-t0),last_to_first_ms=m(end-last),after_ready_ms=m(end-ex),after_last_not_ready_ms=m(end-live),nft_seen_after_ready_ms=m(rec['flush_ns']-ex),thread_runnable_wait_delta_ms=rq,thread_cpu_delta_ms=cpu,first_seen_closing_by_ms=elapsed,pre_share_pct=round((ex-t0)*100/(end-t0),2),sha256=r['raw_sha256']))
 print(*list(summary[-1].values())[:-1])
save('五次原始计时.tsv',summary);save('各路径发包记录.tsv',paths);save('负载测试线程记录.tsv',threads)

