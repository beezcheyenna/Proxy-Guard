if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,collections as C
s=P(os.environ['S'])
items={}
for p in sorted(s.glob('ow*-shifted-*/evidence')):
 fw=p.parent.name.split('-')[0]
 def rows(f):return list(map(json.loads,(p/f).open()))
 ids=rows('ena.jsonl');seen=rows('peer.jsonl');fds=json.loads((p/'confirmed-inodes.json').read_text());stat=rows('relay-inodes.jsonl')
 controls=next(s.glob(fw+'-dnsmasq-*/evidence')); bi=json.load((p/'backend.json').open());pi=json.loads((controls/'info.jsonl').read_text())
 assert pi['sha']==bi['sha256']
 ports=C.defaultdict(list); reached=C.defaultdict(list)
 for k,t,i,op,sp,dp in seen:
  if i=='pgwan1' and op==0:ports[k].append((t,sp,dp))
  if i=='lo' and op==0 and dp==23456:reached[k].append(t)
 assert len(ids)==len(ports)==3120
 miss=[]
 for k,ok,*_ in ids:
  for ix,(t,sp,dp) in enumerate(ports[k]):
   if any(t<=u<t+.98 for u in reached[k]):continue
   binding=fds.get(str(dp),{})
   samples=[r['t'] for r in stat if set(r['dup'].get(str(dp),[]))==set(binding) and len(binding)>1]
   miss.append(dict(k=k,t=t,src=sp,relay=dp,attempt=ix+1,replied=ok,sockets=binding,first=min(samples) if samples else None,dt=round(min(samples)-t,3) if samples else None))
 def count(what):
  return sum(v['packets'] for vs in json.load((p/('ena-'+what+'-live.json')).open())['permit']['counters'].values()for v in vs)
 trials=list(map(json.loads,(controls/'result.jsonl').open()))
 summary=dict(requests=len(ids),retry=sum(len(a)>1 for a in ports.values()),failed=sum(not row[1]for row in ids),missing_datagrams=len(miss),inodes_confirmed=sum(bool(v['sockets'])for v in miss),after_retry=sum(v['attempt']>1 for v in miss),guard_counter_delta=count('after')-count('before'),guard_holding=sum(bool(v['holding'])for v in rows('fast-samples.jsonl')),control_ports=[(v['shared'],v['recovered'])for v in trials],max_lag=max([v['dt']for v in miss if v['dt']!=None] or [None]))
 assert trials[-1]['matched'] and trials[-1]['same_fd'] and trials[-1]['recovered']==5 and len(trials[-1]['both'])==2
 print(fw,summary)
 items[fw]=dict(summary=summary,backend=bi,controlInfo=pi,attempts=trials,losses=miss)
P('udp-proof.json').write_text(json.dumps(items,indent=2))
