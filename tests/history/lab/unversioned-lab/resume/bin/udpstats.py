if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,collections as C
root=P(os.environ['R'])
result=[]
for s in [root/'artifacts/full-retest-102/stability',root/'c3/artifacts/full-retest-102/stability',root/'c5/artifacts/full-retest-102/stability',root/'c6/artifacts/full-retest-102/stability']:
 for d in sorted(s.glob('ow*-shifted-*/evidence')):
  if not (d/'ena.jsonl').is_file():continue
  mode='vless' if 'vless' in (d/'client-start.log').read_text() else 'socks'
  script=(d/'driver.py').read_text()
  if 'tried.add(k)'not in script:continue
  how='fresh source port' if 'old.close()' in script else 'same socket'
  for trial in ('off','ena'):
   if not(d/(trial+'.jsonl')).exists():continue
   packets=C.defaultdict(set);ports=C.defaultdict(set);keys={};targets=C.defaultdict(list)
   for k,t,i,a,sp,dp in map(json.loads,(d/'peer.jsonl').open()):
    if i in ['pgwan1','pgwan1-tcp'] and a==0 and k.startswith(trial):
     if k not in keys:keys[k]=(dp,sp)
     ports[dp].add(sp);targets[dp].append((t,k,sp))
    packets[k].add(i)
   if not keys:continue
   rows=list(map(json.loads,(d/(trial+'.jsonl')).open()))
   lost=[r for r in rows if not r[1]]
   failed=[r[0] for r in lost if r[0]in keys and 'lo'not in packets[r[0]]]
   others=[r for r in lost if r[0] not in failed]
   retried=[r[0] for r in rows if r[1] and r[3]>=1 and r[0]in keys]
   a=dict(directory=str(d.relative_to(root)),guard=trial,mode=mode,retry=how,requests=len(rows),missing=len(lost),stopped_at_relay=len(failed),
          repeated_port_misses=sum(len(ports[keys[k][0]])>1 for k in failed) if mode=='socks' else None,shared_dst_count=len({keys[k][0]for k in failed}),
          good_after_retry=len(retried),shared_dst_retry_ok=sum(len(ports[keys[k][0]])>1 for k in retried)if mode=='socks' else None,
          other_misses=len(others),other_interval=[min(v[2]for v in others),max(v[2] for v in others)]if others else None)
   if trial=='ena':
    def counts(x):return sum(r['packets']for rows in json.load(open(d/('ena-'+x+'-live.json')))['permit']['counters'].values()for r in rows)
    a['extra_guard_drops']=counts('after')-counts('before')
   result.append(a)
   print(d.parent.name,mode,trial,how,a['requests'],a['missing'],len(failed),a['repeated_port_misses'],a.get('extra_guard_drops'))
(root/'udp-stats.json').write_text(json.dumps(result,indent=2)+'\n')

