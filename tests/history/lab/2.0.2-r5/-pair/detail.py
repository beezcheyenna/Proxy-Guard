if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import statistics,json,re,bisect,sys,collections
from score import export,summary,write,rnd
def details(name):
 root=P('runs')/name/'is24/evidence';stats=json.load(open('analysis/'+name+'-score.json'));a,b=stats['start_mono'],stats['end_mono']
 def read(name):return (json.loads(line)for line in (root/(name+'.jsonl')).open())
 def window(name):return [r for r in read(name)if a<=r['t']<b]
 main=window('state-index')
 times=[v for v in main if v['name']=='status.json']
 resources=[v['delta']['resources'] for v in window('state-history')if v.get('delta',{}).get('resources') and v['name']=='supervision.json']
 rb=window('rpc-full')
 def mean(v):return round(statistics.mean(v),3)if v else None
 rss=[r['rss_kib']for r in resources if r.get('rss_kib')!=None]
 cpu=[r['cpu_percent']for r in resources if r.get('cpu_percent')!=None]
 res={'sample_count':len(resources),'plugin_all_cores_percent_sample_mean':mean(cpu),'rss_kib_sample_mean':mean(rss),'cpu':summary(cpu),'rss_kib':summary(rss),'restart_counts':sorted(set(v['value']['supervision'].get('restart_count',0)for v in rb if v['value'].get('supervision')))}
 export(name+'-resources.csv',[dict(run=name,t=rnd(v['sample_uptime']-a),cpu_percent=v.get('cpu_percent'),rss_kib=v.get('rss_kib'),procs=v.get('process_count'),log_bytes=v.get('log_bytes'))for v in resources])
 pend=[];start=None
 for v in times:
  if v.get('passwall_elements_since')!=None:
   if start==None:start=v['t']
  elif start!=None:
   pend.append(dict(run=name,enter=rnd(start-a),leave=rnd(v['t']-a),sample_span_ms=rnd(1000*(v['t']-start)),release_state=v.get('phase'),blocked=v.get('blocked')))
   start=None
 export(name+'-element-waits.csv',pend)
 leases=collections.defaultdict(list);seen={}
 for v in main:
  if not v.get('lease_write'):continue
  if seen.get(v['name'])==v['lease_write']:continue
  seen[v['name']]=v['lease_write']
  leases[v['name']].append(dict(t=v['t'],**v['lease_write']))
 locks=window('locks')
 # A reported holder is sampled. The duration of a block of samples is not a precise hold time.
 considered=[l for l in locks if any(h[0]=='/var/run/fw4.lock' and h[1]=='WRITE' and 'passwall-path-sync.uc'in h[4] and not h[5]for h in l['holders'])]
 shared=[l for l in locks if any(h[0]=='/var/run/fw4.lock' and h[1]=='READ' and 'passwall-path-sync.uc'in h[4] and not h[5]for h in l['holders'])]
 sync=[x['clock'] for x in considered];alltimes=[x['clock']for x in locks]
 records=[]
 for file,v in leases.items():
  for i,x in enumerate(v):
   if x.get('result')!='busy':continue
   t=x['t']
   near=min((abs(t-p)for p in sync),default=None)
   closest=locks[bisect.bisect_right(alltimes,t)-1] if alltimes and alltimes[0]<=t else {}
   last=any(h[0]=='/var/run/fw4.lock' and h[1]=='WRITE' and 'passwall-path-sync.uc'in h[4] and not h[5]for h in closest.get('holders',[]))
   result=next((w for w in v[i+1:] if w.get('result')!='busy'),None)
   records.append(dict(run=name,time=rnd(t-a),gate=file,revocation=x.get('revocation'),checked_at=x.get('checked_uptime'),prev_sample_sync=last,nearest_sync_write_ms=rnd(1000*near)if near!=None else None,next_result=result.get('result') if result else None,elapsed_ms=rnd((result['t']-t)*1000)if result else None,reported_wait_ms=result.get('lock_wait_ms')if result else None))
 export(name+'-busy.csv',records)
 paths={}
 for f in ('pre','qualified','after-sessions','last'):
  data=(root/(f+'.nft')).read_text()
  paths[f]={'guard_path':bool(re.search(r'^table inet proxy_guard_path\s',data,re.M)),'passwall':bool(re.search(r'^table inet passwall\s',data,re.M)),'service':bool(re.search(r'set service_ifaces',data))}
 delays=summary(x['sample_span_ms'] for x in pend)
 diag={'resource':res,'path_table':paths,'observed_defer_ms':delays,'observed_defer_release_blocked':sum(bool(r['blocked'])for r in pend),'busy_observed_transitions':len(records),'busy_gate_counts':dict(collections.Counter(x['gate'] for x in records)),'busy_previous_sample_writer':sum(x['prev_sample_sync']for x in records),'busy_within_100ms_of_writer':sum(x['nearest_sync_write_ms']!=None and x['nearest_sync_write_ms']<=100 for x in records),'busy_followup':dict(collections.Counter(x['next_result']for x in records)),'psw_fw4_write_samples':len(considered),'psw_fw4_read_samples':len(shared),'exit4':dict(collections.Counter((row['value'].get('exit_check')or{}).get('outcome') for row in rb)),'tls_errors':len(window('tls-errors'))if (root/'tls-errors.jsonl').is_file() else 0}
 print(name,diag)
 write(name+'-detail.json',diag)
for name in sys.argv[1:]:details(name)
