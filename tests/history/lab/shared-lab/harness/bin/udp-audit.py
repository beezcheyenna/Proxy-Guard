"""Count distinct observed UDP probe records in archived client test histories."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from lab import *
details=[];counts={}
for mf in sorted((O/'runs').glob('*client_*/manifest.json')):
 job=json.loads(mf.read_text())
 t=job.get('test')
 if not job.get('powered_off') or t not in ('client_pair','client_guard'):continue
 fw,combo,mode=job['fw'],job['combo'],job.get('mode','public')
 d=O/'runs'/job['id']/'evidence'
 for k in ['public','web'] if t=='client_pair' else [mode]:
  f=d/('client-pair/'+k if t=='client_pair'else '')/'pg-native-status-history.jsonl'
  if not f.is_file():continue
  key=str(f.relative_to(O))
  seen=set();bad=0;matched=[]
  for num,line in enumerate(f.open(),1):
   try:
    x=json.loads(line);r=x['status']
   except (KeyError,ValueError,TypeError):
    bad+=1;continue
   u=r.get('udp_probe') or {};probe=r.get('last_probe_id')
   if matched and details[-1]['recovered_after']is None and r.get('enforcement')=='allowing' and r.get('last_probe_ok')is True:
    details[-1]['recovered_after']=round(x['observed_monotonic']-details[-1]['uptime'],3)
   if not probe or probe in seen or u.get('round')!=probe or not u.get('enabled'):continue
   seen.add(probe)
   if u.get('code')=='udp_reply'and u.get('ok') is False and r.get('last_probe_ok') is False:
    item=dict(id=job['id'],firmware=fw,combo=combo,mode=k,line=num,path=key,probe=probe,uptime=x.get('observed_monotonic'),milliseconds=u.get('milliseconds'),heartbeat=(r.get('heartbeat')or{}).get('last_ok'),reason=r.get('reason'))
    item.update(exit_check=(r.get('exit_check')or{}).get('outcome'),enforcement=r.get('enforcement'),recovered_after=None)
    if (f.parent/'pg-runtime71.json').is_file():
     events=json.loads((f.parent/'pg-runtime71.json').read_text()).get('events.jsonl','')
     hit=[e for s in events.splitlines() if s.strip()and (e:=json.loads(s)).get('event')=='probe'and(e.get('details')or{}).get('probe')==probe]
     if hit:item['udp_mentioned_in_probe']=any('udp'in str(e).lower()for e in hit)
    matched.append(probe);details.append(item)
  counts[key]=dict(observed_rounds=len(seen),matches=matched,unparsed_rows=bad)
result=dict(utc=now(),histories=len(counts),observed=sum(x['observed_rounds']for x in counts.values()),unparsed=sum(x['unparsed_rows']for x in counts.values()),matches=details,histories_by_path=counts)
save(O/'udp-audit.json',result)
print(result['histories'],result['observed'],result['unparsed'],len(details))
for x in details[:8]:print(x)
