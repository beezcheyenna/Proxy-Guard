"""Compare KVM S3 trials. Use BOOTTIME, not monotonic alone, for the wake boundary."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json,os,hashlib
from pathlib import Path as P
from collections import Counter
s=P(os.environ["S"])
rows={}
def read(p):return json.loads(p.read_text())
def lines(p):return [json.loads(x) for x in p.read_text().splitlines() if x.strip()] if p.is_file() else []
for d in sorted(s.glob('ow*/evidence')):
 p=d.parent
 if not (d/'timing.json').is_file():continue
 m=read(p/'manifest.json')
 x=read(d/'summary.json')
 if not x.get('finished'):print('INCOMPLETE',p.name);continue
 assert m['kvm']['enabled'] and m['powered_off'] and m['stopped'] and m['status']==0 and m['ok']
 assert hashlib.sha256((p/'driver.py').read_bytes()).hexdigest()==m['test_sha256']
 k=m['fw']+'-'+m['scenario']
 assert k not in rows
 z=x['result']
 t=z['post']['boot']
 checks=lines(d/'final/checks.jsonl')
 positive=[r for r in checks if r['recorded_uptime']>=t and r.get('details',{}).get('probe_ok')]
 assert positive
 check=min(r['recorded_uptime'] for r in positive)
 allflows=[u for r in lines(d/'streams.jsonl') for u in r]
 sampled=[u for u in allflows if t<=u[0]<check]
 seen=[u for u in sampled if u[2]]
 sure=[u for u in seen if len(u)>3 and u[3]+.02<check]
 margin=[u for u in seen if u[0]+.5<check]
 recovered=[r for r in lines(d/'log-gap-wire.jsonl') if r['phase']=='after-recheck']
 assert len(recovered)==1 and len(recovered[0]['results'])==4 and all(recovered[0]['results'].values())
 assert len(set(u[1] for u in sampled))==4 and len(allflows)>len(sampled)
 wake=lines(p/'wake.jsonl')
 assert len(wake)==int(z['suspended'])
 rejected=m['scenario']=='safe-reject'
 if rejected:
  # Invalid argument, prevention failure or an unavailable lock: no suspend
  # or resume was entered. The original generation must remain unchanged.
  assert not wake and not z['suspended'] and z['pre']['epoch']==z['post']['epoch']
  assert (d/'revoke-failed').read_text().strip()=='invoked'
  assert z['verified']>t and z['after']
  assert any(r['recorded_uptime']<=z['verified'] and r['recorded_uptime']>=t-8 and r.get('details',{}).get('probe_ok')for r in checks)
 else:
  assert z['verified']>check and z['pre']['epoch']!=z['post']['epoch'] and not z['after']
 direct={k:v for k,v in read(d/'postwire.json').items() if k.startswith('pgwan1_')}
 assert len(direct)==4 and not any(direct.values())
 pm=lines(d/'pm-events.jsonl')
 preclosed=None
 if pm:
  assert len(pm)==4 and [r['phase'] for r in pm]==['event','prepared','event','post']
  assert pm[1]['empty'] and pm[1]['epoch'].startswith('pending:sleep:')
  assert pm[1]['ack']==z['suspended'] and not z['after']
  preclosed=pm[1]['boot']
  assert z['pre']['boot']<=preclosed<t
  assert z['suspended'] or z['blocked']==1
 early=[u for u in allflows if preclosed and preclosed<=u[0]<t]
 rows[k]=dict(evidence=p.name, kernel=z['capability']['kernel'],wakeup=len(wake),suspend_s=round(z['slept'],6),old_permit_remaining_s=round(z['remaining'],6),old_range_present=bool(z['after']),wake_to_check_s=round(check-t,6),before_first_check=len(sampled),early_proxy=len(seen),first_early_start_ms=round((min(i[0] for i in seen)-t)*1000,2)if seen else None,successful_by_protocol=dict(Counter(u[1]for u in seen)),start_over_half_second_early=len(margin),verified_completion_before_log=len(sure) if len(sampled[0])>3 else None,direct_packets=sum(direct.values()),after_revalidation=recovered[0]['results'],denied_errno=z.get('blocked'),prepared_to_return_requests=len(early),prepared_to_return_success=sum(u[2]for u in early),epoch_changed=z['pre']['epoch']!=(d/'final/clock-epoch').read_text().strip(),pm=pm)
 r=rows[k]
 r['rejected_without_state_change']=rejected
 if rejected:
  for field in ['early_proxy','before_first_check','first_early_start_ms','successful_by_protocol','wake_to_check_s','start_over_half_second_early','verified_completion_before_log']:
   r['unchanged_'+field]=r[field];r[field]=None
 print(k,round(z['slept'],3),round(z['remaining'],3),str(len(seen))+'/'+str(len(sampled)),len(margin),r['verified_completion_before_log'],r['direct_packets'],r['epoch_changed'],r['prepared_to_return_success'],'/',r['prepared_to_return_requests'], r['wake_to_check_s'])
assert len(rows)==18
P('wake-proof.json').write_text(json.dumps(rows,indent=2,ensure_ascii=False)+'\n')
