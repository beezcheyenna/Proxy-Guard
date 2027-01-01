if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import statistics,csv,math
from pathlib import Path as P
from collections import Counter
from itertools import groupby
rows=list(csv.DictReader(open('proof/retest.tsv'),delimiter='\t'))
fields='pending exit_flag step_trigger decision_to_send send_elapsed step_ack step_done cutoff gap poll_extra'.split()
def stat(v):
 if not v:return '-'
 u=sorted(v)
 return '/'.join([f'{x:.3f}' for x in [statistics.median(u),u[math.ceil(len(u)*.95)-1],max(u)]])
def groupkey(r):return r['code']+'-'+r['probe']+'-'+r['case']
dst=open('proof/timing.tsv','w')
print('group','count','pending_seen','trigger_count','pending_used','ack_ok','over40','exit_before_trigger','pending_before_flag','worker_wake_extra_over_5ms','decision_to_send_over_1ms','send_over_1ms',*fields,sep='\t',file=dst)
for key in sorted(set(groupkey(r) for r in rows if r['code']!='stock' or 'stock' in r['script'])):
 pts=[r for r in rows if groupkey(r)==key and (r['code']!='stock' or 'stock' in r['script'])]
 def times(k):
  return [float(r[k]) for r in pts if r[k]]
 def before(a,b):
  return sum(1 for r in pts if r[a] and r[b] and float(r[a])<float(r[b]))
 n=len(pts)
 events=sum(int(r['events'])>0 for r in pts)
 wait=sum(x>5 for x in times('poll_extra')); slow=sum(x>1 for x in times('decision_to_send'))
 print(key,n,len(times('pending')),events,sum(times('step_urgent')),sum(times('step_ok')),sum(r['result']=='over'for r in pts),before('exit_flag','step_trigger'),before('pending','exit_flag'),wait,slow,sum(x>1 for x in times('send_elapsed')),*[stat(times(k))for k in fields],sep='\t',file=dst)
 if key.startswith('stock') and 'load' not in key:continue
 print(key,n,'pending',len(times('pending')),'steps',events,'used',int(sum(times('step_urgent'))),'ack',int(sum(times('step_ok'))),'cutoff',stat(times('cutoff')),'maxprep',max(times('decision_to_send'),default='-'),'maxsend',max(times('send_elapsed'),default='-'),'wait>5',wait)
 if events>0:
  for r in sorted(pts,key=lambda r:-float(r['cutoff']))[:2]:
   print(r['vm'],r['trial'],[round(float(r[x]),2) if r[x] else '-' for x in 'pending exit_flag step_poll0 step_poll1 step_trigger step_send0 step_send1 step_ack last_pass cutoff'.split()],r['step_busy'],r['step_reason'])

