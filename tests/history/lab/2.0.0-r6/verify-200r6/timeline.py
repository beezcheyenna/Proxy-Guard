if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import sys,csv,json
tag=sys.argv[1]
r=json.load(open('extras/schedule/'+tag+'-boundary.json'))
for k,z in r.items():
 rows=[]
 p=next((P('runs')/z['case']).glob('*/evidence'))
 zero=z['monotonic_at_end']; state={}
 def it(f):
  for t in open(p/(f+'.jsonl')):
   a=json.loads(t)
   yield a,a['t']-zero
 for a,t in it('state-history'):
  n=a['name'];s=state.setdefault(n,{})
  if 'value'in a:s['text']=a['value']
  s.update(a.get('delta',{}))
  for x in a.get('unset',[]):s.pop(x,None)
  if n=='status.json':
   h=s.get('evidence') or {};slot=s.get('time_slot')or{}
   record=[s.get('phase'),s.get('probe_waiting'),s.get('reason','')[:25],s.get('schedule_waiting'),int(bool(s.get('schedule_prearmed'))),int(bool(h.get('prearm'))),s.get('passwall_elements_since'),s.get('schedule_wall',0)-z['end_epoch'],slot.get('first',0)-z['end_epoch'],(s.get('lease_write') or{}).get('result'),s.get('schedule_release'),s.get('passwall_path_pending'),s.get('probe_running'),s.get('last_probe_id')]
  elif n=='fast.json':record=[s.get('phase'),s.get('holding'),s.get('gate_ok'),s.get('trip'),(s.get('lease_write') or{}).get('result'),s.get('schedule_release')]
  elif n=='heartbeat.json':record=[s.get('allowed'),s.get('last_ok'),s.get('phase'),(s.get('lease_write') or{}).get('result')]
  elif n in ['pw-set-change','pw-decision.json']:record=[str(s.get('text')or s.get('change'))[:10],str(s.get('text')or s.get('change'))[-8:],s.get('closed')]
  elif n=='health-result.json':record=[s.get('result'),s.get('revocation'),s.get('probe')]
  else:continue
  if -20<t<16:rows.append([round(t,4),n]+record)
 for a,t in it('kernel'):
  if -20<t<16:rows.append([round(t,4),'nft',','.join(x for x,v in a['ifaces'].items()if not v) or 'ok'])
 rows.sort(key=lambda l:l[0])
 with open('analysis/'+z['case']+'-transition.csv','w')as f:csv.writer(f).writerows(rows)
 print(k,z['case'])
 for r in rows:
  if -.88<r[0]<1.5 and r[1] not in ('fast.json','heartbeat.json'):print(*[str(v) if v!=None else '-' for v in r])
