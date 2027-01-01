if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json,csv
from pathlib import Path as P
out=[]; summary=[]
for q in csv.DictReader(open('evidence/report/runs.tsv'),delimiter='\t'):
 if q['scene']!='restart':continue
 key=q['id']
 d=P('evidence/vm/runs')/q['run']/q['fw']/'evidence'
 def rows(k):return [json.loads(x) for x in (d/(k+'.jsonl')).read_text().splitlines() if x.endswith('}')]
 t=[x['t']for x in rows('milestones')if x['step']=='fw4-reload'][0]
 hist=[]
 for name in ['status','wait','snapshots']:
  for i in rows(name):
   if i['t']<t:continue
   v=i.get('value',i.get('state',i))
   hist.append([key,round(i['t']-t,4),name,v.get('enforcement'),v.get('phase'),v.get('reason')])
 a={x['tag']:x['t'] for x in rows('arrivals')}
 samples=[k for k in rows('samples') if k['key'].startswith('reloaded')]
 assert len(samples)==2
 flags=[]
 for k in samples:
  start=min(q['t0']for q in k['probes'])
  seen=sum(q['tag']in a for q in k['probes'])
  good=sum(q['echo']for q in k['probes'])
  flags.extend([round(start-t,4),good,seen])
  hist.append([key,round(start-t,4),k['key'],str(good)+'/4 回包',str(seen)+'/4 对端收到',' '.join(k['paths'])])
 wait=next((q for q in hist if q[2]=='wait'),None)
 snap=next((q for q in hist if q[2]=='snapshots'),None)
 out.extend(sorted(hist,key=lambda q:q[1]))
 summary.append([key,q['outcome'],wait[1],wait[3],snap[1],snap[3],*flags,q['attention']])
for n,head,body in [('restart-details','id after_reload_s source verdict phase details',out),('restart','id outcome wait_s status snapshot_s enforcement send1_s echo1 recv1 send2_s echo2 recv2 failed',summary)]:
 with open('checks/'+n+'.tsv','w')as h:
  w=csv.writer(h,delimiter='\t',lineterminator='\n');w.writerow(head.split());w.writerows(body)
for s in summary:print(s)
with P('checks/restart-probes.tsv').open('w')as h:
 w=csv.writer(h,delimiter='\t',lineterminator='\n')
 w.writerow('case sample ip transport first_s conn_s retrans arrival_s last_s echoed'.split())
 for q in csv.DictReader(open('evidence/report/runs.tsv'),delimiter='\t'):
  if q['scene']!='restart':continue
  d=P('evidence/vm/runs')/q['run']/q['fw']/'evidence'
  t=next(x['t']for x in rows('milestones')if x['step']=='fw4-reload')
  a={x['tag']:x['t']for x in rows('arrivals')}
  for record in rows('samples'):
   if not record['key'].startswith('reloaded'):continue
   for v in record['probes']:
    w.writerow([q['id'],record['key'],v['version'],v['proto'],round(v['t0']-t,4),round(v['connected']-t,4) if 'connected'in v and v['proto']=='tcp'else '',v.get('retrans',''),round(a[v['tag']]-t,4) if v['tag']in a else '',round(v['t1']-t,4),v['echo']])
