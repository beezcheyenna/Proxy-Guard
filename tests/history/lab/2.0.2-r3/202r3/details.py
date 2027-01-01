if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from inspect_runs import *
import sys
code,n=sys.argv[1],int(sys.argv[2])
e=next(p.parent/'ow25/evidence'for p in P('runs').glob('*/case.json')if json.loads(p.read_text())['code']==code and json.loads(p.read_text())['result']=='executed')
def rec(k):return [json.loads(x)for x in (e/(k+'.jsonl')).read_text().splitlines()]
ev=rec('milestones')
z=next(x['t']for x in ev if x['step']=='reload-end' and x['n']==n)
start=next(x['t']for x in ev if x['step']=='reload-start' and x['n']==n)
ex=next(x['t']for x in ev if x['step']=='series-end')if code=='r3-fault'else z+8
a=[]
for x in rec('file-events'):
 if not start-.3<x['t']<ex or x['name']not in ('status.json','heartbeat.json'):continue
 v=x['value'];a.append((f(x['t']-z),x['name'],v.get('phase'),v.get('passwall_path_pending'),*[f(v[y]-z) if y in v else ''for y in ('passwall_probe_after','started_uptime','checked_uptime')],v.get('lease_write',{}).get('result')))
for x in rec('events'):
 if start-.3<x['recv']<ex and x['table']=='proxy_guard'and x['name']in ('healthy_ifaces','service_ifaces') and x['op']in(12,14):a.append((f(x['recv']-z),'nft',x['name'],x['op']))
for x in rec('kernel'):
 if start-.3<x['t']<ex:a.append((f(x['t']-z),'state',','.join(k for k,v in x['ifaces'].items()if v)))
for x in rec('https-begin'):
 if start-.3<x['t']<ex:a.append((f(x['t']-z),'GET',x['status']))
for x in rec('arrivals'):
 if start-.3<x['t']<ex and 'single-success'in x['tag']:a.append((f(x['t']-z),'data',x['tag'],x['source']))
for x in sorted(a):print(*x,sep='\t')
