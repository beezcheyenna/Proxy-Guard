if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json
from pathlib import Path as P
d=next(P('evidence/vm/runs').glob('*p2x-reload-*/ow24/evidence'))
def r(n):return [json.loads(x)for x in (d/(n+'.jsonl')).read_text().splitlines() if x.endswith('}')]
marks=r('milestones');sent=r('tcp4')+r('tcp6')+r('beacon');arr={v['tag']:v for v in r('arrivals')};live=r('live')
import csv
out=[];overview=[]
for i,m in enumerate([x for x in marks if x['step']=='reload-start'],1):
 t=m['t']
 w=[q for q in live if t<=q['t']<=t+9 and q['policy']=='blocked'];l,h=w[0]['t'],w[-1]['begin']
 allow=next(z for z in live if z['begin']>=h and z['policy']=='allowing')
 first=[z for z in r('nft-event') if t<z['t']<allow['t'] and z['text'].startswith('add element inet proxy_guard healthy_ifaces ')]
 assert first
 current=[x for x in sent if l<x['t0']<h];late=[x for x in current if x['tag'] in arr]
 assert not any(l<v['t']<h for v in arr.values())
 for x in late:
  rec=arr[x['tag']]
  assert rec['protocol']=='tcp' and x['rtx']>0
  assert h<allow['t']<=x['opened']<=x['send']<rec['t']<=x['reply']
  assert x['send']>first[-1]['t']
  out.append([i,x['tag'],rec['source'],x['rtx']]+[round(v-t,5)for v in (l,h,x['t0'],allow['t'],x['opened'],x['send'],rec['t'],x['reply'])])
 overview.append([i,round(l-t,5),round(h-t,5),len(current),len(late),sum(l<v['t']<h for v in arr.values()),sum('udp' in v['tag'] for v in late)])
assert len(overview)==3 and len(out)==4 and sum(v[3]for v in overview)==44
for name,header,data in [('reload-retries','round tag exit_address retransmits blocked_lower_s blocked_upper_s attempt_s allowing_s connect_s app_send_s arrival_s reply_s',out),('reload-confirmed','round from_s until_s attempts received_after_retries arrived_during_block udp_received_even_later',overview)]:
 with open('checks/'+name+'.tsv','w')as f:
  a=csv.writer(f,delimiter='\t',lineterminator='\n');a.writerow(header.split());a.writerows(data)
print(overview)

