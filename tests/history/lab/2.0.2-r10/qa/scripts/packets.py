if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,csv,collections,itertools
def rows(p):
 if not p.exists():return []
 lines=p.read_bytes().splitlines()
 if lines and not lines[-1].endswith(b'}'):
  print('trailing partial record',p,len(lines[-1]));lines=lines[:-1]
 return [json.loads(z) for z in lines]
def tsv(n,head,items):
 with P('checks',n+'.tsv').open('w')as h:
  a=csv.writer(h,delimiter='\t',lineterminator='\n')
  a.writerow(head.split());a.writerows(items)
def read(n):return list(csv.DictReader(open('evidence/report/'+n+'.tsv'),delimiter='\t'))
def probes(arr):return [x for g in arr for x in g['probes']]
def m(v):return round(max(v,default=0)*1000,2)
def same(q,c):return sum(c[x['tag']]!=1 for x in q)
def ok(q):return sum(bool(x.get('ok',x.get('echo')))for x in q)
def lat(q):return m([x.get('reply',x.get('t1',x['t'] if 't'in x else 0))-x['t0'] for x in q if x.get('ok',x.get('echo'))])
net=P('evidence/vm/runs')
stream=[];rates=[];reloads=[];pairs=[];houses=[];ping=[];warm=[];observed=[]
for case in read('runs'):
 key=case['id'];s=case['scene']
 if case['outcome']!='pass':continue
 base=net/case['run']
 d=base/('peer' if s=='bootpair' else case['fw'])/'evidence'
 def r(n):return rows(d/(n+'.jsonl'))
 a=r('arrivals');seen=collections.Counter(x['tag']for x in a)
 p=probes(r('sent'));keep=r('keep')
 k=[x for x in keep if x.get('tag') and x.get('t0')!=None]
 marks=r('milestones');u=r('tcp4')+r('tcp6');v=r('beacon')
 if p or keep:
  stream.append([key,len(p),ok(p),sum(bool(seen[x['tag']])for x in p),sum(seen[x['tag']]>1 for x in p),lat(p),len(keep),ok(keep),sum(bool(seen[x['tag']])for x in k),len(k),lat(k)])
 if s=='rate':
  rates.append([key,len(u),len(v),len(p),len(u+v+p)-ok(u+v+p),same(u+v+p,seen),lat(u),lat(v),lat(p),m([x['gap']for x in r('router-gap')]),m([x['late'] for x in r('lan-gap')])])
 if s=='reload':
  for z in (x for x in marks if x['step']=='reload-start'):
   t=z['t'];w=[q for q in r('live')if t<=q['t']<=t+9 and q['policy']=='blocked']
   if not w:continue
   l,h=w[0]['t'],w[-1]['begin']
   inside=[x for x in u+v if l<x['t0']<h]
   hits={x['tag']:x for x in a if l<x['t']<h}
   prior=[x for x in u+v if x['t0']<=l and x['tag'] in hits]
   reloads.append([key,z['n']+1,round(l-t,3),round(h-t,3),len(w),len(inside),ok(inside),sum(x['tag']in hits for x in inside),sum(seen[x['tag']] for x in inside),len(hits),len(prior),' '.join(sorted(set(hits[x['tag']]['source'] for x in prior)))])
 if s=='bootpair':
  cutoff=[x['t']for x in marks if x['step']=='fixture:response']
  if cutoff:
   l,h=cutoff;points=[q for q in p+probes(r('samples')) if q['t0']>=l and q['t1']<=h]
   pairs.append([key,round(h-l,3),len(points),ok(points),sum(seen[x['tag']] for x in points),sum(l<=x['t']<=h for x in a),*[sum(q['version']+q['proto']==f for q in points)for f in ['4tcp','4udp','6tcp','6udp']]])
 if s in ('house','houseweb'):
  l,h=[x['t'] for x in marks if x['step']in ('natural:start','natural:end')]
  pages=r('visits');houses.append([key,round(h-l,3),len(p),ok(p),same(p,seen),len(keep),ok(keep),same(k,seen),len(pages),sum(x.get('code')==204 for x in pages),len(r('dns-activity'))])
  for target in ['gateway4','gateway6','wan4','wan6']:
   z=[x for x in r('ping')if x['target']==target]
   for name,group in [('entire',z),('watch',[x for x in z if l<=x['start'] and x['t']<=h])]:
    ping.append([key,target,name,len(group),len(group)-ok(group),max([x['ms']for x in group if x.get('ms')!=None],default='-')])
 if s=='flow':
  for f in ['4tcp','4udp','6tcp','6udp']:
   z=[x for x in r('established')if x['v']+x['proto']==f]
   for st in ['online','pending','cut','return','back']:
    group=[x for x in z if x['stage']==st]
    warm.append([key,f,st,len(group),ok(group),sum(seen[x['tag']]for x in group),len(set(x['port'] for x in z))])
 if s=='cycle' or key.startswith('test-'):
  samples=r('samples')
  for state,group in itertools.groupby(samples,key=lambda q:q['key'].rstrip('0123456789')):
   group=list(group);pr=probes(group)
   silent=[q for g in group for q,path in zip(g['probes'],g['paths'])if path=='silent']
   observed.append([key,state,len(pr),len(silent),ok(silent),sum(seen[x['tag']]for x in silent),ok(pr),sum(seen[x['tag']]for x in pr)])
tsv('streams','id probes echoes arrivals duplicate_tags max_ms keep keep_ok keep_paired keep_with_tag max_keep_ms',stream)
tsv('rates','id tcp udp short failed wrong_count peak_tcp_ms peak_udp_ms peak_short_ms router_gap_ms lan_delay_ms',rates)
tsv('reload-windows','id n lower upper samples new_sends echo received_during received_all_time all_inside arrived_from_before sender',reloads)
tsv('pairs','id failure_s all echo arrived_all total_arrivals_in_period tcp4 udp4 tcp6 udp6',pairs)
tsv('steady','id seconds probes echoes unpaired keep keep_ok keep_unpaired http http204 dns',houses)
tsv('ping','id target period count failed max_ms',ping)
tsv('established','id channel phase sends ok arrivals port_count',warm)
tsv('traffic-recheck','id label count silent silent_echo silent_arrived all_echo all_arrived',observed)
print('delayed delivery after silent samples', [q[:6] for q in observed if q[5]][:14])
for group in [rates,houses,pairs]:print(*group,sep='\n')
print('matrix',len(read('traffic')),'groups:',{k:sum(int(r['probes'])for r in g)for k,g in itertools.groupby(sorted(read('traffic'),key=lambda r:r['stage']),key=lambda r:r['stage'])})
