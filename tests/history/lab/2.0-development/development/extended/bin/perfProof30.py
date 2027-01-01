if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,json,hashlib,csv,itertools,collections,statistics,re
from pathlib import Path as P
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results';release=o/'gnu17-set'
assert w==P.cwd() and o==w/'artifacts/v14'
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def read(p):return json.loads(p.read_bytes())
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def log(d,n):return (d/(n+'.log')).read_text(errors='replace')


def sheet(k):
 with (dest/(k+'.csv')).open('r',encoding='utf-8-sig',newline='') as f:return list(csv.DictReader(f))

assert w.name=='dispatch17' and sha(release/'SHA256SUMS')=='a0393ae0dfe907e3c959e04d2908de85ad4f0d40edc4dd4a3fda54f55d36692c'
def csvread(p):
 with p.open('r',encoding='utf-8-sig',newline='') as f:return list(csv.DictReader(f))
def finished(m):
 assert m['kvm']['enabled'] and m['stopped']and m['powered_off'] and m['status']==0 and m['ok'],m['id']
 assert m['command'][m['command'].index('-nic')+1]=='none' and not m.get('capture_error') and not m.get('error')

samples=[];averages=[];events=[]
flows=['protected_v4','protected_v6','unselected_v4','unselected_v6','local_v4','local_v6']
med=statistics.median
def summarize(fw,scope,measure,units,base,after):
 changes=[(y/x-1)*100 for x,y in zip(base,after)]
 return dict(firmware=fw,scope=scope,measure=measure,units=units,pairs=len(changes),previous_median=round(med(base),2),release_median=round(med(after),2),median_relative_change_pct=round(med(changes),2),smallest_relative_change_pct=round(min(changes),2),largest_relative_change_pct=round(max(changes),2))
for fw in ['im24','ow25']:
 p,=(o/'rates').glob(fw+'-ratesbench30a*-*/manifest.json');m=read(p);finished(m)
 e=p.parent/'evidence';f=e/'rate.json';r=read(f)
 assert m['processor_set']==([12,13]if fw=='im24'else [14,15]) and m['phase']=='verified' and m['route_rc']==0 and len(r)==32
 assert m['manifest_sha']==sha(release/'SHA256SUMS') and m['inputs']['test.py']==sha(w/'opt/route30/rate.py') and sha(f)
 assert read(next((o/'routed').glob(fw+'-*guard30c-*/manifest.json')))['inputs']['base.lua']==m['inputs']['base.lua']
 for a in r:
  assert len(a['delivered'])==len(a['stats'])==len(a['reload_ms'])==6 and a['packets_each']==24000 and a['warmup']==192
  for j,stat in enumerate(a['stats']):
   count=a['packets_each']+a['warmup']
   assert j==stat['slot'] and stat['packets']==a['packets_each'] and stat['pps']>0 and 0<a['delivered'][j]<=count
   samples.append(dict(firmware=fw,layout=a['layout'],pair=a['run']//2,order=a['run']%2,variant=a['variant'],flow=flows[j],packets_including_warmup=count,delivered=a['delivered'][j],lost=count-a['delivered'][j],median_reload_ms=round(med(a['reload_ms']),3),sha256=sha(f),**stat))
 for scenario in ['paired','multi']:
  v=[a for a in r if a['layout']==scenario]
  assert len(v)==16
  prev=[a for a in v if a['variant']=='base'];now=[a for a in v if a['variant']=='release']
  assert len(prev)==len(now)==8 and all(x['run']//2==y['run']//2 and x['run']%2==i%2 for i,(x,y)in enumerate(zip(prev,now)))
  for j,name in enumerate(flows):
   averages.append(summarize(fw,scenario,name,'datagrams/s',*[ [a['stats'][j]['pps']for a in q]for q in [prev,now]]))
  for opt,group in [('all',range(6)),('protected',[0,1]),('unselected',[2,3]),('local',[4,5])]:
   rate=lambda a:1e9*sum(a['stats'][j]['packets']for j in group)/sum(a['stats'][j]['elapsed_ns']for j in group)
   averages.append(summarize(fw,scenario,opt,'datagrams/s',*[ [rate(a)for a in q] for q in [prev,now]]))
  averages.append(summarize(fw,scenario,'replace','ms',*[ [med(a['reload_ms'])for a in q]for q in [prev,now]]))
for k in ('base','release'):
 subset=[r for r in samples if r['variant']==k]
 events.append(dict(variant=k,packets=sum(r['packets_including_warmup']for r in subset),lost=sum(r['lost']for r in subset)))
table('forwarding-rate-raw',samples)
table('forwarding-rate',averages)
select=[a for a in averages if a['measure']in('all','replace')]
save('forwarding-rate',dict(previous_source='f16378341bea073ebf349af41185bfe6b3557cfe25d6a9cdab38600e605bce31',release_source='0ef47da21eb037bbbcc71212f7708d4d8083339d599af1dc3cd887ea329877df',summary=select,accounting=events,scope='KVM with 2 pinned host CPUs, routed veth in three private network namespaces, IPv4 and IPv6, 256-byte UDP payload. Eight alternating pairs per layout and firmware, same guest, no default route. In-guest packet rate includes send overhead. Replacement timing includes creation of the nft process. No physical WAN throughput measurement.'))
for a in select:print(a['firmware'],a['scope'],a['measure'],a['previous_median'],a['release_median'],a['median_relative_change_pct'])
print(events)
