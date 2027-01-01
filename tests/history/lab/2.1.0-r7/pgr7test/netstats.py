if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import csv,json,os,hashlib,sys,statistics as st,math
from collections import Counter,defaultdict
final='--final'in sys.argv
v=P(os.environ['V'])
def wr(n,rows):
 if not rows:return
 with open('report/'+n+'.tsv','w')as h:
  w=csv.DictWriter(h,fieldnames=rows[0].keys(),delimiter='\t',lineterminator='\n')
  w.writeheader();w.writerows(rows)
def read(n):return list(csv.DictReader(open('report/'+n+'.tsv'),delimiter='\t'))
def ms(n):return round(n*1e-6,6)
trace=[];waits=[];detail=[];summ=[]
for y in read('samples'):
 k=y['id'];trial=y['trial'];key=y['label'];v1=y['version']
 d=next((v/'raw').glob('*/runs/*'+k+'/ow24/evidence'))
 j=json.loads((d/(trial+'-measure.json')).read_text())
 t=j['kill_ns']
 src=(d/(trial+'-timeline.tsv')).read_text().splitlines()
 main=src[0].split()[2]
 orig=[]
 for line in src[2:]:
  a=line.split()
  if a[2]==main:continue
  if int(a[1])<t-60000000 or int(a[0])>max(j['flush_ns']+25000000,t+90000000):continue
  entry=dict(label=key,vm=k,trial=trial,role=y['role'],version=v1,tid=a[2],begin=ms(int(a[0])-t),end=ms(int(a[1])-t),state=a[3],cpu=a[4],oncpu=a[5],wait=a[6],switches=a[7],call=a[8],wchan=a[9] if len(a)>=10 else '-',fd=a[10] if len(a)>10 else '',size=a[11] if len(a)>11 else '',proto=a[12] if len(a)>12 else '')
  orig.append(entry)
  if entry['call']=='44'and entry['begin']>=0:detail.append(entry)
  if float(y['hi'])>40 or float(y['signal'])>4:trace.append(entry)
 spans=defaultdict(list)
 for e in orig:
  if e['state']=='D' and e['call']=='44' and e['begin']>=0:
   spans[(e['tid'],e['oncpu'],e['wait'],e['switches'])].append(e)
 groups=[(q[0],q[-1],max(0,round(q[-1]['begin']-q[0]['end'],6)),len(q))for q in spans.values()]
 p=max(groups,key=lambda x:(x[2],x[3]),default=({}, {},0,0))
 u,w,cnt,n=p
 flags=[e for e in orig if e['call']=='44'and e['begin']>=0]
 ok=[e for e in flags if e['proto']=='12' and e['size']=='96']
 waits.append(dict(label=key,id=k,trial=trial,role=y['role'],version=v1,group=y['script'],lo=y['lo'],hi=y['hi'],exit=y['pidfd'],notify=y['delete'],sig=y['signal'],active44=len(flags),dcount=n,dspan=cnt,first=u.get('begin',''),last=w.get('begin',''),firstend=u.get('end',''),lastend=w.get('end',''),same_tid=u.get('tid',''),same_cpu=u.get('oncpu',''),same_wait=u.get('wait',''),switch_count=u.get('switches',''),matched=len(ok)))
for version in ['r6','r7']:
 for g in ['matched','netprobe','netfast','fwproof','diaglock','diagstress']:
  for kind in ['manager','core']:
   a=[r for r in waits if r['version']==version and r['group']==g and r['role']==kind]
   if not a:continue
   y=max(a,key=lambda q:q['dspan'])
   z=dict(version=version,script=g,role=kind,n=len(a),observed44=sum(x['active44']>0 for x in a),observedD=sum(x['dcount']>0 for x in a),stable_gt5ms=sum(x['dspan']>=5 for x in a),stable_max=y['dspan'],id=y['id'],trial=y['trial'],matching_netlink=sum(x['matched']>0 for x in a))
   summ.append(z)
   if g in ['matched','netprobe','netfast']:print(version,g,kind,len(a),z['observed44'],z['stable_gt5ms'],z['stable_max'],z['matching_netlink'])
wr('thread-wait',waits);wr('thread-summary',summ);wr('send-observations',detail);wr('timelines',trace)
print('new monitor',Counter((z['size'],z['proto'])for z in detail if z['size']!=''))
if final:
 assert len([w for w in waits if w['group']=='netprobe'])==32
 assert len([w for w in waits if w['group']=='netfast'])==32
 print('captured netlink matches',sum(r['matched']>0 for r in waits))
 z=next(r for r in waits if r['label']=='b17'and r['trial']=='05-core')
 assert z['dcount']==23 and z['dspan']>55
