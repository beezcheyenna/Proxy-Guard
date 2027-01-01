if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from inspect_runs import *
def read(k):
 return list(csv.DictReader(P('report',k+'.tsv').open(encoding='utf-8-sig'),delimiter='\t'))
t=read('timing')
z=read('boundaries')
def m(k,field):return f(stats.median(float(x[field])for x in t if x['case']==k))
pair=[]
for category in ('hb1','hb3','offset','hb10'):
 k='r3-'+category
 if k not in [x['case']for x in t]:continue
 a='r2-'+category
 for field in ['wait','udp4','udp6']:
  firstm=m(a,field);lastm=m(k,field)
  pair.append(dict(group=category,metric=field,r2=firstm,r3=lastm,change=f(lastm-firstm),reduction_pct=round((firstm-lastm)*100/firstm,1)))
if pair:report('comparison',pair)
for v in ('r2','r3'):
 p=[x for x in read('probes') if x['case'].startswith(v)]
 q=[x for x in z if x['case'].startswith(v)]
 print(v,len(q),'boundaries,',sum(x['verified']=='True'for x in q),'without early delivery or echo')
 print(v,'TCP, UDP, direct/unknown, premature responses',sum(int(x['total'])for x in p if x['protocol']=='tcp'),sum(int(x['total'])for x in p if x['protocol']=='udp'),sum(int(x['unexpected'])for x in p),sum(int(x['earlyEcho'])for x in p))
 print(v,'median',[(x['case'],x['median_wait'],x['median_udp4'],x['median_udp6'])for x in read('groups') if x['case'].startswith(v)])
for x in z:
 if x['verified']!='True':print('inspect',x['case'],x['round'],x['audit'])
