if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import csv,math,statistics as s,os
from pathlib import Path as P
def read(f): return list(csv.DictReader(f.open(),delimiter='\t'))
def f(v):return round(v,3)
def pc(v,frac=.95):return sorted(v)[math.ceil(len(v)*frac)-1]
p=P(os.environ['R8'])
x=read(p/'net/report/cases.tsv')
for v in '78':
 a=[t for t in x if t['version']==v and t['close_ms']]
 print('r'+v,len(a))
 for k in ['signal','pidfd','lo','hi','delete','close_ms','first','last','dspan','schedwait','close_end','tail']:
  z=[float(t[k])if k!='tail'else float(t['hi'])-float(t['close_end'])for t in a]
  print(k,f(s.mean(z)),f(s.median(z)),f(pc(z)),f(max(z)))
 print('r(close,hi)',round(s.correlation(*[[float(u[k])for u in a]for k in ['close_end','hi']]),3))
 for t in sorted(a,key=lambda t:-float(t['hi']))[:3]:print(t['id'],t['trial'],*(f(float(t[k])) for k in ('first','last','pidfd','close_end','lo','hi','schedwait')))
for item in ('renew','keep','close'):
 a=[z for z in read(p/'continuous/cpu.tsv')if z['phase']==item]
 print(item)
 for r in ('daemon','heartbeat_watch','supervisor','fast_watch','total'):
  u=[[float(t[r])for t in a if t['version']==v]for v in '78']
  print(r,list(map(f,u[0])),list(map(f,u[1])),f(s.mean(u[1])-s.mean(u[0])))
