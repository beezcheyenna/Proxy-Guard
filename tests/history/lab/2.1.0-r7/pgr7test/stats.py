if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,csv,hashlib,math,statistics as S,sys,json,random,itertools,collections
final='--final' in sys.argv
def rd(n):return list(csv.DictReader(open('report/'+n+'.tsv'),delimiter='\t'))
def wr(n,rs):
 if not rs:return
 with open('report/'+n+'.tsv','w')as h:
  w=csv.DictWriter(h,fieldnames=rs[0].keys(),delimiter='\t',lineterminator='\n')
  w.writeheader();w.writerows(rs)
def perc(a,p=.95):return sorted(a)[math.ceil(p*len(a))-1]
def med(a):return round(S.median(a),6)
def numlist(rows,k):return [float(r[k]) for r in rows]
def round6(v):return round(v,6)
def mean(xs):return round6(S.mean(xs))
def group(x):
 return {'matched':'matched','load5':'alternating','fwproof':'locked','dualload':'dual_load','duallock':'dual_lock','diaglock':'dual_lock','diagload':'dual_load','diagstress':'dual_stress','netprobe':'netprobe','netfast':'netfast'}[x['script']]
a=rd('samples')
t=rd('inventory')
def stats(k,vs,side=False):
 if not vs:return
 n=len(vs)
 lo=numlist(vs,'jointlo' if side else 'lo');hi=numlist(vs,'jointend' if side else 'hi')
 cat=collections.Counter(x['combined' if side else 'status']for x in vs)
 ev=numlist(vs,'pidfd');fw=numlist(vs,'delete');sig=numlist(vs,'signal');after=[round6(h-e)for h,e in zip(hi,ev)]
 return dict(name=k,n=n,median=med(hi),p95=perc(hi),maximum=max(hi),lower95=perc(lo),span95=round6(perc([h-l for h,l in zip(hi,lo)])),within=cat['within'],over=cat['over'],gap=cat['gap'],conflict=cat['conflict'],signal95=perc(sig),signal_max=max(sig),exit95=perc(ev),exit_max=max(ev),delete95=perc(fw),delete_max=max(fw),early=sum(x<0 for x in after),after95=perc(after),after_max=max(after),before_flag=sum(x['premark']=='True'for x in vs),exiting=sum(x['source']=='exiting' for x in vs),wait95=perc(numlist(vs,'wait')),waitmax=max(numlist(vs,'wait')))
out=[];pairs=[]
for v in ['r6','r7']:
 for kind in ['matched','alternating','locked','dual_load','dual_lock','dual_stress','netprobe','netfast','dual_total','single_total']:
  for role in ['both','manager','core']:
   xs=[x for x in a if x['version']==v and (x['role']==role or role=='both') and (group(x)==kind or kind=='dual_total' and group(x).startswith('dual_')or kind=='single_total'and group(x)in ('matched','alternating','locked'))]
   if not xs:continue
   for twin in ([False,True] if kind.startswith('dual_')else[False]):
    key='.'.join((v,kind,role,'joint'if twin else'primary'))
    g=stats(key,xs,twin);out.append(g)
    if role!='both'and kind=='matched' or role=='both' and (kind in ('locked','alternating') or twin):
     print(key,len(xs),g['median'],g['p95'],g['maximum'],g['within'],g['over'],g['gap'],g['conflict'])
   if kind=='matched' and role!='both':
    for run in sorted(set(x['label'] for x in xs)):
     ys=[x for x in xs if x['label']==run]
     pairs.append(stats(run+'.'+role,ys))
wr('groups',out);wr('runs',pairs)
wr('outliers',[x for x in a if x['status']!='within' or x['combined'] not in ('','within') or float(x['hi'])>30 or float(x['signal'])>4])
if any(x['script']=='matched'for x in a):
 q=rd('cpu')
 ss=[]
 for k in ['idle','loaded']:
  for ver in ['r6','r7']:
   use=[x for x in q if x['phase']==k and x['version']==ver]
   if not use:continue
   ss.append(dict(phase=k,version=ver,windows=len(use),seconds=round(sum(numlist(use,'span_ns'))/1e9,3),mean=round6(100*sum(numlist(use,'time_ns'))/sum(numlist(use,'span_ns'))),minimum=min(numlist(use,'cpu')),maximum=max(numlist(use,'cpu')),guest_busy=mean(numlist(use,'busy')),samples=sum(int(x['n'])for x in use)))
 wr('cpu-summary',ss)
if final:
 cases={z['id']:z for z in t};assert len(cases)==len(t)
 assert all(z['clean']==z['isolated']=='True' for z in t)
 assert len({x['guestkit']for x in t if x['group']=='matched'})==1
 assert len(q)==24 and all(x['windows']==6 and x['samples']==2406 for x in ss)
 for role in ['core','manager']:
  for v in ['r6','r7']:
   used=[x for x in a if x['role']==role and x['script']=='matched'and x['version']==v]
   assert len(used)==60 and set(collections.Counter(x['id'] for x in used).values())=={10}
 assert len(set(x['sha256']for x in a))==len(a)
 assert all(not x['other'] or x['other']!=x['sha256']for x in a)
