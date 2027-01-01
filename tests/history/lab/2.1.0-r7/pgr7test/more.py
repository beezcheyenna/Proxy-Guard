if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import csv,os,json,collections,hashlib,statistics as S,math,sys
from collections import Counter
from stats import rd,wr,stats,group,med,perc,mean,numlist,round6
final='--final'in sys.argv
v=P(os.environ['V']);r=P(os.environ['R'])
def ms(n):return round(n*1e-6,6)
def case(k):return next((v/'raw').glob('*/runs/*'+k+'/ow24/evidence'))
def code(lo,hi):return 'conflict' if hi<lo else 'within' if hi<=40 else 'over' if lo>40 else 'gap'
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
a=rd('samples');t=rd('inventory')
bycase={z['id']:z for z in t}
pre=[]
for key,grp,name in [('92b6517d','fwproof','03-core'),('fce2745b','focus','02-core'),('f5c526fb','comparison','05-manager')]:
 d=next((r/grp/'runs').glob('*'+key+'/ow24/evidence'))
 f=d/(name+'-measure.json')
 m=json.loads(f.read_text());start=m['kill_ns'];h=(d/(name+'-timeline.tsv')).read_text().splitlines()
 rec=next(z for z in csv.DictReader(open(r/'report/capture-all.tsv'),delimiter='\t')if z['id']==key and z['trial']==name)
 assert rec['sha256']==digest(f)
 assert float(rec['last_pass'])==ms(max(v['last_tx'] for v in m['paths'].values())-start)
 assert float(rec['cutoff'])==ms(max(v['first_missing_tx']for v in m['paths'].values())-start)
 assert float(rec['pidfd'])==ms(min(m['exit_ns'],int(h[0].split()[6]))-start)
 assert int(h[0].split()[4])==m['pid']
 ws=collections.defaultdict(list);leader=h[0].split()[2]
 for ln in h[2:]:
  raw=ln.split()
  if raw[2]!=leader and start<int(raw[0]) and int(raw[1])<m['signal_done_ns']:
   ws[raw[2]].append(int(raw[6]))
 delta=max([max(vals)-min(vals)for vals in ws.values()if len(vals)>1]or[0])
 pre.append(dict(**rec,signal_window_thread_wait=ms(delta),to_end_after_return=round6(float(rec['cutoff'])-float(rec['signal_done'])),observed_watch_threads=len(ws)))
wr('historical',pre)
used=[]
for x in a:
 if not x['script'].startswith('diag'):continue
 k=x['id'];trial=x['trial'];d=case(k)
 doc=json.loads((d/(trial+'-measure.json')).read_text())
 pid=doc['pid'];t0=doc['kill_ns']
 peer=json.loads((d/('second-%d.json'%pid)).read_text())
 res={}
 for i,rr in enumerate([doc,peer]):
  f=d/('flow-%d-%d.tsv'%(pid,i));bins=collections.defaultdict(list)
  for event in csv.DictReader(f.open(),delimiter='\t'):
   bins[event['path']].append(tuple(int(event[x])for x in ['sequence','before','after','receive']))
  for k1,ev in bins.items():
   assert len(ev)>=2 and all(t[0]==u[0]+1 and t[1]>=u[2] for u,t in zip(ev,ev[1:]))
   assert all(t[1]<=t[2] for t in ev)
   ok=[t for t in ev if t[3]!=-1];bad=[t for t in ev if t[3]==-1]
   if not ok or not bad:continue
   assert ok[-1][0]+1==bad[0][0] and ok[-1][0]==rr['paths'][k1]['last']
   assert ok[-1][1]==rr['paths'][k1]['last_tx']-t0 and bad[0][2]==rr['paths'][k1]['first_missing_end']-t0
   # Replay a 30.406 ms observation gap on the first stream only. Source files are unmodified.
   if i==0:
    ok=[t for t in ok if not (10485810<t[1]<40892261)]
    bad=[t for t in bad if not (10485810<t[1]<40892261)]
   if not ok or not bad:continue
   res[i,k1]=[ok[-1][1],bad[0][2]]
 if len(res)!=8:
  used.append(dict(label=x['label'],vm=k,trial=trial,role=x['role'],jobs=x['jobs'],primary='incomplete',joined='incomplete',real=x['combined'],p_lower='',p_upper='',j_lower='',j_upper=''))
  continue
 pl=max(j[0] for (side,typ),j in res.items() if side==0)
 ph=max(j[1] for (side,typ),j in res.items() if side==0)
 jl=max(j[0]for j in res.values())
 jh=max(min(res[0,b][1],res[1,b][1])for b in bins)
 conflict=any(max(res[0,b][0],res[1,b][0])>min(res[0,b][1],res[1,b][1])for b in bins)
 used.append(dict(label=x['label'],vm=k,trial=trial,role=x['role'],jobs=x['jobs'],primary=code(ms(pl),ms(ph)),joined='conflict'if conflict else code(ms(jl),ms(jh)),real=x['combined'],p_lower=ms(pl),p_upper=ms(ph),j_lower=ms(jl),j_upper=ms(jh)))
wr('calibration',used)
print('offline only',len(used),Counter((x['primary'],x['joined'])for x in used))
block=[];single=[x for x in a if x['script']=='matched']
if single and final:
 for key in ['a','b','c','ab','bc','ac','abc']:
  for ver in ['r6','r7']:
   for role in ['manager','core']:
    q=[x for x in single if x['role']==role and x['version']==ver and x['label'][0]in key]
    assert len(q)==20*len(key)
    block.append(stats(key+'-'+ver+'-'+role,q))
 wr('waves',block)
if any(x['combined']for x in a):
 dual=[x for x in a if x['combined']]
 cv=Counter((x['status'],x['combined'])for x in dual)
 print('dual events',len(dual),cv)
 events=rd('scheduler')
 assert len({(x['label'],x['trial'])for x in events})==len(dual)
 slow=sorted(events,key=lambda x:-float(x['wall']))
 print('signal',[(x['label'],x['trial'],x['wall'],x['cpu'],x['wait'],x['bracket'],x['forced']if 'forced'in x else x['preempt'])for x in slow[:3]])
 print('lock hold',min(float(x['lockleft'])for x in a if x['lock']=='True'))
 print('secondary pid observed during signal',sum(x['pending_b']!='' and float(x['pending_b'])<float(x['wall'])for x in events))
