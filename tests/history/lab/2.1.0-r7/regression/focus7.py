if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
from collections import Counter, defaultdict
import csv,os,hashlib,json,math,statistics,sys
final='--final' in sys.argv
p=P('report')
def read(n):return list(csv.DictReader((p/(n+'.tsv')).open(),delimiter='\t'))
def save(n,rows,keys=None):
 if not rows and not keys:return
 with (p/(n+'.tsv')).open('w') as f:
  o=csv.DictWriter(f,fieldnames=keys or rows[0],delimiter='\t',lineterminator='\n');o.writeheader();o.writerows(rows)
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
root=P(os.environ['W'])/'raw'
byid={};summary=[];matched=defaultdict(list);ctr=Counter();align=[];trials=[]
for f in sorted(root.rglob('case.json')):
 if f.parent.parent.name!='runs':continue
 c=json.loads(f.read_text())
 if c['result']!='executed':continue
 key=f.parent.name[-8:];byid[key]=(c,f.parent/c['fw']/'evidence')
 if c['script'] not in ('matched','verified88','renewcheck'):continue
 if f.parent.parent.parent.name not in ['focus','comparison']:continue
 v=c['variant'][-2:];group=c['script'];tag=(group,c['fw'])
 kit={n:v for n,v in c['kit'].items() if n.startswith('guest/')}
 matched[tag].append((v,kit,c['ipk'],key))
 assert sha(next((P('candidate') if v=='r7' else P(os.environ['R6'])/'candidate').glob('*.ipk')))==c['ipk']
 assert c['verified'] and c[c['fw']]['command'][c[c['fw']]['command'].index('-smp')+1]=='3'
for tag,g in matched.items():
 assert all(x[1]==g[0][1] for x in g)
 if final:assert Counter(x[0]for x in g)=={'r6':2,'r7':2} if tag[0]=='matched' else Counter(x[0]for x in g)=={'r6':1,'r7':1}
if final:assert len(matched)==4
for x in read('capture-all'):
 if x['status']!='executed':continue
 c,d=byid[x['id']]
 if x['script'] not in ('matched','verified88','renewcheck') or x['group']not in ('comparison','focus'):continue
 def rows(tag):
  f=d/(tag+'.jsonl')
  if not f.exists():return {}
  return {r['trial']:r for r in map(json.loads,f.read_text().splitlines())}
 t=x['trial'];role=x['role'];pre=rows('pretrial');aft=rows('after')[t];m=json.loads((d/(t+'-measure.json')).read_text())
 assert aft['holding'] and aft['rc']==0 and aft['trip']>aft['old'] and aft['last'][role] and 'br-lan'not in aft['gate'] and 'service_ifaces'in aft['gate']
 assert all(v['sent']-v['last']>12 and v['end_tx']>m['flush_ns']+130000000 and v['last']>=35 and v['holes']==0 for v in m['paths'].values())
 assert t in rows('counters') and x['confirmed']=='True' and pre[t]['pid']==m['pid'] and m['pid'] in pre[t]['bindings']
 if role=='manager':
  assert m['pid'] in pre[t]['managers'] and pre[t]['core']!=m['pid'] and pre[t]['core'] in pre[t]['bindings']
  if x['script']=='verified88':
   assert rows('mgr_revalidated')[t]['core']==pre[t]['core']
   assert m['offset_ms']==88 and 0<m['replace_ns']<=m['renew_ns']<m['kill_ns'] and m['kill_ns']-m['renew_ns']>=88000000
   align.append(dict(version=c['variant'],run=x['id'],trial=t,offset=(m['kill_ns']-m['renew_ns'])/1e6,lower=x['last_pass'],upper=x['cutoff'],pidfd=x['pidfd'],source=x['lease'],same_core=True,revalidated=True))
  else:assert pre[t.replace('manager','core')]['pid']==pre[t]['core']
 ctr[(c['variant'][-2:],x['script'],role)]+=1
 trials.append(x)
if final:
 for ver in ['r6','r7']:
  for s in ['core','manager']:
   assert ctr[ver,'matched',s]==44 and ctr[ver,'renewcheck',s]==6,ctr
  assert ctr[ver,'verified88','manager']==6
 assert len(trials)==212
save('aligned88',align)
save('focus-verified',trials)
print(ctr)
for v in ['r6','r7']:
 a=[x for x in trials if x['version'].endswith(v) and x['role']=='manager' and x['script']=='matched']
 if a:print('comparison',v,len(a),'max',max(float(x['cutoff'])for x in a),'early',sum(float(x['post_pidfd'])<0 for x in a),'unmarked',sum(x['before_flag']=='True' for x in a))
 b=[x for x in align if x['version'].endswith(v)]
 if b:print('aligned',v,len(b),'offsets',min(x['offset']for x in b),max(x['offset']for x in b),'max',max(float(x['upper'])for x in b))

