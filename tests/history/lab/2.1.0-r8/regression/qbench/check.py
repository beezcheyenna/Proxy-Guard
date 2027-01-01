if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
from collections import Counter
import os,sys,hashlib,math,json,statistics as S,csv
def digest(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def ms(raw):return round(raw/1000000,6)
def writeout(out,values):
 if not values:return
 with open('qbench/'+out+'.tsv','w')as f:
  w=csv.DictWriter(f,fieldnames=list(values[0]),delimiter='\t',lineterminator='\n');w.writeheader();w.writerows(values)
final='--final'in sys.argv
records=[];summary=[];raw=[];keys=set()
for q in sorted(P('qbench/runs').glob('*/case.json')):
 v=json.loads(q.read_text());id=q.parent.name[-8:];rev=int(v['seed']);jobs=int(v['jobs']);fw=v['fw'];pr=P(os.environ['R7'])if rev==7 else P.cwd()
 if v['result']=='in-progress':
  assert not final;continue
 g=v[fw];a=g['command'];d=q.parent/fw/'evidence'
 assert fw=='ow24' and v['variant']=='2.1.0-r'+str(rev)
 assert g['boot'] and g['exit']==0 and not g.get('stop_note')
 assert a[a.index('-nic')+1]=='none' and a.count('-netdev')==1 and a[a.index('-netdev')+1].endswith('addr.type=unix,addr.path='+str(P.cwd()/'vm'/'staging'/id/'link'))
 assert 'accel=kvm' in a[a.index('-machine')+1] and a[a.index('-smp')+1]=='3'
 assert all(not P(b).stat().st_mode&0o222 for b in g['base_chain'])
 assert not P('vm','staging',id).exists() and not (P(os.environ['W'])/'machine'/id).exists()
 assert v['ipk']==digest(next((pr/'candidate').glob('*.ipk')))
 assert v['meter']==digest(P('qbench','query'+str(rev)))
 records.append(dict(id=id,rev=rev,jobs=jobs,status=v['result'],start=g['started'],end=g['stopped'],metadata=digest(q),ipk=v['ipk'],meter=v['meter']))
 if v['result']!='executed':
  print(id,v.get('error'));continue
 assert v['verified']
 err=(d/'err.txt').read_text()
 assert ('cold=0 warm='+str(6 if rev==8 else 2)) in err and 'seven current reads' in err and 'all descriptors released' in err
 rows=list(csv.DictReader((d/'log.txt').open(),delimiter=' '))
 assert len(rows)==96 and len({(x['iteration'],x['mode'])for x in rows})==96
 assert (rev,jobs)not in keys;keys.add((rev,jobs))
 for first in rows:
  z={k:int(val)for k,val in first.items()}
  assert z['jobs']==jobs and z['release']==rev and z['mode'] in (1,2) and z['delay']in (500,1500)
  assert z['send0']<=z['send1']<=min(z['query0'],z['revoke0']) and z['revoke0']<=z['revoke1']<=z['end'] and z['query1']>=z['query0']
  assert z['before']==(8 if rev==8 else 4) and z['after']==(7 if rev==8 else 4)
  raw.append(dict(id=id,**z,query_ms=ms(z['query1']-z['query0']),send_ms=ms(z['revoke1']-z['revoke0']),full_ms=ms(z['end']-z['revoke0']),cpu_ms=ms(z['query_cpu'])))
for v,j in sorted(keys):
 for mode in (1,2):
  group=[x for x in raw if (x['release'],x['jobs'],x['mode'])==(v,j,mode)]
  a=dict(rev=v,load=j,mode=mode,n=len(group))
  for k in ('query_ms','cpu_ms','send_ms','full_ms'):
   vs=sorted(x[k]for x in group)
   for label,n in [('med',S.median(vs)),('p95',vs[math.ceil(.95*len(vs))-1]),('max',max(vs)),('over40',sum(b>40 for b in vs))]:a[k+'_'+label]=round(n,6)
  print(v,j,mode,a['n'],a['send_ms_med'],a['send_ms_max'],a['send_ms_over40'],a['cpu_ms_med'])
  summary.append(a)
writeout('raw',raw);writeout('summary',summary);writeout('inventory',records)
if final:assert len(raw)==384 and len(keys)==4
