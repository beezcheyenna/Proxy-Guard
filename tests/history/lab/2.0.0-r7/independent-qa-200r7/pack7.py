if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as Path7
exec(Path7('eta7.py').read_text().split('for mult in')[0])
import random
rng=random.Random(77)
starts=[];pending=[];t=0
for code,row in pp.items():
 j=data(files[code]/'case.json') if code in files else {}
 if j and j['result']!='in-progress':continue
 s=row['scenario'];qty=2 if s=='bootpair'else 1
 vals=db.get((s,row['fw'],row['client'],' '.join(row['args'])),db.get(s,[250]))
 sec=statistics.median(vals)+2.
 if j:starts.extend([max(4,sec-(latest-j['started']))]*qty)
 elif s!='schedule4':pending.append((code,sec,qty))
def make(seq,disp=False,noise=0):
 begin=sorted(starts+[0]*(3-len(starts)));t=-6
 for i,d,n in seq:
  t=max(t+6,begin[n-1])
  if disp:print(i,int(t),n,end=' / ')
  end=t+d*(1+rng.uniform(-noise,noise))
  begin=sorted(begin[n:]+[end]*n)
 return max(begin[1]+623,begin[2]+615)
def score(seq):
 trials=sorted(make(seq,noise=.08)for _ in range(28))
 return round(statistics.mean(trials),2)+.16*trials[-3]+.05*make(seq)
best=pending.copy();base=score(pending);low=base
for _ in range(1450):
 q=best.copy()
 if rng.random()<.7:
  i,j=rng.sample(range(len(q)),2)
  q[i],q[j]=q[j],q[i]
 else:rng.shuffle(q)
 v=score(q)
 if v<low:best,low=q,v
print('running',starts,'left',len(pending))
for q in [pending,best]:
 sim=sorted(make(q,noise=.08)for _ in range(180));print(make(q,True));print('\n',sim[90],sim[162],epoch(latest+sim[90]),epoch(latest+sim[162]))
print(' '.join(k[0]for k in best))

