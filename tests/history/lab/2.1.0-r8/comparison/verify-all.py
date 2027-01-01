if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import csv,os,hashlib,sys,json,math
from collections import Counter
exec(P('net/validate.py').read_text().split('def info(p):')[0])
def dump(name,rows):
 if not rows:return
 with P('analysis/'+name+'.tsv').open('w')as f:
  w=csv.DictWriter(f,fieldnames=list(rows[0]),delimiter='\t',lineterminator='\n');w.writeheader();w.writerows(rows)
inv=[];windows=[];stopped=[]
for group in ['net','continuous','qbench','offsets']:
 for p in sorted((P(group)/'runs').glob('*/case.json')):
  c=js(p)
  if c['result']=='in-progress':
   assert not final;continue
  key=sealed(p,c);m=c['ow24']
  row=dict(group=group,case=key,version=c['variant'],script=c['script'],label=c.get('label',c.get('seed','')),pid=m['pid'],boot=m['started'],end=m['stopped'],exit=m['exit'],result=c['result'],firmware=c['fw'],vcpu=3,kvm=1,unix=1,evidence=str(p),meta=sha(p))
  inv.append(row)
  if c['result']!='executed':stopped.append(row);continue
  assert c['verified']
  if group in ('net','continuous'):
   assert c['ipk']==hashes[c['variant'][-1]]
   assert '24.10.8'in(p.parent/'ow24/base.txt').read_text()
   assert '6.6.144'in(p.parent/'ow24/base.txt').read_text()
   if group=='continuous':
    for f,val in c['kit'].items():
     if f.startswith('guest/'):assert sha(P('vm/continuous/client')/P(f).name)==val
for period,base in [('new',P('.')),('prior',P(os.environ['R8']))]:
 for p in sorted((base/'continuous/runs').glob('*/case.json')):
  c=js(p)
  if c['result']!='executed':continue
  v=c['label'][-1];g=c['ow24'];a=g['started'];b=g['stopped']
  d=p.parent/'ow24/evidence';ticks={r['tag']:r['stamp']*1e-9 for r in lines(d/'runner.jsonl') if r['role']=='fast_watch'}
  for phase in ('renew','keep','close'):
   start=a+ticks[phase+'-first'];end=a+ticks[phase+'-last'];assert a<=start<end<=b
   windows.append(dict(period=period,label=c['label'],revision=v,phase=phase,start=round(start,3),end=round(end,3),span=round(end-start,3)))
for v in windows:
 others=[k for k in windows if k['revision']!=v['revision']and v['period']==k['period']and k['phase']==v['phase']]
 if v['period']=='new':others=[k for k in others if k['label'][0]==v['label'][0]]
 v['max_other_overlap_s']=round(max([max(0,min(k['end'],v['end'])-max(k['start'],v['start']))for k in others] or [0]),3)
dump('window-overlap',windows);dump('virtual-machines',inv)
events=lines(P('vm/logs/vm.jsonl'));mx=max(e['count']for e in events)
assert mx<=8 and not any(e['event']in['excess-abort','external-excess']for e in events)
print('peak',mx,'results',Counter((z['group'],z['result'])for z in inv))
print('window overlap estimation s',[(t,min(d),max(d))for t in ['new','prior']if(d:=[v['max_other_overlap_s']for v in windows if v['period']==t])])
if final:
 assert Counter(v['pid']for v in inv)==Counter(z['pid']for z in events if z['event']=='boot')==Counter(z['pid']for z in events if z['event']=='exited')
 assert Counter(v['group'] for v in inv if v['result']=='executed')==dict(net=8,continuous=12,qbench=2,offsets=2)
 for t in ('machine','runs'):
  assert not any((U/t).iterdir())
 assert not any(p.is_dir()for p in P('vm/staging').iterdir())
 assert not stopped,stopped
 for f in ['permit.c','common.c','lease-early.h','lease-watch.h','pidwatch.h','observe.c']:
  assert sha(P(os.environ['R7'])/'src/package/src'/f)==sha(P(os.environ['R8'])/'src/package/src'/f)
 assert sha(P(os.environ['R7'])/'native/proxy_guard_observe.so')==sha(P(os.environ['R8'])/'native/proxy_guard_observe.so')
 print('verified corresponding same revoke path and observer, isolation, PID accounting and cleanup')
