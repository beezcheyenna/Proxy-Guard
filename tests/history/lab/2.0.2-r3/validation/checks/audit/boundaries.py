if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from inspect_runs import *
import sys
pilot='pilot' in sys.argv
def dataset():
 for p in (sorted(P('../runs').glob('*/case.json')) if pilot else data_paths()):
  d=json.loads(p.read_text())
  if d['result']=='executed':yield p.parent/'ow25/evidence',d['code']
out=[]
for e,k in dataset():
 def r(key):
  p=e/(key+'.jsonl')
  return [json.loads(line) for line in p.read_text().splitlines()]if p.exists()else []
 ev=r('milestones');files=r('file-events');nft=r('events');rx=r('arrivals');packets=r('beacon')+r('tcp4')+r('tcp6')
 changes=collections.defaultdict(set)
 for row in nft:
  if row['table']=='proxy_guard' and row['name'] in ('healthy_ifaces','service_ifaces') and row['op']in (12,14):
   changes[row['recv']].add((row['name'],row['op']))
 def gates(left,right):
  # Track net insertions and removals, leaving same-batch refreshes live.
  # Assume both permits live at the beginning of each reload.
  state={'healthy_ifaces':True,'service_ifaces':True};both=None
  for t,ops in sorted(changes.items()):
   if t<begin or t>=right:continue
   for name,op in ops:
    state[name]=((name,12)in ops)
   if left<=t and all(state.values())and both is None:both=t
  return both
 for t in [x for x in ev if x['step']=='reload-start']:
  n=t['n'];begin=t['t'];z=next(x['t']for x in ev if x['step']=='reload-end'and x['n']==n)
  end=next(x['t']for x in ev if x['step']=='series-end')if k.endswith('fault')else z+16.8
  def rel(t):return f(t-z) if t!=None else None
  turns=[x['value']for x in files if x['name']=='status.json'and begin<=x['t']<end]
  floors=sorted(set(v['passwall_probe_after']for v in turns if v.get('passwall_probe_after',0)>=begin))
  if k.endswith('-check'):
   assert not floors and not any(v.get('passwall_path_pending')for v in turns);continue
  assert floors,(k,n)
  beats={x['value']['started_uptime']:x['value']for x in files if x['name']=='heartbeat.json'and begin<=x['t']<end and 'started_uptime'in x['value']}
  for i,fl in enumerate(floors):
   stop=floors[i+1] if i+1<len(floors)else end
   firstnew=first(s for s in sorted(beats) if fl<=s<stop)
   old=sorted(set(v['checked_uptime']for s,v in beats.items()if s<fl<=v['checked_uptime']<stop))
   accepted=first(s for s in sorted(beats) if fl<=s<stop and beats[s]['allowed'] and beats[s]['phase']=='healthy'and beats[s]['checked_uptime']<stop)
   completed=beats[accepted]['checked_uptime'] if accepted else None
   until=completed or stop
   opened=gates(fl,stop)
   early=[x for x in rx if fl<=x['t']<until and x['tag'].startswith('QA2-')]
   replies=[x for x in packets if x['ok']and fl<=x['reply']<until]
   ok=(not early and not replies and (opened is None or completed and opened>=completed) and (stop<end or (completed and opened)))
   if not ok:print('REVIEW',k,n,i,rel(fl),rel(opened),rel(completed),len(early),len(replies))
   out.append(dict(case=k,round=n,audit=i,after=rel(fl),superseded=stop<end,oldCompletion=','.join(str(rel(q)) for q in old),firstStart=rel(firstnew),acceptedStart=rel(accepted),completed=rel(completed),bothRestored=rel(opened),earlyArrivals=len(early),earlyReplies=len(replies),verified=bool(ok)))
report('boundaries-pilot'if pilot else 'boundaries',out)
print('boundaries',len(out),'reverified',sum(x['superseded']for x in out),'early deliveries',sum(x['earlyArrivals']for x in out),'early replies',sum(x['earlyReplies']for x in out),'verified',sum(x['verified']for x in out))
