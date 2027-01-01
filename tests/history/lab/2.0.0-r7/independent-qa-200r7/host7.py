if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from progress7 import *
stats=[x for x in lines(P('logs/vm.jsonl'))if x['event']=='meter']
def show(m):
 def interval(s):return [int(n)for n in s['cpu'].split()[1:9]]
 busy=[];wait=[];stolen=[]
 for a,b in zip(m,m[1:]):
  ticks=[j-i for i,j in zip(interval(a),interval(b))];t=sum(ticks)or 1
  busy.append(100*(1-(ticks[3]+ticks[4]+ticks[7])/t));wait.append(100*ticks[4]/t);stolen.append(100*ticks[7]/t)
 return dict(n=len(m),utc=epoch(m[-1]['time']),load=m[-1]['load'].split()[:3],busy=distribution(busy),io=distribution(wait),steal=distribution(stolen),available_min=round(min(t['mem']for t in m)/2**20,2),swap_pages=[int(b.split()[1])-int(a.split()[1])for a,b in zip(m[0]['swap'],m[-1]['swap'])],peak=max(t['count']for t in m),current=m[-1]['count'],pressure10max={k:max(float(t[k].split('avg10=')[1].split()[0])for t in m)for k in ('pressure','io')})
for name,arr in [('5min', [t for t in stats if t['time']>=stats[-1]['time']-300]),('all',stats)]:
 print(name,simple(show(arr)))
if '--save' in sys.argv:put('host.json',show(stats))

