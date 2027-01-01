if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from progress7 import *
def table(n):return list(csv.reader((report/(n+'.csv')).open(encoding='utf-8-sig')))[1:]
def calc():
 results=data(report/'results.json')
 status=Counter(v['result']for v in results);stamp0=min(data(r/'case.json')['started'] for r in files.values())
 finish=max(data(r/'case.json').get('finished',0)for r in files.values())
 flags=table('flags');ctrl=table('assertions');cycles=table('matrix');vm=table('vms')
 perf=table('performance')
 live=table('board')
 groups=table('browser')
 roll={'turns':dict(status),'planned':len(plans()),'time':[epoch(stamp0),epoch(finish),round((finish-stamp0)/60,1)],
 'versions':sorted(set(r.get('version')for r in results if r.get('version'))),'verified':sum(bool(r.get('verified'))for r in results),
 'panel':sum(bool(r.get('panel'))for r in results),'screens':sum(r.get('screens',0)for r in results),'assertions':dict(Counter(r[2]for r in ctrl)),'flagkind':dict(Counter(x[1]for x in flags)),
 'flagged':sorted(set(x[0]for x in flags)),
 'machines':dict(Counter(x[3]for x in vm)),'boots':len(vm),'browser_count':sum(r[1]=='browser'for r in vm),'vmexit':dict(Counter(r[8+1]for r in vm)),
 'board':[len(live),sum(r[-1]=='True'for r in live)],'mobile':len(table('mobile')),
 'cycles':len(cycles),'ok':sum(z[-5]=='True'for z in cycles),'groups':len(table('traffic')),'late':len(table('late')),
 'flows':{z:sum(int(x[j])for x in cycles)for j,z in enumerate(['tags','healthy','silent','recovered','off','extra'],5)},
 'status_rows':Counter(x[1]for x in table('runs'))}
 for word in ('small','large'):
  for k in ['ow24','ow25']:
   perfgroup=[w for w in perf if w[2]==word and w[1]==k and w[0]in ['J05','J06','J07','J08']]
   if not perfgroup:continue
   values=[float(w[6])for w in perfgroup]
   bg=[float(z)for q in groups if q[1]==k and q[2]==word and q[0]in ['J05','J06','J07','J08'] for z in json.loads(q[-1])]
   roll[k+'-'+word]=dict(n=len(values),rpc=[round(v,2)for v in (min(values),statistics.median(values),max(values))],cpu=round(statistics.mean(float(q[8])for q in perfgroup),1),rss=max([int(q[9]) for q in perfgroup if q[9]]or[None]),ui=[min(bg),max(bg)])
 put('totals.json',roll)
 return roll
if __name__=='__main__':
 for k,v in calc().items():
  if len(sys.argv)==1 or k in sys.argv:print(k,v)

