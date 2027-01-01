if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import csv,os,json,collections,math
from pathlib import Path as P
w=P(os.environ['W'])/'raw'
def items():
 for f in sorted(w.rglob('*-measure.json')):
  if f.stat().st_size==0:
   assert '754ca84b' in str(f) and f.name=='03-manager-measure.json'
   assert 'no path tcp4 18/18' in f.with_name('03-manager-stderr.txt').read_text()
   continue
  m=json.loads(f.read_text())
  d=f.parent;c=json.loads(d.parents[1].joinpath('case.json').read_text())
  if c['variant']!='2.1.0-r6':continue
  g=f.relative_to(w).parts[0];id=d.parents[1].name[-8:];trial=f.name.removesuffix('-measure.json')
  e=m['exit_ns'];start=m['kill_ns'];a=m['paths'].values()
  last=max(p['last_tx']for p in a);missing=max(p['first_missing_tx']for p in a)
  ts=d/(trial+'-timeline.tsv')
  if ts.exists():
   lines=ts.read_text().splitlines();hdr=lines[0].split()
   if int(hdr[6]):e=min(e,int(hdr[6]))
  z={'id':id,'g':g,'fw':c['fw'],'client':c['client'],'label':trial,'kind':c['scenario'],'cpu':0}
  if (d/'cpu.jsonl').exists():z['cpu']=next((q['jobs']for q in map(json.loads,(d/'cpu.jsonl').read_text().splitlines())if q['trial']==trial),None)
  for name,v in [('live',m['last_live_ns']),('pidfd',e),('flush',m['flush_ns']),('lastok',last),('firstmiss',missing),('gap',missing-last+start),('post',missing-e+start)]:
   z[name]=round((v-start)/1e6,6)
  yield z,d,f,m
if __name__=='__main__':
 allrows=list(items())
 print('samples',len(allrows),'slow')
 for z,d,f,m in allrows:
  if z['firstmiss']<40:continue
  print(*list(z.values()))
  p=d/(z['label']+'-timeline.tsv')
  if not p.exists():continue
  lines=p.read_text().splitlines()
  lead=lines[0].split()[2];a=m['kill_ns'];last=''
  for r in csv.DictReader(lines[1:],delimiter=' '):
   t=(int(r['start'])-a)/1e6
   if r['tid']==lead or t < -6 or t>z['firstmiss']+20:continue
   change=(r['tid'],r['state'],r['call'],r['wchan'])
   if last!=change:
    print(round(t,2),*change,round(int(r['oncpu'])/1e6,3),round(int(r['wait'])/1e6,3))
   last=change
