"""Audit only VM PIDs and staging paths belonging to this network group."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import json,time
Q=P.cwd();assert Q.name=='2.0.0-r10'
events=[json.loads(t) for t in P('logs/vm.jsonl').read_text().splitlines()if t.endswith('}')]
evs=[e for e in events if (e.get('run')or'').startswith('net-') and e.get('event') in ['boot','exited']]
live=set();peak=0;records=[]
for e in evs:
 if e['event']=='boot':live.add(e['pid'])
 else:live.remove(e['pid'])
 peak=max(peak,len(live))
 records.append({k:e[k]for k in ['time','run','event','pid','rc','name','count'] if k in e})
cases=[]
for f in sorted(P('runs').glob('*/case.json')):
 j=json.loads(f.read_text())
 if not j.get('code','').startswith('net-'):continue
 staging=Q/'staging'/f.parent.name.split('-')[-1]
 for m in [j['fw'],'peer']:
  if m not in j:continue
  proc=P('/proc')/str(j[m]['pid'])/'cmdline'
  cases.append(dict(case=j['code'],vm=m,pid=j[m]['pid'],exit=j[m].get('exit'),alive=proc.exists() and f.parent.name.encode() in proc.read_bytes(),staging_present=staging.exists(),extracted=j[m].get('extracted',0),result=j['result']))
ok=(not live and peak<=2 and len(records)==2*len(cases) and all(r['exit']==0 and r['extracted']>0 and not r['alive'] and not r['staging_present'] for r in cases))
output=dict(timestamp=time.time(),number=len(cases),peak=peak,closed=ok,records=records,cases=cases)
P('net/closed.json').write_text(json.dumps(output,indent=1)+'\n')
print('VMs',len(cases),'peak',peak,'all closed',ok)
assert ok
