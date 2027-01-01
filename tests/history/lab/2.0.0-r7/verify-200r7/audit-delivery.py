if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import json,hashlib,statistics
from pathlib import Path as P
def verify(x,reason):
 if not x: raise ValueError(reason)
cases=[]
summary={'cases':cases}
b=P('build7')
packages=json.loads((b/'artifacts/v14/package-check.json').read_text())['packages']
prior=json.loads((b/'records/try1/package-check.json').read_text())['packages']
previous=json.loads((b/'records/current/package-check.json').read_text())['packages']
for n,info in packages.items():
 verify(info['binaries']==prior[n]['binaries']==previous[n]['binaries'],n)
 verify(info['files']==103 and len(info['binaries'])==3,n)
 if n.endswith('.apk'):verify(info['verified'] and info['corruption_rejected'] and info['missing_key_rejected'],n)
 verify(info['sha256']==hashlib.sha256((b/'artifacts/v14/delivery7'/n).read_bytes()).hexdigest(),n)
for target in ['24-x86_64','25-x86_64']:
 def payload(p):return json.loads((p/'files.json').read_text())['luci-app-proxy-guard']['files']
 x=payload(b/('records/current/oldpkg-'+target));y=payload(b/'pkg'/target)
 verify({k for k in x.keys()|y.keys() if x.get(k)!=y.get(k)}=={'usr/lib/proxy-guard/scope.lua','usr/lib/proxy-guard/worker.lua'},target)
for p in sorted(P('runs').glob('*/case.json')):
 q=json.loads(p.read_text());fw=q['fw'];scene=q['scenario']
 package,=[k for k in q['kit'] if k.endswith(('.ipk','.apk'))]
 digest=q['kit'][package]
 final=digest==packages[package]['sha256']
 verify(final or digest in (prior[package]['sha256'],previous[package]['sha256']),package)
 row=dict(run=p.parent.name,fw=fw,scene=scene,args=q['args'],sha256=digest,final=final,status=q['result'])
 cases.append(row)
 verify(q['result']=='executed',p)
 e=p.parent/fw/'evidence'
 if scene=='units':
  text=(e/'units.log').read_text()
  verify('UNITS-COMPLETE' in text and not any(x.startswith('FAIL') for x in text.splitlines()),p)
  verify(json.loads((e/'status-off.json').read_text())['package_release']==7,p)
  if final or digest==previous[package]['sha256']:
   verify('PASS stale receipt' in text and 'PASS current interrupted' in text,p)
   row['bench']={}
   for v in [6,7]:
    row['bench'][v]=[l.split('\t') for l in (e/f'logbench-{v}.txt').read_text().splitlines()]
   print(fw,'wall-independent CPU medians, ms',[ [l[5] for l in row['bench'][v]] for v in [6,7] ])
 elif scene.startswith('ui-'):
  events=[json.loads(l) for l in (p.parent/'browser/evidence/ui.jsonl').read_text().splitlines()]
  verify(events[-1]['id']=='complete' and all(r.get('result')!='review' and r['id']!='driver-error' for r in events),p)
  row['matches']=sum(r.get('result')=='match' for r in events)
  row['errors']=[r.get('detail') for r in events if r['id'] in ('js-error','http')]
  if final: verify(all(k=='/cgi-bin/luci/' for k in row['errors']),row)
  if scene=='ui-monitor7':
   finish=q['args'][0];by={x['id']:x for x in events}
   for key in ['settled.enabled.','wizard.finish.']:verify(by[key+finish]['result']=='match',p)
   row['view']=by['settled.overview.'+finish]['value'].splitlines()[0]
   verify(row['view'].startswith('Monitoring only' if finish=='keep' else 'Protection is turned off'),row)
  else:verify(row['matches']==30,row)
 if scene=='perf7' or (final and fw=='ow25' and scene=='units'):
  text=(e/'retest7.log').read_text()
  verify('Service running before request tests' in text and 'RETEST-COMPLETE' in text,p)
  bins={}
  for line in text.splitlines():
   if line.startswith('set '):v=line.split()[1]
   if not line.startswith('KiB/stream'):continue
   values=line.split('\t');bins.setdefault(int(values[3]),{'6':[],'7':[]})[v].append(float(values[5]))
  for n,data in bins.items():
   verify(len(data['6'])==len(data['7'])==4,n)
   print(n,'rows', {k:round(statistics.median(xs),2) for k,xs in data.items()})
  row['samples']=bins
verify(sum(1 for c in cases if c['final'])==4,'missing final VM receipt')
print(len(cases),'total,',sum(1 for row in cases if row['final']),'final candidate')
P('records/delivery-results.json').write_text(json.dumps(summary,indent=1)+'\n')
