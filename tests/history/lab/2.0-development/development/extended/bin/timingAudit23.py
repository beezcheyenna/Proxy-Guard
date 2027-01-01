if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,json,hashlib,csv,itertools,collections,statistics,re
from pathlib import Path as P
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results';release=o/'gnu17-set'
assert w==P.cwd() and o==w/'artifacts/v14'
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def read(p):return json.loads(p.read_bytes())
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def log(d,n):return (d/(n+'.log')).read_text(errors='replace')



prior=w.parent/'other17/artifacts/v14'
rows=[]
for f in sorted((prior/'control').glob('*-timing-without-package-*/manifest.json')):
 r=read(f)
 assert r['control']=='no-proxy-guard' and r['ok']and r['powered_off']and not r['status']and r['stopped']and r['kvm']['enabled']
 assert sha(f.parent/'timing.log')==r['timing_sha256']and r['count']>=2000 and r['length']>=290
 assert not re.search('proxy[-_]guard',(f.parent/'installed.txt').read_text(),re.I)
 rows.append(dict(run=r['id'],type='no package',fw=r['fw'],start=round(r['sample_start'],2),end=round(r['sample_end'],2),timing_samples=r['count'],largest_sample_gap_s=r['max_gap'],largest_status_gap_s='',concurrent_max_s='',outcome='completed',manifest_sha256=sha(f),evidence_sha256=r['timing_sha256']))
for f in sorted((o/'runs').glob('*-schedule_client-*/clock.json')):
 d=f.parent;q=read(f);m=read(d/'manifest.json');p=d/'evidence'
 assert q['run']==m['id']==d.name
 assert m['ok']and m['stopped']and m['powered_off']and not m['status']and m['kvm']['enabled']and q['passed']and q['sample_count']>750
 assert q['monitor']==sha(p/'independent-clock.jsonl') and q['status']==sha(p/'schedule-states.jsonl')and q['observer']==sha(w/'bin/independentClock23.py')
 text=log(p,'test')
 assert 'PASS' in text and 'Traceback'not in text and not m['test_rc']
 rows.append(dict(run=m['id'],type='independent sampler with PassWall and schedule',fw=m['fw'],start=q['start'],end=q['end'],timing_samples=q['sample_count'],largest_sample_gap_s=q['independent_max_s'],largest_status_gap_s=q['status_max_s'],concurrent_max_s=q['corresponding_max_s'],outcome='passed',manifest_sha256=sha(d/'manifest.json'),evidence_sha256=q['monitor']))
assert len(rows)==4 and len(set((q['fw'],q['type'])for q in rows))==4
table('independent-sampling',rows)
checks=[]
for t in ('scheduleFinal','scheduleHold'):
 base=prior/'campaigns'/t
 for r in read(base/'progress.json'):
  key=t+'/%03d'%r['index']
  if r['state']!='review':continue
  hit=[v for p in (prior/'campaigns').glob('*/progress.json') for v in read(p) if v.get('source_job')==key and v['state']=='passed']
  assert hit
  rep=hit[0]
  assert rep['args']==r['args'] and rep['driver']==r['driver']and rep['env']==r.get('env',{})and rep['start']>r['end']
  for attempt in (r,rep):
   p=prior/'runs'/attempt['ref']/'evidence'
   path=p/'schedule-states.jsonl'
   v=[json.loads(k)for k in path.read_bytes().splitlines()]
   basegroup=[x for x in v if x['case']==v[0]['case']]
   gaps=[(a['wall'],b['wall'],b['wall']-a['wall'])for a,b in zip(basegroup,basegroup[1:])]
   longest=max(gaps,key=lambda x:x[2])
   fw=attempt['args'][0]
   passed=attempt['state']=='passed'
   assert passed==('Traceback'not in log(p,'test'))
   if not passed:assert len(basegroup)==len(v)
   stable=max((s['status'].get('fast_watch')or{}).get('stable_elapsed')or 0 for s in basegroup)
   checks.append(dict(firmware=fw,source_job=key,passed=passed,same_conditions=rep['args']==r['args'],run=attempt['ref'],baseline_stable_s=stable,max_gap_during_baseline_s=round(longest[2],3),epoch_before=round(longest[0],3),epoch_after=round(longest[1],3),started_schedule=bool(len(basegroup)<len(v)),evidence_sha256=sha(path),log_sha256=sha(p/'test.log')))
assert len(checks)==8
table('schedule-startup',checks)
save('timing-scope',dict(observation='The four initial schedule tests stopped during initial stability before schedule activation. All four completed after a fresh start with the same arguments and criteria. The independent sampler and status RPC measure different work. VM pauses are possible but the records do not isolate a specific hypervisor as the cause.',checks=len(checks),sampler_cases=len(rows)))
print('coverage',len(rows),len(checks))
