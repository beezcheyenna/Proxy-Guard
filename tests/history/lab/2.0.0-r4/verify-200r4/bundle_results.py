if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os as _lab_os
_lab_root = _lab_os.environ.get('PG_LAB_ROOT')
if not _lab_root or not _lab_os.path.isabs(_lab_root) or not _lab_os.path.isfile(
        _lab_os.path.join(_lab_root, '.proxy-guard-test-root')):
    raise SystemExit('Set PG_LAB_ROOT to the marked disposable lab directory')
_lab_root = _lab_os.path.realpath(_lab_root)
if _lab_root == '/':
    raise SystemExit('Use a dedicated lab root')

from verify import *
import datetime
w=Path((_lab_root + '/tmp/lab-base/opt/fixr4qa'))
artifact=w/'artifacts/v14/gnu17-set'
sha={z.split()[1]:z.split()[0] for z in (artifact/'SHA256SUMS').read_text().splitlines()}
d={'manifest':hashlib.sha256((artifact/'SHA256SUMS').read_bytes()).hexdigest(),'built':sha,'baseline':[],'records':[]}
for folder in sorted(Path((_lab_root + '/projects/2.0.0-r3')).glob('runs/is24-pwxr-house-case-7d783e')):
 d['baseline'].append(row(folder))
for path in sorted(Path('records').glob('r4*')):
 if not (path/'plan.json').exists():continue
 complete=list(rows(path))
 assert len(complete)==len(json.load((path/'plan.json').open())),path
 for z in complete:
  run=Path('runs')/z['run']
  meta=json.load((run/'case.json').open())
  entry=[(f,v)for f,v in meta['kit'].items() if '/'not in f and f.endswith(('.ipk','.apk'))]
  assert len(entry)==1
  z['final_package']=sha.get(entry[0][0])==entry[0][1]
  z['case_digest']=hashlib.sha256((run/'case.json').read_bytes()).hexdigest()
  ev=run/meta['fw']/'evidence'
  z['evidence_sha256']={str(p.relative_to(run)):hashlib.sha256(p.read_bytes()).hexdigest() for p in run.glob('*/evidence/*') if p.is_file() and p.name in ('status.jsonl','ui.jsonl','path-audit.jsonl','file-events.jsonl','timing.jsonl','checks.jsonl','ping.jsonl','milestones.jsonl','arrivals.jsonl','sent.jsonl','units.log','latency.jsonl','product-events.jsonl','visits.jsonl','https.jsonl','events.jsonl')}
  if (ev/'keep.jsonl').is_file():
   keep=list(lines(ev,'keep')); tags=set(it['tag'] for it in lines(ev,'arrivals'))
   z['persistent']={'total':len(keep),'errors':[{'t':r['t'],'error':r.get('error','unexpected echo'),'received':'QA2-keep-'+str(r.get('n')) in tags} for r in keep if not r.get('ok')]}
  if (ev/'latency.jsonl').is_file():
   mon=list(lines(ev,'latency'))
   if len(mon)>2:
    z['telemetry']={'samples':len(mon),'max_interval':round(max(y['t']-x['t'] for x,y in zip(mon,mon[1:])),3),'peak_psi10':[max([float(x['psi'][i].split()[1][6:]) for x in mon if x['psi'][i]]or[None]) for i in range(3)]}
  if 'dailyexit' in z['task']:
   last=list(lines(ev,'status'))[-1]['value'].get('exit_check')or{}
   z['exit_outcome']=last.get('outcome')
   z['schedule_lines']=[line.strip()for line in (ev/'last-guard.uci').read_text().splitlines() if line.strip().startswith('option schedule_')]
  if 'wan4'in z:
   m=next((x for x in lines(ev,'milestones') if x.get('wall')),None)
   if m:
    utc=lambda t:datetime.datetime.fromtimestamp(m['wall']-m['t']+t,datetime.timezone.utc).isoformat(timespec='milliseconds')
    z['delays']=[{'time':utc(x['t']),'seconds':round(x['gap'],3)} for x in lines(ev,'timing')if x['gap']>.8]
    z['trips']=[{'time':utc(r['entry']['recorded_uptime']),'causes':r['entry'].get('incident',{}).get('causes')}for r in lines(ev,'product-events') if r['entry'].get('event')=='fast_blocked']
  d['records'].append(z)
with open('results-r4.json','w')as f:json.dump(d,f,ensure_ascii=False,indent=1)
print(Counter((r['final_package'],r['checks_ok']) for r in d['records']))
