if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
from collections import Counter
import json,csv,re,shutil,hashlib
r=P('report')
def get(f):return json.loads(f.read_text())
def copy(f,d):
 assert f.is_file() and not f.is_symlink(),f
 d.mkdir(exist_ok=True,parents=True);shutil.copyfile(f,d/f.name)
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def clean(v):
 v=re.sub(r'\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b','[redacted]',v,flags=re.I)
 return v
def useful(path,dest):
 dest.parent.mkdir(parents=True,exist_ok=True)
 data=[a for a in path.read_text(errors='replace').splitlines() if a.startswith(('PASS','FAIL','OK ','Ran ','SOCKS port ','empty [','reject [','AssertionError:','test_','Checked '))]
 if data:dest.write_text(clean('\n'.join(data))+'\n')
for f in 'checks.log native-tests.log ack-test.log docs.log ui_test.log setup_ui_test.log i18n_test.log tools.log'.split():useful(P('logs',f),r/'checks'/f)
for f in 'initial-review.log replay.log relations.log regression_jobs.log isolation.tsv repro.log final-ipk.log ipk.tsv final-cases.log final-follow.log final-qa.log qa.log'.split():
 p=P('logs',f)
 if p.is_file():
  (r/'checks'/f).write_text(clean(p.read_text()))
for section in ('vm','extra27','stress27','strict27','policy27','client','pw27','load','series','renew','synced'):
 for case in P(section,'runs').glob('*/case.json'):
  c=get(case)
  if c['result']=='in-progress':continue
  fw=c['fw'];k=case.parent.name[-8:];d=case.parent/fw/'evidence'
  if section=='vm':
   for f in d.glob('*.log'):
    useful(f,r/'checks'/k/f.name)
   copy(d/'install.json',r/'checks'/k)
  elif section in ('extra27','stress27','strict27','policy27'):
   for name in ('samples','watch','result','signals','commands','arrivals','inflight','tuning'):
    f=d/(name+'.jsonl')
    if f.is_file():copy(f,r/k)
   for n in ('modules.sha','passwall.sha256'):
    if (d/n).is_file():copy(d/n,r/k)
  elif section in ('client','load','series','renew','synced'):
   for f in d.glob('*-measure.json'):
    copy(f,r/'exits'/k)
   for f in ['restart','steady','replacement','fw4check','counters','tracer']:
    p=d/(f+'.jsonl')
    if p.is_file():copy(p,r/'exits'/k)
for name in ('client-cases.tsv','exit-stats.tsv','exit-timings.tsv','firmware-cases.tsv','restart-followup.tsv','ui.tsv'):
 assert (r/name).is_file()
for n in ('thread-check.py','summarize.py','check-follow.py','verify-cases.py','latency.py','compare-all.py','verify-final.py','verifyui.py','check-first.py','collect27.py','checks.sh','build.sh','scripts/ipk.py'):
 copy(P(n),r/'scripts')
for c in ('isolated_auth.py','integration.py','port_control.py'):
 path=P('vm','extended' if c=='port_control.py' else 'life',c)
 copy(path,r/'scripts'/'auth')
for sub in ('life','extended','stress27','strict27','policy27'):
 for f in ('cold27.py','inspect27.py'):
  if f=='inspect27.py' and sub!='life':continue
  copy(P('vm',sub,'client',f),r/'scripts'/sub)
for f in r.rglob('*'):
 if not f.is_file() or f.suffix=='.png':continue
 v=f.read_text()
 if re.search(r'-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----|\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b',v,re.I):raise ValueError(f)
print('curated QA evidence',sum(f.is_file()for f in r.rglob('*')),'files',sum(1 for f in r.rglob('*-measure.json')),'measures')
