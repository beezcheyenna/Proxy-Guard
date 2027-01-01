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


def sheet(k):
 with (dest/(k+'.csv')).open('r',encoding='utf-8-sig',newline='') as f:return list(csv.DictReader(f))

docs={q.parent.name:read(q)for q in (o/'campaigns').glob('*/progress.json')}
entries=[];confirmed=set();pending=[]
for key,v in sorted(docs.items()):
 for row in v:
  if row['args'][1]!='udp_retry':continue
  job=key+'/%03d'%row['index']
  if row['state'] in ('queued','running'):pending.append(job);continue
  assert row['args'][2]=='pws' and row['driver']in ('case','udp_dual1')
  d=o/'runs'/row['ref'];m=read(d/'manifest.json')
  f=d/'evidence/udp-retry.json';passed=row['state']=='passed'
  if not f.exists():
   assert not passed;print(job,'no exported UDP report');continue
  u=read(f);fw=row['args'][0]
  assert set(u['probes'])==set(('normal','retry','late','invalid','lost','recovered'))
  if passed:
   assert m['ok']and m['stopped']and m['powered_off']and m['status']==0
   assert 'PASS UDP retry, delayed response, wrong ID, full timeout and recovery'in log(d/'evidence','test')
   confirmed.add((fw,row['driver']))
  for kind,z in u['probes'].items():
   pkts=[p for p in u['received']if p[0]==kind]
   count=2 if kind in ('retry','late','lost')else 1
   expected={'lost':'udp_reply','invalid':'dns_response'}.get(kind,'passed')
   ids=bool(pkts)and len({p[3]for p in pkts})==1
   ok=z['code']==expected and z['ok']==(expected=='passed') and bool(z.get('timed_out'))==(kind=='lost') and len(pkts)==z['associations']==z['attempts']==count and z['milliseconds']<2200 and ids
   if kind=='lost':ok=ok and z['milliseconds']>=1900
   if count==2:ok=ok and 0<z['timeouts'][0]<=1001 and sum(z['timeouts'])<=2010 and pkts[0][2]<pkts[1][2]
   if passed:assert ok,(job,kind)
   entries.append(dict(job=job,source_job=row.get('source_job')or job,firmware=fw,client='pws',driver=row['driver'],case=kind,case_passed=ok,suite_passed=passed,received=len(pkts),expected=count,attempts=z['attempts'],same_id=ids,code=z['code'],expected_code=expected,elapsed_ms=z['milliseconds'],poll_budget_ms=' '.join(map(str,z['timeouts'])),run=row['ref'],report_sha256=sha(f)))
if entries:table('udp-retry-trials',entries)
print('UDP',len(entries),'suites complete',sorted(confirmed),'incomplete cases',[(r['job'],r['case'],r['elapsed_ms'])for r in entries if not r['case_passed']],'pending',pending)
if not os.getenv('INTERIM'):
 assert not pending and confirmed==set(itertools.product(('ow24','ow25'),('case','udp_dual1')))
 save('udp-retry-summary',dict(verified_firmware_drivers=sorted(confirmed),attempts=len(entries)//6,failed_suites=sum(not v['suite_passed']for v in entries)//6,failed_cases=sum(not v['case_passed']for v in entries),timeout_case_lower_ms=1900,all_cases_upper_ms_exclusive=2200,scope='Timed guest checks use the local PassWall fixture via sing-box. Delayed work and its unsuccessful attempts remain in the table. They are separate from the excluded Xray UDP control.'))
