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

early=os.getenv('INTERIM')=='1'
index={r['job']:r for r in sheet('campaign-ledger')}
checks={r['initial_job']:r for r in sheet('campaign-coverage')}
by=collections.defaultdict(list)
for n,r in index.items():
 main=r['retry_for'] or n
 if main in checks:by[main].append(r)
assert set(by)==set(checks)
evidence=[];unverified=[];modes=collections.Counter();repeat=collections.Counter();jobs=collections.Counter()
def lines(p):
 return p.read_text(errors='replace').splitlines()
def traceback(f):
 stack=[];cause='';ln=''
 for j,s in enumerate(lines(f),1):
  m=re.match(r'^  File "([^"]+)", line (\d+)(?:, in ([^\n]+))?',s)
  if m:
   fname=P(m[1]).name
   if not re.fullmatch(r'[A-Za-z0-9_<>.-]{1,128}',fname):fname='unnamed'
   stack.append(fname+'@'+m[2])
  m=re.match(r'^([A-Za-z.]+(?:Exception|Error)|Exception)(?::|$)',s)
  if m:cause=m[1];ln=j
 return ';'.join(stack[-4:]),cause,ln
for n,attempts in sorted(by.items()):
 row=checks[n]
 attempts=sorted(attempts,key=lambda x:float(x['start_utc']))
 assert attempts[0]['job']==n
 assert (attempts[0]['success']=='True')==(row['first_pass']=='True')
 assert (row['confirmed']=='True')==any(r['success']=='True' for r in attempts)
 assert len({(r['test'],r['firmware'],r['options'])for r in attempts})==1
 assert all(float(a['end_utc'])<=float(b['start_utc']) for a,b in zip(attempts,attempts[1:])),n
 if attempts[-1]['success']!='True':unverified.append(n)
 if len(attempts)>1:repeat[len(attempts)-1]+=1
 if row['first_pass']!='True':jobs[row['test']]+=1
 for i,x in enumerate(attempts):
  if x['success']=='True':continue
  match=next((v for v in attempts[i+1:] if v['success']=='True'),{})
  d=o/('stability' if x['test'].startswith('safe-')else 'runs')/x['run']
  e=d/'evidence';m=read(d/'manifest.json')if x['run']else {}
  if m:assert sha(d/'manifest.json')==x['manifest_sha256']
  stage='controller'
  if m:
   stage='test' if m.get('test_rc') else 'shutdown' if x['powered_off']!='True'else 'other'
   for k,v in m.items():
    if k.endswith('_rc') and v and k!='test_rc'and not m.get('test_rc')and re.fullmatch('[A-Za-z0-9_-]+',k):stage=k[:-3]
  reports=[]
  if m:
   for p in [e/'test.log',*sorted(e.glob('client-pair/*/guest.log'))]:
    if not p.is_file():continue
    sites,exc,line=traceback(p)
    if not (sites or exc):continue
    reports.append(dict(relative_log=str(p.relative_to(e)),error_class=exc,line=line,stack=sites,log_sha256=sha(p)))
  if not reports:
   reports=[dict(relative_log='test.log'if x['output_sha256']else '',error_class='',line='',stack='',log_sha256=x['output_sha256'])]
  modes[stage]+=1
  for r in reports:
   evidence.append(dict(initial_job=n,attempt=x['job'],ordinal=i+1,firmware=x['firmware'],test=x['test'],options=x['options'],stage=stage,**r,run=x['run'],manifest_sha256=x['manifest_sha256'],later_verified_job=match.get('job',''),later_run=match.get('run',''),later_manifest_sha256=match.get('manifest_sha256','')))
count=sum(int(v['first_pass']=='False') for v in checks.values())
print('primary and client originals',len(checks),'first incomplete',count,'by retries',dict(repeat),'unsuccessful attempts',dict(modes),'latest not confirmed',unverified)
if evidence:table('retry-history',evidence)
if not early:
 assert not unverified and len(checks)==572 and count==sum(jobs.values())
 assert all(v['later_manifest_sha256'] for v in evidence)
 assert count==read(dest/'campaign-summary.json')['retested']
 save('retry-summary',dict(jobs=len(checks),first_pass=len(checks)-count,first_incomplete=count,first_incomplete_by_test=dict(jobs),unsuccessful_attempts=sum(modes.values()),unsuccessful_attempts_by_stage=dict(modes),originals_by_repeat_count=dict(repeat),total_attempts=sum(map(len,by.values())),latest_unconfirmed=unverified,scope='The original 488 scenarios and 84 client combinations only. All unsuccessful attempts must have a later, separate, verified run with matching inputs and controller. Each captured traceback names a test location. The number of locations can exceed the number of affected runs. Locations do not classify the failure cause.'))
