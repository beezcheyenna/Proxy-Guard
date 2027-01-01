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
output=[]
for group in ('dnsConfirm','dnsCounters'):
 records=read(o/'campaigns'/group/'progress.json')
 assert len(records)==2
 for r in records:
  if os.getenv('INTERIM') and r['state']in ('queued','running'):continue
  assert r['state']=='passed' and r['args']==['im25','dns_observation','p2s'] and r['rc']==0
  d=o/'runs'/r['ref'];e=d/'evidence';mf=d/'manifest.json';m=read(mf)
  assert m['ok'] and m['stopped'] and m['powered_off']and m['status']==0 and m['kvm']['enabled'] and not m.get('export_error') and not m.get('capture_error')
  assert m['fw']=='im25' and m['tester_sha256']==sha(w/'opt/proto/observe_dns12.py')
  assert m['addon']=='obs6' and m['extra_sha']==sha(w/'opt/proto/extra-obs6.raw') and m['test_rc']==0
  f=e/'test.log';s=f.read_text()
  last=json.loads((e/'obs.jsonl').read_text().strip().splitlines()[-1])
  assert last['count']==13500 and last['issues']==last['saved']==last['rechecked']
  assert last==json.loads(next(l for l in s.splitlines() if 'rechecked' in l and '13500' in l))
  case_id=group+'/'+str(r["index"]).zfill(3)
  known=True
  if case_id=='dnsConfirm/000':
   assert sha(mf)=='c461c61c423b29972527fcfafdc4835ae4e388e1b7bc9df10a9cd50f88beed39'
   assert sha(f)=='bb60554246783b24287e80f93cf17d4228fdf4fee1d1db24b902cafeb4f9f0bd' and sha(e/'obs.jsonl')=='a5f5603ccf144ba168459e7140e9f83973198827862c92e5b7df44e5420ddffc'
   assert not re.search(r'dns replies ([0-9]+) errors ([0-9]+)',s)
   assert 'inactive socket setsdns replies 833 errors  41320' in s
   replies=bad=sets=None;known=False
  else:
   ans,=re.findall(r'(?m)^dns replies ([0-9]+) errors ([0-9]+)$',s)
   churn,=re.findall(r'(?m)^inactive socket sets ([0-9]+)$',s)
   replies,bad,sets=int(ans[0]),int(ans[1]),int(churn)
   assert replies>100 and not bad and sets>100
   if group=='dnsCounters' or case_id=='dnsConfirm/001':
    assert m['counter_sha256']==sha(w/'opt/proto/dnsCounter14.py') and m['counter_rc']==0
    assert read(e/'dns-count.json')==['dns replies',replies,'errors',bad]
    assert read(e/'loopback-sets.json')==['inactive socket sets',sets]
    assert 'verified independent counters' in s
  output.append(dict(job=case_id,run=d.name,samples=last['count'],transient_snapshots=last['issues'],confirmed_intact=last['saved'],counters_readable=known,independent_counters=('counter_sha256' in m),dns_replies=replies,dns_errors=bad,socket_sets=sets,manifest_sha256=sha(mf),output_sha256=sha(f),observations_sha256=sha(e/'obs.jsonl'),test_sha256=m['tester_sha256']))
print('dns coverage',[(r['job'],r['dns_replies'],r['dns_errors'],r['confirmed_intact']) for r in output])
if os.getenv('INTERIM'):sys.exit(0)
assert len(output)==4 and len({r['test_sha256']for r in output})==1
assert sum(r['counters_readable']for r in output)==3 and sum(r['independent_counters']for r in output)==3
table('dns-observation-checks',output)
