if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import csv,tarfile,json,os,hashlib,math,statistics,collections
from pathlib import Path as P
root=P.cwd()
def sha(f):return hashlib.sha256(P(f).read_bytes()).hexdigest()
def table(name):return list(csv.DictReader(open(name+'.tsv'),delimiter='\t'))
def checks(path):
 return dict((x[1].removeprefix('./'),x[0]) for x in (r.split('  ',1)for r in P(path).read_text().splitlines()))
def validate_file_set():
 mapping=checks('SHA256SUMS')
 assert all(sha(k)==v for k,v in mapping.items())
 prior=checks('../原始记录/runs.sha256')
 assert all(prior[k]==v for k,v in checks('original.sha256').items())
 print('downloaded files:',len(mapping),'prior references:',len(checks('original.sha256')))
def load_raw():
 expected=checks('measurements.sha256');hashed={};records={}
 with tarfile.open('measurements.tar.xz','r|xz') as f:
  for member in f:
   assert not P(member.name).is_absolute() and '..' not in P(member.name).parts and member.name not in hashed and member.isfile()
   s=f.extractfile(member).read();hashed[member.name]=hashlib.sha256(s).hexdigest()
   if member.name.endswith('-measure.json') and len(s):records[hashed[member.name]]=json.loads(s)
 assert hashed==expected
 print('evidence hashes:',len(expected),'chronologies:',len(records))
 return records
def verify_stats(raw):
 r=table('retest');g=table('guests');v=table('original')
 assert len(set(x['hash']for x in r))==len(r)==len(raw)
 assert len(v)==5
 assert {x['hash']for x in v}=={x['hash']for x in table('../证据/r5-all-cutoffs') if float(x['firstmiss'])>40}
 print('guests',len(g),collections.Counter(x['result'] for x in g))
 print('demo and stock',len(r),collections.Counter(x['code'] for x in r))
 for x in r:
  sample=raw[x['hash']];t=sample['kill_ns']
  assert int(x['pid'])==sample['pid']
  assert len(sample['paths'])==4
  low=max(d['last_tx'] for d in sample['paths'].values())-t;high=max(d['first_missing_tx']for d in sample['paths'].values())-t
  assert 0<high and high>low and abs(high-1e6*float(x['cutoff']))<.01 and abs(low-1e6*float(x['last_pass']))<.01
  assert x['result']==('over' if low>40000000 else 'within' if high<=40000000 else 'unknown')
  assert min(y['end_tx']-sample['flush_ns']for y in sample['paths'].values())>130000000
  if x['external_unlock']:assert float(x['external_unlock'])>float(x['cutoff'])
  if x['code']=='paired':assert x['step_sched']=='0'
  if x['code']!='stock':assert x['step_ok']=='1' and int(x['events'])>=1
  if x['result']!='within':print('exception',x['code'],x['probe'],x['vm'],x['trial'],x['last_pass'],x['cutoff'],x['result'])
 for v in table('stats'):
  pts=[x for x in r if v['tag']in (x['code']+'-'+x['probe']+'-'+x['case'],x['code']+'-'+x['probe'])]
  assert len(pts)==int(v['n'])
  m=sorted(float(x['cutoff'])for x in pts)
  assert abs(statistics.median(m)-float(v['p50']))<.000001
  assert m[math.ceil(.95*len(m))-1]==float(v['p95'])
  assert max(m)==float(v['maximum'])
  assert sum(x['result']=='within' for x in pts)==int(v['within'])
 print('all checked OK')
validate_file_set()
verify_stats(load_raw())
