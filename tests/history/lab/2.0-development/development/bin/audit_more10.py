if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v10'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def read(n):return json.loads(n.read_bytes())
def csvs(n):return list(csv.DictReader((dest/(n+'.csv')).open(encoding='utf-8-sig')))
def campaign(name,all_pass=True):
 for r in csvs('cases'):
  if not r['job'].startswith(name+'/'):continue
  if all_pass:assert r['passed']=='True'
  d=o/'runs'/r['run']
  assert r['manifest_sha256']==sha(d/'manifest.json')
  yield r,d/'evidence',read(d/'manifest.json')

import collections
groups=collections.defaultdict(list)
checked=results=0
for r in csvs("cases"):
 if r['passed']!='True': continue
 bucket='stability' if r['test'].startswith('safe-') else 'runs'
 d=o/bucket/r['run']/'evidence'
 if not d.is_dir():continue
 for f in d.rglob('*.json'):
  if f.stat().st_size>4000000:continue
  try:x=read(f)
  except (ValueError,UnicodeError):continue
  checked+=1
  if not isinstance(x,dict):continue
  if 'ok'in x or 'passed'in x or 'cleanup_error'in x:results+=1
  if x.get('ok') is False or x.get('passed') is False or x.get('cleanup_error'):
   groups[(f.name,str(x.get('phase',''))[:35],str(x.get('reason',''))[:51])].append(r['job'])
print('checked',checked,'result like',results)
for name,observed in groups.items():print(name,len(observed),' '.join(observed[:4]))
