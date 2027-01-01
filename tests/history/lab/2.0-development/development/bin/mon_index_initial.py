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

for d in sorted(o.glob('monitor-memory/*')):
 m=read(d/'manifest.json')
 if not m.get('stopped'):continue
 if not m['ok']:
  print('review',m['id'],m.get('failure_phase'));continue
 s=d/'evidence'
 obs=read(s/'study.json')
 for k in sorted(set(x['name'] for x in obs)):
  a=[r for r in obs if r['name']==k]
  seq=[r['RssAnon']for r in a]
  print(m['fw'],k,a[0]['VmRSS'],seq,a[-1]['bytes'],(s/('monitor-'+k+'.err')).stat().st_size)
