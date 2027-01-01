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



assert (dest/'concurrent-run-summary.json').exists()
prev=read(dest/'concurrent-run-summary.json')
assert prev['complete'] and prev['finished']==36
target=o/'concurrent24'
items=list(o/v for v in ['perf-data','perf-logs','perf-r2','perf-r3','logs-r2','logs-r3'])+[w/'logs'/v for v in ['during-perf-v14.jsonl','triplet-v14.log','check_r2_final-v14.log','check_r3-v14.log','exec-measure-v14.log']]
assert all(f.exists() and not f.is_symlink()for f in items)
assert not target.exists()
manifests=list(o.glob('perf-*/*/*/*/manifest.json'))
assert len(manifests)==36 and all(read(f).get('stopped')for f in manifests)
refs={f.relative_to(o):sha(f)for f in manifests}
assert len({v.name for v in items})==len(items)
assert sum(len(list(p.glob('*.log')))for p in items if p.name in ['perf-logs','logs-r2','logs-r3'])==36
assert len(read(dest/'concurrent-run-summary.json')['held_samples'])==3
target.mkdir(mode=0o700)
for f in items:f.rename(target/f.name)
assert all(sha(target/k)==v for k,v in refs.items())
print('retained shared-host benchmark records',len(refs))
