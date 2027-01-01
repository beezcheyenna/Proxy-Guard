if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v11'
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

path=w/'net-v11'
ct=w/'logs/net-v11.log'
hits='PASS 60 client and path combinations, loss handling and datagram framing'
assert ct.read_text().splitlines()[:3]==[hits]*3
assert 'PASS local network module tests' in ct.read_text()
for p in ('package/src/events.c','package/src/pg.h','tests/native_events_test.c'):
 assert sha(path/p)==sha(w/'src'/p)
runs={'asan':'GCC ASan UBSan','gcc':'GCC Valgrind','clang':'Clang'}
results=[]
for name,label in runs.items():
 binary=path/('test-events-'+name)
 assert binary.stat().st_size>8000
 results.append(dict(environment=label,passes=60,binary_sha256=sha(binary)))
assert len(csvs('monitor-recovery'))==6 and len(csvs('monitor-comparison'))==2
save('event-parser',dict(runs=results,log_sha256=sha(ct),driver=sha(w/'lab/net11'),source_test=sha(path/'tests/native_events_test.c'),source_c=sha(path/'package/src/events.c'),source_h=sha(path/'package/src/pg.h')))
print('event parser',len(results),[z['passes'] for z in results])
