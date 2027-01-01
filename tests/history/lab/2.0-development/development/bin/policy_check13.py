if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v13'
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

fixture=w/'opt/proto/policy11.lua'
original=(w/'src/package/root/usr/lib/proxy-guard/worker.lua').read_text()
reference=original[original.index('local function append_fingerprint'):original.index('local function fingerprint(value,ignored)')]
assert len(reference)>500 and reference in fixture.read_text()
rows=[];modules=read(o/'package-check.json')['packages']
for log in sorted((w/'build/policy-v17').glob('*.log')):
 key=log.stem
 if key=='host':
  binary=w/'net-v17/proxy_guard_native.so';source='local instrument comparison'
 else:
  arch=key[3:];version=key[:2]
  rel='usr/lib/lua/proxy_guard_native.so';binary=w/'build'/('loaded-'+key+'-v13')/rel
  (pkg,r),=[(k,v)for k,v in modules.items()if v['arch']==arch and k.endswith('.ipk'if version=='24'else'.apk')]
  assert sha(binary)==r['binaries'][rel]['sha256'];source=pkg
 status,n,bytes_tested,state=log.read_text().split()
 assert status=='PASS' and int(n)==(65536 if key=='host' else 4096)
 rows.append(dict(target=key,comparisons=int(n),serialized_bytes=int(bytes_tested),seed_end=int(state),fixture_sha256=sha(fixture),worker_reference_sha256=hashlib.sha256(reference.encode()).hexdigest(),output_sha256=sha(log),source=source,binary_sha256=sha(binary)))
assert len(rows)==11 and sum(x['comparisons'] for x in rows)==106496
assert len(set((x['seed_end'],x['serialized_bytes'])for x in rows if x['target']!='host'))==1
table('policy-equivalence',rows)
print(len(rows),sum(x['comparisons']for x in rows),'comparisons')
