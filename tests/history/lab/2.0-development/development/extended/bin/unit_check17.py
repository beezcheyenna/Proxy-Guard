if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v14'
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

next_try=w/'net-v17'
records=[]
for directory in ('tests','package'):
 for p in (w/'src'/directory).rglob('*'):
  if p.is_file():assert sha(p)==sha(next_try/p.relative_to(w/'src')),p.name
for f in (next_try/'network-results.txt',*sorted((w/'build/net-check17').glob('*.log')),*sorted((w/'build/net-again17').glob('*.log')),*sorted((w/'build/net-confirm15').glob('*.log'))):
 raw=f.read_text()
 assert 'ERROR SUMMARY: 0 errors from 0 contexts' in raw
 assert 'FILE DESCRIPTORS: 3 open (3 inherited) at exit.' in raw
 assert all(f'{key} lost: 0 bytes in 0 blocks' in raw for key in ['definitely','indirectly','possibly'])
 assert all(x not in raw for x in ['Traceback','handshake operation timed out','assertion failed!','runtime error:','AddressSanitizer:'])
 if f.parent==next_try:
  assert 'PASS local network module tests' in raw and raw.count('PASS original UDP reply during retry handshake')==3
 records.append(dict(attempt=len(records)+1,scope='full test suite' if f.name=='network-results.txt' else 'Valgrind repeat',pass_all=True,local_handshake_timeout=False,valgrind_errors=0,leaked_descriptors=0,lost_bytes=0,binary=sha(next_try/'proxy_guard_native.so'),test=sha(next_try/'check_descriptors.py'),data_sha256=sha(f)))
assert len(records)==22 and all(r['pass_all']for r in records)
table('local-network-repetitions',records)
print('TLS and descriptor checks',len(records),'passed')
