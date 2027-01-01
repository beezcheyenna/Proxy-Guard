if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v12'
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

first=w/'opt/net12-first/net-v12'
next_try=w/'net-v12'
records=[]
for rel in ['source-checksums.txt','proxy_guard_native.so','check_descriptors.py','tests/net_loopback.py','run-network-tests.sh']:
 assert sha(first/rel)==sha(next_try/rel)
for f in (first/'network-results.txt',next_try/'network-results.txt',*sorted((w/'build/net-check12').glob('*.log'))):
 raw=f.read_text()
 assert 'ERROR SUMMARY: 0 errors from 0 contexts' in raw
 assert 'FILE DESCRIPTORS: 3 open (3 inherited) at exit.' in raw
 assert all(f'{key} lost: 0 bytes in 0 blocks' in raw for key in ['definitely','indirectly','possibly'])
 before=f.parent==first
 if before:assert 'The handshake operation timed out' in raw and 'assertion failed!' in raw
 else:assert all(w not in raw for w in ['Traceback','handshake operation timed out','assertion failed!','runtime error:','AddressSanitizer:'])
 if f.parent==next_try:assert 'PASS local network module tests' in raw
 records.append(dict(attempt=len(records)+1,scope='full test suite' if f.name=='network-results.txt' else 'Valgrind repeat',pass_all=not before,local_handshake_timeout=before,valgrind_errors=0,leaked_descriptors=0,lost_bytes=0,binary=sha(first/'proxy_guard_native.so'),test=sha(first/'check_descriptors.py'),data_sha256=sha(f)))
assert len(records)==5
table('local-network-repetitions',records)
clang=(w/'opt/port-first12/port-local12.log')
assert 'libclang_rt.asan.a' in clang.read_text()
save('test-tool-observations',dict(first_local_tls_handshake='timeout reported by Python loopback server under Valgrind',client_config_unchanged=True,matching_binaries=True,matching_sources=True,full_rechecks_passed=1,valgrind_repeats_passed=3,first_instrumentation='Clang runtime library unavailable. Both compilers used GCC sanitizer runtimes for the socket parser checks.',first_link_log_sha256=sha(clang),first_archive_attempt='missing package snapshot before verification, snapshot created from verified artifacts',assembly_log_sha256=sha(w/'logs/assemble-v12a-snapshot.log')))
print('TLS and descriptor checks',len(records),'same binaries',sum(x['pass_all']for x in records),'passed')
