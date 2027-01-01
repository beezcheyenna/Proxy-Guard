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

first=w/'net-v12'
next_try=w/'net-v17'
records=[]
import subprocess
def inventory(base):
 v={name:digest for digest,name in (line.split('  ',1)for line in (base/'source-checksums.txt').read_text().splitlines())}
 assert len(v)==104 and all(sha(base/k)==h for k,h in v.items())
 return v
prev=inventory(first);now=inventory(next_try)
assert set(prev)==set(now) and {k for k in prev if prev[k]!=now[k]}=={'tests/native_procd_budget.py','package/src/Makefile'}
assert all(sha(w/'src'/k)==h for k,h in now.items())
def section(base,part):
 return subprocess.check_output(['objcopy','-O','binary','--only-section',part,base/'proxy_guard_native.so','/dev/stdout'])
assert section(first,'.text')==section(next_try,'.text') and len(section(first,'.text'))>10000
assert section(first,'.rodata').replace(b'net-v12',b'net-v17')==section(next_try,'.rodata')
for rel in ['check_descriptors.py','tests/net_loopback.py' ]:
 assert sha(first/rel)==sha(next_try/rel)
assert (first/'run-network-tests.sh').read_bytes().replace(b'-std=c11',b'-std=gnu17')==(next_try/'run-network-tests.sh').read_bytes()
assert (first/'package/src/Makefile').read_bytes().replace(b'-std=gnu11',b'-std=gnu17')==(next_try/'package/src/Makefile').read_bytes()
for f in (next_try/'network-results.txt',*sorted((w/'build/net-check17').glob('*.log')),*sorted((w/'build/net-again17').glob('*.log'))):
 raw=f.read_text()
 assert 'ERROR SUMMARY: 0 errors from 0 contexts' in raw
 assert 'FILE DESCRIPTORS: 3 open (3 inherited) at exit.' in raw
 assert all(f'{key} lost: 0 bytes in 0 blocks' in raw for key in ['definitely','indirectly','possibly'])
 before=(f==w/'build/net-check17/2.log')
 if before:
  assert raw.count('TimeoutError: _ssl.c:1063: The handshake operation timed out')==1 and raw.count('lua5.1: stdin:21: assertion failed!')==1
  assert all(x not in raw for x in ['runtime error:','AddressSanitizer:','invalid read','invalid write'])
 else:assert all(w not in raw for w in ['Traceback','handshake operation timed out','assertion failed!','runtime error:','AddressSanitizer:'])
 if f.parent==next_try:assert 'PASS local network module tests' in raw
 records.append(dict(attempt=len(records)+1,scope='full test suite' if f.name=='network-results.txt' else 'Valgrind repeat',pass_all=not before,local_handshake_timeout=before,valgrind_errors=0,leaked_descriptors=0,lost_bytes=0,binary=sha(next_try/'proxy_guard_native.so'),test=sha(next_try/'check_descriptors.py'),data_sha256=sha(f)))
assert len(records)==9 and sum(r['pass_all']for r in records)==8 and all(r['pass_all']for r in records[3:])
table('local-network-repetitions',records)
previous=read(o.parent/'v12/results/test-tool-observations.json')
miss=w/'build/net-check13/path-failed'
assert "module 'proxy-guard.worker' not found" in miss.read_text()
miss_info=dict(reason='Standalone repetition missed Lua module search paths. The worker did not load.',log_sha256=sha(miss),complete=False,reruns_with_test_environment=3)
save('test-tool-observations',dict(earlier_gnu11_extra_run=miss_info,prior_instrumentation=previous,standard='gnu17',identical_network_sources=True,matching_text=True,rodata_change='test runtime directory only',prior_binary=sha(first/'proxy_guard_native.so'),current_binary=sha(next_try/'proxy_guard_native.so'),files_compared=len(now),changed_test='tests/native_procd_budget.py',full_test_passed=1,valgrind_repeats_passed=7,failed_local_tls_repeats=1,unchanged_repeats_after_timeout=6))
print('TLS and descriptor checks',len(records),'same binaries',sum(x['pass_all']for x in records),'passed')
