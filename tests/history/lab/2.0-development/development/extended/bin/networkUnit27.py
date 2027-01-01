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
timeouts={}

for f in (next_try/'network-results.txt',*sorted((w/'build/net-check17').glob('*.log')),*sorted((w/'build/net-again17').glob('*.log')),*sorted((w/'build/net-separated22').glob('*.log'))):
 raw=f.read_text()
 assert 'ERROR SUMMARY: 0 errors from 0 contexts' in raw
 assert 'FILE DESCRIPTORS: 3 open (3 inherited) at exit.' in raw
 assert all(f'{key} lost: 0 bytes in 0 blocks' in raw for key in ['definitely','indirectly','possibly'])
 label=f.parent.name+'/'+f.name
 if 'The handshake operation timed out'in raw:
  timeouts[label]=sha(f)
  assert 'The handshake operation timed out'in raw and 'lua5.1: stdin:21: assertion failed!'in raw
  assert 'runtime error:'not in raw and 'AddressSanitizer:'not in raw
  records.append(dict(group=label,attempt=len(records)+1,scope='Valgrind repeat',pass_all=False,local_handshake_timeout=True,valgrind_errors=0,leaked_descriptors=0,lost_bytes=0,binary=sha(next_try/'proxy_guard_native.so'),test=sha(next_try/'check_descriptors.py'),data_sha256=sha(f)))
  continue
 assert all(x not in raw for x in ['Traceback','handshake operation timed out','assertion failed!','runtime error:','AddressSanitizer:'])
 if f.parent==next_try:
  assert 'PASS local network module tests' in raw and raw.count('PASS original UDP reply during retry handshake')==3
 records.append(dict(group=label,attempt=len(records)+1,scope='full test suite' if f.name=='network-results.txt' else 'Valgrind repeat',pass_all=True,local_handshake_timeout=False,valgrind_errors=0,leaked_descriptors=0,lost_bytes=0,binary=sha(next_try/'proxy_guard_native.so'),test=sha(next_try/'check_descriptors.py'),data_sha256=sha(f)))
assert len(records)==22 and sum(not r['pass_all'] for r in records)==len(timeouts)
assert all(r['pass_all'] or r['local_handshake_timeout'] for r in records)
assert {r['data_sha256']for r in records if not r['pass_all']}==set(timeouts.values())
assert sha(w/'src/tests/net_loopback.py')==sha(next_try/'tests/net_loopback.py') and 'self.request.settimeout(3)'in(next_try/'tests/net_loopback.py').read_text()
for row in records:row['pool']='batch VM CPUs'
table('local-network-repetitions',records)
print('TLS and descriptor checks',sum(r['pass_all']for r in records),'passed out of',len(records))

host=(w/'logs/netRun27-v14.log').read_text()
steps=['net17','check-policy17','port-local17','static17','event-targets17','port-targets17','network-extra17']
assert [l.split()[1] for l in host.splitlines() if l[:1].isdigit()]==steps
assert 'all native checks passed' not in host or not timeouts
assert all((w/'logs'/(name+'.log')).stat().st_size for name in ('net-v17','check-policy-v17','port-local17','static17','event-targets17','port-targets17'))
for row in records:
 assert row['pass_all'] or row['scope']=='Valgrind repeat'
assert 'PASS deterministic runtime-directory comparison' in (w/'logs/debugComparison27-v14.log').read_text()
for n in ('deliver17','verified17'):
 for s in ('.text','.rodata','.data','.eh_frame'):
  assert sha(w/f'build/net-path27/{n}.new-{s}')==sha(w/f'build/net-path27/{n}.old-{s}')
for tag,length in (('net-check17',3),('net-again17',6),('net-separated22',12)):
 matches=[r for r in records if r['group'].startswith(tag+'/')]
 assert len(matches)==length
 group={'net-check17':'network-extra17','net-again17':'network-again17','net-separated22':'network-separated22'}[tag]
 ok=all(r['pass_all'] for r in matches)
 assert sum(r['local_handshake_timeout']for r in matches)==(0 if ok else sum(not r['pass_all']for r in matches))
 totals=(w/f'logs/net27-{group}.log').read_text()
 if group=='network-extra17' and not ok:
  assert matches[-1]['local_handshake_timeout']and totals.count('ERROR SUMMARY: 0 errors')==length-1
 else:assert 'REPEATED'in totals and totals.count('ERROR SUMMARY: 0 errors')==length
a=(w/'logs/qual27-v14.log').read_text()
assert 'OK'in a and 'IN-MEMORY Git fixture only, no external Git process:'in a
assert read(dest/'local-tls-control.json')['normal_failed']==0
save('release-network-summary',dict(attempts=len(records),complete=sum(x['pass_all']for x in records),local_test_tls_timeout=sum(x['local_handshake_timeout']for x in records),valgrind_errors=0,descriptor_leaks=0,debug_rebuild_same_sections_with_original_test_path=True,primary_suite_passed=records[0]['pass_all'],log_sha256=sha(w/'logs/netRun27-v14.log'),scope='Initial network and Valgrind checks including all interruptions. Additional confirmations and direct runs are listed separately.'))
