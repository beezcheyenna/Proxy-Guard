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

src=w/'src'
target=w/'build/port-local17'
for rel in ['tests/native_socket_test.c','package/src/proc-socket.h']:
 assert sha(target/rel)==sha(src/rel)==sha(w/'build/src-v14'/rel)==sha(P(os.environ['PRIOR'])/'opt/proto/ports12-b'/rel)
expected='PASS 393216 socket comparisons, 16384 matches, truncated and invalid rows'
invalid='PASS 1000000 damaged and truncated records, 44857 positive comparisons'
native=[]
for mode in ('gcc','clang','valgrind'):
 for task in (['native_socket_test'] if mode=='valgrind' else ['native_socket_test','mutation']):
  n='socket-val' if mode=='valgrind' else task+'-'+mode
  log=target/(n+'.log')
  assert log.read_text().strip()==(invalid if task=='mutation' else expected)
  native.append(dict(mode=mode,case=task,checks=1000000 if task=='mutation' else 393216,ASan=mode!='valgrind',UBSan=mode!='valgrind',Valgrind=mode=='valgrind',log_sha256=sha(log),tester_sha256=sha(target/'tests'/(task+'.c')),binary_sha256=sha(target/n)))
proof=dict(runs=native,source_test=sha(src/'tests/native_socket_test.c'),source_c=sha(src/'package/src/proc-socket.h'),reader_sha256=sha(src/'package/src/observe.c'),driver=sha(w/'lab/port-local17'))
save('port-parser',proof)
checks=[]
dir=w/'build/port-targets17'
for b in csvs('builds'):
 arch=b['architecture'];rel='24' if b['format']=='IPK' else '25';key=rel+'-'+arch
 cpu='max' if arch=='x86_64' else 'cortex-a53' if arch=='aarch64_generic' else arch.split('_',1)[1]
 exe=dir/key
 prog=(dir/(key+'.interp')).read_text().strip()
 target='x86_64' if arch=='x86_64' else 'aarch64'
 assert prog=='[Requesting program interpreter: /lib/ld-musl-'+target+'.so.1]'
 f=dir/(key+'.log')
 assert f.read_text().strip()==expected
 assert int.from_bytes(exe.read_bytes()[18:20],'little')== (62 if target=='x86_64' else 183)
 checks.append(dict(series=rel,format=b['format'],architecture=arch,emulation='qemu-'+target,cpu=cpu,trials=393216,positive=16384,truncated=True,invalid=True,interpreter='ld-musl-'+target+'.so.1',binary_sha256=sha(exe),source_test_sha256=proof['source_test'],parser_sha256=proof['source_c'],log_sha256=sha(f),script_sha256=sha(w/'lab/port-targets17')))
assert len(checks)==10
table('port-parser-targets',checks)
print(sum(v['trials']for v in checks),'socket parser comparisons')
