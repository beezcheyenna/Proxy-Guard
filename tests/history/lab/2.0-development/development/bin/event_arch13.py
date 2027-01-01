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

proof=read(dest/'event-parser.json')
assert proof['source_test']==sha(w/'src/tests/native_events_test.c')
assert proof['source_c']==sha(w/'src/package/src/events.c')
assert proof['source_h']==sha(w/'src/package/src/pg.h')
checks=[]
dir=w/'build/evt-targets17'
for b in csvs('builds'):
 arch=b['architecture'];rel='24' if b['format']=='IPK' else '25';key=rel+'-'+arch
 cpu='max' if arch=='x86_64' else 'cortex-a53' if arch=='aarch64_generic' else arch.split('_',1)[1]
 exe=dir/key
 prog=(dir/(key+'.interp')).read_text().strip()
 target='x86_64' if arch=='x86_64' else 'aarch64'
 assert prog=='[Requesting program interpreter: /lib/ld-musl-'+target+'.so.1]'
 f=dir/(key+'.log')
 assert f.read_text().strip()=='PASS 60 client and path combinations, loss handling and datagram framing'
 assert int.from_bytes(exe.read_bytes()[18:20],'little')== (62 if target=='x86_64' else 183)
 checks.append(dict(series=rel,format=b['format'],architecture=arch,emulation='qemu-'+target,cpu=cpu,trials=60,objects_and_path=True,multipart=True,loss_handling=True,interpreter='ld-musl-'+target+'.so.1',binary_sha256=sha(exe),source_test_sha256=proof['source_test'],parser_sha256=proof['source_c'],log_sha256=sha(f),script_sha256=sha(w/'lab/event-targets13')))
assert len(checks)==10
table('event-parser-targets',checks)
print(sum(v['trials']for v in checks),'target parser combinations')
