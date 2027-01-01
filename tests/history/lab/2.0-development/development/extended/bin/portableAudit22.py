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



s=w/'src/tests'
releases=[a+'-'+v for a in ['24','25'] for v in ['x86_64','aarch64_generic','aarch64_cortex-a53','aarch64_cortex-a72','aarch64_cortex-a76']]
tests=sorted(f.name for f in s.glob('*_test.lua')if f.name!='heartbeat_log_test.lua')
assert len(tests)==14
rows=[]
for k in releases:
 d=w/'tmp/portable-file22'/k
 prev=w/'tmp/portable22'/k
 assert (d/'package/root').resolve()==w/('build/loaded-'+k+'-v14')
 assert sha(d/'package/root/usr/lib/proxy-guard/extensions.lua')==sha(w/'src/package/root/usr/lib/proxy-guard/extensions.lua')
 assert set(f.name for f in d.glob('*.log'))==set(t+'.log'for t in tests)
 for test in tests:
  f=d/(test+'.log');a=prev/f.name
  t=f.read_text();p=a.read_text()
  assert 'PASS'in t and not any(x in t for x in ('assertion failed!','stack traceback:','FAIL','SKIP')),(k,test)
  if test=='migration_test.lua':
   assert "attempt to index global 'arg'"in p and 'PASS 7 default migration'in t
  else:assert 'PASS'in p
  rows.append(dict(target=k,script=test,check='passed',first_stdin='test invocation lacked arg' if test=='migration_test.lua'else 'passed',script_sha256=sha(s/test),first_sha256=sha(a),file_run_sha256=sha(f),interpreter_sha256=sha(d/'package/root/usr/bin/lua')))
assert len(rows)==140
table('target-lua',rows)
save('target-lua-summary',dict(installed_targets=len(releases),scripts=len(tests),passed=len(rows),invocation='QEMU user mode with the target interpreter, target libraries and verified package payload. The first run via standard input had no arg table for the migration test. All fourteen scripts were then run by file on all targets. The journal test requires the isolated VM and is tracked separately.',stdin_without_arg=10))
print('portable scripts',len(rows))
