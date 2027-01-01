"""Run only offline regression tests from a verified copy. Caller: python3 -B offline.py python3 -B run.py first"""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,hashlib,sys,shutil,json,subprocess,time,datetime,shlex
Q=P.cwd()
which=sys.argv[1]
assert which.isalnum() and not P('logs',which).exists()
os.environ.update(PG_SOURCE=str(Q/'src'))
logs=Q/'logs'/which;logs.mkdir()
t=Q/'tmp'/which;t.mkdir()
def check_source():
 files={str(p.relative_to('src')):hashlib.sha256(p.read_bytes()).hexdigest() for p in P('src').rglob('*') if p.is_file()}
 assert len(files)==389 and files==json.loads(P('mac.json').read_text())['expected']
check_source()
shutil.copytree('src/tests',t/'tests');(t/'package').symlink_to(Q/'src/package',target_is_directory=True)
(t/'tests/fast-state.uc').symlink_to(Q/'src/package/root/usr/lib/proxy-guard/fast-state.uc')
for script,a in [('client_adapters_test.uc','/tmp/pg-native-metadata-test.json'),('passwall_lock_test.uc','/tmp/proxy-guard-lock-test.')]:
 p=t/'tests'/script;s=p.read_text();assert s.count(a)==1;p.write_text(s.replace(a,str(t/P(a).name)))
def run(name,cmd,cwd=Q/'src'):
 ts=time.monotonic()
 now=datetime.datetime.now(datetime.timezone.utc).isoformat()
 with (logs/(name+'.txt')).open('xb')as out:
  try:rc=subprocess.run(cmd,cwd=cwd,stdout=out,stderr=subprocess.STDOUT,timeout=80).returncode
  except subprocess.TimeoutExpired:rc=124
 row=dict(name=name,time_utc=now,seconds=round(time.monotonic()-ts,3),cmd=shlex.join(map(str,cmd)),cwd=str(cwd),rc=rc)
 with (logs/'results.jsonl').open('a')as f:print(json.dumps(row),file=f)
 print(name,rc,(logs/(name+'.txt')).read_text()[:155].strip(),flush=True)
 return rc
for fn in sorted(P('src/tests').glob('*_test.js')):run(fn.name,['node','tests/'+fn.name])
for fn in sorted(P('src/tests').glob('*_test.lua')):
 if fn.name!='heartbeat_log_test.lua':run(fn.name,['lua','tests/'+fn.name])
for fn in sorted(P('src/tests').glob('*_test.uc')):
 if fn.name!='passwall_log_test.uc':run(fn.name,['ucode','tests/'+fn.name],t)
for fn in sorted(P('src/tests').glob('*_test.c')):
 exe=t/fn.stem
 if run(fn.name+'.build',['gcc','-D_GNU_SOURCE','-std=gnu17','-I/usr/include/lua5.1','-O2','-ffunction-sections','-Wl,--gc-sections','-o',exe,'tests/'+fn.name])==0:
  run(fn.name,[exe],t)
for name,engine in [('passwall_event_ownership_test.sh','sh'),('postinst_setup_retry_test.py','python3'),('setup_dispatch_test.py','python3')]:
 run(name,[engine,Q/'src/tests'/name],t)
run('translation_check',['python3','-B','-c',"import sys;sys.path.insert(0,'tools');from build_translations import verify;verify();print('PASS verified i18n manifest')"])
check_source()
