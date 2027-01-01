if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,hashlib,fcntl,tempfile,subprocess as sp,time
w=P(os.environ['W']);o=P(os.environ['out'])
assert w==P.cwd() and o.parent.parent==w
partial=o.name=='v12'
root=w/'opt/pg13/test'
def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
prior=root/'passwall-path-sync.uc'
current=root/'paired.uc' if partial else w/'src/package/root/usr/lib/proxy-guard/passwall-path-sync.uc'
if not partial: assert sha(current)==sha(root/'paired.uc')
def make_script(s):
 def section(a,b):return s[s.index(a):s.index(b,s.index(a))]
 return """import { open, readfile, rename } from 'fs';
let run=ARGV[0]+'/', epoch='abc', requested=true, control='initial';
let request_path=run+'pw-full-request',ticket=readfile(request_path);
"""+section("function current_control()", "let control=")+section("function store(", "function identity()")+section("function still_ours()","function same_inputs").replace("'/var/run/fw4.lock'", "run+'fw4.lock'")+section("function private_snapshot(","function commit(")+"""
store(run+'ready','1');
let failed=false;
try {
    if(ARGV[1]=='exclusive') acquire();
    let value=private_snapshot(() => {
        store(run+'reading','1');
        sleep(200);
        if (ARGV[1]=='error') die('failed to read test data');
        return 42;
    });
    assert(value==42);
} catch(e) {
    if (index(''+e,'failed to read test data')<0) die(e);
    failed=true;
}
assert(failed==(ARGV[1]=='error'));
store(run+'finished','1');
sleep(300);
"""
def wait(p,fn,cap=2.5):
 stop=time.monotonic()+cap
 while not fn() and p.poll() is None and time.monotonic()<stop:time.sleep(.002)
 assert fn(),(p.poll(),fn)
def measure(script,name):
 with tempfile.TemporaryDirectory(dir=w/'tmp') as td:
  d=P(td)
  for k,v in [('pw-full-request','job'),('firewall.json','{"epoch":"abc"}'),('pw-scope-base.json','{"epoch":"abc"}'),('trial.uc',make_script(script.read_text()))]:
   (d/k).write_text(v)
  with (d/'fw4.lock').open('a')as lock:
   def take(mode):
    try:fcntl.flock(lock,mode|fcntl.LOCK_NB);return True
    except BlockingIOError:return False
   def release():fcntl.flock(lock,fcntl.LOCK_UN)
   if name in ['brief','retired','sustained']:assert take(fcntl.LOCK_EX)
   start=time.monotonic()
   with sp.Popen(['ucode',str(d/'trial.uc'),td,name],stderr=sp.PIPE,stdout=sp.PIPE) as p:
    wait(p,(d/'ready').exists)
    if name in ['brief','retired']:
     if name=='retired':(d/'firewall.json').unlink()
     time.sleep(.21)
     release()
    yes=name in ['normal','error','exclusive']or(script==current and name=='brief')
    if yes:
     wait(p,(d/'reading').exists)
     assert not take(fcntl.LOCK_EX)
     assert take(fcntl.LOCK_SH)==(name!='exclusive')
     release()
     wait(p,(d/'finished').exists)
     assert take(fcntl.LOCK_EX)==(name!='exclusive')
     release()
    out,why=p.communicate(timeout=4)
    elapsed=round(time.monotonic()-start,4)
    expected_busy=name=='sustained' or (script==prior and name=='brief')
    assert p.returncode==(0 if yes else 75) and not why,(name,p.returncode,why[:200])
    assert (d/'reading').exists()==yes
    if name!='retired':assert (d/'pw-full-busy').exists()==expected_busy
    if name=='sustained':assert elapsed>=1.79
    return dict(source=sha(script),stage='initial' if script==prior else 'revised',scenario=name,seconds=elapsed,result=p.returncode,busy=(d/'pw-full-busy').exists(),read=yes)
rows=[]
for source,states in [(prior,['brief']),(current,['brief','normal','error','exclusive','retired','sustained'])]:
 for name in states:
  result=measure(source,name)
  print(result['stage'],name,result['seconds'],result['result'],result['busy'])
  rows.append(result)
(o/'results/private-read-lock.json').write_text(json.dumps(rows,indent=1))
