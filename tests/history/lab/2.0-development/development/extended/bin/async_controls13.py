if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,hashlib,time,json,tempfile,subprocess as sp,fcntl,shutil
w=P(os.environ['W']);o=P(os.environ['out'])
assert w==P.cwd() and o.name in ['v12','v14']
root=w/('src'if o.name=='v14'else'opt/pg13/release')
lib=root/'package/root/usr/lib/proxy-guard'
src=lib/'passwall-path-sync.uc'
script=src.read_text()
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def segment(start,stop):return script[script.index(start):script.index(stop,script.index(start))]
code="""import { open, readfile, popen, rename, unlink } from 'fs';
import { elements } from './passwall-verdict.uc';
let run=ARGV[0]+'/', name=ARGV[1], epoch='current', requested=true, control='initial';
let path=run+'pw-decision.json', writepath=run+'pw-transaction.json';
let request_path=run+'pw-full-request',ticket=readfile(request_path), native='passwall';
let family='dual', old={identity:'previous'}, change='c', start=clock(true);
function uptime_ms() {
    let t=clock(true);
    return 10000+int((t[0]-start[0])*1000+(t[1]-start[1])/1000000);
}
function uptime_seconds() { return int(uptime_ms()/1000); }
let now=uptime_seconds();
function same_inputs(v) { return true; }
function current_watcher() { return name!='missing_watcher'; }
function command(cmd) { return '{"nftables":[]}'; }
"""+segment('function current_control()', 'let control=')+segment('function store(', 'function identity()')+segment('function still_ours()', 'function same_inputs').replace("'/var/run/fw4.lock'", "run+'fw4.lock'")+segment('let recheck,','function check_job(')+segment('function private_query(', 'let private_lock=')+"""
if (name=='repair_busy') { store(run+'trying','1'); repair_needed(); exit(99); }
if (name=='not_owner') { busy(); exit(99); }
if (substr(name,0,6)=='query_') {
    try {
        let data=private_query('nft -j list set inet proxy_guard_path sources4');
        assert(json(data).nftables);
    } catch(e) {
        if (!still_ours()) retry();
        warn('Proxy Guard: '+e+'\\n');
        if (name=='query_fail_clear') clear('read failed');
        exit(1);
    }
    exit(0);
}
source_set('first');
let input={elem:[{elem:{val:'192.0.2.1',expires:6,timeout:8}},{elem:{val:'192.0.2.2',expires:1,timeout:8}}]};
let allowed=name!='deny', items=copy_elements(input,allowed);
if (allowed) {
    assert(length(items)==1 && items[0].elem.timeout==5 && submit_before_ms>=11000);
    let initial=submit_before_ms;
    source_set('second');
    copy_elements(input,true);
    assert(initial==submit_before_ms);
} else assert(length(items)==2 && submit_before_ms==null);
if (name=='late_clear') clear('prior');
else commit([{add:{items}}],'verified');
"""
def until(proc,p,limit=3):
 t=time.monotonic()+limit
 while not p.exists()and proc.poll() is None and time.monotonic()<t:time.sleep(.002)
 assert p.exists(),(p.name,proc.poll())
def check(name):
 with tempfile.TemporaryDirectory(dir=w/'tmp') as td:
  d=P(td)
  for k,v in [('pw-full-request','ticket'),('pw-decision.json','{"identity":"old"}'),('firewall.json','{"epoch":"current"}'),('pw-scope-base.json','{"epoch":"current","shape":[]}'),('case.uc',code)]:
   (d/k).write_text(v)
  for f in lib.glob('*.uc'):(d/f.name).symlink_to(f)
  if name in ('missing','missing_watcher'):(d/'pw-scope-base.json').unlink()
  if name=='wrong_epoch':(d/'pw-scope-base.json').write_text('{"epoch":"wrong","shape":[]}')
  if name=='bad_shape':(d/'pw-scope-base.json').write_text('{"epoch":"current"}')
  if name=='not_owner':(d/'pw-transaction.json').write_text('foreign')
  if name=='query_pre':(d/'firewall.json').unlink()
  (d/'nft').write_text("""#!/bin/sh
if [ "$2" = -f ];then
 printf 'submit' > submitted
 exit 0
fi
printf 'read' > reading
/bin/sleep 0.27
if [ "$SCENE" = query_good ] || [ "$SCENE" = query_retire_success ];then
 echo '{"nftables":[]}'
 exit 0
fi
echo 'test error from retired command' >&2
exit 6
""")
  (d/'nft').chmod(0o700)
  held={'repair_busy':None,'brief':.22,'expired':1.29,'deny':1.29,'late_clear':1.29,'revoked':.12,'busy':None,'query_fail_clear':None}
  with (d/'fw4.lock').open('a') as fd:
   if name in held:fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB)
   env=dict(os.environ,PATH=td,SCENE=name)
   t=time.monotonic()
   with sp.Popen([shutil.which('ucode'),'case.uc',td,name],env=env,cwd=d,stdout=sp.PIPE,stderr=sp.PIPE) as proc:
    if name in ('query_retire_success','query_retire_failure'):
     until(proc,d/'reading')
     fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
     (d/'firewall.json').unlink()
     assert proc.poll() is None
    if name in held:
     until(proc,d/('trying' if name=='repair_busy' else 'pw-transaction.json'))
     if name=='revoked':(d/'firewall.json').unlink()
     if held[name]:
      time.sleep(held[name])
      fcntl.flock(fd,fcntl.LOCK_UN)
    out,err=proc.communicate(timeout=5)
    elapsed=time.monotonic()-t
   rc=0 if name in ['query_good','brief','late_clear','deny','normal']else (1 if name=='query_active_failure' else 75)
   assert proc.returncode==rc,(name,proc.returncode,err[:180])
   if name in ('query_active_failure','query_fail_clear'):
    assert b'cannot read complete private scope' in err and b'sources4' in err and b'status 6' in err,err
   else:assert not err,(name,err)
   submitted=(d/'submitted').exists()
   assert submitted==(name in ['brief','late_clear','deny','normal']),name
   if name=='query_pre':assert not (d/'reading').exists()
   if name=='not_owner':assert (d/'pw-transaction.json').read_text()=='foreign'
   else:assert not (d/'pw-transaction.json').exists(),name
   if name in ('query_fail_clear','repair_busy','missing','wrong_epoch','bad_shape'):assert not (d/'pw-decision.json').exists()
   if name=='late_clear':assert json.loads((d/'pw-decision.json').read_bytes())['closed']
   if name in ('busy','query_fail_clear','repair_busy'):assert elapsed>=1.8
   repair=(d/'pw-scope-repair').exists()
   assert repair==(name in ('missing','wrong_epoch','bad_shape'))
   if repair:assert (d/'pw-scope-repair').read_text()=='current'
   assert (d/'pw-full-busy').exists()==(name in ('busy','not_owner'))
   assert (d/'pw-full-request').read_text()=='ticket'
   print(name,round(elapsed,4),rc)
   return dict(scenario=name,elapsed_s=round(elapsed,4),exit=rc,submitted=submitted,repair_requested=repair,live_error=bool(err))
items=[check(k) for k in 'normal query_good query_pre query_retire_success query_retire_failure query_active_failure brief expired deny late_clear revoked busy query_fail_clear missing wrong_epoch bad_shape missing_watcher not_owner repair_busy'.split()]
out=dict(source=sha(src),scope=sha(lib/'passwall-scope.uc'),verdict=sha(lib/'passwall-verdict.uc'),driver=sha(P(__file__)),simulated_firewall=True,checks=items)
(o/'results/async-policy-controls.json').write_text(json.dumps(out,indent=1))
