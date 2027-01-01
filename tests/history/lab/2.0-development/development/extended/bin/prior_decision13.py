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

import tempfile,subprocess as sp,fcntl,os,signal,time,shutil
def run_trial(family,scene,repeat):
 root=(P(os.environ['PRIOR'])/'build/src-v12' if family=='earlier' else w/'src')
 lib=root/'package/root/usr/lib/proxy-guard'
 src=lib/'passwall-path-sync.uc';script=src.read_text()
 def segment(start,stop):return script[script.index(start):script.index(stop,script.index(start))]
 assert sha(src)==sha((P(os.environ['PRIOR'])/'opt/before-final13'if family=='earlier'else w/'build/src-v14')/'package/root/usr/lib/proxy-guard/passwall-path-sync.uc')
 assert sha(lib/'passwall-verdict.uc')==sha(w/'src/package/root/usr/lib/proxy-guard/passwall-verdict.uc')
 code="""import { open, readfile, popen, rename, unlink } from 'fs';
import { elements } from './passwall-verdict.uc';
let run=ARGV[0]+'/', name=ARGV[1], epoch='current', requested=true, control='initial';
let path=run+'pw-decision.json', writepath=run+'pw-transaction.json';
let request_path=run+'pw-full-request',ticket=readfile(request_path), native='passwall';
let table='proxy_guard_path', family='dual', old={identity:'previous'}, change='c', start=clock(true);
function uptime_ms() {
    let t=clock(true);
    return 10000+int((t[0]-start[0])*1000+(t[1]-start[1])/1000000);
}
function uptime_seconds() { return int(uptime_ms()/1000); }
let now=uptime_seconds();
function same_inputs(v) { return true; }
function current_watcher() { return name!='missing_watcher'; }
function command(cmd) { return '{"nftables":[]}'; }
"""+segment('function current_control()', 'let control=')+segment('function store(', 'function identity()')+segment('function still_ours()', 'function same_inputs').replace("'/var/run/fw4.lock'", "run+'fw4.lock'")+segment('let recheck', 'function check_job(')+segment('function commit(', 'let private_lock=')+"""
if (name=='missing' || name=='wrong_epoch') { repair_needed(); exit(77); }
"""+("source_set('first');" if family=='release' else '')+"""
let input={elem:[{elem:{val:'192.0.2.1',expires:2,timeout:8}}]};
let items=copy_elements(input,name!='deny');
assert(length(items)==1);
if (name!='deny') assert(items[0].elem.timeout==1);
if (name=='clear' || name=='busy_clear') clear('prior'); else commit([{add:{items}}],'verified');
"""
 with tempfile.TemporaryDirectory(dir=w/'tmp') as tmp:
  d=P(tmp);meta={'epoch':'wrong' if scene=='wrong_epoch' else 'current','shape':[]}
  identity='current:dual:1:1:1:1:2:2:2:2'
  decision=dict(epoch='current',control='initial',identity=identity,change='c',scope_change='s',updated=30,audit_seconds=1)
  ticket='\n'.join(['current','dual','initial',identity,'c','s','30',''])
  for k,v in [('case.uc',code),('pw-full-request',ticket),('pw-decision.json',json.dumps(decision)),('firewall.json','{"epoch":"current"}'),('pw-scope-base.json',json.dumps(meta))]:(d/k).write_text(v)
  if scene=='missing':(d/'pw-scope-base.json').unlink()
  for module in lib.glob('*.uc'):(d/module.name).symlink_to(module)
  recorder=d/'nft'
  recorder.write_text("""#!/bin/sh
set -eu
[ "$1" = "-j" ] && [ "$2" = "-f" ] || exit 3
/bin/cat "$3" > submitted
""")
  recorder.chmod(0o700)
  delay=dict(brief=.18,delayed=1.25,paused=2.29,deny=2.29,clear=2.29).get(scene,0)
  busy=scene in ('busy_clear','busy_verify')
  paused=delay>2
  with (d/'fw4.lock').open('a') as fd:
   t=time.monotonic()
   if delay or busy:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
   with sp.Popen([shutil.which('ucode'),'case.uc',tmp,scene],cwd=d,env={'PATH':tmp},stdout=sp.PIPE,stderr=sp.PIPE)as proc:
    actual=0
    if delay:
     t=time.monotonic()
     while not (d/'pw-transaction.json').exists() and proc.poll() is None and time.monotonic()-t<3:time.sleep(.001)
     assert (d/'pw-transaction.json').exists(),(family,scene,proc.poll(),proc.stderr.read(128)if proc.poll()is not None else '')
     t=time.monotonic()
     try:
      if paused:
       chan=P('/proc')/str(proc.pid)/'wchan'
       lim=time.monotonic()+.45
       while time.monotonic()<lim:
        wait=chan.read_text()
        if 'nanosleep' in wait or 'poll_schedule_timeout' in wait:break
        time.sleep(.0005)
       assert 'nanosleep' in wait or 'poll_schedule_timeout' in wait,(wait,proc.poll())
       proc.send_signal(signal.SIGSTOP);pid,s=os.waitpid(proc.pid,os.WUNTRACED)
       assert pid==proc.pid and os.WIFSTOPPED(s)
      time.sleep(delay)
      fcntl.flock(fd,fcntl.LOCK_UN)
      actual=time.monotonic()-t
     finally:
      if paused and proc.poll()is None:proc.send_signal(signal.SIGCONT)
    stdout,err=proc.communicate(timeout=6)
    if busy:
     actual=time.monotonic()-t
     assert 1.8<=actual<5
   submitted=(d/'submitted').exists()
   repair=(d/'pw-scope-repair').exists()
   stale=(d/'pw-decision.json').is_file()
   pending=(d/'pw-transaction.json').exists()
   missing=scene in ('missing','wrong_epoch')
   expected=(not missing and not busy and (family=='earlier' or scene in ('brief','deny','clear')))
   assert not err and proc.returncode==(0 if expected else 75),(family,scene,proc.returncode,stale,pending,submitted,err[:148])
   assert submitted==expected and pending==(busy and family=='earlier'),(family,scene,submitted,pending)
   grace=(d/'pw-full-busy').exists()
   assert grace==(scene=='busy_verify' or (scene=='busy_clear' and family=='earlier')),(scene,grace)
   if busy:assert stale==(scene=='busy_verify' or family=='earlier')
   assert repair==(missing and family=='release') and (not missing or stale==(family=='earlier'))
   if repair:assert (d/'pw-scope-repair').read_text()=='current'
   if submitted:
    commands=read(d/'submitted')['nftables']
    if scene=='clear':
     assert any('flush' in r for r in commands) and read(d/'pw-decision.json')['closed']
    elif scene=='deny':assert len(commands[0]['add']['items'])==1
    else:assert commands[0]['add']['items']==[{'elem':{'val':'192.0.2.1','timeout':1}}]
   if paused:assert actual>2
   lua="""local json=require 'cjson'
package.loaded['luci.jsonc']={parse=json.decode}
local root='/var/run/proxy-guard/'
local M=dofile(arg[1])
local files={['pw-watch-ready']='current\\n',['pw-watch-request']='current\\n',['pw-set-change']='c',['pw-scope-change']='s'}
for _,name in ipairs({'pw-decision.json','pw-full-request','pw-full-busy','pw-scope-repair'}) do
    local f=io.open(name,'rb')
    if f then files[name]=f:read('*a');f:close() end
end
local function readfile(name)
    assert(name:sub(1,#root)==root)
    return files[name:sub(#root+1)]
end
local function stat(path)
    if path=='/var/lock/passwall.lock' then return nil,2 end
    local n=path=='/etc/config/passwall' and 1 or path=='/tmp/etc/passwall/PSW_RULE.nft' and 2
    assert(n,path)
    return {type='reg',ino=n,size=n,mtime=n,ctime=n}
end
local function write(name,s)
    assert(name==root..'pw-full-request')
    files['pw-full-request']=s
end
package.loaded['nixio.fs']={readfile=readfile,stat=stat}
os.remove=function() error('invalid removal') end
local q={}
local original=files['pw-full-request']
for _,age in ipairs({110,135,150})do
    files['pw-full-request']=original
    local v=M.sync({passwall_path='dual'},{epoch='current'},30+age,nil,write)
    q[#q+1]=not not v
end
print(json.encode(q))
"""
   (d/'gate.lua').write_text(lua)
   consumer=lib/'passwall-path.lua'
   assert sha(consumer)==sha(w/'src/package/root/usr/lib/proxy-guard/passwall-path.lua')
   res=sp.check_output(['lua5.1','gate.lua',consumer],cwd=d,timeout=2)
   states=json.loads(res)
   early=scene=='busy_verify' or family=='earlier' and scene in ('busy_clear','missing','wrong_epoch')
   mid=scene=='busy_verify' or family=='earlier' and scene=='busy_clear'
   assert states==[early,mid,False],(states,family,scene)
   print('actual M.sync',family,scene,states,flush=True)
   return dict(build=family,scenario=scene,repeat=repeat,previous_eligible_110s=states[0],previous_eligible_135s=states[1],previous_eligible_150s=states[2],decision_file_present=stale,grace_requested=grace,repair=repair,script_sha256=sha(src),consumer_sha256=sha(consumer),simulated_environment=True)
rows=[]
for n in (1,2):
 for test in ('busy_clear','busy_verify','missing','wrong_epoch','clear'):
  for b in (('earlier','release')if n==1 else ('release','earlier')):rows.append(run_trial(b,test,n))
assert len(rows)==20
table('prior-decision-controls',rows)
print('verified',len(rows))
