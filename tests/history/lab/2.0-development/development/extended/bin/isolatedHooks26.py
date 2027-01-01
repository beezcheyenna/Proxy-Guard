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

import io,subprocess as sp,tarfile
def ipk(p):
 with tarfile.open(p)as a:
  top={P(q.name).name:a.extractfile(q).read() for q in a if q.isfile()}
 assert set(top)=={'data.tar.gz','debian-binary','control.tar.gz'}
 with tarfile.open(fileobj=io.BytesIO(top.pop('control.tar.gz')))as b:
  ctl={P(q.name).name:(b.extractfile(q).read(),q.mode)for q in b if q.isfile()}
 return top,ctl
def apk(p):
 return json.loads(sp.check_output([os.environ['apk'],'adbdump','--format','json',str(p)]))
def H(blob):return hashlib.sha256(blob).hexdigest()


import tempfile,shutil
assert w.name=='verified17' and sha(release/'SHA256SUMS')=='e5b62fd1cce48e13e0a2ad3fbd0b4c9e5219c68fc4542e81b1532b18c63c5077'
raw=[]
for p in sorted(release.iterdir()):
 if p.suffix=='.apk':ctl=apk(p)['scripts']['pre-deinstall']
 elif p.suffix=='.ipk':ctl=ipk(p)[1]['prerm'][0].decode()
 else:continue
 fun=ctl[ctl.index('    pg_begin_removal() {'):ctl.index('    pg_context_rc=0')]
 abort=ctl[ctl.index('    pg_abort_remove() {'):ctl.index('    # procd delete')]
 raw.append((fun,abort))
assert len(raw)==10 and len(set(raw))==1
fun,abort=raw[0]
assert fun.count('pg_removal_apk=1')==1 and fun.count('PG_SETUP_PREINSTALL=1')==1
conflict='{"ok":false,"phase":"conflict","error":"configuration_changed"}'
rows=[]
def executable(p,body):
 p.write_text('#!/bin/sh\nset -eu\n'+body+'\n');p.chmod(0o700)
with tempfile.TemporaryDirectory(dir=w/'tmp')as root:
 r=P(root);tmp=r/'markers';tmp.mkdir()
 for cmd in ['ucode','rm']:
  (r/cmd).symlink_to(P(shutil.which(cmd)).resolve())
 executable(r/'lua','''[ "$PG_SETUP_PREINSTALL" = 1 ] && test "$1" = /usr/lib/proxy-guard/setup-main.lua && test "$2" = boot || exit 3
echo invoked >>runs
if test "$STATE" != "stalled";then rm -f pending;fi
printf '%s' "$REPLY"
exit "$EXIT"''')
 for cmd in ['proxy-guard','proxy-guard-setup']:
  executable(r/cmd,'printf "%s %s\\n" "$0" "$1" >> services')
 fn=fun
 for path,name in [('/var/lock/proxy-guard-setup.lock','lock'),('/etc/proxy-guard/setup/pending.json','pending'),('/etc/config/proxy_guard','config'),('/var/run/proxy-guard/removing','markers/removing')]:
  assert fn.count(path)==1
  fn=fn.replace(path,str(r/name))
 assert '"/var/' not in fn and '"/etc/' not in fn
 assert len(str(r))<200 and re.fullmatch(r'[/\w.-]+',str(r))
 # Shorten only the injected permanent-failure deadline.
 fail_fn=fn.replace('clock(true)[0]+15','clock(true)[0]+1')
 abort=abort.replace('/etc/init.d/',str(r)+'/')
 cases=[('idle',0,'',None,True),('rolled_back',0,'{"ok":true}',64,True),
 ('conflict',1,conflict,64,None),('zero',1,conflict,0,False),('missing',1,conflict,None,False),
 ('large',1,conflict,65537,False),('at-max',1,conflict,65536,None),
 ('crash',7,conflict,50,False),('corrupt',1,'{',64,False),('unknown',1,'{}',64,False),
 ('busy',1,'{"ok":false,"phase":"rollback_pending","apply_busy":true}',64,False),
 ('other-error',1,conflict.replace('configuration_changed','other'),64,False),
 ('wrong-phase',1,conflict.replace('conflict','other'),64,False),
 ('wrong-ok',1,conflict.replace('false','true'),64,False),('empty-response',1,'',64,False),
 ('stalled',1,conflict,64,False)]
 for system in ['opkg','apk']:
  is_apk=system=='apk'
  if is_apk:executable(r/'apk','exit 4')
  for name,rc,reply,n,expected in cases:
   for f in [r/'pending',r/'config',tmp/'removing',r/'runs']:f.unlink(missing_ok=True)
   if n is not None:(r/'config').write_bytes(b'x'*n)
   if name!='idle':(r/'pending').write_text('locked')
   before=(r/'config').read_bytes()if n is not None else None
   env={'PATH':root,'STATE':name,'REPLY':reply,'EXIT':str(rc)}
   cmd=(fail_fn if name=='stalled' else fn)+'\npg_begin_removal\n'
   p=sp.run(['/bin/sh','-eu','-c',cmd],cwd=r,env=env,capture_output=True,timeout=8)
   ok=is_apk if expected is None else expected
   assert bool(p.returncode==0)==ok,(name,system,p.stderr,p.stdout)
   assert (tmp/'removing').exists()==ok
   assert (r/'pending').exists()==(name=='stalled')
   assert (r/'runs').exists()==(name!='idle')
   assert ((r/'config').read_bytes() if (r/'config').exists() else None)==before
   rows.append(dict(manager=system,mode='preflight',scenario=name,code=p.returncode,marker=ok,actions=0))
  for touched,removed,enabled,running in [(0,0,1,1),(1,0,1,1),(1,1,1,1),(1,0,1,0),(1,0,0,1),(1,0,0,0)]:
   (r/'services').unlink(missing_ok=True)
   for m in ('removing','uninstall-ready'):(tmp/m).touch()
   env=dict(PATH=root,pg_removed=str(removed),pg_services_touched=str(touched),pg_run=str(tmp),
    pg_main_enabled=str(enabled),pg_setup_enabled=str(enabled),pg_main=str(running),pg_setup=str(running))
   sp.run(['/bin/sh','-eu','-c',abort+'\npg_abort_remove\n'],cwd=r,env=env,timeout=4,check=True)
   acts=(r/'services').read_text().splitlines() if (r/'services').exists() else []
   expected=[]
   if not is_apk and touched and not removed:
    for action,flag in [('enable',enabled),('start',running)]:
     if flag:expected.extend([str(r/s)+' '+action for s in ('proxy-guard-setup','proxy-guard')])
   assert acts==expected,(env,acts,expected)
   assert all((tmp/m).exists()==bool(removed) for m in ('removing','uninstall-ready'))
   rows.append(dict(manager=system,mode='abort',scenario='touched%d-removed%d-enabled%d-running%d'%(touched,removed,enabled,running),code=0,marker=bool(removed),actions=len(acts)))
table('isolated-removal-hooks',rows)
save('isolated-removal-hooks',dict(installers=10,unique_function_bodies=1,preflight=32,abort=12,asserted=len(rows),preflight_sha256=H(fun.encode()),abort_sha256=H(abort.encode()),environment='Host ucode and sh, temporary paths, simulated worker and init services'))
print('PASS',len(rows),'isolated preflight and abort scenarios')
