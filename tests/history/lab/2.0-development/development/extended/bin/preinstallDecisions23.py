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



import subprocess as sp,tarfile,io,hashlib
sandbox=w/'tmp/retry-fixture23'
sandbox.mkdir(mode=0o700)
ulib=P(__import__('os').environ['PG_UCODE_PREFIX'])
assert (ulib/'bin/ucode').is_file()
def hooks(root):
 d=root/'artifacts/v14/gnu17-set'
 a,=d.glob('*_x86_64.apk');i,=d.glob('*_x86_64.ipk')
 q=json.loads(sp.check_output([os.environ['apk'],'adbdump','--format','json',str(a)]))['scripts']
 with tarfile.open(i) as tf:
  ctl,=[x for x in tf if P(x.name).name=='control.tar.gz']
  with tarfile.open(fileobj=io.BytesIO(tf.extractfile(ctl).read()))as t:
   pre,=[x for x in t if P(x.name).name=='preinst']
   raw=t.extractfile(pre).read().decode()
 return {'ipk-preinst':raw,'apk-pre-install':q['pre-install'],'apk-pre-upgrade':q['pre-upgrade']}
trials=[]
retry='{"ok":false,"phase":"rollback_pending","apply_busy":true}'
good='{"ok":true,"phase":"rolled_back"}'
for version,src in [('prior',w.parent/'other17'),('release',w)]:
 for name,hook in hooks(src).items():
  for n,reply,journal,expect,second in [
    ('busy',retry,True,True,good),
    ('busy-then-conflict',retry,True,False,'{"ok":false,"phase":"conflict"}'),
    ('no-journal',retry,False,False,None),
    ('other-error','{"ok":false,"phase":"rollback_pending","apply_busy":false}',True,False,None),
    ('nonbool','{"ok":false,"phase":"rollback_pending","apply_busy":1}',True,False,None),
    ('different-phase','{"ok":false,"phase":"conflict","apply_busy":true}',True,False,None),
    ('inconsistent','{"ok":true,"phase":"rollback_pending","apply_busy":true}',True,False,None),
    ('invalid','{"ok":',True,False,None),
    ('empty','',True,False,None),
    ('immediate',good,True,True,None)]:
   d=sandbox/(version+'-'+name+'-'+n);d.mkdir(mode=0o700)
   assert re.fullmatch('[A-Za-z0-9/_.-]+',str(d))
   body=hook[hook.index('pg_pkg_drain_setup()'):hook.index('pg_pkg_drain_setup || exit 1')]
   for a,b in [('/usr/lib/proxy-guard/setup-main.lua','worker.lua'),('/var/lock/proxy-guard-setup.lock','setup.lock'),('/etc/proxy-guard/setup/pending.json','pending.json'),('/var/run/proxy-guard/removing','removing')]:
    body=body.replace(a,str(d/b))
   assert 'lua '+str(d/'worker.lua') in body or '"lua","'+str(d/'worker.lua')+'"'in body
   assert not any(x in body for x in ['/usr/lib/','/var/','/etc/'])
   (d/'worker.lua').write_text('local f=assert(io.open("calls","a"));f:write("x");f:close();local r=assert(io.open("calls","r"));local n=#r:read("*a");r:close();local v=assert(io.open(n==1 and "first" or "next","r"));local result=v:read("*a");v:close();print(result);os.exit(result:find([["ok":true]],1,true)and result:find([["rolled_back"]],1,true)and 0 or 1)')
   (d/'first').write_text(reply);(d/'next').write_text(second or good)
   if journal:(d/'pending.json').write_text('rollback_pending')
   (d/'script.sh').write_text(body+'\npg_pkg_drain_setup\n')
   env={'HOME':str(d),'PATH':str(ulib/'bin')+':/usr/bin:/bin','LD_LIBRARY_PATH':str(ulib/'lib')}
   p=sp.run(['/bin/sh','script.sh'],env=env,capture_output=True,text=True,cwd=d,timeout=13)
   cnt=(d/'calls').stat().st_size if (d/'calls').exists()else 0
   ok=expect and (version=='release' or not second)
   trips=2 if second and version=='release'else 1
   assert p.returncode==int(not ok) and (d/'removing').is_file()==ok and cnt==trips,(version,name,n,p.returncode,ok,cnt,p.stderr[:90])
   trials.append(dict(build=version,hook=name,hook_sha256=hashlib.sha256(hook.encode()).hexdigest(),scenario=n,fixture_worker_calls=cnt,script_exit=p.returncode,removal_marked=ok,expected=True))
table('preinstall-decisions',trials)
print('checked',len(trials),'preinstall paths, bounded retries on documented temporary errors')
