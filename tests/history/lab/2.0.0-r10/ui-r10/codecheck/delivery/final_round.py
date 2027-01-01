"""Offline round: execute verified payload JS and Lua/ucode directly, with r10 fixture and release SOs."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os as _lab_os
_lab_root = _lab_os.environ.get('PG_LAB_ROOT')
if not _lab_root or not _lab_os.path.isabs(_lab_root) or not _lab_os.path.isfile(
        _lab_os.path.join(_lab_root, '.proxy-guard-test-root')):
    raise SystemExit('Set PG_LAB_ROOT to the marked disposable lab directory')
_lab_root = _lab_os.path.realpath(_lab_root)
if _lab_root == '/':
    raise SystemExit('Use a dedicated lab root')

from pathlib import Path as P
import os,hashlib,sys,shutil,json,subprocess,time,datetime,shlex,io,tarfile
exec(P('run.py').read_text().split("for fn in sorted(P('src/tests').glob('*_test.js')):")[0])
def stamp(p):return hashlib.sha256(p.read_bytes()).hexdigest()
for version,fmt in [('24','ipk'),('25','apk')]:
 base=t/fmt
 pkg=base/'package'
 pkg.mkdir(parents=True)
 payload=pkg/'root'
 if fmt=='ipk':
  with tarfile.open(next(P('../../candidate').glob('*x86_64.ipk')))as ip:
   with tarfile.open(fileobj=io.BytesIO(ip.extractfile('./data.tar.gz').read()))as data:
    data.extractall(payload,filter='data')
 else:
  ap=next(P('../../candidate').glob('*x86_64.apk')).absolute()
  apk=(_lab_root + '/tmp/lab-base/builds/25-x86-64/staging_dir/host/bin/apk');payload.mkdir()
  subprocess.run([apk,'--no-network','--keys-dir',Q/'keys','extract','--no-chown','--destination',payload,ap],check=True,stdout=subprocess.DEVNULL)
 for item in ['i18n','Makefile']:(pkg/item).symlink_to(Q/'src/package'/item)
 shutil.copytree(t/'tests',base/'tests',ignore=shutil.ignore_patterns('fast-state.uc'))
 (base/'tests/fast-state.uc').symlink_to(payload/'usr/lib/proxy-guard/fast-state.uc')
 ui=base/'tests/ui_test.js'
 data=ui.read_text()
 for old,new in [("version:'0.1.14'","version:'2.0.0'"),("package_release:7","package_release:10"),("r.package_release,7","r.package_release,10")]:
  assert data.count(old)==1
  data=data.replace(old,new)
 ui.write_text(data)
 os.environ['PG_SOURCE']=str(base)
 for file in sorted(P('tmp/cbi').glob('*'+version+'.js')):
  os.environ['PG_LUCI_CBI']=str(file.absolute())
  run(file.stem+'-i18n_test.js',['node','tests/i18n_test.js'],base)
 for name in ['ui_test.js','setup_ui_test.js']:
  run(version+'-'+name,['node','tests/'+name],base)
 sdk=P((_lab_root + '/tmp/lab-base/builds'))/('root-'+version+'-x86')
 libs=sdk/'usr/lib'
 os.environ.update(LUA_CPATH=f'{payload}/usr/lib/lua/?.so;{libs}/lua/?.so',LUA_PATH=f'{libs}/lua/?.lua;{libs}/lua/?/init.lua')
 loader=[sdk/'lib/libc.so','--library-path',f'{sdk}/lib:{libs}']
 lua=loader+[sdk/'usr/bin/lua5.1']
 uc=loader+[sdk/'usr/bin/ucode','-L',f'{libs}/ucode/*.so','-L',f'{payload}/usr/lib/ucode/*.so']
 with (logs/('sdk-'+version+'.txt')).open('w')as f:
  print((sdk/'etc/openwrt_release').read_text(),file=f)
  for key in ('LUA_CPATH','LUA_PATH','PG_SOURCE'):print(key,os.environ[key],file=f)
  for fn in [loader[0],lua[-1],uc[-5],libs/'lua/nixio.so',libs/'lua/luci/jsonc.so',libs/'ucode/uci.so',payload/'usr/lib/lua/proxy_guard_native.so',payload/'usr/lib/ucode/proxy_guard_observe.so',payload/'www/luci-static/resources/view/proxy-guard/overview.js']:
   print(stamp(fn),fn,file=f)
 for fn in sorted(P('src/tests').glob('*_test.lua')):
  if fn.name!='heartbeat_log_test.lua':run(version+'-'+fn.name,lua+['tests/'+fn.name],base)
 for fn in sorted(P('src/tests').glob('*_test.uc')):
  if fn.name!='passwall_log_test.uc':run(version+'-'+fn.name,uc+['tests/'+fn.name],base)
os.environ.update(PG_SOURCE=str(Q/'src'))
for key in ['LUA_CPATH','LUA_PATH','PG_LUCI_CBI']:os.environ.pop(key,None)
exec(P('run.py').read_text()[P('run.py').read_text().index("for fn in sorted(P('src/tests').glob('*_test.c')):"):])
