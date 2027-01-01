"""Execute selected source tests against unmodified 24/25 runtimes and r8 native modules."""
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
import json,sys,os,hashlib
import subprocess
exec(P('run.py').read_text().split('for fn in sorted(P(\'src/tests\').glob(\'*_test.js\')):')[0])
def stamp(p):return hashlib.sha256(p.read_bytes()).hexdigest()
for file in sorted(P('tmp/cbi').glob('*.js')):
 os.environ['PG_LUCI_CBI']=str(file.absolute())
 for name in ['i18n_test.js','ui_test.js','setup_ui_test.js']:
  if name!='i18n_test.js' and file.stem!='is24':continue
  run(file.stem+'-'+name,['node','tests/'+name])
for version,fmt in [('24','ipk'),('25','apk')]:
 sdk=P((_lab_root + '/tmp/lab-base/builds'))/('root-'+version+'-x86')
 libs=(sdk/'usr/lib'); pg=(Q/'tmp/packages1'/(fmt+'-x86_64'))
 os.environ.update(LUA_CPATH=f'{pg}/?.so;{libs}/lua/?.so',LUA_PATH=f'{libs}/lua/?.lua;{libs}/lua/?/init.lua')
 loader=[sdk/'lib/libc.so','--library-path',f'{sdk}/lib:{libs}']
 lua=loader+[sdk/'usr/bin/lua5.1']
 uc=loader+[sdk/'usr/bin/ucode','-L',f'{libs}/ucode/*.so']
 with (logs/('sdk-'+version+'.txt')).open('w')as f:
  print((sdk/'etc/openwrt_release').read_text(),file=f)
  for key in ('LUA_CPATH','LUA_PATH','PG_SOURCE'):print(key,os.environ[key],file=f)
  for fn in [loader[0],lua[-1],uc[-3],libs/'lua/nixio.so',libs/'lua/luci/jsonc.so',libs/'ucode/uci.so',pg/'proxy_guard_native.so']:
   print(stamp(fn),fn,file=f)
 for fn in sorted(P('src/tests').glob('*_test.lua')):
  if fn.name!='heartbeat_log_test.lua':run(version+'-'+fn.name,lua+['tests/'+fn.name])
 for fn in sorted(P('src/tests').glob('*_test.uc')):
  if fn.name!='passwall_log_test.uc':run(version+'-'+fn.name,uc+['tests/'+fn.name],t)
check_source()
